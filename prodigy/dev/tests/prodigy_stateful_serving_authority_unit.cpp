#include <prodigy/stateful.serving.authority.h>
#include <cstdio>
#include <cstdlib>

static unsigned failures = 0;
static void check(bool value, const char *name)
{
  if (!value) { std::fprintf(stderr, "FAIL: %s\n", name); ++failures; }
}

static Vector<BrainReplicatedContainerRuntimeState> cohort(StatefulWorkerTopologyUpgradePhase phase, bool allMasters = false)
{
  Vector<BrainReplicatedContainerRuntimeState> states;
  const bool steady = phase == StatefulWorkerTopologyUpgradePhase::none;
  const bool blue = phase == StatefulWorkerTopologyUpgradePhase::blueDraining;
  for (unsigned index = 0; index < (steady ? 3u : 6u); ++index)
  {
    const bool source = index >= 3;
    BrainReplicatedContainerRuntimeState state = {};
    state.machineUUID = 100 + index;
    auto& plan = state.plan;
    plan.uuid = 10 + index;
    plan.config.applicationID = 7;
    plan.config.versionID = 9;
    plan.config.type = ApplicationType::stateful;
    plan.config.nLogicalCores = source ? 2 : 4;
    plan.isStateful = true;
    plan.statefulMeshRoles.client = 99;
    auto& topology = plan.statefulTopology;
    topology.operationID = steady ? 0 : 77;
    topology.topologyEpoch = source ? 11 : 22;
    topology.sourceEpoch = steady ? 22 : 11;
    topology.targetEpoch = 22;
    topology.workerCount = source ? 2 : 4;
    topology.servingMode = steady ? StatefulTopologyServingMode::serve :
        (source ? (blue ? StatefulTopologyServingMode::drainOnly : StatefulTopologyServingMode::serve) :
                  (blue ? StatefulTopologyServingMode::serve : StatefulTopologyServingMode::catchupOnly));
    topology.bridgeMode = steady ? StatefulTopologyBridgeMode::none :
        (blue ? StatefulTopologyBridgeMode::targetToSource : StatefulTopologyBridgeMode::sourceToTarget);
    const bool serving = topology.servingMode == StatefulTopologyServingMode::serve;
    if (serving && (allMasters || index % 3 == 0))
      plan.advertisements.emplace(99, Advertisement(99, ContainerState::healthy, ContainerState::destroying, 1234 + index));
    else if (allMasters && topology.servingMode == StatefulTopologyServingMode::catchupOnly)
      plan.advertisements.emplace(99, Advertisement(99, ContainerState::none, ContainerState::destroying, 1234 + index));
    states.push_back(std::move(state));
  }
  return states;
}

static ProdigyStatefulServingAuthority authorityFor(const Vector<BrainReplicatedContainerRuntimeState>& states,
    StatefulWorkerTopologyUpgradePhase phase, bool allMasters = false)
{
  ProdigyStatefulServingAuthority authority = {};
  authority.deploymentID = states[0].plan.config.deploymentID();
  authority.applicationID = 7;
  authority.operationID = 77;
  authority.revision = 10;
  authority.phase = phase;
  authority.sourceEpoch = 11;
  authority.targetEpoch = 22;
  authority.targetConfig = states[0].plan.config;
  authority.allMasters = allMasters;
  for (const auto& state : states)
  {
    ProdigyStatefulServingAuthorityMember member = {};
    member.containerUUID = state.plan.uuid;
    member.machineUUID = state.machineUUID;
    member.shardGroup = state.plan.shardGroup;
    member.isSource = state.plan.statefulTopology.topologyEpoch == 11;
    member.advertiseClient = prodigyStatefulClientDeclaredForServing(state.plan);
    check(prodigyStatefulServingRuntimeDigest(state, member.planSHA256), "construct member digest");
    authority.members.push_back(std::move(member));
  }
  return authority;
}

// The retired cross-cluster data-authority slots stay reserved. Encodings
// that name them, with or without their former tails, must not decode.
static void testRetiredDataAuthorityFailsClosed()
{
  ProdigyStatefulServingAuthority authority;
  authority.deploymentID = 1; authority.applicationID = 3; authority.revision = 1;
  authority.phase = StatefulWorkerTopologyUpgradePhase::reserved3;
  authority.targetConfig.applicationID = 3;
  String encoded; BitseryEngine::serialize(encoded, authority);
  ProdigyStatefulServingAuthority decodedAuthority;
  check(!BitseryEngine::deserializeSafe(encoded, decodedAuthority), "retired serving phase fails closed");
  encoded.clear(); authority.phase = StatefulWorkerTopologyUpgradePhase::none;
  BitseryEngine::serialize(encoded, authority);
  check(BitseryEngine::deserializeSafe(encoded, decodedAuthority), "steady serving phase still decodes");

  StatefulTopology topology;
  topology.shardGroup = 1; topology.topologyEpoch = 2; topology.workerCount = 2;
  topology.servingMode = StatefulTopologyServingMode::reserved4;
  encoded.clear(); BitseryEngine::serialize(encoded, topology);
  StatefulTopology decodedTopology;
  check(!BitseryEngine::deserializeSafe(encoded, decodedTopology), "retired serving mode fails closed");
  ContainerPlan plan; plan.statefulTopology = topology;
  encoded.clear(); BitseryEngine::serialize(encoded, plan);
  ContainerPlan decodedPlan;
  check(!BitseryEngine::deserializeSafe(encoded, decodedPlan), "plan carrying retired serving mode fails closed");
  topology.servingMode = StatefulTopologyServingMode::serve;
  encoded.clear(); BitseryEngine::serialize(encoded, topology);
  check(BitseryEngine::deserializeSafe(encoded, decodedTopology) &&
      decodedTopology.servingMode == StatefulTopologyServingMode::serve, "serving mode still decodes");
  plan.statefulTopology = topology;
  encoded.clear(); BitseryEngine::serialize(encoded, plan);
  check(BitseryEngine::deserializeSafe(encoded, decodedPlan), "plan carrying serving mode still decodes");
}

struct LegacyBridgeWire {
  uint64_t roles[6] = {1, 2, 3, 4, 5, 0x1122334455667788ULL};
  uint64_t operationID = 19;
  uint32_t shardGroup = 7;
  uint32_t topologyEpoch = 11;
  uint32_t workerCount = 2;
  uint8_t servingMode = 2;
  uint32_t sourceEpoch = 11;
  uint32_t targetEpoch = 17;
  uint8_t bridgeMode = 1;
  uint64_t sentinel = 0xFEDCBA9876543210ULL;
};

template <typename S>
static void serialize(S&& s, LegacyBridgeWire& v)
{
  for (auto& role : v.roles) s.value8b(role);
  s.value8b(v.operationID);
  s.value4b(v.shardGroup);
  s.value4b(v.topologyEpoch);
  s.value4b(v.workerCount);
  s.value1b(v.servingMode);
  s.value4b(v.sourceEpoch);
  s.value4b(v.targetEpoch);
  s.value1b(v.bridgeMode);
  s.value8b(v.sentinel);
}

struct CurrentBridgeWire {
  StatefulMeshRoles roles;
  StatefulTopology topology;
  uint64_t sentinel = 0;
};

template <typename S>
static void serialize(S&& s, CurrentBridgeWire& v)
{
  s.object(v.roles);
  s.object(v.topology);
  s.value8b(v.sentinel);
}

static void testBridgeWireAndSteadyNormalization()
{
  LegacyBridgeWire legacy;
  for (uint8_t mode = 0; mode <= 3; ++mode)
  {
    legacy.bridgeMode = mode;
    CurrentBridgeWire current;
    String before, after;
    check(BitseryEngine::serialize(before, legacy) && BitseryEngine::deserializeSafe(before, current),
          "legacy bridge frame decodes");
    check(current.roles.topologyBridge == legacy.roles[5] && uint8_t(current.topology.bridgeMode) == mode &&
          current.sentinel == legacy.sentinel, "both bridge slots retain values and following byte offsets");
    check(BitseryEngine::serialize(after, current) && before == after, "historical bridge bytes round trip exactly");
  }

  legacy.bridgeMode = 4;
  CurrentBridgeWire bad;
  String invalid;
  check(BitseryEngine::serialize(invalid, legacy) && !BitseryEngine::deserializeSafe(invalid, bad),
        "unknown bridge mode cannot be recovered as idle");

  auto states = cohort(StatefulWorkerTopologyUpgradePhase::none);
  const uint64_t bridge = MeshServices::constrainPrefixToGroup(
      prodigyDefaultStatefulTopologyBridgePrefix(states[0].plan.config.applicationID), states[0].plan.shardGroup);
  states[0].plan.statefulMeshRoles.topologyBridge = bridge;
  auto authority = authorityFor(states, StatefulWorkerTopologyUpgradePhase::none);
  const auto historical = authority;
  const auto historicalStates = states;
  check(prodigyValidateStatefulServingAuthority(historical, historicalStates, 10), "historical member digest validates");
  auto blockedAuthority = authority;
  auto blockedStates = states;
  check(!prodigyNormalizeSteadyStatefulBridgeSlots(blockedAuthority, blockedStates, false, true, true) &&
        blockedStates[0].plan.statefulMeshRoles.topologyBridge == bridge,
        "historical validation is required before bridge normalization");
  check(!prodigyNormalizeSteadyStatefulBridgeSlots(blockedAuthority, blockedStates, true, true, false) &&
        blockedStates[0].plan.statefulMeshRoles.topologyBridge == bridge,
        "replacement materialization is required before bridge normalization");
  check(!prodigyNormalizeSteadyStatefulBridgeSlots(blockedAuthority, blockedStates, true, false, true) &&
        blockedStates[0].plan.statefulMeshRoles.topologyBridge == bridge,
        "a mixed-capability peer cohort cannot normalize bridge slots");

  ++authority.revision;
  check(prodigyNormalizeSteadyStatefulBridgeSlots(authority, states, true, true, true) &&
        states[0].plan.statefulMeshRoles.topologyBridge == 0 &&
        authority.members[0].planSHA256 != historical.members[0].planSHA256 &&
        prodigyValidateStatefulServingAuthority(authority, states, 11), "new revision seals canonical idle bridge slot");
  check(prodigyValidateStatefulServingAuthority(historical, historicalStates, 10) &&
        !prodigyValidateStatefulServingAuthority(historical, states, 11), "normalization preserves historical lineage");
  const auto canonical = authority;
  check(prodigyNormalizeSteadyStatefulBridgeSlots(authority, states, true, true, true) && authority == canonical,
        "steady normalization is idempotent");

  auto stale = historicalStates;
  stale[0].plan.subscriptionPairings.emplace(bridge, uint128_t(11), uint128_t(12), bridge, uint16_t(1234));
  auto staleAuthority = authorityFor(stale, StatefulWorkerTopologyUpgradePhase::none);
  check(!prodigyNormalizeSteadyStatefulBridgeSlots(staleAuthority, stale, true, true, true) &&
        stale[0].plan.statefulMeshRoles.topologyBridge == bridge, "live pairing must be reconciled before normalization");

  auto active = cohort(StatefulWorkerTopologyUpgradePhase::greenBootstrap);
  active[0].plan.statefulMeshRoles.topologyBridge = bridge;
  auto activeAuthority = authorityFor(active, StatefulWorkerTopologyUpgradePhase::greenBootstrap);
  check(prodigyNormalizeSteadyStatefulBridgeSlots(activeAuthority, active, false, false, false) &&
        active[0].plan.statefulMeshRoles.topologyBridge == bridge &&
        active[0].plan.statefulTopology.bridgeMode == StatefulTopologyBridgeMode::sourceToTarget,
        "active legacy operation retains bridge and direction for recovery");
}

static void testConditionalSlotAssignments()
{
  constexpr auto steady = StatefulWorkerTopologyUpgradePhase::none;
  auto states = cohort(steady, true);
  for (auto& state : states)
  {
    state.plan.state = ContainerState::scheduled;
    state.plan.initialEmptyStoreAuthorized = true;
    state.plan.nShardGroups = 1;
  }
  auto& a = states[0].plan;
  auto& b = states[1].plan;
  auto& c = states[2].plan;
  check(!prodigyAssignInitialConditionalSlots({&a, &a, &b}, 10) &&
        !prodigyAssignInitialConditionalSlots({&c, nullptr, &b}, 10) &&
        !prodigyAssignInitialConditionalSlots({&c, &a, &b}, 0), "no partial, repeated or unversioned assignment");
  c.initialEmptyStoreAuthorized = false;
  check(!prodigyAssignInitialConditionalSlots({&a, &b, &c}, 10), "all three require empty-store admission");
  c.initialEmptyStoreAuthorized = true;
  check(prodigyAssignInitialConditionalSlots({&c, &a, &b}, 10), "complete cohort seals atomically");
  for (unsigned i = 0; i < states.size(); ++i)
    check(states[i].plan.statefulTopology.conditionalSlot == i + 1 &&
          states[i].plan.statefulTopology.conditionalSlotRevision == 10, "stable UUID rank and authority revision");
  check(!prodigyAssignInitialConditionalSlots({&a, &b, &c}, 11), "refresh cannot renumber an existing cohort");
  StatefulTopology refreshed, standby;
  prodigyPreserveConditionalSlot(refreshed, b.statefulTopology, true);
  prodigyPreserveConditionalSlot(standby, b.statefulTopology, false);
  check(refreshed.conditionalSlot == 2 && refreshed.conditionalSlotRevision == 10 &&
        !standby.conditionalSlot && standby.conditionalSlotRevision == 10, "only the same occupant retains its slot");

  auto valid = [&] {
    auto initial = authorityFor(states, steady, true);
    initial.initialCohortV1 = true;
    initial.sourceEpoch = initial.targetEpoch;
    return prodigyValidateStatefulServingAuthority(initial, states, 10);
  };
  check(valid(), "canonical positional triple");
  b.statefulTopology.conditionalSlot = 1;
  check(!valid(), "duplicate position rejected with fresh member digests");
  a.statefulTopology.conditionalSlot = 2;
  check(!valid(), "permuted positions rejected at genesis");
  a.statefulTopology.conditionalSlot = 1;
  b.statefulTopology.conditionalSlot = 2;
  b.statefulTopology.conditionalSlotRevision = 9;
  check(!valid(), "mixed initial revisions rejected");
  b.statefulTopology.conditionalSlot = b.statefulTopology.conditionalSlotRevision = 0;
  check(!valid(), "legacy and positional members cannot mix");
}

static void testConditionalRelocation()
{
  using Phase = StatefulWorkerTopologyUpgradePhase;
  using Ack = ProdigyConditionalHandoffPhase;
  auto states = cohort(Phase::none, true);
  for (unsigned i = 0; i < 3; ++i)
  {
    auto& plan = states[i].plan;
    plan.nShardGroups = 1;
    plan.state = ContainerState::healthy;
    plan.statefulTopology.conditionalSlot = i + 1;
    plan.statefulTopology.conditionalSlotRevision = 7;
  }
  auto destination = states.front();
  destination.machineUUID = 103;
  auto& standby = destination.plan;
  standby.uuid = 13;
  standby.state = ContainerState::scheduled;
  standby.statefulTopology.conditionalSlot = 0;
  constexpr uint64_t seed = 1025;
  auto& predecessor = states.front().plan;
  predecessor.statefulMeshRoles.seeding = standby.statefulMeshRoles.seeding = seed;
  predecessor.addresses.emplace_back(uint128_t(101), uint8_t(128));
  standby.addresses.emplace_back(uint128_t(104), uint8_t(128));
  const auto from = prodigyConditionalPlanAddress(predecessor), to = prodigyConditionalPlanAddress(standby);
  predecessor.advertisements.emplace(seed, Advertisement(seed, ContainerState::healthy, ContainerState::destroying, 3210));
  standby.subscriptions.emplace(seed, Subscription(seed, ContainerState::scheduled, ContainerState::destroying, SubscriptionNature::all));
  standby.subscriptionPairings.emplace(seed, 1, from, seed, 3210, 0, String{});
  states.push_back(std::move(destination));

  auto move = [&](Phase phase) {
    auto a = authorityFor(states, phase, true);
    a.operationID = 9;
    a.sourceEpoch = 22;
    if (phase != Phase::none)
    {
      a.targetEpoch = 23;
      a.relocationSourceUUID = 10;
      a.replacementContainerUUID = 13;
      a.relocationMachineUUID = 103;
      for (auto& m : a.members)
        m.isSource = phase == Phase::relocatingMember ? m.containerUUID != 13 : m.containerUUID == 10;
      std::stable_sort(a.members.begin(), a.members.end(), [](const auto& l, const auto& r) { return l.isSource < r.isSource; });
    }
    return a;
  };
  auto valid = [&](const auto& a) { return prodigyValidateStatefulServingAuthority(a, states, a.revision); };
  auto paired = move(Phase::relocatingMember);
  check(valid(paired), "healthy listener pairs a seeded, slotless standby beside its predecessor");
  auto queued = paired;
  queued.pendingRelocations.push_back({11, 104});
  check(!valid(queued), "no queued conditional relocation");
  states.front().plan.state = ContainerState::scheduled;
  check(!valid(move(Phase::relocatingMember)), "early pairing requires a live predecessor");
  states.front().plan.state = ContainerState::healthy;
  auto& target = states.back().plan;
  auto& feeders = target.subscriptionPairings.map.at(seed);
  feeders.front().address = 102;
  check(!valid(move(Phase::relocatingMember)), "a sibling cannot supply the standby base");
  feeders.front().address = from;
  feeders.front().secret = 0;
  check(!valid(move(Phase::relocatingMember)), "a seed edge must be authenticated");
  feeders.front().secret = 1;
  ++feeders.front().port;
  check(!valid(move(Phase::relocatingMember)), "seed must use the predecessor listener");
  --feeders.front().port;
  feeders.emplace_back(2, 102, seed, 3211);
  check(!valid(move(Phase::relocatingMember)), "the predecessor must be the only feeder");
  feeders.pop_back();
  target.statefulTopology.conditionalSlotRevision = 8;
  check(!valid(move(Phase::relocatingMember)), "standby must inherit predecessor revision");
  target.statefulTopology.conditionalSlotRevision = 7;
  target.subscriptions.at(seed).startAt = ContainerState::healthy;
  check(!valid(move(Phase::relocatingMember)), "early pairing still requires scheduled donors");
  target.subscriptions.at(seed).startAt = ContainerState::scheduled;
  for (auto& state : states) state.plan.statefulTopology.conditionalSlotRevision = state.plan.statefulTopology.conditionalSlot = 0;
  auto legacy = move(Phase::relocatingMember);
  check(!valid(legacy), "legacy launch cannot advertise early");
  target.advertisements.at(99).startAt = ContainerState::none;
  legacy = move(Phase::relocatingMember);
  legacy.members.front().advertiseClient = false;
  check(valid(legacy), "legacy move retains its dormant listener");
  target.advertisements.at(99).startAt = ContainerState::healthy;
  for (unsigned i = 0; i < states.size(); ++i)
  {
    states[i].plan.statefulTopology.conditionalSlot = i < 3 ? i + 1 : 0;
    states[i].plan.statefulTopology.conditionalSlotRevision = 7;
  }

  auto fenced = paired;
  auto& ack = fenced.conditionalHandoff;
  ack.phase = Ack::fenceOld;
  ack.response = ack.ready = true;
  ack.operationID = ack.newRevision = 9;
  ack.deploymentID = paired.deploymentID;
  ack.sourceEpoch = 22;
  ack.predecessorUUID = 10;
  ack.predecessorMachineUUID = 100;
  ack.successorUUID = 13;
  ack.successorMachineUUID = 103;
  ack.predecessorAddress = from;
  ack.successorAddress = to;
  ack.baseProof.assign("abcdef0123456789abcdef0123456789"_ctv);
  ack.slot = 1;
  ack.oldRevision = ack.standbyRevision = 7;
  ack.proof.assign("0123456789abcdef0123456789abcdef"_ctv);
  auto prepared = fenced;
  prepared.conditionalHandoff.phase = Ack::prepareStandby;
  prepared.conditionalHandoff.proof.clear();
  check(valid(prepared) && prodigyConditionalHandoffTransitionValid(paired, prepared), "confirmed paired standby");
  check(valid(fenced) && prodigyConditionalHandoffTransitionValid(prepared, fenced), "fence acknowledgment binds both placements");
  auto wrong = fenced;
  wrong.conditionalHandoff.baseProof[31] = 0;
  check(!prodigyConditionalHandoffTransitionValid(prepared, wrong), "the fence must echo the prepared base");
  wrong = fenced;
  wrong.conditionalHandoff.predecessorAddress++;
  check(!valid(wrong), "proof must name the predecessor endpoint");
  wrong = fenced;
  wrong.conditionalHandoff.successorAddress++;
  check(!valid(wrong), "proof must name the standby endpoint");
  wrong = fenced;
  wrong.conditionalHandoff.successorMachineUUID++;
  check(!valid(wrong) && !prodigyConditionalHandoffTransitionValid(prepared, wrong), "cannot rebind the standby");
  wrong = fenced;
  wrong.conditionalHandoff.ready = false;
  check(!valid(wrong), "a pending response is not a durable confirmation");
  String bytes;
  BitseryEngine::serialize(bytes, fenced);
  ProdigyStatefulServingAuthority decoded;
  check(BitseryEngine::deserializeSafe(bytes, decoded) && decoded == fenced, "authority retains the confirmed proof");
  decoded.conditionalHandoff.proof[31] = 0;
  check(decoded != fenced && !prodigyConditionalHandoffTransitionValid(fenced, decoded), "cannot change the proof");
  check(!prodigyConditionalHandoffTransitionValid(fenced, paired), "cannot forget a fence");
  bytes.clear();
  BitseryEngine::serialize(bytes, legacy);
  check(BitseryEngine::deserializeSafe(bytes, decoded) && decoded == legacy,
        "legacy authority has no handoff and clears previous proof");

  states.front().plan.advertisements.erase(99);
  auto retiring = move(Phase::retiringMember);
  retiring.conditionalHandoff = ack;
  check(!valid(retiring), "a fence alone cannot retire the predecessor");
  retiring.conditionalHandoff.phase = Ack::verifyReplacement;
  check(valid(retiring) && prodigyConditionalHandoffTransitionValid(fenced, retiring), "verified but still slotless");
  states.erase(states.begin());
  auto stale = move(Phase::none);
  stale.conditionalHandoff = retiring.conditionalHandoff;
  check(!valid(stale), "steady decision must seal the assignment before activation");
  states.back().plan.statefulTopology.conditionalSlot = 1;
  states.back().plan.statefulTopology.conditionalSlotRevision = 9;
  auto steady = move(Phase::none);
  steady.conditionalHandoff = retiring.conditionalHandoff;
  check(valid(steady) && prodigyConditionalHandoffTransitionValid(retiring, steady),
        "higher slot revision sealed with verification and predecessor absent");
  auto missing = steady;
  missing.conditionalHandoff = {};
  check(!prodigyConditionalHandoffTransitionValid(steady, missing), "cannot forget a verified standby");
  auto activated = steady;
  activated.conditionalHandoff.phase = Ack::activateReplacement;
  check(valid(activated) && prodigyConditionalHandoffTransitionValid(steady, activated), "activation retains the sealed slot");
  wrong = activated;
  wrong.conditionalHandoff.baseProof[31] = 0;
  check(!prodigyConditionalHandoffTransitionValid(steady, wrong), "activation must retain the prepared base");
  check(!prodigyConditionalHandoffTransitionValid(activated, steady), "cannot regress an activation");
  missing.operationID++;
  check(prodigyConditionalHandoffTransitionValid(activated, missing) &&
        !prodigyConditionalHandoffTransitionValid(steady, missing), "only an activated operation may yield to a newer one");
}

static void testInitialServingCohort()
{
  constexpr auto steady = StatefulWorkerTopologyUpgradePhase::none;
  auto states = cohort(steady, true);
  for (auto& state : states)
  {
    state.plan.state = ContainerState::scheduled;
    state.plan.initialEmptyStoreAuthorized = true;
    state.plan.nShardGroups = 1;
  }
  auto initial = authorityFor(states, steady, true);
  initial.initialCohortV1 = true;
  initial.sourceEpoch = initial.targetEpoch;
  check(prodigyValidateStatefulServingAuthorities({initial}, states, 10), "initial all-writer triple");
  check(!prodigyValidateStatefulServingAuthorities({initial}, states, 9), "future initial revision");
  check(!prodigyStatefulServingAuthorityCoversLaunch(initial, initial.deploymentID, 0, 13), "no replacement coverage");
  auto ordinary = initial;
  ordinary.initialCohortV1 = false;
  check(ordinary != initial && prodigyStatefulServingAuthorityCoversLaunch(ordinary, initial.deploymentID, 0, 13),
        "legacy steady scope unchanged");
  auto invalid = initial;
  invalid.initialLaunchAcks = 8;
  check(!prodigyValidateStatefulServingAuthority(invalid, states, 10), "invalid receipt bit");
  invalid = initial;
  invalid.members.pop_back();
  auto partial = states;
  partial.pop_back();
  check(!prodigyValidateStatefulServingAuthority(invalid, partial, 10), "partial cohort cannot seal");
  auto changed = states;
  changed[1].machineUUID = changed[0].machineUUID;
  invalid = authorityFor(changed, steady, true);
  invalid.initialCohortV1 = true;
  invalid.sourceEpoch = invalid.targetEpoch;
  check(!prodigyValidateStatefulServingAuthority(invalid, changed, 10), "no repeated initial machine");
  changed = states;
  changed[0].plan.initialEmptyStoreAuthorized = false;
  invalid = authorityFor(changed, steady, true);
  invalid.initialCohortV1 = true;
  invalid.sourceEpoch = invalid.targetEpoch;
  check(!prodigyValidateStatefulServingAuthority(invalid, changed, 10), "no successor in genesis cohort");
  check(prodigyInitialServingLaunchMatches(initial, states, states[0].plan, 100), "exact launch");
  check(!prodigyInitialServingLaunchMatches(initial, states, states[0].plan, 101), "wrong machine");
  auto altered = states[0].plan;
  ++altered.config.memoryMB;
  check(!prodigyInitialServingLaunchMatches(initial, states, altered, 100), "changed plan");
  auto current = initial;
  check(!prodigyRecordInitialLaunchAck(current, 10, 100, 0, 11) &&
        !prodigyRecordInitialLaunchAck(current, 10, 100, current.operationID - 1, 11) &&
        !prodigyRecordInitialLaunchAck(current, 10, 100, current.operationID + 1, 11) &&
        current == initial, "only the admitted operation can advance the initial receipt");
  check(!prodigyRecordInitialLaunchAck(current, 10, 101, current.operationID, 11) &&
        !prodigyRecordInitialLaunchAck(current, 13, 100, current.operationID, 11) &&
        !prodigyRecordInitialLaunchAck(current, 10, 100, current.operationID, 10), "stale or unrelated ACK");
  for (unsigned index : {2u, 0u, 1u})
  {
    const auto prior = current;
    check(!prodigyInitialCohortSuccessor(prior, nullptr), "no premature retirement");
    check(prodigyRecordInitialLaunchAck(current, 10 + index, 100 + index, current.operationID,
                                        prior.revision + 1), "new launch ACK");
    check(!prodigyRecordInitialLaunchAck(current, 10 + index, 100 + index, current.operationID,
                                        prior.revision + 2), "duplicate ACK");
    check(!prodigyInitialServingLaunchMatches(current, states, states[index].plan, 100 + index), "no second release");
    check(prodigyInitialCohortSuccessor(prior, &current), "receipt progress");
    auto rollback = prior;
    rollback.revision = current.revision + 1;
    check(!prodigyInitialCohortSuccessor(current, &rollback), "no rollback");
    auto divergent = current;
    ++divergent.operationID;
    check(!prodigyInitialCohortSuccessor(prior, &divergent), "no supersession");
    ++divergent.members[0].machineUUID;
    divergent.operationID = prior.operationID;
    check(!prodigyInitialCohortSuccessor(prior, &divergent), "no retargeting");
    String encoded;
    BitseryEngine::serialize(encoded, current);
    ProdigyStatefulServingAuthority decoded;
    check(BitseryEngine::deserializeSafe(encoded, decoded) && decoded == current, "initial V1 receipt round trip");
  }
  check(current.initialLaunchAcks == 7 && prodigyInitialCohortSuccessor(current, nullptr), "terminal receipt retires");
}

int main()
{
  testConditionalSlotAssignments();
  testConditionalRelocation();
  testInitialServingCohort();
  testBridgeWireAndSteadyNormalization();
  testRetiredDataAuthorityFailsClosed();
  const auto steadyPhase = StatefulWorkerTopologyUpgradePhase::none;
  const auto bluePhase = StatefulWorkerTopologyUpgradePhase::blueDraining;
  const auto greenPhase = StatefulWorkerTopologyUpgradePhase::greenBootstrap;
  for (auto phase : {steadyPhase, bluePhase, greenPhase})
  {
    for (bool allMasters : {false, true})
    {
      auto states = cohort(phase, allMasters);
      auto authority = authorityFor(states, phase, allMasters);
      check(prodigyValidateStatefulServingAuthority(authority, states, 10), "valid phase and client cohort");
      auto missing = states; missing.pop_back();
      check(!prodigyValidateStatefulServingAuthority(authority, missing, 10), "missing payload rejects");
      auto duplicate = states; duplicate[1] = duplicate[0];
      check(!prodigyValidateStatefulServingAuthority(authority, duplicate, 10), "duplicate payload rejects");
      auto future = authority; future.revision = 11;
      check(!prodigyValidateStatefulServingAuthority(future, states, 10), "uncommitted revision rejects");
      auto reordered = authority; std::swap(reordered.members[0], reordered.members[1]);
      check(!prodigyValidateStatefulServingAuthority(reordered, states, 10), "noncanonical members reject");
      auto wrongMachine = states; wrongMachine[0].machineUUID += 1;
      check(!prodigyValidateStatefulServingAuthority(authority, wrongMachine, 10), "machine identity change rejects");
      auto wrongConfig = states; wrongConfig[0].plan.config.memoryMB += 1;
      auto wrongConfigAuthority = authorityFor(wrongConfig, phase, allMasters);
      wrongConfigAuthority.targetConfig = authority.targetConfig;
      check(!prodigyValidateStatefulServingAuthority(wrongConfigAuthority, wrongConfig, 10), "rehashing cannot rebind target config");
      auto wrongMode = states;
      wrongMode[0].plan.statefulTopology.servingMode = phase == greenPhase
          ? StatefulTopologyServingMode::serve : StatefulTopologyServingMode::catchupOnly;
      check(!prodigyValidateStatefulServingAuthority(authorityFor(wrongMode, phase, allMasters), wrongMode, 10),
            "rehashing cannot authorize contradictory serving mode");
      auto wrongBridge = states;
      wrongBridge[0].plan.statefulTopology.bridgeMode = phase == bluePhase
          ? StatefulTopologyBridgeMode::sourceToTarget : StatefulTopologyBridgeMode::targetToSource;
      check(!prodigyValidateStatefulServingAuthority(authorityFor(wrongBridge, phase, allMasters), wrongBridge, 10),
            "rehashing cannot authorize contradictory bridge mode");
    }
  }

  // Rehash each changed plan. A dormant listener must remain unreachable
  // even if an otherwise consistent green decision contains it.
  {
    auto green = cohort(greenPhase, true);
    auto valid = [&] {
      return prodigyValidateStatefulServingAuthority(authorityFor(green, greenPhase, true), green, 10);
    };
    auto& plan = green.front().plan;
    auto& listener = plan.advertisements.at(99);
    listener.startAt = ContainerState::healthy;
    check(!valid(), "all-writer catch-up cannot grant its reserved client listener");
    listener.startAt = ContainerState::none;
    listener.port = 0;
    check(!valid(), "all-writer catch-up requires a bound client port");
    listener.port = 1234;
    plan.advertisementPairings.emplace(99, uint128_t(330), uint128_t(430), uint64_t(99));
    check(!valid(), "all-writer catch-up cannot pair its reserved client listener");
    plan.advertisementPairings.map.erase(99);
    check(valid(), "all-writer catch-up accepts an unpaired dormant listener");
    plan.advertisements.erase(99);
    check(!valid(), "all-writer catch-up cannot omit the launch listener");
  }

  auto sourceOnly = cohort(greenPhase);
  sourceOnly.erase(sourceOnly.begin(), sourceOnly.begin() + 3);
  auto initialGreen = authorityFor(sourceOnly, greenPhase);
  initialGreen.targetConfig = cohort(greenPhase)[0].plan.config;
  check(prodigyValidateStatefulServingAuthority(initialGreen, sourceOnly, 10),
        "initial green binds all source plans before target creation");
  for (unsigned targetCount = 1; targetCount <= 3; ++targetCount)
  {
    auto admittedGreen = cohort(greenPhase);
    admittedGreen.erase(admittedGreen.begin() + targetCount, admittedGreen.begin() + 3);
    auto admittedAuthority = authorityFor(admittedGreen, greenPhase);
    check(prodigyValidateStatefulServingAuthority(admittedAuthority, admittedGreen, 10),
          "green admits each exact nonserving target before serial launch");
    auto earlyClient = admittedGreen;
    earlyClient[0].plan.advertisements.emplace(99,
        Advertisement(99, ContainerState::healthy, ContainerState::destroying, 1234));
    check(!prodigyValidateStatefulServingAuthority(authorityFor(earlyClient, greenPhase), earlyClient, 10),
          "partial green admission never grants target client authority");
    if (targetCount < 3)
    {
      auto incompleteBlue = cohort(bluePhase);
      incompleteBlue.erase(incompleteBlue.begin() + targetCount, incompleteBlue.begin() + 3);
      check(!prodigyValidateStatefulServingAuthority(authorityFor(incompleteBlue, bluePhase), incompleteBlue, 10),
            "blue cutover still requires the complete target cohort");
    }
  }

  auto states = cohort(steadyPhase);
  auto first = states[0];
  first.plan.config.capabilities.insert(3); first.plan.config.capabilities.insert(1);
  first.plan.subscriptions.emplace(2, Subscription(2, ContainerState::scheduled, ContainerState::destroying, SubscriptionNature::all));
  first.plan.subscriptions.emplace(1, Subscription(1, ContainerState::scheduled, ContainerState::destroying, SubscriptionNature::all));
  first.plan.hasCredentialBundle = true;
  first.plan.credentialBundle.apiCredentials.push_back({});
  first.plan.credentialBundle.apiCredentials[0].metadata.emplace("b"_ctv, "2"_ctv);
  first.plan.credentialBundle.apiCredentials[0].metadata.emplace("a"_ctv, "1"_ctv);
  first.plan.subscriptionPairings.emplace(2, uint128_t(200), uint128_t(300), uint64_t(2), uint16_t(400));
  first.plan.subscriptionPairings.emplace(1, uint128_t(201), uint128_t(301), uint64_t(1), uint16_t(401));
  auto second = first;
  second.plan.config.capabilities.clear(); second.plan.config.capabilities.insert(1); second.plan.config.capabilities.insert(3);
  second.plan.subscriptions.clear();
  second.plan.subscriptions.emplace(1, first.plan.subscriptions.at(1)); second.plan.subscriptions.emplace(2, first.plan.subscriptions.at(2));
  second.plan.credentialBundle.apiCredentials[0].metadata.clear();
  second.plan.credentialBundle.apiCredentials[0].metadata.emplace("a"_ctv, "1"_ctv);
  second.plan.credentialBundle.apiCredentials[0].metadata.emplace("b"_ctv, "2"_ctv);
  second.plan.subscriptionPairings.clear();
  second.plan.subscriptionPairings.emplace(1, uint128_t(201), uint128_t(301), uint64_t(1), uint16_t(401));
  second.plan.subscriptionPairings.emplace(2, uint128_t(200), uint128_t(300), uint64_t(2), uint16_t(400));
  String firstDigest, secondDigest;
  check(prodigyStatefulServingRuntimeDigest(first, firstDigest) && prodigyStatefulServingRuntimeDigest(second, secondDigest) &&
        firstDigest.equals(secondDigest), "hash insertion order cannot change plan identity");
  {
    auto source = first;
    source.plan.statefulMeshRoles.seeding = 12;
    auto beforePair = source;
    source.plan.advertisementPairings.emplace(12, uint128_t(330), uint128_t(430), uint64_t(12));
    source.plan.advertisementPairings.emplace(11, uint128_t(331), uint128_t(431), uint64_t(11));
    source.plan.subscriptionPairings.emplace(11, uint128_t(332), uint128_t(432), uint64_t(11), uint16_t(499));
    String initial, withSeedPeer;
    check(prodigyStatefulSourceCutIncarnationDigest(beforePair, initial) &&
          prodigyStatefulSourceCutIncarnationDigest(source, withSeedPeer) && initial == withSeedPeer,
          "live sibling and seed pairings preserve the source cut");
    ++source.machineUUID;
    check(prodigyStatefulSourceCutIncarnationDigest(source, withSeedPeer) && initial != withSeedPeer,
          "moving the donor changes the source cut incarnation");
  }
  second.plan.subscriptionPairings.clear();
  check(prodigyStatefulServingRuntimeDigest(second, secondDigest) && !firstDigest.equals(secondDigest), "pairing secrets are bound");
  String wire; BrainReplicatedContainerRuntimeState recovered = {};
  BitseryEngine::serialize(wire, first);
  check(BitseryEngine::deserializeSafe(wire, recovered) && prodigyStatefulServingRuntimeDigest(recovered, secondDigest) &&
        firstDigest.equals(secondDigest), "production codec roundtrip retains canonical digest");

  auto authority = authorityFor(states, steadyPhase);
  ProdigyMasterAuthorityRuntimeState runtime = {}, runtimeRoundtrip = {};
  runtime.generation = 10; runtime.statefulServingAuthorities.push_back(authority);
  BitseryEngine::serialize(wire, runtime);
  check(BitseryEngine::deserializeSafe(wire, runtimeRoundtrip) && runtimeRoundtrip == runtime, "v7 descriptor framing without placement policies");
  ProdigyPersistentMasterAuthorityPackage package = {}, packageRoundtrip = {};
  package.runtimeState = runtime; package.servingRuntimeStates = states;
  BitseryEngine::serialize(wire, package);
  check(BitseryEngine::deserializeSafe(wire, packageRoundtrip) &&
        prodigyValidateStatefulServingAuthorities(packageRoundtrip.runtimeState.statefulServingAuthorities,
            packageRoundtrip.servingRuntimeStates, 10), "v7 package retains complete private plans");
  ProdigyMasterAuthorityRuntimeState legacy = {}, legacyRoundtrip = {};
  BitseryEngine::serialize(wire, legacy);
  check(BitseryEngine::deserializeSafe(wire, legacyRoundtrip) && legacyRoundtrip == legacy, "empty legacy framing unchanged");
  std::fprintf(stderr, "%s: %u failures\n", failures ? "FAIL" : "PASS", failures);
  return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}
