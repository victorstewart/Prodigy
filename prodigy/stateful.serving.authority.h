#pragma once

#include <prodigy/bundle.artifact.h>
#include <prodigy/types.h>
#include <array>
#include <cstring>

// Reuse the production codec for every ordinary field. Detach only unordered
// collections and frame their sorted entries separately, so a private payload
// retains the same identity after deserialization into different hash tables.
class ProdigyStatefulServingRuntimeDigestInput {
public:
  BrainReplicatedContainerRuntimeState state;
};

template <typename S>
static void serialize(S&& serializer, ProdigyStatefulServingRuntimeDigestInput& input)
{
  ContainerPlan& plan = input.state.plan;
  auto capabilities = std::move(plan.config.capabilities);
  auto subscriptions = std::move(plan.subscriptions);
  auto advertisements = std::move(plan.advertisements);
  auto subscriptionPairings = std::move(plan.subscriptionPairings.map);
  auto advertisementPairings = std::move(plan.advertisementPairings.map);
  plan.config.capabilities.clear();
  plan.subscriptions.clear();
  plan.advertisements.clear();
  plan.subscriptionPairings.clear();
  plan.advertisementPairings.clear();
  using Metadata = std::remove_cvref_t<decltype(plan.credentialBundle.apiCredentials[0].metadata)>;
  Vector<Metadata> metadata;
  for (auto& credential : plan.credentialBundle.apiCredentials)
  {
    metadata.push_back(std::move(credential.metadata));
    credential.metadata.clear();
  }
  serializer.object(input.state);
  Vector<int> orderedCapabilities;
  for (int capability : capabilities) orderedCapabilities.push_back(capability);
  std::sort(orderedCapabilities.begin(), orderedCapabilities.end());
  serializer.container(orderedCapabilities, UINT32_MAX, [](auto& nested, int& capability) {
    nested.value4b(capability);
  });
  auto serviceMap = [&](auto& map) {
    prodigySerializePersistentMapAsEntries(
        serializer, map,
        [](auto& nested, uint64_t& service) { nested.value8b(service); },
        [](auto& nested, auto& value) { nested.object(value); },
        [](uint64_t lhs, uint64_t rhs) { return lhs < rhs; });
  };
  serviceMap(subscriptions);
  serviceMap(advertisements);
  serviceMap(subscriptionPairings);
  serviceMap(advertisementPairings);
  uint32_t metadataCount = uint32_t(metadata.size());
  serializer.value4b(metadataCount);
  for (auto& entries : metadata)
  {
    prodigySerializePersistentMapAsEntries(
        serializer, entries,
        [](auto& nested, String& key) { nested.text1b(key, UINT32_MAX); },
        [](auto& nested, String& value) { nested.text1b(value, UINT32_MAX); },
        [](const String& lhs, const String& rhs) { return prodigyPersistentStringComesBefore(lhs, rhs); });
  }
}

static inline bool prodigyStatefulServingRuntimeDigest(
    const BrainReplicatedContainerRuntimeState& state, String& digest)
{
  ProdigyStatefulServingRuntimeDigestInput input = {};
  input.state = state;
  String serialized;
  BitseryEngine::serialize(serialized, input);
  const bool valid = prodigyComputeSHA256Hex(serialized, digest);
  Vault::secureClearString(serialized);
  return valid;
}

// Green members establish live sibling and seed pairings while this cut is
// retained. Pairing state has its own authentication and lifetime checks.
static inline bool prodigyStatefulSourceCutIncarnationDigest(
    BrainReplicatedContainerRuntimeState& state, String& digest)
{
  state.plan.advertisementPairings.clear();
  state.plan.subscriptionPairings.clear();
  return prodigyStatefulServingRuntimeDigest(state, digest);
}

// Only a new store's first, complete launch may number members. The caller
// binds this operation to the unused version reservation in the same commit.
// Replays use the sealed plans, never a fresh ordering of the surviving set.
static inline bool prodigyAssignInitialConditionalSlots(
    std::array<ContainerPlan *, 3> plans, uint64_t revision)
{
  if (!revision) return false;
  for (const auto *plan : plans)
    if (!plan || !plan->uuid || !plan->isStateful || !plan->initialEmptyStoreAuthorized ||
        plan->state != ContainerState::scheduled || plan->shardGroup || plan->nShardGroups != 1 ||
        plan->config.deploymentID() != plans.front()->config.deploymentID() ||
        plan->statefulTopology.hasConditionalSlotExtension()) return false;
  std::sort(plans.begin(), plans.end(), [](const auto *a, const auto *b) { return a->uuid < b->uuid; });
  if (plans[0]->uuid == plans[1]->uuid || plans[1]->uuid == plans[2]->uuid) return false;
  for (uint8_t index = 0; index < plans.size(); ++index)
  {
    auto& topology = plans[index]->statefulTopology;
    topology.conditionalSlot = index + 1;
    topology.conditionalSlotRevision = revision;
  }
  return true;
}

// Keep a member's position through a topology refresh. A distinct occupant
// starts on standby, including a fourth member staged beside its predecessor.
static inline void prodigyPreserveConditionalSlot(
    StatefulTopology& target, const StatefulTopology& previous, bool sameOccupant)
{
  target.conditionalSlot = sameOccupant ? previous.conditionalSlot : 0;
  target.conditionalSlotRevision = previous.conditionalSlotRevision;
}

static inline bool prodigyStatefulGreenClientReserved(const ContainerPlan& plan)
{
  const auto service = plan.statefulMeshRoles.client;
  auto listener = plan.advertisements.find(service);
  auto pairings = plan.advertisementPairings.map.find(service);
  return service && listener != plan.advertisements.end() && listener->second.service == service &&
      listener->second.startAt == ContainerState::none && listener->second.stopAt == ContainerState::destroying &&
      listener->second.port >= 1024 && (pairings == plan.advertisementPairings.map.end() || pairings->second.empty());
}

static inline bool prodigyStatefulClientDeclaredForServing(const ContainerPlan& plan)
{
  const auto service = plan.statefulMeshRoles.client;
  auto listener = plan.advertisements.find(service);
  return service && listener != plan.advertisements.end() && listener->second.startAt != ContainerState::none;
}

// A revisioned standby can accept client connections while its predecessor
// still owns the position. Pairing does not assign or advance the slot.
static inline bool prodigyConditionalRelocationStandby(
    const ProdigyStatefulServingAuthority& move, const StatefulTopology& source,
    const StatefulTopology& standby)
{
  return prodigyMemberRelocationPhase(move.phase) && move.allMasters && move.pendingRelocations.empty() &&
      source.shardGroup == standby.shardGroup && source.conditionalSlot && source.conditionalSlotValid() &&
      source.conditionalSlotRevision < move.operationID && move.operationID <= move.revision && !standby.conditionalSlot &&
      standby.conditionalSlotRevision == source.conditionalSlotRevision;
}

// Match the opaque IPv6 representation used by ContainerView::pairingAddress.
// Only the sealed container address is authoritative for a handoff.
static inline uint128_t prodigyConditionalPlanAddress(const ContainerPlan& plan)
{
  if (plan.addresses.empty()) return 0;
  const auto& address = plan.addresses.front();
  if (!address.network.is6 || address.cidr != 128) return 0;
  uint128_t value = 0;
  std::memcpy(&value, address.network.v6, sizeof(value));
  return value;
}

static inline bool prodigyConditionalSeedMatches(const ContainerPlan& source, const ContainerPlan& standby)
{
  const auto service = standby.statefulMeshRoles.seeding;
  const auto from = prodigyConditionalPlanAddress(source), to = prodigyConditionalPlanAddress(standby);
  if (!from || !to || from == to || !service || service != source.statefulMeshRoles.seeding ||
      source.shardGroup != standby.shardGroup || source.config.deploymentID() != standby.config.deploymentID()) return false;
  auto listener = source.advertisements.find(service);
  auto donors = standby.subscriptionPairings.map.find(service);
  if (listener == source.advertisements.end() || listener->second.startAt != ContainerState::healthy ||
      listener->second.port < 1024 || donors == standby.subscriptionPairings.map.end() || donors->second.size() != 1)
    return false;
  const auto& donor = donors->second.front();
  return donor.secret && donor.service == service && donor.address == from &&
      donor.port == listener->second.port && donor.peerShardGroup == source.shardGroup;
}

// Followers may skip acknowledged phases but cannot replace the operation
// tuple, the standby base or the predecessor proof. Both records are validated
// against their respective sealed plans separately.
static inline bool prodigyConditionalHandoffTransitionValid(
    const ProdigyStatefulServingAuthority& previous, const ProdigyStatefulServingAuthority& next)
{
  using Phase = ProdigyConditionalHandoffPhase;
  const auto& prior = previous.conditionalHandoff;
  const auto& receipt = next.conditionalHandoff;
  if (prior.phase == Phase::none)
  {
    if (previous.phase != StatefulWorkerTopologyUpgradePhase::relocatingMember) return true;
    auto paired = [](const auto& move) {
      return std::any_of(move.members.begin(), move.members.end(), [&](const auto& member) {
        return member.containerUUID == move.replacementContainerUUID && member.advertiseClient;
      });
    };
    if (!paired(previous)) return true;
    if (next.operationID != previous.operationID) return false;
    if (receipt.phase == Phase::none)
      return next.phase == previous.phase && next.replacementContainerUUID == previous.replacementContainerUUID && paired(next);
    return receipt.predecessorUUID == previous.relocationSourceUUID &&
           receipt.successorUUID == previous.replacementContainerUUID &&
           receipt.successorMachineUUID == previous.relocationMachineUUID && receipt.sourceEpoch == previous.sourceEpoch;
  }
  if (next.operationID != previous.operationID)
    return prior.phase == Phase::activateReplacement && next.operationID > previous.operationID;
  if (receipt.phase < prior.phase ||
      (previous.phase == StatefulWorkerTopologyUpgradePhase::none && next.phase != previous.phase) ||
      (previous.phase == StatefulWorkerTopologyUpgradePhase::retiringMember &&
       next.phase == StatefulWorkerTopologyUpgradePhase::relocatingMember)) return false;
  auto expected = prior;
  expected.phase = receipt.phase;
  if (prior.phase == Phase::prepareStandby) expected.proof = receipt.proof;
  return expected == receipt;
}

static inline bool prodigyValidateStatefulServingAuthority(
    const ProdigyStatefulServingAuthority& authority,
    const Vector<BrainReplicatedContainerRuntimeState>& payload,
    uint64_t generation)
{
  if (authority.deploymentID == 0 || authority.applicationID == 0 || authority.revision == 0 ||
      authority.revision > generation || authority.targetConfig.deploymentID() != authority.deploymentID ||
      authority.targetConfig.applicationID != authority.applicationID ||
      uint8_t(authority.phase) > uint8_t(StatefulWorkerTopologyUpgradePhase::retiringMember) ||
      authority.phase == StatefulWorkerTopologyUpgradePhase::reserved3 ||
      authority.phase == StatefulWorkerTopologyUpgradePhase::reserved4 ||
      authority.phase == StatefulWorkerTopologyUpgradePhase::reserved5) return false;
  if (authority.initialCohortV1)
  {
    if (authority.phase != StatefulWorkerTopologyUpgradePhase::none || !authority.allMasters ||
        authority.sourceEpoch != authority.targetEpoch || authority.members.size() != 3 ||
        authority.initialLaunchAcks > 7 || authority.replacementContainerUUID ||
        authority.relocationSourceUUID || authority.relocationMachineUUID) return false;
    bytell_hash_set<uint128_t> machines;
    for (const auto& member : authority.members)
      if (member.shardGroup != 0 || !machines.insert(member.machineUUID).second) return false;
    for (const auto& state : payload)
      if (!state.plan.initialEmptyStoreAuthorized || state.plan.nShardGroups != 1 ||
          state.plan.state != ContainerState::scheduled) return false;
  }
  else if (authority.initialLaunchAcks) return false;
  // Member seed bootstrap is the only (local) seed-bootstrap phase.
  const bool bootstrap = authority.phase == StatefulWorkerTopologyUpgradePhase::memberSeedBootstrap;
  if (bootstrap) {
    const auto& binding = authority.allMastersSeedBootstrap;
    StatefulTopology topology;
    topology.servingMode = StatefulTopologyServingMode::allMastersSeedBootstrap;
    topology.shardGroup = binding.shardGroup;
    topology.allMastersSeedBootstrap = binding;
    // The Brain creates a member repair only for a kv-store plan
    // (stageStatefulReseedMember); the authority carries no plan to re-check.
    if (!authority.allMasters ||
        !prodigyStatefulTopologyIsLocalMemberSeedBootstrap(topology) || binding.targetDeploymentID != authority.deploymentID ||
        !authority.replacementContainerUUID || authority.replacementContainerUUID == binding.qualificationRunUUID ||
        authority.members.size() > 1 || (!authority.members.empty() && authority.members.front().containerUUID != authority.replacementContainerUUID))
      return false;
  }
  if ((authority.phase == StatefulWorkerTopologyUpgradePhase::none &&
       (authority.operationID == 0 || authority.sourceEpoch == 0 || authority.targetEpoch == 0)) ||
      (!bootstrap && authority.phase != StatefulWorkerTopologyUpgradePhase::none &&
       (authority.operationID == 0 || authority.sourceEpoch == 0 || authority.targetEpoch == 0 ||
        authority.sourceEpoch == authority.targetEpoch))) return false;
  const bool relocating = prodigyMemberRelocationPhase(authority.phase);
  if (!authority.pendingRelocations.empty() &&
      (!relocating || authority.pendingRelocations.size() >= 4096 ||
       authority.pendingRelocations.size() >= authority.members.size())) return false;
  if (payload.size() != authority.members.size()) return false;
  if (authority.members.empty()) return bootstrap && authority.conditionalHandoff == ProdigyConditionalHandoff{};

  const bool retiring = authority.phase == StatefulWorkerTopologyUpgradePhase::retiringMember;
  using Phase = ProdigyConditionalHandoffPhase;
  const auto& receipt = authority.conditionalHandoff;
  const bool confirmed = receipt.phase != Phase::none;
  const bool positional = payload.front().plan.statefulTopology.hasConditionalSlotExtension();
  if (positional && !authority.pendingRelocations.empty()) return false;
  if (!confirmed)
  {
    if (!(receipt == ProdigyConditionalHandoff{}) || (retiring && positional)) return false;
  }
  else
  {
    if (!positional || !authority.allMasters || authority.initialCohortV1 ||
        !prodigyConditionalHandoffValid(receipt) || !receipt.response || !receipt.ready ||
        receipt.deploymentID != authority.deploymentID || receipt.operationID != authority.operationID ||
        receipt.sourceEpoch != authority.sourceEpoch || receipt.newRevision != authority.operationID ||
        receipt.newRevision > authority.revision || receipt.oldRevision != receipt.standbyRevision ||
        receipt.predecessorMachineUUID == receipt.successorMachineUUID) return false;
    if (relocating)
    {
      if (receipt.predecessorUUID != authority.relocationSourceUUID ||
          receipt.successorUUID != authority.replacementContainerUUID ||
          receipt.successorMachineUUID != authority.relocationMachineUUID ||
          (retiring ? receipt.phase != Phase::verifyReplacement : receipt.phase > Phase::verifyReplacement)) return false;
    }
    else if (authority.phase != StatefulWorkerTopologyUpgradePhase::none || authority.targetEpoch != authority.sourceEpoch ||
             (receipt.phase != Phase::verifyReplacement && receipt.phase != Phase::activateReplacement)) return false;
  }
  uint32_t movingShard = UINT32_MAX;
  bytell_hash_map<uint128_t, uint128_t> reservations;
  const ContainerPlan *predecessorPlan = nullptr;
  const ApplicationConfig *original = nullptr;
  if (relocating)
  {
    auto source = std::find_if(authority.members.begin(), authority.members.end(), [&](const auto& member) {
      return member.containerUUID == authority.relocationSourceUUID;
    });
    if (!authority.allMasters || !authority.replacementContainerUUID || !authority.relocationMachineUUID ||
        authority.replacementContainerUUID == authority.relocationSourceUUID || source == authority.members.end())
      return false;
    movingShard = source->shardGroup;
    for (const auto& move : authority.pendingRelocations)
    {
      if (!move.sourceUUID || !move.machineUUID || move.sourceUUID == authority.relocationSourceUUID ||
          move.sourceUUID == authority.replacementContainerUUID ||
          !reservations.emplace(move.sourceUUID, move.machineUUID).second) return false;
    }
    auto before = std::find_if(payload.begin(), payload.end(), [&](const auto& state) {
      return state.plan.uuid == authority.relocationSourceUUID;
    });
    if (before == payload.end()) return false;
    predecessorPlan = &before->plan;
    if (!reservations.empty())
    {
      original = &predecessorPlan->config;
      if (original->memoryMB > authority.targetConfig.memoryMB || original->storageMB > authority.targetConfig.storageMB ||
          (original->memoryMB == authority.targetConfig.memoryMB && original->storageMB == authority.targetConfig.storageMB) ||
          original->nLogicalCores != authority.targetConfig.nLogicalCores) return false;
    }
  }
  bytell_hash_set<uint128_t> shardMachines;
  const ProdigyStatefulServingAuthorityMember *previous = nullptr;
  bytell_hash_set<uint128_t> memberUUIDs = {};
  bytell_hash_set<uint128_t> payloadUUIDs = {};
  bytell_hash_map<uint32_t, uint32_t> sourceCounts = {};
  bytell_hash_map<uint32_t, uint32_t> targetCounts = {};
  bytell_hash_map<uint32_t, uint32_t> sourceClients = {};
  bytell_hash_map<uint32_t, uint32_t> targetClients = {};
  for (const ProdigyStatefulServingAuthorityMember& member : authority.members)
  {
    if (member.containerUUID == 0 || member.machineUUID == 0 ||
        prodigyIsSHA256HexDigest(member.planSHA256) == false ||
        memberUUIDs.insert(member.containerUUID).second == false ||
        (previous != nullptr &&
         (member.shardGroup < previous->shardGroup ||
          (member.shardGroup == previous->shardGroup &&
           (member.isSource < previous->isSource ||
            (member.isSource == previous->isSource && member.containerUUID <= previous->containerUUID)))))) return false;
    if (relocating)
    {
      if (!previous || previous->shardGroup != member.shardGroup) shardMachines.clear();
      if (!shardMachines.insert(member.machineUUID).second) return false;
      // The active destination may not have a member yet. Reserve every
      // subsequent destination beside the live machines of its own shard.
      if (auto it = reservations.find(member.containerUUID); it != reservations.end())
      {
        if ((member.shardGroup == movingShard && it->second == authority.relocationMachineUUID) ||
            !shardMachines.insert(it->second).second) return false;
      }
      const bool destination = member.containerUUID == authority.replacementContainerUUID;
      const bool predecessor = member.containerUUID == authority.relocationSourceUUID;
      if (member.isSource != (retiring ? predecessor : !destination) ||
          (retiring && member.advertiseClient == predecessor) ||
          (!retiring && !destination && !member.advertiseClient) ||
          (destination && member.shardGroup != movingShard) ||
          (member.shardGroup == movingShard && destination != (member.machineUUID == authority.relocationMachineUUID)))
        return false;
    }
    previous = &member;
    auto& count = member.isSource ? sourceCounts[member.shardGroup] : targetCounts[member.shardGroup];
    ++count;
    if (member.advertiseClient) ++(member.isSource ? sourceClients[member.shardGroup] : targetClients[member.shardGroup]);
  }

  for (const auto& move : authority.pendingRelocations)
    if (!memberUUIDs.contains(move.sourceUUID)) return false;

  if (confirmed && (!memberUUIDs.contains(receipt.successorUUID) ||
      memberUUIDs.contains(receipt.predecessorUUID) != relocating)) return false;
  uint8_t occupiedSlots = 0;
  for (const BrainReplicatedContainerRuntimeState& state : payload)
  {
    const ContainerPlan& plan = state.plan;
    if (plan.uuid == 0 || payloadUUIDs.insert(plan.uuid).second == false || state.machineUUID == 0 ||
        plan.config.deploymentID() != authority.deploymentID || plan.config.applicationID != authority.applicationID ||
        plan.isStateful == false) return false;
    auto member = std::find_if(authority.members.begin(), authority.members.end(), [&](const auto& candidate) {
      return candidate.containerUUID == plan.uuid;
    });
    if (member == authority.members.end() || member->machineUUID != state.machineUUID ||
        member->shardGroup != plan.shardGroup) return false;
    const auto& position = plan.statefulTopology;
    if (position.hasConditionalSlotExtension() != positional) return false;
    if (positional)
    {
      if (!authority.allMasters || plan.shardGroup || plan.nShardGroups != 1 ||
          !position.conditionalSlotValid() || position.conditionalSlotRevision > authority.revision)
        return false;
      // Only genesis uses canonical UUID order. Later revisions can leave
      // vacancies, but an additional staging member cannot claim one.
      if (authority.initialCohortV1 &&
          (position.conditionalSlot != 1 + (member - authority.members.begin()) ||
           position.conditionalSlotRevision != payload.front().plan.statefulTopology.conditionalSlotRevision))
        return false;
      if (confirmed && plan.uuid == receipt.predecessorUUID &&
          (state.machineUUID != receipt.predecessorMachineUUID || plan.shardGroup != receipt.shardGroup ||
           prodigyConditionalPlanAddress(plan) != receipt.predecessorAddress ||
           position.conditionalSlot != receipt.slot || position.conditionalSlotRevision != receipt.oldRevision)) return false;
      if (confirmed && plan.uuid == receipt.successorUUID)
      {
        // The steady decision seals the assignment after retirement. The
        // application still needs its separately confirmed activation.
        if (!member->advertiseClient || state.machineUUID != receipt.successorMachineUUID ||
            prodigyConditionalPlanAddress(plan) != receipt.successorAddress ||
            plan.shardGroup != receipt.shardGroup || position.conditionalSlot != (relocating ? 0 : receipt.slot) ||
            position.conditionalSlotRevision != (relocating ? receipt.standbyRevision : receipt.newRevision)) return false;
      }
      if (position.conditionalSlot)
      {
        const auto bit = uint8_t(1u << (position.conditionalSlot - 1));
        if ((occupiedSlots & bit) || plan.uuid == authority.replacementContainerUUID) return false;
        occupiedSlots |= bit;
      }
    }
    String digest = {};
    if (!prodigyStatefulServingRuntimeDigest(state, digest) || digest.equals(member->planSHA256) == false) return false;
    const bool advertised = plan.statefulMeshRoles.client != 0 &&
                            plan.advertisements.find(plan.statefulMeshRoles.client) != plan.advertisements.end();
    // Both dormant and paired destinations must bind their real listener
    // and retain their scheduled seed donors until cutover.
    const bool staging = relocating && !retiring && plan.uuid == authority.replacementContainerUUID;
    if (staging && member->advertiseClient &&
        (predecessorPlan->state != ContainerState::healthy ||
         !prodigyConditionalRelocationStandby(authority, predecessorPlan->statefulTopology, position))) return false;
    const bool heldListener = staging && !member->advertiseClient;
    const bool green = authority.allMasters && !member->isSource &&
        authority.phase == StatefulWorkerTopologyUpgradePhase::greenBootstrap;
    if (green && (member->advertiseClient || !prodigyStatefulGreenClientReserved(plan))) return false;
    if (advertised != (member->advertiseClient || staging || green)) return false;
    if (authority.allMasters && !member->isSource && authority.phase == StatefulWorkerTopologyUpgradePhase::blueDraining &&
        (!advertised || plan.advertisements.at(plan.statefulMeshRoles.client).startAt != ContainerState::healthy ||
         plan.advertisements.at(plan.statefulMeshRoles.client).port < 1024)) return false;
    if (relocating && advertised &&
        (plan.advertisements.at(plan.statefulMeshRoles.client).startAt !=
             (heldListener ? ContainerState::none : ContainerState::healthy) ||
         plan.advertisements.at(plan.statefulMeshRoles.client).port < 1024)) return false;
    // A queued original still serves after the current cutover, even when
    // its serving projection has switched to the target side.
    const bool queued = reservations.contains(plan.uuid);
    if (queued)
    {
      if (!prodigyStatefulServingApplicationConfigEqual(plan.config, *original)) return false;
    }
    else if ((!member->isSource || (original && plan.uuid != authority.relocationSourceUUID)) &&
             !prodigyStatefulServingApplicationConfigEqual(plan.config, authority.targetConfig)) return false;
    const StatefulTopology& topology = plan.statefulTopology;
    if (topology.shardGroup != member->shardGroup) return false;
    if (relocating)
    {
      // Placement changes, but the application's serving epoch does not. The
      // distinct target epoch fences retirement. The worker count is the
      // database's own: each member takes it from its grant.
      if (topology.operationID || topology.topologyEpoch != authority.sourceEpoch ||
          topology.sourceEpoch != authority.sourceEpoch || topology.targetEpoch != authority.sourceEpoch ||
          topology.servingMode != StatefulTopologyServingMode::serve ||
          topology.bridgeMode != StatefulTopologyBridgeMode::none)
        return false;
      if (member->isSource)
      {
        ApplicationConfig permitted = plan.config;
        permitted.memoryMB = authority.targetConfig.memoryMB;
        permitted.storageMB = authority.targetConfig.storageMB;
        applicationApplyCPUCoreTarget(permitted, authority.targetConfig.nLogicalCores);
        if (!prodigyStatefulServingApplicationConfigEqual(permitted, authority.targetConfig)) return false;
      }
      if (staging)
      {
        const auto service = plan.statefulMeshRoles.seeding;
        auto subscription = plan.subscriptions.find(service);
        auto donors = plan.subscriptionPairings.map.find(service);
        if (!service || subscription == plan.subscriptions.end() ||
            subscription->second.nature != SubscriptionNature::all ||
            subscription->second.startAt != ContainerState::scheduled ||
            donors == plan.subscriptionPairings.map.end() || donors->second.empty()) return false;
        if (positional && !prodigyConditionalSeedMatches(*predecessorPlan, plan)) return false;
      }
      continue;
    }
    if (bootstrap) {
      const auto& binding = authority.allMastersSeedBootstrap;
      // Bootstrap listeners use their serialized client advertisement.
      if (member->isSource || member->shardGroup != binding.shardGroup ||
          !prodigyStatefulTopologyIsLocalMemberSeedBootstrap(topology) ||
          !(topology.allMastersSeedBootstrap == binding) ||
          !advertised || plan.advertisements.at(plan.statefulMeshRoles.client).port < 1024) return false;
      continue;
    }
    if (authority.phase == StatefulWorkerTopologyUpgradePhase::none)
    {
      if (member->isSource || topology.operationID != 0 || topology.topologyEpoch != authority.targetEpoch ||
          topology.sourceEpoch != authority.targetEpoch || topology.targetEpoch != authority.targetEpoch ||
          topology.servingMode != StatefulTopologyServingMode::serve ||
          topology.bridgeMode != StatefulTopologyBridgeMode::none) return false;
    }
    else if (topology.operationID != authority.operationID || topology.sourceEpoch != authority.sourceEpoch ||
             topology.targetEpoch != authority.targetEpoch ||
             topology.topologyEpoch != (member->isSource ? authority.sourceEpoch : authority.targetEpoch)) return false;
    if (authority.phase != StatefulWorkerTopologyUpgradePhase::none)
    {
      const bool blue = authority.phase == StatefulWorkerTopologyUpgradePhase::blueDraining;
      const auto mode = member->isSource
          ? (blue ? StatefulTopologyServingMode::drainOnly : StatefulTopologyServingMode::serve)
          : (blue ? StatefulTopologyServingMode::serve : StatefulTopologyServingMode::catchupOnly);
      const auto bridge = blue ? StatefulTopologyBridgeMode::targetToSource : StatefulTopologyBridgeMode::sourceToTarget;
      if (topology.servingMode != mode || topology.bridgeMode != bridge) return false;
    }
  }

  bytell_hash_set<uint32_t> groups;
  for (const auto& [shard, count] : sourceCounts) groups.insert(shard);
  for (const auto& [shard, count] : targetCounts) groups.insert(shard);
  for (uint32_t shard : groups)
  {
    const uint32_t sources = sourceCounts[shard], targets = targetCounts[shard];
    const uint32_t clients = authority.allMasters ? 3u : 1u;
    if (relocating)
    {
      if (retiring)
      {
        if (!memberUUIDs.contains(authority.replacementContainerUUID) ||
            sources != (shard == movingShard ? 1u : 0u) || targets != 3 || targetClients[shard] != 3) return false;
      }
      else if (sources != 3 || sourceClients[shard] != 3 || targets > (shard == movingShard ? 1u : 0u))
        return false;
    }
    else if (bootstrap) {
      if (sources != 0 || targets > 3) return false;
    }
    else if (authority.phase == StatefulWorkerTopologyUpgradePhase::none)
    {
      if (sources != 0 || targets != 3 || targetClients[shard] != clients) return false;
    }
    else if (authority.phase == StatefulWorkerTopologyUpgradePhase::greenBootstrap)
    {
      // Initial bootstrap commits the existing serving cohort before creating
      // any target. A rollback binds both complete cohorts.
      if (sources != 3 || targets > 3 || sourceClients[shard] != clients || targetClients[shard] != 0)
        return false;
    }
    else if (sources != 3 || targets != 3 || sourceClients[shard] != 0 || targetClients[shard] != clients) return false;
  }
  return !groups.empty() && payloadUUIDs.size() == memberUUIDs.size();
}

// A member-reseed authority is the durable fence for one stale incarnation.
// Keep this identity check shared by the receipt and kill-ACK owners: neither
// is allowed to retire a sibling or a replacement from another repair.
static inline bool prodigyStatefulServingMemberReseedRetirementMatches(
    const ProdigyStatefulServingAuthority& authority, uint64_t deploymentID,
    uint32_t shardGroup, uint128_t staleContainerUUID,
    uint128_t replacementContainerUUID)
{
  return authority.phase == StatefulWorkerTopologyUpgradePhase::memberSeedBootstrap &&
      authority.deploymentID == deploymentID &&
      authority.allMastersSeedBootstrap.shardGroup == shardGroup &&
      authority.allMastersSeedBootstrap.qualificationRunUUID == staleContainerUUID &&
      authority.replacementContainerUUID == replacementContainerUUID &&
      authority.members.size() == 1 && authority.members.front().containerUUID == replacementContainerUUID;
}

// Called for a new serving revision after validating the input package and its
// original member digests. The retained reader must validate historical bytes as
// they were sealed. A live bridge edge requires the ordinary pairing teardown.
// `allPeersCapabilityAcknowledged` is the authoritative Brain-peer proof: it
// must be computed from the current authenticated acknowledgement of every
// serving peer, rather than inferred from container membership or discovery.
static inline bool prodigyNormalizeSteadyStatefulBridgeSlots(
    ProdigyStatefulServingAuthority& authority,
    Vector<BrainReplicatedContainerRuntimeState>& payload,
    bool historicalAuthorityValidated,
    bool allPeersCapabilityAcknowledged,
    bool replacementMaterialized)
{
  if (authority.initialCohortV1 || authority.phase != StatefulWorkerTopologyUpgradePhase::none) return true;
  if (!historicalAuthorityValidated || !allPeersCapabilityAcknowledged || !replacementMaterialized ||
      payload.size() != authority.members.size()) return false;
  bytell_hash_set<uint128_t> materializedMembers;
  for (const auto& state : payload)
  {
    const ContainerPlan& plan = state.plan;
    if (!materializedMembers.insert(plan.uuid).second ||
        std::find_if(authority.members.begin(), authority.members.end(), [&](const auto& value) {
          return value.containerUUID == plan.uuid;
        }) == authority.members.end()) return false;
    const uint64_t reserved = MeshServices::constrainPrefixToGroup(
        prodigyDefaultStatefulTopologyBridgePrefix(authority.applicationID), plan.shardGroup);
    const uint64_t legacy = plan.statefulMeshRoles.topologyBridge;
    if ((legacy != 0 && legacy != reserved) ||
        !prodigyStatefulBridgeServicesAbsent(reserved, plan.advertisements, plan.subscriptions,
            plan.advertisementPairings.map, plan.subscriptionPairings.map))
      return false;
  }

  for (auto& state : payload)
  {
    if (state.plan.statefulMeshRoles.topologyBridge == 0) continue;
    auto member = std::find_if(authority.members.begin(), authority.members.end(), [&](const auto& value) {
      return value.containerUUID == state.plan.uuid;
    });
    if (member == authority.members.end()) return false;
    state.plan.statefulMeshRoles.topologyBridge = 0;
    if (!prodigyStatefulServingRuntimeDigest(state, member->planSHA256)) return false;
  }
  return true;
}

// The caller has selected a healthy member in this exact authority scope.
// Change only its serving projection; data authority and sibling scopes stay
// immutable.
static inline bool prodigyStatefulServingSelectClient(ProdigyStatefulServingAuthority& authority,
    Vector<BrainReplicatedContainerRuntimeState>& states, uint32_t shardGroup, uint128_t selectedUUID,
    uint64_t legacyClientService = 0, uint16_t legacyClientPort = 0)
{
  auto selected = std::find_if(authority.members.begin(), authority.members.end(), [&](const auto& member) {
    return member.shardGroup == shardGroup && member.containerUUID == selectedUUID;
  });
  if (selected == authority.members.end()) return false;
  for (auto& state : states) {
    if (!prodigyStatefulServingAuthorityMatchesShard(authority, state.plan.config.deploymentID(), state.plan.shardGroup)) return false;
    if (state.plan.shardGroup != shardGroup) continue;
    const uint64_t client = legacyClientService;
    const uint16_t port = legacyClientPort;
    if (!client || port < 1024) return false;
    if (state.plan.uuid == selectedUUID) {
      state.plan.statefulMeshRoles.client = client;
      state.plan.advertisements.insert_or_assign(client, Advertisement(client, ContainerState::healthy, ContainerState::destroying, port));
    } else {
      state.plan.advertisements.erase(client); state.plan.advertisementPairings.map.erase(client);
    }
    for (auto& member : authority.members)
      if (member.containerUUID == state.plan.uuid) {
        member.advertiseClient = state.plan.uuid == selectedUUID;
        if (!prodigyStatefulServingRuntimeDigest(state, member.planSHA256)) return false;
      }
  }
  return prodigyValidateStatefulServingAuthority(authority, states, authority.revision);
}

// The sealed runtime row carries mutable observations. Hold those fixed
// when checking the immutable plan retained by the launch callback.
static inline bool prodigyInitialServingLaunchMatches(
    const ProdigyStatefulServingAuthority& cohort,
    const Vector<BrainReplicatedContainerRuntimeState>& states,
    const ContainerPlan& plan, uint128_t machineUUID)
{
  if (!cohort.initialCohortV1 || cohort.members.size() != 3 ||
      cohort.deploymentID != plan.config.deploymentID()) return false;
  for (unsigned index = 0; index < 3; ++index)
  {
    const auto& member = cohort.members[index];
    if (member.containerUUID != plan.uuid) continue;
    if (member.machineUUID != machineUUID || member.shardGroup != plan.shardGroup ||
        (cohort.initialLaunchAcks & (1u << index))) return false;
    for (const auto& state : states)
    {
      if (state.plan.uuid != plan.uuid || state.machineUUID != machineUUID) continue;
      auto observed = state;
      observed.plan = plan;
      String digest = {};
      return prodigyStatefulServingRuntimeDigest(observed, digest) && member.planSHA256.equals(digest);
    }
    return false;
  }
  return false;
}

static inline bool prodigyRecordInitialLaunchAck(
    ProdigyStatefulServingAuthority& cohort, uint128_t uuid, uint128_t machineUUID,
    uint64_t operationID, uint64_t revision)
{
  if (!cohort.initialCohortV1 || cohort.members.size() != 3 || !operationID ||
      operationID != cohort.operationID || revision <= cohort.revision) return false;
  for (unsigned index = 0; index < 3; ++index)
  {
    const auto& member = cohort.members[index];
    if (member.containerUUID != uuid || member.machineUUID != machineUUID) continue;
    const uint8_t bit = uint8_t(1u << index);
    if (cohort.initialLaunchAcks & bit) return false;
    cohort.initialLaunchAcks |= bit;
    cohort.revision = revision;
    return true;
  }
  return false;
}

// An initial launch is an immutable triple. Only positive start receipts
// advance its mask. A follower must see the complete receipt before removal.
static inline bool prodigyInitialCohortSuccessor(
    const ProdigyStatefulServingAuthority& previous, const ProdigyStatefulServingAuthority *next)
{
  if (!previous.initialCohortV1) return false;
  if (!next) return previous.initialLaunchAcks == 7;
  if (next->revision < previous.revision ||
      (next->initialLaunchAcks & previous.initialLaunchAcks) != previous.initialLaunchAcks ||
      next->initialLaunchAcks > 7 ||
      (next->revision == previous.revision && next->initialLaunchAcks != previous.initialLaunchAcks)) return false;
  auto expected = previous;
  expected.revision = next->revision;
  expected.initialLaunchAcks = next->initialLaunchAcks;
  return expected == *next;
}

static inline bool prodigyValidateStatefulServingAuthorities(
    const Vector<ProdigyStatefulServingAuthority>& authorities,
    const Vector<BrainReplicatedContainerRuntimeState>& payload,
    uint64_t generation)
{
  bytell_hash_set<uint128_t> payloadUUIDs = {};
  for (const BrainReplicatedContainerRuntimeState& state : payload)
  {
    if (state.plan.uuid == 0 || payloadUUIDs.insert(state.plan.uuid).second == false) return false;
  }
  bytell_hash_set<uint128_t> covered;
  for (uint32_t index = 0; index < authorities.size(); ++index)
  {
    const auto& authority = authorities[index];
    for (uint32_t prior = 0; prior < index; ++prior) {
      const auto& other = authorities[prior];
      if (other.deploymentID == authority.deploymentID && (other.initialCohortV1 || authority.initialCohortV1)) return false;
      if (prodigyStatefulServingAuthoritySameScope(other, authority)) return false;
      const auto repairConflicts = [](const auto& repair, const auto& candidate) {
        return repair.phase == StatefulWorkerTopologyUpgradePhase::memberSeedBootstrap &&
            ((candidate.phase == repair.phase && repair.replacementContainerUUID == candidate.replacementContainerUUID) ||
             prodigyStatefulServingAuthorityMatchesShard(candidate, repair.deploymentID, repair.allMastersSeedBootstrap.shardGroup));
      };
      if (repairConflicts(authority, other) || repairConflicts(other, authority)) return false;
    }
    Vector<BrainReplicatedContainerRuntimeState> states;
    for (const auto& state : payload) {
      if (!prodigyStatefulServingAuthorityCoversLaunch(authority, state.plan.config.deploymentID(), state.plan.shardGroup, state.plan.uuid)) continue;
      if (!covered.insert(state.plan.uuid).second) return false;
      states.push_back(state);
    }
    if (!prodigyValidateStatefulServingAuthority(authority, states, generation)) return false;
  }
  return covered.size() == payloadUUIDs.size();
}
