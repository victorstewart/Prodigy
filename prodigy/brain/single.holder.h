#pragma once

// Single holder per shard group, derived from stateful.writerMode.
//
// Under allMasters every member is paired with every subscriber.  Under any
// other writerMode (localSingleWriter) every member still declares its shard
// group's `clients` role with its own port, but the active Brain chooses one
// holder per shard group at random among the healthy members, keyed by that
// group's `clients` service number.  Only the durable holder is paired with
// subscribers of other applications (MeshNode::advertisementGatedTo); every
// pairing with a subscriber of the same application (siblings, cousins,
// seeding) reaches every member.  Other applications are therefore paired
// with at most one member of each shard group.
//
// A move is break-before-make:
//   1. revoke every other-application pairing of the previous holder, and of
//      any other member that still has one, so the gate is closed for every
//      member;
//   2. record {generation + 1, new holder or none} and commit it durably;
//   3. on the durable receipt tell every member its status at the new
//      generation (the ex-holder learns it lost the role), then advertise
//      the new holder, whose pairings follow the ordinary forwarding-before-
//      pairing order.
// A record that is not yet durable keeps the gate closed for every member,
// so a failover can only ever find the durable holder or none.
//
// Every generation, including one with no holder, is announced to every
// member that declares the group's `clients` role, not only the old and new
// holders.
//
// Revocation before promotion.  A member that leaves the group (exit,
// retirement, scale-down, rollout replacement, machine loss) has every
// pairing withdrawn in the same turn that makes it ineligible:
// destructContainer reaches `destroying`, where every stateful role
// (siblings included) stops, before it notes the member here; a failed
// machine's members are withdrawn by drainMachine before they are noted.
// The is_holder=1 notice is only ever queued from the durable receipt of the
// move, a later turn.  Brain queues pairing frames and notices for a machine
// on that machine's one ordered Neuron stream, and the Neuron applies a
// revocation (policy and container frame) before it reads the next frame, so
// on the new holder's machine both halves of its pairings with the departed
// member reach the Neuron before is_holder=1 does.  Revocations to other
// machines are queued first but are not acknowledged; nothing orders their
// arrival against a notice on a different machine.  The departed member's
// own Neuron gets no revocation: it is destroying that container (or is
// unreachable with its machine).
//
// Stream-loss demotion.  A holder whose machine's control stream stays lost
// past the grace is demoted, and in the same step (before the move is
// recorded) every pairing it has is withdrawn exactly as for a departed
// member, so the new holder never waits on an unreachable sibling.  Its view
// is marked `singleHolderStreamDemoted`, which keeps it out of every pairing
// (MeshNode::excludesPairingWith, advertisementGated) while it is away.  Its
// own Neuron cannot get that revocation now.  When the machine's next state
// upload is accepted, Brain queues the revocation of every pairing the
// upload still reports for it, then the machine's notices (the member learns
// is_holder=0 at the generation that demoted it), and only then re-pairs it
// as an ordinary member, provided every single-holder record it declares is
// durable (it has then been told each one); otherwise the re-pairing waits
// for the durable receipt.  A brief blip inside the grace keeps the holder
// and its pairings, and a crash-restart is an ordinary demotion that keeps
// the member's own subscriptions.

#include <random>

inline uint64_t BrainBase::singleHolderRandom(void)
{
  if (singleHolderRandomState == 0)
  {
    std::random_device device;
    singleHolderRandomState = (uint64_t(device()) << 32) ^ uint64_t(device()) ^ 0x9e3779b97f4a7c15ULL;
    if (singleHolderRandomState == 0) singleHolderRandomState = 1;
  }
  // xorshift64*
  uint64_t x = singleHolderRandomState;
  x ^= x >> 12;
  x ^= x << 25;
  x ^= x >> 27;
  singleHolderRandomState = x;
  return x * 0x2545f4914f6cdd1dULL;
}

static inline const DeploymentPlan *prodigySingleHolderPlanFor(const BrainBase *brain, uint64_t deploymentID)
{
  if (auto it = brain->deployments.find(deploymentID); it != brain->deployments.end() && it->second != nullptr)
  {
    return &it->second->plan;
  }
  if (auto it = brain->deploymentPlans.find(deploymentID); it != brain->deploymentPlans.end())
  {
    return &it->second;
  }
  return nullptr;
}

inline bool BrainBase::singleHolderDeclared(const ContainerView *container, uint64_t service) const
{
  if (container == nullptr || container->advertisements.contains(service) == false)
  {
    return false;
  }
  const DeploymentPlan *plan = prodigySingleHolderPlanFor(this, container->deploymentID);
  return plan != nullptr && prodigyPlanAdvertisementIsSingleHolder(*plan, service);
}

// The pairing gate.  A member of a single-holder deployment (writerMode not
// allMasters) is paired with a subscriber of another application only while
// it is the durable holder of its shard group's `clients` number.  Subscribers
// of its own application (siblings, cousins, seeding, any same-application
// consumer) are never gated.
inline bool BrainBase::singleHolderPairingGated(const ContainerView *advertiser, const MeshNode *subscriber) const
{
  if (advertiser == nullptr || subscriber == nullptr || subscriber->applicationID == advertiser->applicationID ||
      advertiser->isStateful == false)
  {
    return false;
  }
  const DeploymentPlan *plan = prodigySingleHolderPlanFor(this, advertiser->deploymentID);
  if (plan == nullptr || prodigyPlanHasSingleHolder(*plan) == false)
  {
    return false;
  }
  const uint64_t service = StatefulMeshRoles::forShardGroup(plan->stateful, plan->config.applicationID, advertiser->shardGroup).client;
  if (service == 0 || singleHolderUndurable.contains(service) || singleHolderReseedFenced(advertiser))
  {
    return true;
  }
  const ProdigySingleHolderRecord *record = prodigyFindSingleHolderRecord(singleHolderRuntimeState, service);
  return record == nullptr || record->holderUUID != advertiser->uuid;
}

// Re-offers every active advertisement of a member that has just become (or
// was confirmed as) the durable holder, so subscribers of other applications
// that were gated until now are paired with it.
static inline void prodigyOfferSingleHolderAdvertisements(Mesh *mesh, ContainerView *holder)
{
  for (const auto& [advertised, advertisement] : holder->advertisements)
  {
    if (serviceBlueprintActiveAtContainerState(advertisement, holder->state) == false)
    {
      continue;
    }
    if (mesh->isAdvertising(advertised, holder))
    {
      mesh->offerAdvertisement(advertised, holder, true);
    }
    else
    {
      mesh->advertise(advertised, holder, advertisement.port, true);
    }
  }
}

// A holder keeps the role through a control-stream loss shorter than the
// grace; a new holder needs a live stream.
inline bool BrainBase::singleHolderEligible(ContainerView *container, uint64_t service, bool asCurrentHolder, bool *streamLossDemotes)
{
  if (streamLossDemotes != nullptr) *streamLossDemotes = false;
  if (container == nullptr || container->machine == nullptr ||
      container->state != ContainerState::healthy ||
      container->inPlaceUpdateReceiptPending ||
      container->statefulInPlaceUpdateOpen ||
      container->processLost ||
      container->singleHolderStreamDemoted ||
      statefulReseedPredecessorExcluded(container) ||
      singleHolderReseedFenced(container) ||
      singleHolderDeclared(container, service) == false)
  {
    return false;
  }
  auto live = containers.find(container->uuid);
  if (live == containers.end() || live->second != container)
  {
    return false;
  }
  if (neuronControlStreamActive(container->machine))
  {
    singleHolderStreamLostAtMs.erase(container->machine->uuid);
    return true;
  }
  if (asCurrentHolder == false)
  {
    return false;
  }
  const int64_t now = singleHolderNowMs();
  auto lost = singleHolderStreamLostAtMs.find(container->machine->uuid);
  if (lost == singleHolderStreamLostAtMs.end())
  {
    singleHolderStreamLostAtMs.insert_or_assign(container->machine->uuid, now);
    lost = singleHolderStreamLostAtMs.find(container->machine->uuid);
  }
  const int64_t elapsed = now - lost->second;
  if (elapsed < int64_t(prodigyBrainSingleHolderStreamLossGraceMs))
  {
    armSingleHolderRecheck(uint32_t(int64_t(prodigyBrainSingleHolderStreamLossGraceMs) - elapsed));
    return true;
  }
  // The only reason this otherwise eligible holder loses the role.
  if (streamLossDemotes != nullptr) *streamLossDemotes = true;
  return false;
}

inline void BrainBase::sendSingleHolderNotice(ContainerView *member, const ProdigySingleHolderRecord& record)
{
  if (member == nullptr || member->machine == nullptr || neuronControlStreamActive(member->machine) == false)
  {
    // The machine's next state upload replays it.
    return;
  }
  // The member learns the role and group of its own service, never its number.
  ProdigySingleHolderNotice notice = {};
  notice.role = prodigyPairingServiceRole(record.service);
  notice.shardGroup = prodigyPairingServiceShardGroup(record.service);
  notice.generation = record.generation;
  if (notice.role == 0)
  {
    basics_log("single-holder notice skipped: service slot is not a deliverable role\n");
    return;
  }
  notice.isHolder = record.holderUUID != 0 && record.holderUUID == member->uuid;
  String body = {};
  prodigyEncodeSingleHolderNotice(notice, body);
  member->machine->queueSend(NeuronTopic::singleHolder, member->uuid, body);
}

inline void BrainBase::noteSingleHolderMemberChanged(ContainerView *container)
{
  if (container == nullptr)
  {
    return;
  }
  Vector<uint64_t> services = {};
  for (const auto& [service, advertisement] : container->advertisements)
  {
    (void)advertisement;
    if (singleHolderDeclared(container, service)) services.push_back(service);
  }
  // A record may name this member for a role it no longer declares.
  for (const ProdigySingleHolderRecord& record : singleHolderRuntimeState)
  {
    if (record.holderUUID == container->uuid &&
        std::find(services.begin(), services.end(), record.service) == services.end())
    {
      services.push_back(record.service);
    }
  }
  for (uint64_t service : services)
  {
    reconcileSingleHolderService(service, container);
  }
}

inline void BrainBase::reconcileSingleHolderService(uint64_t service, ContainerView *changedMember)
{
  if (mesh == nullptr || singleHolderAuthorityActive() == false)
  {
    return;
  }
  if (singleHolderCommitting.contains(service))
  {
    // Decide again on the durable receipt of the outstanding assignment.
    singleHolderReconcileAgain.insert(service);
    return;
  }

  Vector<ContainerView *> members = {};
  for (const auto& [uuid, container] : containers)
  {
    (void)uuid;
    if (container != nullptr && singleHolderDeclared(container, service)) members.push_back(container);
  }

  const ProdigySingleHolderRecord *existing = prodigyFindSingleHolderRecord(singleHolderRuntimeState, service);
  const uint64_t generation = existing ? existing->generation : 0;
  const uint128_t holderUUID = existing ? existing->holderUUID : 0;
  ContainerView *holder = nullptr;
  if (holderUUID != 0)
  {
    if (auto it = containers.find(holderUUID); it != containers.end()) holder = it->second;
  }

  // Keep a durable, eligible holder.
  bool holderStreamLost = false;
  if (holder != nullptr && singleHolderUndurable.contains(service) == false &&
      singleHolderEligible(holder, service, true, &holderStreamLost))
  {
    // Any other member paired with another application (replayed inventory
    // after a failover) loses those pairings before the holder is offered.
    for (ContainerView *member : members)
    {
      if (member != holder) mesh->revokeGatedPairings(member);
    }
    auto announced = singleHolderAnnouncedGeneration.find(service);
    const bool announce = announced == singleHolderAnnouncedGeneration.end() || announced->second != generation;
    if (announce)
    {
      for (ContainerView *member : members) sendSingleHolderNotice(member, *existing);
      singleHolderAnnouncedGeneration.insert_or_assign(service, generation);
    }
    else if (changedMember != nullptr && singleHolderDeclared(changedMember, service))
    {
      sendSingleHolderNotice(changedMember, *existing);
    }
    if (announce || changedMember == holder)
    {
      prodigyOfferSingleHolderAdvertisements(mesh, holder);
    }
    else if (auto port = holder->advertisements.find(service); port != holder->advertisements.end() &&
             serviceBlueprintActiveAtContainerState(port->second, holder->state))
    {
      mesh->advertise(service, holder, port->second.port, true);
    }
    return;
  }

  // Choose among members with a live control stream, preferring the newest
  // deployment so a rolling update moves the role at most once per holder.
  Vector<ContainerView *> candidates = {};
  uint64_t newestDeploymentID = 0;
  for (ContainerView *member : members)
  {
    if (singleHolderEligible(member, service, false) == false) continue;
    if (member->deploymentID > newestDeploymentID)
    {
      newestDeploymentID = member->deploymentID;
      candidates.clear();
    }
    if (member->deploymentID == newestDeploymentID) candidates.push_back(member);
  }
  ContainerView *chosen = candidates.empty() ? nullptr : candidates[singleHolderRandom() % candidates.size()];

  if (existing == nullptr && chosen == nullptr)
  {
    return; // no holder yet and none possible
  }
  if (existing != nullptr && holderUUID == 0 && chosen == nullptr && singleHolderUndurable.contains(service) == false)
  {
    // No eligible member.  A durable generation with no holder is still a
    // change every member fences on, so it is announced to all of them once,
    // exactly like a generation that names a holder.
    auto announced = singleHolderAnnouncedGeneration.find(service);
    if (announced == singleHolderAnnouncedGeneration.end() || announced->second != generation)
    {
      for (ContainerView *member : members) sendSingleHolderNotice(member, *existing);
      singleHolderAnnouncedGeneration.insert_or_assign(service, generation);
    }
    else if (changedMember != nullptr && singleHolderDeclared(changedMember, service))
    {
      sendSingleHolderNotice(changedMember, *existing);
    }
    return;
  }

  // Break: revoke every pairing for this number before the new record.  A
  // holder demoted for stream loss loses every pairing it has first, as a
  // departed member does.
  const bool demoteForStreamLoss = holderStreamLost && holder->singleHolderStreamDemoted == false;
  if (demoteForStreamLoss)
  {
    demoteSingleHolderForStreamLoss(holder);
  }
  ProdigySingleHolderRecord record = {};
  record.service = service;
  record.generation = generation + 1;
  record.holderUUID = chosen ? chosen->uuid : 0;
  prodigyUpsertSingleHolderRecord(singleHolderRuntimeState, record);
  singleHolderUndurable.insert(service);
  singleHolderCommitting.insert(service);
  singleHolderAnnouncedGeneration.erase(service);
  // The record is now undurable, so every member is gated from every other
  // application: withdraw those pairings on every service.  Sibling pairings
  // stay.
  for (ContainerView *member : members)
  {
    mesh->revokeGatedPairings(member);
  }
  if (holder != nullptr && std::find(members.begin(), members.end(), holder) == members.end())
  {
    mesh->revokeGatedPairings(holder);
  }

  // Make: only after the durable receipt.
  const std::weak_ptr<uint8_t> lifetime = persistenceLifetime;
  const uint64_t committedGeneration = record.generation;
  commitSingleHolderRuntimeStateAsync([this, lifetime, service, committedGeneration](bool durable) {
    if (lifetime.expired())
    {
      return;
    }
    singleHolderCommitting.erase(service);
    const ProdigySingleHolderRecord *current = prodigyFindSingleHolderRecord(singleHolderRuntimeState, service);
    singleHolderReconcileAgain.erase(service);
    if (durable == false || current == nullptr || current->generation != committedGeneration)
    {
      // The record stays gated for every member; the next member change or
      // recheck decides again with a higher generation.
      basics_log("single-holder service=%llu generation=%llu commit was not durable\n",
                 (unsigned long long)service, (unsigned long long)committedGeneration);
      armSingleHolderRecheck(1000);
      return;
    }
    singleHolderUndurable.erase(service);
    reconcileSingleHolderService(service);
    // A reconnected member demoted earlier may have waited for this record.
    restoreSingleHolderStreamDemotedMembers(nullptr);
  });
  if (demoteForStreamLoss)
  {
    // Any other role it holds moves too (this one is committing).
    noteSingleHolderMemberChanged(holder);
  }
}

inline void BrainBase::demoteSingleHolderForStreamLoss(ContainerView *holder)
{
  if (holder == nullptr || mesh == nullptr)
  {
    return;
  }
  holder->singleHolderStreamDemoted = true;
  holder->singleHolderStreamDemotedUploaded = false;
  mesh->stopAllSubscriptions(holder);
  mesh->stopAllAdvertisments(holder);
}

// Called for a stream-demoted member while its machine's state upload is
// applied, after the upload's pairings became what its process holds
// (ContainerView::holdPlanPairings): every one of them was withdrawn at
// demotion (it has paired with nothing since), so its Neuron is told to drop
// each held tuple exactly as the process holds it.
inline void BrainBase::revokeSingleHolderStreamDemotedUpload(ContainerView *container)
{
  if (container == nullptr || container->singleHolderStreamDemoted == false)
  {
    return;
  }
  Vector<AdvertisementPairing> advertisements = {};
  for (const auto& [address, pairings] : container->heldAdvertisementPairings)
  {
    (void)address;
    for (const AdvertisementPairing& pairing : pairings) advertisements.push_back(pairing);
  }
  Vector<SubscriptionPairing> subscriptions = {};
  for (const auto& [address, pairings] : container->heldSubscriptionPairings)
  {
    (void)address;
    for (const SubscriptionPairing& pairing : pairings) subscriptions.push_back(pairing);
  }
  for (const AdvertisementPairing& pairing : advertisements)
  {
    container->advertisementPairing(pairing.secret, pairing.address, pairing.service, 0, false);
  }
  for (const SubscriptionPairing& pairing : subscriptions)
  {
    container->subscriptionPairing(pairing.secret, pairing.address, pairing.service, pairing.port, 0, false);
  }
  container->singleHolderStreamDemotedUploaded = true;
}

// Re-pairs, as an ordinary member, each stream-demoted member (on `machine`,
// or anywhere when null) whose machine is back with an accepted upload and
// whose single-holder records are all durable, so it has been told each
// generation before any pairing reaches it.
inline void BrainBase::restoreSingleHolderStreamDemotedMembers(const Machine *machine)
{
  if (mesh == nullptr || singleHolderAuthorityActive() == false)
  {
    return;
  }
  Vector<ContainerView *> ready = {};
  for (const auto& [uuid, container] : containers)
  {
    (void)uuid;
    if (container == nullptr || container->singleHolderStreamDemoted == false ||
        container->singleHolderStreamDemotedUploaded == false || container->processLost ||
        statefulReseedPredecessorExcluded(container) || singleHolderReseedFenced(container) ||
        container->machine == nullptr || (machine != nullptr && container->machine != machine) ||
        neuronControlStreamActive(container->machine) == false)
    {
      continue;
    }
    bool told = true;
    for (const auto& [service, advertisement] : container->advertisements)
    {
      (void)advertisement;
      if (singleHolderDeclared(container, service) && singleHolderUndurable.contains(service))
      {
        told = false;
        break;
      }
    }
    if (told) ready.push_back(container);
  }
  for (ContainerView *container : ready)
  {
    container->singleHolderStreamDemoted = false;
    container->singleHolderStreamDemotedUploaded = false;
    for (const auto& [service, subscription] : container->subscriptions)
    {
      if (serviceBlueprintActiveAtContainerState(subscription, container->state))
      {
        mesh->subscribe(service, container, subscription.nature, true);
      }
    }
    for (const auto& [service, advertisement] : container->advertisements)
    {
      if (serviceBlueprintActiveAtContainerState(advertisement, container->state))
      {
        mesh->advertise(service, container, advertisement.port, true);
      }
    }
  }
}

inline void BrainBase::reconcileAllSingleHolderServices(void)
{
  Vector<uint64_t> services = {};
  for (const ProdigySingleHolderRecord& record : singleHolderRuntimeState) services.push_back(record.service);
  for (const auto& [uuid, container] : containers)
  {
    (void)uuid;
    if (container == nullptr) continue;
    for (const auto& [service, advertisement] : container->advertisements)
    {
      (void)advertisement;
      if (singleHolderDeclared(container, service) &&
          std::find(services.begin(), services.end(), service) == services.end())
      {
        services.push_back(service);
      }
    }
  }
  for (uint64_t service : services) reconcileSingleHolderService(service);
}

inline void BrainBase::noteSingleHolderMachineStreamLost(const Machine *machine)
{
  if (machine == nullptr)
  {
    return;
  }
  // A demoted member's upload must be seen again on the next stream.
  for (const auto& [uuid, container] : containers)
  {
    (void)uuid;
    if (container != nullptr && container->machine == machine) container->singleHolderStreamDemotedUploaded = false;
  }
  for (const ProdigySingleHolderRecord& record : singleHolderRuntimeState)
  {
    auto it = containers.find(record.holderUUID);
    if (record.holderUUID != 0 && it != containers.end() && it->second != nullptr && it->second->machine == machine)
    {
      if (!singleHolderStreamLostAtMs.contains(machine->uuid))
        singleHolderStreamLostAtMs.insert_or_assign(machine->uuid, singleHolderNowMs());
      armSingleHolderRecheck(prodigyBrainSingleHolderStreamLossGraceMs);
      return;
    }
  }
}

inline void BrainBase::resendSingleHolderNoticesToMachine(const Machine *machine)
{
  if (machine == nullptr || singleHolderAuthorityActive() == false)
  {
    return;
  }
  for (const ProdigySingleHolderRecord& record : singleHolderRuntimeState)
  {
    if (singleHolderUndurable.contains(record.service)) continue;
    for (const auto& [uuid, container] : containers)
    {
      (void)uuid;
      if (container != nullptr && container->machine == machine && singleHolderDeclared(container, record.service))
      {
        sendSingleHolderNotice(container, record);
      }
    }
  }
}

// An accepted state upload from `machine` (after any stream-demoted member's
// reported pairings were revoked): its members' notices first, then the
// re-pairing of members demoted while it was away, then a fresh decision.
inline void BrainBase::noteSingleHolderMachineStateUploaded(const Machine *machine)
{
  resendSingleHolderNoticesToMachine(machine);
  restoreSingleHolderStreamDemotedMembers(machine);
  reconcileAllSingleHolderServices();
}

inline void BrainBase::loadSingleHolderRuntimeState(const Vector<ProdigySingleHolderRecord>& records)
{
  singleHolderRuntimeState = records;
  singleHolderUndurable.clear();
  singleHolderCommitting.clear();
  singleHolderReconcileAgain.clear();
  singleHolderAnnouncedGeneration.clear();
}
