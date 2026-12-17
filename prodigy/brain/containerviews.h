#pragma once

#include <prodigy/debug.h>

class DeploymentWork;

class ContainerView : public MeshNode, public Stream, public CoroutineStack, public SocketBase {
public:

  ApplicationLifetime lifetime;
  ContainerState state = ContainerState::none;

  uint128_t uuid = 0;
  // Unplaced until scheduling binds a machine; code that walks a deployment's
  // containers tests it, so it must never hold stack garbage.
  Machine *machine = nullptr;
  uint64_t deploymentID = 0;
  int64_t createdAtMs = 0;
  // Pairing activations this container's Neuron refused, as (service,
  // advertisement), most recent last and bounded.
  Vector<std::pair<uint64_t, bool>> refusedPairingActivations;
  uint32_t taskAttemptNumber = 0;
  Vector<IPPrefix> addresses;
  Vector<Wormhole> wormholes;
  Vector<Whitehole> whiteholes;
  ContainerNetworkAccess networkAccess = ContainerNetworkAccess::unrestricted;
  Vector<uint32_t> assignedGPUMemoryMBs;
  Vector<AssignedGPUDevice> assignedGPUDevices;
  uint8_t fragment;

  uint32_t nCrashes;
  uint64_t statefulReseedControlGeneration = 0;
  uint64_t statefulReseedAuthorityEpoch = 0;
  uint32_t statefulReseedCrashCount = 0;

  // Stateful member retirement. A member destroyed before it ever launched
  // retires nothing; a known successor orders the notice after its pairings.
  bool statefulRetirementNeverLaunched = false;
  uint128_t statefulRetirementReplacementUUID = 0;
  // From adoption for a same-container update until the member is healthy
  // and runtime ready again (or the update is refused): the update owns the
  // member's identity, so no destruction in that window is a retirement.
  bool statefulInPlaceUpdateOpen = false;
  // Brain-local delivery bookkeeping for notices this member has not yet
  // acknowledged: sequence -> {Neuron stream incarnation, last send}.
  struct StatefulRetirementSend {
    uint64_t ioGeneration = 0;
    int64_t sentAtMs = 0;
  };
  bytell_hash_map<uint64_t, StatefulRetirementSend> statefulRetirementSends;

  // A destroyed stateful member's UUID never returns, so its identity is
  // permanently retired unless it never launched or was inside an in-place
  // update.
  bool statefulRetirementApplies(void) const
  {
    return isStateful && applicationID != 0 && !statefulRetirementNeverLaunched && !statefulInPlaceUpdateOpen;
  }

  void noteStatefulInPlaceUpdateSettled(void)
  {
    if (statefulInPlaceUpdateOpen && !inPlaceUpdateReceiptPending && state == ContainerState::healthy && runtimeReady)
    {
      statefulInPlaceUpdateOpen = false;
      // It serves again and may hold its group's single-holder role.
      if (thisBrain != nullptr) thisBrain->noteSingleHolderMemberChanged(this);
    }
  }

  DeploymentWork *plannedWork = nullptr;
  uint64_t destructionWaiterDeploymentID = 0;
  // Brain asked this container's Neuron (registered at Brain's binary
  // version) to confirm the launch on stream incarnation
  // launchConfirmationIOGeneration. Zero once the Neuron confirmed or
  // reported the launch, or when it was never asked. Brain-local only.
  int64_t launchConfirmationDeadlineMs = 0;
  uint64_t launchConfirmationIOGeneration = 0;
  // Per dispatched member. A sibling's send cannot authorize this reply.
  uint64_t initialDispatchEpoch = 0;
  uint64_t initialDispatchOperation = 0;
  // The start deadline expired and Brain killed the UUID on its Neuron. The
  // kill echo must not tear down a task view whose terminal commit is still
  // in flight.
  bool launchConfirmationExpired = false;
  bool suppressStartupPairingNotifications = false;
  bool runtimeReady = false;
  // The latest recovery progress its Neuron relayed (not durable; the Neuron
  // replays it to a new master), and the Neuron-observed time of its last
  // advance. recoveryProgressReported is false until a frame arrives.
  ProdigyRecoveryProgress recoveryProgress;
  bool recoveryProgressReported = false;
  int64_t recoveryLastAdvanceMs = 0;
  // Held, needs an operator (RecoveryPhase::held). Replicated through the
  // container runtime plan. A held member counts as healthy for pairings and
  // as not healthy for updates, retirement, topology arming, shard growth and
  // vertical steps; no deadline or stall kills, relaunches or replaces it.
  bool recoveryHeld = false;
  String recoveryHeldReason;
  int64_t recoveryHeldSinceMs = 0;
  // A same-container binary update was sent and its Neuron receipt has not
  // arrived.  Health from the old process must not count for the new plan.
  bool inPlaceUpdateReceiptPending = false;
  // Its machine failed and its view only awaits a replacement: its pairings
  // are withdrawn and it can never hold a single-holder advertisement.
  // Brain-local only.
  bool processLost = false;
  // It held a single-holder advertisement and was demoted because its
  // machine's control stream stayed lost past the grace: every pairing was
  // withdrawn and it pairs with nothing until its machine's next accepted
  // state upload (`singleHolderStreamDemotedUploaded`) and the durable
  // generation it was told, when it is re-paired as an ordinary member.
  // Brain-local only.
  bool singleHolderStreamDemoted = false;
  bool singleHolderStreamDemotedUploaded = false;
  // An authenticated current-stream readiness event can identify a process
  // started after the worker's last full inventory. Never use it for absence.
  uint64_t workerReadinessIOGeneration = 0;
  uint64_t workerReadinessAuthorityEpoch = 0;
  uint32_t workerReadinessCrashCount = 0;
  bool hasCredentialBundle = false;
  bool hasPendingCredentialBundle = false;
  int64_t pendingCredentialBundleSinceMs = 0;
  CredentialBundle credentialBundle;
  CredentialBundle pendingCredentialBundle;
  String credentialRefreshFailure;
  // Restored from the revision-bound desired bytes, never from a terminal ACK.
  uint64_t replacementTCPDrain = 0;
  bytell_hash_map<uint32_t, uint64_t> replacementTCPRouterAcks;
  // Brain-local: when this Brain first drove the drain, and which router
  // control streams it renewed after the withdrawal bound, and when.
  struct ReplacementTCPRouterRenewal
  {
    uint64_t generation = 0;
    int64_t atMs = 0;
  };
  int64_t replacementTCPDrainStartedAtMs = 0;
  bytell_hash_map<uint32_t, ReplacementTCPRouterRenewal> replacementTCPRouterRenewals;
  uint64_t replacementTCPStopGeneration = 0;
  int64_t replacementTCPStopSentAtMs = 0;
  bool replacementTCPStopSent = false;
  // The successor was lost before the stop: the restore marker is out and
  // the source returns to the rings once every router confirms it. Restored
  // from the revision-bound desired bytes like replacementTCPDrain.
  bool replacementRestoring = false;
  // Brain-local: after a restore, the successor deployment this source
  // still waits on; the drain starts again once it covers every endpoint.
  uint64_t replacementAwaitingSuccessor = 0;
  String wormholeRuntimeRevision;
  String wormholeRuntimeDesired;
  bytell_hash_set<uint32_t> wormholeRuntimePendingMachines;
  bytell_hash_set<uint32_t> wormholeRuntimeFailedMachines;
  // Ephemeral per-machine acknowledgement fences. The operation wire format
  // predates version negotiation, so the live control-stream incarnation is
  // the request identity. Durable recovery restores only unresolved machine
  // sets; the next registered stream assigns its current incarnation.
  bytell_hash_map<uint32_t, uint64_t> wormholeRuntimePendingIOGenerations;
  // This is Brain-local delivery bookkeeping.  The durable route transaction
  // remains the revision plus desired bytes above; a recovered Brain may make
  // a fresh bounded delivery attempt for an unresolved machine.
  bytell_hash_map<uint32_t, uint8_t> wormholeRuntimeRetryAttempts;
  // The Neuron control stream incarnation each machine's attempts were
  // counted on. A new stream starts a fresh bounded budget: its replay is a
  // new delivery, and a stream that dies mid-budget never exhausts it.
  bytell_hash_map<uint32_t, uint64_t> wormholeRuntimeRetryIOGenerations;
  String wormholeRuntimeRetryRevision;
  String wormholeRuntimeFailure;
  // Unlike a stream's retry budget, the rollout wait survives reconnects.
  int64_t wormholeRuntimeAwaitingSinceMs = -1;
  TimeoutPacket *wormholeRuntimeAckDeadline = nullptr;
  bool wormholeRuntimeAckDeadlineIsRetry = false;
  bool wormholeRuntimeFailureSuppressedReady = false;
  // Master-local. Set when this stateless replica's machine was lost or its
  // Neuron process was replaced, or a fresh inventory no longer reports it
  // healthy: its endpoints were closed on every other Switchboard exactly as
  // at destroy, and no publication may re-open them until containerIsHealthy
  // accepts a current process. Not replicated: a successor master derives the
  // same verdict from its own machine-loss and inventory observations.
  bool switchboardAdmissionWithheld = false;
  bool statefulTopologyCutoverReady = false;
  uint32_t statefulTopologyCutoverSourceEpoch = 0;
  uint32_t statefulTopologyCutoverTargetEpoch = 0;

  bool isStateful = false;
  uint32_t shardGroup = 0; // only for stateful
  StatefulMeshRoles explicitStatefulMeshRoles = {};
  StatefulTopology explicitStatefulTopology = {};
  // ContainerPlan::initialEmptyStoreAuthorized: set at a genesis
  // construction, cleared at the first healthy report and never set again.
  bool initialEmptyStoreAuthorized = false;

  // Runtime resource assignments tracked on the brain
  uint16_t runtime_nLogicalCores = 0;
  uint32_t runtime_memoryMB = 0;
  uint32_t runtime_storageMB = 0;

  bytell_hash_set<uint16_t> advertisingOnPorts;

  uint32_t generateContainerID(void)
  {
    // 3 machines bytes
    // 1 container byte

    uint32_t containerID = 0;

    uint8_t *head = reinterpret_cast<uint8_t *>(&containerID);
    memcpy(head, &machine->fragment, 3);
    memcpy(head + 3, &fragment, 1);

    return containerID;
  }

  bool canProxySendToNeuron(void) const
  {
    if (machine == nullptr)
    {
      return false;
    }

    NeuronView *neuron = &machine->neuron;
    if (Ring::socketIsClosing(neuron))
    {
      return false;
    }

    if (neuron->isFixedFile)
    {
      return neuron->fslot >= 0;
    }

    return neuron->fd >= 0;
  }

  // these are sent out through the brain's connection to the neuron on that machine
  template <typename... Args>
  void proxySend(NeuronTopic topic, Args&&...args)
  {
    if (canProxySendToNeuron() == false)
    {
      return;
    }

    machine->queueSend(topic, std::forward<Args>(args)...);
  }

  bool proxySendPairingPayload(NeuronTopic topic, const String& payload, uint128_t address, bool activate)
  {
    if (canProxySendToNeuron() == false)
    {
      return false;
    }

    uint32_t payloadBytes = uint32_t(payload.size());
    if (uint64_t(payloadBytes) != payload.size())
    {
      return false;
    }

    if (activate && (!thisBrain ||
        !thisBrain->prepareNeuronPairingOverlay(machine, reinterpret_cast<const uint8_t *>(&address)))) return false;
    uint32_t headerOffset = Message::appendHeader(machine->neuron.wBuffer, topic);
    Message::append(machine->neuron.wBuffer, uuid);
    if (payloadBytes > 0)
    {
      Message::append<Alignment::one>(machine->neuron.wBuffer, payload.data(), payloadBytes);
    }
    Message::finish(machine->neuron.wBuffer, headerOffset);
    Ring::queueSend(&machine->neuron);
    return true;
  }

  // The pairings this container's process holds, exactly as they were handed
  // to it (in its startup plan or by an activation), keyed by the peer's
  // pairing address and the service.  A withdrawal always repeats the held
  // tuple, so it retires what the process holds even when the Brain re-keyed
  // the pairing without telling it; a pairing the process never received is
  // never withdrawn; and an activation that replaces a held tuple first
  // withdraws it.  Every held pairing is therefore withdrawn exactly once.
  bytell_hash_map<uint128_t, Vector<SubscriptionPairing>> heldSubscriptionPairings;
  bytell_hash_map<uint128_t, Vector<AdvertisementPairing>> heldAdvertisementPairings;

  template <typename Pairing>
  static Pairing *findHeldPairing(bytell_hash_map<uint128_t, Vector<Pairing>>& held, uint128_t address, uint64_t service)
  {
    auto it = held.find(address);
    if (it == held.end()) return nullptr;
    for (Pairing& pairing : it->second)
    {
      if (pairing.service == service) return &pairing;
    }
    return nullptr;
  }

  template <typename Pairing>
  static void eraseHeldPairing(bytell_hash_map<uint128_t, Vector<Pairing>>& held, uint128_t address, uint64_t service)
  {
    auto it = held.find(address);
    if (it == held.end()) return;
    Vector<Pairing>& pairings = it->second;
    for (uint32_t index = 0; index < pairings.size(); ++index)
    {
      if (pairings[index].service == service)
      {
        pairings.erase(pairings.begin() + index);
        break;
      }
    }
    if (pairings.empty()) held.erase(it);
  }

  template <typename Pairing>
  static void holdPairing(bytell_hash_map<uint128_t, Vector<Pairing>>& held, const Pairing& pairing)
  {
    if (Pairing *existing = findHeldPairing(held, pairing.address, pairing.service))
    {
      *existing = pairing;
      return;
    }
    held[pairing.address].push_back(pairing);
  }

  // A process starts holding exactly the pairings its startup plan carries;
  // whatever an earlier process of this container held ended with it.  A
  // Neuron's inventory names what its running process holds the same way.
  void holdPlanPairings(const ContainerPlan& plan)
  {
    heldSubscriptionPairings.clear();
    heldAdvertisementPairings.clear();
    for (const auto& [service, pairings] : plan.subscriptionPairings.map)
    {
      for (const SubscriptionPairing& pairing : pairings) holdPairing(heldSubscriptionPairings, pairing);
    }
    for (const auto& [service, pairings] : plan.advertisementPairings.map)
    {
      for (const AdvertisementPairing& pairing : pairings) holdPairing(heldAdvertisementPairings, pairing);
    }
  }

  // The process stopped: nothing it held can be withdrawn any more.
  void releaseHeldPairings(void)
  {
    heldSubscriptionPairings.clear();
    heldAdvertisementPairings.clear();
  }

  // The peer's name as the container is told it.  A subscriber's peer is the
  // service's own application; an advertiser's is the subscriber's.
  String pairingPeerName(uint16_t peerApplicationID) const
  {
    return thisBrain ? thisBrain->pairingApplicationName(peerApplicationID) : String();
  }

  bool sendPairing(NeuronTopic topic, uint128_t secret, uint128_t address, uint64_t service, uint16_t port,
                   uint32_t peerShardGroup, const String& peerApplicationName, bool activate, bool replayRuntime)
  {
    ProdigyWire::NeuronPairingControl control = {};
    control.secret = secret;
    control.address = address;
    control.service = service;
    control.port = port;
    control.peerShardGroup = peerShardGroup;
    control.peerApplicationName = peerApplicationName;
    control.activate = activate;
    control.replayRuntime = replayRuntime;
    String payload;
    if (ProdigyWire::serializeNeuronPairingControlPayload(payload, control) == false)
    {
      basics_log("containerview pairing not sent: invalid peer application name\n");
      return false;
    }
    return proxySendPairingPayload(topic, payload, address, activate);
  }

  uint16_t advertisedPort(uint64_t service) const
  {
    auto it = advertisements.find(service);
    return it == advertisements.end() ? uint16_t(0) : it->second.port;
  }

  void deliverAdvertisementPairing(uint128_t secret, uint128_t address, uint64_t service, uint16_t subscriberApplicationID,
                                   const uint32_t *subscriberShardGroup, bool activate, bool replayRuntime)
  {
    if (suppressStartupPairingNotifications)
    {
      return;
    }

    AdvertisementPairing *held = findHeldPairing(heldAdvertisementPairings, address, service);
    if (activate == false)
    {
      // A withdrawal repeats exactly what the process holds, its peer included.
      if (held == nullptr) return;
      if (sendPairing(NeuronTopic::advertisementPairing, held->secret, address, service, advertisedPort(service),
                      held->peerShardGroup, held->peerApplicationName, false, false))
        eraseHeldPairing(heldAdvertisementPairings, address, service);
      return;
    }

    AdvertisementPairing pairing(secret, address, service,
        subscriberShardGroup ? *subscriberShardGroup : (held ? held->peerShardGroup : ProdigySDK::NoShardGroup),
        pairingPeerName(subscriberApplicationID));
    if (held != nullptr && held->secret != secret)
    {
      if (sendPairing(NeuronTopic::advertisementPairing, held->secret, address, service, advertisedPort(service),
                      held->peerShardGroup, held->peerApplicationName, false, false) == false) return;
      eraseHeldPairing(heldAdvertisementPairings, address, service);
    }
    if (sendPairing(NeuronTopic::advertisementPairing, secret, address, service, advertisedPort(service),
                    pairing.peerShardGroup, pairing.peerApplicationName, true, replayRuntime))
      holdPairing(heldAdvertisementPairings, pairing);
  }

  void deliverSubscriptionPairing(uint128_t secret, uint128_t address, uint64_t service, uint16_t port,
                                  uint16_t advertiserApplicationID, bool activate, bool replayRuntime)
  {
    if (suppressStartupPairingNotifications)
    {
      return;
    }

    SubscriptionPairing *held = findHeldPairing(heldSubscriptionPairings, address, service);
    if (activate == false)
    {
      PRODIGY_DEBUG_LOG(
                   "containerview subscriptionPairing uuid=%llu appID=%u service=%llu port=%u heldPort=%u held=%d activate=%d state=%u runtimeReady=%d\n",
                   (unsigned long long)uuid,
                   unsigned(this->applicationID),
                   (unsigned long long)service,
                   unsigned(port),
                   unsigned(held ? held->port : 0),
                   int(held != nullptr),
                   int(activate),
                   unsigned(state),
                   int(runtimeReady));
      PRODIGY_DEBUG_FLUSH();
      if (held == nullptr) return;
      if (sendPairing(NeuronTopic::subscriptionPairing, held->secret, address, service, held->port, held->peerShardGroup,
                      held->peerApplicationName, false, false))
        eraseHeldPairing(heldSubscriptionPairings, address, service);
      return;
    }

    // The advertiser member is its service's own group. The peer is named
    // from the advertiser's own application, never from the service number,
    // which a plan does not choose.
    SubscriptionPairing pairing(secret, address, service, port, prodigyPairingServiceShardGroup(service),
                                pairingPeerName(advertiserApplicationID));
    if (held != nullptr && (held->secret != secret || held->port != port))
    {
      if (sendPairing(NeuronTopic::subscriptionPairing, held->secret, address, service, held->port, held->peerShardGroup,
                      held->peerApplicationName, false, false) == false) return;
      eraseHeldPairing(heldSubscriptionPairings, address, service);
    }
    if (sendPairing(NeuronTopic::subscriptionPairing, secret, address, service, port, pairing.peerShardGroup,
                    pairing.peerApplicationName, true, replayRuntime))
      holdPairing(heldSubscriptionPairings, pairing);
  }

  // The subscriber's shard group comes from the node the mesh is pairing
  // (advertisementPairingFor); without one, from the held record.
  void advertisementPairing(uint128_t secret, uint128_t address, uint64_t service, uint16_t applicationID, bool activate) override
  {
    const uint32_t group = pairingSubscriber ? pairingSubscriber->pairingShardGroup() : ProdigySDK::NoShardGroup;
    deliverAdvertisementPairing(secret, address, service, applicationID, pairingSubscriber ? &group : nullptr, activate, false);
  }

  void replayAdvertisementPairing(uint128_t secret, uint128_t address, uint64_t service, uint16_t applicationID) override
  {
    const uint32_t group = pairingSubscriber ? pairingSubscriber->pairingShardGroup() : ProdigySDK::NoShardGroup;
    deliverAdvertisementPairing(secret, address, service, applicationID, pairingSubscriber ? &group : nullptr, true, true);
  }

  void subscriptionPairing(uint128_t secret, uint128_t address, uint64_t service, uint16_t port, uint16_t applicationID, bool activate) override
  {
    deliverSubscriptionPairing(secret, address, service, port, applicationID, activate, false);
  }

  void replaySubscriptionPairing(uint128_t secret, uint128_t address, uint64_t service, uint16_t port, uint16_t applicationID) override
  {
    deliverSubscriptionPairing(secret, address, service, port, applicationID, true, true);
  }

  uint32_t pairingShardGroup(void) const override
  {
    return isStateful ? shardGroup : ProdigySDK::NoShardGroup;
  }

  uint128_t pairingAddress(void) const override
  {
    if (addresses.size() > 0)
    {
      uint128_t address = 0;
      memcpy(&address, addresses[0].network.v6, 16);
      return address;
    }

    return meshAddress;
  }

  uint16_t getRandomAdvertisementPort(void)
  {
    uint16_t port;

    do
    {
      port = Random::generateNumberWithNBits<16, uint16_t>();

    } while (port < 1024 || advertisingOnPorts.contains(port));

    return port;
  }

  uint32_t countSubscribers(void)
  {
    uint32_t count = 0;

    for (const auto& [key, subset] : advertisingTo)
    {
      count += subset.size();
    }

    return count;
  }

  bool readyForPairingNotifications(void) const override
  {
    return runtimeReady && state != ContainerState::destroyed && state != ContainerState::destroying && state != ContainerState::aboutToDestroy;
  }

  bool readyForSubscriptionPairingNotifications(void) const override
  {
    return canProxySendToNeuron() &&
           (state == ContainerState::scheduled ||
            state == ContainerState::healthy ||
           state == ContainerState::crashedRestarting);
  }

  uint64_t pairingDeploymentID(void) const override
  {
    return deploymentID;
  }


  const void *pairingMachineIdentity(void) const override
  {
    return machine;
  }

  bool advertisementGated(uint64_t service) const override
  {
    (void)service;
    return singleHolderStreamDemoted;
  }

  bool advertisementGatedTo(const MeshNode *subscriber) const override
  {
    return thisBrain != nullptr && thisBrain->singleHolderPairingGated(this, subscriber);
  }

  bool permitsSubscriptionPairing(const MeshNode *advertiser, uint64_t service) const override
  {
    // Only the relocating standby takes its initial seed from a single
    // incarnation. Its sibling stream still pairs with the entire group.
    if (!explicitStatefulTopology.conditionalSlotRevision || explicitStatefulTopology.conditionalSlot ||
        !service || service != explicitStatefulMeshRoles.seeding) return true;
    if (!thisBrain) return false;
    const auto *move = thisBrain->memberRelocation(deploymentID);
    if (!move || move->replacementContainerUUID != uuid) return true;
    auto source = thisBrain->containers.find(move->relocationSourceUUID);
    return source != thisBrain->containers.end() && source->second && source->second == advertiser &&
        source->second->uuid == move->relocationSourceUUID && source->second->deploymentID == deploymentID &&
        source->second->shardGroup == shardGroup;
  }

  bool excludesPairingWith(const MeshNode *peer) const override
  {
    if (peer != nullptr && singleHolderStreamDemoted)
    {
      return true;
    }
    return peer != nullptr && machine != nullptr && destructionWaiterDeploymentID != 0 &&
           destructionWaiterDeploymentID == peer->pairingDeploymentID() &&
           machine == peer->pairingMachineIdentity();
  }

  void clearStatefulTopologyCutoverBarrier(void)
  {
    statefulTopologyCutoverReady = false;
    statefulTopologyCutoverSourceEpoch = 0;
    statefulTopologyCutoverTargetEpoch = 0;
  }

  bool hasStatefulTopologyCutoverBarrier(uint32_t sourceEpoch, uint32_t targetEpoch) const
  {
    return (statefulTopologyCutoverReady && statefulTopologyCutoverSourceEpoch == sourceEpoch && statefulTopologyCutoverTargetEpoch == targetEpoch);
  }

  bool applyStatefulTopologyCutoverMetric(uint64_t metricKey, uint64_t metricValue)
  {
    if (metricKey == ProdigyMetrics::runtimeStatefulTopologyCutoverReadyKey())
    {
      bool ready = (metricValue != 0);
      if (ready == false)
      {
        clearStatefulTopologyCutoverBarrier();
        return true;
      }

      statefulTopologyCutoverReady = true;
      return true;
    }

    if (metricKey == ProdigyMetrics::runtimeStatefulTopologyCutoverSourceEpochKey())
    {
      statefulTopologyCutoverSourceEpoch = uint32_t(metricValue);
      return true;
    }

    if (metricKey == ProdigyMetrics::runtimeStatefulTopologyCutoverTargetEpochKey())
    {
      statefulTopologyCutoverTargetEpoch = uint32_t(metricValue);
      return true;
    }

    return false;
  }

  // The one owner of a subscription's start state after it is declared. A
  // start that the member's current state already reaches subscribes now;
  // reconcileMeshAgainstState acts only on the transition into startAt.
  void setSubscriptionStart(uint64_t service, ContainerState start)
  {
    auto it = subscriptions.find(service);
    if (it == subscriptions.end() || it->second.startAt == start) return;
    const bool wasActive = serviceBlueprintActiveAtContainerState(it->second, state);
    it->second.startAt = start;
    if (!wasActive && serviceBlueprintActiveAtContainerState(it->second, state))
      thisBrain->mesh->subscribe(service, this, it->second.nature, false);
  }

  void reconcileMeshAgainstState(bool notifySelf) // called during ContainerState changes
  {
    for (const auto& [service, subscription] : subscriptions)
    {
      if (subscription.startAt == state)
      {
        thisBrain->mesh->subscribe(service, this, subscription.nature, notifySelf);
      }
      else if (subscription.stopAt == state)
      {
        thisBrain->mesh->stopSubscription(service, this, subscription.nature, notifySelf);
      }
    }

    for (const auto& [service, advertisement] : advertisements)
    {
      if (advertisement.startAt == state)
      {
        thisBrain->mesh->advertise(service, this, advertisement.port, notifySelf);
      }
      else if (advertisement.stopAt == state)
      {
        thisBrain->mesh->stopAdvertisement(service, this, notifySelf);
      }
    }

    thisBrain->noteSingleHolderMemberChanged(this);
  }

  void replayActivePairingsToSelf(bool replayRuntime = false)
  {
    if (runtimeReady == false || thisBrain == nullptr || thisBrain->mesh == nullptr)
    {
      return;
    }

    for (const auto& [service, advertisers] : subscribedTo)
    {
      for (MeshNode *advertiserNode : advertisers)
      {
        ContainerView *advertiser = static_cast<ContainerView *>(advertiserNode);
        if (advertiser == nullptr || advertiser->runtimeReady == false)
        {
          continue;
        }

        auto advertisementIt = advertiser->advertisements.find(service);
        if (advertisementIt == advertiser->advertisements.end())
        {
          continue;
        }

        uint128_t secret = thisBrain->mesh->pairingSecretFor(advertiser, this, service);
        if (secret == 0)
        {
          continue;
        }

        if (replayRuntime)
        {
          replaySubscriptionPairing(secret, advertiser->pairingAddress(), service, advertisementIt->second.port, advertiser->applicationID);
        }
        else
        {
          subscriptionPairing(secret, advertiser->pairingAddress(), service, advertisementIt->second.port, advertiser->applicationID, true);
        }
      }
    }

    for (const auto& [service, subscribers] : advertisingTo)
    {
      auto advertisementIt = advertisements.find(service);
      if (advertisementIt == advertisements.end())
      {
        continue;
      }

      for (MeshNode *subscriberNode : subscribers)
      {
        ContainerView *subscriber = static_cast<ContainerView *>(subscriberNode);
        if (subscriber == nullptr)
        {
          continue;
        }

        uint128_t secret = thisBrain->mesh->pairingSecretFor(this, subscriber, service);
        if (secret == 0)
        {
          continue;
        }

        if (replayRuntime)
        {
          replayAdvertisementPairingFor(subscriber, secret, subscriber->pairingAddress(), service);
        }
        else
        {
          advertisementPairingFor(subscriber, secret, subscriber->pairingAddress(), service, true);
        }
      }
    }
  }

  void replayActivePairingsToPeers(bool replayRuntime = false)
  {
    if (runtimeReady == false || thisBrain == nullptr || thisBrain->mesh == nullptr)
    {
      return;
    }

    for (const auto& [service, subscribers] : advertisingTo)
    {
      auto advertisementIt = advertisements.find(service);
      if (advertisementIt == advertisements.end())
      {
        continue;
      }

      for (MeshNode *subscriberNode : subscribers)
      {
        ContainerView *subscriber = static_cast<ContainerView *>(subscriberNode);
        if (subscriber == nullptr || subscriber->readyForSubscriptionPairingNotifications() == false)
        {
          continue;
        }

        uint128_t secret = thisBrain->mesh->pairingSecretFor(this, subscriber, service);
        if (secret == 0)
        {
          continue;
        }

        if (replayRuntime)
        {
          subscriber->replaySubscriptionPairing(secret, pairingAddress(), service, advertisementIt->second.port, applicationID);
        }
        else
        {
          subscriber->subscriptionPairing(secret, pairingAddress(), service, advertisementIt->second.port, applicationID, true);
        }
      }
    }
  }

  void deactivateActivePeerSubscriptionsForRestart(void)
  {
    if (runtimeReady == false || thisBrain == nullptr || thisBrain->mesh == nullptr)
    {
      return;
    }

    for (const auto& [service, subscribers] : advertisingTo)
    {
      auto advertisementIt = advertisements.find(service);
      if (advertisementIt == advertisements.end())
      {
        continue;
      }

      for (MeshNode *subscriberNode : subscribers)
      {
        ContainerView *subscriber = static_cast<ContainerView *>(subscriberNode);
        if (subscriber == nullptr || subscriber->readyForSubscriptionPairingNotifications() == false)
        {
          continue;
        }

        uint128_t secret = thisBrain->mesh->pairingSecretFor(this, subscriber, service);
        if (secret == 0)
        {
          continue;
        }

        subscriber->subscriptionPairing(secret, pairingAddress(), service, advertisementIt->second.port, applicationID, false);
      }
    }
  }

  void replayRuntimeReadyPairings(void)
  {
    if (runtimeReady == false || thisBrain == nullptr || thisBrain->mesh == nullptr)
    {
      return;
    }

    // Mesh can record an edge before the donor's control stream can queue its
    // advertisement. Queue missing donor advertisements before replaying dials.
    for (const auto& [service, advertisers] : subscribedTo)
    {
      for (MeshNode *advertiserNode : advertisers)
      {
        ContainerView *advertiser = static_cast<ContainerView *>(advertiserNode);
        // A gate raised after the edge was recorded (a demoted or undurable
        // single holder, a held shard successor) withdraws it; never resend.
        if (advertiser == nullptr || !advertiser->readyForPairingNotifications() ||
            advertiser->advertisementGated(service) || advertiser->advertisementGatedTo(this))
        {
          continue;
        }

        const uint128_t address = pairingAddress();
        const uint128_t secret = thisBrain->mesh->pairingSecretFor(advertiser, this, service);
        const auto *held = findHeldPairing(advertiser->heldAdvertisementPairings, address, service);
        if (secret != 0 && (held == nullptr || held->secret != secret))
        {
          advertiser->advertisementPairingFor(this, secret, address, service, true);
        }
      }
    }

    replayActivePairingsToSelf();
    replayActivePairingsToPeers();
  }

  StatefulMeshRoles effectiveStatefulMeshRoles(const DeploymentPlan& dplan) const
  {
    if (prodigyStatefulMeshRolesConfigured(explicitStatefulMeshRoles))
    {
      return explicitStatefulMeshRoles;
    }

    return StatefulMeshRoles::forShardGroup(dplan.stateful, dplan.config.applicationID, shardGroup);
  }

  StatefulTopology effectiveStatefulTopology(const DeploymentPlan& dplan, const ApplicationConfig *configOverride = nullptr) const
  {
    StatefulTopology topology = explicitStatefulTopology;
    prodigyPopulateDefaultStatefulTopology(topology, shardGroup, (configOverride ? *configOverride : dplan.config));
    return topology;
  }

  // The member's active pairings with their current secrets, as a plan
  // carries them to a starting process.
  void populateActivePairings(ContainerPlan& plan)
  {
    plan.subscriptionPairings = {};
    plan.advertisementPairings = {};

    for (const auto& [service, advertisers] : subscribedTo)
    {
      for (MeshNode *advertiser : advertisers)
      {
        if (advertiser == nullptr || advertiser->readyForPairingNotifications() == false)
        {
          continue;
        }

        auto advertisementIt = advertiser->advertisements.find(service);
        if (advertisementIt == advertiser->advertisements.end())
        {
          continue;
        }

        plan.subscriptionPairings.emplace(service, thisBrain->mesh->pairingSecretFor(advertiser, this, service), advertiser->pairingAddress(), service,
                                          advertisementIt->second.port, prodigyPairingServiceShardGroup(service),
                                          pairingPeerName(advertiser->applicationID));
      }
    }

    for (const auto& [service, subscribers] : advertisingTo)
    {
      for (MeshNode *subscriber : subscribers)
      {
        if (subscriber == nullptr)
        {
          continue;
        }

        plan.advertisementPairings.emplace(service, thisBrain->mesh->pairingSecretFor(this, subscriber, service), subscriber->pairingAddress(), service,
                                           subscriber->pairingShardGroup(), pairingPeerName(subscriber->applicationID));
      }
    }
  }

  ContainerPlan generatePlan(const DeploymentPlan& dplan, uint32_t deploymentShardGroups = 0, const ApplicationConfig *configOverride = nullptr)
  {
    ContainerPlan plan;

    plan.uuid = uuid;
    plan.config = (configOverride ? *configOverride : dplan.config);
    plan.applicationName = pairingPeerName(plan.config.applicationID);
    plan.subscriptions = subscriptions;
    plan.advertisements = advertisements;
    plan.requiresDatacenterUniqueTag = dplan.requiresDatacenterUniqueTag;
    plan.runtimeReady = runtimeReady;
    plan.recoveryHeld = recoveryHeld;
    plan.recoveryHeldReason = recoveryHeldReason;
    plan.recoveryHeldSinceMs = recoveryHeldSinceMs;
    populateActivePairings(plan);

    if (dplan.config.type == ApplicationType::task || lifetime == ApplicationLifetime::canary)
    {
      plan.restartOnFailure = false;
    }
    else
    {
      // plan.restartOnFailure = dplan.restartOnFailure; // basically every container should restart on failure
      plan.restartOnFailure = true;
    }

    plan.fragment = fragment;
    plan.wormholes = wormholes;
    plan.whiteholes = whiteholes;
    plan.networkAccess = networkAccess;
    plan.useHostNetworkNamespace = dplan.useHostNetworkNamespace;
    plan.addresses = addresses;
    plan.assignedGPUMemoryMBs = assignedGPUMemoryMBs;
    plan.assignedGPUDevices = assignedGPUDevices;

    plan.isStateful = isStateful;
    plan.initialEmptyStoreAuthorized = isStateful && initialEmptyStoreAuthorized;
    if (plan.isStateful)
    {
      plan.statefulMeshRoles = effectiveStatefulMeshRoles(dplan);
      auto pruneRole = [&](uint64_t& service) -> void {
        if (service == 0)
        {
          return;
        }

        if (plan.advertisements.find(service) != plan.advertisements.end() ||
            plan.subscriptions.find(service) != plan.subscriptions.end())
        {
          return;
        }

        service = 0;
      };

      pruneRole(plan.statefulMeshRoles.client);
      pruneRole(plan.statefulMeshRoles.sibling);
      pruneRole(plan.statefulMeshRoles.cousin);
      pruneRole(plan.statefulMeshRoles.seeding);
      pruneRole(plan.statefulMeshRoles.sharding);
      pruneRole(plan.statefulMeshRoles.topologyBridge);
      plan.statefulTopology = effectiveStatefulTopology(dplan, &plan.config);
    }

    plan.lifetime = lifetime;
    plan.state = state;
    plan.createdAtMs = createdAtMs;
    plan.taskAttemptNumber = taskAttemptNumber;
    plan.shardGroup = shardGroup;
    plan.nShardGroups = (plan.isStateful ? deploymentShardGroups : 0);
    plan.hasCredentialBundle = hasCredentialBundle;
    plan.credentialBundle = credentialBundle;

    return plan;
  }
};
