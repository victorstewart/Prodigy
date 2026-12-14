#include <prodigy/prodigy.h>
#include <services/debug.h>
#include <prodigy/brain/brain.h>
#include <prodigy/dev/tests/container_store_test_root.h>
#include <prodigy/neuron/containers.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

// The Brain names every pairing's peer by application, role and shard group:
// a stateless subscriber of a stateful group-2 clients member is told
// ("Inventory", clients, 2, 2), and that member is told its subscriber's
// application with no shard group, live and at startup.

class TestSuite {
public:

  int failed = 0;

  void expect(bool condition, const char *name)
  {
    if (condition)
    {
      basics_log("PASS: %s\n", name);
    }
    else
    {
      basics_log("FAIL: %s\n", name);
      std::fprintf(stderr, "FAIL: %s\n", name);
      failed += 1;
    }
  }
};

class PairingBrain final : public BrainBase {
public:

  Mesh meshStorage = {};

  PairingBrain()
  {
    this->mesh = &meshStorage;
  }

  void respinApplication(ApplicationDeployment *) override
  {}

  void pushSpinApplicationProgressToMothership(ApplicationDeployment *, const String&) override
  {}

  void spinApplicationFailed(ApplicationDeployment *, const String&) override
  {}

  void spinApplicationFin(ApplicationDeployment *) override
  {}

  void requestMachines(MachineTicket *, ApplicationDeployment *, ApplicationLifetime, uint32_t) override
  {}
};

static void armControl(Machine& machine)
{
  machine.neuron.isFixedFile = true;
  machine.neuron.fslot = 0;
  machine.neuron.connected = true;
  // Inspect the control stream's queued bytes without submitting any I/O.
  machine.neuron.pendingSend = true;
  machine.runtimeReady = true;
}

// The pairing controls queued for one container on one machine's Neuron.
static Vector<ProdigyWire::NeuronPairingControl> pairingControls(Machine& machine, NeuronTopic wanted, uint128_t containerUUID)
{
  Vector<ProdigyWire::NeuronPairingControl> controls;
  uint8_t *cursor = machine.neuron.wBuffer.data();
  uint8_t *terminal = cursor + machine.neuron.wBuffer.size();
  while (cursor < terminal)
  {
    Message *message = reinterpret_cast<Message *>(cursor);
    if (message->size == 0) break;
    if (NeuronTopic(message->topic) == wanted)
    {
      uint8_t *args = message->args;
      uint128_t uuid = 0;
      Message::extractArg<ArgumentNature::fixed>(args, uuid);
      ProdigyWire::NeuronPairingControl control = {};
      if (uuid == containerUUID &&
          ProdigyWire::deserializeNeuronPairingControlPayload(args, uint64_t(message->terminal() - args), control))
      {
        controls.push_back(control);
      }
    }
    cursor += message->size;
  }
  return controls;
}

static bool frameIs(const ProdigyPairingFrame& frame, const char *peer, uint8_t role, uint32_t serviceShardGroup,
                    uint32_t peerShardGroup, uint16_t port)
{
  return frame.role == role && frame.serviceShardGroup == serviceShardGroup && frame.peerShardGroup == peerShardGroup &&
      frame.port == port && frame.nameLength == std::strlen(peer) &&
      std::memcmp(frame.peerApplicationName.data(), peer, frame.nameLength) == 0;
}

static void testBrainNamesBothHalves(TestSuite& suite)
{
  PairingBrain brain;
  BrainBase *savedBrain = thisBrain;
  thisBrain = &brain;

  constexpr uint16_t inventoryID = 0x2BC1;
  constexpr uint16_t gatewayID = 0x2BC2;
  brain.reservedApplicationNamesByID.insert_or_assign(inventoryID, "Inventory"_ctv);
  brain.reservedApplicationNamesByID.insert_or_assign(gatewayID, "Gateway"_ctv);
  // Inventory's clients service of shard group 2 (group bits hold group + 1).
  constexpr uint64_t inventoryClients = (uint64_t(inventoryID) << 48) | (uint64_t(1) << 40) | 3;
  constexpr uint8_t clients = uint8_t(ProdigySDK::ServiceRole::clients);

  Machine advertiserMachine;
  Machine subscriberMachine;
  armControl(advertiserMachine);
  armControl(subscriberMachine);

  ContainerView advertiser = {};
  advertiser.uuid = uint128_t(0x9811);
  advertiser.meshAddress = advertiser.uuid;
  advertiser.machine = &advertiserMachine;
  advertiser.applicationID = inventoryID;
  advertiser.deploymentID = (uint64_t(inventoryID) << 48) | 1;
  advertiser.lifetime = ApplicationLifetime::base;
  advertiser.state = ContainerState::healthy;
  advertiser.runtimeReady = true;
  advertiser.isStateful = true;
  advertiser.shardGroup = 2;

  ContainerView subscriber = {};
  subscriber.uuid = uint128_t(0x9812);
  subscriber.meshAddress = subscriber.uuid;
  subscriber.machine = &subscriberMachine;
  subscriber.applicationID = gatewayID;
  subscriber.deploymentID = (uint64_t(gatewayID) << 48) | 1;
  subscriber.lifetime = ApplicationLifetime::base;
  subscriber.state = ContainerState::healthy;
  subscriber.runtimeReady = true;

  advertiser.advertisements.emplace(inventoryClients,
      Advertisement(inventoryClients, ContainerState::scheduled, ContainerState::destroying, 3210));
  subscriber.subscriptions.emplace(inventoryClients,
      Subscription(inventoryClients, ContainerState::scheduled, ContainerState::destroying, SubscriptionNature::all));
  brain.mesh->advertise(inventoryClients, &advertiser, 3210, false);
  brain.mesh->subscribe(inventoryClients, &subscriber, SubscriptionNature::all, true);
  const uint128_t secret = brain.mesh->pairingSecretFor(&advertiser, &subscriber, inventoryClients);
  suite.expect(secret != 0, "brain_pairs_a_stateless_subscriber_with_a_group_2_member");

  // The subscriber's half names the advertiser's application and group.
  Vector<ProdigyWire::NeuronPairingControl> subscriberControls =
      pairingControls(subscriberMachine, NeuronTopic::subscriptionPairing, subscriber.uuid);
  ProdigyPairingFrame subscriberFrame = {};
  suite.expect(subscriberControls.size() == 1 && subscriberControls[0].activate &&
                   subscriberControls[0].peerApplicationName.equals("Inventory"_ctv) &&
                   subscriberControls[0].peerShardGroup == 2 && subscriberControls[0].port == 3210 &&
                   ProdigyWire::containerPairingFrameFor(subscriberControls[0].service, subscriberControls[0].peerShardGroup,
                                                         subscriberControls[0].port, subscriberControls[0].secret,
                                                         subscriberControls[0].address, subscriberControls[0].peerApplicationName,
                                                         true, subscriberFrame) &&
                   frameIs(subscriberFrame, "Inventory", clients, 2, 2, 3210),
               "brain_subscriber_is_told_inventory_clients_group_2_of_group_2");

  // The advertiser's half names the subscriber's application, not its own.
  Vector<ProdigyWire::NeuronPairingControl> advertiserControls =
      pairingControls(advertiserMachine, NeuronTopic::advertisementPairing, advertiser.uuid);
  suite.expect(advertiserControls.size() == 1 && advertiserControls[0].activate &&
                   advertiserControls[0].peerApplicationName.equals("Gateway"_ctv) &&
                   advertiserControls[0].peerShardGroup == ProdigySDK::NoShardGroup,
               "brain_advertiser_is_told_the_subscribers_name_without_a_group");
  const AdvertisementPairing *held = advertiser.findHeldPairing(advertiser.heldAdvertisementPairings,
                                                                 subscriber.pairingAddress(), inventoryClients);
  suite.expect(held != nullptr && held->peerApplicationName.equals("Gateway"_ctv) &&
                   held->peerShardGroup == ProdigySDK::NoShardGroup,
               "brain_holds_the_advertisement_with_its_peer");

  // At startup the Neuron frames the advertiser's plan record: the
  // subscriber's name, never the advertiser's own (the reseed defect).
  ContainerPlan plan = {};
  plan.uuid = advertiser.uuid;
  plan.config.applicationID = inventoryID;
  plan.applicationName.assign("Inventory"_ctv);
  plan.isStateful = true;
  plan.shardGroup = 2;
  plan.nShardGroups = 3;
  plan.advertisements.emplace(inventoryClients,
      Advertisement(inventoryClients, ContainerState::scheduled, ContainerState::destroying, 3210));
  if (advertiserControls.size() == 1)
  {
    const ProdigyWire::NeuronPairingControl& control = advertiserControls[0];
    plan.applyAdvertisementPairing(AdvertisementPairing(control.secret, control.address, control.service,
                                                        control.peerShardGroup, control.peerApplicationName), true);
  }
  ContainerParameters parameters = {};
  suite.expect(prodigyFillContainerStartupIdentity(plan, true, parameters) &&
                   parameters.applicationName.equals("Inventory"_ctv) &&
                   parameters.advertisementPairings.size() == 1 &&
                   frameIs(parameters.advertisementPairings[0], "Gateway", clients, 2, ProdigySDK::NoShardGroup, 3210) &&
                   parameters.ownServices.size() == 1 && parameters.ownServices[0].role == clients &&
                   parameters.ownServices[0].shardGroup == 2 && parameters.ownServices[0].port == 3210,
               "startup_advertiser_frame_names_the_subscribers_application");

  // A slot that is not one of the five roles is never told at startup.
  const uint64_t bridge = (uint64_t(inventoryID) << 48) | (uint64_t(6) << 40) | 3;
  plan.advertisements.emplace(bridge, Advertisement(bridge, ContainerState::scheduled, ContainerState::destroying, 3299));
  plan.applyAdvertisementPairing(AdvertisementPairing(7, 8, bridge, 2, "Inventory"_ctv), true);
  plan.applySubscriptionPairing(SubscriptionPairing(9, 10, bridge, 3299, 2, "Inventory"_ctv), true);
  suite.expect(prodigyFillContainerStartupIdentity(plan, true, parameters) &&
                   parameters.advertisementPairings.size() == 1 && parameters.subscriptionPairings.size() == 0 &&
                   parameters.ownServices.size() == 1,
               "startup_never_tells_a_slot_6_pairing_or_service");

  ContainerPlan unnamed = plan;
  unnamed.applicationName.clear();
  suite.expect(prodigyFillContainerStartupIdentity(unnamed, true, parameters) == false,
               "startup_requires_the_containers_own_application_name");

  brain.mesh->stopAllSubscriptions(&subscriber);
  brain.mesh->stopAllAdvertisments(&advertiser);
  thisBrain = savedBrain;
}

// The subscriber's peer is named from the advertiser's own application, never
// from the service number: were a plan to advertise another application's
// role (admission refuses it), its subscribers would still be told who serves.
static void testSubscriberNamesTheAdvertisersApplication(TestSuite& suite)
{
  PairingBrain brain;
  BrainBase *savedBrain = thisBrain;
  thisBrain = &brain;

  constexpr uint16_t inventoryID = 0x2BD1;
  constexpr uint16_t rogueID = 0x2BD2;
  constexpr uint16_t gatewayID = 0x2BD3;
  brain.reservedApplicationNamesByID.insert_or_assign(inventoryID, "Inventory"_ctv);
  brain.reservedApplicationNamesByID.insert_or_assign(rogueID, "Rogue"_ctv);
  brain.reservedApplicationNamesByID.insert_or_assign(gatewayID, "Gateway"_ctv);
  constexpr uint64_t inventoryClients = (uint64_t(inventoryID) << 48) | (uint64_t(1) << 40) | 1;

  Machine advertiserMachine;
  Machine subscriberMachine;
  armControl(advertiserMachine);
  armControl(subscriberMachine);

  ContainerView advertiser = {};
  advertiser.uuid = uint128_t(0x9821);
  advertiser.meshAddress = advertiser.uuid;
  advertiser.machine = &advertiserMachine;
  advertiser.applicationID = rogueID;
  advertiser.deploymentID = (uint64_t(rogueID) << 48) | 1;
  advertiser.lifetime = ApplicationLifetime::base;
  advertiser.state = ContainerState::healthy;
  advertiser.runtimeReady = true;
  advertiser.isStateful = true;
  advertiser.shardGroup = 0;

  ContainerView subscriber = {};
  subscriber.uuid = uint128_t(0x9822);
  subscriber.meshAddress = subscriber.uuid;
  subscriber.machine = &subscriberMachine;
  subscriber.applicationID = gatewayID;
  subscriber.deploymentID = (uint64_t(gatewayID) << 48) | 1;
  subscriber.lifetime = ApplicationLifetime::base;
  subscriber.state = ContainerState::healthy;
  subscriber.runtimeReady = true;

  advertiser.advertisements.emplace(inventoryClients,
      Advertisement(inventoryClients, ContainerState::scheduled, ContainerState::destroying, 3310));
  subscriber.subscriptions.emplace(inventoryClients,
      Subscription(inventoryClients, ContainerState::scheduled, ContainerState::destroying, SubscriptionNature::all));
  brain.mesh->advertise(inventoryClients, &advertiser, 3310, false);
  brain.mesh->subscribe(inventoryClients, &subscriber, SubscriptionNature::all, true);

  Vector<ProdigyWire::NeuronPairingControl> controls =
      pairingControls(subscriberMachine, NeuronTopic::subscriptionPairing, subscriber.uuid);
  suite.expect(controls.size() == 1 && controls[0].activate && controls[0].peerApplicationName.equals("Rogue"_ctv),
               "brain_subscriber_is_told_the_advertisers_application_not_the_services");

  ContainerPlan plan = {};
  subscriber.populateActivePairings(plan);
  uint32_t startupPairings = 0;
  bool startupNamed = true;
  for (const auto& [service, pairings] : plan.subscriptionPairings.map)
  {
    for (const SubscriptionPairing& pairing : pairings)
    {
      startupPairings += 1;
      startupNamed = startupNamed && pairing.peerApplicationName.equals("Rogue"_ctv);
    }
  }
  startupNamed = startupNamed && startupPairings == 1;
  suite.expect(startupNamed, "startup_subscription_names_the_advertisers_application");

  brain.mesh->stopAllSubscriptions(&subscriber);
  brain.mesh->stopAllAdvertisments(&advertiser);
  thisBrain = savedBrain;
}

// A member of the newest shard group subscribes to every earlier group's
// sharding and cousins roles (container.services.h). Each delivered pairing,
// live and at startup, carries that role and the earlier group, both as the
// service's group and as the peer's.
static void testShardingMemberReceivesEarlierGroupsFeeders(TestSuite& suite)
{
  PairingBrain brain;
  BrainBase *savedBrain = thisBrain;
  thisBrain = &brain;

  constexpr uint16_t storeID = 0x2BE1;
  brain.reservedApplicationNamesByID.insert_or_assign(storeID, "Store"_ctv);
  StatefulDeploymentPlan stateful = {};
  stateful.cousinPrefix = MeshServices::generateStatefulService(storeID, MeshStatefulRole::cousins);
  stateful.shardingPrefix = MeshServices::generateStatefulService(storeID, MeshStatefulRole::sharding);

  Machine machines[3];
  ContainerView members[3] = {};
  for (uint32_t group = 0; group < 3; ++group)
  {
    armControl(machines[group]);
    ContainerView& member = members[group];
    member.uuid = uint128_t(0x9900 + group);
    member.meshAddress = member.uuid;
    member.machine = &machines[group];
    member.applicationID = storeID;
    member.deploymentID = (uint64_t(storeID) << 48) | 1;
    member.lifetime = ApplicationLifetime::base;
    member.state = ContainerState::healthy;
    member.runtimeReady = true;
    member.isStateful = true;
    member.shardGroup = group;
  }

  ContainerView& newest = members[2];
  for (uint32_t group = 0; group < 2; ++group)
  {
    const StatefulMeshRoles roles = StatefulMeshRoles::forShardGroup(stateful, storeID, group);
    for (uint64_t service : {roles.sharding, roles.cousin})
    {
      members[group].advertisements.emplace(service,
          Advertisement(service, ContainerState::scheduled, ContainerState::destroying, uint16_t(3400 + group)));
      brain.mesh->advertise(service, &members[group], uint16_t(3400 + group), false);
      newest.subscriptions.emplace(service, Subscription(service, ContainerState::scheduled, ContainerState::none, SubscriptionNature::all));
      brain.mesh->subscribe(service, &newest, SubscriptionNature::all, true);
    }
  }

  // (role, group) pairs seen; each must appear exactly once.
  auto expectFeeders = [&](const Vector<ProdigyPairingFrame>& frames, const char *name) {
    uint32_t seen[2][2] = {};
    bool valid = frames.size() == 4;
    for (const ProdigyPairingFrame& frame : frames)
    {
      const bool roleKnown = frame.role == uint8_t(ProdigySDK::ServiceRole::sharding) ||
          frame.role == uint8_t(ProdigySDK::ServiceRole::cousins);
      valid = valid && frame.activate && roleKnown && frame.serviceShardGroup < 2 &&
          frame.peerShardGroup == frame.serviceShardGroup && frame.port == 3400 + frame.serviceShardGroup &&
          frame.nameLength == 5 && memcmp(frame.peerApplicationName.data(), "Store", 5) == 0;
      if (roleKnown && frame.serviceShardGroup < 2)
        seen[frame.role == uint8_t(ProdigySDK::ServiceRole::sharding) ? 0 : 1][frame.serviceShardGroup] += 1;
    }
    for (auto& role : seen)
      for (uint32_t count : role) valid = valid && count == 1;
    suite.expect(valid, name);
  };

  Vector<ProdigyPairingFrame> live = {};
  for (const ProdigyWire::NeuronPairingControl& control :
       pairingControls(machines[2], NeuronTopic::subscriptionPairing, newest.uuid))
  {
    ProdigyPairingFrame frame = {};
    if (ProdigyWire::containerPairingFrameFor(control.service, control.peerShardGroup, control.port, control.secret,
                                              control.address, control.peerApplicationName, control.activate, frame))
      live.push_back(frame);
  }
  expectFeeders(live, "sharding_member_is_told_each_earlier_groups_sharding_and_cousins_live");

  ContainerPlan plan = {};
  newest.populateActivePairings(plan);
  Vector<ProdigyPairingFrame> startup = {};
  for (const auto& [service, pairings] : plan.subscriptionPairings.map)
  {
    for (const SubscriptionPairing& pairing : pairings)
    {
      ProdigyPairingFrame frame = {};
      if (ProdigyWire::containerPairingFrameFor(pairing, true, frame)) startup.push_back(frame);
    }
  }
  expectFeeders(startup, "sharding_member_starts_with_each_earlier_groups_sharding_and_cousins");

  brain.mesh->stopAllSubscriptions(&newest);
  for (uint32_t group = 0; group < 2; ++group) brain.mesh->stopAllAdvertisments(&members[group]);
  thisBrain = savedBrain;
}

// A name never starts with a digit, so a deployment selector never reads one
// as a numeric deployment ID.
static void testApplicationNameRule(TestSuite& suite)
{
  suite.expect(prodigyApplicationNameValid("Inventory"_ctv) && prodigyApplicationNameValid("a9"_ctv) &&
                   prodigyApplicationNameValid("_9"_ctv),
               "application_name_accepts_a_letter_or_symbol_first");
  suite.expect(!prodigyApplicationNameValid("9lives"_ctv) && !prodigyApplicationNameValid("12345"_ctv) &&
                   !ProdigySDK::applicationNameValid(reinterpret_cast<const uint8_t *>("0"), 1),
               "application_name_rejects_a_leading_digit");
}

int main(void)
{
  if (ContainerStoreTestRoot::install() == false) return EXIT_FAILURE;
  TestSuite suite = {};
  testBrainNamesBothHalves(suite);
  testSubscriberNamesTheAdvertisersApplication(suite);
  testShardingMemberReceivesEarlierGroupsFeeders(suite);
  testApplicationNameRule(suite);
  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
