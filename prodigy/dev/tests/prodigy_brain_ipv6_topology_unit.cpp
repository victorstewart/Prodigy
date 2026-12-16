#include <prodigy/prodigy.h>
#include <prodigy/dev/tests/container_store_test_root.h>
#include <services/debug.h>
#include <prodigy/brain/brain.h>

#include <cstdio>
#include <cstdlib>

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
      std::fprintf(stderr, "FAIL: %s\n", name);
      basics_log("FAIL: %s\n", name);
      failed += 1;
    }
  }
};

static MachineNicHardwareProfile makeNic(const char *name,
                                         const char *mac,
                                         const char *addressCIDR)
{
  MachineNicHardwareProfile nic = {};
  nic.name.assign(name);
  nic.mac.assign(mac);

  MachineNicSubnetHardwareProfile subnet = {};
  const char *slash = std::strrchr(addressCIDR, '/');
  if (slash == nullptr)
  {
    std::fprintf(stderr, "unable to parse nic cidr: %s\n", addressCIDR);
    std::abort();
  }

  String addressText = {};
  addressText.assign(addressCIDR, uint64_t(slash - addressCIDR));
  if (ClusterMachine::parseIPAddressLiteral(addressText, subnet.address) == false)
  {
    std::fprintf(stderr, "unable to parse nic address: %s\n", addressCIDR);
    std::abort();
  }

  subnet.subnet.network = subnet.address;
  subnet.subnet.cidr = uint8_t(std::strtoul(slash + 1, nullptr, 10));
  subnet.subnet = subnet.subnet.canonicalized();
  nic.subnets.push_back(subnet);
  return nic;
}

static MachineNicHardwareProfile makePrivateOverlayNic(const char *name,
                                                        const char *mac,
                                                        const char *private4CIDR,
                                                        const char *linkLocalCIDR)
{
  MachineNicHardwareProfile nic = makeNic(name, mac, private4CIDR);
  nic.up = true;
  nic.busAddress.assign("0000:00:08.0"_ctv);

  MachineNicHardwareProfile linkLocal = makeNic(name, mac, linkLocalCIDR);
  nic.subnets.push_back(linkLocal.subnets[0]);
  return nic;
}

class TestNeuron final : public NeuronBase {
public:

  MachineHardwareProfile latestHardware = {};
  bool haveLatestHardware = false;
  MachineHardwareProfile deferredHardware = {};
  bool haveDeferredHardware = false;
  bool deferredProgressCalled = false;

  void pushContainer(Container *container) override
  {
    (void)container;
  }

  void popContainer(Container *container) override
  {
    (void)container;
  }

  void downloadContainer(CoroutineStack *coro, uint64_t deploymentID) override
  {
    (void)coro;
    (void)deploymentID;
  }

  const MachineHardwareProfile *latestHardwareProfileIfReady(void) const override
  {
    return haveLatestHardware ? &latestHardware : nullptr;
  }

  void ensureDeferredHardwareInventoryProgress(void) override
  {
    deferredProgressCalled = true;
    if (haveLatestHardware == false && haveDeferredHardware)
    {
      latestHardware = deferredHardware;
      haveLatestHardware = true;
    }
  }

  bool ensureHostNetworkingReady(String *failureReport = nullptr) override
  {
    if (failureReport)
    {
      failureReport->clear();
    }
    return true;
  }
};

class ScopedSocketPair final {
public:

  int left = -1;
  int right = -1;

  ~ScopedSocketPair()
  {
    if (left >= 0)
    {
      close(left);
    }
    if (right >= 0)
    {
      close(right);
    }
  }

  bool create(TestSuite& suite, const char *name)
  {
    int sockets[2] = {-1, -1};
    bool created = (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, sockets) == 0);
    suite.expect(created, name);
    if (created == false)
    {
      if (sockets[0] >= 0)
      {
        close(sockets[0]);
      }
      if (sockets[1] >= 0)
      {
        close(sockets[1]);
      }
      return false;
    }

    left = sockets[0];
    right = sockets[1];
    return true;
  }

  int adoptLeftIntoFixedFileSlot(void)
  {
    if (left < 0)
    {
      return -1;
    }

    int fslot = Ring::adoptProcessFDIntoFixedFileSlot(left);
    if (fslot >= 0)
    {
      left = -1;
    }

    return fslot;
  }
};

class TestBrain final : public Brain {
public:

  mutable ClusterTopology storedTopology = {};
  bool haveStoredTopology = false;
  bool persistTopologyShouldFail = false;

  bool testBrainViewMatchesMachineIdentity(const BrainView& brain, const Machine& machine) const
  {
    return brainViewMatchesMachineIdentity(brain, machine);
  }

  void testSendNeuronSwitchboardRoutableSubnets(void)
  {
    sendNeuronSwitchboardRoutableSubnets();
  }

  void testBuildHostedSwitchboardIngressPrefixes(Machine *machine, Vector<IPPrefix>& prefixes) const
  {
    buildHostedSwitchboardIngressPrefixes(machine, prefixes);
  }

  bool testWhiteholeTargetsNeuronMachine(ContainerView *container, Machine *targetMachine, const Whitehole& whitehole) const
  {
    return whiteholeTargetsNeuronMachine(container, targetMachine, whitehole);
  }

  void testCollectWhiteholesForNeuronMachine(ContainerView *container, Machine *targetMachine, const Vector<Whitehole>& sourceWhiteholes, Vector<Whitehole>& whiteholes) const
  {
    collectWhiteholesForNeuronMachine(container, targetMachine, sourceWhiteholes, whiteholes);
  }

  void testSendNeuronSwitchboardHostedIngressPrefixes(void)
  {
    sendNeuronSwitchboardHostedIngressPrefixes();
  }

  void testSendNeuronRuntimeEnvironmentConfig(void)
  {
    sendNeuronRuntimeEnvironmentConfig();
  }

  bool testBuildSwitchboardOverlayRoutingConfig(Machine *machine, SwitchboardOverlayRoutingConfig& config) const
  {
    return buildSwitchboardOverlayRoutingConfig(machine, config);
  }

  void testSendNeuronSwitchboardOverlayRoutes(void)
  {
    sendNeuronSwitchboardOverlayRoutes();
  }

  uint128_t testUpdateSelfPeerTrackingKey(const BrainView *brain) const
  {
    return updateSelfPeerTrackingKey(brain);
  }

  uint128_t testUpdateSelfLocalPeerTrackingKey(void) const
  {
    return updateSelfLocalPeerTrackingKey();
  }

  BrainView *testFindBrainViewByPrivate4(uint32_t private4) const
  {
    return findBrainViewByPrivate4(private4);
  }

  BrainView *testFindBrainViewByUpdateSelfPeerKey(uint128_t peerKey) const
  {
    return findBrainViewByUpdateSelfPeerKey(peerKey);
  }

  void testAdoptLocalBrainPeerAddress(const IPAddress& address, const String& addressText)
  {
    adoptLocalBrainPeerAddress(address, addressText);
  }

  void testAdoptLocalBrainPeerAddresses(const Vector<ClusterMachinePeerAddress>& candidates)
  {
    adoptLocalBrainPeerAddresses(candidates);
  }

  static int testCompareIPAddresses(const IPAddress& lhs, const IPAddress& rhs)
  {
    return compareIPAddresses(lhs, rhs);
  }

  void testCollectLocalBrainCandidateAddresses(Vector<IPAddress>& localAddresses) const
  {
    collectLocalBrainCandidateAddresses(localAddresses);
  }

  void testRefreshLocalBrainPeerAddresses(void)
  {
    refreshLocalBrainPeerAddresses();
  }

  bool testLocalBrainAddressMatches(const IPAddress& address) const
  {
    return localBrainAddressMatches(address);
  }

  bool testClusterMachineMatchesThisBrain(const ClusterMachine& machine) const
  {
    return clusterMachineMatchesThisBrain(machine);
  }

  bool testResolveLocalBrainPeerAddressFromIaaS(void)
  {
    return resolveLocalBrainPeerAddressFromIaaS();
  }

  BrainView *testFindBrainViewByPeerAddresses(const Vector<ClusterMachinePeerAddress>& addresses) const
  {
    return findBrainViewByPeerAddresses(addresses);
  }

  static bool testMachineAddressMatchesLiteral(const String& candidate, const IPAddress& address, const String *addressText = nullptr)
  {
    return machineAddressMatchesLiteral(candidate, address, addressText);
  }

  bool testMachineMatchesPeerAddress(const Machine *machine, const IPAddress& address, const String *addressText = nullptr) const
  {
    return machineMatchesPeerAddress(machine, address, addressText);
  }

  void testQueueLocalPeerAddressCandidates(BrainView *brain)
  {
    queueLocalPeerAddressCandidates(brain);
  }

  void testSynchronizeBrainUUIDToMachine(BrainView *brain)
  {
    synchronizeBrainUUIDToMachine(brain);
  }

  void testBrainHandler(BrainView *brain, Message *message)
  {
    brainHandler(brain, message);
  }

  uint128_t testGetExistingMasterUUID(void) const
  {
    return getExistingMasterUUID();
  }

  void pushSpinApplicationProgressToMothership(ApplicationDeployment *deployment, const String& message) override
  {
    (void)deployment;
    (void)message;
  }

  void spinApplicationFailed(ApplicationDeployment *deployment, const String& message) override
  {
    (void)deployment;
    (void)message;
  }

  bool loadAuthoritativeClusterTopology(ClusterTopology& topology) const override
  {
    if (haveStoredTopology == false)
    {
      topology = {};
      return false;
    }

    topology = storedTopology;
    return true;
  }

  bool persistAuthoritativeClusterTopology(const ClusterTopology& topology) override
  {
    if (persistTopologyShouldFail)
    {
      return false;
    }

    storedTopology = topology;
    haveStoredTopology = true;
    return true;
  }
};

class NoopBrainIaaS final : public BrainIaaS {
public:

  bool bgpEnabled = false;
  bool shouldResolveLocalPeerAddress = false;
  IPAddress resolvedLocalPeerAddress = {};
  String resolvedLocalPeerAddressText = {};

  void boot(void) override {}

  void spinMachines(CoroutineStack *coro, MachineLifetime lifetime, const MachineConfig& config, uint32_t count, bytell_hash_set<Machine *>& newMachines, String& error) override
  {
    (void)coro;
    (void)lifetime;
    (void)config;
    (void)count;
    (void)newMachines;
    error.clear();
  }

  void getMachines(CoroutineStack *coro, const String& metro, bytell_hash_set<Machine *>& machines, String& failure) override
  {
    (void)coro;
    (void)metro;
    (void)machines;
  }

  void getBrains(CoroutineStack *coro, uint128_t selfUUID, bool& selfIsBrain, bytell_hash_set<BrainView *>& brains, String& failure) override
  {
    (void)coro;
    (void)selfUUID;
    (void)brains;
    selfIsBrain = false;
  }

  void hardRebootMachine(CoroutineStack *coro, const String& cloudID, String& failure) override
  {
    (void)coro;
    (void)cloudID;
    failure.clear();
  }

  void reportHardwareFailure(uint128_t uuid, const String& report) override
  {
    (void)uuid;
    (void)report;
  }

  void checkForSpotTerminations(CoroutineStack *coro, Vector<String>& decommissionedIDs) override
  {
    (void)coro;
    (void)decommissionedIDs;
  }

  void destroyMachine(CoroutineStack *coro, const String& cloudID, String& failure) override
  {
    (void)coro;
    (void)cloudID;
    failure.clear();
  }

  uint32_t supportedMachineKindsMask() const override
  {
    return 0;
  }

  bool bgpEnabledForEnvironment(void) const override
  {
    return bgpEnabled;
  }

  bool resolveLocalBrainPeerAddress(IPAddress& address, String& addressText) const override
  {
    if (shouldResolveLocalPeerAddress == false)
    {
      address = {};
      addressText.clear();
      return false;
    }

    address = resolvedLocalPeerAddress;
    addressText = resolvedLocalPeerAddressText;
    return true;
  }
};

static ClusterMachine makeBrainMachine(const String& address, bool usePublicAddress, uint128_t uuid)
{
  ClusterMachine machine = {};
  machine.source = ClusterMachineSource::adopted;
  machine.backing = ClusterMachineBacking::owned;
  machine.lifetime = MachineLifetime::owned;
  machine.isBrain = true;
  machine.uuid = uuid;
  machine.creationTimeMs = 1;

  if (usePublicAddress)
  {
    prodigyAppendUniqueClusterMachineAddress(machine.addresses.publicAddresses, address);
  }
  else
  {
    prodigyAppendUniqueClusterMachineAddress(machine.addresses.privateAddresses, address);
  }

  return machine;
}

static ClusterMachine makeMultihomedBrainMachine(uint128_t uuid, std::initializer_list<std::pair<const char *, uint8_t>> addresses)
{
  ClusterMachine machine = {};
  Vector<ClusterMachinePeerAddress> machineCandidates = {};
  machine.source = ClusterMachineSource::adopted;
  machine.backing = ClusterMachineBacking::owned;
  machine.lifetime = MachineLifetime::owned;
  machine.isBrain = true;
  machine.uuid = uuid;
  machine.creationTimeMs = 1;

  for (const auto& [address, cidr] : addresses)
  {
    ClusterMachinePeerAddress candidate = {};
    candidate.address.assign(address);
    candidate.cidr = cidr;
    prodigyAppendUniqueClusterMachinePeerAddress(machineCandidates, candidate);
  }
  prodigyAssignClusterMachineAddressesFromPeerCandidates(machine.addresses, machineCandidates);

  return machine;
}

static BrainView *firstBrainPeer(const TestBrain& brain)
{
  for (BrainView *candidate : brain.brains)
  {
    if (candidate != nullptr)
    {
      return candidate;
    }
  }

  return nullptr;
}

static Machine *findMachineByUUID(const TestBrain& brain, uint128_t uuid)
{
  auto it = brain.machinesByUUID.find(uuid);
  if (it == brain.machinesByUUID.end())
  {
    return nullptr;
  }

  return it->second;
}

static uint128_t makePeerTrackingKey(IPAddress address)
{
  if (address.isNull())
  {
    return 0;
  }

  if (address.is6 == false)
  {
    address = address.create4in6();
  }

  uint128_t key = 0;
  memcpy(&key, address.v6, sizeof(key));
  return key;
}

template <typename Handler>
static void forEachMessageInBuffer(String& buffer, Handler&& handler)
{
  uint8_t *cursor = buffer.data();
  uint8_t *end = buffer.data() + buffer.size();

  while (cursor < end)
  {
    Message *message = reinterpret_cast<Message *>(cursor);
    if (message->size == 0)
    {
      break;
    }

    handler(message);
    cursor += message->size;
  }
}

int main(void)
{
  if (ContainerStoreTestRoot::install() == false) return EXIT_FAILURE;
  TestSuite suite;
  bool createdRing = false;
  if (Ring::getRingFD() <= 0)
  {
    Ring::createRing(8, 8, 32, 32, -1, -1, 0);
    createdRing = true;
  }

  TestNeuron neuron = {};
  neuron.uuid = 0x111;
  thisNeuron = &neuron;

  {
    Vector<ClusterMachinePeerAddress> discovered = {};
    discovered.push_back(ClusterMachinePeerAddress {"10.0.2.15"_ctv, 24, "10.0.2.2"_ctv});

    ClusterMachine firstExplicit = {};
    prodigyAppendUniqueClusterMachineAddress(firstExplicit.addresses.privateAddresses, "fd72:6e61:6d65:1::10"_ctv, 64, "fd72:6e61:6d65:1::1"_ctv);
    ClusterMachine secondExplicit = {};
    prodigyAppendUniqueClusterMachineAddress(secondExplicit.addresses.privateAddresses, "fd72:6e61:6d65:2::10"_ctv, 64, "fd72:6e61:6d65:2::1"_ctv);

    suite.expect(prodigyAdoptProbedMachinePeerAddressesIfUnspecified(firstExplicit, discovered) == false,
                 "adopted_explicit_ipv6_keeps_peer_authority");
    suite.expect(prodigyAdoptProbedMachinePeerAddressesIfUnspecified(secondExplicit, discovered) == false,
                 "adopted_distinct_ipv6_keeps_peer_authority");
    suite.expect(firstExplicit.peerAddresses.empty() && secondExplicit.peerAddresses.empty(),
                 "adopted_explicit_ipv6_does_not_import_duplicate_nat_peer");
    suite.expect(firstExplicit.addresses.privateAddresses.size() == 1 &&
                 firstExplicit.addresses.privateAddresses[0].address.equals("fd72:6e61:6d65:1::10"_ctv) &&
                 firstExplicit.addresses.privateAddresses[0].cidr == 64 &&
                 firstExplicit.addresses.privateAddresses[0].gateway.equals("fd72:6e61:6d65:1::1"_ctv),
                 "adopted_explicit_ipv6_retains_first_address_prefix_and_gateway");
    suite.expect(secondExplicit.addresses.privateAddresses.size() == 1 &&
                 secondExplicit.addresses.privateAddresses[0].address.equals("fd72:6e61:6d65:2::10"_ctv) &&
                 secondExplicit.addresses.privateAddresses[0].cidr == 64 &&
                 secondExplicit.addresses.privateAddresses[0].gateway.equals("fd72:6e61:6d65:2::1"_ctv),
                 "adopted_explicit_ipv6_retains_second_address_prefix_and_gateway");
    suite.expect(firstExplicit.sameIdentityAs(secondExplicit) == false,
                 "adopted_distinct_ipv6_does_not_conflict_after_duplicate_nat_probe");

    ClusterMachine addressless = {};
    suite.expect(prodigyAdoptProbedMachinePeerAddressesIfUnspecified(addressless, discovered),
                 "adopted_addressless_discovers_peer_authority");
    suite.expect(addressless.peerAddresses.size() == 1 && addressless.peerAddresses[0].address.equals("10.0.2.15"_ctv),
                 "adopted_addressless_retains_discovered_peer");
    suite.expect(addressless.addresses.privateAddresses.size() == 1 && addressless.addresses.privateAddresses[0].address.equals("10.0.2.15"_ctv),
                 "adopted_addressless_derives_private_address");
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    suite.expect(TestBrain::testCompareIPAddresses(IPAddress("10.0.0.1", false), IPAddress("fd00:10::1", true)) < 0, "compare_ip_addresses_orders_ipv4_before_ipv6");
    suite.expect(TestBrain::testCompareIPAddresses(IPAddress("fd00:10::1", true), IPAddress("10.0.0.1", false)) > 0, "compare_ip_addresses_orders_ipv6_after_ipv4");
    suite.expect(TestBrain::testCompareIPAddresses(IPAddress("10.0.0.1", false), IPAddress("10.0.0.2", false)) < 0, "compare_ip_addresses_orders_ipv4_numerically");
    suite.expect(TestBrain::testCompareIPAddresses(IPAddress("10.0.0.2", false), IPAddress("10.0.0.1", false)) > 0, "compare_ip_addresses_orders_ipv4_reverse");
    suite.expect(TestBrain::testCompareIPAddresses(IPAddress("fd00:10::1", true), IPAddress("fd00:10::1", true)) == 0, "compare_ip_addresses_accepts_equal_ipv6_literals");

    const String exactText = "brain-peer"_ctv;
    suite.expect(TestBrain::testMachineAddressMatchesLiteral(""_ctv, IPAddress("fd00:10::20", true)) == false, "machine_address_matches_literal_rejects_empty_candidate");
    suite.expect(TestBrain::testMachineAddressMatchesLiteral("not-an-ip"_ctv, IPAddress("fd00:10::20", true), &exactText) == false, "machine_address_matches_literal_rejects_invalid_candidate");
    suite.expect(TestBrain::testMachineAddressMatchesLiteral(exactText, IPAddress("fd00:10::20", true), &exactText), "machine_address_matches_literal_accepts_exact_text_match");
    suite.expect(TestBrain::testMachineAddressMatchesLiteral("fd00:10::20"_ctv, IPAddress("fd00:10::20", true)), "machine_address_matches_literal_accepts_parseable_match");

    Machine machine = {};
    machine.privateAddress = "fd00:10::20"_ctv;
    machine.publicAddress = "2001:db8::20"_ctv;
    suite.expect(brain.testMachineMatchesPeerAddress(nullptr, IPAddress("fd00:10::20", true)) == false, "machine_matches_peer_address_rejects_null_machine");
    suite.expect(brain.testMachineMatchesPeerAddress(&machine, IPAddress()) == false, "machine_matches_peer_address_rejects_null_address");
    suite.expect(brain.testMachineMatchesPeerAddress(&machine, IPAddress("fd00:10::20", true)), "machine_matches_peer_address_accepts_private_address_match");
    suite.expect(brain.testMachineMatchesPeerAddress(&machine, IPAddress("2001:db8::20", true), &machine.publicAddress), "machine_matches_peer_address_accepts_exact_text_match");
    suite.expect(brain.testMachineMatchesPeerAddress(&machine, IPAddress("fd00:10::21", true)) == false, "machine_matches_peer_address_rejects_missing_candidate");

    BrainView byAddress = {};
    byAddress.uuid = 0x681;
    byAddress.peerAddress = IPAddress("fd00:10::41", true);

    BrainView byCandidate = {};
    byCandidate.uuid = 0x682;
    ClusterMachinePeerAddress invalidCandidate = {};
    invalidCandidate.address.assign("not-an-ip"_ctv);
    ClusterMachinePeerAddress validCandidate = {};
    validCandidate.address.assign("fd00:10::42"_ctv);
    byCandidate.peerAddresses.push_back(invalidCandidate);
    byCandidate.peerAddresses.push_back(validCandidate);

    brain.brains.insert(&byAddress);
    brain.brains.insert(&byCandidate);

    Vector<ClusterMachinePeerAddress> lookupCandidates = {};
    lookupCandidates.push_back(invalidCandidate);
    ClusterMachinePeerAddress missingCandidate = {};
    missingCandidate.address.assign("fd00:10::99"_ctv);
    lookupCandidates.push_back(missingCandidate);
    lookupCandidates.push_back(validCandidate);

    suite.expect(brain.testFindBrainViewByPeerAddresses(lookupCandidates) == &byCandidate, "find_brain_view_by_peer_addresses_skips_invalid_candidates");
    suite.expect(brain.testFindBrainViewByPeerAddresses(Vector<ClusterMachinePeerAddress> {}) == nullptr, "find_brain_view_by_peer_addresses_returns_null_for_empty_input");
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView inactivePeer = {};
    inactivePeer.connected = false;
    inactivePeer.isFixedFile = true;
    inactivePeer.fslot = 31;
    brain.localBrainPeerAddresses.push_back(ClusterMachinePeerAddress {"fd00:10::91"_ctv, 64});
    brain.testQueueLocalPeerAddressCandidates(&inactivePeer);
    suite.expect(inactivePeer.pendingSend == false, "queue_local_peer_candidates_rejects_inactive_peer");
    suite.expect(inactivePeer.wBuffer.empty(), "queue_local_peer_candidates_leaves_inactive_peer_buffer_empty");

    BrainView missingLocalCandidatesPeer = {};
    missingLocalCandidatesPeer.connected = true;
    missingLocalCandidatesPeer.isFixedFile = true;
    missingLocalCandidatesPeer.fslot = 32;
    brain.localBrainPeerAddresses.clear();
    brain.localBrainPeerAddress = {};
    brain.localBrainPeerAddressText.clear();
    NeuronBase *savedNeuron = thisNeuron;
    thisNeuron = nullptr;
    brain.testQueueLocalPeerAddressCandidates(&missingLocalCandidatesPeer);
    thisNeuron = savedNeuron;
    suite.expect(missingLocalCandidatesPeer.pendingSend == false, "queue_local_peer_candidates_rejects_missing_local_candidates");
    suite.expect(missingLocalCandidatesPeer.wBuffer.empty(), "queue_local_peer_candidates_keeps_missing_local_candidates_buffer_empty");

    BrainView activePeer = {};
    activePeer.connected = true;
    brain.localBrainPeerAddresses.push_back(ClusterMachinePeerAddress {"fd00:10::92"_ctv, 64});
    brain.localBrainPeerAddresses.push_back(ClusterMachinePeerAddress {"2001:db8::92"_ctv, 64});
    ScopedSocketPair activeSockets = {};
    if (activeSockets.create(suite, "queue_local_peer_candidates_creates_active_socketpair"))
    {
      activePeer.isFixedFile = true;
      activePeer.fslot = activeSockets.adoptLeftIntoFixedFileSlot();
      suite.expect(activePeer.fslot >= 0, "queue_local_peer_candidates_adopts_fixed_slot");
      if (activePeer.fslot >= 0)
      {
        brain.testQueueLocalPeerAddressCandidates(&activePeer);
        suite.expect(activePeer.wBuffer.size() >= Message::headerBytes, "queue_local_peer_candidates_serializes_message_for_active_peer");
        if (activePeer.wBuffer.size() >= Message::headerBytes)
        {
          auto *message = reinterpret_cast<Message *>(activePeer.wBuffer.data());
          suite.expect(message->topic == static_cast<uint16_t>(BrainTopic::peerAddressCandidates), "queue_local_peer_candidates_uses_peer_candidate_topic");
          suite.expect(message->payloadSize() > 0, "queue_local_peer_candidates_serializes_candidates");
        }
      }
    }
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView peer = {};
    Machine machine = {};
    peer.machine = &machine;

    const String invalidSerialized = "not-bitsery"_ctv;
    String invalidBuffer = {};
    Message::construct(invalidBuffer, BrainTopic::peerAddressCandidates, invalidSerialized);
    brain.testBrainHandler(&peer, reinterpret_cast<Message *>(invalidBuffer.data()));
    suite.expect(peer.peerAddresses.empty(), "peer_address_candidates_handler_ignores_invalid_payload");
    suite.expect(machine.privateAddress.empty(), "peer_address_candidates_handler_keeps_machine_state_on_invalid_payload");

    Vector<ClusterMachinePeerAddress> candidates = {};
    candidates.push_back(ClusterMachinePeerAddress {"fd00:10::93"_ctv, 64});
    candidates.push_back(ClusterMachinePeerAddress {"2001:db8::93"_ctv, 64});
    String serializedCandidates = {};
    BitseryEngine::serialize(serializedCandidates, candidates);
    String validBuffer = {};
    Message::construct(validBuffer, BrainTopic::peerAddressCandidates, serializedCandidates);
    brain.testBrainHandler(&peer, reinterpret_cast<Message *>(validBuffer.data()));
    suite.expect(peer.peerAddresses.size() == 2, "peer_address_candidates_handler_applies_valid_payload");
    suite.expect(peer.peerAddressText == "fd00:10::93"_ctv, "peer_address_candidates_handler_prefers_first_valid_candidate");
    suite.expect(machine.privateAddress == "fd00:10::93"_ctv, "peer_address_candidates_handler_updates_machine_private_address");
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    neuron.private4 = {};

    brain.localBrainPeerAddresses.push_back(ClusterMachinePeerAddress {"fd00:10::10"_ctv, 64});
    BrainView peerByText = {};
    peerByText.peerAddressText.assign("fd00:10::29"_ctv);
    suite.expect(brain.shouldWeConnectToBrain(&peerByText), "should_we_connect_to_brain_uses_peer_address_text_fallback");

    brain.localBrainPeerAddresses.clear();
    brain.localBrainPeerAddresses.push_back(ClusterMachinePeerAddress {"fd00:10::40"_ctv, 64});
    BrainView peerByAddress = {};
    peerByAddress.peerAddress = IPAddress("fd00:10::20", true);
    suite.expect(brain.shouldWeConnectToBrain(&peerByAddress) == false, "should_we_connect_to_brain_uses_peer_address_fallback");

    brain.localBrainPeerAddresses.clear();
    brain.localBrainPeerAddresses.push_back(ClusterMachinePeerAddress {"10.0.0.10"_ctv, 24});
    BrainView peerByPrivate4 = {};
    peerByPrivate4.private4 = IPAddress("10.0.0.20", false).v4;
    suite.expect(brain.shouldWeConnectToBrain(&peerByPrivate4), "should_we_connect_to_brain_uses_private4_fallback");

    brain.localBrainPeerAddresses.clear();
    ClusterMachinePeerAddress invalidLocalCandidate = {};
    invalidLocalCandidate.address.assign("not-an-ip"_ctv);
    brain.localBrainPeerAddresses.push_back(invalidLocalCandidate);
    brain.localBrainPeerAddress = IPAddress("fd00:10::10", true);
    brain.localBrainPeerAddressText = "fd00:10::10"_ctv;
    BrainView peerByInvalidCandidates = {};
    ClusterMachinePeerAddress invalidPeerCandidate = {};
    invalidPeerCandidate.address.assign("still-not-an-ip"_ctv);
    peerByInvalidCandidates.peerAddresses.push_back(invalidPeerCandidate);
    peerByInvalidCandidates.peerAddress = IPAddress("fd00:10::20", true);
    suite.expect(brain.shouldWeConnectToBrain(&peerByInvalidCandidates), "should_we_connect_to_brain_falls_back_after_invalid_candidates");

    brain.localBrainPeerAddresses.clear();
    brain.localBrainPeerAddresses.push_back(invalidLocalCandidate);
    brain.localBrainPeerAddress = {};
    brain.localBrainPeerAddressText.clear();
    neuron.private4 = {};
    BrainView peerByUUID = {};
    peerByUUID.uuid = neuron.uuid + 1;
    suite.expect(brain.shouldWeConnectToBrain(&peerByUUID), "should_we_connect_to_brain_falls_back_to_uuid_order");
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    Vector<ClusterMachinePeerAddress> candidates = {};
    ClusterMachinePeerAddress valid = {};
    valid.address.assign("fd00:10::55"_ctv);
    valid.cidr = 64;
    candidates.push_back(valid);

    suite.expect(brain.updateBrainPeerAddressCandidates(nullptr, candidates) == false, "update_peer_candidates_rejects_null_brain");
    BrainView emptyPeer = {};
    Vector<ClusterMachinePeerAddress> emptyCandidates = {};
    suite.expect(brain.updateBrainPeerAddressCandidates(&emptyPeer, emptyCandidates) == false, "update_peer_candidates_rejects_empty_input");

    BrainView invalidOnlyPeer = {};
    Vector<ClusterMachinePeerAddress> invalidOnly = {};
    ClusterMachinePeerAddress invalid = {};
    invalid.address.assign(""_ctv);
    invalidOnly.push_back(invalid);
    suite.expect(brain.updateBrainPeerAddressCandidates(&invalidOnlyPeer, invalidOnly) == false, "update_peer_candidates_rejects_unusable_candidates");

    BrainView unchangedPeer = {};
    unchangedPeer.peerAddresses = candidates;
    suite.expect(brain.updateBrainPeerAddressCandidates(&unchangedPeer, candidates) == false, "update_peer_candidates_rejects_unchanged_candidates");

    BrainView runtimePeer = {};
    Machine runtimeMachine = {};
    runtimePeer.machine = &runtimeMachine;
    suite.expect(brain.updateBrainPeerAddressCandidates(&runtimePeer, candidates), "update_peer_candidates_updates_runtime_machine_without_master");
    suite.expect(runtimeMachine.peerAddresses.size() == 1, "update_peer_candidates_updates_runtime_machine_candidates");
    suite.expect(runtimeMachine.privateAddress == "fd00:10::55"_ctv, "update_peer_candidates_updates_runtime_machine_private_address");

    TestBrain masterBrain = {};
    masterBrain.iaas = new NoopBrainIaaS();
    masterBrain.weAreMaster = true;
    BrainView masterPeer = {};
    suite.expect(masterBrain.updateBrainPeerAddressCandidates(&masterPeer, candidates), "update_peer_candidates_master_without_stored_topology_returns_true");
  }

  {
    constexpr uint32_t sharedSlirpPrivate4 = 0x0a00020f;

    BrainView explicitPeer = {};
    explicitPeer.private4 = sharedSlirpPrivate4;
    explicitPeer.peerAddress = IPAddress("fd72:6e61:6d65:2::11", true);
    explicitPeer.peerAddressText.assign("fd72:6e61:6d65:2::11"_ctv);
    explicitPeer.peerAddresses.push_back(ClusterMachinePeerAddress {"fd72:6e61:6d65:2::11"_ctv, 64});

    Machine conflictingMachine = {};
    conflictingMachine.isBrain = true;
    conflictingMachine.private4 = sharedSlirpPrivate4;
    conflictingMachine.peerAddresses.push_back(ClusterMachinePeerAddress {"fd72:6e61:6d65:2::10"_ctv, 64});

    RingDispatcher dispatcher(false);
    RingDispatcher *previousDispatcher = RingDispatcher::dispatcher;
    RingDispatcher::dispatcher = &dispatcher;
    {
      TestBrain brain = {};
      brain.brains.insert(&explicitPeer);
      brain.finishMachineConfig(&conflictingMachine);
      suite.expect(conflictingMachine.brain == nullptr,
                   "finish_machine_config_does_not_link_distinct_explicit_ipv6_with_shared_slirp_private4");
      suite.expect(explicitPeer.machine == nullptr,
                   "finish_machine_config_keeps_distinct_explicit_peer_unlinked");
    }
    RingDispatcher::dispatcher = previousDispatcher;

    BrainView zeroPrivate4Peer = {};
    zeroPrivate4Peer.peerAddress = IPAddress("fd72:6e61:6d65:2::11", true);
    zeroPrivate4Peer.peerAddressText.assign("fd72:6e61:6d65:2::11"_ctv);
    zeroPrivate4Peer.peerAddresses.push_back(ClusterMachinePeerAddress {"fd72:6e61:6d65:2::11"_ctv, 64});

    Machine zeroPrivate4Machine = {};
    zeroPrivate4Machine.isBrain = true;
    zeroPrivate4Machine.peerAddresses.push_back(ClusterMachinePeerAddress {"fd72:6e61:6d65:2::10"_ctv, 64});

    previousDispatcher = RingDispatcher::dispatcher;
    RingDispatcher::dispatcher = &dispatcher;
    {
      TestBrain brain = {};
      brain.brains.insert(&zeroPrivate4Peer);
      brain.finishMachineConfig(&zeroPrivate4Machine);
      suite.expect(zeroPrivate4Machine.brain == nullptr,
                   "finish_machine_config_does_not_link_distinct_explicit_ipv6_with_zero_private4");
      suite.expect(zeroPrivate4Peer.machine == nullptr,
                   "finish_machine_config_keeps_zero_private4_explicit_peer_unlinked");
    }
    RingDispatcher::dispatcher = previousDispatcher;

    conflictingMachine.brain = nullptr;
    explicitPeer.machine = nullptr;

    Machine matchingMachine = {};
    matchingMachine.isBrain = true;
    matchingMachine.private4 = sharedSlirpPrivate4;
    matchingMachine.peerAddresses.push_back(ClusterMachinePeerAddress {"fd72:6e61:6d65:2::11"_ctv, 64});

    {
      TestBrain brain = {};
      brain.brains.insert(&explicitPeer);
      brain.linkBrainViewToMachine(&conflictingMachine);
      suite.expect(conflictingMachine.brain == nullptr,
                   "relink_does_not_link_distinct_explicit_ipv6_with_shared_slirp_private4");
      brain.linkBrainViewToMachine(&matchingMachine);
      suite.expect(matchingMachine.brain == &explicitPeer,
                   "relink_matches_explicit_ipv6_before_private4");
      suite.expect(explicitPeer.machine == &matchingMachine,
                   "relink_records_matching_explicit_ipv6_peer");
    }

    BrainView addresslessPeer = {};
    addresslessPeer.private4 = sharedSlirpPrivate4;
    Machine addresslessMachine = {};
    addresslessMachine.isBrain = true;
    addresslessMachine.private4 = sharedSlirpPrivate4;
    previousDispatcher = RingDispatcher::dispatcher;
    RingDispatcher::dispatcher = &dispatcher;
    {
      TestBrain brain = {};
      brain.brains.insert(&addresslessPeer);
      brain.finishMachineConfig(&addresslessMachine);
      suite.expect(addresslessMachine.brain == &addresslessPeer,
                   "finish_machine_config_preserves_addressless_private4_fallback");
    }
    RingDispatcher::dispatcher = previousDispatcher;
  }

  {
    const uint32_t sharedSlirpPrivate4 = IPAddress("10.0.2.15", false).v4;
    constexpr uint128_t brain2UUID = 0x702;
    constexpr uint128_t brain3UUID = 0x703;

    Machine brain2Machine = {};
    brain2Machine.isBrain = true;
    brain2Machine.uuid = brain2UUID;
    brain2Machine.private4 = sharedSlirpPrivate4;
    brain2Machine.peerAddresses.push_back(ClusterMachinePeerAddress {"2001:db8:702::10"_ctv, 64});

    Machine brain3Machine = {};
    brain3Machine.isBrain = true;
    brain3Machine.uuid = brain3UUID;
    brain3Machine.private4 = sharedSlirpPrivate4;
    brain3Machine.peerAddresses.push_back(ClusterMachinePeerAddress {"10.0.2.15"_ctv, 24});
    brain3Machine.peerAddresses.push_back(ClusterMachinePeerAddress {"2001:db8:702::11"_ctv, 64});

    // Both views begin with valid topology data. The first Brain2 candidate is
    // shared SLIRP IPv4, which belongs only to Brain3's explicit peer set.
    BrainView brain2View = {};
    brain2View.uuid = brain2UUID;
    brain2View.private4 = sharedSlirpPrivate4;
    brain2View.peerAddresses.push_back(ClusterMachinePeerAddress {"10.0.2.15"_ctv, 24});
    brain2View.peerAddresses.push_back(ClusterMachinePeerAddress {"2001:db8:702::10"_ctv, 64});

    BrainView brain3View = {};
    brain3View.uuid = brain3UUID;
    brain3View.private4 = sharedSlirpPrivate4;
    brain3View.peerAddresses = brain3Machine.peerAddresses;
    brain3View.machine = &brain3Machine;
    brain3Machine.brain = &brain3View;

    TestBrain brain = {};
    brain.machines.insert(&brain2Machine);
    brain.machines.insert(&brain3Machine);
    brain.machinesByUUID.insert_or_assign(brain2UUID, &brain2Machine);
    brain.machinesByUUID.insert_or_assign(brain3UUID, &brain3Machine);
    brain.brains.insert(&brain2View);
    brain.brains.insert(&brain3View);
    suite.expect(brain.testBrainViewMatchesMachineIdentity(brain2View, brain3Machine) == false,
                 "known_brain_uuid_mismatch_rejects_shared_peer_identity");
    suite.expect(brain.testBrainViewMatchesMachineIdentity(brain2View, brain2Machine),
                 "known_brain_uuid_match_accepts_authoritative_identity");
    brain2View.uuid = 0;
    suite.expect(brain.testBrainViewMatchesMachineIdentity(brain2View, brain3Machine),
                 "unknown_brain_uuid_preserves_peer_identity_fallback");
    brain2View.uuid = brain2UUID;
    brain.testSynchronizeBrainUUIDToMachine(&brain2View);

    suite.expect(brain2View.machine == &brain2Machine && brain2Machine.brain == &brain2View &&
                     brain2Machine.peerAddresses[0].address == "2001:db8:702::10"_ctv,
                 "known_brain_uuid_synchronizes_to_own_ipv6_machine_before_shared_peer_fallback");
    suite.expect(brain3View.machine == &brain3Machine && brain3Machine.brain == &brain3View &&
                     brain3Machine.peerAddresses[1].address == "2001:db8:702::11"_ctv,
                 "known_brain_uuid_sync_preserves_other_shared_slirp_machine_association");
    suite.expect(brain.machinesByUUID.find(brain2UUID) != brain.machinesByUUID.end() &&
                     brain.machinesByUUID.find(brain2UUID)->second == &brain2Machine &&
                     brain.machinesByUUID.find(brain3UUID) != brain.machinesByUUID.end() &&
                     brain.machinesByUUID.find(brain3UUID)->second == &brain3Machine,
                 "known_brain_uuid_sync_preserves_both_identity_indexes");

    // A stale pre-existing view link must also resolve through the known UUID,
    // rather than reassigning the currently bound Brain3 Machine.
    brain2View.machine = &brain3Machine;
    brain3Machine.brain = &brain2View;
    brain.testSynchronizeBrainUUIDToMachine(&brain2View);
    suite.expect(brain2View.machine == &brain2Machine && brain2Machine.brain == &brain2View &&
                     brain3View.machine == &brain3Machine && brain3Machine.brain == &brain3View,
                 "known_brain_uuid_sync_replaces_stale_bound_other_machine");
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    Vector<IPAddress> localAddresses = {};
    localAddresses.push_back(IPAddress("fd00:10::99", true));
    NeuronBase *savedNeuron = thisNeuron;
    thisNeuron = nullptr;
    brain.testCollectLocalBrainCandidateAddresses(localAddresses);
    suite.expect(localAddresses.empty(), "collect_local_brain_candidate_addresses_clears_output_without_local_neuron");
    suite.expect(brain.testLocalBrainAddressMatches(IPAddress("fd00:10::99", true)) == false, "local_brain_address_matches_rejects_when_local_neuron_missing");

    brain.localBrainPeerAddresses.push_back(ClusterMachinePeerAddress {"fd00:10::77"_ctv, 64});
    brain.testRefreshLocalBrainPeerAddresses();
    suite.expect(brain.localBrainPeerAddresses.empty(), "refresh_local_brain_peer_addresses_clears_candidates_without_local_neuron");
    thisNeuron = savedNeuron;
  }

  {
    TestBrain brain = {};
    suite.expect(brain.testResolveLocalBrainPeerAddressFromIaaS() == false, "resolve_local_brain_peer_address_from_iaas_rejects_missing_iaas");

    auto *iaas = new NoopBrainIaaS();
    brain.iaas = iaas;
    suite.expect(brain.testResolveLocalBrainPeerAddressFromIaaS() == false, "resolve_local_brain_peer_address_from_iaas_rejects_unconfigured_iaas");
  }

  {
    IPAddress savedPrivate4 = neuron.private4;
    neuron.private4 = IPAddress("10.0.2.15", false);

    auto makeSharedSlirpBrain = [&](uint128_t uuid, const char *peerAddress) {
      ClusterMachine machine = {};
      machine.source = ClusterMachineSource::adopted;
      machine.backing = ClusterMachineBacking::owned;
      machine.lifetime = MachineLifetime::owned;
      machine.isBrain = true;
      machine.uuid = uuid;
      machine.creationTimeMs = 1;
      machine.peerAddresses.push_back(ClusterMachinePeerAddress {peerAddress, 64});
      prodigyAppendUniqueClusterMachineAddress(machine.addresses.privateAddresses, "10.0.2.15"_ctv, 24, "10.0.2.2"_ctv);
      prodigyAppendUniqueClusterMachineAddress(machine.addresses.privateAddresses, peerAddress, 64);
      return machine;
    };

    ClusterTopology topology = {};
    topology.machines.push_back(makeSharedSlirpBrain(0x101, "2001:db8:101::10"));
    topology.machines.push_back(makeSharedSlirpBrain(neuron.uuid, "2001:db8:102::10"));
    topology.machines.push_back(makeSharedSlirpBrain(0x301, "2001:db8:102::11"));

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    suite.expect(brain.testClusterMachineMatchesThisBrain(topology.machines[0]) == false,
                 "explicit_ipv6_peer_identity_rejects_shared_slirp_ipv4_other_brain");
    suite.expect(brain.testClusterMachineMatchesThisBrain(topology.machines[1]),
                 "explicit_ipv6_peer_identity_accepts_matching_uuid");
    suite.expect(brain.testClusterMachineMatchesThisBrain(topology.machines[2]) == false,
                 "explicit_ipv6_peer_identity_rejects_shared_slirp_ipv4_second_other_brain");
    suite.expect(brain.restoreBrainsFromClusterTopology(topology), "restore_shared_slirp_explicit_ipv6_topology");
    suite.expect(brain.brains.size() == 2, "restore_shared_slirp_explicit_ipv6_restores_two_peers");

    uint32_t outboundConnectors = 0;
    for (BrainView *peer : brain.brains)
    {
      if (peer && brain.shouldWeConnectToBrain(peer))
      {
        outboundConnectors += 1;
      }
    }
    suite.expect(outboundConnectors == 1, "restore_shared_slirp_explicit_ipv6_chooses_one_connector");

    neuron.private4 = savedPrivate4;
  }

  {
    IPAddress savedPrivate4 = neuron.private4;
    neuron.private4 = IPAddress("10.0.2.15", false);

    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.testAdoptLocalBrainPeerAddresses({ClusterMachinePeerAddress {"2001:db8:700::10"_ctv, 64}});

    ClusterTopology topology = {};
    ClusterMachine local = makeMultihomedBrainMachine(neuron.uuid, {
                                                                        {"2001:db8:700::10", 64}
    });
    local.peerAddresses.push_back(ClusterMachinePeerAddress {"2001:db8:700::10"_ctv, 64});
    auto makeRemote = [&](uint128_t uuid, const char *address) {
      ClusterMachine remote = makeMultihomedBrainMachine(uuid, {{"10.0.2.15", 24}, {address, 64}});
      remote.peerAddresses.push_back(ClusterMachinePeerAddress {"10.0.2.15"_ctv, 24});
      remote.peerAddresses.push_back(ClusterMachinePeerAddress {address, 64});
      return remote;
    };
    topology.machines.push_back(std::move(local));
    topology.machines.push_back(makeRemote(0x702, "2001:db8:700::20"));
    topology.machines.push_back(makeRemote(0x703, "2001:db8:700::21"));
    prodigyNormalizeClusterTopologyPeerAddresses(topology);

    suite.expect(brain.restoreBrainsFromClusterTopology(topology), "restore_shared_slirp_mixed_peer_candidates");
    suite.expect(brain.brains.size() == 2 && brain.findBrainViewByUUID(0x702) != nullptr && brain.findBrainViewByUUID(0x703) != nullptr,
                 "shared_slirp_mixed_peers_preserve_distinct_member_uuids");

    // Exercise endpoint selection independently so a restore failure cannot
    // hide the separate connection-address regression.
    brain.testAdoptLocalBrainPeerAddresses({ClusterMachinePeerAddress {"2001:db8:700::10"_ctv, 64}});
    BrainView peer = {};
    brain.adoptBrainPeerAddresses(&peer, topology.machines[1].peerAddresses);
    suite.expect(peer.peerAddresses.size() == 2 && peer.peerAddresses[0].address == "10.0.2.15"_ctv,
                 "shared_slirp_mixed_peer_normalizes_shared_ipv4_first");
    suite.expect(brain.shouldWeConnectToBrain(&peer), "shared_slirp_mixed_peer_preserves_one_connector");
    brain.configureBrainPeerConnectAddress(&peer);
    suite.expect(peer.peerAddressText == "2001:db8:700::20"_ctv,
                 "shared_slirp_mixed_peer_skips_local_private4_target");
    suite.expect(peer.peerAddressIndex == 1,
                 "shared_slirp_mixed_peer_selects_documentation_ipv6_fallback");
    if (peer.fd >= 0)
    {
      close(peer.fd);
      peer.fd = -1;
    }

    Vector<ClusterMachinePeerAddress> neuronLocalCandidates = {};
    neuronLocalCandidates.push_back(ClusterMachinePeerAddress {"2001:db8:703::10"_ctv, 64});

    Machine remoteMachine = {};
    remoteMachine.uuid = 0x702;
    remoteMachine.peerAddresses.push_back(ClusterMachinePeerAddress {"10.0.2.15"_ctv, 24});
    remoteMachine.peerAddresses.push_back(ClusterMachinePeerAddress {"2001:db8:704::10"_ctv, 64});
    prodigyConfigureMachineNeuronEndpoint(remoteMachine, &neuron, &neuronLocalCandidates);

    IPAddress remoteNeuronDestination = {};
    String remoteNeuronDestinationText = {};
    suite.expect(
        prodigySockaddrToIPAddress(remoteMachine.neuron.daddr<struct sockaddr>(), remoteNeuronDestination, &remoteNeuronDestinationText),
        "machine_neuron_endpoint_shared_slirp_reads_remote_destination");
    suite.expect(
        remoteNeuronDestination.is6 && remoteNeuronDestinationText == "2001:db8:704::10"_ctv,
        "machine_neuron_endpoint_shared_slirp_skips_local_private4_for_known_remote");
    IPAddress remoteNeuronSource = {};
    String remoteNeuronSourceText = {};
    suite.expect(
        prodigySockaddrToIPAddress(remoteMachine.neuron.saddr<struct sockaddr>(), remoteNeuronSource, &remoteNeuronSourceText) &&
            remoteNeuronSource.is6 && remoteNeuronSourceText == "2001:db8:703::10"_ctv,
        "machine_neuron_endpoint_shared_slirp_selects_ipv6_source");
    remoteMachine.neuron.close();

    Machine unavailableRemote = {};
    unavailableRemote.uuid = 0x703;
    unavailableRemote.peerAddresses.push_back(ClusterMachinePeerAddress {"10.0.2.15"_ctv, 24});
    unavailableRemote.neuron.setDaddr(neuron.private4, uint16_t(ReservedPorts::neuron));
    prodigyConfigureMachineNeuronEndpoint(unavailableRemote, &neuron, &neuronLocalCandidates);
    suite.expect(unavailableRemote.neuron.daddrLen == 0,
                 "machine_neuron_endpoint_shared_slirp_rejects_local_only_candidates");
    unavailableRemote.neuron.close();

    Machine selfMachine = {};
    selfMachine.uuid = neuron.uuid;
    selfMachine.peerAddresses.push_back(ClusterMachinePeerAddress {"10.0.2.15"_ctv, 24});
    selfMachine.peerAddresses.push_back(ClusterMachinePeerAddress {"2001:db8:703::10"_ctv, 64});
    prodigyConfigureMachineNeuronEndpoint(selfMachine, &neuron, &neuronLocalCandidates);

    IPAddress selfNeuronDestination = {};
    String selfNeuronDestinationText = {};
    suite.expect(
        prodigySockaddrToIPAddress(selfMachine.neuron.daddr<struct sockaddr>(), selfNeuronDestination, &selfNeuronDestinationText),
        "machine_neuron_endpoint_shared_slirp_reads_self_destination");
    suite.expect(
        selfNeuronDestination.is6 == false && selfNeuronDestinationText == "10.0.2.15"_ctv,
        "machine_neuron_endpoint_shared_slirp_preserves_local_self_control");
    selfMachine.neuron.close();

    BrainView fallback = {};
    fallback.peerAddresses.push_back(ClusterMachinePeerAddress {"2001:db8:701::20"_ctv, 64});
    fallback.peerAddresses.push_back(ClusterMachinePeerAddress {"2001:db8:701::21"_ctv, 64});
    brain.configureBrainPeerConnectAddress(&fallback);
    suite.expect(fallback.peerAddressIndex == 0 && fallback.peerAddressText == "2001:db8:701::20"_ctv,
                 "brain_peer_reconnect_initial_candidate_selected");
    if (fallback.fd >= 0)
    {
      close(fallback.fd);
      fallback.fd = -1;
    }
    fallback.isFixedFile = false;
    fallback.fslot = -1;
    fallback.reset();
    brain.configureBrainPeerConnectAddress(&fallback, true);
    suite.expect(fallback.peerAddressIndex == 1 && fallback.peerAddressText == "2001:db8:701::21"_ctv,
                 "brain_peer_reconnect_advances_after_failed_candidate");
    if (fallback.fd >= 0)
    {
      close(fallback.fd);
      fallback.fd = -1;
    }

    BrainView localOnly = {};
    localOnly.peerAddresses.push_back(ClusterMachinePeerAddress {"10.0.2.15"_ctv, 24});
    localOnly.peerAddresses.push_back(ClusterMachinePeerAddress {"2001:db8:700::10"_ctv, 64});
    brain.configureBrainPeerConnectAddress(&localOnly);
    suite.expect(localOnly.peerAddress.isNull() && localOnly.peerAddressText.empty() && localOnly.daddrLen == 0,
                 "brain_peer_local_only_candidates_have_no_destination");
    if (localOnly.fd >= 0)
    {
      close(localOnly.fd);
      localOnly.fd = -1;
    }

    neuron.private4 = savedPrivate4;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    ClusterTopology topology = {};
    topology.machines.push_back(makeBrainMachine("fd00:10::10"_ctv, false, neuron.uuid));
    topology.machines.push_back(makeBrainMachine("fd00:10::29"_ctv, false, 0x222));

    suite.expect(brain.restoreBrainsFromClusterTopology(topology), "restore_ipv6_private_topology");
    suite.expect(brain.localBrainPeerAddress.equals(IPAddress("fd00:10::10", true)), "restore_ipv6_private_self_peer_address");
    suite.expect(brain.brains.size() == 1, "restore_ipv6_private_peer_count");

    BrainView *peer = firstBrainPeer(brain);
    suite.expect(peer != nullptr, "restore_ipv6_private_peer_present");
    if (peer != nullptr)
    {
      suite.expect(peer->peerAddress.equals(IPAddress("fd00:10::29", true)), "restore_ipv6_private_peer_address");
      suite.expect(peer->uuid == 0x222, "restore_ipv6_private_peer_uuid");
      suite.expect(peer->private4 == 0, "restore_ipv6_private_peer_private4_zero");
      suite.expect(brain.shouldWeConnectToBrain(peer), "restore_ipv6_private_connector_order");
    }
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView trackedByPrivate4 = {};
    trackedByPrivate4.uuid = 0x661;
    trackedByPrivate4.private4 = 0x0a000029;

    BrainView ignoredWithPeerText = {};
    ignoredWithPeerText.uuid = 0x662;
    ignoredWithPeerText.private4 = trackedByPrivate4.private4;
    ignoredWithPeerText.peerAddressText.assign("10.0.0.29"_ctv);

    BrainView ignoredWithPeerAddress = {};
    ignoredWithPeerAddress.uuid = 0x663;
    ignoredWithPeerAddress.private4 = trackedByPrivate4.private4;
    ignoredWithPeerAddress.peerAddress = IPAddress("fd00:10::29", true);

    brain.brains.insert(&trackedByPrivate4);
    brain.brains.insert(&ignoredWithPeerText);
    brain.brains.insert(&ignoredWithPeerAddress);

    suite.expect(brain.testUpdateSelfPeerTrackingKey(nullptr) == 0, "update_self_peer_tracking_key_null_brain_zero");
    suite.expect(brain.testUpdateSelfPeerTrackingKey(&trackedByPrivate4) == trackedByPrivate4.uuid, "update_self_peer_tracking_key_uuid_before_prefers_private4");
    trackedByPrivate4.uuid = 0;
    suite.expect(brain.testUpdateSelfPeerTrackingKey(&trackedByPrivate4) == uint128_t(trackedByPrivate4.private4), "update_self_peer_tracking_key_prefers_private4");
    trackedByPrivate4.uuid = 0x661;
    suite.expect(brain.testFindBrainViewByPrivate4(trackedByPrivate4.private4) == &trackedByPrivate4, "find_brain_view_by_private4_requires_blank_peer_state");
    suite.expect(brain.testFindBrainViewByPrivate4(0x0a00002a) == nullptr, "find_brain_view_by_private4_returns_null_for_missing_private4");
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView trackedByPeerAddress = {};
    trackedByPeerAddress.uuid = 0x671;
    trackedByPeerAddress.peerAddress = IPAddress("10.0.0.41", false);

    BrainView trackedByPeerCandidates = {};
    trackedByPeerCandidates.uuid = 0x672;
    ClusterMachinePeerAddress invalidCandidate = {};
    invalidCandidate.address.assign("not-an-ip"_ctv);
    ClusterMachinePeerAddress validCandidate = {};
    validCandidate.address.assign("fd00:10::42"_ctv);
    trackedByPeerCandidates.peerAddresses.push_back(invalidCandidate);
    trackedByPeerCandidates.peerAddresses.push_back(validCandidate);

    BrainView trackedByUUID = {};
    trackedByUUID.uuid = 0x673;

    brain.brains.insert(&trackedByPeerAddress);
    brain.brains.insert(&trackedByPeerCandidates);
    brain.brains.insert(&trackedByUUID);

    uint128_t peerAddressKey = makePeerTrackingKey(trackedByPeerAddress.peerAddress);
    suite.expect(brain.testUpdateSelfPeerTrackingKey(&trackedByPeerAddress) == trackedByPeerAddress.uuid, "update_self_peer_tracking_key_uuid_before_uses_peer_address");
    trackedByPeerAddress.uuid = 0;
    suite.expect(brain.testUpdateSelfPeerTrackingKey(&trackedByPeerAddress) == peerAddressKey, "update_self_peer_tracking_key_uses_peer_address");
    trackedByPeerAddress.uuid = 0x671;
    suite.expect(brain.testFindBrainViewByUpdateSelfPeerKey(peerAddressKey) == &trackedByPeerAddress, "find_brain_view_by_update_self_peer_key_matches_peer_address");

    uint128_t candidateKey = makePeerTrackingKey(IPAddress("fd00:10::42", true));
    suite.expect(brain.testUpdateSelfPeerTrackingKey(&trackedByPeerCandidates) == trackedByPeerCandidates.uuid, "update_self_peer_tracking_key_uuid_before_uses_first_parseable_candidate");
    trackedByPeerCandidates.uuid = 0;
    suite.expect(brain.testUpdateSelfPeerTrackingKey(&trackedByPeerCandidates) == candidateKey, "update_self_peer_tracking_key_uses_first_parseable_candidate");
    trackedByPeerCandidates.uuid = 0x672;
    suite.expect(brain.testFindBrainViewByUpdateSelfPeerKey(candidateKey) == &trackedByPeerCandidates, "find_brain_view_by_update_self_peer_key_matches_candidate");

    suite.expect(brain.testUpdateSelfPeerTrackingKey(&trackedByUUID) == trackedByUUID.uuid, "update_self_peer_tracking_key_uses_uuid_without_addresses");
    suite.expect(brain.testFindBrainViewByUpdateSelfPeerKey(trackedByUUID.uuid) == &trackedByUUID, "find_brain_view_by_update_self_peer_key_matches_uuid");
    suite.expect(brain.testFindBrainViewByUpdateSelfPeerKey(0) == nullptr, "find_brain_view_by_update_self_peer_key_zero_returns_null");
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    const uint128_t localUUID = neuron.uuid;
    neuron.private4 = IPAddress("10.0.0.10", false);
    suite.expect(brain.testUpdateSelfLocalPeerTrackingKey() == localUUID, "update_self_local_peer_tracking_key_uuid_before_private4");
    neuron.uuid = 0;
    suite.expect(brain.testUpdateSelfLocalPeerTrackingKey() == uint128_t(neuron.private4.v4), "update_self_local_peer_tracking_key_prefers_local_private4");

    neuron.private4 = {};
    brain.localBrainPeerAddress = IPAddress("10.0.0.11", false);
    suite.expect(brain.testUpdateSelfLocalPeerTrackingKey() == makePeerTrackingKey(brain.localBrainPeerAddress), "update_self_local_peer_tracking_key_uses_local_peer_address");

    brain.localBrainPeerAddress = {};
    ClusterMachinePeerAddress invalidCandidate = {};
    invalidCandidate.address.assign("bad-address"_ctv);
    ClusterMachinePeerAddress validCandidate = {};
    validCandidate.address.assign("fd00:10::12"_ctv);
    brain.localBrainPeerAddresses.push_back(invalidCandidate);
    brain.localBrainPeerAddresses.push_back(validCandidate);
    suite.expect(brain.testUpdateSelfLocalPeerTrackingKey() == makePeerTrackingKey(IPAddress("fd00:10::12", true)), "update_self_local_peer_tracking_key_uses_local_candidate");

    brain.localBrainPeerAddresses.clear();
    suite.expect(brain.testUpdateSelfLocalPeerTrackingKey() == 0, "update_self_local_peer_tracking_key_without_identity_zero");
    neuron.uuid = localUUID;
    suite.expect(brain.testUpdateSelfLocalPeerTrackingKey() == brain.selfBrainUUID(), "update_self_local_peer_tracking_key_uses_uuid_without_addresses");
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    brain.testAdoptLocalBrainPeerAddress(IPAddress("fd00:10::50", true), ""_ctv);
    suite.expect(brain.localBrainPeerAddress.equals(IPAddress("fd00:10::50", true)), "adopt_local_brain_peer_address_sets_address");
    suite.expect(brain.localBrainPeerAddressText == "fd00:10::50"_ctv, "adopt_local_brain_peer_address_renders_text");
    suite.expect(brain.localBrainPeerAddresses.size() == 1, "adopt_local_brain_peer_address_adds_single_candidate");
    suite.expect(brain.localBrainPeerAddresses[0].address == "fd00:10::50"_ctv, "adopt_local_brain_peer_address_candidate_matches_rendered_text");

    brain.testAdoptLocalBrainPeerAddress(IPAddress("fd00:10::50", true), ""_ctv);
    suite.expect(brain.localBrainPeerAddresses.size() == 1, "adopt_local_brain_peer_address_deduplicates_candidates");
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.localBrainPeerAddress = IPAddress("fd00:10::99", true);
    brain.localBrainPeerAddressText = "fd00:10::99"_ctv;

    Vector<ClusterMachinePeerAddress> candidates = {};
    ClusterMachinePeerAddress invalid = {};
    invalid.address.assign("bad-address"_ctv);
    candidates.push_back(invalid);
    ClusterMachinePeerAddress valid = {};
    valid.address.assign("fd00:10::55"_ctv);
    valid.cidr = 64;
    candidates.push_back(valid);

    brain.testAdoptLocalBrainPeerAddresses(candidates);
    suite.expect(brain.localBrainPeerAddresses.size() == 1, "adopt_local_brain_peer_addresses_discards_invalid_candidates");
    suite.expect(brain.localBrainPeerAddress.equals(IPAddress("fd00:10::55", true)), "adopt_local_brain_peer_addresses_uses_first_parseable_candidate");
    suite.expect(brain.localBrainPeerAddressText == "fd00:10::55"_ctv, "adopt_local_brain_peer_addresses_tracks_selected_candidate_text");
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.localBrainPeerAddress = IPAddress("fd00:10::77", true);
    brain.localBrainPeerAddressText = "fd00:10::77"_ctv;

    Vector<ClusterMachinePeerAddress> candidates = {};
    ClusterMachinePeerAddress current = {};
    current.address.assign("fd00:10::77"_ctv);
    current.cidr = 64;
    candidates.push_back(current);
    ClusterMachinePeerAddress alternate = {};
    alternate.address.assign("fd00:10::88"_ctv);
    alternate.cidr = 64;
    candidates.push_back(alternate);

    brain.testAdoptLocalBrainPeerAddresses(candidates);
    suite.expect(brain.localBrainPeerAddress.equals(IPAddress("fd00:10::77", true)), "adopt_local_brain_peer_addresses_keeps_current_selection_when_still_present");
    suite.expect(brain.localBrainPeerAddresses.size() == 2, "adopt_local_brain_peer_addresses_refreshes_candidate_set_when_current_present");
  }

  {
    TestBrain brain = {};
    auto *iaas = new NoopBrainIaaS();
    iaas->shouldResolveLocalPeerAddress = true;
    iaas->resolvedLocalPeerAddress = IPAddress("2001:db8::123", true);
    brain.iaas = iaas;

    suite.expect(brain.testResolveLocalBrainPeerAddressFromIaaS(), "resolve_local_brain_peer_address_from_iaas_accepts_configured_address");
    suite.expect(brain.localBrainPeerAddress.equals(IPAddress("2001:db8::123", true)), "resolve_local_brain_peer_address_from_iaas_sets_address");
    suite.expect(brain.localBrainPeerAddressText == "2001:db8::123"_ctv, "resolve_local_brain_peer_address_from_iaas_renders_missing_text");
    suite.expect(brain.localBrainPeerAddresses.size() == 1, "resolve_local_brain_peer_address_from_iaas_adds_candidate");
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    suite.expect(brain.testGetExistingMasterUUID() == 0, "get_existing_master_uuid_returns_zero_without_master");

    brain.weAreMaster = true;
    suite.expect(brain.testGetExistingMasterUUID() == neuron.uuid, "get_existing_master_uuid_returns_self_when_we_are_master");

    brain.weAreMaster = false;
    brain.noMasterYet = false;
    BrainView peerMaster = {};
    peerMaster.uuid = 0x888;
    peerMaster.isMasterBrain = true;
    brain.brains.insert(&peerMaster);
    suite.expect(brain.testGetExistingMasterUUID() == peerMaster.uuid, "get_existing_master_uuid_returns_master_peer_uuid");
    brain.brains.erase(&peerMaster);
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    ClusterTopology topology = {};
    topology.version = 7;
    topology.machines.push_back(makeMultihomedBrainMachine(neuron.uuid, {
                                                                            {"fd00:10::10", 64}
    }));
    topology.machines.push_back(makeMultihomedBrainMachine(0x444, {
                                                                      {"fd00:10::29",  64},
                                                                      {"2001:db8::29", 64}
    }));

    suite.expect(brain.restoreBrainsFromClusterTopology(topology), "restore_multihomed_topology");
    BrainView *peer = firstBrainPeer(brain);
    suite.expect(peer != nullptr, "restore_multihomed_peer_present");
    if (peer != nullptr)
    {
      suite.expect(peer->peerAddresses.size() == 2, "restore_multihomed_peer_candidate_count");
      suite.expect(peer->peerAddressText == "fd00:10::29"_ctv, "restore_multihomed_prefers_first_candidate");
      suite.expect(brain.findBrainViewByPeerAddress(IPAddress("2001:db8::29", true)) == peer, "restore_multihomed_matches_alternate_candidate");
    }
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView existing = {};
    existing.uuid = 0x601;
    existing.peerAddress = IPAddress("fd00:10::149", true);
    existing.peerAddressText = "fd00:10::149"_ctv;
    existing.peerAddresses.push_back(ClusterMachinePeerAddress {"fd00:10::150"_ctv, 64});
    brain.brains.insert(&existing);

    ClusterTopology topology = {};
    topology.machines.push_back(makeMultihomedBrainMachine(0x701, {
                                                                      {"fd00:10::150",  64},
                                                                      {"2001:db8::150", 64}
    }));

    suite.expect(brain.restoreBrainsFromClusterTopology(topology), "restore_brain_matches_existing_peer_candidates");
    suite.expect(firstBrainPeer(brain) == &existing, "restore_brain_matches_existing_peer_candidates_reuses_brain_view");
    suite.expect(existing.uuid == 0x701, "restore_brain_matches_existing_peer_candidates_updates_uuid");
    suite.expect(existing.peerAddressText == "fd00:10::150"_ctv, "restore_brain_matches_existing_peer_candidates_updates_preferred_text");
    suite.expect(existing.peerAddresses.size() == 2, "restore_brain_matches_existing_peer_candidates_refreshes_candidates");
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView existing = {};
    existing.uuid = 0x702;
    existing.peerAddress = IPAddress("fd00:10::199", true);
    existing.peerAddressText = "fd00:10::199"_ctv;
    existing.peerAddresses.push_back(ClusterMachinePeerAddress {"fd00:10::199"_ctv, 64});
    brain.brains.insert(&existing);

    ClusterTopology topology = {};
    ClusterMachine uuidOnly = {};
    uuidOnly.source = ClusterMachineSource::adopted;
    uuidOnly.backing = ClusterMachineBacking::owned;
    uuidOnly.lifetime = MachineLifetime::owned;
    uuidOnly.isBrain = true;
    uuidOnly.uuid = 0x702;
    uuidOnly.creationTimeMs = 1;
    topology.machines.push_back(uuidOnly);

    suite.expect(brain.restoreBrainsFromClusterTopology(topology), "restore_brain_matches_existing_uuid_without_peer_address");
    suite.expect(firstBrainPeer(brain) == &existing, "restore_brain_matches_existing_uuid_without_peer_address_reuses_brain_view");
    suite.expect(existing.peerAddress.isNull(), "restore_brain_matches_existing_uuid_without_peer_address_clears_peer_address");
    suite.expect(existing.peerAddressText.empty(), "restore_brain_matches_existing_uuid_without_peer_address_clears_peer_text");
    suite.expect(existing.peerAddresses.empty(), "restore_brain_matches_existing_uuid_without_peer_address_clears_candidates");
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView existing = {};
    existing.uuid = 0;
    existing.private4 = IPAddress("10.0.0.88", false).v4;
    brain.brains.insert(&existing);

    ClusterTopology topology = {};
    topology.machines.push_back(makeBrainMachine("10.0.0.88"_ctv, false, 0));

    suite.expect(brain.restoreBrainsFromClusterTopology(topology), "restore_brain_matches_existing_private4");
    suite.expect(firstBrainPeer(brain) == &existing, "restore_brain_matches_existing_private4_reuses_brain_view");
    suite.expect(existing.peerAddress.equals(IPAddress("10.0.0.88", false)), "restore_brain_matches_existing_private4_sets_peer_address");
    suite.expect(existing.peerAddressText == "10.0.0.88"_ctv, "restore_brain_matches_existing_private4_sets_peer_text");
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    ClusterTopology initialTopology = {};
    initialTopology.machines.push_back(makeBrainMachine("10.0.0.89"_ctv, false, 0x704));
    suite.expect(brain.restoreBrainsFromClusterTopology(initialTopology), "restore_brain_preserves_runtime_uuid_initial_restore");

    BrainView *peer = firstBrainPeer(brain);
    suite.expect(peer != nullptr, "restore_brain_preserves_runtime_uuid_initial_peer_present");
    if (peer != nullptr)
    {
      suite.expect(peer->uuid == 0x704, "restore_brain_preserves_runtime_uuid_initial_uuid");
    }

    ClusterTopology zeroUUIDTopology = {};
    zeroUUIDTopology.machines.push_back(makeBrainMachine("10.0.0.89"_ctv, false, 0));
    suite.expect(brain.restoreBrainsFromClusterTopology(zeroUUIDTopology), "restore_brain_preserves_runtime_uuid_zero_uuid_replay");
    suite.expect(firstBrainPeer(brain) == peer, "restore_brain_preserves_runtime_uuid_reuses_peer");
    if (peer != nullptr)
    {
      suite.expect(peer->uuid == 0x704, "restore_brain_preserves_runtime_uuid_keeps_existing_uuid");
      suite.expect(peer->peerAddressText == "10.0.0.89"_ctv, "restore_brain_preserves_runtime_uuid_keeps_peer_text");
    }
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    ClusterTopology topology = {};
    topology.machines.push_back(makeBrainMachine("fd00:10::201"_ctv, false, 0x703));

    suite.expect(brain.restoreBrainsFromClusterTopology(topology), "restore_brain_allocates_new_peer_when_no_match_exists");
    BrainView *peer = firstBrainPeer(brain);
    suite.expect(peer != nullptr, "restore_brain_allocates_new_peer_when_no_match_exists_peer_present");
    if (peer != nullptr)
    {
      suite.expect(peer->uuid == 0x703, "restore_brain_allocates_new_peer_when_no_match_exists_sets_uuid");
      suite.expect(peer->peerAddressText == "fd00:10::201"_ctv, "restore_brain_allocates_new_peer_when_no_match_exists_sets_peer_text");
    }
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = true;
    brain.haveStoredTopology = true;
    brain.storedTopology.version = 9;
    brain.storedTopology.machines.push_back(makeMultihomedBrainMachine(neuron.uuid, {
                                                                                        {"2001:db8::10", 64}
    }));
    brain.storedTopology.machines.push_back(makeMultihomedBrainMachine(0x555, {
                                                                                  {"fd00:10::29", 64},
                                                                                  {"2001:db8::29", 64}
    }));

    suite.expect(brain.restoreBrainsFromClusterTopology(brain.storedTopology), "restore_master_candidate_topology");
    BrainView *peer = firstBrainPeer(brain);
    suite.expect(peer != nullptr, "restore_master_candidate_peer_present");
    if (peer != nullptr)
    {
      // The persisted topology is the authority for a known Brain UUID.  Make
      // the runtime peer stale, then reconcile it using the commissioned set;
      // peer registration must not expand the topology with ambient addresses.
      peer->peerAddresses.clear();
      peer->peerAddresses.push_back(ClusterMachinePeerAddress {"fd00:10::28"_ctv, 64});
      peer->peerAddress = IPAddress("fd00:10::28", true);
      peer->peerAddressText.assign("fd00:10::28"_ctv);

      Vector<ClusterMachinePeerAddress> publishedCandidates;
      ClusterMachinePeerAddress privateCandidate = {};
      privateCandidate.address.assign("fd00:10::29"_ctv);
      privateCandidate.cidr = 64;
      publishedCandidates.push_back(privateCandidate);
      ClusterMachinePeerAddress publicCandidate = {};
      publicCandidate.address.assign("2001:db8::29"_ctv);
      publicCandidate.cidr = 64;
      publishedCandidates.push_back(publicCandidate);
      ClusterMachinePeerAddress ambientCandidate = {};
      ambientCandidate.address.assign("2001:db8::77"_ctv);
      ambientCandidate.cidr = 64;
      publishedCandidates.push_back(ambientCandidate);

      suite.expect(brain.updateBrainPeerAddressCandidates(peer, publishedCandidates), "update_peer_candidates_master_applies");
      suite.expect(peer->peerAddresses.size() == 2, "update_peer_candidates_master_runtime_count");
      suite.expect(peer->peerAddressText == "fd00:10::29"_ctv, "update_peer_candidates_master_runtime_prefers_private");
      suite.expect(brain.storedTopology.version == 10, "update_peer_candidates_master_persists_version");
      const bool persistedAddresses = brain.storedTopology.machines.size() > 1 &&
          brain.storedTopology.machines[1].addresses.privateAddresses.size() == 1 &&
          brain.storedTopology.machines[1].addresses.publicAddresses.size() == 1;
      suite.expect(persistedAddresses, "update_peer_candidates_master_persists_count");
      suite.expect(persistedAddresses && brain.storedTopology.machines[1].addresses.privateAddresses[0].address == "fd00:10::29"_ctv,
                   "update_peer_candidates_master_persists_private_first");
      suite.expect(persistedAddresses && brain.storedTopology.machines[1].addresses.publicAddresses[0].address == "2001:db8::29"_ctv,
                   "update_peer_candidates_master_persists_public_fallback");
    }
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = true;
    brain.haveStoredTopology = true;
    brain.storedTopology.version = 11;
    ClusterMachine ignoredNonBrain = makeBrainMachine("fd00:10::70"_ctv, false, 0x660);
    ignoredNonBrain.isBrain = false;
    constexpr uint128_t identityMatchUUID = 0x661;
    ClusterMachine identityMatch = makeMultihomedBrainMachine(identityMatchUUID, {
        {"fd00:10::72", 64},
        {"2001:db8::72", 64}
    });
    identityMatch.cloud.cloudID = "brain-identity"_ctv;
    brain.storedTopology.machines.push_back(ignoredNonBrain);
    brain.storedTopology.machines.push_back(identityMatch);

    BrainView peer = {};
    Machine runtimeMachine = {};
    runtimeMachine.uuid = identityMatchUUID;
    runtimeMachine.cloudID = "brain-identity"_ctv;
    peer.machine = &runtimeMachine;
    peer.peerAddresses.push_back(ClusterMachinePeerAddress {"fd00:10::71"_ctv, 64});
    peer.peerAddress = IPAddress("fd00:10::71", true);
    peer.peerAddressText.assign("fd00:10::71"_ctv);

    Vector<ClusterMachinePeerAddress> publishedCandidates = {};
    publishedCandidates.push_back(ClusterMachinePeerAddress {"fd00:10::72"_ctv, 64});
    publishedCandidates.push_back(ClusterMachinePeerAddress {"2001:db8::72"_ctv, 64});

    suite.expect(brain.updateBrainPeerAddressCandidates(&peer, publishedCandidates), "update_peer_candidates_master_matches_machine_identity");
    suite.expect(brain.storedTopology.version == 12, "update_peer_candidates_master_identity_match_persists_version");
    const bool identityMatchAddresses = brain.storedTopology.machines.size() > 1 &&
        brain.storedTopology.machines[1].addresses.privateAddresses.size() == 1 &&
        brain.storedTopology.machines[1].addresses.publicAddresses.size() == 1;
    suite.expect(identityMatchAddresses, "update_peer_candidates_master_identity_match_persists_private_candidate");
    suite.expect(identityMatchAddresses && brain.storedTopology.machines[1].addresses.privateAddresses[0].address == "fd00:10::72"_ctv,
                 "update_peer_candidates_master_identity_match_rewrites_private_candidate");
    suite.expect(identityMatchAddresses, "update_peer_candidates_master_identity_match_persists_public_candidate");
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = true;
    brain.haveStoredTopology = true;
    brain.storedTopology.version = 12;

    auto makeSharedNatBrain = [](uint128_t uuid, const char *peer6) {
      ClusterMachine machine = makeMultihomedBrainMachine(uuid, {{"10.0.2.15", 24}, {peer6, 64}});
      machine.peerAddresses.clear();
      machine.peerAddresses.push_back(ClusterMachinePeerAddress {"10.0.2.15"_ctv, 24});
      machine.peerAddresses.push_back(ClusterMachinePeerAddress {String(peer6), 64});
      return machine;
    };

    const uint128_t firstUUID = 0x8a01;
    const uint128_t updatedUUID = 0x8a02;
    const uint128_t thirdUUID = 0x8a03;
    brain.storedTopology.machines.push_back(makeSharedNatBrain(firstUUID, "fd72:6e61:6d65:1::10"));
    brain.storedTopology.machines.push_back(makeSharedNatBrain(updatedUUID, "fd72:6e61:6d65:2::20"));
    brain.storedTopology.machines.push_back(makeSharedNatBrain(thirdUUID, "fd72:6e61:6d65:3::10"));

    BrainView updatedPeer = {};
    updatedPeer.uuid = updatedUUID;
    updatedPeer.peerAddresses.push_back(ClusterMachinePeerAddress {"10.0.2.15"_ctv, 24});
    updatedPeer.peerAddresses.push_back(ClusterMachinePeerAddress {"fd72:6e61:6d65:2::10"_ctv, 64});
    Vector<ClusterMachinePeerAddress> publishedCandidates = {};
    publishedCandidates.push_back(ClusterMachinePeerAddress {"10.0.2.15"_ctv, 24});
    publishedCandidates.push_back(ClusterMachinePeerAddress {"fd72:6e61:6d65:2::20"_ctv, 64});

    suite.expect(brain.updateBrainPeerAddressCandidates(&updatedPeer, publishedCandidates),
                 "update_peer_candidates_known_uuid_shared_nat_applies");
    auto containsCandidate = [](const ClusterMachine& machine, const char *address) {
      return std::any_of(machine.peerAddresses.begin(), machine.peerAddresses.end(), [&](const ClusterMachinePeerAddress& candidate) {
        return candidate.address.equals(address);
      });
    };
    suite.expect(containsCandidate(brain.storedTopology.machines[0], "fd72:6e61:6d65:1::10") &&
                     containsCandidate(brain.storedTopology.machines[0], "fd72:6e61:6d65:2::20") == false,
                 "update_peer_candidates_known_uuid_shared_nat_preserves_first_peer");
    suite.expect(containsCandidate(brain.storedTopology.machines[1], "fd72:6e61:6d65:2::20") &&
                     containsCandidate(brain.storedTopology.machines[1], "fd72:6e61:6d65:1::10") == false,
                 "update_peer_candidates_known_uuid_shared_nat_updates_matching_peer_only");
    suite.expect(containsCandidate(brain.storedTopology.machines[2], "fd72:6e61:6d65:3::10") &&
                     containsCandidate(brain.storedTopology.machines[2], "fd72:6e61:6d65:2::20") == false,
                 "update_peer_candidates_known_uuid_shared_nat_preserves_third_peer");
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = true;
    brain.haveStoredTopology = true;
    brain.storedTopology.version = 4;
    brain.storedTopology.machines.push_back(makeMultihomedBrainMachine(0x777, {
                                                                                  {"fd00:10::81", 64},
                                                                                  {"2001:db8::81", 64}
    }));

    BrainView peer = {};
    peer.uuid = 0x777;
    peer.peerAddresses.push_back(ClusterMachinePeerAddress {"2001:db8::80"_ctv, 64});
    peer.peerAddress = IPAddress("2001:db8::80", true);
    peer.peerAddressText.assign("2001:db8::80"_ctv);
    Vector<ClusterMachinePeerAddress> publishedCandidates = {};
    publishedCandidates.push_back(ClusterMachinePeerAddress {"2001:db8::81"_ctv, 64});
    publishedCandidates.push_back(ClusterMachinePeerAddress {"fd00:10::81"_ctv, 64});

    suite.expect(brain.updateBrainPeerAddressCandidates(&peer, publishedCandidates), "update_peer_candidates_master_matches_candidate_address");
    suite.expect(brain.storedTopology.version == 5, "update_peer_candidates_master_candidate_match_persists_version");
    const bool candidateMatchAddresses = brain.storedTopology.machines.size() == 1 &&
        brain.storedTopology.machines[0].addresses.privateAddresses.size() == 1;
    suite.expect(candidateMatchAddresses, "update_peer_candidates_master_candidate_match_adds_private_address");
    suite.expect(candidateMatchAddresses && brain.storedTopology.machines[0].addresses.privateAddresses[0].address == "fd00:10::81"_ctv,
                 "update_peer_candidates_master_candidate_match_reorders_private_first");
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = true;
    brain.haveStoredTopology = true;
    brain.storedTopology.version = 6;
    brain.storedTopology.machines.push_back(makeBrainMachine("fd00:10::90"_ctv, false, 0x990));

    BrainView peer = {};
    Vector<ClusterMachinePeerAddress> publishedCandidates = {};
    publishedCandidates.push_back(ClusterMachinePeerAddress {"fd00:10::91"_ctv, 64});

    suite.expect(brain.updateBrainPeerAddressCandidates(&peer, publishedCandidates) == false, "update_peer_candidates_master_rejects_unknown_topology_identity");
    suite.expect(brain.storedTopology.version == 6, "update_peer_candidates_master_no_match_preserves_version");
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = true;
    brain.haveStoredTopology = true;
    brain.persistTopologyShouldFail = true;
    brain.storedTopology.version = 8;
    brain.storedTopology.machines.push_back(makeMultihomedBrainMachine(0x888, {
                                                                                  {"fd00:10::88", 64},
                                                                                  {"2001:db8::88", 64}
    }));

    BrainView peer = {};
    peer.uuid = 0x888;
    peer.peerAddresses.push_back(ClusterMachinePeerAddress {"fd00:10::87"_ctv, 64});
    Vector<ClusterMachinePeerAddress> publishedCandidates = {};
    publishedCandidates.push_back(ClusterMachinePeerAddress {"2001:db8::88"_ctv, 64});
    publishedCandidates.push_back(ClusterMachinePeerAddress {"fd00:10::88"_ctv, 64});

    suite.expect(brain.updateBrainPeerAddressCandidates(&peer, publishedCandidates), "update_peer_candidates_master_queues_persist_failure");
    suite.expect(brain.storedTopology.version == 8, "update_peer_candidates_master_persist_failure_keeps_stored_version");
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    ClusterTopology topology = {};
    topology.machines.push_back(makeBrainMachine("2602:fac0:0:12ab:34cd::10"_ctv, true, neuron.uuid));
    topology.machines.push_back(makeBrainMachine("2602:fac0:0:12ab:34cd::29"_ctv, true, 0x333));

    suite.expect(brain.restoreBrainsFromClusterTopology(topology), "restore_ipv6_public_topology");
    suite.expect(brain.localBrainPeerAddress.equals(IPAddress("2602:fac0:0:12ab:34cd::10", true)), "restore_ipv6_public_self_peer_address");
    suite.expect(brain.brains.size() == 1, "restore_ipv6_public_peer_count");

    BrainView *peer = firstBrainPeer(brain);
    suite.expect(peer != nullptr, "restore_ipv6_public_peer_present");
    if (peer != nullptr)
    {
      suite.expect(peer->peerAddress.equals(IPAddress("2602:fac0:0:12ab:34cd::29", true)), "restore_ipv6_public_peer_address");
      suite.expect(peer->peerAddressText == "2602:fac0:0:12ab:34cd::29"_ctv, "restore_ipv6_public_peer_text");
      suite.expect(peer->uuid == 0x333, "restore_ipv6_public_peer_uuid");
      suite.expect(peer->private4 == 0, "restore_ipv6_public_peer_private4_zero");
      suite.expect(brain.shouldWeConnectToBrain(peer), "restore_ipv6_public_connector_order");
    }
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView higherBootLowerUUID = {};
    higherBootLowerUUID.uuid = 0x222;
    higherBootLowerUUID.boottimens = 200;

    BrainView lowerBootHigherUUID = {};
    lowerBootHigherUUID.uuid = 0x333;
    lowerBootHigherUUID.boottimens = 100;

    brain.brains.insert(&higherBootLowerUUID);
    brain.brains.insert(&lowerBootHigherUUID);

    suite.expect(brain.deriveRegisteredMasterUUID() == 0x111, "derive_registered_master_uuid_includes_self");

    neuron.uuid = 0x999;
    suite.expect(brain.deriveRegisteredMasterUUID() == 0x222, "derive_registered_master_uuid_prefers_lowest_uuid_over_boottime");
    neuron.uuid = 0x111;
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView peerA = {};
    peerA.uuid = 0x444;
    peerA.boottimens = 10;
    peerA.existingMasterUUID = 0x444;

    BrainView peerB = {};
    peerB.uuid = 0x222;
    peerB.boottimens = 20;
    peerB.existingMasterUUID = 0x444;

    brain.brains.insert(&peerA);
    brain.brains.insert(&peerB);

    suite.expect(brain.resolveConsistentExistingMasterUUID() == 0x444, "resolve_consistent_existing_master_uuid");
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    BrainView peerA = {};
    peerA.uuid = 0x444;
    peerA.boottimens = 10;
    peerA.existingMasterUUID = 0x444;

    BrainView peerB = {};
    peerB.uuid = 0x222;
    peerB.boottimens = 20;
    peerB.existingMasterUUID = 0x222;

    brain.brains.insert(&peerA);
    brain.brains.insert(&peerB);

    suite.expect(brain.resolveConsistentExistingMasterUUID() == 0, "resolve_conflicting_existing_master_uuid_returns_zero");
  }

  {
    int64_t nowMs = Time::now<TimeResolution::ms>();
    suite.expect(BrainBase::machineBootstrapLifecycleState(nowMs) == MachineState::deploying, "bootstrap_lifecycle_state_fresh_machine_deploying");
    suite.expect(BrainBase::machineBootstrapLifecycleState(nowMs - Time::minsToMs(8)) == MachineState::unknown, "bootstrap_lifecycle_state_stale_machine_unknown");
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    ClusterTopology initialTopology = {};
    initialTopology.machines.push_back(makeBrainMachine("10.0.0.91"_ctv, false, 0x571));
    suite.expect(brain.restoreMachinesFromClusterTopology(initialTopology), "restore_machine_preserves_runtime_uuid_initial_restore");

    Machine *machine = findMachineByUUID(brain, 0x571);
    suite.expect(machine != nullptr, "restore_machine_preserves_runtime_uuid_initial_present");
    if (machine != nullptr)
    {
      suite.expect(machine->private4 == IPAddress("10.0.0.91", false).v4, "restore_machine_preserves_runtime_uuid_initial_private4");
    }

    ClusterTopology zeroUUIDTopology = {};
    zeroUUIDTopology.machines.push_back(makeBrainMachine("10.0.0.91"_ctv, false, 0));
    suite.expect(brain.restoreMachinesFromClusterTopology(zeroUUIDTopology), "restore_machine_preserves_runtime_uuid_zero_uuid_replay");

    Machine *preserved = findMachineByUUID(brain, 0x571);
    suite.expect(preserved == machine, "restore_machine_preserves_runtime_uuid_reuses_machine");
    if (preserved != nullptr)
    {
      suite.expect(preserved->uuid == 0x571, "restore_machine_preserves_runtime_uuid_keeps_existing_uuid");
      suite.expect(preserved->private4 == IPAddress("10.0.0.91", false).v4, "restore_machine_preserves_runtime_uuid_keeps_private4");
    }
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    ClusterTopology topology = {};
    ClusterMachine fresh = makeBrainMachine("fd00:10::41"_ctv, false, 0x551);
    fresh.creationTimeMs = Time::now<TimeResolution::ms>();
    ClusterMachine stale = makeBrainMachine("fd00:10::42"_ctv, false, 0x552);
    stale.creationTimeMs = Time::now<TimeResolution::ms>() - Time::minsToMs(8);
    topology.machines.push_back(fresh);
    topology.machines.push_back(stale);

    suite.expect(brain.restoreMachinesFromClusterTopology(topology), "restore_machine_lifecycle_states");

    Machine *freshMachine = findMachineByUUID(brain, 0x551);
    Machine *staleMachine = findMachineByUUID(brain, 0x552);
    suite.expect(freshMachine != nullptr, "restore_machine_lifecycle_fresh_present");
    suite.expect(staleMachine != nullptr, "restore_machine_lifecycle_stale_present");
    if (freshMachine != nullptr)
    {
      suite.expect(freshMachine->state == MachineState::deploying, "restore_machine_lifecycle_fresh_deploying");
    }
    if (staleMachine != nullptr)
    {
      suite.expect(staleMachine->state == MachineState::unknown, "restore_machine_lifecycle_stale_unknown");
    }
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.brainConfig.runtimeEnvironment.test.enabled = true;

    ClusterTopology topology = {};
    ClusterMachine self = makeBrainMachine("10.0.0.10"_ctv, false, neuron.uuid);
    ClusterMachine workerA = makeBrainMachine("10.0.0.11"_ctv, false, 0x561);
    workerA.isBrain = false;
    ClusterMachine workerB = makeBrainMachine("10.0.0.12"_ctv, false, 0x562);
    workerB.isBrain = false;
    topology.machines.push_back(self);
    topology.machines.push_back(workerA);
    topology.machines.push_back(workerB);

    suite.expect(brain.restoreMachinesFromClusterTopology(topology), "restore_machine_test_runtime_synthesizes_missing_racks");

    Machine *selfMachine = findMachineByUUID(brain, neuron.uuid);
    Machine *workerAMachine = findMachineByUUID(brain, 0x561);
    Machine *workerBMachine = findMachineByUUID(brain, 0x562);
    suite.expect(selfMachine != nullptr, "restore_machine_test_runtime_self_present");
    suite.expect(workerAMachine != nullptr, "restore_machine_test_runtime_worker_a_present");
    suite.expect(workerBMachine != nullptr, "restore_machine_test_runtime_worker_b_present");
    if (selfMachine != nullptr && workerAMachine != nullptr && workerBMachine != nullptr)
    {
      suite.expect(selfMachine->private4 == IPAddress("10.0.0.10", false).v4, "restore_machine_test_runtime_self_private4");
      suite.expect(workerAMachine->private4 == IPAddress("10.0.0.11", false).v4, "restore_machine_test_runtime_worker_a_private4");
      suite.expect(workerBMachine->private4 == IPAddress("10.0.0.12", false).v4, "restore_machine_test_runtime_worker_b_private4");
      suite.expect(selfMachine->rackUUID != 0, "restore_machine_test_runtime_self_rack_nonzero");
      suite.expect(workerAMachine->rackUUID != 0, "restore_machine_test_runtime_worker_a_rack_nonzero");
      suite.expect(workerBMachine->rackUUID != 0, "restore_machine_test_runtime_worker_b_rack_nonzero");
      suite.expect(selfMachine->rackUUID != workerAMachine->rackUUID, "restore_machine_test_runtime_self_and_worker_a_racks_distinct");
      suite.expect(selfMachine->rackUUID != workerBMachine->rackUUID, "restore_machine_test_runtime_self_and_worker_b_racks_distinct");
      suite.expect(workerAMachine->rackUUID != workerBMachine->rackUUID, "restore_machine_test_runtime_worker_racks_distinct");
      suite.expect(selfMachine->rack != workerAMachine->rack, "restore_machine_test_runtime_self_and_worker_a_rack_objects_distinct");
      suite.expect(selfMachine->rack != workerBMachine->rack, "restore_machine_test_runtime_self_and_worker_b_rack_objects_distinct");
      suite.expect(workerAMachine->rack != workerBMachine->rack, "restore_machine_test_runtime_worker_rack_objects_distinct");
    }
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = true;
    brain.haveStoredTopology = true;

    neuron.haveLatestHardware = true;
    neuron.latestHardware = {};
    neuron.latestHardware.inventoryComplete = true;
    neuron.latestHardware.collectedAtMs = 777;
    neuron.latestHardware.cpu.logicalCores = 2;
    neuron.latestHardware.memory.totalMB = 3910;
    MachineDiskHardwareProfile disk = {};
    disk.sizeMB = 20'480;
    neuron.latestHardware.disks.push_back(disk);

    ClusterTopology topology = {};
    ClusterMachine self = makeBrainMachine("10.128.0.41"_ctv, false, neuron.uuid);
    self.source = ClusterMachineSource::created;
    self.backing = ClusterMachineBacking::cloud;
    self.lifetime = MachineLifetime::ondemand;
    self.kind = MachineConfig::MachineKind::vm;
    self.cloud.schema = "e2-medium"_ctv;
    self.cloud.providerMachineType = "e2-medium"_ctv;
    self.cloud.cloudID = "gcp-seed"_ctv;
    self.ssh.address = "34.30.210.167"_ctv;
    self.ssh.user = "root"_ctv;
    self.creationTimeMs = Time::now<TimeResolution::ms>();
    topology.machines.push_back(self);

    suite.expect(brain.restoreMachinesFromClusterTopology(topology), "restore_machine_replays_local_hardware_inventory");
    Machine *selfMachine = findMachineByUUID(brain, neuron.uuid);
    suite.expect(selfMachine != nullptr, "restore_machine_replays_local_hardware_inventory_present");
    if (selfMachine != nullptr)
    {
      suite.expect(selfMachine->isThisMachine, "restore_machine_replays_local_hardware_inventory_marks_self");
      suite.expect(selfMachine->hardware.inventoryComplete, "restore_machine_replays_local_hardware_inventory_complete");
      suite.expect(selfMachine->hardware.collectedAtMs == 777, "restore_machine_replays_local_hardware_inventory_timestamp");
      suite.expect(selfMachine->totalLogicalCores == 2, "restore_machine_replays_local_hardware_inventory_cores");
      suite.expect(selfMachine->totalMemoryMB == 3910, "restore_machine_replays_local_hardware_inventory_memory");
      suite.expect(selfMachine->totalStorageMB == 20'480, "restore_machine_replays_local_hardware_inventory_storage");
      suite.expect(selfMachine->state != MachineState::healthy, "restore_machine_replays_local_hardware_inventory_requires_self_neuron_control");

      selfMachine->neuron.isFixedFile = true;
      selfMachine->neuron.fslot = 13;
      selfMachine->neuron.connected = true;
      brain.replayLocalMachineHardwareProfileIfReady();
      suite.expect(selfMachine->state == MachineState::healthy, "restore_machine_replays_local_hardware_inventory_marks_self_healthy_after_neuron_control");
    }

    neuron.haveLatestHardware = false;
    neuron.latestHardware = {};
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = true;
    brain.haveStoredTopology = true;

    neuron.deferredProgressCalled = false;
    neuron.haveLatestHardware = false;
    neuron.latestHardware = {};
    neuron.haveDeferredHardware = true;
    neuron.deferredHardware = {};
    neuron.deferredHardware.inventoryComplete = true;
    neuron.deferredHardware.collectedAtMs = 999;
    neuron.deferredHardware.cpu.logicalCores = 4;
    neuron.deferredHardware.memory.totalMB = 8192;
    MachineDiskHardwareProfile disk = {};
    disk.sizeMB = 40'960;
    neuron.deferredHardware.disks.push_back(disk);

    ClusterTopology topology = {};
    ClusterMachine self = makeBrainMachine("10.128.0.41"_ctv, false, neuron.uuid);
    self.source = ClusterMachineSource::created;
    self.backing = ClusterMachineBacking::cloud;
    self.lifetime = MachineLifetime::ondemand;
    self.kind = MachineConfig::MachineKind::vm;
    self.cloud.schema = "e2-medium"_ctv;
    self.cloud.providerMachineType = "e2-medium"_ctv;
    self.cloud.cloudID = "gcp-seed-deferred"_ctv;
    self.ssh.address = "34.30.210.169"_ctv;
    self.ssh.user = "root"_ctv;
    self.creationTimeMs = Time::now<TimeResolution::ms>();
    topology.machines.push_back(self);

    suite.expect(brain.restoreMachinesFromClusterTopology(topology), "restore_machine_polls_deferred_local_hardware_inventory");
    suite.expect(neuron.deferredProgressCalled, "restore_machine_polls_deferred_local_hardware_inventory_calls_progress");
    Machine *selfMachine = findMachineByUUID(brain, neuron.uuid);
    suite.expect(selfMachine != nullptr, "restore_machine_polls_deferred_local_hardware_inventory_present");
    if (selfMachine != nullptr)
    {
      suite.expect(selfMachine->hardware.inventoryComplete, "restore_machine_polls_deferred_local_hardware_inventory_complete");
      suite.expect(selfMachine->hardware.collectedAtMs == 999, "restore_machine_polls_deferred_local_hardware_inventory_timestamp");
      suite.expect(selfMachine->totalLogicalCores == 4, "restore_machine_polls_deferred_local_hardware_inventory_cores");
      suite.expect(selfMachine->totalMemoryMB == 8192, "restore_machine_polls_deferred_local_hardware_inventory_memory");
      suite.expect(selfMachine->totalStorageMB == 40'960, "restore_machine_polls_deferred_local_hardware_inventory_storage");
      suite.expect(selfMachine->state != MachineState::healthy, "restore_machine_polls_deferred_local_hardware_inventory_requires_self_neuron_control");

      selfMachine->neuron.isFixedFile = true;
      selfMachine->neuron.fslot = 15;
      selfMachine->neuron.connected = true;
      brain.replayLocalMachineHardwareProfileIfReady();
      suite.expect(selfMachine->state == MachineState::healthy, "restore_machine_polls_deferred_local_hardware_inventory_marks_self_healthy_after_neuron_control");
    }

    neuron.haveDeferredHardware = false;
    neuron.deferredHardware = {};
    neuron.haveLatestHardware = false;
    neuron.latestHardware = {};
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();
    brain.weAreMaster = true;
    brain.haveStoredTopology = true;

    ClusterTopology topology = {};
    ClusterMachine self = makeBrainMachine("10.128.0.41"_ctv, false, neuron.uuid);
    self.source = ClusterMachineSource::created;
    self.backing = ClusterMachineBacking::cloud;
    self.lifetime = MachineLifetime::ondemand;
    self.kind = MachineConfig::MachineKind::vm;
    self.cloud.schema = "e2-medium"_ctv;
    self.cloud.providerMachineType = "e2-medium"_ctv;
    self.cloud.cloudID = "gcp-seed-late"_ctv;
    self.ssh.address = "34.30.210.168"_ctv;
    self.ssh.user = "root"_ctv;
    self.creationTimeMs = Time::now<TimeResolution::ms>();
    topology.machines.push_back(self);
    brain.storedTopology = topology;

    suite.expect(brain.restoreMachinesFromClusterTopology(topology), "restore_machine_accepts_late_local_hardware_inventory");
    Machine *selfMachine = findMachineByUUID(brain, neuron.uuid);
    suite.expect(selfMachine != nullptr, "restore_machine_accepts_late_local_hardware_inventory_present");
    if (selfMachine != nullptr)
    {
      suite.expect(selfMachine->hardware.inventoryComplete == false, "restore_machine_accepts_late_local_hardware_inventory_starts_empty");

      MachineHardwareProfile lateHardware = {};
      lateHardware.inventoryComplete = true;
      lateHardware.collectedAtMs = 888;
      lateHardware.cpu.logicalCores = 3;
      lateHardware.memory.totalMB = 4096;
      MachineDiskHardwareProfile disk = {};
      disk.sizeMB = 30'720;
      lateHardware.disks.push_back(disk);

      brain.adoptLocalMachineHardwareProfile(lateHardware);
      suite.expect(selfMachine->hardware.inventoryComplete, "restore_machine_accepts_late_local_hardware_inventory_complete");
      suite.expect(selfMachine->hardware.collectedAtMs == 888, "restore_machine_accepts_late_local_hardware_inventory_timestamp");
      suite.expect(selfMachine->totalLogicalCores == 3, "restore_machine_accepts_late_local_hardware_inventory_cores");
      suite.expect(selfMachine->totalMemoryMB == 4096, "restore_machine_accepts_late_local_hardware_inventory_memory");
      suite.expect(selfMachine->totalStorageMB == 30'720, "restore_machine_accepts_late_local_hardware_inventory_storage");
      suite.expect(selfMachine->state != MachineState::healthy, "restore_machine_accepts_late_local_hardware_inventory_requires_self_neuron_control");

      selfMachine->neuron.isFixedFile = true;
      selfMachine->neuron.fslot = 17;
      selfMachine->neuron.connected = true;
      brain.adoptLocalMachineHardwareProfile(lateHardware);
      suite.expect(selfMachine->state == MachineState::healthy, "restore_machine_accepts_late_local_hardware_inventory_marks_self_healthy_after_neuron_control");
    }
  }

  {
    TestBrain brain = {};
    NoopBrainIaaS iaas = {};
    brain.iaas = &iaas;

    Machine active = {};
    active.uuid = uint128_t(0x9101);
    active.neuron.isFixedFile = true;
    active.neuron.fslot = 11;
    active.neuron.connected = true;

    Machine inactive = {};
    inactive.uuid = uint128_t(0x9102);
    inactive.neuron.isFixedFile = true;
    inactive.neuron.fslot = 12;
    inactive.neuron.connected = false;

    brain.machines.insert(&active);
    brain.machines.insert(&inactive);

    DistributableExternalSubnet subnet = {};
    subnet.uuid = uint128_t(0xA001);
    subnet.name.assign("switchboard-pinned"_ctv);
    subnet.subnet.network = IPAddress("2001:db8:100::", true);
    subnet.subnet.cidr = 64;
    subnet.routing = ExternalSubnetRouting::switchboardPinnedRoute;
    brain.brainConfig.distributableExternalSubnets.push_back(subnet);

    brain.testSendNeuronSwitchboardRoutableSubnets();

    bool sawRoutableSubnets = false;
    forEachMessageInBuffer(active.neuron.wBuffer, [&](Message *message) {
      if (NeuronTopic(message->topic) != NeuronTopic::configureSwitchboardRoutableSubnets)
      {
        return;
      }

      String payload = {};
      uint8_t *args = message->args;
      Message::extractToStringView(args, payload);
      Vector<DistributableExternalSubnet> decoded = {};
      if (BitseryEngine::deserializeSafe(payload, decoded) && decoded.size() == 1 && decoded[0].uuid == subnet.uuid && decoded[0].subnet.cidr == 64)
      {
        sawRoutableSubnets = true;
      }
    });

    suite.expect(sawRoutableSubnets, "send_switchboard_routable_subnets_serializes_to_active_neuron");
    suite.expect(inactive.neuron.wBuffer.size() == 0, "send_switchboard_routable_subnets_skips_inactive_neuron");
  }

  {
    TestBrain brain = {};
    NoopBrainIaaS iaas = {};
    brain.iaas = &iaas;

    Machine active = {};
    active.uuid = uint128_t(0x9201);
    active.neuron.isFixedFile = true;
    active.neuron.fslot = 13;
    active.neuron.connected = true;

    Machine inactive = {};
    inactive.uuid = uint128_t(0x9202);
    inactive.neuron.isFixedFile = true;
    inactive.neuron.fslot = 14;
    inactive.neuron.connected = false;

    brain.machines.insert(&active);
    brain.machines.insert(&inactive);

    DistributableExternalSubnet hosted = {};
    hosted.uuid = uint128_t(0xB001);
    hosted.name.assign("hosted-route"_ctv);
    hosted.machineUUID = active.uuid;
    hosted.ingressScope = RoutableIngressScope::singleMachine;
    hosted.usage = ExternalSubnetUsage::wormholes;
    hosted.subnet = IPPrefix("2602:fac0:0:12ab:34cd::77", true, 128);
    brain.brainConfig.distributableExternalSubnets.push_back(hosted);

    DistributableExternalSubnet duplicate = hosted;
    duplicate.uuid = uint128_t(0xB002);
    brain.brainConfig.distributableExternalSubnets.push_back(duplicate);

    DistributableExternalSubnet foreign = hosted;
    foreign.uuid = uint128_t(0xB003);
    foreign.machineUUID = inactive.uuid;
    foreign.subnet = IPPrefix("2602:fac0:0:12ab:34cd::99", true, 128);
    brain.brainConfig.distributableExternalSubnets.push_back(foreign);

    DistributableExternalSubnet empty = hosted;
    empty.uuid = uint128_t(0xB004);
    empty.subnet = {};
    brain.brainConfig.distributableExternalSubnets.push_back(empty);

    Vector<IPPrefix> prefixes = {};
    brain.testBuildHostedSwitchboardIngressPrefixes(&active, prefixes);
    suite.expect(prefixes.size() == 2, "build_hosted_switchboard_ingress_prefixes_dedupes");
    if (prefixes.size() == 2)
    {
      bool sawHostedPrefix = false;
      bool sawForeignPrefix = false;
      for (const IPPrefix& prefix : prefixes)
      {
        sawHostedPrefix = sawHostedPrefix || prefix.equals(hosted.subnet);
        sawForeignPrefix = sawForeignPrefix || prefix.equals(foreign.subnet);
      }
      suite.expect(sawHostedPrefix && sawForeignPrefix, "build_hosted_switchboard_ingress_prefixes_matches_registered_addresses");
    }

    brain.testBuildHostedSwitchboardIngressPrefixes(nullptr, prefixes);
    suite.expect(prefixes.empty(), "build_hosted_switchboard_ingress_prefixes_null_machine_clears_output");

    brain.testSendNeuronSwitchboardHostedIngressPrefixes();

    bool sawHostedPrefixes = false;
    forEachMessageInBuffer(active.neuron.wBuffer, [&](Message *message) {
      if (NeuronTopic(message->topic) != NeuronTopic::configureSwitchboardHostedIngressPrefixes)
      {
        return;
      }

      String payload = {};
      uint8_t *args = message->args;
      Message::extractToStringView(args, payload);
      suite.expect(ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal()) &&
                   ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, args) &&
                   !ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal() - 1),
                   "hosted_ingress_accepts_legacy_and_extended_control_messages_but_rejects_truncation");
      String owners = {};
      Vector<IPPrefix> dedicated;
      if (args < message->terminal()) Message::extractToStringView(args, owners);
      suite.expect(!owners.empty() && BitseryEngine::deserializeSafe(owners, dedicated) &&
                   dedicated.size() == 1 && dedicated[0].equals(hosted.subnet),
                   "only_registered_machine_gets_dedicated_wormhole_ownership");
      Vector<IPPrefix> decoded = {};
      if (BitseryEngine::deserializeSafe(payload, decoded) && decoded.size() == 2)
      {
        bool sawHostedPrefix = false;
        bool sawForeignPrefix = false;
        for (const IPPrefix& prefix : decoded)
        {
          sawHostedPrefix = sawHostedPrefix || prefix.equals(hosted.subnet);
          sawForeignPrefix = sawForeignPrefix || prefix.equals(foreign.subnet);
        }
        sawHostedPrefixes = sawHostedPrefix && sawForeignPrefix;
      }
    });

    suite.expect(sawHostedPrefixes, "send_switchboard_hosted_ingress_prefixes_serializes_to_active_neuron");
    suite.expect(inactive.neuron.wBuffer.size() == 0, "send_switchboard_hosted_ingress_prefixes_skips_inactive_neuron");
  }

  {
    TestBrain brain = {};
    brain.iaas = new NoopBrainIaaS();

    Machine owner = {};
    owner.uuid = uint128_t(0x9251);

    Machine target = {};
    target.uuid = uint128_t(0x9252);

    ContainerView container = {};
    container.machine = &target;

    Whitehole valid = {};
    valid.hasAddress = true;
    valid.address = IPAddress("203.0.113.77", false);
    valid.sourcePort = 55'123;
    valid.bindingNonce = 99;

    suite.expect(brain.testWhiteholeTargetsNeuronMachine(&container, &target, valid), "whitehole_targets_neuron_machine_accepts_container_machine");
    suite.expect(brain.testWhiteholeTargetsNeuronMachine(&container, &owner, valid) == false, "whitehole_targets_neuron_machine_rejects_other_machine");
    suite.expect(brain.testWhiteholeTargetsNeuronMachine(nullptr, &target, valid) == false, "whitehole_targets_neuron_machine_rejects_null_container");
    suite.expect(brain.testWhiteholeTargetsNeuronMachine(&container, nullptr, valid) == false, "whitehole_targets_neuron_machine_rejects_null_target");

    Whitehole missingAddress = valid;
    missingAddress.hasAddress = false;
    Whitehole nullAddress = valid;
    nullAddress.address = {};
    Whitehole zeroPort = valid;
    zeroPort.sourcePort = 0;
    Whitehole zeroNonce = valid;
    zeroNonce.bindingNonce = 0;

    Vector<Whitehole> sourceWhiteholes = {};
    sourceWhiteholes.push_back(missingAddress);
    sourceWhiteholes.push_back(nullAddress);
    sourceWhiteholes.push_back(zeroPort);
    sourceWhiteholes.push_back(zeroNonce);
    sourceWhiteholes.push_back(valid);
    Vector<Whitehole> collected = {};
    brain.testCollectWhiteholesForNeuronMachine(&container, &target, sourceWhiteholes, collected);
    suite.expect(collected.size() == 1, "collect_whiteholes_for_neuron_machine_filters_invalid_entries");
    if (collected.size() == 1)
    {
      suite.expect(collected[0].address.equals(valid.address), "collect_whiteholes_for_neuron_machine_keeps_valid_address");
      suite.expect(collected[0].sourcePort == valid.sourcePort, "collect_whiteholes_for_neuron_machine_keeps_valid_port");
      suite.expect(collected[0].bindingNonce == valid.bindingNonce, "collect_whiteholes_for_neuron_machine_keeps_valid_nonce");
    }

    brain.testCollectWhiteholesForNeuronMachine(nullptr, &target, sourceWhiteholes, collected);
    suite.expect(collected.empty(), "collect_whiteholes_for_neuron_machine_null_container_clears_output");
  }

  {
    TestBrain brain = {};
    NoopBrainIaaS iaas = {};
    brain.iaas = &iaas;

    Machine active = {};
    active.uuid = uint128_t(0x9301);
    active.neuron.isFixedFile = true;
    active.neuron.fslot = 15;
    active.neuron.connected = true;

    Machine inactive = {};
    inactive.uuid = uint128_t(0x9302);
    inactive.neuron.isFixedFile = true;
    inactive.neuron.fslot = 16;
    inactive.neuron.connected = false;

    brain.machines.insert(&active);
    brain.machines.insert(&inactive);
    brain.brainConfig.runtimeEnvironment.test.enabled = true;

    brain.testSendNeuronRuntimeEnvironmentConfig();

    bool sawRuntimeEnvironment = false;
    forEachMessageInBuffer(active.neuron.wBuffer, [&](Message *message) {
      if (NeuronTopic(message->topic) != NeuronTopic::configureRuntimeEnvironment)
      {
        return;
      }

      String payload = {};
      uint8_t *args = message->args;
      Message::extractToStringView(args, payload);
      ProdigyRuntimeEnvironmentConfig decoded = {};
      if (BitseryEngine::deserializeSafe(payload, decoded) && decoded.test.enabled)
      {
        sawRuntimeEnvironment = true;
      }
    });

    suite.expect(sawRuntimeEnvironment, "send_runtime_environment_config_serializes_to_active_neuron");
    suite.expect(inactive.neuron.wBuffer.size() == 0, "send_runtime_environment_config_skips_inactive_neuron");
  }

  {
    TestBrain brain = {};
    brain.brainConfig.datacenterFragment = 1;
    NoopBrainIaaS iaas = {};
    brain.iaas = &iaas;

    DistributableExternalSubnet pinned = {};
    pinned.uuid = uint128_t(0xC001);
    pinned.name.assign("overlay-subnet"_ctv);
    pinned.subnet.network = IPAddress("2001:db8:200::", true);
    pinned.subnet.cidr = 64;
    pinned.routing = ExternalSubnetRouting::switchboardPinnedRoute;
    brain.brainConfig.distributableExternalSubnets.push_back(pinned);

    DistributableExternalSubnet bgp = pinned;
    bgp.uuid = uint128_t(0xC002);
    bgp.routing = ExternalSubnetRouting::switchboardBGP;
    bgp.subnet.network = IPAddress("2001:db8:201::", true);
    brain.brainConfig.distributableExternalSubnets.push_back(bgp);

    SwitchboardOverlayRoutingConfig nullConfig = {};
    suite.expect(brain.testBuildSwitchboardOverlayRoutingConfig(nullptr, nullConfig), "build_overlay_routing_config_accepts_null_machine");
    suite.expect(nullConfig.containerNetworkViaOverlay, "build_overlay_routing_config_enables_container_overlay_without_bgp");
    suite.expect(nullConfig.overlaySubnets.size() == 1, "build_overlay_routing_config_keeps_only_pinned_subnets");

    iaas.bgpEnabled = true;
    SwitchboardOverlayRoutingConfig bgpConfig = {};
    suite.expect(brain.testBuildSwitchboardOverlayRoutingConfig(nullptr, bgpConfig), "build_overlay_routing_config_accepts_null_machine_with_bgp");
    suite.expect(bgpConfig.containerNetworkViaOverlay, "build_overlay_routing_config_keeps_container_overlay_enabled_when_bgp_enabled");
    iaas.bgpEnabled = false;

    Machine local = {};
    local.uuid = uint128_t(0x9401);
    local.fragment = 0x11;
    local.neuron.isFixedFile = true;
    local.neuron.fslot = 17;
    local.neuron.connected = true;
    ClusterMachinePeerAddress localPrivate = {};
    localPrivate.address.assign("fd00:10::10"_ctv);
    localPrivate.cidr = 64;
    local.peerAddresses.push_back(localPrivate);
    ClusterMachinePeerAddress localPublic = {};
    localPublic.address.assign("2001:db8:10::10"_ctv);
    localPublic.cidr = 64;
    local.peerAddresses.push_back(localPublic);
    local.hardware.inventoryComplete = true;
    local.hardware.cpu.logicalCores = 4;
    local.hardware.memory.totalMB = 4096;
    local.hardware.network.nics.push_back(makeNic("bond0", "5e:b7:78:2a:48:7b", "fd00:10::10/64"));

    Machine remote = {};
    remote.uuid = uint128_t(0x9402);
    remote.fragment = 0x22;
    remote.neuron.isFixedFile = true;
    remote.neuron.fslot = 18;
    remote.neuron.connected = false;
    ClusterMachinePeerAddress invalidRemote = {};
    invalidRemote.address.assign("not-an-ip"_ctv);
    remote.peerAddresses.push_back(invalidRemote);
    ClusterMachinePeerAddress remotePrivate = {};
    remotePrivate.address.assign("fd00:10::20"_ctv);
    remotePrivate.cidr = 64;
    remote.peerAddresses.push_back(remotePrivate);
    remote.hardware.inventoryComplete = true;
    remote.hardware.cpu.logicalCores = 4;
    remote.hardware.memory.totalMB = 4096;
    remote.hardware.network.nics.push_back(makeNic("bond0", "fa:6d:18:7d:9f:5e", "fd00:10::20/64"));

    brain.machines.insert(&local);
    brain.machines.insert(&remote);

    DistributableExternalSubnet hostedIngress = {};
    hostedIngress.uuid = uint128_t(0x9901);
    hostedIngress.name.assign("primary-ingress"_ctv);
    hostedIngress.machineUUID = remote.uuid;
    hostedIngress.ingressScope = RoutableIngressScope::singleMachine;
    hostedIngress.usage = ExternalSubnetUsage::wormholes;
    hostedIngress.subnet = IPPrefix("2001:db8:100::c", true, 128);
    brain.brainConfig.distributableExternalSubnets.push_back(hostedIngress);

    SwitchboardOverlayRoutingConfig config = {};
    suite.expect(brain.testBuildSwitchboardOverlayRoutingConfig(&local, config), "build_overlay_routing_config_builds_routes");
    suite.expect(config.containerNetworkViaOverlay, "build_overlay_routing_config_machine_enables_container_overlay");
    suite.expect(config.overlaySubnets.size() == 1, "build_overlay_routing_config_machine_keeps_single_pinned_subnet");
    suite.expect(config.machineRoutes.size() == 1, "build_overlay_routing_config_machine_adds_remote_route");
    suite.expect(config.hostedIngressRoutes.size() == 1, "build_overlay_routing_config_machine_adds_remote_hosted_ingress_route");
    if (config.machineRoutes.size() == 1)
    {
      suite.expect(config.machineRoutes[0].machineFragment == switchboardMakeOverlayMachineIdentity(1, remote.fragment), "build_overlay_routing_config_machine_route_identity");
      suite.expect(config.machineRoutes[0].nextHop.equals(IPAddress("fd00:10::20", true)), "build_overlay_routing_config_machine_route_next_hop");
      suite.expect(config.machineRoutes[0].sourceAddress.equals(IPAddress("fd00:10::10", true)), "build_overlay_routing_config_machine_route_source");
      suite.expect(config.machineRoutes[0].useGatewayMAC == false, "build_overlay_routing_config_machine_route_prefers_direct_mac");
      suite.expect(config.machineRoutes[0].nextHopMAC == "fa:6d:18:7d:9f:5e"_ctv, "build_overlay_routing_config_machine_route_uses_remote_nic_mac");
    }
    if (config.hostedIngressRoutes.size() == 1)
    {
      suite.expect(config.hostedIngressRoutes[0].machineFragment == switchboardMakeOverlayMachineIdentity(1, remote.fragment), "build_overlay_routing_config_machine_hosted_ingress_identity");
      suite.expect(config.hostedIngressRoutes[0].prefix.equals(IPPrefix("2001:db8:100::c", true, 128)), "build_overlay_routing_config_machine_hosted_ingress_prefix");
    }

    brain.testSendNeuronSwitchboardOverlayRoutes();

    bool sawOverlayConfig = false;
    forEachMessageInBuffer(local.neuron.wBuffer, [&](Message *message) {
      if (NeuronTopic(message->topic) != NeuronTopic::configureSwitchboardOverlayRoutes)
      {
        return;
      }

      String payload = {};
      uint8_t *args = message->args;
      Message::extractToStringView(args, payload);
      SwitchboardOverlayRoutingConfig decoded = {};
      if (BitseryEngine::deserializeSafe(payload, decoded) && decoded.containerNetworkViaOverlay && decoded.overlaySubnets.size() == 1 && decoded.machineRoutes.size() == 1 && decoded.machineRoutes[0].machineFragment == switchboardMakeOverlayMachineIdentity(1, remote.fragment) && decoded.hostedIngressRoutes.size() == 1 && decoded.hostedIngressRoutes[0].machineFragment == switchboardMakeOverlayMachineIdentity(1, remote.fragment))
      {
        sawOverlayConfig = true;
      }
    });

    suite.expect(sawOverlayConfig, "send_switchboard_overlay_routes_serializes_to_active_neuron");
    suite.expect(remote.neuron.wBuffer.size() == 0, "send_switchboard_overlay_routes_skips_inactive_neuron");
  }

  {
    TestBrain brain = {};
    brain.brainConfig.datacenterFragment = 1;
    NoopBrainIaaS iaas = {};
    brain.iaas = &iaas;

    Machine local = {};
    local.uuid = uint128_t(0x9441);
    local.fragment = 0x41;
    ClusterMachinePeerAddress localPrivate4 = {};
    localPrivate4.address.assign("10.0.0.10"_ctv);
    localPrivate4.cidr = 24;
    local.peerAddresses.push_back(localPrivate4);
    ClusterMachinePeerAddress localPrivate6 = {};
    localPrivate6.address.assign("fd00:10::10"_ctv);
    localPrivate6.cidr = 64;
    local.peerAddresses.push_back(localPrivate6);
    local.hardware.inventoryComplete = true;
    local.hardware.cpu.logicalCores = 4;
    local.hardware.memory.totalMB = 4096;
    local.hardware.network.nics.push_back(makeNic("bond0", "5e:b7:78:2a:48:7b", "fd00:10::10/64"));

    Machine remote = {};
    remote.uuid = uint128_t(0x9442);
    remote.fragment = 0x42;
    ClusterMachinePeerAddress remotePrivate4 = {};
    remotePrivate4.address.assign("10.0.0.20"_ctv);
    remotePrivate4.cidr = 24;
    remote.peerAddresses.push_back(remotePrivate4);
    ClusterMachinePeerAddress remotePrivate6 = {};
    remotePrivate6.address.assign("fd00:10::20"_ctv);
    remotePrivate6.cidr = 64;
    remote.peerAddresses.push_back(remotePrivate6);
    remote.hardware.inventoryComplete = true;
    remote.hardware.cpu.logicalCores = 4;
    remote.hardware.memory.totalMB = 4096;
    remote.hardware.network.nics.push_back(makeNic("bond0", "fa:6d:18:7d:9f:5e", "fd00:10::20/64"));

    brain.machines.insert(&local);
    brain.machines.insert(&remote);

    SwitchboardOverlayRoutingConfig config = {};
    suite.expect(brain.testBuildSwitchboardOverlayRoutingConfig(&local, config), "build_overlay_routing_config_dual_stack_accepts_machine");
    suite.expect(config.machineRoutes.size() == 1, "build_overlay_routing_config_dual_stack_builds_single_route");
    if (config.machineRoutes.size() == 1)
    {
      suite.expect(config.machineRoutes[0].nextHop.equals(IPAddress("fd00:10::20", true)), "build_overlay_routing_config_dual_stack_prefers_private6_next_hop");
      suite.expect(config.machineRoutes[0].sourceAddress.equals(IPAddress("fd00:10::10", true)), "build_overlay_routing_config_dual_stack_prefers_private6_source");
      suite.expect(config.machineRoutes[0].useGatewayMAC == false, "build_overlay_routing_config_dual_stack_prefers_direct_mac");
    }
  }

  {
    TestBrain brain = {};
    brain.brainConfig.datacenterFragment = 1;
    NoopBrainIaaS iaas = {};
    brain.iaas = &iaas;

    Machine local = {}, remote = {};
    local.uuid = uint128_t(0x9443); local.fragment = 0x43;
    remote.uuid = uint128_t(0x9444); remote.fragment = 0x44;
    for (Machine *machine : {&local, &remote})
    {
      machine->hardware.inventoryComplete = true;
      machine->hardware.cpu.logicalCores = 4;
      machine->hardware.memory.totalMB = 4096;
    }
    local.peerAddresses.push_back({"2602:fac0:0:12ab:34cd::43"_ctv, 64, {}});
    remote.peerAddresses.push_back({"2602:fac0:0:12ab:34cd::44"_ctv, 64, {}});
    local.hardware.network.nics.push_back(makeNic("wan0", "5e:b7:78:2a:48:7b", "2602:fac0:0:12ab:34cd::43/64"));
    remote.hardware.network.nics.push_back(makeNic("wan0", "fa:6d:18:7d:9f:5e", "2602:fac0:0:12ab:34cd::44/64"));
    local.hardware.network.nics.push_back(makePrivateOverlayNic("vpc0", "5e:b7:78:2a:48:7c", "10.214.32.3/20", "fe80::43/64"));
    remote.hardware.network.nics.push_back(makePrivateOverlayNic("vpc0", "fa:6d:18:7d:9f:5f", "10.214.32.4/20", "fe80::44/64"));
    brain.machines.insert(&local);
    brain.machines.insert(&remote);

    Vector<ClusterMachinePeerAddress> ordinaryCandidates = {};
    prodigyCollectMachineOverlayRouteAddresses(remote, ordinaryCandidates);
    const bool linkLocalEscapedGenericCandidates = std::any_of(
        ordinaryCandidates.begin(), ordinaryCandidates.end(), [](const auto& candidate) {
          return candidate.address == "fe80::44"_ctv;
        });
    suite.expect(linkLocalEscapedGenericCandidates == false,
                 "same_site_link_local_never_enters_generic_peer_candidates");

    SwitchboardOverlayRoutingConfig config = {};
    suite.expect(brain.testBuildSwitchboardOverlayRoutingConfig(&local, config),
                 "same_site_link_local_accepts_attested_shared_vpc");
    suite.expect(config.machineRoutes.size() == 1,
                 "same_site_link_local_replaces_provider_global_route");
    if (config.machineRoutes.size() == 1)
    {
      suite.expect(config.machineRoutes[0].sourceAddress.equals(IPAddress("fe80::43", true)),
                   "same_site_link_local_uses_selected_local_link_local");
      suite.expect(config.machineRoutes[0].nextHop.equals(IPAddress("fe80::44", true)),
                   "same_site_link_local_uses_selected_remote_link_local");
      suite.expect(config.machineRoutes[0].useGatewayMAC == false &&
                       config.machineRoutes[0].nextHopMAC == "fa:6d:18:7d:9f:5f"_ctv,
                   "same_site_link_local_requires_exact_remote_private_nic_mac");
    }

    remote.hardware.network.nics[1].subnets[0] = makeNic("vpc0", "fa:6d:18:7d:9f:5f", "10.215.32.4/20").subnets[0];
    config = {};
    suite.expect(brain.testBuildSwitchboardOverlayRoutingConfig(&local, config) &&
                     config.machineRoutes.size() == 1 &&
                     config.machineRoutes[0].nextHop.equals(IPAddress("2602:fac0:0:12ab:34cd::44", true)),
                 "same_site_link_local_rejects_mismatched_private_segments");

    remote.hardware.network.nics[1].subnets[0] = makeNic("vpc0", "fa:6d:18:7d:9f:5f", "10.214.32.4/20").subnets[0];
    remote.hardware.network.nics[1].mac.assign("01:6d:18:7d:9f:5f"_ctv);
    config = {};
    suite.expect(brain.testBuildSwitchboardOverlayRoutingConfig(&local, config) &&
                     config.machineRoutes.size() == 1 &&
                     config.machineRoutes[0].nextHop.equals(IPAddress("2602:fac0:0:12ab:34cd::44", true)),
                 "same_site_link_local_rejects_multicast_peer_mac");

    remote.hardware.network.nics[1].mac.assign("fa:6d:18:7d:9f:5f"_ctv);
    local.hardware.network.nics[1].subnets.push_back(makeNic("vpc0", "5e:b7:78:2a:48:7c", "10.215.32.3/20").subnets[0]);
    remote.hardware.network.nics[1].subnets.push_back(makeNic("vpc0", "fa:6d:18:7d:9f:5f", "10.215.32.4/20").subnets[0]);
    config = {};
    suite.expect(brain.testBuildSwitchboardOverlayRoutingConfig(&local, config) &&
                     config.machineRoutes.size() == 1 &&
                     config.machineRoutes[0].nextHop.equals(IPAddress("2602:fac0:0:12ab:34cd::44", true)),
                 "same_site_link_local_rejects_ambiguous_private_segments");

    remote.peerAddresses.clear();
    remote.hardware.network.nics.erase(remote.hardware.network.nics.begin());
    config = {};
    suite.expect(brain.testBuildSwitchboardOverlayRoutingConfig(&local, config) &&
                     config.machineRoutes.empty(),
                 "same_site_link_local_never_creates_a_route_without_ordinary_or_attested_fallback");
  }

  {
    TestBrain brain = {};
    brain.brainConfig.datacenterFragment = 1;
    NoopBrainIaaS iaas = {};
    brain.iaas = &iaas;

    Machine local = {}, remote = {};
    local.uuid = uint128_t(0x9445); local.fragment = 0x45;
    remote.uuid = uint128_t(0x9446); remote.fragment = 0x46;
    for (Machine *machine : {&local, &remote})
    {
      machine->hardware.inventoryComplete = true;
      machine->hardware.cpu.logicalCores = 4;
      machine->hardware.memory.totalMB = 4096;
    }
    local.peerAddresses.push_back({"2602:fac0:0:12ab:34cd::45"_ctv, 64, {}});
    remote.peerAddresses.push_back({"2602:fac0:0:12ab:34cd::46"_ctv, 64, {}});
    local.peerAddresses.push_back({"fd91:6ddb:71b::45"_ctv, 64, {}});
    remote.peerAddresses.push_back({"fd91:6ddb:71b::46"_ctv, 64, {}});
    local.hardware.network.nics.push_back(makeNic("wan0", "5e:b7:78:2a:48:7b", "2602:fac0:0:12ab:34cd::45/64"));
    remote.hardware.network.nics.push_back(makeNic("wan0", "fa:6d:18:7d:9f:5e", "2602:fac0:0:12ab:34cd::46/64"));
    local.hardware.network.nics.push_back(makePrivateOverlayNic("vpc0", "5e:b7:78:2a:48:7c", "10.66.7.1/24", "fe80::45/64"));
    remote.hardware.network.nics.push_back(makePrivateOverlayNic("vpc0", "fa:6d:18:7d:9f:5f", "10.66.7.2/24", "fe80::46/64"));
    local.hardware.network.nics[1].subnets.push_back(makeNic("vpc0", "5e:b7:78:2a:48:7c", "fd91:6ddb:71b::45/64").subnets[0]);
    remote.hardware.network.nics[1].subnets.push_back(makeNic("vpc0", "fa:6d:18:7d:9f:5f", "fd91:6ddb:71b::46/64").subnets[0]);
    brain.machines.insert(&local);
    brain.machines.insert(&remote);

    SwitchboardOverlayRoutingConfig config = {};
    suite.expect(brain.testBuildSwitchboardOverlayRoutingConfig(&local, config) &&
                     config.machineRoutes.size() == 1 &&
                     config.machineRoutes[0].nextHop.equals(IPAddress("fd91:6ddb:71b::46", true)) &&
                     config.machineRoutes[0].sourceAddress.equals(IPAddress("fd91:6ddb:71b::45", true)),
                 "same_site_link_local_preserves_routed_private_ipv6_preference");
  }

  {
    TestBrain brain = {};
    brain.brainConfig.datacenterFragment = 1;
    NoopBrainIaaS iaas = {};
    brain.iaas = &iaas;

    Machine local = {}, remote = {};
    local.uuid = uint128_t(0x9447); local.fragment = 0x47;
    remote.uuid = uint128_t(0x9448); remote.fragment = 0x48;
    for (Machine *machine : {&local, &remote})
    {
      machine->hardware.inventoryComplete = true;
      machine->hardware.cpu.logicalCores = 4;
      machine->hardware.memory.totalMB = 4096;
    }
    local.peerAddresses.push_back({"2001:db8:47::1"_ctv, 64, {}});
    remote.peerAddresses.push_back({"2001:db8:47::2"_ctv, 64, {}});
    local.hardware.network.nics.push_back(makePrivateOverlayNic("vpc0", "5e:b7:78:2a:48:7c", "10.47.0.1/24", "fe80::47/64"));
    remote.hardware.network.nics.push_back(makePrivateOverlayNic("vpc0", "fa:6d:18:7d:9f:5f", "10.47.0.2/24", "fe80::48/64"));
    local.hardware.network.nics[0].subnets.push_back(makeNic("vpc0", "5e:b7:78:2a:48:7c", "2001:db8:47::1/64").subnets[0]);
    remote.hardware.network.nics[0].subnets.push_back(makeNic("vpc0", "fa:6d:18:7d:9f:5f", "2001:db8:47::2/64").subnets[0]);
    brain.machines.insert(&local);
    brain.machines.insert(&remote);

    SwitchboardOverlayRoutingConfig config = {};
    suite.expect(brain.testBuildSwitchboardOverlayRoutingConfig(&local, config) &&
                     config.machineRoutes.size() == 1 &&
                     config.machineRoutes[0].nextHop.equals(IPAddress("2001:db8:47::2", true)) &&
                     config.machineRoutes[0].sourceAddress.equals(IPAddress("2001:db8:47::1", true)),
                 "same_site_link_local_preserves_routed_global_ipv6_on_private_nic");
  }

  {
    TestBrain brain = {};
    brain.brainConfig.datacenterFragment = 1;
    NoopBrainIaaS iaas = {};
    brain.iaas = &iaas;

    Machine local = {};
    local.uuid = uint128_t(0x9491);
    local.fragment = 0x91;
    ClusterMachinePeerAddress localPrivate4 = {};
    localPrivate4.address.assign("10.0.0.10"_ctv);
    localPrivate4.cidr = 24;
    local.peerAddresses.push_back(localPrivate4);
    ClusterMachinePeerAddress localPublic6 = {};
    localPublic6.address.assign("2602:fac0:0:12ab:34cd::10"_ctv);
    localPublic6.cidr = 64;
    local.peerAddresses.push_back(localPublic6);
    local.hardware.inventoryComplete = true;
    local.hardware.cpu.logicalCores = 4;
    local.hardware.memory.totalMB = 4096;
    local.hardware.network.nics.push_back(makeNic("bond0", "5e:b7:78:2a:48:7b", "fd00:10::10/64"));

    Machine remote = {};
    remote.uuid = uint128_t(0x9492);
    remote.fragment = 0x92;
    ClusterMachinePeerAddress remotePrivate4 = {};
    remotePrivate4.address.assign("10.0.0.20"_ctv);
    remotePrivate4.cidr = 24;
    remote.peerAddresses.push_back(remotePrivate4);
    ClusterMachinePeerAddress remotePublic6 = {};
    remotePublic6.address.assign("2602:fac0:0:12ab:34cd::20"_ctv);
    remotePublic6.cidr = 64;
    remote.peerAddresses.push_back(remotePublic6);
    remote.hardware.inventoryComplete = true;
    remote.hardware.cpu.logicalCores = 4;
    remote.hardware.memory.totalMB = 4096;
    remote.hardware.network.nics.push_back(makeNic("bond0", "fa:6d:18:7d:9f:5e", "fd00:10::20/64"));

    brain.machines.insert(&local);
    brain.machines.insert(&remote);

    SwitchboardOverlayRoutingConfig config = {};
    suite.expect(brain.testBuildSwitchboardOverlayRoutingConfig(&local, config), "build_overlay_routing_config_ipv4_control_accepts_machine");
    suite.expect(config.machineRoutes.size() == 1, "build_overlay_routing_config_ipv4_control_uses_inventory_ipv6_route");
    if (config.machineRoutes.size() == 1)
    {
      suite.expect(config.machineRoutes[0].nextHop.equals(IPAddress("fd00:10::20", true)), "build_overlay_routing_config_ipv4_control_next_hop");
      suite.expect(config.machineRoutes[0].sourceAddress.equals(IPAddress("fd00:10::10", true)), "build_overlay_routing_config_ipv4_control_source");
      suite.expect(config.machineRoutes[0].useGatewayMAC == false, "build_overlay_routing_config_ipv4_control_prefers_direct_mac");
    }
  }

  {
    TestBrain brain = {};
    brain.brainConfig.datacenterFragment = 1;
    NoopBrainIaaS iaas = {};
    brain.iaas = &iaas;

    Machine local = {};
    local.uuid = uint128_t(0x9471);
    local.fragment = 0x71;
    ClusterMachinePeerAddress localPrivate4 = {};
    localPrivate4.address.assign("10.0.0.10"_ctv);
    localPrivate4.cidr = 24;
    local.peerAddresses.push_back(localPrivate4);
    local.hardware.inventoryComplete = true;
    local.hardware.cpu.logicalCores = 4;
    local.hardware.memory.totalMB = 4096;
    local.hardware.network.nics.push_back(makeNic("bond0", "", "fd00:10::10/64"));

    Machine remote = {};
    remote.uuid = uint128_t(0x9472);
    remote.fragment = 0x72;
    ClusterMachinePeerAddress remotePrivate4 = {};
    remotePrivate4.address.assign("10.0.0.20"_ctv);
    remotePrivate4.cidr = 24;
    remote.peerAddresses.push_back(remotePrivate4);
    remote.hardware.inventoryComplete = true;
    remote.hardware.cpu.logicalCores = 4;
    remote.hardware.memory.totalMB = 4096;
    remote.hardware.network.nics.push_back(makeNic("bond0", "", "fd00:10::20/64"));

    brain.machines.insert(&local);
    brain.machines.insert(&remote);

    SwitchboardOverlayRoutingConfig config = {};
    suite.expect(brain.testBuildSwitchboardOverlayRoutingConfig(&local, config), "build_overlay_routing_config_blank_mac_accepts_machine");
    suite.expect(config.machineRoutes.size() == 1, "build_overlay_routing_config_blank_mac_keeps_route");
    if (config.machineRoutes.size() == 1)
    {
      suite.expect(config.machineRoutes[0].nextHop.equals(IPAddress("fd00:10::20", true)), "build_overlay_routing_config_blank_mac_next_hop");
      suite.expect(config.machineRoutes[0].sourceAddress.equals(IPAddress("fd00:10::10", true)), "build_overlay_routing_config_blank_mac_source");
      suite.expect(config.machineRoutes[0].useGatewayMAC, "build_overlay_routing_config_blank_mac_uses_gateway_mac");
      suite.expect(config.machineRoutes[0].nextHopMAC.size() == 0, "build_overlay_routing_config_blank_mac_leaves_direct_mac_empty");
    }
  }

  {
    TestBrain brain = {};
    brain.brainConfig.datacenterFragment = 1;
    NoopBrainIaaS iaas = {};
    brain.iaas = &iaas;
    Machine local = {}, remote = {};
    local.uuid = uint128_t(0x9911); local.fragment = 0x11;
    remote.uuid = uint128_t(0x9922); remote.fragment = 0x22;
    ClusterMachinePeerAddress localPublic = {}, remotePublic = {};
    localPublic.address.assign("2001:db8:10::10"_ctv); localPublic.cidr = 64;
    remotePublic.address.assign("2001:db8:20::20"_ctv); remotePublic.cidr = 64;
    local.peerAddresses.push_back(localPublic);
    remote.peerAddresses.push_back(remotePublic);
    IPAddress overlay = {};
    overlay.is6 = true;
    std::memcpy(overlay.v6, container_network_subnet6.value, sizeof(container_network_subnet6.value));
    overlay.v6[15] = 1;
    String overlayText = {};
    suite.expect(ClusterMachine::renderIPAddressLiteral(overlay, overlayText), "overlay_inventory_test_address_rendered");
    ClusterMachinePeerAddress overlayPeer = {};
    overlayPeer.address = overlayText; overlayPeer.cidr = 120;
    remote.peerAddresses.push_back(overlayPeer);
    MachineNicHardwareProfile overlayNIC = {};
    MachineNicSubnetHardwareProfile overlaySubnet = {};
    overlaySubnet.address = overlay;
    overlaySubnet.subnet.network = overlay;
    overlaySubnet.subnet.cidr = 120;
    overlayNIC.subnets.push_back(overlaySubnet);
    remote.hardware.network.nics.push_back(overlayNIC);
    brain.machines.insert(&local);
    brain.machines.insert(&remote);
    SwitchboardOverlayRoutingConfig config = {};
    suite.expect(brain.testBuildSwitchboardOverlayRoutingConfig(&local, config) &&
                     config.machineRoutes.size() == 1 &&
                     config.machineRoutes[0].nextHop.equals(IPAddress("2001:db8:20::20", true)) &&
                     config.machineRoutes[0].sourceAddress.equals(IPAddress("2001:db8:10::10", true)),
                 "overlay_inventory_never_selected_as_outer_destination");
    suite.expect(config.hostedIngressRoutes.empty(), "overlay_peer_public_address_is_not_implicitly_hosted");
    DistributableExternalSubnet explicitHosted = {};
    explicitHosted.machineUUID = remote.uuid;
    explicitHosted.ingressScope = RoutableIngressScope::singleMachine;
    explicitHosted.usage = ExternalSubnetUsage::wormholes;
    explicitHosted.subnet = IPPrefix("2001:db8:20::20", true, 128);
    brain.brainConfig.distributableExternalSubnets.push_back(explicitHosted);
    config = {};
    suite.expect(brain.testBuildSwitchboardOverlayRoutingConfig(&local, config) &&
                     config.hostedIngressRoutes.size() == 1 &&
                     config.hostedIngressRoutes[0].prefix.equals(explicitHosted.subnet) &&
                     config.hostedIngressRoutes[0].machineFragment == switchboardMakeOverlayMachineIdentity(1, remote.fragment),
                 "overlay_explicit_hosted_prefix_survives_underlay_overlap");
    brain.brainConfig.distributableExternalSubnets.clear();
    remote.peerAddresses.clear();
    remote.peerAddresses.push_back(overlayPeer);
    config = {};
    suite.expect(brain.testBuildSwitchboardOverlayRoutingConfig(&local, config) && config.machineRoutes.empty(),
                 "overlay_inventory_without_underlay_has_no_recursive_route");
  }

  {
    TestBrain brain = {};
    brain.brainConfig.datacenterFragment = 1;
    NoopBrainIaaS iaas = {};
    brain.iaas = &iaas;

    Machine local = {};
    local.uuid = uint128_t(0x9451);
    local.fragment = 0x31;
    ClusterMachinePeerAddress localPrivate = {};
    localPrivate.address.assign("fd00:20::10"_ctv);
    localPrivate.cidr = 64;
    local.peerAddresses.push_back(localPrivate);
    local.hardware.inventoryComplete = true;
    local.hardware.cpu.logicalCores = 4;
    local.hardware.memory.totalMB = 4096;
    local.hardware.network.nics.push_back(makeNic("bond0", "5e:b7:78:2a:48:7b", "fd00:20::10/64"));

    Machine parseFailRemote = {};
    parseFailRemote.uuid = uint128_t(0x9452);
    parseFailRemote.fragment = 0x32;
    ClusterMachinePeerAddress invalidRemote = {};
    invalidRemote.address.assign("not-an-ip"_ctv);
    parseFailRemote.peerAddresses.push_back(invalidRemote);

    Machine sourceMismatchRemote = {};
    sourceMismatchRemote.uuid = uint128_t(0x9453);
    sourceMismatchRemote.fragment = 0x33;
    ClusterMachinePeerAddress ipv4Remote = {};
    ipv4Remote.address.assign("10.20.0.20"_ctv);
    ipv4Remote.cidr = 24;
    sourceMismatchRemote.peerAddresses.push_back(ipv4Remote);

    brain.machines.insert(&local);
    brain.machines.insert(&parseFailRemote);
    brain.machines.insert(&sourceMismatchRemote);

    SwitchboardOverlayRoutingConfig config = {};
    suite.expect(brain.testBuildSwitchboardOverlayRoutingConfig(&local, config), "build_overlay_routing_config_tolerates_unroutable_peers");
    suite.expect(config.machineRoutes.empty(), "build_overlay_routing_config_skips_parse_and_source_failures");
  }

  {
    TestBrain brain = {};
    brain.brainConfig.datacenterFragment = 1;
    NoopBrainIaaS iaas = {};
    brain.iaas = &iaas;

    Machine local = {};
    local.uuid = uint128_t(0x9461);
    local.fragment = 0x51;
    ClusterMachinePeerAddress localPrivate = {};
    localPrivate.address.assign("fd00:30::10"_ctv);
    localPrivate.cidr = 64;
    local.peerAddresses.push_back(localPrivate);
    local.hardware.inventoryComplete = true;
    local.hardware.cpu.logicalCores = 4;
    local.hardware.memory.totalMB = 4096;
    local.hardware.network.nics.push_back(makeNic("bond0", "5e:b7:78:2a:48:7b", "fd00:30::10/64"));

    Machine remote = {};
    remote.uuid = uint128_t(0x9462);
    remote.fragment = 0x52;
    ClusterMachinePeerAddress remotePeer = {};
    remotePeer.address.assign("fd00:40::20"_ctv);
    remotePeer.cidr = 64;
    remotePeer.gateway.assign("fd00:30::1"_ctv);
    remote.peerAddresses.push_back(remotePeer);
    remote.hardware.inventoryComplete = true;
    remote.hardware.cpu.logicalCores = 4;
    remote.hardware.memory.totalMB = 4096;
    remote.hardware.network.nics.push_back(makeNic("bond0", "fa:6d:18:7d:9f:5e", "fd00:40::20/64"));

    brain.machines.insert(&local);
    brain.machines.insert(&remote);

    SwitchboardOverlayRoutingConfig config = {};
    suite.expect(brain.testBuildSwitchboardOverlayRoutingConfig(&local, config), "build_overlay_routing_config_accepts_gateway_peer");
    suite.expect(config.machineRoutes.size() == 1, "build_overlay_routing_config_builds_gateway_peer_route");
    if (config.machineRoutes.size() == 1)
    {
      suite.expect(config.machineRoutes[0].nextHop.equals(IPAddress("fd00:40::20", true)), "build_overlay_routing_config_preserves_remote_transport_target_across_gateway");
      suite.expect(config.machineRoutes[0].useGatewayMAC, "build_overlay_routing_config_marks_gateway_mac_route");
      suite.expect(config.machineRoutes[0].nextHopMAC.size() == 0, "build_overlay_routing_config_keeps_gateway_mac_route_unbound");
    }
  }

  {
    TestBrain brain = {};
    brain.brainConfig.datacenterFragment = 1;
    NoopBrainIaaS iaas = {};
    brain.iaas = &iaas;

    Machine local = {}, remote = {};
    local.uuid = uint128_t(0x9465); local.fragment = 0x55;
    remote.uuid = uint128_t(0x9466); remote.fragment = 0x56;
    ClusterMachinePeerAddress localPeer = {}, remotePeer = {};
    localPeer.address.assign("fd00:30::10"_ctv); localPeer.cidr = 64;
    remotePeer.address.assign("fd00:30::20"_ctv); remotePeer.cidr = 64;
    local.peerAddresses.push_back(localPeer);
    remote.peerAddresses.push_back(remotePeer);
    local.hardware.inventoryComplete = remote.hardware.inventoryComplete = true;
    local.hardware.cpu.logicalCores = remote.hardware.cpu.logicalCores = 4;
    local.hardware.memory.totalMB = remote.hardware.memory.totalMB = 4096;
    local.hardware.network.nics.push_back(makeNic("bond0", "5e:b7:78:2a:48:7b", "fd00:30::10/64"));
    local.hardware.network.captures.push_back(MachineToolCapture {
        .tool = "ip"_ctv,
        .phase = "route-show-ipv6"_ctv,
        .output = "[]"_ctv,
        .attempted = true,
        .succeeded = true});
    remote.hardware.network.nics.push_back(makeNic("bond0", "fa:6d:18:7d:9f:5e", "fd00:30::20/64"));
    brain.machines.insert(&local);
    brain.machines.insert(&remote);

    SwitchboardOverlayRoutingConfig config = {};
    suite.expect(brain.testBuildSwitchboardOverlayRoutingConfig(&local, config), "build_overlay_routing_config_accepts_routed_same_prefix_peer");
    suite.expect(config.machineRoutes.size() == 1, "build_overlay_routing_config_routed_same_prefix_builds_route");
    if (config.machineRoutes.size() == 1)
    {
      suite.expect(config.machineRoutes[0].useGatewayMAC, "build_overlay_routing_config_routed_same_prefix_never_uses_peer_mac");
      suite.expect(config.machineRoutes[0].nextHopMAC.size() == 0, "build_overlay_routing_config_routed_same_prefix_keeps_peer_mac_empty");
    }
  }

  {
    TestBrain brain = {};
    brain.brainConfig.datacenterFragment = 1;
    NoopBrainIaaS iaas = {};
    brain.iaas = &iaas;

    Machine local = {}, remote = {};
    local.uuid = uint128_t(0x9467); local.fragment = 0x57;
    remote.uuid = uint128_t(0x9468); remote.fragment = 0x58;
    ClusterMachinePeerAddress localPeer = {}, remotePeer = {};
    localPeer.address.assign("fd00:31::10"_ctv); localPeer.cidr = 64;
    remotePeer.address.assign("fd00:31::20"_ctv); remotePeer.cidr = 64;
    remotePeer.gateway.assign("fe80::1"_ctv);
    local.peerAddresses.push_back(localPeer);
    remote.peerAddresses.push_back(remotePeer);
    local.hardware.inventoryComplete = remote.hardware.inventoryComplete = true;
    local.hardware.cpu.logicalCores = remote.hardware.cpu.logicalCores = 4;
    local.hardware.memory.totalMB = remote.hardware.memory.totalMB = 4096;
    local.hardware.network.nics.push_back(makeNic("bond0", "5e:b7:78:2a:48:7b", "fd00:31::10/64"));
    local.hardware.network.captures.push_back(MachineToolCapture {
        .tool = "ip"_ctv,
        .phase = "route-show-ipv6"_ctv,
        .output = "[{\"dst\":\"fd00:31::/64\",\"dev\":\"bond0\",\"protocol\":\"kernel\"}]"_ctv,
        .attempted = true,
        .succeeded = true});
    remote.hardware.network.nics.push_back(makeNic("bond0", "fa:6d:18:7d:9f:5e", "fd00:31::20/64"));
    brain.machines.insert(&local);
    brain.machines.insert(&remote);

    SwitchboardOverlayRoutingConfig config = {};
    suite.expect(brain.testBuildSwitchboardOverlayRoutingConfig(&local, config), "build_overlay_routing_config_accepts_onlink_peer_with_default_gateway");
    suite.expect(config.machineRoutes.size() == 1, "build_overlay_routing_config_onlink_gateway_builds_route");
    if (config.machineRoutes.size() == 1)
    {
      suite.expect(config.machineRoutes[0].useGatewayMAC == false, "build_overlay_routing_config_onlink_gateway_uses_peer_mac");
      suite.expect(config.machineRoutes[0].nextHopMAC == "fa:6d:18:7d:9f:5e"_ctv, "build_overlay_routing_config_onlink_gateway_preserves_peer_mac");
    }
  }

  {
    TestBrain brain = {};
    brain.brainConfig.datacenterFragment = 1;
    NoopBrainIaaS iaas = {};
    brain.iaas = &iaas;

    Machine local = {}, remote = {};
    local.uuid = uint128_t(0x9469); local.fragment = 0x59;
    remote.uuid = uint128_t(0x9470); remote.fragment = 0x5a;
    for (auto *machine : {&local, &remote})
    {
      machine->hardware.inventoryComplete = true;
      machine->hardware.cpu.logicalCores = 4;
      machine->hardware.memory.totalMB = 4096;
    }
    local.hardware.network.nics.push_back(makeNic("wan0", "5e:b7:78:2a:48:7b", "fec0::10/64"));
    local.hardware.network.nics.push_back(makeNic("lan0", "5e:b7:78:2a:48:7c", "fc00:59::10/64"));
    remote.hardware.network.nics.push_back(makeNic("wan0", "fa:6d:18:7d:9f:5e", "fec0::20/64"));
    remote.hardware.network.nics.push_back(makeNic("lan0", "fa:6d:18:7d:9f:5f", "fc00:59::20/64"));
    local.hardware.network.captures.push_back(MachineToolCapture {
        .tool = "ip"_ctv,
        .phase = "route-show-ipv6"_ctv,
        .output = "[{\"dst\":\"fec0::/64\",\"dev\":\"wan0\",\"protocol\":\"ra\"},{\"dst\":\"fc00:59::/64\",\"dev\":\"lan0\",\"protocol\":\"ra\"}]"_ctv,
        .attempted = true,
        .succeeded = true});
    brain.machines.insert(&local);
    brain.machines.insert(&remote);

    SwitchboardOverlayRoutingConfig config = {};
    suite.expect(brain.testBuildSwitchboardOverlayRoutingConfig(&local, config), "build_overlay_routing_config_accepts_ra_onlink_candidates");
    suite.expect(config.machineRoutes.size() == 1, "build_overlay_routing_config_ra_onlink_builds_route");
    if (config.machineRoutes.size() == 1)
    {
      suite.expect(config.machineRoutes[0].nextHop.equals(IPAddress("fc00:59::20", true)), "build_overlay_routing_config_private_ula_outranks_fec0_ra_candidate");
      suite.expect(config.machineRoutes[0].sourceAddress.equals(IPAddress("fc00:59::10", true)), "build_overlay_routing_config_private_ula_selects_matching_source");
      suite.expect(config.machineRoutes[0].useGatewayMAC == false && config.machineRoutes[0].nextHopMAC == "fa:6d:18:7d:9f:5f"_ctv, "build_overlay_routing_config_private_ula_uses_peer_mac");
    }
  }

  {
    TestBrain brain = {};
    brain.brainConfig.datacenterFragment = 1;
    NoopBrainIaaS iaas = {};
    brain.iaas = &iaas;

    Machine local = {};
    local.uuid = uint128_t(0x9463);
    local.fragment = 0x53;
    ClusterMachinePeerAddress localPublic6 = {};
    localPublic6.address.assign("2602:fac0:0:12ab:34cd::10"_ctv);
    localPublic6.cidr = 64;
    local.peerAddresses.push_back(localPublic6);
    local.hardware.inventoryComplete = true;
    local.hardware.cpu.logicalCores = 4;
    local.hardware.memory.totalMB = 4096;
    local.hardware.network.nics.push_back(makeNic("bond0", "5e:b7:78:2a:48:7b", "fe80::10/64"));

    Machine remote = {};
    remote.uuid = uint128_t(0x9464);
    remote.fragment = 0x54;
    ClusterMachinePeerAddress remotePublic6 = {};
    remotePublic6.address.assign("2602:fac0:0:12ab:34cd::20"_ctv);
    remotePublic6.cidr = 64;
    remotePublic6.gateway.assign("fe80::1"_ctv);
    remote.peerAddresses.push_back(remotePublic6);
    remote.hardware.inventoryComplete = true;
    remote.hardware.cpu.logicalCores = 4;
    remote.hardware.memory.totalMB = 4096;
    remote.hardware.network.nics.push_back(makeNic("bond0", "fa:6d:18:7d:9f:5e", "2602:fac0:0:12ab:34cd::20/64"));

    brain.machines.insert(&local);
    brain.machines.insert(&remote);

    SwitchboardOverlayRoutingConfig config = {};
    suite.expect(brain.testBuildSwitchboardOverlayRoutingConfig(&local, config), "build_overlay_routing_config_accepts_public_peer_via_link_local_gateway");
    suite.expect(config.machineRoutes.size() == 1, "build_overlay_routing_config_builds_public_gateway_route");
    if (config.machineRoutes.size() == 1)
    {
      suite.expect(config.machineRoutes[0].nextHop.equals(IPAddress("2602:fac0:0:12ab:34cd::20", true)), "build_overlay_routing_config_preserves_public_gateway_peer_destination");
      suite.expect(config.machineRoutes[0].sourceAddress.equals(IPAddress("2602:fac0:0:12ab:34cd::10", true)), "build_overlay_routing_config_uses_public_source_for_link_local_gateway");
      suite.expect(config.machineRoutes[0].useGatewayMAC, "build_overlay_routing_config_marks_link_local_gateway_route");
    }
  }

  thisNeuron = nullptr;

  if (createdRing)
  {
    Ring::shutdownForExec();
  }

  if (suite.failed != 0)
  {
    basics_log("prodigy_brain_ipv6_topology_unit failed=%d\n", suite.failed);
    return EXIT_FAILURE;
  }

  basics_log("prodigy_brain_ipv6_topology_unit ok\n");
  return EXIT_SUCCESS;
}
