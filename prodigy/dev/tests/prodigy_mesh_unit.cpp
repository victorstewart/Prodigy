#include <networking/includes.h>
#include <services/debug.h>
#include <cpp-sort/adapters/verge_adapter.h>
#include <cpp-sort/sorters/ska_sorter.h>
#include <services/prodigy.h>
#include <prodigy/types.h>

struct container_network_subnet6_prefix {
  uint8_t value[11];
};

#include <prodigy/brain/mesh.node.h>
#include <prodigy/brain/mesh.h>

#include <array>
#include <cstdio>
#include <cstdlib>
#include <thread>
#include <vector>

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
      std::fflush(stderr);
      basics_log("FAIL: %s\n", name);
      failed += 1;
    }
  }
};

class TestMeshNode final : public MeshNode {
public:

  uint32_t advertisementActivateCalls = 0;
  uint32_t advertisementDeactivateCalls = 0;
  uint32_t subscriptionActivateCalls = 0;
  uint32_t subscriptionDeactivateCalls = 0;
  uint16_t lastSubscriptionActivatePort = 0;
  uint16_t lastSubscriptionDeactivatePort = 0;
  uint32_t shardGroup = UINT32_MAX;

  void advertisementPairing(uint128_t, uint128_t, uint64_t, uint16_t, bool activate) override
  {
    if (activate)
    {
      advertisementActivateCalls += 1;
    }
    else
    {
      advertisementDeactivateCalls += 1;
    }
  }

  void subscriptionPairing(uint128_t, uint128_t, uint64_t, uint16_t port, uint16_t, bool activate) override
  {
    if (activate)
    {
      subscriptionActivateCalls += 1;
      lastSubscriptionActivatePort = port;
    }
    else
    {
      subscriptionDeactivateCalls += 1;
      lastSubscriptionDeactivatePort = port;
    }
  }
};

constexpr static uint64_t meshService = 0xA11CEULL;
constexpr static uint16_t meshPort = 19'111;

static std::vector<uint16_t> computeJumpHashBucketsForKeys(const std::vector<uint128_t>& keys, int64_t threadSeed)
{
  Hasher::setThreadSeed(threadSeed);

  std::vector<uint16_t> buckets;
  buckets.reserve(keys.size());

  for (const uint128_t& key : keys)
  {
    uint128_t workingKey = key;
    buckets.push_back(jump_consistent_hash(reinterpret_cast<uint8_t *>(&workingKey), sizeof(workingKey)));
  }

  return buckets;
}

static void initNode(TestMeshNode& node, uint16_t applicationID, uint128_t meshAddress, int32_t capacity = 64)
{
  node.applicationID = applicationID;
  node.meshAddress = meshAddress;
  node.remainingSubscriberCapacity = capacity;
}

static void testJumpConsistentHashStableAcrossThreadSeeds(TestSuite& suite)
{
  const int64_t originalGlobalSeed = Hasher::globalSeed();
  const int64_t originalThreadSeed = Hasher::threadSeed();
  Hasher::setGlobalSeed(0x02468ACE13579BDFLL);

  std::vector<uint128_t> keys;
  keys.push_back(uint128_t(11'329'350'464'516'745'216ULL) | (uint128_t(13'213'379'408'606'233'272ULL) << 64));
  keys.push_back(uint128_t(5'743'192'639'385'774'080ULL) | (uint128_t(14'767'483'417'386'435'866ULL) << 64));

  for (uint64_t index = 0; index < 32; ++index)
  {
    const uint64_t low = 0x3000000000000000ULL + (index * 0x9E3779B185EBCA87ULL);
    const uint64_t high = 0x4000000000000000ULL + (index * 0xC2B2AE3D27D4EB4FULL);
    keys.push_back(uint128_t(low) | (uint128_t(high) << 64));
  }

  const std::vector<uint16_t> reference = computeJumpHashBucketsForKeys(keys, 111);

  std::vector<uint16_t> workerBucketsA;
  std::thread workerA([&]() -> void {
    workerBucketsA = computeJumpHashBucketsForKeys(keys, 222);
  });
  workerA.join();

  std::vector<uint16_t> workerBucketsB;
  std::thread workerB([&]() -> void {
    workerBucketsB = computeJumpHashBucketsForKeys(keys, 333);
  });
  workerB.join();

  suite.expect(workerBucketsA == reference, "mesh_jump_hash_stable_across_thread_seed_a");
  suite.expect(workerBucketsB == reference, "mesh_jump_hash_stable_across_thread_seed_b");

  Hasher::setGlobalSeed(originalGlobalSeed);
  Hasher::setThreadSeed(originalThreadSeed);
}

static void testJumpConsistentHashStableAcrossDefaultGlobalSeed(TestSuite& suite)
{
  const int64_t originalGlobalSeed = Hasher::globalSeed();
  const int64_t originalThreadSeed = Hasher::threadSeed();

  suite.expect(Hasher::globalSeed() == Hasher::defaultGlobalSeed(), "mesh_jump_hash_default_global_seed");

  std::vector<uint128_t> keys;
  keys.push_back(uint128_t(211'519'444'849'527'808ULL) | (uint128_t(12'949'714'390'353'147'497ULL) << 64));
  keys.push_back(uint128_t(17'135'719'469'053'349'632ULL) | (uint128_t(10'903'082'970'765'322'110ULL) << 64));

  const std::vector<uint16_t> reference = computeJumpHashBucketsForKeys(keys, 444);

  std::vector<uint16_t> workerBuckets;
  std::thread worker([&]() -> void {
    workerBuckets = computeJumpHashBucketsForKeys(keys, 555);
  });
  worker.join();

  suite.expect(workerBuckets == reference, "mesh_jump_hash_default_global_seed_stable_across_threads");

  Hasher::setGlobalSeed(originalGlobalSeed);
  Hasher::setThreadSeed(originalThreadSeed);
}

static void configureAdvertisement(TestMeshNode& node, uint64_t service, uint16_t port)
{
  node.advertisements.insert_or_assign(service, Advertisement(service, ContainerState::scheduled, ContainerState::destroying, port));
}

static void configureSubscription(TestMeshNode& node, uint64_t service, SubscriptionNature nature)
{
  node.subscriptions.insert_or_assign(service, Subscription(service, ContainerState::scheduled, ContainerState::destroying, nature));
}

template <size_t NAdvertisers, size_t NSubscribers>
static bool validateMeshInvariants(
    Mesh& mesh,
    uint64_t service,
    const std::array<TestMeshNode *, NAdvertisers>& advertisers,
    const std::array<TestMeshNode *, NSubscribers>& subscribers,
    char *error,
    size_t errorCapacity)
{
  uint32_t nAdvertising = 0;
  for (TestMeshNode *advertiser : advertisers)
  {
    if (mesh.isAdvertising(service, advertiser))
    {
      nAdvertising += 1;
    }
  }

  for (TestMeshNode *subscriber : subscribers)
  {
    if (subscriber->subscriptions.contains(service) == false)
    {
      std::snprintf(error, errorCapacity, "subscriber %u missing subscription map entry", unsigned(subscriber->applicationID));
      return false;
    }

    auto nature = subscriber->subscriptions[service].nature;
    uint32_t nLinks = subscriber->subscribedTo.countEntriesFor(service);

    switch (nature)
    {
      case SubscriptionNature::any:
        {
          if (nLinks > 1)
          {
            std::snprintf(error, errorCapacity, "any subscriber %u has %u links", unsigned(subscriber->applicationID), unsigned(nLinks));
            return false;
          }
          break;
        }
      case SubscriptionNature::exclusiveSome:
        {
          if (nLinks > nAdvertising)
          {
            std::snprintf(error, errorCapacity, "exclusiveSome subscriber %u has %u links (advertisers=%u)", unsigned(subscriber->applicationID), unsigned(nLinks), unsigned(nAdvertising));
            return false;
          }
          break;
        }
      case SubscriptionNature::all:
        {
          if (nLinks != nAdvertising)
          {
            std::snprintf(error, errorCapacity, "all subscriber %u has %u links (advertisers=%u)", unsigned(subscriber->applicationID), unsigned(nLinks), unsigned(nAdvertising));
            return false;
          }
          break;
        }
      case SubscriptionNature::none:
        {
          if (nLinks != 0)
          {
            std::snprintf(error, errorCapacity, "none subscriber %u has %u links", unsigned(subscriber->applicationID), unsigned(nLinks));
            return false;
          }
          break;
        }
    }

    auto& linkedAdvertisers = subscriber->subscribedTo.entriesFor(service);
    for (MeshNode *linkedAdvertiserBase : linkedAdvertisers)
    {
      auto *linkedAdvertiser = static_cast<TestMeshNode *>(linkedAdvertiserBase);
      if (linkedAdvertiser->advertisingTo.hasEntryFor(service, subscriber) == false)
      {
        std::snprintf(error, errorCapacity, "asymmetric link sub=%u adv=%u missing adv->sub edge", unsigned(subscriber->applicationID), unsigned(linkedAdvertiser->applicationID));
        return false;
      }

      if (mesh.pairingSecretFor(linkedAdvertiser, subscriber, service) == 0)
      {
        std::snprintf(error, errorCapacity, "missing pairing secret sub=%u adv=%u", unsigned(subscriber->applicationID), unsigned(linkedAdvertiser->applicationID));
        return false;
      }
    }
  }

  for (TestMeshNode *advertiser : advertisers)
  {
    auto& linkedSubscribers = advertiser->advertisingTo.entriesFor(service);
    for (MeshNode *linkedSubscriberBase : linkedSubscribers)
    {
      auto *linkedSubscriber = static_cast<TestMeshNode *>(linkedSubscriberBase);
      if (linkedSubscriber->subscribedTo.hasEntryFor(service, advertiser) == false)
      {
        std::snprintf(error, errorCapacity, "asymmetric link adv=%u sub=%u missing sub->adv edge", unsigned(advertiser->applicationID), unsigned(linkedSubscriber->applicationID));
        return false;
      }
    }
  }

  return true;
}

static void testStatefulShardGroupEncodingCeiling(TestSuite& suite)
{
  const uint64_t prefix = MeshServices::generateStatefulService(77, 3);
  suite.expect(MeshServices::isPrefix(prefix) && maxStatefulShardGroups == 1022u,
               "mesh_shard_group_ceiling_is_derived_from_the_group_bits");

  // The last encodable group stays a distinct shard under its prefix.
  const uint64_t lastGroup = MeshServices::constrainPrefixToGroup(prefix, maxStatefulShardGroups - 1u);
  suite.expect(lastGroup != prefix && MeshServices::isShard(lastGroup) && !MeshServices::isPrefix(lastGroup) &&
                   MeshServices::getGroup(lastGroup) == 1021u && MeshServices::prefixContainsShard(prefix, lastGroup) &&
                   lastGroup != MeshServices::constrainPrefixToGroup(prefix, 1020u),
               "mesh_shard_group_1021_encodes_distinctly_from_the_prefix");

  // One past the ceiling must not alias the prefix nor spill into service bits.
  const uint64_t pastCeiling = MeshServices::constrainPrefixToGroup(prefix, maxStatefulShardGroups);
  const uint64_t wrapped = MeshServices::constrainPrefixToGroup(prefix, maxStatefulShardGroups + 1u);
  const uint64_t truncated = MeshServices::constrainPrefixToGroup(prefix, 0x10000u);
  suite.expect(pastCeiling != prefix && !MeshServices::isShard(pastCeiling) && !MeshServices::isPrefix(pastCeiling) &&
                   !MeshServices::prefixContainsShard(prefix, pastCeiling) &&
                   !MeshServices::isShard(wrapped) && !MeshServices::prefixContainsShard(prefix, wrapped) &&
                   truncated != MeshServices::constrainPrefixToGroup(prefix, 0u) && !MeshServices::isShard(truncated),
               "mesh_shard_group_past_the_ceiling_fails_closed");

  // Slot ownership neither narrows a group count nor accepts an unencodable one.
  uint32_t ownedAtCeiling = 0, ownedPastCeiling = 0, ownedTruncated = 0;
  for (uint32_t group = 0; group < maxStatefulShardGroups; ++group)
    forEachStatefulServiceSlotOwnedByGroup(group, maxStatefulShardGroups, [&](uint16_t) { ownedAtCeiling += 1; });
  forEachStatefulServiceSlotOwnedByGroup(0u, maxStatefulShardGroups + 1u, [&](uint16_t) { ownedPastCeiling += 1; });
  forEachStatefulServiceSlotOwnedByGroup(0u, 0x10001u, [&](uint16_t) { ownedTruncated += 1; });
  suite.expect(ownedAtCeiling == nStatefulServiceGroupSlots && ownedPastCeiling == 0 && ownedTruncated == 0,
               "mesh_shard_group_slot_ownership_respects_the_ceiling");
}

static void testAnyAndRebalancePaths(TestSuite& suite)
{
  Mesh mesh;
  TestMeshNode a1;
  TestMeshNode a2;
  TestMeshNode s1;
  TestMeshNode s2;
  TestMeshNode s3;

  initNode(a1, 1, 0x01);
  initNode(a2, 2, 0x02);
  initNode(s1, 11, 0x11);
  initNode(s2, 12, 0x12);
  initNode(s3, 13, 0x13);

  configureAdvertisement(a1, meshService, meshPort);
  configureAdvertisement(a2, meshService, meshPort);
  configureSubscription(s1, meshService, SubscriptionNature::any);
  configureSubscription(s2, meshService, SubscriptionNature::any);
  configureSubscription(s3, meshService, SubscriptionNature::any);

  mesh.advertise(meshService, &a1, meshPort, true);
  mesh.subscribe(meshService, &s1, SubscriptionNature::any, true);
  mesh.subscribe(meshService, &s2, SubscriptionNature::any, true);

  suite.expect(a1.advertisingTo.countEntriesFor(meshService) == 2, "mesh_any_initially_single_advertiser_takes_all");
  suite.expect(s1.subscribedTo.countEntriesFor(meshService) == 1, "mesh_any_subscriber1_has_single_link");
  suite.expect(s2.subscribedTo.countEntriesFor(meshService) == 1, "mesh_any_subscriber2_has_single_link");

  mesh.advertise(meshService, &a2, meshPort, true);

  uint32_t a1Load = a1.advertisingTo.countEntriesFor(meshService);
  uint32_t a2Load = a2.advertisingTo.countEntriesFor(meshService);
  suite.expect(a1Load == 2 && a2Load == 0, "mesh_any_existing_pairings_stay_pinned_when_new_advertiser_arrives");
  suite.expect(s1.subscriptionDeactivateCalls == 0 && s2.subscriptionDeactivateCalls == 0, "mesh_any_new_advertiser_does_not_deactivate_live_subscribers");

  mesh.subscribe(meshService, &s3, SubscriptionNature::any, true);
  suite.expect(s3.subscribedTo.hasEntryFor(meshService, &a2), "mesh_any_new_subscriber_prefers_fresh_capacity_after_new_advertiser");
  suite.expect(a2.advertisingTo.countEntriesFor(meshService) == 1, "mesh_any_new_advertiser_serves_future_subscribers");

  mesh.stopAdvertisement(meshService, &a1, true);
  suite.expect(a1.advertisingTo.countEntriesFor(meshService) == 0, "mesh_any_stopAdvertisement_clears_old_advertiser_links");
  suite.expect(s1.subscribedTo.hasEntryFor(meshService, &a2), "mesh_any_subscriber1_resubscribed_after_advertiser_stop");
  suite.expect(s2.subscribedTo.hasEntryFor(meshService, &a2), "mesh_any_subscriber2_resubscribed_after_advertiser_stop");
  suite.expect(s3.subscribedTo.hasEntryFor(meshService, &a2), "mesh_any_subscriber3_stays_on_surviving_advertiser_after_stop");

  mesh.stopSubscription(meshService, &s2, SubscriptionNature::any, true);
  suite.expect(s2.subscribedTo.countEntriesFor(meshService) == 0, "mesh_any_stopSubscription_clears_links");
  suite.expect(a2.advertisingTo.hasEntryFor(meshService, &s2) == false, "mesh_any_stopSubscription_removes_reverse_edge");
}

static void testAnyUnpairedStartupPath(TestSuite& suite)
{
  Mesh mesh;
  TestMeshNode a1;
  TestMeshNode a2;
  TestMeshNode s1;

  initNode(a1, 21, 0x21);
  initNode(a2, 22, 0x22);
  initNode(s1, 31, 0x31);

  configureAdvertisement(a1, meshService, meshPort);
  configureAdvertisement(a2, meshService, meshPort);
  configureSubscription(s1, meshService, SubscriptionNature::any);

  mesh.subscribe(meshService, &s1, SubscriptionNature::any, true);
  mesh.advertise(meshService, &a1, meshPort, true);
  suite.expect(s1.subscribedTo.countEntriesFor(meshService) == 1, "mesh_any_single_advertiser_startup_pairs_immediately");
  suite.expect(s1.subscribedTo.hasEntryFor(meshService, &a1), "mesh_any_single_advertiser_startup_links_first_advertiser");

  mesh.advertise(meshService, &a2, meshPort, true);
  suite.expect(s1.subscribedTo.countEntriesFor(meshService) == 1, "mesh_any_second_advertiser_keeps_single_link");
}

static void testStopAdvertisementPreservesSubscriberDeactivatePort(TestSuite& suite)
{
  Mesh mesh;
  TestMeshNode advertiser;
  TestMeshNode subscriber;

  initNode(advertiser, 32, 0x32);
  initNode(subscriber, 33, 0x33);

  configureAdvertisement(advertiser, meshService, meshPort);
  configureSubscription(subscriber, meshService, SubscriptionNature::all);

  mesh.advertise(meshService, &advertiser, meshPort, true);
  mesh.subscribe(meshService, &subscriber, SubscriptionNature::all, true);

  suite.expect(subscriber.subscriptionActivateCalls == 1, "mesh_stopAdvertisement_port_activate_delivered_once");
  suite.expect(subscriber.lastSubscriptionActivatePort == meshPort, "mesh_stopAdvertisement_port_activate_uses_advertised_port");

  advertiser.advertisements.erase(meshService);
  mesh.stopAdvertisement(meshService, &advertiser, true);

  suite.expect(subscriber.subscriptionDeactivateCalls == 1, "mesh_stopAdvertisement_port_deactivate_delivered_once");
  suite.expect(subscriber.lastSubscriptionDeactivatePort == meshPort, "mesh_stopAdvertisement_port_deactivate_preserves_original_port");
}

static void testExclusiveSomePaths(TestSuite& suite)
{
  Mesh mesh;
  TestMeshNode a1;
  TestMeshNode a2;
  TestMeshNode a3;
  TestMeshNode a4;
  TestMeshNode s1;
  TestMeshNode s2;

  initNode(a1, 41, 0x41);
  initNode(a2, 42, 0x42);
  initNode(a3, 43, 0x43);
  initNode(a4, 44, 0x44);
  initNode(s1, 51, 0x51);
  initNode(s2, 52, 0x52);

  configureAdvertisement(a1, meshService, meshPort);
  configureAdvertisement(a2, meshService, meshPort);
  configureAdvertisement(a3, meshService, meshPort);
  configureAdvertisement(a4, meshService, meshPort);
  configureSubscription(s1, meshService, SubscriptionNature::exclusiveSome);
  configureSubscription(s2, meshService, SubscriptionNature::exclusiveSome);

  mesh.subscribe(meshService, &s1, SubscriptionNature::exclusiveSome, true);
  mesh.advertise(meshService, &a1, meshPort, true);
  mesh.advertise(meshService, &a2, meshPort, true);
  mesh.advertise(meshService, &a3, meshPort, true);
  mesh.advertise(meshService, &a4, meshPort, true);

  suite.expect(s1.subscribedTo.countEntriesFor(meshService) == 4, "mesh_some_single_subscriber_initially_takes_all");

  mesh.subscribe(meshService, &s2, SubscriptionNature::exclusiveSome, true);

  uint32_t s1Load = s1.subscribedTo.countEntriesFor(meshService);
  uint32_t s2Load = s2.subscribedTo.countEntriesFor(meshService);
  suite.expect(s1Load == 2 && s2Load == 2, "mesh_some_rebalances_from_donor_on_new_subscriber");

  mesh.stopSubscription(meshService, &s1, SubscriptionNature::exclusiveSome, true);
  suite.expect(s1.subscribedTo.countEntriesFor(meshService) == 0, "mesh_some_stopSubscription_clears_removed_subscriber");
  suite.expect(s2.subscribedTo.countEntriesFor(meshService) == 4, "mesh_some_stopSubscription_redistributes_to_remaining_subscribers");

  mesh.stopSubscription(meshService, &s2, SubscriptionNature::exclusiveSome, true);
  suite.expect(s2.subscribedTo.countEntriesFor(meshService) == 0, "mesh_some_stopSubscription_last_subscriber_clears_all_links");
  suite.expect(a1.advertisingTo.countEntriesFor(meshService) == 0, "mesh_some_advertiser1_cleared_after_last_subscriber_stop");
  suite.expect(a2.advertisingTo.countEntriesFor(meshService) == 0, "mesh_some_advertiser2_cleared_after_last_subscriber_stop");
  suite.expect(a3.advertisingTo.countEntriesFor(meshService) == 0, "mesh_some_advertiser3_cleared_after_last_subscriber_stop");
  suite.expect(a4.advertisingTo.countEntriesFor(meshService) == 0, "mesh_some_advertiser4_cleared_after_last_subscriber_stop");
}

static void testAllAndStopAllPaths(TestSuite& suite)
{
  Mesh mesh;
  TestMeshNode a1;
  TestMeshNode a2;
  TestMeshNode s1;
  TestMeshNode s2;

  initNode(a1, 61, 0x61);
  initNode(a2, 62, 0x62);
  initNode(s1, 71, 0x71);
  initNode(s2, 72, 0x72);

  configureAdvertisement(a1, meshService, meshPort);
  configureAdvertisement(a2, meshService, meshPort);
  configureSubscription(s1, meshService, SubscriptionNature::all);
  configureSubscription(s2, meshService, SubscriptionNature::all);

  mesh.advertise(meshService, &a1, meshPort, true);
  mesh.advertise(meshService, &a2, meshPort, true);
  mesh.subscribe(meshService, &s1, SubscriptionNature::all, true);
  mesh.subscribe(meshService, &s2, SubscriptionNature::all, true);

  suite.expect(s1.subscribedTo.countEntriesFor(meshService) == 2, "mesh_all_subscriber1_links_to_all_advertisers");
  suite.expect(s2.subscribedTo.countEntriesFor(meshService) == 2, "mesh_all_subscriber2_links_to_all_advertisers");

  mesh.stopAdvertisement(meshService, &a1, true);
  suite.expect(s1.subscribedTo.countEntriesFor(meshService) == 1, "mesh_all_stopAdvertisement_removes_subscriber1_edge");
  suite.expect(s2.subscribedTo.countEntriesFor(meshService) == 1, "mesh_all_stopAdvertisement_removes_subscriber2_edge");

  mesh.stopAllSubscriptions(&s1);
  suite.expect(s1.subscribedTo.countEntriesFor(meshService) == 0, "mesh_stopAllSubscriptions_removes_all_edges");

  mesh.stopAllAdvertisments(&a2);
  suite.expect(s2.subscribedTo.countEntriesFor(meshService) == 0, "mesh_stopAllAdvertisments_removes_all_reverse_edges");
  suite.expect(mesh.isAdvertising(meshService, &a2) == false, "mesh_stopAllAdvertisments_marks_not_advertising");
}

static void testAllSubscriptionSkipsSelfPairing(TestSuite& suite)
{
  Mesh mesh;
  TestMeshNode replicaA;
  TestMeshNode replicaB;
  TestMeshNode replicaC;

  initNode(replicaA, 81, 0x81);
  initNode(replicaB, 82, 0x82);
  initNode(replicaC, 83, 0x83);

  for (TestMeshNode *replica : {&replicaA, &replicaB, &replicaC})
  {
    configureAdvertisement(*replica, meshService, meshPort);
    configureSubscription(*replica, meshService, SubscriptionNature::all);
  }

  mesh.advertise(meshService, &replicaA, meshPort, true);
  mesh.advertise(meshService, &replicaB, meshPort, true);
  mesh.advertise(meshService, &replicaC, meshPort, true);
  mesh.subscribe(meshService, &replicaA, SubscriptionNature::all, true);
  mesh.subscribe(meshService, &replicaB, SubscriptionNature::all, true);
  mesh.subscribe(meshService, &replicaC, SubscriptionNature::all, true);

  suite.expect(replicaA.subscribedTo.countEntriesFor(meshService) == 2, "mesh_all_self_subscriber_a_links_only_remote_advertisers");
  suite.expect(replicaB.subscribedTo.countEntriesFor(meshService) == 2, "mesh_all_self_subscriber_b_links_only_remote_advertisers");
  suite.expect(replicaC.subscribedTo.countEntriesFor(meshService) == 2, "mesh_all_self_subscriber_c_links_only_remote_advertisers");
  suite.expect(replicaA.subscribedTo.hasEntryFor(meshService, &replicaA) == false, "mesh_all_self_subscriber_a_no_self_edge");
  suite.expect(replicaB.subscribedTo.hasEntryFor(meshService, &replicaB) == false, "mesh_all_self_subscriber_b_no_self_edge");
  suite.expect(replicaC.subscribedTo.hasEntryFor(meshService, &replicaC) == false, "mesh_all_self_subscriber_c_no_self_edge");
}

static void testAllStatefulStartupSequencePairsEveryReplica(TestSuite& suite)
{
  Mesh mesh;
  TestMeshNode replicaA;
  TestMeshNode replicaB;
  TestMeshNode replicaC;

  initNode(replicaA, 91, 0x91);
  initNode(replicaB, 92, 0x92);
  initNode(replicaC, 93, 0x93);

  auto scheduleReplica = [&](TestMeshNode& replica) -> void {
    configureAdvertisement(replica, meshService, meshPort);
    configureSubscription(replica, meshService, SubscriptionNature::all);
    mesh.advertise(meshService, &replica, meshPort, false);
    mesh.subscribe(meshService, &replica, SubscriptionNature::all, false);
  };

  scheduleReplica(replicaA);
  scheduleReplica(replicaB);
  scheduleReplica(replicaC);

  suite.expect(replicaA.subscribedTo.countEntriesFor(meshService) == 2, "mesh_all_startup_sequence_a_subscribes_to_two_peers");
  suite.expect(replicaB.subscribedTo.countEntriesFor(meshService) == 2, "mesh_all_startup_sequence_b_subscribes_to_two_peers");
  suite.expect(replicaC.subscribedTo.countEntriesFor(meshService) == 2, "mesh_all_startup_sequence_c_subscribes_to_two_peers");
  suite.expect(replicaA.advertisingTo.countEntriesFor(meshService) == 2, "mesh_all_startup_sequence_a_advertises_to_two_peers");
  suite.expect(replicaB.advertisingTo.countEntriesFor(meshService) == 2, "mesh_all_startup_sequence_b_advertises_to_two_peers");
  suite.expect(replicaC.advertisingTo.countEntriesFor(meshService) == 2, "mesh_all_startup_sequence_c_advertises_to_two_peers");
}

static void testStopAllInvalidatesBootingPairingHalves(TestSuite& suite)
{
  Mesh subscriberRetirement;
  TestMeshNode advertiser;
  TestMeshNode subscriber;
  initNode(advertiser, 91, 0x91);
  initNode(subscriber, 92, 0x92);
  configureAdvertisement(advertiser, meshService, meshPort);
  configureSubscription(subscriber, meshService, SubscriptionNature::any);
  subscriberRetirement.logAdvertisement(&advertiser, meshService, true);
  subscriberRetirement.logSubscription(&subscriber, meshService, SubscriptionNature::any, true);
  subscriberRetirement.logAdvertisementPairing(901, &advertiser, AdvertisementPairing(901, subscriber.meshAddress, meshService));
  subscriberRetirement.logSubscriptionPairing(901, &subscriber, SubscriptionPairing(901, advertiser.meshAddress, meshService, meshPort));
  subscriberRetirement.stopAllSubscriptions(&subscriber);
  subscriberRetirement.unifyPairingHalves();
  suite.expect(subscriberRetirement.pairingSecretFor(&advertiser, &subscriber, meshService) == 0, "mesh_stopAllSubscriptions_invalidates_booting_complete_half");
  suite.expect(advertiser.advertisementDeactivateCalls == 1, "mesh_stopAllSubscriptions_repairs_surviving_advertiser_half");
  suite.expect(advertiser.advertisingTo.countEntriesFor(meshService) == 0 && subscriber.subscribedTo.countEntriesFor(meshService) == 0, "mesh_stopAllSubscriptions_removes_retired_node_global_adjacency");
  TestMeshNode replacementSubscriber;
  initNode(replacementSubscriber, 95, 0x95);
  configureSubscription(replacementSubscriber, meshService, SubscriptionNature::any);
  subscriberRetirement.logSubscription(&replacementSubscriber, meshService, SubscriptionNature::any);
  suite.expect(replacementSubscriber.subscriptionActivateCalls == 1 && advertiser.advertisingTo.countEntriesFor(meshService) == 1, "mesh_stopAllSubscriptions_replacement_subscriber_pairs_with_live_advertiser");
  suite.expect(subscriber.subscriptionActivateCalls == 0 && subscriber.subscribedTo.countEntriesFor(meshService) == 0, "mesh_stopAllSubscriptions_replacement_does_not_notify_retired_subscriber");

  Mesh advertiserRetirement;
  TestMeshNode advertiser2;
  TestMeshNode subscriber2;
  initNode(advertiser2, 93, 0x93);
  initNode(subscriber2, 94, 0x94);
  configureAdvertisement(advertiser2, meshService, meshPort);
  configureSubscription(subscriber2, meshService, SubscriptionNature::any);
  advertiserRetirement.logAdvertisement(&advertiser2, meshService, true);
  advertiserRetirement.logSubscription(&subscriber2, meshService, SubscriptionNature::any, true);
  advertiserRetirement.logAdvertisementPairing(902, &advertiser2, AdvertisementPairing(902, subscriber2.meshAddress, meshService));
  advertiserRetirement.logSubscriptionPairing(902, &subscriber2, SubscriptionPairing(902, advertiser2.meshAddress, meshService, meshPort));
  advertiserRetirement.stopAllAdvertisments(&advertiser2);
  advertiserRetirement.unifyPairingHalves();
  suite.expect(advertiserRetirement.pairingSecretFor(&advertiser2, &subscriber2, meshService) == 0, "mesh_stopAllAdvertisments_invalidates_booting_complete_half");
  suite.expect(subscriber2.subscriptionDeactivateCalls == 1, "mesh_stopAllAdvertisments_repairs_surviving_subscriber_half");
  suite.expect(advertiser2.advertisingTo.countEntriesFor(meshService) == 0 && subscriber2.subscribedTo.countEntriesFor(meshService) == 0, "mesh_stopAllAdvertisments_removes_retired_node_global_adjacency");
}


// Any sharded stateful client prefix: the rule is generic.
static const uint64_t shardedClientPrefix = MeshServices::generateStatefulService(41, 1);

static void initGroupAdvertiser(TestMeshNode& node, uint16_t applicationID, uint128_t meshAddress, uint32_t group)
{
  initNode(node, applicationID, meshAddress);
  node.shardGroup = group;
  configureAdvertisement(node, MeshServices::constrainPrefixToGroup(shardedClientPrefix, uint16_t(group)), meshPort);
}

static void initAnySubscriber(TestMeshNode& node, uint128_t meshAddress, uint64_t service = shardedClientPrefix)
{
  initNode(node, 42, meshAddress);
  configureSubscription(node, service, SubscriptionNature::any);
}

static uint32_t groupPairings(TestMeshNode& subscriber, uint32_t group)
{
  return subscriber.subscribedTo.countEntriesFor(MeshServices::constrainPrefixToGroup(shardedClientPrefix, uint16_t(group)));
}

static void advertiseGroup(Mesh& mesh, TestMeshNode& advertiser)
{
  mesh.advertise(MeshServices::constrainPrefixToGroup(shardedClientPrefix, uint16_t(advertiser.shardGroup)), &advertiser, meshPort, true);
}

// A client routes slots across every shard group, so an `any` subscription
// to a sharded stateful prefix holds exactly one pairing in each advertised
// group.  One group still means one pairing, and an `any` subscription to an
// exact service is unchanged.
static void testAnyPrefixPairsOncePerShardGroup(TestSuite& suite)
{
  Mesh mesh;
  TestMeshNode g0a, g0b, g1a, g1b, g2a, anyClient, exact, single;
  initGroupAdvertiser(g0a, 41, 0x301, 0);
  initGroupAdvertiser(g0b, 41, 0x302, 0);
  initGroupAdvertiser(g1a, 41, 0x303, 1);
  initGroupAdvertiser(g1b, 41, 0x304, 1);
  initGroupAdvertiser(g2a, 41, 0x305, 2);
  initAnySubscriber(anyClient, 0x601);
  initAnySubscriber(exact, 0x602, MeshServices::constrainPrefixToGroup(shardedClientPrefix, 0));
  initAnySubscriber(single, 0x603);

  // A single advertised group: one pairing, exactly as before.
  advertiseGroup(mesh, g0a);
  advertiseGroup(mesh, g0b);
  mesh.subscribe(shardedClientPrefix, &single, SubscriptionNature::any, true);
  suite.expect(groupPairings(single, 0) == 1 && single.subscriptionActivateCalls == 1,
      "mesh_any_prefix_with_one_shard_group_holds_one_pairing");
  mesh.stopSubscription(shardedClientPrefix, &single, SubscriptionNature::any, true);

  for (TestMeshNode *advertiser : {&g1a, &g1b}) advertiseGroup(mesh, *advertiser);
  mesh.subscribe(shardedClientPrefix, &anyClient, SubscriptionNature::any, true);
  mesh.subscribe(MeshServices::constrainPrefixToGroup(shardedClientPrefix, 0), &exact, SubscriptionNature::any, true);
  suite.expect(groupPairings(anyClient, 0) == 1 && groupPairings(anyClient, 1) == 1 && anyClient.subscriptionActivateCalls == 2,
      "mesh_any_prefix_pairs_one_advertiser_in_each_shard_group");
  suite.expect(groupPairings(exact, 0) == 1 && groupPairings(exact, 1) == 0 && exact.subscriptionActivateCalls == 1,
      "mesh_any_exact_group_subscription_keeps_one_pairing");

  // A new whole group gets its own pairing without touching the others.
  const uint64_t group0 = MeshServices::constrainPrefixToGroup(shardedClientPrefix, 0);
  MeshNode *group0Advertiser = nullptr;
  for (TestMeshNode *candidate : {&g0a, &g0b})
    if (anyClient.subscribedTo.hasEntryFor(group0, candidate)) group0Advertiser = candidate;
  const uint128_t group0Secret = group0Advertiser ? mesh.pairingSecretFor(group0Advertiser, &anyClient, group0) : 0;
  advertiseGroup(mesh, g2a);
  suite.expect(groupPairings(anyClient, 2) == 1 && anyClient.subscribedTo.hasEntryFor(
          MeshServices::constrainPrefixToGroup(shardedClientPrefix, 2), &g2a) &&
      g2a.advertisementActivateCalls == 1 && anyClient.subscriptionActivateCalls == 3 &&
      anyClient.subscriptionDeactivateCalls == 0 && group0Secret != 0 &&
      mesh.pairingSecretFor(group0Advertiser, &anyClient, group0) == group0Secret,
      "mesh_any_prefix_pairs_a_new_shard_group_and_keeps_existing_group_pairings");
  suite.expect(groupPairings(exact, 0) == 1 && groupPairings(exact, 2) == 0 && exact.subscriptionActivateCalls == 1,
      "mesh_any_exact_group_subscription_ignores_a_new_group");
}

// Replacing the paired member of one group re-pairs that group only.
static void testAnyPrefixReplacesOneShardGroupInPlace(TestSuite& suite)
{
  Mesh mesh;
  TestMeshNode g0a, g1a, g1b, anyClient;
  initGroupAdvertiser(g0a, 41, 0x311, 0);
  initGroupAdvertiser(g1a, 41, 0x312, 1);
  initGroupAdvertiser(g1b, 41, 0x313, 1);
  initAnySubscriber(anyClient, 0x611);
  advertiseGroup(mesh, g0a);
  advertiseGroup(mesh, g1a);
  mesh.subscribe(shardedClientPrefix, &anyClient, SubscriptionNature::any, true);
  advertiseGroup(mesh, g1b);
  const uint64_t group0 = MeshServices::constrainPrefixToGroup(shardedClientPrefix, 0);
  const uint64_t group1 = MeshServices::constrainPrefixToGroup(shardedClientPrefix, 1);
  const uint128_t group0Secret = mesh.pairingSecretFor(&g0a, &anyClient, group0);
  suite.expect(group0Secret != 0 && anyClient.subscribedTo.hasEntryFor(group1, &g1a) && groupPairings(anyClient, 1) == 1,
      "mesh_any_prefix_group_replacement_fixture_pairs_both_groups");

  // Withdraw the old pairing first, then pair the already-ready sibling.
  g1a.advertisements.erase(group1);
  mesh.stopAdvertisement(group1, &g1a, true);
  suite.expect(anyClient.subscriptionDeactivateCalls == 1 && !anyClient.subscribedTo.hasEntryFor(group1, &g1a) &&
      anyClient.subscribedTo.hasEntryFor(group1, &g1b) && groupPairings(anyClient, 1) == 1,
      "mesh_any_prefix_replaces_only_the_withdrawn_group_pairing");
  suite.expect(mesh.pairingSecretFor(&g0a, &anyClient, group0) == group0Secret && groupPairings(anyClient, 0) == 1 &&
      g0a.advertisementDeactivateCalls == 0,
      "mesh_any_prefix_group_replacement_leaves_other_groups_undisturbed");
}

// Recovery keeps exactly one pairing per group and retires duplicates.
static void testAnyPrefixRecoveryKeepsOnePairingPerShardGroup(TestSuite& suite)
{
  Mesh mesh;
  TestMeshNode g0a, g0b, g1a, anyClient;
  initGroupAdvertiser(g0a, 41, 0x321, 0);
  initGroupAdvertiser(g0b, 41, 0x322, 0);
  initGroupAdvertiser(g1a, 41, 0x323, 1);
  initAnySubscriber(anyClient, 0x621);
  const uint64_t group0 = MeshServices::constrainPrefixToGroup(shardedClientPrefix, 0);
  const uint64_t group1 = MeshServices::constrainPrefixToGroup(shardedClientPrefix, 1);
  mesh.logAdvertisement(&g0a, group0, true);
  mesh.logAdvertisement(&g0b, group0, true);
  mesh.logAdvertisement(&g1a, group1, true);
  mesh.logSubscription(&anyClient, shardedClientPrefix, SubscriptionNature::any, true);
  const auto recover = [&](uint128_t secret, TestMeshNode& advertiser, uint64_t service) {
    mesh.logAdvertisementPairing(secret, &advertiser, AdvertisementPairing(secret, anyClient.meshAddress, service), true);
    mesh.logSubscriptionPairing(secret, &anyClient, SubscriptionPairing(secret, advertiser.meshAddress, service, meshPort));
  };
  recover(0x51, g0a, group0);
  recover(0x52, g0b, group0);
  recover(0x53, g1a, group1);
  mesh.unifyPairingHalves();
  suite.expect(mesh.pairingSecretFor(&g0a, &anyClient, group0) == 0x51 && mesh.pairingSecretFor(&g0b, &anyClient, group0) == 0 &&
      g0b.advertisementDeactivateCalls == 1 && groupPairings(anyClient, 0) == 1,
      "mesh_unify_keeps_one_recovered_pairing_in_a_duplicated_shard_group");
  suite.expect(mesh.pairingSecretFor(&g1a, &anyClient, group1) == 0x53 && groupPairings(anyClient, 1) == 1 &&
      g1a.advertisementDeactivateCalls == 0,
      "mesh_unify_keeps_each_other_shard_group_pairing");
}

// A probe that must reach every member of a stateful database subscribes to
// its client prefix with `all`. Every member of every shard group that
// advertises the client role holds a pairing with it: the one-per-group `any`
// rule never narrows `all`, and no application ID changes that.
struct AllPrefixFixture {
  uint64_t prefix;
  uint16_t memberApplicationID;
  uint16_t probeApplicationID;
};

static uint64_t shardClient(uint64_t prefix, uint32_t group)
{
  return MeshServices::constrainPrefixToGroup(prefix, group);
}

static void initPrefixMember(TestMeshNode& node, const AllPrefixFixture& fixture, uint128_t meshAddress, uint32_t group)
{
  initNode(node, fixture.memberApplicationID, meshAddress);
  node.shardGroup = group;
  configureAdvertisement(node, shardClient(fixture.prefix, group), meshPort);
}

static void initPrefixSubscriber(TestMeshNode& node, const AllPrefixFixture& fixture, uint128_t meshAddress,
    SubscriptionNature nature)
{
  initNode(node, fixture.probeApplicationID, meshAddress);
  configureSubscription(node, fixture.prefix, nature);
}

static void advertisePrefixMember(Mesh& mesh, const AllPrefixFixture& fixture, TestMeshNode& member)
{
  mesh.advertise(shardClient(fixture.prefix, member.shardGroup), &member, meshPort, true);
}

static uint32_t prefixPairings(TestMeshNode& subscriber, uint64_t prefix)
{
  uint32_t total = 0;
  for (const auto& [service, advertisers] : subscriber.subscribedTo)
    if (MeshRegistry::prefixContains(prefix, service)) total += uint32_t(advertisers.size());
  return total;
}

static uint32_t prefixGroupPairings(TestMeshNode& subscriber, uint64_t prefix, uint32_t group)
{
  return subscriber.subscribedTo.countEntriesFor(shardClient(prefix, group));
}

// Both halves and the secret of every listed member's pairing are live, and
// the subscriber holds no other pairing under the prefix.
static bool pairedWithExactly(Mesh& mesh, const AllPrefixFixture& fixture, TestMeshNode& subscriber,
    const std::vector<TestMeshNode *>& members)
{
  for (TestMeshNode *member : members)
  {
    const uint64_t service = shardClient(fixture.prefix, member->shardGroup);
    if (!subscriber.subscribedTo.hasEntryFor(service, member) || !member->advertisingTo.hasEntryFor(service, &subscriber) ||
        mesh.pairingSecretFor(member, &subscriber, service) == 0) return false;
  }
  return prefixPairings(subscriber, fixture.prefix) == members.size();
}

static bool notPairedWith(Mesh& mesh, const AllPrefixFixture& fixture, TestMeshNode& subscriber, TestMeshNode& member)
{
  const uint64_t service = shardClient(fixture.prefix, member.shardGroup);
  return !subscriber.subscribedTo.hasEntryFor(service, &member) && !member.advertisingTo.hasEntryFor(service, &subscriber) &&
      mesh.pairingSecretFor(&member, &subscriber, service) == 0;
}

using PairingSnapshot = std::vector<std::pair<TestMeshNode *, uint128_t>>;

static PairingSnapshot snapshotPairings(Mesh& mesh, const AllPrefixFixture& fixture, TestMeshNode& subscriber,
    const std::vector<TestMeshNode *>& members)
{
  PairingSnapshot snapshot;
  for (TestMeshNode *member : members)
    snapshot.emplace_back(member, mesh.pairingSecretFor(member, &subscriber, shardClient(fixture.prefix, member->shardGroup)));
  return snapshot;
}

static bool pairingsUnchanged(Mesh& mesh, const AllPrefixFixture& fixture, TestMeshNode& subscriber,
    const PairingSnapshot& snapshot)
{
  for (const auto& [member, secret] : snapshot)
    if (secret == 0 || mesh.pairingSecretFor(member, &subscriber, shardClient(fixture.prefix, member->shardGroup)) != secret ||
        member->advertisementDeactivateCalls != 0) return false;
  return true;
}

// A generic store, and a store with a low, commonly pre-reserved application
// ID probed from another low ID: no gate may come back keyed by either
// application number.
constexpr static AllPrefixFixture allPrefixFixtures[] = {
    {MeshServices::generateStatefulService(41, 1), 41, 43},
    {MeshServices::generateStatefulService(3, 1), 3, 6},
};

static void testAllPrefixPairsEveryMemberOfEveryShardGroup(TestSuite& suite)
{
  for (const AllPrefixFixture& fixture : allPrefixFixtures)
  {
    Mesh mesh;
    TestMeshNode g0[3], g1[3], early, client, probe;
    std::vector<TestMeshNode *> everyMember;
    for (uint32_t index = 0; index < 3; ++index)
    {
      initPrefixMember(g0[index], fixture, 0x401 + index, 0);
      initPrefixMember(g1[index], fixture, 0x411 + index, 1);
    }
    for (TestMeshNode *member : {&g0[0], &g0[1], &g0[2], &g1[0], &g1[1], &g1[2]}) everyMember.push_back(member);
    initPrefixSubscriber(early, fixture, 0x701, SubscriptionNature::all);
    initPrefixSubscriber(client, fixture, 0x702, SubscriptionNature::any);
    initPrefixSubscriber(probe, fixture, 0x703, SubscriptionNature::all);

    // Subscribed before any member serves: each member pairs as it advertises.
    mesh.subscribe(fixture.prefix, &early, SubscriptionNature::all, true);
    for (TestMeshNode *member : everyMember) advertisePrefixMember(mesh, fixture, *member);
    // The `any` client pairs first, so its one pairing per group already
    // exists when the `all` probe arrives.
    mesh.subscribe(fixture.prefix, &client, SubscriptionNature::any, true);
    mesh.subscribe(fixture.prefix, &probe, SubscriptionNature::all, true);

    suite.expect(pairedWithExactly(mesh, fixture, probe, everyMember) && probe.subscriptionActivateCalls == 6 &&
                     prefixGroupPairings(probe, fixture.prefix, 0) == 3 && prefixGroupPairings(probe, fixture.prefix, 1) == 3,
                 "mesh_all_prefix_pairs_every_member_of_every_shard_group");
    suite.expect(pairedWithExactly(mesh, fixture, early, everyMember) && early.subscriptionActivateCalls == 6,
                 "mesh_all_prefix_subscribed_before_the_members_pairs_each_member_as_it_advertises");
    suite.expect(prefixGroupPairings(client, fixture.prefix, 0) == 1 && prefixGroupPairings(client, fixture.prefix, 1) == 1 &&
                     prefixPairings(client, fixture.prefix) == 2,
                 "mesh_any_prefix_beside_all_still_pairs_once_per_shard_group");

    // The `any` client leaving touches none of the probe's pairings.
    const PairingSnapshot before = snapshotPairings(mesh, fixture, probe, everyMember);
    mesh.stopSubscription(fixture.prefix, &client, SubscriptionNature::any, true);
    bool membersKeptProbes = true;
    for (TestMeshNode *member : everyMember)
      membersKeptProbes = membersKeptProbes &&
          member->advertisingTo.countEntriesFor(shardClient(fixture.prefix, member->shardGroup)) == 2;
    suite.expect(prefixPairings(client, fixture.prefix) == 0 && pairedWithExactly(mesh, fixture, probe, everyMember) &&
                     probe.subscriptionDeactivateCalls == 0 && membersKeptProbes,
                 "mesh_all_prefix_pairings_survive_an_any_subscriber_leaving");
    for (const auto& [member, secret] : before)
      suite.expect(mesh.pairingSecretFor(member, &probe, shardClient(fixture.prefix, member->shardGroup)) == secret,
                   "mesh_all_prefix_pairing_secret_survives_an_any_subscriber_leaving");
  }
}

// Each way a member is replaced revokes exactly the departed member's pairing
// and pairs its successor, leaving every other pairing and secret untouched.
// The orderings follow Brain: a lost machine's member stops advertising
// before its replacement exists; a constructive successor serves before its
// predecessor retires; an in-place successor starts after its predecessor
// stops; horizontal growth adds a whole new group.
static void testAllPrefixFollowsEveryMemberReplacement(TestSuite& suite)
{
  for (const AllPrefixFixture& fixture : allPrefixFixtures)
  {
    Mesh mesh;
    TestMeshNode g0[3], g1[3], g2[3], lostReplacement, moved, updated, probe;
    for (uint32_t index = 0; index < 3; ++index)
    {
      initPrefixMember(g0[index], fixture, 0x421 + index, 0);
      initPrefixMember(g1[index], fixture, 0x431 + index, 1);
      initPrefixMember(g2[index], fixture, 0x441 + index, 2);
    }
    initPrefixMember(lostReplacement, fixture, 0x434, 1);
    initPrefixMember(moved, fixture, 0x424, 0);
    initPrefixMember(updated, fixture, 0x425, 0);
    initPrefixSubscriber(probe, fixture, 0x711, SubscriptionNature::all);
    for (TestMeshNode *member : {&g0[0], &g0[1], &g0[2], &g1[0], &g1[1], &g1[2]})
      advertisePrefixMember(mesh, fixture, *member);
    mesh.subscribe(fixture.prefix, &probe, SubscriptionNature::all, true);
    suite.expect(pairedWithExactly(mesh, fixture, probe, {&g0[0], &g0[1], &g0[2], &g1[0], &g1[1], &g1[2]}),
                 "mesh_all_prefix_replacement_fixture_pairs_both_groups");

    // Machine loss: Brain withdraws every advertisement of the lost member
    // without notifying it; the probe is told its pairing is gone.
    PairingSnapshot survivors = snapshotPairings(mesh, fixture, probe, {&g0[0], &g0[1], &g0[2], &g1[1], &g1[2]});
    mesh.stopAllAdvertisments(&g1[0]);
    suite.expect(notPairedWith(mesh, fixture, probe, g1[0]) && probe.subscriptionDeactivateCalls == 1 &&
                     prefixGroupPairings(probe, fixture.prefix, 1) == 2 && g1[0].advertisementDeactivateCalls == 0 &&
                     pairingsUnchanged(mesh, fixture, probe, survivors),
                 "mesh_all_prefix_machine_loss_revokes_only_the_lost_member_pairing");
    advertisePrefixMember(mesh, fixture, lostReplacement);
    suite.expect(pairedWithExactly(mesh, fixture, probe, {&g0[0], &g0[1], &g0[2], &g1[1], &g1[2], &lostReplacement}) &&
                     lostReplacement.advertisementActivateCalls == 1 && probe.subscriptionActivateCalls == 7 &&
                     pairingsUnchanged(mesh, fixture, probe, survivors),
                 "mesh_all_prefix_pairs_the_machine_loss_replacement");

    // Constructive move: the successor serves beside its predecessor, then the
    // predecessor retires.
    survivors = snapshotPairings(mesh, fixture, probe, {&g0[0], &g0[1], &g0[2], &g1[1], &g1[2], &lostReplacement});
    advertisePrefixMember(mesh, fixture, moved);
    suite.expect(pairedWithExactly(mesh, fixture, probe,
                     {&g0[0], &g0[1], &g0[2], &moved, &g1[1], &g1[2], &lostReplacement}) &&
                     prefixGroupPairings(probe, fixture.prefix, 0) == 4 && probe.subscriptionDeactivateCalls == 1 &&
                     pairingsUnchanged(mesh, fixture, probe, survivors),
                 "mesh_all_prefix_constructive_move_pairs_the_successor_while_the_predecessor_serves");
    survivors = snapshotPairings(mesh, fixture, probe, {&g0[0], &g0[2], &moved, &g1[1], &g1[2], &lostReplacement});
    mesh.stopAdvertisement(shardClient(fixture.prefix, 0), &g0[1], true);
    suite.expect(notPairedWith(mesh, fixture, probe, g0[1]) && g0[1].advertisementDeactivateCalls == 1 &&
                     probe.subscriptionDeactivateCalls == 2 && prefixGroupPairings(probe, fixture.prefix, 0) == 3 &&
                     pairingsUnchanged(mesh, fixture, probe, survivors),
                 "mesh_all_prefix_constructive_move_revokes_the_retired_predecessor");

    // In-place update: the predecessor stops first, then its successor starts
    // on the same machine.
    survivors = snapshotPairings(mesh, fixture, probe, {&g0[0], &moved, &g1[1], &g1[2], &lostReplacement});
    mesh.stopAdvertisement(shardClient(fixture.prefix, 0), &g0[2], true);
    suite.expect(notPairedWith(mesh, fixture, probe, g0[2]) && g0[2].advertisementDeactivateCalls == 1 &&
                     probe.subscriptionDeactivateCalls == 3 && prefixGroupPairings(probe, fixture.prefix, 0) == 2 &&
                     pairingsUnchanged(mesh, fixture, probe, survivors),
                 "mesh_all_prefix_in_place_update_revokes_the_stopped_predecessor");
    advertisePrefixMember(mesh, fixture, updated);
    suite.expect(pairedWithExactly(mesh, fixture, probe, {&g0[0], &moved, &updated, &g1[1], &g1[2], &lostReplacement}) &&
                     probe.subscriptionActivateCalls == 9 && pairingsUnchanged(mesh, fixture, probe, survivors),
                 "mesh_all_prefix_in_place_update_pairs_the_successor");

    // Horizontal growth: every member of the new group is paired, and no
    // existing pairing moves.
    survivors = snapshotPairings(mesh, fixture, probe, {&g0[0], &moved, &updated, &g1[1], &g1[2], &lostReplacement});
    for (TestMeshNode& member : g2) advertisePrefixMember(mesh, fixture, member);
    suite.expect(pairedWithExactly(mesh, fixture, probe,
                     {&g0[0], &moved, &updated, &g1[1], &g1[2], &lostReplacement, &g2[0], &g2[1], &g2[2]}) &&
                     prefixGroupPairings(probe, fixture.prefix, 2) == 3 && probe.subscriptionActivateCalls == 12 &&
                     probe.subscriptionDeactivateCalls == 3 && pairingsUnchanged(mesh, fixture, probe, survivors),
                 "mesh_all_prefix_pairs_every_member_of_a_grown_shard_group");

    // The grown group's members all leave, then the group is rebuilt with new
    // members: the one prefix-wide subscription follows both, and no other
    // group is disturbed.
    survivors = snapshotPairings(mesh, fixture, probe, {&g0[0], &moved, &updated, &g1[1], &g1[2], &lostReplacement});
    for (TestMeshNode& member : g2) mesh.stopAllAdvertisments(&member);
    bool grownGroupRevoked = prefixGroupPairings(probe, fixture.prefix, 2) == 0 && probe.subscriptionDeactivateCalls == 6;
    for (TestMeshNode& member : g2) grownGroupRevoked = grownGroupRevoked && notPairedWith(mesh, fixture, probe, member);
    suite.expect(grownGroupRevoked && pairedWithExactly(mesh, fixture, probe,
                     {&g0[0], &moved, &updated, &g1[1], &g1[2], &lostReplacement}) &&
                     pairingsUnchanged(mesh, fixture, probe, survivors),
                 "mesh_all_prefix_revokes_every_member_of_a_removed_shard_group");
    TestMeshNode rebuilt[3];
    for (uint32_t index = 0; index < 3; ++index)
    {
      initPrefixMember(rebuilt[index], fixture, 0x451 + index, 2);
      advertisePrefixMember(mesh, fixture, rebuilt[index]);
    }
    suite.expect(pairedWithExactly(mesh, fixture, probe,
                     {&g0[0], &moved, &updated, &g1[1], &g1[2], &lostReplacement, &rebuilt[0], &rebuilt[1], &rebuilt[2]}) &&
                     probe.subscriptionActivateCalls == 15 && pairingsUnchanged(mesh, fixture, probe, survivors),
                 "mesh_all_prefix_pairs_every_member_of_a_rebuilt_shard_group");
  }
}

// Recovery restores every `all` pairing in each group. The per-group
// deduplication applies only to `any`; three recovered pairings in one group
// are three members, not duplicates.
static void testAllPrefixRecoveryKeepsEveryMemberPairing(TestSuite& suite)
{
  for (const AllPrefixFixture& fixture : allPrefixFixtures)
  {
    Mesh mesh;
    TestMeshNode g0[3], g1[3], probe;
    std::vector<TestMeshNode *> everyMember;
    for (uint32_t index = 0; index < 3; ++index)
    {
      initPrefixMember(g0[index], fixture, 0x451 + index, 0);
      initPrefixMember(g1[index], fixture, 0x461 + index, 1);
    }
    for (TestMeshNode *member : {&g0[0], &g0[1], &g0[2], &g1[0], &g1[1], &g1[2]}) everyMember.push_back(member);
    initPrefixSubscriber(probe, fixture, 0x721, SubscriptionNature::all);
    for (TestMeshNode *member : everyMember)
      mesh.logAdvertisement(member, shardClient(fixture.prefix, member->shardGroup), true);
    mesh.logSubscription(&probe, fixture.prefix, SubscriptionNature::all, true);
    uint128_t secret = 0x81;
    for (TestMeshNode *member : everyMember)
    {
      const uint64_t service = shardClient(fixture.prefix, member->shardGroup);
      mesh.logAdvertisementPairing(secret, member, AdvertisementPairing(secret, probe.meshAddress, service), true);
      mesh.logSubscriptionPairing(secret, &probe, SubscriptionPairing(secret, member->meshAddress, service, meshPort));
      ++secret;
    }
    mesh.unifyPairingHalves();

    bool secretsKept = true;
    bool noneWithdrawn = true;
    secret = 0x81;
    for (TestMeshNode *member : everyMember)
    {
      secretsKept = secretsKept && mesh.pairingSecretFor(member, &probe, shardClient(fixture.prefix, member->shardGroup)) == secret++;
      noneWithdrawn = noneWithdrawn && member->advertisementDeactivateCalls == 0;
    }
    suite.expect(pairedWithExactly(mesh, fixture, probe, everyMember) && secretsKept,
                 "mesh_unify_keeps_every_recovered_all_prefix_pairing_in_each_shard_group");
    suite.expect(noneWithdrawn && probe.subscriptionDeactivateCalls == 0,
                 "mesh_unify_withdraws_no_recovered_all_prefix_pairing");
  }
}

static void testUnifyPairingHalvesPaths(TestSuite& suite)
{
  Mesh mesh;
  TestMeshNode advertiser;
  TestMeshNode subscriber;
  TestMeshNode subscriberOnlyHalf;

  initNode(advertiser, 81, 0x81);
  initNode(subscriber, 82, 0x82);
  initNode(subscriberOnlyHalf, 83, 0x83);

  configureAdvertisement(advertiser, meshService, meshPort);
  configureSubscription(subscriber, meshService, SubscriptionNature::any);
  configureSubscription(subscriberOnlyHalf, meshService, SubscriptionNature::any);

  mesh.logAdvertisement(&advertiser, meshService, true);
  mesh.logSubscription(&subscriber, meshService, SubscriptionNature::any, true);
  mesh.logSubscription(&subscriberOnlyHalf, meshService, SubscriptionNature::any, true);

  suite.expect(advertiser.advertisingTo.countEntriesFor(meshService) == 0 &&
                   subscriber.subscribedTo.countEntriesFor(meshService) == 0,
               "mesh_inventory_recovery_defers_dynamic_pairing_until_persisted_halves_arrive");

  uint128_t goodSecret = 111;
  mesh.logAdvertisementPairing(goodSecret, &advertiser, AdvertisementPairing(goodSecret, subscriber.meshAddress, meshService));
  mesh.logSubscriptionPairing(goodSecret, &subscriber, SubscriptionPairing(goodSecret, advertiser.meshAddress, meshService, meshPort));

  uint128_t advertiserOnlySecret = 222;
  mesh.logAdvertisementPairing(advertiserOnlySecret, &advertiser, AdvertisementPairing(advertiserOnlySecret, subscriberOnlyHalf.meshAddress, meshService));

  uint128_t subscriberOnlySecret = 333;
  mesh.logSubscriptionPairing(subscriberOnlySecret, &subscriberOnlyHalf, SubscriptionPairing(subscriberOnlySecret, advertiser.meshAddress, meshService, meshPort));

  mesh.unifyPairingHalves();

  suite.expect(mesh.pairingSecretFor(&advertiser, &subscriber, meshService) == goodSecret, "mesh_unify_keeps_complete_pairing_secret");
  suite.expect(advertiser.advertisementDeactivateCalls >= 1, "mesh_unify_deactivates_advertiser_only_half");
  suite.expect(subscriberOnlyHalf.subscriptionDeactivateCalls >= 1, "mesh_unify_deactivates_subscriber_only_half");
  suite.expect(subscriberOnlyHalf.subscribedTo.countEntriesFor(meshService) >= 1, "mesh_unify_repairs_subscriber_only_half_with_any_resubscribe");
}

static uint64_t nextRandom(uint64_t& state)
{
  state = (state * 6'364'136'223'846'793'005ULL) + 1'442'695'040'888'963'407ULL;
  return state;
}

static void setSubscriberNature(Mesh& mesh, TestMeshNode& subscriber, uint64_t service, SubscriptionNature nextNature)
{
  SubscriptionNature currentNature = SubscriptionNature::none;
  if (auto it = subscriber.subscriptions.find(service); it != subscriber.subscriptions.end())
  {
    currentNature = it->second.nature;
  }

  if (currentNature != SubscriptionNature::none)
  {
    mesh.stopSubscription(service, &subscriber, currentNature, true);
  }

  configureSubscription(subscriber, service, nextNature);

  if (nextNature != SubscriptionNature::none)
  {
    mesh.subscribe(service, &subscriber, nextNature, true);
  }
}

static void testMeshRandomWalkSmoke(TestSuite& suite)
{
  constexpr uint32_t nSeeds = 12;
  constexpr uint32_t nSteps = 400;

  for (uint32_t seed = 1; seed <= nSeeds; ++seed)
  {
    Mesh mesh;
    std::array<TestMeshNode, 3> advertisers {};
    std::array<TestMeshNode, 4> subscribers {};
    std::array<TestMeshNode *, 3> advertiserRefs {};
    std::array<TestMeshNode *, 4> subscriberRefs {};

    for (uint32_t i = 0; i < advertisers.size(); ++i)
    {
      initNode(advertisers[i], uint16_t(100 + i), uint128_t(0x1000 + i));
      configureAdvertisement(advertisers[i], meshService, uint16_t(meshPort + i));
      advertiserRefs[i] = &advertisers[i];
    }

    for (uint32_t i = 0; i < subscribers.size(); ++i)
    {
      initNode(subscribers[i], uint16_t(200 + i), uint128_t(0x2000 + i));
      configureSubscription(subscribers[i], meshService, SubscriptionNature::none);
      subscriberRefs[i] = &subscribers[i];
    }

    uint64_t rng = (uint64_t(seed) << 32) ^ 0xA5A5A5A5ULL;
    bool failedSeed = false;

    for (uint32_t step = 0; step < nSteps; ++step)
    {
      uint32_t op = uint32_t(nextRandom(rng) % 8);

      if (op == 0 || op == 1)
      {
        uint32_t idx = uint32_t(nextRandom(rng) % advertisers.size());
        TestMeshNode& advertiser = advertisers[idx];

        if (mesh.isAdvertising(meshService, &advertiser))
        {
          mesh.stopAdvertisement(meshService, &advertiser, true);
        }
        else
        {
          mesh.advertise(meshService, &advertiser, advertiser.advertisements[meshService].port, true);
        }
      }
      else
      {
        uint32_t idx = uint32_t(nextRandom(rng) % subscribers.size());
        uint32_t naturePick = uint32_t(nextRandom(rng) % 4);
        SubscriptionNature nextNature = SubscriptionNature::none;

        switch (naturePick)
        {
          case 0:
            nextNature = SubscriptionNature::any;
            break;
          case 1:
            nextNature = SubscriptionNature::exclusiveSome;
            break;
          case 2:
            nextNature = SubscriptionNature::all;
            break;
          default:
            nextNature = SubscriptionNature::none;
            break;
        }

        setSubscriberNature(mesh, subscribers[idx], meshService, nextNature);
      }

      char invariantError[256] = {0};
      if (validateMeshInvariants(mesh, meshService, advertiserRefs, subscriberRefs, invariantError, sizeof(invariantError)) == false)
      {
        char name[96];
        std::snprintf(name, sizeof(name), "mesh_random_walk_seed_%u_step_%u", seed, step);
        suite.expect(false, name);
        basics_log("DETAIL: %s\n", invariantError);
        failedSeed = true;
        break;
      }
    }

    if (failedSeed == false)
    {
      char name[64];
      std::snprintf(name, sizeof(name), "mesh_random_walk_seed_%u", seed);
      suite.expect(true, name);
    }
  }
}

int main(void)
{
  TestSuite suite;

  testJumpConsistentHashStableAcrossThreadSeeds(suite);
  testJumpConsistentHashStableAcrossDefaultGlobalSeed(suite);
  testStatefulShardGroupEncodingCeiling(suite);
  testAnyAndRebalancePaths(suite);
  testAnyUnpairedStartupPath(suite);
  testStopAdvertisementPreservesSubscriberDeactivatePort(suite);
  testExclusiveSomePaths(suite);
  testAllAndStopAllPaths(suite);
  testAllSubscriptionSkipsSelfPairing(suite);
  testAllStatefulStartupSequencePairsEveryReplica(suite);
  testUnifyPairingHalvesPaths(suite);
  testAnyPrefixPairsOncePerShardGroup(suite);
  testAnyPrefixReplacesOneShardGroupInPlace(suite);
  testAnyPrefixRecoveryKeepsOnePairingPerShardGroup(suite);
  testAllPrefixPairsEveryMemberOfEveryShardGroup(suite);
  testAllPrefixFollowsEveryMemberReplacement(suite);
  testAllPrefixRecoveryKeepsEveryMemberPairing(suite);
  testStopAllInvalidatesBootingPairingHalves(suite);
  testMeshRandomWalkSmoke(suite);

  if (suite.failed > 0)
  {
    std::fprintf(stderr, "FAIL: mesh unit test failures=%d\n", suite.failed);
    std::fflush(stderr);
    basics_log("FAIL: mesh unit test failures=%d\n", suite.failed);
    return EXIT_FAILURE;
  }

  basics_log("PASS: mesh unit suite\n");
  return EXIT_SUCCESS;
}
