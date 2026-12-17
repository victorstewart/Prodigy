#include <prodigy/dev/tests/test_scratch.h>
#include <cassert>
#include <array>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <prodigy/dev/tests/test_selector.h>

#include <prodigy/mothership/mothership.retained.recovery.h>
#include <prodigy/mothership/mothership.retained.recovery.command.h>
#include <prodigy/mothership/mothership.tidesdb.migration.h>

static ContainerOwnService retainedOwnService(uint64_t service, uint16_t port)
{
  ContainerOwnService own = {};
  own.role = prodigyPairingServiceRole(service);
  own.shardGroup = prodigyPairingServiceShardGroup(service);
  own.port = port;
  return own;
}

static bool retainedDescriptorLockChecksDrainProducer(void)
{
  using namespace MothershipTidesMigration;
  const std::string stateLock = "/var/lib/prodigy/state/LOCK";
  const std::string secretsLock = "/var/lib/prodigy/secrets/LOCK";
  const std::string checkState = descriptorLockCheckCommand(stateLock);
  const std::string checkSecrets = descriptorLockCheckCommand(secretsLock);

  std::filesystem::create_directories(".run");
  const std::string descriptorPath = ".run/retained-descriptors-" + std::to_string(::getpid());
  auto run = [&](const std::string& descriptors, const std::string& check) {
    { std::ofstream output(descriptorPath, std::ios::binary); if (!output) return false; output << descriptors; }
    String failure;
    const std::string command = "set -o pipefail; fds=$(cat " + quote(descriptorPath) + "); " + check;
    return prodigyRunLocalShellCommand(text(command), &failure);
  };

  // Keep a matching lock before a payload far larger than a pipe buffer.  The
  // fixed command must drain it; the historical grep -q command makes printf
  // fail with SIGPIPE under pipefail after accepting the first line.
  std::string descriptors = stateLock + "\n" + secretsLock + "\n";
  descriptors.append(8 * 1024 * 1024, 'x');
  bool passed = run(descriptors, checkState) && run(descriptors, checkSecrets);

  passed = passed && !run(secretsLock + "\n" + stateLock + ".stale", checkState);
  passed = passed && !run(stateLock + "\n" + secretsLock + ".stale", checkSecrets);
  std::filesystem::remove(descriptorPath);
  return passed;
}

static void assertRetainedBootstrapUnorderedMapRoundTrip(void)
{
  NeuronContainerBootstrap bootstrap = {};
  for (uint64_t index = 0; index < 16; ++index)
  {
    const uint64_t subscriptionService = 1000 + index;
    const uint64_t advertisementService = 2000 + index;
    bootstrap.plan.subscriptions[subscriptionService] = Subscription(
        subscriptionService, ContainerState::scheduled, ContainerState::destroying, SubscriptionNature::any);
    bootstrap.plan.advertisements[advertisementService] = Advertisement(
        advertisementService, ContainerState::scheduled, ContainerState::destroying, uint16_t(3000 + index));

    SubscriptionPairing subscriptionPairing = {};
    subscriptionPairing.secret = 10 + index;
    subscriptionPairing.address = 20 + index;
    subscriptionPairing.service = subscriptionService;
    subscriptionPairing.port = uint16_t(4000 + index);
    bootstrap.plan.subscriptionPairings.insert(subscriptionService, subscriptionPairing);

    AdvertisementPairing advertisementPairing = {};
    advertisementPairing.secret = 30 + index;
    advertisementPairing.address = 40 + index;
    advertisementPairing.service = advertisementService;
    bootstrap.plan.advertisementPairings.insert(advertisementService, advertisementPairing);
  }

  String serialized = {};
  BitseryEngine::serialize(serialized, bootstrap);
  NeuronContainerBootstrap roundTrip = {};
  assert(BitseryEngine::deserializeSafe(serialized, roundTrip));
  assert(prodigyPersistentRetainedBootstrapEqual(bootstrap, roundTrip));

  auto changed = roundTrip.plan.advertisements.find(2000);
  assert(changed != roundTrip.plan.advertisements.end());
  changed->second.port += 1;
  assert(!prodigyPersistentRetainedBootstrapEqual(bootstrap, roundTrip));
}

static void assertRetainedRecoveryObservedLifecycleComparison(void)
{
  NeuronContainerBootstrap reconstructed = {};
  reconstructed.plan.uuid = 0x91;
  reconstructed.plan.state = ContainerState::scheduled;
  reconstructed.plan.runtimeReady = false;
  reconstructed.plan.config.memoryMB = 256;
  reconstructed.plan.statefulMeshRoles.sibling = 41;
  reconstructed.plan.subscriptions[100] = Subscription(100, ContainerState::scheduled,
      ContainerState::destroying, SubscriptionNature::any);
  reconstructed.plan.advertisements[200] = Advertisement(200, ContainerState::scheduled,
      ContainerState::destroying, 4443);
  SubscriptionPairing subscription = {};
  subscription.service = 100; subscription.port = 4443; subscription.address = 0x12; subscription.secret = 0x34;
  AdvertisementPairing advertisement = {};
  advertisement.service = 200; advertisement.address = 0x56; advertisement.secret = 0x78;
  reconstructed.plan.subscriptionPairings.insert(subscription.service, subscription);
  reconstructed.plan.advertisementPairings.insert(advertisement.service, advertisement);

  auto observed = reconstructed;
  observed.plan.state = ContainerState::healthy;
  observed.plan.runtimeReady = true;
  // ContainerView::generatePlan owns these live edges and may rotate them after
  // launch.  The retained comparator intentionally ignores only these maps.
  observed.plan.subscriptionPairings.clear();
  observed.plan.advertisementPairings.clear();
  for (const auto state : {ContainerState::scheduled, ContainerState::healthy}) {
    for (const bool ready : {false, true}) {
      observed.plan.state = state;
      observed.plan.runtimeReady = ready;
      assert(mothershipRetainedRecoveryBootstrapMatchesObservedLifecycle(observed, reconstructed));
    }
  }
  auto invalidReconstruction = reconstructed;
  invalidReconstruction.plan.runtimeReady = true;
  assert(!mothershipRetainedRecoveryBootstrapMatchesObservedLifecycle(observed, invalidReconstruction));

  auto invalidLifecycle = observed;
  invalidLifecycle.plan.state = ContainerState::destroying;
  assert(!mothershipRetainedRecoveryBootstrapMatchesObservedLifecycle(invalidLifecycle, reconstructed));
  auto changedConfig = observed;
  ++changedConfig.plan.config.memoryMB;
  assert(!mothershipRetainedRecoveryBootstrapMatchesObservedLifecycle(changedConfig, reconstructed));
  auto changedService = observed;
  changedService.plan.advertisements.find(200)->second.port++;
  assert(!mothershipRetainedRecoveryBootstrapMatchesObservedLifecycle(changedService, reconstructed));
  auto changedRole = observed;
  ++changedRole.plan.statefulMeshRoles.sibling;
  assert(!mothershipRetainedRecoveryBootstrapMatchesObservedLifecycle(changedRole, reconstructed));
  auto changedCredentials = observed;
  changedCredentials.plan.hasCredentialBundle = true;
  assert(!mothershipRetainedRecoveryBootstrapMatchesObservedLifecycle(changedCredentials, reconstructed));
}

static DeploymentPlan retainedRecoveryCidFixturePlan(void)
{
  DeploymentPlan plan = {};
  plan.config.type = ApplicationType::stateless;
  plan.config.applicationID = 77;
  plan.config.versionID = 9;
  plan.config.memoryMB = 256;
  plan.config.storageMB = 128;
  plan.config.nLogicalCores = 1;
  Wormhole wormhole = {};
  wormhole.name = "retained-cid-runtime"_ctv;
  wormhole.externalPort = 443;
  wormhole.containerPort = 8443;
  wormhole.layer4 = 17;
  wormhole.isQuic = true;
  wormhole.hasQuicCidKeyState = true;
  wormhole.quicCidKeyState.rotationHours = 24;
  wormhole.quicCidKeyState.activeKeyIndex = 0;
  wormhole.quicCidKeyState.rotatedAtMs = 1790040000000LL;
  wormhole.quicCidKeyState.keyMaterialByIndex[0] = uint128_t(0x101);
  wormhole.quicCidKeyState.keyMaterialByIndex[1] = uint128_t(0x202);
  plan.wormholes.push_back(std::move(wormhole));
  return plan;
}

static bool retainedRecoveryAllowsRuntimeCidDrift(void)
{
  const DeploymentPlan frozen = retainedRecoveryCidFixturePlan();
  auto local = frozen;
  auto& cid = local.wormholes[0].quicCidKeyState;
  cid.activeKeyIndex = 1;
  cid.rotatedAtMs += 3600 * 1000;
  cid.keyMaterialByIndex[0] = uint128_t(0x303);
  cid.keyMaterialByIndex[1] = uint128_t(0x404);
  return mothershipRetainedRecoveryPlansEqual(local, frozen);
}

static void assertRetainedRecoveryRuntimeCidDriftPreservesLocalPlan(
    const ProdigyPersistentBrainSnapshot& base,
    const bytell_hash_map<uint64_t, DeploymentPlan>& approvedPlans,
    const Vector<MothershipRetainedRecoveryMachineInput>& machines,
    const String& bundleSHA256,
    uint64_t deploymentID)
{
  auto approved = approvedPlans;
  DeploymentPlan frozen = retainedRecoveryCidFixturePlan();
  assert(frozen.config.deploymentID() == deploymentID);
  const auto& services = approvedPlans.find(deploymentID)->second;
  frozen.subscriptions = services.subscriptions;
  frozen.advertisements = services.advertisements;
  approved.insert_or_assign(deploymentID, frozen);
  auto retainedMachines = machines;
  for (auto& machine : retainedMachines)
    for (auto& parameters : machine.parameters)
      parameters.wormholes = frozen.wormholes;

  DeploymentPlan local = frozen;
  auto& localCid = local.wormholes[0].quicCidKeyState;
  localCid.activeKeyIndex = 1;
  localCid.rotatedAtMs += 3600 * 1000;
  localCid.keyMaterialByIndex[0] = uint128_t(0x303);
  localCid.keyMaterialByIndex[1] = uint128_t(0x404);

  auto recovered = base;
  recovered.masterAuthority.deploymentPlans.insert_or_assign(deploymentID, local);
  String failure = {};
  assert(mothershipPrepareRetainedRecoverySnapshot(recovered, approved, retainedMachines, bundleSHA256, &failure));
  const auto retained = recovered.masterAuthority.deploymentPlans.find(deploymentID);
  assert(retained != recovered.masterAuthority.deploymentPlans.end());
  assert(prodigyPersistentSerializedEqual(retained->second, local));
  const auto& retainedCid = retained->second.wormholes[0].quicCidKeyState;
  assert(retainedCid.activeKeyIndex == localCid.activeKeyIndex &&
         retainedCid.rotatedAtMs == localCid.rotatedAtMs &&
         retainedCid.keyMaterialByIndex[0] == localCid.keyMaterialByIndex[0] &&
         retainedCid.keyMaterialByIndex[1] == localCid.keyMaterialByIndex[1]);

  auto recoveredAgain = base;
  recoveredAgain.masterAuthority.deploymentPlans.insert_or_assign(deploymentID, frozen);
  assert(mothershipPrepareRetainedRecoverySnapshot(recoveredAgain, approved, retainedMachines, bundleSHA256, &failure));
  assert(MothershipRetainedRecovery::witnessesEquivalent(
      recovered.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses,
      recoveredAgain.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses));
  for (const auto& witness : recovered.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses)
  {
    assert(!witness.containerBootstraps.empty());
    for (const auto& bytes : witness.containerBootstraps)
    {
      NeuronContainerBootstrap bootstrap;
      assert(BitseryEngine::deserializeSafe(bytes, bootstrap));
      assert(prodigyPersistentSerializedEqual(bootstrap.plan.wormholes, frozen.wormholes));
    }
  }

  MothershipRetainedRecovery::WitnessSet sealed = {};
  sealed.witnesses = recovered.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses;
  String encoded = {};
  BitseryEngine::serialize(encoded, sealed);
  MothershipRetainedRecovery::WitnessSet decoded = {};
  assert(BitseryEngine::deserializeSafe(encoded, decoded));
  assert(MothershipRetainedRecovery::witnessesEquivalent(sealed.witnesses, decoded.witnesses));

  struct DeclarationMutation {
    void (*apply)(DeploymentPlan&);
  };
  const DeclarationMutation mutations[] = {
    {[](DeploymentPlan& plan) { ++plan.wormholes[0].quicCidKeyState.rotationHours; }},
    {[](DeploymentPlan& plan) { ++plan.wormholes[0].externalPort; }},
    {[](DeploymentPlan& plan) { plan.config.containerBlobSHA256.assign(std::string(64, 'a').c_str()); }},
    {[](DeploymentPlan& plan) { ++plan.config.memoryMB; }},
  };
  for (const DeclarationMutation& mutation : mutations)
  {
    auto incompatible = base;
    incompatible.masterAuthority.deploymentPlans.insert_or_assign(deploymentID, local);
    mutation.apply(incompatible.masterAuthority.deploymentPlans.find(deploymentID)->second);
    assert(!mothershipPrepareRetainedRecoverySnapshot(incompatible, approved, retainedMachines, bundleSHA256, &failure));
  }
}

static void assertGraphReplicaSnapshotRecovery()
{
  for (uint16_t app : {uint16_t(2), uint16_t(5)}) {
    DeploymentPlan plan = {};
    plan.config.type = ApplicationType::stateful; plan.config.applicationID = app;
    plan.config.versionID = 1; plan.config.nLogicalCores = 1;
    plan.config.memoryMB = 128; plan.config.storageMB = 64;
    plan.isStateful = true; plan.stateful.neverShard = true;
    prodigyDeriveStatefulServicePrefixes(plan.stateful, app);
    plan.stateful.clientPrefix = 0; // a graph replica has no client role
    plan.whiteholes.emplace_back();
    ProdigyPersistentBrainSnapshot source = {};
    source.brainConfig.clusterUUID = 0x31; source.brainConfig.datacenterFragment = 7;
    source.masterAuthority.deploymentPlans[plan.config.deploymentID()] = plan;
    Vector<MothershipRetainedRecoveryMachineInput> machines;
    for (uint32_t index = 1; index <= 3; ++index) {
      ClusterMachine topology = {}; topology.uuid = index; source.topology.machines.push_back(topology);
      MothershipRetainedRecoveryMachineInput machine = {}; machine.machineUUID = index; machine.machineFragment = index;
      ContainerParameters parameters = {};
      parameters.uuid = 0x2000 + index; parameters.deploymentID = plan.config.deploymentID();
      parameters.nLogicalCores = 1; parameters.memoryMB = 128; parameters.storageMB = 64;
      parameters.cpuMode = plan.config.cpuMode;
      parameters.requestedCPUMillis = applicationRequestedCPUMillis(plan.config);
      parameters.private6.network.is6 = true; parameters.private6.cidr = 128;
      std::memcpy(parameters.private6.network.v6, container_network_subnet6.value, 11);
      parameters.private6.network.v6[11] = 7; parameters.private6.network.v6[14] = index;
      parameters.private6.network.v6[15] = 1;
      parameters.applicationName.assign("Inventory"_ctv);
      parameters.ownRoles = prodigyOwnRoleBit(uint8_t(ProdigySDK::ServiceRole::siblings)) |
          prodigyOwnRoleBit(uint8_t(ProdigySDK::ServiceRole::seeding));
      parameters.shardGroup = 0;
      parameters.shardGroups = 1;
      parameters.ownServices.push_back(retainedOwnService(MeshServices::constrainPrefixToGroup(plan.stateful.siblingPrefix, 0), 12001));
      parameters.ownServices.push_back(retainedOwnService(MeshServices::constrainPrefixToGroup(plan.stateful.seedingPrefix, 0), 12002));
      prodigyPopulateDefaultStatefulTopology(parameters.statefulTopology, 0, plan.config);
      parameters.statefulTopology.servingMode = StatefulTopologyServingMode::catchupOnly;
      Whitehole egress = plan.whiteholes[0]; egress.hasAddress = true;
      egress.address = IPAddress("2001:db8::7", true); egress.sourcePort = 13000 + index; egress.bindingNonce = index;
      parameters.whiteholes.push_back(egress);
      machine.parameters.push_back(parameters); machine.observedCreatedAtMs.push_back(1791000000000LL + index);
      NeuronContainerBootstrap bootstrap; String failure;
      assert(prodigyBuildRetainedContainerBootstrap(plan, parameters, index, 7, 1791000000000LL + index, bootstrap, &failure));
      BrainReplicatedContainerRuntimeState runtime = {}; runtime.machineUUID = index; runtime.plan = bootstrap.plan;
      source.masterAuthority.containerRuntimeStates.push_back(runtime);
      machines.push_back(std::move(machine));
    }
    auto prepared = source; String failure;
    const String bundle = MothershipTidesMigration::text(std::string(64, 'd'));
    assert(mothershipPrepareRetainedRecoverySnapshot(prepared, source.masterAuthority.deploymentPlans, machines, bundle, &failure));
    assert(prepared.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses.size() == 3);
    for (const auto& witness : prepared.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses) {
      assert(witness.containerBootstraps.size() == 1);
      NeuronContainerBootstrap bootstrap;
      assert(BitseryEngine::deserializeSafe(witness.containerBootstraps[0], bootstrap));
      assert(bootstrap.plan.nShardGroups == 1 && bootstrap.plan.shardGroup == 0 &&
          bootstrap.plan.statefulMeshRoles.client == 0 && bootstrap.plan.advertisements.size() == 2 &&
          bootstrap.plan.statefulTopology.servingMode == StatefulTopologyServingMode::catchupOnly);
    }
    String encoded; BitseryEngine::serialize(encoded, prepared); ProdigyPersistentBrainSnapshot readback;
    assert(BitseryEngine::deserializeSafe(encoded, readback));
    std::string graphDirectoryPath = prodigyTestScratchTemplate("prodigy-graph-recovery-XXXXXX"); char *graphDirectory = graphDirectoryPath.data();
    char *graphRoot = ::mkdtemp(graphDirectory); assert(graphRoot);
    const String graphStatePath = MothershipTidesMigration::text(std::string(graphRoot) + "/state");
    { ProdigyPersistentStateStore store(graphStatePath); assert(store.saveBrainSnapshot(prepared, &failure)); }
    { ProdigyPersistentStateStore reopened(graphStatePath); assert(reopened.loadBrainSnapshot(readback, &failure)); }
    assert(readback.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses.size() == 3 &&
        readback.masterAuthority.containerRuntimeStates.size() == 3);
    // The stored snapshot retains the sealed envelope.  Re-preparation must
    // name that installed envelope explicitly rather than treating it as idle.
    assert(mothershipPrepareRetainedRecoverySnapshot(readback, source.masterAuthority.deploymentPlans, machines,
        bundle, &failure, bundle));
    std::filesystem::remove_all(graphRoot);
    auto bad = readback; bad.masterAuthority.containerRuntimeStates[0].plan.nShardGroups = 2;
    assert(!mothershipPrepareRetainedRecoverySnapshot(bad, source.masterAuthority.deploymentPlans, machines, bundle, &failure));
    bad = source; bad.masterAuthority.containerRuntimeStates[0].plan.shardGroup = 1;
    assert(!mothershipPrepareRetainedRecoverySnapshot(bad, source.masterAuthority.deploymentPlans, machines, bundle, &failure));
    auto malformed = machines; malformed[0].parameters[0].statefulTopology.servingMode = StatefulTopologyServingMode::serve;
    bad = source;
    assert(!mothershipPrepareRetainedRecoverySnapshot(bad, source.masterAuthority.deploymentPlans, malformed, bundle, &failure));
  }
}

// Under a single holder (writerMode other than allMasters) every member still
// declares its group's clients service: Brain gates pairings with other
// applications to the durable holder instead.  Retained recovery accepts the
// complete cohort declaring clients and refuses a member that lacks it.
static void assertSingleHolderCohortSnapshotRecovery()
{
  const uint16_t app = 0x5e1;
  DeploymentPlan plan = {};
  plan.config.type = ApplicationType::stateful; plan.config.applicationID = app;
  plan.config.versionID = 1; plan.config.nLogicalCores = 1;
  plan.config.memoryMB = 128; plan.config.storageMB = 64;
  plan.isStateful = true; plan.stateful.neverShard = true;
  plan.stateful.writerMode = StatefulWriterMode::localSingleWriter;
  prodigyDeriveStatefulServicePrefixes(plan.stateful, app);
  assert(!prodigyGraphDeploymentPlanCanonical(plan, true));
  ProdigyPersistentBrainSnapshot source = {};
  source.brainConfig.clusterUUID = 0x32; source.brainConfig.datacenterFragment = 7;
  source.masterAuthority.deploymentPlans[plan.config.deploymentID()] = plan;
  Vector<MothershipRetainedRecoveryMachineInput> machines;
  const StatefulMeshRoles roles = StatefulMeshRoles::forShardGroup(plan.stateful, app, 0);
  for (uint32_t index = 1; index <= 3; ++index) {
    ClusterMachine topology = {}; topology.uuid = index; source.topology.machines.push_back(topology);
    MothershipRetainedRecoveryMachineInput machine = {}; machine.machineUUID = index; machine.machineFragment = index;
    ContainerParameters parameters = {};
    parameters.uuid = 0x3000 + index; parameters.deploymentID = plan.config.deploymentID();
    parameters.nLogicalCores = 1; parameters.memoryMB = 128; parameters.storageMB = 64;
    parameters.cpuMode = plan.config.cpuMode;
    parameters.requestedCPUMillis = applicationRequestedCPUMillis(plan.config);
    parameters.private6.network.is6 = true; parameters.private6.cidr = 128;
    std::memcpy(parameters.private6.network.v6, container_network_subnet6.value, 11);
    parameters.private6.network.v6[11] = 7; parameters.private6.network.v6[14] = index;
    parameters.private6.network.v6[15] = 1;
    parameters.applicationName.assign("Inventory"_ctv);
    parameters.ownRoles = prodigyOwnRoleBit(uint8_t(ProdigySDK::ServiceRole::clients)) |
        prodigyOwnRoleBit(uint8_t(ProdigySDK::ServiceRole::siblings)) | prodigyOwnRoleBit(uint8_t(ProdigySDK::ServiceRole::seeding));
    parameters.shardGroup = 0;
    parameters.shardGroups = 1;
    parameters.ownServices.push_back(retainedOwnService(roles.client, 12000));
    parameters.ownServices.push_back(retainedOwnService(roles.sibling, 12001));
    parameters.ownServices.push_back(retainedOwnService(roles.seeding, 12002));
    prodigyPopulateDefaultStatefulTopology(parameters.statefulTopology, 0, plan.config);
    machine.parameters.push_back(parameters); machine.observedCreatedAtMs.push_back(1791000000000LL + index);
    NeuronContainerBootstrap bootstrap; String failure;
    const bool built = prodigyBuildRetainedContainerBootstrap(plan, parameters, index, 7, 1791000000000LL + index, bootstrap, &failure);
    if (!built) std::fprintf(stderr, "single-holder cohort bootstrap: %s\n", failure.c_str());
    assert(built);
    BrainReplicatedContainerRuntimeState runtime = {}; runtime.machineUUID = index; runtime.plan = bootstrap.plan;
    source.masterAuthority.containerRuntimeStates.push_back(runtime);
    machines.push_back(std::move(machine));
  }
  const String bundle = MothershipTidesMigration::text(std::string(64, 'e'));
  auto prepared = source; String failure;
  const bool accepted = mothershipPrepareRetainedRecoverySnapshot(prepared, source.masterAuthority.deploymentPlans, machines, bundle, &failure);
  if (!accepted) std::fprintf(stderr, "single-holder cohort recovery: %s\n", failure.c_str());
  assert(accepted);
  uint32_t clientMembers = 0;
  for (const auto& witness : prepared.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses) {
    assert(witness.containerBootstraps.size() == 1);
    NeuronContainerBootstrap bootstrap;
    assert(BitseryEngine::deserializeSafe(witness.containerBootstraps[0], bootstrap));
    if (bootstrap.plan.statefulMeshRoles.client == roles.client && bootstrap.plan.advertisements.contains(roles.client)) ++clientMembers;
    // These live members were launched as genesis members by older code:
    // they advertise seeding but hold no seeding subscription or pairing.
    // Recovery accepts them, gives each its group's seeding subscription,
    // and never lets one start empty again.
    assert(bootstrap.plan.subscriptions.contains(roles.seeding) && !bootstrap.plan.initialEmptyStoreAuthorized);
    assert(prodigyStatefulInitialStoreDispositionForPlan(bootstrap.plan) == StatefulInitialStoreDisposition::mustRecover);
  }
  assert(clientMembers == 3);
  auto clientless = machines;
  clientless[1].parameters[0].ownRoles &= uint8_t(~prodigyOwnRoleBit(uint8_t(ProdigySDK::ServiceRole::clients)));
  clientless[1].parameters[0].ownServices.erase(clientless[1].parameters[0].ownServices.begin());
  auto refused = source;
  assert(!mothershipPrepareRetainedRecoverySnapshot(refused, source.masterAuthority.deploymentPlans, clientless, bundle, &failure));
}

struct LegacyInlineRuntimeStartupCapturedSource {
  ProdigyPersistentLocalBrainState local;
  String snapshotBytes, privateStatePath;
  MothershipRetainedRecoveryMachineInput census;
  Vector<String> parameterSHA256;
};
template<typename S> static void serialize(S&& s, LegacyInlineRuntimeStartupCapturedSource& source)
{
  s.object(source.local); s.text1b(source.snapshotBytes,256*1024*1024); s.text1b(source.privateStatePath,4096);
  s.object(source.census); s.container(source.parameterSHA256,65536,[](auto& entry,auto& digest){entry.text1b(digest,64);});
}

static void assertRuntimeStartupCapturedSourceCodec()
{
  using namespace MothershipRetainedRecovery;
  RuntimeStartupCapturedSource source = {};
  source.local.uuid=0x91; source.local.ownerClusterUUID=0x92;
  source.snapshotBytes.assign("opaque retained\0snapshot bytes"_ctv);
  source.privateStatePath.assign("/operation/snapshot-private"_ctv);
  source.census.machineUUID=source.local.uuid; source.census.machineFragment=1;
  String expectedSnapshotSHA = {}, failure = {};
  assert(prodigyComputeSHA256Hex(source.snapshotBytes,expectedSnapshotSHA));

  // This is the former byte layout.  The local-state reader uses enclosing
  // EOF to discover optional tails, so it consumes snapshot bytes as a marker.
  LegacyInlineRuntimeStartupCapturedSource old = {};
  old.local=source.local; old.snapshotBytes=source.snapshotBytes; old.privateStatePath=source.privateStatePath;
  old.census=source.census;
  String oldBytes = {};
  assert(BitseryEngine::serialize(oldBytes,old));
  LegacyInlineRuntimeStartupCapturedSource oldRead = {};
  assert(!BitseryEngine::deserializeSafe(oldBytes,oldRead));

  String framed = {};
  assert(encodeRuntimeStartupCapturedSource(source,framed,&failure));
  RuntimeStartupCapturedSource decoded = {};
  assert(decodeRuntimeStartupCapturedSource(framed,decoded,&failure));
  String decodedSnapshotSHA = {};
  assert(decoded.local.uuid==source.local.uuid && decoded.local.ownerClusterUUID==source.local.ownerClusterUUID &&
      decoded.privateStatePath==source.privateStatePath && prodigyComputeSHA256Hex(decoded.snapshotBytes,decodedSnapshotSHA) &&
      decodedSnapshotSHA==expectedSnapshotSHA);
  auto badMagic=framed; badMagic[0]^=1;
  assert(!decodeRuntimeStartupCapturedSource(badMagic,decoded,&failure));
  auto badVersion=framed; badVersion[8]^=1;
  assert(!decodeRuntimeStartupCapturedSource(badVersion,decoded,&failure));
  String framedTrailing=framed; framedTrailing.append("x"_ctv);
  assert(!decodeRuntimeStartupCapturedSource(framedTrailing,decoded,&failure));
  RuntimeStartupCapturedSourceEnvelope invalidLocal = {};
  invalidLocal.localBytes.assign("x"_ctv); invalidLocal.tail.snapshotBytes=source.snapshotBytes;
  assert(BitseryEngine::serialize(framed,invalidLocal));
  assert(!decodeRuntimeStartupCapturedSource(framed,decoded,&failure));

  // The normal snapshot wire deliberately omits the private transport root.
  // Restoration compares that public projection but returns the canonical
  // private snapshot, rather than weakening its full-authority comparison.
  ProdigyPersistentBrainSnapshot canonicalSnapshot = {};
  auto& canonicalRoot=canonicalSnapshot.masterAuthority.runtimeState.transportCredentialAuthorityRoot;
  canonicalRoot.authorityEpoch=7; canonicalRoot.keyEpoch=8; canonicalRoot.authorityGeneration=9;
  for(uint32_t index=0; index<ProdigyTransportCredentialAuthorityRootBytes; ++index) canonicalRoot.root[index]=uint8_t(index+1);
  RuntimeStartupCapturedSource authorityCaptured = {};
  authorityCaptured.local=source.local;
  auto wireCopy=canonicalSnapshot;
  assert(BitseryEngine::serialize(authorityCaptured.snapshotBytes,wireCopy));
  ProdigyPersistentBrainSnapshot publicProjection = {};
  assert(BitseryEngine::deserializeSafe(authorityCaptured.snapshotBytes,publicProjection));
  const auto& publicRoot=publicProjection.masterAuthority.runtimeState.transportCredentialAuthorityRoot;
  assert(publicRoot.authorityEpoch==0 && publicRoot.keyEpoch==0 && publicRoot.authorityGeneration==0 &&
      CRYPTO_memcmp(publicRoot.root,canonicalRoot.root,ProdigyTransportCredentialAuthorityRootBytes)!=0);
  ProdigyPersistentBrainSnapshot restored = {};
  assert(restoreRuntimeStartupCapturedAuthority(authorityCaptured,source.local,canonicalSnapshot,restored,&failure));
  const auto& restoredRoot=restored.masterAuthority.runtimeState.transportCredentialAuthorityRoot;
  assert(restoredRoot.authorityEpoch==canonicalRoot.authorityEpoch && restoredRoot.keyEpoch==canonicalRoot.keyEpoch &&
      restoredRoot.authorityGeneration==canonicalRoot.authorityGeneration &&
      CRYPTO_memcmp(restoredRoot.root,canonicalRoot.root,ProdigyTransportCredentialAuthorityRootBytes)==0);
  auto alteredCaptured=authorityCaptured;
  ProdigyPersistentBrainSnapshot alteredPublic = {};
  assert(BitseryEngine::deserializeSafe(alteredCaptured.snapshotBytes,alteredPublic));
  alteredPublic.brainConfig.datacenterFragment=1;
  assert(BitseryEngine::serialize(alteredCaptured.snapshotBytes,alteredPublic));
  auto unchangedRestored=restored;
  assert(!restoreRuntimeStartupCapturedAuthority(alteredCaptured,source.local,canonicalSnapshot,restored,&failure));
  assert(prodigyPersistentBrainSnapshotsEqual(restored,unchangedRestored));
  auto alteredLocal=source.local; ++alteredLocal.ownerClusterUUID;
  assert(!restoreRuntimeStartupCapturedAuthority(authorityCaptured,alteredLocal,canonicalSnapshot,restored,&failure));
  assert(prodigyPersistentBrainSnapshotsEqual(restored,unchangedRestored));

  // The present optional local tail is exactly the form that made an inline
  // encoder especially ambiguous; standalone localBytes has its own EOF.
  auto withOptionalLocal=source;
  withOptionalLocal.local.transportCredentials.enabled=true;
  assert(encodeRuntimeStartupCapturedSource(withOptionalLocal,framed,&failure));
  assert(decodeRuntimeStartupCapturedSource(framed,decoded,&failure));
  assert(decoded.local.transportCredentials.enabled && decoded.local.uuid==withOptionalLocal.local.uuid);

  String canonicalLocal = {}, tailBytes = {}, legacyBytes = {};
  RuntimeStartupCapturedSourceTail tail = {};
  tail.snapshotBytes=source.snapshotBytes; tail.privateStatePath=source.privateStatePath; tail.census=source.census;
  assert(BitseryEngine::serialize(canonicalLocal,source.local) && BitseryEngine::serialize(tailBytes,tail));
  legacyBytes=canonicalLocal; legacyBytes.append(tailBytes);
  assert(decodeLegacyRuntimeStartupCapturedSource(legacyBytes,source.local,decoded,&failure));
  assert(prodigyComputeSHA256Hex(decoded.snapshotBytes,decodedSnapshotSHA) && decodedSnapshotSHA==expectedSnapshotSHA);
  auto legacyOptional=withOptionalLocal;
  assert(BitseryEngine::serialize(canonicalLocal,legacyOptional.local));
  legacyBytes=canonicalLocal; legacyBytes.append(tailBytes);
  assert(decodeLegacyRuntimeStartupCapturedSource(legacyBytes,legacyOptional.local,decoded,&failure));
  assert(decoded.local.transportCredentials.enabled);
  assert(BitseryEngine::serialize(canonicalLocal,source.local));
  legacyBytes=canonicalLocal; legacyBytes.append(tailBytes);
  auto wrongLocal=source.local; ++wrongLocal.ownerClusterUUID;
  assert(!decodeLegacyRuntimeStartupCapturedSource(legacyBytes,wrongLocal,decoded,&failure));
  assert(!decodeLegacyRuntimeStartupCapturedSource(String(legacyBytes.substr(0,legacyBytes.size()-1)),source.local,decoded,&failure));
  legacyBytes.append("x"_ctv);
  assert(!decodeLegacyRuntimeStartupCapturedSource(legacyBytes,source.local,decoded,&failure));
}

static void assertRuntimeRecoveryStartupAuthorityPreparation()
{
  using namespace MothershipRetainedRecovery;
  const uint128_t cluster = 0x7a01, member = 1;
  const String targetBundle = MothershipTidesMigration::text(std::string(64, 'd'));
  const String sourceBundle = MothershipTidesMigration::text(std::string(64, 'c'));
  ProdigyPersistentLocalBrainState local = {};
  local.uuid = member;
  local.ownerClusterUUID = cluster;
  ProdigyPersistentBrainSnapshot source = {};
  source.brainConfig.clusterUUID = cluster;
  source.brainConfig.datacenterFragment = 7;
  source.masterAuthority.runtimeState.generation = 17;
  source.masterAuthority.runtimeState.hasCompletedInitialMasterElection = true;

  DeploymentPlan deployment = {};
  deployment.config.type = ApplicationType::stateless;
  deployment.config.applicationID = 77;
  deployment.config.versionID = 9;
  deployment.config.memoryMB = 256;
  deployment.config.storageMB = 128;
  deployment.config.nLogicalCores = 1;
  const uint64_t deploymentID = deployment.config.deploymentID();
  source.masterAuthority.deploymentPlans[deploymentID] = deployment;
  bytell_hash_map<uint64_t, DeploymentPlan> approved = source.masterAuthority.deploymentPlans;

  Vector<MothershipRetainedRecoveryMachineInput> machines = {};
  for (uint32_t index = 1; index <= 3; ++index)
  {
    ClusterMachine topologyMachine = {};
    topologyMachine.uuid = index;
    topologyMachine.isBrain = true;
    source.topology.machines.push_back(topologyMachine);
    MothershipRetainedRecoveryMachineInput machine = {};
    machine.machineUUID = index;
    machine.machineFragment = index;
    ContainerParameters parameters = {};
    parameters.uuid = 0x8100 + index;
    parameters.deploymentID = deploymentID;
    parameters.memoryMB = deployment.config.memoryMB;
    parameters.storageMB = deployment.config.storageMB;
    parameters.nLogicalCores = applicationSharedCPUCoreHint(deployment.config);
    parameters.cpuMode = deployment.config.cpuMode;
    parameters.requestedCPUMillis = applicationRequestedCPUMillis(deployment.config);
    parameters.private6.network.is6 = true;
    parameters.private6.cidr = 128;
    std::memcpy(parameters.private6.network.v6, container_network_subnet6.value, 11);
    parameters.private6.network.v6[11] = source.brainConfig.datacenterFragment;
    parameters.private6.network.v6[14] = index;
    parameters.private6.network.v6[15] = 1;
    machine.parameters.push_back(parameters);
    machine.observedCreatedAtMs.push_back(1793647800000LL + index);
    machines.push_back(std::move(machine));
  }
  for (const MothershipRetainedRecoveryMachineInput& machine : machines)
  {
    NeuronContainerBootstrap bootstrap = {};
    String bootstrapFailure = {};
    assert(prodigyBuildRetainedContainerBootstrap(
        deployment, machine.parameters[0], machine.machineFragment,
        source.brainConfig.datacenterFragment, machine.observedCreatedAtMs[0], bootstrap, &bootstrapFailure));
    BrainReplicatedContainerRuntimeState runtime = {};
    runtime.machineUUID = machine.machineUUID;
    runtime.plan = bootstrap.plan;
    runtime.plan.state = ContainerState::healthy;
    runtime.plan.runtimeReady = true;
    source.masterAuthority.containerRuntimeStates.push_back(std::move(runtime));
  }

  // A durable planned reservation is not a live census member and therefore
  // cannot be turned into a recovery witness.
  BrainReplicatedContainerRuntimeState planned = {};
  planned.machineUUID = member;
  planned.plan.uuid = 0xfeed;
  planned.plan.config = deployment.config;
  planned.plan.state = ContainerState::planned;
  planned.plan.runtimeReady = false;
  source.masterAuthority.containerRuntimeStates.push_back(planned);

  auto& update = source.masterAuthority.runtimeState.updateSelf;
  update.bundleBlob.assign("rejected before inventory checkpoint"_ctv);
  assert(prodigyComputeSHA256Hex(update.bundleBlob, update.workerExpectedBundleSHA256));
  update.workerFailure.assign("machine container ownership needs a fresh authenticated stateUpload for bundle exec"_ctv);
  const String rejectedCandidateSHA256 = update.workerExpectedBundleSHA256;
  String originalBytes = {};
  auto original = source;
  assert(BitseryEngine::serialize(originalBytes, original));

  String failure = {};
  ProdigyPersistentBrainSnapshot prepared = {};
  assert(mothershipPrepareRuntimeRecoveryStartupAuthority(
      local, source, cluster, member, source.topology, approved, machines, targetBundle,
      sourceBundle, rejectedCandidateSHA256, prepared, &failure));
  String sourceAfterBytes = {};
  assert(BitseryEngine::serialize(sourceAfterBytes, source) && sourceAfterBytes == originalBytes);
  const auto& witnesses = prepared.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses;
  assert(witnesses.size() == 3 && prepared.masterAuthority.runtimeState.updateSelf.workerExpectedBundleSHA256 == targetBundle);
  bytell_hash_set<uint128_t> witnessed = {};
  for (const auto& witness : witnesses)
    for (const String& serialized : witness.containerBootstraps)
    {
      NeuronContainerBootstrap bootstrap = {};
      assert(BitseryEngine::deserializeSafe(serialized, bootstrap));
      assert(bootstrap.plan.state == ContainerState::scheduled && bootstrap.plan.runtimeReady == false);
      witnessed.insert(bootstrap.plan.uuid);
    }
  assert(witnessed.size() == 3 && !witnessed.contains(planned.plan.uuid));
  NeuronContainerBootstrap expected = {}, observed = {};
  assert(prodigyBuildRetainedContainerBootstrap(
      deployment, machines[0].parameters[0], machines[0].machineFragment,
      source.brainConfig.datacenterFragment, machines[0].observedCreatedAtMs[0], expected, &failure));
  assert(BitseryEngine::deserializeSafe(witnesses[0].containerBootstraps[0], observed) &&
      mothershipRetainedRecoveryBootstrapMatchesObservedLifecycle(observed, expected));

  auto rejectsWithoutChangingSource = [&](Vector<MothershipRetainedRecoveryMachineInput> badMachines) {
    ProdigyPersistentBrainSnapshot untouched = prepared;
    String before = {};
    assert(BitseryEngine::serialize(before, untouched));
    assert(!mothershipPrepareRuntimeRecoveryStartupAuthority(
        local, source, cluster, member, source.topology, approved, badMachines, targetBundle,
        sourceBundle, rejectedCandidateSHA256, untouched, &failure));
    String after = {};
    assert(BitseryEngine::serialize(after, source) && after == originalBytes);
    assert(BitseryEngine::serialize(after, untouched) && after == before);
  };
  auto alteredUUID = machines;
  ++alteredUUID[0].parameters[0].uuid;
  rejectsWithoutChangingSource(std::move(alteredUUID));
  auto alteredParameters = machines;
  ++alteredParameters[0].parameters[0].memoryMB;
  rejectsWithoutChangingSource(std::move(alteredParameters));
  auto fakeExtra = machines;
  fakeExtra[0].parameters.push_back(fakeExtra[0].parameters[0]);
  fakeExtra[0].observedCreatedAtMs.push_back(1793647800999LL);
  rejectsWithoutChangingSource(std::move(fakeExtra));
  auto missingMaterialized = machines;
  missingMaterialized[1].parameters.clear();
  missingMaterialized[1].observedCreatedAtMs.clear();
  rejectsWithoutChangingSource(std::move(missingMaterialized));
  auto wrongDeployment = machines;
  ++wrongDeployment[2].parameters[0].deploymentID;
  rejectsWithoutChangingSource(std::move(wrongDeployment));
  auto malformedCensus = machines;
  malformedCensus[1].observedCreatedAtMs.clear();
  rejectsWithoutChangingSource(std::move(malformedCensus));

  // The activation-successor form is narrower than generic recovery: an
  // existing sealed source envelope may be replaced only by its exact bound
  // source/target pair, and it is still rejected by the generic gate.
  auto resumableSource = source;
  resumableSource.masterAuthority.runtimeState.updateSelf =
      prepared.masterAuthority.runtimeState.updateSelf;
  resumableSource.masterAuthority.runtimeState.updateSelf.workerExpectedBundleSHA256 = sourceBundle;
  String resumableBytes = {};
  assert(BitseryEngine::serialize(resumableBytes, resumableSource));
  assert(!mothershipRuntimeRecoverySnapshotValid(
      local,resumableSource,cluster,member,source.topology,&failure));
  assert(mothershipRuntimeRecoveryStartupSnapshotValid(
      local,resumableSource,cluster,member,source.topology,targetBundle,sourceBundle,{},&failure));
  auto wrongSourceBundle = MothershipTidesMigration::text(std::string(64, 'e'));
  assert(!mothershipRuntimeRecoveryStartupSnapshotValid(
      local,resumableSource,cluster,member,source.topology,targetBundle,wrongSourceBundle,{},&failure));
  auto progressedSource = resumableSource;
  progressedSource.masterAuthority.runtimeState.updateSelf.state =
      uint8_t(ProdigyPersistentUpdateSelfState::Phase::waitingForFollowerReboots);
  assert(!mothershipRuntimeRecoveryStartupSnapshotValid(
      local,progressedSource,cluster,member,source.topology,targetBundle,sourceBundle,{},&failure));
  auto peerMismatch = resumableSource;
  peerMismatch.masterAuthority.runtimeState.updateSelfFollowerReadyPeerKeys.push_back(1);
  assert(!mothershipRuntimeRecoveryStartupSnapshotValid(
      local,peerMismatch,cluster,member,source.topology,targetBundle,sourceBundle,{},&failure));
  ProdigyPersistentBrainSnapshot resumablePrepared = {};
  assert(mothershipPrepareRuntimeRecoveryStartupAuthority(
      local,resumableSource,cluster,member,source.topology,approved,machines,targetBundle,
      sourceBundle,{},resumablePrepared,&failure));
  String resumableAfterBytes = {};
  assert(BitseryEngine::serialize(resumableAfterBytes,resumableSource) && resumableAfterBytes==resumableBytes);

  // Registered predecessor witnesses are only a route to the copy-built
  // canonical comparison below; the saved witness bytes are never evidence by
  // themselves.
  auto registeredSource = resumableSource;
  for (auto& witness : registeredSource.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses)
    witness.bundleRegistered = true;
  assert(mothershipRuntimeRecoveryStartupSnapshotValid(
      local,registeredSource,cluster,member,source.topology,targetBundle,sourceBundle,{},&failure));
  ProdigyPersistentBrainSnapshot registeredPrepared = {};
  assert(mothershipPrepareRuntimeRecoveryStartupAuthority(
      local,registeredSource,cluster,member,source.topology,approved,machines,targetBundle,
      sourceBundle,{},registeredPrepared,&failure));
  auto registeredWrongSource = registeredSource;
  ProdigyPersistentBrainSnapshot unchangedRegistered = registeredPrepared;
  auto rejectsRegisteredPreparationWithoutMutation = [&](ProdigyPersistentBrainSnapshot& candidate,
                                                          const String& candidateSourceBundle) {
    String sourceBefore = {}, preparedBefore = {}, sourceAfter = {}, preparedAfter = {};
    assert(BitseryEngine::serialize(sourceBefore, candidate));
    assert(BitseryEngine::serialize(preparedBefore, unchangedRegistered));
    assert(!mothershipPrepareRuntimeRecoveryStartupAuthority(
        local,candidate,cluster,member,source.topology,approved,machines,targetBundle,
        candidateSourceBundle,{},unchangedRegistered,&failure));
    assert(BitseryEngine::serialize(sourceAfter, candidate) && sourceAfter == sourceBefore);
    assert(BitseryEngine::serialize(preparedAfter, unchangedRegistered) && preparedAfter == preparedBefore);
  };
  rejectsRegisteredPreparationWithoutMutation(registeredWrongSource, wrongSourceBundle);
  auto registeredProgressed = registeredSource;
  registeredProgressed.masterAuthority.runtimeState.updateSelf.state =
      uint8_t(ProdigyPersistentUpdateSelfState::Phase::waitingForFollowerReboots);
  String progressedBefore = {}, progressedAfter = {};
  assert(BitseryEngine::serialize(progressedBefore, registeredProgressed));
  assert(!mothershipRuntimeRecoveryStartupSnapshotValid(
      local,registeredProgressed,cluster,member,source.topology,targetBundle,sourceBundle,{},&failure));
  assert(BitseryEngine::serialize(progressedAfter, registeredProgressed) && progressedAfter == progressedBefore);
  auto duplicateRegistered = registeredSource;
  duplicateRegistered.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses.push_back(
      duplicateRegistered.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses[0]);
  rejectsRegisteredPreparationWithoutMutation(duplicateRegistered, sourceBundle);
  auto alteredRegistered = registeredSource;
  alteredRegistered.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses[0].containerBootstraps[0] = "altered"_ctv;
  rejectsRegisteredPreparationWithoutMutation(alteredRegistered, sourceBundle);

  // The operation request binds raw captured bytes supplied by the caller;
  // its structural gate cannot silently substitute another member's source.
  RuntimeStartupRequest request = {};
  request.version = 2;
  request.bindingSHA256.assign(std::string(64, 'a').c_str());
  request.clusterUUID = cluster;
  request.targetBundleSHA256 = targetBundle;
  request.sourceBundleSHA256 = sourceBundle;
  request.rejectedCandidateSHA256 = rejectedCandidateSHA256;
  request.topology = source.topology;
  request.machines = machines;
  for (uint32_t index = 1; index <= 3; ++index) {
    RuntimeStartupSource captured = {};
    captured.memberUUID = index;
    captured.stoppedProofSHA256.assign(std::string(64, char('0' + index)).c_str());
    captured.stateSHA256.assign(std::string(64, char('3' + index)).c_str());
    captured.secretsSHA256.assign(std::string(64, char('6' + index)).c_str());
    captured.snapshotSHA256.assign(std::string(64, char('a' + index)).c_str());
    request.sources.push_back(std::move(captured));
  }
  assert(runtimeStartupRequestValid(request, &failure));
  // Version one is the original wire shape: sourceBundle was not encoded, so
  // a sealed old request remains byte-identical and resumes via its legacy
  // strict admission path.
  auto v1WithIgnoredSource = request;
  v1WithIgnoredSource.version = 1;
  auto v1WithoutSource = v1WithIgnoredSource;
  v1WithoutSource.sourceBundleSHA256.clear();
  String v1WithIgnoredSourceBytes = {}, v1WithoutSourceBytes = {};
  assert(BitseryEngine::serialize(v1WithIgnoredSourceBytes,v1WithIgnoredSource));
  assert(BitseryEngine::serialize(v1WithoutSourceBytes,v1WithoutSource));
  assert(v1WithIgnoredSourceBytes==v1WithoutSourceBytes);
  RuntimeStartupRequest decodedV1 = {};
  assert(BitseryEngine::deserializeSafe(v1WithoutSourceBytes,decodedV1) &&
      runtimeStartupRequestValid(decodedV1,&failure) && decodedV1.version==1 &&
      decodedV1.sourceBundleSHA256.empty());
  String requestBytes = {}, requestSHA256 = {};
  assert(BitseryEngine::serialize(requestBytes,request));
  assert(prodigyComputeSHA256Hex(requestBytes,requestSHA256));
  auto sourceTamperedRequest = request;
  sourceTamperedRequest.sourceBundleSHA256 = MothershipTidesMigration::text(std::string(64, 'e'));
  String sourceTamperedBytes = {}, sourceTamperedSHA256 = {};
  assert(BitseryEngine::serialize(sourceTamperedBytes,sourceTamperedRequest));
  assert(prodigyComputeSHA256Hex(sourceTamperedBytes,sourceTamperedSHA256));
  assert(sourceTamperedSHA256!=requestSHA256);
  auto targetTamperedRequest = request;
  targetTamperedRequest.targetBundleSHA256 = MothershipTidesMigration::text(std::string(64, 'f'));
  String targetTamperedBytes = {}, targetTamperedSHA256 = {};
  assert(BitseryEngine::serialize(targetTamperedBytes,targetTamperedRequest));
  assert(prodigyComputeSHA256Hex(targetTamperedBytes,targetTamperedSHA256));
  assert(targetTamperedSHA256!=requestSHA256);
  assert(runtimeStartupSourceMatches(request, member, request.sources[0].snapshotSHA256));
  auto swappedSource = request;
  std::swap(swappedSource.sources[0].snapshotSHA256, swappedSource.sources[1].snapshotSHA256);
  assert(runtimeStartupRequestValid(swappedSource, &failure));
  assert(!runtimeStartupSourceMatches(swappedSource, member, request.sources[0].snapshotSHA256));
  auto malformedRequest = request;
  malformedRequest.sources[1].memberUUID = malformedRequest.sources[0].memberUUID;
  assert(!runtimeStartupRequestValid(malformedRequest, &failure));
  WitnessSet sealed = {};
  sealed.requestSHA.assign(std::string(64, 'f').c_str());
  sealed.witnesses = witnesses;
  assert(witnessesExact(sealed.witnesses, witnesses));
  sealed.witnesses[0].containerBootstraps[0].append("x", 1);
  assert(!witnessesExact(sealed.witnesses, witnesses));

  // Exercise the command-owner's real private paired store path.  This is a
  // unit-owned TidesDB copy only: it never opens a runtime service, socket,
  // namespace, or BPF resource.
  std::filesystem::create_directories(".run");
  char temporaryRoot[] = ".run/mothership-runtime-startup-private-XXXXXX";
  assert(::mkdtemp(temporaryRoot) != nullptr && ::chmod(temporaryRoot, 0700) == 0);
  const std::string operationRoot(temporaryRoot);
  const std::string privateState = operationRoot + "/state.new10";
  std::filesystem::create_directories(privateState + ".secrets");
  {
    ProdigyPersistentStateStore store(MothershipTidesMigration::text(privateState));
    assert(store.saveLocalBrainState(local, &failure));
    assert(store.saveBrainSnapshot(source, &failure));
  }
  String sourceBytes = {};
  auto sourceCopy = source;
  assert(BitseryEngine::serialize(sourceBytes, sourceCopy));
  String sourceSnapshotSHA = {};
  assert(prodigyComputeSHA256Hex(sourceBytes, sourceSnapshotSHA));
  request.sources[0].snapshotSHA256 = sourceSnapshotSHA;
  const String exactRequestSHA = MothershipTidesMigration::text(std::string(64, 'e'));
  RuntimeStartupPrepared privatePrepared = {};
  assert(prepareRuntimeStartupPrivate(request, local, source, member, exactRequestSHA, sourceSnapshotSHA,
                                      operationRoot, privateState, privatePrepared, &failure));
  ProdigyPersistentBrainSnapshot privateReadback = {};
  loadSnapshot(privateState, privateReadback);
  assert(prodigyPersistentBrainSnapshotsEqual(privateReadback, prepared));
  String beforeFinalize = {};
  assert(runtimeStartupSnapshotDigest(privateReadback, beforeFinalize, &failure));
  WitnessSet shared = privatePrepared.candidateWitnesses;
  assert(finalizeRuntimeStartupPrivate(request, local, source, member, exactRequestSHA, sourceSnapshotSHA,
                                       operationRoot, privateState, shared, privatePrepared, &failure));
  ProdigyPersistentBrainSnapshot finalized = {};
  loadSnapshot(privateState, finalized);
  String finalizedDigest = {};
  assert(runtimeStartupSnapshotDigest(finalized, finalizedDigest, &failure));
  assert(finalizeRuntimeStartupPrivate(request, local, source, member, exactRequestSHA, sourceSnapshotSHA,
                                       operationRoot, privateState, shared, privatePrepared, &failure));
  ProdigyPersistentBrainSnapshot replayed = {};
  loadSnapshot(privateState, replayed);
  String replayedDigest = {};
  assert(runtimeStartupSnapshotDigest(replayed, replayedDigest, &failure) && replayedDigest == finalizedDigest);
  auto wrongShared = shared;
  wrongShared.requestSHA.assign(std::string(64, 'c').c_str());
  assert(!finalizeRuntimeStartupPrivate(request, local, source, member, exactRequestSHA, sourceSnapshotSHA,
                                        operationRoot, privateState, wrongShared, privatePrepared, &failure));
  ProdigyPersistentBrainSnapshot rejectedReadback = {};
  loadSnapshot(privateState, rejectedReadback);
  String rejectedDigest = {};
  assert(runtimeStartupSnapshotDigest(rejectedReadback, rejectedDigest, &failure) && rejectedDigest == replayedDigest);
  assert(beforeFinalize == finalizedDigest);

  // The publication primitive must resume a crash between moving one original
  // aside and promoting its prepared replacement, without touching the other
  // paired database until that member can be reconciled.
  const auto publicationRoot = std::filesystem::path(operationRoot) / "paired-publication";
  auto makeDirectory = [](const std::filesystem::path& path,const char *marker) {
    std::filesystem::create_directories(path);
    std::ofstream file(path / "marker", std::ios::binary);
    assert(file); file << marker;
  };
  auto database = [&](const char *live,const char *retained,const char *preparedPath) {
    MothershipTidesDBMigrationDatabase value = {};
    value.livePath = MothershipTidesMigration::text((publicationRoot / live).string());
    value.retainedV9Path = MothershipTidesMigration::text((publicationRoot / retained).string());
    value.preparedV10Path = MothershipTidesMigration::text((publicationRoot / preparedPath).string());
    return value;
  };
  auto stateDatabase = database("state", "source.state", "state.new10");
  auto secretsDatabase = database("state.secrets", "source.secrets", "state.new10.secrets");
  for (const auto& entry : std::array<MothershipTidesDBMigrationDatabase, 2>{stateDatabase, secretsDatabase}) {
    makeDirectory(MothershipTidesMigration::str(entry.livePath), "original");
    makeDirectory(MothershipTidesMigration::str(entry.preparedV10Path), "prepared");
  }
  Vector<MothershipTidesDBMigrationDatabase> interrupted = {stateDatabase, secretsDatabase};
  bool interruptedAtPromotion = false;
  try {
    publishPreparedPairedRecoveryDatabases(interrupted,
        [](const auto&,const String& path) { return std::filesystem::exists(MothershipTidesMigration::str(path)); },
        [&](const auto&,const String& from,const String& to,String *why) {
          if (MothershipTidesMigration::str(from).ends_with("state.new10")) {
            interruptedAtPromotion = true; if (why) why->assign("injected promotion interruption"_ctv); return false;
          }
          std::filesystem::rename(MothershipTidesMigration::str(from), MothershipTidesMigration::str(to)); return true;
        }, [] {});
    assert(false);
  } catch (const std::exception&) {}
  assert(interruptedAtPromotion && !std::filesystem::exists(MothershipTidesMigration::str(stateDatabase.livePath)) &&
      std::filesystem::exists(MothershipTidesMigration::str(stateDatabase.retainedV9Path)) &&
      std::filesystem::exists(MothershipTidesMigration::str(stateDatabase.preparedV10Path)) &&
      std::filesystem::exists(MothershipTidesMigration::str(secretsDatabase.livePath)) &&
      !std::filesystem::exists(MothershipTidesMigration::str(secretsDatabase.retainedV9Path)));
  Vector<MothershipTidesDBMigrationDatabase> resumed = {stateDatabase, secretsDatabase};
  publishPreparedPairedRecoveryDatabases(resumed,
      [](const auto&,const String& path) { return std::filesystem::exists(MothershipTidesMigration::str(path)); },
      [](const auto&,const String& from,const String& to,String *) { std::filesystem::rename(MothershipTidesMigration::str(from), MothershipTidesMigration::str(to)); return true; },
      [] {});
  for (const auto& entry : resumed) {
    assert(entry.swapped && std::filesystem::exists(MothershipTidesMigration::str(entry.livePath)) &&
        std::filesystem::exists(MothershipTidesMigration::str(entry.retainedV9Path)) &&
        !std::filesystem::exists(MothershipTidesMigration::str(entry.preparedV10Path)));
    std::ifstream current(std::filesystem::path(MothershipTidesMigration::str(entry.livePath)) / "marker", std::ios::binary);
    std::ifstream original(std::filesystem::path(MothershipTidesMigration::str(entry.retainedV9Path)) / "marker", std::ios::binary);
    std::string currentValue, originalValue; current >> currentValue; original >> originalValue;
    assert(currentValue == "prepared" && originalValue == "original");
  }
  auto ambiguous = database("ambiguous-live", "ambiguous-retained", "ambiguous-prepared");
  makeDirectory(MothershipTidesMigration::str(ambiguous.livePath), "live");
  makeDirectory(MothershipTidesMigration::str(ambiguous.retainedV9Path), "retained");
  makeDirectory(MothershipTidesMigration::str(ambiguous.preparedV10Path), "prepared");
  bool ambiguousRejected = false;
  try {
    Vector<MothershipTidesDBMigrationDatabase> values = {ambiguous};
    publishPreparedPairedRecoveryDatabases(values,
        [](const auto&,const String& path) { return std::filesystem::exists(MothershipTidesMigration::str(path)); },
        [](const auto&,const String&,const String&,String *) { return false; }, [] {});
  } catch (const std::exception&) { ambiguousRejected = true; }
  assert(ambiguousRejected);
  std::filesystem::remove_all(operationRoot);
}

int main()
{
  if (prodigyTestSelectorsKnown("PRODIGY_TEST_ONLY", {"retained-cid", "retained-graph"}) == false) return 2;
  assertRuntimeStartupCapturedSourceCodec();
  assertRuntimeRecoveryStartupAuthorityPreparation();
  // Generic runtime recovery may inspect only decoded private copies.  Its
  // neutral admission must refuse any unfinished update coordinator rather
  // than treating an interrupted rollout as disposable state.
  {
    const uint128_t cluster=0x9a01, member=0x9a02;
    ClusterTopology topology = {};
    ClusterMachine brain = {}; brain.uuid=member; brain.isBrain=true;
    topology.machines.push_back(brain);
    ProdigyPersistentLocalBrainState local = {}; local.uuid=member; local.ownerClusterUUID=cluster;
    ProdigyPersistentBrainSnapshot snapshot = {};
    snapshot.brainConfig.clusterUUID=cluster; snapshot.topology=topology;
    snapshot.masterAuthority.runtimeState.generation=1;
    snapshot.masterAuthority.runtimeState.hasCompletedInitialMasterElection=true;
    String failure = {};
    assert(mothershipRuntimeRecoverySnapshotValid(local,snapshot,cluster,member,topology,&failure));
    auto wrongOwner=local; wrongOwner.ownerClusterUUID=cluster+1;
    assert(!mothershipRuntimeRecoverySnapshotValid(wrongOwner,snapshot,cluster,member,topology,&failure));
    assert(failure=="private local Brain owner differs from recovery member"_ctv);
    auto wrongTopology=topology; wrongTopology.machines[0].uuid=member+1;
    assert(!mothershipRuntimeRecoverySnapshotValid(local,snapshot,cluster,member,wrongTopology,&failure));
    snapshot.masterAuthority.runtimeState.updateSelf.state=
        uint8_t(ProdigyPersistentUpdateSelfState::Phase::waitingForBundleEchos);
    assert(!mothershipRuntimeRecoverySnapshotValid(local,snapshot,cluster,member,topology,&failure));
    assert(failure=="private Brain snapshot contains an in-flight update-self coordinator"_ctv);
    snapshot.masterAuthority.runtimeState.updateSelf={};
    snapshot.masterAuthority.runtimeState.updateSelfFollowerReadyPeerKeys.push_back(1);
    assert(!mothershipRuntimeRecoverySnapshotValid(local,snapshot,cluster,member,topology,&failure));
    snapshot.masterAuthority.runtimeState.updateSelfFollowerReadyPeerKeys.clear();

    // A rejected inventory checkpoint leaves only the candidate payload,
    // digest, failure and requested concurrency. Restart restores idle state;
    // admission preserves this evidence and never executes that candidate.
    auto& authority = snapshot.masterAuthority.runtimeState;
    for (uint8_t concurrency = 0; concurrency <= ProdigyUpdateSelfMaximumConcurrency; ++concurrency) {
      authority.updateSelfFollowerConcurrency = concurrency;
      assert(mothershipRuntimeRecoverySnapshotValid(local,snapshot,cluster,member,topology,&failure));
    }
    authority.updateSelf.bundleBlob.assign("candidate rejected before inventory checkpoint"_ctv);
    assert(prodigyComputeSHA256Hex(authority.updateSelf.bundleBlob,
                                  authority.updateSelf.workerExpectedBundleSHA256));
    authority.updateSelf.workerFailure.assign("machine container ownership needs a fresh authenticated stateUpload for bundle exec"_ctv);
    const auto rejected = authority.updateSelf;
    for (uint8_t concurrency = 0; concurrency <= ProdigyUpdateSelfMaximumConcurrency; ++concurrency) {
      authority.updateSelfFollowerConcurrency = concurrency;
      assert(mothershipRuntimeRecoverySnapshotValid(local,snapshot,cluster,member,topology,&failure));
      assert(authority.updateSelf == rejected && authority.updateSelfFollowerConcurrency == concurrency);
    }
    assert(mothershipRetainedRecoveryCanReplaceUpdate(snapshot,rejected.workerExpectedBundleSHA256));
    String otherDigest; otherDigest.assign(std::string(64,'e').c_str());
    assert(!mothershipRetainedRecoveryCanReplaceUpdate(snapshot,otherDigest));
    assert(mothershipRetainedRecoveryCanReplaceUpdate(snapshot,otherDigest,{},rejected.workerExpectedBundleSHA256));
    struct UnsafeRejectedMutation { void (*apply)(ProdigyPersistentUpdateSelfState&); };
    const UnsafeRejectedMutation mutations[] = {
      {[](auto& v) { v.state = uint8_t(ProdigyPersistentUpdateSelfState::Phase::waitingForBundleEchos); }},
      {[](auto& v) { v.state = uint8_t(ProdigyPersistentUpdateSelfState::Phase::waitingForFollowerReboots); }},
      {[](auto& v) { v.state = uint8_t(ProdigyPersistentUpdateSelfState::Phase::waitingForRelinquishEchos); }},
      {[](auto& v) { v.expectedEchos = 1; }},
      {[](auto& v) { v.bundleEchos = 1; }},
      {[](auto& v) { v.relinquishEchos = 1; }},
      {[](auto& v) { v.plannedMasterPeerKey = 1; }},
      {[](auto& v) { v.pendingDesignatedMasterPeerKey = 1; }},
      {[](auto& v) { v.useStagedBundleOnly = true; }},
      {[](auto& v) { v.bundleBlob.clear(); }},
      {[](auto& v) {
        String changed = {};
        changed.assign(v.bundleBlob.data(), v.bundleBlob.size());
        changed.append('!');
        assert(changed.size() == v.bundleBlob.size() + 1 && v.bundleBlob.take(std::move(changed)));
      }},
      {[](auto& v) { v.workerExpectedBundleSHA256.clear(); }},
      {[](auto& v) { v.workerFailure.clear(); }},
      {[](auto& v) { v.bundleEchoPeerKeys.push_back(1); }},
      {[](auto& v) { v.relinquishEchoPeerKeys.push_back(1); }},
      {[](auto& v) { v.followerBootNsByPeerKey.push_back({.peerKey=1,.bootNs=1}); }},
      {[](auto& v) { v.followerRebootedPeerKeys.push_back(1); }},
      {[](auto& v) { v.workerMachineUUIDs.push_back(1); }},
      {[](auto& v) { v.workerStagedMachineUUIDs.push_back(1); }},
      {[](auto& v) { v.workerTransitionIssuedMachineUUIDs.push_back(1); }},
      {[](auto& v) { v.workerRebootedMachineUUIDs.push_back(1); }},
      {[](auto& v) { v.workerStateUploadedMachineUUIDs.push_back(1); }},
      {[](auto& v) { v.localMachineUUID = 1; }},
      {[](auto& v) { v.localBundleRegistered = true; }},
      {[](auto& v) { v.localContainerBootstraps.push_back("retained"_ctv); }},
      {[](auto& v) { v.machineRecoveryWitnesses.push_back({}); }}
    };
    for (const auto& mutation : mutations) {
      authority.updateSelf = rejected;
      mutation.apply(authority.updateSelf);
      assert(!mothershipRuntimeRecoverySnapshotValid(local,snapshot,cluster,member,topology,&failure));
    }
    authority.updateSelf = rejected;
    authority.updateSelfFollowerConcurrency = ProdigyUpdateSelfMaximumConcurrency + 1;
    assert(!mothershipRuntimeRecoverySnapshotValid(local,snapshot,cluster,member,topology,&failure));
    authority.updateSelfFollowerConcurrency = 1;
    authority.updateSelfFollowerTransitionIssuedPeerKeys.push_back(1);
    assert(!mothershipRuntimeRecoverySnapshotValid(local,snapshot,cluster,member,topology,&failure));
    authority.updateSelfFollowerTransitionIssuedPeerKeys.clear();
    authority.updateSelfFollowerReadyPeerKeys.push_back(1);
    assert(!mothershipRuntimeRecoverySnapshotValid(local,snapshot,cluster,member,topology,&failure));
  }
  assertGraphReplicaSnapshotRecovery();
  assertSingleHolderCohortSnapshotRecovery();
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only && std::strcmp(only, "retained-graph") == 0) {
    std::puts("RETAINED_GRAPH_RESULT failed_assertions=0"); return 0;
  }
  assertRetainedRecoveryObservedLifecycleComparison();
  const bool runtimeCidDriftAccepted = retainedRecoveryAllowsRuntimeCidDrift();
  // The focused runner records the old-handler rejection without an assert
  // abort.  A corrected handler must return zero failed assertions.
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only != nullptr &&
      std::strcmp(only, "retained-cid") == 0)
  {
    const int failedAssertions = runtimeCidDriftAccepted ? 0 : 1;
    std::printf("RETAINED_CID_RESULT failed_assertions=%d\n", failedAssertions);
    return failedAssertions == 0 ? 0 : 1;
  }
  assert(runtimeCidDriftAccepted);
  // Recovery must reject malformed input before it opens or mutates a private
  // state copy.  This is the boundary used by the command owner before fence.
  ProdigyPersistentBrainSnapshot snapshot = {};
  bytell_hash_map<uint64_t, DeploymentPlan> plans = {};
  Vector<MothershipRetainedRecoveryMachineInput> machines = {};
  String failure = {};
  assert(!mothershipPrepareRetainedRecoverySnapshot(snapshot, plans, machines,
                                                    "not-a-digest"_ctv, &failure));
  assert(failure.size() > 0);

  String quiesce = {};
  mothershipBuildTidesDBMigrationServiceQuiesceCommand(quiesce);
  assert(strstr(quiesce.c_str(), "retained containers require a recovery checkpoint") != nullptr);

  using namespace MothershipRetainedRecovery;
  if (!retainedDescriptorLockChecksDrainProducer()) return 1;
  assertRetainedBootstrapUnorderedMapRoundTrip();
  const auto stop=MothershipTidesMigration::quiesceServiceCommand();
  assert(stop.find("retained containers require")<stop.find("systemctl stop"));
  assert(MothershipTidesMigration::quiesceServiceCommand(true).find("retained containers require")==std::string::npos);
  const String interruptedBundle = "retained-recovery-interrupted-update-bundle"_ctv;
  String bundleSHA = {};
  assert(prodigyComputeSHA256Hex(interruptedBundle, bundleSHA));
  snapshot.brainConfig.clusterUUID=1;snapshot.brainConfig.datacenterFragment=7;
  DeploymentPlan deployment = {};deployment.config.type=ApplicationType::stateless;deployment.config.applicationID=77;deployment.config.versionID=9;
  deployment.config.memoryMB=256;deployment.config.storageMB=128;deployment.config.nLogicalCores=1;
  const auto deploymentID=deployment.config.deploymentID();
  const auto reserve = [&](uint16_t id, const String& name) {
    snapshot.masterAuthority.reservedApplicationNamesByID.emplace(id, name);
    snapshot.masterAuthority.reservedApplicationIDsByName.emplace(name, id);
  };
  reserve(77, "Inventory"_ctv);
  reserve(78, "Catalog"_ctv);
  reserve(79, "Gateway"_ctv);
  deployment.subscriptions.emplace_back(MeshServices::generateStatefulService(78, MeshStatefulRole::clients),
      ContainerState::scheduled, ContainerState::destroying, SubscriptionNature::all);
  deployment.advertisements.emplace_back(MeshServices::generateStatelessService(77, MeshStatefulRole::clients),
      ContainerState::scheduled, ContainerState::destroying, 6000);
  snapshot.masterAuthority.deploymentPlans[deploymentID]=deployment;
  plans=snapshot.masterAuthority.deploymentPlans;
  for(uint32_t i=1;i<=3;++i) {
    ClusterMachine machine = {};machine.uuid=i;snapshot.topology.machines.push_back(machine);
    MothershipRetainedRecoveryMachineInput input;input.machineUUID=i;input.machineFragment=i;
    ContainerParameters params = {};params.uuid=i+100;params.deploymentID=deploymentID;
    params.memoryMB=deployment.config.memoryMB;params.storageMB=deployment.config.storageMB;
    params.nLogicalCores=applicationSharedCPUCoreHint(deployment.config);params.cpuMode=deployment.config.cpuMode;params.requestedCPUMillis=applicationRequestedCPUMillis(deployment.config);
    params.private6.network.is6=true;params.private6.cidr=128;
    std::memcpy(params.private6.network.v6,container_network_subnet6.value,11);
    params.private6.network.v6[11]=7;params.private6.network.v6[12]=0;params.private6.network.v6[13]=0;params.private6.network.v6[14]=i;params.private6.network.v6[15]=1;
    params.applicationName.assign("Inventory"_ctv);
    ContainerOwnService own = {};
    own.role = uint8_t(ProdigySDK::ServiceRole::clients);
    own.shardGroup = ProdigySDK::NoShardGroup;
    own.port = 6000;
    params.ownServices.push_back(own);
    for(uint64_t service=1;service<=16;++service) {
      ProdigyPairingFrame subscriptionPairing = {};subscriptionPairing.role=uint8_t(ProdigySDK::ServiceRole::clients);subscriptionPairing.secret=service;subscriptionPairing.address=service+100;
      subscriptionPairing.serviceShardGroup = subscriptionPairing.peerShardGroup = uint32_t(service - 1);
      subscriptionPairing.port=uint16_t(5000+service);
      (void)subscriptionPairing.setPeerApplicationName(reinterpret_cast<const uint8_t *>("Catalog"),7);
      params.subscriptionPairings.push_back(subscriptionPairing);
      ProdigyPairingFrame advertisementPairing = subscriptionPairing;advertisementPairing.secret=service+200;advertisementPairing.address=service+300;advertisementPairing.port=6000;
      advertisementPairing.serviceShardGroup = advertisementPairing.peerShardGroup = ProdigySDK::NoShardGroup;
      (void)advertisementPairing.setPeerApplicationName(reinterpret_cast<const uint8_t *>("Gateway"),7);
      params.advertisementPairings.push_back(advertisementPairing);
    }
    input.parameters.push_back(params);input.observedCreatedAtMs.push_back(1790040000000LL);machines.push_back(input);
  }
  // BrainConfig and API credentials contain nested unordered maps as well.
  ApiCredential credential = {};credential.name="fixture"_ctv;
  for (uint32_t index=0;index<32;++index) {
    String key;key.snprintf<"key-{itoa}"_ctv>(index);
    MachineConfig machine = {};machine.slug=key;machine.nLogicalCores=index+1;
    snapshot.brainConfig.configBySlug[key]=machine;
    snapshot.brainConfig.dnsCredential.metadata[key]=key;
    credential.metadata[key]=key;
  }
  ApplicationApiCredentialSet credentials = {};credentials.applicationID=77;credentials.credentials.push_back(credential);
  snapshot.masterAuthority.apiCredentialSetsByApp[77]=credentials;

  assertRetainedRecoveryRuntimeCidDriftPreservesLocalPlan(
      snapshot, plans, machines, bundleSHA, deploymentID);

  // A normal update that stopped while merely collecting bundle echoes may be
  // replaced.  Both a complete and lagging echo set are pre-exec states.
  auto makeInterruptedUpdate = [&](uint32_t expectedEchos, uint32_t bundleEchos) {
    ProdigyPersistentBrainSnapshot interrupted = snapshot;
    auto& update=interrupted.masterAuthority.runtimeState.updateSelf;
    update.state=uint8_t(ProdigyPersistentUpdateSelfState::Phase::waitingForBundleEchos);
    update.expectedEchos=expectedEchos;
    update.bundleEchos=bundleEchos;
    update.bundleBlob=interruptedBundle;
    update.workerExpectedBundleSHA256=bundleSHA;
    for(uint32_t index=0;index<bundleEchos;++index) update.bundleEchoPeerKeys.push_back(1+index);
    return interrupted;
  };
  auto fullEchoSnapshot=makeInterruptedUpdate(2,2);
  assert(mothershipRetainedRecoveryCanReplaceUpdate(fullEchoSnapshot,bundleSHA,{}));
  auto laggingEchoSnapshot=makeInterruptedUpdate(2,1);
  assert(mothershipRetainedRecoveryCanReplaceUpdate(laggingEchoSnapshot,bundleSHA,{}));
  auto unknownEchoPeerSnapshot=laggingEchoSnapshot;
  unknownEchoPeerSnapshot.masterAuthority.runtimeState.updateSelf.bundleEchoPeerKeys[0]=99;
  assert(!mothershipRetainedRecoveryCanReplaceUpdate(unknownEchoPeerSnapshot,bundleSHA,{}));
  auto duplicateEchoPeerSnapshot=fullEchoSnapshot;
  duplicateEchoPeerSnapshot.masterAuthority.runtimeState.updateSelf.bundleEchoPeerKeys[1]=1;
  assert(!mothershipRetainedRecoveryCanReplaceUpdate(duplicateEchoPeerSnapshot,bundleSHA,{}));
  auto laterPhaseSnapshot=laggingEchoSnapshot;
  laterPhaseSnapshot.masterAuthority.runtimeState.updateSelf.state=uint8_t(ProdigyPersistentUpdateSelfState::Phase::waitingForFollowerReboots);
  assert(!mothershipRetainedRecoveryCanReplaceUpdate(laterPhaseSnapshot,bundleSHA,{}));
  auto wrongDigestSnapshot=laggingEchoSnapshot;
  wrongDigestSnapshot.masterAuthority.runtimeState.updateSelf.workerExpectedBundleSHA256.assign(std::string(64,'f').c_str());
  assert(!mothershipRetainedRecoveryCanReplaceUpdate(wrongDigestSnapshot,bundleSHA,{}));
  auto wrongBlobSnapshot=laggingEchoSnapshot;
  wrongBlobSnapshot.masterAuthority.runtimeState.updateSelf.bundleBlob.reset(); // copied view: give it storage
  wrongBlobSnapshot.masterAuthority.runtimeState.updateSelf.bundleBlob.assign("different-bundle"_ctv);
  assert(wrongBlobSnapshot.masterAuthority.runtimeState.updateSelf.bundleBlob.equals("different-bundle"_ctv));
  assert(!mothershipRetainedRecoveryCanReplaceUpdate(wrongBlobSnapshot,bundleSHA,{}));
  auto registeredWitnessSnapshot=laggingEchoSnapshot;
  for(const ClusterMachine& machine:registeredWitnessSnapshot.topology.machines) {
    ProdigyPersistentUpdateSelfMachineRecoveryWitness witness = {};
    witness.machineUUID=machine.uuid;
    registeredWitnessSnapshot.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses.push_back(witness);
  }
  registeredWitnessSnapshot.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses[0].bundleRegistered=true;
  assert(!mothershipRetainedRecoveryCanReplaceUpdate(registeredWitnessSnapshot,bundleSHA,{}));
  auto transitionSnapshot=laggingEchoSnapshot;
  transitionSnapshot.masterAuthority.runtimeState.updateSelf.workerTransitionIssuedMachineUUIDs.push_back(1);
  assert(!mothershipRetainedRecoveryCanReplaceUpdate(transitionSnapshot,bundleSHA,{}));

  // A rejected update can have already retained its payload and intended
  // worker digest while the authority-ack admission barrier rejects it.  It
  // has not issued work, handoff, or recovery state, so a fenced retained
  // recovery may replace this one exact pre-admission record.
  auto rejectedBeforeAdmissionSnapshot=snapshot;
  auto& rejectedBeforeAdmission=rejectedBeforeAdmissionSnapshot.masterAuthority.runtimeState.updateSelf;
  rejectedBeforeAdmission.state=uint8_t(ProdigyPersistentUpdateSelfState::Phase::idle);
  rejectedBeforeAdmission.bundleBlob=interruptedBundle;
  rejectedBeforeAdmission.workerExpectedBundleSHA256=bundleSHA;
  rejectedBeforeAdmission.workerFailure.assign("current master authority is not durably acknowledged by every registered peer"_ctv);
  assert(mothershipRetainedRecoveryCanReplaceUpdate(rejectedBeforeAdmissionSnapshot,bundleSHA,{}));
  const String rejectedCandidateBlob = "rejected-pre-admission-candidate"_ctv;
  String rejectedCandidateSHA = {};
  assert(prodigyComputeSHA256Hex(rejectedCandidateBlob, rejectedCandidateSHA));
  auto differentRejectedCandidate = rejectedBeforeAdmissionSnapshot;
  differentRejectedCandidate.masterAuthority.runtimeState.updateSelf.bundleBlob = rejectedCandidateBlob;
  differentRejectedCandidate.masterAuthority.runtimeState.updateSelf.workerExpectedBundleSHA256 = rejectedCandidateSHA;
  assert(!mothershipRetainedRecoveryCanReplaceUpdate(differentRejectedCandidate, bundleSHA, {}));
  assert(mothershipRetainedRecoveryCanReplaceUpdate(
      differentRejectedCandidate, bundleSHA, {}, rejectedCandidateSHA));

  auto wrongRejectedDigest=rejectedBeforeAdmissionSnapshot;
  wrongRejectedDigest.masterAuthority.runtimeState.updateSelf.workerExpectedBundleSHA256.assign(std::string(64,'e').c_str());
  assert(!mothershipRetainedRecoveryCanReplaceUpdate(wrongRejectedDigest,bundleSHA,{}));
  auto wrongRejectedBlob=rejectedBeforeAdmissionSnapshot;
  wrongRejectedBlob.masterAuthority.runtimeState.updateSelf.bundleBlob.reset(); // copied view: give it storage
  wrongRejectedBlob.masterAuthority.runtimeState.updateSelf.bundleBlob.assign("wrong-rejected-before-admission-bundle"_ctv);
  assert(wrongRejectedBlob.masterAuthority.runtimeState.updateSelf.bundleBlob.equals("wrong-rejected-before-admission-bundle"_ctv));
  assert(!mothershipRetainedRecoveryCanReplaceUpdate(wrongRejectedBlob,bundleSHA,{}));

  struct RejectedBeforeAdmissionMutation {
    const char *name;
    void (*apply)(ProdigyPersistentUpdateSelfState&);
  };
  const RejectedBeforeAdmissionMutation unsafeRejectedBeforeAdmission[] = {
    {"no-rejection", [](ProdigyPersistentUpdateSelfState& update) { update.workerFailure.clear(); }},
    {"phase", [](ProdigyPersistentUpdateSelfState& update) { update.state=uint8_t(ProdigyPersistentUpdateSelfState::Phase::waitingForBundleEchos); }},
    {"echo", [](ProdigyPersistentUpdateSelfState& update) { update.expectedEchos=1; }},
    {"handoff", [](ProdigyPersistentUpdateSelfState& update) { update.plannedMasterPeerKey=1; }},
    {"reboot", [](ProdigyPersistentUpdateSelfState& update) { update.followerRebootedPeerKeys.push_back(1); }},
    {"worker", [](ProdigyPersistentUpdateSelfState& update) { update.workerMachineUUIDs.push_back(1); }},
    {"local", [](ProdigyPersistentUpdateSelfState& update) { update.localMachineUUID=1; }},
    {"witness", [](ProdigyPersistentUpdateSelfState& update) { ProdigyPersistentUpdateSelfMachineRecoveryWitness witness={};witness.machineUUID=1;update.machineRecoveryWitnesses.push_back(std::move(witness)); }},
  };
  for (const RejectedBeforeAdmissionMutation& mutation : unsafeRejectedBeforeAdmission)
  {
    auto unsafe=rejectedBeforeAdmissionSnapshot;
    mutation.apply(unsafe.masterAuthority.runtimeState.updateSelf);
    assert(!mothershipRetainedRecoveryCanReplaceUpdate(unsafe,bundleSHA,{}));
  }

  auto rejectedBeforeAdmissionPrepared=rejectedBeforeAdmissionSnapshot;
  assert(mothershipPrepareRetainedRecoverySnapshot(rejectedBeforeAdmissionPrepared,plans,machines,bundleSHA,&failure));

  auto exhaustedSnapshot=laggingEchoSnapshot;
  exhaustedSnapshot.masterAuthority.runtimeState.generation=std::numeric_limits<uint64_t>::max();
  assert(!mothershipPrepareRetainedRecoverySnapshot(exhaustedSnapshot,plans,machines,bundleSHA,&failure));
  String snapshotBytes;BitseryEngine::serialize(snapshotBytes,snapshot);
  ProdigyPersistentBrainSnapshot snapshotRoundTrip;
  assert(BitseryEngine::deserializeSafe(snapshotBytes,snapshotRoundTrip));
  assert(prodigyPersistentBrainSnapshotsEqual(snapshot,snapshotRoundTrip));
  snapshotRoundTrip.brainConfig.configBySlug.begin()->second.nLogicalCores+=1;
  assert(!prodigyPersistentBrainSnapshotsEqual(snapshot,snapshotRoundTrip));
  snapshotRoundTrip=snapshot;
  snapshotRoundTrip.masterAuthority.apiCredentialSetsByApp[77].credentials[0].metadata.begin()->second="changed"_ctv;
  assert(!prodigyPersistentBrainSnapshotsEqual(snapshot,snapshotRoundTrip));
  auto preparedSnapshot=laggingEchoSnapshot;
  assert(mothershipPrepareRetainedRecoverySnapshot(preparedSnapshot,plans,machines,bundleSHA,&failure));

  // A follower may still hold the sealed envelope from the predecessor
  // recovery.  It is neither an idle state nor this request's envelope, so it
  // needs the explicitly sealed predecessor digest to be replaced once.
  const String previousBundleSHA=text(std::string(64,'b'));
  auto predecessorEnvelopeSnapshot=snapshot;
  auto& predecessorEnvelope=predecessorEnvelopeSnapshot.masterAuthority.runtimeState.updateSelf;
  predecessorEnvelope={};
  predecessorEnvelope.workerExpectedBundleSHA256=previousBundleSHA;
  predecessorEnvelope.machineRecoveryWitnesses=preparedSnapshot.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses;
  assert(mothershipRetainedRecoveryEnvelopeMatches(predecessorEnvelope,previousBundleSHA));
  assert(mothershipRetainedRecoveryCanReplaceUpdate(predecessorEnvelopeSnapshot,bundleSHA,previousBundleSHA));
  assert(!mothershipRetainedRecoveryCanReplaceUpdate(predecessorEnvelopeSnapshot,bundleSHA,text(std::string(64,'c'))));
  auto predecessorPrepared=predecessorEnvelopeSnapshot;
  assert(mothershipPrepareRetainedRecoverySnapshot(predecessorPrepared,plans,machines,bundleSHA,&failure,previousBundleSHA));
  assert(predecessorPrepared.masterAuthority.runtimeState.generation==predecessorEnvelopeSnapshot.masterAuthority.runtimeState.generation+1);
  assert(mothershipRetainedRecoveryEnvelopeMatches(predecessorPrepared.masterAuthority.runtimeState.updateSelf,bundleSHA));
  return 0;
}
