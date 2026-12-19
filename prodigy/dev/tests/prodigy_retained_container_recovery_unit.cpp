#include <cassert>
#include <cstdio>
#include <cstring>

#include <prodigy/persistent.state.h>
#include <prodigy/dev/tests/container_store_test_root.h>
#include <prodigy/container.contract.h>
#include <prodigy/retained.container.recovery.h>
#include <prodigy/neuron/neuron.h>

#include <filesystem>
#include <fstream>
#include <sys/eventfd.h>
#include <sys/stat.h>
#include <unistd.h>

// This fixture deliberately stops before retained recovery admission.  It
// models the handoff after a Brain-control replacement: an exact retained
// process still owns its cgroup, but it must not become restore-current until
// the replacement stream supplies an authenticated stateUpload replay.
class RetainedInventoryNeuron final : public Neuron {
public:
  String inventoryRoot = {};
  NeuronBrainControlStream *retiredBrain = nullptr;

  ~RetainedInventoryNeuron()
  {
    delete brain;
    delete retiredBrain;
  }

  String containerCgroupInventoryRoot(void) const override { return inventoryRoot; }

  bool installPendingRetainedContainer(const std::filesystem::path& root, uint128_t containerUUID,
                                     pid_t pid)
  {
    inventoryRoot.assign(root.c_str());
    brain = new NeuronBrainControlStream();
    brain->connected = true;
    brain->fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (brain->fd < 0) return false;

    auto container = std::make_unique<Container>();
    container->plan.uuid = containerUUID;
    container->name.assignItoa(containerUUID);
    container->pid = pid;
    const std::filesystem::path leaf = root / (std::to_string(uint64_t(containerUUID)) + ".slice") / "leaf";
    container->cgroup = Filesystem::openDirectoryAt(-1, String(leaf.c_str()));
    container->pidfd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (container->cgroup < 0 || container->pidfd < 0) return false;

    const uint64_t admission = beginPendingContainerLaunch(container->plan);
    if (admission == 0) return false;
    stateUploadRestoreEpoch = 1;
    auto operation = std::make_unique<StateUploadRestoreOperation>();
    operation->container = std::move(container);
    operation->fragment = lcsubnet6;
    operation->epoch = stateUploadRestoreEpoch;
    operation->stream = brain;
    operation->streamGeneration = brain->ioGeneration;
    operation->requestedStream = brain;
    operation->requestedGeneration = brain->ioGeneration;
    operation->launchAdmissionGeneration = admission;
    pendingStateUploadRestores.insert_or_assign(containerUUID, std::move(operation));
    return true;
  }

  void replaceControlWithoutReplay(void)
  {
    fenceStateUploadRestoresForControl(brain);
    resetContainerLaunchControlForBrainReplacement();
    retiredBrain = brain;
    brain = new NeuronBrainControlStream();
    brain->connected = true;
    brain->fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  }

  bool inventoryCompleteForTest(String& failure) const { return liveContainerInventoryComplete(failure); }

  bool restoreStillFencedForTest(uint128_t containerUUID)
  {
    const auto found = pendingStateUploadRestores.find(containerUUID);
    return found != pendingStateUploadRestores.end() && found->second != nullptr &&
        found->second->container != nullptr &&
        !stateUploadRestoreCurrent(*found->second, containerUUID);
  }
};

static DeploymentPlan deployment(bool stateful)
{
  DeploymentPlan plan = {};
  plan.config.type = stateful ? ApplicationType::stateful : ApplicationType::stateless;
  plan.config.applicationID = 77;
  plan.config.versionID = 9;
  plan.config.memoryMB = 256;
  plan.config.storageMB = 128;
  plan.config.nLogicalCores = 1;
  plan.isStateful = stateful;
  if (stateful)
  {
    // Role prefixes on their real slots: a container is told each own
    // service by role, which a slot outside 1-5 does not have.
    prodigyDeriveStatefulServicePrefixes(plan.stateful, plan.config.applicationID);
    plan.stateful.neverShard = true;
    plan.stateful.writerMode = StatefulWriterMode::allMasters;
  }
  return plan;
}

// What the container was told about one of its own services.
static void addOwnService(ContainerParameters& parameters, uint64_t service, uint16_t port)
{
  if (prodigyPairingServiceRole(service) == 0) return;
  ContainerOwnService own = {};
  own.role = prodigyPairingServiceRole(service);
  own.shardGroup = prodigyPairingServiceShardGroup(service);
  own.port = port;
  parameters.ownServices.push_back(own);
}

static void removeOwnService(ContainerParameters& parameters, uint64_t service)
{
  for (uint32_t index = 0; index < parameters.ownServices.size(); index += 1)
  {
    if (parameters.ownServices[index].role == prodigyPairingServiceRole(service) &&
        parameters.ownServices[index].shardGroup == prodigyPairingServiceShardGroup(service))
    {
      parameters.ownServices.erase(parameters.ownServices.begin() + index);
      return;
    }
  }
}

static uint8_t roleBit(ProdigySDK::ServiceRole role)
{
  return prodigyOwnRoleBit(uint8_t(role));
}

static ContainerParameters parametersFor(const DeploymentPlan& deployment)
{
  ContainerParameters parameters = {};
  parameters.uuid = 0x7711;
  parameters.deploymentID = deployment.config.deploymentID();
  parameters.memoryMB = deployment.config.memoryMB;
  parameters.storageMB = deployment.config.storageMB;
  parameters.nLogicalCores = uint16_t(applicationSharedCPUCoreHint(deployment.config));
  parameters.cpuMode = deployment.config.cpuMode;
  parameters.requestedCPUMillis = applicationRequestedCPUMillis(deployment.config);
  parameters.private6.network.is6 = true;
  parameters.private6.cidr = 128;
  std::memcpy(parameters.private6.network.v6, container_network_subnet6.value, 11);
  parameters.private6.network.v6[11] = 7;
  parameters.private6.network.v6[12] = 0x01;
  parameters.private6.network.v6[13] = 0x02;
  parameters.private6.network.v6[14] = 0x03;
  parameters.private6.network.v6[15] = 4;
  parameters.applicationName.assign("Inventory"_ctv);
  if (deployment.isStateful)
  {
    const StatefulMeshRoles roles = StatefulMeshRoles::forShardGroup(deployment.stateful, deployment.config.applicationID, 0);
    if (roles.client) parameters.ownRoles |= roleBit(ProdigySDK::ServiceRole::clients);
    if (roles.sibling) parameters.ownRoles |= roleBit(ProdigySDK::ServiceRole::siblings);
    if (roles.seeding) parameters.ownRoles |= roleBit(ProdigySDK::ServiceRole::seeding);
    parameters.shardGroup = 0;
    parameters.shardGroups = 1;
    parameters.statefulTopology.shardGroup = 0;
    parameters.statefulTopology.workerCount = prodigyStatefulWorkerCountForLogicalCores(deployment.config.nLogicalCores);
    parameters.statefulTopology.topologyEpoch = parameters.statefulTopology.workerCount;
    parameters.statefulTopology.sourceEpoch = parameters.statefulTopology.workerCount;
    parameters.statefulTopology.targetEpoch = parameters.statefulTopology.workerCount;
    parameters.statefulTopology.servingMode = StatefulTopologyServingMode::serve;
    addOwnService(parameters, roles.sibling, 12001);
    addOwnService(parameters, roles.seeding, 12002);
    addOwnService(parameters, roles.client, 12003);
  }
  return parameters;
}

static constexpr uint8_t datacenterFragment = 7;
static constexpr uint32_t machineFragment = 0x010203;
static constexpr int64_t observedCreatedAtMs = 1790039900000LL;

static void expectValidStateless(void)
{
  DeploymentPlan plan = deployment(false);
  ContainerParameters parameters = parametersFor(plan);
  NeuronContainerBootstrap bootstrap = {};
  String failure = {};
  assert(prodigyBuildRetainedContainerBootstrap(plan, parameters, machineFragment, datacenterFragment, observedCreatedAtMs, bootstrap, &failure));
  assert(bootstrap.plan.uuid == parameters.uuid);
  assert(bootstrap.plan.config.deploymentID() == parameters.deploymentID);
  assert(bootstrap.plan.lifetime == ApplicationLifetime::base);
  assert(bootstrap.plan.state == ContainerState::scheduled && bootstrap.plan.runtimeReady == false);
  assert(bootstrap.plan.createdAtMs == observedCreatedAtMs);
  assert(bootstrap.plan.addresses.size() == 1 && bootstrap.plan.fragment == 4);
}

static void expectValidStateful(void)
{
  DeploymentPlan plan = deployment(true);
  ContainerParameters parameters = parametersFor(plan);
  NeuronContainerBootstrap bootstrap = {};
  String failure = {};
  assert(prodigyBuildRetainedContainerBootstrap(plan, parameters, machineFragment, datacenterFragment, observedCreatedAtMs, bootstrap, &failure));
  assert(bootstrap.plan.isStateful && bootstrap.plan.nShardGroups == 1 && bootstrap.plan.shardGroup == 0);
  assert(bootstrap.plan.advertisements.size() == 3);
  assert(bootstrap.plan.statefulMeshRoles.cousin == 0 && bootstrap.plan.statefulMeshRoles.sharding == 0);
  // A retained member has served: it keeps its seeding feeders and its
  // relaunch must recover, never start empty.
  assert(bootstrap.plan.subscriptions.contains(bootstrap.plan.statefulMeshRoles.seeding));
  assert(!bootstrap.plan.initialEmptyStoreAuthorized);
  Vector<uint64_t> flags = {};
  prodigyBuildContainerStartupFlags(bootstrap.plan, flags);
  assert(prodigyStatefulInitialStoreDispositionFromStartupFlags(flags) == StatefulInitialStoreDisposition::mustRecover);
}

// topologyBridge is never told to a container: recovery takes the generated
// roles and refuses any pairing outside the declared application roles.
static void expectDormantBridgeRecovery()
{
  const DeploymentPlan plan = deployment(true);
  auto parameters = parametersFor(plan);
  const auto bridge = StatefulMeshRoles::forShardGroup(plan.stateful, plan.config.applicationID, 0).topologyBridge;
  assert(bridge);
  NeuronContainerBootstrap bootstrap;
  String failure;
  const auto recover = [&] {
    return prodigyBuildRetainedContainerBootstrap(plan, parameters, machineFragment, datacenterFragment,
        observedCreatedAtMs, bootstrap, &failure);
  };
  assert(recover());
  assert(bootstrap.plan.statefulMeshRoles.topologyBridge == 0);
  assert(bootstrap.plan.applicationName.equals("Inventory"_ctv));

  parameters.statefulTopology.bridgeMode = StatefulTopologyBridgeMode::sourceToTarget;
  assert(!recover());
}

static void expectNamedPairingRecovery()
{
  ProdigyPersistentMasterAuthorityPackage authority = {};
  const auto reserve = [&](uint16_t id, const String& name) {
    authority.reservedApplicationNamesByID.emplace(id, name);
    authority.reservedApplicationIDsByName.emplace(name, id);
  };
  auto plan = deployment(true);
  reserve(plan.config.applicationID, "Inventory"_ctv);
  reserve(201, "Catalog"_ctv);
  reserve(202, "Catalog-East"_ctv);
  const auto prefix = MeshServices::generateStatefulService(202, MeshStatefulRole::clients);
  for (const auto service : {MeshServices::generateStatefulService(201, MeshStatefulRole::clients), prefix})
    plan.subscriptions.emplace_back(service, ContainerState::scheduled, ContainerState::destroying, SubscriptionNature::all);
  auto parameters = parametersFor(plan);
  const auto subscribed = MeshServices::constrainPrefixToGroup(prefix, 7);
  const auto advertised = StatefulMeshRoles::forShardGroup(plan.stateful, plan.config.applicationID, 0).client;
  ProdigyPairingFrame frame = {};
  assert(ProdigyWire::containerPairingFrameFor(subscribed, 7, 4242, 11, 12, "Catalog-East"_ctv, true, frame));
  parameters.subscriptionPairings.push_back(frame);
  assert(ProdigyWire::containerPairingFrameFor(advertised, 7, 12003, 13, 14, "Catalog-East"_ctv, true, frame));
  parameters.advertisementPairings.push_back(frame);
  NeuronContainerBootstrap bootstrap = {};
  String failure = {};
  const auto recover = [&] {
    return prodigyBuildRetainedContainerBootstrap(plan, parameters, machineFragment, datacenterFragment,
        observedCreatedAtMs, bootstrap, &failure, &authority);
  };
  assert(recover());
  const auto& subscriptions = bootstrap.plan.subscriptionPairings.entriesFor(subscribed);
  assert(subscriptions.size() == 1 && subscriptions[0].service == subscribed && subscriptions[0].port == 4242 &&
      subscriptions[0].secret == 11 && subscriptions[0].address == 12 && subscriptions[0].peerShardGroup == 7 &&
      subscriptions[0].peerApplicationName.equals("Catalog-East"_ctv));
  const auto& advertisements = bootstrap.plan.advertisementPairings.entriesFor(advertised);
  assert(advertisements.size() == 1 && advertisements[0].service == advertised && advertisements[0].peerShardGroup == 7 &&
      advertisements[0].secret == 13 && advertisements[0].address == 14 &&
      advertisements[0].peerApplicationName.equals("Catalog-East"_ctv));

  ++parameters.advertisementPairings[0].port;
  assert(!recover());
  parameters.advertisementPairings[0] = frame;
  parameters.subscriptionPairings[0].peerShardGroup = 8;
  assert(!recover());
  parameters.subscriptionPairings[0].peerShardGroup = 7;
  parameters.advertisementPairings[0].serviceShardGroup = 7;
  assert(!recover());
  parameters.advertisementPairings[0] = frame;
  parameters.advertisementPairings[0].role = uint8_t(ProdigySDK::ServiceRole::cousins);
  assert(!recover());
  parameters.advertisementPairings[0] = frame;
  assert(parameters.advertisementPairings[0].setPeerApplicationName(reinterpret_cast<const uint8_t *>("Unknown"), 7));
  assert(!recover());
  parameters.advertisementPairings[0] = frame;
  parameters.subscriptionPairings[0].role = uint8_t(ProdigySDK::ServiceRole::siblings);
  assert(!recover());
  parameters.subscriptionPairings[0].role = uint8_t(ProdigySDK::ServiceRole::clients);
  parameters.subscriptionPairings[0].serviceShardGroup = maxStatefulShardGroups;
  assert(!recover());
  parameters.subscriptionPairings[0].serviceShardGroup = 7;
  // An explicit subscription overlapping the prefix gives the same key.
  // A different key with the same visible name, role and group is ambiguous.
  plan.subscriptions.emplace_back(subscribed, ContainerState::scheduled, ContainerState::destroying, SubscriptionNature::all);
  assert(recover());
  plan.subscriptions.back().service |= uint64_t(1) << 16;
  assert(!recover());
  plan.subscriptions.pop_back();
  assert(!prodigyBuildRetainedContainerBootstrap(plan, parameters, machineFragment, datacenterFragment,
      observedCreatedAtMs, bootstrap, &failure));
  authority.reservedApplicationNamesByID.insert_or_assign(202, "Catalog"_ctv);
  assert(!recover());
}

static void expectLiveStatefulTopologyPreflight(void)
{
  DeploymentIdentityReport identity = {};
  identity.version = 2;
  identity.found = true;
  identity.live = true;
  identity.clusterUUID = 0x101;
  identity.applicationID = 3;
  identity.versionID = 9;
  identity.deploymentID = (uint64_t(identity.applicationID) << 48) | identity.versionID;
  identity.isStateful = true;
  identity.nShardGroups = 1;
  String failure = {};
  assert(prodigyRetainedRecoveryLiveStatefulTopologySupported(identity, &failure));

  identity.nShardGroups = 3;
  assert(!prodigyRetainedRecoveryLiveStatefulTopologySupported(identity, &failure));
  assert(failure == "retained recovery does not support an active multi-shard stateful deployment"_ctv);

  identity.nShardGroups = 1;
  identity.versionID += 1;
  assert(!prodigyRetainedRecoveryLiveStatefulTopologySupported(identity, &failure));

  identity.versionID -= 1;
  identity.nShardGroups = 0;
  assert(!prodigyRetainedRecoveryLiveStatefulTopologySupported(identity, &failure));
  assert(failure == "retained recovery live stateful shard cardinality is unproven"_ctv);
}

static void expectReplicaAndShardableRecovery()
{
  DeploymentPlan plan=deployment(true);plan.stateful.writerMode = StatefulWriterMode::localSingleWriter;plan.stateful.neverShard=false;
  auto parameters=parametersFor(plan);
  const auto roles=StatefulMeshRoles::forShardGroup(plan.stateful,plan.config.applicationID,0);
  parameters.ownRoles|=roleBit(ProdigySDK::ServiceRole::cousins)|roleBit(ProdigySDK::ServiceRole::sharding);
  addOwnService(parameters,roles.cousin,12004);addOwnService(parameters,roles.sharding,12005);
  NeuronContainerBootstrap bootstrap;String failure;
  // Under a single holder every member still declares the clients service.
  const bool okay=prodigyBuildRetainedContainerBootstrap(plan,parameters,machineFragment,datacenterFragment,observedCreatedAtMs,bootstrap,&failure);
  if (!okay) std::fprintf(stderr,"replica reconstruction: %s\n",failure.c_str());
  assert(okay);
  assert(bootstrap.plan.statefulMeshRoles.client==roles.client && bootstrap.plan.advertisements.contains(roles.client) &&
      bootstrap.plan.advertisements.size()==5);
  auto clientless=parameters;clientless.ownRoles&=uint8_t(~roleBit(ProdigySDK::ServiceRole::clients));removeOwnService(clientless,roles.client);
  assert(!prodigyBuildRetainedContainerBootstrap(plan,clientless,machineFragment,datacenterFragment,observedCreatedAtMs,bootstrap,&failure));
  assert(failure=="retained stateful member is missing its client service"_ctv);
  parameters.statefulTopology.operationID=99;
  assert(!prodigyBuildRetainedContainerBootstrap(plan,parameters,machineFragment,datacenterFragment,observedCreatedAtMs,bootstrap,&failure));
}
static void expectCompactStartupCPURecovery()
{
  DeploymentPlan plan=deployment(false);plan.config.cpuMode=ApplicationCPUMode::shared;plan.config.sharedCPUMillis=250;
  auto parameters=parametersFor(plan);String raw;assert(ProdigyWire::serializeContainerParameters(raw,parameters));
  ContainerParameters decoded;assert(ProdigyWire::deserializeStartupContainerParameters(raw,decoded));
  assert(decoded.requestedCPUMillis==0);
  prodigyRestoreRetainedStartupCPUFields(raw,plan,decoded);
  NeuronContainerBootstrap bootstrap;String failure;
  assert(prodigyBuildRetainedContainerBootstrap(plan,decoded,machineFragment,datacenterFragment,observedCreatedAtMs,bootstrap,&failure));
}

static void expectGraphReplicaRecovery()
{
  for (uint16_t app : {uint16_t(2), uint16_t(5)}) {
    DeploymentPlan plan = deployment(true);
    plan.config.applicationID = app; plan.stateful.writerMode = StatefulWriterMode::localSingleWriter;
    prodigyDeriveStatefulServicePrefixes(plan.stateful, app);
    plan.stateful.clientPrefix = 0;
    plan.whiteholes.emplace_back();
    assert(prodigyGraphDeploymentPlanCanonical(plan, true));
    auto parameters = parametersFor(plan);
    parameters.statefulTopology.servingMode = StatefulTopologyServingMode::catchupOnly;
    Whitehole egress = plan.whiteholes[0]; egress.hasAddress = true;
    egress.address = IPAddress("2001:db8::7", true); egress.sourcePort = 12009; egress.bindingNonce = 91;
    parameters.whiteholes.push_back(egress);
    NeuronContainerBootstrap bootstrap; String failure;
    auto recover = [&](const ContainerParameters& candidate) {
      return prodigyBuildRetainedContainerBootstrap(plan, candidate, machineFragment, datacenterFragment,
          observedCreatedAtMs, bootstrap, &failure);
    };
    assert(recover(parameters));
    assert(bootstrap.plan.shardGroup == 0 && bootstrap.plan.nShardGroups == 1 &&
        bootstrap.plan.statefulMeshRoles.client == 0 && bootstrap.plan.advertisements.size() == 2 &&
        bootstrap.plan.whiteholes[0].bindingNonce == egress.bindingNonce &&
        bootstrap.plan.statefulTopology.servingMode == StatefulTopologyServingMode::catchupOnly);
    String encoded; BitseryEngine::serialize(encoded, parameters); ContainerParameters readback;
    assert(BitseryEngine::deserializeSafe(encoded, readback) && recover(readback));
    auto bad = parameters; bad.statefulTopology.shardGroup = 1; assert(!recover(bad));
    bad = parameters; bad.statefulTopology.servingMode = StatefulTopologyServingMode::serve; assert(!recover(bad));
    bad = parameters; ++bad.statefulTopology.topologyEpoch; assert(!recover(bad));
    bad = parameters; bad.ownRoles |= roleBit(ProdigySDK::ServiceRole::clients); assert(!recover(bad));
    bad = parameters; addOwnService(bad, prodigyRuntimeStatefulServicePrefix(app, 1), 12003); assert(!recover(bad));
    bad = parameters; bad.whiteholes[0].bindingNonce = 0; assert(!recover(bad));
    assert(!prodigyGraphTopologyCanonical(plan, parameters.statefulTopology, 2));
    plan.config.applicationID = 10;
    assert(!prodigyGraphDeploymentPlanCanonical(plan, true));
  }
}

static void expectGraphAllMastersRecovery()
{
  for (uint16_t app : {uint16_t(2), uint16_t(5)}) {
    DeploymentPlan plan = deployment(true);
    plan.config.applicationID = app;
    plan.stateful.writerMode = StatefulWriterMode::allMasters;
    prodigyDeriveStatefulServicePrefixes(plan.stateful, app);
    assert(prodigyGraphDeploymentPlanCanonical(plan, false));
    assert(!prodigyGraphDeploymentPlanCanonical(plan, true));
    auto parameters = parametersFor(plan);
    NeuronContainerBootstrap bootstrap; String failure;
    assert(prodigyBuildRetainedContainerBootstrap(plan, parameters, machineFragment, datacenterFragment,
        observedCreatedAtMs, bootstrap, &failure));
    const auto generated = StatefulMeshRoles::forShardGroup(plan.stateful, app, 0);
    assert(bootstrap.plan.statefulMeshRoles.client == generated.client);
    assert(bootstrap.plan.statefulMeshRoles.seeding == generated.seeding);
    assert(bootstrap.plan.statefulMeshRoles.cousin == 0 && bootstrap.plan.statefulMeshRoles.sharding == 0);
    assert(bootstrap.plan.nShardGroups == 1 && bootstrap.plan.shardGroup == 0);
    assert(bootstrap.plan.whiteholes.empty());
    auto badPlan = plan; badPlan.stateful.clientPrefix = 0;
    assert(!prodigyGraphDeploymentPlanCanonical(badPlan, false));
    badPlan = plan; ++badPlan.stateful.siblingPrefix;
    assert(!prodigyGraphDeploymentPlanCanonical(badPlan, false));
    badPlan = plan; ++badPlan.stateful.seedingPrefix;
    assert(!prodigyGraphDeploymentPlanCanonical(badPlan, false));
    badPlan = plan; badPlan.whiteholes.emplace_back();
    assert(!prodigyGraphDeploymentPlanCanonical(badPlan, false));
    // Scalers belong to the graph's own plan: a vertically (or nominally
    // horizontally) scaled graph keeps its canonical recovery profile.
    auto scaledPlan = plan; scaledPlan.verticalScalers.emplace_back(); scaledPlan.horizontalScalers.emplace_back();
    assert(prodigyGraphDeploymentPlanCanonical(scaledPlan, false));
    auto badParameters = parameters; badParameters.statefulTopology.shardGroup = 1;
    assert(!prodigyBuildRetainedContainerBootstrap(plan, badParameters, machineFragment, datacenterFragment,
        observedCreatedAtMs, bootstrap, &failure));
    badParameters = parameters; badParameters.statefulTopology.servingMode = StatefulTopologyServingMode::catchupOnly;
    assert(!prodigyBuildRetainedContainerBootstrap(plan, badParameters, machineFragment, datacenterFragment,
        observedCreatedAtMs, bootstrap, &failure));
    assert(!prodigyGraphTopologyCanonical(plan, parameters.statefulTopology, 2));

    // Two in-place CPU steps, 4 to 5 to 6 cores, change the grant and the
    // delivered cores; the store adds workers live. A Neuron restart adopts
    // the member at the grown grant with the topology it launched with, and
    // Prodigy compares no worker count.
    auto stepped = plan;
    applicationApplyCPUCoreTarget(stepped.config, 4);
    auto steppedParameters = parametersFor(stepped);
    const StatefulTopology launched = steppedParameters.statefulTopology;
    for (uint32_t cores : {5u, 6u}) {
      applicationApplyCPUCoreTarget(stepped.config, cores);
      steppedParameters.nLogicalCores = uint16_t(applicationSharedCPUCoreHint(stepped.config));
      steppedParameters.requestedCPUMillis = applicationRequestedCPUMillis(stepped.config);
      assert(prodigyBuildRetainedContainerBootstrap(stepped, steppedParameters, machineFragment, datacenterFragment,
          observedCreatedAtMs, bootstrap, &failure));
      assert(applicationSharedCPUCoreHint(bootstrap.plan.config) == cores &&
          bootstrap.plan.statefulTopology.topologyEpoch == launched.topologyEpoch);
    }
    for (uint32_t workers : {0u, 1u, 9u}) {
      auto anyWorkers = steppedParameters; anyWorkers.statefulTopology.workerCount = workers;
      assert(prodigyBuildRetainedContainerBootstrap(stepped, anyWorkers, machineFragment, datacenterFragment,
          observedCreatedAtMs, bootstrap, &failure));
    }
  }
}

static void expectLegacyGraphWriterEgressRecovery()
{
  for (uint16_t app : {uint16_t(2), uint16_t(5)}) {
    DeploymentPlan plan = deployment(true);
    plan.config.applicationID = app; plan.stateful.writerMode = StatefulWriterMode::localSingleWriter;
    prodigyDeriveStatefulServicePrefixes(plan.stateful, app);
    plan.whiteholes.emplace_back();
    assert(prodigyGraphDeploymentPlanCanonical(plan, false));
    auto parameters = parametersFor(plan);
    Whitehole egress = plan.whiteholes[0]; egress.hasAddress = true;
    egress.address = IPAddress("2001:db8::8", true); egress.sourcePort = 12010; egress.bindingNonce = 92;
    parameters.whiteholes.push_back(egress);
    NeuronContainerBootstrap bootstrap; String failure;
    assert(prodigyBuildRetainedContainerBootstrap(plan, parameters, machineFragment, datacenterFragment,
        observedCreatedAtMs, bootstrap, &failure));
    auto bad = parameters; bad.whiteholes.clear();
    assert(!prodigyBuildRetainedContainerBootstrap(plan, bad, machineFragment, datacenterFragment,
        observedCreatedAtMs, bootstrap, &failure));
    bad = parameters; bad.whiteholes[0].bindingNonce = 0;
    assert(!prodigyBuildRetainedContainerBootstrap(plan, bad, machineFragment, datacenterFragment,
        observedCreatedAtMs, bootstrap, &failure));
  }
}

// Mothership assigns application IDs, so the graph recovery rules must follow
// the plan's declared shape (neverShard, writerMode, the egress whitehole),
// never the IDs one cluster happened to give its graph stores.
static void expectGraphRulesFollowThePlanNotTheApplicationID()
{
  for (uint16_t app : {uint16_t(41), uint16_t(900)}) {
    // A retained-source replica: one writer, one egress, no client prefix.
    DeploymentPlan replica = deployment(true);
    replica.config.applicationID = app; replica.stateful.writerMode = StatefulWriterMode::localSingleWriter;
    prodigyDeriveStatefulServicePrefixes(replica.stateful, app);
    replica.stateful.clientPrefix = 0;
    replica.whiteholes.emplace_back();
    assert(prodigyDeploymentStoreKind(replica) == DeploymentIdentityStoreKind::graph);
    assert(prodigyGraphDeploymentPlanCanonical(replica, true) && prodigyGraphDeploymentPlan(replica));
    // Without a client prefix the replica was told no clients service.
    auto parameters = parametersFor(replica);
    parameters.statefulTopology.servingMode = StatefulTopologyServingMode::catchupOnly;
    Whitehole egress = replica.whiteholes[0]; egress.hasAddress = true;
    egress.address = IPAddress("2001:db8::9", true); egress.sourcePort = 12011; egress.bindingNonce = 93;
    parameters.whiteholes.push_back(egress);
    NeuronContainerBootstrap bootstrap; String failure;
    const bool replicaRecovered = prodigyBuildRetainedContainerBootstrap(replica, parameters, machineFragment,
        datacenterFragment, observedCreatedAtMs, bootstrap, &failure);
    if (!replicaRecovered) std::fprintf(stderr, "graph replica app=%u: %s\n", unsigned(app), failure.c_str());
    assert(replicaRecovered && bootstrap.plan.statefulTopology.servingMode == StatefulTopologyServingMode::catchupOnly);

    // A retained-source writer keeps its exact resolved egress binding.
    DeploymentPlan writer = replica;
    prodigyDeriveStatefulServicePrefixes(writer.stateful, app);
    assert(prodigyGraphDeploymentPlanCanonical(writer, false));
    parameters = parametersFor(writer);
    parameters.whiteholes.push_back(egress);
    assert(prodigyBuildRetainedContainerBootstrap(writer, parameters, machineFragment, datacenterFragment,
        observedCreatedAtMs, bootstrap, &failure));
    auto unbound = parameters; unbound.whiteholes.clear();
    assert(!prodigyBuildRetainedContainerBootstrap(writer, unbound, machineFragment, datacenterFragment,
        observedCreatedAtMs, bootstrap, &failure));
    assert(failure == "graph recovery requires its exact resolved IPv6 egress binding"_ctv);
  }

  // A shardable kv store that happens to hold a graph store's ID is not a
  // graph and recovers through the ordinary stateful rules.
  for (uint16_t app : {uint16_t(2), uint16_t(5)}) {
    DeploymentPlan plan = deployment(true);
    plan.config.applicationID = app;
    plan.stateful.writerMode = StatefulWriterMode::localSingleWriter; plan.stateful.neverShard = false;
    assert(prodigyDeploymentStoreKind(plan) == DeploymentIdentityStoreKind::kv && !prodigyGraphDeploymentPlan(plan));
    auto parameters = parametersFor(plan);
    const auto roles = StatefulMeshRoles::forShardGroup(plan.stateful, app, 0);
    parameters.ownRoles |= roleBit(ProdigySDK::ServiceRole::cousins) | roleBit(ProdigySDK::ServiceRole::sharding);
    addOwnService(parameters, roles.cousin, 12004); addOwnService(parameters, roles.sharding, 12005);
    NeuronContainerBootstrap bootstrap; String failure;
    const bool recovered = prodigyBuildRetainedContainerBootstrap(plan, parameters, machineFragment, datacenterFragment,
        observedCreatedAtMs, bootstrap, &failure);
    if (!recovered) std::fprintf(stderr, "kv store app=%u: %s\n", unsigned(app), failure.c_str());
    assert(recovered);
  }

  // The declared shapes of five representative database plans.
  DeploymentPlan store = deployment(true);
  store.stateful.neverShard = false; store.stateful.writerMode = StatefulWriterMode::allMasters;
  assert(prodigyDeploymentStoreKind(store) == DeploymentIdentityStoreKind::kv);
  store.stateful.neverShard = true;
  assert(prodigyDeploymentStoreKind(store) == DeploymentIdentityStoreKind::graph);
  store.stateful.writerMode = StatefulWriterMode::localSingleWriter;
  assert(prodigyDeploymentStoreKind(store) == DeploymentIdentityStoreKind::truth);
  store.whiteholes.emplace_back();
  assert(prodigyDeploymentStoreKind(store) == DeploymentIdentityStoreKind::graph);
  store.whiteholes.emplace_back();
  assert(prodigyDeploymentStoreKind(store) == DeploymentIdentityStoreKind::unknown);
  assert(prodigyDeploymentStoreKind(deployment(false)) == DeploymentIdentityStoreKind::unknown);
}

static void expectColdInventoryRejectsRetainedUnownedProcesses()
{
  const auto scratch = std::filesystem::current_path() / ".run";
  std::filesystem::create_directories(scratch);
  std::string temporary = (scratch / "prodigy-inventory-unit-XXXXXX").string();
  const char *created = mkdtemp(temporary.data());
  assert(created);
  const std::filesystem::path root = created;
  String failure;
  bool knowsOwner = false;
  auto owner = [&](const std::string& name, pid_t pid) {
    return knowsOwner && name == "7711" && pid == 123;
  };
  assert(prodigyContainerInventoryCgroupsOwned(root / "missing", owner, failure));
  assert(prodigyContainerInventoryCgroupsOwned(root, owner, failure));
  const auto slice = root / "7711.slice";
  std::filesystem::create_directories(slice / "leaf");
  std::ofstream(slice / "cgroup.events") << "populated 1\nfrozen 0\n";
  std::ofstream(slice / "leaf" / "cgroup.procs") << "456\n123\n";
  // Regression: a cold empty map must not release the Brain recovery barrier.
  assert(!prodigyContainerInventoryCgroupsOwned(root, owner, failure));
  assert(failure.size() > 0);
  knowsOwner = true;
  assert(prodigyContainerInventoryCgroupsOwned(root, owner, failure));
  // A stale PID or an unreported second slice is not a complete inventory.
  std::ofstream(slice / "leaf" / "cgroup.procs") << "456\n";
  assert(!prodigyContainerInventoryCgroupsOwned(root, owner, failure));
  std::ofstream(slice / "leaf" / "cgroup.procs") << "123\n";
  const auto extra = root / "8822.slice";
  std::filesystem::create_directories(extra / "leaf");
  std::ofstream(extra / "cgroup.events") << "populated 1\nfrozen 0\n";
  std::ofstream(extra / "leaf" / "cgroup.procs") << "789\n";
  assert(!prodigyContainerInventoryCgroupsOwned(root, owner, failure));
  std::ofstream(extra / "cgroup.events") << "populated 0\nfrozen 0\n";
  assert(prodigyContainerInventoryCgroupsOwned(root, owner, failure));
  std::filesystem::remove(slice / "leaf" / "cgroup.procs");
  assert(!prodigyContainerInventoryCgroupsOwned(root, owner, failure));
  std::filesystem::remove_all(root);
}

static void expectRetainedContainerRemainsInventoryOwnedAcrossControlReplacement()
{
  const auto scratch = std::filesystem::current_path() / ".run";
  std::filesystem::create_directories(scratch);
  std::string temporary = (scratch / "prodigy-retained-inventory-XXXXXX").string();
  char *created = mkdtemp(temporary.data());
  assert(created != nullptr);
  const std::filesystem::path root = created;
  constexpr uint128_t containerUUID = uint128_t(0x7711);
  constexpr pid_t retainedPID = 4242;
  const auto leaf = root / "30481.slice" / "leaf";
  std::filesystem::create_directories(leaf);
  std::ofstream(root / "30481.slice" / "cgroup.events") << "populated 1\nfrozen 0\n";
  std::ofstream(leaf / "cgroup.procs") << retainedPID << "\n";

  RetainedInventoryNeuron neuron = {};
  assert(neuron.installPendingRetainedContainer(root, containerUUID, retainedPID));
  neuron.replaceControlWithoutReplay();

  String failure = {};
  // The exact pending launch/PID/cgroup still owns the observed process, so
  // the first stateUpload must be eligible to report it to the replacement
  // stream.  It remains restore-fenced until that authenticated replay.
  assert(neuron.inventoryCompleteForTest(failure));
  assert(neuron.restoreStillFencedForTest(containerUUID));
  std::filesystem::remove_all(root);
}

// waitidHandler reads crashreport.txt and bootstage.txt, which the exited
// container controls, on the Neuron's Ring. A FIFO there must not block the
// Ring, a link must not expose a host file, and a huge file is read only up
// to the report bound.
static void expectContainerReportFileReadIsBounded(void)
{
  const std::filesystem::path root = std::filesystem::temp_directory_path() / ("prodigy-report-file-" + std::to_string(::getpid()));
  std::filesystem::remove_all(root);
  std::filesystem::create_directories(root);
  auto text = [](const std::filesystem::path& path) {
    String value = {};
    value.assign(path.c_str());
    return value;
  };
  String report = {};

  const std::filesystem::path fifo = root / "crashreport.txt";
  assert(::mkfifo(fifo.c_str(), 0600) == 0);
  ::alarm(5);
  prodigyReadContainerReportFile(text(fifo), report);
  ::alarm(0);
  assert(report.size() == 0);
  std::filesystem::remove(fifo);

  const std::filesystem::path secret = root / "host-secret";
  std::ofstream(secret) << "host-only";
  std::filesystem::create_symlink(secret, fifo);
  prodigyReadContainerReportFile(text(fifo), report);
  assert(report.size() == 0);
  std::filesystem::remove(fifo);

  {
    std::ofstream large(fifo, std::ios::binary);
    const std::string block(1 << 20, 'r');
    for (int index = 0; index < 8; ++index) large << block;
  }
  prodigyReadContainerReportFile(text(fifo), report);
  assert(report.size() == prodigyContainerReportFileMaximumBytes);
  std::filesystem::remove(fifo);

  std::ofstream(fifo) << "crash=segv\n";
  prodigyReadContainerReportFile(text(fifo), report);
  assert(report == "crash=segv\n"_ctv);
  std::filesystem::remove_all(root);
}

int main(int argc, char **argv)
{
  expectNamedPairingRecovery();
  if (argc == 2 && std::strcmp(argv[1], "--named-pairings-only") == 0) return 0;
  if (ContainerStoreTestRoot::install() == false) return EXIT_FAILURE;
  expectContainerReportFileReadIsBounded();
  expectGraphReplicaRecovery();
  expectGraphAllMastersRecovery();
  expectLegacyGraphWriterEgressRecovery();
  expectGraphRulesFollowThePlanNotTheApplicationID();
  expectColdInventoryRejectsRetainedUnownedProcesses();
  expectRetainedContainerRemainsInventoryOwnedAcrossControlReplacement();
  expectCompactStartupCPURecovery();
  expectReplicaAndShardableRecovery();
  expectDormantBridgeRecovery();
  expectValidStateless();
  expectValidStateful();
  expectLiveStatefulTopologyPreflight();

  DeploymentPlan plan = deployment(false);
  ContainerParameters parameters = parametersFor(plan);
  NeuronContainerBootstrap bootstrap = {};
  String failure = {};

  parameters.deploymentID += 1;
  assert(prodigyBuildRetainedContainerBootstrap(plan, parameters, machineFragment, datacenterFragment, observedCreatedAtMs, bootstrap, &failure) == false);
  parameters = parametersFor(plan);
  parameters.memoryMB += 1;
  assert(prodigyBuildRetainedContainerBootstrap(plan, parameters, machineFragment, datacenterFragment, observedCreatedAtMs, bootstrap, &failure) == false);
  parameters = parametersFor(plan);
  parameters.private6.network.v6[14] ^= 1;
  assert(prodigyBuildRetainedContainerBootstrap(plan, parameters, machineFragment, datacenterFragment, observedCreatedAtMs, bootstrap, &failure) == false);

  DeploymentPlan stateful = deployment(true);
  parameters = parametersFor(stateful);
  parameters.ownRoles |= roleBit(ProdigySDK::ServiceRole::cousins);
  assert(prodigyBuildRetainedContainerBootstrap(stateful, parameters, machineFragment, datacenterFragment, observedCreatedAtMs, bootstrap, &failure) == false);
  parameters = parametersFor(stateful);
  addOwnService(parameters, (uint64_t(stateful.config.applicationID) << 48) | (uint64_t(4) << 40) | 9, 12345);
  assert(prodigyBuildRetainedContainerBootstrap(stateful, parameters, machineFragment, datacenterFragment, observedCreatedAtMs, bootstrap, &failure) == false);
}
