#pragma once

// Rebuilds a bootstrap for a proven retained base process.  This is deliberately
// non-healthy: the replacement Neuron must reconnect and receive normal runtime
// readiness and health signals before the Brain counts it as serving. Pairings
// are only the launch snapshot; normal mesh re-attachment reconciles them.

#include <cstring>
#include <type_traits>
#include <ebpf/common/structs.h>
#include <prodigy/wire.h>

#include <prodigy/container.services.h>

// A graph store (prodigyDeploymentStoreKind) has one logical graph.  The
// current all-master graph profile serves locally at every site; the older
// retained-source profile remains readable for recovery, where a second
// cluster has a non-client copy.  Keep both shapes here so an absent client
// prefix cannot turn an arbitrary stateful application into a replica.  The
// shape is what the plan declares; Mothership assigns application IDs, so no
// ID identifies a graph. Scalers are the plan's own: a graph
// grows vertically in place, and neverShard already refuses another group.  Its
// role prefixes are the canonical derivation (neverShard leaves sharding
// unset); a non-client replica differs only by its absent client prefix.
static inline bool prodigyGraphRolePrefixesDerived(const StatefulDeploymentPlan& stateful, uint16_t app)
{
  StatefulDeploymentPlan withClients = stateful;
  withClients.clientPrefix = MeshServices::generateStatefulService(app, MeshStatefulRole::clients);
  return prodigyStatefulServicePrefixesDerived(withClients, app);
}

static inline bool prodigyGraphDeploymentPlanCanonical(const DeploymentPlan& plan, bool replica)
{
  const uint16_t app = plan.config.applicationID;
  const bool common = prodigyDeploymentStoreKind(plan) == DeploymentIdentityStoreKind::graph &&
      plan.config.type == ApplicationType::stateful &&
      prodigyGraphRolePrefixesDerived(plan.stateful, app) &&
      plan.canaryCount == 0 &&
      plan.canariesMustLiveForMinutes == 0 && !plan.useHostNetworkNamespace &&
      plan.advertisements.empty() && plan.subscriptions.empty() && plan.wormholes.empty() && plan.publicTLS.empty();
  if (!common) return false;
  if (plan.stateful.writerMode == StatefulWriterMode::allMasters) {
    return !replica && plan.whiteholes.empty() &&
        plan.stateful.clientPrefix == MeshServices::generateStatefulService(app, MeshStatefulRole::clients);
  }
  if (plan.whiteholes.size() != 1) return false;
  const auto& egress = plan.whiteholes[0];
  return plan.stateful.clientPrefix == (replica ? 0 : MeshServices::generateStatefulService(app, MeshStatefulRole::clients)) &&
      egress.transport == ExternalAddressTransport::tcp && egress.family == ExternalAddressFamily::ipv6 &&
      (egress.source == ExternalAddressSource::registeredRoutablePrefix || egress.source == ExternalAddressSource::hostPublicAddress) &&
      !egress.hasAddress && egress.address.isNull() &&
      egress.sourcePort == 0 && egress.bindingNonce == 0;
}

// The graph recovery rules apply to every plan of either canonical graph
// shape, whatever application ID it holds, and to no other plan.
static inline bool prodigyGraphDeploymentPlan(const DeploymentPlan& plan)
{
  return prodigyGraphDeploymentPlanCanonical(plan, true) || prodigyGraphDeploymentPlanCanonical(plan, false);
}

static inline bool prodigyGraphTopologyCanonical(const DeploymentPlan& plan, const StatefulTopology& topology,
                                                uint32_t nShardGroups)
{
  const bool replica = prodigyGraphDeploymentPlanCanonical(plan, true);
  // A retained graph is one settled cohort: no operation, no bridge, and one
  // epoch. Its worker pool is the store's own and grows live with its cores,
  // so neither its worker count nor its epoch is compared with the plan's.
  return (replica || prodigyGraphDeploymentPlanCanonical(plan, false)) && nShardGroups == 1 &&
      topology.shardGroup == 0 && topology.operationID == 0 && topology.bridgeMode == StatefulTopologyBridgeMode::none &&
      topology.topologyEpoch != 0 && topology.sourceEpoch == topology.topologyEpoch &&
      topology.targetEpoch == topology.topologyEpoch &&
      topology.servingMode == (replica ? StatefulTopologyServingMode::catchupOnly : StatefulTopologyServingMode::serve);
}

// The compact startup wire format omits CPU mode and requested millis. Its
// default values are not observations; the sealed deployment remains their owner.
static inline void prodigyRestoreRetainedStartupCPUFields(const String& raw,
    const DeploymentPlan& deployment, ContainerParameters& parameters)
{
  if (ProdigyWire::containerParametersUsesWireHeader(raw)) {
    parameters.cpuMode = deployment.config.cpuMode;
    parameters.requestedCPUMillis = applicationRequestedCPUMillis(deployment.config);
  }
}

static inline bool prodigyRetainedRecoveryFail(String *failure, const char *reason)
{
  if (failure)
  {
    failure->assign(reason);
  }
  return false;
}

// The remote recovery controller observes this signed report before it fences
// the service.  This is intentionally only a negative-capability test: the
// bootstrap predicate below remains the full authority for supported one-shard
// shapes.  A zero/partial observation is not evidence that a multi-shard
// deployment became one shard during failover, so it cannot authorize a fence.
static inline bool prodigyRetainedRecoveryLiveStatefulTopologySupported(
    const DeploymentIdentityReport& report, String *failure = nullptr)
{
  if (!prodigyDeploymentIdentityReportVersionSupported(report.version, 2) ||
      !report.found || !report.live || !report.isStateful || report.clusterUUID == 0 ||
      report.deploymentID == 0 || report.applicationID == 0 ||
      report.versionID != (report.deploymentID & ((uint64_t(1) << 48) - 1)))
  {
    return prodigyRetainedRecoveryFail(failure, "retained recovery live stateful identity is incomplete");
  }
  if (report.nShardGroups == 0)
  {
    return prodigyRetainedRecoveryFail(failure,
        "retained recovery live stateful shard cardinality is unproven");
  }
  if (report.nShardGroups != 1)
  {
    return prodigyRetainedRecoveryFail(failure,
        "retained recovery does not support an active multi-shard stateful deployment");
  }
  return true;
}

// ContainerView keeps a mesh role only if the generated launch services expose
// it. Keep this projection beside the retained bootstrap builder so every
// retained authority check validates the same role shape.
static inline bool prodigyRetainedRecoveryGeneratedStatefulRoles(
    const DeploymentPlan& deployment,
    const StatefulTopology& topology,
    bool advertiseClient,
    bool seedingData,
    StatefulMeshRoles& roles,
    ProdigyContainerServiceDefinitions *definitionsOut = nullptr)
{
  roles = deployment.isStateful
      ? StatefulMeshRoles::forShardGroup(deployment.stateful, deployment.config.applicationID, topology.shardGroup)
      : StatefulMeshRoles{};
  ProdigyContainerServiceDefinitionContext context = {};
  context.isStateful = deployment.isStateful;
  context.roles = roles;
  context.topology = topology;
  context.advertiseClient = advertiseClient;
  // Every member declares its group's seeding subscription whatever it was
  // built from; a retained member has served, so its plan keeps the default
  // mustRecover disposition.
  (void)seedingData;
  context.dataStrategy = DataStrategy::seeding;
  context.nShardGroups = deployment.isStateful ? topology.shardGroup + 1 : 0;
  ProdigyContainerServiceDefinitions definitions = {};
  if (prodigyBuildContainerServiceDefinitions(deployment, context, definitions) == false)
  {
    return false;
  }
  auto pruneRole = [&](uint64_t& service) -> void {
    if (service == 0)
    {
      return;
    }
    for (const Advertisement& advertisement : definitions.advertisements)
    {
      if (advertisement.service == service)
      {
        return;
      }
    }
    for (const Subscription& subscription : definitions.subscriptions)
    {
      if (subscription.service == service)
      {
        return;
      }
    }
    service = 0;
  };
  pruneRole(roles.client);
  pruneRole(roles.sibling);
  pruneRole(roles.cousin);
  pruneRole(roles.seeding);
  pruneRole(roles.sharding);
  pruneRole(roles.topologyBridge);
  if (definitionsOut)
  {
    *definitionsOut = std::move(definitions);
  }
  return true;
}

// The port a retained container was told for one of its own services, or 0.
static inline uint16_t prodigyRetainedOwnServicePort(const ContainerParameters& parameters, uint64_t service)
{
  const uint8_t role = prodigyPairingServiceRole(service);
  const uint32_t group = prodigyPairingServiceShardGroup(service);
  if (service == 0 || role == 0) return 0;
  for (const ContainerOwnService& own : parameters.ownServices)
  {
    if (own.role == role && own.shardGroup == group) return own.port;
  }
  return 0;
}

// Whether the container was paired to `service` of its own application.
static inline bool prodigyRetainedSubscribesToOwnService(const ContainerParameters& parameters, uint64_t service)
{
  const uint8_t role = prodigyPairingServiceRole(service);
  if (service == 0 || role == 0) return false;
  for (const ProdigyPairingFrame& pairing : parameters.subscriptionPairings)
  {
    if (pairing.role == role && pairing.serviceShardGroup == prodigyPairingServiceShardGroup(service) &&
        pairing.nameLength == parameters.applicationName.size() &&
        std::memcmp(pairing.peerApplicationName.data(), parameters.applicationName.data(), pairing.nameLength) == 0)
    {
      return true;
    }
  }
  return false;
}

static inline uint8_t prodigyRetainedOwnRoleBits(const StatefulMeshRoles& roles)
{
  uint8_t bits = 0;
  if (roles.client) bits |= prodigyOwnRoleBit(uint8_t(ProdigySDK::ServiceRole::clients));
  if (roles.sibling) bits |= prodigyOwnRoleBit(uint8_t(ProdigySDK::ServiceRole::siblings));
  if (roles.cousin) bits |= prodigyOwnRoleBit(uint8_t(ProdigySDK::ServiceRole::cousins));
  if (roles.seeding) bits |= prodigyOwnRoleBit(uint8_t(ProdigySDK::ServiceRole::seeding));
  if (roles.sharding) bits |= prodigyOwnRoleBit(uint8_t(ProdigySDK::ServiceRole::sharding));
  return bits;
}

// Resolve the service from the same generated declarations used for launch.
// Subscription prefixes pair on the concrete advertiser's shard, not the
// subscriber's own group. Preserve the full declared key, including aliases.
template <typename Declaration>
static inline uint64_t prodigyRetainedPairingService(const Vector<Declaration>& declarations,
    uint16_t advertiser, const ProdigyPairingFrame& pairing)
{
  uint64_t resolved = 0;
  for (const auto& declaration : declarations)
  {
    uint64_t service = declaration.service;
    if (uint16_t(service >> 48) != advertiser || prodigyPairingServiceRole(service) != pairing.role) continue;
    if constexpr (std::is_same_v<Declaration, Subscription>)
    {
      if (MeshServices::isPrefix(service) && pairing.serviceShardGroup != ProdigySDK::NoShardGroup)
        service = MeshServices::constrainPrefixToGroup(service, pairing.serviceShardGroup);
    }
    if (!service || prodigyPairingServiceShardGroup(service) != pairing.serviceShardGroup) continue;
    if (resolved && resolved != service) return 0;
    resolved = service;
  }
  return resolved;
}

// The caller establishes canonical base membership and binds parameters to the
// selected machine before calling this pure reconstruction. observedCreatedAtMs
// is the recovery observation time; it is deliberately not the original start.
static inline bool prodigyBuildRetainedContainerBootstrap(
    const DeploymentPlan& deployment,
    const ContainerParameters& parameters,
    uint32_t expectedMachineFragment,
    uint8_t expectedDatacenterFragment,
    int64_t observedCreatedAtMs,
    NeuronContainerBootstrap& bootstrap,
    String *failure,
    const ProdigyPersistentMasterAuthorityPackage *authority = nullptr)
{
  if (failure) failure->clear();
  bootstrap = {};
  if (expectedDatacenterFragment == 0 || expectedMachineFragment == 0 || observedCreatedAtMs <= 0 ||
      parameters.uuid == 0 || parameters.deploymentID == 0 || parameters.deploymentID != deployment.config.deploymentID())
  {
    return prodigyRetainedRecoveryFail(failure, "retained recovery identity or deployment evidence is invalid");
  }
  if ((deployment.isStateful && deployment.config.type != ApplicationType::stateful) ||
      (deployment.isStateful == false && deployment.config.type != ApplicationType::stateless) ||
      deployment.useHostNetworkNamespace ||
      deployment.config.minGPUs != 0 || deployment.config.gpuMemoryGB != 0)
  {
    return prodigyRetainedRecoveryFail(failure, "retained recovery supports only ordinary non-task non-GPU non-host-network containers");
  }
  if (parameters.private6.network.is6 == false || parameters.private6.cidr != 128 ||
      std::memcmp(parameters.private6.network.v6, container_network_subnet6.value, 11) != 0 ||
      parameters.private6.network.v6[11] != expectedDatacenterFragment ||
      parameters.private6.network.v6[12] != uint8_t((expectedMachineFragment >> 16) & 0xffu) ||
      parameters.private6.network.v6[13] != uint8_t((expectedMachineFragment >> 8) & 0xffu) ||
      parameters.private6.network.v6[14] != uint8_t(expectedMachineFragment & 0xffu) ||
      parameters.private6.network.v6[15] == 0)
  {
    return prodigyRetainedRecoveryFail(failure, "retained recovery IPv6 does not prove the selected machine and container fragment");
  }
  const bool hasPairings = !parameters.subscriptionPairings.empty() || !parameters.advertisementPairings.empty();
  if (hasPairings && (!authority || !prodigyContainerParametersIdentityValid(parameters)))
    return prodigyRetainedRecoveryFail(failure, "retained recovery pairing identity is missing or invalid");
  const ApplicationConfig config = deployment.config;
  if (parameters.memoryMB != config.memoryMB || parameters.storageMB != config.storageMB ||
      parameters.nLogicalCores != uint16_t(applicationSharedCPUCoreHint(config)) ||
      parameters.cpuMode != config.cpuMode || parameters.requestedCPUMillis != applicationRequestedCPUMillis(config))
  {
    return prodigyRetainedRecoveryFail(failure, "retained recovery resource snapshot differs from authoritative deployment");
  }
  const StatefulMeshRoles expectedRoles = deployment.isStateful
      ? StatefulMeshRoles::forShardGroup(deployment.stateful, deployment.config.applicationID, parameters.statefulTopology.shardGroup)
      : StatefulMeshRoles{};
  const bool graphReplica = prodigyGraphDeploymentPlanCanonical(deployment, true);
  const bool graph = prodigyGraphDeploymentPlan(deployment);
  if (graph && !prodigyGraphTopologyCanonical(deployment, parameters.statefulTopology, 1))
    return prodigyRetainedRecoveryFail(failure, "graph recovery requires canonical group-zero owner or non-client replica");
  if (graph && deployment.stateful.writerMode != StatefulWriterMode::allMasters &&
      (parameters.whiteholes.size() != 1 || !resolvedWhiteholesValid(parameters.whiteholes) ||
      parameters.whiteholes[0].source != deployment.whiteholes[0].source))
    return prodigyRetainedRecoveryFail(failure, "graph recovery requires its exact resolved IPv6 egress binding");
  if (deployment.isStateful &&
      (parameters.statefulTopology.configured() == false ||
       parameters.statefulTopology.operationID != 0 ||
       parameters.statefulTopology.bridgeMode != StatefulTopologyBridgeMode::none ||
       parameters.statefulTopology.shardGroup != 0 ||
       parameters.statefulTopology.topologyEpoch == 0 ||
       parameters.statefulTopology.sourceEpoch != parameters.statefulTopology.topologyEpoch ||
       parameters.statefulTopology.targetEpoch != parameters.statefulTopology.topologyEpoch ||
       parameters.statefulTopology.servingMode != (graphReplica ? StatefulTopologyServingMode::catchupOnly : StatefulTopologyServingMode::serve) ||
       (!graphReplica && expectedRoles.client == 0) || expectedRoles.sibling == 0 || expectedRoles.seeding == 0))
  {
    return prodigyRetainedRecoveryFail(failure, "retained recovery permits only one-shard non-transitioning stateful deployment");
  }
  ProdigyContainerServiceDefinitions definitions = {};
  StatefulMeshRoles expectedRetainedRoles = {};
  const bool advertiseClient = deployment.isStateful &&
      (parameters.ownRoles & prodigyOwnRoleBit(uint8_t(ProdigySDK::ServiceRole::clients))) != 0 &&
      prodigyRetainedOwnServicePort(parameters, expectedRoles.client) != 0;
  // Every member declares its group's clients service under every writer
  // mode; a single holder only gates which member other applications pair
  // with.  A graph replica deployment has no client role at all.
  if (deployment.isStateful && !graphReplica && !advertiseClient)
    return prodigyRetainedRecoveryFail(failure, "retained stateful member is missing its client service");
  if (prodigyRetainedRecoveryGeneratedStatefulRoles(
          deployment, parameters.statefulTopology, advertiseClient,
          prodigyRetainedSubscribesToOwnService(parameters, expectedRoles.seeding),
          expectedRetainedRoles, &definitions) == false)
  {
    return prodigyRetainedRecoveryFail(failure, "retained recovery service definition is ambiguous");
  }

  // The roles a container is told are the generated ones exactly.
  // topologyBridge is never told; it is taken as generated.
  if (deployment.isStateful && parameters.ownRoles != prodigyRetainedOwnRoleBits(expectedRetainedRoles))
  {
    return prodigyRetainedRecoveryFail(failure, "retained recovery stateful roles differ from generated launch services");
  }

  ContainerPlan& plan = bootstrap.plan;
  plan.uuid = parameters.uuid;
  plan.config = config;
  for (const Subscription& subscription : definitions.subscriptions)
  {
    plan.subscriptions.emplace(subscription.service, subscription);
  }
  for (const Advertisement& definition : definitions.advertisements)
  {
    const uint16_t port = prodigyRetainedOwnServicePort(parameters, definition.service);
    if (port == 0)
    {
      return prodigyRetainedRecoveryFail(failure, "retained recovery advertised ports do not match authoritative services");
    }
    Advertisement advertisement = definition;
    advertisement.port = port;
    plan.advertisements.emplace(advertisement.service, advertisement);
  }
  if (plan.advertisements.size() != parameters.ownServices.size())
  {
    return prodigyRetainedRecoveryFail(failure, "retained recovery parameters contain an unknown advertised service");
  }

  // The sealed Brain reservations bind names to this cluster. The peer is
  // the advertiser only for a subscription. In the other direction its
  // name identifies the subscriber, never the owner of the service.
  if (hasPairings)
  {
    const auto& byName = authority->reservedApplicationIDsByName;
    const auto& byID = authority->reservedApplicationNamesByID;
    const auto own = byName.find(parameters.applicationName);
    if (own == byName.end() || !own->second || own->second != config.applicationID || byID.size() != byName.size())
      return prodigyRetainedRecoveryFail(failure, "retained recovery application reservations differ");
    for (const auto& [id, name] : byID)
    {
      const auto entry = byName.find(name);
      if (!id || entry == byName.end() || entry->second != id)
        return prodigyRetainedRecoveryFail(failure, "retained recovery application reservation is ambiguous");
    }
    const auto restore = [&](const ProdigyPairingFrame& pairing, bool subscription) {
      String name = {};
      name.assign(pairing.peerApplicationName.data(), pairing.nameLength);
      const auto peer = byName.find(name);
      if (peer == byName.end() ||
          (pairing.peerShardGroup != ProdigySDK::NoShardGroup && pairing.peerShardGroup >= maxStatefulShardGroups) ||
          (subscription && pairing.serviceShardGroup != pairing.peerShardGroup)) return false;
      const uint64_t service = subscription
          ? prodigyRetainedPairingService(definitions.subscriptions, peer->second, pairing)
          : prodigyRetainedPairingService(definitions.advertisements, config.applicationID, pairing);
      if (!service || (!subscription && pairing.port != prodigyRetainedOwnServicePort(parameters, service))) return false;
      if (subscription)
        plan.subscriptionPairings.insert(service, SubscriptionPairing(
            pairing.secret, pairing.address, service, pairing.port, pairing.peerShardGroup, name));
      else
        plan.advertisementPairings.insert(service, AdvertisementPairing(
            pairing.secret, pairing.address, service, pairing.peerShardGroup, name));
      return true;
    };
    for (const auto& pairing : parameters.subscriptionPairings)
      if (!restore(pairing, true))
        return prodigyRetainedRecoveryFail(failure, "retained recovery subscription pairing is unknown or ambiguous");
    for (const auto& pairing : parameters.advertisementPairings)
      if (!restore(pairing, false))
        return prodigyRetainedRecoveryFail(failure, "retained recovery advertisement pairing is unknown or ambiguous");
  }
  plan.applicationName = parameters.applicationName;
  plan.restartOnFailure = true;
  plan.taskAttemptNumber = parameters.taskAttemptNumber;
  plan.fragment = parameters.private6.network.v6[15];
  plan.wormholes = parameters.wormholes;
  plan.whiteholes = parameters.whiteholes;
  plan.networkAccess = deployment.networkAccess;
  plan.useHostNetworkNamespace = false;
  plan.addresses.emplace_back(parameters.private6);
  plan.lifetime = ApplicationLifetime::base;
  plan.state = ContainerState::scheduled;
  plan.runtimeReady = false;
  plan.createdAtMs = observedCreatedAtMs;
  plan.shardGroup = 0;
  plan.nShardGroups = deployment.isStateful ? 1 : 0;
  plan.requiresDatacenterUniqueTag = deployment.requiresDatacenterUniqueTag;
  plan.isStateful = deployment.isStateful;
  plan.statefulMeshRoles = deployment.isStateful ? expectedRetainedRoles : StatefulMeshRoles{};
  plan.statefulTopology = parameters.statefulTopology;
  plan.hasCredentialBundle = parameters.hasCredentialBundle;
  plan.credentialBundle = parameters.credentialBundle;
  bootstrap.metricPolicy = prodigyNeuronMetricPolicyForDeployment(deployment);
  return true;
}
