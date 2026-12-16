#pragma once

// Pure service-definition construction shared by normal scheduling and
// retained-container recovery.  Callers still own port allocation, mesh
// activation, and any mutable deployment bookkeeping.

#include <cstring>

#include <prodigy/types.h>

enum class DataStrategy : uint8_t {
  none = 0,
  genesis,
  changelog,
  seeding,
  sharding
};

static inline bool prodigyMetricNameMatchesLiteral(const String& metricName, const char *literal)
{
  if (literal == nullptr)
  {
    return false;
  }
  size_t literalLength = std::strlen(literal);
  return metricName.size() == literalLength &&
         (literalLength == 0 || std::memcmp(metricName.data(), literal, literalLength) == 0);
}

static inline bool prodigyIsNeuronCollectableScalingDimension(ScalingDimension dimension)
{
  switch (dimension)
  {
    case ScalingDimension::cpu:
    case ScalingDimension::memory:
    case ScalingDimension::storage:
      return true;
    case ScalingDimension::runtimeIngressQueueWaitComposite:
    case ScalingDimension::runtimeIngressHandlerComposite:
    default:
      return false;
  }
}

static inline bool prodigyScalingDimensionForMetricName(const String& metricName, ScalingDimension& dimension)
{
  for (ScalingDimension candidate : {
           ScalingDimension::cpu,
           ScalingDimension::memory,
           ScalingDimension::storage,
           ScalingDimension::runtimeIngressQueueWaitComposite,
           ScalingDimension::runtimeIngressHandlerComposite})
  {
    if (prodigyMetricNameMatchesLiteral(metricName, ProdigyMetrics::nameForScalingDimension(candidate)))
    {
      dimension = candidate;
      return true;
    }
  }
  return false;
}

struct ProdigyContainerServiceDefinitions {
  Vector<Subscription> subscriptions = {};
  Vector<Advertisement> advertisements = {};
};

struct ProdigyContainerServiceDefinitionContext {
  bool isStateful = false;
  StatefulMeshRoles roles = {};
  StatefulTopology topology = {};
  bool advertiseClient = false;
  DataStrategy dataStrategy = DataStrategy::none;
  uint32_t nShardGroups = 0;
  Vector<StatefulMeshRoles> priorShardRoles = {};
};

static inline NeuronContainerMetricPolicy prodigyNeuronMetricPolicyForDeployment(const DeploymentPlan& plan)
{
  NeuronContainerMetricPolicy policy;
  auto includeDimension = [&](ScalingDimension dimension) -> void {
    if (prodigyIsNeuronCollectableScalingDimension(dimension))
    {
      policy.scalingDimensionsMask |= ProdigyMetrics::maskForScalingDimension(dimension);
    }
  };
  auto includeTrigger = [&](const String& name) -> void {
    ScalingDimension dimension = ScalingDimension::cpu;
    if (prodigyScalingDimensionForMetricName(name, dimension))
    {
      includeDimension(dimension);
    }
  };
  for (const HorizontalScaler& scaler : plan.horizontalScalers)
  {
    includeTrigger(scaler.name);
  }
  for (const VerticalScaler& scaler : plan.verticalScalers)
  {
    includeTrigger(scaler.name);
    includeDimension(scaler.resource);
  }
  if (policy.scalingDimensionsMask > 0)
  {
    policy.metricsCadenceMs = ProdigyMetrics::defaultNeuronCollectionCadenceMs;
  }
  return policy;
}

// A constructive target must bind its final port at launch. Only the
// serving decision may make that listener discoverable on the mesh.
static inline bool prodigyStatefulGreenClientReservation(bool allMasters, const StatefulTopology& topology)
{
  return allMasters && topology.operationID && topology.targetEpoch && topology.topologyEpoch == topology.targetEpoch &&
      topology.servingMode == StatefulTopologyServingMode::catchupOnly &&
      topology.bridgeMode == StatefulTopologyBridgeMode::sourceToTarget;
}

static inline bool prodigyBuildContainerServiceDefinitions(
    const DeploymentPlan& deployment,
    const ProdigyContainerServiceDefinitionContext& context,
    ProdigyContainerServiceDefinitions& definitions)
{
  definitions = {};
  if (context.isStateful && (!deployment.isStateful || !context.roles.hasDistinctServices()))
  {
    return false;
  }
  definitions.subscriptions = deployment.subscriptions;
  definitions.advertisements = deployment.advertisements;

  if (context.isStateful == false)
  {
    return true;
  }
  // A protected TCP Wormhole is bound to the advertised cousin port.  The
  // declaration is authored for group zero, but each shard group needs that
  // same protected identity and port.  Only translate an unambiguous explicit
  // group-zero cousin advertisement with exactly one TCP Wormhole target; all
  // other explicit advertisements retain their declared service identity.  A
  // predeclared current-group cousin or duplicate Wormhole target is ambiguous
  // and must fail before map materialization can choose one declaration.
  bool materializedProtectedCousin = false;
  if (context.roles.cousin != 0 && deployment.stateful.cousinPrefix != 0)
  {
    const uint64_t groupZeroCousin = MeshServices::constrainPrefixToGroup(deployment.stateful.cousinPrefix, 0);
    uint32_t protectedTemplate = UINT32_MAX;
    for (uint32_t index = 0; index < deployment.advertisements.size(); ++index)
    {
      const Advertisement& advertisement = deployment.advertisements[index];
      if (advertisement.service != groupZeroCousin || advertisement.port == 0) continue;

      uint32_t targets = 0;
      const Wormhole *target = nullptr;
      for (const Wormhole& wormhole : deployment.wormholes)
      {
        if (wormhole.containerPort != advertisement.port) continue;
        ++targets;
        target = &wormhole;
      }
      if (targets == 0) continue;
      if (targets != 1) return false;
      if (target->layer4 != IPPROTO_TCP || target->isQuic) continue;
      for (uint32_t other = 0; other < deployment.advertisements.size(); ++other)
      {
        if (other != index && deployment.advertisements[other].service == context.roles.cousin) return false;
      }
      if (protectedTemplate != UINT32_MAX) return false;
      protectedTemplate = index;
    }
    if (protectedTemplate != UINT32_MAX)
    {
      definitions.advertisements[protectedTemplate].service = context.roles.cousin;
      materializedProtectedCousin = true;
    }
  }
  auto addAdvertisement = [&](uint64_t service, ContainerState startAt) {
    definitions.advertisements.emplace_back(service, startAt, ContainerState::destroying, 0);
  };
  auto addSubscription = [&](uint64_t service, ContainerState startAt, ContainerState stopAt,
                             SubscriptionNature nature = SubscriptionNature::all) {
    definitions.subscriptions.emplace_back(service, startAt, stopAt, nature);
  };
  const bool localMemberBootstrap = prodigyStatefulTopologyIsLocalMemberSeedBootstrap(context.topology);
  // An empty replacement can only enter ordinary replay after the exact cut.
  const ContainerState siblingStart = localMemberBootstrap ? ContainerState::healthy : ContainerState::scheduled;
  addAdvertisement(context.roles.sibling, siblingStart);
  addAdvertisement(context.roles.seeding, ContainerState::healthy);
  if (context.roles.topologyBridge != 0 && prodigyStatefulTopologyShouldAdvertiseBridge(context.topology))
    addAdvertisement(context.roles.topologyBridge, ContainerState::scheduled);
  if (context.advertiseClient && prodigyStatefulTopologyServesClients(context.topology))
    addAdvertisement(context.roles.client, ContainerState::healthy);
  else if (context.advertiseClient && prodigyStatefulGreenClientReservation(
               deployment.stateful.writerMode == StatefulWriterMode::allMasters, context.topology))
    addAdvertisement(context.roles.client, ContainerState::none);
  if (!deployment.stateful.neverShard) {
    if (context.roles.cousin != 0 && !materializedProtectedCousin)
      addAdvertisement(context.roles.cousin, ContainerState::scheduled);
    if (context.roles.sharding != 0)
      addAdvertisement(context.roles.sharding, ContainerState::healthy);
  }
  addSubscription(context.roles.sibling, siblingStart, ContainerState::destroying);
  if (context.roles.topologyBridge != 0 && prodigyStatefulTopologyShouldSubscribeBridge(context.topology))
    addSubscription(context.roles.topologyBridge, ContainerState::scheduled, ContainerState::destroying);
  // Bootstrap starts with an empty store, then pulls its authorized source cut
  // after ordinary readiness. Keep that direct source route available without
  // creating local legacy-seeding fan-out among bootstrap replicas.
  // COLLAPSE: the nature-none bootstrap form leaves with the reseed protocol
  // and seed authority; every member then takes the ordinary form below.
  if (localMemberBootstrap)
    addSubscription(context.roles.seeding, ContainerState::scheduled, ContainerState::destroying, SubscriptionNature::none);
  // Every other member, whatever it was built from, pairs with each healthy
  // member of its own group as a feeder, so a member that restarts empty or
  // quarantined can refill itself. The store decides when to pull; a lone
  // member simply has no feeders. A group of N members holds N(N-1) seeding
  // pairings, as many as its sibling pairings. A member of a newly
  // constructed shard group subscribes from its first healthy report: until
  // then its siblings are as empty as it is, and the database fills it
  // through the prior groups' sharding pairings. The Brain moves that
  // subscription to scheduled at the first healthy report, so every later
  // launch has its feeders.
  else
    addSubscription(context.roles.seeding,
                    context.dataStrategy == DataStrategy::sharding ? ContainerState::healthy : ContainerState::scheduled,
                    ContainerState::destroying);
  switch (context.dataStrategy) {
    case DataStrategy::genesis:
    case DataStrategy::none:
    case DataStrategy::changelog:
    case DataStrategy::seeding:
      break;
    case DataStrategy::sharding:
      if (context.nShardGroups == 0 || context.priorShardRoles.size() + 1 != context.nShardGroups) return false;
      // Feed from every prior shard group; lifecycle removes these subscriptions
      // only after the new shards are healthy and their clients have connected.
      for (const StatefulMeshRoles& roles : context.priorShardRoles) {
        if (roles.sharding != 0)
          addSubscription(roles.sharding, ContainerState::scheduled, ContainerState::none);
        if (roles.cousin != 0)
          addSubscription(roles.cousin, ContainerState::scheduled, ContainerState::none);
      }
      break;
  }
  return true;
}
