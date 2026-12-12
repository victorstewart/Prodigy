#pragma once

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <memory>
#include <sys/stat.h>
#include <unistd.h>

#include <prodigy/cluster.machine.helpers.h>
#include <prodigy/iaas/iaas.h>
#include <prodigy/mothership/mothership.cluster.reconcile.h>
#include <prodigy/mothership/mothership.cluster.test.h>
#include <prodigy/mothership/mothership.provider.credentials.h>
#include <prodigy/persistent.state.h>
#include <prodigy/remote.bootstrap.h>

enum class MothershipClusterSeedMode : uint8_t {
  local = 0,
  adopted = 1,
  created = 2
};

class MothershipClusterSeedPlan {
public:

  MothershipClusterSeedMode mode = MothershipClusterSeedMode::local;
  ClusterMachine seedMachine;
  CreateMachinesInstruction createInstruction;
};

class MothershipClusterCreateTimingSummary {
public:

  ProdigyTimingAttribution prepareProviderBootstrapArtifacts;
  ProdigyTimingAttribution createSeedMachine;
  ProdigyTimingAttribution bootstrapRemoteSeed;
  ProdigyTimingAttribution configureSeedCluster;
  ProdigyTimingAttribution fetchSeedTopology;
  ProdigyTimingAttribution applyAddMachines;
  ProdigyTimingAttribution upsertMachineSchemas;
  ProdigyTimingAttribution total;
};

static inline uint64_t mothershipClusterSeedProvisioningOperationID(uint128_t clusterUUID)
{
  // The cluster record is durable before seed provisioning starts. Derive a
  // stable provider-operation namespace from that immutable identity so an
  // ambiguous seed create is reconciled rather than issued under a timestamp.
  if (clusterUUID == 0) return 0;
  return (uint64_t(clusterUUID) ^ uint64_t(clusterUUID >> 64) ^
          UINT64_C(0x4d53485053454544)) |
      (UINT64_C(1) << 63);
}

static inline void mothershipAccumulateClusterCreateTimingStage(
    MothershipClusterCreateTimingSummary *summary,
    ProdigyTimingAttribution MothershipClusterCreateTimingSummary::*member,
    const ProdigyTimingAttribution& attribution)
{
#if PRODIGY_ENABLE_CREATE_TIMING_ATTRIBUTION
  if (summary == nullptr)
  {
    return;
  }

  prodigyAccumulateTimingAttribution(summary->*member, attribution);
  prodigyAccumulateTimingAttribution(summary->total, attribution);
#else
  (void)summary;
  (void)member;
  (void)attribution;
#endif
}

static inline bool mothershipClusterMachineReadyResourcesAvailable(const ClusterMachine& machine)
{
  Machine snapshot = prodigyBuildMachineSnapshotFromClusterMachine(machine);
  return prodigyMachineReadyResourcesAvailable(snapshot);
}

static inline uint32_t mothershipClusterTopologyMachinesWithReadyResources(const ClusterTopology& topology)
{
  uint32_t ready = 0;
  for (const ClusterMachine& machine : topology.machines)
  {
    if (mothershipClusterMachineReadyResourcesAvailable(machine))
    {
      ready += 1;
    }
  }

  return ready;
}

static inline void mothershipAppendTestClusterTopologyReadinessDiagnostic(const ClusterTopology& topology, String& output)
{
  String header = {};
  header.snprintf<" topologyVersion={itoa}"_ctv>(uint64_t(topology.version));
  output.append(header);
  for (uint32_t index = 0; index < topology.machines.size(); ++index)
  {
    const ClusterMachine& machine = topology.machines[index];
    Machine snapshot = prodigyBuildMachineSnapshotFromClusterMachine(machine);
    bool hardwareReady = prodigyMachineHardwareInventoryReady(snapshot.hardware);
    uint32_t readyLogicalCores = snapshot.ownedLogicalCores > 0 ? snapshot.ownedLogicalCores : snapshot.totalLogicalCores;
    uint32_t readyMemoryMB = snapshot.ownedMemoryMB > 0 ? snapshot.ownedMemoryMB : snapshot.totalMemoryMB;
    uint32_t readyStorageMB = snapshot.ownedStorageMB > 0 ? snapshot.ownedStorageMB : snapshot.totalStorageMB;
    String uuid = {}; uuid.assignItoh(machine.uuid);
    String reason = {};
    if (hardwareReady)
    {
      reason.assign("hardware-inventory"_ctv);
    }
    else if (readyLogicalCores > 0 && readyMemoryMB > 0 && readyStorageMB > 0)
    {
      reason.assign("resource-fallback"_ctv);
    }
    else
    {
      reason.snprintf<"missing-resource cores={itoa} memory={itoa} storage={itoa}"_ctv>(
          uint64_t(readyLogicalCores), uint64_t(readyMemoryMB), uint64_t(readyStorageMB));
    }
    String diagnostic = {};
    diagnostic.snprintf<" machine={itoa} uuid={} brain={itoa} ready={itoa} reason={} inventoryComplete={itoa} inventoryCores={itoa} inventoryMemoryMB={itoa} inventoryFailure={} total={itoa}/{itoa}/{itoa} owned={itoa}/{itoa}/{itoa}"_ctv>(
        uint64_t(index + 1),
        uuid,
        uint64_t(machine.isBrain),
        uint64_t(mothershipClusterMachineReadyResourcesAvailable(machine)),
        reason,
        uint64_t(snapshot.hardware.inventoryComplete),
        uint64_t(snapshot.hardware.cpu.logicalCores),
        uint64_t(snapshot.hardware.memory.totalMB),
        snapshot.hardware.inventoryFailure,
        uint64_t(snapshot.totalLogicalCores),
        uint64_t(snapshot.totalMemoryMB),
        uint64_t(snapshot.totalStorageMB),
        uint64_t(snapshot.ownedLogicalCores),
        uint64_t(snapshot.ownedMemoryMB),
        uint64_t(snapshot.ownedStorageMB));
    output.append(diagnostic);
    diagnostic.snprintf<" ownershipMode={itoa} caps={itoa}/{itoa}/{itoa} basisPoints={itoa}/{itoa}/{itoa}"_ctv>(
        uint64_t(machine.ownership.mode),
        uint64_t(machine.ownership.nLogicalCoresCap),
        uint64_t(machine.ownership.nMemoryMBCap),
        uint64_t(machine.ownership.nStorageMBCap),
        uint64_t(machine.ownership.nLogicalCoresBasisPoints),
        uint64_t(machine.ownership.nMemoryBasisPoints),
        uint64_t(machine.ownership.nStorageBasisPoints));
    output.append(diagnostic);
  }
}

static inline bool mothershipTestClusterTopologyReady(const ClusterTopology& topology, uint32_t expectedMachines, uint32_t expectedBrains)
{
  if (topology.machines.size() != expectedMachines)
  {
    return false;
  }

  if (clusterTopologyBrainCount(topology) != expectedBrains)
  {
    return false;
  }

  return mothershipClusterTopologyMachinesWithReadyResources(topology) == expectedMachines;
}

static inline bool mothershipMapClusterProviderEnvironment(MothershipClusterProvider provider, ProdigyEnvironmentKind& environment)
{
  switch (provider)
  {
    case MothershipClusterProvider::gcp:
      {
        environment = ProdigyEnvironmentKind::gcp;
        return true;
      }
    case MothershipClusterProvider::aws:
      {
        environment = ProdigyEnvironmentKind::aws;
        return true;
      }
    case MothershipClusterProvider::azure:
      {
        environment = ProdigyEnvironmentKind::azure;
        return true;
      }
    case MothershipClusterProvider::vultr:
      {
        environment = ProdigyEnvironmentKind::vultr;
        return true;
      }
    case MothershipClusterProvider::unknown:
    case MothershipClusterProvider::cloudflare:
    case MothershipClusterProvider::route53:
    case MothershipClusterProvider::gcpCloudDNS:
    case MothershipClusterProvider::azureDNS:
    case MothershipClusterProvider::vultrDNS:
      {
        environment = ProdigyEnvironmentKind::unknown;
        return false;
      }
  }

  environment = ProdigyEnvironmentKind::unknown;
  return false;
}

static inline bool mothershipBuildClusterRuntimeEnvironment(const MothershipProdigyCluster& cluster, const MothershipProviderCredential *credential, ProdigyRuntimeEnvironmentConfig& runtimeEnvironment, String *failure = nullptr)
{
  runtimeEnvironment = {};
  if (failure)
  {
    failure->clear();
  }

  if (cluster.desiredEnvironment != ProdigyEnvironmentKind::unknown)
  {
    runtimeEnvironment.kind = cluster.desiredEnvironment;
  }
  else if (cluster.deploymentMode == MothershipClusterDeploymentMode::local || cluster.deploymentMode == MothershipClusterDeploymentMode::test)
  {
    runtimeEnvironment.kind = ProdigyEnvironmentKind::dev;
  }
  else
  {
    (void)mothershipMapClusterProviderEnvironment(cluster.provider, runtimeEnvironment.kind);
  }

  runtimeEnvironment.providerScope = cluster.providerScope;

  if (cluster.providerManagedBGP)
  {
    if (mothershipClusterUsesProviderManagedBGP(cluster) == false)
    {
      if (failure)
      {
        failure->assign("provider-managed BGP intent is invalid"_ctv);
      }
      return false;
    }

    // The concrete peer is machine-local.  Leave the runtime override
    // unspecified so the provider delegate can fetch the account password and
    // derive each machine's public IPv6 source/router ID after provisioning.
  }
  else if (cluster.bgp.configured())
  {
    if (cluster.deploymentMode != MothershipClusterDeploymentMode::local && cluster.deploymentMode != MothershipClusterDeploymentMode::test && mothershipClusterProviderSupportsManagedBGP(cluster.provider) == false)
    {
      if (failure)
      {
        failure->assign("remote cluster provider does not support bgp"_ctv);
      }
      return false;
    }
    runtimeEnvironment.bgp = cluster.bgp;
  }

  if (cluster.provider == MothershipClusterProvider::azure)
  {
    runtimeEnvironment.azure.managedIdentityResourceID = cluster.azure.managedIdentityResourceID;
  }
  else if (cluster.provider == MothershipClusterProvider::aws)
  {
    runtimeEnvironment.aws.instanceProfileName = cluster.aws.instanceProfileName;
    runtimeEnvironment.aws.instanceProfileArn = cluster.aws.instanceProfileArn;
  }

  if (cluster.deploymentMode == MothershipClusterDeploymentMode::test)
  {
    runtimeEnvironment.test.enabled = true;
    runtimeEnvironment.test.enableFakeIpv4Boundary = cluster.test.enableFakeIpv4Boundary;
    runtimeEnvironment.test.interContainerMTU = cluster.test.interContainerMTU;
  }

  if (cluster.propagateProviderCredentialToProdigy)
  {
    if (credential == nullptr)
    {
      if (failure)
      {
        failure->assign("cluster requires propagated provider credential"_ctv);
      }
      return false;
    }

    if (MothershipProviderCredentialRegistry::applyCredentialToRuntimeEnvironment(*credential, runtimeEnvironment, failure) == false)
    {
      return false;
    }
  }

  prodigyStripManagedCloudBootstrapCredentials(runtimeEnvironment);
  prodigyApplyInternalRuntimeEnvironmentDefaults(runtimeEnvironment);
  return true;
}

static inline bool mothershipBuildClusterProvisioningRuntimeEnvironment(const MothershipProdigyCluster& cluster, const MothershipProviderCredential *credential, ProdigyRuntimeEnvironmentConfig& runtimeEnvironment, String *failure = nullptr)
{
  if (mothershipBuildClusterRuntimeEnvironment(cluster, credential, runtimeEnvironment, failure) == false)
  {
    return false;
  }

  if (credential != nullptr && cluster.propagateProviderCredentialToProdigy == false)
  {
    if (MothershipProviderCredentialRegistry::applyCredentialToRuntimeEnvironment(*credential, runtimeEnvironment, failure) == false)
    {
      return false;
    }
  }

  return true;
}

static inline bool mothershipBuildClusterDNSCredential(const MothershipProdigyCluster& cluster, const MothershipProviderCredential *source, ApiCredential& credential, String *failure = nullptr)
{
  credential = {};
  if (cluster.dnsProvider == MothershipClusterProvider::unknown)
  {
    if (failure)
    {
      failure->clear();
    }
    return true;
  }
  if (source == nullptr)
  {
    if (failure)
    {
      failure->assign("cluster DNS requires provider credential"_ctv);
    }
    return false;
  }
  if (source->provider != cluster.dnsProvider)
  {
    if (failure)
    {
      failure->assign("cluster DNS credential provider mismatch"_ctv);
    }
    return false;
  }
  if (source->allowPropagateToProdigy == false)
  {
    if (failure)
    {
      failure->assign("cluster DNS credential does not allow Prodigy propagation"_ctv);
    }
    return false;
  }

  credential.name = cluster.dnsProviderCredentialName;
  credential.provider.assign(mothershipClusterProviderName(cluster.dnsProvider));
  credential.generation = uint64_t(source->updatedAtMs > 0 ? source->updatedAtMs : source->createdAtMs);
  ProdigyRuntimeEnvironmentConfig credentialRuntime = {};
  if (source->provider == MothershipClusterProvider::route53)
  {
    credentialRuntime.kind = ProdigyEnvironmentKind::aws;
  }
  else if (source->provider == MothershipClusterProvider::gcpCloudDNS)
  {
    credentialRuntime.kind = ProdigyEnvironmentKind::gcp;
  }
  else if (source->provider == MothershipClusterProvider::azureDNS)
  {
    credentialRuntime.kind = ProdigyEnvironmentKind::azure;
  }
  else if (source->provider == MothershipClusterProvider::vultrDNS)
  {
    credentialRuntime.kind = ProdigyEnvironmentKind::vultr;
  }
  if (MothershipProviderCredentialRegistry::applyCredentialToRuntimeEnvironment(
          *source, credentialRuntime, failure) == false)
  {
    return false;
  }
  credential.material = credentialRuntime.providerCredentialMaterial;
  credential.metadata = source->metadata;
  if (!credentialRuntime.gcp.bootstrapAccessTokenRefreshCommand.empty())
  {
    credential.metadata.insert_or_assign(
        "bearerRefreshCommand"_ctv,
        credentialRuntime.gcp.bootstrapAccessTokenRefreshCommand);
  }
  else if (!credentialRuntime.azure.bootstrapAccessTokenRefreshCommand.empty())
  {
    credential.metadata.insert_or_assign(
        "bearerRefreshCommand"_ctv,
        credentialRuntime.azure.bootstrapAccessTokenRefreshCommand);
  }
  else if (!credentialRuntime.aws.bootstrapCredentialRefreshCommand.empty())
  {
    credential.metadata.insert_or_assign(
        "awsCredentialRefreshCommand"_ctv,
        credentialRuntime.aws.bootstrapCredentialRefreshCommand);
  }
  if (failure)
  {
    failure->clear();
  }
  return true;
}

static inline bool mothershipResolveClusterControlSocketPath(const MothershipProdigyCluster& cluster, String& controlSocketPath, String *failure);

static inline bool mothershipBuildClusterBrainConfig(const MothershipProdigyCluster& cluster, const MothershipProviderCredential *credential, BrainConfig& config, String *failure = nullptr, const MothershipProviderCredential *dnsCredential = nullptr)
{
  config = {};
  if (failure)
  {
    failure->clear();
  }

  config.clusterUUID = cluster.clusterUUID;
  config.datacenterFragment = cluster.datacenterFragment;
  config.autoscaleIntervalSeconds = cluster.autoscaleIntervalSeconds;
  config.sharedCPUOvercommitPermille = cluster.sharedCPUOvercommitPermille;
  config.machineReservedResources = cluster.machineReservedResources;

  for (const MothershipProdigyClusterMachineSchema& machineSchema : cluster.machineSchemas)
  {
    MachineConfig machineConfig = {};
    mothershipBuildMachineConfigFromSchema(machineSchema, machineConfig);
    if (cluster.deploymentMode == MothershipClusterDeploymentMode::test)
    {
      machineConfig.nLogicalCores = cluster.test.machineLogicalCores;
      machineConfig.nMemoryMB = cluster.test.machineMemoryMB;
      machineConfig.nStorageMB = cluster.test.machineStorageMB;
    }
    config.configBySlug.insert_or_assign(machineSchema.schema, std::move(machineConfig));
  }

  config.requiredBrainCount = cluster.nBrains;
  config.architecture = cluster.architecture;
  config.bootstrapSshUser = cluster.bootstrapSshUser;
  config.bootstrapSshKeyPackage = cluster.bootstrapSshKeyPackage;
  config.bootstrapSshHostKeyPackage = cluster.bootstrapSshHostKeyPackage;
  config.bootstrapSshPrivateKeyPath = cluster.bootstrapSshPrivateKeyPath;
  config.remoteProdigyPath = cluster.remoteProdigyPath;
  if (cluster.deploymentMode == MothershipClusterDeploymentMode::test && config.remoteProdigyPath.size() == 0)
  {
    // Test clusters intentionally do not persist an operator-selected remote
    // install path, but the virtual datacenter installs the approved bundle at
    // the same canonical root used by managed machines. Runtime helpers such
    // as the ACME hooks still need that installed tools directory.
    config.remoteProdigyPath.assign(defaultMothershipRemoteProdigyPath());
  }
  config.osUpdatesEnabled = cluster.osUpdatesEnabled;
  config.osUpdatePolicies = cluster.osUpdatePolicies;
  config.maxOSDrains = cluster.maxOSDrains > 0 ? cluster.maxOSDrains : 1;
  config.machineUpdateCadenceMins = cluster.machineUpdateCadenceMins > 0 ? cluster.machineUpdateCadenceMins : 15;

  if (mothershipResolveClusterControlSocketPath(cluster, config.controlSocketPath, failure) == false)
  {
    return false;
  }

  if (mothershipBuildClusterRuntimeEnvironment(cluster, credential, config.runtimeEnvironment, failure) == false)
  {
    return false;
  }

  if (cluster.dnsProvider != MothershipClusterProvider::unknown)
  {
    config.dnsProvider.assign(mothershipClusterProviderName(cluster.dnsProvider));
    if (mothershipBuildClusterDNSCredential(cluster, dnsCredential, config.dnsCredential, failure) == false)
    {
      return false;
    }
  }
  config.acme = cluster.acme;

  return true;
}

static inline void mothershipBuildSeedBootstrapRuntimeEnvironment(const ProdigyRuntimeEnvironmentConfig& configuredRuntimeEnvironment, ProdigyRuntimeEnvironmentConfig& bootstrapRuntimeEnvironment)
{
  bootstrapRuntimeEnvironment = configuredRuntimeEnvironment;

  // The seed only needs provider identity/defaults on first boot. Delay the
  // actual provider secret until Mothership reaches the control socket and
  // sends the real BrainConfig through configure().
  // `clear()` on a view-backed String leaves the old capacity in place, which
  // can revive the prior length on a later copy. Hard-reset the secret field
  // so first-boot state cannot regain the provider credential.
  bootstrapRuntimeEnvironment.providerCredentialMaterial.reset();
  bootstrapRuntimeEnvironment.aws.bootstrapCredentialRefreshCommand.reset();
  bootstrapRuntimeEnvironment.aws.bootstrapCredentialRefreshFailureHint.reset();
  bootstrapRuntimeEnvironment.gcp.bootstrapAccessTokenRefreshCommand.reset();
  bootstrapRuntimeEnvironment.gcp.bootstrapAccessTokenRefreshFailureHint.reset();
  bootstrapRuntimeEnvironment.azure.bootstrapAccessTokenRefreshCommand.reset();
  bootstrapRuntimeEnvironment.azure.bootstrapAccessTokenRefreshFailureHint.reset();
}

static inline bool mothershipResolveClusterControlSocketPath(const MothershipProdigyCluster& cluster, String& controlSocketPath, String *failure = nullptr)
{
  controlSocketPath.clear();

  for (const MothershipProdigyClusterControl& control : cluster.controls)
  {
    if (control.kind == MothershipClusterControlKind::unixSocket && control.path.size() > 0)
    {
      controlSocketPath = control.path;
      if (failure)
      {
        failure->clear();
      }
      return true;
    }
  }

  if (failure)
  {
    failure->assign("cluster has no unixSocket control"_ctv);
  }
  return false;
}

static inline bool mothershipBuildClusterBootstrapRequest(const MothershipProdigyCluster& cluster, AddMachines& request, String *failure = nullptr)
{
  request = {};
  request.bootstrapSshUser = cluster.bootstrapSshUser;
  request.bootstrapSshKeyPackage = cluster.bootstrapSshKeyPackage;
  request.bootstrapSshHostKeyPackage = cluster.bootstrapSshHostKeyPackage;
  request.bootstrapSshPrivateKeyPath = cluster.bootstrapSshPrivateKeyPath;
  request.remoteProdigyPath = cluster.remoteProdigyPath;
  request.acme = cluster.acme;
  request.clusterUUID = cluster.clusterUUID;
  request.architecture = cluster.architecture;
  return mothershipResolveClusterControlSocketPath(cluster, request.controlSocketPath, failure);
}

// Provider CPU inference visits every schema, even for a single budget
// patch. Invalidate an untouched promise in the same authority update if
// its CPU identity changed. Never replay that schema's purchase budget.
static inline void mothershipRefreshMachineSchemaPatches(
    const MothershipProdigyCluster& previous, const MothershipProdigyCluster& desired,
    Vector<ProdigyManagedMachineSchemaPatch>& patches)
{
  for (const auto& schema : desired.machineSchemas)
  {
    bool requested = false;
    for (auto& patch : patches)
    {
      if (patch.schema != schema.schema) continue;
      patch.hasCpu = true;
      patch.cpu = schema.cpu;
      patch.deployable = schema.deployable;
      requested = true;
    }
    if (requested) continue;
    const auto *old = prodigyFindManagedMachineSchema(previous.machineSchemas, schema.schema);
    if (!old || old->deployable.empty() || old->cpu == schema.cpu) continue;
    auto& refresh = patches.emplace_back();
    refresh.schema = schema.schema;
    refresh.hasCpu = true;
    refresh.cpu = schema.cpu;
  }
}

static inline void mothershipBuildMachineSchemaPatches(const MothershipProdigyCluster& cluster, Vector<ProdigyManagedMachineSchemaPatch>& patches)
{
  patches.clear();
  patches.reserve(cluster.machineSchemas.size());

  for (const MothershipProdigyClusterMachineSchema& managedSchema : cluster.machineSchemas)
  {
    ProdigyManagedMachineSchemaPatch patch = {};
    patch.schema = managedSchema.schema;
    patch.hasKind = true;
    patch.kind = managedSchema.kind;
    patch.hasLifetime = true;
    patch.lifetime = managedSchema.lifetime;
    patch.hasIpxeScriptURL = true;
    patch.ipxeScriptURL = managedSchema.ipxeScriptURL;
    patch.hasVmImageURI = true;
    patch.vmImageURI = managedSchema.vmImageURI;
    patch.hasGcpInstanceTemplate = true;
    patch.gcpInstanceTemplate = managedSchema.gcpInstanceTemplate;
    patch.hasGcpInstanceTemplateSpot = true;
    patch.gcpInstanceTemplateSpot = managedSchema.gcpInstanceTemplateSpot;
    patch.hasProviderMachineType = true;
    patch.providerMachineType = managedSchema.providerMachineType;
    patch.hasProviderReservationID = true;
    patch.providerReservationID = managedSchema.providerReservationID;
    patch.hasRegion = true;
    patch.region = managedSchema.region;
    patch.hasZone = true;
    patch.zone = managedSchema.zone;
    patch.hasCpu = true;
    patch.cpu = managedSchema.cpu;
    patch.deployable = managedSchema.deployable;
    patch.hasBudget = true;
    patch.budget = managedSchema.budget;
    patches.push_back(std::move(patch));
  }
}

// Apply only to new requests. Stored and adopted clusters retain their own shape.
static inline bool mothershipPrepareNewCloudBrainSchema(
    MothershipProdigyCluster& cluster, bool hasBrainCount, const String& brainMachineSchema, String& failure)
{
  failure.clear();
  bool createsCloudSeed = cluster.deploymentMode == MothershipClusterDeploymentMode::remote &&
                          mothershipClusterProviderIsIaaS(cluster.provider);
  for (const auto& machine : cluster.machines)
  {
    if (machine.isBrain) createsCloudSeed = false;
  }
  if (!createsCloudSeed)
  {
    if (brainMachineSchema.empty()) return true;
    failure.assign("brainMachineSchema requires a new provider-created cloud Brain"_ctv);
    return false;
  }

  constexpr uint32_t brainCount = 3;
  if (hasBrainCount && cluster.nBrains != brainCount)
  {
    failure.assign("new cloud clusters require nBrains=3 including the seed"_ctv);
    return false;
  }

  auto& schemas = cluster.machineSchemas;
  auto chosen = schemas.end();
  for (auto it = schemas.begin(); it != schemas.end(); ++it)
  {
    if (!brainMachineSchema.empty() && !it->schema.equals(brainMachineSchema)) continue;
    if (it->schema.empty() || it->providerMachineType.empty() || it->budget < brainCount ||
        (it->lifetime != MachineLifetime::reserved && it->lifetime != MachineLifetime::ondemand)) continue;
    if (chosen != schemas.end())
    {
      failure.assign("multiple eligible cloud Brain schemas require a unique brainMachineSchema"_ctv);
      return false;
    }
    chosen = it;
  }
  if (chosen == schemas.end())
  {
    failure.assign("brainMachineSchema must name a reserved or ondemand machine schema with providerMachineType and budget >= 3 including the seed"_ctv);
    return false;
  }

  // The stored seed selector consumes the first funded schema, including on
  // resume. Persist the validated choice there and preserve all other budgets.
  std::rotate(schemas.begin(), chosen, chosen + 1);
  cluster.nBrains = brainCount;
  return true;
}

static inline bool mothershipSelectClusterSeedPlan(const MothershipProdigyCluster& cluster, MothershipClusterSeedPlan& plan, String *failure = nullptr)
{
  plan = {};
  if (failure)
  {
    failure->clear();
  }

  if (mothershipClusterIncludesLocalMachine(cluster))
  {
    plan.mode = MothershipClusterSeedMode::local;
    return true;
  }

  auto takeAdoptedBrain = [&](const MothershipProdigyClusterMachine& machine) -> void {
    mothershipFillAdoptedClusterMachine(machine, plan.seedMachine);
    plan.mode = MothershipClusterSeedMode::adopted;
  };

  auto takeCreatedBrain = [&](const MothershipProdigyClusterMachineSchema& managedSchema) -> void {
    plan.mode = MothershipClusterSeedMode::created;
    plan.createInstruction = {};
    plan.createInstruction.kind = managedSchema.kind;
    plan.createInstruction.lifetime = managedSchema.lifetime;
    plan.createInstruction.backing = ClusterMachineBacking::cloud;
    plan.createInstruction.cloud.schema = managedSchema.schema;
    plan.createInstruction.cloud.providerMachineType = managedSchema.providerMachineType;
    plan.createInstruction.count = 1;
    plan.createInstruction.isBrain = true;
    plan.createInstruction.region = managedSchema.region;
    plan.createInstruction.zone = managedSchema.zone;
  };

  if (cluster.deploymentMode == MothershipClusterDeploymentMode::test)
  {
    plan.mode = MothershipClusterSeedMode::created;
    plan.createInstruction = {};
    plan.createInstruction.kind = cluster.machineSchemas.empty() ? MachineConfig::MachineKind::vm : cluster.machineSchemas[0].kind;
    plan.createInstruction.lifetime = MachineLifetime::reserved;
    plan.createInstruction.backing = ClusterMachineBacking::owned;
    if (cluster.machineSchemas.empty() == false)
    {
      plan.createInstruction.cloud.schema = cluster.machineSchemas[0].schema;
    }
    plan.createInstruction.count = 1;
    plan.createInstruction.isBrain = true;
    return true;
  }

  if (cluster.deploymentMode == MothershipClusterDeploymentMode::local)
  {
    for (const MothershipProdigyClusterMachine& machine : cluster.machines)
    {
      if (machine.isBrain)
      {
        takeAdoptedBrain(machine);
        return true;
      }
    }

    if (failure)
    {
      failure->assign("local clusters without includeLocalMachine require at least one adopted brain machine"_ctv);
    }
    return false;
  }

  for (const MothershipProdigyClusterMachine& machine : cluster.machines)
  {
    if (machine.isBrain)
    {
      takeAdoptedBrain(machine);
      return true;
    }
  }

  for (const MothershipProdigyClusterMachineSchema& managedSchema : cluster.machineSchemas)
  {
    if (managedSchema.budget > 0)
    {
      takeCreatedBrain(managedSchema);
      return true;
    }
  }

  if (failure)
  {
    failure->assign("cluster requires a brain seed machine"_ctv);
  }
  return false;
}

static inline void mothershipBuildSeedTopology(const ClusterMachine& seedMachine, ClusterTopology& topology)
{
  topology = {};
  topology.machines.push_back(seedMachine);
}

static inline void mothershipProvisionCreatedSeedMachine(
    CoroutineStack *coro,
    const MothershipProdigyCluster& cluster,
    const CreateMachinesInstruction& instruction,
    BrainIaaS& iaas,
    ClusterMachine& seedMachine,
    bool& provisioned,
    BrainIaaSMachineProvisioningProgressSink *progressSink = nullptr,
    ProdigyTimingAttribution *timingAttribution = nullptr,
    String *failure = nullptr,
    bool preserveSnapshotsOnFailure = false)
{
  provisioned = false;
  seedMachine = {};
  if (failure)
  {
    failure->clear();
  }
#if PRODIGY_ENABLE_CREATE_TIMING_ATTRIBUTION
  uint64_t stageStartNs = Time::now<TimeResolution::ns>();
  uint64_t providerWaitNs = 0;
#endif

  auto finalizeTiming = [&]() -> void {

#if PRODIGY_ENABLE_CREATE_TIMING_ATTRIBUTION
    if (timingAttribution != nullptr)
    {
      prodigyFinalizeTimingAttribution(Time::now<TimeResolution::ns>() - stageStartNs, providerWaitNs, *timingAttribution);
    }
#else
    (void)timingAttribution;
#endif
  };

  if (coro == nullptr)
  {
    if (failure)
    {
      failure->assign("created seed machine coroutine required"_ctv);
    }
    finalizeTiming();
    co_return;
  }

  if (instruction.backing != ClusterMachineBacking::cloud)
  {
    if (failure)
    {
      failure->assign("created seed machine currently requires backing=cloud"_ctv);
    }
    finalizeTiming();
    co_return;
  }

  String schemaKey = {};
  if (instruction.cloud.schema.size() > 0)
  {
    schemaKey.assign(instruction.cloud.schema);
  }
  else
  {
    if (failure)
    {
      failure->assign("created seed machine requires cloud.schema"_ctv);
    }
    finalizeTiming();
    co_return;
  }

  const MothershipProdigyClusterMachineSchema *managedSchema = nullptr;
  for (const MothershipProdigyClusterMachineSchema& candidate : cluster.machineSchemas)
  {
    if (candidate.schema.equals(schemaKey))
    {
      managedSchema = &candidate;
      break;
    }
  }

  if (managedSchema == nullptr)
  {
    if (failure)
    {
      failure->snprintf<"unknown machine schema '{}'"_ctv>(schemaKey);
    }
    finalizeTiming();
    co_return;
  }

  if (instruction.kind != managedSchema->kind)
  {
    if (failure)
    {
      failure->snprintf<"created machine kind mismatch for schema '{}'"_ctv>(schemaKey);
    }
    finalizeTiming();
    co_return;
  }

  if (iaas.supports(managedSchema->kind) == false)
  {
    if (failure)
    {
      failure->snprintf<"current runtime environment does not support machine kind for schema '{}'"_ctv>(schemaKey);
    }
    finalizeTiming();
    co_return;
  }

  if (iaas.supportsAutoProvision() == false)
  {
    if (failure)
    {
      failure->assign("current runtime environment does not support automatic machine provisioning"_ctv);
    }
    finalizeTiming();
    co_return;
  }

  iaas.configureBootstrapSSHAccess(cluster.bootstrapSshUser, cluster.bootstrapSshKeyPackage, cluster.bootstrapSshHostKeyPackage, cluster.bootstrapSshPrivateKeyPath);
  iaas.configureProvisioningProgressSink(progressSink);
  struct ProgressSinkScope final
  {
    BrainIaaS& iaas;
    ~ProgressSinkScope()
    {
      iaas.configureProvisioningProgressSink(nullptr);
    }
  } progressSinkScope {iaas};

  MachineConfig machineConfig = {};
  mothershipBuildMachineConfigFromSchema(*managedSchema, machineConfig);

  bytell_hash_set<Machine *> createdSnapshots;
  String providerError;

  iaas.configureProvisioningClusterUUID(cluster.clusterUUID);
  iaas.configureProvisioningOperationID(
      mothershipClusterSeedProvisioningOperationID(cluster.clusterUUID));
  iaas.configureProvisioningInstructionIndex(0);
#if PRODIGY_ENABLE_CREATE_TIMING_ATTRIBUTION
  uint64_t providerWaitStartNs = Time::now<TimeResolution::ns>();
#endif
  if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
        iaas.spinMachines(coro,
                          instruction.lifetime,
                          machineConfig,
                          1,
                          instruction.isBrain,
                          createdSnapshots,
                          providerError);
      }))
  {
    co_await coro->suspendAtIndex(suspendIndex);
  }
#if PRODIGY_ENABLE_CREATE_TIMING_ATTRIBUTION
  providerWaitNs += (Time::now<TimeResolution::ns>() - providerWaitStartNs);
#endif
  if (createdSnapshots.size() != 1)
  {
    if (failure)
    {
      if (providerError.size() > 0)
      {
        failure->assign(providerError);
      }
      else
      {
        failure->snprintf<"provider returned {itoa} created machines but 1 was requested"_ctv>(createdSnapshots.size());
      }
    }

    for (Machine *snapshot : createdSnapshots)
    {
      String destroyFailure;
      if (!preserveSnapshotsOnFailure)
      {
        if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
              iaas.destroyMachine(coro, snapshot->cloudID, destroyFailure);
            }))
        {
          co_await coro->suspendAtIndex(suspendIndex);
        }
      }
      if (failure && failure->empty() && destroyFailure.empty() == false)
      {
        *failure = std::move(destroyFailure);
      }
      prodigyDestroyMachineSnapshot(snapshot);
    }

    finalizeTiming();
    co_return;
  }

  Machine *snapshot = *createdSnapshots.begin();
  prodigyPopulateCreatedClusterMachineFromSnapshot(seedMachine, snapshot, instruction, machineConfig, cluster.bootstrapSshUser, cluster.bootstrapSshPrivateKeyPath, cluster.bootstrapSshHostKeyPackage.publicKeyOpenSSH, cluster.machineReservedResources);
  prodigyDestroyMachineSnapshot(snapshot);

  if (failure)
  {
    failure->clear();
  }
  finalizeTiming();
  provisioned = true;
  co_return;
}

// Precondition: the selected provider's provisioning implementation completes inline.
static inline bool mothershipProvisionCreatedSeedMachineInline(
    const MothershipProdigyCluster& cluster,
    const CreateMachinesInstruction& instruction,
    BrainIaaS& iaas,
    ClusterMachine& seedMachine,
    BrainIaaSMachineProvisioningProgressSink *progressSink = nullptr,
    ProdigyTimingAttribution *timingAttribution = nullptr,
    String *failure = nullptr)
{
  CoroutineStack coro;
  bool provisioned = false;
  mothershipProvisionCreatedSeedMachine(&coro,
                                        cluster,
                                        instruction,
                                        iaas,
                                        seedMachine,
                                        provisioned,
                                        progressSink,
                                        timingAttribution,
                                        failure);
  coro.co_consume();
  return provisioned;
}

static inline void mothershipDestroyCreatedClusterMachine(CoroutineStack *coro,
                                                          BrainIaaS& iaas,
                                                          const ClusterMachine& clusterMachine,
                                                          String& failure)
{
  failure.clear();
  if (clusterMachine.source != ClusterMachineSource::created || clusterMachine.backing != ClusterMachineBacking::cloud || clusterMachine.cloud.cloudID.size() == 0)
  {
    co_return;
  }

  if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
        iaas.destroyMachine(coro, clusterMachine.cloud.cloudID, failure);
      }))
  {
    co_await coro->suspendAtIndex(suspendIndex);
  }
}

static inline void mothershipDestroyCreatedClusterMachines(CoroutineStack *coro,
                                                           BrainIaaS& iaas,
                                                           const ClusterTopology& topology,
                                                           String& failure)
{
  failure.clear();
  Vector<String> destroyedCloudIDs;

  for (const ClusterMachine& clusterMachine : topology.machines)
  {
    if (clusterMachine.source != ClusterMachineSource::created || clusterMachine.backing != ClusterMachineBacking::cloud || clusterMachine.cloud.cloudID.size() == 0)
    {
      continue;
    }

    bool alreadyDestroyed = false;
    for (const String& cloudID : destroyedCloudIDs)
    {
      if (cloudID.equals(clusterMachine.cloud.cloudID))
      {
        alreadyDestroyed = true;
        break;
      }
    }

    if (alreadyDestroyed)
    {
      continue;
    }

    if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
          mothershipDestroyCreatedClusterMachine(coro, iaas, clusterMachine, failure);
        }))
    {
      co_await coro->suspendAtIndex(suspendIndex);
    }
    if (failure.empty() == false)
    {
      co_return;
    }
    destroyedCloudIDs.push_back(clusterMachine.cloud.cloudID);
  }
}

class MothershipClusterCreateHooks {
public:

  virtual ~MothershipClusterCreateHooks() = default;
  virtual bool prepareProviderBootstrapArtifacts(const MothershipProdigyCluster& cluster, ProdigyTimingAttribution *timingAttribution = nullptr, String *failure = nullptr) = 0;
  virtual bool resolveLocalSeedMachine(const MothershipProdigyCluster& cluster, ClusterMachine& seedMachine, String *failure = nullptr) = 0;
  virtual bool bootstrapLocalSeed(const ProdigyPersistentBootState& bootState, const ProdigyPersistentLocalBrainState *initialLocalState = nullptr, String *failure = nullptr) = 0;
  virtual bool createSeedMachine(const MothershipProdigyCluster& cluster, const CreateMachinesInstruction& instruction, ClusterMachine& seedMachine, ProdigyTimingAttribution *timingAttribution = nullptr, String *failure = nullptr) = 0;
  virtual bool destroyCreatedSeedMachine(const MothershipProdigyCluster& cluster, const ClusterMachine& seedMachine, String *failure = nullptr) = 0;
  virtual bool bootstrapRemoteSeed(const MothershipProdigyCluster& cluster, const ClusterMachine& seedMachine, const AddMachines& request, const ClusterTopology& topology, const ProdigyRuntimeEnvironmentConfig& runtimeEnvironment, const ProdigyInitialTransportCredentialProjection *initialTransportProjection = nullptr, ProdigyTimingAttribution *timingAttribution = nullptr, String *failure = nullptr) = 0;
  virtual bool configureSeedCluster(const MothershipProdigyCluster& cluster, const BrainConfig& config, String *failure = nullptr) = 0;
  // Test providers receive canonical follower bootstrap material only after
  // the seed has accepted this configuration. They then use ordinary
  // addMachines admission; the provider never changes Brain state itself.
  virtual bool addTestClusterMembers(const MothershipProdigyCluster& cluster, const ClusterTopology& seedTopology, const ProdigyRuntimeEnvironmentConfig& runtimeEnvironment, ClusterTopology& topology, ProdigyTimingAttribution *timingAttribution = nullptr, String *failure = nullptr) = 0;
  virtual bool fetchSeedTopology(const MothershipProdigyCluster& cluster, ClusterTopology& topology, String *failure = nullptr) = 0;
  virtual bool applyAddMachines(const MothershipProdigyCluster& cluster, const AddMachines& request, ClusterTopology& topology, ProdigyTimingAttribution *timingAttribution = nullptr, String *failure = nullptr) = 0;
  virtual bool upsertMachineSchemas(const MothershipProdigyCluster& cluster, const Vector<ProdigyManagedMachineSchemaPatch>& patches, ClusterTopology& topology, ProdigyTimingAttribution *timingAttribution = nullptr, String *failure = nullptr) = 0;
  // Send the cluster half of the pinned management endpoint to the master
  // over the ordinary bootstrap control path. Fails closed unless overridden.
  virtual bool configureManagementEndpoint(const MothershipProdigyCluster& cluster, const MothershipManagementEndpointConfig& config, String *failure = nullptr)
  {
    (void)cluster;
    (void)config;
    if (failure) failure->assign("management endpoint configuration is not supported by these create hooks"_ctv);
    return false;
  }
};

// Deliver a pinned management endpoint's cluster half, then wipe Mothership's
// copy of the cluster private key. A cluster without an endpoint, or whose
// cluster half was already delivered, is left unchanged.
static inline bool mothershipDeliverManagementEndpoint(MothershipProdigyCluster& cluster, MothershipClusterCreateHooks& hooks, String *failure = nullptr)
{
  if (cluster.managementEndpoint.empty() || !cluster.managementEndpoint.clusterHalfPending()) return true;
  MothershipManagementEndpointConfig config = {};
  if (!mothershipManagementEndpointValid(cluster.managementEndpoint) ||
      !mothershipManagementEndpointClusterHalf(cluster.managementEndpoint, config))
  {
    if (failure) failure->assign("pinned management endpoint is invalid"_ctv);
    return false;
  }
  const bool ok = hooks.configureManagementEndpoint(cluster, config, failure);
  config.clear();
  if (!ok) return false;
  OPENSSL_cleanse(cluster.managementEndpoint.pendingClusterStaticPrivateKey.data(), 32);
  return true;
}

// A configured cluster whose stored endpoint still holds the cluster private
// key was never confirmed by its Brain: creation stopped after the seed was
// configured and before configureManagementEndpoint was acknowledged.  Fresh
// stand-up is no longer eligible, so resume exactly that delivery.
static inline bool mothershipCanResumeManagementEndpointDelivery(const MothershipProdigyCluster& cluster,
                                                                uint128_t requestedUUID)
{
  return requestedUUID != 0 && cluster.clusterUUID == requestedUUID && cluster.environmentConfigured &&
      cluster.managementEndpoint.configured() && cluster.managementEndpoint.clusterHalfPending();
}

static inline bool mothershipResumeManagementEndpointDelivery(MothershipProdigyCluster& cluster, uint128_t requestedUUID,
                                                             MothershipClusterCreateHooks& hooks, String *failure = nullptr)
{
  if (!mothershipCanResumeManagementEndpointDelivery(cluster, requestedUUID))
  {
    if (failure) failure->assign("cluster has no unconfirmed management endpoint to resume"_ctv);
    return false;
  }
  if (mothershipDeliverManagementEndpoint(cluster, hooks, failure)) return true;
  if (failure && failure->empty()) failure->assign("cluster refused the management endpoint"_ctv);
  return false;
}

// AEGIS starts with exactly one Brain.  Resolve that Brain's stable
// bootstrap identity before minting its one-time credential projection; later
// members are admitted by the configured Brain through the ordinary lifecycle.
static inline bool mothershipBuildSeedInitialTransportCredentialMaterial(
    uint128_t clusterUUID, const ClusterMachine& seedMachine, const ClusterTopology& seedTopology,
    ProdigyPersistentLocalBrainState& localState, ClusterTopology& resolvedTopology,
    ProdigyInitialTransportCredentialProjection& output, String *failure = nullptr)
{
  localState = {};
  resolvedTopology = {};
  output = {};
  if (clusterUUID == 0 || seedTopology.machines.size() != 1 || seedMachine.isBrain == false)
  {
    if (failure) failure->assign("AEGIS bootstrap requires exactly one Brain seed"_ctv);
    return false;
  }

  localState.ownerClusterUUID = clusterUUID;
  if (prodigyBuildRemoteBootstrapTransportTLSState(seedMachine, seedTopology, localState, resolvedTopology, failure) == false ||
      resolvedTopology.machines.size() != 1 || resolvedTopology.machines[0].isBrain == false ||
      resolvedTopology.machines[0].uuid == 0 || resolvedTopology.machines[0].sameIdentityAs(seedMachine) == false ||
      localState.uuid != resolvedTopology.machines[0].uuid)
  {
    if (failure && failure->empty()) failure->assign("AEGIS bootstrap seed identity is missing or ambiguous"_ctv);
    return false;
  }

  if (!prodigyBuildInitialTransportCredentialProjection(clusterUUID, resolvedTopology, output, failure) ||
      !prodigyBuildLocalTransportCredentialState(output.authority, output.ledger, localState.uuid,
          ProdigyTransportCredentialNodeRole::brain, localState, output.committedAuthorityGeneration))
  {
    if (failure && failure->empty()) failure->assign("AEGIS bootstrap local credential projection is invalid"_ctv);
    return false;
  }
  return true;
}

static inline bool mothershipBuildRemoteSeedInitialTransportCredentialProjection(
    uint128_t clusterUUID, const ClusterMachine& seedMachine, const ClusterTopology& seedTopology,
    ProdigyInitialTransportCredentialProjection& output, String *failure = nullptr)
{
  ProdigyPersistentLocalBrainState localState = {};
  ClusterTopology resolvedTopology = {};
  return mothershipBuildSeedInitialTransportCredentialMaterial(
      clusterUUID, seedMachine, seedTopology, localState, resolvedTopology, output, failure);
}

static inline bool mothershipCanResumeVultrSeedCreation(const MothershipProdigyCluster& cluster, uint128_t requestedUUID,
                                                        const String& expectedSeedCloudID = {})
{
  if (requestedUUID == 0 || cluster.clusterUUID != requestedUUID ||
      cluster.deploymentMode != MothershipClusterDeploymentMode::remote ||
      cluster.provider != MothershipClusterProvider::vultr || cluster.environmentConfigured ||
      cluster.mothershipConnectivity.kind != MothershipConnectivityKind::ssh)
  {
    return false;
  }

  // Preserve the pre-existing provider-created seed recovery path.  Its
  // provider hook binds the caller's seed ID while creating the seed.
  if (cluster.topology.machines.empty() && cluster.machines.empty())
  {
    return true;
  }

  // A retained adopted seed is not a provider recovery.  Admit only the
  // durable, failed-before-configuration shape: one exact selected adopted
  // seed among declared machines that are all adopted.  The declared machine
  // count is the operator's choice and does not change resume safety.
  if (expectedSeedCloudID.empty() || cluster.lastRefreshFailure.empty() ||
      cluster.topology.machines.size() != 1 ||
      cluster.machines.empty() ||
      cluster.topology.machines[0].source != ClusterMachineSource::adopted ||
      cluster.topology.machines[0].cloud.cloudID != expectedSeedCloudID)
  {
    return false;
  }

  MothershipClusterSeedPlan seedPlan = {};
  if (!mothershipSelectClusterSeedPlan(cluster, seedPlan) ||
      seedPlan.mode != MothershipClusterSeedMode::adopted ||
      seedPlan.seedMachine.cloud.cloudID != expectedSeedCloudID ||
      !seedPlan.seedMachine.sameIdentityAs(cluster.topology.machines[0]))
  {
    return false;
  }

  return std::all_of(cluster.machines.begin(), cluster.machines.end(), [](const auto& machine) {
    return machine.source == MothershipClusterMachineSource::adopted && machine.uuid != 0 &&
        !machine.ssh.address.empty() && !machine.ssh.user.empty();
  });
}

// Reading the seed is possible before stand-up has configured its environment.
// Preserve the failed creation while that exact adopted seed is still alone.
static inline void mothershipApplyObservedClusterTopology(MothershipProdigyCluster& cluster,
                                                         const ClusterTopology *observed)
{
  if (observed) cluster.topology = *observed;
  if (cluster.topology.machines.size() == 1 &&
      mothershipCanResumeVultrSeedCreation(cluster, cluster.clusterUUID,
                                           cluster.topology.machines[0].cloud.cloudID)) return;
  cluster.lastRefreshFailure.clear();
}


// A failed virtual-datacenter creation is resumable only before its seed has
// become a durable cluster member.  The caller separately owns the provider
// workspace, pair-boundary, bundle, and lifecycle locks.
static inline bool mothershipCanResumeEmptyTestCreation(const MothershipProdigyCluster& cluster,
                                                        uint128_t requestedUUID)
{
  if (requestedUUID == 0 || cluster.clusterUUID != requestedUUID ||
      cluster.deploymentMode != MothershipClusterDeploymentMode::test ||
      !cluster.test.specified || cluster.test.workspaceRoot.empty() ||
      cluster.includeLocalMachine || cluster.environmentConfigured ||
      !cluster.topology.machines.empty() || !cluster.machines.empty() ||
      cluster.lastRefreshFailure.empty() ||
      cluster.mothershipConnectivity.kind != MothershipConnectivityKind::ssh) return false;
  // The record has already passed MothershipClusterRegistry normalization.  Do
  // not duplicate its configuration policy here; stand-up reuses its builders.
  return mothershipTestClusterWorkspaceRootOwned(cluster);
}

static inline bool mothershipEmptyTestCreationPathsSafe(const MothershipProdigyCluster& cluster,
                                                        String *failure = nullptr)
{
  auto reject = [&](const char *reason) { if (failure) failure->assign(reason); return false; };
  if (!mothershipCanResumeEmptyTestCreation(cluster, cluster.clusterUUID))
    return reject("test creation is not eligible for empty-workspace resume");
  auto canonicalPath = [&](const String& value, std::filesystem::path& path) {
    path = std::filesystem::path(std::string(reinterpret_cast<const char *>(value.data()), value.size()));
    return path.is_absolute() && path.lexically_normal() == path;
  };
  auto noSymlinkPrefix = [&](const std::filesystem::path& path) {
    std::filesystem::path current = path.root_path(); std::error_code error;
    for (const auto& component : path.relative_path()) {
      current /= component;
      const auto status = std::filesystem::symlink_status(current, error);
      if (error && error != std::errc::no_such_file_or_directory) return false;
      if (status.type() == std::filesystem::file_type::not_found) return true;
      if (std::filesystem::is_symlink(status)) return false;
    }
    return true;
  };
  auto emptyOwnedDirectoryOrAbsent = [&](const std::filesystem::path& path) {
    std::error_code error;
    const auto status = std::filesystem::symlink_status(path, error);
    if (error && error != std::errc::no_such_file_or_directory) return false;
    if (status.type() == std::filesystem::file_type::not_found) return true;
    if (!std::filesystem::is_directory(status) || std::filesystem::is_symlink(status)) return false;
    struct stat state = {};
    if (::lstat(path.c_str(), &state) != 0 || !S_ISDIR(state.st_mode) || state.st_uid != 0 ||
        (state.st_mode & (S_IWGRP | S_IWOTH)) != 0) return false;
    return std::filesystem::is_empty(path, error) && !error;
  };
  std::filesystem::path workspace, socket;
  String controlSocket = {};
  mothershipResolveTestClusterControlSocketPath(cluster, controlSocket);
  if (!canonicalPath(cluster.test.workspaceRoot, workspace) || !canonicalPath(controlSocket, socket) ||
      !noSymlinkPrefix(workspace) || !noSymlinkPrefix(socket.parent_path()) ||
      !emptyOwnedDirectoryOrAbsent(workspace)) return reject("test creation workspace is unsafe or not empty");
  std::error_code error;
  const auto socketStatus = std::filesystem::symlink_status(socket, error);
  if ((error && error != std::errc::no_such_file_or_directory) || socketStatus.type() != std::filesystem::file_type::not_found ||
      !emptyOwnedDirectoryOrAbsent(socket.parent_path())) return reject("test creation control socket path is unsafe or not empty");
  if (failure) failure->clear();
  return true;
}

static inline bool mothershipStandUpCluster(MothershipProdigyCluster& cluster, const MothershipProviderCredential *credential, MothershipClusterCreateHooks& hooks, MothershipClusterCreateTimingSummary *timingSummary = nullptr, String *failure = nullptr, const MothershipProviderCredential *dnsCredential = nullptr, bool preserveCreatedSeedOnFailure = false)
{
  if (failure)
  {
    failure->clear();
  }

  if (cluster.internalTransportProfile == MothershipInternalTransportProfile::aegisX25519V1 &&
      cluster.deploymentMode == MothershipClusterDeploymentMode::local &&
      !mothershipClusterIncludesLocalMachine(cluster))
  {
    if (failure) failure->assign("local AEGIS creation requires the fresh local machine as seed"_ctv);
    return false;
  }

  BrainConfig config = {};
  if (mothershipBuildClusterBrainConfig(cluster, credential, config, failure, dnsCredential) == false)
  {
    return false;
  }

  AddMachines bootstrapRequest = {};
  if (mothershipBuildClusterBootstrapRequest(cluster, bootstrapRequest, failure) == false)
  {
    return false;
  }

  MothershipClusterSeedPlan seedPlan = {};
  if (mothershipSelectClusterSeedPlan(cluster, seedPlan, failure) == false)
  {
    return false;
  }

  bool prepareProviderBootstrapArtifacts =
      cluster.deploymentMode == MothershipClusterDeploymentMode::remote && (cluster.provider == MothershipClusterProvider::gcp || cluster.provider == MothershipClusterProvider::azure);
  if (prepareProviderBootstrapArtifacts)
  {
    prepareProviderBootstrapArtifacts = false;
    for (const MothershipProdigyClusterMachineSchema& managedSchema : cluster.machineSchemas)
    {
      if (managedSchema.budget > 0)
      {
        prepareProviderBootstrapArtifacts = true;
        break;
      }
    }
  }

  if (prepareProviderBootstrapArtifacts)
  {
    String localFailure = {};
    ProdigyTimingAttribution stageTiming = {};
    if (hooks.prepareProviderBootstrapArtifacts(cluster, &stageTiming, &localFailure) == false)
    {
      if (failure)
      {
        failure->assign(localFailure);
      }
      return false;
    }

    mothershipAccumulateClusterCreateTimingStage(timingSummary, &MothershipClusterCreateTimingSummary::prepareProviderBootstrapArtifacts, stageTiming);
  }

  bool destroyCreatedSeedOnFailure = false;
  auto failWithCleanup = [&](const String& localFailure) -> bool {
    if (failure)
    {
      failure->assign(localFailure);
    }

    const char *keepFailedTestCluster = std::getenv("PRODIGY_MOTHERSHIP_KEEP_FAILED_TEST_CLUSTER");
    if (destroyCreatedSeedOnFailure && cluster.deploymentMode == MothershipClusterDeploymentMode::test && keepFailedTestCluster != nullptr &&
        (std::strcmp(keepFailedTestCluster, "1") == 0 || std::strcmp(keepFailedTestCluster, "true") == 0 || std::strcmp(keepFailedTestCluster, "TRUE") == 0 || std::strcmp(keepFailedTestCluster, "yes") == 0 || std::strcmp(keepFailedTestCluster, "YES") == 0 || std::strcmp(keepFailedTestCluster, "on") == 0 || std::strcmp(keepFailedTestCluster, "ON") == 0))
    {
      if (failure)
      {
        failure->append(" | preserved failed test cluster workspace because PRODIGY_MOTHERSHIP_KEEP_FAILED_TEST_CLUSTER is set"_ctv);
      }
      return false;
    }

    String cleanupFailure = {};
    if (destroyCreatedSeedOnFailure && !preserveCreatedSeedOnFailure && hooks.destroyCreatedSeedMachine(cluster, seedPlan.seedMachine, &cleanupFailure) == false && cleanupFailure.size() > 0)
    {
      if (failure)
      {
        failure->append(" | cleanup failure: "_ctv);
        failure->append(cleanupFailure);
      }
    }

    return false;
  };

  if (seedPlan.mode == MothershipClusterSeedMode::local)
  {
    ProdigyPersistentBootState bootState = {};
    bootState.bootstrapConfig.nodeRole = ProdigyBootstrapNodeRole::brain;
    bootState.bootstrapConfig.controlSocketPath = bootstrapRequest.controlSocketPath;
    bootState.bootstrapSshUser = bootstrapRequest.bootstrapSshUser;
    bootState.bootstrapSshKeyPackage = bootstrapRequest.bootstrapSshKeyPackage;
    bootState.bootstrapSshHostKeyPackage = bootstrapRequest.bootstrapSshHostKeyPackage;
    bootState.bootstrapSshPrivateKeyPath = bootstrapRequest.bootstrapSshPrivateKeyPath;
    prodigyOwnRuntimeEnvironmentConfig(config.runtimeEnvironment, bootState.runtimeEnvironment);

    ProdigyPersistentLocalBrainState initialLocalState = {};
    const ProdigyPersistentLocalBrainState *initialLocalStatePtr = nullptr;
    if (cluster.internalTransportProfile == MothershipInternalTransportProfile::aegisX25519V1)
    {
      ClusterMachine localSeed = {};
      ClusterTopology seedTopology = {}, resolvedTopology = {};
      ProdigyInitialTransportCredentialProjection initialTransportProjection = {};
      String localFailure = {};
      if (!hooks.resolveLocalSeedMachine(cluster, localSeed, &localFailure))
      {
        if (failure) failure->assign(localFailure);
        return false;
      }
      seedTopology.machines.push_back(localSeed);
      if (!mothershipBuildSeedInitialTransportCredentialMaterial(
              cluster.clusterUUID, localSeed, seedTopology, initialLocalState,
              resolvedTopology, initialTransportProjection, &localFailure))
      {
        if (failure) failure->assign(localFailure);
        return false;
      }
      bootState.initialTopology = resolvedTopology;
      cluster.topology = resolvedTopology;
      initialLocalStatePtr = &initialLocalState;
    }

    if (hooks.bootstrapLocalSeed(bootState, initialLocalStatePtr, failure) == false)
    {
      return false;
    }
  }
  else
  {
    if (seedPlan.mode == MothershipClusterSeedMode::created)
    {
      String localFailure;
      ProdigyTimingAttribution stageTiming = {};
      if (hooks.createSeedMachine(cluster, seedPlan.createInstruction, seedPlan.seedMachine, &stageTiming, &localFailure) == false)
      {
        return failWithCleanup(localFailure);
      }

      mothershipAccumulateClusterCreateTimingStage(timingSummary, &MothershipClusterCreateTimingSummary::createSeedMachine, stageTiming);
      destroyCreatedSeedOnFailure = true;
    }

    ClusterTopology seedTopology = {};
    mothershipBuildSeedTopology(seedPlan.seedMachine, seedTopology);
    cluster.topology = seedTopology;

    String localFailure;
    ProdigyInitialTransportCredentialProjection initialTransportProjection = {};
    const ProdigyInitialTransportCredentialProjection *initialTransportProjectionPtr = nullptr;
    // The test provider builds the complete virtual-machine credential cohort
    // in bootstrapRemoteSeed after it assigns the machines their real UUIDs.
    if (cluster.internalTransportProfile == MothershipInternalTransportProfile::aegisX25519V1 &&
        cluster.deploymentMode != MothershipClusterDeploymentMode::test)
    {
      if (cluster.deploymentMode != MothershipClusterDeploymentMode::remote ||
          mothershipBuildRemoteSeedInitialTransportCredentialProjection(
              cluster.clusterUUID, seedPlan.seedMachine, seedTopology, initialTransportProjection, &localFailure) == false)
      {
        return failWithCleanup(localFailure.empty() ? "remote AEGIS bootstrap projection unavailable"_ctv : localFailure);
      }
      initialTransportProjectionPtr = &initialTransportProjection;
    }

    ProdigyRuntimeEnvironmentConfig bootstrapRuntimeEnvironment = {};
    mothershipBuildSeedBootstrapRuntimeEnvironment(config.runtimeEnvironment, bootstrapRuntimeEnvironment);

    ProdigyTimingAttribution stageTiming = {};
    if (hooks.bootstrapRemoteSeed(cluster, seedPlan.seedMachine, bootstrapRequest, seedTopology, bootstrapRuntimeEnvironment, initialTransportProjectionPtr, &stageTiming, &localFailure) == false)
    {
      return failWithCleanup(localFailure);
    }

    mothershipAccumulateClusterCreateTimingStage(timingSummary, &MothershipClusterCreateTimingSummary::bootstrapRemoteSeed, stageTiming);
  }

  bool deferProviderCredentialUntilAfterTopology =
      seedPlan.mode != MothershipClusterSeedMode::local && config.runtimeEnvironment.providerCredentialMaterial.size() > 0;
  {
    // The seed must always receive cluster identity and scheduler/runtime
    // defaults first. Remote managed machine schemas are applied only after
    // manual membership changes so the seed does not over-provision before
    // adopted brains are attached.
    BrainConfig initialConfig = config;
    if (deferProviderCredentialUntilAfterTopology)
    {
      initialConfig.runtimeEnvironment.providerCredentialMaterial.reset();
    }
    String localFailure;
#if PRODIGY_ENABLE_CREATE_TIMING_ATTRIBUTION
    uint64_t stageStartNs = Time::now<TimeResolution::ns>();
#endif
    if (hooks.configureSeedCluster(cluster, initialConfig, &localFailure) == false)
    {
      return failWithCleanup(localFailure);
    }

    ProdigyTimingAttribution stageTiming = {};
#if PRODIGY_ENABLE_CREATE_TIMING_ATTRIBUTION
    prodigyFinalizeTimingAttribution(Time::now<TimeResolution::ns>() - stageStartNs, 0, stageTiming);
#endif
    mothershipAccumulateClusterCreateTimingStage(timingSummary, &MothershipClusterCreateTimingSummary::configureSeedCluster, stageTiming);

    if (deferProviderCredentialUntilAfterTopology == false)
    {
      cluster.environmentConfigured = config.runtimeEnvironment.configured();
    }
  }

  ClusterTopology currentTopology = cluster.topology;
  if (cluster.deploymentMode == MothershipClusterDeploymentMode::test && cluster.test.initialMachineCount() > 1)
  {
    ClusterTopology expandedTopology = {};
    String localFailure = {};
    // The bootstrap input may still contain a zero UUID: only the configured
    // seed can report the identity actually installed in its TLS/boot state.
#if PRODIGY_ENABLE_CREATE_TIMING_ATTRIBUTION
    uint64_t seedFetchStartNs = Time::now<TimeResolution::ns>();
#endif
    if (hooks.fetchSeedTopology(cluster, currentTopology, &localFailure) == false)
    {
      return failWithCleanup(localFailure);
    }
    if (currentTopology.machines.size() != 1 || currentTopology.machines[0].uuid == 0 ||
        currentTopology.machines[0].isBrain == false)
    {
      return failWithCleanup("test cluster configured seed has no unique Brain identity"_ctv);
    }
    ProdigyTimingAttribution seedFetchTiming = {};
#if PRODIGY_ENABLE_CREATE_TIMING_ATTRIBUTION
    prodigyFinalizeTimingAttribution(Time::now<TimeResolution::ns>() - seedFetchStartNs, 0, seedFetchTiming);
#endif
    mothershipAccumulateClusterCreateTimingStage(timingSummary, &MothershipClusterCreateTimingSummary::fetchSeedTopology,
                                               seedFetchTiming);
    ProdigyTimingAttribution stageTiming = {};
    if (hooks.addTestClusterMembers(cluster, currentTopology, config.runtimeEnvironment, expandedTopology, &stageTiming, &localFailure) == false)
    {
      return failWithCleanup(localFailure);
    }
    currentTopology = std::move(expandedTopology);
    cluster.topology = currentTopology;
    mothershipAccumulateClusterCreateTimingStage(timingSummary, &MothershipClusterCreateTimingSummary::applyAddMachines, stageTiming);
  }
  bool requiresExplicitSeedTopologyFetch =
      cluster.deploymentMode != MothershipClusterDeploymentMode::remote || cluster.machines.empty() == false;
  if (requiresExplicitSeedTopologyFetch)
  {
    String localFailure;
#if PRODIGY_ENABLE_CREATE_TIMING_ATTRIBUTION
    uint64_t stageStartNs = Time::now<TimeResolution::ns>();
#endif
    bool fetched = false;
    uint32_t attempts = cluster.deploymentMode == MothershipClusterDeploymentMode::test ? 600 : 1;
    for (uint32_t attempt = 0; attempt < attempts; ++attempt)
    {
      if (hooks.fetchSeedTopology(cluster, currentTopology, &localFailure) == false)
      {
        return failWithCleanup(localFailure);
      }
      if (cluster.deploymentMode != MothershipClusterDeploymentMode::test ||
          mothershipTestClusterTopologyReady(currentTopology, cluster.test.initialMachineCount(), cluster.nBrains))
      {
        fetched = true;
        break;
      }
      ::usleep(100'000);
    }
    if (fetched == false)
    {
      localFailure.snprintf<"test cluster topology did not become ready expectedMachines={itoa} gotMachines={itoa} expectedBrains={itoa} gotBrains={itoa} readyMachines={itoa}"_ctv>(
          uint64_t(cluster.test.initialMachineCount()),
          uint64_t(currentTopology.machines.size()),
          uint64_t(cluster.nBrains),
          uint64_t(clusterTopologyBrainCount(currentTopology)),
          uint64_t(mothershipClusterTopologyMachinesWithReadyResources(currentTopology)));
      mothershipAppendTestClusterTopologyReadinessDiagnostic(currentTopology, localFailure);
      return failWithCleanup(localFailure);
    }

    ProdigyTimingAttribution stageTiming = {};
#if PRODIGY_ENABLE_CREATE_TIMING_ATTRIBUTION
    prodigyFinalizeTimingAttribution(Time::now<TimeResolution::ns>() - stageStartNs, 0, stageTiming);
#endif
    mothershipAccumulateClusterCreateTimingStage(timingSummary, &MothershipClusterCreateTimingSummary::fetchSeedTopology, stageTiming);
  }

  cluster.topology = currentTopology;

  if (cluster.deploymentMode != MothershipClusterDeploymentMode::test)
  {
    AddMachines request = {};
    if (mothershipBuildClusterAddMachinesRequest(cluster, currentTopology, request, failure) == false)
    {
      return false;
    }

    if (request.adoptedMachines.empty() == false || request.readyMachines.empty() == false || request.removedMachines.empty() == false)
    {
      ClusterTopology finalTopology = {};
      String localFailure;
      ProdigyTimingAttribution stageTiming = {};
      if (hooks.applyAddMachines(cluster, request, finalTopology, &stageTiming, &localFailure) == false)
      {
        return failWithCleanup(localFailure);
      }

      cluster.topology = finalTopology;
      mothershipAccumulateClusterCreateTimingStage(timingSummary, &MothershipClusterCreateTimingSummary::applyAddMachines, stageTiming);
    }
  }

  if (cluster.deploymentMode == MothershipClusterDeploymentMode::test &&
      mothershipTestClusterTopologyReady(cluster.topology, cluster.test.initialMachineCount(), cluster.nBrains) == false)
  {
    String localFailure = {};
    localFailure.snprintf<"test cluster topology mismatch expectedMachines={itoa} gotMachines={itoa} expectedBrains={itoa} gotBrains={itoa} readyMachines={itoa}"_ctv>(
        uint64_t(cluster.test.initialMachineCount()),
        uint64_t(cluster.topology.machines.size()),
        uint64_t(cluster.nBrains),
        uint64_t(clusterTopologyBrainCount(cluster.topology)),
        uint64_t(mothershipClusterTopologyMachinesWithReadyResources(cluster.topology)));
    return failWithCleanup(localFailure);
  }

  if (deferProviderCredentialUntilAfterTopology)
  {
    String localFailure;
#if PRODIGY_ENABLE_CREATE_TIMING_ATTRIBUTION
    uint64_t stageStartNs = Time::now<TimeResolution::ns>();
#endif
    if (hooks.configureSeedCluster(cluster, config, &localFailure) == false)
    {
      return failWithCleanup(localFailure);
    }

    ProdigyTimingAttribution stageTiming = {};
#if PRODIGY_ENABLE_CREATE_TIMING_ATTRIBUTION
    prodigyFinalizeTimingAttribution(Time::now<TimeResolution::ns>() - stageStartNs, 0, stageTiming);
#endif
    mothershipAccumulateClusterCreateTimingStage(timingSummary, &MothershipClusterCreateTimingSummary::configureSeedCluster, stageTiming);
    cluster.environmentConfigured = config.runtimeEnvironment.configured();
  }

  bool hasManagedMachineSchemas = false;
  if (cluster.deploymentMode == MothershipClusterDeploymentMode::remote)
  {
    for (const MothershipProdigyClusterMachineSchema& managedSchema : cluster.machineSchemas)
    {
      if (managedSchema.budget > 0)
      {
        hasManagedMachineSchemas = true;
        break;
      }
    }
  }

  if (hasManagedMachineSchemas)
  {
    Vector<ProdigyManagedMachineSchemaPatch> patches = {};
    mothershipBuildMachineSchemaPatches(cluster, patches);

    ClusterTopology finalTopology = {};
    String localFailure;
    ProdigyTimingAttribution stageTiming = {};
    if (hooks.upsertMachineSchemas(cluster, patches, finalTopology, &stageTiming, &localFailure) == false)
    {
      return failWithCleanup(localFailure);
    }

    cluster.topology = finalTopology;
    mothershipAccumulateClusterCreateTimingStage(timingSummary, &MothershipClusterCreateTimingSummary::upsertMachineSchemas, stageTiming);
  }

  {
    String localFailure;
    if (mothershipDeliverManagementEndpoint(cluster, hooks, &localFailure) == false)
    {
      if (localFailure.empty()) localFailure.assign("cluster refused the management endpoint"_ctv);
      return failWithCleanup(localFailure);
    }
  }

  return true;
}

static inline bool mothershipRestartTestClusterToDesiredShape(
    const MothershipProdigyCluster& currentCluster,
    MothershipProdigyCluster& desiredCluster,
    const ClusterTopology& currentTopology,
    MothershipClusterCreateHooks& hooks,
    bool& changed,
    String *failure = nullptr,
    const MothershipProviderCredential *dnsCredential = nullptr)
{
  changed = false;
  if (failure)
  {
    failure->clear();
  }

  uint32_t runtimeBrains = clusterTopologyBrainCount(currentTopology);
  if (currentTopology.machines.size() == desiredCluster.test.initialMachineCount() && runtimeBrains == desiredCluster.nBrains)
  {
    desiredCluster.topology = currentTopology;
    return true;
  }

  String localFailure = {};
  if (currentTopology.machines.empty() || hooks.destroyCreatedSeedMachine(currentCluster, currentTopology.machines[0], &localFailure) == false)
  {
    if (failure)
    {
      failure->assign(localFailure);
    }
    return false;
  }

  if (mothershipStandUpCluster(desiredCluster, nullptr, hooks, nullptr, &localFailure, dnsCredential) == false)
  {
    if (failure)
    {
      failure->assign(localFailure);
    }
    return false;
  }

  changed = true;
  if (failure)
  {
    failure->clear();
  }
  return true;
}
