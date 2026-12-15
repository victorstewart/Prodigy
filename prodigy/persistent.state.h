#pragma once


#include <algorithm>
#include <limits.h>
#include <cstring>
#include <memory>
#include <optional>

#include <networking/includes.h>
#include <types/types.containers.h>
#include <databases/embedded/tidesdb.h>
#include <prodigy/private.tidesdb.h>
#include <prodigy/bootstrap.config.h>
#include <prodigy/mothership/mothership.cluster.types.h>
#include <prodigy/runtime.environment.h>
#include <prodigy/transport.tls.h>
#include <prodigy/types.h>
#include <prodigy/brain/authority.enrollment.h>
#include <prodigy/container.retirement.h>
#include <prodigy/stateful.serving.authority.h>
#include <prodigy/brain/metric.checkpoint.h>
#include <services/base64.h>
#include <services/random.h>

// Exact live Neuron state captured by Mothership before an interrupted
// sole-Brain replacement. ContainerPlan remains the wire/domain owner.
class ProdigyLocalContainerCheckpoint {
public:
  uint128_t machineUUID = 0;
  uint8_t datacenterFragment = 0;
  uint32_t machineFragment = 0;
  Vector<ContainerPlan> plans;
};

template <typename S>
static void serialize(S&& serializer, ProdigyLocalContainerCheckpoint& checkpoint)
{
  serializer.value16b(checkpoint.machineUUID);
  serializer.value1b(checkpoint.datacenterFragment);
  serializer.value4b(checkpoint.machineFragment);
  serializer.container(checkpoint.plans, 4096);
}

// A sole-Brain legacy bootstrap has no incomplete update from which the
// successor can recover the remote worker cohort. Mothership captures this
// typed envelope from the frozen authority instead. It remains inside the
// existing one-shot checkpoint field so the durable consumed witness binds
// the mode, source snapshot, and cohort through the checkpoint digest.
class ProdigyLegacyControllerBootstrapCheckpoint {
public:
  // V2 adds immutable provenance for a bootstrap which starts from a source
  // that Mothership has already inverse-restored. V3 binds the exact raw
  // public/secret authority records. Keep V1/V2 decodable: these
  // fields are deliberately a versioned tail rather than a second checkpoint
  // format.
  static constexpr uint8_t version = 3;

  uint8_t protocolVersion = version;
  ProdigyLocalContainerCheckpoint local;
  Vector<uint128_t> workerMachineUUIDs;
  String sourceBundleSHA256;
  String sourceSnapshotSHA256;
  uint64_t masterAuthorityGeneration = 0;
  uint128_t sourceRestoreOperationID = 0;
  uint128_t restoredSourceOperationID = 0;
  String restoredSuccessorBundleSHA256;
  String sourceAuthorityRecordsSHA256;
};

template <typename S>
static void serialize(S&& serializer, ProdigyLegacyControllerBootstrapCheckpoint& checkpoint)
{
  serializer.value1b(checkpoint.protocolVersion);
  serializer.object(checkpoint.local);
  serializer.container(checkpoint.workerMachineUUIDs, 4096,
      [](auto& nested, uint128_t& uuid) { nested.value16b(uuid); });
  serializer.text1b(checkpoint.sourceBundleSHA256, 64);
  serializer.text1b(checkpoint.sourceSnapshotSHA256, 64);
  serializer.value8b(checkpoint.masterAuthorityGeneration);
  if (checkpoint.protocolVersion >= 2)
  {
    serializer.value16b(checkpoint.sourceRestoreOperationID);
    serializer.value16b(checkpoint.restoredSourceOperationID);
    serializer.text1b(checkpoint.restoredSuccessorBundleSHA256, 64);
  }
  if (checkpoint.protocolVersion >= 3)
  {
    serializer.text1b(checkpoint.sourceAuthorityRecordsSHA256, 64);
  }
}

static inline const String& prodigyLegacyControllerBootstrapSourceAuthoritySHA256(
    const ProdigyLegacyControllerBootstrapCheckpoint& checkpoint)
{
  return checkpoint.protocolVersion >= 3 ? checkpoint.sourceAuthorityRecordsSHA256 :
                                           checkpoint.sourceSnapshotSHA256;
}

enum class ProdigyBootstrapBundleSupersessionMode : uint8_t {
  incompleteUpdate = 1,
  legacyControllerBootstrap = 2
};

// First release that can consume the frozen-authority checkpoint in generic
// recovery. Older readers must never be installed with this boot input.
inline constexpr uint64_t ProdigyAuthenticatedSupersessionCheckpointMinimumVersion = 70;

class ProdigyBootstrapBundleSupersessionReceipt {
public:

  // Input-only boot receipt. Mothership supplies it on replacement startup;
  // accepted state is committed through the existing brain snapshot.
  ProdigyBootstrapBundleSupersessionMode mode =
      ProdigyBootstrapBundleSupersessionMode::incompleteUpdate;
  uint128_t operationID = 0;
  uint128_t clusterUUID = 0;
  String expectedIncompleteWorkerBundleSHA256;
  String successorBundleSHA256;
  String targetControlSocketPath;
  String localContainerCheckpoint;
  String localContainerCheckpointSHA256;
  bool authenticatedSourceCheckpoint = false;

  bool present(void) const { return operationID != 0; }
};

static inline bool prodigyParseCanonicalHex128(const String& text, uint128_t& result)
{
  if (text.size() < 3 || text[0] != '0' || text[1] != 'x' || text.size() > 34) return false;
  uint128_t value = 0;
  for (uint64_t i = 2; i < text.size(); i += 1)
  {
    const char c = text[i];
    uint8_t digit = 0;
    if (c >= '0' && c <= '9') digit = uint8_t(c - '0');
    else if (c >= 'a' && c <= 'f') digit = uint8_t(c - 'a' + 10);
    else return false;
    value = (value << 4) | digit;
  }
  if (value == 0) return false;
  String canonical = {};
  canonical.assignItoh(value);
  if (canonical.equals(text) == false) return false;
  result = value;
  return true;
}

static inline bool prodigySHA256HexIsCanonical(const String& value)
{
  if (value.size() != 64) return false;
  for (uint64_t i = 0; i < value.size(); i += 1)
  {
    const char c = value[i];
    if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) continue;
    return false;
  }
  return true;
}

class ProdigyPersistentBootState {
public:

  ProdigyBootstrapConfig bootstrapConfig;
  String bootstrapSshUser;
  Vault::SSHKeyPackage bootstrapSshKeyPackage;
  Vault::SSHKeyPackage bootstrapSshHostKeyPackage;
  String bootstrapSshPrivateKeyPath;
  ProdigyRuntimeEnvironmentConfig runtimeEnvironment;
  ClusterTopology initialTopology; // boot-only authoritative topology for first start before any brain snapshot exists
  ProdigyBootstrapBundleSupersessionReceipt bootstrapBundleSupersession; // input-only; excluded from binary boot persistence

  bool operator==(const ProdigyPersistentBootState& other) const
  {
    return bootstrapConfig == other.bootstrapConfig && bootstrapSshUser.equals(other.bootstrapSshUser) && bootstrapSshKeyPackage == other.bootstrapSshKeyPackage && bootstrapSshHostKeyPackage == other.bootstrapSshHostKeyPackage && bootstrapSshPrivateKeyPath.equals(other.bootstrapSshPrivateKeyPath) && runtimeEnvironment == other.runtimeEnvironment && initialTopology == other.initialTopology;
  }

  bool operator!=(const ProdigyPersistentBootState& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyPersistentBootState& state)
{
  serializer.object(state.bootstrapConfig);
  serializer.text1b(state.bootstrapSshUser, UINT32_MAX);
  serializer.object(state.bootstrapSshKeyPackage);
  serializer.object(state.bootstrapSshHostKeyPackage);
  serializer.text1b(state.bootstrapSshPrivateKeyPath, UINT32_MAX);
  serializer.object(state.runtimeEnvironment);
  serializer.object(state.initialTopology);
}

static inline bool prodigyPersistentBootStateSSHKeyPackageConfigured(const Vault::SSHKeyPackage& package)
{
  return package.privateKeyOpenSSH.size() > 0 || package.publicKeyOpenSSH.size() > 0;
}

static inline bool parseProdigyPersistentSSHKeyPackageJSONElement(
    simdjson::dom::element value,
    const char *fieldName,
    Vault::SSHKeyPackage& package,
    String *failure = nullptr)
{
  if (value.type() != simdjson::dom::element_type::OBJECT)
  {
    if (failure)
    {
      failure->snprintf<"{} requires object"_ctv>(String(fieldName));
    }
    return false;
  }

  Vault::SSHKeyPackage parsed = {};
  for (auto field : value.get_object())
  {
    String key = {};
    key.setInvariant(field.key.data(), field.key.size());

    if (key.equal("privateKeyOpenSSH"_ctv))
    {
      if (field.value.type() != simdjson::dom::element_type::STRING)
      {
        if (failure)
        {
          failure->snprintf<"{}.privateKeyOpenSSH requires string"_ctv>(String(fieldName));
        }
        return false;
      }

      parsed.privateKeyOpenSSH.assign(field.value.get_c_str());
    }
    else if (key.equal("publicKeyOpenSSH"_ctv))
    {
      if (field.value.type() != simdjson::dom::element_type::STRING)
      {
        if (failure)
        {
          failure->snprintf<"{}.publicKeyOpenSSH requires string"_ctv>(String(fieldName));
        }
        return false;
      }

      parsed.publicKeyOpenSSH.assign(field.value.get_c_str());
    }
    else
    {
      if (failure)
      {
        failure->snprintf<"invalid {} field"_ctv>(String(fieldName));
      }
      return false;
    }
  }

  if (prodigyPersistentBootStateSSHKeyPackageConfigured(parsed) && Vault::validateSSHKeyPackageEd25519(parsed, failure) == false)
  {
    return false;
  }

  package = std::move(parsed);
  return true;
}

static inline void renderProdigyPersistentSSHKeyPackageJSON(const Vault::SSHKeyPackage& package, String& json, bool redactPrivateKeyMaterial = false)
{
  json.append("{\"privateKeyOpenSSH\":"_ctv);
  if (redactPrivateKeyMaterial && package.privateKeyOpenSSH.size() > 0)
  {
    String redacted = {};
    redacted.assign("[redacted]"_ctv);
    appendEscapedJSONString(json, redacted);
  }
  else
  {
    appendEscapedJSONString(json, package.privateKeyOpenSSH);
  }
  json.append(",\"publicKeyOpenSSH\":"_ctv);
  appendEscapedJSONString(json, package.publicKeyOpenSSH);
  json.append("}"_ctv);
}

static inline void prodigyBackfillBrainConfigSSHFromBootState(const ProdigyPersistentBootState& state, BrainConfig& config)
{
  if (config.bootstrapSshUser.size() == 0 && state.bootstrapSshUser.size() > 0)
  {
    config.bootstrapSshUser = state.bootstrapSshUser;
  }

  if (prodigyPersistentBootStateSSHKeyPackageConfigured(config.bootstrapSshKeyPackage) == false && prodigyPersistentBootStateSSHKeyPackageConfigured(state.bootstrapSshKeyPackage))
  {
    config.bootstrapSshKeyPackage = state.bootstrapSshKeyPackage;
  }

  if (prodigyPersistentBootStateSSHKeyPackageConfigured(config.bootstrapSshHostKeyPackage) == false && prodigyPersistentBootStateSSHKeyPackageConfigured(state.bootstrapSshHostKeyPackage))
  {
    config.bootstrapSshHostKeyPackage = state.bootstrapSshHostKeyPackage;
  }

  if (config.bootstrapSshPrivateKeyPath.size() == 0 && state.bootstrapSshPrivateKeyPath.size() > 0)
  {
    config.bootstrapSshPrivateKeyPath = state.bootstrapSshPrivateKeyPath;
  }
}

static inline bool prodigyResolveInitialTopologyFromBootState(const ProdigyPersistentBootState& state, ClusterTopology& topology)
{
  topology = {};
  if (state.initialTopology.machines.empty())
  {
    return false;
  }

  topology = state.initialTopology;
  return true;
}

static inline uint32_t prodigyResolveStartupClusterNodeCount(
    const ProdigyPersistentBootState& state,
    const ProdigyBootstrapConfig& effectiveBootstrapConfig)
{
  if (state.initialTopology.machines.empty() == false)
  {
    return uint32_t(state.initialTopology.machines.size());
  }

  if (effectiveBootstrapConfig.bootstrapPeers.empty() == false)
  {
    return uint32_t(effectiveBootstrapConfig.bootstrapPeers.size()) + 1;
  }

  return 1;
}

static inline bool prodigyStartupRequiresTransportTLS(
    const ProdigyPersistentBootState& state,
    const ProdigyBootstrapConfig& effectiveBootstrapConfig)
{
  return prodigyResolveStartupClusterNodeCount(state, effectiveBootstrapConfig) > 1;
}

class ProdigyPersistentBrainSnapshot {
public:

  Vector<ProdigyBootstrapConfig::BootstrapPeer> brainPeers;
  ClusterTopology topology;
  BrainConfig brainConfig;
  ProdigyPersistentMasterAuthorityPackage masterAuthority;
  Vector<ProdigyMetricSample> metricSamples;
  // Live snapshots retain an immutable generation without flattening history
  // on the Ring. The existing persistence worker serializes this view using
  // the same flat metric vector schema as snapshots loaded from disk.
  std::shared_ptr<const MetricsStore::Snapshot> metricCapture;
  // Only the local stored record carries this voter's enrollment.
  ProdigyAuthorityEnrollment authorityEnrollment;
};

static inline void prodigyReplaceCachedBrainSnapshot(
    ProdigyPersistentBrainSnapshot& target,
    ProdigyPersistentBrainSnapshot&& replacement)
{
  // Cached runtime snapshots should take ownership of the freshly built
  // snapshot without routing large deployment/state maps back through
  // assignment on an already-populated cache object.
  std::destroy_at(std::addressof(target));
  std::construct_at(std::addressof(target), std::move(replacement));
}

template <typename S>
static void serialize(S&& serializer, ProdigyPersistentBrainSnapshot& snapshot)
{
  serializer.container(snapshot.brainPeers, UINT32_MAX);
  serializer.object(snapshot.topology);
  serializer.object(snapshot.brainConfig);
  serializer.object(snapshot.masterAuthority);
  if constexpr (requires { serializer.frozenMetricSamples(snapshot.metricSamples, snapshot.metricCapture); })
  {
    serializer.frozenMetricSamples(snapshot.metricSamples, snapshot.metricCapture);
  }
  else if constexpr (ProdigyPersistentSerializerIsWriter<std::remove_cvref_t<S>>::value)
  {
    if (snapshot.metricCapture)
    {
      Vector<ProdigyMetricSample> samples;
      snapshot.metricCapture->exportSamples(samples);
      serializer.container(samples, UINT32_MAX);
    }
    else serializer.container(snapshot.metricSamples, UINT32_MAX);
  }
  else
  {
    snapshot.metricCapture.reset();
    serializer.container(snapshot.metricSamples, UINT32_MAX);
  }
}

static inline const char *defaultProdigyPersistentStateDBPath(void)
{
  return "/var/lib/prodigy/state";
}

class ProdigyPersistentLocalBrainState {
public:

  uint128_t uuid = 0;
  uint128_t ownerClusterUUID = 0;
  ProdigyTransportTLSMaterial transportTLS;
  ProdigyTransportCredentialBootstrap transportCredentials;
  // Authenticated provisioning seeds this only on Brain machines. Subsequent
  // authority changes are owned by the replicated master-authority package.
  ProdigyTransportCredentialAuthorityRoot transportCredentialAuthorityRoot;
  ProdigyTransportCredentialLifecycleProjection transportCredentialLifecycleProjection;

  bool transportTLSConfigured(void) const
  {
    return uuid != 0 && transportTLS.configured();
  }

  bool canMintTransportTLS(void) const
  {
    return uuid != 0 && transportTLS.canMintForCluster();
  }
};

static inline bool prodigyLocalTransportCredentialStateValid(
    const ProdigyPersistentLocalBrainState& state, bool requireSecret = true)
{
  const auto& bootstrap = state.transportCredentials;
  const auto& root = state.transportCredentialAuthorityRoot;
  const auto& projection = state.transportCredentialLifecycleProjection;
  if (!prodigyTransportCredentialLifecycleProjectionValid(projection, requireSecret)) return false;
  const bool lifecycle = projection.protocolVersion != 0;
  const auto& operation = projection.operation;
  const bool activated = lifecycle && uint8_t(operation.lifecyclePhase) >= uint8_t(ProdigyTransportCredentialLifecyclePhase::active);
  const bool revoked = activated && operation.lifecycleKind == ProdigyTransportCredentialLifecycleKind::revoke;
  const bool neuron = bootstrap.self.role == ProdigyTransportCredentialNodeRole::neuron;
  const bool terminalSelf = revoked && operation.predecessor.nodeUUID == state.uuid &&
      operation.predecessor.role == bootstrap.self.role;
  uint8_t rootBytes = 0;
  for (uint8_t byte : root.root) rootBytes |= byte;
  const bool rootEmpty = root.authorityEpoch == 0 && root.keyEpoch == 0 && root.authorityGeneration == 0 && rootBytes == 0;
  // A terminal Neuron keeps its public descriptor, with its retired secret
  // erased. Keeping enabled=true prevents an intentional fence becoming TLS.
  if (!prodigyTransportCredentialBootstrapValid(bootstrap, requireSecret && !terminalSelf)) return false;
  if (!bootstrap.enabled) return rootEmpty && !lifecycle;
  if (bootstrap.self.nodeUUID != state.uuid || bootstrap.self.clusterUUID != state.ownerClusterUUID) return false;
  if (neuron)
  {
    if (!rootEmpty) return false;
  }
  else
  {
    if (root.authorityEpoch != bootstrap.self.authorityEpoch || root.keyEpoch != bootstrap.self.keyEpoch ||
        root.authorityGeneration != bootstrap.self.rootAuthorityGeneration) return false;
    if (!requireSecret) { if (rootBytes != 0) return false; }
    else
    {
      ProdigyTransportCredentialEnrollment local;
      local.operationUUID = bootstrap.self.operationUUID;
      local.nodeUUID = state.uuid; local.clusterUUID = state.ownerClusterUUID;
      local.authorityEpoch = bootstrap.self.authorityEpoch; local.keyEpoch = bootstrap.self.keyEpoch;
      local.authorityGeneration = bootstrap.self.authorityGeneration;
      local.role = bootstrap.self.role; local.state = ProdigyTransportCredentialEnrollmentState::active;
      ProdigyTransportNodeCredential derived;
      if (!root.valid()) return false;
      if (terminalSelf)
      {
        if (!prodigyTransportNodeCredentialMatchesEnrollment(bootstrap.self, operation.predecessor) ||
            !bootstrap.self.secretIsZero()) return false;
      }
      else if (!prodigyDeriveTransportNodeCredential(root, local, derived) ||
               CRYPTO_memcmp(derived.secret, bootstrap.self.secret, sizeof(derived.secret)) != 0) return false;
    }
  }
  if (!lifecycle) return true;
  if (operation.predecessor.role == ProdigyTransportCredentialNodeRole::brain)
  {
    const auto& target = projection.target;
    if (target.self.nodeUUID != state.uuid || target.self.clusterUUID != state.ownerClusterUUID ||
        target.self.rootAuthorityGeneration != bootstrap.self.rootAuthorityGeneration ||
        (activated && projection.committedAuthorityGeneration > bootstrap.committedAuthorityGeneration)) return false;
    ProdigyTransportCredentialEnrollment localNeuron;
    if (neuron)
    {
      localNeuron.operationUUID = bootstrap.self.operationUUID; localNeuron.nodeUUID = bootstrap.self.nodeUUID;
      localNeuron.clusterUUID = bootstrap.self.clusterUUID; localNeuron.authorityEpoch = bootstrap.self.authorityEpoch;
      localNeuron.keyEpoch = bootstrap.self.keyEpoch; localNeuron.authorityGeneration = bootstrap.self.authorityGeneration;
      localNeuron.role = ProdigyTransportCredentialNodeRole::neuron;
      localNeuron.state = ProdigyTransportCredentialEnrollmentState::active;
      if (requireSecret && CRYPTO_memcmp(bootstrap.self.secret, target.self.secret, sizeof(target.self.secret)) != 0) return false;
    }
    else
    {
      uint32_t matches = 0;
      for (const auto& peer : bootstrap.authorizedPeers)
        if (peer.nodeUUID == state.uuid && peer.role == ProdigyTransportCredentialNodeRole::neuron)
        { localNeuron = peer; ++matches; }
      if (matches != 1) return false;
      ProdigyTransportNodeCredential derived;
      if (requireSecret && (!prodigyDeriveTransportNodeCredential(root, localNeuron, derived) ||
          CRYPTO_memcmp(derived.secret, target.self.secret, sizeof(derived.secret)) != 0)) return false;
    }
    if (!prodigyTransportNodeCredentialMatchesEnrollment(target.self, localNeuron)) return false;
    Vector<ProdigyTransportCredentialEnrollment> expected;
    for (const auto& peer : bootstrap.authorizedPeers)
      if (peer.role == ProdigyTransportCredentialNodeRole::brain) expected.push_back(peer);
    if (!neuron && !terminalSelf)
    {
      ProdigyTransportCredentialEnrollment self;
      self.operationUUID = bootstrap.self.operationUUID; self.nodeUUID = bootstrap.self.nodeUUID;
      self.clusterUUID = bootstrap.self.clusterUUID; self.authorityEpoch = bootstrap.self.authorityEpoch;
      self.keyEpoch = bootstrap.self.keyEpoch; self.authorityGeneration = bootstrap.self.authorityGeneration;
      self.role = ProdigyTransportCredentialNodeRole::brain; self.state = ProdigyTransportCredentialEnrollmentState::active;
      expected.push_back(self);
    }
    if (!activated)
    {
      if (std::count(expected.begin(), expected.end(), operation.predecessor) != 1) return false;
      expected.erase(std::remove(expected.begin(), expected.end(), operation.predecessor), expected.end());
      if (operation.lifecycleKind == ProdigyTransportCredentialLifecycleKind::rotate)
      {
        auto successor = operation.successor;
        successor.state = ProdigyTransportCredentialEnrollmentState::active;
        expected.push_back(successor);
      }
    }
    if (expected.size() != target.authorizedPeers.size()) return false;
    for (const auto& peer : expected)
      if (std::count(target.authorizedPeers.begin(), target.authorizedPeers.end(), peer) != 1) return false;
    return true;
  }
  if (operation.predecessor.nodeUUID != state.uuid || operation.predecessor.clusterUUID != state.ownerClusterUUID ||
      operation.predecessor.role != ProdigyTransportCredentialNodeRole::neuron ||
      operation.predecessor.authorityEpoch != bootstrap.self.authorityEpoch ||
      operation.predecessor.keyEpoch != bootstrap.self.keyEpoch ||
      operation.predecessor.authorityGeneration < bootstrap.self.rootAuthorityGeneration ||
      (activated && projection.committedAuthorityGeneration > bootstrap.committedAuthorityGeneration)) return false;
  const auto& expected = activated && !revoked ? operation.successor : operation.predecessor;
  if (neuron)
  {
    if (!prodigyTransportNodeCredentialMatchesEnrollment(bootstrap.self, expected) ||
        (revoked && !bootstrap.self.secretIsZero())) return false;
  }
  else
  {
    uint32_t matches = 0;
    for (const auto& peer : bootstrap.authorizedPeers)
      if (peer.nodeUUID == state.uuid && peer.role == ProdigyTransportCredentialNodeRole::neuron)
      {
        auto activeExpected = expected;
        activeExpected.state = ProdigyTransportCredentialEnrollmentState::active;
        if (revoked || peer != activeExpected) return false;
        ++matches;
      }
    if (matches != (revoked ? 0U : 1U)) return false;
  }
  if (!projection.target.enabled) return revoked;
  if (projection.target.self.rootAuthorityGeneration != bootstrap.self.rootAuthorityGeneration) return false;
  if (requireSecret && !neuron)
  {
    auto successor = operation.successor;
    successor.state = ProdigyTransportCredentialEnrollmentState::active;
    ProdigyTransportNodeCredential derived;
    if (!prodigyDeriveTransportNodeCredential(root, successor, derived) ||
        CRYPTO_memcmp(derived.secret, projection.target.self.secret, sizeof(derived.secret)) != 0) return false;
  }
  return !activated || !neuron ||
      CRYPTO_memcmp(bootstrap.self.secret, projection.target.self.secret, sizeof(bootstrap.self.secret)) == 0;
}

static inline bool prodigyLocalNeuronTransportCredentialRevoked(const ProdigyPersistentLocalBrainState& state)
{
  return prodigyLocalTransportCredentialStateValid(state) &&
      state.transportCredentialLifecycleProjection.protocolVersion == 1 &&
      state.transportCredentialLifecycleProjection.operation.predecessor.role == ProdigyTransportCredentialNodeRole::neuron &&
      state.transportCredentialLifecycleProjection.operation.lifecycleKind == ProdigyTransportCredentialLifecycleKind::revoke;
}

static inline bool prodigyLocalBrainTransportCredentialRevoked(const ProdigyPersistentLocalBrainState& state)
{
  const auto& projection = state.transportCredentialLifecycleProjection;
  return prodigyLocalTransportCredentialStateValid(state) && projection.protocolVersion == 1 &&
      projection.operation.predecessor.role == ProdigyTransportCredentialNodeRole::brain &&
      projection.operation.predecessor.nodeUUID == state.uuid &&
      projection.operation.lifecycleKind == ProdigyTransportCredentialLifecycleKind::revoke &&
      uint8_t(projection.operation.lifecyclePhase) >= uint8_t(ProdigyTransportCredentialLifecyclePhase::active);
}

static inline bool prodigyBuildLocalTransportCredentialState(
    const ProdigyTransportCredentialAuthorityRoot& authority,
    const Vector<ProdigyTransportCredentialEnrollment>& ledger,
    uint128_t nodeUUID, ProdigyTransportCredentialNodeRole role,
    ProdigyPersistentLocalBrainState& state,
    uint64_t committedAuthorityGeneration = 0)
{
  const ProdigyTransportCredentialEnrollment *local = nullptr;
  for (const auto& enrollment : ledger)
  {
    if (enrollment.nodeUUID == nodeUUID && enrollment.role == role &&
        enrollment.state == ProdigyTransportCredentialEnrollmentState::active)
    {
      if (local != nullptr) return false;
      local = &enrollment;
    }
  }
  if (local == nullptr || (state.uuid != 0 && state.uuid != nodeUUID) ||
      (state.ownerClusterUUID != 0 && state.ownerClusterUUID != local->clusterUUID)) return false;
  ProdigyPersistentLocalBrainState candidate = state;
  candidate.uuid = nodeUUID; candidate.ownerClusterUUID = local->clusterUUID;
  if (!prodigyBuildTransportCredentialBootstrap(authority, *local, ledger, true, candidate.transportCredentials,
      committedAuthorityGeneration)) return false;
  candidate.transportCredentialAuthorityRoot = role == ProdigyTransportCredentialNodeRole::brain ?
      authority : ProdigyTransportCredentialAuthorityRoot{};
  if (!prodigyLocalTransportCredentialStateValid(candidate)) return false;
  state = std::move(candidate);
  return true;
}

static inline void prodigyTransportCredentialBootstrapLedger(
    const ProdigyTransportCredentialBootstrap& bootstrap,
    Vector<ProdigyTransportCredentialEnrollment>& ledger, bool includeSelf = true)
{
  ledger = bootstrap.authorizedPeers;
  ProdigyTransportCredentialEnrollment self = {};
  self.operationUUID = bootstrap.self.operationUUID; self.nodeUUID = bootstrap.self.nodeUUID;
  self.clusterUUID = bootstrap.self.clusterUUID; self.authorityEpoch = bootstrap.self.authorityEpoch;
  self.keyEpoch = bootstrap.self.keyEpoch; self.authorityGeneration = bootstrap.self.authorityGeneration;
  self.role = bootstrap.self.role; self.state = ProdigyTransportCredentialEnrollmentState::active;
  if (includeSelf) ledger.push_back(self);
  std::sort(ledger.begin(), ledger.end(), [](const auto& lhs, const auto& rhs) {
    if (lhs.nodeUUID != rhs.nodeUUID) return lhs.nodeUUID < rhs.nodeUUID;
    if (lhs.role != rhs.role) return uint8_t(lhs.role) < uint8_t(rhs.role);
    return lhs.operationUUID < rhs.operationUUID;
  });
}

// A Brain host persists its Brain credential and authority root, while its
// colocated Neuron needs the separately enrolled Neuron credential derived
// from the same combined ledger. Keep that derivation in one owner so every
// local authorization check sees the same role-scoped view.
static inline bool prodigyBuildLocalNeuronTransportCredentialBootstrap(
    const ProdigyPersistentLocalBrainState& state,
    ProdigyTransportCredentialBootstrap& neuron)
{
  neuron = {};
  if (!prodigyLocalTransportCredentialStateValid(state) || !state.transportCredentials.enabled ||
      prodigyLocalNeuronTransportCredentialRevoked(state)) return false;
  if (state.transportCredentials.self.role == ProdigyTransportCredentialNodeRole::neuron)
  {
    neuron = state.transportCredentials;
    return true;
  }
  Vector<ProdigyTransportCredentialEnrollment> ledger;
  prodigyTransportCredentialBootstrapLedger(state.transportCredentials, ledger, !prodigyLocalBrainTransportCredentialRevoked(state));
  ProdigyPersistentLocalBrainState localNeuron = {};
  if (!prodigyBuildLocalTransportCredentialState(state.transportCredentialAuthorityRoot, ledger, state.uuid,
        ProdigyTransportCredentialNodeRole::neuron, localNeuron,
        state.transportCredentials.committedAuthorityGeneration)) return false;
  neuron = std::move(localNeuron.transportCredentials);
  return true;
}

// The control projection always describes the Neuron role. A Brain host's
// durable local record instead owns its separate Brain credential and root.
// Preserve that owner while updating the approved public Brain peer list.
static inline bool prodigyApplyLocalTransportCredentialPeerProjection(
    ProdigyPersistentLocalBrainState& state,
    const ProdigyTransportCredentialBootstrap& projection,
    ProdigyTransportCredentialBootstrap& resultingNeuron)
{
  if (!prodigyLocalTransportCredentialStateValid(state) || !state.transportCredentials.enabled ||
      projection.self.role != ProdigyTransportCredentialNodeRole::neuron) return false;
  auto candidate = state;
  ProdigyTransportCredentialBootstrap currentNeuron, updatedNeuron;
  const bool brainRole = state.transportCredentials.self.role == ProdigyTransportCredentialNodeRole::brain;
  const bool terminalBrain = brainRole && prodigyLocalBrainTransportCredentialRevoked(state);
  Vector<ProdigyTransportCredentialEnrollment> ledger;
  if (!prodigyBuildLocalNeuronTransportCredentialBootstrap(state, currentNeuron)) return false;
  if (brainRole) prodigyTransportCredentialBootstrapLedger(state.transportCredentials, ledger, !terminalBrain);
  if (!prodigyApplyTransportCredentialPeerProjection(currentNeuron, projection, updatedNeuron)) return false;
  if (!brainRole) candidate.transportCredentials = updatedNeuron;
  else
  {
    const ProdigyTransportCredentialEnrollment *ownBrain = nullptr;
    for (const auto& entry : ledger)
      if (entry.nodeUUID == state.uuid && entry.role == ProdigyTransportCredentialNodeRole::brain) ownBrain = &entry;
    if (terminalBrain)
    {
      if (ownBrain || std::any_of(projection.authorizedPeers.begin(), projection.authorizedPeers.end(),
          [&](const auto& entry) { return entry.nodeUUID == state.uuid; })) return false;
    }
    else if (!ownBrain || std::none_of(projection.authorizedPeers.begin(), projection.authorizedPeers.end(),
        [&](const auto& entry) { return entry == *ownBrain; })) return false;
    auto& peers = candidate.transportCredentials.authorizedPeers;
    peers.erase(std::remove_if(peers.begin(), peers.end(), [](const auto& entry) {
      return entry.role == ProdigyTransportCredentialNodeRole::brain;
    }), peers.end());
    for (const auto& entry : projection.authorizedPeers)
      if (entry.nodeUUID != state.uuid) peers.push_back(entry);
    std::sort(peers.begin(), peers.end(), [](const auto& lhs, const auto& rhs) {
      if (lhs.nodeUUID != rhs.nodeUUID) return lhs.nodeUUID < rhs.nodeUUID;
      if (lhs.role != rhs.role) return uint8_t(lhs.role) < uint8_t(rhs.role);
      return lhs.operationUUID < rhs.operationUUID;
    });
    candidate.transportCredentials.committedAuthorityGeneration = projection.committedAuthorityGeneration;
    prodigyTransportCredentialBootstrapLedger(candidate.transportCredentials, ledger, !terminalBrain);
    ProdigyPersistentLocalBrainState rebuiltNeuron;
    if (!prodigyBuildLocalTransportCredentialState(candidate.transportCredentialAuthorityRoot, ledger, candidate.uuid,
          ProdigyTransportCredentialNodeRole::neuron, rebuiltNeuron, projection.committedAuthorityGeneration) ||
        !prodigyTransportCredentialBootstrapSameProjection(rebuiltNeuron.transportCredentials, updatedNeuron) ||
        CRYPTO_memcmp(rebuiltNeuron.transportCredentials.self.secret, updatedNeuron.self.secret, sizeof(updatedNeuron.self.secret)) != 0) return false;
  }
  auto& lifecycle = candidate.transportCredentialLifecycleProjection;
  if (lifecycle.protocolVersion == 1 && lifecycle.operation.predecessor.role == ProdigyTransportCredentialNodeRole::brain)
  {
    if (uint8_t(lifecycle.operation.lifecyclePhase) < uint8_t(ProdigyTransportCredentialLifecyclePhase::active)) return false;
    lifecycle.target = updatedNeuron;
    lifecycle.committedAuthorityGeneration = projection.committedAuthorityGeneration;
  }
  if (!prodigyLocalTransportCredentialStateValid(candidate)) return false;
  state = std::move(candidate);
  resultingNeuron = std::move(updatedNeuron);
  return true;
}

static inline bool prodigyApplyLocalTransportCredentialLifecycleProjection(
    ProdigyPersistentLocalBrainState& state, const ProdigyTransportCredentialLifecycleProjection& projection,
    ProdigyTransportCredentialBootstrap& resultingNeuron, bool& revoked)
{
  resultingNeuron = {}; revoked = false;
  if (!prodigyLocalTransportCredentialStateValid(state) || !state.transportCredentials.enabled ||
      !prodigyTransportCredentialLifecycleProjectionValid(projection) || projection.protocolVersion != 1 ||
      (projection.operation.predecessor.role == ProdigyTransportCredentialNodeRole::neuron &&
       projection.operation.predecessor.nodeUUID != state.uuid) ||
      projection.operation.predecessor.clusterUUID != state.ownerClusterUUID ||
      projection.committedAuthorityGeneration < state.transportCredentials.committedAuthorityGeneration) return false;
  const auto& prior = state.transportCredentialLifecycleProjection;
  const auto& operation = projection.operation;
  const bool same = prior.protocolVersion != 0 && prior.operation.lifecycleOperationUUID == operation.lifecycleOperationUUID;
  const bool activating = uint8_t(operation.lifecyclePhase) >= uint8_t(ProdigyTransportCredentialLifecyclePhase::active);
  const bool revoking = operation.lifecycleKind == ProdigyTransportCredentialLifecycleKind::revoke;
  const bool brainCredential = operation.predecessor.role == ProdigyTransportCredentialNodeRole::brain;
  if (same)
  {
    if (!prodigyTransportCredentialLifecycleSameOperation(prior.operation, operation) ||
        uint8_t(operation.lifecyclePhase) < uint8_t(prior.operation.lifecyclePhase) ||
        operation.transitionGeneration < prior.operation.transitionGeneration ||
        projection.committedAuthorityGeneration < prior.committedAuthorityGeneration ||
        (prior.operation.activationGeneration != 0 && operation.activationGeneration != prior.operation.activationGeneration) ||
        (operation.pinnedMasterAuthorityEpoch != prior.operation.pinnedMasterAuthorityEpoch &&
         operation.transitionGeneration <= prior.operation.transitionGeneration) ||
        (prior.target.enabled && (prior.target.self.rootAuthorityGeneration != projection.target.self.rootAuthorityGeneration ||
         CRYPTO_memcmp(prior.target.self.secret, projection.target.self.secret, sizeof(prior.target.self.secret)) != 0))) return false;
    if (projection.committedAuthorityGeneration == prior.committedAuthorityGeneration &&
        (!prodigyTransportCredentialBootstrapSameProjection(prior.target, projection.target) ||
         (!(operation == prior.operation) && operation.transitionGeneration <= prior.operation.transitionGeneration))) return false;
  }
  else
  {
    if (prior.protocolVersion != 0 &&
        (uint8_t(prior.operation.lifecyclePhase) < uint8_t(ProdigyTransportCredentialLifecyclePhase::active) ||
         projection.committedAuthorityGeneration <= prior.committedAuthorityGeneration)) return false;
    ProdigyTransportCredentialBootstrap current;
    if (!prodigyBuildLocalNeuronTransportCredentialBootstrap(state, current)) return false;
    if (brainCredential)
    {
      // The future roster must first be staged durably, including revocation.
      // A phase flag alone cannot replace the recipient's current Brain set.
      auto identity = projection.target;
      identity.authorizedPeers = current.authorizedPeers;
      identity.committedAuthorityGeneration = current.committedAuthorityGeneration;
      if (activating || !prodigyTransportCredentialBootstrapSameProjection(current, identity) ||
          CRYPTO_memcmp(current.self.secret, projection.target.self.secret, sizeof(current.self.secret)) != 0) return false;
    }
    else if (!prodigyTransportNodeCredentialMatchesEnrollment(current.self, operation.predecessor) ||
             (!revoking && activating)) return false;
  }
  auto candidate = state;
  candidate.transportCredentialLifecycleProjection = {};
  const bool brainRole = state.transportCredentials.self.role == ProdigyTransportCredentialNodeRole::brain;
  if (activating)
  {
    if (brainCredential)
    {
      if (!brainRole) candidate.transportCredentials = projection.target;
      else
      {
        auto& bootstrap = candidate.transportCredentials;
        auto& peers = bootstrap.authorizedPeers;
        peers.erase(std::remove_if(peers.begin(), peers.end(), [](const auto& peer) {
          return peer.role == ProdigyTransportCredentialNodeRole::brain;
        }), peers.end());
        for (const auto& peer : projection.target.authorizedPeers)
          if (peer.nodeUUID != state.uuid) peers.push_back(peer);
        if (operation.predecessor.nodeUUID == state.uuid)
        {
          if (revoking) OPENSSL_cleanse(bootstrap.self.secret, sizeof(bootstrap.self.secret));
          else if (!prodigyDeriveTransportNodeCredential(state.transportCredentialAuthorityRoot,
              operation.successor, bootstrap.self)) return false;
        }
        std::sort(peers.begin(), peers.end(), [](const auto& lhs, const auto& rhs) {
          if (lhs.nodeUUID != rhs.nodeUUID) return lhs.nodeUUID < rhs.nodeUUID;
          if (lhs.role != rhs.role) return uint8_t(lhs.role) < uint8_t(rhs.role);
          return lhs.operationUUID < rhs.operationUUID;
        });
        bootstrap.committedAuthorityGeneration = projection.committedAuthorityGeneration;
      }
    }
    else if (!brainRole)
    {
      if (revoking)
      {
        OPENSSL_cleanse(candidate.transportCredentials.self.secret, sizeof(candidate.transportCredentials.self.secret));
        candidate.transportCredentials.committedAuthorityGeneration = projection.committedAuthorityGeneration;
      }
      else candidate.transportCredentials = projection.target;
    }
    else
    {
      Vector<ProdigyTransportCredentialEnrollment> ledger;
      prodigyTransportCredentialBootstrapLedger(candidate.transportCredentials, ledger);
      ledger.erase(std::remove_if(ledger.begin(), ledger.end(), [&](const auto& entry) {
        return entry.nodeUUID == state.uuid && entry.role == ProdigyTransportCredentialNodeRole::neuron;
      }), ledger.end());
      if (!revoking)
      {
        ledger.push_back(operation.successor);
        // The staged projection also binds the public Brain roster at cutover.
        ledger.erase(std::remove_if(ledger.begin(), ledger.end(), [](const auto& entry) {
          return entry.role == ProdigyTransportCredentialNodeRole::brain;
        }), ledger.end());
        for (const auto& peer : projection.target.authorizedPeers) ledger.push_back(peer);
      }
      if (!prodigyBuildLocalTransportCredentialState(state.transportCredentialAuthorityRoot, ledger, state.uuid,
          ProdigyTransportCredentialNodeRole::brain, candidate, projection.committedAuthorityGeneration)) return false;
    }
  }
  candidate.transportCredentialLifecycleProjection = projection;
  if (!prodigyLocalTransportCredentialStateValid(candidate)) return false;
  revoked = revoking && !brainCredential;
  if (!revoked && !prodigyBuildLocalNeuronTransportCredentialBootstrap(candidate, resultingNeuron)) return false;
  state = std::move(candidate);
  return true;
}

template <typename S>
static void serialize(S&& serializer, ProdigyPersistentLocalBrainState& state)
{
  using Serializer = std::remove_cvref_t<S>;
  if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
  { state.transportCredentials = {}; state.transportCredentialAuthorityRoot = {}; state.transportCredentialLifecycleProjection = {}; }
  serializer.value16b(state.uuid);
  serializer.value16b(state.ownerClusterUUID);
  serializer.object(state.transportTLS);
  constexpr uint64_t markerValue = 0x41454749534c3031ULL;
  if constexpr (ProdigyPersistentSerializerIsWriter<Serializer>::value)
  {
    if (state.transportCredentials.enabled || state.transportCredentialLifecycleProjection.protocolVersion != 0)
    {
      uint64_t marker = markerValue;
      serializer.value8b(marker);
      serializer.object(state.transportCredentials);
      serializer.object(state.transportCredentialAuthorityRoot);
    }
  }
  else if (!serializer.adapter().isCompletedSuccessfully())
  {
    uint64_t marker = 0;
    serializer.value8b(marker);
    if (marker != markerValue)
    {
      serializer.adapter().error(bitsery::ReaderError::InvalidData);
      return;
    }
    serializer.object(state.transportCredentials);
    serializer.object(state.transportCredentialAuthorityRoot);
  }
  // Markers PRJ1/PRJ2/PRJ3 (0x5041495250524a31..33) tagged the retired
  // cluster-pair control projection. They are never written again and a
  // record carrying one fails closed below.
  constexpr uint64_t lifecycleMarker = 0x41454749534c4351ULL;
  if constexpr (ProdigyPersistentSerializerIsWriter<Serializer>::value)
  {
    if (state.transportCredentialLifecycleProjection.protocolVersion != 0)
    {
      uint64_t marker = lifecycleMarker;
      serializer.value8b(marker);
      auto projection = state.transportCredentialLifecycleProjection;
      OPENSSL_cleanse(projection.target.self.secret, sizeof(projection.target.self.secret));
      serializer.object(projection);
    }
  }
  else
  {
    bool lifecycleSeen = false;
    while (!serializer.adapter().isCompletedSuccessfully())
    {
      uint64_t marker = 0;
      serializer.value8b(marker);
      if (marker == lifecycleMarker && !lifecycleSeen)
      {
        lifecycleSeen = true;
        serializer.object(state.transportCredentialLifecycleProjection);
        if (state.transportCredentialLifecycleProjection.protocolVersion != 1 ||
            !prodigyTransportCredentialLifecycleProjectionValid(state.transportCredentialLifecycleProjection, false))
        { serializer.adapter().error(bitsery::ReaderError::InvalidData); return; }
      }
      else { serializer.adapter().error(bitsery::ReaderError::InvalidData); return; }
    }
  }
}

// This is a durable, input-independent witness that a specific bootstrap
// supersession receipt was fully consumed. It intentionally stores only the
// checkpoint digest: the checkpoint itself remains one-shot startup input.
class ProdigyPersistentConsumedBootstrapBundleSupersessionReceipt {
public:

  uint128_t operationID = 0;
  uint128_t clusterUUID = 0;
  uint128_t localMachineUUID = 0;
  String targetControlSocketPath;
  String expectedIncompleteWorkerBundleSHA256;
  String successorBundleSHA256;
  String localContainerCheckpointSHA256;
};

template <typename S>
static void serialize(S&& serializer, ProdigyPersistentConsumedBootstrapBundleSupersessionReceipt& receipt)
{
  serializer.value16b(receipt.operationID);
  serializer.value16b(receipt.clusterUUID);
  serializer.value16b(receipt.localMachineUUID);
  serializer.text1b(receipt.targetControlSocketPath, UINT32_MAX);
  serializer.text1b(receipt.expectedIncompleteWorkerBundleSHA256, UINT32_MAX);
  serializer.text1b(receipt.successorBundleSHA256, UINT32_MAX);
  serializer.text1b(receipt.localContainerCheckpointSHA256, UINT32_MAX);
}

// The original consumed-receipt record predates typed bootstrap modes and its
// unversioned layout is already installed. Keep that record byte-compatible.
// A legacy-controller bootstrap additionally requires this versioned witness;
// an old receipt without it can still prove an ordinary incomplete update but
// can never be reinterpreted as the newer bootstrap operation.
class ProdigyPersistentLegacyControllerBootstrapConsumptionWitness {
public:
  static constexpr uint8_t version = 1;

  uint8_t protocolVersion = version;
  ProdigyBootstrapBundleSupersessionMode mode =
      ProdigyBootstrapBundleSupersessionMode::legacyControllerBootstrap;
  uint128_t operationID = 0;
  uint128_t clusterUUID = 0;
  uint128_t localMachineUUID = 0;
  String targetControlSocketPath;
  String expectedSourceBundleSHA256;
  String successorBundleSHA256;
  String localContainerCheckpointSHA256;
};

template <typename S>
static void serialize(S&& serializer, ProdigyPersistentLegacyControllerBootstrapConsumptionWitness& witness)
{
  serializer.value1b(witness.protocolVersion);
  serializer.value1b(witness.mode);
  serializer.value16b(witness.operationID);
  serializer.value16b(witness.clusterUUID);
  serializer.value16b(witness.localMachineUUID);
  serializer.text1b(witness.targetControlSocketPath, UINT32_MAX);
  serializer.text1b(witness.expectedSourceBundleSHA256, UINT32_MAX);
  serializer.text1b(witness.successorBundleSHA256, UINT32_MAX);
  serializer.text1b(witness.localContainerCheckpointSHA256, UINT32_MAX);
}

static inline ProdigyPersistentLegacyControllerBootstrapConsumptionWitness
prodigyLegacyControllerBootstrapConsumptionWitness(
    const ProdigyPersistentConsumedBootstrapBundleSupersessionReceipt& receipt)
{
  ProdigyPersistentLegacyControllerBootstrapConsumptionWitness witness = {};
  witness.operationID = receipt.operationID;
  witness.clusterUUID = receipt.clusterUUID;
  witness.localMachineUUID = receipt.localMachineUUID;
  witness.targetControlSocketPath = receipt.targetControlSocketPath;
  witness.expectedSourceBundleSHA256 = receipt.expectedIncompleteWorkerBundleSHA256;
  witness.successorBundleSHA256 = receipt.successorBundleSHA256;
  witness.localContainerCheckpointSHA256 = receipt.localContainerCheckpointSHA256;
  return witness;
}

static inline bool prodigyLegacyControllerBootstrapConsumptionWitnessMatches(
    const ProdigyPersistentLegacyControllerBootstrapConsumptionWitness& witness,
    const ProdigyPersistentConsumedBootstrapBundleSupersessionReceipt& receipt)
{
  return witness.protocolVersion ==
             ProdigyPersistentLegacyControllerBootstrapConsumptionWitness::version &&
      witness.mode == ProdigyBootstrapBundleSupersessionMode::legacyControllerBootstrap &&
      witness.operationID != 0 && witness.operationID == receipt.operationID &&
      witness.clusterUUID != 0 && witness.clusterUUID == receipt.clusterUUID &&
      witness.localMachineUUID != 0 && witness.localMachineUUID == receipt.localMachineUUID &&
      !witness.targetControlSocketPath.empty() &&
      witness.targetControlSocketPath == receipt.targetControlSocketPath &&
      witness.expectedSourceBundleSHA256 == receipt.expectedIncompleteWorkerBundleSHA256 &&
      witness.successorBundleSHA256 == receipt.successorBundleSHA256 &&
      witness.localContainerCheckpointSHA256 == receipt.localContainerCheckpointSHA256;
}

static inline void resolveProdigyPersistentStateDBPath(String& path)
{
  if (const char *overridePath = getenv("PRODIGY_STATE_DB"); overridePath && overridePath[0] != '\0')
  {
    path.assign(overridePath);
    return;
  }

  path.assign(defaultProdigyPersistentStateDBPath());
}

static inline void resolveProdigyPersistentSecretsDBPath(const String& statePath, String& path)
{
  if (const char *overridePath = getenv("PRODIGY_STATE_SECRETS_DB"); overridePath && overridePath[0] != '\0')
  {
    path.assign(overridePath);
    return;
  }

  path = statePath;
  path.append(".secrets"_ctv);
}

static inline void prodigyBuildTransportTLSBootstrap(const ProdigyPersistentLocalBrainState& localState, ProdigyTransportTLSBootstrap& bootstrap)
{
  bootstrap = {};
  bootstrap.uuid = localState.uuid;
  bootstrap.transport = localState.transportTLS;
}

static inline void prodigyBuildTransportTLSAuthority(const ProdigyPersistentLocalBrainState& localState, ProdigyTransportTLSAuthority& authority)
{
  authority = {};
  authority.generation = localState.transportTLS.generation;
  authority.clusterRootCertPem = localState.transportTLS.clusterRootCertPem;
  authority.clusterRootKeyPem = localState.transportTLS.clusterRootKeyPem;
}

static inline bool prodigyApplyTransportTLSAuthorityToLocalState(
    ProdigyPersistentLocalBrainState& localState,
    const ProdigyTransportTLSAuthority& authority,
    String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }

  if (localState.uuid == 0)
  {
    if (failure)
    {
      failure->assign("local brain uuid required for transport tls authority"_ctv);
    }
    return false;
  }

  if (authority.canMintForCluster() == false)
  {
    if (failure)
    {
      failure->assign("transport tls authority incomplete"_ctv);
    }
    return false;
  }

  String localCertPem = {};
  String localKeyPem = {};
  Vector<String> addresses;
  if (prodigyGenerateTransportNodeCertificateEd25519(
          authority.clusterRootCertPem,
          authority.clusterRootKeyPem,
          localState.uuid,
          addresses,
          localCertPem,
          localKeyPem,
          failure) == false)
  {
    return false;
  }

  localState.transportTLS.generation = authority.generation;
  localState.transportTLS.clusterRootCertPem = authority.clusterRootCertPem;
  localState.transportTLS.clusterRootKeyPem = authority.clusterRootKeyPem;
  localState.transportTLS.localCertPem = localCertPem;
  localState.transportTLS.localKeyPem = localKeyPem;
  return true;
}

static inline bool parseProdigyPersistentLocalBrainStateJSON(const String& json, ProdigyPersistentLocalBrainState& state, String *failure = nullptr)
{
  simdjson::dom::parser parser;
  simdjson::dom::element doc;
  if (parser.parse(json.data(), json.size()).get(doc))
  {
    if (failure)
    {
      failure->assign("invalid local brain state json");
    }
    return false;
  }

  if (doc.type() != simdjson::dom::element_type::OBJECT)
  {
    if (failure)
    {
      failure->assign("local brain state must be an object");
    }
    return false;
  }

  ProdigyPersistentLocalBrainState parsed = {};
  bool sawUUID = false;
  bool sawRootCert = false;
  bool sawLocalCert = false;
  bool sawLocalKey = false;
  bool sawTransportCredentials = false;
  bool sawTransportAuthority = false;
  bool sawTransportLifecycle = false;

  for (auto field : doc.get_object())
  {
    String key;
    key.setInvariant(field.key.data(), field.key.size());

    if (key == "uuid"_ctv)
    {
      if (field.value.type() != simdjson::dom::element_type::STRING)
      {
        if (failure)
        {
          failure->assign("local brain state uuid requires string");
        }
        return false;
      }

      String encoded(field.value.get_c_str());
      if (Vault::parseNodeCommonName(encoded, parsed.uuid) == false)
      {
        if (failure)
        {
          failure->assign("local brain state uuid must be 32 hex characters");
        }
        return false;
      }

      sawUUID = true;
    }
    else if (key == "ownerClusterUUID"_ctv)
    {
      if (field.value.type() != simdjson::dom::element_type::STRING)
      {
        if (failure)
        {
          failure->assign("local brain state ownerClusterUUID requires string");
        }
        return false;
      }

      String encoded(field.value.get_c_str());
      if (Vault::parseNodeCommonName(encoded, parsed.ownerClusterUUID) == false)
      {
        if (failure)
        {
          failure->assign("local brain state ownerClusterUUID must be 32 hex characters");
        }
        return false;
      }
    }
    else if (key == "transportAEGISBootstrap"_ctv)
    {
      if (sawTransportCredentials || field.value.type() != simdjson::dom::element_type::STRING)
      {
        if (failure) failure->assign("transportAEGISBootstrap requires one bounded string"_ctv);
        return false;
      }
      sawTransportCredentials = true;
      String encoded = {};
      encoded.assign(field.value.get_c_str());
      String decoded = {};
      const bool ok = encoded.size() <= 1024 * 1024 && Base64::decode(encoded, decoded) &&
          BitseryEngine::deserializeSafe(decoded, parsed.transportCredentials) &&
          parsed.transportCredentials.enabled;
      Vault::secureClearString(encoded);
      Vault::secureClearString(decoded);
      if (!ok)
      {
        if (failure) failure->assign("invalid transportAEGISBootstrap"_ctv);
        return false;
      }
    }
    else if (key == "transportAEGISLifecycle"_ctv)
    {
      if (sawTransportLifecycle || field.value.type() != simdjson::dom::element_type::STRING)
      { if (failure) failure->assign("transportAEGISLifecycle requires one bounded string"_ctv); return false; }
      sawTransportLifecycle = true;
      String encoded, decoded;
      encoded.assign(field.value.get_c_str());
      const bool ok = encoded.size() <= 2 * 1024 * 1024 && Base64::decode(encoded, decoded) &&
          BitseryEngine::deserializeSafe(decoded, parsed.transportCredentialLifecycleProjection) &&
          parsed.transportCredentialLifecycleProjection.protocolVersion == 1 &&
          prodigyTransportCredentialLifecycleProjectionValid(parsed.transportCredentialLifecycleProjection);
      Vault::secureClearString(encoded); Vault::secureClearString(decoded);
      if (!ok) { if (failure) failure->assign("invalid transportAEGISLifecycle"_ctv); return false; }
    }
    else if (key == "transportAEGISAuthority"_ctv)
    {
      if (sawTransportAuthority || field.value.type() != simdjson::dom::element_type::STRING)
      {
        if (failure) failure->assign("transportAEGISAuthority requires one bounded string"_ctv);
        return false;
      }
      sawTransportAuthority = true;
      String encoded = {}, decoded = {};
      encoded.assign(field.value.get_c_str());
      const bool ok = encoded.size() <= 512 && Base64::decode(encoded, decoded) &&
          BitseryEngine::deserializeSafe(decoded, parsed.transportCredentialAuthorityRoot) &&
          parsed.transportCredentialAuthorityRoot.valid();
      Vault::secureClearString(encoded); Vault::secureClearString(decoded);
      if (!ok)
      {
        if (failure) failure->assign("invalid transportAEGISAuthority"_ctv);
        return false;
      }
    }
    else if (key == "generation"_ctv)
    {
      // A negative INT64 has no uint64 value; value_unsafe() would read it
      // as generation 0 instead of rejecting the state.
      uint64_t generation = 0;
      if ((field.value.type() != simdjson::dom::element_type::INT64 && field.value.type() != simdjson::dom::element_type::UINT64) ||
          field.value.get_uint64().get(generation) != simdjson::SUCCESS)
      {
        if (failure)
        {
          failure->assign("local brain state generation requires non-negative integer");
        }
        return false;
      }

      parsed.transportTLS.generation = generation;
    }
    else if (key == "clusterRootCertPem"_ctv)
    {
      if (field.value.type() != simdjson::dom::element_type::STRING)
      {
        if (failure)
        {
          failure->assign("local brain state clusterRootCertPem requires string");
        }
        return false;
      }

      parsed.transportTLS.clusterRootCertPem.assign(field.value.get_c_str());
      sawRootCert = (parsed.transportTLS.clusterRootCertPem.size() > 0);
    }
    else if (key == "clusterRootKeyPem"_ctv)
    {
      if (field.value.type() != simdjson::dom::element_type::STRING)
      {
        if (failure)
        {
          failure->assign("local brain state clusterRootKeyPem requires string");
        }
        return false;
      }

      parsed.transportTLS.clusterRootKeyPem.assign(field.value.get_c_str());
    }
    else if (key == "localCertPem"_ctv)
    {
      if (field.value.type() != simdjson::dom::element_type::STRING)
      {
        if (failure)
        {
          failure->assign("local brain state localCertPem requires string");
        }
        return false;
      }

      parsed.transportTLS.localCertPem.assign(field.value.get_c_str());
      sawLocalCert = (parsed.transportTLS.localCertPem.size() > 0);
    }
    else if (key == "localKeyPem"_ctv)
    {
      if (field.value.type() != simdjson::dom::element_type::STRING)
      {
        if (failure)
        {
          failure->assign("local brain state localKeyPem requires string");
        }
        return false;
      }

      parsed.transportTLS.localKeyPem.assign(field.value.get_c_str());
      sawLocalKey = (parsed.transportTLS.localKeyPem.size() > 0);
    }
    else
    {
      if (failure)
      {
        failure->assign("invalid local brain state field");
      }
      return false;
    }
  }

  if (sawUUID == false)
  {
    if (failure)
    {
      failure->assign("local brain state uuid required");
    }
    return false;
  }

  if (sawRootCert == false)
  {
    if (sawLocalCert || sawLocalKey)
    {
      if (failure)
      {
        failure->assign("local brain state clusterRootCertPem required when tls material is present");
      }
      return false;
    }
  }
  else if (sawLocalCert == false || sawLocalKey == false)
  {
    if (failure)
    {
      failure->assign("local brain state localCertPem and localKeyPem required when tls material is present");
    }
    return false;
  }

  if (!prodigyLocalTransportCredentialStateValid(parsed))
  {
    if (failure) failure->assign("transport credential identity disagrees with local state"_ctv);
    return false;
  }
  state = parsed;
  return true;
}

static inline void renderProdigyPersistentLocalBrainStateJSON(const ProdigyPersistentLocalBrainState& state, String& json)
{
  json.clear();
  json.append("{\"uuid\":\""_ctv);
  String encodedUUID = {};
  if (Vault::buildNodeCommonName(state.uuid, encodedUUID))
  {
    json.append(encodedUUID);
  }
  else
  {
    json.append(String::toHex(state.uuid));
  }
  json.append("\""_ctv);

  if (state.ownerClusterUUID != 0)
  {
    String ownerClusterUUID = {};
    if (Vault::buildNodeCommonName(state.ownerClusterUUID, ownerClusterUUID) == false)
    {
      ownerClusterUUID.assignItoh(state.ownerClusterUUID);
    }
    json.append(",\"ownerClusterUUID\":"_ctv);
    appendEscapedJSONString(json, ownerClusterUUID);
  }

  if (state.transportTLS.clusterRootCertPem.size() > 0 || state.transportTLS.clusterRootKeyPem.size() > 0 || state.transportTLS.localCertPem.size() > 0 || state.transportTLS.localKeyPem.size() > 0 || state.transportTLS.generation > 0)
  {
    json.append(",\"generation\":"_ctv);
    json.snprintf_add<"{itoa}"_ctv>(state.transportTLS.generation);

    json.append(",\"clusterRootCertPem\":"_ctv);
    appendEscapedJSONString(json, state.transportTLS.clusterRootCertPem);

    if (state.transportTLS.clusterRootKeyPem.size() > 0)
    {
      json.append(",\"clusterRootKeyPem\":"_ctv);
      appendEscapedJSONString(json, state.transportTLS.clusterRootKeyPem);
    }

    json.append(",\"localCertPem\":"_ctv);
    appendEscapedJSONString(json, state.transportTLS.localCertPem);

    json.append(",\"localKeyPem\":"_ctv);
    appendEscapedJSONString(json, state.transportTLS.localKeyPem);
  }
  if (state.transportCredentials.enabled)
  {
    String serialized = {}, encoded = {};
    auto bootstrap = state.transportCredentials;
    BitseryEngine::serialize(serialized, bootstrap);
    Base64::encode(serialized, encoded);
    json.append(",\"transportAEGISBootstrap\":"_ctv);
    appendEscapedJSONString(json, encoded);
    Vault::secureClearString(serialized);
    Vault::secureClearString(encoded);
    if (state.transportCredentialAuthorityRoot.valid())
    {
      auto authority = state.transportCredentialAuthorityRoot;
      BitseryEngine::serialize(serialized, authority);
      Base64::encode(serialized, encoded);
      json.append(",\"transportAEGISAuthority\":"_ctv);
      appendEscapedJSONString(json, encoded);
      Vault::secureClearString(serialized); Vault::secureClearString(encoded);
    }
  }
  if (state.transportCredentialLifecycleProjection.protocolVersion != 0)
  {
    String serialized, encoded;
    auto projection = state.transportCredentialLifecycleProjection;
    BitseryEngine::serialize(serialized, projection);
    Base64::encode(serialized, encoded);
    json.append(",\"transportAEGISLifecycle\":"_ctv);
    appendEscapedJSONString(json, encoded);
    Vault::secureClearString(serialized); Vault::secureClearString(encoded);
  }
  json.append("}"_ctv);
}

static inline void prodigyBackfillLocalBrainOwnerClusterUUID(
    ProdigyPersistentLocalBrainState& state,
    const ProdigyPersistentBrainSnapshot& snapshot,
    bool *changed = nullptr)
{
  if (changed)
  {
    *changed = false;
  }

  if (state.ownerClusterUUID != 0 || snapshot.brainConfig.clusterUUID == 0)
  {
    return;
  }

  state.ownerClusterUUID = snapshot.brainConfig.clusterUUID;
  if (changed)
  {
    *changed = true;
  }
}

static inline bool prodigyEnsureLocalBrainOwnedByCluster(
    ProdigyPersistentLocalBrainState& state,
    uint128_t clusterUUID,
    bool *changed = nullptr,
    String *failure = nullptr)
{
  if (changed)
  {
    *changed = false;
  }
  if (failure)
  {
    failure->clear();
  }

  if (clusterUUID == 0)
  {
    return true;
  }

  if (state.ownerClusterUUID == 0)
  {
    state.ownerClusterUUID = clusterUUID;
    if (changed)
    {
      *changed = true;
    }
    return true;
  }

  if (state.ownerClusterUUID == clusterUUID)
  {
    return true;
  }

  String existingClusterUUID = {};
  existingClusterUUID.assignItoh(state.ownerClusterUUID);
  String requestedClusterUUID = {};
  requestedClusterUUID.assignItoh(clusterUUID);
  if (failure)
  {
    failure->snprintf<"local machine already belongs to cluster {} and refuses takeover by cluster {}"_ctv>(
        existingClusterUUID,
        requestedClusterUUID);
  }

  return false;
}

static inline bool parseProdigyEnvironmentBGPJSONElement(simdjson::dom::element element, ProdigyEnvironmentBGPConfig& bgp, String *failure = nullptr)
{
  if (element.type() != simdjson::dom::element_type::OBJECT)
  {
    if (failure)
    {
      failure->assign("runtimeEnvironment.bgp requires object");
    }
    return false;
  }

  ProdigyEnvironmentBGPConfig parsed = {};
  parsed.specified = true;

  for (auto field : element.get_object())
  {
    String key;
    key.setInvariant(field.key.data(), field.key.size());

    if (key == "enabled"_ctv)
    {
      if (field.value.type() != simdjson::dom::element_type::BOOL || field.value.get(parsed.config.enabled) != simdjson::SUCCESS)
      {
        if (failure)
        {
          failure->assign("runtimeEnvironment.bgp.enabled requires bool");
        }
        return false;
      }
    }
    else if (key == "bgpID"_ctv)
    {
      if (field.value.type() != simdjson::dom::element_type::STRING)
      {
        if (failure)
        {
          failure->assign("runtimeEnvironment.bgp.bgpID requires string");
        }
        return false;
      }

      String value(field.value.get_c_str());
      if (prodigyParseBGPIDText(value, parsed.config.ourBGPID) == false)
      {
        if (failure)
        {
          failure->assign("runtimeEnvironment.bgp.bgpID requires ipv4 string");
        }
        return false;
      }
    }
    else if (key == "community"_ctv)
    {
      uint64_t value = 0;
      if ((field.value.type() != simdjson::dom::element_type::INT64 && field.value.type() != simdjson::dom::element_type::UINT64) || field.value.get(value) != simdjson::SUCCESS || value > UINT32_MAX)
      {
        if (failure)
        {
          failure->assign("runtimeEnvironment.bgp.community requires uint32");
        }
        return false;
      }

      parsed.config.community = uint32_t(value);
    }
    else if (key == "nextHop4"_ctv || key == "nextHop6"_ctv)
    {
      if (field.value.type() != simdjson::dom::element_type::STRING)
      {
        if (failure)
        {
          failure->snprintf<"runtimeEnvironment.bgp.{} requires string"_ctv>(key);
        }
        return false;
      }

      IPAddress parsedAddress = {};
      String value(field.value.get_c_str());
      if (prodigyParseIPAddressText(value, parsedAddress) == false)
      {
        if (failure)
        {
          failure->snprintf<"runtimeEnvironment.bgp.{} invalid address"_ctv>(key);
        }
        return false;
      }

      if (key == "nextHop4"_ctv)
      {
        if (parsedAddress.is6)
        {
          if (failure)
          {
            failure->assign("runtimeEnvironment.bgp.nextHop4 requires ipv4");
          }
          return false;
        }

        parsed.config.nextHop4 = parsedAddress;
      }
      else
      {
        if (parsedAddress.is6 == false)
        {
          if (failure)
          {
            failure->assign("runtimeEnvironment.bgp.nextHop6 requires ipv6");
          }
          return false;
        }

        parsed.config.nextHop6 = parsedAddress;
      }
    }
    else if (key == "peers"_ctv)
    {
      if (field.value.type() != simdjson::dom::element_type::ARRAY)
      {
        if (failure)
        {
          failure->assign("runtimeEnvironment.bgp.peers requires array");
        }
        return false;
      }

      for (auto peerValue : field.value.get_array())
      {
        if (peerValue.type() != simdjson::dom::element_type::OBJECT)
        {
          if (failure)
          {
            failure->assign("runtimeEnvironment.bgp.peers requires object members");
          }
          return false;
        }

        NeuronBGPPeerConfig peer = {};
        for (auto peerField : peerValue.get_object())
        {
          String peerKey;
          peerKey.setInvariant(peerField.key.data(), peerField.key.size());

          if (peerKey == "peerASN"_ctv)
          {
            uint64_t value = 0;
            if ((peerField.value.type() != simdjson::dom::element_type::INT64 && peerField.value.type() != simdjson::dom::element_type::UINT64) || peerField.value.get(value) != simdjson::SUCCESS || value > UINT16_MAX)
            {
              if (failure)
              {
                failure->assign("runtimeEnvironment.bgp.peers[].peerASN requires uint16");
              }
              return false;
            }

            peer.peerASN = uint16_t(value);
          }
          else if (peerKey == "peerAddress"_ctv || peerKey == "sourceAddress"_ctv)
          {
            if (peerField.value.type() != simdjson::dom::element_type::STRING)
            {
              if (failure)
              {
                failure->snprintf<"runtimeEnvironment.bgp.peers[].{} requires string"_ctv>(peerKey);
              }
              return false;
            }

            IPAddress parsedAddress = {};
            String value(peerField.value.get_c_str());
            if (prodigyParseIPAddressText(value, parsedAddress) == false)
            {
              if (failure)
              {
                failure->snprintf<"runtimeEnvironment.bgp.peers[].{} invalid address"_ctv>(peerKey);
              }
              return false;
            }

            if (peerKey == "peerAddress"_ctv)
            {
              peer.peerAddress = parsedAddress;
            }
            else
            {
              peer.sourceAddress = parsedAddress;
            }
          }
          else if (peerKey == "md5Password"_ctv)
          {
            if (peerField.value.type() != simdjson::dom::element_type::STRING)
            {
              if (failure)
              {
                failure->assign("runtimeEnvironment.bgp.peers[].md5Password requires string");
              }
              return false;
            }

            peer.md5Password.assign(peerField.value.get_c_str());
          }
          else if (peerKey == "hopLimit"_ctv)
          {
            uint64_t value = 0;
            if ((peerField.value.type() != simdjson::dom::element_type::INT64 && peerField.value.type() != simdjson::dom::element_type::UINT64) || peerField.value.get(value) != simdjson::SUCCESS || value > UINT8_MAX)
            {
              if (failure)
              {
                failure->assign("runtimeEnvironment.bgp.peers[].hopLimit requires uint8");
              }
              return false;
            }

            peer.hopLimit = uint8_t(value);
          }
          else
          {
            if (failure)
            {
              failure->assign("invalid runtimeEnvironment.bgp.peers[] field");
            }
            return false;
          }
        }

        parsed.config.peers.push_back(peer);
      }
    }
    else
    {
      if (failure)
      {
        failure->assign("invalid runtimeEnvironment.bgp field");
      }
      return false;
    }
  }

  bgp = parsed;
  return true;
}

static inline bool parseProdigyRuntimeEnvironmentConfigJSONElement(simdjson::dom::element element, ProdigyRuntimeEnvironmentConfig& config, String *failure = nullptr)
{
  if (element.type() != simdjson::dom::element_type::OBJECT)
  {
    if (failure)
    {
      failure->assign("runtimeEnvironment must be an object");
    }
    return false;
  }

  ProdigyRuntimeEnvironmentConfig parsed = {};

  for (auto field : element.get_object())
  {
    String key;
    key.setInvariant(field.key.data(), field.key.size());

    if (key == "kind"_ctv)
    {
      if (field.value.type() != simdjson::dom::element_type::STRING)
      {
        if (failure)
        {
          failure->assign("runtimeEnvironment.kind requires string");
        }
        return false;
      }

      String value(field.value.get_c_str());
      if (parseProdigyEnvironmentKind(value, parsed.kind) == false)
      {
        if (failure)
        {
          failure->assign("runtimeEnvironment.kind invalid");
        }
        return false;
      }
    }
    else if (key == "providerScope"_ctv)
    {
      if (field.value.type() != simdjson::dom::element_type::STRING)
      {
        if (failure)
        {
          failure->assign("runtimeEnvironment.providerScope requires string");
        }
        return false;
      }

      parsed.providerScope.assign(field.value.get_c_str());
    }
    else if (key == "providerCredentialMaterial"_ctv)
    {
      if (field.value.type() != simdjson::dom::element_type::STRING)
      {
        if (failure)
        {
          failure->assign("runtimeEnvironment.providerCredentialMaterial requires string");
        }
        return false;
      }

      parsed.providerCredentialMaterial.assign(field.value.get_c_str());
    }
    else if (key == "aws"_ctv)
    {
      if (field.value.type() != simdjson::dom::element_type::OBJECT)
      {
        if (failure)
        {
          failure->assign("runtimeEnvironment.aws requires object");
        }
        return false;
      }

      for (auto nestedField : field.value.get_object())
      {
        String nestedKey;
        nestedKey.setInvariant(nestedField.key.data(), nestedField.key.size());

        if (nestedKey == "bootstrapLaunchTemplateName"_ctv)
        {
          if (nestedField.value.type() != simdjson::dom::element_type::STRING)
          {
            if (failure)
            {
              failure->assign("runtimeEnvironment.aws.bootstrapLaunchTemplateName requires string");
            }
            return false;
          }

          parsed.aws.bootstrapLaunchTemplateName.assign(nestedField.value.get_c_str());
        }
        else if (nestedKey == "bootstrapLaunchTemplateVersion"_ctv)
        {
          if (nestedField.value.type() != simdjson::dom::element_type::STRING)
          {
            if (failure)
            {
              failure->assign("runtimeEnvironment.aws.bootstrapLaunchTemplateVersion requires string");
            }
            return false;
          }

          parsed.aws.bootstrapLaunchTemplateVersion.assign(nestedField.value.get_c_str());
        }
        else if (nestedKey == "bootstrapCredentialRefreshCommand"_ctv)
        {
          if (nestedField.value.type() != simdjson::dom::element_type::STRING)
          {
            if (failure)
            {
              failure->assign("runtimeEnvironment.aws.bootstrapCredentialRefreshCommand requires string");
            }
            return false;
          }

          parsed.aws.bootstrapCredentialRefreshCommand.assign(nestedField.value.get_c_str());
        }
        else if (nestedKey == "bootstrapCredentialRefreshFailureHint"_ctv)
        {
          if (nestedField.value.type() != simdjson::dom::element_type::STRING)
          {
            if (failure)
            {
              failure->assign("runtimeEnvironment.aws.bootstrapCredentialRefreshFailureHint requires string");
            }
            return false;
          }

          parsed.aws.bootstrapCredentialRefreshFailureHint.assign(nestedField.value.get_c_str());
        }
        else if (nestedKey == "instanceProfileName"_ctv)
        {
          if (nestedField.value.type() != simdjson::dom::element_type::STRING)
          {
            if (failure)
            {
              failure->assign("runtimeEnvironment.aws.instanceProfileName requires string");
            }
            return false;
          }

          parsed.aws.instanceProfileName.assign(nestedField.value.get_c_str());
        }
        else if (nestedKey == "instanceProfileArn"_ctv)
        {
          if (nestedField.value.type() != simdjson::dom::element_type::STRING)
          {
            if (failure)
            {
              failure->assign("runtimeEnvironment.aws.instanceProfileArn requires string");
            }
            return false;
          }

          parsed.aws.instanceProfileArn.assign(nestedField.value.get_c_str());
        }
        else
        {
          if (failure)
          {
            failure->assign("invalid runtimeEnvironment.aws field");
          }
          return false;
        }
      }
    }
    else if (key == "gcp"_ctv)
    {
      if (field.value.type() != simdjson::dom::element_type::OBJECT)
      {
        if (failure)
        {
          failure->assign("runtimeEnvironment.gcp requires object");
        }
        return false;
      }

      for (auto nestedField : field.value.get_object())
      {
        String nestedKey;
        nestedKey.setInvariant(nestedField.key.data(), nestedField.key.size());

        if (nestedKey == "bootstrapAccessTokenRefreshCommand"_ctv)
        {
          if (nestedField.value.type() != simdjson::dom::element_type::STRING)
          {
            if (failure)
            {
              failure->assign("runtimeEnvironment.gcp.bootstrapAccessTokenRefreshCommand requires string");
            }
            return false;
          }

          parsed.gcp.bootstrapAccessTokenRefreshCommand.assign(nestedField.value.get_c_str());
        }
        else if (nestedKey == "bootstrapAccessTokenRefreshFailureHint"_ctv)
        {
          if (nestedField.value.type() != simdjson::dom::element_type::STRING)
          {
            if (failure)
            {
              failure->assign("runtimeEnvironment.gcp.bootstrapAccessTokenRefreshFailureHint requires string");
            }
            return false;
          }

          parsed.gcp.bootstrapAccessTokenRefreshFailureHint.assign(nestedField.value.get_c_str());
        }
        else
        {
          if (failure)
          {
            failure->assign("invalid runtimeEnvironment.gcp field");
          }
          return false;
        }
      }
    }
    else if (key == "azure"_ctv)
    {
      if (field.value.type() != simdjson::dom::element_type::OBJECT)
      {
        if (failure)
        {
          failure->assign("runtimeEnvironment.azure requires object");
        }
        return false;
      }

      for (auto nestedField : field.value.get_object())
      {
        String nestedKey;
        nestedKey.setInvariant(nestedField.key.data(), nestedField.key.size());

        if (nestedKey == "bootstrapAccessTokenRefreshCommand"_ctv)
        {
          if (nestedField.value.type() != simdjson::dom::element_type::STRING)
          {
            if (failure)
            {
              failure->assign("runtimeEnvironment.azure.bootstrapAccessTokenRefreshCommand requires string");
            }
            return false;
          }

          parsed.azure.bootstrapAccessTokenRefreshCommand.assign(nestedField.value.get_c_str());
        }
        else if (nestedKey == "bootstrapAccessTokenRefreshFailureHint"_ctv)
        {
          if (nestedField.value.type() != simdjson::dom::element_type::STRING)
          {
            if (failure)
            {
              failure->assign("runtimeEnvironment.azure.bootstrapAccessTokenRefreshFailureHint requires string");
            }
            return false;
          }

          parsed.azure.bootstrapAccessTokenRefreshFailureHint.assign(nestedField.value.get_c_str());
        }
        else if (nestedKey == "managedIdentityResourceID"_ctv)
        {
          if (nestedField.value.type() != simdjson::dom::element_type::STRING)
          {
            if (failure)
            {
              failure->assign("runtimeEnvironment.azure.managedIdentityResourceID requires string");
            }
            return false;
          }

          parsed.azure.managedIdentityResourceID.assign(nestedField.value.get_c_str());
        }
        else
        {
          if (failure)
          {
            failure->assign("invalid runtimeEnvironment.azure field");
          }
          return false;
        }
      }
    }
    else if (key == "bgp"_ctv)
    {
      if (parseProdigyEnvironmentBGPJSONElement(field.value, parsed.bgp, failure) == false)
      {
        return false;
      }
    }
    else
    {
      if (failure)
      {
        failure->assign("invalid runtimeEnvironment field");
      }
      return false;
    }
  }

  prodigyApplyInternalRuntimeEnvironmentDefaults(parsed);
  config = parsed;
  return true;
}

static inline bool parseProdigyBootstrapBundleSupersessionReceiptJSONElement(
    simdjson::dom::element value,
    ProdigyBootstrapBundleSupersessionReceipt& receipt,
    String *failure = nullptr)
{
  if (value.type() != simdjson::dom::element_type::OBJECT)
  {
    if (failure) failure->assign("bootstrapBundleSupersession requires object"_ctv);
    return false;
  }
  String operationID = {}, clusterUUID = {};
  bool sawOperationID = false, sawClusterUUID = false, sawExpected = false, sawSuccessor = false, sawSocket = false;
  ProdigyBootstrapBundleSupersessionReceipt parsed = {};
  for (auto field : value.get_object())
  {
    String key = {}; key.setInvariant(field.key.data(), field.key.size());
    if (field.value.type() != simdjson::dom::element_type::STRING)
    {
      if (failure) failure->assign("bootstrapBundleSupersession fields require strings"_ctv);
      return false;
    }
    String text = {}; text.assign(field.value.get_c_str());
    if (key == "mode"_ctv)
    {
      if (text == "incompleteUpdate"_ctv)
        parsed.mode = ProdigyBootstrapBundleSupersessionMode::incompleteUpdate;
      else if (text == "legacyControllerBootstrap"_ctv)
        parsed.mode = ProdigyBootstrapBundleSupersessionMode::legacyControllerBootstrap;
      else
      {
        if (failure) failure->assign("invalid bootstrapBundleSupersession mode"_ctv);
        return false;
      }
    }
    else if (key == "operationID"_ctv) { operationID = std::move(text); sawOperationID = true; }
    else if (key == "clusterUUID"_ctv) { clusterUUID = std::move(text); sawClusterUUID = true; }
    else if (key == "expectedIncompleteWorkerBundleSHA256"_ctv) { parsed.expectedIncompleteWorkerBundleSHA256 = std::move(text); sawExpected = true; }
    else if (key == "successorBundleSHA256"_ctv) { parsed.successorBundleSHA256 = std::move(text); sawSuccessor = true; }
    else if (key == "targetControlSocketPath"_ctv) { parsed.targetControlSocketPath = std::move(text); sawSocket = true; }
    else if (key == "localContainerCheckpoint"_ctv)
    {
      if (text.size() > 32 * 1024 * 1024) { if (failure) failure->assign("local container checkpoint exceeds size limit"_ctv); return false; }
      Base64::decode(text, parsed.localContainerCheckpoint);
    }
    else if (key == "localContainerCheckpointSHA256"_ctv) { parsed.localContainerCheckpointSHA256 = std::move(text); }
    else if (key == "sourceCheckpoint"_ctv && text == "frozenAuthorityV3"_ctv &&
             !parsed.authenticatedSourceCheckpoint) { parsed.authenticatedSourceCheckpoint = true; }
    else { if (failure) failure->assign("invalid bootstrapBundleSupersession field"_ctv); return false; }
  }
  if (!(sawOperationID && sawClusterUUID && sawExpected && sawSuccessor && sawSocket) ||
      prodigyParseCanonicalHex128(operationID, parsed.operationID) == false ||
      prodigyParseCanonicalHex128(clusterUUID, parsed.clusterUUID) == false ||
      prodigySHA256HexIsCanonical(parsed.expectedIncompleteWorkerBundleSHA256) == false ||
      prodigySHA256HexIsCanonical(parsed.successorBundleSHA256) == false ||
      parsed.targetControlSocketPath.empty() ||
      (parsed.authenticatedSourceCheckpoint &&
       (parsed.mode != ProdigyBootstrapBundleSupersessionMode::incompleteUpdate ||
        parsed.localContainerCheckpoint.empty())) ||
      (parsed.localContainerCheckpoint.empty() != parsed.localContainerCheckpointSHA256.empty()) ||
      (parsed.localContainerCheckpoint.empty() == false && prodigySHA256HexIsCanonical(parsed.localContainerCheckpointSHA256) == false))
  {
    if (failure) failure->assign("invalid bootstrapBundleSupersession receipt"_ctv);
    return false;
  }
  receipt = std::move(parsed);
  return true;
}

static inline bool parseProdigyPersistentBootStateJSON(const String& json, ProdigyPersistentBootState& state, String *failure = nullptr)
{
  simdjson::dom::parser parser;
  simdjson::dom::element doc;
  if (parser.parse(json.data(), json.size()).get(doc))
  {
    if (failure)
    {
      failure->assign("invalid boot json");
    }
    return false;
  }

  if (doc.type() != simdjson::dom::element_type::OBJECT)
  {
    if (failure)
    {
      failure->assign("boot state must be an object");
    }
    return false;
  }

  ProdigyPersistentBootState parsed = {};
  bool sawBootstrapPeers = false;
  bool sawNodeRole = false;
  bool sawControlSocketPath = false;

  for (auto field : doc.get_object())
  {
    String key;
    key.setInvariant(field.key.data(), field.key.size());

    if (key == "bootstrapPeers"_ctv)
    {
      if (field.value.type() != simdjson::dom::element_type::ARRAY)
      {
        if (failure)
        {
          failure->assign("bootstrapPeers requires array");
        }
        return false;
      }

      sawBootstrapPeers = true;
      for (auto peer : field.value.get_array())
      {
        ProdigyBootstrapConfig::BootstrapPeer parsedPeer = {};
        if (parseProdigyBootstrapPeerJSONElement(peer, parsedPeer, failure) == false)
        {
          return false;
        }

        parsed.bootstrapConfig.bootstrapPeers.push_back(parsedPeer);
      }
    }
    else if (key == "nodeRole"_ctv)
    {
      if (field.value.type() != simdjson::dom::element_type::STRING)
      {
        if (failure)
        {
          failure->assign("nodeRole requires string");
        }
        return false;
      }

      String value(field.value.get_c_str());
      if (parseProdigyBootstrapNodeRole(value, parsed.bootstrapConfig.nodeRole) == false)
      {
        if (failure)
        {
          failure->assign("nodeRole invalid");
        }
        return false;
      }

      sawNodeRole = true;
    }
    else if (key == "controlSocketPath"_ctv)
    {
      if (field.value.type() != simdjson::dom::element_type::STRING)
      {
        if (failure)
        {
          failure->assign("controlSocketPath requires string");
        }
        return false;
      }

      parsed.bootstrapConfig.controlSocketPath.assign(field.value.get_c_str());
      sawControlSocketPath = true;
    }
    else if (key == "bootstrapSshUser"_ctv)
    {
      if (field.value.type() != simdjson::dom::element_type::STRING)
      {
        if (failure)
        {
          failure->assign("bootstrapSshUser requires string");
        }
        return false;
      }

      parsed.bootstrapSshUser.assign(field.value.get_c_str());
    }
    else if (key == "bootstrapSshKeyPackage"_ctv)
    {
      if (parseProdigyPersistentSSHKeyPackageJSONElement(field.value, "bootstrapSshKeyPackage", parsed.bootstrapSshKeyPackage, failure) == false)
      {
        return false;
      }
    }
    else if (key == "bootstrapSshHostKeyPackage"_ctv)
    {
      if (parseProdigyPersistentSSHKeyPackageJSONElement(field.value, "bootstrapSshHostKeyPackage", parsed.bootstrapSshHostKeyPackage, failure) == false)
      {
        return false;
      }
    }
    else if (key == "bootstrapSshPrivateKeyPath"_ctv)
    {
      if (field.value.type() != simdjson::dom::element_type::STRING)
      {
        if (failure)
        {
          failure->assign("bootstrapSshPrivateKeyPath requires string");
        }
        return false;
      }

      parsed.bootstrapSshPrivateKeyPath.assign(field.value.get_c_str());
    }
    else if (key == "runtimeEnvironment"_ctv)
    {
      if (parseProdigyRuntimeEnvironmentConfigJSONElement(field.value, parsed.runtimeEnvironment, failure) == false)
      {
        return false;
      }
    }
    else if (key == "bootstrapBundleSupersession"_ctv)
    {
      if (parseProdigyBootstrapBundleSupersessionReceiptJSONElement(field.value, parsed.bootstrapBundleSupersession, failure) == false)
      {
        return false;
      }
    }
    else if (key == "initialTopology"_ctv)
    {
      if (field.value.type() != simdjson::dom::element_type::STRING)
      {
        if (failure)
        {
          failure->assign("initialTopology requires string");
        }
        return false;
      }

      String encodedTopology = {};
      encodedTopology.assign(field.value.get_c_str());
      String decodedTopology = {};
      if (Base64::decode(encodedTopology, decodedTopology) == false)
      {
        if (failure)
        {
          failure->assign("initialTopology base64 decode failed");
        }
        return false;
      }

      ClusterTopology initialTopology = {};
      if (BitseryEngine::deserializeSafe(decodedTopology, initialTopology) == false)
      {
        if (failure)
        {
          failure->assign("initialTopology decode failed");
        }
        return false;
      }

      parsed.initialTopology = std::move(initialTopology);
    }
    else
    {
      if (failure)
      {
        failure->assign("invalid boot state field");
      }
      return false;
    }
  }

  if (sawBootstrapPeers == false)
  {
    if (failure)
    {
      failure->assign("bootstrapPeers required");
    }
    return false;
  }

  if (sawNodeRole == false)
  {
    if (failure)
    {
      failure->assign("nodeRole required");
    }
    return false;
  }

  if (sawControlSocketPath == false || parsed.bootstrapConfig.controlSocketPath.size() == 0)
  {
    if (failure)
    {
      failure->assign("controlSocketPath required");
    }
    return false;
  }

  prodigyStripManagedCloudBootstrapCredentials(parsed.runtimeEnvironment);
  state = parsed;
  return true;
}

static inline void renderProdigyPersistentBootStateJSON(const ProdigyPersistentBootState& state, String& json, bool redactPrivateKeyMaterial = false)
{
  ProdigyRuntimeEnvironmentConfig renderedRuntimeEnvironment = state.runtimeEnvironment;
  prodigyStripManagedCloudBootstrapCredentials(renderedRuntimeEnvironment);
  const ProdigyRuntimeEnvironmentConfig& runtimeEnvironment = renderedRuntimeEnvironment;

  json.clear();
  json.append("{\"bootstrapPeers\":["_ctv);

  for (uint64_t index = 0; index < state.bootstrapConfig.bootstrapPeers.size(); ++index)
  {
    if (index > 0)
    {
      json.append(","_ctv);
    }

    renderProdigyBootstrapPeerJSON(state.bootstrapConfig.bootstrapPeers[index], json);
  }

  json.append("],\"nodeRole\":"_ctv);
  String nodeRole;
  nodeRole.assign(prodigyBootstrapNodeRoleName(state.bootstrapConfig.nodeRole));
  appendEscapedJSONString(json, nodeRole);

  json.append(",\"controlSocketPath\":"_ctv);
  appendEscapedJSONString(json, state.bootstrapConfig.controlSocketPath);

  if (state.bootstrapSshUser.size() > 0)
  {
    json.append(",\"bootstrapSshUser\":"_ctv);
    appendEscapedJSONString(json, state.bootstrapSshUser);
  }

  if (prodigyPersistentBootStateSSHKeyPackageConfigured(state.bootstrapSshKeyPackage))
  {
    json.append(",\"bootstrapSshKeyPackage\":"_ctv);
    renderProdigyPersistentSSHKeyPackageJSON(state.bootstrapSshKeyPackage, json, redactPrivateKeyMaterial);
  }

  if (prodigyPersistentBootStateSSHKeyPackageConfigured(state.bootstrapSshHostKeyPackage))
  {
    json.append(",\"bootstrapSshHostKeyPackage\":"_ctv);
    renderProdigyPersistentSSHKeyPackageJSON(state.bootstrapSshHostKeyPackage, json, redactPrivateKeyMaterial);
  }

  if (state.bootstrapSshPrivateKeyPath.size() > 0)
  {
    json.append(",\"bootstrapSshPrivateKeyPath\":"_ctv);
    appendEscapedJSONString(json, state.bootstrapSshPrivateKeyPath);
  }

  if (runtimeEnvironment.configured())
  {
    json.append(",\"runtimeEnvironment\":{"_ctv);
    json.append("\"kind\":"_ctv);
    String environmentKind;
    environmentKind.assign(prodigyEnvironmentKindName(runtimeEnvironment.kind));
    appendEscapedJSONString(json, environmentKind);

    if (runtimeEnvironment.providerScope.size() > 0)
    {
      json.append(",\"providerScope\":"_ctv);
      appendEscapedJSONString(json, runtimeEnvironment.providerScope);
    }

    if (runtimeEnvironment.providerCredentialMaterial.size() > 0)
    {
      json.append(",\"providerCredentialMaterial\":"_ctv);
      appendEscapedJSONString(json, runtimeEnvironment.providerCredentialMaterial);
    }

    if (runtimeEnvironment.aws.configured())
    {
      json.append(",\"aws\":{"_ctv);
      bool firstAws = true;

      if (runtimeEnvironment.aws.bootstrapLaunchTemplateName.size() > 0)
      {
        appendEscapedJSONString(json, "bootstrapLaunchTemplateName"_ctv);
        json.append(":"_ctv);
        appendEscapedJSONString(json, runtimeEnvironment.aws.bootstrapLaunchTemplateName);
        firstAws = false;
      }

      if (runtimeEnvironment.aws.bootstrapLaunchTemplateVersion.size() > 0)
      {
        if (firstAws == false)
        {
          json.append(","_ctv);
        }

        appendEscapedJSONString(json, "bootstrapLaunchTemplateVersion"_ctv);
        json.append(":"_ctv);
        appendEscapedJSONString(json, runtimeEnvironment.aws.bootstrapLaunchTemplateVersion);
        firstAws = false;
      }

      if (runtimeEnvironment.aws.bootstrapCredentialRefreshCommand.size() > 0)
      {
        if (firstAws == false)
        {
          json.append(","_ctv);
        }

        appendEscapedJSONString(json, "bootstrapCredentialRefreshCommand"_ctv);
        json.append(":"_ctv);
        appendEscapedJSONString(json, runtimeEnvironment.aws.bootstrapCredentialRefreshCommand);
        firstAws = false;
      }

      if (runtimeEnvironment.aws.bootstrapCredentialRefreshFailureHint.size() > 0)
      {
        if (firstAws == false)
        {
          json.append(","_ctv);
        }

        appendEscapedJSONString(json, "bootstrapCredentialRefreshFailureHint"_ctv);
        json.append(":"_ctv);
        appendEscapedJSONString(json, runtimeEnvironment.aws.bootstrapCredentialRefreshFailureHint);
        firstAws = false;
      }

      if (runtimeEnvironment.aws.instanceProfileName.size() > 0)
      {
        if (firstAws == false)
        {
          json.append(","_ctv);
        }

        appendEscapedJSONString(json, "instanceProfileName"_ctv);
        json.append(":"_ctv);
        appendEscapedJSONString(json, runtimeEnvironment.aws.instanceProfileName);
        firstAws = false;
      }

      if (runtimeEnvironment.aws.instanceProfileArn.size() > 0)
      {
        if (firstAws == false)
        {
          json.append(","_ctv);
        }

        appendEscapedJSONString(json, "instanceProfileArn"_ctv);
        json.append(":"_ctv);
        appendEscapedJSONString(json, runtimeEnvironment.aws.instanceProfileArn);
      }

      json.append("}"_ctv);
    }

    if (runtimeEnvironment.gcp.configured())
    {
      json.append(",\"gcp\":{"_ctv);
      bool firstGcp = true;

      if (runtimeEnvironment.gcp.bootstrapAccessTokenRefreshCommand.size() > 0)
      {
        appendEscapedJSONString(json, "bootstrapAccessTokenRefreshCommand"_ctv);
        json.append(":"_ctv);
        appendEscapedJSONString(json, runtimeEnvironment.gcp.bootstrapAccessTokenRefreshCommand);
        firstGcp = false;
      }

      if (runtimeEnvironment.gcp.bootstrapAccessTokenRefreshFailureHint.size() > 0)
      {
        if (firstGcp == false)
        {
          json.append(","_ctv);
        }

        appendEscapedJSONString(json, "bootstrapAccessTokenRefreshFailureHint"_ctv);
        json.append(":"_ctv);
        appendEscapedJSONString(json, runtimeEnvironment.gcp.bootstrapAccessTokenRefreshFailureHint);
      }

      json.append("}"_ctv);
    }

    if (runtimeEnvironment.azure.configured())
    {
      json.append(",\"azure\":{"_ctv);
      bool firstAzure = true;

      if (runtimeEnvironment.azure.bootstrapAccessTokenRefreshCommand.size() > 0)
      {
        appendEscapedJSONString(json, "bootstrapAccessTokenRefreshCommand"_ctv);
        json.append(":"_ctv);
        appendEscapedJSONString(json, runtimeEnvironment.azure.bootstrapAccessTokenRefreshCommand);
        firstAzure = false;
      }

      if (runtimeEnvironment.azure.bootstrapAccessTokenRefreshFailureHint.size() > 0)
      {
        if (firstAzure == false)
        {
          json.append(","_ctv);
        }

        appendEscapedJSONString(json, "bootstrapAccessTokenRefreshFailureHint"_ctv);
        json.append(":"_ctv);
        appendEscapedJSONString(json, runtimeEnvironment.azure.bootstrapAccessTokenRefreshFailureHint);
        firstAzure = false;
      }

      if (runtimeEnvironment.azure.managedIdentityResourceID.size() > 0)
      {
        if (firstAzure == false)
        {
          json.append(","_ctv);
        }

        appendEscapedJSONString(json, "managedIdentityResourceID"_ctv);
        json.append(":"_ctv);
        appendEscapedJSONString(json, runtimeEnvironment.azure.managedIdentityResourceID);
      }

      json.append("}"_ctv);
    }

    if (runtimeEnvironment.bgp.configured())
    {
      json.append(",\"bgp\":{"_ctv);
      json.append("\"enabled\":"_ctv);
      if (runtimeEnvironment.bgp.config.enabled)
      {
        json.append("true"_ctv);
      }
      else
      {
        json.append("false"_ctv);
      }

      if (runtimeEnvironment.bgp.config.ourBGPID != 0)
      {
        String bgpID = {};
        if (prodigyRenderBGPIDText(runtimeEnvironment.bgp.config.ourBGPID, bgpID))
        {
          json.append(",\"bgpID\":"_ctv);
          appendEscapedJSONString(json, bgpID);
        }
      }

      if (runtimeEnvironment.bgp.config.community != 0)
      {
        json.append(",\"community\":"_ctv);
        json.snprintf_add<"{itoa}"_ctv>(runtimeEnvironment.bgp.config.community);
      }

      if (runtimeEnvironment.bgp.config.nextHop4.isNull() == false)
      {
        String nextHop4 = {};
        if (prodigyRenderIPAddressText(runtimeEnvironment.bgp.config.nextHop4, nextHop4))
        {
          json.append(",\"nextHop4\":"_ctv);
          appendEscapedJSONString(json, nextHop4);
        }
      }

      if (runtimeEnvironment.bgp.config.nextHop6.isNull() == false)
      {
        String nextHop6 = {};
        if (prodigyRenderIPAddressText(runtimeEnvironment.bgp.config.nextHop6, nextHop6))
        {
          json.append(",\"nextHop6\":"_ctv);
          appendEscapedJSONString(json, nextHop6);
        }
      }

      if (runtimeEnvironment.bgp.config.peers.empty() == false)
      {
        json.append(",\"peers\":["_ctv);
        for (uint32_t index = 0; index < runtimeEnvironment.bgp.config.peers.size(); ++index)
        {
          if (index > 0)
          {
            json.append(","_ctv);
          }

          const NeuronBGPPeerConfig& peer = runtimeEnvironment.bgp.config.peers[index];
          json.append("{\"peerASN\":"_ctv);
          json.snprintf_add<"{itoa}"_ctv>(uint32_t(peer.peerASN));

          String peerAddress = {};
          if (prodigyRenderIPAddressText(peer.peerAddress, peerAddress))
          {
            json.append(",\"peerAddress\":"_ctv);
            appendEscapedJSONString(json, peerAddress);
          }

          String sourceAddress = {};
          if (prodigyRenderIPAddressText(peer.sourceAddress, sourceAddress))
          {
            json.append(",\"sourceAddress\":"_ctv);
            appendEscapedJSONString(json, sourceAddress);
          }

          if (peer.md5Password.size() > 0)
          {
            json.append(",\"md5Password\":"_ctv);
            appendEscapedJSONString(json, peer.md5Password);
          }

          if (peer.hopLimit > 0)
          {
            json.append(",\"hopLimit\":"_ctv);
            json.snprintf_add<"{itoa}"_ctv>(uint32_t(peer.hopLimit));
          }

          json.append("}"_ctv);
        }
        json.append("]"_ctv);
      }

      json.append("}"_ctv);
    }

    json.append("}"_ctv);
  }

  if (state.bootstrapBundleSupersession.present())
  {
    const ProdigyBootstrapBundleSupersessionReceipt& receipt = state.bootstrapBundleSupersession;
    String operationID = {}, clusterUUID = {};
    operationID.assignItoh(receipt.operationID);
    clusterUUID.assignItoh(receipt.clusterUUID);
    json.append(",\"bootstrapBundleSupersession\":{\"mode\":"_ctv);
    appendEscapedJSONString(json,
        receipt.mode == ProdigyBootstrapBundleSupersessionMode::legacyControllerBootstrap
            ? String("legacyControllerBootstrap"_ctv) : String("incompleteUpdate"_ctv));
    json.append(",\"operationID\":"_ctv); appendEscapedJSONString(json, operationID);
    json.append(",\"clusterUUID\":"_ctv); appendEscapedJSONString(json, clusterUUID);
    json.append(",\"expectedIncompleteWorkerBundleSHA256\":"_ctv); appendEscapedJSONString(json, receipt.expectedIncompleteWorkerBundleSHA256);
    json.append(",\"successorBundleSHA256\":"_ctv); appendEscapedJSONString(json, receipt.successorBundleSHA256);
    json.append(",\"targetControlSocketPath\":"_ctv); appendEscapedJSONString(json, receipt.targetControlSocketPath);
    if (receipt.authenticatedSourceCheckpoint)
      json.append(",\"sourceCheckpoint\":\"frozenAuthorityV3\""_ctv);
    if (receipt.localContainerCheckpoint.empty() == false)
    {
      String encodedCheckpoint = {};
      Base64::encode(receipt.localContainerCheckpoint.data(), receipt.localContainerCheckpoint.size(), encodedCheckpoint);
      json.append(",\"localContainerCheckpoint\":"_ctv); appendEscapedJSONString(json, encodedCheckpoint);
      json.append(",\"localContainerCheckpointSHA256\":"_ctv); appendEscapedJSONString(json, receipt.localContainerCheckpointSHA256);
    }
    json.append("}"_ctv);
  }

  if (state.initialTopology.machines.empty() == false)
  {
    ClusterTopology topology = state.initialTopology;
    String serializedTopology = {};
    BitseryEngine::serialize(serializedTopology, topology);

    String encodedTopology = {};
    Base64::encode(serializedTopology, encodedTopology);

    json.append(",\"initialTopology\":"_ctv);
    appendEscapedJSONString(json, encodedTopology);
  }

  json.append("}"_ctv);
}

static inline uint64_t prodigyGeneratePersistentSecretVersion(void)
{
  uint64_t version = 0;
  while (version == 0)
  {
    version = Random::generateNumberWithNBits<64, uint64_t>();
  }

  return version;
}

static inline void prodigyBuildPersistentSecretRecordKey(const char *baseKey, uint64_t version, String& key)
{
  key.assign(baseKey);
  key.append("#"_ctv);
  key.snprintf_add<"{itoa}"_ctv>(version);
}

static inline void prodigyClearPersistentSecretString(String& value)
{
  // Borrowed views (mutable or read-only literal) are not ours to scrub; isInvariant() misses readOnly.
  if (!value.ownsMemory())
  {
    value.reset();
    return;
  }

  Vault::secureClearString(value);
}

static inline void prodigyClearPersistentSecretBytes(uint8_t *bytes, size_t size)
{
  if (bytes == nullptr || size == 0)
  {
    return;
  }

  uint8_t volatile *cursor = bytes;
  while (size > 0)
  {
    *cursor++ = 0;
    size -= 1;
  }
}

static inline bool prodigyPersistentSecretBytesAreZero(const uint8_t *bytes, size_t size)
{
  for (size_t index = 0; index < size; index += 1)
  {
    if (bytes[index] != 0)
    {
      return false;
    }
  }

  return true;
}

static inline void prodigyClearPersistentSSHPrivateKey(Vault::SSHKeyPackage& package)
{
  prodigyClearPersistentSecretString(package.privateKeyOpenSSH);
}

class ProdigyPersistentStoredBootState {
public:

  uint64_t secretVersion = 0;
  ProdigyPersistentBootState state;
};

template <typename S>
static void serialize(S&& serializer, ProdigyPersistentStoredBootState& record)
{
  serializer.value8b(record.secretVersion);
  serializer.object(record.state);
}

// The public snapshot is the commit record. Its trailer selects one complete
// base and the contiguous suffix of deltas that were staged before publication.
struct ProdigyMetricCheckpointRef {
  static constexpr uint32_t formatV1 = 0x31434d50;
  static constexpr uint8_t lastFrame = 63;
  static constexpr size_t wireBytes = 6;
  uint32_t format = formatV1;
  uint8_t slot = 0;
  uint8_t frame = 0;

  bool valid() const {
    return format == formatV1 && slot <= 2 && frame <= lastFrame && (slot || !frame);
  }
  bool operator==(const ProdigyMetricCheckpointRef&) const = default;
};

template <typename S>
static void serialize(S&& serializer, ProdigyMetricCheckpointRef& ref)
{
  serializer.value4b(ref.format);
  serializer.value1b(ref.slot);
  serializer.value1b(ref.frame);
}

class ProdigyPersistentStoredBrainSnapshot {
public:

  uint64_t secretVersion = 0;
  ProdigyPersistentBrainSnapshot state;
  ProdigyMetricCheckpointRef checkpoint;
};

template <typename S>
static void serialize(S&& serializer, ProdigyPersistentStoredBrainSnapshot& record)
{
  serializer.value8b(record.secretVersion);
  serializer.object(record.state);
  // Legacy records go straight to PMC1. Keep that checkpoint at the very
  // end so the metric writer can still read it without decoding the payload.
  constexpr uint32_t enrollmentV1 = 0x31454150; // PAE1
  constexpr bool writing = ProdigyPersistentSerializerIsWriter<std::remove_cvref_t<S>>::value;
  auto& enrollment = record.state.authorityEnrollment;
  uint32_t tag = enrollmentV1;
  if constexpr (writing)
  {
    if (!enrollment.valid()) return;
    if (enrollment.phase == ProdigyAuthorityEnrollment::Phase::inactive)
    {
      serializer.object(record.checkpoint);
      return;
    }
  }
  else enrollment = {};
  serializer.value4b(tag);
  if constexpr (!writing)
  {
    if (tag == ProdigyMetricCheckpointRef::formatV1)
    {
      record.checkpoint.format = tag;
      serializer.value1b(record.checkpoint.slot);
      serializer.value1b(record.checkpoint.frame);
      if (!record.checkpoint.valid() || !serializer.adapter().isCompletedSuccessfully())
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
      return;
    }
    if (tag != enrollmentV1)
    {
      serializer.adapter().error(bitsery::ReaderError::InvalidData);
      return;
    }
  }
  serializer.object(enrollment);
  serializer.object(record.checkpoint);
  if constexpr (!writing)
  {
    if (enrollment.phase == ProdigyAuthorityEnrollment::Phase::inactive ||
        !enrollment.valid() || !record.checkpoint.valid() || !serializer.adapter().isCompletedSuccessfully())
      serializer.adapter().error(bitsery::ReaderError::InvalidData);
  }
}

class ProdigyPersistentStoredLocalBrainState {
public:

  uint64_t secretVersion = 0;
  ProdigyPersistentLocalBrainState state;
};

template <typename S>
static void serialize(S&& serializer, ProdigyPersistentStoredLocalBrainState& record)
{
  serializer.value8b(record.secretVersion);
  serializer.object(record.state);
}

class ProdigyPersistentBootStateSecrets {
public:

  String bootstrapSshPrivateKeyOpenSSH;
  String bootstrapSshHostPrivateKeyOpenSSH;

  bool empty(void) const
  {
    return bootstrapSshPrivateKeyOpenSSH.size() == 0 && bootstrapSshHostPrivateKeyOpenSSH.size() == 0;
  }

  void clear(void)
  {
    prodigyClearPersistentSecretString(bootstrapSshPrivateKeyOpenSSH);
    prodigyClearPersistentSecretString(bootstrapSshHostPrivateKeyOpenSSH);
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyPersistentBootStateSecrets& secrets)
{
  serializer.text1b(secrets.bootstrapSshPrivateKeyOpenSSH, UINT32_MAX);
  serializer.text1b(secrets.bootstrapSshHostPrivateKeyOpenSSH, UINT32_MAX);
}

class ProdigyPersistentApplicationTlsVaultFactorySecrets {
public:

  String rootKeyPem;
  String intermediateKeyPem;

  bool empty(void) const
  {
    return rootKeyPem.size() == 0 && intermediateKeyPem.size() == 0;
  }

  void clear(void)
  {
    prodigyClearPersistentSecretString(rootKeyPem);
    prodigyClearPersistentSecretString(intermediateKeyPem);
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyPersistentApplicationTlsVaultFactorySecrets& secrets)
{
  serializer.text1b(secrets.rootKeyPem, UINT32_MAX);
  serializer.text1b(secrets.intermediateKeyPem, UINT32_MAX);
}

class ProdigyPersistentApiCredentialSecret {
public:

  String name;
  String provider;
  uint64_t generation = 0;
  String material;

  void clear(void)
  {
    prodigyClearPersistentSecretString(material);
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyPersistentApiCredentialSecret& secret)
{
  serializer.text1b(secret.name, UINT32_MAX);
  serializer.text1b(secret.provider, UINT32_MAX);
  serializer.value8b(secret.generation);
  serializer.text1b(secret.material, UINT32_MAX);
}

class ProdigyPersistentApplicationApiCredentialSetSecrets {
public:

  Vector<ProdigyPersistentApiCredentialSecret> credentials;

  bool empty(void) const
  {
    return credentials.empty();
  }

  void clear(void)
  {
    for (auto& credential : credentials)
    {
      credential.clear();
    }

    credentials.clear();
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyPersistentApplicationApiCredentialSetSecrets& secrets)
{
  serializer.object(secrets.credentials);
}

class ProdigyPersistentTlsResumptionEpochSecret {
public:

  String registryKey;
  uint64_t generation = 0;
  uint8_t keyID[16] = {};
  uint8_t masterSecret[32] = {};

  void clear(void)
  {
    prodigyClearPersistentSecretBytes(masterSecret, sizeof(masterSecret));
  }
};

// The transport authority root is private snapshot material.  The public
// ledger binds it through epoch, key epoch and the exact master-authority
// generation; it is never reconstructed from bootstrap defaults.
class ProdigyPersistentTransportCredentialAuthorityRootSecret {
public:
  ProdigyTransportCredentialAuthorityRoot root = {};

  void clear(void) { OPENSSL_cleanse(root.root, sizeof(root.root)); root = {}; }
};

template <typename S>
static void serialize(S&& serializer, ProdigyPersistentTransportCredentialAuthorityRootSecret& secret)
{
  serializer.value8b(secret.root.authorityEpoch);
  serializer.value8b(secret.root.keyEpoch);
  serializer.value8b(secret.root.authorityGeneration);
  for (uint8_t& byte : secret.root.root) serializer.value1b(byte);
}

// The two secrets of the Mothership management endpoint. The public snapshot
// keeps the address, port and Mothership public key in the v38 authority tail.
class ProdigyPersistentManagementEndpointSecret {
public:
  std::array<uint8_t, 32> clusterStaticPrivateKey = {};
  std::array<uint8_t, 32> psk = {};

  void clear(void)
  {
    OPENSSL_cleanse(clusterStaticPrivateKey.data(), clusterStaticPrivateKey.size());
    OPENSSL_cleanse(psk.data(), psk.size());
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyPersistentManagementEndpointSecret& secret)
{
  for (uint8_t& byte : secret.clusterStaticPrivateKey) serializer.value1b(byte);
  for (uint8_t& byte : secret.psk) serializer.value1b(byte);
}

template <typename S>
static void serialize(S&& serializer, ProdigyPersistentTlsResumptionEpochSecret& secret)
{
  serializer.text1b(secret.registryKey, UINT32_MAX);
  serializer.value8b(secret.generation);
  for (uint8_t& byte : secret.keyID)
  {
    serializer.value1b(byte);
  }
  for (uint8_t& byte : secret.masterSecret)
  {
    serializer.value1b(byte);
  }
}

class ProdigyPersistentPublicTlsCertificateSecret {
public:

  String identityName;
  uint64_t generation = 0;
  String keyPem;

  void clear(void)
  {
    prodigyClearPersistentSecretString(keyPem);
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyPersistentPublicTlsCertificateSecret& secret)
{
  serializer.text1b(secret.identityName, UINT32_MAX);
  serializer.value8b(secret.generation);
  serializer.text1b(secret.keyPem, UINT32_MAX);
}

class ProdigyPersistentPendingAddMachinesOperationSecrets {
public:

  uint64_t operationID = 0;
  String bootstrapSshPrivateKeyOpenSSH;
  String bootstrapSshHostPrivateKeyOpenSSH;

  bool empty(void) const
  {
    return bootstrapSshPrivateKeyOpenSSH.size() == 0 && bootstrapSshHostPrivateKeyOpenSSH.size() == 0;
  }

  void clear(void)
  {
    prodigyClearPersistentSecretString(bootstrapSshPrivateKeyOpenSSH);
    prodigyClearPersistentSecretString(bootstrapSshHostPrivateKeyOpenSSH);
  }
};

// Runtime plans include transport pairings and CID keys as well as credentials.
// Keep each complete runtime record private; the public placeholder retains
// only the stable machine/container identity used for one-to-one restoration.
class ProdigyPersistentContainerRuntimeStateSecrets {
public:

  uint128_t machineUUID = 0;
  uint128_t containerUUID = 0;
  BrainReplicatedContainerRuntimeState runtimeState;

  void clear(void)
  {
    runtimeState = {};
  }
};

// The retirement carrier is durable public authority state, but a pending
// intent's captured Neuron bootstrap includes its credential bundle.  Keep the
// immutable identity visible to bind the public descriptor to this existing
// snapshot-secret sidecar; keep only the replay payload private.
class ProdigyPersistentContainerRetirementBootstrapSecrets {
public:
  uint128_t containerUUID = 0;
  uint64_t deploymentID = 0;
  uint16_t applicationID = 0;
  uint128_t machineUUID = 0;
  uint64_t topologyOperationID = 0;
  uint32_t sourceEpoch = 0;
  uint32_t targetEpoch = 0;
  uint64_t intentGeneration = 0;
  String bootstrap;

  bool matches(const ProdigyContainerRetirementIntent& intent) const
  {
    ProdigyContainerRetirementIntent identity = {};
    identity.containerUUID = containerUUID;
    identity.deploymentID = deploymentID;
    identity.applicationID = applicationID;
    identity.machineUUID = machineUUID;
    identity.topologyOperationID = topologyOperationID;
    identity.sourceEpoch = sourceEpoch;
    identity.targetEpoch = targetEpoch;
    identity.intentGeneration = intentGeneration;
    return identity.sameIdentity(intent);
  }

  void clear(void)
  {
    prodigyClearPersistentSecretString(bootstrap);
  }
};

// Kept separate from the v1 sidecar so existing pending stateful snapshots
// retain their exact secret framing. Its retired paired-migration binding slot
// stays positional and must be all zero (see
// prodigySerializeRetiredPairedMigrationBinding).
class ProdigyPersistentContainerRetirementBootstrapSecretsV2 {
public:
  uint128_t containerUUID = 0;
  uint64_t deploymentID = 0;
  uint16_t applicationID = 0;
  uint128_t machineUUID = 0;
  uint64_t topologyOperationID = 0;
  uint32_t sourceEpoch = 0;
  uint32_t targetEpoch = 0;
  uint64_t intentGeneration = 0;
  ProdigyContainerRetirementKind kind = ProdigyContainerRetirementKind::statefulTopology;
  String bootstrap;

  bool matches(const ProdigyContainerRetirementIntent& intent) const
  {
    return containerUUID == intent.containerUUID && deploymentID == intent.deploymentID &&
           applicationID == intent.applicationID && machineUUID == intent.machineUUID &&
           topologyOperationID == intent.topologyOperationID && sourceEpoch == intent.sourceEpoch &&
           targetEpoch == intent.targetEpoch && intentGeneration == intent.intentGeneration &&
           kind == intent.kind;
  }

  void clear(void)
  {
    prodigyClearPersistentSecretString(bootstrap);
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyPersistentContainerRetirementBootstrapSecrets& secrets)
{
  serializer.value16b(secrets.containerUUID);
  serializer.value8b(secrets.deploymentID);
  serializer.value2b(secrets.applicationID);
  serializer.value16b(secrets.machineUUID);
  serializer.value8b(secrets.topologyOperationID);
  serializer.value4b(secrets.sourceEpoch);
  serializer.value4b(secrets.targetEpoch);
  serializer.value8b(secrets.intentGeneration);
  serializer.text1b(secrets.bootstrap, prodigyContainerRetirementJournalMaximumBootstrapBytes);
}

template <typename S>
static void serialize(S&& serializer, ProdigyPersistentContainerRetirementBootstrapSecretsV2& secrets)
{
  serializer.value16b(secrets.containerUUID);
  serializer.value8b(secrets.deploymentID);
  serializer.value2b(secrets.applicationID);
  serializer.value16b(secrets.machineUUID);
  serializer.value8b(secrets.topologyOperationID);
  serializer.value4b(secrets.sourceEpoch);
  serializer.value4b(secrets.targetEpoch);
  serializer.value8b(secrets.intentGeneration);
  serializer.value1b(secrets.kind);
  prodigySerializeRetiredPairedMigrationBinding(serializer);
  serializer.text1b(secrets.bootstrap, prodigyContainerRetirementJournalMaximumBootstrapBytes);
}

template <typename S>
static void serialize(S&& serializer, ProdigyPersistentContainerRuntimeStateSecrets& secrets)
{
  serializer.value16b(secrets.machineUUID);
  serializer.value16b(secrets.containerUUID);
  serializer.object(secrets.runtimeState);
}

template <typename S>
static void serialize(S&& serializer, ProdigyPersistentPendingAddMachinesOperationSecrets& secrets)
{
  serializer.value8b(secrets.operationID);
  serializer.text1b(secrets.bootstrapSshPrivateKeyOpenSSH, UINT32_MAX);
  serializer.text1b(secrets.bootstrapSshHostPrivateKeyOpenSSH, UINT32_MAX);
}

class ProdigyPersistentBrainSnapshotSecrets {
public:

  String bootstrapSshPrivateKeyOpenSSH;
  String bootstrapSshHostPrivateKeyOpenSSH;
  String dnsCredentialMaterial;
  bytell_hash_map<uint16_t, ProdigyPersistentApplicationTlsVaultFactorySecrets> tlsVaultFactorySecretsByApp;
  bytell_hash_map<uint16_t, ProdigyPersistentApplicationApiCredentialSetSecrets> apiCredentialSecretsByApp;
  Vector<ProdigyPersistentTlsResumptionEpochSecret> tlsResumptionEpochSecrets;
  Vector<ProdigyPersistentPublicTlsCertificateSecret> publicTlsCertificateSecrets;
  String transportTLSAuthorityClusterRootKeyPem;
  Vector<ProdigyPersistentPendingAddMachinesOperationSecrets> pendingAddMachinesOperationSecrets;
  // Container bootstraps contain credential bundles and transport identities.
  // Keep the exact replay payload in the existing private snapshot sidecar.
  Vector<String> localContainerBootstraps;
  Vector<ProdigyPersistentUpdateSelfMachineRecoveryWitness> machineRecoveryWitnesses;
  Vector<ProdigyPersistentContainerRuntimeStateSecrets> containerRuntimeStateSecrets;
  // Desired serving plans use the same private record shape as observed
  // runtime plans, but carry a distinct public descriptor vector.
  Vector<ProdigyPersistentContainerRuntimeStateSecrets> servingRuntimeStateSecrets;
  Vector<ProdigyPersistentContainerRetirementBootstrapSecrets> containerRetirementBootstrapSecrets;
  Vector<ProdigyPersistentContainerRetirementBootstrapSecretsV2> containerRetirementBootstrapSecretsV2;
  Vector<ProdigyPersistentTransportCredentialAuthorityRootSecret> transportCredentialAuthorityRootSecrets;
  // Zero or one entry; trailing sidecar field written only when present.
  Vector<ProdigyPersistentManagementEndpointSecret> managementEndpointSecrets;

  bool empty(void) const
  {
    return bootstrapSshPrivateKeyOpenSSH.size() == 0 && bootstrapSshHostPrivateKeyOpenSSH.size() == 0 && dnsCredentialMaterial.size() == 0 && tlsVaultFactorySecretsByApp.empty() && apiCredentialSecretsByApp.empty() && tlsResumptionEpochSecrets.empty() && publicTlsCertificateSecrets.empty() && transportTLSAuthorityClusterRootKeyPem.size() == 0 && pendingAddMachinesOperationSecrets.empty() && localContainerBootstraps.empty() && machineRecoveryWitnesses.empty() && containerRuntimeStateSecrets.empty() && servingRuntimeStateSecrets.empty() && containerRetirementBootstrapSecrets.empty() && containerRetirementBootstrapSecretsV2.empty() && transportCredentialAuthorityRootSecrets.empty() && managementEndpointSecrets.empty();
  }

  void clear(void)
  {
    prodigyClearPersistentSecretString(bootstrapSshPrivateKeyOpenSSH);
    prodigyClearPersistentSecretString(bootstrapSshHostPrivateKeyOpenSSH);
    prodigyClearPersistentSecretString(dnsCredentialMaterial);
    prodigyClearPersistentSecretString(transportTLSAuthorityClusterRootKeyPem);

    for (auto& [applicationID, factorySecrets] : tlsVaultFactorySecretsByApp)
    {
      (void)applicationID;
      factorySecrets.clear();
    }

    for (auto& [applicationID, credentialSecrets] : apiCredentialSecretsByApp)
    {
      (void)applicationID;
      credentialSecrets.clear();
    }

    for (auto& epochSecret : tlsResumptionEpochSecrets)
    {
      epochSecret.clear();
    }

    for (auto& certificateSecret : publicTlsCertificateSecrets)
    {
      certificateSecret.clear();
    }

    for (auto& operationSecrets : pendingAddMachinesOperationSecrets)
    {
      operationSecrets.clear();
    }
    tlsVaultFactorySecretsByApp.clear();
    apiCredentialSecretsByApp.clear();
    tlsResumptionEpochSecrets.clear();
    publicTlsCertificateSecrets.clear();
    pendingAddMachinesOperationSecrets.clear();
    for (String& bootstrap : localContainerBootstraps)
    {
      prodigyClearPersistentSecretString(bootstrap);
    }
    localContainerBootstraps.clear();
    for (auto& witness : machineRecoveryWitnesses)
    {
      for (String& bootstrap : witness.containerBootstraps)
      {
        prodigyClearPersistentSecretString(bootstrap);
      }
      witness.containerBootstraps.clear();
    }
    machineRecoveryWitnesses.clear();
    for (auto& runtimeStateSecrets : containerRuntimeStateSecrets)
    {
      runtimeStateSecrets.clear();
    }
    containerRuntimeStateSecrets.clear();
    for (auto& runtimeStateSecrets : servingRuntimeStateSecrets)
    {
      runtimeStateSecrets.clear();
    }
    servingRuntimeStateSecrets.clear();
    for (auto& retirementSecrets : containerRetirementBootstrapSecrets)
    {
      retirementSecrets.clear();
    }
    containerRetirementBootstrapSecrets.clear();
    for (auto& retirementSecrets : containerRetirementBootstrapSecretsV2)
    {
      retirementSecrets.clear();
    }
    containerRetirementBootstrapSecretsV2.clear();
    for (auto& authorityRoot : transportCredentialAuthorityRootSecrets) authorityRoot.clear();
    transportCredentialAuthorityRootSecrets.clear();
    for (auto& endpointSecret : managementEndpointSecrets) endpointSecret.clear();
    managementEndpointSecrets.clear();
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyPersistentBrainSnapshotSecrets& secrets)
{
  serializer.text1b(secrets.bootstrapSshPrivateKeyOpenSSH, UINT32_MAX);
  serializer.text1b(secrets.bootstrapSshHostPrivateKeyOpenSSH, UINT32_MAX);
  serializer.text1b(secrets.dnsCredentialMaterial, UINT32_MAX);
  serializer.object(secrets.tlsVaultFactorySecretsByApp);
  serializer.object(secrets.apiCredentialSecretsByApp);
  serializer.object(secrets.tlsResumptionEpochSecrets);
  serializer.object(secrets.publicTlsCertificateSecrets);
  serializer.text1b(secrets.transportTLSAuthorityClusterRootKeyPem, UINT32_MAX);
  {
    // Retired Mothership tunnel-gateway server key. Writers emit it empty; a
    // reader rejects any other content. The byte layout is unchanged.
    using RetiredSecretSerializer = std::remove_cv_t<std::remove_reference_t<S>>;
    String retiredTunnelGatewayServerKeyPem = {};
    serializer.text1b(retiredTunnelGatewayServerKeyPem, UINT32_MAX);
    const bool retiredPresent = !retiredTunnelGatewayServerKeyPem.empty();
    prodigyClearPersistentSecretString(retiredTunnelGatewayServerKeyPem);
    if constexpr (!ProdigyPersistentSerializerIsWriter<RetiredSecretSerializer>::value)
      if constexpr (requires { serializer.adapter().error(bitsery::ReaderError::InvalidData); })
        if (retiredPresent)
        {
          serializer.adapter().error(bitsery::ReaderError::InvalidData);
          return;
        }
  }
  serializer.object(secrets.pendingAddMachinesOperationSecrets);
  // This sidecar is a top-level record. Older records end at the preceding
  // field; their bootstraps remain in the public snapshot until the next save.
  using Serializer = std::remove_cv_t<std::remove_reference_t<S>>;
  if constexpr (ProdigyPersistentSerializerIsWriter<Serializer>::value)
  {
    serializer.object(secrets.localContainerBootstraps);
  }
  else if (serializer.adapter().isCompletedSuccessfully() == false)
  {
    serializer.object(secrets.localContainerBootstraps);
  }
  if constexpr (ProdigyPersistentSerializerIsWriter<Serializer>::value)
  {
    serializer.object(secrets.machineRecoveryWitnesses);
  }
  else if (serializer.adapter().isCompletedSuccessfully() == false)
  {
    serializer.object(secrets.machineRecoveryWitnesses);
  }
  if constexpr (ProdigyPersistentSerializerIsWriter<Serializer>::value)
  {
    serializer.object(secrets.containerRuntimeStateSecrets);
  }
  else if (serializer.adapter().isCompletedSuccessfully() == false)
  {
    serializer.object(secrets.containerRuntimeStateSecrets);
  }
  if constexpr (ProdigyPersistentSerializerIsWriter<Serializer>::value)
  {
    // Preserve the established sidecar bytes until a new feature is active.
    if (!secrets.servingRuntimeStateSecrets.empty() || !secrets.containerRetirementBootstrapSecrets.empty() ||
        !secrets.containerRetirementBootstrapSecretsV2.empty() || !secrets.transportCredentialAuthorityRootSecrets.empty() ||
        !secrets.managementEndpointSecrets.empty())
      serializer.object(secrets.servingRuntimeStateSecrets);
  }
  else if (serializer.adapter().isCompletedSuccessfully() == false)
  {
    serializer.object(secrets.servingRuntimeStateSecrets);
  }
  if constexpr (ProdigyPersistentSerializerIsWriter<Serializer>::value)
  {
    if (!secrets.servingRuntimeStateSecrets.empty() || !secrets.containerRetirementBootstrapSecrets.empty() ||
        !secrets.containerRetirementBootstrapSecretsV2.empty() || !secrets.transportCredentialAuthorityRootSecrets.empty() ||
        !secrets.managementEndpointSecrets.empty())
      serializer.object(secrets.containerRetirementBootstrapSecrets);
  }
  else if (serializer.adapter().isCompletedSuccessfully() == false)
  {
    serializer.object(secrets.containerRetirementBootstrapSecrets);
  }
  if constexpr (ProdigyPersistentSerializerIsWriter<Serializer>::value)
  {
    if (!secrets.containerRetirementBootstrapSecretsV2.empty() || !secrets.transportCredentialAuthorityRootSecrets.empty() ||
        !secrets.managementEndpointSecrets.empty())
      serializer.object(secrets.containerRetirementBootstrapSecretsV2);
  }
  else if (serializer.adapter().isCompletedSuccessfully() == false)
  {
    serializer.object(secrets.containerRetirementBootstrapSecretsV2);
  }
  // Retired positional slot: the cluster-pair enrollment root sidecar
  // container. Writers emit the canonical empty container (one zero count
  // byte) whenever a later field follows; readers reject any other count.
  if constexpr (ProdigyPersistentSerializerIsWriter<Serializer>::value)
  {
    if (!secrets.transportCredentialAuthorityRootSecrets.empty() || !secrets.managementEndpointSecrets.empty())
    {
      uint8_t retiredClusterPairRootCount = 0;
      serializer.value1b(retiredClusterPairRootCount);
    }
  }
  else if (serializer.adapter().isCompletedSuccessfully() == false)
  {
    uint8_t retiredClusterPairRootCount = 0;
    serializer.value1b(retiredClusterPairRootCount);
    if (retiredClusterPairRootCount != 0)
    {
      serializer.adapter().error(bitsery::ReaderError::InvalidData);
      return;
    }
  }
  if constexpr (ProdigyPersistentSerializerIsWriter<Serializer>::value)
  {
    if (!secrets.transportCredentialAuthorityRootSecrets.empty() || !secrets.managementEndpointSecrets.empty())
      serializer.container(secrets.transportCredentialAuthorityRootSecrets, 1,
        [](auto& nested, ProdigyPersistentTransportCredentialAuthorityRootSecret& secret) { nested.object(secret); });
  }
  else if (serializer.adapter().isCompletedSuccessfully() == false)
  {
    serializer.container(secrets.transportCredentialAuthorityRootSecrets, 1,
      [](auto& nested, ProdigyPersistentTransportCredentialAuthorityRootSecret& secret) { nested.object(secret); });
  }
  // Mothership management endpoint secrets (zero or one entry).
  if constexpr (ProdigyPersistentSerializerIsWriter<Serializer>::value)
  {
    if (!secrets.managementEndpointSecrets.empty())
      serializer.container(secrets.managementEndpointSecrets, 1,
        [](auto& nested, ProdigyPersistentManagementEndpointSecret& secret) { nested.object(secret); });
  }
  else if (serializer.adapter().isCompletedSuccessfully() == false)
  {
    serializer.container(secrets.managementEndpointSecrets, 1,
      [](auto& nested, ProdigyPersistentManagementEndpointSecret& secret) { nested.object(secret); });
    if (secrets.managementEndpointSecrets.empty() && serializer.adapter().isCompletedSuccessfully())
    {
      // An empty endpoint slot is valid only when a later trailer follows.
      serializer.adapter().error(bitsery::ReaderError::InvalidData);
      return;
    }
  }
  // The parked operator notification trailers followed the endpoint slot.
  // This build writes none and cannot interpret one.
  if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
  {
    if (!serializer.adapter().isCompletedSuccessfully())
      serializer.adapter().error(bitsery::ReaderError::InvalidData);
  }
}

class ProdigyPersistentLocalBrainStateSecrets {
public:

  String clusterRootKeyPem;
  String localKeyPem;
  ProdigyTransportNodeCredential transportNodeCredential;
  ProdigyTransportNodeCredential transportLifecycleTargetCredential;
  ProdigyTransportCredentialAuthorityRoot transportAuthorityRoot;

  bool empty(void) const
  {
    return clusterRootKeyPem.size() == 0 && localKeyPem.size() == 0 && transportNodeCredential.nodeUUID == 0 && transportLifecycleTargetCredential.nodeUUID == 0 && transportAuthorityRoot.authorityEpoch == 0;
  }

  void clear(void)
  {
    prodigyClearPersistentSecretString(clusterRootKeyPem);
    prodigyClearPersistentSecretString(localKeyPem);
    OPENSSL_cleanse(transportNodeCredential.secret, sizeof(transportNodeCredential.secret));
    transportNodeCredential = {};
    OPENSSL_cleanse(transportLifecycleTargetCredential.secret, sizeof(transportLifecycleTargetCredential.secret));
    transportLifecycleTargetCredential = {};
    transportAuthorityRoot = {};
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyPersistentLocalBrainStateSecrets& secrets)
{
  using Serializer = std::remove_cvref_t<S>;
  if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value) secrets.clear();
  serializer.text1b(secrets.clusterRootKeyPem, UINT32_MAX);
  serializer.text1b(secrets.localKeyPem, UINT32_MAX);
  if constexpr (ProdigyPersistentSerializerIsWriter<Serializer>::value)
  {
    if (secrets.transportNodeCredential.nodeUUID != 0 || secrets.transportLifecycleTargetCredential.nodeUUID != 0)
    {
      serializer.object(secrets.transportNodeCredential);
      serializer.object(secrets.transportAuthorityRoot);
    }
  }
  else if (!serializer.adapter().isCompletedSuccessfully())
  {
    serializer.object(secrets.transportNodeCredential);
    serializer.object(secrets.transportAuthorityRoot);
  }
  // Marker PRSK1 (0x5041495250534b31) tagged the retired cluster-pair
  // control credentials. It is never written again and fails closed below.
  constexpr uint64_t lifecycleMarker = 0x41454749534c5341ULL;
  if constexpr (ProdigyPersistentSerializerIsWriter<Serializer>::value)
  {
    if (secrets.transportLifecycleTargetCredential.nodeUUID != 0)
    {
      uint64_t marker = lifecycleMarker;
      serializer.value8b(marker);
      serializer.object(secrets.transportLifecycleTargetCredential);
    }
  }
  else
  {
    bool lifecycleSeen = false;
    while (!serializer.adapter().isCompletedSuccessfully())
    {
      uint64_t marker = 0;
      serializer.value8b(marker);
      if (marker == lifecycleMarker && !lifecycleSeen)
      {
        lifecycleSeen = true;
        serializer.object(secrets.transportLifecycleTargetCredential);
        if (!secrets.transportLifecycleTargetCredential.valid())
        { serializer.adapter().error(bitsery::ReaderError::InvalidData); return; }
      }
      else { serializer.adapter().error(bitsery::ReaderError::InvalidData); return; }
    }
  }
}

static inline void prodigyExtractPersistentBootStateSecrets(
    const ProdigyPersistentBootState& state,
    ProdigyPersistentBootState& publicState,
    ProdigyPersistentBootStateSecrets& secrets)
{
  publicState = state;
  secrets.clear();

  secrets.bootstrapSshPrivateKeyOpenSSH = state.bootstrapSshKeyPackage.privateKeyOpenSSH;
  secrets.bootstrapSshHostPrivateKeyOpenSSH = state.bootstrapSshHostKeyPackage.privateKeyOpenSSH;
  prodigyClearPersistentSSHPrivateKey(publicState.bootstrapSshKeyPackage);
  prodigyClearPersistentSSHPrivateKey(publicState.bootstrapSshHostKeyPackage);
}

static inline void prodigyApplyPersistentBootStateSecrets(
    ProdigyPersistentBootState& state,
    const ProdigyPersistentBootStateSecrets& secrets)
{
  state.bootstrapSshKeyPackage.privateKeyOpenSSH = secrets.bootstrapSshPrivateKeyOpenSSH;
  state.bootstrapSshHostKeyPackage.privateKeyOpenSSH = secrets.bootstrapSshHostPrivateKeyOpenSSH;
}

static bool prodigyParsePersistentContainerRetirementDescriptor(
    const TaskExecutionRecord& carrier, ProdigyContainerRetirementJournal& journal)
{
  journal = {};
  if (!prodigyContainerRetirementJournalCarrier(carrier) ||
      carrier.fingerprint.size() > prodigyContainerRetirementJournalMaximumPayloadBytes ||
      BitseryEngine::deserializeSafe(carrier.fingerprint, journal) == false ||
      !prodigyContainerRetirementJournalVersionSupported(
          journal.version, ProdigyContainerRetirementJournal::readerVersion) ||
      journal.intents.empty() ||
      journal.intents.size() > prodigyContainerRetirementJournalMaximumEntries)
  {
    return false;
  }
  // Public descriptors deliberately omit every bootstrap.  Validate the
  // complete journal through the single authoritative validator after
  // converting that omission to terminal form.
  ProdigyContainerRetirementJournal bootstrapOmittedJournal = journal;
  for (auto& intent : bootstrapOmittedJournal.intents)
  {
    if (!intent.bootstrap.empty()) return false;
    intent.killAcked = true;
  }
  return prodigyValidateContainerRetirementJournal(bootstrapOmittedJournal);
}

static bool prodigyPersistentWriteContainerRetirementDescriptor(
    TaskExecutionRecord& carrier, ProdigyContainerRetirementJournal& journal)
{
  String encoded = {};
  BitseryEngine::serialize(encoded, journal);
  if (encoded.size() > prodigyContainerRetirementJournalMaximumPayloadBytes)
  {
    return false;
  }
  carrier.fingerprint = std::move(encoded);
  return true;
}


static bool prodigyTransportCredentialSameDescriptorIgnoringState(
    const ProdigyTransportCredentialEnrollment& lhs, const ProdigyTransportCredentialEnrollment& rhs)
{
  return lhs.operationUUID == rhs.operationUUID && lhs.nodeUUID == rhs.nodeUUID && lhs.clusterUUID == rhs.clusterUUID &&
      lhs.authorityEpoch == rhs.authorityEpoch && lhs.keyEpoch == rhs.keyEpoch &&
      lhs.authorityGeneration == rhs.authorityGeneration && lhs.role == rhs.role;
}

static bool prodigyTransportCredentialLifecycleFrozenElectorateMatches(
    const ProdigyTransportCredentialEnrollmentOperation& operation,
    const Vector<ProdigyTransportCredentialEnrollment>& ledger, bool active)
{
  Vector<uint128_t> expected;
  uint32_t predecessors = 0, successors = 0;
  for (const auto& enrollment : ledger)
  {
    if (enrollment.clusterUUID != operation.predecessor.clusterUUID ||
        enrollment.authorityEpoch != operation.predecessor.authorityEpoch ||
        enrollment.keyEpoch != operation.predecessor.keyEpoch) return false;
    if (enrollment.operationUUID == operation.predecessor.operationUUID)
    {
      if (!prodigyTransportCredentialSameDescriptorIgnoringState(enrollment, operation.predecessor) ||
          enrollment.state != (active ? ProdigyTransportCredentialEnrollmentState::revoked : ProdigyTransportCredentialEnrollmentState::active)) return false;
      ++predecessors;
    }
    if (operation.lifecycleKind == ProdigyTransportCredentialLifecycleKind::rotate &&
        enrollment.operationUUID == operation.successor.operationUUID)
    {
      if (!active || !prodigyTransportCredentialSameDescriptorIgnoringState(enrollment, operation.successor) ||
          enrollment.state != ProdigyTransportCredentialEnrollmentState::active) return false;
      ++successors;
    }
    if (enrollment.role == ProdigyTransportCredentialNodeRole::brain &&
        enrollment.state == ProdigyTransportCredentialEnrollmentState::active &&
        enrollment.authorityGeneration <= operation.frozenAuthorityGeneration)
      expected.push_back(enrollment.nodeUUID);
  }
  if (active && operation.predecessor.role == ProdigyTransportCredentialNodeRole::brain)
    expected.push_back(operation.predecessor.nodeUUID);
  std::sort(expected.begin(), expected.end());
  auto actual = operation.electorate;
  std::sort(actual.begin(), actual.end());
  return predecessors == 1 && successors == (active && operation.lifecycleKind == ProdigyTransportCredentialLifecycleKind::rotate ? 1U : 0U) &&
      !actual.empty() && actual == expected && std::adjacent_find(actual.begin(), actual.end()) == actual.end();
}

static bool prodigyValidatePersistentTransportCredentialEnrollmentOperations(
    const Vector<ProdigyTransportCredentialEnrollmentOperation>& operations,
    const Vector<ProdigyTransportCredentialEnrollment>& enrollments,
    uint64_t runtimeAuthorityGeneration,
    String *failure = nullptr)
{
  if (operations.size() > ProdigyTransportCredentialEnrollmentMaximumRecords) return false;
  const ProdigyTransportCredentialEnrollmentOperation *unfinishedCohort = nullptr;
  uint32_t unfinishedLifecycle = 0;
  for (uint32_t index = 0; index < operations.size(); ++index)
  {
    const auto& operation = operations[index];
    if (!operation.valid() || operation.transitionGeneration > runtimeAuthorityGeneration)
    { if (failure) failure->assign("persistent transport credential operation is malformed"_ctv); return false; }
    if (operation.lifecycle())
    {
      for (uint32_t prior = 0; prior < operations.size(); ++prior)
      {
        if (prior == index) continue;
        const auto& previous = operations[prior];
        if ((previous.lifecycle() && previous.lifecycleOperationUUID == operation.lifecycleOperationUUID) ||
            previous.enrollment.operationUUID == operation.lifecycleOperationUUID ||
            (previous.lifecycle() && (previous.predecessor.operationUUID == operation.lifecycleOperationUUID ||
                                     previous.successor.operationUUID == operation.lifecycleOperationUUID)))
        { if (failure) failure->assign("persistent duplicate transport lifecycle operation identity"_ctv); return false; }
        if (previous.lifecycle() && previous.lifecyclePhase != ProdigyTransportCredentialLifecyclePhase::complete &&
            operation.lifecyclePhase != ProdigyTransportCredentialLifecyclePhase::complete &&
            previous.predecessor.nodeUUID == operation.predecessor.nodeUUID && previous.predecessor.role == operation.predecessor.role)
        { if (failure) failure->assign("persistent concurrent transport lifecycle operation"_ctv); return false; }
      }
      for (const auto& enrollment : enrollments)
        if (enrollment.operationUUID == operation.lifecycleOperationUUID)
        { if (failure) failure->assign("persistent transport lifecycle UUID aliases enrollment"_ctv); return false; }
      const bool active = operation.lifecyclePhase == ProdigyTransportCredentialLifecyclePhase::active;
      const bool complete = operation.lifecyclePhase == ProdigyTransportCredentialLifecyclePhase::complete;
      if (!complete && !prodigyTransportCredentialLifecycleFrozenElectorateMatches(operation, enrollments, active))
      { if (failure) failure->assign("persistent transport lifecycle electorate is inconsistent"_ctv); return false; }
      if (complete)
      {
        bool predecessorKnown = false, successorKnown = operation.lifecycleKind == ProdigyTransportCredentialLifecycleKind::revoke;
        for (const auto& enrollment : enrollments)
        {
          predecessorKnown |= prodigyTransportCredentialSameDescriptorIgnoringState(enrollment, operation.predecessor) &&
              enrollment.state == ProdigyTransportCredentialEnrollmentState::revoked;
          successorKnown |= prodigyTransportCredentialSameDescriptorIgnoringState(enrollment, operation.successor) &&
              (enrollment.state == ProdigyTransportCredentialEnrollmentState::active || enrollment.state == ProdigyTransportCredentialEnrollmentState::revoked);
        }
        for (uint128_t voter : operation.electorate)
          if (std::none_of(enrollments.begin(), enrollments.end(), [&](const auto& entry) {
            return entry.nodeUUID == voter && entry.role == ProdigyTransportCredentialNodeRole::brain &&
                entry.clusterUUID == operation.predecessor.clusterUUID && entry.authorityEpoch == operation.predecessor.authorityEpoch &&
                entry.keyEpoch == operation.predecessor.keyEpoch && entry.authorityGeneration <= operation.frozenAuthorityGeneration &&
                entry.state != ProdigyTransportCredentialEnrollmentState::pending;
          })) return false;
        if (!predecessorKnown || !successorKnown)
        { if (failure) failure->assign("persistent terminal transport lifecycle has unknown descriptor"_ctv); return false; }
      }
      if (!complete) ++unfinishedLifecycle;
      continue;
    }
    bool found = false;
    for (const auto& enrollment : enrollments)
    {
      found |= enrollment == operation.enrollment;
      // Delivered enrollment receipts remain immutable after a later scoped
      // lifecycle retires their descriptor.
      if (operation.phase == ProdigyTransportCredentialEnrollmentOperationPhase::delivered &&
          enrollment.state == ProdigyTransportCredentialEnrollmentState::revoked &&
          prodigyTransportCredentialSameDescriptorIgnoringState(enrollment, operation.enrollment))
        found |= std::any_of(operations.begin(), operations.end(), [&](const auto& lifecycle) {
          return lifecycle.lifecycle() && uint8_t(lifecycle.lifecyclePhase) >= uint8_t(ProdigyTransportCredentialLifecyclePhase::active) &&
              prodigyTransportCredentialSameDescriptorIgnoringState(lifecycle.predecessor, enrollment);
        });
    }
    if (!found) { if (failure) failure->assign("persistent transport credential operation has no ledger enrollment"_ctv); return false; }
    if (operation.phase == ProdigyTransportCredentialEnrollmentOperationPhase::pending ||
        operation.phase == ProdigyTransportCredentialEnrollmentOperationPhase::active)
    {
      if ((unfinishedCohort != nullptr &&
           (!prodigyTransportCredentialSameCohort(unfinishedCohort->enrollment, operation.enrollment) ||
            unfinishedCohort->pinnedMasterAuthorityEpoch != operation.pinnedMasterAuthorityEpoch)) ||
          !prodigyTransportCredentialElectorateMatches(operation.enrollment, operation.electorate, enrollments))
      { if (failure) failure->assign("persistent transport credential operation electorate is inconsistent"_ctv); return false; }
      unfinishedCohort = &operation;
    }
    const ProdigyTransportCredentialEnrollmentOperation *cohort = nullptr;
    for (uint32_t prior = 0; prior < index; ++prior)
    {
      if (operations[prior].enrollment.operationUUID == operation.enrollment.operationUUID)
      { if (failure) failure->assign("persistent duplicate transport credential operation"_ctv); return false; }
      if (cohort == nullptr && prodigyTransportCredentialSameCohort(operations[prior].enrollment, operation.enrollment))
        cohort = &operations[prior];
    }
    if (cohort != nullptr)
    {
      auto voters = operation.electorate;
      auto cohortVoters = cohort->electorate;
      std::sort(voters.begin(), voters.end());
      std::sort(cohortVoters.begin(), cohortVoters.end());
      const bool pending = operation.phase == ProdigyTransportCredentialEnrollmentOperationPhase::pending;
      const bool cohortPending = cohort->phase == ProdigyTransportCredentialEnrollmentOperationPhase::pending;
      if (voters != cohortVoters || pending != cohortPending)
      { if (failure) failure->assign("persistent transport credential cohort is partially activated or has different voters"_ctv); return false; }
    }
    else
    {
      // Terminal history cannot reconstruct the old active set after a voter
      // is revoked, and never authorizes another release. Its recorded voters
      // must nevertheless be real, older Brain enrollments. Unfinished
      // operations above require the exact current pre-cohort electorate.
      Vector<uint128_t> knownVoters;
      for (const auto& enrollment : enrollments)
        if (enrollment.clusterUUID == operation.enrollment.clusterUUID &&
            enrollment.authorityEpoch == operation.enrollment.authorityEpoch &&
            enrollment.keyEpoch == operation.enrollment.keyEpoch &&
            enrollment.authorityGeneration < operation.enrollment.authorityGeneration &&
            enrollment.role == ProdigyTransportCredentialNodeRole::brain &&
            (enrollment.state == ProdigyTransportCredentialEnrollmentState::active ||
             enrollment.state == ProdigyTransportCredentialEnrollmentState::revoked))
          knownVoters.push_back(enrollment.nodeUUID);
      std::sort(knownVoters.begin(), knownVoters.end());
      for (uint128_t voter : operation.electorate)
        if (!std::binary_search(knownVoters.begin(), knownVoters.end(), voter))
        { if (failure) failure->assign("persistent transport credential cohort has an unknown voter"_ctv); return false; }
    }
  }
  if (unfinishedLifecycle > 1 || (unfinishedLifecycle != 0 && unfinishedCohort != nullptr))
  { if (failure) failure->assign("persistent transport lifecycle overlaps unfinished enrollment"_ctv); return false; }
  // Initial provisioning has no enrollment operations. Once a later cohort
  // has an operation, however, every ledger member of that cohort must have
  // its matching operation. The addMachines owner additionally checks the
  // journal's exact role set, including targets missing from both vectors.
  for (const auto& enrollment : enrollments)
  {
    bool hasCohort = false, hasOperation = false;
    for (const auto& operation : operations)
    {
      hasCohort |= prodigyTransportCredentialSameCohort(enrollment, operation.enrollment);
      hasOperation |= enrollment == operation.enrollment ||
          (operation.phase == ProdigyTransportCredentialEnrollmentOperationPhase::delivered &&
           enrollment.state == ProdigyTransportCredentialEnrollmentState::revoked &&
           prodigyTransportCredentialSameDescriptorIgnoringState(enrollment, operation.enrollment));
    }
    if (hasCohort && !hasOperation)
    { if (failure) failure->assign("persistent transport credential cohort has an unjournaled enrollment"_ctv); return false; }
  }
  return true;
}

static bool prodigyValidatePersistentTransportCredentialEnrollments(
    const Vector<ProdigyTransportCredentialEnrollment>& enrollments,
    const ProdigyTransportCredentialAuthorityRoot *root,
    uint128_t localClusterUUID,
    uint64_t runtimeAuthorityGeneration,
    String *failure = nullptr)
{
  if (enrollments.size() > ProdigyTransportCredentialEnrollmentMaximumRecords)
  {
    if (failure) failure->assign("persistent brain snapshot has too many transport credential enrollments"_ctv);
    return false;
  }
  if (enrollments.empty())
  {
    if (root != nullptr && (root->authorityEpoch != 0 || root->keyEpoch != 0 || root->authorityGeneration != 0 ||
        std::any_of(std::begin(root->root), std::end(root->root), [](uint8_t value) { return value != 0; })))
    {
      if (failure) failure->assign("persistent brain snapshot transport authority root is orphaned"_ctv);
      return false;
    }
    return true;
  }
  if (root == nullptr || !root->valid() || root->authorityGeneration > runtimeAuthorityGeneration)
  {
    if (failure) failure->assign("persistent brain snapshot transport credential ledger has no current private authority root"_ctv);
    return false;
  }
  for (uint32_t left = 0; left < enrollments.size(); ++left)
  {
    const auto& enrollment = enrollments[left];
    if (!enrollment.valid() || enrollment.clusterUUID != localClusterUUID ||
        enrollment.authorityGeneration > runtimeAuthorityGeneration ||
        enrollment.authorityEpoch != root->authorityEpoch || enrollment.keyEpoch != root->keyEpoch ||
        enrollment.authorityGeneration < root->authorityGeneration)
    {
      if (failure) failure->assign("persistent brain snapshot transport credential enrollment is malformed or stale"_ctv);
      return false;
    }
    for (uint32_t right = 0; right < left; ++right)
    {
      if (enrollment.operationUUID == enrollments[right].operationUUID ||
          (enrollment.nodeUUID == enrollments[right].nodeUUID && enrollment.role == enrollments[right].role &&
           enrollment.state != ProdigyTransportCredentialEnrollmentState::revoked &&
           enrollments[right].state != ProdigyTransportCredentialEnrollmentState::revoked))
      {
        if (failure) failure->assign("persistent brain snapshot duplicate transport credential enrollment identity"_ctv);
        return false;
      }
    }
  }
  return true;
}

// Reconcile only from the already validated durable authority snapshot. A
// colocated Neuron's stage may lag its Brain's cutover snapshot after a crash.
// Preserve the same operation and use the ordinary local projection owner.
static inline bool prodigyRestoreLocalTransportCredentialsFromAuthority(
    const ProdigyMasterAuthorityRuntimeState& authority, ProdigyTransportCredentialNodeRole role,
    ProdigyPersistentLocalBrainState& state)
{
  if (!prodigyLocalTransportCredentialStateValid(state) ||
      !prodigyValidatePersistentTransportCredentialEnrollments(authority.transportCredentialEnrollments,
          &authority.transportCredentialAuthorityRoot, state.ownerClusterUUID, authority.generation) ||
      !prodigyValidatePersistentTransportCredentialEnrollmentOperations(authority.transportCredentialEnrollmentOperations,
          authority.transportCredentialEnrollments, authority.generation)) return false;
  const auto& root = authority.transportCredentialAuthorityRoot;
  if (state.transportCredentials.enabled)
  {
    const auto& self = state.transportCredentials.self;
    if (self.authorityEpoch != root.authorityEpoch || self.keyEpoch != root.keyEpoch ||
        self.rootAuthorityGeneration != root.authorityGeneration ||
        (self.role == ProdigyTransportCredentialNodeRole::brain &&
         CRYPTO_memcmp(state.transportCredentialAuthorityRoot.root, root.root, sizeof(root.root)) != 0)) return false;
    // A local projection can commit before its colocated Brain receives that
    // snapshot. Retain the newer local fence while ordinary replication catches up.
    if (state.transportCredentials.committedAuthorityGeneration > authority.generation)
      return role == self.role && (prodigyLocalBrainTransportCredentialRevoked(state) || !(role == ProdigyTransportCredentialNodeRole::brain &&
          state.transportCredentialLifecycleProjection.protocolVersion == 1 &&
          state.transportCredentialLifecycleProjection.operation.predecessor.role == ProdigyTransportCredentialNodeRole::brain &&
          state.transportCredentialLifecycleProjection.operation.predecessor.nodeUUID == state.uuid &&
          uint8_t(state.transportCredentialLifecycleProjection.operation.lifecyclePhase) >= uint8_t(ProdigyTransportCredentialLifecyclePhase::active)));
  }
  auto candidate = state;
  const ProdigyTransportCredentialEnrollmentOperation *selected = nullptr;
  for (const auto& operation : authority.transportCredentialEnrollmentOperations)
  {
    if (!operation.lifecycle() ||
        (operation.predecessor.role == ProdigyTransportCredentialNodeRole::neuron && operation.predecessor.nodeUUID != state.uuid) ||
        uint8_t(operation.lifecyclePhase) < uint8_t(ProdigyTransportCredentialLifecyclePhase::active)) continue;
    const bool same = candidate.transportCredentialLifecycleProjection.protocolVersion != 0 &&
        candidate.transportCredentialLifecycleProjection.operation.lifecycleOperationUUID == operation.lifecycleOperationUUID;
    ProdigyTransportCredentialBootstrap current;
    const bool predecessor = prodigyBuildLocalNeuronTransportCredentialBootstrap(candidate, current) &&
        (operation.predecessor.role == ProdigyTransportCredentialNodeRole::brain ?
         std::any_of(current.authorizedPeers.begin(), current.authorizedPeers.end(), [&](const auto& peer) {
           return prodigyTransportCredentialSameDescriptorIgnoringState(peer, operation.predecessor);
         }) : prodigyTransportNodeCredentialMatchesEnrollment(current.self, operation.predecessor));
    if (same || predecessor)
    {
      if (selected && selected->transitionGeneration == operation.transitionGeneration) return false;
      if (!selected || operation.transitionGeneration > selected->transitionGeneration) selected = &operation;
    }
  }
  if (selected)
  {
    ProdigyTransportCredentialLifecycleProjection projection;
    projection.protocolVersion = 1;
    projection.operation = *selected;
    projection.committedAuthorityGeneration = authority.generation;
    if (selected->predecessor.role == ProdigyTransportCredentialNodeRole::brain)
    {
      const auto local = std::find_if(authority.transportCredentialEnrollments.begin(), authority.transportCredentialEnrollments.end(),
          [&](const auto& entry) { return entry.nodeUUID == state.uuid && entry.role == ProdigyTransportCredentialNodeRole::neuron &&
              entry.state == ProdigyTransportCredentialEnrollmentState::active; });
      if (local == authority.transportCredentialEnrollments.end() ||
          !prodigyBuildTransportCredentialBootstrap(root, *local, authority.transportCredentialEnrollments,
              true, projection.target, authority.generation)) return false;
    }
    else if (selected->lifecycleKind == ProdigyTransportCredentialLifecycleKind::rotate &&
        !prodigyBuildTransportCredentialBootstrap(root, selected->successor, authority.transportCredentialEnrollments,
            true, projection.target, authority.generation)) return false;
    ProdigyTransportCredentialBootstrap ignored;
    bool revoked = false;
    if (!prodigyApplyLocalTransportCredentialLifecycleProjection(candidate, projection, ignored, revoked)) return false;
  }
  if (role == ProdigyTransportCredentialNodeRole::neuron && prodigyLocalNeuronTransportCredentialRevoked(candidate))
  { state = std::move(candidate); return true; }
  if (selected && role == ProdigyTransportCredentialNodeRole::brain &&
      selected->predecessor.role == role && selected->predecessor.nodeUUID == state.uuid &&
      selected->lifecycleKind == ProdigyTransportCredentialLifecycleKind::revoke)
  { state = std::move(candidate); return true; }
  if (!prodigyBuildLocalTransportCredentialState(root, authority.transportCredentialEnrollments,
      state.uuid, role, candidate, authority.generation)) return false;
  state = std::move(candidate);
  return true;
}

static inline bool prodigyExtractPersistentBrainSnapshotSecrets(
    ProdigyPersistentBrainSnapshot snapshot,
    ProdigyPersistentBrainSnapshot& publicSnapshot,
    ProdigyPersistentBrainSnapshotSecrets& secrets,
    String *failure = nullptr)
{
  publicSnapshot = {};
  secrets.clear();
  if (failure) failure->clear();
  // The machine fragment registry is public runtime state. Check it before
  // accepting a snapshot for either public or private storage.
  if (!prodigyMachineFragmentAssignmentsValid(
          snapshot.masterAuthority.runtimeState.machineFragmentAssignments))
  {
    if (failure) failure->assign("persistent brain snapshot machine fragment registry is malformed"_ctv);
    return false;
  }
  if (!prodigyValidatePersistentTransportCredentialEnrollments(
          snapshot.masterAuthority.runtimeState.transportCredentialEnrollments,
          &snapshot.masterAuthority.runtimeState.transportCredentialAuthorityRoot,
          snapshot.brainConfig.clusterUUID,
          snapshot.masterAuthority.runtimeState.generation,
          failure)) return false;
  if (!prodigyValidatePersistentTransportCredentialEnrollmentOperations(
          snapshot.masterAuthority.runtimeState.transportCredentialEnrollmentOperations,
          snapshot.masterAuthority.runtimeState.transportCredentialEnrollments,
          snapshot.masterAuthority.runtimeState.generation, failure)) return false;
  if (!prodigyValidateStatefulServingAuthorities(snapshot.masterAuthority.runtimeState.statefulServingAuthorities,
        snapshot.masterAuthority.servingRuntimeStates, snapshot.masterAuthority.runtimeState.generation) ||
      !prodigyStatefulRetirementTombstonesWitnessed(snapshot.masterAuthority.runtimeState))
  {
    if (failure) failure->assign("persistent brain snapshot serving authority is incomplete or invalid"_ctv);
    return false;
  }
  publicSnapshot = std::move(snapshot);

  if (publicSnapshot.masterAuthority.runtimeState.transportCredentialAuthorityRoot.valid())
  {
    ProdigyPersistentTransportCredentialAuthorityRootSecret authoritySecret = {};
    authoritySecret.root = publicSnapshot.masterAuthority.runtimeState.transportCredentialAuthorityRoot;
    secrets.transportCredentialAuthorityRootSecrets.push_back(authoritySecret);
    authoritySecret.clear();
  }
  publicSnapshot.masterAuthority.runtimeState.transportCredentialAuthorityRoot = {};

  {
    MothershipManagementEndpointConfig& endpoint = publicSnapshot.masterAuthority.runtimeState.mothershipManagementEndpoint;
    if (!endpoint.empty())
    {
      if (!endpoint.configured())
      {
        if (failure) failure->assign("persistent brain snapshot management endpoint is incomplete"_ctv);
        return false;
      }
      ProdigyPersistentManagementEndpointSecret endpointSecret = {};
      endpointSecret.clusterStaticPrivateKey = endpoint.clusterStaticPrivateKey;
      endpointSecret.psk = endpoint.psk;
      secrets.managementEndpointSecrets.push_back(endpointSecret);
      endpointSecret.clear();
    }
    OPENSSL_cleanse(endpoint.clusterStaticPrivateKey.data(), endpoint.clusterStaticPrivateKey.size());
    OPENSSL_cleanse(endpoint.psk.data(), endpoint.psk.size());
  }

  secrets.localContainerBootstraps =
      std::move(publicSnapshot.masterAuthority.runtimeState.updateSelf.localContainerBootstraps);
  publicSnapshot.masterAuthority.runtimeState.updateSelf.localContainerBootstraps.clear();
  secrets.machineRecoveryWitnesses =
      std::move(publicSnapshot.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses);
  publicSnapshot.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses.clear();

  for (BrainReplicatedContainerRuntimeState& runtimeState : publicSnapshot.masterAuthority.containerRuntimeStates)
  {
    ProdigyPersistentContainerRuntimeStateSecrets runtimeStateSecrets = {};
    runtimeStateSecrets.machineUUID = runtimeState.machineUUID;
    runtimeStateSecrets.containerUUID = runtimeState.plan.uuid;
    runtimeStateSecrets.runtimeState = std::move(runtimeState);
    runtimeState = {};
    runtimeState.machineUUID = runtimeStateSecrets.machineUUID;
    runtimeState.plan.uuid = runtimeStateSecrets.containerUUID;
    secrets.containerRuntimeStateSecrets.push_back(std::move(runtimeStateSecrets));
  }

  auto servingStates = publicSnapshot.masterAuthority.servingRuntimeStates.get();
  for (BrainReplicatedContainerRuntimeState& runtimeState : servingStates)
  {
    if (runtimeState.machineUUID == 0 || runtimeState.plan.uuid == 0 ||
        runtimeState.plan.config.applicationID == 0 || runtimeState.plan.config.deploymentID() == 0)
    {
      if (failure) failure->assign("persistent brain snapshot serving runtime descriptor is invalid"_ctv);
      return false;
    }

    ProdigyPersistentContainerRuntimeStateSecrets runtimeStateSecrets = {};
    runtimeStateSecrets.machineUUID = runtimeState.machineUUID;
    runtimeStateSecrets.containerUUID = runtimeState.plan.uuid;
    runtimeStateSecrets.runtimeState = std::move(runtimeState);
    runtimeState = {};
    runtimeState.machineUUID = runtimeStateSecrets.machineUUID;
    runtimeState.plan.uuid = runtimeStateSecrets.containerUUID;
    runtimeState.plan.config.applicationID = runtimeStateSecrets.runtimeState.plan.config.applicationID;
    runtimeState.plan.config.versionID = runtimeStateSecrets.runtimeState.plan.config.versionID;
    runtimeState.plan.shardGroup = runtimeStateSecrets.runtimeState.plan.shardGroup;
    secrets.servingRuntimeStateSecrets.push_back(std::move(runtimeStateSecrets));
  }
  publicSnapshot.masterAuthority.servingRuntimeStates = std::move(servingStates);

  secrets.bootstrapSshPrivateKeyOpenSSH = publicSnapshot.brainConfig.bootstrapSshKeyPackage.privateKeyOpenSSH;
  secrets.bootstrapSshHostPrivateKeyOpenSSH = publicSnapshot.brainConfig.bootstrapSshHostKeyPackage.privateKeyOpenSSH;
  secrets.dnsCredentialMaterial = publicSnapshot.brainConfig.dnsCredential.material;
  prodigyClearPersistentSSHPrivateKey(publicSnapshot.brainConfig.bootstrapSshKeyPackage);
  prodigyClearPersistentSSHPrivateKey(publicSnapshot.brainConfig.bootstrapSshHostKeyPackage);
  prodigyClearPersistentSecretString(publicSnapshot.brainConfig.dnsCredential.material);

  for (auto& [applicationID, factory] : publicSnapshot.masterAuthority.tlsVaultFactoriesByApp)
  {
    ProdigyPersistentApplicationTlsVaultFactorySecrets factorySecrets = {};
    factorySecrets.rootKeyPem = factory.rootKeyPem;
    factorySecrets.intermediateKeyPem = factory.intermediateKeyPem;

    if (factorySecrets.empty() == false)
    {
      secrets.tlsVaultFactorySecretsByApp.insert_or_assign(applicationID, factorySecrets);
    }

    prodigyClearPersistentSecretString(factory.rootKeyPem);
    prodigyClearPersistentSecretString(factory.intermediateKeyPem);
  }

  for (auto& [applicationID, set] : publicSnapshot.masterAuthority.apiCredentialSetsByApp)
  {
    ProdigyPersistentApplicationApiCredentialSetSecrets setSecrets = {};

    for (auto& credential : set.credentials)
    {
      if (credential.material.size() > 0)
      {
        ProdigyPersistentApiCredentialSecret credentialSecret = {};
        credentialSecret.name = credential.name;
        credentialSecret.provider = credential.provider;
        credentialSecret.generation = credential.generation;
        credentialSecret.material = credential.material;
        setSecrets.credentials.push_back(credentialSecret);
      }

      prodigyClearPersistentSecretString(credential.material);
    }

    if (setSecrets.empty() == false)
    {
      secrets.apiCredentialSecretsByApp.insert_or_assign(applicationID, setSecrets);
    }
  }

  for (auto& [registryKey, snapshot] : publicSnapshot.masterAuthority.runtimeState.tlsResumptionSnapshotsByWormhole)
  {
    for (TlsResumptionKeyEpoch& epoch : snapshot.keyRing)
    {
      if (prodigyPersistentSecretBytesAreZero(epoch.masterSecret, sizeof(epoch.masterSecret)) == false)
      {
        ProdigyPersistentTlsResumptionEpochSecret epochSecret = {};
        epochSecret.registryKey = registryKey;
        epochSecret.generation = epoch.generation;
        std::memcpy(epochSecret.keyID, epoch.keyID, sizeof(epochSecret.keyID));
        std::memcpy(epochSecret.masterSecret, epoch.masterSecret, sizeof(epochSecret.masterSecret));
        secrets.tlsResumptionEpochSecrets.push_back(epochSecret);
      }

      prodigyClearPersistentSecretBytes(epoch.masterSecret, sizeof(epoch.masterSecret));
    }
  }

  for (PublicTlsCertificateState& certificate : publicSnapshot.masterAuthority.runtimeState.publicTlsCertificates)
  {
    if (certificate.identity.keyPem.size() > 0)
    {
      ProdigyPersistentPublicTlsCertificateSecret certificateSecret = {};
      certificateSecret.identityName = certificate.identity.name;
      certificateSecret.generation = certificate.identity.generation;
      certificateSecret.keyPem = certificate.identity.keyPem;
      secrets.publicTlsCertificateSecrets.push_back(certificateSecret);
    }

    prodigyClearPersistentSecretString(certificate.identity.keyPem);
  }

  secrets.transportTLSAuthorityClusterRootKeyPem = publicSnapshot.masterAuthority.runtimeState.transportTLSAuthority.clusterRootKeyPem;
  prodigyClearPersistentSecretString(publicSnapshot.masterAuthority.runtimeState.transportTLSAuthority.clusterRootKeyPem);

  for (auto& operation : publicSnapshot.masterAuthority.runtimeState.pendingAddMachinesOperations)
  {
    ProdigyPersistentPendingAddMachinesOperationSecrets operationSecrets = {};
    operationSecrets.operationID = operation.operationID;
    operationSecrets.bootstrapSshPrivateKeyOpenSSH = operation.request.bootstrapSshKeyPackage.privateKeyOpenSSH;
    operationSecrets.bootstrapSshHostPrivateKeyOpenSSH = operation.request.bootstrapSshHostKeyPackage.privateKeyOpenSSH;

    if (operationSecrets.empty() == false)
    {
      secrets.pendingAddMachinesOperationSecrets.push_back(operationSecrets);
    }

    prodigyClearPersistentSSHPrivateKey(operation.request.bootstrapSshKeyPackage);
    prodigyClearPersistentSSHPrivateKey(operation.request.bootstrapSshHostKeyPackage);
  }

  for (auto& [executionID, carrier] : publicSnapshot.masterAuthority.runtimeState.taskExecutions)
  {
    (void)executionID;
    if (!prodigyContainerRetirementJournalCarrier(carrier))
    {
      continue;
    }

    ProdigyContainerRetirementJournal journal = {};
    if (!prodigyParseContainerRetirementJournalCarrier(carrier, journal))
    {
      if (failure) failure->assign("persistent brain snapshot retirement carrier is invalid"_ctv);
      return false;
    }

    for (ProdigyContainerRetirementIntent& intent : journal.intents)
    {
      if (intent.killAcked)
      {
        continue;
      }
      if (journal.version == ProdigyContainerRetirementJournal::legacyVersion)
      {
        ProdigyPersistentContainerRetirementBootstrapSecrets retirementSecrets = {};
        retirementSecrets.containerUUID = intent.containerUUID;
        retirementSecrets.deploymentID = intent.deploymentID;
        retirementSecrets.applicationID = intent.applicationID;
        retirementSecrets.machineUUID = intent.machineUUID;
        retirementSecrets.topologyOperationID = intent.topologyOperationID;
        retirementSecrets.sourceEpoch = intent.sourceEpoch;
        retirementSecrets.targetEpoch = intent.targetEpoch;
        retirementSecrets.intentGeneration = intent.intentGeneration;
        retirementSecrets.bootstrap = std::move(intent.bootstrap);
        secrets.containerRetirementBootstrapSecrets.push_back(std::move(retirementSecrets));
      }
      else
      {
        ProdigyPersistentContainerRetirementBootstrapSecretsV2 retirementSecrets = {};
        retirementSecrets.containerUUID = intent.containerUUID;
        retirementSecrets.deploymentID = intent.deploymentID;
        retirementSecrets.applicationID = intent.applicationID;
        retirementSecrets.machineUUID = intent.machineUUID;
        retirementSecrets.topologyOperationID = intent.topologyOperationID;
        retirementSecrets.sourceEpoch = intent.sourceEpoch;
        retirementSecrets.targetEpoch = intent.targetEpoch;
        retirementSecrets.intentGeneration = intent.intentGeneration;
        retirementSecrets.kind = intent.kind;
        retirementSecrets.bootstrap = std::move(intent.bootstrap);
        secrets.containerRetirementBootstrapSecretsV2.push_back(std::move(retirementSecrets));
      }
      intent.bootstrap.clear();
    }

    if (!prodigyPersistentWriteContainerRetirementDescriptor(carrier, journal) ||
        !prodigyParsePersistentContainerRetirementDescriptor(carrier, journal))
    {
      if (failure) failure->assign("persistent brain snapshot retirement descriptor could not be written"_ctv);
      return false;
    }
  }

  return true;
}

static inline bool prodigyApplyPersistentBrainSnapshotSecrets(
    ProdigyPersistentBrainSnapshot& snapshot,
    const ProdigyPersistentBrainSnapshotSecrets& secrets,
    String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }

  if (secrets.transportCredentialAuthorityRootSecrets.size() > 1)
  {
    if (failure) failure->assign("persistent brain snapshot has duplicate private transport authority roots"_ctv);
    return false;
  }
  const ProdigyTransportCredentialAuthorityRoot *transportAuthorityRoot =
      secrets.transportCredentialAuthorityRootSecrets.empty() ? nullptr :
      &secrets.transportCredentialAuthorityRootSecrets[0].root;
  if (!prodigyMachineFragmentAssignmentsValid(
          snapshot.masterAuthority.runtimeState.machineFragmentAssignments))
  {
    if (failure) failure->assign("persistent brain snapshot machine fragment registry is malformed"_ctv);
    return false;
  }
  if (!prodigyValidatePersistentTransportCredentialEnrollments(
          snapshot.masterAuthority.runtimeState.transportCredentialEnrollments,
          transportAuthorityRoot,
          snapshot.brainConfig.clusterUUID,
          snapshot.masterAuthority.runtimeState.generation,
          failure)) return false;
  if (!prodigyValidatePersistentTransportCredentialEnrollmentOperations(
          snapshot.masterAuthority.runtimeState.transportCredentialEnrollmentOperations,
          snapshot.masterAuthority.runtimeState.transportCredentialEnrollments,
          snapshot.masterAuthority.runtimeState.generation, failure)) return false;

  if (transportAuthorityRoot != nullptr)
    snapshot.masterAuthority.runtimeState.transportCredentialAuthorityRoot = *transportAuthorityRoot;
  else
    snapshot.masterAuthority.runtimeState.transportCredentialAuthorityRoot = {};

  {
    // The public tail and the sidecar secret exist together or not at all.
    MothershipManagementEndpointConfig& endpoint = snapshot.masterAuthority.runtimeState.mothershipManagementEndpoint;
    if (secrets.managementEndpointSecrets.size() > 1 || endpoint.empty() != secrets.managementEndpointSecrets.empty())
    {
      if (failure) failure->assign("persistent brain snapshot management endpoint secret does not match its public record"_ctv);
      return false;
    }
    if (!secrets.managementEndpointSecrets.empty())
    {
      endpoint.clusterStaticPrivateKey = secrets.managementEndpointSecrets[0].clusterStaticPrivateKey;
      endpoint.psk = secrets.managementEndpointSecrets[0].psk;
      if (!endpoint.configured())
      {
        if (failure) failure->assign("persistent brain snapshot management endpoint is incomplete"_ctv);
        return false;
      }
    }
  }

  snapshot.brainConfig.bootstrapSshKeyPackage.privateKeyOpenSSH = secrets.bootstrapSshPrivateKeyOpenSSH;
  snapshot.brainConfig.bootstrapSshHostKeyPackage.privateKeyOpenSSH = secrets.bootstrapSshHostPrivateKeyOpenSSH;
  snapshot.brainConfig.dnsCredential.material = secrets.dnsCredentialMaterial;
  if (secrets.localContainerBootstraps.empty() == false)
  {
    snapshot.masterAuthority.runtimeState.updateSelf.localContainerBootstraps = secrets.localContainerBootstraps;
  }
  if (secrets.machineRecoveryWitnesses.empty() == false)
  {
    snapshot.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses = secrets.machineRecoveryWitnesses;
  }

  for (uint32_t left = 0; left < secrets.containerRuntimeStateSecrets.size(); ++left)
  {
    for (uint32_t right = 0; right < left; ++right)
    {
      if (secrets.containerRuntimeStateSecrets[left].machineUUID ==
              secrets.containerRuntimeStateSecrets[right].machineUUID &&
          secrets.containerRuntimeStateSecrets[left].containerUUID ==
              secrets.containerRuntimeStateSecrets[right].containerUUID)
      {
        if (failure)
        {
          failure->assign("persistent brain snapshot duplicate container runtime secret"_ctv);
        }
        return false;
      }
    }
  }

  for (const BrainReplicatedContainerRuntimeState& runtimeState : snapshot.masterAuthority.containerRuntimeStates)
  {
    uint32_t matches = 0;
    for (const auto& runtimeStateSecrets : secrets.containerRuntimeStateSecrets)
    {
      matches += runtimeState.machineUUID == runtimeStateSecrets.machineUUID &&
                 runtimeState.plan.uuid == runtimeStateSecrets.containerUUID;
    }
    if (matches != 1)
    {
      if (failure)
      {
        failure->assign("persistent brain snapshot runtime record has no unique private sidecar"_ctv);
      }
      return false;
    }
  }

  for (const auto& runtimeStateSecrets : secrets.containerRuntimeStateSecrets)
  {
    BrainReplicatedContainerRuntimeState *matched = nullptr;
    for (BrainReplicatedContainerRuntimeState& runtimeState : snapshot.masterAuthority.containerRuntimeStates)
    {
      if (runtimeState.machineUUID == runtimeStateSecrets.machineUUID &&
          runtimeState.plan.uuid == runtimeStateSecrets.containerUUID)
      {
        if (matched != nullptr)
        {
          if (failure)
          {
            failure->assign("persistent brain snapshot container runtime secret is ambiguous"_ctv);
          }
          return false;
        }
        matched = &runtimeState;
      }
    }

    if (matched == nullptr ||
        runtimeStateSecrets.runtimeState.machineUUID != runtimeStateSecrets.machineUUID ||
        runtimeStateSecrets.runtimeState.plan.uuid != runtimeStateSecrets.containerUUID)
    {
      if (failure)
      {
        failure->assign("persistent brain snapshot runtime record sidecar identity differs"_ctv);
      }
      return false;
    }
    *matched = runtimeStateSecrets.runtimeState;
  }

  // Serving plans are staged desired state, not observations.  Their public
  // descriptor binds the container and machine plus deployment/application and
  // shard identities before the private payload is restored.
  for (uint32_t left = 0; left < secrets.servingRuntimeStateSecrets.size(); ++left)
  {
    for (uint32_t right = 0; right < left; ++right)
    {
      if (secrets.servingRuntimeStateSecrets[left].machineUUID ==
              secrets.servingRuntimeStateSecrets[right].machineUUID &&
          secrets.servingRuntimeStateSecrets[left].containerUUID ==
              secrets.servingRuntimeStateSecrets[right].containerUUID)
      {
        if (failure) failure->assign("persistent brain snapshot duplicate serving runtime secret"_ctv);
        return false;
      }
    }
  }

  auto servingStates = snapshot.masterAuthority.servingRuntimeStates.get();
  for (BrainReplicatedContainerRuntimeState& descriptor : servingStates)
  {
    const ProdigyPersistentContainerRuntimeStateSecrets *matched = nullptr;
    for (const auto& runtimeStateSecrets : secrets.servingRuntimeStateSecrets)
    {
      if (descriptor.machineUUID == runtimeStateSecrets.machineUUID &&
          descriptor.plan.uuid == runtimeStateSecrets.containerUUID)
      {
        if (matched != nullptr)
        {
          if (failure) failure->assign("persistent brain snapshot serving runtime secret is ambiguous"_ctv);
          return false;
        }
        matched = &runtimeStateSecrets;
      }
    }

    if (matched == nullptr || descriptor.machineUUID == 0 || descriptor.plan.uuid == 0 ||
        descriptor.plan.config.applicationID == 0 || descriptor.plan.config.deploymentID() == 0 ||
        matched->runtimeState.machineUUID != descriptor.machineUUID ||
        matched->runtimeState.plan.uuid != descriptor.plan.uuid ||
        matched->runtimeState.plan.config.deploymentID() != descriptor.plan.config.deploymentID() ||
        matched->runtimeState.plan.config.applicationID != descriptor.plan.config.applicationID ||
        matched->runtimeState.plan.shardGroup != descriptor.plan.shardGroup)
    {
      if (failure) failure->assign("persistent brain snapshot serving runtime sidecar identity differs"_ctv);
      return false;
    }
    descriptor = matched->runtimeState;
  }
  snapshot.masterAuthority.servingRuntimeStates = std::move(servingStates);

  for (const auto& runtimeStateSecrets : secrets.servingRuntimeStateSecrets)
  {
    uint32_t matches = 0;
    for (const BrainReplicatedContainerRuntimeState& descriptor : snapshot.masterAuthority.servingRuntimeStates)
    {
      matches += descriptor.machineUUID == runtimeStateSecrets.machineUUID &&
                 descriptor.plan.uuid == runtimeStateSecrets.containerUUID;
    }
    if (matches != 1)
    {
      if (failure) failure->assign("persistent brain snapshot serving runtime secret has no descriptor"_ctv);
      return false;
    }
  }

  for (const auto& [applicationID, factorySecrets] : secrets.tlsVaultFactorySecretsByApp)
  {
    auto it = snapshot.masterAuthority.tlsVaultFactoriesByApp.find(applicationID);
    if (it == snapshot.masterAuthority.tlsVaultFactoriesByApp.end())
    {
      if (failure)
      {
        failure->snprintf<"persistent brain snapshot tls factory secrets missing app {itoa}"_ctv>(applicationID);
      }
      return false;
    }

    it->second.rootKeyPem = factorySecrets.rootKeyPem;
    it->second.intermediateKeyPem = factorySecrets.intermediateKeyPem;
  }

  for (const auto& [applicationID, setSecrets] : secrets.apiCredentialSecretsByApp)
  {
    auto it = snapshot.masterAuthority.apiCredentialSetsByApp.find(applicationID);
    if (it == snapshot.masterAuthority.apiCredentialSetsByApp.end())
    {
      if (failure)
      {
        failure->snprintf<"persistent brain snapshot api credential secrets missing app {itoa}"_ctv>(applicationID);
      }
      return false;
    }

    for (const auto& credentialSecret : setSecrets.credentials)
    {
      bool matched = false;
      for (auto& credential : it->second.credentials)
      {
        if (credential.name.equals(credentialSecret.name) && credential.provider.equals(credentialSecret.provider) && credential.generation == credentialSecret.generation)
        {
          credential.material = credentialSecret.material;
          matched = true;
          break;
        }
      }

      if (matched == false)
      {
        if (failure)
        {
          failure->snprintf<"persistent brain snapshot api credential secret missing credential {}"_ctv>(
              credentialSecret.name);
        }
        return false;
      }
    }
  }

  for (const ProdigyPersistentTlsResumptionEpochSecret& epochSecret : secrets.tlsResumptionEpochSecrets)
  {
    auto snapshotIt = snapshot.masterAuthority.runtimeState.tlsResumptionSnapshotsByWormhole.find(epochSecret.registryKey);
    if (snapshotIt == snapshot.masterAuthority.runtimeState.tlsResumptionSnapshotsByWormhole.end())
    {
      if (failure)
      {
        failure->snprintf<"persistent brain snapshot resumption secret missing snapshot {}"_ctv>(epochSecret.registryKey);
      }
      return false;
    }

    bool matched = false;
    for (TlsResumptionKeyEpoch& epoch : snapshotIt->second.keyRing)
    {
      if (epoch.generation == epochSecret.generation && std::memcmp(epoch.keyID, epochSecret.keyID, sizeof(epoch.keyID)) == 0)
      {
        std::memcpy(epoch.masterSecret, epochSecret.masterSecret, sizeof(epoch.masterSecret));
        matched = true;
        break;
      }
    }

    if (matched == false)
    {
      if (failure)
      {
        failure->snprintf<"persistent brain snapshot resumption secret missing epoch {itoa}"_ctv>(
            epochSecret.generation);
      }
      return false;
    }
  }

  for (const ProdigyPersistentPublicTlsCertificateSecret& certificateSecret : secrets.publicTlsCertificateSecrets)
  {
    bool matched = false;
    for (PublicTlsCertificateState& certificate : snapshot.masterAuthority.runtimeState.publicTlsCertificates)
    {
      if (certificate.identity.name.equals(certificateSecret.identityName) && certificate.identity.generation == certificateSecret.generation)
      {
        certificate.identity.keyPem = certificateSecret.keyPem;
        matched = true;
        break;
      }
    }

    if (matched == false)
    {
      if (failure)
      {
        failure->snprintf<"persistent brain snapshot public tls secret missing certificate {}"_ctv>(
            certificateSecret.identityName);
      }
      return false;
    }
  }

  snapshot.masterAuthority.runtimeState.transportTLSAuthority.clusterRootKeyPem = secrets.transportTLSAuthorityClusterRootKeyPem;

  for (const auto& operationSecrets : secrets.pendingAddMachinesOperationSecrets)
  {
    bool matched = false;
    for (auto& operation : snapshot.masterAuthority.runtimeState.pendingAddMachinesOperations)
    {
      if (operation.operationID == operationSecrets.operationID)
      {
        operation.request.bootstrapSshKeyPackage.privateKeyOpenSSH = operationSecrets.bootstrapSshPrivateKeyOpenSSH;
        operation.request.bootstrapSshHostKeyPackage.privateKeyOpenSSH = operationSecrets.bootstrapSshHostPrivateKeyOpenSSH;
        matched = true;
        break;
      }
    }

    if (matched == false)
    {
      if (failure)
      {
        failure->snprintf<"persistent brain snapshot add-machines secrets missing operation {itoa}"_ctv>(
            operationSecrets.operationID);
      }
      return false;
    }
  }

  bool foundRetirementCarrier = false;
  for (auto& [executionID, carrier] : snapshot.masterAuthority.runtimeState.taskExecutions)
  {
    (void)executionID;
    if (!prodigyContainerRetirementJournalCarrier(carrier))
    {
      continue;
    }
    foundRetirementCarrier = true;

    ProdigyContainerRetirementJournal journal = {};
    if (!prodigyParsePersistentContainerRetirementDescriptor(carrier, journal))
    {
      if (failure) failure->assign("persistent brain snapshot retirement descriptor is invalid"_ctv);
      return false;
    }

    for (ProdigyContainerRetirementIntent& intent : journal.intents)
    {
      uint32_t matches = 0;
      const String *bootstrap = nullptr;
      if (journal.version == ProdigyContainerRetirementJournal::legacyVersion)
      {
        for (const auto& retirementSecrets : secrets.containerRetirementBootstrapSecrets)
        {
          if (retirementSecrets.matches(intent))
          {
            ++matches;
            bootstrap = &retirementSecrets.bootstrap;
          }
        }
      }
      else
      {
        for (const auto& retirementSecrets : secrets.containerRetirementBootstrapSecretsV2)
        {
          if (retirementSecrets.matches(intent))
          {
            ++matches;
            bootstrap = &retirementSecrets.bootstrap;
          }
        }
      }
      if (intent.killAcked)
      {
        if (matches != 0)
        {
          if (failure) failure->assign("persistent brain snapshot terminal retirement has private bootstrap"_ctv);
          return false;
        }
        continue;
      }
      if (matches != 1 || bootstrap == nullptr || bootstrap->empty())
      {
        if (failure) failure->assign("persistent brain snapshot retirement bootstrap sidecar is missing or ambiguous"_ctv);
        return false;
      }
      intent.bootstrap = *bootstrap;
    }

    for (const auto& retirementSecrets : secrets.containerRetirementBootstrapSecrets)
    {
      const ProdigyContainerRetirementIntent *intent =
          prodigyFindContainerRetirementIntentInValidatedJournal(journal, retirementSecrets.containerUUID);
      if (journal.version != ProdigyContainerRetirementJournal::legacyVersion ||
          intent == nullptr || intent->killAcked || !retirementSecrets.matches(*intent))
      {
        if (failure) failure->assign("persistent brain snapshot retirement bootstrap sidecar identity differs"_ctv);
        return false;
      }
    }
    for (const auto& retirementSecrets : secrets.containerRetirementBootstrapSecretsV2)
    {
      const ProdigyContainerRetirementIntent *intent =
          prodigyFindContainerRetirementIntentInValidatedJournal(journal, retirementSecrets.containerUUID);
      if ((journal.version != ProdigyContainerRetirementJournal::pairedIntentVersion &&
           journal.version != ProdigyContainerRetirementJournal::currentVersion &&
           journal.version != ProdigyContainerRetirementJournal::statefulVersion) ||
          intent == nullptr || intent->killAcked || !retirementSecrets.matches(*intent))
      {
        if (failure) failure->assign("persistent brain snapshot retirement bootstrap sidecar identity differs"_ctv);
        return false;
      }
    }

    if (!prodigyValidateContainerRetirementJournal(journal) ||
        !prodigyPersistentWriteContainerRetirementDescriptor(carrier, journal))
    {
      if (failure) failure->assign("persistent brain snapshot restored retirement journal is invalid"_ctv);
      return false;
    }
  }
  if (!foundRetirementCarrier &&
      (!secrets.containerRetirementBootstrapSecrets.empty() ||
       !secrets.containerRetirementBootstrapSecretsV2.empty()))
  {
    if (failure) failure->assign("persistent brain snapshot retirement bootstrap sidecar has no carrier"_ctv);
    return false;
  }

  if (!prodigyValidateStatefulServingAuthorities(snapshot.masterAuthority.runtimeState.statefulServingAuthorities,
        snapshot.masterAuthority.servingRuntimeStates, snapshot.masterAuthority.runtimeState.generation) ||
      !prodigyStatefulRetirementTombstonesWitnessed(snapshot.masterAuthority.runtimeState))
  {
    if (failure) failure->assign("persistent brain snapshot serving authority is incomplete or invalid"_ctv);
    return false;
  }
  return true;
}

static bool prodigyPersistentSnapshotRetirementDescriptorsNeedNoSecrets(
    const ProdigyPersistentBrainSnapshot& snapshot, String *failure = nullptr)
{
  for (const auto& [executionID, carrier] : snapshot.masterAuthority.runtimeState.taskExecutions)
  {
    (void)executionID;
    if (!prodigyContainerRetirementJournalCarrier(carrier))
    {
      continue;
    }
    ProdigyContainerRetirementJournal journal = {};
    if (!prodigyParsePersistentContainerRetirementDescriptor(carrier, journal))
    {
      if (failure) failure->assign("persistent brain snapshot retirement descriptor is invalid"_ctv);
      return false;
    }
    for (const auto& intent : journal.intents)
    {
      if (!intent.killAcked)
      {
        if (failure) failure->assign("persistent brain snapshot retirement bootstrap sidecar is missing or ambiguous"_ctv);
        return false;
      }
    }
  }
  return true;
}

static bool prodigyPersistentSnapshotServingRuntimeDescriptorsNeedNoSecrets(
    const ProdigyPersistentBrainSnapshot& snapshot, String *failure = nullptr)
{
  if (!snapshot.masterAuthority.servingRuntimeStates.empty() ||
      !snapshot.masterAuthority.runtimeState.statefulServingAuthorities.empty())
  {
    if (failure) failure->assign("persistent brain snapshot serving runtime private sidecar is missing"_ctv);
    return false;
  }
  return true;
}

static bool prodigyPersistentSnapshotTransportCredentialEnrollmentsNeedNoSecrets(
    const ProdigyPersistentBrainSnapshot& snapshot, String *failure = nullptr)
{
  if (snapshot.masterAuthority.runtimeState.transportCredentialEnrollments.empty()) return true;
  if (failure) failure->assign("persistent brain snapshot transport credential authority sidecar is missing"_ctv);
  return false;
}

static inline void prodigyExtractPersistentLocalBrainStateSecrets(
    const ProdigyPersistentLocalBrainState& state,
    ProdigyPersistentLocalBrainState& publicState,
    ProdigyPersistentLocalBrainStateSecrets& secrets)
{
  publicState = state;
  secrets.clear();

  secrets.clusterRootKeyPem = state.transportTLS.clusterRootKeyPem;
  secrets.localKeyPem = state.transportTLS.localKeyPem;
  prodigyClearPersistentSecretString(publicState.transportTLS.clusterRootKeyPem);
  prodigyClearPersistentSecretString(publicState.transportTLS.localKeyPem);
  if (state.transportCredentials.enabled)
  {
    secrets.transportNodeCredential = state.transportCredentials.self;
    secrets.transportAuthorityRoot = state.transportCredentialAuthorityRoot;
    OPENSSL_cleanse(publicState.transportCredentials.self.secret, sizeof(publicState.transportCredentials.self.secret));
    OPENSSL_cleanse(publicState.transportCredentialAuthorityRoot.root, sizeof(publicState.transportCredentialAuthorityRoot.root));
  }
  if (state.transportCredentialLifecycleProjection.protocolVersion != 0 &&
      state.transportCredentialLifecycleProjection.target.enabled)
  {
    secrets.transportLifecycleTargetCredential = state.transportCredentialLifecycleProjection.target.self;
    OPENSSL_cleanse(publicState.transportCredentialLifecycleProjection.target.self.secret,
                    sizeof(publicState.transportCredentialLifecycleProjection.target.self.secret));
  }
}

static inline bool prodigyApplyPersistentLocalBrainStateSecrets(
    ProdigyPersistentLocalBrainState& state,
    const ProdigyPersistentLocalBrainStateSecrets& secrets)
{
  if (!prodigyLocalTransportCredentialStateValid(state, false)) return false;
  if (state.transportCredentials.enabled)
  {
    const auto& expected = state.transportCredentials.self;
    const auto& supplied = secrets.transportNodeCredential;
    const bool terminalSelf =
        state.transportCredentialLifecycleProjection.protocolVersion == 1 &&
        state.transportCredentialLifecycleProjection.operation.predecessor.nodeUUID == state.uuid &&
        state.transportCredentialLifecycleProjection.operation.predecessor.role == expected.role &&
        uint8_t(state.transportCredentialLifecycleProjection.operation.lifecyclePhase) >= uint8_t(ProdigyTransportCredentialLifecyclePhase::active) &&
        state.transportCredentialLifecycleProjection.operation.lifecycleKind == ProdigyTransportCredentialLifecycleKind::revoke;
    if (!prodigyTransportCredentialBootstrapValid(state.transportCredentials, false) ||
        (terminalSelf ? (!supplied.descriptorValid() || !supplied.secretIsZero()) : !supplied.valid()) ||
        expected.nodeUUID != state.uuid || expected.clusterUUID != state.ownerClusterUUID ||
        expected.nodeUUID != supplied.nodeUUID || expected.clusterUUID != supplied.clusterUUID ||
        expected.operationUUID != supplied.operationUUID || expected.role != supplied.role ||
        expected.authorityEpoch != supplied.authorityEpoch || expected.keyEpoch != supplied.keyEpoch ||
        expected.authorityGeneration != supplied.authorityGeneration ||
        expected.rootAuthorityGeneration != supplied.rootAuthorityGeneration) return false;
  }
  else if (secrets.transportNodeCredential.nodeUUID != 0) return false;
  const auto& expectedRoot = state.transportCredentialAuthorityRoot;
  const auto& suppliedRoot = secrets.transportAuthorityRoot;
  if (expectedRoot.authorityEpoch != suppliedRoot.authorityEpoch || expectedRoot.keyEpoch != suppliedRoot.keyEpoch ||
      expectedRoot.authorityGeneration != suppliedRoot.authorityGeneration) return false;
  ProdigyPersistentLocalBrainState candidate = state;
  if (candidate.transportCredentials.enabled) candidate.transportCredentials.self = secrets.transportNodeCredential;
  candidate.transportCredentialAuthorityRoot = suppliedRoot;
  if (state.transportCredentialLifecycleProjection.protocolVersion != 0 && state.transportCredentialLifecycleProjection.target.enabled)
  {
    const auto& expectedLifecycle = state.transportCredentialLifecycleProjection.target.self;
    const auto& suppliedLifecycle = secrets.transportLifecycleTargetCredential;
    if (!suppliedLifecycle.valid() || expectedLifecycle.operationUUID != suppliedLifecycle.operationUUID ||
        expectedLifecycle.nodeUUID != suppliedLifecycle.nodeUUID || expectedLifecycle.clusterUUID != suppliedLifecycle.clusterUUID ||
        expectedLifecycle.authorityEpoch != suppliedLifecycle.authorityEpoch || expectedLifecycle.keyEpoch != suppliedLifecycle.keyEpoch ||
        expectedLifecycle.authorityGeneration != suppliedLifecycle.authorityGeneration ||
        expectedLifecycle.rootAuthorityGeneration != suppliedLifecycle.rootAuthorityGeneration || expectedLifecycle.role != suppliedLifecycle.role) return false;
    candidate.transportCredentialLifecycleProjection.target.self = suppliedLifecycle;
  }
  else if (secrets.transportLifecycleTargetCredential.nodeUUID != 0) return false;
  if (!prodigyLocalTransportCredentialStateValid(candidate)) return false;
  candidate.transportTLS.clusterRootKeyPem = secrets.clusterRootKeyPem;
  candidate.transportTLS.localKeyPem = secrets.localKeyPem;
  state = std::move(candidate);
  return true;
}

template <typename T>
static bool prodigyPersistentSerializedEqual(const T& lhs, const T& rhs)
{
  T lhsCopy = lhs;
  T rhsCopy = rhs;

  String lhsSerialized = {};
  String rhsSerialized = {};
  BitseryEngine::serialize(lhsSerialized, lhsCopy);
  BitseryEngine::serialize(rhsSerialized, rhsCopy);

  bool equal = lhsSerialized.equals(rhsSerialized);
  Vault::secureClearString(lhsSerialized);
  Vault::secureClearString(rhsSerialized);
  return equal;
}

template <typename Value>
static bool prodigyPersistentMapValueEqual(const Value& lhs, const Value& rhs)
{
  if constexpr (std::is_arithmetic_v<Value> || std::is_enum_v<Value>)
  {
    return lhs == rhs;
  }
  else
  {
    return prodigyPersistentSerializedEqual(lhs, rhs);
  }
}

template <typename Key, typename Value>
static bool prodigyPersistentMapEqual(
    const bytell_hash_map<Key, Value>& lhs,
    const bytell_hash_map<Key, Value>& rhs)
{
  if (lhs.size() != rhs.size())
  {
    return false;
  }

  for (const auto& [key, value] : lhs)
  {
    auto it = rhs.find(key);
    if (it == rhs.end() || prodigyPersistentMapValueEqual(value, it->second) == false)
    {
      return false;
    }
  }

  return true;
}

template <typename Key, typename Value>
static bool prodigyPersistentMapEqual(
    const bytell_hash_subvector<Key, Value>& lhs,
    const bytell_hash_subvector<Key, Value>& rhs)
{
  return prodigyPersistentMapEqual(lhs.map, rhs.map);
}

static bool prodigyPersistentApiCredentialsEqual(
    const Vector<ApiCredential>& lhs, const Vector<ApiCredential>& rhs)
{
  if (lhs.size() != rhs.size()) return false;
  for (uint32_t index = 0; index < lhs.size(); ++index)
  {
    if (!prodigyPersistentMapEqual(lhs[index].metadata, rhs[index].metadata)) return false;
    auto left = lhs[index], right = rhs[index];
    left.metadata.clear(); right.metadata.clear();
    if (!prodigyPersistentSerializedEqual(left, right)) return false;
  }
  return true;
}

template <>
inline bool prodigyPersistentMapValueEqual<ApplicationApiCredentialSet>(
    const ApplicationApiCredentialSet& lhs, const ApplicationApiCredentialSet& rhs)
{
  if (!prodigyPersistentApiCredentialsEqual(lhs.credentials, rhs.credentials)) return false;
  auto left = lhs, right = rhs;
  left.credentials.clear(); right.credentials.clear();
  return prodigyPersistentSerializedEqual(left, right);
}

static bool prodigyPersistentRetainedBootstrapEqual(
    const NeuronContainerBootstrap& lhs,
    const NeuronContainerBootstrap& rhs)
{
  if (!prodigyPersistentApiCredentialsEqual(lhs.plan.credentialBundle.apiCredentials, rhs.plan.credentialBundle.apiCredentials) ||
      prodigyPersistentMapEqual(lhs.plan.subscriptions, rhs.plan.subscriptions) == false ||
      prodigyPersistentMapEqual(lhs.plan.advertisements, rhs.plan.advertisements) == false ||
      prodigyPersistentMapEqual(lhs.plan.subscriptionPairings, rhs.plan.subscriptionPairings) == false ||
      prodigyPersistentMapEqual(lhs.plan.advertisementPairings, rhs.plan.advertisementPairings) == false)
  {
    return false;
  }

  NeuronContainerBootstrap lhsCopy = lhs;
  NeuronContainerBootstrap rhsCopy = rhs;
  lhsCopy.plan.credentialBundle.apiCredentials.clear();
  rhsCopy.plan.credentialBundle.apiCredentials.clear();
  lhsCopy.plan.subscriptions.clear();
  lhsCopy.plan.advertisements.clear();
  lhsCopy.plan.subscriptionPairings.clear();
  lhsCopy.plan.advertisementPairings.clear();
  rhsCopy.plan.subscriptions.clear();
  rhsCopy.plan.advertisements.clear();
  rhsCopy.plan.subscriptionPairings.clear();
  rhsCopy.plan.advertisementPairings.clear();
  return prodigyPersistentSerializedEqual(lhsCopy, rhsCopy);
}

static bool prodigyPersistentContainerRuntimeStateEqual(
    const BrainReplicatedContainerRuntimeState& lhs,
    const BrainReplicatedContainerRuntimeState& rhs)
{
  NeuronContainerBootstrap lhsBootstrap = {}, rhsBootstrap = {};
  lhsBootstrap.plan = lhs.plan;
  rhsBootstrap.plan = rhs.plan;
  if (prodigyPersistentRetainedBootstrapEqual(lhsBootstrap, rhsBootstrap) == false)
  {
    return false;
  }

  auto lhsCopy = lhs;
  auto rhsCopy = rhs;
  lhsCopy.plan = {};
  rhsCopy.plan = {};
  return prodigyPersistentSerializedEqual(lhsCopy, rhsCopy);
}

static bool prodigyPersistentBrainSnapshotsEqual(
    const ProdigyPersistentBrainSnapshot& lhs,
    const ProdigyPersistentBrainSnapshot& rhs)
{
  const auto& lhsAuthority = lhs.masterAuthority;
  const auto& rhsAuthority = rhs.masterAuthority;
  if (lhs.authorityEnrollment != rhs.authorityEnrollment ||
      !prodigyPersistentMapEqual(lhs.brainConfig.configBySlug, rhs.brainConfig.configBySlug) ||
      !prodigyPersistentMapEqual(lhs.brainConfig.dnsCredential.metadata, rhs.brainConfig.dnsCredential.metadata) ||
      prodigyPersistentMapEqual(lhsAuthority.tlsVaultFactoriesByApp, rhsAuthority.tlsVaultFactoriesByApp) == false ||
      prodigyPersistentMapEqual(lhsAuthority.apiCredentialSetsByApp, rhsAuthority.apiCredentialSetsByApp) == false ||
      prodigyPersistentMapEqual(lhsAuthority.reservedApplicationIDsByName, rhsAuthority.reservedApplicationIDsByName) == false ||
      prodigyPersistentMapEqual(lhsAuthority.reservedApplicationNamesByID, rhsAuthority.reservedApplicationNamesByID) == false ||
      prodigyPersistentMapEqual(lhsAuthority.deploymentPlans, rhsAuthority.deploymentPlans) == false ||
      prodigyPersistentMapEqual(lhsAuthority.failedDeployments, rhsAuthority.failedDeployments) == false ||
      lhsAuthority.containerRuntimeStates.size() != rhsAuthority.containerRuntimeStates.size() ||
      lhsAuthority.servingRuntimeStates.size() != rhsAuthority.servingRuntimeStates.size() ||
      lhsAuthority.runtimeState != rhsAuthority.runtimeState)
  {
    return false;
  }

  for (uint32_t index = 0; index < lhsAuthority.servingRuntimeStates.size(); ++index)
  {
    if (prodigyPersistentContainerRuntimeStateEqual(
            lhsAuthority.servingRuntimeStates[index],
            rhsAuthority.servingRuntimeStates[index]) == false)
    {
      return false;
    }
  }

  for (uint32_t index = 0; index < lhsAuthority.containerRuntimeStates.size(); ++index)
  {
    if (prodigyPersistentContainerRuntimeStateEqual(
            lhsAuthority.containerRuntimeStates[index],
            rhsAuthority.containerRuntimeStates[index]) == false)
    {
      return false;
    }
  }

  ProdigyPersistentBrainSnapshot lhsCopy = lhs;
  ProdigyPersistentBrainSnapshot rhsCopy = rhs;
  lhsCopy.brainConfig.configBySlug.clear();
  rhsCopy.brainConfig.configBySlug.clear();
  lhsCopy.brainConfig.dnsCredential.metadata.clear();
  rhsCopy.brainConfig.dnsCredential.metadata.clear();
  lhsCopy.masterAuthority.tlsVaultFactoriesByApp.clear();
  lhsCopy.masterAuthority.apiCredentialSetsByApp.clear();
  lhsCopy.masterAuthority.reservedApplicationIDsByName.clear();
  lhsCopy.masterAuthority.reservedApplicationNamesByID.clear();
  lhsCopy.masterAuthority.deploymentPlans.clear();
  lhsCopy.masterAuthority.failedDeployments.clear();
  lhsCopy.masterAuthority.containerRuntimeStates.clear();
  lhsCopy.masterAuthority.servingRuntimeStates.clear();
  lhsCopy.masterAuthority.runtimeState = {};
  rhsCopy.masterAuthority.tlsVaultFactoriesByApp.clear();
  rhsCopy.masterAuthority.apiCredentialSetsByApp.clear();
  rhsCopy.masterAuthority.reservedApplicationIDsByName.clear();
  rhsCopy.masterAuthority.reservedApplicationNamesByID.clear();
  rhsCopy.masterAuthority.deploymentPlans.clear();
  rhsCopy.masterAuthority.failedDeployments.clear();
  rhsCopy.masterAuthority.containerRuntimeStates.clear();
  rhsCopy.masterAuthority.servingRuntimeStates.clear();
  rhsCopy.masterAuthority.runtimeState = {};
  return prodigyPersistentSerializedEqual(lhsCopy, rhsCopy);
}

static bool prodigyPersistentRawBytesEqual(const String& lhs, const String& rhs)
{
  return lhs.size() == rhs.size() && (lhs.size() == 0 || std::memcmp(lhs.data(), rhs.data(), lhs.size()) == 0);
}

static bool prodigyPersistentStoredRecordSecretVersion(const String& serialized, uint64_t& secretVersion)
{
  if (serialized.size() < sizeof(secretVersion))
  {
    secretVersion = 0;
    return false;
  }

  const uint8_t *bytes = reinterpret_cast<const uint8_t *>(serialized.data());
  secretVersion = 0;
  for (size_t i = 0; i < sizeof(secretVersion); ++i)
  {
    secretVersion |= uint64_t(bytes[i]) << (8 * i);
  }

  return true;
}

template <typename StoredRecord>
static bool prodigyLoadPersistentStoredRecord(const String& serialized, StoredRecord& record)
{
  record = {};
  return BitseryEngine::deserializeSafe(serialized, record);
}

class ProdigyPersistentStateStore {
private:

  constexpr static const char *bootColumnFamily = "boot";
  constexpr static const char *brainColumnFamily = "brain";
  constexpr static const char *bootKey = "local";
  constexpr static const char *brainSnapshotKey = "snapshot";
  constexpr static const char *localBrainStateKey = "local_brain_state";
  constexpr static const char *consumedBootstrapBundleSupersessionReceiptKey = "consumed_bootstrap_bundle_supersession_receipt";
  constexpr static const char *legacyControllerBootstrapConsumptionWitnessKey =
      "legacy_controller_bootstrap_consumption_witness";

  // Bound the value bytes committed between flushes so a large snapshot (an
  // update bundle rides in one) reaches an sstable promptly instead of waiting
  // for idle and being replayed from the write-ahead log on the next open.
  constexpr static uint64_t snapshotFlushBytes = 64ULL * 1024 * 1024;
  // Boot authority and its secrets must survive a machine crash. TidesDB's
  // inherited default does not synchronize writes, including SST publication.
  // Both stores are owner-only: public records still carry cluster authority.
  // Both stores declare their families so every one keeps its values inline.
  ProdigyPrivateTidesDB db{""_ctv, TidesDB::Durability::full, snapshotFlushBytes, {bootColumnFamily, brainColumnFamily}};
  ProdigyPrivateTidesDB secretsDb{""_ctv, TidesDB::Durability::full, snapshotFlushBytes, {bootColumnFamily, brainColumnFamily}};

  bool loadStoredBootStateRecord(ProdigyPersistentStoredBootState& record, String *failure = nullptr)
  {
    String serialized = {};
    if (db.read(bootColumnFamily, bootKey, serialized, failure) == false)
    {
      return false;
    }

    if (prodigyLoadPersistentStoredRecord(serialized, record) == false)
    {
      if (failure)
      {
        failure->assign("invalid persistent boot state");
      }
      return false;
    }

    return true;
  }

  // The activation digest stays fixed while assignments grow. Keep the
  // committed IDs with the marker, decoding the prior record once per open.
  struct StoredEnrollment {
    ProdigyAuthorityEnrollment marker;
    ProdigyApplicationIDFrontier ids;
    uint64_t generation = 0;

    bool capture(const ProdigyPersistentBrainSnapshot& snapshot)
    {
      marker = snapshot.authorityEnrollment;
      if (marker.phase == ProdigyAuthorityEnrollment::Phase::inactive) return true;
      generation = snapshot.masterAuthority.runtimeState.generation;
      return prodigyCaptureApplicationIDFrontier(snapshot.masterAuthority, ids) &&
             prodigyEnrollmentHistoryValid(marker, ids, generation);
    }

    // Most saves advance metrics or unrelated authority state. Verify both
    // indexes against the last committed IDs without copying and sorting them.
    bool retainsIDs(const ProdigyPersistentMasterAuthorityPackage& next) const
    {
      if (next.runtimeState.generation < generation || next.nextReservableApplicationID < ids.cursor ||
          next.reservedApplicationNamesByID.size() != next.reservedApplicationIDsByName.size()) return false;
      for (const auto& [id, name] : ids.entries)
      {
        const auto forward = next.reservedApplicationNamesByID.find(id);
        const auto reverse = next.reservedApplicationIDsByName.find(name);
        if (forward == next.reservedApplicationNamesByID.end() || !forward->second.equals(name) ||
            reverse == next.reservedApplicationIDsByName.end() || reverse->second != id) return false;
      }
      return true;
    }
  };
  std::optional<StoredEnrollment> cachedEnrollment;

  static bool enrollmentPreserved(const ProdigyAuthorityEnrollment& previous,
                                  const ProdigyAuthorityEnrollment& next)
  {
    using Phase = ProdigyAuthorityEnrollment::Phase;
    if (previous == next) return true;
    if (previous.phase == Phase::inactive) return next.phase == Phase::collecting;
    if (next.clusterUUID != previous.clusterUUID || next.voterUUID != previous.voterUUID ||
        next.topologyVersion != previous.topologyVersion || next.timeoutMs != previous.timeoutMs ||
        next.voters != previous.voters) return false;
    if (previous.phase == Phase::collecting)
      return next.phase == Phase::prepared && previous.generation != UINT64_MAX &&
             next.generation == previous.generation + 1;
    return previous.phase == Phase::prepared && next.phase == Phase::active &&
           next.generation == previous.generation && next.digest == previous.digest;
  }

  ProdigyMetricCheckpointRef cachedCheckpoint;
  ProdigyMetricCheckpointCursors metricCursors;

  static String metricFrameKey(uint8_t slot, uint8_t frame)
  {
    String key;
    key.snprintf<"metrics.v1.{itoa}.{itoa}"_ctv>(unsigned(slot), unsigned(frame));
    return key;
  }

  bool stageMetricCheckpoint(const MetricsStore::Snapshot& capture, const ProdigyMetricCheckpointRef& previous,
                             ProdigyMetricCheckpointRef& ref, ProdigyMetricCheckpointCursors& next, String *failure)
  {
    ProdigyMetricCheckpointFrame frame;
    bool extend = previous.slot && previous == cachedCheckpoint && !metricCursors.empty();
    bool changed = false;
    if (!prodigyBuildMetricCheckpoint(capture, extend ? &metricCursors : nullptr, frame, next, changed))
    {
      if (failure) failure->assign("Brain metric checkpoint exceeds format limits"_ctv);
      return false;
    }
    if (!changed) { ref = previous; return true; }
    if (extend && previous.frame < ProdigyMetricCheckpointRef::lastFrame)
    {
      ref = previous;
      ++ref.frame;
    }
    else
    {
      // A failed save can leave an unreferenced frame. Replacing that key is
      // safe because no key selected by the current commit is overwritten.
      ref.slot = previous.slot == 1 ? 2 : 1;
      ref.frame = 0;
      if (extend && !prodigyBuildMetricCheckpoint(capture, nullptr, frame, next, changed))
      {
        if (failure) failure->assign("Brain metric checkpoint exceeds format limits"_ctv);
        return false;
      }
    }
    String encoded;
    BitseryEngine::serialize(encoded, frame);
    return db.write(brainColumnFamily, metricFrameKey(ref.slot, ref.frame), encoded, failure);
  }

  bool loadMetricCheckpoint(const ProdigyMetricCheckpointRef& ref,
                            Vector<ProdigyMetricSample>& samples, String *failure)
  {
    if (!ref.slot) return true;
    ProdigyMetricCheckpointReplay replay;
    for (unsigned i = 0; i <= ref.frame; ++i)
    {
      String encoded;
      ProdigyMetricCheckpointFrame frame;
      if (!db.read(brainColumnFamily, metricFrameKey(ref.slot, i), encoded, failure)) return false;
      if (!BitseryEngine::deserializeSafe(encoded, frame) || !replay.apply(frame, i == 0))
      {
        if (failure) failure->assign("invalid Brain metric checkpoint frame"_ctv);
        return false;
      }
    }
    replay.exportSamples(samples);
    return true;
  }

  bool loadStoredBrainSnapshotRecord(ProdigyPersistentStoredBrainSnapshot& record, String *failure = nullptr)
  {
    String serialized = {};
    if (db.read(brainColumnFamily, brainSnapshotKey, serialized, failure) == false)
    {
      return false;
    }

    prodigyMasterAuthorityRuntimeStateRetiredStateFailure = nullptr;
    if (!prodigyLoadPersistentStoredRecord(serialized, record) || !record.checkpoint.valid() ||
        (record.checkpoint.slot && !record.state.metricSamples.empty()))
    {
      if (failure)
      {
        if (prodigyMasterAuthorityRuntimeStateRetiredStateFailure)
        {
          failure->assign(prodigyMasterAuthorityRuntimeStateRetiredStateFailure);
        }
        else
        {
          failure->assign("invalid persistent brain snapshot");
        }
      }
      prodigyMasterAuthorityRuntimeStateRetiredStateFailure = nullptr;
      return false;
    }

    return true;
  }

  bool loadStoredLocalBrainStateRecord(ProdigyPersistentStoredLocalBrainState& record, String *failure = nullptr)
  {
    String serialized = {};
    if (db.read(brainColumnFamily, localBrainStateKey, serialized, failure) == false)
    {
      return false;
    }

    if (prodigyLoadPersistentStoredRecord(serialized, record) == false)
    {
      if (failure)
      {
        failure->assign("invalid persistent local brain state");
      }
      return false;
    }

    return true;
  }

  template <typename SecretsRecord>
  bool loadSecretRecord(
      const char *columnFamily,
      const char *baseKey,
      uint64_t version,
      SecretsRecord& record,
      const char *failureMessage,
      String *failure = nullptr)
  {
    String secretKey = {};
    prodigyBuildPersistentSecretRecordKey(baseKey, version, secretKey);

    String serialized = {};
    if (secretsDb.read(columnFamily, secretKey, serialized, failure) == false)
    {
      return false;
    }

    if (BitseryEngine::deserializeSafe(serialized, record) == false)
    {
      if (failure)
      {
        failure->assign(failureMessage);
      }
      return false;
    }

    return true;
  }

  template <typename SecretsRecord>
  bool saveSecretRecord(
      const char *columnFamily,
      const char *baseKey,
      uint64_t version,
      SecretsRecord& record,
      String *failure = nullptr)
  {
    String secretKey = {};
    prodigyBuildPersistentSecretRecordKey(baseKey, version, secretKey);

    String serialized = {};
    BitseryEngine::serialize(serialized, record);
    bool ok = secretsDb.write(columnFamily, secretKey, serialized, failure);
    Vault::secureClearString(serialized);
    return ok;
  }

  void removeSecretRecordBestEffort(const char *columnFamily, const char *baseKey, uint64_t version)
  {
    if (version == 0)
    {
      return;
    }

    String secretKey = {};
    prodigyBuildPersistentSecretRecordKey(baseKey, version, secretKey);
    String ignoredFailure = {};
    (void)secretsDb.remove(columnFamily, secretKey, &ignoredFailure);
  }

  uint64_t previousBootSecretVersion(void)
  {
    ProdigyPersistentStoredBootState record = {};
    String failure = {};
    if (loadStoredBootStateRecord(record, &failure))
    {
      return record.secretVersion;
    }

    return 0;
  }

  uint64_t previousBrainSnapshotSecretVersion(void)
  {
    ProdigyPersistentStoredBrainSnapshot record = {};
    String failure = {};
    if (loadStoredBrainSnapshotRecord(record, &failure))
    {
      return record.secretVersion;
    }

    return 0;
  }

  uint64_t previousLocalBrainStateSecretVersion(void)
  {
    ProdigyPersistentStoredLocalBrainState record = {};
    String failure = {};
    if (loadStoredLocalBrainStateRecord(record, &failure))
    {
      return record.secretVersion;
    }

    return 0;
  }

public:

  explicit ProdigyPersistentStateStore(const String& path = ""_ctv)
  {
    String resolvedPath = {};
    if (path.size() > 0)
    {
      resolvedPath = path;
    }
    else
    {
      resolveProdigyPersistentStateDBPath(resolvedPath);
    }

    db.setPath(resolvedPath);

    String resolvedSecretsPath = {};
    resolveProdigyPersistentSecretsDBPath(resolvedPath, resolvedSecretsPath);
    secretsDb.setPath(resolvedSecretsPath);
  }

  const String& path(void) const
  {
    return db.path();
  }

  const String& secretsPath(void) const
  {
    return secretsDb.path();
  }

  // Bind a bootstrap to exactly the on-disk authority records, not a
  // re-serialization of their decoded projections. The sidecar bytes are
  // included only when the public record names a nonzero secret version.
  bool brainSnapshotAuthorityRecordsSHA256(String& digest, String *failure = nullptr)
  {
    digest.clear();
    String publicRecord = {};
    String secretRecord = {};
    String framed = {};
    ProdigyPersistentStoredBrainSnapshot stored = {};
    ProdigyPersistentBrainSnapshotSecrets secrets = {};
    ProdigyPersistentBrainSnapshot validatedPublic = {};
    ProdigyPersistentBrainSnapshotSecrets validatedSecrets = {};
    auto clearSecrets = [&]() {
      Vault::secureClearString(secretRecord);
      Vault::secureClearString(framed);
      secrets.clear();
      validatedSecrets.clear();
    };
    auto reject = [&](const char *message) {
      digest.clear();
      if (failure) failure->assign(message);
      clearSecrets();
      return false;
    };

    if (!db.read(brainColumnFamily, brainSnapshotKey, publicRecord, failure))
      return false;
    if (!prodigyLoadPersistentStoredRecord(publicRecord, stored) || !stored.checkpoint.valid() ||
        (stored.checkpoint.slot && !stored.state.metricSamples.empty()))
      return reject("invalid persistent brain snapshot");

    if (stored.secretVersion != 0)
    {
      String secretKey = {};
      prodigyBuildPersistentSecretRecordKey(brainSnapshotKey, stored.secretVersion, secretKey);
      if (!secretsDb.read(brainColumnFamily, secretKey, secretRecord, failure))
      {
        clearSecrets();
        return false;
      }
      if (!BitseryEngine::deserializeSafe(secretRecord, secrets) ||
          !prodigyApplyPersistentBrainSnapshotSecrets(stored.state, secrets, failure))
      {
        if (failure && failure->empty()) failure->assign("invalid persistent brain snapshot secrets"_ctv);
        clearSecrets();
        return false;
      }
      if (!prodigyExtractPersistentBrainSnapshotSecrets(
              std::move(stored.state), validatedPublic, validatedSecrets, failure))
      {
        clearSecrets();
        return false;
      }
    }
    else if (!prodigyMachineFragmentAssignmentsValid(
                 stored.state.masterAuthority.runtimeState.machineFragmentAssignments) ||
             !prodigyPersistentSnapshotRetirementDescriptorsNeedNoSecrets(stored.state, failure) ||
             !prodigyPersistentSnapshotServingRuntimeDescriptorsNeedNoSecrets(stored.state, failure) ||
             !prodigyPersistentSnapshotTransportCredentialEnrollmentsNeedNoSecrets(stored.state, failure))
    {
      if (failure && failure->empty()) failure->assign("persistent brain snapshot has invalid zero-version secrets"_ctv);
      clearSecrets();
      return false;
    }

    Vector<ProdigyMetricSample> metricSamples = {};
    if (!loadMetricCheckpoint(stored.checkpoint, metricSamples, failure))
    {
      clearSecrets();
      return false;
    }

    auto appendFrame = [&](const void *bytes, uint64_t size) {
      uint8_t length[sizeof(uint64_t)] = {};
      for (size_t index = 0; index < sizeof(length); ++index)
        length[index] = uint8_t(size >> (index * 8));
      framed.append(reinterpret_cast<const char *>(length), sizeof(length));
      if (size) framed.append(reinterpret_cast<const char *>(bytes), size);
    };
    constexpr static char domain[] = "prodigy.persistent.brain-authority-records.v1";
    appendFrame(domain, sizeof(domain) - 1);
    appendFrame(publicRecord.data(), publicRecord.size());
    appendFrame(secretRecord.data(), secretRecord.size());
    const bool ok = prodigyComputeSHA256Hex(framed, digest, failure);
    clearSecrets();
    if (!ok) digest.clear();
    return ok;
  }

  // Reads only the public stored snapshot record. This intentionally does not
  // open or decrypt the snapshot secret sidecar.
  bool readStoredClusterUUID(uint128_t& clusterUUID, String *failure = nullptr)
  {
    clusterUUID = 0;
    ProdigyPersistentStoredBrainSnapshot stored = {};
    if (loadStoredBrainSnapshotRecord(stored, failure) == false)
    {
      return false;
    }

    clusterUUID = stored.state.brainConfig.clusterUUID;
    if (clusterUUID == 0)
    {
      if (failure)
      {
        failure->assign("persistent brain snapshot has no cluster UUID"_ctv);
      }
      return false;
    }

    if (failure)
    {
      failure->clear();
    }
    return true;
  }

  void close(void)
  {
    metricCursors.clear();
    cachedCheckpoint = {};
    cachedEnrollment.reset();
    db.close();
    secretsDb.close();
  }

  bool loadBootState(ProdigyPersistentBootState& state, String *failure = nullptr)
  {
    ProdigyPersistentStoredBootState stored = {};
    if (loadStoredBootStateRecord(stored, failure) == false)
    {
      return false;
    }

    state = stored.state;
    if (stored.secretVersion != 0)
    {
      ProdigyPersistentBootStateSecrets secrets = {};
      bool ok = loadSecretRecord(
          bootColumnFamily,
          bootKey,
          stored.secretVersion,
          secrets,
          "invalid persistent boot state secrets",
          failure);
      if (ok == false)
      {
        return false;
      }

      prodigyApplyPersistentBootStateSecrets(state, secrets);
      secrets.clear();
    }

    prodigyStripManagedCloudBootstrapCredentials(state.runtimeEnvironment);
    return true;
  }

  bool saveBootState(const ProdigyPersistentBootState& state, String *failure = nullptr)
  {
    ProdigyPersistentBootState canonicalState = state;
    prodigyStripManagedCloudBootstrapCredentials(canonicalState.runtimeEnvironment);

    ProdigyPersistentBootState existingState = {};
    String loadFailure = {};
    if (loadBootState(existingState, &loadFailure))
    {
      if (prodigyPersistentSerializedEqual(existingState, canonicalState))
      {
        if (failure)
        {
          failure->clear();
        }
        return true;
      }
    }
    else if (loadFailure.size() > 0 && loadFailure != "record not found"_ctv)
    {
      if (failure)
      {
        failure->assign(loadFailure);
      }
      return false;
    }

    ProdigyPersistentBootState publicState = {};
    ProdigyPersistentBootStateSecrets secrets = {};
    prodigyExtractPersistentBootStateSecrets(canonicalState, publicState, secrets);

    uint64_t previousVersion = previousBootSecretVersion();
    uint64_t newVersion = 0;
    if (secrets.empty() == false)
    {
      newVersion = prodigyGeneratePersistentSecretVersion();
      if (saveSecretRecord(bootColumnFamily, bootKey, newVersion, secrets, failure) == false)
      {
        secrets.clear();
        return false;
      }
    }

    ProdigyPersistentStoredBootState stored = {};
    stored.secretVersion = newVersion;
    stored.state = std::move(publicState);

    String serialized = {};
    BitseryEngine::serialize(serialized, stored);
    bool ok = db.write(bootColumnFamily, bootKey, serialized, failure);
    if (ok && previousVersion != newVersion)
    {
      removeSecretRecordBestEffort(bootColumnFamily, bootKey, previousVersion);
    }

    Vault::secureClearString(serialized);
    secrets.clear();
    return ok;
  }

  bool loadBrainSnapshot(ProdigyPersistentBrainSnapshot& snapshot, String *failure = nullptr)
  {
    ProdigyPersistentStoredBrainSnapshot stored = {};
    if (loadStoredBrainSnapshotRecord(stored, failure) == false)
    {
      return false;
    }

    snapshot = std::move(stored.state);
    if (stored.secretVersion != 0)
    {
      ProdigyPersistentBrainSnapshotSecrets secrets = {};
      bool ok = loadSecretRecord(
          brainColumnFamily,
          brainSnapshotKey,
          stored.secretVersion,
          secrets,
          "invalid persistent brain snapshot secrets",
          failure);
      if (ok == false)
      {
        return false;
      }

      ok = prodigyApplyPersistentBrainSnapshotSecrets(snapshot, secrets, failure);
      secrets.clear();
      if (ok == false)
      {
        return false;
      }
    }
    else if (!prodigyMachineFragmentAssignmentsValid(
                 snapshot.masterAuthority.runtimeState.machineFragmentAssignments))
    {
      if (failure) failure->assign("persistent brain snapshot machine fragment registry is malformed"_ctv);
      return false;
    }
    else if (prodigyPersistentSnapshotRetirementDescriptorsNeedNoSecrets(snapshot, failure) == false ||
             prodigyPersistentSnapshotServingRuntimeDescriptorsNeedNoSecrets(snapshot, failure) == false ||
             prodigyPersistentSnapshotTransportCredentialEnrollmentsNeedNoSecrets(snapshot, failure) == false)
    {
      if (failure && failure->empty())
        failure->assign("persistent brain snapshot has invalid zero-version secrets"_ctv);
      return false;
    }

    if (!loadMetricCheckpoint(stored.checkpoint, snapshot.metricSamples, failure)) return false;
    prodigyStripManagedCloudBootstrapCredentials(snapshot.brainConfig.runtimeEnvironment);
    prodigyStripMachineHardwareCapturesFromClusterTopology(snapshot.topology);
    return true;
  }

  bool saveBrainSnapshot(const ProdigyPersistentBrainSnapshot& snapshot, String *failure = nullptr)
  {
    if (!snapshot.authorityEnrollment.valid())
    {
      if (failure) failure->assign("invalid authority enrollment"_ctv);
      return false;
    }
    String existingStoredRecord, loadFailure;
    ProdigyMetricCheckpointRef previous, ref;
    uint64_t previousVersion = 0;
    bool exists = db.read(brainColumnFamily, brainSnapshotKey, existingStoredRecord, &loadFailure);
    if (exists)
    {
      const auto *begin = reinterpret_cast<const uint8_t *>(existingStoredRecord.data());
      const auto *end = begin + existingStoredRecord.size();
      if (existingStoredRecord.size() < sizeof(uint64_t) + previous.wireBytes ||
          !BitseryEngine::deserializeSafe(end - previous.wireBytes, end, previous) ||
          !previous.valid() || !prodigyPersistentStoredRecordSecretVersion(existingStoredRecord, previousVersion))
      {
        if (failure) failure->assign("invalid or unsupported persistent brain snapshot"_ctv);
        return false;
      }
      if (!cachedEnrollment)
      {
        ProdigyPersistentStoredBrainSnapshot prior;
        if (!prodigyLoadPersistentStoredRecord(existingStoredRecord, prior))
        {
          if (failure) failure->assign("invalid prior persistent brain snapshot"_ctv);
          return false;
        }
        StoredEnrollment saved;
        if (!saved.capture(prior.state))
        {
          if (failure) failure->assign("invalid stored authority enrollment history"_ctv);
          return false;
        }
        cachedEnrollment = std::move(saved);
      }
      if (!enrollmentPreserved(cachedEnrollment->marker, snapshot.authorityEnrollment))
      {
        if (failure) failure->assign("authority enrollment would regress or change identity"_ctv);
        return false;
      }
    }
    else if (loadFailure.size() && loadFailure != "record not found"_ctv)
    {
      if (failure) *failure = loadFailure;
      return false;
    }

    const auto& authority = snapshot.masterAuthority;
    const auto& marker = snapshot.authorityEnrollment;
    bool reuseIDs = false;
    if (exists && cachedEnrollment->marker.phase != ProdigyAuthorityEnrollment::Phase::inactive)
    {
      const auto& prior = *cachedEnrollment;
      const bool sameShape = prior.ids.cursor == authority.nextReservableApplicationID &&
                             prior.ids.entries.size() == authority.reservedApplicationNamesByID.size();
      if (!prior.retainsIDs(authority) || (!sameShape && prior.generation == authority.runtimeState.generation))
      {
        if (failure) failure->assign("authority application IDs or generation would regress"_ctv);
        return false;
      }
      reuseIDs = sameShape && marker == prior.marker && marker.phase == ProdigyAuthorityEnrollment::Phase::active &&
                 prodigyMasterAuthorityTerm(authority.runtimeState.generation) < prodigyMasterAuthorityTermLimit;
    }
    StoredEnrollment proposed;
    if (!reuseIDs && !proposed.capture(snapshot))
    {
      if (failure) failure->assign("invalid authority enrollment history"_ctv);
      return false;
    }

    ProdigyMetricCheckpointCursors next;
    ProdigyPersistentBrainSnapshot canonicalSnapshot = snapshot;
    auto capture = std::move(canonicalSnapshot.metricCapture);
    if (capture)
    {
      canonicalSnapshot.metricSamples.clear();
      if (capture->sampleCount() && !stageMetricCheckpoint(*capture, previous, ref, next, failure)) return false;
    }
    prodigyStripManagedCloudBootstrapCredentials(canonicalSnapshot.brainConfig.runtimeEnvironment);
    prodigyStripMachineHardwareCapturesFromClusterTopology(canonicalSnapshot.topology);

    ProdigyPersistentBrainSnapshot publicSnapshot = {};
    ProdigyPersistentBrainSnapshotSecrets secrets = {};
    if (prodigyExtractPersistentBrainSnapshotSecrets(
            std::move(canonicalSnapshot), publicSnapshot, secrets, failure) == false)
    {
      secrets.clear();
      return false;
    }

    ProdigyPersistentStoredBrainSnapshot stored;
    stored.state = std::move(publicSnapshot);
    stored.checkpoint = ref;
    String serialized;
    BitseryEngine::serialize(serialized, stored);
    String serializedSecrets;
    if (!secrets.empty()) BitseryEngine::serialize(serializedSecrets, secrets);

    // The fixed-width version prefix is patched after no-op detection. The
    // public payload and trailer are already in their final encoded form.
    const size_t prefix = sizeof(uint64_t);
    bool same = exists && existingStoredRecord.size() == serialized.size() &&
                std::memcmp(existingStoredRecord.data() + prefix, serialized.data() + prefix,
                            serialized.size() - prefix) == 0;
    bool ok = true;
    if (same && previousVersion)
    {
      String key, priorSecrets, secretFailure;
      prodigyBuildPersistentSecretRecordKey(brainSnapshotKey, previousVersion, key);
      if (secretsDb.read(brainColumnFamily, key, priorSecrets, &secretFailure))
        same = prodigyPersistentRawBytesEqual(priorSecrets, serializedSecrets);
      else
      {
        same = false;
        if (secretFailure.size() && secretFailure != "record not found"_ctv)
        {
          if (failure) *failure = secretFailure;
          ok = false;
        }
      }
      Vault::secureClearString(priorSecrets);
    }
    else if (same) same = secrets.empty();

    if (ok && !same)
    {
      uint64_t newVersion = secrets.empty() ? 0 : prodigyGeneratePersistentSecretVersion();
      if (newVersion)
        ok = saveSecretRecord(brainColumnFamily, brainSnapshotKey, newVersion, secrets, failure);
      if (ok)
      {
        for (size_t i = 0; i < prefix; ++i)
          serialized.data()[i] = uint8_t(newVersion >> (8 * i));
        ok = db.write(brainColumnFamily, brainSnapshotKey, serialized, failure);
        if (ok && previousVersion && previousVersion != newVersion)
          removeSecretRecordBestEffort(brainColumnFamily, brainSnapshotKey, previousVersion);
      }
    }
    if (ok)
    {
      metricCursors = std::move(next);
      cachedCheckpoint = ref;
      if (reuseIDs) cachedEnrollment->generation = authority.runtimeState.generation;
      else cachedEnrollment = std::move(proposed);
      if (failure) failure->clear();
    }
    Vault::secureClearString(serialized);
    Vault::secureClearString(serializedSecrets);
    secrets.clear();
    return ok;
  }

  bool loadLocalBrainState(ProdigyPersistentLocalBrainState& state, String *failure = nullptr)
  {
    ProdigyPersistentStoredLocalBrainState stored = {};
    if (loadStoredLocalBrainStateRecord(stored, failure) == false)
    {
      return false;
    }

    state = stored.state;
    if (stored.secretVersion != 0)
    {
      ProdigyPersistentLocalBrainStateSecrets secrets = {};
      bool ok = loadSecretRecord(
          brainColumnFamily,
          localBrainStateKey,
          stored.secretVersion,
          secrets,
          "invalid persistent local brain state secrets",
          failure);
      if (ok == false)
      {
        return false;
      }

      ok = prodigyApplyPersistentLocalBrainStateSecrets(state, secrets);
      secrets.clear();
      if (!ok)
      {
        state = {};
        if (failure) failure->assign("persistent local transport credential sidecar mismatch"_ctv);
        return false;
      }
    }
    if (!prodigyLocalTransportCredentialStateValid(state))
    {
      state = {};
      if (failure) failure->assign("persistent local transport credential is invalid or missing"_ctv);
      return false;
    }
    return true;
  }

  bool saveLocalBrainState(const ProdigyPersistentLocalBrainState& state, String *failure = nullptr)
  {
    if (!prodigyLocalTransportCredentialStateValid(state))
    {
      if (failure) failure->assign("invalid local transport credential state"_ctv);
      return false;
    }
    ProdigyPersistentLocalBrainState existingState = {};
    String loadFailure = {};
    if (loadLocalBrainState(existingState, &loadFailure))
    {
      if (prodigyPersistentSerializedEqual(existingState, state))
      {
        if (failure)
        {
          failure->clear();
        }
        return true;
      }
    }
    else if (loadFailure.size() > 0 && loadFailure != "record not found"_ctv)
    {
      if (failure)
      {
        failure->assign(loadFailure);
      }
      return false;
    }

    ProdigyPersistentLocalBrainState publicState = {};
    ProdigyPersistentLocalBrainStateSecrets secrets = {};
    prodigyExtractPersistentLocalBrainStateSecrets(state, publicState, secrets);

    uint64_t previousVersion = previousLocalBrainStateSecretVersion();
    uint64_t newVersion = 0;
    if (secrets.empty() == false)
    {
      newVersion = prodigyGeneratePersistentSecretVersion();
      if (saveSecretRecord(brainColumnFamily, localBrainStateKey, newVersion, secrets, failure) == false)
      {
        secrets.clear();
        return false;
      }
    }

    ProdigyPersistentStoredLocalBrainState stored = {};
    stored.secretVersion = newVersion;
    stored.state = std::move(publicState);

    String serialized = {};
    BitseryEngine::serialize(serialized, stored);
    bool ok = db.write(brainColumnFamily, localBrainStateKey, serialized, failure);
    if (ok && previousVersion != newVersion)
    {
      removeSecretRecordBestEffort(brainColumnFamily, localBrainStateKey, previousVersion);
    }

    Vault::secureClearString(serialized);
    secrets.clear();
    return ok;
  }

  bool loadConsumedBootstrapBundleSupersessionReceipt(
      ProdigyPersistentConsumedBootstrapBundleSupersessionReceipt& receipt,
      String *failure = nullptr)
  {
    String serialized = {};
    if (db.read(brainColumnFamily, consumedBootstrapBundleSupersessionReceiptKey, serialized, failure) == false)
    {
      return false;
    }

    if (BitseryEngine::deserializeSafe(serialized, receipt) == false)
    {
      receipt = {};
      if (failure) failure->assign("invalid consumed bootstrap bundle supersession receipt");
      return false;
    }

    return true;
  }

  bool saveConsumedBootstrapBundleSupersessionReceipt(
      const ProdigyPersistentConsumedBootstrapBundleSupersessionReceipt& receipt,
      String *failure = nullptr)
  {
    String serialized = {};
    BitseryEngine::serialize(serialized, receipt);
    const bool ok = db.write(brainColumnFamily, consumedBootstrapBundleSupersessionReceiptKey, serialized, failure);
    Vault::secureClearString(serialized);
    return ok;
  }

  bool loadLegacyControllerBootstrapConsumptionWitness(
      ProdigyPersistentLegacyControllerBootstrapConsumptionWitness& witness,
      String *failure = nullptr)
  {
    String serialized = {};
    if (db.read(brainColumnFamily, legacyControllerBootstrapConsumptionWitnessKey,
                serialized, failure) == false)
      return false;
    if (!BitseryEngine::deserializeSafe(serialized, witness) ||
        witness.protocolVersion !=
            ProdigyPersistentLegacyControllerBootstrapConsumptionWitness::version ||
        witness.mode != ProdigyBootstrapBundleSupersessionMode::legacyControllerBootstrap)
    {
      witness = {};
      if (failure) failure->assign("invalid legacy controller bootstrap consumption witness");
      return false;
    }
    return true;
  }

  bool saveLegacyControllerBootstrapConsumptionWitness(
      const ProdigyPersistentLegacyControllerBootstrapConsumptionWitness& witness,
      String *failure = nullptr)
  {
    if (witness.protocolVersion !=
            ProdigyPersistentLegacyControllerBootstrapConsumptionWitness::version ||
        witness.mode != ProdigyBootstrapBundleSupersessionMode::legacyControllerBootstrap ||
        witness.operationID == 0 || witness.clusterUUID == 0 ||
        witness.localMachineUUID == 0 || witness.targetControlSocketPath.empty())
    {
      if (failure) failure->assign("invalid legacy controller bootstrap consumption witness");
      return false;
    }
    String serialized = {};
    BitseryEngine::serialize(serialized, witness);
    const bool ok = db.write(brainColumnFamily,
                             legacyControllerBootstrapConsumptionWitnessKey,
                             serialized, failure);
    Vault::secureClearString(serialized);
    return ok;
  }

  bool loadOrCreateLocalBrainUUID(uint128_t& uuid, String *failure = nullptr)
  {
    uuid = 0;

    ProdigyPersistentLocalBrainState state = {};
    String loadFailure = {};
    if (loadLocalBrainState(state, &loadFailure))
    {
      uuid = state.uuid;
    }
    else if (loadFailure.size() > 0 && loadFailure != "record not found"_ctv)
    {
      if (failure)
      {
        failure->assign(loadFailure);
      }
      return false;
    }

    if (uuid == 0)
    {
      state.uuid = Random::generateNumberWithNBits<128, uint128_t>();
      if (saveLocalBrainState(state, failure) == false)
      {
        return false;
      }

      uuid = state.uuid;
    }

    if (failure)
    {
      failure->clear();
    }
    return true;
  }

  bool removeBrainSnapshot(String *failure = nullptr)
  {
    String removeFailure;
    const bool removed = db.remove(brainColumnFamily, brainSnapshotKey, &removeFailure);
    if (!removed && removeFailure != "record not found"_ctv)
    {
      if (failure) *failure = removeFailure;
      return false;
    }
    cachedCheckpoint = {};
    cachedEnrollment.reset();
    metricCursors.clear();
    for (uint8_t slot : {1, 2})
      for (unsigned i = 0; i <= ProdigyMetricCheckpointRef::lastFrame; ++i)
      {
        String cleanupFailure;
        if (!db.remove(brainColumnFamily, metricFrameKey(slot, i), &cleanupFailure) &&
            cleanupFailure != "record not found"_ctv)
        {
          if (failure) *failure = cleanupFailure;
          return false;
        }
      }
    if (failure) *failure = removeFailure;
    return removed;
  }
};

enum class ProdigyBrainSnapshotCommitResult : uint8_t
{
  snapshotFailed,
  snapshotCommittedBootStateFailed,
  snapshotAndBootStateCommitted
};

static inline ProdigyBrainSnapshotCommitResult prodigyCommitBrainSnapshot(
    ProdigyPersistentStateStore& store,
    ProdigyPersistentBrainSnapshot snapshot,
    ProdigyPersistentBootState bootState,
    ProdigyPersistentBrainSnapshot& cachedSnapshot,
    ProdigyPersistentBootState& cachedBootState,
    bool& haveCachedSnapshot,
    String& failure)
{
  failure.clear();
  if (store.saveBrainSnapshot(snapshot, &failure) == false)
  {
    return ProdigyBrainSnapshotCommitResult::snapshotFailed;
  }

  prodigyReplaceCachedBrainSnapshot(cachedSnapshot, std::move(snapshot));
  haveCachedSnapshot = true;

  if (store.saveBootState(bootState, &failure) == false)
  {
    return ProdigyBrainSnapshotCommitResult::snapshotCommittedBootStateFailed;
  }

  cachedBootState = std::move(bootState);
  return ProdigyBrainSnapshotCommitResult::snapshotAndBootStateCommitted;
}
