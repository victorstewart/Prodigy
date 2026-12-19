#pragma once

// Pure admission logic. It owns no lifecycle state and has no cluster/provider
// side effects. The existing bundle/release approval owner supplies the envelope.
#include <networking/includes.h>
#include <simdjson.h>
#include <prodigy/container.retirement.version.h>
#include <prodigy/types.h>

static inline bool prodigyIsSHA256HexDigest(const String& digest);
static inline bool prodigyComputeSHA256Hex(const String& payload, String& digest, String *failure);

enum class MothershipUpgradeDisposition : uint8_t {
  sameClusterRollout,
  newClusterRequired,
  unsupported,
  sameClusterCohortRecovery,
};

enum class MothershipUpgradePath : uint8_t {
  reject,
  sameLogicalRollout,
  logicalClusterRelocation,
  // Position 3 carried the retired cross-cluster bridge migration. It is
  // never selected; stored admissions keep its numeric slot.
  retiredSeparateClusterMigration,
  sameLogicalCohortRecovery,
};

enum class MothershipUpgradeCompatibilityState : uint8_t {
  unknown,
  compatible,
  incompatible,
};

struct MothershipUpgradeIdentity {
  String releaseID = {};
  String contractSHA256 = {};
  String prodigySHA256 = {};
  String mothershipSHA256 = {};
};

// `contractSHA256` is the SHA256 of the exact embedded contract bytes. It is
// supplied by the existing local bundle-approval owner; the contract never
// hashes itself or asserts trust through a JSON signature field.
struct MothershipUpgradeEnvelope {
  bool approvedByBundleOwner = false;
  String approvedBundleSHA256 = {};
  String contractSHA256 = {};
  String prodigySHA256 = {};
  String mothershipSHA256 = {};
};

struct MothershipUpgradeCompatibility {
  MothershipUpgradeCompatibilityState wire = MothershipUpgradeCompatibilityState::unknown;
  MothershipUpgradeCompatibilityState persistentState = MothershipUpgradeCompatibilityState::unknown;
  MothershipUpgradeCompatibilityState authorityState = MothershipUpgradeCompatibilityState::unknown;
  MothershipUpgradeCompatibilityState transportTrust = MothershipUpgradeCompatibilityState::unknown;
  MothershipUpgradeCompatibilityState containerProtocol = MothershipUpgradeCompatibilityState::unknown;
  MothershipUpgradeCompatibilityState dataPlane = MothershipUpgradeCompatibilityState::unknown;
  MothershipUpgradeCompatibilityState appState = MothershipUpgradeCompatibilityState::unknown;

  bool allCompatible(void) const
  {
    return wire == MothershipUpgradeCompatibilityState::compatible &&
           persistentState == MothershipUpgradeCompatibilityState::compatible &&
           authorityState == MothershipUpgradeCompatibilityState::compatible &&
           transportTrust == MothershipUpgradeCompatibilityState::compatible &&
           containerProtocol == MothershipUpgradeCompatibilityState::compatible &&
           dataPlane == MothershipUpgradeCompatibilityState::compatible &&
           appState == MothershipUpgradeCompatibilityState::compatible;
  }

  bool cohortRecoveryCompatible(void) const
  {
    return (wire == MothershipUpgradeCompatibilityState::compatible ||
            wire == MothershipUpgradeCompatibilityState::incompatible) &&
           persistentState == MothershipUpgradeCompatibilityState::compatible &&
           authorityState == MothershipUpgradeCompatibilityState::compatible &&
           transportTrust == MothershipUpgradeCompatibilityState::compatible &&
           containerProtocol == MothershipUpgradeCompatibilityState::compatible &&
           dataPlane == MothershipUpgradeCompatibilityState::compatible &&
           appState == MothershipUpgradeCompatibilityState::compatible;
  }
};

struct MothershipUpgradeContract {
  uint32_t manifestVersion = 0;
  uint32_t minimumHealthyBrains = 0;
  uint32_t containerRetirementJournalVersion = 0;
  uint32_t primaryBalancerHandoffVersion = 0;
  uint32_t runtimeBPFHandoffVersion = 0;
  uint64_t requiredFreeBytes = 0;
  String releaseID = {};
  String contractSHA256 = {};
  String prodigySHA256 = {};
  String mothershipSHA256 = {};
  String architecture = {};
  String binaryVersion = {};
  String rollbackMode = {};
  // A qualified exact-source claim about unchanged cluster CA, role, UUID and
  // enrollment semantics. Current peer TLS evidence is still required.
  String transportIdentityMode = {};
  String migrationProtocolVersion = {};
  MothershipUpgradeDisposition disposition = MothershipUpgradeDisposition::unsupported;
  MothershipUpgradeCompatibility compatibility = {};
  Vector<MothershipUpgradeIdentity> sources = {};

  bool supportsRuntimeBPFHandoff(ProdigyRuntimeBPFDeltaClass kind) const
  {
    return (kind == ProdigyRuntimeBPFDeltaClass::primaryBalancer && primaryBalancerHandoffVersion == 1) ||
           (kind == ProdigyRuntimeBPFDeltaClass::runtimeObjects && runtimeBPFHandoffVersion == 1);
  }
};

struct MothershipUpgradeWorkloadInput {
  String applicationID = {};
  bool stateful = false;
  bool migrationEligible = false;
  bool bridgeProtocolAvailable = false;
  bool endpointStrategyAvailable = false;
  bool fencingAvailable = false;
  bool observedPublicContinuity = false;
};

// Observed topology and workload evidence remain outside the generic release
// contract, so a release contract cannot become a self-referential plan hash.
struct MothershipUpgradePlannerInput {
  MothershipUpgradeEnvelope envelope = {};
  MothershipUpgradeIdentity observedSource = {};
  String observedTargetArchitecture = {};
  uint128_t sourceClusterUUID = 0;
  uint128_t targetClusterUUID = 0;
  bool requestProviderRelocation = false;
  bool requestSeparateCluster = false;
  bool currentUpdaterSupportsSerialFollowers = false;
  bool sourceQuorumHealthy = false;
  bool targetQuorumHealthy = false;
  bool overlapCapacityAvailable = false;
  bool trustRootsAndUUIDBindingsMatch = false;
  bool providerGatewayScopedL3L4 = false;
  bool providerGatewayAvoidsHostNetworkMutation = false;
  bool publicBaselineHealthy = false;
  // A fresh Brain observation may prove that this registered remote cluster
  // has no Mothership-managed deployment at all.  This is a distinct
  // no-workload receipt, not a claim that a public workload is healthy.
  bool noManagedPublicWorkloads = false;
  // An operator may explicitly accept interruption of disposable workloads
  // during a serial same-cluster runtime rollout. This is not a public
  // continuity claim and is never inferred from deployment inventory.
  bool operatorAcceptedActiveWorkloadInterruption = false;
  bool emptyIsolatedTestCluster = false;
  String retainedPrivateWorkloadSHA256;
  // Every target machine's live containers were observed and none declares
  // storage whose quota the runtime cannot enforce. Such a container is
  // refused at its next restart or re-adoption, which no rollout may cause.
  bool containerStorageEnforceable = false;
  uint32_t healthyBrains = 0;
  uint64_t freeBytes = 0;
  Vector<MothershipUpgradeWorkloadInput> workloads = {};
};

struct MothershipUpgradePlan {
  MothershipUpgradePath path = MothershipUpgradePath::reject;
  bool eligible = false;
  String inputSHA256 = {};
  String sourceReleaseID = {};
  String targetReleaseID = {};
  String sourceContractSHA256 = {};
  String targetContractSHA256 = {};
  String firstStopGate = {};
  Vector<String> reasons = {};
  Vector<String> requiredPreconditions = {};
  Vector<String> orderedIntentReceipts = {};
};

// Capacity admission is a threshold proof.  Preserve exact insufficient
// readings so a rejected plan remains diagnostic, but collapse every
// sufficient reading to the contract's required bound.  Otherwise ordinary
// filesystem activity can change surplus bytes between plan and apply while
// the safety fact being admitted has not changed.
static inline uint64_t mothershipUpgradeCapacityEvidenceBytes(uint64_t requiredBytes,
                                                              uint64_t availableBytes)
{
  return requiredBytes != 0 && availableBytes >= requiredBytes ? requiredBytes : availableBytes;
}

static inline void mothershipUpgradeReject(MothershipUpgradePlan& plan, const String& reason)
{
  plan.path = MothershipUpgradePath::reject;
  plan.eligible = false;
  plan.reasons.push_back(reason);
  if (plan.firstStopGate.empty()) plan.firstStopGate = reason;
}

static inline bool mothershipUpgradeGetString(const simdjson::dom::element& object, const char *key, String& value)
{
  std::string_view raw;
  if (object[key].get_string().get(raw) != simdjson::SUCCESS || raw.empty()) return false;
  value.assign(raw.data(), uint64_t(raw.size()));
  return true;
}

static inline bool mothershipUpgradeGetUInt(const simdjson::dom::element& object, const char *key, uint64_t& value)
{
  return object[key].get_uint64().get(value) == simdjson::SUCCESS;
}

static inline bool mothershipUpgradeParseCompatibility(const simdjson::dom::element& object,
                                                       const char *key,
                                                       MothershipUpgradeCompatibilityState& state)
{
  String declared;
  if (!mothershipUpgradeGetString(object, key, declared)) return false;
  if (declared == "compatible"_ctv) state = MothershipUpgradeCompatibilityState::compatible;
  else if (declared == "incompatible"_ctv) state = MothershipUpgradeCompatibilityState::incompatible;
  else if (declared == "unknown"_ctv) state = MothershipUpgradeCompatibilityState::unknown;
  else return false;
  return true;
}

static inline bool mothershipUpgradeValidEnvelope(const MothershipUpgradeEnvelope& envelope)
{
  return envelope.approvedByBundleOwner &&
         prodigyIsSHA256HexDigest(envelope.approvedBundleSHA256) &&
         prodigyIsSHA256HexDigest(envelope.contractSHA256) &&
         prodigyIsSHA256HexDigest(envelope.prodigySHA256) &&
         prodigyIsSHA256HexDigest(envelope.mothershipSHA256);
}

static inline bool mothershipUpgradeCanonicalArchitecture(const String& architecture)
{
  return architecture == "x86_64"_ctv || architecture == "aarch64"_ctv;
}

static inline bool mothershipParseUpgradeContract(const String& json,
                                                  const MothershipUpgradeEnvelope& envelope,
                                                  MothershipUpgradeContract& contract,
                                                  String *failure = nullptr)
{
  contract = {};
  if (failure) failure->clear();
  if (!mothershipUpgradeValidEnvelope(envelope))
  {
    if (failure) failure->assign("upgrade envelope is absent or unauthenticated"_ctv);
    return false;
  }

  String actualContractSHA256;
  if (!prodigyComputeSHA256Hex(json, actualContractSHA256, failure) || actualContractSHA256 != envelope.contractSHA256)
  {
    if (failure && failure->empty()) failure->assign("contract bytes differ from authenticated envelope"_ctv);
    return false;
  }

  simdjson::dom::parser parser;
  simdjson::dom::element document;
  // parse() copies the bytes into its own padded buffer by default, so the
  // caller's String, which may be a read-only view, needs no padding.
  if (parser.parse(json.data(), json.size()).get(document) != simdjson::SUCCESS ||
      document.type() != simdjson::dom::element_type::OBJECT)
  {
    if (failure) failure->assign("upgrade contract is not a JSON object"_ctv);
    return false;
  }

  uint64_t version = 0, minimumHealthyBrains = 0, requiredFreeBytes = 0;
  if (!mothershipUpgradeGetUInt(document, "manifestVersion", version) || version != 1 ||
      !mothershipUpgradeGetString(document, "releaseID", contract.releaseID) ||
      !mothershipUpgradeGetString(document, "prodigySHA256", contract.prodigySHA256) ||
      !mothershipUpgradeGetString(document, "mothershipSHA256", contract.mothershipSHA256) ||
      !mothershipUpgradeGetString(document, "architecture", contract.architecture) ||
      !mothershipUpgradeGetString(document, "binaryVersion", contract.binaryVersion) ||
      !mothershipUpgradeGetUInt(document, "minimumHealthyBrains", minimumHealthyBrains) ||
      minimumHealthyBrains == 0 || minimumHealthyBrains > UINT32_MAX ||
      !mothershipUpgradeGetUInt(document, "requiredFreeBytes", requiredFreeBytes) ||
      !mothershipUpgradeGetString(document, "rollbackMode", contract.rollbackMode) ||
      !mothershipUpgradeGetString(document, "transportIdentityMode", contract.transportIdentityMode) ||
      !mothershipUpgradeGetString(document, "migrationProtocolVersion", contract.migrationProtocolVersion) ||
      !mothershipUpgradeCanonicalArchitecture(contract.architecture) ||
      !prodigyIsSHA256HexDigest(contract.prodigySHA256) ||
      !prodigyIsSHA256HexDigest(contract.mothershipSHA256) ||
      contract.prodigySHA256 != envelope.prodigySHA256 ||
      contract.mothershipSHA256 != envelope.mothershipSHA256)
  {
    if (failure) failure->assign("upgrade contract identity is missing or differs from approved envelope"_ctv);
    return false;
  }
  contract.manifestVersion = uint32_t(version);
  contract.minimumHealthyBrains = uint32_t(minimumHealthyBrains);
  contract.requiredFreeBytes = requiredFreeBytes;
  contract.contractSHA256 = envelope.contractSHA256;
  auto handoffVersion = [&](const char *key, uint32_t& version) {
    const auto field = document[key];
    if (field.error() == simdjson::NO_SUCH_FIELD) return true;
    uint64_t value = 0;
    if (field.get_uint64().get(value) != simdjson::SUCCESS || value > 1) return false;
    version = uint32_t(value);
    return true;
  };
  if (!handoffVersion("primaryBalancerHandoffVersion", contract.primaryBalancerHandoffVersion) ||
      !handoffVersion("runtimeBPFHandoffVersion", contract.runtimeBPFHandoffVersion))
  {
    if (failure) failure->assign("unsupported runtime BPF handoff version"_ctv);
    return false;
  }
  const auto retirementVersion = document["containerRetirementJournalVersion"];
  if (retirementVersion.error() != simdjson::NO_SUCH_FIELD)
  {
    uint64_t value = 0;
    // The target advertises its reader capability. Stored journal formats are validated by the journal codec.
    if (retirementVersion.get_uint64().get(value) != simdjson::SUCCESS || value > UINT8_MAX)
    {
      if (failure) failure->assign("unsupported container retirement journal reader"_ctv);
      return false;
    }
    contract.containerRetirementJournalVersion = uint32_t(value);
  }

  String disposition;
  if (!mothershipUpgradeGetString(document, "disposition", disposition))
  {
    if (failure) failure->assign("upgrade disposition is missing"_ctv);
    return false;
  }
  if (disposition == "same-cluster-rollout"_ctv) contract.disposition = MothershipUpgradeDisposition::sameClusterRollout;
  else if (disposition == "new-cluster-required"_ctv) contract.disposition = MothershipUpgradeDisposition::newClusterRequired;
  else if (disposition == "unsupported"_ctv) contract.disposition = MothershipUpgradeDisposition::unsupported;
  else if (disposition == "same-cluster-cohort-recovery"_ctv) contract.disposition = MothershipUpgradeDisposition::sameClusterCohortRecovery;
  else { if (failure) failure->assign("upgrade disposition is unknown"_ctv); return false; }

  if ((contract.transportIdentityMode != "preserveClusterIdentity"_ctv &&
       contract.transportIdentityMode != "unsupported"_ctv) ||
      ((contract.disposition == MothershipUpgradeDisposition::sameClusterRollout ||
        contract.disposition == MothershipUpgradeDisposition::sameClusterCohortRecovery) &&
       contract.transportIdentityMode != "preserveClusterIdentity"_ctv))
  {
    if (failure) failure->assign("same-cluster transport identity preservation is unqualified"_ctv);
    return false;
  }

  simdjson::dom::element compatibility;
  if (document["compatibility"].get(compatibility) != simdjson::SUCCESS ||
      compatibility.type() != simdjson::dom::element_type::OBJECT ||
      !mothershipUpgradeParseCompatibility(compatibility, "wire", contract.compatibility.wire) ||
      !mothershipUpgradeParseCompatibility(compatibility, "persistentState", contract.compatibility.persistentState) ||
      !mothershipUpgradeParseCompatibility(compatibility, "authorityState", contract.compatibility.authorityState) ||
      !mothershipUpgradeParseCompatibility(compatibility, "transportTrust", contract.compatibility.transportTrust) ||
      !mothershipUpgradeParseCompatibility(compatibility, "containerProtocol", contract.compatibility.containerProtocol) ||
      !mothershipUpgradeParseCompatibility(compatibility, "dataPlane", contract.compatibility.dataPlane) ||
      !mothershipUpgradeParseCompatibility(compatibility, "appState", contract.compatibility.appState))
  {
    if (failure) failure->assign("upgrade compatibility is missing or unknown"_ctv);
    return false;
  }
  if (contract.disposition != MothershipUpgradeDisposition::unsupported &&
      (contract.compatibility.wire == MothershipUpgradeCompatibilityState::unknown ||
       contract.compatibility.persistentState == MothershipUpgradeCompatibilityState::unknown ||
       contract.compatibility.authorityState == MothershipUpgradeCompatibilityState::unknown ||
       contract.compatibility.transportTrust == MothershipUpgradeCompatibilityState::unknown ||
       contract.compatibility.containerProtocol == MothershipUpgradeCompatibilityState::unknown ||
       contract.compatibility.dataPlane == MothershipUpgradeCompatibilityState::unknown ||
       contract.compatibility.appState == MothershipUpgradeCompatibilityState::unknown))
  {
    if (failure) failure->assign("qualified upgrade compatibility may not contain unknown axes"_ctv);
    return false;
  }
  if (contract.disposition == MothershipUpgradeDisposition::sameClusterCohortRecovery &&
      (contract.minimumHealthyBrains < 3 || contract.requiredFreeBytes == 0 ||
       !contract.compatibility.cohortRecoveryCompatible()))
  {
    if (failure) failure->assign("same-cluster cohort recovery requires three brains, staging capacity, and compatible retained state"_ctv);
    return false;
  }

  Vector<String> sourceIDs;
  simdjson::dom::array supported;
  if (document["supportedSourceReleaseIDs"].get_array().get(supported) != simdjson::SUCCESS ||
      (supported.size() == 0 && contract.disposition != MothershipUpgradeDisposition::unsupported))
  {
    if (failure) failure->assign("supported source release IDs are missing"_ctv);
    return false;
  }
  for (const simdjson::dom::element& value : supported)
  {
    std::string_view raw;
    if (value.get_string().get(raw) != simdjson::SUCCESS || raw.empty())
    {
      if (failure) failure->assign("supported source release ID is invalid"_ctv);
      return false;
    }
    String id;
    id.assign(raw.data(), uint64_t(raw.size()));
    for (const String& prior : sourceIDs)
      if (prior == id) { if (failure) failure->assign("supported source release ID is duplicated"_ctv); return false; }
    sourceIDs.push_back(std::move(id));
  }

  simdjson::dom::array sources;
  if (document["sourceContracts"].get_array().get(sources) != simdjson::SUCCESS ||
      (sources.size() == 0 && contract.disposition != MothershipUpgradeDisposition::unsupported))
  {
    if (failure) failure->assign("upgrade source identities are missing"_ctv);
    return false;
  }
  for (const simdjson::dom::element& source : sources)
  {
    MothershipUpgradeIdentity identity;
    if (source.type() != simdjson::dom::element_type::OBJECT ||
        !mothershipUpgradeGetString(source, "releaseID", identity.releaseID) ||
        !mothershipUpgradeGetString(source, "contractSHA256", identity.contractSHA256) ||
        !mothershipUpgradeGetString(source, "prodigySHA256", identity.prodigySHA256) ||
        !mothershipUpgradeGetString(source, "mothershipSHA256", identity.mothershipSHA256) ||
        !prodigyIsSHA256HexDigest(identity.contractSHA256) ||
        !prodigyIsSHA256HexDigest(identity.prodigySHA256) ||
        !prodigyIsSHA256HexDigest(identity.mothershipSHA256))
    {
      if (failure) failure->assign("upgrade source identity is invalid"_ctv);
      return false;
    }
    for (const MothershipUpgradeIdentity& prior : contract.sources)
      if (prior.releaseID == identity.releaseID || prior.contractSHA256 == identity.contractSHA256)
      { if (failure) failure->assign("upgrade source identity is duplicated"_ctv); return false; }
    contract.sources.push_back(std::move(identity));
  }
  if (contract.sources.size() != sourceIDs.size())
  {
    if (failure) failure->assign("source identity table does not match supported release IDs"_ctv);
    return false;
  }
  for (const MothershipUpgradeIdentity& source : contract.sources)
  {
    bool found = false;
    for (const String& id : sourceIDs) if (id == source.releaseID) { found = true; break; }
    if (!found) { if (failure) failure->assign("source identity release ID is not declared"_ctv); return false; }
  }
  return true;
}

static inline bool mothershipUpgradeDeclaredSource(const MothershipUpgradeContract& contract,
                                                   const MothershipUpgradeIdentity& observed)
{
  for (const MothershipUpgradeIdentity& source : contract.sources)
    if (source.releaseID == observed.releaseID && source.contractSHA256 == observed.contractSHA256 &&
        source.prodigySHA256 == observed.prodigySHA256 && source.mothershipSHA256 == observed.mothershipSHA256) return true;
  return false;
}

static inline bool mothershipUpgradeWorkloadsValid(const MothershipUpgradePlannerInput& input, bool requireBridge)
{
  for (const MothershipUpgradeWorkloadInput& workload : input.workloads)
    if (workload.applicationID.empty() || !workload.migrationEligible || !workload.endpointStrategyAvailable ||
        !workload.observedPublicContinuity || (workload.stateful && !workload.fencingAvailable) ||
        (requireBridge && !workload.bridgeProtocolAvailable)) return false;
  return true;
}

static inline void mothershipUpgradeAppendField(String& encoded, const String& value)
{
  String length;
  length.snprintf<"{itoa}:"_ctv>(value.size());
  encoded.append(length);
  encoded.append(value);
  encoded.append('|');
}

static inline void mothershipUpgradeAppendBool(String& encoded, bool value)
{
  encoded.append(value ? '1' : '0');
  encoded.append('|');
}

static inline void mothershipUpgradeAppendUInt(String& encoded, uint64_t value)
{
  String text;
  text.snprintf<"{itoa}|"_ctv>(value);
  encoded.append(text);
}

static inline void mothershipUpgradeAppendUUID(String& encoded, uint128_t value)
{
  String text;
  text.assignItoh(value);
  mothershipUpgradeAppendField(encoded, text);
}

static inline void mothershipUpgradeAppendCompatibility(String& encoded, const MothershipUpgradeCompatibility& c)
{
  mothershipUpgradeAppendUInt(encoded, uint64_t(c.wire));
  mothershipUpgradeAppendUInt(encoded, uint64_t(c.persistentState));
  mothershipUpgradeAppendUInt(encoded, uint64_t(c.authorityState));
  mothershipUpgradeAppendUInt(encoded, uint64_t(c.transportTrust));
  mothershipUpgradeAppendUInt(encoded, uint64_t(c.containerProtocol));
  mothershipUpgradeAppendUInt(encoded, uint64_t(c.dataPlane));
  mothershipUpgradeAppendUInt(encoded, uint64_t(c.appState));
}

static inline bool mothershipUpgradePlanInputDigest(const MothershipUpgradeContract& contract,
                                                    const MothershipUpgradePlannerInput& input,
                                                    String& digest)
{
  String encoded;
  mothershipUpgradeAppendField(encoded, input.envelope.approvedBundleSHA256);
  mothershipUpgradeAppendField(encoded, input.envelope.contractSHA256);
  mothershipUpgradeAppendField(encoded, input.envelope.prodigySHA256);
  mothershipUpgradeAppendField(encoded, input.envelope.mothershipSHA256);
  mothershipUpgradeAppendBool(encoded, input.envelope.approvedByBundleOwner);
  mothershipUpgradeAppendField(encoded, input.observedSource.releaseID);
  mothershipUpgradeAppendField(encoded, input.observedSource.contractSHA256);
  mothershipUpgradeAppendField(encoded, input.observedSource.prodigySHA256);
  mothershipUpgradeAppendField(encoded, input.observedSource.mothershipSHA256);
  mothershipUpgradeAppendField(encoded, input.observedTargetArchitecture);
  mothershipUpgradeAppendUUID(encoded, input.sourceClusterUUID);
  mothershipUpgradeAppendUUID(encoded, input.targetClusterUUID);
  mothershipUpgradeAppendField(encoded, contract.releaseID);
  mothershipUpgradeAppendField(encoded, contract.contractSHA256);
  mothershipUpgradeAppendField(encoded, contract.prodigySHA256);
  mothershipUpgradeAppendField(encoded, contract.mothershipSHA256);
  mothershipUpgradeAppendField(encoded, contract.architecture);
  mothershipUpgradeAppendField(encoded, contract.binaryVersion);
  mothershipUpgradeAppendField(encoded, contract.rollbackMode);
  mothershipUpgradeAppendField(encoded, contract.transportIdentityMode);
  mothershipUpgradeAppendUInt(encoded, contract.containerRetirementJournalVersion);
  mothershipUpgradeAppendField(encoded, contract.migrationProtocolVersion);
  mothershipUpgradeAppendUInt(encoded, uint64_t(contract.disposition));
  mothershipUpgradeAppendCompatibility(encoded, contract.compatibility);
  mothershipUpgradeAppendUInt(encoded, contract.minimumHealthyBrains);
  mothershipUpgradeAppendUInt(encoded, contract.requiredFreeBytes);
  mothershipUpgradeAppendBool(encoded, input.requestProviderRelocation);
  mothershipUpgradeAppendBool(encoded, input.requestSeparateCluster);
  mothershipUpgradeAppendBool(encoded, input.currentUpdaterSupportsSerialFollowers);
  mothershipUpgradeAppendBool(encoded, input.sourceQuorumHealthy);
  mothershipUpgradeAppendBool(encoded, input.targetQuorumHealthy);
  mothershipUpgradeAppendBool(encoded, input.overlapCapacityAvailable);
  mothershipUpgradeAppendBool(encoded, input.trustRootsAndUUIDBindingsMatch);
  mothershipUpgradeAppendBool(encoded, input.providerGatewayScopedL3L4);
  mothershipUpgradeAppendBool(encoded, input.providerGatewayAvoidsHostNetworkMutation);
  mothershipUpgradeAppendBool(encoded, input.publicBaselineHealthy);
  mothershipUpgradeAppendBool(encoded, input.noManagedPublicWorkloads);
  mothershipUpgradeAppendBool(encoded, input.operatorAcceptedActiveWorkloadInterruption);
  mothershipUpgradeAppendBool(encoded, input.emptyIsolatedTestCluster);
  if (!input.retainedPrivateWorkloadSHA256.empty())
  {
    mothershipUpgradeAppendField(encoded, "retainedPrivateWorkloads"_ctv);
    mothershipUpgradeAppendField(encoded, input.retainedPrivateWorkloadSHA256);
  }
  mothershipUpgradeAppendBool(encoded, input.containerStorageEnforceable);
  mothershipUpgradeAppendUInt(encoded, input.healthyBrains);
  mothershipUpgradeAppendUInt(encoded,
                              mothershipUpgradeCapacityEvidenceBytes(contract.requiredFreeBytes,
                                                                     input.freeBytes));
  mothershipUpgradeAppendUInt(encoded, input.workloads.size());
  for (const MothershipUpgradeWorkloadInput& workload : input.workloads)
  {
    mothershipUpgradeAppendField(encoded, workload.applicationID);
    mothershipUpgradeAppendBool(encoded, workload.stateful);
    mothershipUpgradeAppendBool(encoded, workload.migrationEligible);
    mothershipUpgradeAppendBool(encoded, workload.bridgeProtocolAvailable);
    mothershipUpgradeAppendBool(encoded, workload.endpointStrategyAvailable);
    mothershipUpgradeAppendBool(encoded, workload.fencingAvailable);
    mothershipUpgradeAppendBool(encoded, workload.observedPublicContinuity);
  }
  return prodigyComputeSHA256Hex(encoded, digest, nullptr);
}

static inline void mothershipUpgradeReceipt(MothershipUpgradePlan& plan, const String& receipt)
{
  plan.orderedIntentReceipts.push_back(receipt);
}

static inline MothershipUpgradePlan mothershipPlanUpgrade(const MothershipUpgradeContract& contract,
                                                          const MothershipUpgradePlannerInput& input)
{
  MothershipUpgradePlan plan;
  plan.sourceReleaseID = input.observedSource.releaseID;
  plan.targetReleaseID = contract.releaseID;
  plan.sourceContractSHA256 = input.observedSource.contractSHA256;
  plan.targetContractSHA256 = contract.contractSHA256;
  if (!mothershipUpgradePlanInputDigest(contract, input, plan.inputSHA256))
  {
    mothershipUpgradeReject(plan, "planner input hash failed"_ctv);
    return plan;
  }
  if (!mothershipUpgradeValidEnvelope(input.envelope) || input.envelope.contractSHA256 != contract.contractSHA256 ||
      input.envelope.prodigySHA256 != contract.prodigySHA256 || input.envelope.mothershipSHA256 != contract.mothershipSHA256 ||
      !prodigyIsSHA256HexDigest(input.observedSource.contractSHA256) || !prodigyIsSHA256HexDigest(input.observedSource.prodigySHA256) ||
      !prodigyIsSHA256HexDigest(input.observedSource.mothershipSHA256))
  {
    mothershipUpgradeReject(plan, "release identity is absent or unauthenticated"_ctv);
    return plan;
  }
  if (!mothershipUpgradeCanonicalArchitecture(input.observedTargetArchitecture) ||
      input.observedTargetArchitecture != contract.architecture)
  {
    mothershipUpgradeReject(plan, "observed target architecture does not match release contract"_ctv);
    return plan;
  }
  if (input.sourceClusterUUID == 0 || input.targetClusterUUID == 0)
  {
    mothershipUpgradeReject(plan, "source and target cluster UUIDs are required"_ctv);
    return plan;
  }
  if (!mothershipUpgradeDeclaredSource(contract, input.observedSource))
  {
    mothershipUpgradeReject(plan, "exact observed source identity is not declared"_ctv);
    return plan;
  }
  if (contract.disposition == MothershipUpgradeDisposition::unsupported)
  {
    mothershipUpgradeReject(plan, "target release declares upgrades unsupported"_ctv);
    return plan;
  }
  if (!input.sourceQuorumHealthy || !input.targetQuorumHealthy || input.healthyBrains < contract.minimumHealthyBrains)
  {
    mothershipUpgradeReject(plan, "healthy controller quorum is insufficient"_ctv);
    return plan;
  }
  if (!input.containerStorageEnforceable)
  {
    mothershipUpgradeReject(plan, "a target machine has a container whose declared storage quota cannot be enforced, or its storage backing is unobserved; it would be refused at restart"_ctv);
    return plan;
  }
  if (!input.overlapCapacityAvailable || input.freeBytes < contract.requiredFreeBytes)
  {
    mothershipUpgradeReject(plan, "overlap capacity is insufficient"_ctv);
    return plan;
  }
  if (input.emptyIsolatedTestCluster && !input.workloads.empty())
  {
    mothershipUpgradeReject(plan, "empty test cluster profile contains workloads"_ctv);
    return plan;
  }
  if (input.noManagedPublicWorkloads && !input.workloads.empty())
  {
    mothershipUpgradeReject(plan, "no-public-workload receipt contains workloads"_ctv);
    return plan;
  }
  if (input.operatorAcceptedActiveWorkloadInterruption &&
      (!input.workloads.empty() || input.emptyIsolatedTestCluster || input.noManagedPublicWorkloads ||
       input.requestSeparateCluster || input.requestProviderRelocation))
  {
    mothershipUpgradeReject(plan, "active-workload interruption acceptance conflicts with continuity or relocation evidence"_ctv);
    return plan;
  }
  const bool retainedPrivateWorkloads = !input.retainedPrivateWorkloadSHA256.empty();
  if (retainedPrivateWorkloads &&
      (!prodigyIsSHA256HexDigest(input.retainedPrivateWorkloadSHA256) ||
       input.emptyIsolatedTestCluster || input.noManagedPublicWorkloads || !input.workloads.empty() ||
       input.operatorAcceptedActiveWorkloadInterruption || input.requestSeparateCluster ||
       input.requestProviderRelocation || contract.disposition != MothershipUpgradeDisposition::sameClusterRollout))
  {
    mothershipUpgradeReject(plan, "private retained workload proof does not match the rollout scope"_ctv);
    return plan;
  }
  if (!input.publicBaselineHealthy && !input.emptyIsolatedTestCluster && !input.noManagedPublicWorkloads &&
      !input.operatorAcceptedActiveWorkloadInterruption && !retainedPrivateWorkloads)
  {
    mothershipUpgradeReject(plan, "public baseline is unqualified"_ctv);
    return plan;
  }
  if (input.requestSeparateCluster)
  {
    // Main is single-cluster: an upgrade never bridges workloads into a
    // second cluster.
    mothershipUpgradeReject(plan, "separate-cluster migration is retired"_ctv);
    return plan;
  }
  if ((contract.disposition != MothershipUpgradeDisposition::sameClusterRollout &&
       contract.disposition != MothershipUpgradeDisposition::sameClusterCohortRecovery) ||
      input.sourceClusterUUID != input.targetClusterUUID)
  {
    mothershipUpgradeReject(plan, "same logical cluster identity is required"_ctv);
    return plan;
  }
  if (contract.disposition == MothershipUpgradeDisposition::sameClusterCohortRecovery)
  {
    if (input.sourceClusterUUID != input.targetClusterUUID || input.requestProviderRelocation ||
        !contract.compatibility.cohortRecoveryCompatible() ||
        contract.transportIdentityMode != "preserveClusterIdentity"_ctv ||
        !input.trustRootsAndUUIDBindingsMatch || !input.operatorAcceptedActiveWorkloadInterruption)
    {
      mothershipUpgradeReject(plan, "same-cluster cohort recovery requires exact identity, retained compatibility, and accepted interruption"_ctv);
      return plan;
    }
    plan.path = MothershipUpgradePath::sameLogicalCohortRecovery;
    plan.eligible = true;
    plan.requiredPreconditions.push_back("operator accepted interruption of active workloads"_ctv);
    plan.requiredPreconditions.push_back("all three members staged and recovery-fenced"_ctv);
    mothershipUpgradeReceipt(plan, "activeWorkloadInterruptionAccepted"_ctv);
    mothershipUpgradeReceipt(plan, "bundleStaged"_ctv);
    plan.firstStopGate = "cohort recovery fencing"_ctv;
    return plan;
  }
  if (!contract.compatibility.allCompatible())
  {
    mothershipUpgradeReject(plan, "same-cluster compatibility is incomplete or incompatible"_ctv);
    return plan;
  }
  if (contract.transportIdentityMode != "preserveClusterIdentity"_ctv ||
      !input.trustRootsAndUUIDBindingsMatch || !input.currentUpdaterSupportsSerialFollowers)
  {
    mothershipUpgradeReject(plan, "same-cluster trust or serial updater evidence is unqualified"_ctv);
    return plan;
  }
  if (!mothershipUpgradeWorkloadsValid(input, false))
  {
    mothershipUpgradeReject(plan, "workload endpoint or fencing evidence is incomplete"_ctv);
    return plan;
  }
  if (input.requestProviderRelocation)
  {
    if (!input.providerGatewayScopedL3L4 || !input.providerGatewayAvoidsHostNetworkMutation)
    {
      mothershipUpgradeReject(plan, "provider gateway is not narrowly scoped"_ctv);
      return plan;
    }
    plan.path = MothershipUpgradePath::logicalClusterRelocation;
    plan.requiredPreconditions.push_back("destination quorum and scoped gateway verified"_ctv);
    mothershipUpgradeReceipt(plan, "destinationMemberReady"_ctv);
    mothershipUpgradeReceipt(plan, "workloadReady"_ctv);
    mothershipUpgradeReceipt(plan, "trafficShifted"_ctv);
    mothershipUpgradeReceipt(plan, "sourceDrained"_ctv);
    plan.firstStopGate = "destination member readiness"_ctv;
  }
  else
  {
    plan.path = MothershipUpgradePath::sameLogicalRollout;
    plan.requiredPreconditions.push_back("serial follower update capability verified"_ctv);
    if (retainedPrivateWorkloads)
      plan.requiredPreconditions.push_back("authenticated private retained workload inventory verified"_ctv);
    if (input.operatorAcceptedActiveWorkloadInterruption)
    {
      plan.requiredPreconditions.push_back("operator accepted interruption of disposable active workloads"_ctv);
      mothershipUpgradeReceipt(plan, "activeWorkloadInterruptionAccepted"_ctv);
    }
    mothershipUpgradeReceipt(plan, "bundleStaged"_ctv);
    mothershipUpgradeReceipt(plan, "follower1Ready"_ctv);
    mothershipUpgradeReceipt(plan, "follower2Ready"_ctv);
    mothershipUpgradeReceipt(plan, "masterTransferred"_ctv);
    plan.firstStopGate = "first follower readiness"_ctv;
  }
  plan.eligible = true;
  return plan;
}
