#pragma once

#include <prodigy/types.h>
#include <prodigy/mothership/mothership.cluster.types.h>

// The stale member's quarantine reaches the master only through Neuron's
// AEGIS-authenticated control stream: Neuron relays it under the peer's
// transport credential and stamps the credential's cluster. Any other
// internal transport carries no such proof, so its Neuron drops every report
// and the master can never answer "required". Refuse the reseed up front
// instead of polling a quarantine that cannot arrive.
static constexpr const char *mothershipStatefulReseedControlTransportFailure =
    "stateful reseed requires the aegis-x25519-v1 internal transport: "
    "the stale member's quarantine is authenticated only over AEGIS";

static inline bool mothershipStatefulReseedControlTransportSupported(MothershipInternalTransportProfile profile)
{
  return profile == MothershipInternalTransportProfile::aegisX25519V1;
}

// The replacement is provisioned by the existing deployment owner. Member
// repair uses one same-cluster seeding donor and therefore carries no route,
// gateway, or cousin-pairing identity.  seedRouteUUID and the two gateway
// machine UUIDs are retired cross-cluster transport fields: they must be zero
// and remain only to keep the durable record byte layout.
struct MothershipStatefulReseedIntent {
  ProdigyStatefulStoreReseed stale;
  ProdigyStatefulStoreSourceCut source;
  uint64_t replacementDeploymentID = 0;
  uint128_t replacementContainerUUID = 0;
  String replacementPlanSHA256;
  uint128_t seedRouteUUID = 0;
  uint128_t targetGatewayMachineUUID = 0;
  uint128_t sourceGatewayMachineUUID = 0;
  uint64_t seedGeneration = 0;
  bool operator==(const MothershipStatefulReseedIntent&) const = default;
};

// Mothership journals the current normalized plan before asking Brain to stage
// one member. Brain assigns the UUID and confirms the held runtime.
struct MothershipStatefulReseedStageIntent {
  ProdigyStatefulStoreReseed stale;
  ProdigyStatefulStoreSourceCut source;
  uint64_t replacementDeploymentID = 0;
  String replacementPlan, replacementPlanSHA256;
  uint128_t seedRouteUUID = 0, targetGatewayMachineUUID = 0, sourceGatewayMachineUUID = 0;
  uint64_t seedGeneration = 0;
  bool operator==(const MothershipStatefulReseedStageIntent&) const = default;
};

static inline bool mothershipStatefulReseedUsesLocalDonor(
    const ProdigyStatefulStoreReseed& stale,
    const ProdigyStatefulStoreSourceCut& source)
{
  return stale.targetClusterUUID != 0 && source.sourceClusterUUID == stale.targetClusterUUID;
}

// The retired cross-cluster route and gateway fields must all be zero.
static inline bool mothershipStatefulReseedLocalTransportBindingValid(
    uint128_t route, uint128_t targetGateway, uint128_t sourceGateway)
{
  return !route && !targetGateway && !sourceGateway;
}
// Only a same-cluster donor of the target deployment can seed a replacement.
template <typename Intent>
static inline bool mothershipStatefulReseedTransportValid(const Intent& intent)
{
  return mothershipStatefulReseedUsesLocalDonor(intent.stale, intent.source) &&
      intent.source.sourceDeploymentID == intent.stale.targetDeploymentID &&
      (intent.stale.storeKind != DeploymentIdentityStoreKind::truth ||
       (intent.source.staleContainerUUID == intent.stale.targetContainerUUID &&
        intent.replacementDeploymentID == intent.stale.targetDeploymentID)) &&
      mothershipStatefulReseedLocalTransportBindingValid(intent.seedRouteUUID,
          intent.targetGatewayMachineUUID, intent.sourceGatewayMachineUUID);
}

static inline StatefulWriterMode mothershipStatefulReseedWriterMode(DeploymentIdentityStoreKind storeKind)
{
  return storeKind == DeploymentIdentityStoreKind::truth
      ? StatefulWriterMode::localSingleWriter : StatefulWriterMode::allMasters;
}

static inline uint32_t mothershipStatefulReseedManifestVersion(const ProdigyStatefulStoreSourceCut& source)
{
  return source.storeKind == DeploymentIdentityStoreKind::truth
      ? ProdigyStatefulStoreSourceCut::singleHolderVersion : ProdigyStatefulStoreSourceCut::manifestVersion;
}

static inline uint32_t mothershipStatefulReseedAuthorityVersion(DeploymentIdentityStoreKind storeKind)
{
  return storeKind == DeploymentIdentityStoreKind::truth
      ? ProdigyStatefulStoreSeedAuthority::singleHolderVersion : ProdigyStatefulStoreSeedAuthority::donorPoolVersion;
}

static inline void mothershipBindStatefulReseedBootstrap(ProdigyStatefulStoreReseed& query,
    const ProdigyStatefulStoreSourceCut& source, uint64_t seedGeneration)
{
  query.bootstrapSourceClusterUUID = source.sourceClusterUUID;
  query.bootstrapOperationUUID = source.operationUUID;
  query.bootstrapSeedGeneration = seedGeneration;
  if (source.storeKind == DeploymentIdentityStoreKind::truth) {
    query.bootstrapSourceContainerUUID = source.sourceContainerUUID;
    query.staleContainerUUID = source.staleContainerUUID;
    query.sourceHolderGeneration = source.sourceHolderGeneration;
  }
}

template <typename S> static void serialize(S&& s, MothershipStatefulReseedStageIntent& value) {
  s.object(value.stale); s.object(value.source); s.value8b(value.replacementDeploymentID);
  s.text1b(value.replacementPlan, 1024 * 1024); s.text1b(value.replacementPlanSHA256, 64);
  s.value16b(value.seedRouteUUID);
  s.value16b(value.targetGatewayMachineUUID); s.value16b(value.sourceGatewayMachineUUID);
  s.value8b(value.seedGeneration);
}
static inline bool mothershipStatefulReseedStageIntentValid(const MothershipStatefulReseedStageIntent& value) {
  if ( !prodigyStatefulStoreReseedValid(value.stale) || value.stale.response || value.stale.protocolVersion != ProdigyStatefulStoreReseed::version ||
      !prodigyStatefulStoreSourceCutValid(value.source) || value.source.response || value.source.memberRequestUUID ||
      value.source.action != ProdigyStatefulStoreSourceCutAction::prepare ||
      value.source.applicationID != value.stale.applicationID ||
      value.source.storeKind != value.stale.storeKind || value.source.shardGroup != value.stale.shardGroup ||
      value.source.nShardGroups != value.stale.nShardGroups ||
      value.source.sourceContainerUUID == value.stale.targetContainerUUID ||
      value.replacementDeploymentID != value.stale.targetDeploymentID || value.replacementPlan.empty() ||
      !prodigyIsSHA256HexDigest(value.replacementPlanSHA256) ||
      !mothershipStatefulReseedTransportValid(value) || !value.seedGeneration) return false;
  DeploymentPlan plan; String digest;
  return BitseryEngine::deserializeSafe(value.replacementPlan, plan) &&
      prodigyComputeSHA256Hex(value.replacementPlan, digest) && digest == value.replacementPlanSHA256 &&
      plan.config.deploymentID() == value.replacementDeploymentID && plan.config.applicationID == value.stale.applicationID &&
      plan.isStateful && plan.config.type == ApplicationType::stateful && plan.stateful.writerMode == mothershipStatefulReseedWriterMode(value.stale.storeKind) &&
      !plan.useHostNetworkNamespace;
}

struct MothershipStatefulReseedStageRecord {
  MothershipStatefulReseedStageIntent intent;
  uint128_t replacementContainerUUID = 0;
};
template <typename S> static void serialize(S&& s, MothershipStatefulReseedStageRecord& value) {
  s.object(value.intent); s.value16b(value.replacementContainerUUID);
}
static inline bool mothershipTruthReseedSupersedes(
    const MothershipStatefulReseedStageIntent& previous, const MothershipStatefulReseedStageIntent& next)
{
  return previous.stale.storeKind == DeploymentIdentityStoreKind::truth && previous.stale == next.stale &&
      next.source.sourceHolderGeneration > previous.source.sourceHolderGeneration &&
      next.source.operationUUID != previous.source.operationUUID && next.seedGeneration > previous.seedGeneration;
}

static inline bool mothershipStatefulReseedStageMatchesIntent(
    const MothershipStatefulReseedStageRecord& stage, const MothershipStatefulReseedIntent& intent)
{
  const auto& staged = stage.intent;
  return stage.replacementContainerUUID == intent.replacementContainerUUID &&
      staged.stale == intent.stale && staged.source == intent.source &&
      staged.replacementDeploymentID == intent.replacementDeploymentID &&
      staged.replacementPlanSHA256 == intent.replacementPlanSHA256 &&
      staged.seedRouteUUID == intent.seedRouteUUID &&
      staged.targetGatewayMachineUUID == intent.targetGatewayMachineUUID &&
      staged.sourceGatewayMachineUUID == intent.sourceGatewayMachineUUID &&
      staged.seedGeneration == intent.seedGeneration;
}

static inline bool mothershipStatefulReseedDeadlineValid(uint64_t deadline, uint64_t now)
{
  return deadline > now && deadline - now <= 3'600'000;
}

static inline bool mothershipStatefulReseedStageRecordValid(const MothershipStatefulReseedStageRecord& value) {
  return value.replacementContainerUUID != value.intent.stale.targetContainerUUID &&
      mothershipStatefulReseedStageIntentValid(value.intent);
}

template <typename S> static void serialize(S&& s, MothershipStatefulReseedIntent& value) {
  s.object(value.stale); s.object(value.source);
  s.value8b(value.replacementDeploymentID); s.value16b(value.replacementContainerUUID);
  s.text1b(value.replacementPlanSHA256, 64); s.value16b(value.seedRouteUUID);
  s.value16b(value.targetGatewayMachineUUID); s.value16b(value.sourceGatewayMachineUUID);
  s.value8b(value.seedGeneration);
}

static inline bool mothershipStatefulReseedIntentValid(const MothershipStatefulReseedIntent& intent) {
  const auto& stale = intent.stale;
  const auto& source = intent.source;
  return stale.protocolVersion == ProdigyStatefulStoreReseed::version &&
      prodigyStatefulStoreReseedValid(stale) && !stale.response && !stale.checksBootstrap() && !stale.stagesMember() && !stale.retiresMember() &&
      prodigyStatefulStoreSourceCutValid(source) && !source.response && !source.memberRequestUUID &&
      source.action == ProdigyStatefulStoreSourceCutAction::prepare &&
      source.applicationID == stale.applicationID &&
      source.storeKind == stale.storeKind && source.shardGroup == stale.shardGroup &&
      source.nShardGroups == stale.nShardGroups &&
      source.sourceContainerUUID != stale.targetContainerUUID &&
      uint16_t(intent.replacementDeploymentID >> 48) == stale.applicationID &&
      intent.replacementContainerUUID && intent.replacementContainerUUID != stale.targetContainerUUID &&
      prodigyIsSHA256HexDigest(intent.replacementPlanSHA256) &&
      mothershipStatefulReseedTransportValid(intent) && intent.seedGeneration;
}

static inline ProdigyStatefulStoreReseed mothershipStatefulReseedStagingQuery(const MothershipStatefulReseedIntent& intent) {
  auto query = intent.stale;
  query.protocolVersion = query.bootstrapQueryVersion;
  query.targetDeploymentID = intent.replacementDeploymentID;
  query.targetContainerUUID = intent.replacementContainerUUID;
  mothershipBindStatefulReseedBootstrap(query, intent.source, intent.seedGeneration);
  return query;
}

// Mothership sends this only after it has durably recorded the exact native
// receipt. It reuses the staged tuple; Brain supplies the matching cached
// receipt and retains the repair authority until Neuron acknowledges the kill.
static inline ProdigyStatefulStoreReseed mothershipStatefulReseedRetirementQuery(
    const MothershipStatefulReseedIntent& intent)
{
  auto query = mothershipStatefulReseedStagingQuery(intent);
  query.protocolVersion = query.memberRetirementVersion;
  query.staged = false;
  query.completed = false;
  return query;
}

// The donor's route and gateway fields are retired like the intent's: zero,
// kept only for the durable manifest byte layout.
struct MothershipStatefulReseedDonor {
  ProdigyStatefulStoreSourceCut source;
  uint128_t seedRouteUUID = 0, targetGatewayMachineUUID = 0, sourceGatewayMachineUUID = 0;
  bool operator==(const MothershipStatefulReseedDonor&) const = default;
};
template <typename S> static void serialize(S&& s, MothershipStatefulReseedDonor& value) {
  s.object(value.source); s.value16b(value.seedRouteUUID);
  s.value16b(value.targetGatewayMachineUUID); s.value16b(value.sourceGatewayMachineUUID);
}
static inline bool mothershipStatefulReseedDonorValid(const MothershipStatefulReseedDonor& value,
                                                      const MothershipStatefulReseedIntent& intent) {
  return mothershipStatefulReseedUsesLocalDonor(intent.stale, value.source) &&
      (intent.stale.storeKind != DeploymentIdentityStoreKind::truth || value.source == intent.source) &&
      prodigyStatefulStoreSourceCutValid(value.source) && !value.source.response &&
      !value.source.memberRequestUUID && value.source.action == ProdigyStatefulStoreSourceCutAction::prepare &&
      value.source.operationUUID == intent.source.operationUUID && value.source.applicationID == intent.stale.applicationID &&
      value.source.storeKind == intent.stale.storeKind && value.source.shardGroup == intent.stale.shardGroup &&
      value.source.nShardGroups == intent.stale.nShardGroups && value.source.sourceContainerUUID != intent.stale.targetContainerUUID &&
      mothershipStatefulReseedLocalTransportBindingValid(value.seedRouteUUID, value.targetGatewayMachineUUID, value.sourceGatewayMachineUUID);
}

struct MothershipStatefulReseedDonorEvidence {
  ProdigyStatefulStoreSourceCut cut = {.protocolVersion = 0};
  uint128_t pairingID = 0;
  uint64_t leaseGeneration = 0;
};
template <typename S> static void serialize(S&& s, MothershipStatefulReseedDonorEvidence& value) { s.object(value.cut); s.value16b(value.pairingID); s.value8b(value.leaseGeneration); }

struct MothershipStatefulReseedRecord {
  static constexpr uint32_t donorManifestVersion = 1;
  static constexpr uint32_t donorEvidenceVersion = 2;
  MothershipStatefulReseedIntent intent;
  ProdigyStatefulStoreSourceCut cut = {.protocolVersion = 0};
  bool authorityDispatched = false;
  ProdigyStatefulStoreReceipt receipt = {.protocolVersion = 0};
  bool retirementConfirmed = false;
  uint32_t manifestVersion = 0;
  Vector<MothershipStatefulReseedDonor> donors;
  Vector<MothershipStatefulReseedDonorEvidence> donorEvidence;
};

template <typename S> static void serialize(S&& s, MothershipStatefulReseedRecord& value) {
  s.object(value.intent); s.object(value.cut); s.value1b(value.authorityDispatched);
  s.object(value.receipt); s.value1b(value.retirementConfirmed);
  s.value4b(value.manifestVersion);
  if (value.manifestVersion == MothershipStatefulReseedRecord::donorManifestVersion ||
      value.manifestVersion == MothershipStatefulReseedRecord::donorEvidenceVersion) s.container(value.donors, 64);
  if (value.manifestVersion == MothershipStatefulReseedRecord::donorEvidenceVersion) s.container(value.donorEvidence, 64);
}

struct MothershipStatefulReseedRecordLegacy {
  MothershipStatefulReseedIntent intent; ProdigyStatefulStoreSourceCut cut = {.protocolVersion = 0};
  bool authorityDispatched = false; ProdigyStatefulStoreReceipt receipt = {.protocolVersion = 0}; bool retirementConfirmed = false;
};
template <typename S> static void serialize(S&& s, MothershipStatefulReseedRecordLegacy& value) {
  s.object(value.intent); s.object(value.cut); s.value1b(value.authorityDispatched); s.object(value.receipt); s.value1b(value.retirementConfirmed);
}

template <typename Qualifies>
static inline bool mothershipStatefulReseedSelectAuthorizedDonor(
    const MothershipStatefulReseedRecord& record, Qualifies&& qualifies, MothershipStatefulReseedDonor& selected)
{
  Vector<MothershipStatefulReseedDonor> candidates;
  if (record.manifestVersion == MothershipStatefulReseedRecord::donorManifestVersion || record.manifestVersion == MothershipStatefulReseedRecord::donorEvidenceVersion) candidates = record.donors;
  else candidates.push_back({record.intent.source, record.intent.seedRouteUUID,
                             record.intent.targetGatewayMachineUUID, record.intent.sourceGatewayMachineUUID});
  for (const auto& candidate : candidates)
    if (mothershipStatefulReseedUsesLocalDonor(record.intent.stale, candidate.source) && qualifies(candidate)) {
      selected = candidate; return true;
    }
  return false;
}

static inline bool mothershipStatefulReseedAuthority(const MothershipStatefulReseedRecord& record,
                                                     ProdigyStatefulStoreSeedAuthority& authority) {
  const auto& intent = record.intent;
  if (record.manifestVersion == MothershipStatefulReseedRecord::donorEvidenceVersion) {
    if (record.donors.empty() || record.donors.size() != record.donorEvidence.size()) return false;
    const auto& first = record.donors[0]; const auto& firstEvidence = record.donorEvidence[0];
    auto firstRequest = first.source; firstRequest.protocolVersion = mothershipStatefulReseedManifestVersion(first.source); firstRequest.memberRequestUUID = firstEvidence.cut.memberRequestUUID;
    if (!firstEvidence.pairingID || !firstEvidence.cut.ready || firstEvidence.cut.protocolVersion != firstRequest.protocolVersion ||
        !prodigyStatefulStoreSourceCutResponseMatches(firstRequest, firstEvidence.cut)) return false;
    authority = {}; authority.protocolVersion = mothershipStatefulReseedAuthorityVersion(intent.stale.storeKind);
    authority.sourceHolderGeneration = first.source.sourceHolderGeneration;
    authority.staleContainerUUID = first.source.staleContainerUUID;
    authority.authorityGeneration = authority.seedGeneration = intent.seedGeneration;
    authority.operationUUID = authority.sourceBaselineOperationUUID = first.source.operationUUID;
    authority.sourceRequestUUID = first.source.requestUUID; authority.sourceMemberRequestUUID = firstEvidence.cut.memberRequestUUID;
    authority.targetClusterUUID = intent.stale.targetClusterUUID; authority.targetDeploymentID = intent.replacementDeploymentID; authority.targetContainerUUID = intent.replacementContainerUUID;
    authority.sourceClusterUUID = first.source.sourceClusterUUID; authority.sourceDeploymentID = first.source.sourceDeploymentID; authority.sourceContainerUUID = first.source.sourceContainerUUID;
    authority.applicationID = first.source.applicationID; authority.storeKind = first.source.storeKind; authority.shardGroup = first.source.shardGroup; authority.nShardGroups = first.source.nShardGroups;
    authority.cutUUID = firstEvidence.cut.cutUUID; authority.cutGeneration = firstEvidence.cut.cutGeneration; authority.sourceCutScope = firstEvidence.cut.scope; authority.retainUntilMilliseconds = firstEvidence.cut.retainUntilMilliseconds;
    authority.fixtureSHA256 = authority.sourceContentWatermarkSHA256 = firstEvidence.cut.contentSHA256; authority.sourceCatchupWatermarkSHA256 = firstEvidence.cut.headsSHA256; authority.manifestSHA256 = firstEvidence.cut.manifestSHA256;
    const uint32_t count = record.donors.size();
    for (uint32_t index = 0; index < count; ++index) { const auto& donor = record.donors[index]; const auto& evidence = record.donorEvidence[index]; auto request = donor.source; request.protocolVersion = mothershipStatefulReseedManifestVersion(request); request.memberRequestUUID = evidence.cut.memberRequestUUID;
      if (!evidence.pairingID || !evidence.cut.ready || evidence.cut.protocolVersion != request.protocolVersion || !prodigyStatefulStoreSourceCutResponseMatches(request, evidence.cut) || evidence.cut.manifestSHA256 != authority.manifestSHA256 || evidence.cut.retainUntilMilliseconds != authority.retainUntilMilliseconds) return false;
      ProdigyStatefulStoreSeedCandidateAuthorization candidate = {}; candidate.sourceClusterUUID = donor.source.sourceClusterUUID; candidate.sourceDeploymentID = donor.source.sourceDeploymentID; candidate.sourceContainerUUID = donor.source.sourceContainerUUID; candidate.pairingID = evidence.pairingID; candidate.sourceRequestUUID = donor.source.requestUUID; candidate.sourceMemberRequestUUID = evidence.cut.memberRequestUUID; candidate.cutUUID = evidence.cut.cutUUID; candidate.cutGeneration = evidence.cut.cutGeneration; candidate.leaseGeneration = evidence.leaseGeneration; authority.candidateAuthorizations.push_back(std::move(candidate)); }
    return prodigyStatefulStoreSeedAuthorityValid(authority);
  }
  if (intent.stale.storeKind == DeploymentIdentityStoreKind::truth) return false;
  const auto& cut = record.cut;
  auto request = intent.source;
  request.memberRequestUUID = cut.memberRequestUUID;
  if (!cut.ready || !prodigyStatefulStoreSourceCutResponseMatches(request, cut)) return false;
  authority = {};
  authority.protocolVersion = ProdigyStatefulStoreSeedAuthority::localSourceCutVersion;
  authority.authorityGeneration = authority.seedGeneration = intent.seedGeneration;
  authority.operationUUID = authority.sourceBaselineOperationUUID = request.operationUUID;
  authority.sourceRequestUUID = request.requestUUID;
  authority.sourceMemberRequestUUID = cut.memberRequestUUID;
  authority.targetClusterUUID = intent.stale.targetClusterUUID;
  authority.targetDeploymentID = intent.replacementDeploymentID;
  authority.targetContainerUUID = intent.replacementContainerUUID;
  authority.sourceClusterUUID = request.sourceClusterUUID;
  authority.sourceDeploymentID = request.sourceDeploymentID;
  authority.sourceContainerUUID = request.sourceContainerUUID;
  authority.applicationID = request.applicationID;
  authority.storeKind = request.storeKind;
  authority.shardGroup = request.shardGroup;
  authority.nShardGroups = request.nShardGroups;
  authority.cutUUID = cut.cutUUID;
  authority.cutGeneration = cut.cutGeneration;
  authority.sourceCutScope = cut.scope;
  authority.retainUntilMilliseconds = cut.retainUntilMilliseconds;
  authority.fixtureSHA256 = authority.sourceContentWatermarkSHA256 = cut.contentSHA256;
  authority.sourceCatchupWatermarkSHA256 = cut.headsSHA256;
  return prodigyStatefulStoreSeedAuthorityValid(authority);
}

static inline bool mothershipStatefulReseedRecordValid(const MothershipStatefulReseedRecord& value) {
  if (!mothershipStatefulReseedIntentValid(value.intent) ||
      (value.manifestVersion != 0 && value.manifestVersion != MothershipStatefulReseedRecord::donorManifestVersion &&
       value.manifestVersion != MothershipStatefulReseedRecord::donorEvidenceVersion)) return false;
  if (value.intent.stale.storeKind == DeploymentIdentityStoreKind::truth && value.donors.size() != 1) return false;
  if (value.manifestVersion == MothershipStatefulReseedRecord::donorManifestVersion ||
      value.manifestVersion == MothershipStatefulReseedRecord::donorEvidenceVersion) {
    if (value.donors.empty() || value.donors.size() > 64) return false;
    bytell_hash_set<uint128_t> identities;
    for (const auto& donor : value.donors)
      if (!mothershipStatefulReseedDonorValid(donor, value.intent) || !identities.insert(donor.source.sourceContainerUUID).second) return false;
  } else if (!value.donors.empty() || !value.donorEvidence.empty()) return false;
  if (value.manifestVersion != MothershipStatefulReseedRecord::donorEvidenceVersion && !value.donorEvidence.empty()) return false;
  if (value.manifestVersion == MothershipStatefulReseedRecord::donorEvidenceVersion) {
    if (value.donorEvidence.size() != value.donors.size()) return false;
    String manifest;
    for (uint32_t index = 0; index < value.donors.size(); ++index) {
      auto request = value.donors[index].source; const auto& evidence = value.donorEvidence[index];
      request.protocolVersion = mothershipStatefulReseedManifestVersion(request); request.memberRequestUUID = evidence.cut.memberRequestUUID;
      if (!evidence.pairingID || evidence.leaseGeneration != 0) return false;
      if (!evidence.cut.protocolVersion) continue;
      if (!evidence.cut.ready || evidence.cut.protocolVersion != request.protocolVersion ||
          !prodigyStatefulStoreSourceCutResponseMatches(request, evidence.cut) ||
          (!manifest.empty() && evidence.cut.manifestSHA256 != manifest)) return false;
      manifest = evidence.cut.manifestSHA256;
    }
  }
  if (!value.cut.protocolVersion) return !value.authorityDispatched && !value.receipt.protocolVersion && !value.retirementConfirmed;
  ProdigyStatefulStoreSeedAuthority authority;
  return mothershipStatefulReseedAuthority(value, authority) &&
      (!value.receipt.protocolVersion || (value.authorityDispatched &&
          prodigyStatefulStoreReceiptMatchesSourceCutAuthority(value.receipt, authority))) &&
      (!value.retirementConfirmed || (value.authorityDispatched && value.receipt.protocolVersion));
}
