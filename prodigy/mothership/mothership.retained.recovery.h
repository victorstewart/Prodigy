#pragma once

// Offline preparation for the generic runtime recovery.  This owner only
// changes a private state/secrets copy; Mothership's command owner is solely
// responsible for fencing, atomic swaps, and activation.
#include <algorithm>
#include <limits>
#include <map>
#include <set>

#include <prodigy/persistent.state.h>
#include <prodigy/retained.container.recovery.h>

static inline bool mothershipRetainedRecoveryPlansEqual(const DeploymentPlan&,const DeploymentPlan&);

// Ordinary update admission may retain a rejected candidate and its failure
// before the inventory checkpoint starts. It is dormant only when every
// coordinator, handoff, worker and recovery field is still default. Preserve
// these bytes as evidence; they do not authorize executing the candidate.
static inline bool mothershipRetainedRecoveryRejectedUpdatePayloadValid(
    const ProdigyPersistentUpdateSelfState& update)
{
  if (update.bundleBlob.empty() || update.workerFailure.empty() ||
      !prodigyIsSHA256HexDigest(update.workerExpectedBundleSHA256)) return false;
  ProdigyPersistentUpdateSelfState rejected = {};
  rejected.bundleBlob = update.bundleBlob;
  rejected.workerExpectedBundleSHA256 = update.workerExpectedBundleSHA256;
  rejected.workerFailure = update.workerFailure;
  String digest = {};
  return update == rejected && prodigyComputeSHA256Hex(update.bundleBlob, digest) &&
      digest == update.workerExpectedBundleSHA256;
}

// Read-only admission for a generic stopped-runtime replacement.  The caller
// supplies objects decoded by Prodigy's persistent store from private copies;
// this validator never opens, rewrites, or normalizes a store. An actionable
// update-self coordinator remains meaningful authority and blocks recovery.
// An exact rejected-before-checkpoint payload and a concurrency preference
// carry no transition intent; both remain unchanged in the retained store.
static inline bool mothershipRuntimeRecoverySnapshotStructureValid(
    const ProdigyPersistentLocalBrainState& local,
    const ProdigyPersistentBrainSnapshot& snapshot,
    uint128_t expectedClusterUUID, uint128_t expectedMemberUUID,
    const ClusterTopology& expectedTopology, String *failure = nullptr)
{
  const auto reject = [&](const char *reason) { if (failure) failure->assign(reason); return false; };
  if (failure) failure->clear();
  if (!expectedClusterUUID || !expectedMemberUUID) return reject("runtime recovery identity is empty");
  if (local.uuid != expectedMemberUUID || local.ownerClusterUUID != expectedClusterUUID)
    return reject("private local Brain owner differs from recovery member");
  if (snapshot.brainConfig.clusterUUID != expectedClusterUUID)
    return reject("private Brain snapshot cluster differs from recovery cohort");
  String observedBytes = {}, expectedBytes = {};
  auto observedTopology=snapshot.topology, expectedTopologyCopy=expectedTopology;
  if (!BitseryEngine::serialize(observedBytes,observedTopology) ||
      !BitseryEngine::serialize(expectedBytes,expectedTopologyCopy) || observedBytes != expectedBytes)
    return reject("private Brain snapshot topology differs from recovery cohort");
  uint32_t memberMatches=0;
  for (const ClusterMachine& machine : snapshot.topology.machines)
    if (machine.uuid==expectedMemberUUID && machine.isBrain) ++memberMatches;
  if (memberMatches!=1) return reject("recovery member is not one exact Brain in private topology");
  const auto& authority=snapshot.masterAuthority.runtimeState;
  if (!authority.hasCompletedInitialMasterElection || authority.generation==0)
    return reject("private Brain snapshot lacks completed durable initial election");
  if (!authority.pendingAddMachinesOperations.empty() || !authority.pendingAddMachinesProvisioningIntents.empty() ||
      !authority.pendingAutonomousProvisioningOperations.empty() || !authority.pendingElasticAddressAssignments.empty() ||
      !authority.pendingElasticAddressReleases.empty() || !authority.statefulWorkerTopologyUpgradeOperations.empty() ||
      !authority.deferredStatefulScaleIntents.empty() || !authority.taskExecutions.empty())
    return reject("private Brain snapshot contains an unsupported in-flight authority operation");
  return true;
}

static inline bool mothershipRuntimeRecoverySnapshotValid(
    const ProdigyPersistentLocalBrainState& local,
    const ProdigyPersistentBrainSnapshot& snapshot,
    uint128_t expectedClusterUUID, uint128_t expectedMemberUUID,
    const ClusterTopology& expectedTopology, String *failure = nullptr)
{
  if (!mothershipRuntimeRecoverySnapshotStructureValid(
          local,snapshot,expectedClusterUUID,expectedMemberUUID,expectedTopology,failure)) return false;
  const auto& authority=snapshot.masterAuthority.runtimeState;
  const ProdigyPersistentUpdateSelfState idle = {};
  if ((authority.updateSelf != idle &&
       !mothershipRetainedRecoveryRejectedUpdatePayloadValid(authority.updateSelf)) ||
      authority.updateSelfFollowerConcurrency > ProdigyUpdateSelfMaximumConcurrency ||
      !authority.updateSelfFollowerTransitionIssuedPeerKeys.empty() ||
      !authority.updateSelfFollowerReadyPeerKeys.empty())
  { if (failure) failure->assign("private Brain snapshot contains an in-flight update-self coordinator"); return false; }
  if (failure) failure->clear();
  return true;
}

class MothershipRetainedRecoveryMachineInput {
public:
  uint128_t machineUUID = 0;
  uint32_t machineFragment = 0;
  Vector<ContainerParameters> parameters;
  Vector<int64_t> observedCreatedAtMs;
};

static inline void mothershipRetainedRecoveryNormalizePlanDeclaration(DeploymentPlan& plan)
{
  // CID rotation is replicated runtime state, so stopped peers can retain
  // different key generations for the same declared deployment. Compare only
  // copies: recovery must preserve each peer's keys until normal replication
  // resumes. Rotation policy and every other declared field remain exact.
  for (Wormhole& wormhole : plan.wormholes)
  {
    const uint32_t rotationHours = wormhole.quicCidKeyState.rotationHours;
    wormhole.hasQuicCidKeyState = false;
    wormhole.quicCidKeyState = {};
    wormhole.quicCidKeyState.rotationHours = rotationHours;
  }
}

static inline bool mothershipRetainedRecoveryPlansEqual(const DeploymentPlan& lhs, const DeploymentPlan& rhs)
{
  String left = {}, right = {};
  DeploymentPlan leftCopy = lhs, rightCopy = rhs;
  mothershipRetainedRecoveryNormalizePlanDeclaration(leftCopy);
  mothershipRetainedRecoveryNormalizePlanDeclaration(rightCopy);
  BitseryEngine::serialize(left, leftCopy);
  BitseryEngine::serialize(right, rightCopy);
  return left == right;
}

static inline bool mothershipRetainedRecoveryEnvelopeMatches(
    const ProdigyPersistentUpdateSelfState& update, const String& bundleSHA256)
{
  if (!prodigyIsSHA256HexDigest(bundleSHA256) || update.machineRecoveryWitnesses.empty()) return false;
  ProdigyPersistentUpdateSelfState envelope;
  envelope.workerExpectedBundleSHA256 = bundleSHA256;
  envelope.machineRecoveryWitnesses = update.machineRecoveryWitnesses;
  return update == envelope;
}

// A fenced retained process may have advanced its in-memory lifecycle after the
// sealed parameters were captured.  Those observations are not recovery
// authority: only a scheduled or healthy process is admissible, and its
// readiness and live mesh edges must be rebuilt after recovery.  Every other
// bootstrap field, including credentials, services, subscriptions and
// advertisements, stays byte-equivalent under the persistent comparator.
static inline bool mothershipRetainedRecoveryBootstrapMatchesObservedLifecycle(
    const NeuronContainerBootstrap& observed,
    NeuronContainerBootstrap reconstructed)
{
  if ((observed.plan.state != ContainerState::scheduled && observed.plan.state != ContainerState::healthy) ||
      reconstructed.plan.state != ContainerState::scheduled || reconstructed.plan.runtimeReady)
    return false;
  reconstructed.plan.createdAtMs = observed.plan.createdAtMs;
  reconstructed.plan.state = observed.plan.state;
  reconstructed.plan.runtimeReady = observed.plan.runtimeReady;
  reconstructed.plan.subscriptionPairings.clear();
  reconstructed.plan.advertisementPairings.clear();
  auto normalizedObserved = observed;
  normalizedObserved.plan.subscriptionPairings.clear();
  normalizedObserved.plan.advertisementPairings.clear();
  return prodigyPersistentRetainedBootstrapEqual(normalizedObserved, reconstructed);
}

static inline bool mothershipRetainedRecoveryMixedWitnessesMatch(
    const Vector<ProdigyPersistentUpdateSelfMachineRecoveryWitness>& actual,
    const Vector<ProdigyPersistentUpdateSelfMachineRecoveryWitness>& expected,
    const Vector<uint128_t>& successorMachineUUIDs, bool successorsRegistered = true)
{
  if (actual.size() != expected.size()) return false;
  for (size_t index = 0; index < expected.size(); ++index)
  {
    const auto& left=actual[index]; const auto& right=expected[index];
    bool successor=false;
    for (uint128_t machine : successorMachineUUIDs) successor |= machine == right.machineUUID;
    if (left.machineUUID != right.machineUUID || left.bundleRegistered != (successor && successorsRegistered) ||
        left.containerBootstraps.size() != right.containerBootstraps.size()) return false;
    Vector<uint8_t> used(right.containerBootstraps.size());
    bytell_hash_set<uint128_t> observedContainers;
    for (const auto& bytes : left.containerBootstraps)
    {
      NeuronContainerBootstrap observed={}, reconstructed={};
      if (!BitseryEngine::deserializeSafe(bytes,observed) ||
          !observedContainers.insert(observed.plan.uuid).second) return false;
      bool matched=false;
      for (size_t bootstrap = 0; bootstrap < right.containerBootstraps.size(); ++bootstrap)
      {
        if (used[bootstrap]) continue;
        if (!BitseryEngine::deserializeSafe(right.containerBootstraps[bootstrap],reconstructed) ||
            reconstructed.plan.uuid != observed.plan.uuid) continue;
        // A retained process owns its original creation timestamp.  The
        // recovery inventory observes it later, so rebuilds with that later
        // observation by design.  Preserve the saved timestamp only after its
        // container UUID has bound the two otherwise complete bootstraps.
        if (!mothershipRetainedRecoveryBootstrapMatchesObservedLifecycle(observed,reconstructed)) return false;
        used[bootstrap]=1; matched=true; break;
      }
      if (!matched) return false;
    }
  }
  return true;
}

// A fenced fleet may have stopped while the normal updater was only collecting
// bundle echoes. Accept that transaction only for this exact successor or the
// sealed installed predecessor, before any exec or handoff evidence. The command
// owner proves the stopped runtime and retained process identities; this owner
// validates the saved transaction and its bundle bytes.
static inline bool mothershipRetainedRecoveryCanReplaceUpdate(
    const ProdigyPersistentBrainSnapshot& snapshot, const String& expectedBundleSHA256,
    const String& previousBundleSHA256 = {}, const String& rejectedCandidateSHA256 = {},
    const Vector<ProdigyPersistentUpdateSelfMachineRecoveryWitness> *expectedPreviousEnvelopeWitnesses = nullptr)
{
  const auto& update = snapshot.masterAuthority.runtimeState.updateSelf;
  if (!update.active()) return true;
  // Admission may reject after retaining the candidate payload, before the
  // coordinator issues any work. Fenced recovery may consume that exact
  // candidate only when every progress, handoff and recovery field is empty.
  if ((update.workerExpectedBundleSHA256 == expectedBundleSHA256 ||
       (prodigyIsSHA256HexDigest(rejectedCandidateSHA256) &&
        rejectedCandidateSHA256 != expectedBundleSHA256 &&
        update.workerExpectedBundleSHA256 == rejectedCandidateSHA256)) &&
      mothershipRetainedRecoveryRejectedUpdatePayloadValid(update)) return true;
  // Followers can still hold the previous recovery envelope when the master's
  // next update is contained. Only the sealed installed predecessor is allowed.
  const bool previousEnvelope = mothershipRetainedRecoveryEnvelopeMatches(update, previousBundleSHA256);
  // A failed ordinary same-bundle update retains the installed predecessor's
  // payload while waiting for echoes. Fenced repair can install a separately
  // approved successor without pretending that payload has the new digest.
  const bool normalBundleMatches = update.workerExpectedBundleSHA256 == expectedBundleSHA256 ||
      (prodigyIsSHA256HexDigest(previousBundleSHA256) &&
       update.workerExpectedBundleSHA256 == previousBundleSHA256 &&
       !update.machineRecoveryWitnesses.empty());
  if (!previousEnvelope && (update.state != uint8_t(ProdigyPersistentUpdateSelfState::Phase::waitingForBundleEchos) ||
      update.expectedEchos == 0 || update.expectedEchos >= snapshot.topology.machines.size() ||
      update.bundleEchos > update.expectedEchos || update.bundleEchoPeerKeys.size() != update.bundleEchos ||
      update.relinquishEchos != 0 || update.plannedMasterPeerKey != 0 || update.pendingDesignatedMasterPeerKey != 0 ||
      update.useStagedBundleOnly || update.bundleBlob.empty() ||
      !update.relinquishEchoPeerKeys.empty() || !update.followerBootNsByPeerKey.empty() || !update.followerRebootedPeerKeys.empty() ||
      !normalBundleMatches || !update.workerFailure.empty() ||
      !update.workerMachineUUIDs.empty() || !update.workerStagedMachineUUIDs.empty() ||
      !update.workerTransitionIssuedMachineUUIDs.empty() || !update.workerRebootedMachineUUIDs.empty() ||
      !update.workerStateUploadedMachineUUIDs.empty() || update.localMachineUUID != 0 ||
      update.localBundleRegistered || !update.localContainerBootstraps.empty())) return false;
  bytell_hash_set<uint128_t> peers;
  for (uint128_t key : update.bundleEchoPeerKeys)
  {
    if (key == 0 || !peers.insert(key).second) return false;
    bool known = false;
    for (const auto& machine : snapshot.topology.machines) known |= machine.uuid == key;
    if (!known) return false;
  }
  if (previousEnvelope && expectedPreviousEnvelopeWitnesses != nullptr) {
    Vector<uint128_t> registeredMachines = {};
    for (const auto& witness : update.machineRecoveryWitnesses)
      if (witness.bundleRegistered) registeredMachines.push_back(witness.machineUUID);
    // Only the copy-built canonical witness set may explain a registered
    // predecessor envelope.  Do not clear registration bits or relax any
    // bootstrap, credential, service, or mesh identity comparison.
    if (!registeredMachines.empty())
      return mothershipRetainedRecoveryMixedWitnessesMatch(
          update.machineRecoveryWitnesses,*expectedPreviousEnvelopeWitnesses,registeredMachines,true);
  }
  if (!update.machineRecoveryWitnesses.empty()) {
    if (update.machineRecoveryWitnesses.size() != snapshot.topology.machines.size()) return false;
    bytell_hash_set<uint128_t> machines;
    for (const auto& witness : update.machineRecoveryWitnesses) {
      if (witness.bundleRegistered || !machines.insert(witness.machineUUID).second) return false;
      bool known = false;
      for (const auto& machine : snapshot.topology.machines) known |= machine.uuid == witness.machineUUID;
      if (!known) return false;
    }
  }
  if (previousEnvelope) return true;
  String digest;
  return prodigyComputeSHA256Hex(update.bundleBlob, digest) && digest == update.workerExpectedBundleSHA256;
}

// The activation-successor recovery path may consume only the coordinator
// bound to its immutable installed source and replacement target.  Generic
// stopped-runtime recovery remains stricter and continues to call the gate
// above; this form is not a blanket exemption for active update state.
static inline bool mothershipRuntimeRecoveryStartupSnapshotValid(
    const ProdigyPersistentLocalBrainState& local,
    const ProdigyPersistentBrainSnapshot& snapshot,
    uint128_t expectedClusterUUID, uint128_t expectedMemberUUID,
    const ClusterTopology& expectedTopology, const String& targetBundleSHA256,
    const String& sourceBundleSHA256, const String& rejectedCandidateSHA256 = {},
    String *failure = nullptr)
{
  if (!mothershipRuntimeRecoverySnapshotStructureValid(
          local,snapshot,expectedClusterUUID,expectedMemberUUID,expectedTopology,failure)) return false;
  const auto& authority=snapshot.masterAuthority.runtimeState;
  const bool unboundRejectedCapture=rejectedCandidateSHA256.empty() &&
      mothershipRetainedRecoveryRejectedUpdatePayloadValid(authority.updateSelf);
  // A registered source envelope cannot validate itself: only the later
  // copy-built canonical witness set may authenticate its registrations.
  // Admit it to that existing preparation owner, never directly to runtime.
  const bool registeredSourceEnvelope =
      mothershipRetainedRecoveryEnvelopeMatches(authority.updateSelf,sourceBundleSHA256) &&
      std::any_of(authority.updateSelf.machineRecoveryWitnesses.begin(),
                  authority.updateSelf.machineRecoveryWitnesses.end(),
                  [](const ProdigyPersistentUpdateSelfMachineRecoveryWitness& witness) { return witness.bundleRegistered; });
  if (!prodigyIsSHA256HexDigest(targetBundleSHA256) || !prodigyIsSHA256HexDigest(sourceBundleSHA256) ||
      (!rejectedCandidateSHA256.empty() && !prodigyIsSHA256HexDigest(rejectedCandidateSHA256)) ||
      authority.updateSelfFollowerConcurrency > ProdigyUpdateSelfMaximumConcurrency ||
      !authority.updateSelfFollowerTransitionIssuedPeerKeys.empty() ||
      !authority.updateSelfFollowerReadyPeerKeys.empty() ||
      (!unboundRejectedCapture && !registeredSourceEnvelope && !mothershipRetainedRecoveryCanReplaceUpdate(
          snapshot,targetBundleSHA256,sourceBundleSHA256,rejectedCandidateSHA256)))
  { if (failure) failure->assign("private Brain snapshot contains an unresumable update-self coordinator"); return false; }
  if (failure) failure->clear();
  return true;
}

// `approvedPlans` is read from the sealed seed copy.  Existing plans are never
// overwritten; a missing plan is admitted only if its supplied deployment ID
// and declared plan agree with every recovered bootstrap. Existing CID runtime
// state remains local; it is never replaced with the seed's key generation.
static inline bool mothershipPrepareRetainedRecoverySnapshot(
    ProdigyPersistentBrainSnapshot& snapshot,
    const bytell_hash_map<uint64_t, DeploymentPlan>& approvedPlans,
    const Vector<MothershipRetainedRecoveryMachineInput>& machines,
    const String& expectedBundleSHA256,
    String *failure = nullptr,
    const String& previousBundleSHA256 = {},
    bool validateCoordinator = true,
    const String& rejectedCandidateSHA256 = {})
{
  if (failure) failure->clear();
  for (const auto& state : snapshot.masterAuthority.containerRuntimeStates) {
    // A graph store is what its approved plan declares, not an application ID.
    auto approved = approvedPlans.find(state.plan.config.deploymentID());
    if (approved == approvedPlans.end() || !prodigyGraphDeploymentPlan(approved->second)) continue;
    if (state.plan.shardGroup != 0 ||
        !prodigyGraphTopologyCanonical(approved->second, state.plan.statefulTopology, state.plan.nShardGroups)) {
      if (failure) failure->assign("retained graph runtime is outside its group-zero authority"_ctv);
      return false;
    }
  }
  if (snapshot.brainConfig.clusterUUID == 0 ||
      snapshot.brainConfig.datacenterFragment == 0 ||
      machines.size() != snapshot.topology.machines.size() ||
      machines.empty() ||
      prodigyIsSHA256HexDigest(expectedBundleSHA256) == false)
  {
    if (failure) failure->assign("invalid retained recovery authority input"_ctv);
    return false;
  }
  auto& runtime = snapshot.masterAuthority.runtimeState;
  if (runtime.generation == std::numeric_limits<uint64_t>::max())
  {
    if (failure) failure->assign("retained recovery refuses an incompatible or exhausted update coordinator"_ctv);
    return false;
  }
  const bool previousEnvelope = validateCoordinator &&
      mothershipRetainedRecoveryEnvelopeMatches(runtime.updateSelf,previousBundleSHA256);
  if (validateCoordinator && !mothershipRetainedRecoveryCanReplaceUpdate(
          snapshot,expectedBundleSHA256,previousBundleSHA256,rejectedCandidateSHA256))
  {
    bool registeredWitness=false;
    if (previousEnvelope) for (const auto& witness:runtime.updateSelf.machineRecoveryWitnesses)
      registeredWitness |= witness.bundleRegistered;
    if (!previousEnvelope || !registeredWitness) {
      if (failure) failure->assign("retained recovery refuses an incompatible or exhausted update coordinator"_ctv);
      return false;
    }
    // Build and validate the complete new envelope on a copy first. This is
    // the only path that may admit a registered previous-bundle witness, and
    // preserves the caller unchanged when any canonical bootstrap differs.
    ProdigyPersistentBrainSnapshot candidate=snapshot; String candidateFailure={};
    if (!mothershipPrepareRetainedRecoverySnapshot(candidate,approvedPlans,machines,expectedBundleSHA256,
            &candidateFailure,previousBundleSHA256,false,rejectedCandidateSHA256) ||
        !mothershipRetainedRecoveryCanReplaceUpdate(snapshot,expectedBundleSHA256,previousBundleSHA256,
            rejectedCandidateSHA256,&candidate.masterAuthority.runtimeState.updateSelf.machineRecoveryWitnesses)) {
      if (failure) failure->assign(candidateFailure.size()?candidateFailure:
          String("retained recovery refuses an incompatible registered predecessor envelope"_ctv));
      return false;
    }
    snapshot=std::move(candidate);
    return true;
  }

  Vector<ProdigyPersistentUpdateSelfMachineRecoveryWitness> witnesses = {};
  witnesses.reserve(machines.size());
  bytell_hash_set<uint128_t> seenMachines = {};
  bytell_hash_set<uint128_t> seenContainers = {};
  bytell_hash_set<uint32_t> seenFragments = {};
  bytell_hash_map<uint64_t,uint32_t> statefulReplicas, statefulClientMembers;
  for (const MothershipRetainedRecoveryMachineInput& machine : machines)
  {
    if (machine.machineUUID == 0 || machine.machineFragment == 0 || machine.machineFragment > 0xffffff ||
        !seenFragments.insert(machine.machineFragment).second ||
        machine.parameters.size() != machine.observedCreatedAtMs.size() ||
        machine.parameters.empty() ||
        seenMachines.insert(machine.machineUUID).second == false)
    {
      if (failure) failure->assign("invalid or duplicate retained recovery machine input"_ctv);
      return false;
    }
    bool topologyMachine = false;
    for (const ClusterMachine& candidate : snapshot.topology.machines)
      if (candidate.uuid == machine.machineUUID) topologyMachine = true;
    if (!topologyMachine)
    {
      if (failure) failure->assign("retained recovery machine is absent from the frozen topology"_ctv);
      return false;
    }
    ProdigyPersistentUpdateSelfMachineRecoveryWitness witness = {};
    witness.machineUUID = machine.machineUUID;
    bytell_hash_set<uint8_t> containerFragments;
    for (uint32_t index = 0; index < machine.parameters.size(); ++index)
    {
      const ContainerParameters& parameters = machine.parameters[index];
      if (parameters.uuid == 0 || parameters.deploymentID == 0 ||
          seenContainers.insert(parameters.uuid).second == false ||
          !containerFragments.insert(parameters.private6.network.v6[15]).second)
      {
        if (failure) failure->assign("invalid or duplicate retained container identity"_ctv);
        return false;
      }
      auto existing = snapshot.masterAuthority.deploymentPlans.find(parameters.deploymentID);
      auto approved = approvedPlans.find(parameters.deploymentID);
      if (approved == approvedPlans.end())
      {
        if (failure) failure->assign("retained container deployment is absent from frozen authority"_ctv);
        return false;
      }
      if (existing == snapshot.masterAuthority.deploymentPlans.end())
      {
        snapshot.masterAuthority.deploymentPlans.insert_or_assign(parameters.deploymentID, approved->second);
        existing = snapshot.masterAuthority.deploymentPlans.find(parameters.deploymentID);
      }
      if (existing == snapshot.masterAuthority.deploymentPlans.end() ||
          mothershipRetainedRecoveryPlansEqual(existing->second, approved->second) == false)
      {
        if (failure) failure->assign("retained deployment differs from frozen authority"_ctv);
        return false;
      }
      NeuronContainerBootstrap bootstrap = {};
      String bootstrapFailure = {};
      if (prodigyBuildRetainedContainerBootstrap(
              existing->second, parameters, machine.machineFragment,
              snapshot.brainConfig.datacenterFragment, machine.observedCreatedAtMs[index],
              bootstrap, &bootstrapFailure, &snapshot.masterAuthority) == false)
      {
        if (failure) failure->assign(bootstrapFailure);
        return false;
      }
      if (existing->second.isStateful) {
        ++statefulReplicas[parameters.deploymentID];
        if (bootstrap.plan.statefulMeshRoles.client != 0) ++statefulClientMembers[parameters.deploymentID];
      }
      String serialized = {};
      BitseryEngine::serialize(serialized, bootstrap);
      witness.containerBootstraps.push_back(std::move(serialized));
    }
    witnesses.push_back(std::move(witness));
  }
  for (const auto& [id, count] : statefulReplicas) {
    const auto& deployment = approvedPlans.find(id)->second;
    // Every member declares its shard group's clients service, whatever the
    // writer mode: under a single holder Brain gates pairings with other
    // applications to the durable holder, it does not withdraw the
    // declaration from the other members.
    const uint32_t expected = prodigyGraphDeploymentPlanCanonical(deployment, true) ? 0 : count;
    if (statefulClientMembers[id] != expected) {
      if (failure) failure->assign("retained stateful inventory has a member missing its clients service"_ctv);
      return false;
    }
  }
  std::sort(snapshot.masterAuthority.containerRuntimeStates.begin(),
            snapshot.masterAuthority.containerRuntimeStates.end(),
            [](const BrainReplicatedContainerRuntimeState& lhs,
               const BrainReplicatedContainerRuntimeState& rhs) {
              return lhs.plan.uuid < rhs.plan.uuid;
            });
  std::sort(witnesses.begin(), witnesses.end(), [](const auto& lhs, const auto& rhs) {
    return lhs.machineUUID < rhs.machineUUID;
  });
  runtime.generation += 1;
  runtime.updateSelf = {};
  runtime.updateSelf.workerExpectedBundleSHA256 = expectedBundleSHA256;
  runtime.updateSelf.machineRecoveryWitnesses = std::move(witnesses);
  return true;
}

// Prepare the one startup-authority projection used by a replacement runtime
// after Mothership has independently captured a complete live cohort.  This
// does not admit a second recovery policy: version-two startup binds the
// installed source and replacement target through the retained coordinator
// owner, then delegates all bootstrap construction and canonical inventory
// checks there.  Leave both the source snapshot and caller output untouched
// on every rejection.
static inline bool mothershipPrepareRuntimeRecoveryStartupAuthority(
    const ProdigyPersistentLocalBrainState& local,
    const ProdigyPersistentBrainSnapshot& source,
    uint128_t expectedClusterUUID, uint128_t expectedMemberUUID,
    const ClusterTopology& expectedTopology,
    const bytell_hash_map<uint64_t, DeploymentPlan>& approvedPlans,
    const Vector<MothershipRetainedRecoveryMachineInput>& machines,
    const String& targetBundleSHA256,
    const String& sourceBundleSHA256,
    const String& rejectedCandidateSHA256,
    ProdigyPersistentBrainSnapshot& prepared,
    String *failure = nullptr)
{
  const auto reject = [&](const char *reason) {
    if (failure) failure->assign(reason);
    return false;
  };
  if (failure) failure->clear();
  if (expectedTopology.machines.size() != 3 || machines.size() != 3)
    return reject("runtime recovery requires a complete three-Brain live cohort");
  bytell_hash_set<uint128_t> topologyMachines = {};
  for (const ClusterMachine& machine : expectedTopology.machines)
    if (machine.uuid == 0 || machine.isBrain == false || !topologyMachines.insert(machine.uuid).second)
      return reject("runtime recovery topology is not an exact three-Brain cohort");
  bytell_hash_set<uint128_t> cohortMachines = {};
  bytell_hash_set<uint32_t> cohortFragments = {};
  for (const MothershipRetainedRecoveryMachineInput& machine : machines)
    if (machine.machineUUID == 0 || machine.machineFragment == 0 || machine.machineFragment > 0xffffff ||
        machine.parameters.empty() || machine.parameters.size() != machine.observedCreatedAtMs.size() ||
        !cohortMachines.insert(machine.machineUUID).second || !cohortFragments.insert(machine.machineFragment).second ||
        !topologyMachines.contains(machine.machineUUID))
      return reject("runtime recovery live cohort shape differs from frozen topology");
  const bool legacyStartupRequest=sourceBundleSHA256.empty();
  if ((legacyStartupRequest && !mothershipRuntimeRecoverySnapshotValid(
          local,source,expectedClusterUUID,expectedMemberUUID,expectedTopology,failure)) ||
      (!legacyStartupRequest && !mothershipRuntimeRecoveryStartupSnapshotValid(
          local,source,expectedClusterUUID,expectedMemberUUID,expectedTopology,
          targetBundleSHA256,sourceBundleSHA256,rejectedCandidateSHA256,failure)))
    return false;

  // The census is evidence, not new scheduler authority. Every observed live
  // process must bind once to a pre-existing canonical runtime record, with
  // its credentials and immutable deployment projection preserved by the
  // persistent bootstrap comparator. Planned reservations are intentionally
  // outside that bijection: they have no live process and must never acquire a
  // witness merely because they remain in durable scheduler state.
  bytell_hash_set<uint128_t> observedRuntimeUUIDs = {};
  for (const MothershipRetainedRecoveryMachineInput& machine : machines)
  {
    for (uint32_t index = 0; index < machine.parameters.size(); ++index)
    {
      const ContainerParameters& parameters = machine.parameters[index];
      const BrainReplicatedContainerRuntimeState *runtime = nullptr;
      for (const BrainReplicatedContainerRuntimeState& candidate : source.masterAuthority.containerRuntimeStates)
      {
        if (candidate.plan.uuid != parameters.uuid) continue;
        if (runtime != nullptr || candidate.machineUUID != machine.machineUUID)
          return reject("live retained container does not map to one canonical runtime owner");
        runtime = &candidate;
      }
      auto plan = approvedPlans.find(parameters.deploymentID);
      NeuronContainerBootstrap reconstructed = {}, observed = {};
      String bootstrapFailure = {};
      if (runtime == nullptr || plan == approvedPlans.end() ||
          !observedRuntimeUUIDs.insert(parameters.uuid).second ||
          !prodigyBuildRetainedContainerBootstrap(
              plan->second, parameters, machine.machineFragment,
              source.brainConfig.datacenterFragment, machine.observedCreatedAtMs[index],
              reconstructed, &bootstrapFailure, &source.masterAuthority) ||
          runtime->plan.config.deploymentID() != parameters.deploymentID)
        return reject("live retained container differs from canonical deployment authority");
      observed = reconstructed;
      observed.plan = runtime->plan;
      if (!mothershipRetainedRecoveryBootstrapMatchesObservedLifecycle(observed, reconstructed))
        return reject("live retained container lifecycle or credentials differ from canonical authority");
    }
  }
  for (const BrainReplicatedContainerRuntimeState& runtime : source.masterAuthority.containerRuntimeStates)
  {
    if (runtime.plan.state == ContainerState::planned) continue;
    if ((runtime.plan.state != ContainerState::scheduled && runtime.plan.state != ContainerState::healthy) ||
        !observedRuntimeUUIDs.contains(runtime.plan.uuid))
      return reject("canonical live runtime is absent from the retained census");
  }

  ProdigyPersistentBrainSnapshot candidate = source;
  String preparationFailure = {};
  if (!mothershipPrepareRetainedRecoverySnapshot(
          candidate, approvedPlans, machines, targetBundleSHA256, &preparationFailure,
          sourceBundleSHA256, true, rejectedCandidateSHA256))
  {
    if (failure) failure->assign(preparationFailure);
    return false;
  }
  prepared = std::move(candidate);
  return true;
}
