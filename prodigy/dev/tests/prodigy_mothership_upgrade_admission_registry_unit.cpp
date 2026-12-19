#include <prodigy/dev/tests/test_scratch.h>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <unistd.h>

#include <prodigy/mothership/mothership.cluster.registry.h>

static String digest(char value)
{
  String result = {};
  for (uint32_t index = 0; index < 64; ++index) result.append(value);
  return result;
}

// The successor binding must commit to the exact parent and child. A binding
// that only hashes its domain prefix authorizes any successor for any parent.
static void activationBindingDigestCoversParentAndChild()
{
  MothershipRemoteRuntimeRecoveryCohortRecord parent = {}, child = {};
  parent.operationID = uint128_t(0xA11);
  child.operationID = uint128_t(0xB22);
  String digest = {}, otherChildDigest = {}, otherParentDigest = {}, prefixOnly = {};
  assert(MothershipClusterRegistry::remoteRuntimeRecoveryActivationBindingDigest(parent, child, digest));
  auto otherChild = child;
  otherChild.operationID = uint128_t(0xB23);
  assert(MothershipClusterRegistry::remoteRuntimeRecoveryActivationBindingDigest(parent, otherChild, otherChildDigest));
  auto otherParent = parent;
  otherParent.operationID = uint128_t(0xA12);
  assert(MothershipClusterRegistry::remoteRuntimeRecoveryActivationBindingDigest(otherParent, child, otherParentDigest));
  String prefix = {};
  prefix.assign("prodigy-remote-runtime-activation-successor-v1"_ctv);
  assert(prodigyComputeSHA256Hex(prefix, prefixOnly));
  assert(prodigyIsSHA256HexDigest(digest));
  assert(!digest.equals(prefixOnly));
  assert(!digest.equals(otherChildDigest));
  assert(!digest.equals(otherParentDigest));
  std::printf("PASS: activation_binding_digest_covers_parent_and_child\n");
}

int main(void)
{
  activationBindingDigestCoversParentAndChild();
  std::string directoryTemplatePath = prodigyTestScratchTemplate("prodigy-upgrade-admission-registry-XXXXXX"); char *directoryTemplate = directoryTemplatePath.data();
  char *directory = ::mkdtemp(directoryTemplate);
  assert(directory != nullptr);
  struct ScopedTestDirectory {
    std::filesystem::path path;
    ~ScopedTestDirectory() { std::filesystem::remove_all(path); }
  } ownedDirectory {directory};
  String path(directory);
  MothershipUpgradeAdmissionRecord expectedEligibleAdmission = {};
  MothershipUpgradeAdmissionRecord expectedIneligibleAdmission = {};
  {
  MothershipClusterRegistry registry(path);
  MothershipUpgradeAdmissionRecord request = {};
  request.clusterUUID = uint128_t(0xA11);
  request.operationID = uint128_t(0xB22);
  request.sourceBundleSHA256 = digest('a');
  request.sourceContractSHA256 = digest('b');
  request.sourceReleaseID.assign("source-release"_ctv);
  request.sourceProdigySHA256 = digest('c');
  request.sourceMothershipSHA256 = digest('d');
  request.targetBundleSHA256 = digest('e');
  request.targetContractSHA256 = digest('f');
  request.authorityGeneration = 7;
  request.masterUUID = uint128_t(0xC33);
  request.masterBootNs = 8;
  request.semanticObservationSHA256 = digest('1');
  request.approvedPath = 1;
  request.runtimeBPFInventoryIdentical = true;
  request.observationReceiptVersion = 1;
  request.observationReportSHA256 = digest('2');
  request.plannerInputSHA256 = digest('3');
  request.firstStopGate.assign("fleet digest evidence unavailable"_ctv);

  MothershipUpgradeAdmissionRecord recorded = {};
  bool resumed = false;
  String failure = {};
  // Mixed site releases are valid: records are keyed by the site identity and
  // immutable digest, not by the controller's current bootstrap artifact.
  MothershipClusterApprovedBundleReceipt bundleReceipt = {};
  assert(registry.recordApprovedClusterBundle(uint128_t(0xA11), digest('9'), 1234, &failure));
  assert(registry.recordApprovedClusterBundle(uint128_t(0xA11), digest('9'), 1234, &failure));
  assert(registry.loadApprovedClusterBundle(uint128_t(0xA11), digest('9'), bundleReceipt, &failure));
  assert(bundleReceipt.bundleBytes == 1234 && bundleReceipt.bundleSHA256 == digest('9'));
  assert(!registry.recordApprovedClusterBundle(uint128_t(0xA11), digest('9'), 1235, &failure));
  assert(failure == "approved cluster bundle receipt conflicts with immutable digest"_ctv);
  assert(!registry.loadApprovedClusterBundle(uint128_t(0xA12), digest('9'), bundleReceipt, &failure));
  if (!registry.recordUpgradeAdmission(request, recorded, resumed, &failure)) {
    std::fprintf(stderr,"initial upgrade admission failure: %s\n",failure.c_str()); assert(false);
  }
  assert(!resumed && recorded.firstStopGate == request.firstStopGate);
  assert(registry.recordUpgradeAdmission(request, recorded, resumed, &failure));
  assert(resumed);
  MothershipUpgradeAdmissionRecord ineligible = request;
  ineligible.operationID = uint128_t(0xB23);
  assert(registry.recordUpgradeAdmission(ineligible, expectedIneligibleAdmission, resumed, &failure));
  assert(!resumed && !expectedIneligibleAdmission.eligible);
  request.observationReceiptVersion = 2;
  request.observationReportSHA256 = digest('4');
  request.plannerInputSHA256 = digest('5');
  request.eligible = true;
  request.firstStopGate.clear();
  assert(registry.recordUpgradeAdmission(request, recorded, resumed, &failure));
  assert(!resumed && recorded.eligible && recorded.rejectedObservations.size() == 1);
  expectedEligibleAdmission = recorded;
  MothershipUpgradeAdmissionRecord loaded = {};
  assert(registry.loadUpgradeAdmission(request.clusterUUID, request.operationID, loaded, &failure));
  assert(loaded.semanticObservationSHA256 == request.semanticObservationSHA256 &&
         loaded.authorityGeneration == request.authorityGeneration && loaded.masterUUID == request.masterUUID);
  assert(loaded.version == 4 && loaded.runtimeBPFInventoryIdentical);
  MothershipUpgradeAdmissionRecord missingInventory = request;
  missingInventory.runtimeBPFInventoryIdentical = false;
  assert(!registry.recordUpgradeAdmission(missingInventory, recorded, resumed, &failure));
  MothershipUpgradeAdmissionRecord balancerAdmission = missingInventory;
  balancerAdmission.operationID = uint128_t(0xB25);
  balancerAdmission.version = 5;
  balancerAdmission.runtimeBPFDelta.kind = ProdigyRuntimeBPFDeltaClass::primaryBalancer;
  balancerAdmission.runtimeBPFDelta.sourceSHA256 = digest('2');
  balancerAdmission.runtimeBPFDelta.targetSHA256 = digest('2');
  assert(!registry.recordUpgradeAdmission(balancerAdmission, recorded, resumed, &failure));
  balancerAdmission.runtimeBPFDelta.targetSHA256 = digest('3');
  assert(registry.recordUpgradeAdmission(balancerAdmission, recorded, resumed, &failure) && !resumed);
  assert(registry.loadUpgradeAdmission(balancerAdmission.clusterUUID, balancerAdmission.operationID, loaded, &failure));
  assert(loaded.runtimeBPFHandoff() && loaded.runtimeBPFDelta.kind == ProdigyRuntimeBPFDeltaClass::primaryBalancer &&
         loaded.runtimeBPFDelta.targetSHA256 == digest('3'));
  assert(registry.recordUpgradeAdmission(balancerAdmission, recorded, resumed, &failure) && resumed);
  auto runtimeAdmission = balancerAdmission;
  runtimeAdmission.runtimeBPFDelta.kind = ProdigyRuntimeBPFDeltaClass::runtimeObjects;
  assert(!registry.recordUpgradeAdmission(runtimeAdmission, recorded, resumed, &failure));
  runtimeAdmission.operationID = uint128_t(0xB26);
  assert(registry.recordUpgradeAdmission(runtimeAdmission, recorded, resumed, &failure) && !resumed);
  assert(registry.loadUpgradeAdmission(runtimeAdmission.clusterUUID, runtimeAdmission.operationID, loaded, &failure));
  assert(loaded.runtimeBPFHandoff() && loaded.runtimeBPFDelta.kind == ProdigyRuntimeBPFDeltaClass::runtimeObjects &&
         loaded.runtimeBPFDelta.sourceSHA256 == digest('2') && loaded.runtimeBPFDelta.targetSHA256 == digest('3'));
  assert(registry.recordUpgradeAdmission(runtimeAdmission, recorded, resumed, &failure) && resumed);
  std::swap(runtimeAdmission.runtimeBPFDelta.sourceSHA256, runtimeAdmission.runtimeBPFDelta.targetSHA256);
  assert(!registry.recordUpgradeAdmission(runtimeAdmission, recorded, resumed, &failure));
  runtimeAdmission.operationID = uint128_t(0xB27);
  runtimeAdmission.runtimeBPFDelta.kind = static_cast<ProdigyRuntimeBPFDeltaClass>(3);
  assert(!registry.recordUpgradeAdmission(runtimeAdmission, recorded, resumed, &failure));
  balancerAdmission.runtimeBPFDelta.targetSHA256 = digest('4');
  assert(!registry.recordUpgradeAdmission(balancerAdmission, recorded, resumed, &failure));
  balancerAdmission.version = 4;
  assert(!registry.recordUpgradeAdmission(balancerAdmission, recorded, resumed, &failure));
  MothershipUpgradeAdmissionRecord legacy = request;
  legacy.version = 3;
  String legacyBytes;
  assert(BitseryEngine::serialize(legacyBytes, legacy));
  MothershipUpgradeAdmissionRecord decodedLegacy;
  assert(BitseryEngine::deserializeSafe(legacyBytes, decodedLegacy));
  assert(decodedLegacy.version == 3 && !decodedLegacy.runtimeBPFInventoryIdentical);
  assert(decodedLegacy.eligible && decodedLegacy.targetBundleSHA256 == request.targetBundleSHA256);
  assert(registry.upgradeAdmissionRequestIdentityMatches(decodedLegacy, request));
  decodedLegacy.sourceBundleSHA256 = digest('7');
  assert(!registry.upgradeAdmissionRequestIdentityMatches(decodedLegacy, request));
  request.targetBundleSHA256 = digest('6');
  assert(!registry.recordUpgradeAdmission(request, recorded, resumed, &failure));
  assert(failure == "upgrade admission operation identity conflicts with existing immutable record"_ctv);
  MothershipUpgradeAdmissionRecord incomplete = request;
  incomplete.operationID = uint128_t(0xE55);
  incomplete.masterUUID = 0;
  assert(!registry.recordUpgradeAdmission(incomplete, recorded, resumed, &failure));
  assert(failure == "upgrade admission record is invalid"_ctv);

  // A live remote runtime recovery is a separate, receipt-led process
  // replacement. It binds the immutable admitted source/target bundle pair and
  // cannot replace a member, its source process, or its stopped-store proof on
  // retry.
  MothershipProdigyCluster remote = {};
  remote.clusterUUID = expectedEligibleAdmission.clusterUUID;
  remote.deploymentMode = MothershipClusterDeploymentMode::remote;
  remote.provider = MothershipClusterProvider::vultr;
  remote.nBrains = 3;
  remote.topology.version = 1;
  for (uint32_t index = 0; index < 3; ++index)
  {
    ClusterMachine machine = {};
    machine.uuid = uint128_t(0xD10 + index);
    machine.isBrain = true;
    remote.topology.machines.push_back(std::move(machine));
  }
  remote.topology.machines[0].hardware.inventoryComplete = true;
  remote.topology.machines[0].hardware.collectedAtMs = 10;
  remote.topology.machines[0].hardware.cpu.logicalCores = 4;
  remote.topology.machines[0].hardware.memory.totalMB = 8192;
  remote.topology.machines[0].totalLogicalCores = 4;
  remote.topology.machines[0].totalMemoryMB = 8192;
  String topologyBytes = {}, topologySHA256 = {};
  auto topologyCopy = remote.topology;
  assert(BitseryEngine::serialize(topologyBytes, topologyCopy));
  assert(prodigyComputeSHA256Hex(topologyBytes, topologySHA256));
  String admissionBytes = {}, admissionSHA256 = {};
  auto admissionCopy = expectedEligibleAdmission;
  assert(BitseryEngine::serialize(admissionBytes, admissionCopy));
  assert(prodigyComputeSHA256Hex(admissionBytes, admissionSHA256));
  MothershipRemoteRuntimeRecoveryCohortRecord recovery = {};
  recovery.clusterUUID = remote.clusterUUID;
  recovery.operationID = expectedEligibleAdmission.operationID;
  remote.remoteProdigyPath = "/root/prodigy"_ctv;
  recovery.runtimeRoot = remote.remoteProdigyPath;
  recovery.authorityGeneration = expectedEligibleAdmission.authorityGeneration;
  recovery.cohortInterruptionAccepted = true;
  recovery.topologySHA256 = topologySHA256;
  recovery.admissionRecordSHA256 = admissionSHA256;
  recovery.sourceBundleSHA256 = expectedEligibleAdmission.sourceBundleSHA256;
  recovery.sourceContractSHA256 = expectedEligibleAdmission.sourceContractSHA256;
  recovery.sourceProdigySHA256 = expectedEligibleAdmission.sourceProdigySHA256;
  recovery.sourceMothershipSHA256 = expectedEligibleAdmission.sourceMothershipSHA256;
  recovery.targetBundleSHA256 = expectedEligibleAdmission.targetBundleSHA256;
  recovery.targetContractSHA256 = expectedEligibleAdmission.targetContractSHA256;
  recovery.targetProdigySHA256 = digest('7');
  recovery.targetMothershipSHA256 = digest('8');
  for (uint32_t index = 0; index < 3; ++index)
  {
    MothershipRemoteRuntimeRecoveryMember member = {};
    member.machineUUID = remote.topology.machines[index].uuid;
    member.linuxMachineID.assign(index == 0 ? "00000000000000000000000000000001" :
                                 index == 1 ? "00000000000000000000000000000002" :
                                              "00000000000000000000000000000003");
    member.bootID.assign(index == 0 ? "00000000-0000-4000-8000-000000000001" :
                         index == 1 ? "00000000-0000-4000-8000-000000000002" :
                                      "00000000-0000-4000-8000-000000000003");
    member.sourceProcessPID = 100 + index;
    member.sourceProcessStartTicks = 1000 + index;
    recovery.members.push_back(std::move(member));
  }
  MothershipRemoteRuntimeRecoveryCohortRecord recoveryStored = {};
  bool recoveryPending = true;
  assert(registry.remoteRuntimeRecoveryPending(remote.clusterUUID, recoveryPending, &failure));
  assert(!recoveryPending);
  const auto addPhaseReceipts = [](MothershipRemoteRuntimeRecoveryCohortRecord& candidate) {
    for (uint32_t index = 0; index < candidate.members.size(); ++index)
    {
      while (candidate.members[index].phaseReceipts.size() < uint8_t(candidate.phase))
      {
        MothershipRemoteRuntimeRecoveryMember::PhaseReceipt receipt = {};
        const auto receiptPhase = MothershipRemoteRuntimeRecoveryPhase(
            candidate.members[index].phaseReceipts.size() + 1);
        MothershipClusterRegistry::remoteRuntimeRecoveryOperationMarker(
            candidate.operationID, candidate.members[index].machineUUID, receiptPhase, receipt.operationMarker);
        receipt.receiptSHA256 = digest(char('0' + uint8_t(receiptPhase) + index));
        candidate.members[index].phaseReceipts.push_back(std::move(receipt));
      }
    }
  };
  const auto addAbortReceipts = [](MothershipRemoteRuntimeRecoveryCohortRecord& candidate) {
    assert(candidate.phase == MothershipRemoteRuntimeRecoveryPhase::abortedBeforeInstallation);
    for (uint32_t index = 0; index < candidate.members.size(); ++index)
    {
      assert(candidate.members[index].phaseReceipts.size() == 3);
      MothershipRemoteRuntimeRecoveryMember::PhaseReceipt receipt = {};
      MothershipClusterRegistry::remoteRuntimeRecoveryOperationMarker(
          candidate.operationID, candidate.members[index].machineUUID,
          MothershipRemoteRuntimeRecoveryPhase::abortedBeforeInstallation, receipt.operationMarker);
      receipt.receiptSHA256 = digest(char('a' + index));
      candidate.members[index].phaseReceipts.push_back(std::move(receipt));
    }
  };
  const auto makeWithdrawableRecovery = [&](uint128_t operationID, MothershipUpgradePath path = MothershipUpgradePath::sameLogicalRollout) {
    auto admission = expectedEligibleAdmission;
    admission.operationID = operationID;
    admission.approvedPath = uint8_t(path);
    assert(registry.recordUpgradeAdmission(admission, recorded, resumed, &failure));
    String bytes = {}, sha256 = {};
    auto copy = admission;
    assert(BitseryEngine::serialize(bytes, copy));
    assert(prodigyComputeSHA256Hex(bytes, sha256));
    auto cohort = recovery;
    cohort.operationID = operationID;
    cohort.admissionRecordSHA256 = sha256;
    return cohort;
  };
  auto cohortOnlyAdmission = makeWithdrawableRecovery(uint128_t(0xD1F), MothershipUpgradePath::sameLogicalCohortRecovery);
  assert(registry.admitRemoteRuntimeRecoveryCohort(cohortOnlyAdmission,remote,recoveryStored,resumed,&failure));
  assert(registry.withdrawRemoteRuntimeRecoveryCohort(remote.clusterUUID,cohortOnlyAdmission.operationID,recoveryStored,&failure));
  auto withdrawnAtAdmission = makeWithdrawableRecovery(uint128_t(0xD20));
  assert(registry.admitRemoteRuntimeRecoveryCohort(withdrawnAtAdmission, remote, recoveryStored, resumed, &failure));
  assert(!resumed);
  const auto admittedBeforeWithdrawal = recoveryStored;
  auto directWithdrawal = recoveryStored;
  directWithdrawal.phase = MothershipRemoteRuntimeRecoveryPhase::withdrawnBeforeFence;
  assert(!registry.advanceRemoteRuntimeRecoveryCohort(directWithdrawal, directWithdrawal.phase, recoveryStored, resumed, &failure));
  assert(registry.withdrawRemoteRuntimeRecoveryCohort(remote.clusterUUID, withdrawnAtAdmission.operationID, recoveryStored, &failure));
  assert(recoveryStored.phase == MothershipRemoteRuntimeRecoveryPhase::withdrawnBeforeFence);
  assert(MothershipClusterRegistry::remoteRuntimeRecoveryIdentityMatches(admittedBeforeWithdrawal, recoveryStored));
  for (const auto& member : recoveryStored.members)
  {
    assert(member.phaseReceipts.empty());
    assert(member.stateSHA256.empty() && member.secretsSHA256.empty() && member.containerInventorySHA256.empty());
    assert(member.privateLoaderSHA256.empty() && member.retainedNetworkSHA256.empty());
    assert(!member.targetRuntimeInstalled);
  }
  auto withdrawnReplay = recoveryStored;
  assert(registry.withdrawRemoteRuntimeRecoveryCohort(remote.clusterUUID, withdrawnAtAdmission.operationID, recoveryStored, &failure));
  String withdrawnBytes = {}, withdrawnReplayBytes = {};
  assert(BitseryEngine::serialize(withdrawnBytes, recoveryStored));
  assert(BitseryEngine::serialize(withdrawnReplayBytes, withdrawnReplay));
  assert(withdrawnBytes == withdrawnReplayBytes);
  assert(registry.remoteRuntimeRecoveryPending(remote.clusterUUID, recoveryPending, &failure));
  assert(!recoveryPending);
  auto withdrawnAtStage = makeWithdrawableRecovery(uint128_t(0xD21));
  assert(registry.admitRemoteRuntimeRecoveryCohort(withdrawnAtStage, remote, recoveryStored, resumed, &failure));
  withdrawnAtStage.phase = MothershipRemoteRuntimeRecoveryPhase::staged;
  addPhaseReceipts(withdrawnAtStage);
  assert(registry.advanceRemoteRuntimeRecoveryCohort(withdrawnAtStage, withdrawnAtStage.phase, recoveryStored, resumed, &failure));
  const auto stagedBeforeWithdrawal = recoveryStored;
  assert(registry.withdrawRemoteRuntimeRecoveryCohort(remote.clusterUUID, withdrawnAtStage.operationID, recoveryStored, &failure));
  assert(recoveryStored.phase == MothershipRemoteRuntimeRecoveryPhase::withdrawnBeforeFence);
  assert(MothershipClusterRegistry::remoteRuntimeRecoveryIdentityMatches(stagedBeforeWithdrawal, recoveryStored));
  for (uint32_t index = 0; index < recoveryStored.members.size(); ++index)
  {
    assert(recoveryStored.members[index].phaseReceipts.size() == 1);
    assert(recoveryStored.members[index].phaseReceipts[0].operationMarker == stagedBeforeWithdrawal.members[index].phaseReceipts[0].operationMarker);
    assert(recoveryStored.members[index].phaseReceipts[0].receiptSHA256 == stagedBeforeWithdrawal.members[index].phaseReceipts[0].receiptSHA256);
    assert(recoveryStored.members[index].stateSHA256.empty() && recoveryStored.members[index].secretsSHA256.empty());
    assert(recoveryStored.members[index].containerInventorySHA256.empty() && recoveryStored.members[index].privateLoaderSHA256.empty());
    assert(recoveryStored.members[index].retainedNetworkSHA256.empty() && !recoveryStored.members[index].targetRuntimeInstalled);
  }
  assert(registry.withdrawRemoteRuntimeRecoveryCohort(remote.clusterUUID, withdrawnAtStage.operationID, recoveryStored, &failure));
  assert(registry.remoteRuntimeRecoveryPending(remote.clusterUUID, recoveryPending, &failure));
  assert(!recoveryPending);
  auto wrongBoot = recovery;
  wrongBoot.members[0].bootID.assign("not-a-kernel-boot-id"_ctv);
  assert(!registry.admitRemoteRuntimeRecoveryCohort(wrongBoot, remote, recoveryStored, resumed, &failure));
  assert(registry.admitRemoteRuntimeRecoveryCohort(recovery, remote, recoveryStored, resumed, &failure));
  assert(!resumed && recoveryStored.phase == MothershipRemoteRuntimeRecoveryPhase::admitted);
  assert(registry.remoteRuntimeRecoveryPending(remote.clusterUUID, recoveryPending, &failure));
  assert(recoveryPending);
  assert(registry.remoteRuntimeRecoveryPending(remote.clusterUUID + 1, recoveryPending, &failure));
  assert(!recoveryPending);
  assert(registry.admitRemoteRuntimeRecoveryCohort(recovery, remote, recoveryStored, resumed, &failure));
  assert(resumed);
  auto partialRecovery = recovery;
  partialRecovery.members.pop_back();
  assert(!registry.admitRemoteRuntimeRecoveryCohort(partialRecovery, remote, recoveryStored, resumed, &failure));
  auto wrongAdmission = recovery;
  wrongAdmission.targetBundleSHA256 = digest('9');
  assert(!registry.admitRemoteRuntimeRecoveryCohort(wrongAdmission, remote, recoveryStored, resumed, &failure));
  auto overlappingAdmission = expectedEligibleAdmission;
  overlappingAdmission.operationID = uint128_t(0xD22);
  assert(registry.recordUpgradeAdmission(overlappingAdmission, recorded, resumed, &failure));
  String overlappingAdmissionBytes = {}, overlappingAdmissionSHA256 = {};
  auto overlappingAdmissionCopy = overlappingAdmission;
  assert(BitseryEngine::serialize(overlappingAdmissionBytes, overlappingAdmissionCopy));
  assert(prodigyComputeSHA256Hex(overlappingAdmissionBytes, overlappingAdmissionSHA256));
  auto overlappingRecovery = recovery;
  overlappingRecovery.operationID = overlappingAdmission.operationID;
  overlappingRecovery.admissionRecordSHA256 = overlappingAdmissionSHA256;
  assert(!registry.admitRemoteRuntimeRecoveryCohort(overlappingRecovery, remote, recoveryStored, resumed, &failure));
  auto abortTooEarly = recovery;
  abortTooEarly.phase = MothershipRemoteRuntimeRecoveryPhase::frozen;
  addPhaseReceipts(abortTooEarly);
  for (uint32_t index = 0; index < abortTooEarly.members.size(); ++index)
  {
    abortTooEarly.members[index].stateSHA256 = digest(char('a' + index));
    abortTooEarly.members[index].secretsSHA256 = digest(char('d' + index));
    abortTooEarly.members[index].containerInventorySHA256 = digest(char('1' + index));
    abortTooEarly.members[index].privateLoaderSHA256 = digest(char('4' + index));
    abortTooEarly.members[index].retainedNetworkSHA256 = digest(char('7' + index));
  }
  abortTooEarly.phase = MothershipRemoteRuntimeRecoveryPhase::abortedBeforeInstallation;
  addAbortReceipts(abortTooEarly);
  assert(!registry.abortRemoteRuntimeRecoveryCohort(abortTooEarly, recoveryStored, &failure));
  auto phase = recovery;
  phase.phase = MothershipRemoteRuntimeRecoveryPhase::staged;
  addPhaseReceipts(phase);
  assert(registry.advanceRemoteRuntimeRecoveryCohort(phase, phase.phase, recoveryStored, resumed, &failure));
  assert(!resumed && recoveryStored.phase == MothershipRemoteRuntimeRecoveryPhase::staged);
  auto alteredIdentity = phase;
  alteredIdentity.members[0].sourceProcessStartTicks += 1;
  assert(!registry.advanceRemoteRuntimeRecoveryCohort(alteredIdentity, alteredIdentity.phase, recoveryStored, resumed, &failure));
  auto skipped = phase;
  skipped.phase = MothershipRemoteRuntimeRecoveryPhase::frozen;
  addPhaseReceipts(skipped);
  for (uint32_t index = 0; index < skipped.members.size(); ++index)
  {
    skipped.members[index].stateSHA256 = digest(char('a' + index));
    skipped.members[index].secretsSHA256 = digest(char('d' + index));
    skipped.members[index].containerInventorySHA256 = digest(char('1' + index));
    skipped.members[index].privateLoaderSHA256 = digest(char('4' + index));
    skipped.members[index].retainedNetworkSHA256 = digest(char('7' + index));
  }
  assert(!registry.advanceRemoteRuntimeRecoveryCohort(skipped, skipped.phase, recoveryStored, resumed, &failure));
  phase.phase = MothershipRemoteRuntimeRecoveryPhase::fenced;
  addPhaseReceipts(phase);
  assert(registry.advanceRemoteRuntimeRecoveryCohort(phase, phase.phase, recoveryStored, resumed, &failure));
  assert(!registry.withdrawRemoteRuntimeRecoveryCohort(remote.clusterUUID, recovery.operationID, recoveryStored, &failure));
  assert(failure == "remote runtime recovery cohort can be withdrawn only before fence"_ctv);
  phase.phase = MothershipRemoteRuntimeRecoveryPhase::frozen;
  addPhaseReceipts(phase);
  for (uint32_t index = 0; index < phase.members.size(); ++index)
  {
    phase.members[index].stateSHA256 = digest(char('a' + index));
    phase.members[index].secretsSHA256 = digest(char('d' + index));
    phase.members[index].containerInventorySHA256 = digest(char('1' + index));
    phase.members[index].privateLoaderSHA256 = digest(char('4' + index));
    phase.members[index].retainedNetworkSHA256 = digest(char('7' + index));
  }
  assert(registry.advanceRemoteRuntimeRecoveryCohort(phase, phase.phase, recoveryStored, resumed, &failure));
  auto abortMissingReceipt = phase;
  abortMissingReceipt.phase = MothershipRemoteRuntimeRecoveryPhase::abortedBeforeInstallation;
  assert(!registry.abortRemoteRuntimeRecoveryCohort(abortMissingReceipt, recoveryStored, &failure));
  auto abortChangedProof = phase;
  abortChangedProof.phase = MothershipRemoteRuntimeRecoveryPhase::abortedBeforeInstallation;
  addAbortReceipts(abortChangedProof);
  abortChangedProof.members[0].stateSHA256 = digest('f');
  assert(!registry.abortRemoteRuntimeRecoveryCohort(abortChangedProof, recoveryStored, &failure));
  auto abortWithInstalledTarget = phase;
  abortWithInstalledTarget.phase = MothershipRemoteRuntimeRecoveryPhase::abortedBeforeInstallation;
  addAbortReceipts(abortWithInstalledTarget);
  abortWithInstalledTarget.members[0].targetRuntimeInstalled = true;
  assert(!registry.abortRemoteRuntimeRecoveryCohort(abortWithInstalledTarget, recoveryStored, &failure));
  auto aborted = phase;
  aborted.phase = MothershipRemoteRuntimeRecoveryPhase::abortedBeforeInstallation;
  addAbortReceipts(aborted);
  assert(!registry.advanceRemoteRuntimeRecoveryCohort(aborted, aborted.phase, recoveryStored, resumed, &failure));
  assert(registry.abortRemoteRuntimeRecoveryCohort(aborted, recoveryStored, &failure));
  assert(recoveryStored.phase == MothershipRemoteRuntimeRecoveryPhase::abortedBeforeInstallation);
  for (uint32_t index = 0; index < phase.members.size(); ++index)
  {
    assert(recoveryStored.members[index].phaseReceipts.size() == 4);
    for (uint32_t receiptIndex = 0; receiptIndex < 3; ++receiptIndex)
    {
      assert(recoveryStored.members[index].phaseReceipts[receiptIndex].operationMarker ==
             phase.members[index].phaseReceipts[receiptIndex].operationMarker);
      assert(recoveryStored.members[index].phaseReceipts[receiptIndex].receiptSHA256 ==
             phase.members[index].phaseReceipts[receiptIndex].receiptSHA256);
    }
    assert(!recoveryStored.members[index].targetRuntimeInstalled);
  }
  assert(registry.abortRemoteRuntimeRecoveryCohort(aborted, recoveryStored, &failure));
  assert(registry.remoteRuntimeRecoveryPending(remote.clusterUUID, recoveryPending, &failure));
  assert(!recoveryPending);
  auto recoveryAfterAbort = makeWithdrawableRecovery(uint128_t(0xD23));
  assert(registry.admitRemoteRuntimeRecoveryCohort(recoveryAfterAbort, remote, recoveryStored, resumed, &failure));
  phase = recoveryAfterAbort;
  phase.phase = MothershipRemoteRuntimeRecoveryPhase::staged;
  addPhaseReceipts(phase);
  assert(registry.advanceRemoteRuntimeRecoveryCohort(phase, phase.phase, recoveryStored, resumed, &failure));
  phase.phase = MothershipRemoteRuntimeRecoveryPhase::fenced;
  addPhaseReceipts(phase);
  assert(registry.advanceRemoteRuntimeRecoveryCohort(phase, phase.phase, recoveryStored, resumed, &failure));
  phase.phase = MothershipRemoteRuntimeRecoveryPhase::frozen;
  addPhaseReceipts(phase);
  for (uint32_t index = 0; index < phase.members.size(); ++index)
  {
    phase.members[index].stateSHA256 = digest(char('a' + index));
    phase.members[index].secretsSHA256 = digest(char('d' + index));
    phase.members[index].containerInventorySHA256 = digest(char('1' + index));
    phase.members[index].privateLoaderSHA256 = digest(char('4' + index));
    phase.members[index].retainedNetworkSHA256 = digest(char('7' + index));
  }
  assert(registry.advanceRemoteRuntimeRecoveryCohort(phase, phase.phase, recoveryStored, resumed, &failure));
  phase.phase = MothershipRemoteRuntimeRecoveryPhase::quiesced;
  addPhaseReceipts(phase);
  assert(registry.advanceRemoteRuntimeRecoveryCohort(phase, phase.phase, recoveryStored, resumed, &failure));
  auto abortTooLate = phase;
  abortTooLate.phase = MothershipRemoteRuntimeRecoveryPhase::abortedBeforeInstallation;
  for (auto& member : abortTooLate.members) member.phaseReceipts.pop_back();
  addAbortReceipts(abortTooLate);
  assert(!registry.abortRemoteRuntimeRecoveryCohort(abortTooLate, recoveryStored, &failure));
  auto alteredProof = phase;
  alteredProof.members[0].stateSHA256 = digest('f');
  assert(!registry.advanceRemoteRuntimeRecoveryCohort(alteredProof, alteredProof.phase, recoveryStored, resumed, &failure));
  auto alteredPrivateLoader = phase;
  alteredPrivateLoader.members[0].privateLoaderSHA256 = digest('f');
  assert(!registry.advanceRemoteRuntimeRecoveryCohort(alteredPrivateLoader, alteredPrivateLoader.phase, recoveryStored, resumed, &failure));
  auto alteredNetwork = phase;
  alteredNetwork.members[0].retainedNetworkSHA256 = digest('f');
  assert(!registry.advanceRemoteRuntimeRecoveryCohort(alteredNetwork, alteredNetwork.phase, recoveryStored, resumed, &failure));
  auto alteredReceipt = phase;
  alteredReceipt.members[0].phaseReceipts[0].receiptSHA256 = digest('f');
  assert(!registry.advanceRemoteRuntimeRecoveryCohort(alteredReceipt, alteredReceipt.phase, recoveryStored, resumed, &failure));
  phase.phase = MothershipRemoteRuntimeRecoveryPhase::installed;
  addPhaseReceipts(phase);
  phase.members[0].targetRuntimeInstalled = true;
  phase.members[1].targetRuntimeInstalled = true;
  assert(!registry.advanceRemoteRuntimeRecoveryCohort(phase, phase.phase, recoveryStored, resumed, &failure));
  phase.members[2].targetRuntimeInstalled = true;
  assert(registry.advanceRemoteRuntimeRecoveryCohort(phase, phase.phase, recoveryStored, resumed, &failure));
  phase.phase = MothershipRemoteRuntimeRecoveryPhase::activationStarted;
  addPhaseReceipts(phase);
  assert(registry.advanceRemoteRuntimeRecoveryCohort(phase, phase.phase, recoveryStored, resumed, &failure));
  phase.phase = MothershipRemoteRuntimeRecoveryPhase::completed;
  addPhaseReceipts(phase);
  assert(registry.advanceRemoteRuntimeRecoveryCohort(phase, phase.phase, recoveryStored, resumed, &failure));
  auto regressed = phase;
  regressed.phase = MothershipRemoteRuntimeRecoveryPhase::installed;
  for (auto& member : regressed.members)
    while (member.phaseReceipts.size() > uint8_t(regressed.phase)) member.phaseReceipts.pop_back();
  assert(!registry.advanceRemoteRuntimeRecoveryCohort(regressed, regressed.phase, recoveryStored, resumed, &failure));
  assert(registry.advanceRemoteRuntimeRecoveryCohort(phase, phase.phase, recoveryStored, resumed, &failure));
  assert(resumed);
  assert(registry.remoteRuntimeRecoveryPending(remote.clusterUUID, recoveryPending, &failure));
  assert(!recoveryPending);

  // Version-three handoffs preserve the old frozen semantics while carrying
  // separate lineage bytes for the phase-six successor form.  In particular,
  // those archived bytes are mandatory evidence, never a replacement for the
  // child cohort's fresh member identities.
  MothershipRemoteRuntimeRecoveryHandoffRecord activatedShape = {};
  activatedShape.version = 3;
  activatedShape.clusterUUID = remote.clusterUUID;
  activatedShape.parentOperationID = uint128_t(0xd2f0);
  activatedShape.childOperationID = uint128_t(0xd2f1);
  activatedShape.parentCohortSHA256 = digest('a');
  activatedShape.childAdmissionSHA256 = digest('b');
  activatedShape.childCohortSHA256 = digest('c');
  activatedShape.parentTopology = remote.topology;
  activatedShape.declaredTopology = remote.topology;
  activatedShape.observedTopology = remote.topology;
  activatedShape.restorationReceiptSHA256 = {digest('1'),digest('2'),digest('3')};
  activatedShape.kind = MothershipRemoteRuntimeRecoveryHandoffRecord::Kind::activationStarted;
  activatedShape.parentRequestSHA256 = digest('d');
  activatedShape.parentStartupRequestSHA256 = digest('e');
  activatedShape.parentStartupWitnessesSHA256 = digest('f');
  assert(MothershipClusterRegistry::remoteRuntimeRecoveryHandoffValid(activatedShape));
  auto missingActivatedLineage = activatedShape;
  missingActivatedLineage.parentStartupWitnessesSHA256.clear();
  assert(!MothershipClusterRegistry::remoteRuntimeRecoveryHandoffValid(missingActivatedLineage));
  auto malformedActivatedKind = activatedShape;
  malformedActivatedKind.kind = MothershipRemoteRuntimeRecoveryHandoffRecord::Kind(7);
  assert(!MothershipClusterRegistry::remoteRuntimeRecoveryHandoffValid(malformedActivatedKind));
  auto frozenWithActivatedBytes = activatedShape;
  frozenWithActivatedBytes.kind = MothershipRemoteRuntimeRecoveryHandoffRecord::Kind::frozenBeforeInstallation;
  assert(!MothershipClusterRegistry::remoteRuntimeRecoveryHandoffValid(frozenWithActivatedBytes));

  // A phase-six successor is deliberately not an ordinary update admission:
  // its authority is the sealed installed parent plus the new exact cohort.
  // Exercise the complete registry path so a later refactor cannot silently
  // reintroduce the ordinary-admission dependency.
  auto activeParent = makeWithdrawableRecovery(uint128_t(0xd2f0));
  String activeTopologyBytes = {}, activeTopologySHA = {};
  auto activeTopology = remote.topology;
  assert(BitseryEngine::serialize(activeTopologyBytes, activeTopology));
  assert(prodigyComputeSHA256Hex(activeTopologyBytes, activeTopologySHA));
  activeParent.topologySHA256 = activeTopologySHA;
  assert(registry.admitRemoteRuntimeRecoveryCohort(activeParent, remote, recoveryStored, resumed, &failure));
  activeParent = recoveryStored;
  activeParent.phase=MothershipRemoteRuntimeRecoveryPhase::staged; addPhaseReceipts(activeParent);
  assert(registry.advanceRemoteRuntimeRecoveryCohort(activeParent,activeParent.phase,recoveryStored,resumed,&failure)); activeParent=recoveryStored;
  activeParent.phase=MothershipRemoteRuntimeRecoveryPhase::fenced; addPhaseReceipts(activeParent);
  assert(registry.advanceRemoteRuntimeRecoveryCohort(activeParent,activeParent.phase,recoveryStored,resumed,&failure)); activeParent=recoveryStored;
  activeParent.phase=MothershipRemoteRuntimeRecoveryPhase::frozen; addPhaseReceipts(activeParent);
  for(uint32_t index=0;index<activeParent.members.size();++index) { activeParent.members[index].stateSHA256=digest(char('a'+index)); activeParent.members[index].secretsSHA256=digest(char('d'+index)); activeParent.members[index].containerInventorySHA256=digest(char('1'+index)); activeParent.members[index].privateLoaderSHA256=digest(char('4'+index)); activeParent.members[index].retainedNetworkSHA256=digest(char('7'+index)); }
  assert(registry.advanceRemoteRuntimeRecoveryCohort(activeParent,activeParent.phase,recoveryStored,resumed,&failure)); activeParent=recoveryStored;
  activeParent.phase=MothershipRemoteRuntimeRecoveryPhase::quiesced; addPhaseReceipts(activeParent);
  assert(registry.advanceRemoteRuntimeRecoveryCohort(activeParent,activeParent.phase,recoveryStored,resumed,&failure)); activeParent=recoveryStored;
  activeParent.phase=MothershipRemoteRuntimeRecoveryPhase::installed; addPhaseReceipts(activeParent);
  for(auto& member:activeParent.members) member.targetRuntimeInstalled=true;
  assert(registry.advanceRemoteRuntimeRecoveryCohort(activeParent,activeParent.phase,recoveryStored,resumed,&failure)); activeParent=recoveryStored;
  activeParent.phase=MothershipRemoteRuntimeRecoveryPhase::activationStarted; addPhaseReceipts(activeParent);
  assert(registry.advanceRemoteRuntimeRecoveryCohort(activeParent,activeParent.phase,recoveryStored,resumed,&failure)); activeParent=recoveryStored;
  String activeParentBytes = {}, activeParentSHA = {};
  auto activeParentCopy = recoveryStored;
  assert(BitseryEngine::serialize(activeParentBytes, activeParentCopy));
  assert(prodigyComputeSHA256Hex(activeParentBytes, activeParentSHA));
  auto activeChild = activeParent;
  activeChild.operationID = uint128_t(0xd2f1);
  activeChild.phase = MothershipRemoteRuntimeRecoveryPhase::admitted;
  activeChild.admissionRecordSHA256 = digest('9');
  activeChild.sourceBundleSHA256 = activeParent.targetBundleSHA256;
  activeChild.sourceContractSHA256 = activeParent.targetContractSHA256;
  activeChild.sourceProdigySHA256 = activeParent.targetProdigySHA256;
  activeChild.sourceMothershipSHA256 = activeParent.targetMothershipSHA256;
  for (auto& member : activeChild.members) {
    member.bootID = "00000000-0000-4000-8000-0000000000aa"_ctv;
    member.sourceProcessPID += 7000; member.sourceProcessStartTicks += 7000;
    member.stateSHA256.clear(); member.secretsSHA256.clear(); member.containerInventorySHA256.clear();
    member.privateLoaderSHA256.clear(); member.retainedNetworkSHA256.clear(); member.targetRuntimeInstalled=false; member.phaseReceipts.clear();
  }
  String activeChildSHA = {};
  assert(MothershipClusterRegistry::remoteRuntimeRecoveryActivationBindingDigest(activeParent, activeChild, activeChild.admissionRecordSHA256));
  assert(MothershipClusterRegistry::remoteRuntimeRecoveryInitialCohortDigest(activeChild, activeChildSHA));
  auto activeHandoff = activatedShape;
  activeHandoff.clusterUUID=remote.clusterUUID; activeHandoff.parentOperationID=activeParent.operationID;
  activeHandoff.childOperationID=activeChild.operationID; activeHandoff.parentCohortSHA256=activeParentSHA;
  activeHandoff.childAdmissionSHA256=activeChild.admissionRecordSHA256; activeHandoff.childCohortSHA256=activeChildSHA;
  activeHandoff.parentTopology=remote.topology; activeHandoff.declaredTopology=remote.topology; activeHandoff.observedTopology=remote.topology;
  MothershipRemoteRuntimeRecoveryHandoffRecord activeStored = {};
  assert(registry.admitRemoteRuntimeRecoveryHandoff(activeHandoff, remote, activeChild, activeStored, recoveryStored, resumed, &failure));
  assert(!resumed && recoveryStored.operationID==activeChild.operationID);
  bool activeSuperseded=false;
  assert(registry.remoteRuntimeRecoveryParentSuperseded(activeParent,activeSuperseded,&failure) && activeSuperseded);
  MothershipRemoteRuntimeRecoveryCohortRecord loadedParent={};
  assert(registry.loadRemoteRuntimeRecoveryCohort(remote.clusterUUID,activeParent.operationID,loadedParent,&failure));
  String loadedParentBytes={}; assert(BitseryEngine::serialize(loadedParentBytes,loadedParent)); assert(loadedParentBytes==activeParentBytes);
  assert(registry.admitRemoteRuntimeRecoveryHandoff(activeHandoff, remote, activeChild, activeStored, recoveryStored, resumed, &failure) && resumed);
  auto forgedActiveBinding=activeChild; forgedActiveBinding.admissionRecordSHA256=digest('9');
  auto forgedActiveHandoff=activeHandoff; forgedActiveHandoff.childAdmissionSHA256=forgedActiveBinding.admissionRecordSHA256;
  assert(MothershipClusterRegistry::remoteRuntimeRecoveryInitialCohortDigest(forgedActiveBinding,forgedActiveHandoff.childCohortSHA256));
  assert(!registry.validateRemoteRuntimeRecoveryHandoff(forgedActiveHandoff,remote,forgedActiveBinding,&failure));
  auto wrongActiveDigest=activeHandoff; wrongActiveDigest.parentCohortSHA256=digest('8');
  assert(!registry.validateRemoteRuntimeRecoveryHandoff(wrongActiveDigest,remote,activeChild,&failure));
  auto wrongActiveMember=activeChild; wrongActiveMember.members[0].linuxMachineID.assign("000000000000000000000000000000ff"_ctv);
  assert(!registry.validateRemoteRuntimeRecoveryHandoff(activeHandoff,remote,wrongActiveMember,&failure));
  auto wrongActiveArtifact=activeChild; wrongActiveArtifact.sourceProdigySHA256=digest('8');
  assert(!registry.validateRemoteRuntimeRecoveryHandoff(activeHandoff,remote,wrongActiveArtifact,&failure));
  auto secondActiveChild=activeHandoff; secondActiveChild.childOperationID=uint128_t(0xd2f2);
  assert(!registry.validateRemoteRuntimeRecoveryHandoff(secondActiveChild,remote,activeChild,&failure));
  auto activeTransition=recoveryStored; activeTransition.phase=MothershipRemoteRuntimeRecoveryPhase::staged;
  addPhaseReceipts(activeTransition);
  assert(registry.advanceRemoteRuntimeRecoveryCohort(activeTransition,activeTransition.phase,recoveryStored,resumed,&failure));
  for (const auto nextPhase : {MothershipRemoteRuntimeRecoveryPhase::fenced, MothershipRemoteRuntimeRecoveryPhase::frozen,
                               MothershipRemoteRuntimeRecoveryPhase::quiesced, MothershipRemoteRuntimeRecoveryPhase::installed,
                               MothershipRemoteRuntimeRecoveryPhase::activationStarted, MothershipRemoteRuntimeRecoveryPhase::completed}) {
    auto next=recoveryStored; next.phase=nextPhase; addPhaseReceipts(next);
    if (nextPhase==MothershipRemoteRuntimeRecoveryPhase::frozen) for(uint32_t index=0;index<next.members.size();++index) { next.members[index].stateSHA256=digest(char('a'+index)); next.members[index].secretsSHA256=digest(char('d'+index)); next.members[index].containerInventorySHA256=digest(char('1'+index)); next.members[index].privateLoaderSHA256=digest(char('4'+index)); next.members[index].retainedNetworkSHA256=digest(char('7'+index)); }
    if (nextPhase==MothershipRemoteRuntimeRecoveryPhase::installed) for(auto& member:next.members) member.targetRuntimeInstalled=true;
    assert(registry.advanceRemoteRuntimeRecoveryCohort(next,nextPhase,recoveryStored,resumed,&failure));
  }
  assert(registry.remoteRuntimeRecoveryPending(remote.clusterUUID,recoveryPending,&failure) && !recoveryPending);
  assert(registry.loadRemoteRuntimeRecoveryCohort(remote.clusterUUID,activeParent.operationID,loadedParent,&failure));
  assert(BitseryEngine::serialize(loadedParentBytes,loadedParent) && loadedParentBytes==activeParentBytes);

  // A frozen, never-installed cohort may hand off only to one newly admitted
  // child. The child retains the restored host/boot identities but records
  // fresh source process identities and the exact rack-only observed topology.
  auto handoffParent = makeWithdrawableRecovery(uint128_t(0xD30));
  assert(registry.admitRemoteRuntimeRecoveryCohort(handoffParent, remote, recoveryStored, resumed, &failure));
  handoffParent.phase = MothershipRemoteRuntimeRecoveryPhase::staged;
  addPhaseReceipts(handoffParent);
  assert(registry.advanceRemoteRuntimeRecoveryCohort(handoffParent, handoffParent.phase, recoveryStored, resumed, &failure));
  handoffParent.phase = MothershipRemoteRuntimeRecoveryPhase::fenced;
  addPhaseReceipts(handoffParent);
  assert(registry.advanceRemoteRuntimeRecoveryCohort(handoffParent, handoffParent.phase, recoveryStored, resumed, &failure));
  handoffParent.phase = MothershipRemoteRuntimeRecoveryPhase::frozen;
  addPhaseReceipts(handoffParent);
  for (uint32_t index = 0; index < handoffParent.members.size(); ++index)
  {
    handoffParent.members[index].stateSHA256 = digest(char('a' + index));
    handoffParent.members[index].secretsSHA256 = digest(char('d' + index));
    handoffParent.members[index].containerInventorySHA256 = digest(char('1' + index));
    handoffParent.members[index].privateLoaderSHA256 = digest(char('4' + index));
    handoffParent.members[index].retainedNetworkSHA256 = digest(char('7' + index));
  }
  assert(registry.advanceRemoteRuntimeRecoveryCohort(handoffParent, handoffParent.phase, recoveryStored, resumed, &failure));
  handoffParent = recoveryStored;
  const ClusterTopology parentTopology = remote.topology;
  ++remote.topology.version;
  remote.topology.machines[0].hardware.collectedAtMs = 11;
  remote.topology.machines[0].hardware.network.internet.attempted = true;
  auto handoffAdmission = expectedEligibleAdmission;
  handoffAdmission.operationID = uint128_t(0xD31);
  handoffAdmission.targetBundleSHA256 = digest('e');
  handoffAdmission.targetContractSHA256 = digest('f');
  assert(registry.recordUpgradeAdmission(handoffAdmission, recorded, resumed, &failure));
  String handoffAdmissionBytes = {}, handoffAdmissionSHA256 = {};
  auto handoffAdmissionCopy = handoffAdmission;
  assert(BitseryEngine::serialize(handoffAdmissionBytes, handoffAdmissionCopy));
  assert(prodigyComputeSHA256Hex(handoffAdmissionBytes, handoffAdmissionSHA256));
  auto handoffChild = handoffParent;
  handoffChild.operationID = handoffAdmission.operationID;
  handoffChild.authorityGeneration = handoffAdmission.authorityGeneration;
  handoffChild.admissionRecordSHA256 = handoffAdmissionSHA256;
  handoffChild.targetBundleSHA256 = handoffAdmission.targetBundleSHA256;
  handoffChild.targetContractSHA256 = handoffAdmission.targetContractSHA256;
  handoffChild.targetProdigySHA256 = digest('e');
  handoffChild.targetMothershipSHA256 = digest('f');
  handoffChild.phase = MothershipRemoteRuntimeRecoveryPhase::admitted;
  for (uint32_t index = 0; index < handoffChild.members.size(); ++index)
  {
    handoffChild.members[index].sourceProcessPID += 1000;
    handoffChild.members[index].sourceProcessStartTicks += 1000;
    handoffChild.members[index].stateSHA256.clear(); handoffChild.members[index].secretsSHA256.clear();
    handoffChild.members[index].containerInventorySHA256.clear(); handoffChild.members[index].privateLoaderSHA256.clear();
    handoffChild.members[index].retainedNetworkSHA256.clear(); handoffChild.members[index].targetRuntimeInstalled = false;
    handoffChild.members[index].phaseReceipts.clear();
  }
  ClusterTopology observedTopology = remote.topology;
  observedTopology.machines[0].rackUUID = 17;
  auto addressDriftTopology = observedTopology;
  addressDriftTopology.machines[0].ssh.address = "198.51.100.17"_ctv;
  assert(!MothershipClusterRegistry::remoteRuntimeRecoveryRackOnlyTopologyDriftValid(remote.topology, addressDriftTopology));
  auto regressedTopology = observedTopology;
  regressedTopology.version = remote.topology.version - 1;
  assert(!MothershipClusterRegistry::remoteRuntimeRecoveryRackOnlyTopologyDriftValid(remote.topology, regressedTopology));
  String observedTopologyBytes = {}, observedTopologySHA256 = {};
  auto observedTopologyCopy = observedTopology;
  assert(BitseryEngine::serialize(observedTopologyBytes, observedTopologyCopy));
  assert(prodigyComputeSHA256Hex(observedTopologyBytes, observedTopologySHA256));
  handoffChild.topologySHA256 = observedTopologySHA256;
  String parentBytes = {}, parentSHA256 = {}, childSHA256 = {};
  auto handoffParentCopy = handoffParent;
  assert(BitseryEngine::serialize(parentBytes, handoffParentCopy));
  assert(prodigyComputeSHA256Hex(parentBytes, parentSHA256));
  assert(MothershipClusterRegistry::remoteRuntimeRecoveryInitialCohortDigest(handoffChild, childSHA256));
  MothershipRemoteRuntimeRecoveryHandoffRecord handoff = {};
  handoff.clusterUUID = remote.clusterUUID;
  handoff.parentOperationID = handoffParent.operationID;
  handoff.childOperationID = handoffChild.operationID;
  handoff.parentCohortSHA256 = parentSHA256;
  handoff.childAdmissionSHA256 = handoffAdmissionSHA256;
  handoff.childCohortSHA256 = childSHA256;
  handoff.parentTopology = parentTopology;
  handoff.declaredTopology = remote.topology;
  handoff.observedTopology = observedTopology;
  handoff.restorationReceiptSHA256.push_back(digest('1'));
  handoff.restorationReceiptSHA256.push_back(digest('2'));
  handoff.restorationReceiptSHA256.push_back(digest('3'));
  MothershipRemoteRuntimeRecoveryHandoffRecord handoffStored = {}, handoffLoaded = {};
  auto oldSchemaHandoff = handoff;
  oldSchemaHandoff.version = 1;
  oldSchemaHandoff.parentTopology = {};
  assert(MothershipClusterRegistry::remoteRuntimeRecoveryHandoffValid(oldSchemaHandoff));
  String oldSchemaBytes = {};
  MothershipRemoteRuntimeRecoveryHandoffRecord oldSchemaDecoded = {};
  assert(BitseryEngine::serialize(oldSchemaBytes, oldSchemaHandoff));
  assert(BitseryEngine::deserializeSafe(oldSchemaBytes, oldSchemaDecoded));
  assert(oldSchemaDecoded.version == 1 && oldSchemaDecoded.parentTopology.machines.empty() &&
         MothershipClusterRegistry::remoteRuntimeRecoveryParentTopology(oldSchemaDecoded) == oldSchemaDecoded.declaredTopology &&
         MothershipClusterRegistry::remoteRuntimeRecoveryHandoffValid(oldSchemaDecoded));
  auto changedParentRack = handoff;
  ++changedParentRack.parentTopology.machines[0].rackUUID;
  assert(!MothershipClusterRegistry::remoteRuntimeRecoveryHandoffValid(changedParentRack));
  auto changedParentMachine = handoff;
  changedParentMachine.parentTopology.machines[0].isBrain = false;
  assert(!MothershipClusterRegistry::remoteRuntimeRecoveryHandoffValid(changedParentMachine));
  auto decreasedDeclaredTopology = handoff;
  decreasedDeclaredTopology.declaredTopology.version = parentTopology.version - 1;
  assert(!MothershipClusterRegistry::remoteRuntimeRecoveryHandoffValid(decreasedDeclaredTopology));
  auto staleHardware = handoff.declaredTopology;
  staleHardware.machines[0].hardware.collectedAtMs = parentTopology.machines[0].hardware.collectedAtMs;
  assert(!MothershipClusterRegistry::remoteRuntimeRecoveryParentToDeclaredTopologyValid(parentTopology, staleHardware));
  auto versionOnlyAdvance = parentTopology;
  ++versionOnlyAdvance.version;
  assert(MothershipClusterRegistry::remoteRuntimeRecoveryParentToDeclaredTopologyValid(parentTopology, versionOnlyAdvance));
  auto sameVersionHardware = parentTopology;
  sameVersionHardware.machines[0].hardware.collectedAtMs = parentTopology.machines[0].hardware.collectedAtMs + 1;
  sameVersionHardware.machines[0].hardware.network.internet.attempted = true;
  assert(!MothershipClusterRegistry::remoteRuntimeRecoveryParentToDeclaredTopologyValid(parentTopology, sameVersionHardware));
  auto notReadyHardware = handoff.declaredTopology;
  notReadyHardware.machines[0].hardware.inventoryComplete = false;
  assert(!MothershipClusterRegistry::remoteRuntimeRecoveryParentToDeclaredTopologyValid(parentTopology, notReadyHardware));
  auto changedCapacity = handoff.declaredTopology;
  ++changedCapacity.machines[0].totalMemoryMB;
  assert(!MothershipClusterRegistry::remoteRuntimeRecoveryParentToDeclaredTopologyValid(parentTopology, changedCapacity));
  auto changedIdentity = handoff.declaredTopology;
  ++changedIdentity.machines[0].uuid;
  assert(!MothershipClusterRegistry::remoteRuntimeRecoveryParentToDeclaredTopologyValid(parentTopology, changedIdentity));
  auto missingReceipt = handoff;
  missingReceipt.restorationReceiptSHA256.pop_back();
  assert(!registry.admitRemoteRuntimeRecoveryHandoff(missingReceipt, remote, handoffChild, handoffStored, recoveryStored, resumed, &failure));
  auto changedBootChild = handoffChild;
  changedBootChild.members[0].bootID = "00000000-0000-4000-8000-000000000099"_ctv;
  assert(!registry.admitRemoteRuntimeRecoveryHandoff(handoff, remote, changedBootChild, handoffStored, recoveryStored, resumed, &failure));
  auto installedChild = handoffChild;
  installedChild.members[0].targetRuntimeInstalled = true;
  assert(!registry.admitRemoteRuntimeRecoveryHandoff(handoff, remote, installedChild, handoffStored, recoveryStored, resumed, &failure));
  assert(registry.validateRemoteRuntimeRecoveryHandoff(handoff, remote, handoffChild, &failure));
  assert(!registry.loadRemoteRuntimeRecoveryHandoffForChild(remote.clusterUUID, handoffChild.operationID, handoffLoaded, &failure));
  assert(failure == "record not found"_ctv);
  assert(!registry.loadRemoteRuntimeRecoveryCohort(remote.clusterUUID, handoffChild.operationID, recoveryStored, &failure));
  assert(failure == "record not found"_ctv);
  auto mismatchedParentDigest = handoff;
  mismatchedParentDigest.parentCohortSHA256 = digest('9');
  assert(!registry.validateRemoteRuntimeRecoveryHandoff(mismatchedParentDigest, remote, handoffChild, &failure));
  assert(failure == "remote runtime recovery handoff parent cohort digest differs"_ctv);
  assert(registry.admitRemoteRuntimeRecoveryHandoff(handoff, remote, handoffChild, handoffStored, recoveryStored, resumed, &failure));
  assert(!resumed && handoffStored.childOperationID == handoffChild.operationID && recoveryStored.operationID == handoffChild.operationID);
  assert(registry.loadRemoteRuntimeRecoveryHandoffForChild(remote.clusterUUID, handoffChild.operationID, handoffLoaded, &failure));
  assert(handoffLoaded.parentCohortSHA256 == parentSHA256 && handoffLoaded.observedTopology == observedTopology);
  bool parentSuperseded = false;
  assert(registry.remoteRuntimeRecoveryParentSuperseded(handoffParent, parentSuperseded, &failure) && parentSuperseded);
  auto supersededAbort = handoffParent;
  supersededAbort.phase = MothershipRemoteRuntimeRecoveryPhase::abortedBeforeInstallation;
  addAbortReceipts(supersededAbort);
  assert(!registry.abortRemoteRuntimeRecoveryCohort(supersededAbort, recoveryStored, &failure));
  auto changedParent = handoffParent;
  changedParent.members[0].stateSHA256 = digest('9');
  assert(!registry.remoteRuntimeRecoveryParentSuperseded(changedParent, parentSuperseded, &failure));
  auto changedSourceChild = handoffChild;
  changedSourceChild.sourceProdigySHA256 = digest('9');
  assert(!registry.admitRemoteRuntimeRecoveryHandoff(handoff, remote, changedSourceChild, handoffStored, recoveryStored, resumed, &failure));
  auto changedChild = handoffChild;
  changedChild.targetBundleSHA256 = digest('9');
  assert(!registry.admitRemoteRuntimeRecoveryHandoff(handoff, remote, changedChild, handoffStored, recoveryStored, resumed, &failure));
  auto cyclic = handoff;
  cyclic.parentOperationID = cyclic.childOperationID;
  assert(!registry.admitRemoteRuntimeRecoveryHandoff(cyclic, remote, handoffChild, handoffStored, recoveryStored, resumed, &failure));
  auto secondChild = handoff;
  secondChild.childOperationID = uint128_t(0xD32);
  assert(!registry.admitRemoteRuntimeRecoveryHandoff(secondChild, remote, handoffChild, handoffStored, recoveryStored, resumed, &failure));
  auto parentAdvance = handoffParent;
  parentAdvance.phase = MothershipRemoteRuntimeRecoveryPhase::quiesced;
  addPhaseReceipts(parentAdvance);
  assert(!registry.advanceRemoteRuntimeRecoveryCohort(parentAdvance, parentAdvance.phase, recoveryStored, resumed, &failure));
  assert(registry.remoteRuntimeRecoveryPending(remote.clusterUUID, recoveryPending, &failure));
  assert(recoveryPending);
  assert(registry.loadRemoteRuntimeRecoveryCohort(remote.clusterUUID, handoffChild.operationID, recoveryStored, &failure));
  auto completedChild = recoveryStored;
  completedChild.phase = MothershipRemoteRuntimeRecoveryPhase::staged;
  addPhaseReceipts(completedChild);
  assert(registry.advanceRemoteRuntimeRecoveryCohort(completedChild, completedChild.phase, recoveryStored, resumed, &failure));
  completedChild = recoveryStored;
  completedChild.phase = MothershipRemoteRuntimeRecoveryPhase::fenced;
  addPhaseReceipts(completedChild);
  assert(registry.advanceRemoteRuntimeRecoveryCohort(completedChild, completedChild.phase, recoveryStored, resumed, &failure));
  completedChild = recoveryStored;
  completedChild.phase = MothershipRemoteRuntimeRecoveryPhase::frozen;
  addPhaseReceipts(completedChild);
  for (uint32_t index = 0; index < completedChild.members.size(); ++index)
  {
    completedChild.members[index].stateSHA256 = digest(char('a' + index));
    completedChild.members[index].secretsSHA256 = digest(char('d' + index));
    completedChild.members[index].containerInventorySHA256 = digest(char('1' + index));
    completedChild.members[index].privateLoaderSHA256 = digest(char('4' + index));
    completedChild.members[index].retainedNetworkSHA256 = digest(char('7' + index));
  }
  assert(registry.advanceRemoteRuntimeRecoveryCohort(completedChild, completedChild.phase, recoveryStored, resumed, &failure));
  completedChild = recoveryStored;
  completedChild.phase = MothershipRemoteRuntimeRecoveryPhase::quiesced;
  addPhaseReceipts(completedChild);
  assert(registry.advanceRemoteRuntimeRecoveryCohort(completedChild, completedChild.phase, recoveryStored, resumed, &failure));
  completedChild = recoveryStored;
  completedChild.phase = MothershipRemoteRuntimeRecoveryPhase::installed;
  addPhaseReceipts(completedChild);
  for (auto& member : completedChild.members) member.targetRuntimeInstalled = true;
  assert(registry.advanceRemoteRuntimeRecoveryCohort(completedChild, completedChild.phase, recoveryStored, resumed, &failure));
  completedChild = recoveryStored;
  completedChild.phase = MothershipRemoteRuntimeRecoveryPhase::activationStarted;
  addPhaseReceipts(completedChild);
  assert(registry.advanceRemoteRuntimeRecoveryCohort(completedChild, completedChild.phase, recoveryStored, resumed, &failure));
  // A phase-six child may itself become the immutable activation parent of a
  // new cohort.  This is the deployed f01 -> e20 -> bd successor shape: the
  // prior frozen handoff remains an ancestor, not a cycle.
  completedChild = recoveryStored;
  remote.topology = observedTopology;
  String chainParentBytes = {}, chainParentSHA256 = {};
  auto chainParentCopy = completedChild;
  assert(BitseryEngine::serialize(chainParentBytes, chainParentCopy));
  assert(prodigyComputeSHA256Hex(chainParentBytes, chainParentSHA256));
  auto chainChild = completedChild;
  chainChild.operationID = uint128_t(0xD32);
  chainChild.phase = MothershipRemoteRuntimeRecoveryPhase::admitted;
  chainChild.sourceBundleSHA256 = completedChild.targetBundleSHA256;
  chainChild.sourceContractSHA256 = completedChild.targetContractSHA256;
  chainChild.sourceProdigySHA256 = completedChild.targetProdigySHA256;
  chainChild.sourceMothershipSHA256 = completedChild.targetMothershipSHA256;
  for (auto& member : chainChild.members)
  {
    member.bootID = "00000000-0000-4000-8000-0000000000bb"_ctv;
    member.sourceProcessPID += 1000; member.sourceProcessStartTicks += 1000;
    member.stateSHA256.clear(); member.secretsSHA256.clear(); member.containerInventorySHA256.clear();
    member.privateLoaderSHA256.clear(); member.retainedNetworkSHA256.clear();
    member.targetRuntimeInstalled = false; member.phaseReceipts.clear();
  }
  String chainChildSHA256 = {};
  assert(MothershipClusterRegistry::remoteRuntimeRecoveryActivationBindingDigest(
      completedChild, chainChild, chainChild.admissionRecordSHA256));
  assert(MothershipClusterRegistry::remoteRuntimeRecoveryInitialCohortDigest(chainChild, chainChildSHA256));
  auto chainHandoff = activatedShape;
  chainHandoff.clusterUUID = remote.clusterUUID;
  chainHandoff.parentOperationID = completedChild.operationID;
  chainHandoff.childOperationID = chainChild.operationID;
  chainHandoff.parentCohortSHA256 = chainParentSHA256;
  chainHandoff.childAdmissionSHA256 = chainChild.admissionRecordSHA256;
  chainHandoff.childCohortSHA256 = chainChildSHA256;
  chainHandoff.parentTopology = observedTopology;
  chainHandoff.declaredTopology = remote.topology;
  chainHandoff.observedTopology = remote.topology;
  // The reverse edge would close the already-recorded frozen -> activation
  // handoff.  Validate it before persistence so this is a real graph-cycle
  // rejection, not merely the record's parent==child shape check.
  auto backEdgeChild = chainChild;
  backEdgeChild.operationID = handoffParent.operationID;
  assert(MothershipClusterRegistry::remoteRuntimeRecoveryActivationBindingDigest(
      completedChild, backEdgeChild, backEdgeChild.admissionRecordSHA256));
  String backEdgeChildSHA256 = {};
  assert(MothershipClusterRegistry::remoteRuntimeRecoveryInitialCohortDigest(backEdgeChild, backEdgeChildSHA256));
  auto backEdge = chainHandoff;
  backEdge.childOperationID = backEdgeChild.operationID;
  backEdge.childAdmissionSHA256 = backEdgeChild.admissionRecordSHA256;
  backEdge.childCohortSHA256 = backEdgeChildSHA256;
  assert(!registry.validateRemoteRuntimeRecoveryHandoff(backEdge, remote, backEdgeChild, &failure));
  assert(failure == "remote runtime recovery handoff cycle is invalid"_ctv);
  MothershipRemoteRuntimeRecoveryHandoffRecord chainStored = {};
  assert(registry.admitRemoteRuntimeRecoveryHandoff(
      chainHandoff, remote, chainChild, chainStored, recoveryStored, resumed, &failure));
  assert(!resumed && chainStored.childOperationID == chainChild.operationID);
  bool chainParentSuperseded = false;
  assert(registry.remoteRuntimeRecoveryParentSuperseded(completedChild, chainParentSuperseded, &failure) && chainParentSuperseded);
  auto secondChainCohort = chainChild;
  secondChainCohort.operationID = uint128_t(0xD34);
  assert(MothershipClusterRegistry::remoteRuntimeRecoveryActivationBindingDigest(
      completedChild, secondChainCohort, secondChainCohort.admissionRecordSHA256));
  String secondChainCohortSHA256 = {};
  assert(MothershipClusterRegistry::remoteRuntimeRecoveryInitialCohortDigest(secondChainCohort, secondChainCohortSHA256));
  auto secondChainChild = chainHandoff;
  secondChainChild.childOperationID = secondChainCohort.operationID;
  secondChainChild.childAdmissionSHA256 = secondChainCohort.admissionRecordSHA256;
  secondChainChild.childCohortSHA256 = secondChainCohortSHA256;
  assert(!registry.validateRemoteRuntimeRecoveryHandoff(secondChainChild, remote, secondChainCohort, &failure));
  // Once the parent has an immutable successor it remains activation-started;
  // complete the child, which is the only live branch of the handoff chain.
  auto completedChainChild = recoveryStored;
  for (const auto nextPhase : {MothershipRemoteRuntimeRecoveryPhase::staged, MothershipRemoteRuntimeRecoveryPhase::fenced,
                               MothershipRemoteRuntimeRecoveryPhase::frozen, MothershipRemoteRuntimeRecoveryPhase::quiesced,
                               MothershipRemoteRuntimeRecoveryPhase::installed, MothershipRemoteRuntimeRecoveryPhase::activationStarted,
                               MothershipRemoteRuntimeRecoveryPhase::completed})
  {
    completedChainChild.phase = nextPhase;
    addPhaseReceipts(completedChainChild);
    if (nextPhase == MothershipRemoteRuntimeRecoveryPhase::frozen)
      for (uint32_t index = 0; index < completedChainChild.members.size(); ++index) {
        completedChainChild.members[index].stateSHA256 = digest(char('a' + index));
        completedChainChild.members[index].secretsSHA256 = digest(char('d' + index));
        completedChainChild.members[index].containerInventorySHA256 = digest(char('1' + index));
        completedChainChild.members[index].privateLoaderSHA256 = digest(char('4' + index));
        completedChainChild.members[index].retainedNetworkSHA256 = digest(char('7' + index));
      }
    if (nextPhase == MothershipRemoteRuntimeRecoveryPhase::installed)
      for (auto& member : completedChainChild.members) member.targetRuntimeInstalled = true;
    assert(registry.advanceRemoteRuntimeRecoveryCohort(
        completedChainChild, nextPhase, recoveryStored, resumed, &failure));
    completedChainChild = recoveryStored;
  }
  auto postHandoffRecovery = makeWithdrawableRecovery(uint128_t(0xD33));
  String postHandoffTopologyBytes = {}, postHandoffTopologySHA256 = {};
  auto postHandoffTopology = remote.topology;
  assert(BitseryEngine::serialize(postHandoffTopologyBytes, postHandoffTopology));
  assert(prodigyComputeSHA256Hex(postHandoffTopologyBytes, postHandoffTopologySHA256));
  postHandoffRecovery.topologySHA256 = postHandoffTopologySHA256;
  assert(registry.admitRemoteRuntimeRecoveryCohort(postHandoffRecovery, remote, recoveryStored, resumed, &failure));
  assert(!resumed && recoveryStored.operationID == postHandoffRecovery.operationID);
  }
  { // A fresh registry handle must observe the exact durable admission state.
    MothershipClusterRegistry registry(path);
    String failure = {}, expectedBytes = {}, loadedBytes = {};
    MothershipUpgradeAdmissionRecord loaded = {};
    assert(registry.loadUpgradeAdmission(
        expectedEligibleAdmission.clusterUUID, expectedEligibleAdmission.operationID, loaded, &failure));
    auto expectedCopy = expectedEligibleAdmission;
    auto loadedCopy = loaded;
    assert(BitseryEngine::serialize(expectedBytes, expectedCopy));
    assert(BitseryEngine::serialize(loadedBytes, loadedCopy));
    assert(expectedBytes == loadedBytes && loaded.eligible);

    expectedBytes.clear(); loadedBytes.clear(); loaded = {};
    assert(registry.loadUpgradeAdmission(
        expectedIneligibleAdmission.clusterUUID, expectedIneligibleAdmission.operationID, loaded, &failure));
    expectedCopy = expectedIneligibleAdmission;
    loadedCopy = loaded;
    assert(BitseryEngine::serialize(expectedBytes, expectedCopy));
    assert(BitseryEngine::serialize(loadedBytes, loadedCopy));
    assert(expectedBytes == loadedBytes && !loaded.eligible);

    MothershipUpgradeAdmissionRecord missing = {};
    assert(!registry.loadUpgradeAdmission(
        expectedEligibleAdmission.clusterUUID, uint128_t(0xB24), missing, &failure));
    auto conflicting = expectedEligibleAdmission;
    conflicting.targetBundleSHA256 = digest('9');
    bool resumed = false;
    assert(!registry.recordUpgradeAdmission(conflicting, loaded, resumed, &failure));
    assert(failure == "upgrade admission operation identity conflicts with existing immutable record"_ctv);
  }
  return 0;
}
