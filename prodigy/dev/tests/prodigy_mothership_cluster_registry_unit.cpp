#include <prodigy/dev/tests/test_scratch.h>
#include <prodigy/mothership/mothership.cluster.registry.h>
#include <prodigy/mothership/mothership.acme.account.rollout.h>
#include <services/debug.h>
#include <prodigy/dev/tests/prodigy_test_ssh_keys.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <algorithm>
#include <filesystem>

class TestSuite {
public:

  int failed = 0;

  void expect(bool condition, const char *name)
  {
    if (condition)
    {
      basics_log("PASS: %s\n", name);
    }
    else
    {
      basics_log("FAIL: %s\n", name);
      std::fprintf(stderr, "FAIL: %s\n", name);
      failed += 1;
    }
  }
};

static bool stringContains(const String& haystack, const char *needle)
{
  size_t needleLength = std::strlen(needle);
  if (needleLength == 0)
  {
    return true;
  }

  return std::search(haystack.data(),
                     haystack.data() + haystack.size(),
                     needle,
                     needle + needleLength) != (haystack.data() + haystack.size());
}

static String recoveryDigest(char byte)
{
  String result = {};
  for (uint32_t index = 0; index < 64; ++index) result.append(byte);
  return result;
}

static MothershipLocalAuthorityRecoveryCohortRequest planBoundRecoveryFixture(void)
{
  MothershipLocalAuthorityRecoveryCohortRequest request = {};
  request.protocolVersion = MothershipLocalAuthorityRecoveryCohortRequest::admittedRuntimePlanBoundUpgradeVersion;
  request.operationUUID = 0x601; request.clusterUUID = 0x602; request.topologyVersion = 17;
  request.timeoutMilliseconds = mothershipLocalAuthorityRecoveryMinimumTimeoutMilliseconds;
  const uint128_t machines[] = {0x11, 0x22, 0x33};
  const char *linuxIDs[] = {"11111111111111111111111111111111", "22222222222222222222222222222222",
                            "33333333333333333333333333333333"};
  for (uint32_t index = 0; index < 3; ++index) {
    MothershipLocalAuthorityRecoveryExecutor executor = {};
    executor.machineUUID = machines[index]; executor.boundaryUUID = 0x100 + index;
    executor.executorOperationUUID = 0x200 + index; executor.immutableBoundarySHA256 = recoveryDigest('a');
    request.executors.push_back(std::move(executor));
    MothershipLocalRecoveryRuntimeMember member = {};
    member.machineUUID = machines[index]; member.linuxMachineID.assign(linuxIDs[index]);
    member.beforeBootID = "00000000-0000-4000-8000-000000000001"_ctv;
    member.runtimeRoot = "/root/prodigy"_ctv;
    member.installRequired = true; request.runtime.members.push_back(std::move(member));
  }
  request.runtime.upgradeOperationUUID = 0x701; request.runtime.admissionSHA256 = recoveryDigest('b');
  request.runtime.bundlePath = "/approved/runtime.bundle.tar.zst"_ctv;
  request.runtime.targetContractSHA256 = recoveryDigest('c');
  auto& identity = request.admittedRuntime;
  identity.sourceBundleSHA256 = recoveryDigest('d'); identity.sourceContractSHA256 = recoveryDigest('e');
  identity.sourceReleaseID = "source"_ctv; identity.sourceProdigySHA256 = recoveryDigest('f');
  identity.sourceMothershipSHA256 = recoveryDigest('1'); identity.sourceBinaryVersion = "102"_ctv;
  identity.targetBundleSHA256 = recoveryDigest('2'); identity.targetReleaseID = "target"_ctv;
  identity.targetProdigySHA256 = recoveryDigest('3'); identity.targetMothershipSHA256 = recoveryDigest('4');
  identity.targetBinaryVersion = "103"_ctv; identity.authorityGeneration = 9;
  identity.masterUUID = machines[2]; identity.masterBootNs = 77; identity.semanticObservationSHA256 = recoveryDigest('5');
  for (uint16_t application : {uint16_t(3), uint16_t(4), uint16_t(5)}) {
    MothershipLocalRecoveryWorkloadIdentity workload = {};
    workload.applicationID = application; workload.deploymentID = (uint64_t(application) << 48) | application;
    workload.stateful = application != 5;
    if (application == 4) { workload.shardGroups = 1; workload.target = workload.targetBase = 1; }
    identity.workloads.push_back(workload);
    MothershipLocalRecoveryPlanBinding binding = {};
    binding.applicationID = application; binding.deploymentID = workload.deploymentID;
    const char planDigest[] = {'6', '7', 'a'};
    const char blobDigest[] = {'8', '9', 'b'};
    binding.canonicalPlanSHA256 = recoveryDigest(planDigest[application - 3]);
    binding.containerBlobSHA256 = recoveryDigest(blobDigest[application - 3]);
    binding.containerBlobBytes = 4096 + application; binding.authorityGeneration = identity.authorityGeneration;
    binding.masterUUID = identity.masterUUID; binding.masterBootNs = identity.masterBootNs;
    request.planBindings.push_back(std::move(binding));
  }
  identity.activeDeploymentCount = identity.workloads.size();
  return request;
}

static ClusterStatusReport planBoundRecoveryReport(const MothershipLocalAuthorityRecoveryCohortRequest& request,
                                                    bool materializeUnknown)
{
  ClusterStatusReport report = {};
  report.hasTopology = true; report.topology.version = request.topologyVersion; report.nMachines = 3;
  report.nApplications = request.admittedRuntime.workloads.size();
  for (const auto& member : request.runtime.members) {
    ClusterMachine machine = {}; machine.uuid = member.machineUUID; machine.isBrain = true;
    machine.kind = MachineConfig::MachineKind::vm; machine.backing = ClusterMachineBacking::owned;
    machine.lifetime = MachineLifetime::owned; report.topology.machines.push_back(std::move(machine));
    MachineStatusReport status = {}; status.machineUUID.assignItoh(member.machineUUID); status.isBrain = true;
    status.controlPlaneReachable = status.runtimeReady = true; status.state = "healthy"_ctv;
    status.updateStage = "idle"_ctv; status.currentMaster = member.machineUUID == request.admittedRuntime.masterUUID;
    status.runningProdigyVersion = request.admittedRuntime.sourceBinaryVersion;
    status.approvedBundleSHA256 = request.admittedRuntime.sourceBundleSHA256;
    report.machineReports.push_back(std::move(status));
  }
  for (const auto& workload : request.admittedRuntime.workloads) {
    ApplicationStatusReport application = {}; application.applicationID = workload.applicationID;
    DeploymentStatusReport deployment = {}; deployment.versionID = workload.deploymentID & ((uint64_t(1) << 48) - 1);
    deployment.isStateful = workload.stateful; deployment.nShardGroups = workload.shardGroups;
    deployment.nTarget = workload.target; deployment.nTargetBase = workload.targetBase; deployment.nTargetSurge = workload.targetSurge;
    if (materializeUnknown) {
      deployment.state = DeploymentState::running;
      deployment.nDeployed = deployment.nHealthy = deployment.nTarget;
    }
    if (workload.shardGroups == 0 && materializeUnknown) {
      if (workload.stateful) deployment.nShardGroups = 3;
      deployment.nTarget = deployment.nTargetBase = deployment.nDeployed = deployment.nHealthy = 1;
    }
    application.deploymentReports.push_back(std::move(deployment)); report.applicationReports.push_back(std::move(application));
  }
  return report;
}

static void testPlanBoundRecoveryRegressions(TestSuite& suite, const String& directory)
{
  String failure = {};
  auto request = planBoundRecoveryFixture();
  suite.expect(mothershipLocalAuthorityRecoveryCohortRequestValid(request, &failure),
               "plan_bound_recovery_accepts_exact_cohort");
  String bytes = {}; MothershipLocalAuthorityRecoveryCohortRequest decoded = {};
  suite.expect(BitseryEngine::serialize(bytes, request) && BitseryEngine::deserializeSafe(bytes, decoded) &&
                   mothershipLocalAuthorityRecoveryCohortRequestValid(decoded, &failure) &&
                   decoded.planBindings.size() == request.planBindings.size(),
               "plan_bound_recovery_v5_round_trip");

  auto v3 = request; v3.protocolVersion = MothershipLocalAuthorityRecoveryCohortRequest::admittedRuntimeUpgradeVersion;
  auto v4 = request; v4.protocolVersion = MothershipLocalAuthorityRecoveryCohortRequest::admittedRuntimeSupersedingUpgradeVersion;
  v3.admittedRuntime.workloads[0].shardGroups = 1;
  v3.admittedRuntime.workloads[0].target = v3.admittedRuntime.workloads[0].targetBase = 1;
  v4.admittedRuntime.workloads[0].shardGroups = 1;
  v4.admittedRuntime.workloads[0].target = v4.admittedRuntime.workloads[0].targetBase = 1;
  v4.planBindings.clear();
  v4.runtime.predecessorRecoveryUUID = 0x888; v4.runtime.predecessorRecoverySHA256 = recoveryDigest('f');
  String v3Before = {}, v3After = {}; BitseryEngine::serialize(v3Before, v3); v3.planBindings.clear(); BitseryEngine::serialize(v3After, v3);
  suite.expect(mothershipLocalAuthorityRecoveryCohortRequestValid(v3, &failure) &&
                   mothershipLocalAuthorityRecoveryCohortRequestValid(v4, &failure) && v3Before == v3After,
               "plan_bound_recovery_v3_v4_records_remain_valid_and_byte_stable");

  auto source = planBoundRecoveryReport(request, false);
  suite.expect(mothershipLocalAdmittedRuntimeUpgradeRecoverySourceReportValid(request, source),
               "plan_bound_recovery_accepts_unknown_stateful_source");
  suite.expect(!source.applicationReports[2].deploymentReports[0].isStateful &&
                   source.applicationReports[2].deploymentReports[0].nShardGroups == 0 &&
                   source.applicationReports[2].deploymentReports[0].nTarget == 0,
               "plan_bound_recovery_preserves_unknown_stateless_probe_source");
  suite.expect(!mothershipLocalRecoveryWorkloadsMaterialized(request, source),
               "plan_bound_recovery_rejects_unknown_stateful_target");
  auto target = planBoundRecoveryReport(request, true);
  for (auto& status : target.machineReports) {
    status.runningProdigyVersion = request.admittedRuntime.targetBinaryVersion;
    status.approvedBundleSHA256 = request.admittedRuntime.targetBundleSHA256;
  }
  suite.expect(mothershipLocalAdmittedRuntimeUpgradeReportValid(request, target, true) &&
                   mothershipLocalRecoveryWorkloadsMaterialized(request, target) &&
                   mothershipLocalRecoveryPlanBindingsValid(request),
               "plan_bound_recovery_accepts_materialized_healthy_target");
  suite.expect(!target.applicationReports[2].deploymentReports[0].isStateful &&
                   target.applicationReports[2].deploymentReports[0].nShardGroups == 0 &&
                   target.applicationReports[2].deploymentReports[0].nTarget == 1,
               "plan_bound_recovery_materializes_stateless_probe_without_shards");
  auto incomplete = target;
  incomplete.applicationReports[0].deploymentReports[0].nDeployed = 0;
  suite.expect(!mothershipLocalRecoveryWorkloadsMaterialized(request, incomplete),
               "plan_bound_recovery_rejects_incomplete_materialized_target");
  auto drifted = target; ++drifted.applicationReports[1].deploymentReports[0].nTarget;
  ++drifted.applicationReports[1].deploymentReports[0].nTargetBase;
  suite.expect(!mothershipLocalRecoveryWorkloadsMaterialized(request, drifted),
               "plan_bound_recovery_rejects_known_count_drift");

  auto rejects = [&](const char *name, auto mutation) {
    auto changed = request; mutation(changed);
    suite.expect(!mothershipLocalAuthorityRecoveryCohortRequestValid(changed, &failure), name);
  };
  rejects("plan_bound_recovery_rejects_mutated_binding_key", [](auto& value) { ++value.planBindings[0].deploymentID; });
  rejects("plan_bound_recovery_rejects_missing_binding", [](auto& value) { value.planBindings.pop_back(); });
  rejects("plan_bound_recovery_rejects_binding_authority_mismatch", [](auto& value) { ++value.planBindings[0].authorityGeneration; });

  auto admitted = request;
  MothershipUpgradeAdmissionRecord admission = {};
  admission.clusterUUID = admitted.clusterUUID; admission.operationID = admitted.runtime.upgradeOperationUUID;
  admission.sourceBundleSHA256 = admitted.admittedRuntime.sourceBundleSHA256;
  admission.sourceContractSHA256 = admitted.admittedRuntime.sourceContractSHA256;
  admission.sourceReleaseID = admitted.admittedRuntime.sourceReleaseID;
  admission.sourceProdigySHA256 = admitted.admittedRuntime.sourceProdigySHA256;
  admission.sourceMothershipSHA256 = admitted.admittedRuntime.sourceMothershipSHA256;
  admission.targetBundleSHA256 = admitted.admittedRuntime.targetBundleSHA256;
  admission.targetContractSHA256 = admitted.runtime.targetContractSHA256;
  admission.authorityGeneration = admitted.admittedRuntime.authorityGeneration;
  admission.masterUUID = admitted.admittedRuntime.masterUUID; admission.masterBootNs = admitted.admittedRuntime.masterBootNs;
  admission.semanticObservationSHA256 = admitted.admittedRuntime.semanticObservationSHA256;
  admission.eligible = false; admission.approvedPath = 0;
  admission.firstStopGate = "generation-fenced peer upgrade observation is incomplete"_ctv;
  admission.observationReceiptVersion = 1; admission.observationReportSHA256 = recoveryDigest('c');
  admission.plannerInputSHA256 = recoveryDigest('d');
  auto sealAdmission = [&](const String& path) {
    MothershipClusterRegistry registry(path);
    MothershipUpgradeAdmissionRecord recorded = {}; bool resumed = false; String encoded = {};
    const bool valid = registry.recordUpgradeAdmission(admission, recorded, resumed, &failure) &&
        BitseryEngine::serialize(encoded, recorded) && prodigyComputeSHA256Hex(encoded, admitted.runtime.admissionSHA256);
    if (!valid) std::fprintf(stderr, "cohort admission fixture: %s\n", failure.c_str());
    return valid;
  };
  auto historic = planBoundRecoveryFixture();
  historic.protocolVersion = MothershipLocalAuthorityRecoveryCohortRequest::admittedRuntimeUpgradeVersion;
  historic.planBindings.clear(); historic.clusterUUID = 0x361055822e4c660aULL;
  historic.operationUUID = 0x771; historic.runtime.upgradeOperationUUID = 0x772;
  historic.admittedRuntime.workloads[0].shardGroups = historic.admittedRuntime.workloads[0].target =
      historic.admittedRuntime.workloads[0].targetBase = 1;
  // An envelope-valid cohort whose runtime intent the current validator rejects.
  historic.runtime.members[0].runtimeRoot = "/srv/prodigy"_ctv;
  auto rawRecord = [&](const MothershipLocalAuthorityRecoveryCohortRequest& cohort) {
    MothershipLocalAuthorityRecoveryCohortRecord record = {};
    record.protocolVersion = cohort.protocolVersion; record.request = cohort;
    record.phase = MothershipLocalAuthorityRecoveryPhase::released;
    for (const auto& executor : cohort.executors) {
      MothershipLocalAuthorityRecoveryBoundaryProgress boundary = {};
      boundary.boundaryUUID = executor.boundaryUUID; boundary.phase = MothershipLocalAuthorityRecoveryPhase::released;
      boundary.receiptSHA256 = recoveryDigest('e'); record.boundaries.push_back(std::move(boundary));
      MothershipLocalRecoveryRuntimeProgress progress = {}; progress.boundaryUUID = executor.boundaryUUID;
      record.runtimeProgress.push_back(std::move(progress));
    }
    return record;
  };
  auto predecessor = rawRecord(request);
  const char *releasedBootIDs[] = {"00000000-0000-4000-8000-000000000002",
                                   "00000000-0000-4000-8000-000000000003",
                                   "00000000-0000-4000-8000-000000000004"};
  for (uint32_t index = 0; index < predecessor.runtimeProgress.size(); ++index) {
    auto& progress = predecessor.runtimeProgress[index];
    progress.installDispatched = true; progress.stateSHA256 = recoveryDigest('e');
    progress.secretsSHA256 = recoveryDigest('f'); progress.activationBootID = releasedBootIDs[index];
  }
  String predecessorBytes = {}, predecessorSHA = {};
  suite.expect(mothershipLocalAuthorityRecoveryCohortRecordValid(predecessor, &failure) &&
                   BitseryEngine::serialize(predecessorBytes, predecessor) &&
                   prodigyComputeSHA256Hex(predecessorBytes, predecessorSHA, &failure),
               "plan_bound_v6_predecessor_is_a_valid_released_record");
  auto successor = request;
  successor.protocolVersion = 6; // New wire version: plan-bound released-cohort successor.
  successor.operationUUID = 0x991; successor.runtime.upgradeOperationUUID = 0x992;
  successor.runtime.predecessorRecoveryUUID = request.operationUUID;
  successor.runtime.predecessorRecoverySHA256 = predecessorSHA;
  successor.admittedRuntime.sourceBundleSHA256 = request.admittedRuntime.targetBundleSHA256;
  successor.admittedRuntime.sourceContractSHA256 = request.runtime.targetContractSHA256;
  successor.admittedRuntime.sourceReleaseID = request.admittedRuntime.targetReleaseID;
  successor.admittedRuntime.sourceProdigySHA256 = request.admittedRuntime.targetProdigySHA256;
  successor.admittedRuntime.sourceMothershipSHA256 = request.admittedRuntime.targetMothershipSHA256;
  successor.admittedRuntime.sourceBinaryVersion = request.admittedRuntime.targetBinaryVersion;
  successor.admittedRuntime.targetBundleSHA256 = recoveryDigest('7');
  successor.admittedRuntime.targetReleaseID = "target-104"_ctv;
  successor.admittedRuntime.targetProdigySHA256 = recoveryDigest('8');
  successor.admittedRuntime.targetMothershipSHA256 = recoveryDigest('9');
  successor.admittedRuntime.targetBinaryVersion = "104"_ctv;
  successor.admittedRuntime.authorityGeneration = 10; successor.admittedRuntime.masterBootNs = 78;
  for (uint32_t index = 0; index < successor.runtime.members.size(); ++index)
    successor.runtime.members[index].beforeBootID = releasedBootIDs[index];
  for (auto& binding : successor.planBindings) { binding.authorityGeneration = 10; binding.masterBootNs = 78; }
  suite.expect(mothershipLocalAuthorityRecoveryCohortRequestValid(successor, &failure) &&
                   mothershipLocalReleasedRuntimeRecoveryCanBeSuperseded(predecessor, predecessorSHA, successor, &failure),
               "plan_bound_v6_accepts_strict_released_supersession");
  MothershipLocalAuthorityRecoveryCohortRecord successorRecord = {};
  successorRecord.protocolVersion = 6; successorRecord.request = successor;
  successorRecord.phase = MothershipLocalAuthorityRecoveryPhase::admitted;
  for (const auto& executor : successor.executors) {
    MothershipLocalAuthorityRecoveryBoundaryProgress boundary = {};
    boundary.boundaryUUID = executor.boundaryUUID;
    successorRecord.boundaries.push_back(std::move(boundary));
    MothershipLocalRecoveryRuntimeProgress progress = {};
    progress.boundaryUUID = executor.boundaryUUID;
    successorRecord.runtimeProgress.push_back(std::move(progress));
  }
  String successorRecordBytes = {}; MothershipLocalAuthorityRecoveryCohortRecord decodedSuccessorRecord = {};
  suite.expect(BitseryEngine::serialize(successorRecordBytes, successorRecord) &&
                   BitseryEngine::deserializeSafe(successorRecordBytes, decodedSuccessorRecord) &&
                   mothershipLocalAuthorityRecoveryCohortRecordValid(decodedSuccessorRecord, &failure),
               "plan_bound_v6_request_and_record_round_trip");
  auto unknownV7 = successor; unknownV7.protocolVersion = 7;
  suite.expect(!mothershipLocalAuthorityRecoveryCohortRequestValid(unknownV7, &failure),
               "plan_bound_v6_rejects_unknown_protocol_seven");
  auto rejectV6 = [&](const char *name, auto mutation) { auto changed = successor; mutation(changed); suite.expect(
      !mothershipLocalReleasedRuntimeRecoveryCanBeSuperseded(predecessor, predecessorSHA, changed, &failure), name); };
  rejectV6("plan_bound_v6_rejects_plan_drift", [](auto& value) { value.planBindings[0].canonicalPlanSHA256 = recoveryDigest('f'); });
  rejectV6("plan_bound_v6_rejects_blob_drift", [](auto& value) { value.planBindings[0].containerBlobBytes++; });
  rejectV6("plan_bound_v6_rejects_vm_boot_drift", [](auto& value) { value.runtime.members[0].beforeBootID = "00000000-0000-4000-8000-000000000009"_ctv; });
  rejectV6("plan_bound_v6_rejects_predecessor_hash_drift", [](auto& value) { value.runtime.predecessorRecoverySHA256 = recoveryDigest('f'); });
  auto writeRawCohort = [&](const String& path, const char *key,
                            const MothershipLocalAuthorityRecoveryCohortRecord& record) {
    String encoded = {}; const bool valid = BitseryEngine::serialize(encoded, record) &&
        TidesDB(path).write("local_authority_recovery_cohorts"_ctv, String(key), encoded, &failure);
    if (!valid) std::fprintf(stderr, "cohort history fixture: %s\n", failure.c_str());
    return valid;
  };
  String foreignPath = {}; foreignPath.snprintf<"{}/foreign-invalid-cohort"_ctv>(directory);
  suite.expect(sealAdmission(foreignPath) &&
                   writeRawCohort(foreignPath, "foreign", rawRecord(historic)) &&
                   MothershipClusterRegistry(foreignPath).localRecoveryRuntimeAuthorityMatches(admitted, &failure),
               "plan_bound_recovery_ignores_foreign_runtime_invalid_historical_cohort");
  auto rebound = historic; rebound.clusterUUID = admitted.clusterUUID;
  String reboundPath = {}; reboundPath.snprintf<"{}/rebound-invalid-cohort"_ctv>(directory);
  suite.expect(sealAdmission(reboundPath) &&
                   writeRawCohort(reboundPath, "rebound", rawRecord(rebound)) &&
                   !MothershipClusterRegistry(reboundPath).localRecoveryRuntimeAuthorityMatches(admitted, &failure),
               "plan_bound_recovery_rejects_current_cluster_runtime_invalid_historical_cohort");
  auto malformed = historic; malformed.executors[0].machineUUID = 0;
  String malformedPath = {}; malformedPath.snprintf<"{}/malformed-foreign-cohort"_ctv>(directory);
  suite.expect(sealAdmission(malformedPath) &&
                   writeRawCohort(malformedPath, "malformed", rawRecord(malformed)) &&
                   !MothershipClusterRegistry(malformedPath).localRecoveryRuntimeAuthorityMatches(admitted, &failure),
               "plan_bound_recovery_rejects_malformed_foreign_cohort_envelope");
}

static bool equalControls(const Vector<MothershipProdigyClusterControl>& lhs, const Vector<MothershipProdigyClusterControl>& rhs)
{
  if (lhs.size() != rhs.size())
  {
    return false;
  }

  for (uint32_t index = 0; index < lhs.size(); ++index)
  {
    if (lhs[index].kind != rhs[index].kind || lhs[index].path.equals(rhs[index].path) == false)
    {
      return false;
    }
  }

  return true;
}

static bool equalMothershipConnectivity(const MothershipConnectivity& lhs, const MothershipConnectivity& rhs)
{
  return lhs.kind == rhs.kind;
}

static bool equalMachineSchemas(const Vector<MothershipProdigyClusterMachineSchema>& lhs, const Vector<MothershipProdigyClusterMachineSchema>& rhs)
{
  if (lhs.size() != rhs.size())
  {
    return false;
  }

  for (uint32_t index = 0; index < lhs.size(); ++index)
  {
    if (lhs[index].schema.equals(rhs[index].schema) == false || lhs[index].kind != rhs[index].kind || lhs[index].lifetime != rhs[index].lifetime || lhs[index].cpu != rhs[index].cpu || lhs[index].ipxeScriptURL.equals(rhs[index].ipxeScriptURL) == false || lhs[index].vmImageURI.equals(rhs[index].vmImageURI) == false || lhs[index].gcpInstanceTemplate.equals(rhs[index].gcpInstanceTemplate) == false || lhs[index].gcpInstanceTemplateSpot.equals(rhs[index].gcpInstanceTemplateSpot) == false || lhs[index].providerMachineType.equals(rhs[index].providerMachineType) == false || lhs[index].providerReservationID.equals(rhs[index].providerReservationID) == false || lhs[index].region.equals(rhs[index].region) == false || lhs[index].zone.equals(rhs[index].zone) == false || lhs[index].budget != rhs[index].budget)
    {
      return false;
    }
  }

  return true;
}

static bool equalMachines(const Vector<MothershipProdigyClusterMachine>& lhs, const Vector<MothershipProdigyClusterMachine>& rhs)
{
  if (lhs.size() != rhs.size())
  {
    return false;
  }

  for (uint32_t index = 0; index < lhs.size(); ++index)
  {
    if (lhs[index].source != rhs[index].source || lhs[index].backing != rhs[index].backing || lhs[index].kind != rhs[index].kind || lhs[index].lifetime != rhs[index].lifetime || lhs[index].isBrain != rhs[index].isBrain || lhs[index].cloud != rhs[index].cloud || lhs[index].ssh != rhs[index].ssh || lhs[index].addresses != rhs[index].addresses || lhs[index].ownership != rhs[index].ownership || lhs[index].uuid != rhs[index].uuid || lhs[index].rackUUID != rhs[index].rackUUID)
    {
      return false;
    }
  }

  return true;
}

static bool equalEnvironmentBGP(const ProdigyEnvironmentBGPConfig& lhs, const ProdigyEnvironmentBGPConfig& rhs)
{
  return lhs == rhs;
}

static bool equalIPPrefixes(const Vector<IPPrefix>& lhs, const Vector<IPPrefix>& rhs)
{
  if (lhs.size() != rhs.size())
  {
    return false;
  }
  for (uint32_t index = 0; index < lhs.size(); ++index)
  {
    if (lhs[index].equals(rhs[index]) == false)
    {
      return false;
    }
  }
  return true;
}

static bool equalOSUpdatePolicies(const Vector<OperatingSystemUpdatePolicy>& lhs, const Vector<OperatingSystemUpdatePolicy>& rhs)
{
  if (lhs.size() != rhs.size())
  {
    return false;
  }

  for (uint32_t index = 0; index < lhs.size(); ++index)
  {
    if (lhs[index].osID.equals(rhs[index].osID) == false || lhs[index].targetVersionID.equals(rhs[index].targetVersionID) == false || lhs[index].command.equals(rhs[index].command) == false || lhs[index].includeVMs != rhs[index].includeVMs)
    {
      return false;
    }
  }

  return true;
}

static bool equalTestConfig(const MothershipProdigyClusterTestConfig& lhs, const MothershipProdigyClusterTestConfig& rhs)
{
  return lhs.specified == rhs.specified && lhs.workspaceRoot.equals(rhs.workspaceRoot) && lhs.machineCount == rhs.machineCount && lhs.spareMachineCount == rhs.spareMachineCount && lhs.machineLogicalCores == rhs.machineLogicalCores && lhs.machineMemoryMB == rhs.machineMemoryMB && lhs.machineStorageMB == rhs.machineStorageMB && lhs.storageDeviceCount == rhs.storageDeviceCount && lhs.storageDeviceMB == rhs.storageDeviceMB && lhs.brainBootstrapFamily == rhs.brainBootstrapFamily && lhs.enableFakeIpv4Boundary == rhs.enableFakeIpv4Boundary && lhs.fakePublicIngressSourcePreservingIPv4.equals(rhs.fakePublicIngressSourcePreservingIPv4) && lhs.interContainerMTU == rhs.interContainerMTU && lhs.osUpdate == rhs.osUpdate;
}

static bool equalGcpConfig(const MothershipProdigyClusterGcpConfig& lhs, const MothershipProdigyClusterGcpConfig& rhs)
{
  return lhs.serviceAccountEmail.equals(rhs.serviceAccountEmail) && lhs.network.equals(rhs.network) && lhs.subnetwork.equals(rhs.subnetwork);
}

static bool equalAwsConfig(const MothershipProdigyClusterAwsConfig& lhs, const MothershipProdigyClusterAwsConfig& rhs)
{
  return lhs.instanceProfileName.equals(rhs.instanceProfileName) && lhs.instanceProfileArn.equals(rhs.instanceProfileArn);
}

static bool equalAzureConfig(const MothershipProdigyClusterAzureConfig& lhs, const MothershipProdigyClusterAzureConfig& rhs)
{
  return lhs.managedIdentityName.equals(rhs.managedIdentityName) && lhs.managedIdentityResourceID.equals(rhs.managedIdentityResourceID);
}

static bool equalACMEConfig(const ProdigyACMEConfig& lhs, const ProdigyACMEConfig& rhs)
{
  return lhs == rhs;
}

static const String& fixtureSSHDHostPublicKey(void)
{
  static String hostPublicKey = []() -> String {
    String loaded = {};
    String failure = {};
    if (prodigyReadBootstrapSSHPublicKey(prodigyTestSSHDHostPrivateKeyPath(), loaded, &failure) == false)
    {
      std::fprintf(stderr, "failed to load fixture ssh host public key: %s\n", failure.c_str());
      std::exit(EXIT_FAILURE);
    }

    return loaded;
  }();

  return hostPublicKey;
}

static ClusterMachineSSH makeMachineSSH(const String& address, uint16_t port = 0, const String& user = {}, const String& privateKeyPath = {}, const String& hostPublicKeyOpenSSH = {})
{
  ClusterMachineSSH ssh = {};
  ssh.address = address;
  ssh.port = port;
  ssh.user = user;
  ssh.privateKeyPath = privateKeyPath;
  ssh.hostPublicKeyOpenSSH = hostPublicKeyOpenSSH.size() > 0 ? hostPublicKeyOpenSSH : fixtureSSHDHostPublicKey();
  return ssh;
}

static ClusterMachineAddresses makeMachineAddresses(const String& privateAddress = {}, const String& publicAddress = {})
{
  ClusterMachineAddresses addresses = {};
  if (privateAddress.size() > 0)
  {
    prodigyAppendUniqueClusterMachineAddress(addresses.privateAddresses, privateAddress);
  }
  if (publicAddress.size() > 0)
  {
    prodigyAppendUniqueClusterMachineAddress(addresses.publicAddresses, publicAddress);
  }
  return addresses;
}

static void renderExpectedManagedGcpTemplateBase(const MothershipProdigyCluster& cluster, String& templateBase)
{
  templateBase.snprintf<"prodigy-{itoa}-gcp-template"_ctv>(uint64_t(cluster.clusterUUID));
}

static MothershipProdigyClusterMachineSchema makeMachineSchemaFromConfig(const MachineConfig& config)
{
  MothershipProdigyClusterMachineSchema schema = {};
  schema.schema = config.slug;
  schema.kind = config.kind;
  schema.ipxeScriptURL = config.ipxeScriptURL;
  schema.vmImageURI = config.vmImageURI;
  schema.gcpInstanceTemplate = config.gcpInstanceTemplate;
  schema.gcpInstanceTemplateSpot = config.gcpInstanceTemplateSpot;
  return schema;
}

static void appendMachineSchema(MothershipProdigyCluster& cluster, const MothershipProdigyClusterMachineSchema& schema)
{
  for (MothershipProdigyClusterMachineSchema& existing : cluster.machineSchemas)
  {
    if (existing.schema.equals(schema.schema) == false)
    {
      continue;
    }

    existing.kind = schema.kind;
    existing.lifetime = schema.lifetime;
    if (schema.ipxeScriptURL.size() > 0)
    {
      existing.ipxeScriptURL = schema.ipxeScriptURL;
    }
    if (schema.vmImageURI.size() > 0)
    {
      existing.vmImageURI = schema.vmImageURI;
    }
    if (schema.gcpInstanceTemplate.size() > 0)
    {
      existing.gcpInstanceTemplate = schema.gcpInstanceTemplate;
    }
    if (schema.gcpInstanceTemplateSpot.size() > 0)
    {
      existing.gcpInstanceTemplateSpot = schema.gcpInstanceTemplateSpot;
    }
    if (schema.providerMachineType.size() > 0)
    {
      existing.providerMachineType = schema.providerMachineType;
    }
    if (schema.providerReservationID.size() > 0)
    {
      existing.providerReservationID = schema.providerReservationID;
    }
    if (schema.region.size() > 0)
    {
      existing.region = schema.region;
    }
    if (schema.zone.size() > 0)
    {
      existing.zone = schema.zone;
    }
    existing.budget = schema.budget;
    return;
  }

  cluster.machineSchemas.push_back(schema);
}

static void appendClusterMachineConfig(MothershipProdigyCluster& cluster, const MachineConfig& config)
{
  appendMachineSchema(cluster, makeMachineSchemaFromConfig(config));
}

static void setRemoteClusterArchitecture(MothershipProdigyCluster& cluster, MachineCpuArchitecture architecture)
{
  cluster.architecture = architecture;
  for (MothershipProdigyClusterMachineSchema& schema : cluster.machineSchemas)
  {
    schema.cpu.architecture = architecture;
  }
}

static NeuronBGPPeerConfig makeEnvironmentBGPPeer(const char *peerAddress, const char *sourceAddress, uint16_t peerASN, const char *md5Password, uint8_t hopLimit)
{
  NeuronBGPPeerConfig peer = {};
  peer.peerASN = peerASN;
  peer.peerAddress = IPAddress(peerAddress, std::strchr(peerAddress, ':') != nullptr);
  peer.sourceAddress = IPAddress(sourceAddress, std::strchr(sourceAddress, ':') != nullptr);
  peer.md5Password.assign(md5Password);
  peer.hopLimit = hopLimit;
  return peer;
}

static bool equalClusters(const MothershipProdigyCluster& lhs, const MothershipProdigyCluster& rhs)
{
  return lhs.name.equals(rhs.name) && lhs.clusterUUID == rhs.clusterUUID && lhs.deploymentMode == rhs.deploymentMode && lhs.architecture == rhs.architecture && lhs.includeLocalMachine == rhs.includeLocalMachine && lhs.provider == rhs.provider && lhs.providerScope.equals(rhs.providerScope) && lhs.providerCredentialName.equals(rhs.providerCredentialName) && lhs.propagateProviderCredentialToProdigy == rhs.propagateProviderCredentialToProdigy && lhs.dnsProvider == rhs.dnsProvider && lhs.dnsProviderCredentialName.equals(rhs.dnsProviderCredentialName) && equalACMEConfig(lhs.acme, rhs.acme) && lhs.acmeAccountName.equals(rhs.acmeAccountName) && equalAwsConfig(lhs.aws, rhs.aws) && equalGcpConfig(lhs.gcp, rhs.gcp) && equalAzureConfig(lhs.azure, rhs.azure) && equalControls(lhs.controls, rhs.controls) && equalMothershipConnectivity(lhs.mothershipConnectivity, rhs.mothershipConnectivity) && lhs.nBrains == rhs.nBrains && equalMachineSchemas(lhs.machineSchemas, rhs.machineSchemas) && equalMachines(lhs.machines, rhs.machines) && lhs.topology == rhs.topology && lhs.bootstrapSshUser.equals(rhs.bootstrapSshUser) && lhs.bootstrapSshKeyPackage == rhs.bootstrapSshKeyPackage && lhs.bootstrapSshHostKeyPackage == rhs.bootstrapSshHostKeyPackage && lhs.bootstrapSshPrivateKeyPath.equals(rhs.bootstrapSshPrivateKeyPath) && lhs.remoteProdigyPath.equals(rhs.remoteProdigyPath) && lhs.sharedCPUOvercommitPermille == rhs.sharedCPUOvercommitPermille && lhs.machineReservedResources == rhs.machineReservedResources && lhs.osUpdatesEnabled == rhs.osUpdatesEnabled && equalOSUpdatePolicies(lhs.osUpdatePolicies, rhs.osUpdatePolicies) && lhs.maxOSDrains == rhs.maxOSDrains && lhs.machineUpdateCadenceMins == rhs.machineUpdateCadenceMins && equalEnvironmentBGP(lhs.bgp, rhs.bgp) && lhs.providerManagedBGP == rhs.providerManagedBGP && equalIPPrefixes(lhs.bgpAuthorizedOriginPrefixes, rhs.bgpAuthorizedOriginPrefixes) && equalTestConfig(lhs.test, rhs.test) && lhs.desiredEnvironment == rhs.desiredEnvironment && lhs.environmentConfigured == rhs.environmentConfigured && lhs.lastRefreshMs == rhs.lastRefreshMs && lhs.lastRefreshFailure.equals(rhs.lastRefreshFailure);
}

static void assignFixtureBootstrapSSHKeyPackage(MothershipProdigyCluster& cluster)
{
  String failure = {};
  if (prodigyReadSSHKeyPackageFromPrivateKeyPath(
          prodigyTestBootstrapSeedSSHPrivateKeyPath(),
          cluster.bootstrapSshKeyPackage,
          &failure) == false)
  {
    std::fprintf(stderr, "failed to load fixture bootstrap ssh key package for test cluster %s: %s\n", cluster.name.c_str(), failure.c_str());
    std::exit(EXIT_FAILURE);
  }

  if (prodigyReadSSHKeyPackageFromPrivateKeyPath(
          prodigyTestSSHDHostPrivateKeyPath(),
          cluster.bootstrapSshHostKeyPackage,
          &failure) == false)
  {
    std::fprintf(stderr, "failed to load fixture bootstrap ssh host key package for test cluster %s: %s\n", cluster.name.c_str(), failure.c_str());
    std::exit(EXIT_FAILURE);
  }
}

int main(void)
{
  TestSuite suite;

  suite.expect(mothershipTestClusterPublicIngressSourcePreservingIPv4Valid("198.18.0.2"_ctv) &&
                   mothershipTestClusterPublicIngressSourcePreservingIPv4Valid("198.18.0.1,198.18.0.2"_ctv) &&
                   mothershipTestClusterPublicIngressSourcePreservingIPv4Valid({}) &&
                   !mothershipTestClusterPublicIngressSourcePreservingIPv4Valid("198.19.0.2"_ctv) &&
                   !mothershipTestClusterPublicIngressSourcePreservingIPv4Valid("198.18.0.2,198.18.0.1"_ctv) &&
                   !mothershipTestClusterPublicIngressSourcePreservingIPv4Valid("198.18.0.1,198.18.0.1"_ctv) &&
                   !mothershipTestClusterPublicIngressSourcePreservingIPv4Valid("198.18.0.1,198.18.0.2,198.18.0.3"_ctv) &&
                   !mothershipTestClusterPublicIngressSourcePreservingIPv4Valid("198.18.0.0"_ctv) &&
                   !mothershipTestClusterPublicIngressSourcePreservingIPv4Valid("198.18.1.0"_ctv) &&
                   !mothershipTestClusterPublicIngressSourcePreservingIPv4Valid("198.18.1.255"_ctv),
               "test_public_ingress_source_accepts_only_canonical_test_host");
  {
    MothershipProdigyClusterRecordV9 written = {}, read = {};
    written.fakePublicIngressSourcePreservingIPv4.assign("198.18.0.2"_ctv);
    String bytes = {};
    suite.expect(BitseryEngine::serialize(bytes, written) && BitseryEngine::deserializeSafe(bytes, read) &&
                     read.fakePublicIngressSourcePreservingIPv4.equals("198.18.0.2"_ctv),
                 "test_public_ingress_source_v9_tail_round_trip");
    read.fakePublicIngressSourcePreservingIPv4.assign("198.19.0.2"_ctv);
    suite.expect(!mothershipTestClusterPublicIngressSourcePreservingIPv4Valid(read.fakePublicIngressSourcePreservingIPv4),
                 "test_public_ingress_source_rejects_invalid_v9_tail");
  }

  {
    // The local membership desired-spec digest is persisted in cleanup
    // records, so its bytes are pinned: the fixed shape must hash exactly as
    // the V5 record it replaces did.
    MothershipProdigyCluster desired = {};
    desired.name.assign("digest-shape"_ctv);
    desired.clusterUUID = (uint128_t(0x1234) << 64) | 0x5678;
    desired.deploymentMode = MothershipClusterDeploymentMode::local;
    desired.internalTransportProfile = MothershipInternalTransportProfile::aegisX25519V1;
    desired.lastRefreshMs = 99;
    desired.lastRefreshFailure.assign("observation"_ctv);
    for (uint32_t index = 0; index < 2; ++index)
    {
      MothershipProdigyClusterMachine& machine = desired.machines.emplace_back();
      machine.uuid = uint128_t(0xa0 + index);
      machine.rackUUID = 7 + index;
    }
    String digest = {}, failure = {};
    const bool hashed = mothershipLocalMembershipDesiredSpecDigest(desired, digest, failure);
    MothershipProdigyClusterRecordV5 v5 = {};
    v5.cluster = desired;
    v5.cluster.topology = {};
    v5.cluster.lastRefreshMs = 0;
    v5.cluster.lastRefreshFailure.clear();
    v5.internalTransportProfile = desired.internalTransportProfile;
    for (const auto& machine : desired.machines)
    {
      v5.adoptedMachineUUIDs.push_back(machine.uuid);
      v5.adoptedMachineRackUUIDs.push_back(machine.rackUUID);
    }
    String v5Bytes = {}, v5Digest = {};
    BitseryEngine::serialize(v5Bytes, v5);
    prodigyComputeSHA256Hex(v5Bytes.data(), v5Bytes.size(), v5Digest);
    basics_log("local_membership_digest=%.*s\n", int(digest.size()), reinterpret_cast<const char *>(digest.data()));
    suite.expect(hashed && digest.size() == 64 && digest.equals(v5Digest),
                 "local_membership_digest_shape_hashes_as_the_v5_record");
  }

  std::string scratchPath = prodigyTestScratchTemplate("prodigy-mothership-registry-XXXXXX"); char *scratch = scratchPath.data();
  char *created = mkdtemp(scratch);
  suite.expect(created != nullptr, "mkdtemp_created");
  if (created == nullptr)
  {
    return EXIT_FAILURE;
  }

  String dbPath;
  dbPath.assign(created);
  testPlanBoundRecoveryRegressions(suite, dbPath);
  MothershipProdigyCluster local = {};
  local.name = "local-alpha"_ctv;
  local.deploymentMode = MothershipClusterDeploymentMode::local;
  local.controls.push_back(MothershipProdigyClusterControl {
      .kind = MothershipClusterControlKind::unixSocket,
      .path = "/tmp/prodigy-alpha.sock"_ctv});
  appendClusterMachineConfig(local, MachineConfig {
                                        .kind = MachineConfig::MachineKind::bareMetal,
                                        .slug = "local-dev"_ctv,
                                        .nLogicalCores = 8,
                                        .nMemoryMB = 16'384,
                                        .nStorageMB = 131'072});
  local.bgp.specified = true;
  local.desiredEnvironment = ProdigyEnvironmentKind::dev;
  local.lastRefreshMs = 42;
  local.lastRefreshFailure = "connection refused"_ctv;

  MothershipProdigyCluster storedLocal = local;
  storedLocal.architecture = prodigyCurrentBuildMachineArchitecture();

  MothershipProdigyCluster localAdopted = {};
  localAdopted.name = "local-homelab"_ctv;
  localAdopted.deploymentMode = MothershipClusterDeploymentMode::local;
  localAdopted.includeLocalMachine = false;
  localAdopted.controls.push_back(MothershipProdigyClusterControl {
      .kind = MothershipClusterControlKind::unixSocket,
      .path = "/run/prodigy/local-homelab.sock"_ctv});
  appendClusterMachineConfig(localAdopted, MachineConfig {
                                               .kind = MachineConfig::MachineKind::bareMetal,
                                               .slug = "homelab-brain"_ctv,
                                               .nLogicalCores = 16,
                                               .nMemoryMB = 65'536,
                                               .nStorageMB = 524'288});
  appendClusterMachineConfig(localAdopted, MachineConfig {
                                               .kind = MachineConfig::MachineKind::vm,
                                               .slug = "homelab-worker"_ctv,
                                               .nLogicalCores = 8,
                                               .nMemoryMB = 32'768,
                                               .nStorageMB = 262'144});
  localAdopted.nBrains = 2;
  localAdopted.sharedCPUOvercommitPermille = 1500;
  localAdopted.machineReservedResources = prodigySmokeMachineReservedResources;
  localAdopted.bootstrapSshPrivateKeyPath = "/root/.ssh/homelab"_ctv;
  localAdopted.bgp.specified = true;
  localAdopted.bgp.config.enabled = true;
  localAdopted.bgp.config.ourBGPID = inet_addr("192.168.10.11");
  localAdopted.bgp.config.community = (uint32_t(64'512) << 16) | 321u;
  localAdopted.bgp.config.nextHop4 = IPAddress("192.168.10.1", false);
  localAdopted.bgp.config.nextHop6 = IPAddress("2001:db8:10::1", true);
  localAdopted.bgp.config.peers.push_back(makeEnvironmentBGPPeer("169.254.1.1", "192.168.10.11", 64'512, "homelab-md5-v4", 2));
  localAdopted.bgp.config.peers.push_back(makeEnvironmentBGPPeer("2001:19f0:ffff::1", "2001:db8:10::11", 64'512, "homelab-md5-v6", 2));
  localAdopted.desiredEnvironment = ProdigyEnvironmentKind::dev;
  localAdopted.machines.push_back(MothershipProdigyClusterMachine {
      .source = MothershipClusterMachineSource::adopted,
      .backing = ClusterMachineBacking::owned,
      .kind = MachineConfig::MachineKind::bareMetal,
      .lifetime = MachineLifetime::owned,
      .isBrain = true,
      .ssh = makeMachineSSH("192.168.10.11"_ctv, 0),
      .addresses = makeMachineAddresses("192.168.10.11"_ctv),
      .ownership = ClusterMachineOwnership {
          .mode = ClusterMachineOwnershipMode::wholeMachine}});
  localAdopted.machines.push_back(MothershipProdigyClusterMachine {
      .source = MothershipClusterMachineSource::adopted,
      .backing = ClusterMachineBacking::owned,
      .kind = MachineConfig::MachineKind::bareMetal,
      .lifetime = MachineLifetime::owned,
      .isBrain = true,
      .ssh = makeMachineSSH("192.168.10.12"_ctv, 2222, "ops"_ctv, "/tmp/homelab-b"_ctv),
      .addresses = makeMachineAddresses("192.168.10.12"_ctv),
      .ownership = ClusterMachineOwnership {
          .mode = ClusterMachineOwnershipMode::wholeMachine}});
  localAdopted.machines.push_back(MothershipProdigyClusterMachine {
      .source = MothershipClusterMachineSource::adopted,
      .backing = ClusterMachineBacking::owned,
      .kind = MachineConfig::MachineKind::vm,
      .lifetime = MachineLifetime::owned,
      .isBrain = false,
      .ssh = makeMachineSSH("192.168.10.13"_ctv, 0),
      .addresses = makeMachineAddresses("192.168.10.13"_ctv),
      .ownership = ClusterMachineOwnership {
                                            .mode = ClusterMachineOwnershipMode::percentages,
                                            .nLogicalCoresBasisPoints = 5000,
                                            .nMemoryBasisPoints = 5000,
                                            .nStorageBasisPoints = 5000}
  });

  localAdopted.machines[0].rackUUID = 101;
  localAdopted.machines[1].rackUUID = 202;
  localAdopted.machines[2].rackUUID = 303;
  localAdopted.machines[1].uuid = (uint128_t(0x5a02) << 64) | uint128_t(0x5a03);
  assignFixtureBootstrapSSHKeyPackage(localAdopted);

  MothershipProdigyCluster storedLocalAdopted = localAdopted;
  storedLocalAdopted.architecture = prodigyCurrentBuildMachineArchitecture();
  storedLocalAdopted.bootstrapSshUser = defaultMothershipClusterSSHUser();
  storedLocalAdopted.remoteProdigyPath = defaultMothershipRemoteProdigyPath();
  storedLocalAdopted.machines[0].ssh.port = 22;
  storedLocalAdopted.machines[0].ssh.user = defaultMothershipClusterSSHUser();
  storedLocalAdopted.machines[0].ssh.privateKeyPath = localAdopted.bootstrapSshPrivateKeyPath;
  storedLocalAdopted.machines[2].ssh.port = 22;
  storedLocalAdopted.machines[2].ssh.user = defaultMothershipClusterSSHUser();
  storedLocalAdopted.machines[2].ssh.privateKeyPath = localAdopted.bootstrapSshPrivateKeyPath;

  {
    // Generated by the unmodified f2f7f2d8 registry serializer in the verified
    // seed guest. Keep this literal V2 record independent from the V4 writer.
    static constexpr uint8_t legacyV2Record[] = {
        0x50, 0x52, 0x4f, 0x44, 0x49, 0x47, 0x59, 0x2d, 0x4d, 0x4f, 0x54, 0x48,
        0x45, 0x52, 0x53, 0x48, 0x49, 0x50, 0x2d, 0x43, 0x4c, 0x55, 0x53, 0x54,
        0x45, 0x52, 0x0a, 0x76, 0x65, 0x72, 0x73, 0x69, 0x6f, 0x6e, 0x3d, 0x32,
        0x0a, 0x0a, 0x1b, 0x6c, 0x65, 0x67, 0x61, 0x63, 0x79, 0x2d, 0x76, 0x32,
        0x2d, 0x61, 0x64, 0x6f, 0x70, 0x74, 0x65, 0x64, 0x2d, 0x72, 0x61, 0x63,
        0x6b, 0x2d, 0x7a, 0x65, 0x72, 0x6f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x01, 0xb4, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x03, 0x01, 0x00, 0x0a, 0x31, 0x39,
        0x32, 0x2e, 0x30, 0x2e, 0x32, 0x2e, 0x31, 0x30, 0x16, 0x00, 0x04, 0x72,
        0x6f, 0x6f, 0x74, 0x00, 0x00, 0x01, 0x0a, 0x31, 0x39, 0x32, 0x2e, 0x30,
        0x2e, 0x32, 0x2e, 0x31, 0x30, 0x18, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe8, 0x03, 0x02, 0x00, 0x00,
        0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00,
        0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    };
    constexpr auto legacyName = "legacy-v2-adopted-rack-zero"_ctv;
    String legacyRecord = {};
    legacyRecord.append(legacyV2Record, sizeof(legacyV2Record));

    String legacyDbPath = {};
    legacyDbPath.snprintf<"{}/legacy-v2"_ctv>(dbPath);
    String failure = {};
    {
      TidesDB legacyDatabase(legacyDbPath);
      bool wroteLegacyFixture = legacyDatabase.write("clusters"_ctv, legacyName, legacyRecord, &failure);
      suite.expect(wroteLegacyFixture, "rack_v2_fixture_written");
      suite.expect(failure.size() == 0, "rack_v2_fixture_write_no_failure");
    }

    MothershipClusterRegistry legacyRegistry(legacyDbPath);
    MothershipProdigyCluster loadedLegacyFixture = {};
    loadedLegacyFixture.machines.push_back(MothershipProdigyClusterMachine {.rackUUID = 77});
    bool loadedLegacyFixtureOK = legacyRegistry.getCluster(legacyName, loadedLegacyFixture, &failure);
    suite.expect(loadedLegacyFixtureOK, "rack_v2_fixture_decodes");
    suite.expect(loadedLegacyFixture.machines.size() == 1, "rack_v2_fixture_machine_count");
    if (loadedLegacyFixture.machines.size() == 1)
    {
      suite.expect(loadedLegacyFixture.machines[0].rackUUID == 0, "rack_v2_fixture_defaults_zero");
      suite.expect(loadedLegacyFixture.machines[0].uuid == 0, "adopted_uuid_v2_fixture_defaults_zero");
    }
  }

  MothershipProdigyCluster remoteCreated = {};
  remoteCreated.name = "managed-aws"_ctv;
  remoteCreated.deploymentMode = MothershipClusterDeploymentMode::remote;
  remoteCreated.provider = MothershipClusterProvider::aws;
  remoteCreated.providerCredentialName = "aws-prod"_ctv;
  remoteCreated.providerScope = "acct-prod/us-east-1"_ctv;
  remoteCreated.dnsProvider = MothershipClusterProvider::cloudflare;
  remoteCreated.dnsProviderCredentialName = "cloudflare-prod"_ctv;
  remoteCreated.acme.accountEmail = "ops@example.com"_ctv;
  remoteCreated.acme.termsAgreed = true;
  remoteCreated.aws.instanceProfileName = "prodigy-controller-profile"_ctv;
  remoteCreated.controls.push_back(MothershipProdigyClusterControl {
      .kind = MothershipClusterControlKind::unixSocket,
      .path = "/run/prodigy/managed-aws.sock"_ctv});
  appendClusterMachineConfig(remoteCreated, MachineConfig {
                                                .kind = MachineConfig::MachineKind::vm,
                                                .slug = "aws-brain-vm"_ctv,
                                                .vmImageURI = "ami://aws-brain"_ctv,
                                                .nLogicalCores = 4,
                                                .nMemoryMB = 16'384,
                                                .nStorageMB = 131'072});
  appendClusterMachineConfig(remoteCreated, MachineConfig {
                                                .kind = MachineConfig::MachineKind::bareMetal,
                                                .slug = "aws-brain-metal"_ctv,
                                                .nLogicalCores = 32,
                                                .nMemoryMB = 131'072,
                                                .nStorageMB = 1'048'576});
  remoteCreated.nBrains = 3;
  appendMachineSchema(remoteCreated, MothershipProdigyClusterMachineSchema {
                                         .schema = "aws-brain-vm"_ctv,
                                         .kind = MachineConfig::MachineKind::vm,
                                         .lifetime = MachineLifetime::ondemand,
                                         .providerMachineType = "c7i.large"_ctv,
                                         .budget = 2});
  appendMachineSchema(remoteCreated, MothershipProdigyClusterMachineSchema {
                                         .schema = "aws-brain-metal"_ctv,
                                         .kind = MachineConfig::MachineKind::bareMetal,
                                         .lifetime = MachineLifetime::reserved,
                                         .providerMachineType = "i3.metal"_ctv,
                                         .budget = 1});
  setRemoteClusterArchitecture(remoteCreated, MachineCpuArchitecture::x86_64);
  remoteCreated.bootstrapSshPrivateKeyPath = prodigyTestBootstrapSeedSSHPrivateKeyPath();
  assignFixtureBootstrapSSHKeyPackage(remoteCreated);
  remoteCreated.desiredEnvironment = ProdigyEnvironmentKind::aws;
  remoteCreated.lastRefreshMs = 123'456'789;

  MothershipProdigyCluster storedRemoteCreated = remoteCreated;
  storedRemoteCreated.includeLocalMachine = false;
  storedRemoteCreated.bootstrapSshUser = defaultMothershipClusterSSHUser();
  storedRemoteCreated.remoteProdigyPath = defaultMothershipRemoteProdigyPath();
  storedRemoteCreated.acme.certbotInstall = "bundle"_ctv;
  storedRemoteCreated.acme.certbotPath = "/opt/prodigy/certbot/bin/certbot"_ctv;
  storedRemoteCreated.acme.certbotVersion = "5.6.0"_ctv;

  MothershipProdigyCluster remoteAdopted = {};
  remoteAdopted.name = "adopted-gcp"_ctv;
  remoteAdopted.deploymentMode = MothershipClusterDeploymentMode::remote;
  remoteAdopted.provider = MothershipClusterProvider::gcp;
  remoteAdopted.providerCredentialName = "gcp-prod"_ctv;
  remoteAdopted.providerScope = "projects/prod-cluster"_ctv;
  remoteAdopted.controls.push_back(MothershipProdigyClusterControl {
      .kind = MothershipClusterControlKind::unixSocket,
      .path = "/run/prodigy/adopted-gcp.sock"_ctv});
  appendClusterMachineConfig(remoteAdopted, MachineConfig {
                                                .kind = MachineConfig::MachineKind::vm,
                                                .slug = "gcp-brain"_ctv,
                                                .vmImageURI = "projects/prod/global/images/brain"_ctv,
                                                .gcpInstanceTemplate = "brain-template"_ctv,
                                                .gcpInstanceTemplateSpot = "brain-template-spot"_ctv,
                                                .nLogicalCores = 4,
                                                .nMemoryMB = 16'384,
                                                .nStorageMB = 131'072});
  appendMachineSchema(remoteAdopted, MothershipProdigyClusterMachineSchema {
                                         .schema = "gcp-brain"_ctv,
                                         .kind = MachineConfig::MachineKind::vm,
                                         .lifetime = MachineLifetime::reserved,
                                         .providerMachineType = "n2-standard-4"_ctv});
  setRemoteClusterArchitecture(remoteAdopted, MachineCpuArchitecture::x86_64);
  remoteAdopted.nBrains = 2;
  remoteAdopted.bootstrapSshPrivateKeyPath = "/root/.ssh/adopted"_ctv;
  assignFixtureBootstrapSSHKeyPackage(remoteAdopted);
  remoteAdopted.desiredEnvironment = ProdigyEnvironmentKind::gcp;
  remoteAdopted.machines.push_back(MothershipProdigyClusterMachine {
      .source = MothershipClusterMachineSource::adopted,
      .backing = ClusterMachineBacking::cloud,
      .kind = MachineConfig::MachineKind::vm,
      .lifetime = MachineLifetime::reserved,
      .isBrain = true,
      .cloud = ClusterMachineCloud {
                                    .schema = "gcp-brain"_ctv,
                                    .providerMachineType = "n2-standard-4"_ctv,
                                    .cloudID = "789654123000111"_ctv},
      .ssh = makeMachineSSH("35.1.2.3"_ctv, 0),
      .addresses = makeMachineAddresses("10.0.0.2"_ctv, "35.1.2.3"_ctv),
      .ownership = ClusterMachineOwnership {.mode = ClusterMachineOwnershipMode::wholeMachine}
  });
  remoteAdopted.machines.push_back(MothershipProdigyClusterMachine {
      .source = MothershipClusterMachineSource::adopted,
      .backing = ClusterMachineBacking::cloud,
      .kind = MachineConfig::MachineKind::vm,
      .lifetime = MachineLifetime::reserved,
      .isBrain = true,
      .cloud = ClusterMachineCloud {
                                    .schema = "gcp-brain"_ctv,
                                    .providerMachineType = "n2-standard-4"_ctv,
                                    .cloudID = "789654123000222"_ctv},
      .ssh = makeMachineSSH("35.1.2.4"_ctv, 2202, "ubuntu"_ctv, "/tmp/adopted-b"_ctv),
      .addresses = makeMachineAddresses("10.0.0.3"_ctv, "35.1.2.4"_ctv),
      .ownership = ClusterMachineOwnership {.mode = ClusterMachineOwnershipMode::hardCaps, .nLogicalCoresCap = 2, .nMemoryMBCap = 4096, .nStorageMBCap = 8192}
  });

  MothershipProdigyCluster storedRemoteAdopted = remoteAdopted;
  storedRemoteAdopted.includeLocalMachine = false;
  storedRemoteAdopted.bootstrapSshUser = defaultMothershipClusterSSHUser();
  storedRemoteAdopted.remoteProdigyPath = defaultMothershipRemoteProdigyPath();
  storedRemoteAdopted.machines[0].ssh.port = 22;
  storedRemoteAdopted.machines[0].ssh.user = defaultMothershipClusterSSHUser();
  storedRemoteAdopted.machines[0].ssh.privateKeyPath = remoteAdopted.bootstrapSshPrivateKeyPath;

  MothershipProdigyCluster remoteManagedGcp = {};
  remoteManagedGcp.name = "managed-gcp"_ctv;
  remoteManagedGcp.deploymentMode = MothershipClusterDeploymentMode::remote;
  remoteManagedGcp.provider = MothershipClusterProvider::gcp;
  remoteManagedGcp.providerCredentialName = "gcp-prod"_ctv;
  remoteManagedGcp.providerScope = "projects/prod-cluster/zones/us-central1-a"_ctv;
  remoteManagedGcp.controls.push_back(MothershipProdigyClusterControl {
      .kind = MothershipClusterControlKind::unixSocket,
      .path = "/run/prodigy/managed-gcp.sock"_ctv});
  remoteManagedGcp.gcp.serviceAccountEmail = "prodigy-brain@prod-cluster.iam.gserviceaccount.com"_ctv;
  appendMachineSchema(remoteManagedGcp, MothershipProdigyClusterMachineSchema {
                                            .schema = "gcp-brain-vm"_ctv,
                                            .kind = MachineConfig::MachineKind::vm,
                                            .lifetime = MachineLifetime::ondemand,
                                            .vmImageURI = "projects/prod-cluster/global/images/prodigy-brain"_ctv,
                                            .providerMachineType = "e2-medium"_ctv,
                                            .budget = 3});
  appendMachineSchema(remoteManagedGcp, MothershipProdigyClusterMachineSchema {
                                            .schema = "gcp-worker-vm"_ctv,
                                            .kind = MachineConfig::MachineKind::vm,
                                            .lifetime = MachineLifetime::spot,
                                            .vmImageURI = "projects/prod-cluster/global/images/prodigy-worker"_ctv,
                                            .providerMachineType = "e2-medium"_ctv,
                                            .budget = 2});
  setRemoteClusterArchitecture(remoteManagedGcp, MachineCpuArchitecture::x86_64);
  remoteManagedGcp.nBrains = 3;
  remoteManagedGcp.bootstrapSshPrivateKeyPath = prodigyTestBootstrapSeedSSHPrivateKeyPath();
  assignFixtureBootstrapSSHKeyPackage(remoteManagedGcp);
  remoteManagedGcp.desiredEnvironment = ProdigyEnvironmentKind::gcp;

  MothershipProdigyCluster storedRemoteManagedGcp = remoteManagedGcp;
  storedRemoteManagedGcp.includeLocalMachine = false;
  storedRemoteManagedGcp.bootstrapSshUser = defaultMothershipClusterSSHUser();
  storedRemoteManagedGcp.remoteProdigyPath = defaultMothershipRemoteProdigyPath();
  storedRemoteManagedGcp.gcp.network = "global/networks/default"_ctv;

  MothershipProdigyCluster remoteMixed = {};
  remoteMixed.name = "hybrid-azure"_ctv;
  remoteMixed.deploymentMode = MothershipClusterDeploymentMode::remote;
  remoteMixed.provider = MothershipClusterProvider::azure;
  remoteMixed.providerCredentialName = "azure-prod"_ctv;
  remoteMixed.providerScope = "subscriptions/sub-prod/resourceGroups/rg-prod/locations/westus"_ctv;
  remoteMixed.controls.push_back(MothershipProdigyClusterControl {
      .kind = MothershipClusterControlKind::unixSocket,
      .path = "/run/prodigy/hybrid-azure.sock"_ctv});
  appendClusterMachineConfig(remoteMixed, MachineConfig {
                                              .kind = MachineConfig::MachineKind::vm,
                                              .slug = "azure-brain-vm"_ctv,
                                              .vmImageURI = "image://azure-brain"_ctv,
                                              .nLogicalCores = 4,
                                              .nMemoryMB = 16'384,
                                              .nStorageMB = 131'072});
  appendClusterMachineConfig(remoteMixed, MachineConfig {
                                              .kind = MachineConfig::MachineKind::vm,
                                              .slug = "azure-worker-vm"_ctv,
                                              .vmImageURI = "image://azure-worker"_ctv,
                                              .nLogicalCores = 4,
                                              .nMemoryMB = 8192,
                                              .nStorageMB = 65'536});
  remoteMixed.nBrains = 3;
  remoteMixed.bootstrapSshPrivateKeyPath = "/root/.ssh/hybrid"_ctv;
  assignFixtureBootstrapSSHKeyPackage(remoteMixed);
  remoteMixed.machines.push_back(MothershipProdigyClusterMachine {
      .source = MothershipClusterMachineSource::adopted,
      .backing = ClusterMachineBacking::cloud,
      .kind = MachineConfig::MachineKind::vm,
      .lifetime = MachineLifetime::reserved,
      .isBrain = true,
      .cloud = ClusterMachineCloud {
                                    .schema = "azure-brain-vm"_ctv,
                                    .providerMachineType = "Standard_D4s_v5"_ctv,
                                    .cloudID = "874563210000111"_ctv},
      .ssh = makeMachineSSH("203.0.113.44"_ctv, 22, "azureuser"_ctv, "/root/.ssh/hybrid"_ctv),
      .addresses = makeMachineAddresses("10.1.0.4"_ctv, "203.0.113.44"_ctv),
      .ownership = ClusterMachineOwnership {.mode = ClusterMachineOwnershipMode::wholeMachine}
  });
  appendMachineSchema(remoteMixed, MothershipProdigyClusterMachineSchema {
                                       .schema = "azure-brain-vm"_ctv,
                                       .kind = MachineConfig::MachineKind::vm,
                                       .lifetime = MachineLifetime::ondemand,
                                       .providerMachineType = "Standard_D4s_v5"_ctv,
                                       .budget = 3});
  appendMachineSchema(remoteMixed, MothershipProdigyClusterMachineSchema {
                                       .schema = "azure-worker-vm"_ctv,
                                       .kind = MachineConfig::MachineKind::vm,
                                       .lifetime = MachineLifetime::ondemand,
                                       .providerMachineType = "Standard_D2s_v5"_ctv,
                                       .budget = 2});
  setRemoteClusterArchitecture(remoteMixed, MachineCpuArchitecture::x86_64);

  MothershipProdigyCluster storedRemoteMixed = remoteMixed;
  storedRemoteMixed.includeLocalMachine = false;
  storedRemoteMixed.bootstrapSshUser = defaultMothershipClusterSSHUser();
  storedRemoteMixed.remoteProdigyPath = defaultMothershipRemoteProdigyPath();

  MothershipProdigyCluster testLocal = {};
  testLocal.name = "test-local"_ctv;
  testLocal.deploymentMode = MothershipClusterDeploymentMode::test;
  testLocal.nBrains = 2;
  testLocal.test.specified = true;
  testLocal.test.machineCount = 3;
  testLocal.test.storageDeviceCount = 2;
  testLocal.test.storageDeviceMB = 768;
  testLocal.test.brainBootstrapFamily = MothershipClusterTestBootstrapFamily::private6;
  testLocal.test.enableFakeIpv4Boundary = false;
  testLocal.sharedCPUOvercommitPermille = 1250;
  testLocal.bgp.specified = true;
  testLocal.bgp.config.enabled = false;
  testLocal.desiredEnvironment = ProdigyEnvironmentKind::dev;

  MothershipProdigyCluster storedTestLocal = testLocal;
  storedTestLocal.architecture = prodigyCurrentBuildMachineArchitecture();
  storedTestLocal.includeLocalMachine = false;
  mothershipResolveTestClusterControlRecord(storedTestLocal.controls, storedTestLocal);


  MothershipProdigyCluster invalidLocalProvider = local;
  invalidLocalProvider.name = "local-invalid"_ctv;
  invalidLocalProvider.provider = MothershipClusterProvider::aws;

  MothershipProdigyCluster invalidLocalAdoptedProvider = localAdopted;
  invalidLocalAdoptedProvider.name = "local-adopted-provider-invalid"_ctv;
  invalidLocalAdoptedProvider.provider = MothershipClusterProvider::aws;

  MothershipProdigyCluster invalidLocalAdoptedMissingMachines = localAdopted;
  invalidLocalAdoptedMissingMachines.name = "local-adopted-missing-machines"_ctv;
  invalidLocalAdoptedMissingMachines.machines.clear();

  MothershipProdigyCluster invalidLocalAdoptedBootstrapUser = localAdopted;
  invalidLocalAdoptedBootstrapUser.name = "local-adopted-bootstrap-user-invalid"_ctv;
  invalidLocalAdoptedBootstrapUser.bootstrapSshUser = "ubuntu"_ctv;

  MothershipProdigyCluster invalidLocalAdoptedCapacity = localAdopted;
  invalidLocalAdoptedCapacity.name = "local-adopted-capacity"_ctv;
  invalidLocalAdoptedCapacity.nBrains = 4;

  MothershipProdigyCluster invalidRemoteMissingCredential = {};
  invalidRemoteMissingCredential.name = "remote-missing-credential"_ctv;
  invalidRemoteMissingCredential.deploymentMode = MothershipClusterDeploymentMode::remote;
  invalidRemoteMissingCredential.provider = MothershipClusterProvider::aws;
  invalidRemoteMissingCredential.controls.push_back(MothershipProdigyClusterControl {
      .kind = MothershipClusterControlKind::unixSocket,
      .path = "/run/prodigy/missing-api.sock"_ctv});
  appendClusterMachineConfig(invalidRemoteMissingCredential, MachineConfig {
                                                                 .kind = MachineConfig::MachineKind::vm,
                                                                 .slug = "aws-brain-vm"_ctv,
                                                                 .vmImageURI = "ami://aws-brain"_ctv,
                                                                 .nLogicalCores = 4,
                                                                 .nMemoryMB = 16'384,
                                                                 .nStorageMB = 131'072});
  invalidRemoteMissingCredential.nBrains = 1;
  appendMachineSchema(invalidRemoteMissingCredential, MothershipProdigyClusterMachineSchema {
                                                          .schema = "aws-brain-vm"_ctv,
                                                          .kind = MachineConfig::MachineKind::vm,
                                                          .lifetime = MachineLifetime::reserved,
                                                          .providerMachineType = "c7i.large"_ctv,
                                                          .budget = 1});
  setRemoteClusterArchitecture(invalidRemoteMissingCredential, MachineCpuArchitecture::x86_64);
  invalidRemoteMissingCredential.bootstrapSshPrivateKeyPath = prodigyTestBootstrapSeedSSHPrivateKeyPath();
  invalidRemoteMissingCredential.desiredEnvironment = ProdigyEnvironmentKind::aws;

  MothershipProdigyCluster invalidRemoteBootstrapUser = remoteCreated;
  invalidRemoteBootstrapUser.name = "remote-bootstrap-user-invalid"_ctv;
  invalidRemoteBootstrapUser.bootstrapSshUser = "ubuntu"_ctv;

  MothershipProdigyCluster invalidRemoteMissingShape = remoteCreated;
  invalidRemoteMissingShape.name = "remote-missing-shape"_ctv;
  invalidRemoteMissingShape.machines.clear();
  invalidRemoteMissingShape.machineSchemas.clear();

  MothershipProdigyCluster invalidRemoteMissingPropagation = remoteCreated;
  invalidRemoteMissingPropagation.name = "remote-missing-instance-profile"_ctv;
  invalidRemoteMissingPropagation.aws.instanceProfileName.reset();

  MothershipProdigyCluster invalidRemoteMissingProviderMachineType = remoteCreated;
  invalidRemoteMissingProviderMachineType.name = "remote-missing-provider-machine-type"_ctv;
  if (invalidRemoteMissingProviderMachineType.machineSchemas.size() > 0)
  {
    invalidRemoteMissingProviderMachineType.machineSchemas[0].providerMachineType.reset();
  }

  MothershipProdigyCluster invalidRemoteAwsPropagation = remoteCreated;
  invalidRemoteAwsPropagation.name = "managed-aws-propagation-invalid"_ctv;
  invalidRemoteAwsPropagation.propagateProviderCredentialToProdigy = true;

  MothershipProdigyCluster invalidRemoteGcpMissingServiceAccount = remoteManagedGcp;
  invalidRemoteGcpMissingServiceAccount.name = "managed-gcp-missing-service-account"_ctv;
  invalidRemoteGcpMissingServiceAccount.gcp.serviceAccountEmail.reset();

  MothershipProdigyCluster invalidRemoteGcpPropagation = remoteManagedGcp;
  invalidRemoteGcpPropagation.name = "managed-gcp-propagation-invalid"_ctv;
  invalidRemoteGcpPropagation.propagateProviderCredentialToProdigy = true;

  MothershipProdigyCluster invalidRemoteGcpSharedTemplate = remoteManagedGcp;
  invalidRemoteGcpSharedTemplate.name = "managed-gcp-shared-template-invalid"_ctv;
  invalidRemoteGcpSharedTemplate.machineSchemas[0].gcpInstanceTemplate = "shared-template"_ctv;
  invalidRemoteGcpSharedTemplate.machineSchemas[1].gcpInstanceTemplateSpot = "shared-template"_ctv;

  MothershipProdigyCluster invalidNonGcpWithGcpConfig = remoteCreated;
  invalidNonGcpWithGcpConfig.name = "managed-aws-with-gcp-config"_ctv;
  invalidNonGcpWithGcpConfig.gcp.serviceAccountEmail = "prodigy-brain@prod-cluster.iam.gserviceaccount.com"_ctv;

  MothershipProdigyCluster invalidRemoteOwnedLifetime = remoteCreated;
  invalidRemoteOwnedLifetime.name = "remote-owned-lifetime"_ctv;
  invalidRemoteOwnedLifetime.machineSchemas[1].lifetime = MachineLifetime::owned;

  MothershipProdigyCluster invalidRemoteBGP = remoteCreated;
  invalidRemoteBGP.name = "remote-bgp-invalid"_ctv;
  invalidRemoteBGP.bgp = localAdopted.bgp;

  MothershipProdigyCluster invalidACMENoDNS = remoteManagedGcp;
  invalidACMENoDNS.name = "remote-acme-no-dns"_ctv;
  invalidACMENoDNS.acme.accountEmail = "ops@example.com"_ctv;
  invalidACMENoDNS.acme.termsAgreed = true;

  MothershipProdigyCluster invalidACMENoTerms = remoteCreated;
  invalidACMENoTerms.name = "remote-acme-no-terms"_ctv;
  invalidACMENoTerms.acme.termsAgreed = false;

  MothershipProdigyCluster invalidACMESystemCertbot = remoteCreated;
  invalidACMESystemCertbot.name = "remote-acme-system-certbot"_ctv;
  invalidACMESystemCertbot.acme.certbotInstall = "system"_ctv;

  MothershipProdigyCluster remoteVultrBGP = remoteCreated;
  remoteVultrBGP.name = "remote-vultr-bgp"_ctv;
  remoteVultrBGP.provider = MothershipClusterProvider::vultr;
  remoteVultrBGP.providerCredentialName = "vultr-prod"_ctv;
  remoteVultrBGP.providerScope = "ewr"_ctv;
  remoteVultrBGP.aws = {};
  remoteVultrBGP.propagateProviderCredentialToProdigy = true;
  remoteVultrBGP.providerManagedBGP = true;
  remoteVultrBGP.bgpAuthorizedOriginPrefixes.push_back(IPPrefix("2602:fac0::", true, 40));
  remoteVultrBGP.desiredEnvironment = ProdigyEnvironmentKind::vultr;
  remoteVultrBGP.lastRefreshMs = 0;

  suite.expect(mothershipClusterUsesProviderManagedBGP(remoteVultrBGP),
               "remote_vultr_provider_managed_bgp_marker_recognized");

  MothershipProdigyCluster omittedVultrBGP = remoteVultrBGP;
  omittedVultrBGP.providerManagedBGP = false;
  suite.expect(!mothershipClusterUsesProviderManagedBGP(omittedVultrBGP),
               "remote_vultr_provider_managed_bgp_requires_explicit_marker");

  MothershipProdigyCluster staticVultrBGP = remoteVultrBGP;
  staticVultrBGP.bgp = localAdopted.bgp;
  suite.expect(!mothershipClusterUsesProviderManagedBGP(staticVultrBGP),
               "remote_vultr_provider_managed_bgp_rejects_static_field");

  MothershipProdigyCluster unsupportedProviderBGP = remoteVultrBGP;
  unsupportedProviderBGP.provider = MothershipClusterProvider::aws;
  suite.expect(!mothershipClusterUsesProviderManagedBGP(unsupportedProviderBGP),
               "remote_provider_managed_bgp_rejects_unsupported_provider");

  MothershipProdigyCluster localVultrBGP = remoteVultrBGP;
  localVultrBGP.deploymentMode = MothershipClusterDeploymentMode::local;
  suite.expect(!mothershipClusterUsesProviderManagedBGP(localVultrBGP),
               "local_vultr_provider_managed_bgp_not_recognized");

  MothershipProdigyCluster unpropagatedVultrBGP = remoteVultrBGP;
  unpropagatedVultrBGP.propagateProviderCredentialToProdigy = false;
  suite.expect(!mothershipClusterUsesProviderManagedBGP(unpropagatedVultrBGP),
               "remote_vultr_provider_managed_bgp_requires_propagation");

  MothershipProdigyCluster storedRemoteVultrBGP = remoteVultrBGP;
  storedRemoteVultrBGP.includeLocalMachine = false;
  storedRemoteVultrBGP.bootstrapSshUser = defaultMothershipClusterSSHUser();
  storedRemoteVultrBGP.remoteProdigyPath = defaultMothershipRemoteProdigyPath();
  storedRemoteVultrBGP.acme.certbotInstall = "bundle"_ctv;
  storedRemoteVultrBGP.acme.certbotPath = "/opt/prodigy/certbot/bin/certbot"_ctv;
  storedRemoteVultrBGP.acme.certbotVersion = "5.6.0"_ctv;

  MothershipProdigyCluster invalidSharedCPUOvercommit = local;
  invalidSharedCPUOvercommit.name = "local-invalid-overcommit"_ctv;
  invalidSharedCPUOvercommit.sharedCPUOvercommitPermille = 999;

  MothershipProdigyCluster invalidOSUpdatesEnabledWithoutPolicies = local;
  invalidOSUpdatesEnabledWithoutPolicies.name = "local-os-updates-without-policies"_ctv;
  invalidOSUpdatesEnabledWithoutPolicies.osUpdatesEnabled = true;
  invalidOSUpdatesEnabledWithoutPolicies.osUpdatePolicies.clear();

  MothershipProdigyCluster invalidTestProvider = testLocal;
  invalidTestProvider.name = "test-provider-invalid"_ctv;
  invalidTestProvider.provider = MothershipClusterProvider::aws;

  MothershipProdigyCluster invalidTestControls = testLocal;
  invalidTestControls.name = "test-controls-invalid"_ctv;
  invalidTestControls.controls.push_back(MothershipProdigyClusterControl {
      .kind = MothershipClusterControlKind::unixSocket,
      .path = "/tmp/manual.sock"_ctv});

  MothershipProdigyCluster invalidTestMachineCount = testLocal;
  invalidTestMachineCount.name = "test-machine-count-invalid"_ctv;
  invalidTestMachineCount.test.machineCount = 1;

  MothershipProdigyCluster invalidTestSpareCount = testLocal;
  invalidTestSpareCount.name = "test-spare-count-invalid"_ctv;
  invalidTestSpareCount.test.spareMachineCount = 2;

  MothershipProdigyCluster invalidTestSpareCapacity = testLocal;
  invalidTestSpareCapacity.name = "test-spare-capacity-invalid"_ctv;
  invalidTestSpareCapacity.test.machineCount = 2;
  invalidTestSpareCapacity.test.spareMachineCount = 1;
  invalidTestSpareCapacity.test.storageDeviceCount = 0;

  MothershipProdigyCluster invalidNonTestWithTestConfig = local;
  invalidNonTestWithTestConfig.name = "local-with-test-config"_ctv;
  invalidNonTestWithTestConfig.test.specified = true;
  invalidNonTestWithTestConfig.test.workspaceRoot = "/tmp/not-allowed"_ctv;
  invalidNonTestWithTestConfig.test.machineCount = 1;

  MothershipProdigyCluster invalidRemoteMixedCapacity = {};
  invalidRemoteMixedCapacity.name = "remote-mixed-invalid"_ctv;
  invalidRemoteMixedCapacity.deploymentMode = MothershipClusterDeploymentMode::remote;
  invalidRemoteMixedCapacity.provider = MothershipClusterProvider::azure;
  invalidRemoteMixedCapacity.providerCredentialName = "azure-prod"_ctv;
  invalidRemoteMixedCapacity.providerScope = "subscriptions/sub-prod/resourceGroups/rg-prod/locations/westus"_ctv;
  invalidRemoteMixedCapacity.controls.push_back(MothershipProdigyClusterControl {
      .kind = MothershipClusterControlKind::unixSocket,
      .path = "/run/prodigy/hybrid-invalid.sock"_ctv});
  appendClusterMachineConfig(invalidRemoteMixedCapacity, MachineConfig {
                                                             .kind = MachineConfig::MachineKind::vm,
                                                             .slug = "azure-brain-vm"_ctv,
                                                             .vmImageURI = "image://azure-brain"_ctv,
                                                             .nLogicalCores = 4,
                                                             .nMemoryMB = 16'384,
                                                             .nStorageMB = 131'072});
  invalidRemoteMixedCapacity.nBrains = 4;
  invalidRemoteMixedCapacity.bootstrapSshPrivateKeyPath = "/root/.ssh/hybrid"_ctv;
  assignFixtureBootstrapSSHKeyPackage(invalidRemoteMixedCapacity);
  appendMachineSchema(invalidRemoteMixedCapacity, MothershipProdigyClusterMachineSchema {
                                                      .schema = "azure-brain-vm"_ctv,
                                                      .kind = MachineConfig::MachineKind::vm,
                                                      .lifetime = MachineLifetime::reserved,
                                                      .providerMachineType = "Standard_D4s_v5"_ctv,
                                                      .budget = 1});
  setRemoteClusterArchitecture(invalidRemoteMixedCapacity, MachineCpuArchitecture::x86_64);
  invalidRemoteMixedCapacity.machines.push_back(MothershipProdigyClusterMachine {
      .source = MothershipClusterMachineSource::adopted,
      .backing = ClusterMachineBacking::cloud,
      .kind = MachineConfig::MachineKind::vm,
      .lifetime = MachineLifetime::reserved,
      .isBrain = true,
      .cloud = ClusterMachineCloud {
                                    .schema = "azure-brain-vm"_ctv,
                                    .providerMachineType = "Standard_D4s_v5"_ctv,
                                    .cloudID = "874563210000111"_ctv},
      .ssh = makeMachineSSH("203.0.113.44"_ctv, 22, "azureuser"_ctv, "/root/.ssh/hybrid"_ctv),
      .addresses = makeMachineAddresses("10.1.0.4"_ctv, "203.0.113.44"_ctv),
      .ownership = ClusterMachineOwnership {.mode = ClusterMachineOwnershipMode::wholeMachine}
  });

  {
    Vector<MothershipProdigyClusterMachineSchema> machineSchemas = {};
    String schemaFailure = {};
    bool createdSchema = false;
    MothershipProdigyClusterMachineSchemaPatch patch = {};
    patch.schema = "schema-a"_ctv;
    patch.hasKind = true;
    patch.kind = MachineConfig::MachineKind::vm;
    patch.hasLifetime = true;
    patch.lifetime = MachineLifetime::reserved;
    patch.hasProviderMachineType = true;
    patch.providerMachineType = "c7i.large"_ctv;
    patch.hasRegion = true;
    patch.region = "us-east-1"_ctv;
    patch.hasZone = true;
    patch.zone = "us-east-1a"_ctv;
    patch.hasBudget = true;
    patch.budget = 3;
    suite.expect(mothershipUpsertClusterMachineSchema(machineSchemas, patch, &createdSchema, &schemaFailure), "machine_schema_upsert_create");
    suite.expect(createdSchema, "machine_schema_upsert_create_marks_created");
    suite.expect(machineSchemas.size() == 1, "machine_schema_upsert_create_size");
    suite.expect(machineSchemas[0].budget == 3, "machine_schema_upsert_create_budget");

    patch = {};
    patch.schema = "schema-a"_ctv;
    patch.hasZone = true;
    patch.zone = "us-east-1b"_ctv;
    suite.expect(mothershipUpsertClusterMachineSchema(machineSchemas, patch, &createdSchema, &schemaFailure), "machine_schema_upsert_partial");
    suite.expect(createdSchema == false, "machine_schema_upsert_partial_not_created");
    suite.expect(machineSchemas[0].zone.equals("us-east-1b"_ctv), "machine_schema_upsert_partial_zone_overwritten");
    suite.expect(machineSchemas[0].region.equals("us-east-1"_ctv), "machine_schema_upsert_partial_region_preserved");

    // A reduction below zero is an operator error, never silently clamped.
    uint32_t finalBudget = 0;
    suite.expect(!mothershipDeltaClusterMachineBudget(machineSchemas, "schema-a"_ctv, -99, &finalBudget, &schemaFailure) &&
                     schemaFailure.size() && machineSchemas[0].budget == 3,
                 "machine_schema_delta_rejects_reduction_below_zero");
    schemaFailure.clear();
    suite.expect(mothershipDeltaClusterMachineBudget(machineSchemas, "schema-a"_ctv, -3, &finalBudget, &schemaFailure), "machine_schema_delta_reduces");
    suite.expect(finalBudget == 0, "machine_schema_delta_reduces_to_zero");
    suite.expect(machineSchemas[0].budget == 0, "machine_schema_delta_updates_budget");

    bool removedSchema = false;
    suite.expect(mothershipDeleteClusterMachineSchema(machineSchemas, "schema-a"_ctv, &removedSchema, &schemaFailure), "machine_schema_delete");
    suite.expect(removedSchema, "machine_schema_delete_removed");
    suite.expect(machineSchemas.empty(), "machine_schema_delete_empty");
  }
  {
    MothershipClusterRegistry registry(dbPath);
    String failure;
    MothershipProdigyCluster createdCluster = {};

    bool createLocal = registry.createCluster(local, &createdCluster, &failure);
    if (!createLocal)
    {
      basics_log("detail create_local: %s\n", failure.c_str());
    }
    suite.expect(createLocal, "create_local");
    suite.expect(createdCluster.clusterUUID != 0, "create_local_cluster_uuid_generated");
    suite.expect(createdCluster.mothershipConnectivity.kind == MothershipConnectivityKind::ssh, "create_local_defaults_ssh_connectivity");
    storedLocal.clusterUUID = createdCluster.clusterUUID;
    storedLocal.datacenterFragment = createdCluster.datacenterFragment;
    suite.expect(equalClusters(storedLocal, createdCluster), "create_local_normalized");

    bool createRemoteCreated = registry.createCluster(remoteCreated, &createdCluster, &failure);
    if (!createRemoteCreated)
    {
      basics_log("detail create_remote_created: %s\n", failure.c_str());
    }
    suite.expect(createRemoteCreated, "create_remote_created");
    suite.expect(createdCluster.clusterUUID != 0, "create_remote_created_cluster_uuid_generated");
    storedRemoteCreated.clusterUUID = createdCluster.clusterUUID;
    storedRemoteCreated.datacenterFragment = createdCluster.datacenterFragment;
    suite.expect(equalClusters(storedRemoteCreated, createdCluster), "create_remote_created_normalized");

    bool createLocalAdopted = registry.createCluster(localAdopted, &createdCluster, &failure);
    if (!createLocalAdopted)
    {
      basics_log("detail create_local_adopted: %s\n", failure.c_str());
    }
    suite.expect(createLocalAdopted, "create_local_adopted");
    suite.expect(createdCluster.clusterUUID != 0, "create_local_adopted_cluster_uuid_generated");
    storedLocalAdopted.clusterUUID = createdCluster.clusterUUID;
    storedLocalAdopted.datacenterFragment = createdCluster.datacenterFragment;
    suite.expect(equalClusters(storedLocalAdopted, createdCluster), "create_local_adopted_normalized");

    bool createRemoteAdopted = registry.createCluster(remoteAdopted, &createdCluster, &failure);
    if (!createRemoteAdopted)
    {
      basics_log("detail create_remote_adopted: %s\n", failure.c_str());
    }
    suite.expect(createRemoteAdopted, "create_remote_adopted");
    suite.expect(createdCluster.clusterUUID != 0, "create_remote_adopted_cluster_uuid_generated");
    storedRemoteAdopted.clusterUUID = createdCluster.clusterUUID;
    storedRemoteAdopted.datacenterFragment = createdCluster.datacenterFragment;
    suite.expect(equalClusters(storedRemoteAdopted, createdCluster), "create_remote_adopted_normalized");

    bool createRemoteManagedGcp = registry.createCluster(remoteManagedGcp, &createdCluster, &failure);
    if (!createRemoteManagedGcp)
    {
      basics_log("detail create_remote_managed_gcp: %s\n", failure.c_str());
    }
    suite.expect(createRemoteManagedGcp, "create_remote_managed_gcp");
    suite.expect(createdCluster.clusterUUID != 0, "create_remote_managed_gcp_cluster_uuid_generated");
    storedRemoteManagedGcp.clusterUUID = createdCluster.clusterUUID;
    storedRemoteManagedGcp.datacenterFragment = createdCluster.datacenterFragment;
    {
      String templateBase = {};
      renderExpectedManagedGcpTemplateBase(storedRemoteManagedGcp, templateBase);
      storedRemoteManagedGcp.machineSchemas[0].gcpInstanceTemplate.snprintf<"{}-standard"_ctv>(templateBase);
      storedRemoteManagedGcp.machineSchemas[1].gcpInstanceTemplateSpot.snprintf<"{}-spot"_ctv>(templateBase);
      suite.expect(storedRemoteManagedGcp.machineSchemas[0].gcpInstanceTemplate.size() <= 63, "create_remote_managed_gcp_standard_template_length");
      suite.expect(storedRemoteManagedGcp.machineSchemas[1].gcpInstanceTemplateSpot.size() <= 63, "create_remote_managed_gcp_spot_template_length");
    }
    suite.expect(equalClusters(storedRemoteManagedGcp, createdCluster), "create_remote_managed_gcp_normalized");

    bool createRemoteMixed = registry.createCluster(remoteMixed, &createdCluster, &failure);
    if (!createRemoteMixed)
    {
      basics_log("detail create_remote_mixed: %s\n", failure.c_str());
    }
    suite.expect(createRemoteMixed, "create_remote_mixed");
    suite.expect(createdCluster.clusterUUID != 0, "create_remote_mixed_cluster_uuid_generated");
    storedRemoteMixed.clusterUUID = createdCluster.clusterUUID;
    storedRemoteMixed.datacenterFragment = createdCluster.datacenterFragment;
    storedRemoteMixed.azure.managedIdentityName.snprintf<"prodigy-{itoa}-azure-mi"_ctv>(uint64_t(storedRemoteMixed.clusterUUID));
    storedRemoteMixed.azure.managedIdentityResourceID.snprintf<
        "/subscriptions/sub-prod/resourceGroups/rg-prod/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{}"_ctv>(
        storedRemoteMixed.azure.managedIdentityName);
    suite.expect(equalClusters(storedRemoteMixed, createdCluster), "create_remote_mixed_normalized");

    bool createTestLocal = registry.createCluster(testLocal, &createdCluster, &failure);
    if (!createTestLocal)
    {
      basics_log("detail create_test_local: %s\n", failure.c_str());
    }
    suite.expect(createTestLocal, "create_test_local");
    suite.expect(createdCluster.clusterUUID != 0, "create_test_local_cluster_uuid_generated");
    storedTestLocal.clusterUUID = createdCluster.clusterUUID;
    storedTestLocal.datacenterFragment = createdCluster.datacenterFragment;
    mothershipDeriveTestClusterWorkspaceRoot(createdCluster.clusterUUID, storedTestLocal.test.workspaceRoot);
    mothershipResolveTestClusterControlRecord(storedTestLocal.controls, storedTestLocal);
    suite.expect(equalClusters(storedTestLocal, createdCluster), "create_test_local_normalized");
    {
      String expectedWorkspace = {};
      expectedWorkspace.assign("/var/lib/prodigy-test-clusters/prodigy-vdc-"_ctv);
      String clusterID = {}; clusterID.assignItoh(createdCluster.clusterUUID);
      expectedWorkspace.append(clusterID);
      suite.expect(createdCluster.test.workspaceRoot.equals(expectedWorkspace) &&
                       mothershipTestClusterWorkspaceRootOwned(createdCluster),
                   "create_test_local_derives_mothership_owned_workspace");
    }

    MothershipProdigyCluster secondTestLocal = testLocal;
    secondTestLocal.name = "test-local-second"_ctv;
    MothershipProdigyCluster storedSecondTestLocal = {};
    bool createSecondTestLocal = registry.createCluster(secondTestLocal, &storedSecondTestLocal, &failure);
    suite.expect(createSecondTestLocal, "create_second_test_local");
    suite.expect(storedSecondTestLocal.datacenterFragment != 0 &&
                     storedSecondTestLocal.datacenterFragment != storedTestLocal.datacenterFragment,
                 "create_second_test_local_allocates_distinct_network_fragment");
    String secondControlSocketPath = {};
    mothershipResolveTestClusterControlSocketPath(storedSecondTestLocal, secondControlSocketPath);
    suite.expect(secondControlSocketPath != storedTestLocal.controls[0].path,
                 "create_second_test_local_uses_distinct_provider_control_path");
    Vector<MothershipProdigyClusterControl> expectedSecondTestControls = {};
    mothershipResolveTestClusterControlRecord(expectedSecondTestControls, storedSecondTestLocal);
    suite.expect(equalControls(storedSecondTestLocal.controls, expectedSecondTestControls),
                 "create_second_test_local_persists_fragment_resolved_controls");

    {
      String globalLeaseDbPath = {};
      globalLeaseDbPath.snprintf<"{}/global-datacenter-fragments"_ctv>(dbPath);
      MothershipClusterRegistry globalLeaseRegistry(globalLeaseDbPath);
      MothershipProdigyCluster ewr = remoteCreated;
      ewr.name = "vultr-ewr"_ctv;
      ewr.providerScope = "vultr/ewr"_ctv;
      ewr.datacenterFragment = 47;
      MothershipProdigyCluster storedEwr = {};
      suite.expect(globalLeaseRegistry.createCluster(ewr, &storedEwr, &failure),
                   "global_datacenter_fragment_create_vultr_ewr");

      MothershipProdigyCluster ord = remoteCreated;
      ord.name = "vultr-ord"_ctv;
      ord.providerScope = "vultr/ord"_ctv;
      ord.datacenterFragment = 0;
      MothershipProdigyCluster storedOrd = {};
      suite.expect(globalLeaseRegistry.createCluster(ord, &storedOrd, &failure),
                   "global_datacenter_fragment_auto_allocates_vultr_ord");

      MothershipProdigyCluster lan = remoteCreated;
      lan.name = "retained-lan"_ctv;
      lan.providerScope = "retained/lan"_ctv;
      MothershipProdigyCluster storedLan = {};
      suite.expect(globalLeaseRegistry.createCluster(lan, &storedLan, &failure),
                   "global_datacenter_fragment_auto_allocates_retained_lan_default");
      suite.expect(storedEwr.datacenterFragment != 0 &&
                       storedEwr.datacenterFragment != storedOrd.datacenterFragment &&
                       storedEwr.datacenterFragment != storedLan.datacenterFragment &&
                       storedOrd.datacenterFragment != storedLan.datacenterFragment,
                   "global_datacenter_fragment_remote_sites_are_unique");

      MothershipProdigyCluster testCollision = testLocal;
      testCollision.name = "test-collides-with-ewr"_ctv;
      testCollision.datacenterFragment = storedEwr.datacenterFragment;
      suite.expect(!globalLeaseRegistry.createCluster(testCollision, nullptr, &failure) &&
                       failure.equals("cluster datacenter fragment already leased"_ctv),
                   "global_datacenter_fragment_rejects_remote_test_collision");

      MothershipProdigyCluster changedEwr = storedEwr;
      changedEwr.datacenterFragment = storedLan.datacenterFragment;
      changedEwr.lastRefreshMs = 444;
      MothershipProdigyCluster persistedEwr = {};
      suite.expect(globalLeaseRegistry.upsertCluster(changedEwr, &persistedEwr, &failure) &&
                       persistedEwr.datacenterFragment == storedEwr.datacenterFragment &&
                       persistedEwr.lastRefreshMs == 444,
                   "global_datacenter_fragment_existing_lease_is_immutable");
      MothershipProdigyCluster reloadedEwr = {};
      suite.expect(globalLeaseRegistry.getCluster("vultr-ewr"_ctv, reloadedEwr, &failure) &&
                       reloadedEwr.datacenterFragment == storedEwr.datacenterFragment &&
                       reloadedEwr.lastRefreshMs == 444,
                   "global_datacenter_fragment_existing_lease_persists");
    }

    // A caller can never choose a test workspace: another cluster's root, a
    // nested path, or any arbitrary host directory is rejected outright.
    MothershipProdigyCluster duplicateTestWorkspace = testLocal;
    duplicateTestWorkspace.name = "test-local-duplicate-workspace"_ctv;
    duplicateTestWorkspace.test.workspaceRoot = storedTestLocal.test.workspaceRoot;
    const String ownedWorkspaceReason =
        "test.workspaceRoot is owned by Mothership and derived from the cluster UUID under /var/lib/prodigy-test-clusters; omit it from the request"_ctv;
    suite.expect(!registry.createCluster(duplicateTestWorkspace, nullptr, &failure),
                 "create_test_duplicate_workspace_rejected");
    suite.expect(failure.equals(ownedWorkspaceReason), "create_test_duplicate_workspace_reason");

    duplicateTestWorkspace.test.workspaceRoot.append("/child"_ctv);
    suite.expect(!registry.createCluster(duplicateTestWorkspace, nullptr, &failure),
                 "create_test_nested_workspace_rejected");
    suite.expect(failure.equals(ownedWorkspaceReason), "create_test_nested_workspace_reason");

    for (const char *hostile : {"/var/lib/x", "/", "/tmp/prodigy-test-local", "/root", "/home/alice",
                                "/var/lib/prodigy-test-clusters", "/var/lib/prodigy-test-clusters/prodigy-vdc-0x1/../../x",
                                "relative/workspace", "/var/lib/prodigy-test-clusters/prodigy-vdc-0x1234"})
    {
      std::string label = std::string("create_test_rejects_caller_supplied_workspace:") + hostile;
      MothershipProdigyCluster hostileWorkspace = testLocal;
      hostileWorkspace.name = "test-hostile-workspace"_ctv;
      hostileWorkspace.test.workspaceRoot = String(hostile);
      failure.clear();
      suite.expect(!registry.createCluster(hostileWorkspace, nullptr, &failure) && failure.equals(ownedWorkspaceReason),
                   label.c_str());
    }

    {
      String exactRegistryPath = {};
      exactRegistryPath.snprintf<"{}/exact-derived-workspace"_ctv>(dbPath);
      MothershipClusterRegistry exactRegistry(exactRegistryPath);
      MothershipProdigyCluster exact = testLocal;
      exact.name = "test-exact-derived-workspace"_ctv;
      exact.clusterUUID = 0xabc123;
      exact.test.workspaceRoot = "/var/lib/prodigy-test-clusters/prodigy-vdc-0xabc123"_ctv;
      MothershipProdigyCluster storedExact = {};
      suite.expect(exactRegistry.createCluster(exact, &storedExact, &failure) &&
                       storedExact.test.workspaceRoot.equals("/var/lib/prodigy-test-clusters/prodigy-vdc-0xabc123"_ctv),
                   "create_test_accepts_exact_mothership_derived_workspace");
      MothershipProdigyCluster corrupted = storedExact;
      corrupted.test.workspaceRoot = "/var/lib/x"_ctv;
      suite.expect(!exactRegistry.upsertCluster(corrupted, nullptr, &failure) && failure.equals(ownedWorkspaceReason),
                   "upsert_test_rejects_rewritten_workspace");
    }
    {
      String isolatedRegistryPath = {};
      isolatedRegistryPath.snprintf<"{}/fake-boundary-overlap"_ctv>(dbPath);
      MothershipClusterRegistry isolatedRegistry(isolatedRegistryPath);
      MothershipProdigyCluster isolatedFake = testLocal;
      isolatedFake.test.enableFakeIpv4Boundary = true;
      MothershipProdigyCluster storedIsolatedFake = {};
      suite.expect(isolatedRegistry.createCluster(isolatedFake, &storedIsolatedFake, &failure),
                   "create_isolated_fake_boundary");
      MothershipProdigyCluster contender = secondTestLocal;
      contender.test.workspaceRoot = "/var/lib/prodigy-test-clusters"_ctv;
      suite.expect(!isolatedRegistry.createCluster(contender, nullptr, &failure) &&
                       failure.equals(ownedWorkspaceReason),
                   "create_test_ancestor_workspace_rejected");
      contender.test.workspaceRoot.clear();
      suite.expect(!isolatedRegistry.createCluster(contender, nullptr, &failure) &&
                       failure.equals("test fake IPv4 boundary is single-tenant until its public boundary domain is virtualized"_ctv),
                   "create_normal_test_with_existing_fake_boundary_rejected");
    }

    MothershipProdigyCluster fakeBoundaryTest = secondTestLocal;
    fakeBoundaryTest.name = "test-fake-boundary"_ctv;
    fakeBoundaryTest.test.enableFakeIpv4Boundary = true;
    suite.expect(!registry.createCluster(fakeBoundaryTest, nullptr, &failure),
                 "create_test_fake_boundary_with_existing_cluster_rejected");
    suite.expect(failure.equals("test fake IPv4 boundary is single-tenant until its public boundary domain is virtualized"_ctv),
                 "create_test_fake_boundary_with_existing_cluster_reason");

    MothershipProdigyCluster enableExistingFakeBoundary = storedTestLocal;
    enableExistingFakeBoundary.test.enableFakeIpv4Boundary = true;
    suite.expect(!registry.upsertCluster(enableExistingFakeBoundary, nullptr, &failure),
                 "update_test_enable_shared_fake_boundary_rejected");
    suite.expect(failure.equals("test fake IPv4 boundary is single-tenant until its public boundary domain is virtualized"_ctv),
                 "update_test_enable_shared_fake_boundary_reason");

    MothershipProdigyCluster updatedSecondTestLocal = storedSecondTestLocal;
    updatedSecondTestLocal.lastRefreshMs = 848'484;
    updatedSecondTestLocal.datacenterFragment = storedTestLocal.datacenterFragment;
    suite.expect(registry.upsertCluster(updatedSecondTestLocal, &updatedSecondTestLocal, &failure),
                 "update_test_preserves_network_fragment");
    suite.expect(updatedSecondTestLocal.datacenterFragment == storedSecondTestLocal.datacenterFragment,
                 "update_test_cannot_replace_allocated_fragment");
    Vector<MothershipProdigyClusterControl> expectedUpdatedSecondTestControls = {};
    mothershipResolveTestClusterControlRecord(expectedUpdatedSecondTestControls, updatedSecondTestLocal);
    suite.expect(equalControls(updatedSecondTestLocal.controls, expectedUpdatedSecondTestControls),
                 "update_test_retains_fragment_resolved_controls");

    MothershipProdigyCluster duplicateRemoteUUID = remoteCreated;
    duplicateRemoteUUID.name = "managed-aws-duplicate-uuid"_ctv;
    duplicateRemoteUUID.clusterUUID = storedRemoteCreated.clusterUUID;
    bool createDuplicateUUID = registry.createCluster(duplicateRemoteUUID, nullptr, &failure);
    suite.expect(createDuplicateUUID == false, "create_duplicate_cluster_uuid_rejected");
    suite.expect(failure.equals("clusterUUID already exists"_ctv), "create_duplicate_cluster_uuid_reason");

    MothershipProdigyCluster duplicateMachineIdentity = remoteAdopted;
    duplicateMachineIdentity.name = "adopted-gcp-duplicate-machine"_ctv;
    bool createDuplicateMachineIdentity = registry.createCluster(duplicateMachineIdentity, nullptr, &failure);
    suite.expect(createDuplicateMachineIdentity == false, "create_duplicate_machine_identity_rejected");
    suite.expect(stringContains(failure, "already belongs to cluster 'adopted-gcp'"), "create_duplicate_machine_identity_reason");

    MothershipProdigyCluster duplicateMachineAddress = remoteAdopted;
    duplicateMachineAddress.name = "adopted-gcp-duplicate-address"_ctv;
    duplicateMachineAddress.machines[0].cloud.cloudID = "789654123009999"_ctv;
    bool createDuplicateMachineAddress = registry.createCluster(duplicateMachineAddress, nullptr, &failure);
    suite.expect(createDuplicateMachineAddress == false, "create_duplicate_machine_address_rejected");
    suite.expect(stringContains(failure, "already belongs to cluster 'adopted-gcp'"), "create_duplicate_machine_address_reason");

    MothershipProdigyCluster duplicateIdentityWithinCluster = localAdopted;
    duplicateIdentityWithinCluster.name = "local-homelab-duplicate-identity"_ctv;
    duplicateIdentityWithinCluster.machines[1] = duplicateIdentityWithinCluster.machines[0];
    duplicateIdentityWithinCluster.machines[1].ssh.privateKeyPath = "/tmp/duplicate"_ctv;
    bool createDuplicateIdentityWithinCluster = registry.createCluster(duplicateIdentityWithinCluster, nullptr, &failure);
    suite.expect(createDuplicateIdentityWithinCluster == false, "create_duplicate_identity_within_cluster_rejected");
    suite.expect(stringContains(failure, "cluster machines contain duplicate identity"), "create_duplicate_identity_within_cluster_reason");

    MothershipProdigyCluster refreshedRemoteAdopted = storedRemoteAdopted;
    refreshedRemoteAdopted.lastRefreshMs = 424'242;
    bool upsertExistingRemoteAdopted = registry.upsertCluster(refreshedRemoteAdopted, &refreshedRemoteAdopted, &failure);
    suite.expect(upsertExistingRemoteAdopted, "upsert_existing_remote_adopted");
    suite.expect(refreshedRemoteAdopted.lastRefreshMs == 424'242, "upsert_existing_remote_adopted_refresh_ms");
    storedRemoteAdopted = refreshedRemoteAdopted;

    MothershipProdigyCluster initialDNSACMEEnabled = {};
    bool enableInitialDNSACME = registry.enableInitialDNSACME(
        storedRemoteAdopted.name,
        storedRemoteCreated.dnsProvider,
        storedRemoteCreated.dnsProviderCredentialName,
        storedRemoteCreated.acme,
        &initialDNSACMEEnabled,
        &failure);
    suite.expect(enableInitialDNSACME, "enable_initial_dns_acme_for_existing_unconfigured_cluster");
    suite.expect(initialDNSACMEEnabled.dnsProvider == storedRemoteCreated.dnsProvider &&
                     initialDNSACMEEnabled.dnsProviderCredentialName.equals(storedRemoteCreated.dnsProviderCredentialName) &&
                     initialDNSACMEEnabled.acme == storedRemoteCreated.acme,
                 "enable_initial_dns_acme_persists_complete_identity");
    storedRemoteAdopted = initialDNSACMEEnabled;
    MothershipProdigyCluster repeatedDNSACMEEnablement = {};
    suite.expect(!registry.enableInitialDNSACME(storedRemoteAdopted.name,
                                                 storedRemoteCreated.dnsProvider,
                                                 storedRemoteCreated.dnsProviderCredentialName,
                                                 storedRemoteCreated.acme,
                                                 &repeatedDNSACMEEnablement,
                                                 &failure) &&
                     failure.equals("cluster DNS/ACME is already configured"_ctv),
                 "enable_initial_dns_acme_rejects_second_change");
    MothershipProdigyCluster ordinaryInitialDNSACME = storedSecondTestLocal;
    ordinaryInitialDNSACME.dnsProvider = storedRemoteCreated.dnsProvider;
    ordinaryInitialDNSACME.dnsProviderCredentialName = storedRemoteCreated.dnsProviderCredentialName;
    ordinaryInitialDNSACME.acme = storedRemoteCreated.acme;
    suite.expect(!registry.upsertCluster(ordinaryInitialDNSACME, nullptr, &failure) &&
                     failure.equals("dnsProvider is immutable for an existing cluster"_ctv),
                 "ordinary_upsert_cannot_enable_initial_dns_acme");
    MothershipProdigyCluster incompleteDNSACMEEnablement = {};
    ProdigyACMEConfig noACME = {};
    suite.expect(!registry.enableInitialDNSACME(storedSecondTestLocal.name,
                                                 MothershipClusterProvider::cloudflare,
                                                 "cloudflare-prod"_ctv,
                                                 noACME,
                                                 &incompleteDNSACMEEnablement,
                                                 &failure) &&
                     failure.equals("initial DNS/ACME enablement requires complete DNS and ACME configuration"_ctv),
                 "enable_initial_dns_acme_rejects_partial_identity");

    MothershipProdigyCluster changedDNSProvider = storedRemoteCreated;
    changedDNSProvider.dnsProvider = MothershipClusterProvider::route53;
    changedDNSProvider.dnsProviderCredentialName = "route53-prod"_ctv;
    bool upsertChangedDNSProvider = registry.upsertCluster(changedDNSProvider, nullptr, &failure);
    suite.expect(upsertChangedDNSProvider == false, "upsert_existing_dns_provider_change_rejected");
    suite.expect(failure.equals("dnsProvider is immutable for an existing cluster"_ctv), "upsert_existing_dns_provider_change_reason");

    MothershipProdigyCluster changedDNSCredential = storedRemoteCreated;
    changedDNSCredential.dnsProviderCredentialName = "cloudflare-rotated"_ctv;
    bool upsertChangedDNSCredential = registry.upsertCluster(changedDNSCredential, nullptr, &failure);
    suite.expect(upsertChangedDNSCredential == false, "upsert_existing_dns_credential_change_rejected");
    suite.expect(failure.equals("dnsProviderCredentialName is immutable for an existing cluster outside DNS credential rotation"_ctv),
                 "upsert_existing_dns_credential_change_reason");
    MothershipProdigyCluster rotatedDNSCredential = {};
    suite.expect(registry.rotateDNSCredentialReference(storedRemoteCreated.name,
                                                        storedRemoteCreated.dnsProviderCredentialName,
                                                        "cloudflare-rotated"_ctv,
                                                        &rotatedDNSCredential,
                                                        &failure),
                 "rotate_dns_credential_exact_expected_old");
    suite.expect(rotatedDNSCredential.dnsProvider == storedRemoteCreated.dnsProvider &&
                     rotatedDNSCredential.acme == storedRemoteCreated.acme &&
                     rotatedDNSCredential.dnsProviderCredentialName.equals("cloudflare-rotated"_ctv),
                 "rotate_dns_credential_preserves_provider_and_acme");
    suite.expect(!registry.rotateDNSCredentialReference(storedRemoteCreated.name,
                                                         "cloudflare-prod"_ctv,
                                                         "cloudflare-next"_ctv,
                                                         nullptr,
                                                         &failure) &&
                     failure.equals("cluster DNS credential reference does not match expected old credential"_ctv),
                 "rotate_dns_credential_rejects_stale_expected_old");
    suite.expect(registry.rotateDNSCredentialReference(storedRemoteCreated.name,
                                                        "cloudflare-rotated"_ctv,
                                                        "cloudflare-rotated"_ctv,
                                                        &rotatedDNSCredential,
                                                        &failure),
                 "rotate_dns_credential_exact_same_name_is_idempotent");
    suite.expect(!registry.rotateDNSCredentialReference(storedSecondTestLocal.name,
                                                         "cloudflare-prod"_ctv,
                                                         "cloudflare-rotated"_ctv,
                                                         nullptr,
                                                         &failure) &&
                     failure.equals("cluster requires complete configured DNS and ACME before credential rotation"_ctv),
                 "rotate_dns_credential_rejects_unconfigured_cluster");
    suite.expect(!registry.rotateDNSCredentialReference(storedRemoteCreated.name,
                                                         "cloudflare-prod"_ctv,
                                                         "cloudflare-rotated"_ctv,
                                                         nullptr,
                                                         &failure) &&
                     failure.equals("cluster DNS credential reference does not match expected old credential"_ctv),
                 "rotate_dns_credential_rejects_non_idempotent_replay");
    storedRemoteCreated = rotatedDNSCredential;

    MothershipProdigyCluster changedACME = storedRemoteCreated;
    changedACME.acme.accountEmail = "security@example.com"_ctv;
    bool upsertChangedACME = registry.upsertCluster(changedACME, nullptr, &failure);
    suite.expect(upsertChangedACME == false, "upsert_existing_acme_change_rejected");
    suite.expect(failure.equals("acme config is immutable for an existing cluster"_ctv), "upsert_existing_acme_change_reason");

    // Named Mothership ACME accounts: the cluster carries the reference and
    // the resolved contact, and only the account may change that contact.
    {
      MothershipACMEAccount account = {};
      account.name = "letsencrypt-ops"_ctv;
      account.accountEmail = "ops@example.com"_ctv;
      account.termsAgreed = true;

      MothershipProdigyCluster referenced = remoteCreated;
      referenced.name = "managed-aws-acme-account"_ctv;
      referenced.acme = {};
      referenced.acmeAccountName = account.name;

      MothershipProdigyCluster both = referenced;
      both.acme.accountEmail = "ops@example.com"_ctv;
      both.acme.termsAgreed = true;
      suite.expect(!mothershipResolveClusterACMEAccount(both, true, account, &failure) &&
                       failure.equals("acmeAccountName and inline acme are mutually exclusive"_ctv),
                   "acme_account_reference_rejects_inline_acme");
      MothershipProdigyCluster badContact = referenced;
      MothershipACMEAccount invalidAccount = account;
      invalidAccount.accountEmail = "ops@localhost"_ctv;
      suite.expect(!mothershipResolveClusterACMEAccount(badContact, false, invalidAccount, &failure),
                   "acme_account_reference_rejects_invalid_contact");
      MothershipProdigyCluster wrongName = referenced;
      wrongName.acmeAccountName = "other-account"_ctv;
      suite.expect(!mothershipResolveClusterACMEAccount(wrongName, false, account, &failure),
                   "acme_account_reference_rejects_mismatched_name");
      suite.expect(mothershipResolveClusterACMEAccount(referenced, false, account, &failure) &&
                       referenced.acme.accountEmail.equals("ops@example.com"_ctv) && referenced.acme.termsAgreed,
                   "acme_account_reference_resolves_contact");

      MothershipProdigyCluster unresolved = remoteCreated;
      unresolved.name = "managed-aws-acme-unresolved"_ctv;
      unresolved.acme = {};
      unresolved.acmeAccountName = account.name;
      suite.expect(!registry.createCluster(unresolved, nullptr, &failure) &&
                       failure.equals("cluster acmeAccountName requires a resolved ACME account contact"_ctv),
                   "acme_account_reference_requires_resolution");

      MothershipProdigyCluster storedReferenced = {};
      suite.expect(registry.createCluster(referenced, &storedReferenced, &failure), "create_cluster_with_acme_account_reference");
      suite.expect(storedReferenced.acmeAccountName.equals("letsencrypt-ops"_ctv) &&
                       storedReferenced.acme.accountEmail.equals("ops@example.com"_ctv) &&
                       storedReferenced.acme.certbotInstall.equals("bundle"_ctv) &&
                       storedReferenced.acme.certbotPath.equals("/opt/prodigy/certbot/bin/certbot"_ctv) &&
                       storedReferenced.acme.certbotVersion.equals("5.6.0"_ctv),
                   "create_cluster_with_acme_account_reference_normalizes_certbot");
      MothershipProdigyCluster loadedReferenced = {};
      suite.expect(registry.getCluster(referenced.name, loadedReferenced, &failure) &&
                       equalClusters(storedReferenced, loadedReferenced),
                   "acme_account_reference_roundtrips");

      MothershipProdigyCluster staleWriter = storedReferenced;
      staleWriter.acme.accountEmail = "security@example.com"_ctv;
      staleWriter.lastRefreshMs = 515'151;
      MothershipProdigyCluster staleResult = {};
      suite.expect(registry.upsertCluster(staleWriter, &staleResult, &failure) &&
                       staleResult.acme.accountEmail.equals("ops@example.com"_ctv) && staleResult.lastRefreshMs == 515'151,
                   "acme_account_reference_ordinary_upsert_keeps_account_contact");

      MothershipProdigyCluster renamedReference = storedReferenced;
      renamedReference.acmeAccountName = "other-account"_ctv;
      suite.expect(!registry.upsertCluster(renamedReference, nullptr, &failure) &&
                       failure.equals("acmeAccountName is immutable for an existing cluster"_ctv),
                   "acme_account_reference_is_immutable");
      MothershipProdigyCluster droppedReference = storedReferenced;
      droppedReference.acmeAccountName.clear();
      suite.expect(!registry.upsertCluster(droppedReference, nullptr, &failure) &&
                       failure.equals("acmeAccountName is immutable for an existing cluster"_ctv),
                   "acme_account_reference_cannot_be_dropped");

      MothershipACMEAccount changedAccount = account;
      changedAccount.accountEmail = "security@example.com"_ctv;
      MothershipProdigyCluster updated = {};
      bool contactChanged = false;
      suite.expect(registry.applyACMEAccountContact(referenced.name, changedAccount, &updated, &failure, nullptr, &contactChanged) &&
                       contactChanged,
                   "acme_account_contact_update_applies");
      MothershipProdigyCluster reloadedUpdated = {};
      suite.expect(registry.getCluster(referenced.name, reloadedUpdated, &failure) &&
                       reloadedUpdated.acme.accountEmail.equals("security@example.com"_ctv) &&
                       reloadedUpdated.acme.termsAgreed &&
                       reloadedUpdated.acmeAccountName.equals("letsencrypt-ops"_ctv) &&
                       reloadedUpdated.acme.certbotInstall.equals(storedReferenced.acme.certbotInstall) &&
                       reloadedUpdated.acme.certbotPath.equals(storedReferenced.acme.certbotPath) &&
                       reloadedUpdated.acme.certbotVersion.equals(storedReferenced.acme.certbotVersion) &&
                       reloadedUpdated.lastRefreshMs == 515'151,
                   "acme_account_contact_update_persists_only_contact");
      suite.expect(registry.applyACMEAccountContact(referenced.name, changedAccount, &updated, &failure, nullptr, &contactChanged) &&
                       contactChanged == false,
                   "acme_account_contact_update_is_idempotent");
      MothershipACMEAccount otherAccount = changedAccount;
      otherAccount.name = "other-account"_ctv;
      suite.expect(!registry.applyACMEAccountContact(referenced.name, otherAccount, nullptr, &failure) &&
                       failure.equals("cluster does not reference this acme account"_ctv),
                   "acme_account_contact_update_rejects_other_account");
      suite.expect(!registry.applyACMEAccountContact(storedRemoteCreated.name, changedAccount, nullptr, &failure) &&
                       failure.equals("cluster does not reference this acme account"_ctv),
                   "acme_account_contact_update_rejects_inline_cluster");
      MothershipACMEAccount unagreed = changedAccount;
      unagreed.termsAgreed = false;
      suite.expect(!registry.applyACMEAccountContact(referenced.name, unagreed, nullptr, &failure),
                   "acme_account_contact_update_requires_terms");
      MothershipProdigyCluster inlineAfterAccount = reloadedUpdated;
      inlineAfterAccount.acmeAccountName.clear();
      inlineAfterAccount.acme.accountEmail = "other@example.com"_ctv;
      suite.expect(!registry.upsertCluster(inlineAfterAccount, nullptr, &failure),
                   "acme_account_reference_rejects_inline_takeover");

      // updateACMEAccount's rollout: every cluster that references the
      // account gets the new contact durably and then a configure push; one
      // cluster's push failure is reported for that cluster and never skips
      // the others; clusters on other accounts or inline contacts stay as-is.
      {
        String rolloutPath = {};
        // A sibling store: TidesDB treats subdirectories of a store as families.
        rolloutPath.snprintf<"{}-acme-account-rollout"_ctv>(dbPath);
        auto openRollout = [&]() { return MothershipClusterRegistry(rolloutPath); };
        MothershipACMEAccount otherOps = account;
        otherOps.name = "other-account"_ctv;
        const std::vector<std::pair<const char *, const MothershipACMEAccount *>> seeds = {
            {"acme-rollout-a", &account}, {"acme-rollout-b", &account}, {"acme-rollout-other", &otherOps}, {"acme-rollout-inline", nullptr}};
        bool seeded = true;
        {
          MothershipClusterRegistry rolloutRegistry(rolloutPath);
          for (const auto& [name, seedAccount] : seeds)
          {
            MothershipProdigyCluster seed = remoteCreated;
            seed.name = String(name);
            if (seedAccount)
            {
              seed.acme = {};
              seed.acmeAccountName = seedAccount->name;
              seeded = seeded && mothershipResolveClusterACMEAccount(seed, false, *seedAccount, &failure);
            }
            seeded = seeded && rolloutRegistry.createCluster(seed, nullptr, &failure);
            if (!seeded) std::fprintf(stderr, "acme rollout seed %s: %s\n", name, failure.c_str());
          }
        }
        suite.expect(seeded, "acme_account_rollout_seeds_clusters");

        MothershipACMEAccount rolled = account;
        rolled.accountEmail = "security@example.com"_ctv;
        std::vector<std::string> pushed;
        bool pushedNewContact = true;
        auto configure = [&](const MothershipProdigyCluster& stored, String& pushFailure) -> bool {
          pushed.emplace_back(reinterpret_cast<const char *>(stored.name.data()), stored.name.size());
          pushedNewContact = pushedNewContact && stored.acme.accountEmail.equals("security@example.com"_ctv) &&
              stored.acme.certbotPath.equals("/opt/prodigy/certbot/bin/certbot"_ctv);
          if (stored.name.equals("acme-rollout-b"_ctv))
          {
            pushFailure.assign("brain control unreachable"_ctv);
            return false;
          }
          return true;
        };
        Vector<MothershipACMEAccountClusterRollout> results = {};
        String rolloutFailure = {};
        const bool allConfigured = mothershipRolloutACMEAccountContact(openRollout, rolled, results, configure, &rolloutFailure);
        std::sort(pushed.begin(), pushed.end());
        suite.expect(allConfigured == false && results.size() == 2 && pushedNewContact &&
                         pushed == std::vector<std::string>({"acme-rollout-a", "acme-rollout-b"}),
                     "acme_account_rollout_reaches_every_referencing_cluster");
        const MothershipACMEAccountClusterRollout *rolledA = nullptr, *rolledB = nullptr;
        for (const MothershipACMEAccountClusterRollout& result : results)
        {
          if (result.clusterName.equals("acme-rollout-a"_ctv)) rolledA = &result;
          if (result.clusterName.equals("acme-rollout-b"_ctv)) rolledB = &result;
        }
        suite.expect(rolledA && rolledA->persisted && rolledA->changed && rolledA->configured && rolledA->failure.size() == 0 &&
                         rolledA->clusterUUID != 0 &&
                         rolledB && rolledB->persisted && rolledB->changed && rolledB->configured == false &&
                         rolledB->failure.equals("brain control unreachable"_ctv) && rolloutFailure.size() > 0,
                     "acme_account_rollout_reports_each_cluster");

        auto storedEmail = [&](const char *name) -> std::string {
          MothershipClusterRegistry reader(rolloutPath);
          MothershipProdigyCluster loaded = {};
          const String nameText(name);
          if (reader.getCluster(nameText, loaded, &failure) == false) return "missing";
          return std::string(reinterpret_cast<const char *>(loaded.acme.accountEmail.data()), loaded.acme.accountEmail.size());
        };
        suite.expect(storedEmail("acme-rollout-a") == "security@example.com" && storedEmail("acme-rollout-b") == "security@example.com" &&
                         storedEmail("acme-rollout-other") == "ops@example.com" && storedEmail("acme-rollout-inline") == "ops@example.com",
                     "acme_account_rollout_updates_only_referencing_records");

        pushed.clear();
        auto configureAll = [&](const MothershipProdigyCluster& stored, String&) -> bool {
          pushed.emplace_back(reinterpret_cast<const char *>(stored.name.data()), stored.name.size());
          return stored.acme.accountEmail.equals("security@example.com"_ctv);
        };
        const bool rerun = mothershipRolloutACMEAccountContact(openRollout, rolled, results, configureAll, &rolloutFailure);
        bool rerunUnchanged = results.size() == 2;
        for (const MothershipACMEAccountClusterRollout& result : results)
        {
          rerunUnchanged = rerunUnchanged && result.persisted && result.configured && result.changed == false;
        }
        suite.expect(rerun && rerunUnchanged && pushed.size() == 2 && rolloutFailure.size() == 0,
                     "acme_account_rollout_rerun_pushes_every_referencing_cluster_again");

        MothershipACMEAccount unreferenced = rolled;
        unreferenced.name = "unreferenced-account"_ctv;
        pushed.clear();
        suite.expect(mothershipRolloutACMEAccountContact(openRollout, unreferenced, results, configureAll, &rolloutFailure) &&
                         results.empty() && pushed.empty(),
                     "acme_account_rollout_without_references_is_noop");
        std::error_code rolloutCleanup;
        std::filesystem::remove_all(std::string(reinterpret_cast<const char *>(rolloutPath.data()), rolloutPath.size()), rolloutCleanup);
      }
      suite.expect(registry.removeCluster(referenced.name, &failure), "acme_account_reference_cluster_removed");
    }

    MothershipProdigyCluster topologyOwner = remoteCreated;
    topologyOwner.name = "topology-owner"_ctv;
    topologyOwner.topology.version = 7;
    topologyOwner.topology.machines.push_back(ClusterMachine {});
    ClusterMachine& topologyClaim = topologyOwner.topology.machines.back();
    topologyClaim.source = ClusterMachineSource::created;
    topologyClaim.backing = ClusterMachineBacking::cloud;
    topologyClaim.kind = MachineConfig::MachineKind::vm;
    topologyClaim.lifetime = MachineLifetime::ondemand;
    topologyClaim.isBrain = true;
    topologyClaim.cloud.schema = "aws-brain-vm"_ctv;
    topologyClaim.cloud.providerMachineType = "c7i.large"_ctv;
    topologyClaim.cloud.cloudID = "topology-owner-claim"_ctv;
    topologyClaim.ssh.address = "44.0.0.44"_ctv;
    topologyClaim.ssh.port = 22;
    topologyClaim.ssh.user = "root"_ctv;
    topologyClaim.ssh.privateKeyPath = prodigyTestBootstrapSeedSSHPrivateKeyPath();
    topologyClaim.ssh.hostPublicKeyOpenSSH = fixtureSSHDHostPublicKey();
    topologyClaim.addresses = makeMachineAddresses("10.9.0.44"_ctv, "44.0.0.44"_ctv);
    topologyClaim.ownership.mode = ClusterMachineOwnershipMode::wholeMachine;
    bool createTopologyOwner = registry.createCluster(topologyOwner, &createdCluster, &failure);
    if (!createTopologyOwner)
    {
      basics_log("detail create_topology_owner: %s\n", failure.c_str());
    }
    suite.expect(createTopologyOwner, "create_topology_owner");

    MothershipProdigyCluster duplicateTopologyClaim = remoteAdopted;
    duplicateTopologyClaim.name = "duplicate-topology-claim"_ctv;
    duplicateTopologyClaim.nBrains = 1;
    duplicateTopologyClaim.machines.resize(1);
    duplicateTopologyClaim.machines[0].cloud.cloudID = topologyClaim.cloud.cloudID;
    duplicateTopologyClaim.machines[0].ssh = topologyClaim.ssh;
    duplicateTopologyClaim.machines[0].addresses = topologyClaim.addresses;
    bool createDuplicateTopologyClaim = registry.createCluster(duplicateTopologyClaim, nullptr, &failure);
    suite.expect(createDuplicateTopologyClaim == false, "create_duplicate_topology_claim_rejected");
    suite.expect(stringContains(failure, "already belongs to cluster 'topology-owner'"), "create_duplicate_topology_claim_reason");

    bool createLocalProvider = registry.createCluster(invalidLocalProvider, nullptr, &failure);
    suite.expect(createLocalProvider == false, "create_local_provider_rejected");
    suite.expect(failure.equals("local clusters must not include provider"_ctv), "create_local_provider_reason");

    bool createLocalAdoptedProvider = registry.createCluster(invalidLocalAdoptedProvider, nullptr, &failure);
    suite.expect(createLocalAdoptedProvider == false, "create_local_adopted_provider_rejected");
    suite.expect(failure.equals("local clusters must not include provider"_ctv), "create_local_adopted_provider_reason");

    bool createLocalAdoptedMissingMachines = registry.createCluster(invalidLocalAdoptedMissingMachines, nullptr, &failure);
    suite.expect(createLocalAdoptedMissingMachines == false, "create_local_adopted_missing_machines_rejected");
    suite.expect(failure.equals("local clusters without includeLocalMachine require adopted machines"_ctv), "create_local_adopted_missing_machines_reason");

    bool createLocalAdoptedBootstrapUser = registry.createCluster(invalidLocalAdoptedBootstrapUser, nullptr, &failure);
    suite.expect(createLocalAdoptedBootstrapUser == false, "create_local_adopted_bootstrap_user_rejected");
    suite.expect(failure.equals("automatic bootstrap requires bootstrapSshUser=root"_ctv), "create_local_adopted_bootstrap_user_reason");

    bool createLocalAdoptedCapacity = registry.createCluster(invalidLocalAdoptedCapacity, nullptr, &failure);
    suite.expect(createLocalAdoptedCapacity == false, "create_local_adopted_capacity_rejected");
    suite.expect(failure.equals("brain capacity is below nBrains"_ctv), "create_local_adopted_capacity_reason");

    bool createRemoteMissingCredential = registry.createCluster(invalidRemoteMissingCredential, nullptr, &failure);
    suite.expect(createRemoteMissingCredential == false, "create_remote_missing_credential_rejected");
    suite.expect(failure.equals("remote clusters require providerCredentialName"_ctv), "create_remote_missing_credential_reason");

    bool createRemoteBootstrapUser = registry.createCluster(invalidRemoteBootstrapUser, nullptr, &failure);
    suite.expect(createRemoteBootstrapUser == false, "create_remote_bootstrap_user_rejected");
    suite.expect(failure.equals("automatic bootstrap requires bootstrapSshUser=root"_ctv), "create_remote_bootstrap_user_reason");

    for (const char *hostile : {"/", "/root", "/home/alice", "/root/prodigy/../outside", "/etc/prodigy", "/opt/app", "/root/prodigy/"})
    {
      std::string label = std::string("create_remote_rejects_hostile_remote_prodigy_path:") + hostile;
      MothershipProdigyCluster hostileRemote = remoteCreated;
      hostileRemote.name = "remote-hostile-prodigy-path"_ctv;
      hostileRemote.remoteProdigyPath = String(hostile);
      failure.clear();
      suite.expect(!registry.createCluster(hostileRemote, nullptr, &failure) &&
                       failure.equals("remoteProdigyPath must be a canonical absolute Prodigy-named directory (not /, a home directory, or a system tree)"_ctv),
                   label.c_str());
    }

    bool createRemoteMissingShape = registry.createCluster(invalidRemoteMissingShape, nullptr, &failure);
    suite.expect(createRemoteMissingShape == false, "create_remote_missing_shape_rejected");
    suite.expect(failure.equals("remote clusters require adopted machines or machineSchemas"_ctv), "create_remote_missing_shape_reason");

    bool createRemoteMissingPropagation = registry.createCluster(invalidRemoteMissingPropagation, nullptr, &failure);
    suite.expect(createRemoteMissingPropagation == false, "create_remote_missing_propagation_rejected");
    suite.expect(failure.equals("aws remote machineSchemas require aws.instanceProfileName or aws.instanceProfileArn"_ctv), "create_remote_missing_propagation_reason");

    bool createRemoteMissingProviderMachineType = registry.createCluster(invalidRemoteMissingProviderMachineType, nullptr, &failure);
    suite.expect(createRemoteMissingProviderMachineType == false, "create_remote_missing_provider_machine_type_rejected");
    suite.expect(failure.equals("cluster machineSchemas require providerMachineType"_ctv), "create_remote_missing_provider_machine_type_reason");

    bool createRemoteAwsPropagation = registry.createCluster(invalidRemoteAwsPropagation, nullptr, &failure);
    suite.expect(createRemoteAwsPropagation == false, "create_remote_aws_propagation_rejected");
    suite.expect(failure.equals("aws remote clusters must not propagate provider credentials to Prodigy"_ctv), "create_remote_aws_propagation_reason");

    bool createRemoteGcpMissingServiceAccount = registry.createCluster(invalidRemoteGcpMissingServiceAccount, nullptr, &failure);
    suite.expect(createRemoteGcpMissingServiceAccount == false, "create_remote_gcp_missing_service_account_rejected");
    suite.expect(failure.equals("gcp remote machineSchemas require gcp.serviceAccountEmail"_ctv), "create_remote_gcp_missing_service_account_reason");

    bool createRemoteGcpPropagation = registry.createCluster(invalidRemoteGcpPropagation, nullptr, &failure);
    suite.expect(createRemoteGcpPropagation == false, "create_remote_gcp_propagation_rejected");
    suite.expect(failure.equals("gcp remote clusters must not propagate provider credentials to Prodigy"_ctv), "create_remote_gcp_propagation_reason");

    bool createRemoteGcpSharedTemplate = registry.createCluster(invalidRemoteGcpSharedTemplate, nullptr, &failure);
    suite.expect(createRemoteGcpSharedTemplate == false, "create_remote_gcp_shared_template_rejected");
    suite.expect(failure.equals("gcp standard and spot machineSchemas require distinct template names"_ctv), "create_remote_gcp_shared_template_reason");

    bool createNonGcpWithGcpConfig = registry.createCluster(invalidNonGcpWithGcpConfig, nullptr, &failure);
    suite.expect(createNonGcpWithGcpConfig == false, "create_non_gcp_with_gcp_config_rejected");
    suite.expect(failure.equals("non-gcp clusters must not include gcp config"_ctv), "create_non_gcp_with_gcp_config_reason");

    bool createRemoteOwnedLifetime = registry.createCluster(invalidRemoteOwnedLifetime, nullptr, &failure);
    suite.expect(createRemoteOwnedLifetime == false, "create_remote_owned_lifetime_rejected");
    suite.expect(failure.equals("cluster machineSchemas must not use lifetime=owned"_ctv), "create_remote_owned_lifetime_reason");

    bool createRemoteBGP = registry.createCluster(invalidRemoteBGP, nullptr, &failure);
    suite.expect(createRemoteBGP == false, "create_remote_bgp_rejected");
    suite.expect(failure.equals("remote cluster provider does not support bgp"_ctv), "create_remote_bgp_reason");

    bool createInvalidACMENoDNS = registry.createCluster(invalidACMENoDNS, nullptr, &failure);
    suite.expect(createInvalidACMENoDNS == false, "create_invalid_acme_no_dns_rejected");
    suite.expect(failure.equals("cluster ACME requires cluster DNS"_ctv), "create_invalid_acme_no_dns_reason");

    bool createInvalidACMENoTerms = registry.createCluster(invalidACMENoTerms, nullptr, &failure);
    suite.expect(createInvalidACMENoTerms == false, "create_invalid_acme_no_terms_rejected");
    suite.expect(failure.equals("cluster ACME requires acme.termsAgreed=true"_ctv), "create_invalid_acme_no_terms_reason");

    bool createInvalidACMESystemCertbot = registry.createCluster(invalidACMESystemCertbot, nullptr, &failure);
    suite.expect(createInvalidACMESystemCertbot == false, "create_invalid_acme_system_certbot_rejected");
    suite.expect(failure.equals("cluster ACME certbotInstall must be bundle"_ctv), "create_invalid_acme_system_certbot_reason");

    bool createRemoteVultrBGP = registry.createCluster(remoteVultrBGP, &createdCluster, &failure);
    if (!createRemoteVultrBGP)
    {
      basics_log("detail create_remote_vultr_bgp: %s\n", failure.c_str());
    }
    suite.expect(createRemoteVultrBGP, "create_remote_vultr_bgp");
    suite.expect(createdCluster.clusterUUID != 0, "create_remote_vultr_bgp_cluster_uuid_generated");
    storedRemoteVultrBGP.clusterUUID = createdCluster.clusterUUID;
    storedRemoteVultrBGP.datacenterFragment = createdCluster.datacenterFragment;
    suite.expect(equalClusters(storedRemoteVultrBGP, createdCluster), "create_remote_vultr_bgp_normalized");
    suite.expect(!mothershipProviderBGPOriginPrefixAllowed(IPPrefix("fd5a:4d53:1::", true, 96)) &&
                     !mothershipProviderBGPOriginPrefixAllowed(IPPrefix("fc00::", true, 7)) &&
                     mothershipProviderBGPOriginPrefixAllowed(IPPrefix("203.0.113.0", false, 24)) &&
                     mothershipProviderBGPOriginPrefixAllowed(IPPrefix("2602:fac0::", true, 40)),
                 "provider_bgp_origin_policy_separates_ula_from_public_prefixes");

    MothershipProdigyCluster ulaBGPOrigin = createdCluster;
    ulaBGPOrigin.bgpAuthorizedOriginPrefixes[0] = IPPrefix("fd5a:4d53:1::", true, 96);
    {
      MothershipClusterRegistry::BGPOriginPolicyLock ulaPolicyLock = {};
      suite.expect(registry.lockBGPOriginPolicy(ulaPolicyLock, &failure) &&
                       !registry.upsertClusterBGPOriginPolicy(ulaBGPOrigin, ulaPolicyLock, nullptr, &failure) &&
                       failure.equals("BGP origin authorization prefixes must not be ULA"_ctv),
                   "upsert_rejects_generated_site_ula_bgp_origin_prefix");
    }

    MothershipProdigyCluster duplicateBGPOrigin = createdCluster;
    duplicateBGPOrigin.bgpAuthorizedOriginPrefixes.push_back(
        duplicateBGPOrigin.bgpAuthorizedOriginPrefixes[0]);
    {
      MothershipClusterRegistry::BGPOriginPolicyLock duplicatePolicyLock = {};
      suite.expect(registry.lockBGPOriginPolicy(duplicatePolicyLock, &failure) &&
                       !registry.upsertClusterBGPOriginPolicy(duplicateBGPOrigin, duplicatePolicyLock, nullptr, &failure) &&
                       failure.equals("BGP origin authorization prefixes must be unique"_ctv),
                   "upsert_rejects_duplicate_bgp_origin_prefix");
    }

    MothershipProdigyCluster noncanonicalBGPOrigin = createdCluster;
    noncanonicalBGPOrigin.bgpAuthorizedOriginPrefixes[0] = IPPrefix("2602:fac0::1", true, 40);
    {
      MothershipClusterRegistry::BGPOriginPolicyLock noncanonicalPolicyLock = {};
      suite.expect(registry.lockBGPOriginPolicy(noncanonicalPolicyLock, &failure) &&
                       !registry.upsertClusterBGPOriginPolicy(noncanonicalBGPOrigin, noncanonicalPolicyLock, nullptr, &failure) &&
                       failure.equals("BGP origin authorization prefixes must be canonical"_ctv),
                   "upsert_rejects_noncanonical_bgp_origin_prefix");
    }

    MothershipProdigyCluster disabledBGPOrigin = createdCluster;
    disabledBGPOrigin.providerManagedBGP = false;
    suite.expect(!registry.upsertCluster(disabledBGPOrigin, nullptr, &failure) &&
                     failure.equals("BGP origin authorization requires an enabled BGP configuration and at most 256 prefixes"_ctv),
                 "upsert_rejects_bgp_origin_policy_when_bgp_disabled");

    MothershipProdigyCluster staleOrdinaryUpdate = createdCluster;
    staleOrdinaryUpdate.bgpAuthorizedOriginPrefixes.clear();
    MothershipProdigyCluster preservedOrdinaryUpdate = {};
    suite.expect(registry.upsertCluster(staleOrdinaryUpdate, &preservedOrdinaryUpdate, &failure) &&
                     equalIPPrefixes(preservedOrdinaryUpdate.bgpAuthorizedOriginPrefixes,
                                     createdCluster.bgpAuthorizedOriginPrefixes),
                 "ordinary_upsert_preserves_durable_bgp_origin_policy");

    bool createInvalidSharedCPUOvercommit = registry.createCluster(invalidSharedCPUOvercommit, nullptr, &failure);
    suite.expect(createInvalidSharedCPUOvercommit == false, "create_invalid_shared_cpu_overcommit_rejected");
    suite.expect(failure.equals("sharedCpuOvercommit must be in 1.0..2.0"_ctv), "create_invalid_shared_cpu_overcommit_reason");

    bool createInvalidOSUpdatesEnabledWithoutPolicies = registry.createCluster(invalidOSUpdatesEnabledWithoutPolicies, nullptr, &failure);
    suite.expect(createInvalidOSUpdatesEnabledWithoutPolicies == false, "create_invalid_os_updates_enabled_without_policies_rejected");
    suite.expect(failure.equals("osUpdatesEnabled requires osUpdatePolicies"_ctv), "create_invalid_os_updates_enabled_without_policies_reason");

    bool createTestProvider = registry.createCluster(invalidTestProvider, nullptr, &failure);
    suite.expect(createTestProvider == false, "create_test_provider_rejected");
    suite.expect(failure.equals("test clusters must not include provider"_ctv), "create_test_provider_reason");

    bool createTestControls = registry.createCluster(invalidTestControls, nullptr, &failure);
    suite.expect(createTestControls == false, "create_test_controls_rejected");
    suite.expect(failure.equals("test clusters manage controls automatically"_ctv), "create_test_controls_reason");

    bool createTestMachineCount = registry.createCluster(invalidTestMachineCount, nullptr, &failure);
    suite.expect(createTestMachineCount == false, "create_test_machine_count_rejected");
    suite.expect(failure.equals("test.machineCount minus spareMachineCount is below nBrains"_ctv), "create_test_machine_count_reason");

    bool createTestSpareCount = registry.createCluster(invalidTestSpareCount, nullptr, &failure);
    suite.expect(createTestSpareCount == false, "create_test_spare_count_rejected");
    suite.expect(failure.equals("test.spareMachineCount must be 0 or 1"_ctv), "create_test_spare_count_reason");

    bool createTestSpareCapacity = registry.createCluster(invalidTestSpareCapacity, nullptr, &failure);
    suite.expect(createTestSpareCapacity == false, "create_test_spare_capacity_rejected");
    suite.expect(failure.equals("test.machineCount minus spareMachineCount is below nBrains"_ctv), "create_test_spare_capacity_reason");

    bool createNonTestWithTestConfig = registry.createCluster(invalidNonTestWithTestConfig, nullptr, &failure);
    suite.expect(createNonTestWithTestConfig == false, "create_non_test_with_test_config_rejected");
    suite.expect(failure.equals("non-test clusters must not include test config"_ctv), "create_non_test_with_test_config_reason");

    bool createInvalidRemoteMixedCapacity = registry.createCluster(invalidRemoteMixedCapacity, nullptr, &failure);
    suite.expect(createInvalidRemoteMixedCapacity == false, "create_remote_mixed_capacity_rejected");
    suite.expect(failure.equals("brain capacity is below nBrains"_ctv), "create_remote_mixed_capacity_reason");

    Vector<MothershipProdigyCluster> clusters;
    bool listClusters = registry.listClusters(clusters, &failure);
    if (!listClusters)
    {
      basics_log("detail list_clusters: %s\n", failure.c_str());
    }
    suite.expect(listClusters, "list_clusters");
    suite.expect(clusters.size() == 10, "list_clusters_count");
  }

  {
    constexpr auto v7Header = "PRODIGY-MOTHERSHIP-CLUSTER\nversion=7\n\n"_ctv;
    String staticDbPath = {};
    staticDbPath.snprintf<"{}/static-v7"_ctv>(dbPath);
    MothershipProdigyClusterRecordV7 staticRecord = {};
    staticRecord.cluster = storedRemoteVultrBGP;
    staticRecord.cluster.providerManagedBGP = false;
    staticRecord.cluster.bgp = localAdopted.bgp;
    staticRecord.internalTransportProfile = staticRecord.cluster.internalTransportProfile;
    staticRecord.bgpAuthorizedOriginPrefixes = staticRecord.cluster.bgpAuthorizedOriginPrefixes;
    for (const auto& machine : staticRecord.cluster.machines)
    {
      staticRecord.adoptedMachineRackUUIDs.push_back(machine.rackUUID);
      staticRecord.adoptedMachineUUIDs.push_back(machine.uuid);
    }
    String payload = {};
    BitseryEngine::serialize(payload, staticRecord);
    String encoded = {};
    encoded.assign(v7Header);
    encoded.append(payload);
    String failure = {};
    {
      TidesDB database(staticDbPath);
      suite.expect(database.write("clusters"_ctv, "static-v7"_ctv, encoded, &failure),
                   "static_bgp_v7_record_written");
    }
    MothershipProdigyCluster loaded = {};
    suite.expect(MothershipClusterRegistry(staticDbPath).getCluster("static-v7"_ctv, loaded, &failure) &&
                     !loaded.providerManagedBGP && mothershipClusterBGPEnabled(loaded) &&
                     mothershipClusterAuthorizesBGPOriginPrefix(loaded, IPPrefix("2602:fac0::", true, 40)),
                 "static_bgp_v7_remains_explicit_static_configuration");
  }

  {
    constexpr auto v8Header = "PRODIGY-MOTHERSHIP-CLUSTER\nversion=8\n\n"_ctv;
    constexpr auto v14Header = "PRODIGY-MOTHERSHIP-CLUSTER\nversion=15\n\n"_ctv;
    String encoded = {};
    String failure = {};
    {
      TidesDB database(dbPath);
      suite.expect(database.read("clusters"_ctv, remoteVultrBGP.name, encoded, &failure),
                   "provider_managed_bgp_v8_record_read");
    }
    const bool hasV14Header = encoded.size() >= v14Header.size() &&
        std::memcmp(encoded.data(), v14Header.data(), v14Header.size()) == 0;
    suite.expect(hasV14Header, "provider_managed_bgp_v15_header");

    MothershipProdigyCluster loaded = {};
    suite.expect(MothershipClusterRegistry(dbPath).getCluster(remoteVultrBGP.name, loaded, &failure) &&
                     equalClusters(storedRemoteVultrBGP, loaded) &&
                     loaded.test.fakePublicIngressSourcePreservingIPv4.empty(),
                 "provider_managed_bgp_v8_roundtrip");
    suite.expect(mothershipClusterAuthorizesBGPOriginPrefix(
                     loaded, IPPrefix("2602:fac0::", true, 40)),
                 "bgp_origin_policy_authorizes_exact_prefix");
    suite.expect(!mothershipClusterAuthorizesBGPOriginPrefix(
                     loaded, IPPrefix("2602:fac0:1::", true, 48)),
                 "bgp_origin_policy_rejects_more_specific_prefix");
    suite.expect(!mothershipClusterAuthorizesBGPOriginPrefix(
                     loaded, IPPrefix("2001:db8::", true, 32)),
                 "bgp_origin_policy_rejects_foreign_prefix");
    suite.expect(mothershipClusterBGPEnabled(loaded) &&
                     mothershipClusterAuthorizesBGPOriginPrefix(
                         loaded, IPPrefix("2602:fac0::", true, 40)),
                 "provider_managed_bgp_authorizes_effective_origin");

    // Management endpoint: V15 round trip (secrets included), V14 decodes
    // with no endpoint, a partial or mismatched endpoint fails closed.
    {
      MothershipProdigyCluster withEndpoint = loaded;
      withEndpoint.name.assign("mgmt-endpoint"_ctv);
      withEndpoint.clusterUUID = 0;
      std::array<uint8_t, 16> address = {};
      suite.expect(mothershipManagementEndpointParseAddress("2602:fac0::7"_ctv, address), "management_endpoint_global_address_parses");
      suite.expect(!mothershipManagementEndpointParseAddress("fd00::7"_ctv, address) &&
                       !mothershipManagementEndpointParseAddress("::1"_ctv, address) &&
                       !mothershipManagementEndpointParseAddress("192.0.2.1"_ctv, address),
                   "management_endpoint_rejects_non_global_addresses");
      (void)mothershipManagementEndpointParseAddress("2602:fac0::7"_ctv, withEndpoint.managementEndpoint.address);
      withEndpoint.managementEndpoint.port = 4440;
      suite.expect(mothershipPinManagementEndpoint(withEndpoint.managementEndpoint, &failure) &&
                       withEndpoint.managementEndpoint.configured() && withEndpoint.managementEndpoint.clusterHalfPending(),
                   "management_endpoint_pins_keys");
      MothershipManagementEndpoint zeroPort = withEndpoint.managementEndpoint;
      zeroPort.port = 0;
      suite.expect(!mothershipPinManagementEndpoint(zeroPort, nullptr), "management_endpoint_rejects_port_zero");
      MothershipProdigyCluster storedEndpoint = {};
      String endpointDbPath = {};
      endpointDbPath.snprintf<"{}/management-endpoint"_ctv>(dbPath);

      const bool endpointCreated = MothershipClusterRegistry(endpointDbPath).createCluster(withEndpoint, &storedEndpoint, &failure);
      if (!endpointCreated) std::fprintf(stderr, "management endpoint create: %s\n", failure.c_str());
      suite.expect(endpointCreated, "management_endpoint_cluster_created");
      MothershipProdigyCluster reloaded = {};
      suite.expect(MothershipClusterRegistry(endpointDbPath).getCluster("mgmt-endpoint"_ctv, reloaded, &failure) &&
                       reloaded.managementEndpoint == withEndpoint.managementEndpoint,
                   "management_endpoint_v15_roundtrip_with_secrets");
      // Deliver: the cluster half wipes Mothership's copy of the cluster key.
      MothershipManagementEndpointConfig half = {};
      suite.expect(mothershipManagementEndpointClusterHalf(reloaded.managementEndpoint, half) &&
                       half.clusterStaticPrivateKey == reloaded.managementEndpoint.pendingClusterStaticPrivateKey &&
                       half.psk == reloaded.managementEndpoint.psk,
                   "management_endpoint_cluster_half_matches_pins");
      String encodedEndpoint = {};
      {
        TidesDB database(endpointDbPath);
        suite.expect(database.read("clusters"_ctv, "mgmt-endpoint"_ctv, encodedEndpoint, &failure), "management_endpoint_record_read");
      }
      constexpr auto v15Header = "PRODIGY-MOTHERSHIP-CLUSTER\nversion=15\n\n"_ctv;
      constexpr auto v14HeaderText = "PRODIGY-MOTHERSHIP-CLUSTER\nversion=14\n\n"_ctv;
      constexpr uint64_t endpointBytes = 16 + 2 + 32 * 4;
      suite.expect(encodedEndpoint.size() > v15Header.size() + endpointBytes &&
                       std::memcmp(encodedEndpoint.data(), v15Header.data(), v15Header.size()) == 0,
                   "management_endpoint_record_is_v15");
      auto writeRaw = [&](const String& key, const String& value) -> bool {
        TidesDB database(endpointDbPath);
        return database.write("clusters"_ctv, key, value, &failure);
      };
      // Partial: zero the PSK.
      String partial = {};
      partial.assign(encodedEndpoint);
      std::memset(partial.data() + partial.size() - 64, 0, 32);
      MothershipProdigyCluster rejected = {};
      suite.expect(writeRaw("mgmt-endpoint"_ctv, partial) &&
                       !MothershipClusterRegistry(endpointDbPath).getCluster("mgmt-endpoint"_ctv, rejected, &failure),
                   "management_endpoint_partial_record_rejected");
      // A pending cluster key that does not match the pinned public key.
      String mismatched = {};
      mismatched.assign(encodedEndpoint);
      mismatched.data()[mismatched.size() - 1] ^= 0x01;
      suite.expect(writeRaw("mgmt-endpoint"_ctv, mismatched) &&
                       !MothershipClusterRegistry(endpointDbPath).getCluster("mgmt-endpoint"_ctv, rejected, &failure),
                   "management_endpoint_mismatched_pending_key_rejected");
      // V14: the same bytes without the trailing endpoint decode with none.
      String v14 = {};
      v14.assign(v14HeaderText);
      v14.append(encodedEndpoint.data() + v15Header.size(), encodedEndpoint.size() - v15Header.size() - endpointBytes);
      MothershipProdigyCluster fromV14 = {};
      suite.expect(writeRaw("mgmt-endpoint"_ctv, v14) &&
                       MothershipClusterRegistry(endpointDbPath).getCluster("mgmt-endpoint"_ctv, fromV14, &failure) &&
                       fromV14.managementEndpoint.empty(),
                   "management_endpoint_v14_record_decodes_without_endpoint");
      // Upsert refuses a partial endpoint.
      MothershipProdigyCluster partialCluster = reloaded;
      partialCluster.managementEndpoint.psk.fill(0);
      suite.expect(!MothershipClusterRegistry(endpointDbPath).upsertCluster(partialCluster, nullptr, &failure),
                   "management_endpoint_partial_upsert_rejected");
      (void)MothershipClusterRegistry(endpointDbPath).removeCluster("mgmt-endpoint"_ctv, &failure);
    }

    String malformedDbPath = {};
    malformedDbPath.snprintf<"{}/malformed-v8"_ctv>(dbPath);
    auto writeAndRejectV8 = [&](const String& key, MothershipProdigyClusterRecordV8& record) {
      String payload = {};
      BitseryEngine::serialize(payload, record);
      String value = {};
      value.assign(v8Header);
      value.append(payload);
      {
        TidesDB database(malformedDbPath);
        suite.expect(database.write("clusters"_ctv, key, value, &failure),
                     "provider_managed_bgp_malformed_v8_written");
      }
      MothershipProdigyCluster ignored = {};
      return !MothershipClusterRegistry(malformedDbPath).getCluster(key, ignored, &failure);
    };
    auto makeV8 = [&]() {
      MothershipProdigyClusterRecordV8 record = {};
      record.cluster = storedRemoteVultrBGP;
      record.internalTransportProfile = storedRemoteVultrBGP.internalTransportProfile;
      record.spareMachineCount = storedRemoteVultrBGP.test.spareMachineCount;
      for (const auto& machine : storedRemoteVultrBGP.machines)
      {
        record.adoptedMachineRackUUIDs.push_back(machine.rackUUID);
        record.adoptedMachineUUIDs.push_back(machine.uuid);
      }
      record.bgpAuthorizedOriginPrefixes = storedRemoteVultrBGP.bgpAuthorizedOriginPrefixes;
      record.providerManagedBGP = true;
      return record;
    };

    MothershipProdigyClusterRecordV8 duplicate = makeV8();
    duplicate.bgpAuthorizedOriginPrefixes.push_back(duplicate.bgpAuthorizedOriginPrefixes[0]);
    suite.expect(writeAndRejectV8("duplicate-prefix-v8"_ctv, duplicate),
                 "provider_managed_bgp_v8_rejects_duplicate_prefix");

    MothershipProdigyClusterRecordV8 noncanonical = makeV8();
    noncanonical.bgpAuthorizedOriginPrefixes[0] = IPPrefix("2602:fac0::1", true, 40);
    suite.expect(writeAndRejectV8("noncanonical-prefix-v8"_ctv, noncanonical),
                 "provider_managed_bgp_v8_rejects_noncanonical_prefix");

    MothershipProdigyClusterRecordV8 ulaPrefix = makeV8();
    ulaPrefix.bgpAuthorizedOriginPrefixes[0] = IPPrefix("fd5a:4d53:1::", true, 96);
    suite.expect(writeAndRejectV8("ula-prefix-v8"_ctv, ulaPrefix),
                 "provider_managed_bgp_v8_rejects_restored_ula_prefix");

    MothershipProdigyClusterRecordV8 staticBGP = makeV8();
    staticBGP.cluster.bgp = localAdopted.bgp;
    suite.expect(writeAndRejectV8("static-bgp-v8"_ctv, staticBGP),
                 "provider_managed_bgp_v8_rejects_static_bgp");

    MothershipProdigyClusterRecordV8 unsupportedProvider = makeV8();
    unsupportedProvider.cluster.provider = MothershipClusterProvider::aws;
    suite.expect(writeAndRejectV8("unsupported-provider-v8"_ctv, unsupportedProvider),
                 "provider_managed_bgp_v8_rejects_unsupported_provider");

    MothershipProdigyClusterRecordV8 missingPropagation = makeV8();
    missingPropagation.cluster.propagateProviderCredentialToProdigy = false;
    suite.expect(writeAndRejectV8("missing-propagation-v8"_ctv, missingPropagation),
                 "provider_managed_bgp_v8_rejects_missing_propagation");

    MothershipProdigyClusterRecordV8 localDeployment = makeV8();
    localDeployment.cluster.deploymentMode = MothershipClusterDeploymentMode::local;
    suite.expect(writeAndRejectV8("local-deployment-v8"_ctv, localDeployment),
                 "provider_managed_bgp_v8_rejects_local_deployment");

    MothershipProdigyClusterRecordV8 incompatibleEnvironment = makeV8();
    incompatibleEnvironment.cluster.desiredEnvironment = ProdigyEnvironmentKind::dev;
    suite.expect(writeAndRejectV8("incompatible-environment-v8"_ctv, incompatibleEnvironment),
                 "provider_managed_bgp_v8_rejects_incompatible_environment");

    MothershipProdigyClusterRecordV8 falseIntent = makeV8();
    falseIntent.providerManagedBGP = false;
    suite.expect(writeAndRejectV8("false-intent-v8"_ctv, falseIntent),
                 "provider_managed_bgp_v8_rejects_false_intent_tail");

    MothershipProdigyClusterRecordV8 invalidSpare = makeV8();
    invalidSpare.spareMachineCount = 1;
    suite.expect(writeAndRejectV8("invalid-spare-v8"_ctv, invalidSpare),
                 "provider_managed_bgp_v8_rejects_invalid_spare_sidecar");
  }

  {
    constexpr auto v9Header = "PRODIGY-MOTHERSHIP-CLUSTER\nversion=9\n\n"_ctv;
    String v9Path = {}; v9Path.snprintf<"{}/public-ingress-v9"_ctv>(dbPath);
    MothershipProdigyClusterRecordV9 record = {};
    record.cluster = testLocal;
    record.cluster.name = "test-public-ingress-v9"_ctv;
    record.cluster.test.workspaceRoot = "/tmp/test-public-ingress-v9"_ctv;
    record.cluster.test.enableFakeIpv4Boundary = true;
    record.internalTransportProfile = record.cluster.internalTransportProfile;
    record.fakePublicIngressSourcePreservingIPv4 = "198.18.0.2"_ctv;
    String payload = {}, encoded = {}, failure = {};
    BitseryEngine::serialize(payload, record); encoded.assign(v9Header); encoded.append(payload);
    { TidesDB database(v9Path); suite.expect(database.write("clusters"_ctv, record.cluster.name, encoded, &failure), "public_ingress_v9_written"); }
    MothershipProdigyCluster loaded = {};
    suite.expect(MothershipClusterRegistry(v9Path).getCluster(record.cluster.name, loaded, &failure) &&
                     loaded.test.fakePublicIngressSourcePreservingIPv4.equals("198.18.0.2"_ctv),
                 "public_ingress_v9_roundtrip");
    record.fakePublicIngressSourcePreservingIPv4 = "198.19.0.2"_ctv;
    payload.clear(); encoded.assign(v9Header); BitseryEngine::serialize(payload, record); encoded.append(payload);
    { TidesDB database(v9Path); suite.expect(database.write("clusters"_ctv, "invalid-public-ingress-v9"_ctv, encoded, &failure), "public_ingress_invalid_v9_written"); }
    MothershipProdigyCluster rejected = {};
    suite.expect(!MothershipClusterRegistry(v9Path).getCluster("invalid-public-ingress-v9"_ctv, rejected, &failure),
                 "public_ingress_v9_rejects_invalid_address_tail");

    String v9UpsertPath = {};
    v9UpsertPath.snprintf<"{}/public-ingress-v9-upsert"_ctv>(dbPath);
    MothershipProdigyCluster desired = testLocal;
    desired.name = "test-public-ingress-v9-upsert"_ctv;
    desired.test.enableFakeIpv4Boundary = true;
    desired.test.fakePublicIngressSourcePreservingIPv4 = "198.18.0.2"_ctv;
    desired.controls.clear();
    MothershipProdigyCluster persisted = {}, reloaded = {};
    MothershipClusterRegistry v9Registry(v9UpsertPath);
    suite.expect(v9Registry.upsertCluster(desired, &persisted, &failure) &&
                     v9Registry.getCluster(desired.name, reloaded, &failure) &&
                     reloaded.test.fakePublicIngressSourcePreservingIPv4.equals("198.18.0.2"_ctv),
                 "public_ingress_v9_upsert_encodes_and_reloads");

    String nextHop = {};
    nextHop.snprintf<"10.0.{itoa}.10"_ctv>(uint64_t(reloaded.datacenterFragment - 1));
    Vector<MothershipTestPublicIngressBinding> bindings = {};
    bindings.push_back({String("198.18.0.1"_ctv), nextHop, 0x100, 0x200});
    bindings.push_back({String("198.18.0.2"_ctv), nextHop, 0x101, 0x200});
    const String source("198.18.0.2"_ctv);
    MothershipProdigyCluster applied = {};
    auto unconfigured = desired;
    unconfigured.name = "test-public-ingress-unconfigured"_ctv;
    unconfigured.test.fakePublicIngressBindings = bindings;
    suite.expect(!v9Registry.createCluster(unconfigured, nullptr, &failure) &&
                 failure.equals("new clusters require live public ingress binding configuration"_ctv),
                 "public_ingress_v11_cannot_be_seeded_by_cluster_creation");
    {
      MothershipClusterRegistry::BGPOriginPolicyLock lock = {};
      const bool policyLocked = v9Registry.lockBGPOriginPolicy(lock, &failure);
      String lockPath = v9Registry.path();
      lockPath.append(".bgp-origin-policy.lock"_ctv);
      const int concurrent = ::open(lockPath.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
      const bool mutationBlocked = concurrent >= 0 && ::flock(concurrent, LOCK_EX | LOCK_NB) != 0 &&
                                   errno == EWOULDBLOCK;
      if (concurrent >= 0) ::close(concurrent);
      suite.expect(policyLocked && mutationBlocked, "public_ingress_registry_write_fences_concurrent_subnet_mutation");
      suite.expect(policyLocked && v9Registry.persistTestPublicIngressPolicy(reloaded, source, bindings, lock, failure) &&
                   v9Registry.getCluster(desired.name, applied, &failure) &&
                   applied.test.fakePublicIngressSourcePreservingIPv4.equals(source) &&
                   applied.test.fakePublicIngressBindings == bindings,
                   "public_ingress_v11_commits_bindings_with_existing_source");
      suite.expect(v9Registry.persistTestPublicIngressPolicy(applied, source, bindings, lock, failure),
                   "public_ingress_v11_exact_repeat");
      suite.expect(!v9Registry.persistTestPublicIngressPolicy(reloaded, String(), {}, lock, failure),
                   "public_ingress_v11_rejects_stale_expected_state");
      auto foreign = bindings;
      foreign[0].nextHopIPv4 = "10.1.1.10"_ctv;
      suite.expect(!v9Registry.persistTestPublicIngressPolicy(applied, source, foreign, lock, failure),
                   "public_ingress_v11_rejects_foreign_next_hop");
    }
    suite.expect(v9Registry.upsertCluster(reloaded, nullptr, &failure) &&
                 v9Registry.getCluster(desired.name, applied, &failure) &&
                 applied.test.fakePublicIngressSourcePreservingIPv4.equals(source) &&
                 applied.test.fakePublicIngressBindings == bindings,
                 "public_ingress_v11_survives_unrelated_stale_record_write");
    {
      MothershipClusterRegistry::BGPOriginPolicyLock lock = {};
      suite.expect(v9Registry.lockBGPOriginPolicy(lock, &failure) &&
                   v9Registry.persistTestPublicIngressPolicy(applied, source, {}, lock, failure) &&
                   v9Registry.getCluster(desired.name, applied, &failure) &&
                   applied.test.fakePublicIngressBindings.empty() &&
                   applied.test.fakePublicIngressSourcePreservingIPv4.equals(source),
                   "public_ingress_v11_unbind_preserves_existing_source");
    }

    // A retained Wizard V10 record contains both public ingress hosts.  The
    // comma makes this 21 bytes, so this directly guards the former 15-byte
    // Bitsery bound as well as the record-header dispatch.
    constexpr auto v10Header = "PRODIGY-MOTHERSHIP-CLUSTER\nversion=10\n\n"_ctv;
    String v10Path = {};
    v10Path.snprintf<"{}/public-ingress-v10-dual"_ctv>(dbPath);
    MothershipProdigyClusterRecordV10 v10 = {};
    v10.cluster = testLocal;
    v10.cluster.name = "test-public-ingress-v10-dual"_ctv;
    v10.cluster.test.workspaceRoot = "/tmp/test-public-ingress-v10-dual"_ctv;
    v10.cluster.test.enableFakeIpv4Boundary = true;
    v10.internalTransportProfile = v10.cluster.internalTransportProfile;
    v10.fakePublicIngressSourcePreservingIPv4 = "198.18.0.1,198.18.0.2"_ctv;
    for (const MothershipProdigyClusterMachine& machine : v10.cluster.machines)
    {
      v10.adoptedMachineRackUUIDs.push_back(machine.rackUUID);
      v10.adoptedMachineUUIDs.push_back(machine.uuid);
    }
    payload.clear(); encoded.assign(v10Header); BitseryEngine::serialize(payload, v10); encoded.append(payload);
    { TidesDB database(v10Path); suite.expect(database.write("clusters"_ctv, v10.cluster.name, encoded, &failure), "public_ingress_v10_dual_written"); }
    MothershipProdigyCluster dualIngress = {};
    suite.expect(MothershipClusterRegistry(v10Path).getCluster(v10.cluster.name, dualIngress, &failure) &&
                     dualIngress.test.fakePublicIngressSourcePreservingIPv4.equals("198.18.0.1,198.18.0.2"_ctv),
                 "public_ingress_v10_dual_roundtrip");
  }

  {
    constexpr auto v6Header = "PRODIGY-MOTHERSHIP-CLUSTER\nversion=6\n\n"_ctv;
    String spareDbPath = {};
    spareDbPath.snprintf<"{}/test-spare-v6"_ctv>(dbPath);
    MothershipProdigyCluster spare = testLocal;
    spare.name = "test-spare-v6"_ctv;
    spare.test.spareMachineCount = 1;
    spare.test.storageDeviceCount = 0;
    spare.internalTransportProfile = MothershipInternalTransportProfile::aegisX25519V1;
    MothershipProdigyCluster storedSpare = {};
    String failure = {};
    MothershipProdigyCluster unsupportedSpare = spare;
    unsupportedSpare.test.storageDeviceCount = 1;
    suite.expect(!MothershipClusterRegistry(spareDbPath).createCluster(unsupportedSpare, nullptr, &failure), "test_spare_rejects_extra_storage");
    unsupportedSpare.test.storageDeviceCount = 0;
    unsupportedSpare.test.enableFakeIpv4Boundary = true;
    suite.expect(!MothershipClusterRegistry(spareDbPath).createCluster(unsupportedSpare, nullptr, &failure), "test_spare_rejects_fake_boundary");
    suite.expect(MothershipClusterRegistry(spareDbPath).createCluster(spare, &storedSpare, &failure), "create_test_spare_v6");
    suite.expect(storedSpare.test.spareMachineCount == 1, "create_test_spare_preserves_count");
    suite.expect(storedSpare.bootstrapSshUser.equals(defaultMothershipClusterSSHUser()), "create_test_spare_defaults_root_user");
    suite.expect(storedSpare.bootstrapSshPrivateKeyPath.equals(prodigyDefaultBootstrapSSHPrivateKeyPath()), "create_test_spare_defaults_private_path");
    suite.expect(prodigyBootstrapSSHKeyPackageConfigured(storedSpare.bootstrapSshKeyPackage), "create_test_spare_generates_client_key");
    suite.expect(prodigyBootstrapSSHKeyPackageConfigured(storedSpare.bootstrapSshHostKeyPackage), "create_test_spare_generates_host_key");
    suite.expect(storedSpare.remoteProdigyPath.equals(defaultMothershipRemoteProdigyPath()), "create_test_spare_defaults_remote_path");

    String encoded = {};
    {
      TidesDB database(spareDbPath);
      suite.expect(database.read("clusters"_ctv, spare.name, encoded, &failure), "test_spare_v6_record_read");
    }
    constexpr auto v14Header = "PRODIGY-MOTHERSHIP-CLUSTER\nversion=15\n\n"_ctv;
    const bool hasV14Header = encoded.size() >= v14Header.size() && std::memcmp(encoded.data(), v14Header.data(), v14Header.size()) == 0;
    suite.expect(hasV14Header, "test_spare_v15_header");
    MothershipProdigyCluster loadedSpare = {};
    suite.expect(MothershipClusterRegistry(spareDbPath).getCluster(spare.name, loadedSpare, &failure) && equalClusters(storedSpare, loadedSpare), "test_spare_v6_roundtrip");
    suite.expect(loadedSpare.bgpAuthorizedOriginPrefixes.empty(), "test_spare_v6_defaults_empty_bgp_origin_policy");
    suite.expect(!loadedSpare.providerManagedBGP, "legacy_v6_defaults_provider_managed_bgp_false");

    MothershipProdigyClusterRecordV6 invalidV6 = {};
    invalidV6.cluster = storedSpare;
    invalidV6.internalTransportProfile = storedSpare.internalTransportProfile;
    invalidV6.spareMachineCount = 0;
    String invalidPayload = {};
    BitseryEngine::serialize(invalidPayload, invalidV6);
    String invalidEncoded = {};
    invalidEncoded.append(v6Header);
    invalidEncoded.append(invalidPayload);
    {
      TidesDB database(spareDbPath);
      suite.expect(database.write("clusters"_ctv, "invalid-spare-v6"_ctv, invalidEncoded, &failure), "test_spare_v6_invalid_record_written");
    }
    MothershipProdigyCluster ignored = {};
    suite.expect(!MothershipClusterRegistry(spareDbPath).getCluster("invalid-spare-v6"_ctv, ignored, &failure), "test_spare_v6_rejects_zero_tail");

    invalidV6 = {};
    invalidV6.cluster = storedSpare;
    invalidV6.cluster.deploymentMode = MothershipClusterDeploymentMode::local;
    invalidV6.internalTransportProfile = storedSpare.internalTransportProfile;
    invalidV6.spareMachineCount = 1;
    BitseryEngine::serialize(invalidPayload, invalidV6);
    invalidEncoded.assign(v6Header);
    invalidEncoded.append(invalidPayload);
    {
      TidesDB database(spareDbPath);
      suite.expect(database.write("clusters"_ctv, "invalid-spare-v6-deployment"_ctv, invalidEncoded, &failure), "test_spare_v6_invalid_deployment_written");
    }
    suite.expect(!MothershipClusterRegistry(spareDbPath).getCluster("invalid-spare-v6-deployment"_ctv, ignored, &failure), "test_spare_v6_rejects_non_test_deployment");
  }

  {
    constexpr auto v3Header = "PRODIGY-MOTHERSHIP-CLUSTER\nversion=3\n\n"_ctv;
    MothershipProdigyClusterRecordV3 malformedRecord = {};
    malformedRecord.cluster = storedLocalAdopted;
    malformedRecord.adoptedMachineRackUUIDs.push_back(storedLocalAdopted.machines[0].rackUUID);
    String malformedPayload = {};
    BitseryEngine::serialize(malformedPayload, malformedRecord);
    String malformedValue = {};
    malformedValue.assign(v3Header);
    malformedValue.append(malformedPayload);
    String malformedDbPath = {};
    malformedDbPath.snprintf<"{}/malformed-v3"_ctv>(dbPath);
    String failure = {};
    {
      TidesDB database(malformedDbPath);
      suite.expect(database.write("clusters"_ctv, "rack-v3-malformed"_ctv, malformedValue, &failure), "rack_v3_malformed_record_written");
      suite.expect(failure.size() == 0, "rack_v3_malformed_record_write_no_failure");
    }
    MothershipClusterRegistry malformedRegistry(malformedDbPath);
    MothershipProdigyCluster ignored = {};
    bool decodedMalformed = malformedRegistry.getCluster("rack-v3-malformed"_ctv, ignored, &failure);
    suite.expect(decodedMalformed == false, "rack_v3_sidecar_length_rejected");
    suite.expect(failure.equals("cluster record decode failed"_ctv), "rack_v3_sidecar_length_rejection_reason");
  }

  {
    String failure = {};
    String encodedOriginal = {};
    {
      TidesDB database(dbPath);
      bool readV4 = database.read("clusters"_ctv, "local-homelab"_ctv, encodedOriginal, &failure);
      suite.expect(readV4, "adopted_uuid_v4_record_read");
      suite.expect(failure.size() == 0, "adopted_uuid_v4_record_read_no_failure");
    }
    constexpr auto v5Header = "PRODIGY-MOTHERSHIP-CLUSTER\nversion=5\n\n"_ctv;
    constexpr auto v4Header = "PRODIGY-MOTHERSHIP-CLUSTER\nversion=4\n\n"_ctv;
    constexpr auto v14Header = "PRODIGY-MOTHERSHIP-CLUSTER\nversion=15\n\n"_ctv;
    bool hasV14Header = encodedOriginal.size() >= v14Header.size() &&
                        std::memcmp(encodedOriginal.data(), v14Header.data(), v14Header.size()) == 0;
    suite.expect(hasV14Header, "tls_profile_migrates_to_v15_record_header");

    MothershipProdigyClusterRecordV5 aegisRecord = {};
    aegisRecord.cluster = storedLocalAdopted;
    aegisRecord.internalTransportProfile = MothershipInternalTransportProfile::aegisX25519V1;
    for (const auto& machine : storedLocalAdopted.machines)
    {
      aegisRecord.adoptedMachineRackUUIDs.push_back(machine.rackUUID);
      aegisRecord.adoptedMachineUUIDs.push_back(machine.uuid);
    }
    String aegisPayload = {};
    BitseryEngine::serialize(aegisPayload, aegisRecord);
    String aegisEncoded = {};
    aegisEncoded.append(v5Header);
    aegisEncoded.append(aegisPayload);
    String profileDbPath;
    profileDbPath.snprintf<"{}/transport-profile"_ctv>(dbPath);
    auto writeProfile = [&](const String& encoded) {
      failure.clear();
      TidesDB database(profileDbPath);
      return database.write("clusters"_ctv, "local-homelab"_ctv, encoded, &failure);
    };
    auto readProfile = [&](MothershipProdigyCluster& value) {
      failure.clear();
      MothershipClusterRegistry registry(profileDbPath);
      return registry.getCluster("local-homelab"_ctv, value, &failure);
    };
    suite.expect(writeProfile(aegisEncoded),
                 "aegis_profile_v5_record_written");
    MothershipProdigyCluster aegisLoaded = {};
    suite.expect(readProfile(aegisLoaded) &&
                     aegisLoaded.internalTransportProfile == MothershipInternalTransportProfile::aegisX25519V1,
                 "aegis_profile_v5_roundtrip");
    suite.expect(aegisLoaded.bgpAuthorizedOriginPrefixes.empty(),
                 "aegis_profile_v5_defaults_empty_bgp_origin_policy");

    aegisRecord.internalTransportProfile = MothershipInternalTransportProfile(99);
    BitseryEngine::serialize(aegisPayload, aegisRecord);
    aegisEncoded.assign(v5Header);
    aegisEncoded.append(aegisPayload);
    suite.expect(writeProfile(aegisEncoded) &&
                     !readProfile(aegisLoaded),
                 "aegis_profile_v5_rejects_unknown_profile");
    MothershipProdigyClusterRecordV4 legacyProfileRecord;
    legacyProfileRecord.cluster = storedLocalAdopted;
    legacyProfileRecord.cluster.internalTransportProfile = MothershipInternalTransportProfile::aegisX25519V1;
    legacyProfileRecord.adoptedMachineRackUUIDs = aegisRecord.adoptedMachineRackUUIDs;
    legacyProfileRecord.adoptedMachineUUIDs = aegisRecord.adoptedMachineUUIDs;
    BitseryEngine::serialize(aegisPayload, legacyProfileRecord);
    aegisEncoded.assign(v4Header);
    aegisEncoded.append(aegisPayload);
    suite.expect(writeProfile(aegisEncoded) &&
                     readProfile(aegisLoaded) &&
                     aegisLoaded.internalTransportProfile == MothershipInternalTransportProfile::tls,
                 "aegis_profile_v4_defaults_tls");
    suite.expect(aegisLoaded.bgpAuthorizedOriginPrefixes.empty(),
                 "aegis_profile_v4_defaults_empty_bgp_origin_policy");
    failure.clear();

    MothershipProdigyClusterRecordV4 malformedRecord = {};
    malformedRecord.cluster = storedLocalAdopted;
    for (const MothershipProdigyClusterMachine& machine : storedLocalAdopted.machines)
    {
      malformedRecord.adoptedMachineRackUUIDs.push_back(machine.rackUUID);
    }
    malformedRecord.adoptedMachineUUIDs.push_back(storedLocalAdopted.machines[0].uuid);
    String malformedPayload = {};
    BitseryEngine::serialize(malformedPayload, malformedRecord);
    String malformedValue = {};
    malformedValue.assign(v4Header);
    malformedValue.append(malformedPayload);
    String malformedDbPath = {};
    malformedDbPath.snprintf<"{}/malformed-v4"_ctv>(dbPath);
    {
      TidesDB database(malformedDbPath);
      bool wroteMalformed = database.write("clusters"_ctv, "adopted-uuid-v4-malformed"_ctv, malformedValue, &failure);
      suite.expect(wroteMalformed, "adopted_uuid_v4_malformed_record_written");
      suite.expect(failure.size() == 0, "adopted_uuid_v4_malformed_record_write_no_failure");
    }
    MothershipClusterRegistry malformedRegistry(malformedDbPath);
    MothershipProdigyCluster ignored = {};
    bool decodedMalformed = malformedRegistry.getCluster("adopted-uuid-v4-malformed"_ctv, ignored, &failure);
    suite.expect(decodedMalformed == false, "adopted_uuid_v4_uuid_sidecar_length_rejected");
    suite.expect(failure.equals("cluster record decode failed"_ctv), "adopted_uuid_v4_uuid_sidecar_length_rejection_reason");

    MothershipProdigyClusterRecordV4 malformedRackRecord = {};
    malformedRackRecord.cluster = storedLocalAdopted;
    malformedRackRecord.adoptedMachineRackUUIDs.push_back(storedLocalAdopted.machines[0].rackUUID);
    for (const MothershipProdigyClusterMachine& machine : storedLocalAdopted.machines)
    {
      malformedRackRecord.adoptedMachineUUIDs.push_back(machine.uuid);
    }
    malformedPayload.clear();
    BitseryEngine::serialize(malformedPayload, malformedRackRecord);
    malformedValue.assign(v4Header);
    malformedValue.append(malformedPayload);
    malformedDbPath.snprintf<"{}/malformed-v4-rack"_ctv>(dbPath);
    failure.clear();
    {
      TidesDB database(malformedDbPath);
      suite.expect(database.write("clusters"_ctv, "adopted-uuid-v4-rack-malformed"_ctv, malformedValue, &failure), "adopted_uuid_v4_rack_malformed_record_written");
      suite.expect(failure.size() == 0, "adopted_uuid_v4_rack_malformed_record_write_no_failure");
    }
    MothershipClusterRegistry malformedRackRegistry(malformedDbPath);
    failure.clear();
    bool decodedMalformedRack = malformedRackRegistry.getCluster("adopted-uuid-v4-rack-malformed"_ctv, ignored, &failure);
    suite.expect(decodedMalformedRack == false, "adopted_uuid_v4_rack_sidecar_length_rejected");
    suite.expect(failure.equals("cluster record decode failed"_ctv), "adopted_uuid_v4_rack_sidecar_length_rejection_reason");
  }

  {
    constexpr auto v3Header = "PRODIGY-MOTHERSHIP-CLUSTER\nversion=3\n\n"_ctv;
    MothershipProdigyClusterRecordV3 legacyRecord = {};
    legacyRecord.cluster = storedLocalAdopted;
    for (uint32_t index = 0; index < legacyRecord.cluster.machines.size(); ++index)
    {
      legacyRecord.adoptedMachineRackUUIDs.push_back(legacyRecord.cluster.machines[index].rackUUID);
      legacyRecord.cluster.machines[index].uuid = 0;
    }
    String legacyPayload = {};
    BitseryEngine::serialize(legacyPayload, legacyRecord);
    String legacyValue = {};
    legacyValue.assign(v3Header);
    legacyValue.append(legacyPayload);
    String legacyDbPath = {};
    legacyDbPath.snprintf<"{}/legacy-v3"_ctv>(dbPath);
    String failure = {};
    {
      TidesDB database(legacyDbPath);
      suite.expect(database.write("clusters"_ctv, "adopted-uuid-v3"_ctv, legacyValue, &failure), "adopted_uuid_v3_fixture_written");
      suite.expect(failure.size() == 0, "adopted_uuid_v3_fixture_write_no_failure");
    }
    MothershipClusterRegistry legacyRegistry(legacyDbPath);
    MothershipProdigyCluster decoded = {};
    suite.expect(legacyRegistry.getCluster("adopted-uuid-v3"_ctv, decoded, &failure), "adopted_uuid_v3_fixture_decodes");
    suite.expect(decoded.machines.size() == storedLocalAdopted.machines.size(), "adopted_uuid_v3_fixture_machine_count");
    if (decoded.machines.size() == storedLocalAdopted.machines.size())
    {
      suite.expect(decoded.machines[0].rackUUID == 101 && decoded.machines[1].rackUUID == 202 && decoded.machines[2].rackUUID == 303,
                   "adopted_uuid_v3_fixture_preserves_racks");
      suite.expect(decoded.machines[0].uuid == 0 && decoded.machines[1].uuid == 0 && decoded.machines[2].uuid == 0,
                   "adopted_uuid_v3_fixture_defaults_uuids_zero");
    }
  }

  {
    MothershipClusterRegistry registry(dbPath);
    String failure;

    MothershipProdigyCluster loadedLocal = {};
    MothershipProdigyCluster loadedLocalAdopted = {};
    MothershipProdigyCluster loadedRemoteCreated = {};
    MothershipProdigyCluster loadedRemoteAdopted = {};
    MothershipProdigyCluster loadedRemoteManagedGcp = {};
    MothershipProdigyCluster loadedRemoteMixed = {};
    MothershipProdigyCluster loadedRemoteVultrBGP = {};
    MothershipProdigyCluster loadedTestLocal = {};

    bool reopenGetLocal = registry.getCluster("local-alpha"_ctv, loadedLocal, &failure);
    if (!reopenGetLocal)
    {
      basics_log("detail reopen_get_local: %s\n", failure.c_str());
    }
    suite.expect(reopenGetLocal, "reopen_get_local");

    bool reopenGetRemoteCreated = registry.getCluster("managed-aws"_ctv, loadedRemoteCreated, &failure);
    if (!reopenGetRemoteCreated)
    {
      basics_log("detail reopen_get_remote_created: %s\n", failure.c_str());
    }
    suite.expect(reopenGetRemoteCreated, "reopen_get_remote_created");

    bool reopenGetLocalAdopted = registry.getCluster("local-homelab"_ctv, loadedLocalAdopted, &failure);
    if (!reopenGetLocalAdopted)
    {
      basics_log("detail reopen_get_local_adopted: %s\n", failure.c_str());
    }
    suite.expect(reopenGetLocalAdopted, "reopen_get_local_adopted");

    bool reopenGetRemoteAdopted = registry.getCluster("adopted-gcp"_ctv, loadedRemoteAdopted, &failure);
    if (!reopenGetRemoteAdopted)
    {
      basics_log("detail reopen_get_remote_adopted: %s\n", failure.c_str());
    }
    suite.expect(reopenGetRemoteAdopted, "reopen_get_remote_adopted");

    bool reopenGetRemoteManagedGcp = registry.getCluster("managed-gcp"_ctv, loadedRemoteManagedGcp, &failure);
    if (!reopenGetRemoteManagedGcp)
    {
      basics_log("detail reopen_get_remote_managed_gcp: %s\n", failure.c_str());
    }
    suite.expect(reopenGetRemoteManagedGcp, "reopen_get_remote_managed_gcp");

    bool reopenGetRemoteMixed = registry.getCluster("hybrid-azure"_ctv, loadedRemoteMixed, &failure);
    if (!reopenGetRemoteMixed)
    {
      basics_log("detail reopen_get_remote_mixed: %s\n", failure.c_str());
    }
    suite.expect(reopenGetRemoteMixed, "reopen_get_remote_mixed");

    bool reopenGetRemoteVultrBGP = registry.getCluster("remote-vultr-bgp"_ctv, loadedRemoteVultrBGP, &failure);
    if (!reopenGetRemoteVultrBGP)
    {
      basics_log("detail reopen_get_remote_vultr_bgp: %s\n", failure.c_str());
    }
    suite.expect(reopenGetRemoteVultrBGP, "reopen_get_remote_vultr_bgp");

    bool reopenGetTestLocal = registry.getCluster("test-local"_ctv, loadedTestLocal, &failure);
    if (!reopenGetTestLocal)
    {
      basics_log("detail reopen_get_test_local: %s\n", failure.c_str());
    }
    suite.expect(reopenGetTestLocal, "reopen_get_test_local");

    MothershipProdigyCluster loadedRemoteCreatedByUUID = {};
    String remoteCreatedIdentity = {};
    remoteCreatedIdentity.assignItoh(storedRemoteCreated.clusterUUID);
    bool reopenGetRemoteCreatedByUUID = registry.getClusterByIdentity(remoteCreatedIdentity, loadedRemoteCreatedByUUID, &failure);
    if (!reopenGetRemoteCreatedByUUID)
    {
      basics_log("detail reopen_get_remote_created_uuid: %s\n", failure.c_str());
    }
    suite.expect(reopenGetRemoteCreatedByUUID, "reopen_get_remote_created_by_uuid");

    MothershipProdigyCluster loadedRemoteMixedByUUID = {};
    String remoteMixedIdentity = {};
    remoteMixedIdentity.assignItoh(storedRemoteMixed.clusterUUID);
    bool reopenGetRemoteMixedByUUID = registry.getClusterByIdentity(remoteMixedIdentity, loadedRemoteMixedByUUID, &failure);
    if (!reopenGetRemoteMixedByUUID)
    {
      basics_log("detail reopen_get_remote_mixed_uuid: %s\n", failure.c_str());
    }
    suite.expect(reopenGetRemoteMixedByUUID, "reopen_get_remote_mixed_by_uuid");

    suite.expect(equalClusters(storedLocal, loadedLocal), "reopen_local_roundtrip");
    suite.expect(equalClusters(storedLocalAdopted, loadedLocalAdopted), "reopen_local_adopted_roundtrip");
    if (loadedLocalAdopted.machines.size() == 3)
    {
      suite.expect(loadedLocalAdopted.machines[0].rackUUID == 101 &&
                       loadedLocalAdopted.machines[1].rackUUID == 202 &&
                       loadedLocalAdopted.machines[2].rackUUID == 303,
                   "rack_v3_values_preserved");
    }
    else
    {
      suite.expect(false, "rack_v3_values_preserved");
    }
    suite.expect(equalClusters(storedTestLocal, loadedTestLocal), "reopen_test_local_roundtrip");
    suite.expect(loadedTestLocal.test.spareMachineCount == 0, "reopen_v4_test_record_defaults_spare_zero");
    suite.expect(equalClusters(storedRemoteCreated, loadedRemoteCreated), "reopen_remote_created_roundtrip");
    suite.expect(equalClusters(storedRemoteCreated, loadedRemoteCreatedByUUID), "reopen_remote_created_uuid_roundtrip");
    suite.expect(equalClusters(storedRemoteAdopted, loadedRemoteAdopted), "reopen_remote_adopted_roundtrip");
    suite.expect(equalClusters(storedRemoteManagedGcp, loadedRemoteManagedGcp), "reopen_remote_managed_gcp_roundtrip");
    suite.expect(equalClusters(storedRemoteMixed, loadedRemoteMixed), "reopen_remote_mixed_roundtrip");
    suite.expect(equalClusters(storedRemoteVultrBGP, loadedRemoteVultrBGP), "reopen_remote_vultr_bgp_roundtrip");
    suite.expect(equalClusters(storedRemoteMixed, loadedRemoteMixedByUUID), "reopen_remote_mixed_uuid_roundtrip");

    loadedTestLocal.desiredEnvironment = ProdigyEnvironmentKind::unknown;
    loadedTestLocal.environmentConfigured = true;
    loadedTestLocal.lastRefreshMs = 123'456'789;
    MothershipProdigyCluster refreshedTestLocal = {};
    bool upsertExistingTestLocal = registry.upsertCluster(loadedTestLocal, &refreshedTestLocal, &failure);
    if (!upsertExistingTestLocal)
    {
      basics_log("detail upsert_existing_test_local: %s\n", failure.c_str());
    }
    suite.expect(upsertExistingTestLocal, "upsert_existing_test_local");
    suite.expect(equalControls(storedTestLocal.controls, refreshedTestLocal.controls), "upsert_existing_test_local_controls");
    suite.expect(refreshedTestLocal.desiredEnvironment == ProdigyEnvironmentKind::dev, "upsert_existing_test_local_desired_environment_defaulted");
    suite.expect(refreshedTestLocal.lastRefreshMs == loadedTestLocal.lastRefreshMs, "upsert_existing_test_local_refresh_ms");

    bool removeLocal = registry.removeCluster("local-alpha"_ctv, &failure);
    if (!removeLocal)
    {
      basics_log("detail remove_local: %s\n", failure.c_str());
    }
    suite.expect(removeLocal, "remove_local");

    bool removeRemoteCreated = registry.removeCluster("managed-aws"_ctv, &failure);
    if (!removeRemoteCreated)
    {
      basics_log("detail remove_remote_created: %s\n", failure.c_str());
    }
    suite.expect(removeRemoteCreated, "remove_remote_created");

    bool removeLocalAdopted = registry.removeCluster("local-homelab"_ctv, &failure);
    if (!removeLocalAdopted)
    {
      basics_log("detail remove_local_adopted: %s\n", failure.c_str());
    }
    suite.expect(removeLocalAdopted, "remove_local_adopted");

    bool removeRemoteAdopted = registry.removeCluster("adopted-gcp"_ctv, &failure);
    if (!removeRemoteAdopted)
    {
      basics_log("detail remove_remote_adopted: %s\n", failure.c_str());
    }
    suite.expect(removeRemoteAdopted, "remove_remote_adopted");

    bool removeRemoteManagedGcp = registry.removeCluster("managed-gcp"_ctv, &failure);
    if (!removeRemoteManagedGcp)
    {
      basics_log("detail remove_remote_managed_gcp: %s\n", failure.c_str());
    }
    suite.expect(removeRemoteManagedGcp, "remove_remote_managed_gcp");

    bool removeRemoteMixed = registry.removeClusterByIdentity(remoteMixedIdentity, &failure);
    if (!removeRemoteMixed)
    {
      basics_log("detail remove_remote_mixed: %s\n", failure.c_str());
    }
    suite.expect(removeRemoteMixed, "remove_remote_mixed_by_uuid");

    bool removeRemoteVultrBGP = registry.removeCluster("remote-vultr-bgp"_ctv, &failure);
    if (!removeRemoteVultrBGP)
    {
      basics_log("detail remove_remote_vultr_bgp: %s\n", failure.c_str());
    }
    suite.expect(removeRemoteVultrBGP, "remove_remote_vultr_bgp");

    bool removeTopologyOwner = registry.removeCluster("topology-owner"_ctv, &failure);
    if (!removeTopologyOwner)
    {
      basics_log("detail remove_topology_owner: %s\n", failure.c_str());
    }
    suite.expect(removeTopologyOwner, "remove_topology_owner");

    bool removeSecondTestLocal = registry.removeCluster("test-local-second"_ctv, &failure);
    if (!removeSecondTestLocal)
    {
      basics_log("detail remove_second_test_local: %s\n", failure.c_str());
    }
    suite.expect(removeSecondTestLocal, "remove_second_test_local");

    bool removeTestLocal = registry.removeCluster("test-local"_ctv, &failure);
    if (!removeTestLocal)
    {
      basics_log("detail remove_test_local: %s\n", failure.c_str());
    }
    suite.expect(removeTestLocal, "remove_test_local");

    MothershipProdigyCluster recreatedRemoteMixed = remoteMixed;
    recreatedRemoteMixed.name = "hybrid-azure-recreated"_ctv;
    recreatedRemoteMixed.clusterUUID = storedRemoteMixed.clusterUUID;
    MothershipProdigyCluster recreatedStoredRemoteMixed = {};
    bool recreateRemoteMixedByFreedUUID = registry.createCluster(recreatedRemoteMixed, &recreatedStoredRemoteMixed, &failure);
    if (!recreateRemoteMixedByFreedUUID)
    {
      basics_log("detail recreate_remote_mixed_uuid: %s\n", failure.c_str());
    }
    suite.expect(recreateRemoteMixedByFreedUUID, "recreate_remote_mixed_with_freed_uuid");
    suite.expect(recreatedStoredRemoteMixed.clusterUUID == storedRemoteMixed.clusterUUID, "recreate_remote_mixed_with_freed_uuid_value");

    bool removeRecreatedRemoteMixed = registry.removeClusterByIdentity(remoteMixedIdentity, &failure);
    if (!removeRecreatedRemoteMixed)
    {
      basics_log("detail remove_recreated_remote_mixed: %s\n", failure.c_str());
    }
    suite.expect(removeRecreatedRemoteMixed, "remove_recreated_remote_mixed_by_uuid");

    Vector<MothershipProdigyCluster> clusters;
    bool listClustersEmpty = registry.listClusters(clusters, &failure);
    if (!listClustersEmpty)
    {
      basics_log("detail list_clusters_empty: %s\n", failure.c_str());
    }
    suite.expect(listClustersEmpty, "list_clusters_empty");
    suite.expect(clusters.size() == 0, "list_clusters_empty_count");
  }

  {
    // The tunnel-provider connectivity was removed. Mothership refuses to
    // create one, and a stored record that still names it fails closed with
    // a message naming the removed connectivity.
    String tunnelDbPath = {};
    tunnelDbPath.snprintf<"{}/tunnel"_ctv>(dbPath);
    String failure = {};
    const String expectedFailure =
        "cluster local-tunnel uses the removed tunnelProvider Mothership connectivity; "
        "this Mothership no longer supports it. Remove the cluster and recreate it with ssh connectivity"_ctv;

    MothershipProdigyCluster tunnel = local;
    tunnel.name = "local-tunnel"_ctv;
    tunnel.clusterUUID = 0x7001;
    tunnel.mothershipConnectivity.kind = MothershipConnectivityKind::reserved1;
    {
      MothershipClusterRegistry registry(tunnelDbPath);
      suite.expect(registry.createCluster(tunnel, nullptr, &failure) == false &&
                       failure.equals(expectedFailure),
                   "create_tunnel_provider_connectivity_rejected");
    }

    tunnel.mothershipConnectivity.kind = MothershipConnectivityKind::ssh;
    MothershipProdigyCluster storedTunnel = {};
    {
      MothershipClusterRegistry registry(tunnelDbPath);
      suite.expect(registry.createCluster(tunnel, &storedTunnel, &failure), "create_ssh_cluster_for_stored_tunnel_record");
    }
    String encoded = {};
    {
      TidesDB database(tunnelDbPath);
      suite.expect(database.read("clusters"_ctv, tunnel.name, encoded, &failure), "stored_tunnel_record_read");
    }
    MothershipConnectivity sshConnectivity = {};
    String connectivityBytes = {};
    BitseryEngine::serialize(connectivityBytes, sshConnectivity);
    const char *found = static_cast<const char *>(memmem(encoded.data(), encoded.size(),
                                                         connectivityBytes.data(), connectivityBytes.size()));
    suite.expect(found != nullptr, "stored_tunnel_record_has_empty_retired_connectivity_payload");
    if (found != nullptr)
    {
      const uint64_t offset = uint64_t(found - reinterpret_cast<const char *>(encoded.data()));
      String live = encoded;
      live[offset] = char(MothershipConnectivityKind::reserved1);
      {
        TidesDB database(tunnelDbPath);
        suite.expect(database.write("clusters"_ctv, tunnel.name, live, &failure), "stored_tunnel_record_written");
      }
      MothershipProdigyCluster loaded = {};
      failure.clear();
      suite.expect(MothershipClusterRegistry(tunnelDbPath).getCluster(tunnel.name, loaded, &failure) == false &&
                       failure.equals(expectedFailure),
                   "stored_tunnel_provider_cluster_fails_closed_with_message");
      Vector<MothershipProdigyCluster> listed = {};
      failure.clear();
      suite.expect(MothershipClusterRegistry(tunnelDbPath).listClusters(listed, &failure) == false &&
                       failure.equals(expectedFailure),
                   "stored_tunnel_provider_cluster_fails_list_closed_with_message");

      // A stored ssh record whose retired tunnel-provider payload is not
      // empty is rejected as well.
      live = encoded;
      live[offset + 1 + 1 + 8 + 1 + 4] = 1; // IPv4 egress peer
      {
        TidesDB database(tunnelDbPath);
        suite.expect(database.write("clusters"_ctv, tunnel.name, live, &failure), "stored_tunnel_payload_record_written");
      }
      failure.clear();
      suite.expect(MothershipClusterRegistry(tunnelDbPath).getCluster(tunnel.name, loaded, &failure) == false &&
                       failure.equals("cluster record decode failed"_ctv),
                   "stored_ssh_cluster_with_retired_tunnel_payload_rejected");
    }

    // A version 2 record carries the tunnel-provider kind in its own layout.
    constexpr auto v2Header = "PRODIGY-MOTHERSHIP-CLUSTER\nversion=2\n\n"_ctv;
    MothershipProdigyClusterRecordV2 v2Record = {};
    v2Record.cluster = storedTunnel;
    v2Record.connectivity.kind = MothershipConnectivityKind::reserved1;
    String v2Payload = {};
    BitseryEngine::serialize(v2Payload, v2Record);
    String v2Encoded = {};
    v2Encoded.append(v2Header);
    v2Encoded.append(v2Payload);
    {
      TidesDB database(tunnelDbPath);
      suite.expect(database.write("clusters"_ctv, tunnel.name, v2Encoded, &failure), "stored_v2_tunnel_record_written");
    }
    MothershipProdigyCluster loadedV2 = {};
    failure.clear();
    suite.expect(MothershipClusterRegistry(tunnelDbPath).getCluster(tunnel.name, loadedV2, &failure) == false &&
                     failure.equals(expectedFailure),
                 "stored_v2_tunnel_provider_cluster_fails_closed_with_message");
  }

  {
    String fleetPoolPath; fleetPoolPath.snprintf<"{}/public-ipv6-fleet"_ctv>(dbPath);
    MothershipClusterRegistry registry(fleetPoolPath); String failure = {};

    MothershipPublicIPv6FleetPool fleetPool = {};
    fleetPool.aggregate.network = IPAddress("2602:fac0::", true); fleetPool.aggregate.cidr = 40;
    MothershipPublicIPv6FleetPool recordedFleetPool = {}, loadedFleetPool = {};
    MothershipPublicIPv6FleetPool invalidFleetPool = {};
    invalidFleetPool.aggregate.network = IPAddress("fd00::", true); invalidFleetPool.aggregate.cidr = 40;
    suite.expect(!registry.registerPublicIPv6FleetPool(invalidFleetPool, recordedFleetPool, &failure),
                 "public_ipv6_fleet_pool_rejects_non_gua_aggregate");
    suite.expect(registry.registerPublicIPv6FleetPool(fleetPool, recordedFleetPool, &failure) &&
                     registry.loadPublicIPv6FleetPool(loadedFleetPool, &failure) &&
                     loadedFleetPool.aggregate.equals(fleetPool.aggregate),
                 "public_ipv6_fleet_pool_is_durable_separate_from_site_origins");
    {
      String normalPath = {}; normalPath.snprintf<"{}/normal-onboarding"_ctv>(dbPath);
      MothershipClusterRegistry normalRegistry(normalPath);
      MothershipPublicIPv6FleetPool normalRecorded = {};
      MothershipProdigyCluster normal = localAdopted, storedNormal = {}, loadedNormal = {};
      normal.name = "public-ipv6-normal-onboarding"_ctv;
      normal.controls[0].path = "/run/prodigy/public-ipv6-normal-onboarding.sock"_ctv;
      suite.expect(normalRegistry.registerPublicIPv6FleetPool(fleetPool, normalRecorded, &failure) &&
                        normalRegistry.createCluster(normal, &storedNormal, &failure) &&
                        normalRegistry.getCluster(normal.name, loadedNormal, &failure),
                    "public_ipv6_normal_onboarding_setup");
      IPPrefix derived = {};
      suite.expect(mothershipPublicIPv6DatacenterPrefix(fleetPool.aggregate, loadedNormal.datacenterFragment, derived) &&
                       mothershipClusterAuthorizesBGPOriginPrefix(loadedNormal, derived),
                   "public_ipv6_normal_onboarding_derives_exact_site_slice");
      suite.expect(normalRegistry.registerPublicIPv6FleetPool(fleetPool, normalRecorded, &failure) &&
                       normalRegistry.getCluster(normal.name, loadedNormal, &failure) &&
                       mothershipClusterAuthorizesBGPOriginPrefix(loadedNormal, derived),
                   "public_ipv6_normal_onboarding_identical_registration_converges");
      bool fleetOwned = false, manualOwned = true;
      suite.expect(normalRegistry.publicIPv6FleetOwnsOrigin(loadedNormal, derived, fleetOwned, &failure) && fleetOwned &&
                       normalRegistry.publicIPv6FleetOwnsOrigin(loadedNormal, IPPrefix("8.8.8.0", false, 24), manualOwned, &failure) && !manualOwned,
                   "public_ipv6_normal_onboarding_identifies_only_derived_grant_as_fleet_owned");
      MothershipClusterRegistry::BGPOriginPolicyLock policyLock = {};
      MothershipProdigyCluster wrongSlice = loadedNormal;
      wrongSlice.bgpAuthorizedOriginPrefixes.push_back(IPPrefix("2602:fac0:fe::", true, 48));
      suite.expect(normalRegistry.lockBGPOriginPolicy(policyLock, &failure) &&
                       !normalRegistry.upsertClusterBGPOriginPolicy(wrongSlice, policyLock, nullptr, &failure) &&
                       failure.equals("public IPv6 fleet origin policy may contain only this cluster's derived /48"_ctv),
                   "public_ipv6_normal_onboarding_rejects_other_site_slice");
    }

  }

  std::error_code cleanupError;
  std::filesystem::remove_all(std::string(reinterpret_cast<const char *>(dbPath.data()), dbPath.size()), cleanupError);
  suite.expect(!cleanupError, "cleanup_registry_directory");

  return (suite.failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
