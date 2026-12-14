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

static MothershipPhysicalFaultMachineObservation observation(uint128_t cluster, uint128_t machine,
                                                             uint64_t topology, char state)
{
  MothershipPhysicalFaultMachineObservation value = {};
  value.clusterUUID = cluster; value.machineUUID = machine; value.topologyVersion = topology;
  value.stateSHA256 = digest(state);
  return value;
}

static void localAdmittedRuntimeRecoveryRegressions(const String& path)
{
  // The active-workload recovery binds its runtime identities to the admitted
  // upgrade. The retired protocol-two interrupted rollout and its cross-cluster
  // gateway authorities are no longer admissible.
  MothershipLocalAuthorityRecoveryCohortRequest active;
  active.protocolVersion=MothershipLocalAuthorityRecoveryCohortRequest::admittedRuntimeUpgradeVersion;
  active.operationUUID=0xc102;active.clusterUUID=0xc0de;active.topologyVersion=17;
  active.timeoutMilliseconds=300000;
  auto& intent=active.runtime;
  intent.upgradeOperationUUID=0xe102;
  intent.bundlePath="/approved/runtime54.bundle.tar.zst"_ctv;
  intent.targetContractSHA256="9148f79b5ea66f6ff3d17831ddc487498181549bc77b547c427a9e35f8fa35ac"_ctv;
  const uint128_t machines[]={
    (uint128_t(0x0bf4487bf41a4eccULL)<<64)|0x9f3e5e316ff23a88ULL,
    (uint128_t(0x88e88d94e0de497dULL)<<64)|0x9ef43113fd04909bULL,
    (uint128_t(0xcbba7c68cf034a26ULL)<<64)|0xb1062449e8572b8aULL};
  const char *linuxIDs[]={"081d00c431314065990ff533082074f7","cc8defd48fde42c8b304c77971e19a29","0ef2a43f92fd48b8a04e3dd8e4eaf80d"};
  for(uint32_t i=0;i<3;++i) {
    MothershipLocalAuthorityRecoveryExecutor e;e.machineUUID=machines[i];e.boundaryUUID=i+100;
    e.executorOperationUUID=i+200;e.immutableBoundarySHA256=digest('a');active.executors.push_back(e);
    MothershipLocalRecoveryRuntimeMember m;m.machineUUID=machines[i];m.linuxMachineID.assign(linuxIDs[i]);
    m.beforeBootID="00000000-0000-4000-8000-000000000001"_ctv;m.runtimeRoot="/root/prodigy"_ctv;
    m.installRequired=true;intent.members.push_back(m);
  }
  String failure;bool resumed=false;
  auto objectSHA=[&](auto value){String bytes,hash;assert(BitseryEngine::serialize(bytes,value));assert(prodigyComputeSHA256Hex(bytes,hash));return hash;};
  MothershipUpgradeAdmissionRecord admission;
  admission.clusterUUID=active.clusterUUID;admission.operationID=intent.upgradeOperationUUID;
  admission.sourceBundleSHA256=digest('2');admission.sourceProdigySHA256=digest('3');
  admission.sourceContractSHA256=digest('b');admission.sourceMothershipSHA256=digest('c');admission.sourceReleaseID="source53"_ctv;
  admission.targetBundleSHA256=digest('4');admission.targetContractSHA256=intent.targetContractSHA256;
  admission.authorityGeneration=7;admission.masterUUID=machines[2];admission.masterBootNs=1;
  admission.semanticObservationSHA256=digest('d');admission.approvedPath=1;admission.runtimeBPFInventoryIdentical=true;admission.observationReceiptVersion=1;
  admission.observationReportSHA256=digest('e');admission.plannerInputSHA256=digest('f');admission.eligible=true;
  {
    MothershipClusterRegistry registry(path);MothershipUpgradeAdmissionRecord stored;
    assert(registry.recordUpgradeAdmission(admission,stored,resumed,&failure));intent.admissionSHA256=objectSHA(stored);
  }
  auto& identity=active.admittedRuntime;
  identity.sourceBundleSHA256=admission.sourceBundleSHA256;
  identity.sourceContractSHA256=admission.sourceContractSHA256;
  identity.sourceReleaseID=admission.sourceReleaseID;
  identity.sourceProdigySHA256=admission.sourceProdigySHA256;
  identity.sourceMothershipSHA256=admission.sourceMothershipSHA256;
  identity.sourceBinaryVersion="53"_ctv;
  identity.targetBundleSHA256=admission.targetBundleSHA256;
  identity.targetReleaseID="target54"_ctv;
  identity.targetProdigySHA256=digest('5');
  identity.targetMothershipSHA256=digest('9');identity.targetBinaryVersion="54"_ctv;
  identity.authorityGeneration=admission.authorityGeneration;identity.masterUUID=admission.masterUUID;
  identity.masterBootNs=admission.masterBootNs;
  identity.semanticObservationSHA256=admission.semanticObservationSHA256;
  for(uint16_t application=2;application<5;++application) {
    MothershipLocalRecoveryWorkloadIdentity workload;workload.applicationID=application;
    workload.deploymentID=(uint64_t(application)<<48)|uint64_t(application);
    workload.stateful=true;workload.shardGroups=3;workload.target=3;workload.targetBase=3;
    identity.workloads.push_back(workload);
  }
  identity.activeDeploymentCount=identity.workloads.size();
  assert(mothershipLocalAuthorityRecoveryCohortRequestValid(active,&failure));
  auto retiredInterrupted=active;
  retiredInterrupted.protocolVersion=MothershipLocalAuthorityRecoveryCohortRequest::interruptedUpgradeVersion;
  assert(!mothershipLocalAuthorityRecoveryCohortRequestValid(retiredInterrupted,&failure));
  {
    DeploymentStatusReport deployment={};deployment.versionID=2026102708;
    deployment.isStateful=true;deployment.nShardGroups=3;
    deployment.nTarget=9;deployment.nTargetBase=9;
    MothershipLocalRecoveryWorkloadIdentity observed;
    assert(mothershipLocalRecoveryWorkloadIdentityFromReport(4,deployment,observed));
    assert(observed.applicationID==4 && observed.deploymentID==((uint64_t(4)<<48)|2026102708));
    // Retained deployments are intentionally dormant while their healthy
    // containers remain materialized. Preserve that exact zero-target intent.
    deployment.nTarget=0;deployment.nTargetBase=0;
    assert(mothershipLocalRecoveryWorkloadIdentityFromReport(4,deployment,observed));
    assert(observed.target==0 && observed.targetBase==0 && observed.targetSurge==0);
    deployment.nTargetSurge=1;
    assert(!mothershipLocalRecoveryWorkloadIdentityFromReport(4,deployment,observed));
    deployment.nTargetSurge=0;
    deployment.versionID=uint64_t(1)<<48;
    assert(!mothershipLocalRecoveryWorkloadIdentityFromReport(4,deployment,observed));
  }
  MothershipLocalAuthorityRecoveryCohortRecord activeRecord;
  {
    MothershipClusterRegistry registry(path);
    auto rejects=[&](auto mutation) {auto bad=active;mutation(bad);assert(!registry.admitLocalAuthorityRecoveryCohort(bad,activeRecord,resumed,&failure));};
    rejects([](auto& r){r.protocolVersion=MothershipLocalAuthorityRecoveryCohortRequest::interruptedUpgradeVersion;});
    rejects([](auto& r){r.runtime.admissionSHA256=digest('0');});
    rejects([](auto& r){r.runtime.targetContractSHA256=digest('0');});
    rejects([](auto& r){r.runtime.members[0].runtimeRoot="/srv/prodigy"_ctv;});
    assert(registry.admitLocalAuthorityRecoveryCohort(active,activeRecord,resumed,&failure) && !resumed);
    assert(registry.admitLocalAuthorityRecoveryCohort(active,activeRecord,resumed,&failure) && resumed);
    auto changed=active;changed.admittedRuntime.sourceBundleSHA256=digest('0');
    assert(!registry.admitLocalAuthorityRecoveryCohort(changed,activeRecord,resumed,&failure));
    changed=active;changed.runtime.members[1].beforeBootID="00000000-0000-4000-8000-000000000009"_ctv;
    assert(!registry.admitLocalAuthorityRecoveryCohort(changed,activeRecord,resumed,&failure));
  }
  ClusterStatusReport activeReport={};activeReport.hasTopology=true;
  activeReport.topology.version=active.topologyVersion;activeReport.nMachines=3;activeReport.nApplications=3;
  for(const auto& member:active.runtime.members) {
    ClusterMachine machine;machine.uuid=member.machineUUID;machine.isBrain=true;
    machine.kind=MachineConfig::MachineKind::vm;machine.backing=ClusterMachineBacking::owned;
    machine.lifetime=MachineLifetime::owned;activeReport.topology.machines.push_back(machine);
    MachineStatusReport status;status.machineUUID.assignItoh(member.machineUUID);
    status.isBrain=status.runtimeReady=status.controlPlaneReachable=true;status.state="healthy"_ctv;
    status.updateStage="idle"_ctv;status.currentMaster=member.machineUUID==identity.masterUUID;
    status.runningProdigyVersion=identity.sourceBinaryVersion;
    status.approvedBundleSHA256=identity.sourceBundleSHA256;activeReport.machineReports.push_back(status);
  }
  for(const auto& workload:identity.workloads) {
    ApplicationStatusReport application;application.applicationID=workload.applicationID;
    DeploymentStatusReport deployment;deployment.versionID=workload.deploymentID&((uint64_t(1)<<48)-1);
    deployment.isStateful=workload.stateful;deployment.nShardGroups=workload.shardGroups;
    deployment.nTarget=workload.target;deployment.nTargetBase=workload.targetBase;
    deployment.nTargetSurge=workload.targetSurge;application.deploymentReports.push_back(deployment);
    activeReport.applicationReports.push_back(std::move(application));
  }
  assert(mothershipLocalRecoveryRuntimeReportValid(active,activeReport,false));
  auto bad=activeReport;bad.applicationReports[1].deploymentReports[0].nTarget=4;
  assert(!mothershipLocalRecoveryRuntimeReportValid(active,bad,false));
  bad=activeReport;bad.machineReports[0].approvedBundleSHA256=digest('0');
  assert(!mothershipLocalRecoveryRuntimeReportValid(active,bad,false));
  for(auto& status:activeReport.machineReports) {
    status.runningProdigyVersion=identity.targetBinaryVersion;
    status.approvedBundleSHA256=identity.targetBundleSHA256;
  }
  assert(mothershipLocalRecoveryRuntimeReportValid(active,activeReport,true));

  // A released protocol-three cohort remains immutable history. A completed
  // protocol-four successor may discharge it for later admissions only when
  // the durable predecessor hash and every runtime boundary remain exact.
  const String activeBoots[]={"00000000-0000-4000-8000-000000000011"_ctv,
                              "00000000-0000-4000-8000-000000000012"_ctv,
                              "00000000-0000-4000-8000-000000000013"_ctv};
  {
    MothershipClusterRegistry registry(path);
    for(const auto& executor:active.executors)
      assert(registry.advanceLocalAuthorityRecoveryCohort(active.operationUUID,executor.boundaryUUID,
          MothershipLocalAuthorityRecoveryPhase::armed,digest('a'),activeRecord,resumed,&failure));
    for(uint32_t index=0;index<3;++index) {
      auto progress=activeRecord.runtimeProgress[index];progress.installDispatched=true;
      progress.stateSHA256=digest('b');progress.secretsSHA256=digest('c');
      assert(registry.checkpointLocalRecoveryRuntime(active.operationUUID,progress,activeRecord,&failure));
    }
    for(const auto& executor:active.executors)
      assert(registry.advanceLocalAuthorityRecoveryCohort(active.operationUUID,executor.boundaryUUID,
          MothershipLocalAuthorityRecoveryPhase::released,digest('d'),activeRecord,resumed,&failure));
    for(uint32_t index=0;index<3;++index) {
      auto progress=activeRecord.runtimeProgress[index];progress.activationBootID=activeBoots[index];
      assert(registry.checkpointLocalRecoveryRuntime(active.operationUUID,progress,activeRecord,&failure));
    }
    assert(activeRecord.phase==MothershipLocalAuthorityRecoveryPhase::released);
  }
  const String releasedActiveSHA=objectSHA(activeRecord);

  auto superseding=active;
  superseding.protocolVersion=
      MothershipLocalAuthorityRecoveryCohortRequest::admittedRuntimeSupersedingUpgradeVersion;
  superseding.operationUUID=0xc103;superseding.runtime.upgradeOperationUUID=0xe103;
  superseding.runtime.predecessorRecoveryUUID=active.operationUUID;
  superseding.runtime.predecessorRecoverySHA256=releasedActiveSHA;
  superseding.runtime.targetContractSHA256=digest('4');
  for(uint32_t index=0;index<3;++index)
    superseding.runtime.members[index].beforeBootID=activeBoots[index];
  auto& supersedingIdentity=superseding.admittedRuntime;
  supersedingIdentity.sourceBundleSHA256=identity.targetBundleSHA256;
  supersedingIdentity.sourceContractSHA256=active.runtime.targetContractSHA256;
  supersedingIdentity.sourceReleaseID=identity.targetReleaseID;
  supersedingIdentity.sourceProdigySHA256=identity.targetProdigySHA256;
  supersedingIdentity.sourceMothershipSHA256=identity.targetMothershipSHA256;
  supersedingIdentity.sourceBinaryVersion=identity.targetBinaryVersion;
  supersedingIdentity.targetBundleSHA256=digest('5');
  supersedingIdentity.targetReleaseID="target55"_ctv;
  supersedingIdentity.targetProdigySHA256=digest('6');
  supersedingIdentity.targetMothershipSHA256=digest('7');
  supersedingIdentity.targetBinaryVersion="55"_ctv;
  MothershipUpgradeAdmissionRecord supersedingAdmission=admission;
  supersedingAdmission.operationID=superseding.runtime.upgradeOperationUUID;
  supersedingAdmission.sourceBundleSHA256=supersedingIdentity.sourceBundleSHA256;
  supersedingAdmission.sourceContractSHA256=supersedingIdentity.sourceContractSHA256;
  supersedingAdmission.sourceReleaseID=supersedingIdentity.sourceReleaseID;
  supersedingAdmission.sourceProdigySHA256=supersedingIdentity.sourceProdigySHA256;
  supersedingAdmission.sourceMothershipSHA256=supersedingIdentity.sourceMothershipSHA256;
  supersedingAdmission.targetBundleSHA256=supersedingIdentity.targetBundleSHA256;
  supersedingAdmission.targetContractSHA256=superseding.runtime.targetContractSHA256;
  supersedingAdmission.eligible=false;
  supersedingAdmission.approvedPath=0;
  supersedingAdmission.firstStopGate=
      "generation-fenced peer upgrade observation is incomplete"_ctv;
  MothershipLocalAuthorityRecoveryCohortRecord supersedingRecord;
  {
    MothershipClusterRegistry registry(path);MothershipUpgradeAdmissionRecord stored;
    assert(registry.recordUpgradeAdmission(supersedingAdmission,stored,resumed,&failure));
    superseding.runtime.admissionSHA256=objectSHA(stored);
    assert(mothershipLocalAuthorityRecoveryCohortRequestValid(superseding,&failure));
    assert(mothershipLocalReleasedRuntimeRecoveryCanBeSuperseded(
        activeRecord,releasedActiveSHA,superseding,&failure));

    auto rejects=[&](auto mutation) {auto changed=superseding;mutation(changed);
      assert(!mothershipLocalReleasedRuntimeRecoveryCanBeSuperseded(
          activeRecord,releasedActiveSHA,changed,&failure));};
    rejects([](auto& value){value.runtime.predecessorRecoverySHA256=digest('0');});
    rejects([](auto& value){value.admittedRuntime.sourceBundleSHA256=digest('0');});
    rejects([](auto& value){++value.admittedRuntime.workloads[0].target;
                            ++value.admittedRuntime.workloads[0].targetBase;});
    rejects([](auto& value){value.executors[0].immutableBoundarySHA256=digest('0');});

    auto missing=superseding;missing.runtime.predecessorRecoverySHA256=digest('0');
    assert(mothershipLocalAuthorityRecoveryCohortRequestValid(missing,&failure));
    assert(!registry.admitLocalAuthorityRecoveryCohort(missing,supersedingRecord,resumed,&failure));
    assert(registry.admitLocalAuthorityRecoveryCohort(superseding,supersedingRecord,resumed,&failure) && !resumed);
    assert(registry.admitLocalAuthorityRecoveryCohort(superseding,supersedingRecord,resumed,&failure) && resumed);
  }

  const String supersedingBoots[]={"00000000-0000-4000-8000-000000000021"_ctv,
                                    "00000000-0000-4000-8000-000000000022"_ctv,
                                    "00000000-0000-4000-8000-000000000023"_ctv};
  {
    MothershipClusterRegistry registry(path);
    for(const auto& executor:superseding.executors)
      assert(registry.advanceLocalAuthorityRecoveryCohort(superseding.operationUUID,executor.boundaryUUID,
          MothershipLocalAuthorityRecoveryPhase::armed,digest('8'),supersedingRecord,resumed,&failure));
    for(uint32_t index=0;index<3;++index) {
      auto progress=supersedingRecord.runtimeProgress[index];progress.installDispatched=true;
      progress.stateSHA256=digest('9');progress.secretsSHA256=digest('a');
      assert(registry.checkpointLocalRecoveryRuntime(superseding.operationUUID,progress,supersedingRecord,&failure));
    }
    for(const auto& executor:superseding.executors)
      assert(registry.advanceLocalAuthorityRecoveryCohort(superseding.operationUUID,executor.boundaryUUID,
          MothershipLocalAuthorityRecoveryPhase::released,digest('b'),supersedingRecord,resumed,&failure));
    for(uint32_t index=0;index<3;++index) {
      auto progress=supersedingRecord.runtimeProgress[index];
      progress.activationBootID=supersedingBoots[index];
      assert(registry.checkpointLocalRecoveryRuntime(
          superseding.operationUUID,progress,supersedingRecord,&failure));
    }
    for(const auto& executor:superseding.executors)
      assert(registry.advanceLocalAuthorityRecoveryCohort(superseding.operationUUID,executor.boundaryUUID,
          MothershipLocalAuthorityRecoveryPhase::recovered,digest('c'),supersedingRecord,resumed,&failure));
    assert(supersedingRecord.phase==MothershipLocalAuthorityRecoveryPhase::recovered);
    MothershipLocalAuthorityRecoveryCohortRecord loaded;
    assert(registry.loadLocalAuthorityRecoveryCohort(superseding.operationUUID,loaded,&failure));
    assert(mothershipLocalAuthorityRecoveryCohortRecordValid(loaded,&failure));
  }

  auto future=superseding;
  future.protocolVersion=MothershipLocalAuthorityRecoveryCohortRequest::admittedRuntimeUpgradeVersion;
  future.operationUUID=0xc104;future.runtime.upgradeOperationUUID=0xe104;
  future.runtime.predecessorRecoveryUUID=0;future.runtime.predecessorRecoverySHA256.clear();
  future.runtime.targetContractSHA256=digest('d');
  for(uint32_t index=0;index<3;++index)
    future.runtime.members[index].beforeBootID=supersedingBoots[index];
  auto& futureIdentity=future.admittedRuntime;
  futureIdentity.sourceBundleSHA256=supersedingIdentity.targetBundleSHA256;
  futureIdentity.sourceContractSHA256=superseding.runtime.targetContractSHA256;
  futureIdentity.sourceReleaseID=supersedingIdentity.targetReleaseID;
  futureIdentity.sourceProdigySHA256=supersedingIdentity.targetProdigySHA256;
  futureIdentity.sourceMothershipSHA256=supersedingIdentity.targetMothershipSHA256;
  futureIdentity.sourceBinaryVersion=supersedingIdentity.targetBinaryVersion;
  futureIdentity.targetBundleSHA256=digest('e');futureIdentity.targetReleaseID="target56"_ctv;
  futureIdentity.targetProdigySHA256=digest('f');futureIdentity.targetMothershipSHA256=digest('1');
  futureIdentity.targetBinaryVersion="56"_ctv;
  MothershipUpgradeAdmissionRecord futureAdmission=supersedingAdmission;
  futureAdmission.operationID=future.runtime.upgradeOperationUUID;
  futureAdmission.sourceBundleSHA256=futureIdentity.sourceBundleSHA256;
  futureAdmission.sourceContractSHA256=futureIdentity.sourceContractSHA256;
  futureAdmission.sourceReleaseID=futureIdentity.sourceReleaseID;
  futureAdmission.sourceProdigySHA256=futureIdentity.sourceProdigySHA256;
  futureAdmission.sourceMothershipSHA256=futureIdentity.sourceMothershipSHA256;
  futureAdmission.targetBundleSHA256=futureIdentity.targetBundleSHA256;
  futureAdmission.targetContractSHA256=future.runtime.targetContractSHA256;
  {
    MothershipClusterRegistry registry(path);MothershipUpgradeAdmissionRecord stored;
    assert(registry.recordUpgradeAdmission(futureAdmission,stored,resumed,&failure));
    future.runtime.admissionSHA256=objectSHA(stored);
    assert(mothershipLocalAuthorityRecoveryCohortRequestValid(future,&failure));
    MothershipLocalAuthorityRecoveryCohortRecord futureRecord;
    assert(registry.admitLocalAuthorityRecoveryCohort(future,futureRecord,resumed,&failure) && !resumed);
  }
}

static void unreadyUpgradeReportRegressions()
{
  const uint128_t targetMachine = 0x101;
  MothershipProdigyCluster cluster = {};
  cluster.clusterUUID = 0x201;
  for (uint128_t machineUUID : {targetMachine, uint128_t(0x102), uint128_t(0x103)})
  {
    ClusterMachine machine = {};
    machine.uuid = machineUUID;
    machine.isBrain = true;
    cluster.topology.machines.push_back(machine);
  }

  MothershipUpgradeAdmissionRecord admission = {};
  admission.clusterUUID = cluster.clusterUUID;
  admission.operationID = 0x301;
  admission.sourceBundleSHA256 = digest('a');
  admission.targetBundleSHA256 = digest('b');
  admission.targetContractSHA256 = digest('c');
  admission.authorityGeneration = 41;
  admission.masterUUID = 0x103;
  admission.masterBootNs = 71;
  // Deliberately unrelated to the post-reboot report: deployment must obtain a
  // fresh normal admission rather than reusing this pre-reboot semantic digest.
  admission.semanticObservationSHA256 = digest('d');

  MothershipUpgradeAdmissionReport complete = {};
  complete.clusterUUID = cluster.clusterUUID;
  complete.observationReceiptVersion = 12;
  complete.authorityGeneration = admission.authorityGeneration;
  complete.masterUUID = admission.masterUUID;
  complete.masterBootNs = admission.masterBootNs;
  complete.master = true;
  complete.authorityQuorumHealthy = true;
  complete.authorityAcknowledged = true;
  complete.recoveryWitnessAcknowledged = true;
  complete.currentUpdaterSupportsSerialFollowers = true;
  complete.fleetBundleDigestsFresh = true;
  complete.fleetInventoriesFresh = true;
  complete.observationComplete = true;
  complete.commissionedBrainCount = 3;
  complete.healthyCommissionedBrainCount = 3;
  complete.commissionedPeerTransportVerified = true;
  complete.operationID.assignItoh(admission.operationID);
  complete.targetBundleSHA256 = admission.targetBundleSHA256;
  complete.targetContractSHA256 = admission.targetContractSHA256;
  complete.requiredStagingBytes = 1'048'576;
  complete.stagingCapacityResponsesComplete = true;
  complete.stagingCapacityComplete = true;
  complete.masterApprovedBundleSHA256 = admission.sourceBundleSHA256;
  for (const auto& machine : cluster.topology.machines)
  {
    ProdigyUpgradeAdmissionPeerObservation peer = {};
    const bool masterSelf = machine.uuid == admission.masterUUID;
    peer.brainUUID = peer.machineUUID = machine.uuid;
    peer.receiptVersion = complete.observationReceiptVersion;
    peer.authorityGeneration = admission.authorityGeneration;
    peer.requesterTransportGeneration = masterSelf ? 0 : (machine.uuid == targetMachine ? 99 : 7);
    peer.masterUUID = masterSelf ? 0 : admission.masterUUID;
    peer.masterBootNs = masterSelf ? 0 : admission.masterBootNs;
    peer.codeSupportsSerialFollowers = true;
    peer.localInstalledBundleVerified = true;
    peer.stateUploadFresh = true;
    peer.authorityAcknowledged = true;
    peer.recoveryWitnessAcknowledged = true;
    peer.operationID = complete.operationID;
    peer.targetBundleSHA256 = complete.targetBundleSHA256;
    peer.targetContractSHA256 = complete.targetContractSHA256;
    peer.requiredStagingBytes = complete.requiredStagingBytes;
    peer.stagingAvailableBytes = complete.requiredStagingBytes * 2;
    peer.stagingCapacityProbeComplete = true;
    peer.stagingCapacityVerified = true;
    peer.installedBundleSHA256 = admission.sourceBundleSHA256;
    complete.peers.push_back(std::move(peer));
  }

  String failure = {};
  assert(mothershipLocalVMUnreadyUpgradeReportValid(
      complete, admission, cluster, targetMachine, true, 11, &failure));

  auto invalid = complete;
  invalid.observationComplete = false;
  assert(!mothershipLocalVMUnreadyUpgradeReportValid(
      invalid, admission, cluster, targetMachine, true, 11, &failure));
  assert(failure == "unready local VM recovery authority proof field=observation-complete"_ctv);
  invalid = complete; invalid.fleetInventoriesFresh = false;
  assert(!mothershipLocalVMUnreadyUpgradeReportValid(
      invalid, admission, cluster, targetMachine, true, 11, &failure));
  invalid = complete; invalid.fleetBundleDigestsFresh = false;
  assert(!mothershipLocalVMUnreadyUpgradeReportValid(
      invalid, admission, cluster, targetMachine, true, 11, &failure));
  invalid = complete; ++invalid.authorityGeneration;
  assert(!mothershipLocalVMUnreadyUpgradeReportValid(
      invalid, admission, cluster, targetMachine, true, 11, &failure));
  invalid = complete; invalid.masterApprovedBundleSHA256 = digest('0');
  assert(!mothershipLocalVMUnreadyUpgradeReportValid(
      invalid, admission, cluster, targetMachine, true, 11, &failure));
  invalid = complete; invalid.peers[2].masterUUID = admission.masterUUID;
  assert(!mothershipLocalVMUnreadyUpgradeReportValid(
      invalid, admission, cluster, targetMachine, true, 11, &failure));
  invalid = complete; invalid.peers[2].requesterTransportGeneration = 1;
  assert(!mothershipLocalVMUnreadyUpgradeReportValid(
      invalid, admission, cluster, targetMachine, true, 11, &failure));
  invalid = complete; invalid.peers[0].masterUUID = 0;
  assert(!mothershipLocalVMUnreadyUpgradeReportValid(
      invalid, admission, cluster, targetMachine, true, 11, &failure));
  invalid = complete; ++invalid.peers[0].masterBootNs;
  assert(!mothershipLocalVMUnreadyUpgradeReportValid(
      invalid, admission, cluster, targetMachine, true, 11, &failure));
  invalid = complete; invalid.peers[1].installedBundleSHA256 = digest('0');
  assert(!mothershipLocalVMUnreadyUpgradeReportValid(
      invalid, admission, cluster, targetMachine, true, 11, &failure));
  invalid = complete; invalid.peers[1].targetBundleSHA256 = digest('0');
  assert(!mothershipLocalVMUnreadyUpgradeReportValid(
      invalid, admission, cluster, targetMachine, true, 11, &failure));
  invalid = complete; invalid.peers[2].machineUUID = 0x999;
  assert(!mothershipLocalVMUnreadyUpgradeReportValid(
      invalid, admission, cluster, targetMachine, true, 11, &failure));
  invalid = complete; --invalid.peers[1].requiredStagingBytes;
  assert(!mothershipLocalVMUnreadyUpgradeReportValid(
      invalid, admission, cluster, targetMachine, true, 11, &failure));

  auto incomplete = complete;
  incomplete.observationComplete = false;
  incomplete.fleetBundleDigestsFresh = false;
  incomplete.fleetInventoriesFresh = false;
  incomplete.healthyCommissionedBrainCount = 2;
  incomplete.peers[0].stateUploadFresh = false;
  assert(mothershipLocalVMUnreadyUpgradeReportValid(
      incomplete, admission, cluster, targetMachine, false, 0, &failure));
  assert(mothershipLocalVMUnreadyUpgradePreRecoveryReportValid(
      incomplete, admission, cluster, targetMachine, &failure));
  assert(mothershipLocalVMUnreadyUpgradePreRecoveryReportValid(
      complete, admission, cluster, targetMachine, &failure));
  auto hybrid = complete;
  hybrid.fleetInventoriesFresh = false;
  assert(!mothershipLocalVMUnreadyUpgradePreRecoveryReportValid(
      hybrid, admission, cluster, targetMachine, &failure));
  hybrid = incomplete;
  hybrid.healthyCommissionedBrainCount = 3;
  assert(!mothershipLocalVMUnreadyUpgradePreRecoveryReportValid(
      hybrid, admission, cluster, targetMachine, &failure));
  incomplete.peers[1].stateUploadFresh = false;
  incomplete.healthyCommissionedBrainCount = 1;
  assert(!mothershipLocalVMUnreadyUpgradeReportValid(
      incomplete, admission, cluster, targetMachine, false, 0, &failure));
}

int main()
{
  std::string directoryTemplatePath = prodigyTestScratchTemplate("prodigy-g6-registry-XXXXXX"); char *directoryTemplate = directoryTemplatePath.data();
  char *directory = ::mkdtemp(directoryTemplate);
  assert(directory != nullptr);
  struct ScopedDirectory {
    std::filesystem::path path;
    ~ScopedDirectory() { std::filesystem::remove_all(path); }
  } cleanup {directory};

  String path(directory), failure = {};
  unreadyUpgradeReportRegressions();
  constexpr uint128_t sourceClusterUUID = 0x301, targetClusterUUID = 0x302;
  constexpr uint128_t selectorMachineUUID = 0x603, targetEndpointMachineUUID = 0x602;

  {
    MothershipClusterRegistry registry(path);
    bool resumed = false;

    MothershipLocalMembershipCleanupRecord cleanupIntent = {};
    cleanupIntent.clusterUUID = 0xa01;
    cleanupIntent.desiredSpecSHA256 = digest('a');
    MothershipLocalMembershipCleanupMachine cleanupMachine = {};
    cleanupMachine.machine.source = MothershipClusterMachineSource::adopted;
    cleanupMachine.machine.backing = ClusterMachineBacking::owned;
    cleanupMachine.machine.kind = MachineConfig::MachineKind::vm;
    cleanupMachine.machine.lifetime = MachineLifetime::owned;
    cleanupMachine.machine.isBrain = true;
    cleanupMachine.machine.ssh.address = "10.66.6.2"_ctv;
    cleanupMachine.machine.ssh.user = "root"_ctv;
    cleanupMachine.machine.ssh.port = 22;
    cleanupMachine.machine.uuid = 0xa02;
    cleanupMachine.machine.rackUUID = 17;
    cleanupIntent.machines.push_back(cleanupMachine);
    cleanupMachine.machine.ssh.address = "10.66.6.3"_ctv;
    cleanupMachine.machine.uuid = 0xa03;
    cleanupMachine.machine.rackUUID = 19;
    cleanupIntent.machines.push_back(cleanupMachine);
    MothershipLocalMembershipCleanupRecord storedCleanup = {};
    assert(registry.admitLocalMembershipCleanup(
        cleanupIntent, storedCleanup, resumed, &failure) && !resumed);
    assert(storedCleanup.machines.size() == 2 &&
           storedCleanup.machines[0].machine.uuid == 0xa02 &&
           storedCleanup.machines[0].machine.rackUUID == 17 &&
           storedCleanup.machines[1].machine.uuid == 0xa03 &&
           storedCleanup.machines[1].machine.rackUUID == 19);
    assert(registry.admitLocalMembershipCleanup(
        cleanupIntent, storedCleanup, resumed, &failure) && resumed);
    auto conflictingCleanup = cleanupIntent;
    conflictingCleanup.desiredSpecSHA256 = digest('b');
    assert(!registry.admitLocalMembershipCleanup(
        conflictingCleanup, storedCleanup, resumed, &failure));
    conflictingCleanup = cleanupIntent;
    conflictingCleanup.machines[1].machine.uuid++;
    assert(!registry.admitLocalMembershipCleanup(
        conflictingCleanup, storedCleanup, resumed, &failure));
    assert(registry.commitLocalMembershipCleanup(
        cleanupIntent.clusterUUID, cleanupIntent.desiredSpecSHA256,
        storedCleanup, resumed, &failure) && !resumed);
    assert(registry.commitLocalMembershipCleanup(
        cleanupIntent.clusterUUID, cleanupIntent.desiredSpecSHA256,
        storedCleanup, resumed, &failure) && resumed);
    assert(!registry.clearCompletedLocalMembershipCleanup(
        cleanupIntent.clusterUUID, cleanupIntent.desiredSpecSHA256, &failure));
    assert(registry.completeLocalMembershipCleanupMachine(
        cleanupIntent.clusterUUID, cleanupIntent.desiredSpecSHA256, 0,
        storedCleanup, resumed, &failure) && !resumed);
    assert(storedCleanup.machines[0].cleaned && !storedCleanup.machines[1].cleaned);
    assert(registry.completeLocalMembershipCleanupMachine(
        cleanupIntent.clusterUUID, cleanupIntent.desiredSpecSHA256, 0,
        storedCleanup, resumed, &failure) && resumed);
    assert(!registry.clearCompletedLocalMembershipCleanup(
        cleanupIntent.clusterUUID, cleanupIntent.desiredSpecSHA256, &failure));
    assert(registry.completeLocalMembershipCleanupMachine(
        cleanupIntent.clusterUUID, cleanupIntent.desiredSpecSHA256, 1,
        storedCleanup, resumed, &failure) && !resumed);
    assert(registry.clearCompletedLocalMembershipCleanup(
        cleanupIntent.clusterUUID, cleanupIntent.desiredSpecSHA256, &failure));
    assert(!registry.loadLocalMembershipCleanup(
        cleanupIntent.clusterUUID, storedCleanup, &failure) &&
        failure.equal("record not found"_ctv));

    MothershipLocalVMBoundaryDescriptor localBoundary = {};
    localBoundary.vmBoundaryUUID = 0x801; localBoundary.clusterUUID = sourceClusterUUID;
    localBoundary.machineUUID = selectorMachineUUID; localBoundary.taskID = "g6-local-1"_ctv;
    localBoundary.hostAddress = "192.0.2.10"_ctv;
    localBoundary.hostUser = "root"_ctv; localBoundary.hostPrivateKeyPath = "/tmp/g6-key"_ctv;
    localBoundary.hostPublicKeyOpenSSH = "ssh-ed25519 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA g6"_ctv;
    localBoundary.statePath = "/var/tmp/prodigy-g6/machine-1.json"_ctv;
    localBoundary.executorSHA256 = digest('7'); localBoundary.immutableStateSHA256 = digest('8');
    localBoundary.registeredAtMs = 1003;
    MothershipLocalVMBoundaryDescriptor targetLocal = localBoundary;
    targetLocal.vmBoundaryUUID = 0x802; targetLocal.clusterUUID = targetClusterUUID;
    targetLocal.machineUUID = targetEndpointMachineUUID;
    targetLocal.taskID = "g6-local-2"_ctv; targetLocal.statePath = "/var/tmp/prodigy-g6/machine-2.json"_ctv;
    MothershipLocalVMBoundaryDescriptor storedLocal = {};
    assert(registry.registerLocalVMBoundary(localBoundary, storedLocal, resumed, &failure) && !resumed);
    assert(registry.registerLocalVMBoundary(targetLocal, storedLocal, resumed, &failure) && !resumed);
    auto refreshedLocal = localBoundary;
    refreshedLocal.executorSHA256 = digest('6');
    const auto rejectsBoundaryRefreshDrift = [&](auto mutate) {
      auto drifted = refreshedLocal;
      mutate(drifted);
      assert(!registry.refreshLocalVMBoundaryExecutor(localBoundary, drifted, storedLocal, resumed, &failure));
    };
    rejectsBoundaryRefreshDrift([](auto& value) { value.vmBoundaryUUID++; });
    rejectsBoundaryRefreshDrift([](auto& value) { value.clusterUUID++; });
    rejectsBoundaryRefreshDrift([](auto& value) { value.machineUUID++; });
    rejectsBoundaryRefreshDrift([](auto& value) { value.taskID = "g6-other-task"_ctv; });
    rejectsBoundaryRefreshDrift([](auto& value) { value.hostAddress = "192.0.2.11"_ctv; });
    rejectsBoundaryRefreshDrift([](auto& value) { value.hostPort++; });
    rejectsBoundaryRefreshDrift([](auto& value) { value.hostUser = "admin"_ctv; });
    rejectsBoundaryRefreshDrift([](auto& value) { value.hostPrivateKeyPath = "/tmp/g6-other-key"_ctv; });
    rejectsBoundaryRefreshDrift([](auto& value) {
      value.hostPublicKeyOpenSSH = "ssh-ed25519 BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB g6"_ctv;
    });
    rejectsBoundaryRefreshDrift([](auto& value) { value.statePath = "/var/tmp/prodigy-g6/other.json"_ctv; });
    rejectsBoundaryRefreshDrift([](auto& value) { value.immutableStateSHA256 = digest('0'); });
    rejectsBoundaryRefreshDrift([](auto& value) { value.registeredAtMs++; });
    rejectsBoundaryRefreshDrift([](auto& value) { value.retired = true; });
    auto staleExpectedLocal = localBoundary;
    staleExpectedLocal.executorSHA256 = digest('5');
    assert(!registry.refreshLocalVMBoundaryExecutor(staleExpectedLocal, refreshedLocal,
                                                   storedLocal, resumed, &failure));
    assert(registry.refreshLocalVMBoundaryExecutor(localBoundary, refreshedLocal,
                                                   storedLocal, resumed, &failure) && !resumed);
    assert(storedLocal.executorSHA256 == digest('6'));
    assert(registry.refreshLocalVMBoundaryExecutor(localBoundary, refreshedLocal,
                                                   storedLocal, resumed, &failure) && resumed);
    localBoundary = refreshedLocal;

    Vector<uint128_t> expectedBoundaryMachines = {0x601, 0x602, 0x603};
    Vector<MothershipLocalVMBoundaryDescriptor> inspectedBoundaries = {localBoundary};
    assert(!MothershipClusterRegistry::activeLocalVMBoundariesExactForMachines(
        localBoundary.clusterUUID, expectedBoundaryMachines, inspectedBoundaries, &failure));
    auto secondBoundary = localBoundary;
    secondBoundary.vmBoundaryUUID = 0x804; secondBoundary.machineUUID = 0x602;
    auto thirdBoundary = localBoundary;
    thirdBoundary.vmBoundaryUUID = 0x805; thirdBoundary.machineUUID = 0x601;
    inspectedBoundaries.push_back(secondBoundary); inspectedBoundaries.push_back(thirdBoundary);
    assert(MothershipClusterRegistry::activeLocalVMBoundariesExactForMachines(
        localBoundary.clusterUUID, expectedBoundaryMachines, inspectedBoundaries, &failure));
    auto duplicateBoundary = secondBoundary;
    duplicateBoundary.vmBoundaryUUID = 0x806;
    inspectedBoundaries.push_back(duplicateBoundary);
    assert(!MothershipClusterRegistry::activeLocalVMBoundariesExactForMachines(
        localBoundary.clusterUUID, expectedBoundaryMachines, inspectedBoundaries, &failure));
    inspectedBoundaries.pop_back();
    auto injectedNewlineKey = localBoundary;
    String unsafePublicKey = {};
    unsafePublicKey.append("ssh-ed25519 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA g6"_ctv);
    unsafePublicKey.append('\n');
    assert(unsafePublicKey[unsafePublicKey.size() - 1] == '\n');
    injectedNewlineKey.hostPublicKeyOpenSSH = std::move(unsafePublicKey);
    assert(!registry.registerLocalVMBoundary(injectedNewlineKey, storedLocal, resumed, &failure));

    assert(registry.registerLocalVMBoundary(localBoundary, storedLocal, resumed, &failure) && resumed);
    MothershipLocalVMBoundaryDescriptor foundLocal = {};
    assert(registry.findActiveLocalVMBoundary(localBoundary.clusterUUID, localBoundary.machineUUID,
                                              foundLocal, &failure));
    assert(foundLocal.vmBoundaryUUID == localBoundary.vmBoundaryUUID);
    auto duplicateMachine = localBoundary; duplicateMachine.vmBoundaryUUID++;
    assert(!registry.registerLocalVMBoundary(duplicateMachine, storedLocal, resumed, &failure));

    MothershipLocalVMMachineFaultRequest local = {};
    local.operationUUID = 0x901; local.vmBoundaryUUID = localBoundary.vmBoundaryUUID;
    local.clusterUUID = localBoundary.clusterUUID; local.machineUUID = localBoundary.machineUUID;
    local.action = MothershipLocalVMMachineFaultAction::coldReboot;
    local.durationMilliseconds = 1000; local.expectedBootSHA256 = digest('9');
    MothershipLocalVMMachineFaultRecord localRecord = {};
    const auto localAdmission = observation(local.clusterUUID, local.machineUUID, 9, '9');
    assert(registry.admitLocalVMMachineFault(local, localAdmission, localRecord, resumed, &failure) && !resumed);
    assert(localRecord.admission.stateSHA256 == local.expectedBootSHA256);
    assert(registry.admitLocalVMMachineFault(local, localAdmission, localRecord, resumed, &failure) && resumed);
    auto staleLocalAdmission = localAdmission; staleLocalAdmission.topologyVersion++;
    assert(!registry.admitLocalVMMachineFault(local, staleLocalAdmission, localRecord, resumed, &failure));
    MothershipLocalVMMachineFaultReceipt localReceipt = {};
    localReceipt.operationUUID = local.operationUUID; localReceipt.vmBoundaryUUID = local.vmBoundaryUUID;
    localReceipt.before = observation(local.clusterUUID, local.machineUUID, 9, '9');
    localReceipt.after = observation(local.clusterUUID, local.machineUUID, 10, '0');
    localReceipt.restoredBootSHA256 = digest('0'); localReceipt.faultedAtMonotonicMilliseconds = 1000;
    localReceipt.restoredAtMonotonicMilliseconds = 2000; localReceipt.restored = true;
    auto mismatchedLocalReceipt = localReceipt;
    mismatchedLocalReceipt.before.topologyVersion++;
    assert(!registry.recordLocalVMMachineFaultReceipt(local, mismatchedLocalReceipt,
                                                       localRecord, resumed, &failure));
    assert(registry.recordLocalVMMachineFaultReceipt(local, localReceipt, localRecord, resumed, &failure) && !resumed);
    assert(registry.recordLocalVMMachineFaultReceipt(local, localReceipt, localRecord, resumed, &failure) && resumed);

    MothershipLocalVMMachineFaultRequest unready = {};
    unready.protocolVersion = MothershipLocalVMMachineFaultRequest::unreadyUpgradeRecoveryVersion;
    unready.operationUUID = 0x902; unready.vmBoundaryUUID = localBoundary.vmBoundaryUUID;
    unready.clusterUUID = localBoundary.clusterUUID; unready.machineUUID = localBoundary.machineUUID;
    unready.action = MothershipLocalVMMachineFaultAction::recoverUnreadyUpgrade;
    unready.durationMilliseconds = 1000; unready.expectedBootSHA256 = digest('a');
    unready.upgradeOperationUUID = 0x903; unready.targetBundleSHA256 = digest('b');
    unready.targetContractSHA256 = digest('c'); unready.upgradeAdmissionSHA256 = digest('d');
    unready.expectedBoundarySHA256 = localBoundary.immutableStateSHA256;
    for (uint32_t index = 0; index != 32; ++index) unready.expectedLinuxMachineID.append('e');
    unready.expectedLinuxBootID = "12345678-1234-4abc-8def-123456789abc"_ctv;
    unready.expectedQemuPID = 42; unready.expectedQemuStarttime = "700"_ctv;
    unready.incompleteObservationReceiptVersion = 7;
    auto unreadyAdmission = observation(unready.clusterUUID, unready.machineUUID, 11, 'a');
    assert(registry.admitLocalVMMachineFault(unready, unreadyAdmission,
                                             localRecord, resumed, &failure) && !resumed);
    assert(registry.admitLocalVMMachineFault(unready, unreadyAdmission,
                                             localRecord, resumed, &failure) && resumed);
    auto substitutedBoundary = unready; substitutedBoundary.expectedBoundarySHA256 = digest('f');
    assert(!registry.admitLocalVMMachineFault(substitutedBoundary, unreadyAdmission,
                                              localRecord, resumed, &failure));
    MothershipLocalVMMachineFaultReceipt unreadyReceipt = {};
    unreadyReceipt.protocolVersion = MothershipLocalVMMachineFaultReceipt::unreadyUpgradeRecoveryVersion;
    unreadyReceipt.operationUUID = unready.operationUUID;
    unreadyReceipt.vmBoundaryUUID = unready.vmBoundaryUUID;
    unreadyReceipt.before = unreadyAdmission;
    unreadyReceipt.after = observation(unready.clusterUUID, unready.machineUUID, 12, 'b');
    unreadyReceipt.restoredBootSHA256 = digest('b');
    unreadyReceipt.faultedAtMonotonicMilliseconds = 1000;
    unreadyReceipt.restoredAtMonotonicMilliseconds = 2000; unreadyReceipt.restored = true;
    unreadyReceipt.beforeLinuxMachineID = unready.expectedLinuxMachineID;
    unreadyReceipt.beforeLinuxBootID = unready.expectedLinuxBootID;
    unreadyReceipt.beforeQemuPID = unready.expectedQemuPID;
    unreadyReceipt.beforeQemuStarttime = unready.expectedQemuStarttime;
    unreadyReceipt.afterLinuxMachineID = unready.expectedLinuxMachineID;
    unreadyReceipt.afterLinuxBootID = "abcdef12-3456-4abc-8def-123456789abc"_ctv;
    unreadyReceipt.afterQemuPID = 43; unreadyReceipt.afterQemuStarttime = "800"_ctv;
    unreadyReceipt.completedObservationReceiptVersion = 8;
    unreadyReceipt.completedUpgradeReportSHA256 = digest('e');
    assert(registry.recordLocalVMMachineFaultReceipt(unready, unreadyReceipt,
                                                      localRecord, resumed, &failure) && !resumed);
    assert(registry.recordLocalVMMachineFaultReceipt(unready, unreadyReceipt,
                                                      localRecord, resumed, &failure) && resumed);

    MothershipLocalAuthorityRecoveryCohortRequest cohort = {};
    cohort.operationUUID = 0xb01; cohort.clusterUUID = localBoundary.clusterUUID;
    cohort.topologyVersion = 17;
    cohort.timeoutMilliseconds = mothershipLocalAuthorityRecoveryMinimumTimeoutMilliseconds;
    for (uint128_t machine : {uint128_t(0xb11), uint128_t(0xb12), uint128_t(0xb13)})
    {
      MothershipLocalAuthorityRecoveryExecutor executor = {};
      executor.machineUUID = machine; executor.boundaryUUID = machine + 0x100;
      executor.executorOperationUUID = machine + 0x200; executor.immutableBoundarySHA256 = digest('a');
      cohort.executors.push_back(std::move(executor));
    }
    MothershipLocalAuthorityRecoveryCohortRecord cohortRecord = {};
    assert(registry.admitLocalAuthorityRecoveryCohort(cohort, cohortRecord, resumed, &failure) && !resumed);
    assert(registry.admitLocalAuthorityRecoveryCohort(cohort, cohortRecord, resumed, &failure) && resumed);
    auto conflictingCohort = cohort; conflictingCohort.timeoutMilliseconds++;
    assert(!registry.admitLocalAuthorityRecoveryCohort(conflictingCohort, cohortRecord, resumed, &failure));
    assert(registry.advanceLocalAuthorityRecoveryCohort(
        cohort.operationUUID, cohort.executors[0].boundaryUUID, MothershipLocalAuthorityRecoveryPhase::armed,
        digest('b'), cohortRecord, resumed, &failure) && !resumed);
    assert(!registry.advanceLocalAuthorityRecoveryCohort(
        cohort.operationUUID, cohort.executors[0].boundaryUUID, MothershipLocalAuthorityRecoveryPhase::released,
        digest('c'), cohortRecord, resumed, &failure));
    for (uint32_t index = 1; index < cohort.executors.size(); ++index)
    {
      const auto& executor = cohort.executors[index];
      assert(registry.advanceLocalAuthorityRecoveryCohort(
          cohort.operationUUID, executor.boundaryUUID, MothershipLocalAuthorityRecoveryPhase::armed,
          digest('b'), cohortRecord, resumed, &failure) && !resumed);
    }
    assert(cohortRecord.phase == MothershipLocalAuthorityRecoveryPhase::armed);
    assert(registry.advanceLocalAuthorityRecoveryCohort(
        cohort.operationUUID, cohort.executors[0].boundaryUUID, MothershipLocalAuthorityRecoveryPhase::armed,
        digest('b'), cohortRecord, resumed, &failure) && resumed);
    assert(!registry.advanceLocalAuthorityRecoveryCohort(
        cohort.operationUUID, cohort.executors[0].boundaryUUID, MothershipLocalAuthorityRecoveryPhase::recovered,
        digest('c'), cohortRecord, resumed, &failure));
    for (const auto& executor : cohort.executors)
      assert(registry.advanceLocalAuthorityRecoveryCohort(
          cohort.operationUUID, executor.boundaryUUID, MothershipLocalAuthorityRecoveryPhase::released,
          digest('c'), cohortRecord, resumed, &failure) && !resumed);
    for (const auto& executor : cohort.executors)
      assert(registry.advanceLocalAuthorityRecoveryCohort(
          cohort.operationUUID, executor.boundaryUUID, MothershipLocalAuthorityRecoveryPhase::recovered,
          digest('d'), cohortRecord, resumed, &failure) && !resumed);
    assert(cohortRecord.phase == MothershipLocalAuthorityRecoveryPhase::recovered);
    assert(registry.advanceLocalAuthorityRecoveryCohort(
        cohort.operationUUID, cohort.executors[0].boundaryUUID, MothershipLocalAuthorityRecoveryPhase::recovered,
        digest('d'), cohortRecord, resumed, &failure) && resumed);
    assert(!registry.advanceLocalAuthorityRecoveryCohort(
        cohort.operationUUID, cohort.executors[0].boundaryUUID, MothershipLocalAuthorityRecoveryPhase::recovered,
        digest('e'), cohortRecord, resumed, &failure));

  }

  {
    MothershipClusterRegistry reopened(path);
    MothershipLocalVMBoundaryDescriptor localBoundary = {};
    assert(reopened.loadLocalVMBoundary(0x801, localBoundary, &failure) && !localBoundary.retired &&
           localBoundary.executorSHA256 == digest('6'));
    MothershipLocalAuthorityRecoveryCohortRecord cohort = {};
    assert(reopened.loadLocalAuthorityRecoveryCohort(0xb01, cohort, &failure) &&
           cohort.phase == MothershipLocalAuthorityRecoveryPhase::recovered);
  }

  String localUpgradePath;localUpgradePath.snprintf<"{}/local-admitted-runtime-recovery"_ctv>(path);
  localAdmittedRuntimeRecoveryRegressions(localUpgradePath);
  std::puts("PASS: G6 registry persists exact local fault and recovery owners");
  return 0;
}
