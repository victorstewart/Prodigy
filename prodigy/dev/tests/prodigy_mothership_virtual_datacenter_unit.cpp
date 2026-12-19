#include <prodigy/dev/tests/test_scratch.h>
#include <prodigy/dev/tests/test_signal.h>
#include <prodigy/mothership/mothership.virtual.datacenter.h>
#include <prodigy/mothership/mothership.virtual.datacenter.recovery.h>
#include <prodigy/mothership/mothership.test.container.kill.h>
#include <sys/wait.h>
#include <unistd.h>
#include <cerrno>
#include <vector>
#include <initializer_list>
#include <tuple>
#include <prodigy/dev/tests/test_selector.h>

#include <services/debug.h>

#include <cstdlib>
#include <filesystem>
#include <cstring>
#include <string>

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

static void testRegisteredPublicIngressBindings(TestSuite& suite)
{
  MothershipProdigyCluster cluster = {};
  cluster.deploymentMode = MothershipClusterDeploymentMode::test;
  cluster.datacenterFragment = 1;
  cluster.test.enableFakeIpv4Boundary = true;
  cluster.test.machineCount = 2;
  cluster.topology.version = 12;
  ClusterStatusReport live = {};
  live.hasTopology = true;
  live.topology.version = 12;
  auto& worker = live.topology.machines.emplace_back();
  worker.uuid = 0xabc;
  worker.isBrain = false;
  prodigyAppendUniqueClusterMachineAddress(worker.addresses.privateAddresses, "10.0.0.11"_ctv, 24);
  auto& status = live.machineReports.emplace_back();
  status.machineUUID.assignItoh(worker.uuid);
  status.state = "healthy"_ctv;
  status.controlPlaneReachable = true;
  status.runtimeReady = true;
  status.bootTimeMs = 100;
  status.addresses = worker.addresses;

  Vector<String> addresses = {};
  suite.expect(mothershipParseTestPublicIngressPrefixes("198.18.0.1/32,198.18.0.2/32"_ctv, addresses),
               "public_ingress_parse_canonical_pair");
  RoutableSubnetRegistryReport registered = {};
  registered.success = true;
  uint128_t subnetUUID = 1;
  for (const String& address : addresses)
  {
    auto& subnet = registered.subnets.emplace_back();
    (void)ClusterMachine::parseIPAddressLiteral(address, subnet.subnet.network);
    subnet.subnet.cidr = 32;
    subnet.uuid = subnetUUID++;
    subnet.ingressScope = RoutableIngressScope::singleMachine;
    subnet.machineUUID = worker.uuid;
  }
  Vector<MothershipTestPublicIngressBinding> bindings = {}, rejected = {};
  String failure = {};
  suite.expect(mothershipResolveTestPublicIngressBindings(cluster, addresses, registered, live, bindings, failure) &&
               bindings.size() == 2 && bindings[0].machineUUID == 0xabc && bindings[1].machineUUID == 0xabc &&
               bindings[0].nextHopIPv4.equals("10.0.0.11"_ctv) && bindings[1].nextHopIPv4.equals("10.0.0.11"_ctv),
               "public_ingress_both_routes_to_one_registered_worker");

  live.topology.version = 11;
  suite.expect(!mothershipResolveTestPublicIngressBindings(cluster, addresses, registered, live, rejected, failure) &&
               rejected.empty() && failure.equals("public ingress requires a live registry and current cluster topology"_ctv),
               "public_ingress_stale_topology_rejects_before_provider");
  live.topology.version = 12;
  status.runtimeReady = false;
  suite.expect(!mothershipResolveTestPublicIngressBindings(cluster, addresses, registered, live, rejected, failure) &&
               rejected.empty(), "public_ingress_stale_worker_rejects_before_provider");
  status.runtimeReady = true;
  registered.subnets[1].machineUUID = 0xdef;
  suite.expect(!mothershipResolveTestPublicIngressBindings(cluster, addresses, registered, live, rejected, failure) &&
               rejected.empty(), "public_ingress_foreign_second_owner_rejects_entire_pair");
  registered.subnets[1].machineUUID = worker.uuid;
  auto duplicate = registered.subnets[1];
  duplicate.uuid = 3;
  registered.subnets.push_back(duplicate);
  suite.expect(!mothershipResolveTestPublicIngressBindings(cluster, addresses, registered, live, rejected, failure) &&
               rejected.empty() && failure.equals("public ingress registration ownership is ambiguous"_ctv),
               "public_ingress_ambiguous_second_owner_rejects_entire_pair");
  registered.subnets.pop_back();
  registered.subnets[1].usage = ExternalSubnetUsage::whiteholes;
  suite.expect(!mothershipResolveTestPublicIngressBindings(cluster, addresses, registered, live, rejected, failure) &&
               rejected.empty(), "public_ingress_requires_wormhole_registration");
  registered.subnets[1].usage = ExternalSubnetUsage::wormholes;
  registered.subnets[0].name = "public-ingress-native"_ctv;

  MothershipProdigyClusterTestConfig previous = cluster.test;
  previous.fakePublicIngressSourcePreservingIPv4 = "198.18.0.2"_ctv;
  MothershipProdigyClusterTestConfig selected = previous;
  selected.fakePublicIngressBindings = bindings;
  const auto& registration = registered.subnets[0];
  auto movedRegistration = registration;
  movedRegistration.machineUUID = 0xdef;
  suite.expect(!mothershipTestPublicIngressAllowsSubnetMutation(selected, registered, registration.name, nullptr) &&
               !mothershipTestPublicIngressAllowsSubnetMutation(selected, registered, registration.name, &movedRegistration) &&
               mothershipTestPublicIngressAllowsSubnetMutation(selected, registered, registration.name, &registration) &&
               mothershipTestPublicIngressAllowsSubnetMutation(previous, registered, registration.name, nullptr),
               "public_ingress_committed_owner_requires_unbind_before_removal_or_reassignment");
  MothershipProdigyClusterTestConfig kernel = previous;
  unsigned calls = 0;
  String receipt = {};
  suite.expect(!mothershipApplyTestPublicIngressPolicy(previous, selected,
      [&](const auto& expected, const auto& next, String&, String&, bool inverse) {
        ++calls;
        if (inverse != (calls == 2)) return false;
        if (kernel.fakePublicIngressBindings != expected.fakePublicIngressBindings ||
            !kernel.fakePublicIngressSourcePreservingIPv4.equals(expected.fakePublicIngressSourcePreservingIPv4)) return false;
        kernel = next;
        return true;
      }, [](String& detail) {
        detail.assign("injected registry write failure"_ctv);
        return false;
      }, receipt, failure) && calls == 2 && kernel.fakePublicIngressBindings.empty() &&
      kernel.fakePublicIngressSourcePreservingIPv4.equals("198.18.0.2"_ctv) &&
      failure.equals("injected registry write failure; previous routes and source policy restored"_ctv),
      "public_ingress_registry_failure_reverses_the_exact_applied_policy");
}

static void testPublicIngressReceiptFencesRegistryGap(TestSuite& suite)
{
  char temporary[] = "./vdc-ingress-receipt-unit-XXXXXX";
  if (::mkdtemp(temporary) == nullptr) { suite.expect(false, "public_ingress_receipt_fixture"); return; }
  const std::filesystem::path root(temporary);
  const auto receipt = root / "virtual-datacenter.public-ingress-source";
  const auto writeReceipt = [&](const char* bytes) {
    FILE* file = std::fopen(receipt.c_str(), "w");
    if (!file) return false;
    const bool okay = std::fputs(bytes, file) >= 0;
    return std::fclose(file) == 0 && okay;
  };
  MothershipProdigyClusterTestConfig committed = {};
  committed.workspaceRoot.assign(temporary);
  suite.expect(mothershipTestPublicIngressReceiptMatchesRegistry(committed), "public_ingress_unused_receipt_allows_mutation");
  const char* routes = "198.18.0.1/32=10.0.0.11";
  suite.expect(writeReceipt("pending\nabsent\n\n\n\n198.18.0.1/32=10.0.0.11\n") &&
               !mothershipTestPublicIngressReceiptMatchesRegistry(committed),
               "public_ingress_pending_before_registry_commit_blocks_mutation");
  const std::string installed = std::string("\n") + routes + "\n";
  suite.expect(writeReceipt(installed.c_str()) && !mothershipTestPublicIngressReceiptMatchesRegistry(committed),
               "public_ingress_applied_ahead_of_registry_commit_blocks_mutation");
  suite.expect(writeReceipt("pending-inverse\npresent\n\n198.18.0.1/32=10.0.0.11\n\n\n") &&
               !mothershipTestPublicIngressReceiptMatchesRegistry(committed),
               "public_ingress_interrupted_inverse_blocks_mutation_until_reconciled");
  committed.fakePublicIngressBindings.push_back({String("198.18.0.1"_ctv), String("10.0.0.11"_ctv), 0x100, 0x200});
  suite.expect(writeReceipt(installed.c_str()) && mothershipTestPublicIngressReceiptMatchesRegistry(committed),
               "public_ingress_matching_receipt_allows_owner_check");
  std::filesystem::remove_all(root);
}

static void testBrainCaptureCanonicalPaths(TestSuite& suite)
{
  std::string temporaryPath = prodigyTestScratchTemplate("prodigy-capture-paths-XXXXXX"); char *temporary = temporaryPath.data();
  if (::mkdtemp(temporary) == nullptr) { suite.expect(false, "capture_paths_fixture"); return; }
  const std::filesystem::path root(temporary);
  String primary, secrets, failure;
  const String processRoot(temporary);
  suite.expect(!mothershipVDCBrainCaptureStatePaths(processRoot, primary, secrets, &failure),
               "capture_paths_reject_absent");
  const auto native = root / std::filesystem::path(defaultProdigyPersistentStateDBPath()).relative_path();
  const auto vdc = root / "containers/prodigy.state";
  std::filesystem::create_directories(native);
  suite.expect(!mothershipVDCBrainCaptureStatePaths(processRoot, primary, secrets, &failure),
               "capture_paths_reject_incomplete");
  std::filesystem::create_directories(native.string() + ".secrets");
  suite.expect(mothershipVDCBrainCaptureStatePaths(processRoot, primary, secrets, &failure) &&
               primary.equals(String(native.c_str())), "capture_paths_accept_native_default");
  std::filesystem::create_directories(vdc);
  std::filesystem::create_directories(vdc.string() + ".secrets");
  suite.expect(!mothershipVDCBrainCaptureStatePaths(processRoot, primary, secrets, &failure),
               "capture_paths_reject_ambiguous");
  std::filesystem::remove_all(native.string() + ".secrets");
  suite.expect(!mothershipVDCBrainCaptureStatePaths(processRoot, primary, secrets, &failure),
               "capture_paths_auto_rejects_partial_alternate");
  suite.expect(mothershipVDCBrainCaptureStatePaths(
                   processRoot, primary, secrets, &failure, "/containers/prodigy.state"_ctv) &&
                   primary.equals(String(vdc.c_str())),
               "capture_paths_explicit_vdc_ignores_partial_alternate");
  suite.expect(!mothershipVDCBrainCaptureStatePaths(
                   processRoot, primary, secrets, &failure, "/containers/prodigy.state/nope"_ctv),
               "capture_paths_reject_noncanonical_selector");
  suite.expect(!mothershipVDCBrainCaptureStatePaths(
                   processRoot, primary, secrets, &failure, defaultProdigyPersistentStateDBPath()),
               "capture_paths_explicit_rejects_missing_pair");
  std::filesystem::remove_all(native);
  suite.expect(mothershipVDCBrainCaptureStatePaths(processRoot, primary, secrets, &failure) &&
               primary.equals(String(vdc.c_str())), "capture_paths_preserve_vdc");
  std::filesystem::remove_all(vdc.string() + ".secrets");
  std::filesystem::create_directory_symlink(vdc, vdc.string() + ".secrets");
  suite.expect(!mothershipVDCBrainCaptureStatePaths(processRoot, primary, secrets, &failure),
               "capture_paths_reject_symlink");
  std::filesystem::remove_all(root);
}

static bool containsAddress(const Vector<ClusterMachineAddress>& addresses, const char *address, uint8_t prefixLength)
{
  for (const ClusterMachineAddress& candidate : addresses)
  {
    if (candidate.address.equals(String(address)) && candidate.cidr == prefixLength)
    {
      return true;
    }
  }
  return false;
}

static void testLegacyRecoveryV6Codec(TestSuite& suite)
{
  std::string temporaryPath = prodigyTestScratchTemplate("prodigy-vdc-recovery-v6-XXXXXX"); char *temporary = temporaryPath.data();
  if (::mkdtemp(temporary) == nullptr)
  {
    suite.expect(false, "v6_recovery_fixture");
    return;
  }
  const std::filesystem::path root(temporary);
  const auto operationDirectory = root / "operation";
  std::filesystem::create_directory(operationDirectory);

  MothershipVDCBundleRecovery recovery = {};
  recovery.version = 6;
  recovery.clusterUUID = 0x7100;
  recovery.operationID = 0x7200;
  recovery.runtimeIdentity = 7300;
  recovery.machineIndex = 1;
  recovery.testOnlyLegacyBootstrap = true;
  recovery.expectedOldBundle.assign(
      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv);
  recovery.successorBundle.assign(
      "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"_ctv);
  recovery.providerArguments[11].assign("/tmp/prodigy-v6.sock"_ctv);
  recovery.legacyCheckpointSHA256.assign(
      "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"_ctv);
  recovery.legacySourceSnapshotSHA256.assign(
      "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"_ctv);
  recovery.legacyWorkerBindings = {
      {2, 0x7102, {1202, 22, 32, 42, 52},
       "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"_ctv},
      {3, 0x7103, {1203, 23, 33, 43, 53},
       "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"_ctv}};
  String failure = {};
  MothershipVDCBundleRecovery restored = {};
  suite.expect(mothershipVDCWriteRecovery(String(operationDirectory.c_str()), recovery, &failure) &&
                   mothershipVDCReadRecovery(String(operationDirectory.c_str()), restored) &&
                   restored.version == 6 && restored.testOnlyLegacyBootstrap &&
                   restored.legacyWorkerBindings.size() == 2 &&
                   restored.legacyWorkerBindings[0].machineIndex == 2 &&
                   restored.legacyWorkerBindings[0].machineUUID == 0x7102 &&
                   restored.legacyWorkerBindings[1].process.pid == 1203 &&
                   restored.legacyWorkerBindings[1].transportCredentialSeedSHA256 ==
                       recovery.legacyWorkerBindings[1].transportCredentialSeedSHA256 &&
                   restored.legacySourceSnapshotSHA256 == recovery.legacySourceSnapshotSHA256,
               "v6_recovery_roundtrip_binds_exact_worker_process_and_snapshot");

  ProdigyPersistentBootState sourceBoot = {};
  sourceBoot.bootstrapConfig.nodeRole = ProdigyBootstrapNodeRole::brain;
  sourceBoot.bootstrapConfig.controlSocketPath = recovery.providerArguments[11];
  String sourceBootJSON = {}, successorBootJSON = {};
  renderProdigyPersistentBootStateJSON(sourceBoot, sourceBootJSON);
  ProdigyLegacyControllerBootstrapCheckpoint checkpoint = {};
  checkpoint.local.machineUUID = 0x7101;
  checkpoint.local.datacenterFragment = 1;
  checkpoint.local.machineFragment = 17;
  checkpoint.workerMachineUUIDs = {0x7102, 0x7103};
  checkpoint.sourceBundleSHA256 = recovery.expectedOldBundle;
  checkpoint.sourceSnapshotSHA256 = recovery.legacySourceSnapshotSHA256;
  checkpoint.masterAuthorityGeneration = 9;
  String encodedCheckpoint = {};
  BitseryEngine::serialize(encodedCheckpoint, checkpoint);
  ProdigyLegacyControllerBootstrapCheckpoint legacyV1 = checkpoint;
  legacyV1.protocolVersion = 1;
  String encodedV1 = {};
  BitseryEngine::serialize(encodedV1, legacyV1);
  ProdigyLegacyControllerBootstrapCheckpoint decodedV1 = {};
  suite.expect(BitseryEngine::deserializeSafe(encodedV1, decodedV1) && decodedV1.protocolVersion == 1 &&
                   decodedV1.workerMachineUUIDs == checkpoint.workerMachineUUIDs &&
                   decodedV1.sourceRestoreOperationID == 0 && decodedV1.restoredSourceOperationID == 0 &&
                   decodedV1.restoredSuccessorBundleSHA256.empty(),
               "legacy_controller_checkpoint_v1_remains_readable_after_v2_tail");
  ProdigyPersistentBootState successorBoot = {};
  suite.expect(mothershipVDCPrepareSupersessionBoot(
                   sourceBootJSON, recovery, successorBootJSON, &failure, &encodedCheckpoint) &&
                   parseProdigyPersistentBootStateJSON(successorBootJSON, successorBoot, &failure) &&
                   successorBoot.bootstrapBundleSupersession.mode ==
                       ProdigyBootstrapBundleSupersessionMode::legacyControllerBootstrap &&
                   successorBoot.bootstrapBundleSupersession.expectedIncompleteWorkerBundleSHA256 ==
                       recovery.expectedOldBundle &&
                   successorBoot.bootstrapBundleSupersession.localContainerCheckpoint == encodedCheckpoint,
               "v6_recovery_receipt_preserves_typed_legacy_checkpoint");

  recovery.phase = MothershipVDCRecoveryPhase::complete;
  MothershipVDCLegacyBootstrapSourceRestore authorization = {};
  authorization.phase = MothershipVDCLegacyBootstrapSourceRestorePhase::complete;
  authorization.clusterUUID = recovery.clusterUUID;
  authorization.sourceOperationID = recovery.operationID;
  authorization.sourceBundleSHA256 = recovery.expectedOldBundle;
  authorization.successorBundleSHA256 = recovery.successorBundle;
  authorization.checkpointSHA256 = recovery.legacyCheckpointSHA256;
  authorization.sourceJournalSHA256.assign(
      "1313131313131313131313131313131313131313131313131313131313131313"_ctv);
  authorization.noConsumptionSnapshotSHA256 = recovery.legacySourceSnapshotSHA256;
  authorization.noConsumptionAuthorityGeneration = checkpoint.masterAuthorityGeneration;
  authorization.workerBindings = recovery.legacyWorkerBindings;
  suite.expect(mothershipVDCLegacyBootstrapRestoreAdmission(
                   recovery, authorization, checkpoint, recovery.legacyCheckpointSHA256,
                   authorization.sourceJournalSHA256) ==
                   MothershipVDCLegacyBootstrapRestoreDisposition::exactInverseRestore,
               "v6_exact_inverse_restore_authorizes_v7_reuse");
  authorization.noConsumptionSnapshotSHA256.assign(
      "1414141414141414141414141414141414141414141414141414141414141414"_ctv);
  suite.expect(mothershipVDCLegacyBootstrapRestoreAdmission(
                   recovery, authorization, checkpoint, recovery.legacyCheckpointSHA256,
                   authorization.sourceJournalSHA256) ==
                   MothershipVDCLegacyBootstrapRestoreDisposition::freshFencedCheckpoint,
               "v6_protocol_v2_snapshot_mismatch_requires_fresh_fenced_checkpoint");
  suite.expect(mothershipVDCLegacyBootstrapRestoreAdmission(
                   recovery, authorization, legacyV1, recovery.legacyCheckpointSHA256,
                   authorization.sourceJournalSHA256) ==
                   MothershipVDCLegacyBootstrapRestoreDisposition::freshFencedCheckpoint,
               "v6_protocol_v1_snapshot_mismatch_requires_fresh_fenced_checkpoint");
  authorization.workerBindings[0].process.startTime += 1;
  suite.expect(mothershipVDCLegacyBootstrapRestoreAdmission(
                   recovery, authorization, legacyV1, recovery.legacyCheckpointSHA256,
                   authorization.sourceJournalSHA256) ==
                   MothershipVDCLegacyBootstrapRestoreDisposition::reject,
               "v6_protocol_v1_recapture_rejects_worker_binding_drift");

  recovery.version = 7;
  recovery.sourceRestoreOperationID = 0x7301;
  recovery.restoredSourceOperationID = 0x7201;
  recovery.restoredSuccessorBundleSHA256.assign(
      "1212121212121212121212121212121212121212121212121212121212121212"_ctv);
  authorization.workerBindings = recovery.legacyWorkerBindings;
  suite.expect(mothershipVDCLegacyBootstrapRestoreAdmission(
                   recovery, authorization, checkpoint, recovery.legacyCheckpointSHA256,
                   authorization.sourceJournalSHA256) ==
                   MothershipVDCLegacyBootstrapRestoreDisposition::reject,
               "v7_snapshot_mismatch_cannot_reuse_or_recapture_the_restored_authority");
  suite.expect(mothershipVDCWriteRecovery(String(operationDirectory.c_str()), recovery, &failure) &&
                   mothershipVDCReadRecovery(String(operationDirectory.c_str()), restored) &&
                   restored.version == 7 && restored.sourceRestoreOperationID == recovery.sourceRestoreOperationID &&
                   restored.restoredSourceOperationID == recovery.restoredSourceOperationID &&
                   restored.restoredSuccessorBundleSHA256 == recovery.restoredSuccessorBundleSHA256,
               "v7_recovery_roundtrip_preserves_inverse_restore_authorization");

  recovery.version = 8;
  recovery.sourceRestoreOperationID = 0;
  recovery.restoredSourceOperationID = 0;
  recovery.restoredSuccessorBundleSHA256.clear();
  recovery.legacySourceAuthorityRecordsSHA256.assign(
      "1515151515151515151515151515151515151515151515151515151515151515"_ctv);
  MothershipVDCBundleRecovery preCapture = recovery;
  preCapture.phase = MothershipVDCRecoveryPhase::frozen;
  preCapture.legacyCheckpointSHA256.clear();
  preCapture.legacySourceAuthorityRecordsSHA256.clear();
  suite.expect(mothershipVDCWriteRecovery(String(operationDirectory.c_str()), preCapture, &failure) &&
                   mothershipVDCReadRecovery(String(operationDirectory.c_str()), restored) &&
                   restored.version == 8 && restored.phase == MothershipVDCRecoveryPhase::frozen &&
                   restored.legacyCheckpointSHA256.empty() && restored.legacySourceAuthorityRecordsSHA256.empty(),
               "v8_recovery_reads_frozen_pre_checkpoint_journal");
  preCapture.legacySourceAuthorityRecordsSHA256 = recovery.legacySourceAuthorityRecordsSHA256;
  suite.expect(mothershipVDCWriteRecovery(String(operationDirectory.c_str()), preCapture, &failure) &&
                   !mothershipVDCReadRecovery(String(operationDirectory.c_str()), restored),
               "v8_recovery_rejects_half_populated_pre_checkpoint_journal");
  checkpoint.protocolVersion = 3;
  checkpoint.sourceAuthorityRecordsSHA256 = recovery.legacySourceAuthorityRecordsSHA256;
  authorization.protocolVersion = 2;
  authorization.noConsumptionSnapshotSHA256.clear();
  authorization.noConsumptionAuthorityRecordsSHA256 = recovery.legacySourceAuthorityRecordsSHA256;
  authorization.workerBindings = recovery.legacyWorkerBindings;
  suite.expect(mothershipVDCLegacyBootstrapRestoreAdmission(
                   recovery, authorization, checkpoint, recovery.legacyCheckpointSHA256,
                   authorization.sourceJournalSHA256) ==
                   MothershipVDCLegacyBootstrapRestoreDisposition::exactInverseRestore,
               "v8_checkpoint_v3_raw_authority_proof_authorizes_exact_restore");
  authorization.noConsumptionAuthorityRecordsSHA256.assign(
      "1616161616161616161616161616161616161616161616161616161616161616"_ctv);
  suite.expect(mothershipVDCLegacyBootstrapRestoreAdmission(
                   recovery, authorization, checkpoint, recovery.legacyCheckpointSHA256,
                   authorization.sourceJournalSHA256) ==
                   MothershipVDCLegacyBootstrapRestoreDisposition::reject,
               "v8_rejects_mismatched_raw_authority_proof");
  authorization.noConsumptionAuthorityRecordsSHA256 = recovery.legacySourceAuthorityRecordsSHA256;
  suite.expect(mothershipVDCWriteRecovery(String(operationDirectory.c_str()), recovery, &failure) &&
                   mothershipVDCReadRecovery(String(operationDirectory.c_str()), restored) &&
                   restored.version == 8 &&
                   restored.legacySourceAuthorityRecordsSHA256 == recovery.legacySourceAuthorityRecordsSHA256 &&
                   restored.sourceRestoreOperationID == 0 && restored.restoredSuccessorBundleSHA256.empty(),
               "v8_recovery_roundtrip_preserves_raw_authority_and_optional_provenance");
  std::filesystem::remove_all(root);
}

static void testLegacySourceRestoreV1Codec(TestSuite& suite)
{
  std::string temporaryPath = prodigyTestScratchTemplate("prodigy-vdc-source-restore-v1-XXXXXX"); char *temporary = temporaryPath.data();
  if (::mkdtemp(temporary) == nullptr) { suite.expect(false, "source_restore_v1_fixture"); return; }
  const std::filesystem::path root(temporary);
  MothershipVDCLegacyBootstrapSourceRestore restore = {};
  restore.protocolVersion = 1;
  restore.clusterUUID = 0x8100; restore.sourceOperationID = 0x8101; restore.restoreOperationID = 0x8102;
  restore.runtimeIdentity = 8103; restore.machineIndex = 1;
  restore.provider = {101, 11, 12, 13, 14}; restore.worker = {102, 21, 22, 23, 24};
  restore.adopter = {103, 31, 32, 33, 34}; restore.replacement = {104, 41, 42, 43, 44};
  for (String *field : {&restore.sourceJournalSHA256, &restore.sourceBundleSHA256, &restore.successorBundleSHA256,
                         &restore.sourceExecutableSHA256, &restore.successorExecutableSHA256, &restore.sourceBootSHA256,
                         &restore.successorBootSHA256, &restore.checkpointSHA256, &restore.noConsumptionSnapshotSHA256})
    field->assign("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv);
  restore.successorBundleSHA256.assign("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"_ctv);
  restore.noConsumptionAuthorityGeneration = 9; restore.stateDevice = 1; restore.stateInode = 2;
  restore.secretsDevice = 3; restore.secretsInode = 4; restore.providerCgroup.assign("/prodigy-vdc-8103/provider\n"_ctv);
  restore.workerCgroup.assign("/prodigy-vdc-8103/machine1/prodigy-runtime\n"_ctv);
  for (String& argument : restore.providerArguments) argument.assign("fixture"_ctv);
  restore.providerArguments[0].assign("/tmp/vdc"_ctv);
  restore.workerBindings.push_back({2, 0x8104, {105, 51, 52, 53, 54},
      "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"_ctv});
  String failure = {}; MothershipVDCLegacyBootstrapSourceRestore decoded = {};
  suite.expect(mothershipVDCLegacyBootstrapSourceRestoreValid(restore) &&
                   mothershipVDCWriteLegacyBootstrapSourceRestore(String(temporary), restore, &failure) &&
                   mothershipVDCReadLegacyBootstrapSourceRestore(String(temporary), decoded) &&
                   decoded.restoreOperationID == restore.restoreOperationID && decoded.workerBindings.size() == 1 &&
                   mothershipVDCLegacyBootstrapRestoreMayAdvance(decoded, MothershipVDCLegacyBootstrapSourceRestorePhase::accepted),
               "source_restore_v1_codec_durable_roundtrip");
  decoded.protocolVersion = 2;
  suite.expect(!mothershipVDCLegacyBootstrapSourceRestoreValid(decoded), "source_restore_v2_rejects_missing_raw_authority_proof");
  restore.protocolVersion = 2;
  restore.noConsumptionAuthorityRecordsSHA256.assign(
      "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"_ctv);
  suite.expect(mothershipVDCLegacyBootstrapSourceRestoreValid(restore) &&
                   mothershipVDCWriteLegacyBootstrapSourceRestore(String(temporary), restore, &failure) &&
                   mothershipVDCReadLegacyBootstrapSourceRestore(String(temporary), decoded) &&
                   decoded.protocolVersion == 2 &&
                   decoded.noConsumptionAuthorityRecordsSHA256 == restore.noConsumptionAuthorityRecordsSHA256,
               "source_restore_v2_roundtrip_preserves_raw_authority_proof");
  restore.protocolVersion = 1;
  restore.noConsumptionSnapshotSHA256.clear();
  suite.expect(!mothershipVDCLegacyBootstrapSourceRestoreValid(restore), "source_restore_v1_rejects_missing_no_consumption_proof");
  restore.protocolVersion = 2;
  suite.expect(mothershipVDCLegacyBootstrapSourceRestoreValid(restore),
               "source_restore_v2_accepts_raw_proof_without_legacy_snapshot");
  restore.noConsumptionSnapshotSHA256.assign("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv);
  restore.workerBindings[0].machineUUID = 0;
  suite.expect(!mothershipVDCLegacyBootstrapSourceRestoreValid(restore), "source_restore_v1_rejects_worker_identity_drift");
  std::filesystem::remove_all(root);
}

static void testLegacySourceRestoreAtomicExchange(TestSuite& suite)
{
  std::string temporaryPath = prodigyTestScratchTemplate("prodigy-vdc-source-exchange-XXXXXX"); char *temporary = temporaryPath.data();
  if (::mkdtemp(temporary) == nullptr) { suite.expect(false, "source_restore_exchange_fixture"); return; }
  const std::filesystem::path root(temporary), installedParent = root / "machine-root",
      previousParent = root / "recovery", first = installedParent / "installed", second = previousParent / "previous";
  std::filesystem::create_directory(installedParent); std::filesystem::create_directory(previousParent);
  std::filesystem::create_directory(first); std::filesystem::create_directory(second);
  { std::ofstream(first / "identity") << "successor"; std::ofstream(second / "identity") << "source"; }
  String failure = {};
  const bool exchanged = mothershipVDCAtomicExchangeDirectories(String(first.c_str()), String(second.c_str()), &failure);
  std::string firstText, secondText;
  if (exchanged) { std::ifstream(first / "identity") >> firstText; std::ifstream(second / "identity") >> secondText; }
  suite.expect(exchanged && firstText == "source" && secondText == "successor",
               "source_restore_atomic_exchange_preserves_both_roots");
  const auto link = root / "unsafe";
  std::filesystem::create_directory_symlink(first, link);
  suite.expect(!mothershipVDCAtomicExchangeDirectories(String(link.c_str()), String(second.c_str()), &failure),
               "source_restore_atomic_exchange_rejects_symlink_path");
  std::filesystem::remove_all(root);
}

static void testLegacySourceRestoreCommittedHold(TestSuite& suite)
{
  pid_t child = ::fork();
  if (child == 0) { while (true) ::pause(); }
  suite.expect(child > 0, "source_restore_hold_guard_fixture");
  if (child <= 0) return;
  MothershipVDCProcessIdentity identity = {};
  String failure = {};
  bool held = false;
  if (mothershipVDCReadProcess(child, identity))
  {
    MothershipVDCProcessResumeGuard guard(identity);
    held = guard.freeze(&failure) && guard.holdStopped(&failure) &&
        mothershipVDCWaitForStoppedState(identity, true);
  }
  suite.expect(held, "source_restore_committed_guard_leaves_exact_process_stopped");
  if (mothershipVDCProcessMatches(identity))
  {
    (void)mothershipVDCSignal(identity, SIGCONT);
    (void)mothershipVDCWaitForStoppedState(identity, false);
    (void)mothershipVDCSignal(identity, SIGKILL);
  }
  int status = 0;
  while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {}
}

static void testLegacySourceRestoreTerminationFence(TestSuite& suite)
{
  pid_t child = ::fork();
  if (child == 0) { while (true) ::pause(); }
  suite.expect(child > 0, "source_restore_termination_fence_fixture");
  if (child <= 0) return;
  MothershipVDCProcessIdentity identity = {};
  const bool bound = mothershipVDCReadProcess(child, identity);
  suite.expect(bound, "source_restore_termination_fence_binds_exact_process");
  if (bound) (void)mothershipVDCSignal(identity, SIGKILL);
  bool terminal = false;
  for (unsigned attempt = 0; attempt < 200; ++attempt)
  {
    if (mothershipVDCTerminatingProcessMatchesStat(identity)) { terminal = true; break; }
    ::usleep(10000);
  }
  suite.expect(terminal && !mothershipVDCProcessMatches(identity),
               "source_restore_termination_fence_accepts_only_bound_zombie");
  int status = 0;
  while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {}
  suite.expect(!mothershipVDCTerminatingProcessMatchesStat(identity),
               "source_restore_termination_fence_expires_after_reap");
}

static void testLegacyCheckpointUsesFencedStoreCopy(TestSuite& suite)
{
  std::string sourcePath = __FILE__;
  const size_t root = sourcePath.rfind("/dev/tests/");
  suite.expect(root != std::string::npos, "legacy_fenced_copy_locates_mothership_owner");
  if (root == std::string::npos) return;
  sourcePath.resize(root);
  sourcePath += "/mothership/mothership.cpp";
  String source = {};
  suite.expect(mothershipVDCRead(String(sourcePath.c_str()), source, 16 * 1024 * 1024),
               "legacy_fenced_copy_reads_mothership_owner");
  std::string text(reinterpret_cast<const char *>(source.data()), source.size());
  const size_t callback = text.find("mothershipCaptureNeuronCheckpoint(local");
  const size_t waitFrozen = text.find("mothershipVDCWaitStopped(operation.worker)", callback);
  const size_t frozenCopy = text.find("mothershipVDCCopyPrivateStateTree(source, frozenCopy", waitFrozen);
  const size_t frozenSnapshot = text.find("BitseryEngine::serialize(snapshotBytes, frozenSnapshot)", frozenCopy);
  suite.expect(callback != std::string::npos && waitFrozen != std::string::npos &&
                   frozenCopy != std::string::npos && frozenSnapshot != std::string::npos &&
                   callback < waitFrozen && waitFrozen < frozenCopy && frozenCopy < frozenSnapshot,
               "legacy_checkpoint_hashes_post_callback_fenced_store_authority");
}

static void testPublicationPreservesSelectedMachine(TestSuite& suite)
{
  std::string sourcePath = __FILE__;
  const size_t root = sourcePath.rfind("/dev/tests/");
  suite.expect(root != std::string::npos, "publication_fixture_locates_provider_owner");
  if (root == std::string::npos) return;
  sourcePath.resize(root);
  sourcePath += "/mothership/mothership.virtual.datacenter.provider.sh";
  String source = {};
  if (mothershipVDCRead(String(sourcePath.c_str()), source, 1024 * 1024) == false)
  { suite.expect(false, "publication_fixture_reads_provider_owner"); return; }
  std::string text(reinterpret_cast<const char *>(source.data()), source.size());
  suite.expect(text.find("members_provisioned_path=") != std::string::npos &&
               text.find("while [[ ! -r \"${members_provisioned_path}\" ]]") != std::string::npos &&
               text.find("start_machine 1") != std::string::npos,
               "provider_starts_seed_before_member_receipt");
  suite.expect(text.find("--transport-tls-json-path=${transport_tls_path}") != std::string::npos &&
               text.find("PRODIGY_DEV_SHARED_TRANSPORT_TLS_DIR=") == std::string::npos,
               "provider_requires_canonical_transport_tls_material");
  size_t begin = text.find("publish_runtime()\n{\n");
  size_t end = text.find("\nrecovery_hold()\n", begin);
  if (begin == std::string::npos || end == std::string::npos)
  { suite.expect(false, "publication_fixture_extracts_existing_owner"); return; }
  // Execute only the real publication function against plain fixture files.
  // No provider launch, mount, network or service action belongs in this unit.
  std::string script = "set -euo pipefail\n" + text.substr(begin, end - begin) + R"TEST(
workspace=fixture
manifest_path="$PWD/manifest.json"
runtime_path="$PWD/runtime"
control_socket_path=/tmp/fixture.sock
parent_ns=fixture-parent
pid=1234
machine_count=4
brain_count=1
machine_logical_cores=8
machine_memory_mb=16384
machine_storage_mb=8192
storage_device_count=0
storage_device_mb=1024
inter_container_mtu=9000
fake_boundary=0
datacenter_fragment=1
private4_prefix=10.0.0
private4_subnet=10.0.0.0/24
private6_prefix=fd00:10
private6_subnet=fd00:10::/64
child_names=(one two three four)
machine_pids=(101 202 303 404)
index=2
publish_runtime
[[ "$index" == 2 && "${machine_pids[$((index - 1))]}" == 202 ]]
[[ "$(wc -l < "$runtime_path")" == 4 ]]
)TEST";
  char temporary[] = "./vdc-publication-unit.XXXXXX";
  if (::mkdtemp(temporary) == nullptr)
  { suite.expect(false, "publication_fixture_creates_owned_directory"); return; }
  String scriptPath = {};
  mothershipVirtualDatacenterPath(String(temporary), "probe.sh", scriptPath);
  String failure = {};
  bool written = mothershipVirtualDatacenterWriteFile(scriptPath, String(script.c_str()), 0600, &failure);
  pid_t child = written ? ::fork() : -1;
  if (child == 0)
  {
    if (::chdir(temporary) != 0) _exit(125);
    ::execl("/bin/bash", "bash", "probe.sh", static_cast<char *>(nullptr));
    _exit(127);
  }
  int status = 0;
  pid_t waited = -1;
  if (child > 0) do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
  suite.expect(written && waited == child && child > 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0,
               "publication_preserves_selected_machine_and_replacement_pid");
  for (const char *name : {"probe.sh", "manifest.json", "runtime"})
  { String path = {}; mothershipVirtualDatacenterPath(String(temporary), name, path); ::unlink(path.c_str()); }
  ::rmdir(temporary);
}

static void testWorkspaceIsDerivedFromClusterUUID(TestSuite& suite)
{
  String derived = {};
  mothershipDeriveTestClusterWorkspaceRoot(0x1234, derived);
  suite.expect(derived.equals("/var/lib/prodigy-test-clusters/prodigy-vdc-0x1234"_ctv), "workspace_derives_cluster_owned_root");
  suite.expect(mothershipTestClusterWorkspaceRootValid(derived), "workspace_accepts_derived_shape");
  for (const char *foreign : {"/tmp/vdc", "/tmp/space dir/vdc", "/var/lib/x", "/vdc", "relative/vdc", "/tmp/../vdc", "/",
                              "/var/lib/prodigy-test-clusters", "/var/lib/prodigy-test-clusters/prodigy-vdc-0x",
                              "/var/lib/prodigy-test-clusters/prodigy-vdc-0x1234/", "/var/lib/prodigy-test-clusters/prodigy-vdc-0x1234/child",
                              "/var/lib/prodigy-test-clusters/prodigy-vdc-0x12z4", "/var/lib/prodigy-test-clusters/../x",
                              "/var/lib/prodigy-test-clusters/prodigy-vdc-0x123456789012345678901234567890123"})
  {
    std::string label = std::string("workspace_rejects_non_derived_shape:") + foreign;
    suite.expect(mothershipTestClusterWorkspaceRootValid(String(foreign)) == false, label.c_str());
  }

  MothershipProdigyCluster cluster = {};
  cluster.clusterUUID = 0x1234;
  String failure = {};
  suite.expect(mothershipNormalizeTestClusterWorkspaceRoot(cluster, &failure) && cluster.test.workspaceRoot.equals(derived),
               "workspace_normalization_derives_omitted_root");
  suite.expect(mothershipNormalizeTestClusterWorkspaceRoot(cluster, &failure) && cluster.test.workspaceRoot.equals(derived) &&
                   mothershipTestClusterWorkspaceRootOwned(cluster),
               "workspace_normalization_is_idempotent");
  // An omitted root may arrive as an empty read-only view (a literal or a
  // copy of one). Derivation must still produce the owned derived root.
  MothershipProdigyCluster viewCluster = {};
  viewCluster.clusterUUID = 0x1234;
  viewCluster.test.workspaceRoot = ""_ctv;
  suite.expect(mothershipNormalizeTestClusterWorkspaceRoot(viewCluster, &failure) &&
                   viewCluster.test.workspaceRoot.equals(derived),
               "workspace_normalization_derives_into_read_only_empty_root");
  for (const char *foreign : {"/var/lib/x", "/tmp/vdc-parent", "/var/lib/prodigy-test-clusters/prodigy-vdc-0x1235"})
  {
    std::string label = std::string("workspace_normalization_rejects_caller_root:") + foreign;
    MothershipProdigyCluster hostile = cluster;
    hostile.test.workspaceRoot = String(foreign);
    failure.clear();
    suite.expect(mothershipNormalizeTestClusterWorkspaceRoot(hostile, &failure) == false &&
                     hostile.test.workspaceRoot.equals(String(foreign)) &&
                     mothershipTestClusterWorkspaceRootOwned(hostile) == false &&
                     failure.size() > 0,
                 label.c_str());
  }
  MothershipProdigyCluster unidentified = {};
  suite.expect(mothershipNormalizeTestClusterWorkspaceRoot(unidentified, &failure) == false,
               "workspace_normalization_requires_cluster_uuid");
}

// The sealed provider is the root-owned boundary that creates and recursively
// deletes the workspace; it must refuse any non-derived or mismatched pair.
static void testProviderBindsDerivedWorkspaceToControlSocket(TestSuite& suite)
{
  std::string sourcePath = __FILE__;
  const size_t root = sourcePath.rfind("/dev/tests/");
  if (root == std::string::npos) { suite.expect(false, "workspace_pair_locates_provider_owner"); return; }
  sourcePath.resize(root); sourcePath += "/mothership/mothership.virtual.datacenter.provider.sh";
  String source = {};
  if (!mothershipVDCRead(String(sourcePath.c_str()), source, 1024 * 1024))
  { suite.expect(false, "workspace_pair_reads_provider_owner"); return; }
  std::string text(reinterpret_cast<const char *>(source.data()), source.size());
  const auto extract = [&](const char *first, const char *after) {
    const size_t begin = text.find(first);
    const size_t end = begin == std::string::npos ? std::string::npos : text.find(after, begin);
    return begin == std::string::npos || end == std::string::npos ? std::string() : text.substr(begin, end - begin);
  };
  const std::string workspace = extract("valid_workspace()\n{\n", "\nvdc_interface_suffix()\n");
  const std::string pair = extract("valid_control_socket_path()\n{\n", "\nresolve_cgroup_scope()\n");
  suite.expect(!workspace.empty() && !pair.empty() && pair.find("valid_workspace_control_pair()") != std::string::npos,
               "workspace_pair_extracts_provider_validators");
  const std::string stop = extract("stop_datacenter_locked()\n{\n", "\nstop_datacenter()\n");
  const std::string launch = extract("launch_datacenter()\n{\n", "\nfresh_provider_netns_handles()\n");
  suite.expect(stop.find("valid_workspace_control_pair \"${workspace}\" \"${control_socket_path}\" || return 2") != std::string::npos &&
                   launch.find("valid_workspace_control_pair \"${workspace}\" \"${control_socket_path}\" || return 2") != std::string::npos &&
                   text.find("if ! valid_workspace_control_pair \"${workspace}\" \"${control_socket_path}\" ||") != std::string::npos,
               "provider_launch_stop_and_serve_require_derived_workspace_pair");
  std::string script = "set -euo pipefail\n" + workspace + "\n" + pair + R"TEST(
w=/var/lib/prodigy-test-clusters/prodigy-vdc-0x1234
valid_workspace_control_pair "$w" /tmp/prodigy-vdc-0x1234/mothership.sock
valid_workspace_control_pair "$w" /tmp/prodigy-vdc-0x1234-d2/mothership.sock
refuse() { if "$@"; then echo "accepted: $*" >&2; exit 1; fi; }
refuse valid_workspace_control_pair "$w" /tmp/prodigy-vdc-0x1235/mothership.sock
refuse valid_workspace_control_pair /var/lib/prodigy-test-clusters/prodigy-vdc-0x1235 /tmp/prodigy-vdc-0x1234/mothership.sock
for hostile in /var/lib/x / /tmp/vdc /root /home/alice /var/lib/prodigy-test-clusters \
   /var/lib/prodigy-test-clusters/prodigy-vdc-0x1234/ /var/lib/prodigy-test-clusters/prodigy-vdc-0x1234/x \
   /var/lib/prodigy-test-clusters/prodigy-vdc-0x1234/.. "/var/lib/prodigy-test-clusters/prodigy-vdc-0x1234
x"; do
   refuse valid_workspace "$hostile"
   refuse valid_workspace_control_pair "$hostile" /tmp/prodigy-vdc-0x1234/mothership.sock
done
)TEST";
  char temporary[] = "./vdc-workspace-pair-unit.XXXXXX";
  if (::mkdtemp(temporary) == nullptr) { suite.expect(false, "workspace_pair_fixture_directory"); return; }
  String scriptPath = {};
  mothershipVirtualDatacenterPath(String(temporary), "probe.sh", scriptPath);
  String failure = {};
  const bool written = mothershipVirtualDatacenterWriteFile(scriptPath, String(script.c_str()), 0600, &failure);
  pid_t child = written ? ::fork() : -1;
  if (child == 0)
  {
    if (::chdir(temporary) != 0) _exit(125);
    ::execl("/bin/bash", "bash", "probe.sh", static_cast<char *>(nullptr));
    _exit(127);
  }
  int status = 0;
  pid_t waited = -1;
  if (child > 0) do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
  suite.expect(written && child > 0 && waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
               "provider_refuses_non_derived_workspace_and_mismatched_control_socket");
  ::unlink(scriptPath.c_str());
  ::rmdir(temporary);
}

// A provider or seed machine that dies before the runtime receipt must hand
// its evidence to the createCluster caller, as a failure before ready does:
// Mothership removes the workspace right after.
static void testRuntimeReceiptFailureReturnsProviderEvidence(TestSuite& suite)
{
  char temporary[] = "./vdc-runtime-evidence-unit-XXXXXX";
  if (::mkdtemp(temporary) == nullptr) { suite.expect(false, "runtime_evidence_fixture"); return; }
  const std::filesystem::path root(std::filesystem::absolute(temporary));
  const auto writeFile = [&](const char *name, const std::string& bytes) {
    FILE *file = std::fopen((root / name).c_str(), "w");
    if (!file) return false;
    const bool okay = std::fwrite(bytes.data(), 1, bytes.size(), file) == bytes.size();
    return std::fclose(file) == 0 && okay;
  };
  pid_t child = ::fork();
  if (child == 0) ::_exit(0);
  int status = 0;
  const bool reaped = child > 0 && ::waitpid(child, &status, 0) == child;
  std::string machineLog(64 * 1024, 'x');
  machineLog += "\nMACHINE_ONE_LAST_LINE prodigy exited status=1\n";
  const bool written = reaped &&
      writeFile("virtual-datacenter.pid", std::to_string(child) + "\n") &&
      writeFile("virtual-datacenter.log", "PROVIDER_LOG_LINE seed machine started\n") &&
      writeFile("machine-exits.log", "MOTHERSHIP_RUNTIME_EXIT_HOLD machine=1\n") &&
      writeFile("machine1.log", machineLog);
  suite.expect(written, "runtime_evidence_fixture_written");

  MothershipProdigyCluster cluster = {};
  cluster.deploymentMode = MothershipClusterDeploymentMode::test;
  cluster.clusterUUID = 0x5eed0001ULL;
  cluster.datacenterFragment = 1;
  cluster.test.machineCount = 2;
  cluster.test.workspaceRoot.assign(root.c_str());

  String failure = {};
  const int64_t started = Time::now<TimeResolution::ms>();
  const bool waited = mothershipWaitForVirtualDatacenterRuntimeReceipt(
      cluster, mothershipVirtualDatacenterSeedRuntimeFilename, &failure, 5'000);
  const int64_t elapsed = Time::now<TimeResolution::ms>() - started;
  const std::string text(reinterpret_cast<const char *>(failure.data()), failure.size());
  suite.expect(!waited && elapsed < 4'000 && text.find("exited before runtime receipt") != std::string::npos,
               "runtime_receipt_dead_provider_fails_promptly");
  suite.expect(text.find("PROVIDER_LOG_LINE seed machine started") != std::string::npos,
               "runtime_receipt_dead_provider_returns_provider_log");
  suite.expect(text.find("MOTHERSHIP_RUNTIME_EXIT_HOLD machine=1") != std::string::npos,
               "runtime_receipt_dead_provider_returns_machine_exits");
  suite.expect(text.find("MACHINE_ONE_LAST_LINE prodigy exited status=1") != std::string::npos &&
                   failure.size() < 24 * 1024,
               "runtime_receipt_dead_provider_returns_bounded_seed_machine_log");

  // A live provider whose seed never publishes still returns the evidence.
  suite.expect(writeFile("virtual-datacenter.pid", std::to_string(::getpid()) + "\n"), "runtime_evidence_live_pid_written");
  failure.clear();
  const bool timedOut = !mothershipWaitForVirtualDatacenterRuntimeReceipt(
      cluster, mothershipVirtualDatacenterSeedRuntimeFilename, &failure, 300);
  const std::string timeoutText(reinterpret_cast<const char *>(failure.data()), failure.size());
  suite.expect(timedOut && timeoutText.find("timed out waiting for virtual datacenter runtime receipt") != std::string::npos &&
                   timeoutText.find("MACHINE_ONE_LAST_LINE") != std::string::npos &&
                   timeoutText.find("PROVIDER_LOG_LINE") != std::string::npos,
               "runtime_receipt_timeout_returns_provider_and_machine_logs");
  std::filesystem::remove_all(root);
}

static void testTwoPhaseStartGate(TestSuite& suite)
{
  std::string sourcePath = __FILE__;
  const size_t root = sourcePath.rfind("/dev/tests/");
  suite.expect(root != std::string::npos, "phase_gate_fixture_locates_provider_owner");
  if (root == std::string::npos) return;
  sourcePath.resize(root);
  sourcePath += "/mothership/mothership.virtual.datacenter.provider.sh";
  String source = {};
  if (mothershipVDCRead(String(sourcePath.c_str()), source, 1024 * 1024) == false)
  { suite.expect(false, "phase_gate_fixture_reads_provider_owner"); return; }
  std::string text(reinterpret_cast<const char *>(source.data()), source.size());
  size_t begin = text.find("start_initial_runtime()\n{\n");
  size_t end = text.find("\nif [[ \"${adopted_mode}\" -eq 0 ]]", begin);
  if (begin == std::string::npos || end == std::string::npos)
  { suite.expect(false, "phase_gate_fixture_extracts_provider_owner"); return; }
  std::string script = "set -euo pipefail\n" + text.substr(begin, end - begin) + R"TEST(
workspace="$PWD/workspace"
seed_runtime_path="$workspace/seed-runtime"
members_provisioned_path="$workspace/members-provisioned"
machine_count=3
pid=987
machine_pids=()
mkdir -p "$workspace"
start_machine() { local index="$1"; machine_pids[$((index - 1))]=$((100 + index)); printf '%s\n' "$index" >> "$workspace/starts"; }
start_initial_runtime & gate=$!
for _ in $(seq 1 100); do [[ -s "$workspace/starts" ]] && break; sleep 0.01; done
[[ "$(<"$workspace/starts")" == 1 ]]
[[ ! -e "$seed_runtime_path" || "$(<"$seed_runtime_path")" == 101 ]]
printf 'members\n' > "$members_provisioned_path.$$.tmp"
mv -f "$members_provisioned_path.$$.tmp" "$members_provisioned_path"
wait "$gate"
[[ "$(tr '\n' ' ' < "$workspace/starts")" == '1 2 3 ' ]]
rm -f "$workspace/starts" "$members_provisioned_path"
start_initial_runtime & malformed=$!
for _ in $(seq 1 100); do [[ -s "$workspace/starts" ]] && break; sleep 0.01; done
printf 'unexpected\n' > "$members_provisioned_path.$$.tmp"
mv -f "$members_provisioned_path.$$.tmp" "$members_provisioned_path"
if wait "$malformed"; then exit 1; fi
[[ "$(<"$workspace/starts")" == 1 ]]
)TEST";
  char temporary[] = "./vdc-phase-gate-unit.XXXXXX";
  if (::mkdtemp(temporary) == nullptr)
  { suite.expect(false, "phase_gate_fixture_creates_owned_directory"); return; }
  String scriptPath = {};
  mothershipVirtualDatacenterPath(String(temporary), "probe.sh", scriptPath);
  String failure = {};
  bool written = mothershipVirtualDatacenterWriteFile(scriptPath, String(script.c_str()), 0600, &failure);
  pid_t child = written ? ::fork() : -1;
  if (child == 0) { if (::chdir(temporary) != 0) _exit(125); ::execl("/bin/bash", "bash", "probe.sh", static_cast<char *>(nullptr)); _exit(127); }
  int status = 0;
  pid_t waited = -1;
  if (child > 0) do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
  suite.expect(written && waited == child && child > 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0,
               "provider_phase_gate_starts_seed_then_requires_valid_member_receipt");
  std::filesystem::remove_all(temporary);
}

static void testUnexpectedRuntimeExitPreservesLiveApplicationCgroup(TestSuite& suite)
{
  std::string sourcePath = __FILE__;
  const size_t root = sourcePath.rfind("/dev/tests/");
  suite.expect(root != std::string::npos, "runtime_exit_guard_locates_provider_owner");
  if (root == std::string::npos) return;
  sourcePath.resize(root);
  sourcePath += "/mothership/mothership.virtual.datacenter.provider.sh";
  String source = {};
  if (mothershipVDCRead(String(sourcePath.c_str()), source, 1024 * 1024) == false)
  { suite.expect(false, "runtime_exit_guard_reads_provider_owner"); return; }
  std::string text(reinterpret_cast<const char *>(source.data()), source.size());
  size_t begin = text.find("machine_application_container_state()\n{\n");
  size_t end = text.find("\nif [[ \"${adopted_mode}\" -eq 0 ]]", begin);
  // The exit policy consults the supervisor-owned timed-fault expiry.
  const size_t expiryBegin = text.find("fault_uptime_ms()\n{\n");
  const size_t expiryEnd = text.find("\n# A fault can outlive provider adoption.", expiryBegin);
  if (begin == std::string::npos || end == std::string::npos ||
      expiryBegin == std::string::npos || expiryEnd == std::string::npos)
  { suite.expect(false, "runtime_exit_guard_extracts_provider_owner"); return; }
  // Execute the real post-exit policy against plain fixture cgroup files and
  // lifecycle mocks. No cgroup mount, process signal, namespace, or provider
  // lifecycle operation occurs in this unit.
  std::string script = "set -euo pipefail\n" + text.substr(expiryBegin, expiryEnd - expiryBegin) + "\n" +
      text.substr(begin, end - begin) + R"TEST(
cgroup_root="$PWD/cgroups"
workspace="$PWD/workspace"
machine_count=1
pid=4242
machine_exit_held=()
mkdir -p "$cgroup_root/machine1" "$workspace"
printf 'populated 0\nfrozen 0\n' > "$cgroup_root/machine1/cgroup.events"
calls=()
reset_machine_cgroup() { calls+=(reset); }
start_machine() { calls+=(start); }
publish_runtime() { calls+=(publish); }
# An authoritative populated=0 cgroup restarts.
handle_machine_exit 1 777
[[ "${calls[*]}" == "reset start publish" ]]
[[ ! -e "$workspace/machine-exits.log" ]]
# A retained process holds without reset or replacement.
calls=()
printf 'populated 1\nfrozen 0\n' > "$cgroup_root/machine1/cgroup.events"
handle_machine_exit 1 777
[[ "${#calls[@]}" == 0 && "${machine_exit_held[0]}" == 1 ]]
machine_exit_is_held 1
grep -qx '.*reason=retained-machine-cgroup-populated' "$workspace/machine-exits.log"
# A deliberate fault remains authorized after its marker is removed, even
# when it follows an ordinary hold and descendants remain populated.
printf '777\n' > "$workspace/fault-machine-1"
! machine_exit_is_held 1
handle_machine_exit 1 777
[[ "${#calls[@]}" == 0 && "${machine_exit_held[0]}" == 1 ]]
mv "$workspace/fault-machine-1" "$workspace/fault-machine-reset-1"
! machine_exit_is_held 1
handle_machine_exit 1 777
[[ "${calls[*]}" == "reset start publish" && "${machine_exit_held[0]}" == 0 ]]
[[ ! -e "$workspace/fault-machine-reset-1" ]]
# A timed fault whose issuing command was interrupted still ends on time: the
# supervisor holds the machine down until the marker's own deadline, then
# turns it into the exact reset ticket and restarts the machine.
calls=()
machine_exit_held=()
printf '777 5000\n' > "$workspace/fault-machine-1"
fault_uptime_ms() { printf '4999\n'; }
handle_machine_exit 1 777
[[ "${#calls[@]}" == 0 && -e "$workspace/fault-machine-1" && ! -e "$workspace/fault-machine-reset-1" ]]
fault_uptime_ms() { printf '5000\n'; }
handle_machine_exit 1 777
[[ "${calls[*]}" == "reset start publish" ]]
[[ ! -e "$workspace/fault-machine-1" && ! -e "$workspace/fault-machine-reset-1" ]]
grep -qx '.*MOTHERSHIP_RUNTIME_FAULT_EXPIRED .* machine=1 pid=777 deadlineMs=5000 nowMs=5000' "$workspace/machine-exits.log"
# A permanent fault (no deadline) keeps holding the machine.
calls=()
printf '777\n' > "$workspace/fault-machine-1"
fault_uptime_ms() { printf '999999999\n'; }
handle_machine_exit 1 777
[[ "${#calls[@]}" == 0 && -e "$workspace/fault-machine-1" ]]
rm -f "$workspace/fault-machine-1"
# Missing or malformed authoritative state is not evidence of emptiness.
machine_exit_held=()
calls=()
rm -f "$cgroup_root/machine1/cgroup.events"
handle_machine_exit 1 777
[[ "${#calls[@]}" == 0 && "${machine_exit_held[0]}" == 1 ]]
grep -qx '.*reason=machine-cgroup-state-unavailable' "$workspace/machine-exits.log"
# A stale fault ticket cannot destroy applications owned by a later runtime.
machine_exit_held=()
calls=()
printf 'populated 1\nfrozen 0\n' > "$cgroup_root/machine1/cgroup.events"
printf '999\n' > "$workspace/fault-machine-reset-1"
handle_machine_exit 1 777
[[ "${#calls[@]}" == 0 && "${machine_exit_held[0]}" == 1 ]]
[[ ! -e "$workspace/fault-machine-reset-1" ]]
grep -qx '.*ticketPid=999' "$workspace/machine-exits.log"
# A malformed populated record also holds.
machine_exit_held=()
calls=()
printf 'populated invalid\nfrozen 0\n' > "$cgroup_root/machine1/cgroup.events"
handle_machine_exit 1 777
[[ "${#calls[@]}" == 0 && "${machine_exit_held[0]}" == 1 ]]
grep -qx '.*reason=machine-cgroup-state-unavailable' "$workspace/machine-exits.log"
)TEST";
  char temporary[] = "./vdc-runtime-exit-guard-unit.XXXXXX";
  if (::mkdtemp(temporary) == nullptr)
  { suite.expect(false, "runtime_exit_guard_creates_owned_directory"); return; }
  String scriptPath = {};
  mothershipVirtualDatacenterPath(String(temporary), "probe.sh", scriptPath);
  String failure = {};
  bool written = mothershipVirtualDatacenterWriteFile(scriptPath, String(script.c_str()), 0600, &failure);
  pid_t child = written ? ::fork() : -1;
  if (child == 0)
  {
    if (::chdir(temporary) != 0) _exit(125);
    ::execl("/bin/bash", "bash", "probe.sh", static_cast<char *>(nullptr));
    _exit(127);
  }
  int status = 0;
  pid_t waited = -1;
  if (child > 0) do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
  suite.expect(written && waited == child && child > 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0,
               "runtime_exit_policy_holds_live_or_indeterminate_cgroups_and_restarts_only_empty_machine");
  std::error_code error;
  std::filesystem::remove_all(temporary, error);
}

static void testFaultDatacenterBindsResetTicketToKilledPID(TestSuite& suite)
{
  std::string sourcePath = __FILE__;
  const size_t root = sourcePath.rfind("/dev/tests/");
  suite.expect(root != std::string::npos, "fault_ticket_fixture_locates_provider_owner");
  if (root == std::string::npos) return;
  sourcePath.resize(root);
  sourcePath += "/mothership/mothership.virtual.datacenter.provider.sh";
  String source = {};
  if (mothershipVDCRead(String(sourcePath.c_str()), source, 1024 * 1024) == false)
  { suite.expect(false, "fault_ticket_fixture_reads_provider_owner"); return; }
  std::string text(reinterpret_cast<const char *>(source.data()), source.size());
  const size_t helpersBegin = text.find("runtime_identity_for_workspace()\n{\n");
  const size_t begin = text.find("fault_datacenter()\n{\n", helpersBegin);
  const size_t end = text.find("\nprobe_datacenter()\n", begin);
  if (helpersBegin == std::string::npos || begin == std::string::npos || end == std::string::npos)
  { suite.expect(false, "fault_ticket_fixture_extracts_provider_owner"); return; }
  // Execute the real fault issuer with process, network, and delay operations
  // mocked. This verifies its ticket is atomically derived before the kill.
  std::string script = "set -euo pipefail\n" + text.substr(helpersBegin, end - helpersBegin) + R"TEST(
workspace="$PWD/workspace"
mkdir -p "$workspace/boot"
touch "$workspace/boot/1.json"
printf '44\n' > "$workspace/virtual-datacenter.pid"
printf '777\n' > "$workspace/virtual-datacenter.runtime"
valid_workspace() { [[ "$1" == "$workspace" ]]; }
provider_process() { [[ "$1" == 44 && "$2" == "$workspace" ]]; }
runtime_identity_for_workspace() { printf '44\n'; }
validate_machine_indices() { [[ "$1" == 1 && "$2" == 1 ]]; }
# The fake machine 1 is runtime pid 777; the issuer must prove it before the kill.
provider_machine_process() { [[ "$1" == 777 && "$2" == 1 ]]; }
command() { return 0; }
retain_machine_namespaces() {
  [[ "$*" == "44 44 1 777" && ! -e "$workspace/kills" ]] || return 1
  printf '%s\n' "$4" > "$workspace/pinned"
}
kill() {
  if [[ "$1" == -0 && "$2" == 888 && "$#" == 2 ]]; then return 0; fi
  if [[ "$1" == -KILL && "$2" == -- && "$3" == -777 && "$#" == 3 ]]; then
    printf '%s\n' "$*" >> "$workspace/kills"; return 0
  fi
  if [[ "$1" == -KILL && "$2" == 777 && "$#" == 2 ]]; then
    printf '%s\n' "$*" >> "$workspace/kills"; return 0
  fi
  return 1
}
sleep_milliseconds() { printf '888\n' > "$workspace/virtual-datacenter.runtime"; }
fault_uptime_ms() { printf '1000\n'; }
fault_datacenter "$workspace" crash 1 1 0 0 0
[[ "$(<"$workspace/pinned")" == 777 ]]
rm "$workspace/pinned"
[[ "$(<"$workspace/kills")" == $'-KILL -- -777\n-KILL 777' ]]
# The issuer binds the timed fault to the killed PID and its own deadline;
# it never writes the reset ticket itself, so interrupting it cannot strand
# the machine: the supervisor alone ends the fault at the deadline.
[[ "$(<"$workspace/fault-machine-1")" == "777 1001" ]]
[[ ! -e "$workspace/fault-machine-reset-1" ]]
pid=55
fault_uptime_ms() { printf '1000\n'; }
! expire_timed_machine_fault 1
[[ -e "$workspace/fault-machine-1" && ! -e "$workspace/fault-machine-reset-1" ]]
fault_uptime_ms() { printf '1001\n'; }
expire_timed_machine_fault 1
[[ "$(<"$workspace/fault-machine-reset-1")" == 777 ]]
[[ ! -e "$workspace/fault-machine-1" ]]
# A permanent crash (duration 0) carries no deadline and never expires.
rm -f "$workspace/fault-machine-reset-1" "$workspace/kills"
printf '777\n' > "$workspace/virtual-datacenter.runtime"
fault_datacenter "$workspace" crash 1 0 0 0 0
[[ ! -e "$workspace/pinned" ]]
[[ "$(<"$workspace/fault-machine-1")" == 777 ]]
fault_uptime_ms() { printf '999999999\n'; }
! expire_timed_machine_fault 1
[[ -e "$workspace/fault-machine-1" && ! -e "$workspace/fault-machine-reset-1" ]]
)TEST";
  char temporary[] = "./vdc-fault-ticket-unit.XXXXXX";
  if (::mkdtemp(temporary) == nullptr)
  { suite.expect(false, "fault_ticket_fixture_creates_owned_directory"); return; }
  String scriptPath = {};
  mothershipVirtualDatacenterPath(String(temporary), "probe.sh", scriptPath);
  String failure = {};
  bool written = mothershipVirtualDatacenterWriteFile(scriptPath, String(script.c_str()), 0600, &failure);
  pid_t child = written ? ::fork() : -1;
  if (child == 0)
  {
    if (::chdir(temporary) != 0) _exit(125);
    ::execl("/bin/bash", "bash", "probe.sh", static_cast<char *>(nullptr));
    _exit(127);
  }
  int status = 0;
  pid_t waited = -1;
  if (child > 0) do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
  suite.expect(written && waited == child && child > 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0,
               "fault_issuer_binds_post_duration_reset_ticket_to_exact_killed_runtime_pid");
  std::error_code error;
  std::filesystem::remove_all(temporary, error);
}

static void testFaultLinkRebindsPublishedProvider(TestSuite& suite)
{
  std::string sourcePath = __FILE__;
  const size_t root = sourcePath.rfind("/dev/tests/");
  suite.expect(root != std::string::npos, "fault_fixture_locates_provider_owner");
  if (root == std::string::npos) return;
  sourcePath.resize(root);
  sourcePath += "/mothership/mothership.virtual.datacenter.provider.sh";
  String source = {};
  if (mothershipVDCRead(String(sourcePath.c_str()), source, 1024 * 1024) == false)
  { suite.expect(false, "fault_fixture_reads_provider_owner"); return; }
  std::string text(reinterpret_cast<const char *>(source.data()), source.size());
  // fault_link_set depends on both the published-owner resolver and the
  // BOOTTIME witness helper; extract the whole adjacent helper block rather
  // than assuming the resolver is immediately followed by the fault owner.
  size_t begin = text.find("runtime_identity_for_workspace()\n{\n");
  size_t end = text.find("\nfault_datacenter()\n", begin);
  if (begin == std::string::npos || end == std::string::npos)
  { suite.expect(false, "fault_fixture_extracts_link_owner"); return; }
  // This executes only fault link bookkeeping with shell mocks. It models a
  // committed adopter publishing PID 900 during a link fault while the
  // retained resource identity stays 700. No namespace is entered.
  std::string script = "set -euo pipefail\n" + text.substr(begin, end - begin) + R"TEST(
workspace="$PWD/workspace"
mkdir -p "$workspace"
printf '700\n' > "$workspace/virtual-datacenter.pid"
printf '700\n' > "$workspace/virtual-datacenter.identity"
valid_workspace() { [[ "$1" == "$workspace" ]]; }
provider_process() { [[ "$#" -eq 2 && "$2" == "$workspace" && ( "$1" == 700 || "$1" == 900 ) ]]; }
nsenter() {
  case "$*" in
    '-t 700 -m -- ip netns exec pvd-p-700 ip link set vp1 down')
      printf '700 down\n' >> "$workspace/transitions"
      printf '900\n' > "$workspace/virtual-datacenter.pid"
      ;;
    '-t 900 -m -- ip netns exec pvd-p-700 ip link set vp1 up')
      printf '900 up\n' >> "$workspace/transitions"
      ;;
    *) return 1 ;;
  esac
}

fault_link_set "$workspace" 700 vp1 down
fault_link_set "$workspace" 700 vp1 up
printf '701\n' > "$workspace/virtual-datacenter.identity"
! fault_link_set "$workspace" 700 vp1 up
[[ "$(<"$workspace/transitions")" == $'700 down\n900 up' ]]
)TEST";
  char temporary[] = "./vdc-fault-link-unit.XXXXXX";
  if (::mkdtemp(temporary) == nullptr)
  { suite.expect(false, "fault_fixture_creates_owned_directory"); return; }
  String scriptPath = {};
  mothershipVirtualDatacenterPath(String(temporary), "probe.sh", scriptPath);
  String failure = {};
  bool written = mothershipVirtualDatacenterWriteFile(scriptPath, String(script.c_str()), 0600, &failure);
  pid_t child = written ? ::fork() : -1;
  if (child == 0)
  {
    if (::chdir(temporary) != 0) _exit(125);
    ::execl("/bin/bash", "bash", "probe.sh", static_cast<char *>(nullptr));
    _exit(127);
  }
  int status = 0;
  pid_t waited = -1;
  if (child > 0) do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
  suite.expect(written && waited == child && child > 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0,
               "fault_link_rebinds_published_provider_with_retained_namespace");
  for (const char *name : {"probe.sh", "workspace/virtual-datacenter.pid", "workspace/virtual-datacenter.identity",
                           "workspace/transitions"})
  { String path = {}; mothershipVirtualDatacenterPath(String(temporary), name, path); ::unlink(path.c_str()); }
  String workspacePath = {}; mothershipVirtualDatacenterPath(String(temporary), "workspace", workspacePath);
  ::rmdir(workspacePath.c_str());
  ::rmdir(temporary);
}

static void testFreshProviderOwnsPrivateNetnsHandleDirectory(TestSuite& suite)
{
  std::string sourcePath = __FILE__;
  const size_t root = sourcePath.rfind("/dev/tests/");
  if (root == std::string::npos) { suite.expect(false, "fresh_netns_fixture_locates_provider_owner"); return; }
  sourcePath.resize(root); sourcePath += "/mothership/mothership.virtual.datacenter.provider.sh";
  String source = {};
  if (!mothershipVDCRead(String(sourcePath.c_str()), source, 1024 * 1024))
  { suite.expect(false, "fresh_netns_fixture_reads_provider_owner"); return; }
  std::string text(reinterpret_cast<const char *>(source.data()), source.size());
  const size_t begin = text.find("fresh_provider_netns_handles()\n{\n");
  const size_t end = text.find("\nadopted_mode=0\n", begin);
  suite.expect(begin != std::string::npos && end != std::string::npos,
               "fresh_netns_fixture_extracts_provider_owner");
  if (begin == std::string::npos || end == std::string::npos) return;
  std::string script = "set -euo pipefail\n" + text.substr(begin, end - begin) + R"TEST(
PRODIGY_VDC_MOUNT_NAMESPACE_READY=1
provider_netns_handle_root="$PWD/netns"
adopted_mode=0
stat() { [[ "$*" == *'/proc/self/ns/mnt'* ]] && { printf 11; return; }; [[ "$*" == *'/proc/1/ns/mnt'* ]] && { printf 1; return; }; command stat "$@"; }
mount() { printf '%s\n' "$*" >> "$PWD/mounts"; }
# iproute2 self-binds /run/netns on hosts with named namespaces, so the
# mountpoint lists the host bind beneath the fresh tmpfs.
findmnt() { printf 'tmpfs tmpfs[/netns]\ntmpfs tmpfs\n'; }
fresh_provider_netns_handles
[[ -d "$provider_netns_handle_root" && -f "$PWD/mounts" ]]
touch "$provider_netns_handle_root/host-handle"
if fresh_provider_netns_handles; then exit 1; fi
rm -f "$provider_netns_handle_root/host-handle"
findmnt() { printf 'tmpfs tmpfs[/netns]\n'; }
if fresh_provider_netns_handles; then exit 1; fi
findmnt() { printf 'tmpfs tmpfs[/netns]\ntmpfs tmpfs\n'; }
rm -rf "$provider_netns_handle_root" "$PWD/mounts"; mkdir "$PWD/target"; ln -s "$PWD/target" "$provider_netns_handle_root"
if fresh_provider_netns_handles; then exit 1; fi
[[ ! -e "$PWD/mounts" ]]
rm -f "$provider_netns_handle_root"; adopted_mode=1
fresh_provider_netns_handles
[[ ! -e "$PWD/mounts" && ! -e "$provider_netns_handle_root" ]]
adopted_mode=0
stat() { return 1; }
if fresh_provider_netns_handles; then exit 1; fi
[[ ! -e "$PWD/mounts" && ! -e "$provider_netns_handle_root" ]]
stat() { printf 1; }
if fresh_provider_netns_handles; then exit 1; fi
[[ ! -e "$PWD/mounts" && ! -e "$provider_netns_handle_root" ]]
)TEST";
  char temporary[] = "./vdc-fresh-netns-unit.XXXXXX";
  if (::mkdtemp(temporary) == nullptr) { suite.expect(false, "fresh_netns_fixture_creates_directory"); return; }
  String path = {}, failure = {};
  mothershipVirtualDatacenterPath(String(temporary), "probe.sh", path);
  const bool written = mothershipVirtualDatacenterWriteFile(path, String(script.c_str()), 0700, &failure);
  const pid_t child = written ? ::fork() : -1;
  if (child == 0) { if (::chdir(temporary) != 0) _exit(125); ::execl("/bin/bash", "bash", "probe.sh", static_cast<char *>(nullptr)); _exit(127); }
  int status = 0; pid_t waited = -1;
  if (child > 0) do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
  suite.expect(written && child > 0 && waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
               "fresh_provider_private_netns_handles_create_absent_directory_reject_symlink_and_preserve_adoption_over_host_netns_bind");
  std::error_code error;
  std::filesystem::remove_all(temporary, error);
}

static void testCleanupReceiptBindsExactOwnedRuntime(TestSuite& suite)
{
  std::string sourcePath = __FILE__;
  const size_t root = sourcePath.rfind("/dev/tests/");
  if (root == std::string::npos) { suite.expect(false, "cleanup_receipt_fixture_locates_provider_owner"); return; }
  sourcePath.resize(root); sourcePath += "/mothership/mothership.virtual.datacenter.provider.sh";
  String source = {};
  if (!mothershipVDCRead(String(sourcePath.c_str()), source, 1024 * 1024))
  { suite.expect(false, "cleanup_receipt_fixture_reads_provider_owner"); return; }
  std::string text(reinterpret_cast<const char *>(source.data()), source.size());
  const size_t begin = text.find("pair_regular_root_receipt()\n{\n");
  const size_t end = text.find("\npair_workspace_reset_flagged()\n", begin);
  suite.expect(begin != std::string::npos && end != std::string::npos,
               "cleanup_receipt_fixture_extracts_exact_owner");
  if (begin == std::string::npos || end == std::string::npos) return;
  // Model root ownership and mode checks without requiring privileged files.
  // File/symlink identity and exact bytes remain real filesystem operations.
  std::string script = "set -euo pipefail\n" + text.substr(begin, end - begin) + R"TEST(
receipt="$PWD/receipt"
receipt_mode=600
stat() {
  if [[ "$1" == -Lc && "$2" == %u ]]; then printf '0\n'; return 0; fi
  if [[ "$1" == -Lc && "$2" == %a ]]; then printf '%s\n' "$receipt_mode"; return 0; fi
  command stat "$@"
}
printf 'version=1\nruntimeIdentity=700\ncleanup=complete\n' > "$receipt"
vdc_cleanup_receipt_exact "$receipt" 700
! vdc_cleanup_receipt_exact "$receipt" 701
printf 'version=1\nruntimeIdentity=700\ncleanup=failed\n' > "$receipt"
! vdc_cleanup_receipt_exact "$receipt" 700
printf 'version=1\nruntimeIdentity=700\ncleanup=complete\nextra=1\n' > "$receipt"
! vdc_cleanup_receipt_exact "$receipt" 700
rm -f "$receipt"
! vdc_cleanup_receipt_exact "$receipt" 700
printf 'version=1\nruntimeIdentity=700\ncleanup=complete\n' > "$PWD/target"
ln -s "$PWD/target" "$receipt"
! vdc_cleanup_receipt_exact "$receipt" 700
rm -f "$receipt"
printf 'version=1\nruntimeIdentity=700\ncleanup=complete\n' > "$receipt"
receipt_mode=666
! vdc_cleanup_receipt_exact "$receipt" 700
)TEST";
  char temporary[] = "./vdc-cleanup-receipt-unit.XXXXXX";
  if (::mkdtemp(temporary) == nullptr) { suite.expect(false, "cleanup_receipt_fixture_creates_owned_directory"); return; }
  String path = {}, failure = {};
  mothershipVirtualDatacenterPath(String(temporary), "probe.sh", path);
  const bool written = mothershipVirtualDatacenterWriteFile(path, String(script.c_str()), 0700, &failure);
  const pid_t child = written ? ::fork() : -1;
  if (child == 0) { if (::chdir(temporary) != 0) _exit(125); ::execl("/bin/bash", "bash", "probe.sh", static_cast<char *>(nullptr)); _exit(127); }
  int status = 0; pid_t waited = -1;
  if (child > 0) do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
  suite.expect(written && child > 0 && waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
               "cleanup_receipt_accepts_only_exact_root_owned_runtime_complete_record");
  std::error_code error;
  std::filesystem::remove_all(temporary, error);
}

static void testCleanupResourceVerifierRejectsOwnedResidue(TestSuite& suite)
{
  std::string sourcePath = __FILE__;
  const size_t root = sourcePath.rfind("/dev/tests/");
  if (root == std::string::npos) { suite.expect(false, "cleanup_resource_fixture_locates_provider_owner"); return; }
  sourcePath.resize(root); sourcePath += "/mothership/mothership.virtual.datacenter.provider.sh";
  String source = {};
  if (!mothershipVDCRead(String(sourcePath.c_str()), source, 1024 * 1024))
  { suite.expect(false, "cleanup_resource_fixture_reads_provider_owner"); return; }
  std::string text(reinterpret_cast<const char *>(source.data()), source.size());
  const size_t begin = text.find("vdc_owned_resources_absent()\n{\n");
  const size_t end = text.find("\ncleanup()\n", begin);
  suite.expect(begin != std::string::npos && end != std::string::npos,
               "cleanup_resource_fixture_extracts_provider_verifier");
  if (begin == std::string::npos || end == std::string::npos) return;
  std::string script = "set -euo pipefail\n" + text.substr(begin, end - begin) + R"TEST(
parent_ns="vdc-clean-parent-${RANDOM}-${RANDOM}"
child_names=("vdc-clean-child-${RANDOM}-${RANDOM}")
storage_mounts=()
machine_count=1
workspace="$PWD/workspace"
filesystem_root="$PWD/filesystem-root"
filesystem_image="$PWD/filesystem-image"
control_socket_path="$PWD/control/mothership.sock"
boundary_owned=0
machine_bpffs_path() { printf '%s/machine%s\n' "$filesystem_root/bpffs" "$1"; }
mountpoint() { return 1; }
vdc_owned_resources_absent
mkdir "$filesystem_root"
! vdc_owned_resources_absent
rmdir "$filesystem_root"
mkdir -p "${control_socket_path%/*}"
: > "$control_socket_path"
! vdc_owned_resources_absent
rm -f "$control_socket_path"
rmdir "${control_socket_path%/*}"
boundary_owned=1
runtime_identity=917
boundary_bpffs="$PWD/boundary-bpffs"
boundary_lock="$PWD/boundary-lock"
host_edge=vdc-clean-edge
private4_subnet=10.0.0.0/24
host_ipv4_forward=""
host_ipv6_forward=""
edge_present=0
ip() { [[ "$1" == link && "$2" == show && "$3" == dev && "$4" == "$host_edge" && "$edge_present" == 1 ]]; }
iptables() { return 1; }
ip6tables() { return 1; }
vdc_owned_resources_absent
edge_present=1
! vdc_owned_resources_absent
)TEST";
  char temporary[] = "./vdc-cleanup-resource-unit.XXXXXX";
  if (::mkdtemp(temporary) == nullptr) { suite.expect(false, "cleanup_resource_fixture_creates_owned_directory"); return; }
  String path = {}, failure = {};
  mothershipVirtualDatacenterPath(String(temporary), "probe.sh", path);
  const bool written = mothershipVirtualDatacenterWriteFile(path, String(script.c_str()), 0700, &failure);
  const pid_t child = written ? ::fork() : -1;
  if (child == 0) { if (::chdir(temporary) != 0) _exit(125); ::execl("/bin/bash", "bash", "probe.sh", static_cast<char *>(nullptr)); _exit(127); }
  int status = 0; pid_t waited = -1;
  if (child > 0) do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
  suite.expect(written && child > 0 && waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
               "cleanup_resource_verifier_accepts_clean_state_and_rejects_owned_residue");
  std::error_code error;
  std::filesystem::remove_all(temporary, error);
}

// The provider preflight must name every tool the fake public boundary needs,
// so a host without one fails before setup with the missing tool's name rather
// than silently partway through creating the boundary.
static void testFakeBoundaryPreflightRequiresEthtool(TestSuite& suite)
{
  std::string sourcePath = __FILE__;
  const size_t root = sourcePath.rfind("/dev/tests/");
  if (root == std::string::npos) { suite.expect(false, "boundary_preflight_locates_provider_owner"); return; }
  sourcePath.resize(root); sourcePath += "/mothership/mothership.virtual.datacenter.provider.sh";
  String source = {};
  if (!mothershipVDCRead(String(sourcePath.c_str()), source, 1024 * 1024))
  { suite.expect(false, "boundary_preflight_reads_provider_owner"); return; }
  std::string text(reinterpret_cast<const char *>(source.data()), source.size());
  const size_t begin = text.find("\nrequired=(");
  const size_t loop = begin == std::string::npos ? std::string::npos : text.find("for command in \"${required[@]}\"", begin);
  const size_t end = loop == std::string::npos ? std::string::npos : text.find("\ndone\n", loop);
  suite.expect(begin != std::string::npos && end != std::string::npos, "boundary_preflight_extracts_provider_requirements");
  if (begin == std::string::npos || end == std::string::npos) return;
  // Every tool is present except ethtool, so only ethtool can stop the preflight.
  std::string script = "set -uo pipefail\n"
                       "command() { [[ \"$1\" == -v && \"$2\" != ethtool ]]; }\n"
                       "spare_machine_count=0\nstorage_device_count=0\nfake_boundary=1\n"
                       "output=\"$( (" + text.substr(begin + 1, end + 5 - (begin + 1)) + ") 2>&1 )\"; status=$?\n"
                       "[[ \"$status\" == 2 && \"$output\" == *\"requires ethtool\"* ]]\n";
  char temporary[] = "./vdc-boundary-preflight-unit.XXXXXX";
  if (::mkdtemp(temporary) == nullptr) { suite.expect(false, "boundary_preflight_creates_owned_directory"); return; }
  String path = {}, failure = {};
  mothershipVirtualDatacenterPath(String(temporary), "probe.sh", path);
  const bool written = mothershipVirtualDatacenterWriteFile(path, String(script.c_str()), 0700, &failure);
  const pid_t child = written ? ::fork() : -1;
  if (child == 0) { if (::chdir(temporary) != 0) _exit(125); ::execl("/bin/bash", "bash", "probe.sh", static_cast<char *>(nullptr)); _exit(127); }
  int status = 0; pid_t waited = -1;
  if (child > 0) do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
  suite.expect(written && child > 0 && waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
               "fake_boundary_preflight_names_missing_ethtool");
  std::error_code error;
  std::filesystem::remove_all(temporary, error);
}

// Mothership encodes a test cluster's typed osUpdate for the provider; the
// provider must accept exactly what Mothership's validator accepts, make the
// record the machines' only source, and reboot a machine through the same
// reset ticket a crash fault uses.
static void testMachineOSUpdateContract(TestSuite& suite)
{
  std::string sourcePath = __FILE__;
  const size_t root = sourcePath.rfind("/dev/tests/");
  if (root == std::string::npos) { suite.expect(false, "os_update_locates_provider_owner"); return; }
  sourcePath.resize(root); sourcePath += "/mothership/mothership.virtual.datacenter.provider.sh";
  String source = {};
  if (!mothershipVDCRead(String(sourcePath.c_str()), source, 1024 * 1024))
  { suite.expect(false, "os_update_reads_provider_owner"); return; }
  std::string text(reinterpret_cast<const char *>(source.data()), source.size());
  const size_t begin = text.find("valid_os_update_config()\n{\n");
  const size_t end = begin == std::string::npos ? std::string::npos : text.find("\n}\n", begin);
  suite.expect(begin != std::string::npos && end != std::string::npos, "os_update_extracts_provider_validator");
  if (begin == std::string::npos || end == std::string::npos) return;

  MothershipProdigyCluster cluster = {};
  cluster.deploymentMode = MothershipClusterDeploymentMode::test;
  cluster.test.osUpdate.osID.assign("portablelinux"_ctv);
  cluster.test.osUpdate.osVersionID.assign("26.04-LTS_2"_ctv);
  cluster.test.osUpdate.cadenceMs = 1'000;
  cluster.test.osUpdate.commandRebootDeadlineMs = 3'600'000;
  String encoded = {};
  mothershipVirtualDatacenterOSUpdateEnvironmentValue(cluster, encoded);
  MothershipProdigyCluster unconfigured = {};
  String empty = {};
  mothershipVirtualDatacenterOSUpdateEnvironmentValue(unconfigured, empty);
  suite.expect(mothershipTestOSUpdateConfigValid(cluster.test.osUpdate) &&
                   encoded.equals("portablelinux 26.04-LTS_2 1000 3600000"_ctv) && empty.size() == 0,
               "os_update_mothership_encodes_typed_config");

  std::string script = "set -uo pipefail\n" + text.substr(begin, end + 3 - begin) +
                       "accept() { valid_os_update_config \"$1\" || { echo \"rejected: $1\"; exit 1; }; }\n"
                       "reject() { ! valid_os_update_config \"$1\" || { echo \"accepted: $1\"; exit 1; }; }\n"
                       "accept '" + std::string(reinterpret_cast<const char *>(encoded.data()), encoded.size()) + "'\n"
                       "accept 'ubuntu 24.04 0 0'\n"
                       "reject 'Ubuntu 24.04 0 0'\n"          // ID is lowercase
                       "reject 'ubuntu -24.04 0 0'\n"         // must start alphanumeric
                       "reject 'ubuntu 24.04 3600001 0'\n"    // bounded like Mothership
                       "reject 'ubuntu 24.04 0 01'\n"         // Mothership never pads
                       "reject 'ubuntu 24 04 0 0'\n"          // exactly four fields
                       "reject 'ubuntu 24.04 0 0 '\n"
                       "reject 'ubuntu;id 24.04 0 0'\n"
                       "reject ''\n";
  char temporary[] = "./vdc-os-update-unit.XXXXXX";
  if (::mkdtemp(temporary) == nullptr) { suite.expect(false, "os_update_creates_owned_directory"); return; }
  String path = {}, failure = {};
  mothershipVirtualDatacenterPath(String(temporary), "probe.sh", path);
  const bool written = mothershipVirtualDatacenterWriteFile(path, String(script.c_str()), 0700, &failure);
  const pid_t child = written ? ::fork() : -1;
  if (child == 0) { if (::chdir(temporary) != 0) _exit(125); ::execl("/bin/bash", "bash", "probe.sh", static_cast<char *>(nullptr)); _exit(127); }
  int status = 0; pid_t waited = -1;
  if (child > 0) do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
  suite.expect(written && child > 0 && waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
               "os_update_provider_accepts_exactly_mothership_encoding");
  std::error_code error;
  std::filesystem::remove_all(temporary, error);

  // Machines take their OS identity and update timing only from the record.
  const size_t runMachine = text.find("\nrun_machine()\n{\n");
  const size_t runMachineEnd = runMachine == std::string::npos ? std::string::npos : text.find("\n}\n", runMachine);
  const std::string machine = runMachineEnd == std::string::npos ? std::string() : text.substr(runMachine, runMachineEnd - runMachine);
  suite.expect(machine.find("env -u PRODIGY_DEV_OS_RELEASE_PATH -u PRODIGY_DEV_OS_UPDATE_CADENCE_MS") != std::string::npos &&
                   machine.find("-u PRODIGY_DEV_OS_UPDATE_COMMAND_REBOOT_DEADLINE_MS -u PRODIGY_VDC_MACHINE_REBOOT_REQUEST_PATH") != std::string::npos &&
                   machine.find("\"PRODIGY_DEV_OS_RELEASE_PATH=${os_update_root}/os-release\"") != std::string::npos &&
                   machine.find("valid_os_update_config \"${os_update_config}\"") != std::string::npos,
               "os_update_machine_environment_comes_only_from_provider_record");

  // The host's TMPDIR names a host path that does not exist inside a fake
  // machine; bundle approval would place its scratch files there. Run the
  // machine launch's own env unset list with a host TMPDIR set and require
  // that the machine process starts without one and is never handed another.
  {
    const size_t launch = machine.find("exec \"${enter[@]}\" env ");
    const size_t launchEnd = launch == std::string::npos ? std::string::npos : machine.find("\"${environment[@]}\"", launch);
    std::vector<std::string> unsets = {};
    if (launchEnd != std::string::npos)
    {
      const std::string list = machine.substr(launch, launchEnd - launch);
      for (size_t at = list.find(" -u "); at != std::string::npos; at = list.find(" -u ", at + 1))
      {
        const size_t name = at + 4;
        const size_t nameEnd = list.find_first_of(" \\\n", name);
        unsets.push_back(list.substr(name, nameEnd == std::string::npos ? std::string::npos : nameEnd - name));
      }
    }
    int pipeFDs[2] = {-1, -1};
    const bool piped = !unsets.empty() && ::pipe(pipeFDs) == 0;
    const pid_t child = piped ? ::fork() : -1;
    if (child == 0)
    {
      ::dup2(pipeFDs[1], STDOUT_FILENO);
      ::close(pipeFDs[0]);
      ::close(pipeFDs[1]);
      ::setenv("TMPDIR", "/host/only/scratch", 1);
      std::vector<char *> argv = {const_cast<char *>("env")};
      for (std::string& name : unsets)
      {
        argv.push_back(const_cast<char *>("-u"));
        argv.push_back(name.data());
      }
      argv.push_back(const_cast<char *>("/bin/sh"));
      argv.push_back(const_cast<char *>("-c"));
      argv.push_back(const_cast<char *>("printf '%s' \"${TMPDIR-absent}\""));
      argv.push_back(nullptr);
      ::execv("/usr/bin/env", argv.data());
      _exit(127);
    }
    std::string observed = {};
    if (piped)
    {
      ::close(pipeFDs[1]);
      char buffer[256];
      ssize_t got = 0;
      while ((got = ::read(pipeFDs[0], buffer, sizeof(buffer))) > 0 || (got < 0 && errno == EINTR))
        if (got > 0) observed.append(buffer, size_t(got));
      ::close(pipeFDs[0]);
    }
    int status = 0;
    pid_t waited = -1;
    if (child > 0) do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
    suite.expect(child > 0 && waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0 &&
                     observed == "absent" && machine.find("TMPDIR=") == std::string::npos,
                 "machine_launch_never_inherits_the_host_tmpdir");
  }
  const size_t fresh = text.find("os_update_config=\"${PRODIGY_VDC_MACHINE_OS_UPDATE:-}\"");
  const size_t adopted = text.find("os_update_config=\"$(<\"${workspace}/virtual-datacenter.os-update\")\"", fresh);
  const size_t unset = text.find("unset PRODIGY_VDC_MACHINE_OS_UPDATE", adopted);
  suite.expect(fresh != std::string::npos && adopted != std::string::npos && unset != std::string::npos,
               "os_update_fresh_provider_takes_mothership_value_and_adoption_reads_record");

  const size_t reboot = text.find("reboot_machine_for_os_update()\n{\n");
  const size_t rebootEnd = reboot == std::string::npos ? std::string::npos : text.find("\n}\n", reboot);
  const std::string rebootBody = rebootEnd == std::string::npos ? std::string() : text.substr(reboot, rebootEnd - reboot);
  const size_t ticket = rebootBody.find("mv -f \"${marker}.${pid}.tmp\" \"${marker}\"");
  const size_t kill = rebootBody.find("kill -KILL -- \"-${machine_pid}\"");
  suite.expect(rebootBody.find("local marker=\"${workspace}/fault-machine-reset-${index}\"") != std::string::npos &&
                   ticket != std::string::npos && kill != std::string::npos && ticket < kill &&
                   text.find("reboot_machine_for_os_update \"${index}\" \"${machine_pid}\"") != std::string::npos,
               "os_update_reboot_request_uses_whole_machine_reset_ticket");
}

static void testStopCleanupContractFailsClosed(TestSuite& suite)
{
  std::string sourcePath = __FILE__;
  const size_t root = sourcePath.rfind("/dev/tests/");
  if (root == std::string::npos) { suite.expect(false, "cleanup_stop_contract_locates_provider_owner"); return; }
  sourcePath.resize(root); sourcePath += "/mothership/mothership.virtual.datacenter.provider.sh";
  String source = {};
  if (!mothershipVDCRead(String(sourcePath.c_str()), source, 1024 * 1024))
  { suite.expect(false, "cleanup_stop_contract_reads_provider_owner"); return; }
  std::string text(reinterpret_cast<const char *>(source.data()), source.size());
  const size_t begin = text.find("stop_datacenter_locked()\n{\n");
  const size_t end = text.find("\nstop_datacenter()\n", begin);
  if (begin == std::string::npos || end == std::string::npos)
  { suite.expect(false, "cleanup_stop_contract_extracts_stop_owner"); return; }
  const std::string stop = text.substr(begin, end - begin);
  const size_t receipt = stop.find("vdc_cleanup_receipt_exact");
  const size_t cgroup = stop.find("[[ ! -d \"${cgroup_root}\" ]] || cleanup_receipt_ok=0");
  const size_t workspaceRemoval = stop.find("rm -rf -- \"${workspace}\"");
  const size_t finalAbsence = stop.find("! -e \"${workspace}\" && ! -L \"${workspace}\"");
  suite.expect(receipt != std::string::npos && cgroup != std::string::npos && workspaceRemoval != std::string::npos &&
               finalAbsence != std::string::npos && receipt < workspaceRemoval && cgroup < workspaceRemoval &&
               workspaceRemoval < finalAbsence,
               "stop_requires_cleanup_receipt_and_cgroup_absence_before_workspace_removal");
  const size_t verifier = text.find("vdc_owned_resources_absent()\n{\n");
  const size_t receiptWrite = text.find("atomic_write \"${cleanup_receipt_path}\" \"$(vdc_cleanup_receipt_text", verifier);
  const size_t cleanupExit = text.find("exit \"${status}\"", receiptWrite);
  suite.expect(verifier != std::string::npos && receiptWrite != std::string::npos && cleanupExit != std::string::npos &&
               verifier < receiptWrite && receiptWrite < cleanupExit,
               "provider_writes_success_receipt_only_after_owned_resource_verifier");
  const size_t wrapperBegin = text.find("stop_datacenter()\n{\n", end);
  const size_t wrapperEnd = text.find("\nlaunch_datacenter()\n", wrapperBegin);
  const std::string wrapper = wrapperBegin == std::string::npos || wrapperEnd == std::string::npos ?
      std::string() : text.substr(wrapperBegin, wrapperEnd - wrapperBegin);
  const size_t lockAttempt = wrapper.find("if pair_lock_workspace \"${workspace}\" lifecycle_fd");
  const size_t publishedPID = wrapper.find("[[ -r \"${workspace}/virtual-datacenter.pid\" ]] || return 1");
  const size_t exactProvider = wrapper.find("provider_process \"${provider_pid}\" \"${workspace}\" || return 1");
  const size_t fallbackStop = wrapper.rfind("stop_datacenter_locked \"$@\"");
  suite.expect(lockAttempt != std::string::npos && publishedPID != std::string::npos &&
                   exactProvider != std::string::npos && fallbackStop != std::string::npos &&
                   lockAttempt < publishedPID && publishedPID < exactProvider && exactProvider < fallbackStop,
               "stop_verifies_exact_provider_before_cleaning_stalled_partial_bootstrap");
}

static void testAbsentCgroupScopeRestorationIsIdempotent(TestSuite& suite)
{
  std::string sourcePath = __FILE__;
  const size_t root = sourcePath.rfind("/dev/tests/");
  if (root == std::string::npos) { suite.expect(false, "cgroup_scope_restore_fixture_locates_provider_owner"); return; }
  sourcePath.resize(root); sourcePath += "/mothership/mothership.virtual.datacenter.provider.sh";
  String source = {};
  if (!mothershipVDCRead(String(sourcePath.c_str()), source, 1024 * 1024))
  { suite.expect(false, "cgroup_scope_restore_fixture_reads_provider_owner"); return; }
  std::string text(reinterpret_cast<const char *>(source.data()), source.size());
  const size_t begin = text.find("restore_cgroup_scope_if_idle()\n{\n");
  const size_t end = text.find("\nprovider_process()\n", begin);
  suite.expect(begin != std::string::npos && end != std::string::npos,
               "cgroup_scope_restore_fixture_extracts_owner");
  if (begin == std::string::npos || end == std::string::npos) return;
  const std::string owner = text.substr(begin, end - begin);
  const size_t scopeValidation = owner.find("[[ \"${cgroup_scope}\" == /sys/fs/cgroup");
  const size_t absentSuccess = owner.find("[[ -d \"${cgroup_scope}\" ]] || return 0");
  const size_t existingScopeSetup = owner.find("cgroup_control=\"${cgroup_scope}/prodigy-vdc-control\"");
  suite.expect(scopeValidation != std::string::npos && absentSuccess != std::string::npos &&
               existingScopeSetup != std::string::npos && scopeValidation < absentSuccess &&
               absentSuccess < existingScopeSetup,
               "cgroup_scope_restore_accepts_only_absent_valid_delegated_scope");
  std::string script = "set -euo pipefail\n" + owner + R"TEST(
missing="/sys/fs/cgroup/prodigy-vdc-unit-missing-${RANDOM}-${RANDOM}"
[[ ! -e "$missing" && ! -L "$missing" ]]
restore_cgroup_scope_if_idle "$missing"
! restore_cgroup_scope_if_idle "$PWD/not-a-cgroup-scope"
)TEST";
  char temporary[] = "./vdc-cgroup-scope-restore-unit.XXXXXX";
  if (::mkdtemp(temporary) == nullptr) { suite.expect(false, "cgroup_scope_restore_fixture_creates_directory"); return; }
  String path = {}, failure = {};
  mothershipVirtualDatacenterPath(String(temporary), "probe.sh", path);
  const bool written = mothershipVirtualDatacenterWriteFile(path, String(script.c_str()), 0700, &failure);
  const pid_t child = written ? ::fork() : -1;
  if (child == 0) { if (::chdir(temporary) != 0) _exit(125); ::execl("/bin/bash", "bash", "probe.sh", static_cast<char *>(nullptr)); _exit(127); }
  int status = 0; pid_t waited = -1;
  if (child > 0) do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
  suite.expect(written && child > 0 && waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
               "cgroup_scope_restore_treats_absent_valid_scope_as_idempotent_only");
  std::error_code error;
  std::filesystem::remove_all(temporary, error);
}

static void testShortRuntimeBoundaryNamesRemainOwned(TestSuite& suite)
{
  std::string sourcePath = __FILE__;
  const size_t root = sourcePath.rfind("/dev/tests/");
  if (root == std::string::npos) { suite.expect(false, "boundary_name_fixture_locates_provider_owner"); return; }
  sourcePath.resize(root); sourcePath += "/mothership/mothership.virtual.datacenter.provider.sh";
  String source = {};
  if (!mothershipVDCRead(String(sourcePath.c_str()), source, 1024 * 1024))
  { suite.expect(false, "boundary_name_fixture_reads_provider_owner"); return; }
  std::string text(reinterpret_cast<const char *>(source.data()), source.size());
  const size_t begin = text.find("vdc_interface_suffix()\n{\n");
  const size_t end = text.find("\ndisable_owned_boundary_host_tx_checksum()\n", begin);
  suite.expect(begin != std::string::npos && end != std::string::npos,
               "boundary_name_fixture_extracts_provider_owner");
  if (begin == std::string::npos || end == std::string::npos) return;
  const std::string owner = text.substr(begin, end - begin);
  const size_t fullShortIdentity = owner.find("[[ \"${#1}\" -le 8 ]]");
  const size_t provenLegacyFallback = owner.find("vdc_boundary_pair_owned \"$runtime\" \"$candidate_host\" \"$candidate_parent\" || return 1");
  const size_t checkedDeletion = text.find("if vdc_resolve_owned_boundary \"${runtime_identity}\" host_edge parent_edge");
  const size_t ownedDeletion = text.find("ip link del \"${host_edge}\"");
  suite.expect(fullShortIdentity != std::string::npos && provenLegacyFallback != std::string::npos &&
               text.find("ip link del \"vdh${runtime_identity: -8}\"") == std::string::npos &&
               checkedDeletion != std::string::npos && ownedDeletion != std::string::npos &&
               checkedDeletion < ownedDeletion,
               "boundary_name_owner_preserves_short_identity_and_forbids_unverified_delete");
  std::string script = "set -euo pipefail\n" + owner + R"TEST(
[[ "$(vdc_interface_suffix 1981)" == 1981 ]]
[[ "$(vdc_interface_suffix 123456789)" == 23456789 ]]
vdc_boundary_pair_owned() { [[ "$2:$3" == vdh1981:vdp1981 ]]; }
host=""; parent=""
vdc_resolve_owned_boundary 1981 host parent
[[ "$host:$parent" == vdh1981:vdp1981 ]]
vdc_boundary_pair_owned() { [[ "$2:$3" == vdh:vdp ]]; }
host=""; parent=""
vdc_resolve_owned_boundary 1981 host parent
[[ "$host:$parent" == vdh:vdp ]]
! vdc_resolve_owned_boundary 123456789 host parent
vdc_boundary_pair_owned() { return 1; }
! vdc_resolve_owned_boundary 1981 host parent
)TEST";
  char temporary[] = "./vdc-boundary-name-unit.XXXXXX";
  if (::mkdtemp(temporary) == nullptr) { suite.expect(false, "boundary_name_fixture_creates_directory"); return; }
  String path = {}, failure = {};
  mothershipVirtualDatacenterPath(String(temporary), "probe.sh", path);
  const bool written = mothershipVirtualDatacenterWriteFile(path, String(script.c_str()), 0700, &failure);
  const pid_t child = written ? ::fork() : -1;
  if (child == 0) { if (::chdir(temporary) != 0) _exit(125); ::execl("/bin/bash", "bash", "probe.sh", static_cast<char *>(nullptr)); _exit(127); }
  int status = 0; pid_t waited = -1;
  if (child > 0) do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
  suite.expect(written && child > 0 && waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
               "boundary_name_short_identity_and_legacy_fallback_require_exact_ownership");
  std::error_code error;
  std::filesystem::remove_all(temporary, error);
}

static void testFrozenServiceCgroupUsesOwnedFixtureRoot(TestSuite& suite)
{
  MothershipVDCProcessIdentity self = {};
  String cgroup = {};
  suite.expect(mothershipVDCReadProcess(uint64_t(::getpid()), self) &&
                   mothershipVDCReadProcessFile(self.pid, "cgroup", cgroup),
               "frozen_service_cgroup_reads_self_membership");
  const String prefix = "0::"_ctv;
  uint64_t end = prefix.size();
  while (end < cgroup.size() && cgroup[end] != '\n') ++end;
  if (cgroup.size() <= prefix.size() || std::memcmp(cgroup.data(), prefix.data(), prefix.size()) != 0 ||
      end == prefix.size() || cgroup[prefix.size()] != '/')
  { suite.expect(false, "frozen_service_cgroup_self_membership_shape"); return; }
  std::filesystem::create_directories(".run");
  char temporary[] = ".run/prodigy-frozen-cgroup-XXXXXX";
  if (::mkdtemp(temporary) == nullptr) { suite.expect(false, "frozen_service_cgroup_fixture"); return; }
  const std::filesystem::path root(temporary);
  std::string suffix(reinterpret_cast<const char *>(cgroup.data() + prefix.size()), end - prefix.size());
  std::filesystem::path events = root;
  if (suffix != "/") events /= std::filesystem::path(suffix).relative_path();
  std::filesystem::create_directories(events);
  events /= "cgroup.events";
  String fixtureRoot = {}; fixtureRoot.assign(temporary);
  { std::ofstream output(events); output << "populated 1\nfrozen 0\n"; }
  suite.expect(!mothershipFrozenServiceCgroup(self, fixtureRoot), "frozen_service_cgroup_rejects_unfrozen_fixture");
  { std::ofstream output(events); output << "populated 1\nfrozen 1\n"; }
  suite.expect(mothershipFrozenServiceCgroup(self, fixtureRoot), "frozen_service_cgroup_reads_nested_frozen_fixture");
  std::filesystem::remove_all(root);
}

// faultTestCluster kill: Mothership's typed validation of the operator request,
// its placement proofs, and the exact provider argument vector.
static void testContainerKillFaultRequest(TestSuite& suite)
{
  MothershipTestContainerKillRequest request = {};
  String failure = {};
  suite.expect(mothershipParseTestContainerKillRequest("2", "0x2db453eabe279deffbc4679d9315b059", "", 5, request, failure) &&
                   request.machineIndex == 2 && !request.bySelector &&
                   request.containerUUID == ((uint128_t(0x2db453eabe279defULL) << 64) | uint128_t(0xfbc4679d9315b059ULL)) &&
                   request.signal == MothershipTestContainerKillSignal::kill,
               "container_kill_parses_uuid_target_with_default_sigkill");
  const uint64_t deploymentID = (uint64_t(3) << 48) | 1;
  String selector = {};
  selector.assignItoa(deploymentID);
  selector.append("/0"_ctv);
  suite.expect(mothershipParseTestContainerKillRequest("5", std::string_view(selector.c_str(), selector.size()), "TERM", 5,
                                                       request, failure) &&
                   request.bySelector && request.deploymentID == deploymentID && request.shardGroup == 0 &&
                   request.signal == MothershipTestContainerKillSignal::term,
               "container_kill_parses_stateful_member_selector_and_sigterm");
  for (const auto& [machine, target, signal] : std::initializer_list<std::tuple<const char *, const char *, const char *>>{
           {"0", "0x1", ""}, {"6", "0x1", ""}, {"01", "0x1", ""}, {"x", "0x1", ""}, {"1", "0x0", ""},
           {"1", "0X1", ""}, {"1", "0xABC", ""}, {"1", "0x1g", ""}, {"1", "0x123456789012345678901234567890123", ""},
           {"1", "1", ""}, {"1", "1/0", ""}, {"1", "281474976710657/", ""}, {"1", "/0", ""},
           {"1", "0x1", "HUP"}, {"1", "0x1", "STOP"}, {"1", "0x1", "9"}, {"1", "0x1; rm -rf /", ""}})
  {
    suite.expect(!mothershipParseTestContainerKillRequest(machine, target, signal, 5, request, failure) && failure.size() > 0,
                 "container_kill_rejects_malformed_request");
  }

  ClusterStatusReport status = {};
  auto& machineReport = status.machineReports.emplace_back();
  machineReport.machineUUID.assign("0xc7cd18f53b65fdeb44b78a9415e077ff"_ctv);
  machineReport.deployedContainers.push_back("0x3d28b32056ff86bb7c1f05d80da35b99"_ctv);
  auto& otherReport = status.machineReports.emplace_back();
  otherReport.machineUUID.assign("0x4b55bd19fb6fb34f490c87e201b007a1"_ctv);
  otherReport.deployedContainers.push_back("0x1807f242e3ca4d9677dcdf7fc14d4282"_ctv);
  const uint128_t machineUUID = (uint128_t(0xc7cd18f53b65fdebULL) << 64) | uint128_t(0x44b78a9415e077ffULL);
  const uint128_t placed = (uint128_t(0x3d28b32056ff86bbULL) << 64) | uint128_t(0x7c1f05d80da35b99ULL);
  const uint128_t elsewhere = (uint128_t(0x1807f242e3ca4d96ULL) << 64) | uint128_t(0x77dcdf7fc14d4282ULL);
  suite.expect(mothershipTestContainerKillUUIDOnMachine(status, machineUUID, placed, failure),
               "container_kill_admits_container_placed_on_named_machine");
  suite.expect(!mothershipTestContainerKillUUIDOnMachine(status, machineUUID, elsewhere, failure),
               "container_kill_rejects_container_placed_on_another_machine");

  DeploymentIdentityReport identity = {};
  identity.found = true;
  identity.isStateful = true;
  identity.deploymentID = deploymentID;
  identity.clusterUUID = 0x77;
  for (const auto& [group, machine, container] : std::initializer_list<std::tuple<uint32_t, uint128_t, uint128_t>>{
           {0, machineUUID, placed}, {0, uint128_t(0x99), uint128_t(0x98)}, {1, machineUUID, uint128_t(0x97)}})
  {
    auto& member = identity.statefulRuntimeCohort.emplace_back();
    member.shardGroup = group;
    member.machineUUID = machine;
    member.containerUUID = container;
  }
  request = {};
  request.bySelector = true;
  request.deploymentID = deploymentID;
  request.shardGroup = 0;
  uint128_t resolved = 0;
  suite.expect(mothershipResolveTestContainerKillSelector(identity, request, 0x77, machineUUID, resolved, failure) &&
                   resolved == placed,
               "container_kill_selector_resolves_the_shard_member_on_named_machine");
  suite.expect(!mothershipResolveTestContainerKillSelector(identity, request, 0x78, machineUUID, resolved, failure) &&
                   resolved == 0,
               "container_kill_selector_rejects_another_cluster");
  suite.expect(!mothershipResolveTestContainerKillSelector(identity, request, 0x77, uint128_t(0x55), resolved, failure),
               "container_kill_selector_rejects_machine_without_member");
  identity.statefulRuntimeCohort.emplace_back(identity.statefulRuntimeCohort.front());
  identity.statefulRuntimeCohort.back().containerUUID = uint128_t(0x96);
  suite.expect(!mothershipResolveTestContainerKillSelector(identity, request, 0x77, machineUUID, resolved, failure),
               "container_kill_selector_rejects_ambiguous_member");

  request.machineIndex = 3;
  request.signal = MothershipTestContainerKillSignal::kill;
  Vector<String> arguments = {};
  mothershipBuildTestContainerKillProviderArguments("/var/lib/prodigy-test-clusters/prodigy-vdc-0x1"_ctv, request, placed, arguments);
  String expectedUUID = {};
  expectedUUID.assignItoa(placed);
  suite.expect(arguments.size() == 5 && arguments[0] == "--fault-kill"_ctv &&
                   arguments[1] == "/var/lib/prodigy-test-clusters/prodigy-vdc-0x1"_ctv && arguments[2] == "3"_ctv &&
                   arguments[3] == expectedUUID && arguments[4] == "KILL"_ctv,
               "container_kill_builds_exact_provider_request");
}

// The provider's container-kill entry rejects every malformed request before
// touching any process: run it for real with argument errors only.
static void testProviderContainerKillRejectsMalformedRequests(TestSuite& suite)
{
  std::string sourcePath = __FILE__;
  const size_t root = sourcePath.rfind("/dev/tests/");
  if (root == std::string::npos) { suite.expect(false, "provider_kill_fixture_locates_provider_owner"); return; }
  sourcePath.resize(root);
  sourcePath += "/mothership/mothership.virtual.datacenter.provider.sh";
  String source = {};
  if (mothershipVDCRead(String(sourcePath.c_str()), source, 1024 * 1024) == false)
  { suite.expect(false, "provider_kill_fixture_reads_provider_owner"); return; }
  std::string text(reinterpret_cast<const char *>(source.data()), source.size());
  const size_t begin = text.find("fault_kill_container()\n{\n");
  const size_t end = text.find("\ncase \"${1:-}\" in", begin);
  if (begin == std::string::npos || end == std::string::npos)
  { suite.expect(false, "provider_kill_fixture_extracts_provider_owner"); return; }
  std::string script = "set -euo pipefail\n" + text.substr(begin, end - begin) + R"TEST(
workspace="$PWD/workspace"
mkdir -p "$workspace"
valid_workspace() { [[ "$1" == "$workspace" ]]; }
python3() { printf 'python-reached\n' >> "$workspace/reached"; return 1; }

for args in "1 5 KILL" "$workspace 0 5 KILL" "$workspace 1 0 KILL" "$workspace 1 5 HUP" "$workspace 1 5" \
            "$workspace x 5 KILL" "$workspace 1 0x5 KILL" "/tmp 1 5 KILL" "$workspace 1 5 KILL extra"
do
  rc=0
  read -r -a parts <<< "$args"
  fault_kill_container "${parts[@]}" || rc=$?
  [[ "$rc" -ne 0 ]]
done
[[ ! -e "$workspace/reached" && ! -e "$workspace/fault-events.log" ]]
)TEST";
  char temporary[] = "./vdc-fault-kill-unit.XXXXXX";
  if (::mkdtemp(temporary) == nullptr) { suite.expect(false, "provider_kill_fixture_creates_owned_directory"); return; }
  String scriptPath = {};
  mothershipVirtualDatacenterPath(String(temporary), "probe.sh", scriptPath);
  String failure = {};
  bool written = mothershipVirtualDatacenterWriteFile(scriptPath, String(script.c_str()), 0600, &failure);
  pid_t child = written ? ::fork() : -1;
  if (child == 0)
  {
    if (::chdir(temporary) != 0) _exit(125);
    ::execl("/bin/bash", "bash", "probe.sh", static_cast<char *>(nullptr));
    _exit(127);
  }
  int status = 0;
  pid_t waited = -1;
  if (child > 0) do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
  suite.expect(written && waited == child && child > 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0,
               "provider_container_kill_rejects_malformed_requests_before_any_signal");
  std::error_code error;
  std::filesystem::remove_all(temporary, error);
}

int main(void)
{
  if (prodigyTestSelectorsKnown("PRODIGY_TEST_ONLY", {"legacy-recovery-v6-codec", "timed-machine-restart"}) == false) return 2;
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY");
      only != nullptr && std::strcmp(only, "timed-machine-restart") == 0)
  {
    TestSuite suite = {};
    testUnexpectedRuntimeExitPreservesLiveApplicationCgroup(suite);
    testFaultDatacenterBindsResetTicketToKilledPID(suite);
    testMachineOSUpdateContract(suite);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY");
      only != nullptr && std::strcmp(only, "legacy-recovery-v6-codec") == 0)
  {
    TestSuite suite = {};
    testLegacyRecoveryV6Codec(suite);
    testLegacyCheckpointUsesFencedStoreCopy(suite);
    testLegacySourceRestoreV1Codec(suite);
    testLegacySourceRestoreAtomicExchange(suite);
    testLegacySourceRestoreCommittedHold(suite);
    testLegacySourceRestoreTerminationFence(suite);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  TestSuite suite;
  testBrainCaptureCanonicalPaths(suite);
  testRegisteredPublicIngressBindings(suite);
  testPublicIngressReceiptFencesRegistryGap(suite);
  testLegacyCheckpointUsesFencedStoreCopy(suite);
  testPublicationPreservesSelectedMachine(suite);
  testTwoPhaseStartGate(suite);
  testRuntimeReceiptFailureReturnsProviderEvidence(suite);
  testUnexpectedRuntimeExitPreservesLiveApplicationCgroup(suite);
  testFaultDatacenterBindsResetTicketToKilledPID(suite);
  testContainerKillFaultRequest(suite);
  testProviderContainerKillRejectsMalformedRequests(suite);
  testFaultLinkRebindsPublishedProvider(suite);
  testFreshProviderOwnsPrivateNetnsHandleDirectory(suite);
  testCleanupReceiptBindsExactOwnedRuntime(suite);
  testCleanupResourceVerifierRejectsOwnedResidue(suite);
  testFakeBoundaryPreflightRequiresEthtool(suite);
  testMachineOSUpdateContract(suite);
  testStopCleanupContractFailsClosed(suite);
  testAbsentCgroupScopeRestorationIsIdempotent(suite);
  testShortRuntimeBoundaryNamesRemainOwned(suite);
  testFrozenServiceCgroupUsesOwnedFixtureRoot(suite);

  testWorkspaceIsDerivedFromClusterUUID(suite);
  testProviderBindsDerivedWorkspaceToControlSocket(suite);

  MothershipProdigyCluster cluster = {};
  cluster.name = "virtual-datacenter-unit"_ctv;
  cluster.clusterUUID = 0x1234;
  cluster.deploymentMode = MothershipClusterDeploymentMode::test;
  cluster.nBrains = 2;
  cluster.machineSchemas.push_back(MothershipProdigyClusterMachineSchema {});
  cluster.machineSchemas[0].schema = "test-brain"_ctv;
  cluster.test.specified = true;
  cluster.test.workspaceRoot = "/tmp/prodigy/vdc-unit"_ctv;
  cluster.test.machineCount = 3;
  cluster.test.storageDeviceCount = 2;
  cluster.test.storageDeviceMB = 768;
  cluster.test.brainBootstrapFamily = MothershipClusterTestBootstrapFamily::multihome6;
  cluster.test.enableFakeIpv4Boundary = false;

  String controlSocketPath = {};
  mothershipResolveTestClusterControlSocketPath(cluster, controlSocketPath);
  suite.expect(controlSocketPath.equals("/tmp/prodigy-vdc-0x1234/mothership.sock"_ctv), "control_socket_path_is_bounded_by_cluster_identity");
  cluster.test.workspaceRoot = "/tmp/prodigy/a-deliberately-long-test-workspace-name-that-would-overflow-a-linux-unix-socket-path/vdc-unit"_ctv;
  mothershipResolveTestClusterControlSocketPath(cluster, controlSocketPath);
  suite.expect(controlSocketPath.equals("/tmp/prodigy-vdc-0x1234/mothership.sock"_ctv), "long_workspace_does_not_expand_control_socket_path");
  cluster.test.workspaceRoot = "/tmp/prodigy/vdc-unit"_ctv;

  ClusterTopology topology = {};
  String failure = {};
  suite.expect(mothershipBuildVirtualDatacenterTopology(cluster, topology, &failure), "build_topology");
  suite.expect(failure.empty(), "build_topology_clears_failure");
  suite.expect(topology.machines.size() == 3, "topology_machine_count");
  suite.expect(clusterTopologyBrainCount(topology) == 2, "topology_brain_count");
  suite.expect(topology.machines[0].source == ClusterMachineSource::created &&
               topology.machines[0].backing == ClusterMachineBacking::owned,
               "topology_machine_ownership");
  suite.expect(containsAddress(topology.machines[0].addresses.privateAddresses, "10.0.0.10", 24), "topology_first_private_ipv4");
  suite.expect(containsAddress(topology.machines[0].addresses.privateAddresses, "fd00:10::a", 64), "topology_first_private_ipv6");
  suite.expect(containsAddress(topology.machines[0].addresses.publicAddresses, "2001:db8:100::a", 64), "topology_first_public_ipv6");
  suite.expect(topology.machines[0].peerAddresses.size() == 2, "topology_multihome_peer_addresses");

  MothershipProdigyCluster spareCluster = cluster;
  spareCluster.test.machineCount = 4;
  spareCluster.test.spareMachineCount = 1;
  spareCluster.bootstrapSshUser = defaultMothershipClusterSSHUser();
  spareCluster.bootstrapSshPrivateKeyPath = prodigyDefaultBootstrapSSHPrivateKeyPath();
  spareCluster.bootstrapSshHostKeyPackage.publicKeyOpenSSH.assign("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixture prodigy-test"_ctv);
  ClusterTopology spareTopology = {};
  suite.expect(mothershipBuildVirtualDatacenterTopology(spareCluster, spareTopology, &failure) &&
                   spareTopology.machines.size() == 3 && clusterTopologyBrainCount(spareTopology) == 2,
               "spare_topology_excludes_final_machine_from_initial_members");
  suite.expect(spareTopology.machines.size() == 3 && containsAddress(spareTopology.machines.back().addresses.privateAddresses, "10.0.0.12", 24),
               "spare_topology_keeps_last_initial_machine_address");
  ClusterMachine spareMachine = {};
  suite.expect(mothershipBuildVirtualDatacenterSpareMachine(spareCluster, spareMachine, &failure),
               "spare_descriptor_builds");
  suite.expect(spareMachine.uuid == 0 && spareMachine.source == ClusterMachineSource::adopted &&
                   spareMachine.backing == ClusterMachineBacking::owned && spareMachine.isBrain == false &&
                   spareMachine.hasCloud == false && spareMachine.ssh.address.equals("10.0.0.13"_ctv) &&
                   spareMachine.ssh.port == 22 && spareMachine.ssh.user.equals(defaultMothershipClusterSSHUser()) &&
                   spareMachine.ssh.privateKeyPath.equals(prodigyDefaultBootstrapSSHPrivateKeyPath()) &&
                   spareMachine.ssh.hostPublicKeyOpenSSH.equals(spareCluster.bootstrapSshHostKeyPackage.publicKeyOpenSSH),
               "spare_descriptor_is_ordinary_owned_ssh_adoption_candidate");
  MothershipProdigyCluster malformedSpare = spareCluster;
  malformedSpare.bootstrapSshHostKeyPackage.publicKeyOpenSSH.clear();
  suite.expect(!mothershipBuildVirtualDatacenterSpareMachine(malformedSpare, spareMachine, &failure),
               "spare_descriptor_rejects_missing_pinned_host_key");
  malformedSpare = spareCluster;
  malformedSpare.test.spareMachineCount = 0;
  suite.expect(!mothershipBuildVirtualDatacenterSpareMachine(malformedSpare, spareMachine, &failure),
               "spare_descriptor_rejects_absent_spare_shape");

  MothershipProdigyCluster independentCluster = cluster;
  independentCluster.datacenterFragment = 2;
  ClusterTopology independentTopology = {};
  suite.expect(mothershipBuildVirtualDatacenterTopology(independentCluster, independentTopology, &failure),
               "build_independent_fragment_topology");
  suite.expect(containsAddress(independentTopology.machines[0].addresses.privateAddresses, "10.0.1.10", 24) &&
                   containsAddress(independentTopology.machines[0].addresses.privateAddresses, "fd00:10:1::a", 64),
               "independent_fragment_uses_distinct_private_network_domain");
  String independentControlSocketPath = {};
  mothershipResolveTestClusterControlSocketPath(independentCluster, independentControlSocketPath);
  suite.expect(independentControlSocketPath.equals("/tmp/prodigy-vdc-0x1234-d2/mothership.sock"_ctv),
               "independent_fragment_binds_provider_control_path");

  ProdigyRuntimeEnvironmentConfig runtimeEnvironment = {};
  AddMachines bootstrapRequest = {};
  bootstrapRequest.clusterUUID = cluster.clusterUUID;
  bootstrapRequest.controlSocketPath = controlSocketPath;
  ClusterTopology seedTopology = topology;
  seedTopology.machines.erase(seedTopology.machines.begin() + 1, seedTopology.machines.end());
  seedTopology.machines[0].uuid = 0x4a01;
  suite.expect(mothershipAssignVirtualDatacenterMachineUUIDs(seedTopology, topology, &failure),
               "bootstrap_members_preallocate_durable_identities");
  suite.expect(topology.machines[0].uuid == seedTopology.machines[0].uuid &&
                   topology.machines[1].uuid != 0 && topology.machines[2].uuid != 0 &&
                   topology.machines[0].uuid != topology.machines[1].uuid &&
                   topology.machines[0].uuid != topology.machines[2].uuid &&
                   topology.machines[1].uuid != topology.machines[2].uuid,
               "bootstrap_members_preserve_seed_and_allocate_distinct_peer_identities");
  const ClusterTopology assignedTopology = topology;
  {
    ProdigyInitialTransportCredentialProjection projection, independentProjection;
    suite.expect(mothershipBuildInitialTransportCredentialProjection(cluster.clusterUUID, topology, projection, &failure) &&
                     projection.ledger.size() == 5 && projection.authority.valid(),
                 "aegis_initial_cohort_has_brain_and_hosted_neuron_scopes");
    suite.expect(mothershipBuildInitialTransportCredentialProjection(cluster.clusterUUID + 1, topology, independentProjection, &failure) &&
                     CRYPTO_memcmp(projection.authority.root, independentProjection.authority.root, sizeof(projection.authority.root)) != 0,
                 "aegis_independent_clusters_have_independent_roots");
    for (const auto& machine : topology.machines)
    {
      String bootJSON, privateJSON;
      ProdigyPersistentLocalBrainState local;
      bool built = prodigyBuildRemoteBootstrapBootMaterial(machine, bootstrapRequest, topology, runtimeEnvironment,
                                                           bootJSON, privateJSON, &failure, &projection);
      bool parsed = built && parseProdigyPersistentLocalBrainStateJSON(privateJSON, local, &failure);
      suite.expect(parsed && local.transportCredentials.enabled && local.transportCredentials.self.nodeUUID == machine.uuid &&
                       (local.transportCredentials.self.role == ProdigyTransportCredentialNodeRole::brain) == machine.isBrain &&
                       local.transportCredentialAuthorityRoot.valid() == machine.isBrain &&
                       prodigyLocalTransportCredentialStateValid(local),
                   "aegis_boot_material_binds_machine_role_and_keeps_root_brain_only");
    }
    ClusterTopology invalid = topology;
    invalid.machines.back().uuid = invalid.machines.front().uuid;
    suite.expect(!mothershipBuildInitialTransportCredentialProjection(cluster.clusterUUID, invalid, independentProjection, &failure) &&
                     !independentProjection.authority.valid() && independentProjection.ledger.empty(),
                 "aegis_initial_cohort_rejects_duplicate_machine_without_partial_secret");
  }
  suite.expect(mothershipAssignVirtualDatacenterMachineUUIDs(seedTopology, topology, &failure) &&
                   topology == assignedTopology,
               "bootstrap_member_identity_assignment_retries_without_changing_published_ids");
  ClusterTopology duplicateUUIDTopology = topology;
  duplicateUUIDTopology.machines[2].uuid = duplicateUUIDTopology.machines[1].uuid;
  suite.expect(mothershipAssignVirtualDatacenterMachineUUIDs(seedTopology, duplicateUUIDTopology, &failure) == false,
               "bootstrap_member_identity_assignment_rejects_duplicate_existing_ids");
  ClusterTopology ambiguousSeedTopology = topology;
  ambiguousSeedTopology.machines[0].uuid = 0;
  ambiguousSeedTopology.machines[1] = ambiguousSeedTopology.machines[0];
  suite.expect(mothershipAssignVirtualDatacenterMachineUUIDs(seedTopology, ambiguousSeedTopology, &failure) == false &&
                   ambiguousSeedTopology.machines[0].uuid == 0 && ambiguousSeedTopology.machines[1].uuid == 0,
               "bootstrap_member_identity_assignment_rejects_ambiguous_seed_without_partial_assignment");
  ClusterTopology seedUUIDCollisionTopology = topology;
  seedUUIDCollisionTopology.machines[0].uuid = 0;
  seedUUIDCollisionTopology.machines[1].uuid = seedTopology.machines[0].uuid;
  suite.expect(mothershipAssignVirtualDatacenterMachineUUIDs(seedTopology, seedUUIDCollisionTopology, &failure) == false &&
                   seedUUIDCollisionTopology.machines[0].uuid == 0,
               "bootstrap_member_identity_assignment_rejects_member_id_that_conflicts_with_zero_id_seed");
  String seedBootJSON = {}, seedTLSJSON = {}, peerBootJSON = {}, peerTLSJSON = {};
  suite.expect(prodigyBuildRemoteBootstrapBootMaterial(seedTopology.machines[0], bootstrapRequest, seedTopology,
                                                       runtimeEnvironment, seedBootJSON, seedTLSJSON, &failure),
               "bootstrap_seed_material_builds");
  ProdigyPersistentBootState seedBoot = {};
  ProdigyPersistentLocalBrainState seedTLS = {};
  suite.expect(parseProdigyPersistentBootStateJSON(seedBootJSON, seedBoot, &failure) &&
               parseProdigyPersistentLocalBrainStateJSON(seedTLSJSON, seedTLS, &failure),
               "bootstrap_seed_material_parses");
  suite.expect(seedBoot.initialTopology.machines.size() == 1 &&
               seedBoot.bootstrapConfig.bootstrapPeers.empty(),
               "bootstrap_seed_starts_alone");
  suite.expect(seedTLS.ownerClusterUUID == cluster.clusterUUID && seedTLS.transportTLSConfigured(),
               "bootstrap_seed_uses_configured_cluster_tls_authority");
  suite.expect(prodigyBuildRemoteBootstrapBootMaterial(topology.machines[1], bootstrapRequest, topology,
                                                       runtimeEnvironment, peerBootJSON, peerTLSJSON, &failure),
               "bootstrap_peer_material_builds");
  ProdigyPersistentBootState peerBoot = {};
  ProdigyPersistentLocalBrainState peerTLS = {};
  suite.expect(parseProdigyPersistentBootStateJSON(peerBootJSON, peerBoot, &failure) &&
               parseProdigyPersistentLocalBrainStateJSON(peerTLSJSON, peerTLS, &failure),
               "bootstrap_peer_material_parses");
  suite.expect(peerBoot.initialTopology.machines.size() == topology.machines.size() &&
               peerBoot.bootstrapConfig.bootstrapPeers.size() == clusterTopologyBrainCount(topology) - 1,
               "bootstrap_peer_receives_full_membership_before_admission");
  suite.expect(peerTLS.ownerClusterUUID == seedTLS.ownerClusterUUID && peerTLS.uuid != seedTLS.uuid &&
               peerTLS.transportTLS.clusterRootCertPem.equals(seedTLS.transportTLS.clusterRootCertPem),
               "bootstrap_peer_shares_seed_authority_with_distinct_identity");
  suite.expect(seedTLS.uuid == topology.machines[0].uuid &&
                   peerTLS.uuid == topology.machines[1].uuid &&
                   peerBoot.initialTopology.machines[0].uuid == topology.machines[0].uuid &&
                   peerBoot.initialTopology.machines[1].uuid == topology.machines[1].uuid &&
                   peerBoot.initialTopology.machines[2].uuid == topology.machines[2].uuid,
               "bootstrap_peer_tls_and_boot_topology_use_durable_member_identities");
  Vector<ClusterMachine> readyMachines = {};
  for (const ClusterMachine& machine : topology.machines)
  {
    if (machine.sameIdentityAs(seedTopology.machines[0]) == false) readyMachines.push_back(machine);
  }
  suite.expect(readyMachines.size() == 2 && readyMachines[0].uuid == topology.machines[1].uuid &&
                   readyMachines[1].uuid == topology.machines[2].uuid,
               "bootstrap_members_ready_request_carries_preallocated_tls_identities");
  for (uint32_t index = 1; index < topology.machines.size(); ++index)
  {
    String memberBootJSON = {}, memberTLSJSON = {};
    ProdigyPersistentBootState memberBoot = {};
    ProdigyPersistentLocalBrainState memberTLS = {};
    const bool built = prodigyBuildRemoteBootstrapBootMaterial(topology.machines[index], bootstrapRequest, topology,
                                                                runtimeEnvironment, memberBootJSON, memberTLSJSON, &failure);
    const bool parsedMember = built && parseProdigyPersistentBootStateJSON(memberBootJSON, memberBoot, &failure) &&
                              parseProdigyPersistentLocalBrainStateJSON(memberTLSJSON, memberTLS, &failure);
    suite.expect(parsedMember && memberTLS.uuid == topology.machines[index].uuid &&
                     memberBoot.initialTopology.machines.size() == topology.machines.size() &&
                     memberBoot.initialTopology.machines[index].uuid == topology.machines[index].uuid,
                 "bootstrap_every_member_tls_identity_matches_ready_identity");
  }

  ProdigyMasterAuthorityRuntimeState frozenAuthority = {};
  frozenAuthority.generation = 12;
  auto& root = frozenAuthority.transportCredentialAuthorityRoot;
  root.authorityEpoch = 2;
  root.keyEpoch = 3;
  root.authorityGeneration = 10;
  std::memset(root.root, 0x49, sizeof(root.root));
  auto& enrolled = frozenAuthority.transportCredentialEnrollments;
  for (auto role : {ProdigyTransportCredentialNodeRole::brain, ProdigyTransportCredentialNodeRole::neuron})
  {
    auto& member = enrolled.emplace_back();
    member.role = role;
    member.nodeUUID = role == ProdigyTransportCredentialNodeRole::brain ? 0x851 : 0x852;
    member.operationUUID = member.nodeUUID + 8;
    member.clusterUUID = 0x850;
    member.authorityEpoch = root.authorityEpoch;
    member.keyEpoch = root.keyEpoch;
    member.authorityGeneration = root.authorityGeneration;
    member.state = ProdigyTransportCredentialEnrollmentState::active;
  }
  ProdigyPersistentLocalBrainState selected = {}, retained = {};
  suite.expect(prodigyBuildLocalTransportCredentialState(root, enrolled, enrolled[0].nodeUUID,
                   enrolled[0].role, selected, frozenAuthority.generation) &&
                   prodigyBuildLocalTransportCredentialState(root, enrolled, enrolled[1].nodeUUID,
                       enrolled[1].role, retained, frozenAuthority.generation),
               "recovery_constructs_frozen_brain_and_worker_credentials");
  suite.expect(mothershipVDCFrozenTransportEnrollment(selected, frozenAuthority, 0x850, enrolled[0].role) &&
                   mothershipVDCFrozenTransportEnrollment(retained, frozenAuthority, 0x850, enrolled[1].role),
               "recovery_accepts_only_exact_frozen_aegis_cohort");
  suite.expect(!mothershipVDCFrozenTransportEnrollment(retained, frozenAuthority, 0x850, enrolled[0].role),
               "recovery_cannot_substitute_worker_for_brain");
  retained.transportCredentials.self.secret[0] ^= 1;
  suite.expect(!mothershipVDCFrozenTransportEnrollment(retained, frozenAuthority, 0x850, enrolled[1].role),
               "recovery_rejects_matching_worker_descriptor_with_wrong_secret");
  selected.transportCredentials = {};
  suite.expect(!mothershipVDCFrozenTransportEnrollment(selected, frozenAuthority, 0x850, enrolled[0].role),
               "recovery_rejects_brain_without_aegis_before_commit");

  uint64_t parsed = 0;
  char processState = 0;
  const String processStat = "917 (provider ) with spaces) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 123456 0\n"_ctv;
  suite.expect(mothershipVDCParseStat(processStat, 917, parsed, processState) && parsed == 123456 && processState == 'S',
               "recovery_stat_handles_spaces_and_parentheses");
  suite.expect(mothershipVDCParseStat(processStat, 918, parsed, processState) == false, "recovery_stat_rejects_pid_mismatch");
  suite.expect(mothershipVDCParseStat("917 (truncated)"_ctv, 917, parsed, processState) == false, "recovery_stat_rejects_truncation");
  constexpr char overflow[] = "18446744073709551616";
  suite.expect(mothershipVDCParseUnsigned(overflow, overflow + sizeof(overflow) - 1, parsed) == false, "recovery_identity_rejects_overflow");
  suite.expect(mothershipVDCRecoveryTargetIsSupported(1, 1) == false, "recovery_rejects_only_brain");
  suite.expect(mothershipVDCRecoveryTargetIsSupported(2, 3) == false, "recovery_rejects_second_brain");
  suite.expect(mothershipVDCRecoveryTargetIsSupported(2, 3, false, true), "recovery_allows_test_only_three_brain_follower");
  suite.expect(mothershipVDCRecoveryTargetIsSupported(0, 3, false, true) == false, "recovery_rejects_test_follower_zero_index");
  suite.expect(mothershipVDCRecoveryTargetIsSupported(0, 1) == false, "recovery_rejects_zero_machine_index");
  suite.expect(mothershipVDCRecoveryTargetIsSupported(2, 1), "recovery_allows_worker_after_brains");
  MothershipVDCTestRecoveryFaultPhase testFault = MothershipVDCTestRecoveryFaultPhase::none;
  suite.expect(mothershipVDCTestParseRecoveryFaultPhase("frozen"_ctv, testFault) &&
               testFault == MothershipVDCTestRecoveryFaultPhase::frozen,
               "recovery_accepts_test_fault_at_frozen_transition");
  suite.expect(mothershipVDCTestParseRecoveryFaultPhase("rootInstalled"_ctv, testFault) &&
               testFault == MothershipVDCTestRecoveryFaultPhase::rootInstalled,
               "recovery_accepts_test_fault_after_durable_root_install");
  suite.expect(mothershipVDCTestParseRecoveryFaultPhase("workerReplaced"_ctv, testFault) &&
               testFault == MothershipVDCTestRecoveryFaultPhase::workerReplaced,
               "recovery_accepts_test_fault_after_durable_replacement");
  suite.expect(mothershipVDCTestParseRecoveryFaultPhase("committed"_ctv, testFault) == false &&
               testFault == MothershipVDCTestRecoveryFaultPhase::none,
               "recovery_rejects_unqualified_test_fault_phase");

  Vector<String> providerArguments = {};
  for (const char *argument : {"bash", "/proc/self/fd/7", "--serve", "/tmp/prodigy/vdc-unit", "3", "2", "65495", "0", "42", "4", "8192", "8192", "0", "1024", "/tmp/prodigy-vdc-0x1234/mothership.sock"})
    providerArguments.emplace_back(argument);
  String originals[12];
  suite.expect(mothershipVDCProviderArguments(providerArguments, cluster.test.workspaceRoot, 917, originals), "recovery_binds_exact_original_provider_arguments");
  providerArguments.emplace_back("0"_ctv);
  // Owned, not a literal view: the cases below rewrite this argument in place.
  providerArguments.emplace_back();
  providerArguments.back().assign("1"_ctv);
  suite.expect(mothershipVDCProviderArguments(providerArguments, cluster.test.workspaceRoot, 917, originals) &&
                   originals[0].equals(cluster.test.workspaceRoot) && originals[11].equals("/tmp/prodigy-vdc-0x1234/mothership.sock"_ctv),
               "recovery_accepts_explicit_bgp_underlay_provider_tail");
  providerArguments.back().assign("0"_ctv);
  suite.expect(providerArguments.back().equals("0"_ctv) &&
                   mothershipVDCProviderArguments(providerArguments, cluster.test.workspaceRoot, 917, originals) == false,
               "recovery_rejects_ambiguous_bgp_underlay_provider_tail");
  providerArguments.back().assign("1"_ctv);
  Vector<String> adoptedProviderArguments = {};
  for (const char *argument : {"bash", "/proc/self/fd/7", "--serve-adopt", "917", "/tmp/prodigy/vdc-unit/virtual-datacenter.recovery/op",
                               "/tmp/prodigy/vdc-unit", "3", "2", "65495", "0", "42", "4", "8192", "8192", "0", "1024",
                               "/tmp/prodigy-vdc-0x1234/mothership.sock", "0", "1"})
    adoptedProviderArguments.emplace_back(argument);
  suite.expect(mothershipVDCProviderArguments(adoptedProviderArguments, cluster.test.workspaceRoot, 917, originals),
               "recovery_accepts_explicit_bgp_underlay_adopter_tail");
  adoptedProviderArguments[3].assign("918"_ctv);
  suite.expect(mothershipVDCProviderArguments(adoptedProviderArguments, cluster.test.workspaceRoot, 917, originals) == false,
               "recovery_rejects_wrong_runtime_for_bgp_underlay_adopter_tail");
  providerArguments.pop_back();
  providerArguments.pop_back();
  providerArguments[3].assign("/tmp/another-workspace"_ctv);
  providerArguments[14] = cluster.test.workspaceRoot;
  suite.expect(mothershipVDCProviderArguments(providerArguments, cluster.test.workspaceRoot, 917, originals) == false,
               "recovery_rejects_workspace_in_wrong_argument");
  providerArguments[3] = cluster.test.workspaceRoot;
  providerArguments[1].assign("/tmp/unsealed-script"_ctv);
  suite.expect(mothershipVDCProviderArguments(providerArguments, cluster.test.workspaceRoot, 917, originals) == false,
               "recovery_rejects_unsealed_provider_command");

  MothershipVDCBundleRecovery recovery = {};
  recovery.clusterUUID = cluster.clusterUUID;
  recovery.operationID = 0x5678;
  recovery.runtimeIdentity = 917;
  recovery.machineIndex = 2;
  recovery.phase = MothershipVDCRecoveryPhase::ready;
  recovery.supervisor = {917, 10, 20, 30};
  recovery.worker = {923, 11, 21, 31};
  recovery.adopter = {929, 12, 20, 30};
  recovery.expectedOldBundle.assign("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv);
  recovery.successorBundle.assign("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"_ctv);
  recovery.providerArguments[0] = cluster.test.workspaceRoot;
  recovery.expectedIncompleteWorkerBundle = recovery.expectedOldBundle;
  recovery.previousBootSHA256 = recovery.expectedOldBundle;
  recovery.successorBootSHA256 = recovery.successorBundle;
  recovery.testOnlyFollowerReplacement = true;
  recovery.selectedMachineUUID.assign("11111111111111111111111111111111"_ctv);
  recovery.masterMachineUUID.assign("22222222222222222222222222222222"_ctv);
  recovery.witnessMachineUUID.assign("33333333333333333333333333333333"_ctv);
  recovery.preflightReportSHA256.assign("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"_ctv);
  recovery.commissionedBrains[0] = {923, 11, 21, 31};
  recovery.commissionedBrains[1] = {929, 12, 22, 32};
  recovery.commissionedBrains[2] = {937, 13, 23, 33};
  recovery.version = 3;
  suite.expect(mothershipVDCTestFollowerRecoveryMatches(recovery, recovery.clusterUUID, 2,
                                                         recovery.expectedOldBundle, recovery.successorBundle),
               "recovery_accepts_exact_test_follower_retry_binding");
  suite.expect(mothershipVDCTestFollowerRecoveryMatches(recovery, recovery.clusterUUID, 2,
                                                         recovery.successorBundle, recovery.expectedOldBundle) == false,
               "recovery_rejects_test_follower_retry_with_reversed_bundle_binding");
  char recoveryDirectory[] = "./vdc-recovery-unit.XXXXXX";
  const bool directoryCreated = ::mkdtemp(recoveryDirectory) != nullptr;
  suite.expect(directoryCreated, "recovery_creates_scoped_test_directory");
  if (directoryCreated)
  {
    String directory(recoveryDirectory);
    MothershipVDCBundleRecovery legacyRecovery = recovery;
    legacyRecovery.version = 2;
    suite.expect(mothershipVDCWriteRecovery(directory, legacyRecovery, &failure), "recovery_preserves_v2_journal_writer");
    MothershipVDCBundleRecovery restored = recovery;
    suite.expect(mothershipVDCReadRecovery(directory, restored) && restored.version == 2 &&
                 restored.expectedOldBundle == legacyRecovery.expectedOldBundle && restored.testOnlyFollowerReplacement == false &&
                 restored.selectedMachineUUID.empty() && restored.preflightReportSHA256.empty() &&
                 restored.commissionedBrains[0].pid == 0,
                 "recovery_reads_existing_v2_journal_without_v3_tail");
    suite.expect(mothershipVDCWriteRecovery(directory, recovery, &failure), "recovery_durably_writes_intent");
    suite.expect(mothershipVDCReadRecovery(directory, restored) && restored.clusterUUID == recovery.clusterUUID &&
                 restored.operationID == recovery.operationID && restored.runtimeIdentity == recovery.runtimeIdentity &&
                 restored.machineIndex == 2 && restored.phase == MothershipVDCRecoveryPhase::ready &&
                 mothershipVDCSameProcess(restored.supervisor, recovery.supervisor) &&
                 mothershipVDCSameProcess(restored.worker, recovery.worker) &&
                 mothershipVDCSameProcess(restored.adopter, recovery.adopter) &&
                 restored.expectedOldBundle == recovery.expectedOldBundle && restored.successorBundle == recovery.successorBundle &&
                 restored.expectedIncompleteWorkerBundle == recovery.expectedIncompleteWorkerBundle &&
                 restored.previousBootSHA256 == recovery.previousBootSHA256 && restored.successorBootSHA256 == recovery.successorBootSHA256 &&
                 restored.providerArguments[0] == cluster.test.workspaceRoot && restored.testOnlyFollowerReplacement &&
                 restored.selectedMachineUUID == recovery.selectedMachineUUID && restored.masterMachineUUID == recovery.masterMachineUUID &&
                 restored.witnessMachineUUID == recovery.witnessMachineUUID && restored.preflightReportSHA256 == recovery.preflightReportSHA256 &&
                 mothershipVDCSameProcess(restored.commissionedBrains[2], recovery.commissionedBrains[2]),
                 "recovery_preserves_test_follower_preflight_and_process_identity");
    recovery.version = 4;
    recovery.retainedTCX[0] = {7, 46, 123, 456, 800, 801, {1,2,3,4,5,6,7,8}};
    recovery.retainedTCX[1] = {7, 47, 124, 457, 800, 801, {8,7,6,5,4,3,2,1}};
    suite.expect(mothershipVDCWriteRecovery(directory, recovery, &failure) && mothershipVDCReadRecovery(directory, restored) &&
                 restored.version == 4 && restored.retainedTCX[0].ifindex == 7 &&
                 restored.retainedTCX[0].attachType == 46 && restored.retainedTCX[0].programID == 123 &&
                 restored.retainedTCX[0].linkID == 456 && restored.retainedTCX[0].programTag[7] == 8 &&
                 restored.retainedTCX[0].wormholeFlowMapID == 800 && restored.retainedTCX[1].wormholePendingFlowMapID == 801 &&
                 restored.retainedTCX[1].linkID == 457 && restored.retainedTCX[1].programTag[7] == 1 &&
                 mothershipVDCTestFollowerRecoveryMatches(restored, recovery.clusterUUID, 2, recovery.expectedOldBundle, recovery.successorBundle),
                 "recovery_preserves_exact_retained_tcx_link_identity");
    recovery.version = 3;
    suite.expect(mothershipVDCWriteRecovery(directory, recovery, &failure) && mothershipVDCReadRecovery(directory, restored) &&
                 restored.retainedTCX[0].linkID == 0 && restored.retainedTCX[1].programID == 0,
                 "recovery_does_not_invent_retained_links_for_old_journal");
    recovery.version = 5;
    recovery.testOnlyLegacyBootstrap = true;
    recovery.legacyWorkerMachineUUIDs = {0x7102, 0x7103};
    recovery.legacyWorkerProcesses = {{1202, 22, 32, 42, 52}, {1203, 23, 33, 43, 53}};
    recovery.legacyCheckpointSHA256.assign(
        "dededededededededededededededededededededededededededededededede"_ctv);
    suite.expect(mothershipVDCWriteRecovery(directory, recovery, &failure) &&
                     mothershipVDCReadRecovery(directory, restored) && restored.version == 5 &&
                     restored.testOnlyLegacyBootstrap && restored.legacyWorkerMachineUUIDs.size() == 2 &&
                     restored.legacyWorkerMachineUUIDs[1] == 0x7103 &&
                     restored.legacyWorkerProcesses.size() == 2 &&
                     restored.legacyWorkerProcesses[0].pid == 1202 &&
                     restored.legacyCheckpointSHA256 == recovery.legacyCheckpointSHA256,
                 "recovery_preserves_typed_legacy_controller_bootstrap_cohort");
    recovery.version = 6;
    recovery.legacyWorkerMachineUUIDs.clear();
    recovery.legacyWorkerProcesses.clear();
    recovery.legacyWorkerBindings = {
        {2, 0x7102, {1202, 22, 32, 42, 52}, "abababababababababababababababababababababababababababababababab"_ctv},
        {3, 0x7103, {1203, 23, 33, 43, 53}, "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"_ctv}};
    recovery.legacySourceSnapshotSHA256.assign(
        "efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef"_ctv);
    suite.expect(mothershipVDCWriteRecovery(directory, recovery, &failure) && mothershipVDCReadRecovery(directory, restored) &&
                     restored.version == 6 && restored.legacyWorkerBindings.size() == 2 &&
                     restored.legacyWorkerBindings[0].machineIndex == 2 && restored.legacyWorkerBindings[1].machineUUID == 0x7103 &&
                     restored.legacyWorkerBindings[1].process.pid == 1203 &&
                     restored.legacyWorkerBindings[0].transportCredentialSeedSHA256 == recovery.legacyWorkerBindings[0].transportCredentialSeedSHA256 &&
                     restored.legacySourceSnapshotSHA256 == recovery.legacySourceSnapshotSHA256,
                 "recovery_preserves_v6_typed_worker_transport_bindings");
    recovery.version = 7;
    recovery.sourceRestoreOperationID = 0x7104;
    recovery.restoredSourceOperationID = 0x7105;
    recovery.restoredSuccessorBundleSHA256.assign(
        "abababababababababababababababababababababababababababababababab"_ctv);
    suite.expect(mothershipVDCWriteRecovery(directory, recovery, &failure) && mothershipVDCReadRecovery(directory, restored) &&
                     restored.version == 7 && restored.sourceRestoreOperationID == recovery.sourceRestoreOperationID &&
                     restored.restoredSourceOperationID == recovery.restoredSourceOperationID &&
                     restored.restoredSuccessorBundleSHA256 == recovery.restoredSuccessorBundleSHA256,
                 "recovery_preserves_v7_inverse_restore_authorization");
    auto exact = recovery;
    exact.version = 9;
    exact.machineIndex = 1;
    exact.testOnlyLegacyBootstrap = false;
    exact.legacySourceSnapshotSHA256.clear();
    exact.legacySourceAuthorityRecordsSHA256 = exact.expectedOldBundle;
    exact.retainedWorkerExecutableSHA256 = exact.successorBundle;
    suite.expect(mothershipVDCWriteRecovery(directory, exact, &failure) &&
                     mothershipVDCReadRecovery(directory, restored) && restored.version == 9 &&
                     !restored.testOnlyLegacyBootstrap && restored.sourceRestoreOperationID == 0 &&
                     restored.legacyWorkerBindings.size() == exact.legacyWorkerBindings.size() &&
                     restored.legacySourceAuthorityRecordsSHA256 == exact.legacySourceAuthorityRecordsSHA256 &&
                     restored.retainedWorkerExecutableSHA256 == exact.retainedWorkerExecutableSHA256,
                 "recovery_preserves_v9_generic_worker_and_frozen_authority_proof");
    exact.legacySourceAuthorityRecordsSHA256.clear();
    suite.expect(mothershipVDCWriteRecovery(directory, exact, &failure) &&
                     !mothershipVDCReadRecovery(directory, restored),
                 "recovery_refuses_ready_v9_record_without_frozen_authority");
    String path = {}; mothershipVirtualDatacenterPath(directory, "operation", path);
    ::unlink(path.c_str()); ::rmdir(recoveryDirectory);
  }

  ProdigyPersistentBootState retainedBoot = {};
  retainedBoot.bootstrapConfig.nodeRole = ProdigyBootstrapNodeRole::brain;
  retainedBoot.bootstrapConfig.controlSocketPath = controlSocketPath;
  retainedBoot.bootstrapSshPrivateKeyPath = "/root/.ssh/retained-private-key"_ctv;
  retainedBoot.initialTopology = topology;
  String originalBoot = {}, successorBoot = {};
  renderProdigyPersistentBootStateJSON(retainedBoot, originalBoot);
  recovery.machineIndex = 1;
  recovery.providerArguments[11] = controlSocketPath;
  recovery.version = 3;
  recovery.testOnlyLegacyBootstrap = false;
  recovery.legacyWorkerMachineUUIDs.clear();
  recovery.legacyWorkerProcesses.clear();
  recovery.legacyWorkerBindings.clear();
  recovery.legacyCheckpointSHA256.clear();
  recovery.legacySourceSnapshotSHA256.clear();
  suite.expect(mothershipVDCPrepareSupersessionBoot(originalBoot, recovery, successorBoot, &failure),
               "recovery_prepares_bound_bootstrap_receipt");
  ProdigyPersistentBootState successorState = {};
  suite.expect(parseProdigyPersistentBootStateJSON(successorBoot, successorState, &failure) &&
               successorState.bootstrapBundleSupersession.operationID == recovery.operationID &&
               successorState.bootstrapBundleSupersession.clusterUUID == recovery.clusterUUID &&
               successorState.bootstrapBundleSupersession.expectedIncompleteWorkerBundleSHA256 == recovery.expectedIncompleteWorkerBundle &&
               successorState.bootstrapBundleSupersession.successorBundleSHA256 == recovery.successorBundle &&
               successorState.bootstrapBundleSupersession.targetControlSocketPath == controlSocketPath &&
               successorState.bootstrapSshPrivateKeyPath == retainedBoot.bootstrapSshPrivateKeyPath &&
               successorState.initialTopology.machines.size() == retainedBoot.initialTopology.machines.size(),
               "recovery_receipt_preserves_retained_boot_configuration");
  recovery.machineIndex = 2;
  suite.expect(mothershipVDCPrepareSupersessionBoot(originalBoot, recovery, successorBoot, &failure) == false,
               "recovery_rejects_bootstrap_receipt_for_worker");
  recovery.machineIndex = 1;
  recovery.providerArguments[11] = "/tmp/another-cluster.sock"_ctv;
  suite.expect(mothershipVDCPrepareSupersessionBoot(originalBoot, recovery, successorBoot, &failure) == false,
               "recovery_rejects_bootstrap_control_identity_mismatch");
  recovery.providerArguments[11] = controlSocketPath;
  {
    auto prior = recovery;
    prior.version = 8;
    prior.testOnlyLegacyBootstrap = true;
    prior.phase = MothershipVDCRecoveryPhase::frozen;
    prior.adopter = {};
    prior.replacement = {};
    prior.expectedIncompleteWorkerBundle.clear();
    const String refusal("legacy bootstrap requires an idle bundle-update authority"_ctv);
    suite.expect(mothershipVDCMayReplaceIdleCheckpointRefusal(prior, prior.expectedOldBundle,
                     prior.expectedOldBundle, refusal),
                 "recovery_allows_exact_idle_checkpoint_refusal_to_be_superseded");
    suite.expect(!mothershipVDCMayReplaceIdleCheckpointRefusal(prior, prior.expectedOldBundle,
                     prior.expectedOldBundle, "checkpoint timeout"_ctv),
                 "recovery_refuses_to_supersede_an_ambiguous_checkpoint_failure");
    prior.phase = MothershipVDCRecoveryPhase::committed;
    suite.expect(!mothershipVDCMayReplaceIdleCheckpointRefusal(prior, prior.expectedOldBundle,
                     prior.expectedOldBundle, refusal),
                 "recovery_never_supersedes_a_committed_handoff");

    auto exact = recovery;
    exact.version = 9;
    ProdigyLegacyControllerBootstrapCheckpoint checkpoint = {};
    checkpoint.local.machineUUID = 0x7101;
    checkpoint.local.datacenterFragment = 1;
    checkpoint.local.machineFragment = 17;
    checkpoint.workerMachineUUIDs = {0x7102, 0x7103, 0x7104};
    checkpoint.sourceBundleSHA256 = exact.expectedIncompleteWorkerBundle;
    checkpoint.masterAuthorityGeneration = 1;
    checkpoint.sourceAuthorityRecordsSHA256 = exact.expectedIncompleteWorkerBundle;
    String encoded = {}, digest = {};
    ProdigyPersistentBootState checked = {};
    suite.expect(BitseryEngine::serialize(encoded, checkpoint) &&
                     prodigyComputeSHA256Hex(encoded, digest, &failure) &&
                     mothershipVDCPrepareSupersessionBoot(originalBoot, exact, successorBoot, &failure, &encoded) &&
                     parseProdigyPersistentBootStateJSON(successorBoot, checked, &failure) &&
                     checked.bootstrapBundleSupersession.authenticatedSourceCheckpoint &&
                     checked.bootstrapBundleSupersession.mode == ProdigyBootstrapBundleSupersessionMode::incompleteUpdate &&
                     checked.bootstrapBundleSupersession.localContainerCheckpoint == encoded &&
                     checked.bootstrapBundleSupersession.localContainerCheckpointSHA256 == digest,
                 "recovery_boot_receipt_binds_frozen_authority_and_empty_local_inventory");
  }
  recovery.version = 6;
  recovery.testOnlyLegacyBootstrap = true;
  recovery.expectedIncompleteWorkerBundle.clear();
  ProdigyLegacyControllerBootstrapCheckpoint legacyCheckpoint = {};
  legacyCheckpoint.local.machineUUID = 0x7101;
  legacyCheckpoint.local.datacenterFragment = 1;
  legacyCheckpoint.local.machineFragment = 17;
  legacyCheckpoint.workerMachineUUIDs = {0x7102, 0x7103};
  legacyCheckpoint.sourceBundleSHA256 = recovery.expectedOldBundle;
  legacyCheckpoint.sourceSnapshotSHA256.assign(
      "efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef"_ctv);
  legacyCheckpoint.masterAuthorityGeneration = 9;
  String serializedLegacyCheckpoint = {};
  BitseryEngine::serialize(serializedLegacyCheckpoint, legacyCheckpoint);
  suite.expect(mothershipVDCPrepareSupersessionBoot(
                   originalBoot, recovery, successorBoot, &failure, &serializedLegacyCheckpoint),
               "recovery_prepares_typed_legacy_controller_bootstrap_receipt");
  successorState = {};
  ProdigyLegacyControllerBootstrapCheckpoint decodedLegacyCheckpoint = {};
  suite.expect(parseProdigyPersistentBootStateJSON(successorBoot, successorState, &failure) &&
                   successorState.bootstrapBundleSupersession.mode ==
                       ProdigyBootstrapBundleSupersessionMode::legacyControllerBootstrap &&
                   successorState.bootstrapBundleSupersession.expectedIncompleteWorkerBundleSHA256 ==
                       recovery.expectedOldBundle &&
                   BitseryEngine::deserializeSafe(
                       successorState.bootstrapBundleSupersession.localContainerCheckpoint,
                       decodedLegacyCheckpoint) &&
                   decodedLegacyCheckpoint.workerMachineUUIDs == legacyCheckpoint.workerMachineUUIDs,
               "recovery_legacy_receipt_binds_source_target_checkpoint_and_cohort");
  // Signal only this test's own child. A stale start-time must not affect it.
  pid_t child = ::fork();
  if (child == 0) { while (true) ::pause(); }
  suite.expect(child > 0, "recovery_creates_owned_identity_fixture");
  if (child > 0)
  {
    MothershipVDCProcessIdentity identity = {};
    bool observed = mothershipVDCReadProcess(child, identity);
    suite.expect(observed, "recovery_reads_owned_process_identity");
    MothershipVDCProcessIdentity stale = identity;
    ++stale.startTime;
    suite.expect(mothershipVDCSignal(stale, SIGKILL) == false && prodigyTestKill(child, 0) == 0, "recovery_rejects_stale_identity_without_signaling");
    bool stopped = observed && mothershipVDCSignal(identity, SIGSTOP);
    suite.expect(stopped, "recovery_stops_only_verified_process");
    int status = 0;
    bool frozen = false;
    for (unsigned attempt = 0; stopped && attempt < 100; ++attempt) {
      if (::waitpid(child, &status, WUNTRACED | WNOHANG) == child) { frozen = WIFSTOPPED(status); break; }
      ::usleep(10000);
    }
    suite.expect(frozen, "recovery_observes_frozen_identity");
    suite.expect(mothershipVDCSignal(identity, SIGCONT), "recovery_resumes_verified_process");
    (void)prodigyTestKill(child, SIGKILL);
    (void)::waitpid(child, &status, 0);
  }

  // The shared private-state copier accepts only fresh directory/regular-file
  // trees and never removes a pre-existing destination on rejection.
  char copyRoot[] = "./vdc-private-copy-unit.XXXXXX";
  if (::mkdtemp(copyRoot) != nullptr)
  {
    String source = {}, nested = {}, file = {}, empty = {}, destination = {}, copied = {}, copiedEmpty = {}, copiedNested = {};
    source.snprintf<"{}/source"_ctv>(String(copyRoot));
    nested.snprintf<"{}/nested"_ctv>(source);
    file.snprintf<"{}/value"_ctv>(nested);
    empty.snprintf<"{}/empty"_ctv>(nested);
    destination.snprintf<"{}/destination"_ctv>(String(copyRoot));
    copied.snprintf<"{}/nested/value"_ctv>(destination);
    copiedEmpty.snprintf<"{}/nested/empty"_ctv>(destination);
    copiedNested.snprintf<"{}/nested"_ctv>(destination);
    suite.expect(::mkdir(source.c_str(), 0700) == 0 && ::mkdir(nested.c_str(), 0700) == 0,
                 "recovery_private_copy_fixture_directories");
    std::string bytes(128 * 1024 + 17, '\0');
    for (size_t index = 0; index < bytes.size(); ++index) bytes[index] = char(index & 0xff);
    String payload = {};
    payload.append(bytes.data(), bytes.size());
    suite.expect(mothershipVirtualDatacenterWriteFile(file, payload, 0644, &failure) &&
                     mothershipVirtualDatacenterWriteFile(empty, {}, 0644, &failure),
                 "recovery_private_copy_fixture_file");
    const bool copiedTree = mothershipVDCCopyPrivateStateTree(source, destination, &failure);
    if (!copiedTree) std::fprintf(stderr, "private state copy: %s\n", failure.c_str());
    suite.expect(copiedTree, "recovery_private_copy_accepts_regular_tree");
    String observed = {};
    struct stat copiedState = {}, copiedEmptyState = {}, copiedDirectory = {}, copiedNestedState = {};
    suite.expect(mothershipVDCRead(copied, observed, payload.size()) && observed == payload &&
                     ::stat(copied.c_str(), &copiedState) == 0 &&
                     ::stat(copiedEmpty.c_str(), &copiedEmptyState) == 0 &&
                     ::stat(destination.c_str(), &copiedDirectory) == 0 &&
                     ::stat(copiedNested.c_str(), &copiedNestedState) == 0 &&
                     (copiedState.st_mode & 0777) == 0600 &&
                     (copiedEmptyState.st_mode & 0777) == 0600 && copiedEmptyState.st_size == 0 &&
                     (copiedDirectory.st_mode & 0777) == 0700 && (copiedNestedState.st_mode & 0777) == 0700,
                 "recovery_private_copy_preserves_bytes_with_private_modes");

    String symlinkSource = {}, symlinkPath = {}, symlinkDestination = {};
    symlinkSource.snprintf<"{}/symlink-source"_ctv>(String(copyRoot));
    symlinkPath.snprintf<"{}/link"_ctv>(symlinkSource);
    symlinkDestination.snprintf<"{}/symlink-destination"_ctv>(String(copyRoot));
    suite.expect(::mkdir(symlinkSource.c_str(), 0700) == 0 &&
                     ::symlink("/etc/passwd", symlinkPath.c_str()) == 0,
                 "recovery_private_copy_symlink_fixture");
    suite.expect(!mothershipVDCCopyPrivateStateTree(symlinkSource, symlinkDestination, &failure) &&
                     ::access(symlinkDestination.c_str(), F_OK) != 0,
                 "recovery_private_copy_rejects_symlink_and_removes_partial");

    String existingDestination = {}, marker = {};
    existingDestination.snprintf<"{}/existing"_ctv>(String(copyRoot));
    marker.snprintf<"{}/marker"_ctv>(existingDestination);
    suite.expect(::mkdir(existingDestination.c_str(), 0700) == 0 &&
                     mothershipVirtualDatacenterWriteFile(marker, "keep"_ctv, 0600, &failure),
                 "recovery_private_copy_existing_destination_fixture");
    suite.expect(!mothershipVDCCopyPrivateStateTree(source, existingDestination, &failure) &&
                     ::access(marker.c_str(), F_OK) == 0,
                 "recovery_private_copy_never_removes_existing_destination");
    std::error_code cleanupError = {};
    std::filesystem::remove_all(copyRoot, cleanupError);
  }
  else suite.expect(false, "recovery_private_copy_fixture_root");

  // Normal cleanup and abrupt owner death both resume only the recorded
  // process identity.  The abrupt path uses _exit so no C++ destructor runs.
  pid_t guarded = ::fork();
  if (guarded == 0) { while (true) ::pause(); }
  suite.expect(guarded > 0, "recovery_resume_guard_creates_owned_process");
  if (guarded > 0)
  {
    MothershipVDCProcessIdentity identity = {};
    suite.expect(mothershipVDCReadProcess(guarded, identity),
                 "recovery_resume_guard_reads_identity");
    {
      MothershipVDCProcessResumeGuard guard(identity);
      suite.expect(guard.freeze(&failure) &&
                       mothershipVDCWaitForStoppedState(identity, true),
                   "recovery_resume_guard_freezes_exact_process");
      suite.expect(guard.resume(&failure) &&
                       mothershipVDCWaitForStoppedState(identity, false),
                   "recovery_resume_guard_normal_path_verifies_resume");
    }
    // A live but wedged owner gets a bounded rescue too.  Use a short test
    // deadline while production capture allows the full remote timeout.
    {
      MothershipVDCProcessResumeGuard timeoutGuard(identity, 200);
      suite.expect(timeoutGuard.freeze(&failure),
                   "recovery_resume_guard_timeout_freezes_exact_process");
      ::usleep(50'000);
      suite.expect(mothershipVDCWaitForStoppedState(identity, true, 1),
                   "recovery_resume_guard_honors_configured_deadline");
      bool timeoutResumed = false;
      for (unsigned attempt = 0; attempt < 200; ++attempt)
      {
        if (mothershipVDCWaitForStoppedState(identity, false, 1)) { timeoutResumed = true; break; }
        ::usleep(10'000);
      }
      String timeoutFailure = {};
      suite.expect(timeoutResumed && !timeoutGuard.resume(&timeoutFailure) &&
                       std::strstr(timeoutFailure.c_str(), "watchdog intervened") != nullptr,
                   "recovery_resume_guard_timeout_resumes_and_rejects_capture");
    }

    int ready[2] = {-1, -1};
    const bool pipeReady = ::pipe2(ready, O_CLOEXEC) == 0;
    suite.expect(pipeReady, "recovery_resume_guard_owner_death_pipe");
    pid_t owner = pipeReady ? ::fork() : -1;
    suite.expect(owner >= 0, "recovery_resume_guard_owner_death_fork");
    if (owner == 0)
    {
      ::close(ready[0]);
      MothershipVDCProcessResumeGuard guard(identity);
      if (!guard.freeze(nullptr)) _exit(125);
      const char byte = 'R';
      if (::write(ready[1], &byte, 1) != 1) _exit(126);
      _exit(99);
    }
    if (owner > 0)
    {
      ::close(ready[1]);
      char byte = 0;
      ssize_t got = -1;
      do { got = ::read(ready[0], &byte, 1); } while (got < 0 && errno == EINTR);
      ::close(ready[0]);
      int ownerStatus = 0;
      pid_t ownerWaited = -1;
      do { ownerWaited = ::waitpid(owner, &ownerStatus, 0); } while (ownerWaited < 0 && errno == EINTR);
      bool watchdogResumed = false;
      for (unsigned attempt = 0; attempt < 200; ++attempt)
      {
        if (mothershipVDCWaitForStoppedState(identity, false, 1)) { watchdogResumed = true; break; }
        ::usleep(10000);
      }
      suite.expect(got == 1 && byte == 'R' && ownerWaited == owner &&
                       WIFEXITED(ownerStatus) && WEXITSTATUS(ownerStatus) == 99 && watchdogResumed,
                   "recovery_resume_watchdog_recovers_abrupt_owner_death");
    }
    else if (pipeReady)
    {
      ::close(ready[0]);
      ::close(ready[1]);
    }
    (void)prodigyTestKill(guarded, SIGKILL);
    int guardedStatus = 0;
    (void)::waitpid(guarded, &guardedStatus, 0);
  }

  String provisionedPath = {};
  mothershipVirtualDatacenterPath(cluster.test.workspaceRoot, mothershipVirtualDatacenterProvisionedFilename, provisionedPath);
  suite.expect(provisionedPath.equals("/tmp/prodigy/vdc-unit/virtual-datacenter.provisioned"_ctv), "provisioned_marker_path");

  if (suite.failed != 0)
  {
    basics_log("mothership_virtual_datacenter_unit failed=%d\n", suite.failed);
    return EXIT_FAILURE;
  }

  basics_log("mothership_virtual_datacenter_unit ok\n");
  return EXIT_SUCCESS;
}
