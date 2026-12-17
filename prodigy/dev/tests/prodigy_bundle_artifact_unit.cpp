#include <chrono>
#include <filesystem>
#include <string_view>
#include <prodigy/bundle.artifact.h>
#include <prodigy/container.contract.h>
#include <services/debug.h>
#include <services/prodigy.h>

#include <simdjson.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <prodigy/dev/tests/test_scratch.h>

#ifndef PRODIGY_TEST_BINARY_DIR
#define PRODIGY_TEST_BINARY_DIR ""
#endif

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
      std::fprintf(stderr, "FAIL: %s\n", name);
      failed += 1;
    }
  }
};

static bool fileExists(const String& path)
{
  String pathText = {};
  pathText.assign(path);

  struct stat status = {};
  return ::stat(pathText.c_str(), &status) == 0;
}

static bool stringContains(const String& haystack, const char *needle)
{
  String text = {};
  text.assign(haystack);
  return std::strstr(text.c_str(), needle) != nullptr;
}

static uint32_t stringOccurrences(const String& haystack, const String& needle)
{
  if (needle.empty())
  {
    return 0;
  }

  String text = {};
  text.assign(haystack);
  String match = {};
  match.assign(needle);
  uint32_t count = 0;
  const char *cursor = text.c_str();
  while ((cursor = std::strstr(cursor, match.c_str())) != nullptr)
  {
    count += 1;
    cursor += match.size();
  }
  return count;
}

static mode_t fileMode(const String& path)
{
  String pathText = {};
  pathText.assign(path);
  struct stat status = {};
  return ::stat(pathText.c_str(), &status) == 0
             ? status.st_mode & 0777
             : mode_t(-1);
}

static bool filesHaveEqualBytes(const String& left,
                                const String& right,
                                String *failure)
{
  String expectedDigest = {};
  String actualDigest = {};
  uint64_t expectedBytes = 0;
  return prodigyComputeFileSHA256Hex(
             left, expectedDigest, &expectedBytes, failure) &&
         prodigyFileMatchesExpectedSHA256HexAndSize(
             right, expectedDigest, expectedBytes, actualDigest, nullptr, failure);
}

static bool jsonTextEquals(simdjson::dom::element field, const char *expected)
{
  auto parsed = field.get_string();
  return parsed.error() == simdjson::SUCCESS &&
         parsed.value().size() == std::strlen(expected) &&
         std::memcmp(parsed.value().data(), expected, parsed.value().size()) == 0;
}

static bool resolverPlanHasExpectedIdentity(const String& path)
{
  String pathText = {};
  pathText.assign(path);
  String json = {};
  Filesystem::openReadAtClose(-1, pathText, json);
  if (json.empty())
  {
    return false;
  }
  json.need(simdjson::SIMDJSON_PADDING);

  simdjson::dom::parser parser;
  simdjson::dom::element document;
  simdjson::dom::array advertisements;
  // The resolver names its application; Mothership resolves DNS to its
  // MeshRegistry pre-seeded ID and assigns its version.
  if (parser.parse(json.data(), json.size()).get(document) != simdjson::SUCCESS ||
      jsonTextEquals(document["name"], "DNS") == false ||
      document["config"]["applicationID"].error() != simdjson::NO_SUCH_FIELD ||
      document["config"]["versionID"].error() != simdjson::NO_SUCH_FIELD ||
      document["apiCredentials"]["applicationID"].error() != simdjson::NO_SUCH_FIELD ||
      jsonTextEquals(document["config"]["type"], "ApplicationType::stateless") == false ||
      jsonTextEquals(document["config"]["architecture"],
                     machineCpuArchitectureName(prodigyCurrentBuildMachineArchitecture())) == false ||
      document["advertisements"].get(advertisements) != simdjson::SUCCESS)
  {
    return false;
  }

  uint32_t advertisementCount = 0;
  bool exactAdvertisement = false;
  for (simdjson::dom::element advertisement : advertisements)
  {
    uint64_t port = 0;
    advertisementCount += 1;
    exactAdvertisement =
        jsonTextEquals(advertisement["service"], "MeshRegistry::DNS::resolver") &&
        advertisement["port"].get(port) == simdjson::SUCCESS &&
        port == 5353;
  }

  const auto dns = MeshRegistry::applicationIDMappings.find("DNS"_ctv);
  return dns != MeshRegistry::applicationIDMappings.end() && dns->second == MeshRegistry::DNS::applicationID &&
         MeshRegistry::DNS::applicationID == 1 && advertisementCount == 1 && exactAdvertisement;
}

static void trimTrailingWhitespace(String& text)
{
  while (text.size() > 0)
  {
    char ch = text[text.size() - 1];
    if (ch != '\n' && ch != '\r' && ch != '\t' && ch != ' ')
    {
      break;
    }

    text.resize(text.size() - 1);
  }
}

static bool commandOutput(const String& command, String& output)
{
  String commandText = {};
  commandText.assign(command);
  FILE *pipe = popen(commandText.c_str(), "r");
  if (pipe == nullptr)
  {
    return false;
  }

  output.clear();
  char buffer[4096];
  while (std::fgets(buffer, sizeof(buffer), pipe) != nullptr)
  {
    output.append(buffer);
  }

  return pclose(pipe) == 0;
}

static bool writeFilledFile(const String& path, uint64_t bytes, uint8_t fill)
{
  String pathText = {};
  pathText.assign(path);
  const int fd = ::open(pathText.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  if (fd < 0) return false;
  static uint8_t block[1 << 20];
  std::memset(block, fill, sizeof(block));
  bool ok = true;
  for (uint64_t written = 0; ok && written < bytes; written += sizeof(block))
    ok = ::write(fd, block, sizeof(block)) == ssize_t(sizeof(block));
  ok = ::close(fd) == 0 && ok;
  return ok;
}

static int64_t elapsedMicroseconds(std::chrono::steady_clock::time_point start)
{
  return std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - start).count();
}

// The installed-bundle digest a cluster report carries is computed on the
// Ring for every pullClusterReport. Only the first report after an install
// may hash the file; a repeat must not read it again, and any replacement or
// in-place write must produce the new digest.
static void testInstalledBundleDigestReuse(TestSuite& suite, const String& tempDirectory)
{
  String root = {};
  root.assign(tempDirectory);
  root.append("/digest-reuse"_ctv);
  String rootText = {};
  rootText.assign(root);
  suite.expect(::mkdir(rootText.c_str(), 0700) == 0, "digest_reuse_root");
  String executable = {}, bundle = {}, replacement = {};
  executable.assign(root);
  executable.append("/prodigy"_ctv);
  prodigyResolveInstalledBundlePathForRoot(root, bundle);
  replacement.assign(root);
  replacement.append("/replacement"_ctv);
  constexpr uint64_t bundleBytes = 256ull << 20;
  suite.expect(writeFilledFile(bundle, bundleBytes, 'a'), "digest_reuse_bundle_written");

  String expected = {}, first = {}, second = {}, failure = {};
  suite.expect(prodigyComputeFileSHA256Hex(bundle, expected, &failure), "digest_reuse_reference_digest");
  auto start = std::chrono::steady_clock::now();
  suite.expect(prodigyResolveInstalledBundleDigestForExecutable(executable, first) && first == expected, "digest_reuse_first_report_digest");
  const int64_t firstMicros = elapsedMicroseconds(start);
  start = std::chrono::steady_clock::now();
  suite.expect(prodigyResolveInstalledBundleDigestForExecutable(executable, second) && second == expected, "digest_reuse_repeat_report_digest");
  const int64_t repeatMicros = elapsedMicroseconds(start);
  std::fprintf(stderr, "installed bundle digest: first=%lldus repeat=%lldus bytes=%llu\n",
               (long long)firstMicros, (long long)repeatMicros, (unsigned long long)bundleBytes);
  suite.expect(repeatMicros < 5'000 && repeatMicros * 10 < firstMicros, "digest_reuse_repeat_report_does_not_rehash");

  // Replacement by rename, as an install publishes a bundle.
  suite.expect(writeFilledFile(replacement, bundleBytes, 'b'), "digest_reuse_replacement_written");
  String replacementDigest = {}, afterRename = {};
  suite.expect(prodigyComputeFileSHA256Hex(replacement, replacementDigest, &failure), "digest_reuse_replacement_reference");
  String replacementText = {}, bundleText = {};
  replacementText.assign(replacement);
  bundleText.assign(bundle);
  suite.expect(::rename(replacementText.c_str(), bundleText.c_str()) == 0, "digest_reuse_replacement_renamed");
  suite.expect(prodigyResolveInstalledBundleDigestForExecutable(executable, afterRename) && afterRename == replacementDigest &&
               afterRename != expected,
               "digest_reuse_replaced_bundle_rehashed");

  // An in-place write of the same size.
  const int fd = ::open(bundleText.c_str(), O_WRONLY | O_CLOEXEC);
  const uint8_t changed = 'c';
  suite.expect(fd >= 0 && ::pwrite(fd, &changed, 1, 4096) == 1 && ::close(fd) == 0, "digest_reuse_in_place_write");
  String inPlaceExpected = {}, afterWrite = {};
  suite.expect(prodigyComputeFileSHA256Hex(bundle, inPlaceExpected, &failure), "digest_reuse_in_place_reference");
  suite.expect(prodigyResolveInstalledBundleDigestForExecutable(executable, afterWrite) && afterWrite == inPlaceExpected &&
               afterWrite != replacementDigest,
               "digest_reuse_in_place_write_rehashed");
  (void)::unlink(bundleText.c_str());
  (void)::rmdir(rootText.c_str());
}

static void testProtectedBundleInstall(TestSuite& suite, const String& bundlePath,
                                       const String& bundleDigest, const String& installRoot)
{
  String failure;
  ProdigyInstallRootPaths installPaths;
  prodigyBuildInstallRootPaths(installRoot, installPaths);
  // The transaction prepares a private successor, then exchanges whole roots.
  // A late failure restores the exact predecessor directory (including inode),
  // rather than reconstructing it from an archive.
  struct stat predecessorBinary = {};
  suite.expect(::stat(installPaths.binaryPath.c_str(), &predecessorBinary) == 0,
               "transaction_predecessor_binary_stat");
  String predecessorBinaryBytes = {};
  Filesystem::openReadAtClose(-1, installPaths.binaryPath, predecessorBinaryBytes);
  String expectedRuntimeELFDigest = {};
  suite.expect(prodigyComputeFileSHA256Hex(installPaths.binaryPath, expectedRuntimeELFDigest, &failure),
               "transaction_expected_runtime_elf_digest");
  ProdigyPreparedBundleInstall transaction = {};
  const String wrongDigest = "0000000000000000000000000000000000000000000000000000000000000000"_ctv;
  suite.expect(!prodigyPrepareBundleInstall(bundlePath, installRoot, wrongDigest, expectedRuntimeELFDigest,
                   transaction, &failure) && !transaction.prepared,
               "transaction_rejects_wrong_archive_before_preparation");
  suite.expect(!prodigyPrepareBundleInstall(bundlePath, installRoot, bundleDigest, wrongDigest,
                   transaction, &failure) && !transaction.prepared,
               "transaction_rejects_wrong_elf_and_discards_extracted_stage");
  suite.expect(prodigyPrepareBundleInstall(bundlePath, installRoot, bundleDigest, expectedRuntimeELFDigest, transaction, &failure),
               "transaction_prepare_verifies_private_successor");
  suite.expect(transaction.prepared && !transaction.published && !transaction.predecessorRetained &&
                   transaction.stageRoot != installRoot && fileExists(transaction.stageRoot),
               "transaction_prepare_does_not_publish_or_retire_predecessor");
  suite.expect(prodigyPublishPreparedBundleInstall(transaction, &failure),
               "transaction_publish_atomically_exchanges_roots");
  ProdigyInstallRootPaths retainedPredecessorPaths = {};
  prodigyBuildInstallRootPaths(transaction.stageRoot, retainedPredecessorPaths);
  struct stat retainedPredecessorBinary = {};
  suite.expect(transaction.published && transaction.predecessorRetained &&
                   prodigyPreparedBundleInstallPredecessorCurrent(transaction) &&
                   ::stat(retainedPredecessorPaths.binaryPath.c_str(), &retainedPredecessorBinary) == 0 &&
                   retainedPredecessorBinary.st_dev == predecessorBinary.st_dev &&
                   retainedPredecessorBinary.st_ino == predecessorBinary.st_ino,
               "transaction_publish_retains_exact_predecessor_inode");
  suite.expect(prodigyRestorePreparedBundleInstall(transaction, &failure),
               "transaction_late_failure_restores_predecessor_atomically");
  struct stat restoredPredecessorBinary = {};
  String restoredPredecessorBytes = {};
  Filesystem::openReadAtClose(-1, installPaths.binaryPath, restoredPredecessorBytes);
  suite.expect(!transaction.published && !transaction.predecessorRetained &&
                   prodigyPreparedBundleInstallSourceRestored(transaction) &&
                   ::stat(installPaths.binaryPath.c_str(), &restoredPredecessorBinary) == 0 &&
                   restoredPredecessorBinary.st_dev == predecessorBinary.st_dev &&
                   restoredPredecessorBinary.st_ino == predecessorBinary.st_ino &&
                   restoredPredecessorBytes == predecessorBinaryBytes,
               "transaction_restore_preserves_source_inode_and_contents");
  const String incomingRoot = transaction.stageRoot;
  suite.expect(prodigyDiscardPreparedBundleInstall(transaction, &failure) && !fileExists(incomingRoot),
               "transaction_discard_removes_only_owned_unpublished_stage");

  // Successful exec keeps the predecessor for rollback until the successor's
  // authenticated retirement exchange.  Exercise the path-plus-inode record
  // separately from restore so a mismatch is retryable and cannot delete the
  // live successor.
  String installRootPath = {};
  installRootPath.assign(installRoot);
  String sentinelRoot = {}, sentinelFile = {}, predecessorLink = {};
  sentinelRoot.assign(installRoot);
  sentinelRoot.append(".cleanup-sentinel"_ctv);
  sentinelFile.assign(sentinelRoot);
  sentinelFile.append("/keep"_ctv);
  predecessorLink.assign(installRoot);
  predecessorLink.append("/cleanup-sentinel-link"_ctv);
  const int sentinelFD = ::mkdir(sentinelRoot.c_str(), 0700) == 0
      ? ::open(sentinelFile.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600) : -1;
  const bool sentinelWritten = sentinelFD >= 0 && ::write(sentinelFD, "x", 1) == 1;
  const bool sentinelClosed = sentinelFD >= 0 && ::close(sentinelFD) == 0;
  const bool sentinelReady = sentinelWritten && sentinelClosed &&
      ::symlink(sentinelRoot.c_str(), predecessorLink.c_str()) == 0;
  suite.expect(sentinelReady, "transaction_cleanup_symlink_fixture_ready");
  ProdigyPreparedBundleInstall completed = {};
  String predecessorStage;
  uint64_t predecessorDevice = 0, predecessorInode = 0;
  suite.expect(prodigyPrepareBundleInstall(bundlePath, installRoot, bundleDigest,
                   expectedRuntimeELFDigest, completed, &failure) &&
                   prodigyCapturePreparedBundleInstallPredecessor(
                       completed, predecessorStage, predecessorDevice, predecessorInode),
               "transaction_success_captures_bounded_predecessor_record_before_publish");
  suite.expect(!prodigyPreparedBundleInstallPredecessorRecordValid(
                   installRoot, predecessorStage, 0, predecessorInode) &&
                   !prodigyPreparedBundleInstallPredecessorRecordValid(
                       installRoot, installRoot, predecessorDevice, predecessorInode),
               "transaction_predecessor_record_rejects_zero_identity_and_unbounded_path");
  suite.expect(prodigyPublishPreparedBundleInstall(completed, &failure) &&
                   prodigyPreparedBundleInstallPredecessorCurrent(
                       installRoot, predecessorStage, predecessorDevice, predecessorInode),
               "transaction_success_retains_exact_predecessor_until_retirement");
  String retainedPredecessorLink = {};
  retainedPredecessorLink.assign(predecessorStage);
  retainedPredecessorLink.append("/cleanup-sentinel-link"_ctv);
  struct stat retainedLinkMetadata = {};
  suite.expect(::lstat(retainedPredecessorLink.c_str(), &retainedLinkMetadata) == 0 &&
                   S_ISLNK(retainedLinkMetadata.st_mode),
               "transaction_retained_predecessor_contains_external_sentinel_symlink");
  struct stat publishedSuccessor = {}, retainedSuccessor = {};
  suite.expect(::lstat(installRootPath.c_str(), &publishedSuccessor) == 0 &&
                   uint64_t(publishedSuccessor.st_dev) == completed.stageDevice &&
                   uint64_t(publishedSuccessor.st_ino) == completed.stageInode,
               "transaction_success_publishes_exact_prepared_successor");
  suite.expect(!prodigyRetirePreparedBundleInstallPredecessor(
                   installRoot, predecessorStage, predecessorDevice, predecessorInode + 1, &failure) &&
                   prodigyPreparedBundleInstallPredecessorCurrent(
                       installRoot, predecessorStage, predecessorDevice, predecessorInode),
               "transaction_cleanup_identity_failure_preserves_predecessor_for_retry");
  suite.expect(prodigyRetirePreparedBundleInstallPredecessor(
                   installRoot, predecessorStage, predecessorDevice, predecessorInode, &failure) &&
                   !fileExists(predecessorStage) && ::lstat(installRootPath.c_str(), &retainedSuccessor) == 0 &&
                   retainedSuccessor.st_dev == publishedSuccessor.st_dev &&
                   retainedSuccessor.st_ino == publishedSuccessor.st_ino && fileExists(sentinelFile),
               "transaction_authenticated_retirement_removes_only_exact_predecessor");

  // Ordinary Brain exec retains exactly one predecessor across successor
  // startup. It is released only while a later update is being prepared,
  // after that running successor and the durable record are re-proved.
  ProdigyPreparedBundleInstall selfExec = {};
  suite.expect(prodigyPrepareSelfExecBundleInstall(bundlePath, installRoot,
                   bundleDigest, expectedRuntimeELFDigest, selfExec, &failure),
               "self_exec_transaction_prepares_durable_retirement_record");
  String privateRecordPath = {};
  privateRecordPath.assign(selfExec.stageRoot);
  privateRecordPath.append('/');
  privateRecordPath.append(prodigySelfExecBundleRetirementRecordName);
  struct stat privateRecord = {};
  suite.expect(::lstat(privateRecordPath.c_str(), &privateRecord) == 0 &&
                   S_ISREG(privateRecord.st_mode) && (privateRecord.st_mode & 0777) == 0600,
               "self_exec_record_is_private_regular_and_durable_before_publish");
  const String selfExecPredecessor = selfExec.stageRoot;
  suite.expect(prodigyPublishPreparedBundleInstall(selfExec, &failure),
               "self_exec_transaction_publishes_without_retiring_predecessor");
  String liveRecordPath = {};
  liveRecordPath.assign(installRoot);
  liveRecordPath.append('/');
  liveRecordPath.append(prodigySelfExecBundleRetirementRecordName);
  suite.expect(fileExists(selfExecPredecessor) && fileExists(liveRecordPath),
               "self_exec_success_retains_one_rollback_root_and_record");

  ProdigyPreparedBundleInstall overlapping = {};
  suite.expect(!prodigyPrepareSelfExecBundleInstall(bundlePath, installRoot,
                   bundleDigest, expectedRuntimeELFDigest, overlapping, &failure) &&
                   !overlapping.prepared && fileExists(selfExecPredecessor) && fileExists(liveRecordPath),
               "self_exec_second_transaction_refuses_unretired_predecessor");
  bool retiredPrior = false;
  suite.expect(!prodigyRetirePriorSelfExecBundleInstall(
                   installRoot, installPaths.bundlePath, retiredPrior, &failure) &&
                   !retiredPrior && fileExists(selfExecPredecessor) && fileExists(liveRecordPath),
               "self_exec_retirement_rejects_nonrunning_identity_without_deletion");
  suite.expect(prodigyRetirePriorSelfExecBundleInstall(
                   installRoot, installPaths.binaryPath, retiredPrior, &failure) &&
                   retiredPrior && !fileExists(selfExecPredecessor) && !fileExists(liveRecordPath),
               "self_exec_later_authority_retires_exact_predecessor_and_record");

  struct stat rollbackSource = {};
  suite.expect(::lstat(installRootPath.c_str(), &rollbackSource) == 0,
               "self_exec_failed_target_source_identity_captured");
  ProdigyPreparedBundleInstall failedExec = {};
  suite.expect(prodigyPrepareSelfExecBundleInstall(bundlePath, installRoot,
                   bundleDigest, expectedRuntimeELFDigest, failedExec, &failure) &&
                   prodigyPublishPreparedBundleInstall(failedExec, &failure),
               "self_exec_failed_target_publishes_reversible_successor");
  const String failedTargetStage = failedExec.stageRoot;
  suite.expect(prodigyRestorePreparedBundleInstall(failedExec, &failure),
               "self_exec_failed_target_restores_exact_source_root");
  struct stat restoredRollbackSource = {};
  suite.expect(::lstat(installRootPath.c_str(), &restoredRollbackSource) == 0 &&
                   restoredRollbackSource.st_dev == rollbackSource.st_dev &&
                   restoredRollbackSource.st_ino == rollbackSource.st_ino &&
                   !fileExists(liveRecordPath),
               "self_exec_failed_target_never_exposes_record_in_restored_source");
  suite.expect(prodigyDiscardPreparedBundleInstall(failedExec, &failure) &&
                   !fileExists(failedTargetStage),
               "self_exec_failed_target_discards_only_restored_successor_stage");
  (void)::unlink(sentinelFile.c_str());
  (void)::rmdir(sentinelRoot.c_str());
}

int main(int argc, char *argv[])
{
  // Read-only preflight through the same owner used by updateProdigy. This
  // branch neither creates fixtures nor contacts or configures a cluster.
  if (argc == 3 && strcmp(argv[1], "--approve") == 0)
  {
    String path, digest, failure;
    path.assign(argv[2]);
    bool approved = prodigyApproveBundleArtifact(path, digest, &failure);
    dprintf(STDOUT_FILENO, "bundle_approval passed=%d sha256=%s failure=%s\n",
            int(approved), digest.c_str(), failure.c_str());
    return approved ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  if (argc == 4 && strcmp(argv[1], "--install-transaction") == 0)
  {
    TestSuite suite;
    String bundlePath, installRoot, bundleDigest, failure;
    bundlePath.assign(argv[2]);
    installRoot.assign(argv[3]);
    if (!prodigyApproveBundleArtifact(bundlePath, bundleDigest, &failure) ||
        !prodigyInstallBundleToRoot(bundlePath, installRoot, &failure))
    {
      std::fprintf(stderr, "cannot prepare installer test fixture: %s\n", failure.c_str());
      return EXIT_FAILURE;
    }
    testProtectedBundleInstall(suite, bundlePath, bundleDigest, installRoot);
    std::fprintf(stderr, "Bundle install transaction failures=%d\n", suite.failed);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  TestSuite suite;

  String prodigyBinaryPath = PRODIGY_TEST_BINARY_DIR "/prodigy";
  String bundlePath = PRODIGY_TEST_BINARY_DIR;
  if (bundlePath.size() > 0 && bundlePath[bundlePath.size() - 1] != '/')
  {
    bundlePath.append('/');
  }
  bundlePath.append(prodigyBundleFilename());
  String bundleSHA256Path = {};
  prodigyResolveBundleSHA256Path(bundlePath, bundleSHA256Path);
  MachineCpuArchitecture currentArchitecture = prodigyCurrentBuildMachineArchitecture();

  std::string tempDirectoryTemplateTemplate = prodigyTestScratchTemplate("prodigy-bundle-artifact-unit-XXXXXX");
  char *tempDirectoryTemplate = tempDirectoryTemplateTemplate.data();
  char *tempDirectoryRaw = ::mkdtemp(tempDirectoryTemplate);
  suite.expect(tempDirectoryRaw != nullptr, "mkdtemp");
  if (suite.failed != 0)
  {
    return EXIT_FAILURE;
  }

  String tempDirectory = {};
  tempDirectory.assign(tempDirectoryRaw);
  testInstalledBundleDigestReuse(suite, tempDirectory);
  String failure = {};
  String resolvedBundlePath = {};
  suite.expect(prodigyResolveBuiltBundleArtifact(prodigyBinaryPath, resolvedBundlePath, &failure), "resolve_built_bundle_artifact");
  suite.expect(failure.size() == 0, "resolve_built_bundle_artifact_clears_failure");
  suite.expect(resolvedBundlePath == bundlePath, "resolve_built_bundle_artifact_path");
  suite.expect(prodigyResolveBundleArtifactInput(prodigyBinaryPath, currentArchitecture, resolvedBundlePath, &failure), "resolve_bundle_input_from_binary");
  suite.expect(failure.size() == 0, "resolve_bundle_input_from_binary_clears_failure");
  suite.expect(resolvedBundlePath == bundlePath, "resolve_bundle_input_from_binary_path");
  suite.expect(fileExists(bundlePath), "bundle_artifact_exists");
  suite.expect(fileExists(bundleSHA256Path), "bundle_sha256_sidecar_exists");

  String bundleDigest = {};
  suite.expect(prodigyComputeFileSHA256Hex(bundlePath, bundleDigest, &failure), "bundle_sha256");
  suite.expect(failure.size() == 0, "bundle_sha256_clears_failure");
  suite.expect(bundleDigest.size() == 64, "bundle_sha256_size");

  String expectedDigest = {};
  suite.expect(prodigyLoadBundleExpectedSHA256Hex(bundlePath, expectedDigest, &failure), "bundle_sha256_sidecar_loads");
  suite.expect(failure.size() == 0, "bundle_sha256_sidecar_loads_clears_failure");
  suite.expect(expectedDigest == bundleDigest, "bundle_sha256_sidecar_matches_bundle");

  String shaCommand = {};
  shaCommand.assign("sha256sum "_ctv);
  prodigyAppendShellSingleQuoted(shaCommand, bundlePath);
  String shaOutput = {};
  suite.expect(commandOutput(shaCommand, shaOutput), "bundle_sha256sum_command");
  trimTrailingWhitespace(shaOutput);

  String expectedDigestFromSha256sum = {};
  if (shaOutput.size() >= 64)
  {
    expectedDigestFromSha256sum.assign(shaOutput.substr(0, 64, Copy::yes));
  }
  suite.expect(expectedDigestFromSha256sum == bundleDigest, "bundle_sha256_matches_sha256sum");

  String approvedDigest = {};
  suite.expect(prodigyBundleMatchesExpectedSHA256Hex(bundlePath, bundleDigest, approvedDigest, &failure), "bundle_sha256_approval_accepts_match");
  suite.expect(failure.size() == 0, "bundle_sha256_approval_accepts_match_clears_failure");
  suite.expect(approvedDigest == bundleDigest, "bundle_sha256_approval_reports_actual_digest");

  String mismatchDigest = bundleDigest;
  mismatchDigest[0] = (mismatchDigest[0] == '0') ? '1' : '0';
  suite.expect(prodigyBundleMatchesExpectedSHA256Hex(bundlePath, mismatchDigest, approvedDigest, &failure) == false, "bundle_sha256_approval_rejects_mismatch");
  suite.expect(stringContains(failure, "mismatch"), "bundle_sha256_approval_rejects_with_mismatch_reason");

  String tarCommand = {};
  tarCommand.assign("tar --zstd -tf "_ctv);
  prodigyAppendShellSingleQuoted(tarCommand, bundlePath);
  String tarListing = {};
  suite.expect(commandOutput(tarCommand, tarListing), "list_bundle_artifact");
  suite.expect(stringContains(tarListing, "prodigy"), "bundle_contains_prodigy");
  suite.expect(stringContains(tarListing, "lib/"), "bundle_contains_lib_directory");
  suite.expect(stringContains(tarListing, "balancer.ebpf.o"), "bundle_contains_balancer_ebpf");
  suite.expect(stringContains(tarListing, "host.ingress.router.ebpf.o"), "bundle_contains_host_ingress_ebpf");
  suite.expect(stringContains(tarListing, "host.egress.router.ebpf.o"), "bundle_contains_host_egress_ebpf");
  suite.expect(stringContains(tarListing, "container.ingress.router.ebpf.o"), "bundle_contains_container_ingress_ebpf");
  suite.expect(stringContains(tarListing, "container.ingress.router.declared.ebpf.o"), "bundle_contains_declared_container_ingress_ebpf");
  suite.expect(stringContains(tarListing, "container.egress.router.ebpf.o"), "bundle_contains_container_egress_ebpf");
  suite.expect(stringContains(tarListing, "container.egress.router.declared.ebpf.o"), "bundle_contains_declared_container_egress_ebpf");
  suite.expect(stringContains(tarListing, "tunnel_to_nic.ebpf.o"), "bundle_contains_tunnel_to_nic_ebpf");
  suite.expect(stringContains(tarListing, "tools/fio"), "bundle_contains_fio_tool");
  suite.expect(stringContains(tarListing, "tools/iperf3"), "bundle_contains_iperf3_tool");
  suite.expect(stringContains(tarListing, "tools/sysbench"), "bundle_contains_sysbench_tool");
  suite.expect(stringContains(tarListing, "tools/lat_mem_rd"), "bundle_contains_lat_mem_rd_tool");
  suite.expect(stringContains(tarListing, "tools/bw_mem"), "bundle_contains_bw_mem_tool");
  suite.expect(stringContains(tarListing, "tools/speedtest"), "bundle_contains_speedtest_tool");
  suite.expect(stringOccurrences(tarListing, "./tools/mothership\n"_ctv) == 1,
               "bundle_contains_mothership_once");
  suite.expect(stringContains(tarListing, "mothership.virtual.datacenter.provider.sh") == false,
               "bundle_embeds_virtual_datacenter_provider_in_mothership");
  String resolverArtifactEntry = {};
  resolverArtifactEntry.assign("./containers/prodigy-dns-resolver."_ctv);
  resolverArtifactEntry.append(machineCpuArchitectureName(currentArchitecture));
  resolverArtifactEntry.append(".container.zst\n"_ctv);
  suite.expect(stringOccurrences(tarListing, resolverArtifactEntry) == 1,
               "bundle_contains_exact_dns_resolver_container_name_once");
  suite.expect(stringOccurrences(tarListing, "./containers/prodigy-dns-resolver."_ctv) == 1,
               "bundle_contains_only_one_dns_resolver_container");
  suite.expect(stringOccurrences(
                   tarListing,
                   "./containers/plans/prodigy-dns-resolver.deployment.plan.v1.json\n"_ctv) == 1,
               "bundle_contains_exact_dns_resolver_plan_name_once");
  suite.expect(stringOccurrences(
                   tarListing,
                   "./containers/plans/prodigy-dns-resolver"_ctv) == 1,
               "bundle_contains_only_one_dns_resolver_plan");
  suite.expect(stringContains(tarListing, "lib/libc.so.6") == false, "bundle_excludes_libc");
  suite.expect(stringContains(tarListing, "lib/libm.so.6") == false, "bundle_excludes_libm");
  suite.expect(stringContains(tarListing, "lib/libresolv.so.2") == false, "bundle_excludes_libresolv");
  suite.expect(stringContains(tarListing, "lib/ld-linux-x86-64.so.2") == false, "bundle_excludes_dynamic_loader");
  suite.expect(stringContains(tarListing, "lib/libstdc++.so.6") == false, "bundle_excludes_host_libstdcpp");
  suite.expect(stringContains(tarListing, "lib/libgcc_s.so.1") == false, "bundle_excludes_host_libgcc_s");

  String inspectDirectory = {};
  inspectDirectory.assign(tempDirectory);
  inspectDirectory.append("/inspect-bundle"_ctv);
  String inspectCommand = {};
  inspectCommand.assign("rm -rf "_ctv);
  prodigyAppendShellSingleQuoted(inspectCommand, inspectDirectory);
  inspectCommand.append(" && mkdir -p "_ctv);
  prodigyAppendShellSingleQuoted(inspectCommand, inspectDirectory);
  inspectCommand.append(" && tar --zstd -xf "_ctv);
  prodigyAppendShellSingleQuoted(inspectCommand, bundlePath);
  inspectCommand.append(" -C "_ctv);
  prodigyAppendShellSingleQuoted(inspectCommand, inspectDirectory);
  inspectCommand.append(" ./prodigy && file "_ctv);
  String bundleBinaryPath = {};
  bundleBinaryPath.assign(inspectDirectory);
  bundleBinaryPath.append("/prodigy"_ctv);
  prodigyAppendShellSingleQuoted(inspectCommand, bundleBinaryPath);
  String bundleFileOutput = {};
  suite.expect(commandOutput(inspectCommand, bundleFileOutput), "inspect_bundle_binary_architecture");
  if (currentArchitecture == MachineCpuArchitecture::x86_64)
  {
    suite.expect(stringContains(bundleFileOutput, "x86-64"), "bundle_binary_is_x86_64");
  }
  else if (currentArchitecture == MachineCpuArchitecture::aarch64)
  {
    suite.expect(stringContains(bundleFileOutput, "ARM aarch64"), "bundle_binary_is_aarch64");
  }
  else if (currentArchitecture == MachineCpuArchitecture::riscv64)
  {
    suite.expect(stringContains(bundleFileOutput, "RISC-V"), "bundle_binary_is_riscv64");
  }

  String originalHome = {};
  const char *oldHome = std::getenv("HOME");
  if (oldHome != nullptr)
  {
    originalHome.assign(oldHome);
  }
  String originalXdgDataHome = {};
  const char *oldXdgDataHome = std::getenv("XDG_DATA_HOME");
  if (oldXdgDataHome != nullptr)
  {
    originalXdgDataHome.assign(oldXdgDataHome);
  }

  String fakeHome = {};
  fakeHome.assign(tempDirectory);
  fakeHome.append("/home"_ctv);
  String fakeHomeText = {};
  fakeHomeText.assign(fakeHome);
  String fakeBundleHome = {};
  fakeBundleHome.assign(fakeHome);
  fakeBundleHome.append("/.local/share/prodigy"_ctv);
  String prepareInstalledCommand = {};
  prepareInstalledCommand.assign("mkdir -p "_ctv);
  prodigyAppendShellSingleQuoted(prepareInstalledCommand, fakeBundleHome);
  prepareInstalledCommand.append(" && cp "_ctv);
  prodigyAppendShellSingleQuoted(prepareInstalledCommand, bundlePath);
  prepareInstalledCommand.append(" "_ctv);
  String installedBundlePath = {};
  prodigyResolveBundlePathForDirectory(fakeBundleHome, currentArchitecture, installedBundlePath);
  prodigyAppendShellSingleQuoted(prepareInstalledCommand, installedBundlePath);
  prepareInstalledCommand.append(" && cp "_ctv);
  prodigyAppendShellSingleQuoted(prepareInstalledCommand, bundleSHA256Path);
  String installedBundleSHA256Path = {};
  prodigyResolveBundleSHA256Path(installedBundlePath, installedBundleSHA256Path);
  prepareInstalledCommand.append(" "_ctv);
  prodigyAppendShellSingleQuoted(prepareInstalledCommand, installedBundleSHA256Path);
  suite.expect(prodigyRunLocalShellCommand(prepareInstalledCommand, &failure), "prepare_installed_bundle_home");
  suite.expect(failure.size() == 0, "prepare_installed_bundle_home_clears_failure");

  String colocatedBundle, fakeExecutable, registrationDigest;
  prodigyResolveInstalledBundlePathForRoot(fakeBundleHome, colocatedBundle);
  std::filesystem::copy_file(bundlePath.c_str(), colocatedBundle.c_str(), std::filesystem::copy_options::overwrite_existing);
  fakeExecutable = fakeBundleHome; fakeExecutable.append("/prodigy"_ctv);
  suite.expect(prodigyResolveInstalledBundleDigestForExecutable(fakeExecutable, registrationDigest) &&
               registrationDigest == bundleDigest, "registration_digest_uses_actual_install_root");
  suite.expect(!prodigyResolveInstalledBundleDigestForExecutable(""_ctv, registrationDigest) &&
               registrationDigest.empty(), "registration_digest_empty_executable_clears_stale_digest");

  suite.expect(setenv("HOME", fakeHomeText.c_str(), 1) == 0, "set_fake_home");
  suite.expect(unsetenv("XDG_DATA_HOME") == 0, "unset_xdg_data_home");

  String resolvedInstalledBundlePath = {};
  suite.expect(prodigyResolveInstalledBundleArtifact(currentArchitecture, resolvedInstalledBundlePath, &failure), "resolve_installed_bundle_artifact");
  suite.expect(failure.size() == 0, "resolve_installed_bundle_artifact_clears_failure");
  suite.expect(resolvedInstalledBundlePath == installedBundlePath, "resolve_installed_bundle_artifact_path");

  String approvedInstalledDigest = {};
  String approvedInstalledBundlePath = {};
  suite.expect(prodigyResolveInstalledApprovedBundleArtifact(currentArchitecture, approvedInstalledBundlePath, approvedInstalledDigest, &failure), "resolve_installed_approved_bundle_artifact");
  suite.expect(failure.size() == 0, "resolve_installed_approved_bundle_artifact_clears_failure");
  suite.expect(approvedInstalledBundlePath == installedBundlePath, "resolve_installed_approved_bundle_artifact_path");
  suite.expect(approvedInstalledDigest == bundleDigest, "resolve_installed_approved_bundle_artifact_digest");

  String installedExpectedDigest = {};
  suite.expect(prodigyLoadBundleExpectedSHA256Hex(resolvedInstalledBundlePath, installedExpectedDigest, &failure), "load_installed_bundle_sha256_sidecar");
  suite.expect(failure.size() == 0, "load_installed_bundle_sha256_sidecar_clears_failure");
  suite.expect(installedExpectedDigest == bundleDigest, "installed_bundle_sha256_sidecar_matches_bundle");

  if (oldHome != nullptr)
  {
    String originalHomeText = {};
    originalHomeText.assign(originalHome);
    suite.expect(setenv("HOME", originalHomeText.c_str(), 1) == 0, "restore_home");
  }
  else
  {
    suite.expect(unsetenv("HOME") == 0, "unset_home");
  }

  if (oldXdgDataHome != nullptr)
  {
    String originalXdgDataHomeText = {};
    originalXdgDataHomeText.assign(originalXdgDataHome);
    suite.expect(setenv("XDG_DATA_HOME", originalXdgDataHomeText.c_str(), 1) == 0, "restore_xdg_data_home");
  }
  else
  {
    suite.expect(unsetenv("XDG_DATA_HOME") == 0, "leave_xdg_data_home_unset");
  }

  String installRoot = {};
  installRoot.assign(tempDirectory);
  installRoot.append("/installed-root"_ctv);
  suite.expect(prodigyInstallBundleToRoot(bundlePath, installRoot, &failure), "install_bundle_to_root");
  suite.expect(failure.size() == 0, "install_bundle_to_root_clears_failure");

  // A failed filesystem barrier must not publish the extracted runtime or
  // acknowledge installation. Exercise the real installer with a failing sync.
  String syncDirectory = tempDirectory;
  syncDirectory.append("/failing-sync"_ctv);
  std::filesystem::create_directory(syncDirectory.c_str());
  String syncExecutable = syncDirectory;
  syncExecutable.append("/sync"_ctv);
  FILE *syncScript = std::fopen(syncExecutable.c_str(), "w");
  suite.expect(syncScript != nullptr, "install_sync_failure_fixture_open");
  if (syncScript != nullptr)
  {
    std::fputs("#!/bin/sh\nexit 17\n", syncScript);
    std::fclose(syncScript);
    suite.expect(::chmod(syncExecutable.c_str(), 0755) == 0, "install_sync_failure_fixture_executable");
    String previousPath = {};
    const char *pathValue = std::getenv("PATH");
    if (pathValue != nullptr) previousPath.assign(pathValue);
    String failingPath = syncDirectory;
    failingPath.append(":/usr/bin:/bin"_ctv);
    suite.expect(::setenv("PATH", failingPath.c_str(), 1) == 0, "install_sync_failure_path");
    String rejectedRoot = tempDirectory;
    rejectedRoot.append("/rejected-runtime"_ctv);
    suite.expect(prodigyInstallBundleToRoot(bundlePath, rejectedRoot, &failure) == false,
                 "install_sync_failure_rejects_success");
    suite.expect(fileExists(rejectedRoot) == false, "install_sync_failure_does_not_publish_root");
    if (pathValue != nullptr) ::setenv("PATH", previousPath.c_str(), 1);
    else ::unsetenv("PATH");
  }

  String installCommand = {};
  prodigyBuildBundleInstallCommand(bundlePath, installRoot, installCommand);
  String durableRename = {};
  durableRename.assign("; sync -f "_ctv);
  prodigyAppendShellSingleQuoted(durableRename, tempDirectory);
  durableRename.append("; rm -rf "_ctv);
  suite.expect(stringContains(installCommand, durableRename.c_str()), "install_syncs_parent_before_retiring_previous");

  ProdigyInstallRootPaths installPaths = {};
  prodigyBuildInstallRootPaths(installRoot, installPaths);
  suite.expect(fileExists(installPaths.binaryPath), "installed_bundle_binary_exists");
  suite.expect(fileExists(installPaths.libraryDirectory), "installed_bundle_lib_directory_exists");
  suite.expect(fileExists(installPaths.toolsDirectory), "installed_bundle_tools_directory_exists");
  suite.expect(fileExists(installPaths.bundlePath), "installed_bundle_bundle_exists");
  suite.expect(fileExists(installPaths.bundleSHA256Path), "installed_bundle_sha256_sidecar_exists");
  String installedBundleExpectedDigest = {};
  suite.expect(prodigyLoadBundleExpectedSHA256Hex(installPaths.bundlePath, installedBundleExpectedDigest, &failure),
               "installed_bundle_sha256_sidecar_readable");
  suite.expect(failure.size() == 0, "installed_bundle_sha256_sidecar_read_clears_failure");
  suite.expect(installedBundleExpectedDigest == bundleDigest, "installed_bundle_sha256_sidecar_matches_bundle");

  testProtectedBundleInstall(suite, bundlePath, bundleDigest, installRoot);

  // A failed durability barrier must leave the predecessor runnable.  This
  // exercises the generated installer with a real failing `sync -f`, rather
  // than checking its rendered shell text.
  String durabilityFailureRoot = {};
  durabilityFailureRoot.assign(tempDirectory);
  durabilityFailureRoot.append("/durability-failure-installed-root"_ctv);
  String durabilityFailureBinary = {};
  durabilityFailureBinary.assign(durabilityFailureRoot);
  durabilityFailureBinary.append("/prodigy"_ctv);
  std::error_code durabilityDirectoryError = {};
  suite.expect(std::filesystem::create_directories(std::filesystem::path(durabilityFailureRoot.c_str()), durabilityDirectoryError) &&
                   durabilityDirectoryError.value() == 0,
               "durability_failure_installer_predecessor_directory_created");
  suite.expect(Filesystem::openWriteAtClose(-1, durabilityFailureBinary, "predecessor-runtime"_ctv) == 19,
               "durability_failure_installer_predecessor_written");

  String fakeSyncDirectory = {};
  fakeSyncDirectory.assign(tempDirectory);
  fakeSyncDirectory.append("/failing-sync-bin"_ctv);
  std::error_code fakeSyncDirectoryError = {};
  suite.expect(std::filesystem::create_directories(std::filesystem::path(fakeSyncDirectory.c_str()), fakeSyncDirectoryError) &&
                   fakeSyncDirectoryError.value() == 0,
               "durability_failure_installer_sync_directory_created");
  String fakeSyncPath = {};
  fakeSyncPath.assign(fakeSyncDirectory);
  fakeSyncPath.append("/sync"_ctv);
  suite.expect(Filesystem::openWriteAtClose(-1, fakeSyncPath, "#!/bin/sh\nexit 73\n"_ctv) == 18 &&
                   ::chmod(fakeSyncPath.c_str(), 0700) == 0,
               "durability_failure_installer_sync_failure_hook_ready");
  String originalPath = {};
  const char *oldPath = std::getenv("PATH");
  if (oldPath != nullptr)
  {
    originalPath.assign(oldPath);
  }
  String failingPath = {};
  failingPath.assign(fakeSyncDirectory);
  failingPath.append(':');
  failingPath.append(originalPath);
  String durabilityFailureCommand = {};
  durabilityFailureCommand.assign("PATH="_ctv);
  prodigyAppendShellSingleQuoted(durabilityFailureCommand, failingPath);
  durabilityFailureCommand.append("; export PATH; "_ctv);
  String generatedInstaller = {};
  prodigyBuildBundleInstallCommand(bundlePath, durabilityFailureRoot, generatedInstaller);
  durabilityFailureCommand.append(generatedInstaller);
  suite.expect(prodigyRunLocalShellCommand(durabilityFailureCommand, &failure) == false,
               "durability_failure_installer_rejects_unsynced_successor");
  suite.expect(stringContains(failure, "local command failed"),
               "durability_failure_installer_reports_sync_failure");
  String predecessorBytes = {};
  Filesystem::openReadAtClose(-1, durabilityFailureBinary, predecessorBytes);
  suite.expect(predecessorBytes == "predecessor-runtime"_ctv,
               "durability_failure_installer_preserves_predecessor");

  // A reset between the installer's two renames leaves ROOT.prev and no ROOT.
  // The next start, or the next install, must restore the last good copy
  // instead of failing forever or deleting it.
  {
    String crashRoot = {};
    crashRoot.assign(tempDirectory);
    crashRoot.append("/crashed-swap-root"_ctv);
    ProdigyInstallRootPaths crashPaths = {};
    prodigyBuildInstallRootPaths(crashRoot, crashPaths);
    auto stageCrashedSwap = [&]() -> bool {
      std::error_code error = {};
      std::filesystem::remove_all(std::filesystem::path(crashRoot.c_str()), error);
      std::filesystem::remove_all(std::filesystem::path(crashPaths.installRootPrevious.c_str()), error);
      String previousBinary = crashPaths.installRootPrevious;
      previousBinary.append("/prodigy"_ctv);
      return std::filesystem::create_directories(std::filesystem::path(crashPaths.installRootPrevious.c_str()), error) &&
             Filesystem::openWriteAtClose(-1, previousBinary, "predecessor-runtime"_ctv) == 19;
    };

    suite.expect(stageCrashedSwap(), "crashed_swap_fixture_staged");
    String recovery = {};
    recovery.assign("set -eu; "_ctv);
    prodigyAppendInstallRootRecoveryCommand(crashRoot, recovery);
    String recoveredBytes = {};
    bool recoveryRan = prodigyRunLocalShellCommand(recovery, &failure);
    if (recoveryRan)
    {
      Filesystem::openReadAtClose(-1, crashPaths.binaryPath, recoveredBytes);
    }
    suite.expect(recoveryRan && recoveredBytes == "predecessor-runtime"_ctv &&
                     fileExists(crashPaths.installRootPrevious) == false,
                 "crashed_swap_recovery_restores_previous_root");
    suite.expect(prodigyRunLocalShellCommand(recovery, &failure) && fileExists(crashPaths.binaryPath),
                 "crashed_swap_recovery_is_idempotent_with_live_root");

    // The installer must restore before it clears ROOT.prev: a failing
    // durability barrier stops it after the restore, and the predecessor must
    // still be the live root.
    suite.expect(stageCrashedSwap(), "crashed_swap_installer_fixture_staged");
    String crashInstaller = {};
    crashInstaller.assign("PATH="_ctv);
    prodigyAppendShellSingleQuoted(crashInstaller, failingPath);
    crashInstaller.append("; export PATH; "_ctv);
    String generatedCrashInstaller = {};
    prodigyBuildBundleInstallCommand(bundlePath, crashRoot, generatedCrashInstaller);
    crashInstaller.append(generatedCrashInstaller);
    suite.expect(prodigyRunLocalShellCommand(crashInstaller, &failure) == false,
                 "crashed_swap_installer_stops_at_failing_barrier");
    recoveredBytes.clear();
    Filesystem::openReadAtClose(-1, crashPaths.binaryPath, recoveredBytes);
    suite.expect(recoveredBytes == "predecessor-runtime"_ctv,
                 "crashed_swap_installer_restores_previous_before_clearing_it");

    suite.expect(stageCrashedSwap(), "crashed_swap_full_install_fixture_staged");
    suite.expect(prodigyInstallBundleToRoot(bundlePath, crashRoot, &failure) && fileExists(crashPaths.binaryPath) &&
                     fileExists(crashPaths.installRootPrevious) == false,
                 "crashed_swap_install_publishes_replacement");

  }

  String bundleBytes = {};
  Filesystem::openReadAtClose(-1, bundlePath, bundleBytes);
  suite.expect(bundleBytes.empty() == false, "bundle_bytes_available_for_normal_stage");

  String stagedBundlePath = {};
  stagedBundlePath.assign(tempDirectory);
  stagedBundlePath.append("/normal-stage.bundle.tar.zst"_ctv);
  String stagedDigest = {};
  suite.expect(prodigyStageBundleWithExpectedSHA256(
                   stagedBundlePath, bundleBytes, bundleDigest, stagedDigest, &failure),
               "normal_stage_bundle_with_verified_sha256_sidecar");
  suite.expect(failure.size() == 0, "normal_stage_bundle_clears_failure");
  suite.expect(stagedDigest == bundleDigest, "normal_stage_bundle_reports_verified_digest");
  String stagedExpectedDigest = {};
  suite.expect(prodigyLoadBundleExpectedSHA256Hex(stagedBundlePath, stagedExpectedDigest, &failure),
               "normal_stage_bundle_sidecar_readable");
  suite.expect(failure.size() == 0, "normal_stage_bundle_sidecar_clears_failure");
  suite.expect(stagedExpectedDigest == bundleDigest, "normal_stage_bundle_sidecar_matches_verified_digest");

  String preparedBundlePath = {};
  preparedBundlePath.assign(tempDirectory);
  preparedBundlePath.append("/prepared-stage.bundle.tar.zst"_ctv);
  ProdigyPreparedBundleArtifact preparedBundle = {};
  suite.expect(prodigyPrepareBundleArtifact(preparedBundle, preparedBundlePath, bundleBytes, bundleDigest, &failure),
               "prepared_bundle_stage_is_verified");
  suite.expect(preparedBundle.prepared && preparedBundle.published == false &&
                   preparedBundle.stageBundlePath != preparedBundle.bundlePath &&
                   fileExists(preparedBundle.stageBundlePath) && fileExists(preparedBundle.stageSHA256Path),
               "prepared_bundle_uses_private_bundle_and_sidecar_stages");
  suite.expect(prodigyPublishPreparedBundleArtifact(preparedBundle, &failure),
               "prepared_bundle_publishes_verified_stages");
  suite.expect(prodigyFsyncPublishedBundleArtifact(preparedBundle, &failure),
               "prepared_bundle_publication_parent_is_durable");
  suite.expect(preparedBundle.published && fileExists(preparedBundle.bundlePath) && fileExists(preparedBundle.sha256Path),
               "prepared_bundle_publish_exposes_bundle_and_sidecar");
  String publishedPreparedDigest = {};
  suite.expect(prodigyLoadBundleExpectedSHA256Hex(preparedBundle.bundlePath, publishedPreparedDigest, &failure) &&
                   publishedPreparedDigest == bundleDigest,
               "prepared_bundle_published_sidecar_matches_digest");
  String preparedReplacementPath = {};
  preparedReplacementPath.assign(tempDirectory);
  preparedReplacementPath.append("/prepared-bundle-replacement"_ctv);
  std::error_code preparedReplacementCopyError = {};
  suite.expect(std::filesystem::copy_file(
                   std::filesystem::path(preparedBundle.bundlePath.c_str()),
                   std::filesystem::path(preparedReplacementPath.c_str()),
                   std::filesystem::copy_options::none,
                   preparedReplacementCopyError) && preparedReplacementCopyError.value() == 0,
               "prepared_bundle_independent_replacement_is_created");
  struct stat preparedReplacementMetadata = {};
  suite.expect(::stat(preparedReplacementPath.c_str(), &preparedReplacementMetadata) == 0 &&
                   (preparedReplacementMetadata.st_dev != preparedBundle.publishedBundleDevice ||
                    preparedReplacementMetadata.st_ino != preparedBundle.publishedBundleInode) &&
                   ::rename(preparedReplacementPath.c_str(), preparedBundle.bundlePath.c_str()) == 0,
               "prepared_bundle_published_target_is_replaced_before_stale_cleanup");
  prodigyDiscardPreparedBundleArtifact(preparedBundle);
  struct stat survivingPreparedReplacementMetadata = {};
  suite.expect(::stat(preparedBundlePath.c_str(), &survivingPreparedReplacementMetadata) == 0 &&
                   survivingPreparedReplacementMetadata.st_dev == preparedReplacementMetadata.st_dev &&
                   survivingPreparedReplacementMetadata.st_ino == preparedReplacementMetadata.st_ino,
               "prepared_bundle_cleanup_does_not_delete_replacement");

  // Successful request destruction must release its identity pins without
  // deleting the accepted artifact. Move ownership must not duplicate pins.
  String acceptedPath = {};
  acceptedPath.assign(tempDirectory);
  acceptedPath.append("/accepted.bundle.tar.zst"_ctv);
  int acceptedBundleFD = -1, acceptedSHA256FD = -1;
  {
    ProdigyPreparedBundleArtifact accepted = {};
    suite.expect(prodigyPrepareBundleArtifact(accepted, acceptedPath, bundleBytes, bundleDigest, &failure) &&
                     prodigyPublishPreparedBundleArtifact(accepted, &failure) &&
                     prodigyFsyncPublishedBundleArtifact(accepted, &failure),
                 "prepared_bundle_success_pins_published_pair");
    acceptedBundleFD = accepted.stageBundleFD;
    acceptedSHA256FD = accepted.stageSHA256FD;
    ProdigyPreparedBundleArtifact moved = std::move(accepted);
    suite.expect(int(accepted.stageBundleFD) == -1 && int(accepted.stageSHA256FD) == -1 &&
                     int(moved.stageBundleFD) == acceptedBundleFD && int(moved.stageSHA256FD) == acceptedSHA256FD,
                 "prepared_bundle_move_transfers_identity_pin_ownership");
  }
  errno = 0;
  const bool bundleClosed = acceptedBundleFD >= 0 && ::fcntl(acceptedBundleFD, F_GETFD) == -1 && errno == EBADF;
  errno = 0;
  const bool sidecarClosed = acceptedSHA256FD >= 0 && ::fcntl(acceptedSHA256FD, F_GETFD) == -1 && errno == EBADF;
  suite.expect(bundleClosed && sidecarClosed && fileExists(acceptedPath),
               "prepared_bundle_success_destruction_releases_pins_and_preserves_accepted_bundle");

  // Production's default staged path is a `_ctv` read-only String. Exercise
  // both literal-equivalent capacity and a view with no spare terminator byte.
  // Each uses a task-owned target and must materialize the borrowed paths.
  for (const bool terminatedView : {false, true})
  {
    String readOnlyPreparedBundleBacking = {};
    readOnlyPreparedBundleBacking.assign(tempDirectory);
    if (terminatedView)
      readOnlyPreparedBundleBacking.append("/literal-prepared-stage.bundle.tar.zst"_ctv);
    else
      readOnlyPreparedBundleBacking.append("/view-prepared-stage.bundle.tar.zst"_ctv);
    String readOnlyPreparedBundlePath = {};
    if (terminatedView)
      readOnlyPreparedBundlePath.setInvariant(readOnlyPreparedBundleBacking.c_str(),
                                             readOnlyPreparedBundleBacking.size() + 1,
                                             readOnlyPreparedBundleBacking.size());
    else
      readOnlyPreparedBundlePath = String(
          std::string_view(readOnlyPreparedBundleBacking.c_str(),
                           readOnlyPreparedBundleBacking.size()), Copy::no);
    String readOnlyPreparedBundleSourceSnapshot = {};
    readOnlyPreparedBundleSourceSnapshot.assign(readOnlyPreparedBundlePath);
    ProdigyPreparedBundleArtifact readOnlyPreparedBundle = {};
    failure.clear();
    suite.expect(prodigyPrepareBundleArtifact(
                     readOnlyPreparedBundle, readOnlyPreparedBundlePath, bundleBytes, bundleDigest, &failure),
                 "readonly_prepared_bundle_stage_is_verified");
    suite.expect(readOnlyPreparedBundlePath == readOnlyPreparedBundleSourceSnapshot,
                 "readonly_prepared_bundle_preserves_source_path");
    suite.expect(readOnlyPreparedBundle.prepared &&
                     readOnlyPreparedBundle.stageBundlePath != readOnlyPreparedBundlePath &&
                     stringContains(readOnlyPreparedBundle.stageBundlePath, ".incoming.") &&
                     fileExists(readOnlyPreparedBundle.stageBundlePath) &&
                     fileExists(readOnlyPreparedBundle.stageSHA256Path),
                 "readonly_prepared_bundle_materializes_unique_owned_stage");
    suite.expect(prodigyPublishPreparedBundleArtifact(readOnlyPreparedBundle, &failure),
                 "readonly_prepared_bundle_publishes_verified_stage");
    suite.expect(prodigyFsyncPublishedBundleArtifact(readOnlyPreparedBundle, &failure),
                 "readonly_prepared_bundle_publication_is_durable");
    String readOnlyPublishedDigest = {};
    suite.expect(prodigyLoadBundleExpectedSHA256Hex(
                     readOnlyPreparedBundle.bundlePath, readOnlyPublishedDigest, &failure) &&
                     readOnlyPublishedDigest == bundleDigest,
                 "readonly_prepared_bundle_published_sidecar_matches_digest");
    String readOnlyPublishedBundlePath = {};
    String readOnlyPublishedSHA256Path = {};
    String readOnlyStageBundlePath = {};
    String readOnlyStageSHA256Path = {};
    readOnlyPublishedBundlePath.assign(readOnlyPreparedBundle.bundlePath);
    readOnlyPublishedSHA256Path.assign(readOnlyPreparedBundle.sha256Path);
    readOnlyStageBundlePath.assign(readOnlyPreparedBundle.stageBundlePath);
    readOnlyStageSHA256Path.assign(readOnlyPreparedBundle.stageSHA256Path);
    prodigyDiscardPreparedBundleArtifact(readOnlyPreparedBundle);
    suite.expect(fileExists(readOnlyPublishedBundlePath) == false &&
                     fileExists(readOnlyPublishedSHA256Path) == false &&
                     fileExists(readOnlyStageBundlePath) == false &&
                     fileExists(readOnlyStageSHA256Path) == false,
                 "readonly_prepared_bundle_cleanup_removes_owned_publication_and_stage");
  }

  // The two renames are deliberately not a pair-atomic operation. Make the
  // second target a directory so the first rename succeeds and the sidecar
  // rename fails, then ensure cleanup owns and removes that first final inode.
  String partialPublicationBundlePath = {};
  partialPublicationBundlePath.assign(tempDirectory);
  partialPublicationBundlePath.append("/partial-publication.bundle.tar.zst"_ctv);
  ProdigyPreparedBundleArtifact partialPublication = {};
  failure.clear();
  suite.expect(prodigyPrepareBundleArtifact(
                   partialPublication, partialPublicationBundlePath, bundleBytes, bundleDigest, &failure),
               "partial_publication_stage_is_verified");
  String partialPublicationFinalBundlePath = {};
  String partialPublicationFinalSHA256Path = {};
  String partialPublicationStageSHA256Path = {};
  partialPublicationFinalBundlePath.assign(partialPublication.bundlePath);
  partialPublicationFinalSHA256Path.assign(partialPublication.sha256Path);
  partialPublicationStageSHA256Path.assign(partialPublication.stageSHA256Path);
  std::error_code partialPublicationDirectoryError = {};
  suite.expect(std::filesystem::create_directory(
                   std::filesystem::path(partialPublicationFinalSHA256Path.c_str()), partialPublicationDirectoryError) &&
                   partialPublicationDirectoryError.value() == 0,
               "partial_publication_sidecar_target_is_directory");
  failure.clear();
  suite.expect(prodigyPublishPreparedBundleArtifact(partialPublication, &failure) == false &&
                   partialPublication.bundlePublished && partialPublication.sha256Published == false &&
                   partialPublication.published == false,
               "partial_publication_records_first_final_inode_before_sidecar_failure");
  prodigyDiscardPreparedBundleArtifact(partialPublication);
  suite.expect(fileExists(partialPublicationFinalBundlePath) == false &&
                   fileExists(partialPublicationStageSHA256Path) == false,
               "partial_publication_cleanup_removes_only_first_published_inode_and_stage");
  struct stat partialPublicationSidecarDirectory = {};
  suite.expect(::stat(partialPublicationFinalSHA256Path.c_str(), &partialPublicationSidecarDirectory) == 0 &&
                   S_ISDIR(partialPublicationSidecarDirectory.st_mode),
               "partial_publication_cleanup_preserves_unowned_sidecar_target");
  suite.expect(::rmdir(partialPublicationFinalSHA256Path.c_str()) == 0,
               "partial_publication_sidecar_target_cleanup");

  // A concurrent owner may replace the first final path before stale cleanup.
  // The recorded inode must prevent this request from unlinking that replacement.
  String replacedPartialPublicationBundlePath = {};
  replacedPartialPublicationBundlePath.assign(tempDirectory);
  replacedPartialPublicationBundlePath.append("/partial-publication-replaced.bundle.tar.zst"_ctv);
  ProdigyPreparedBundleArtifact replacedPartialPublication = {};
  failure.clear();
  suite.expect(prodigyPrepareBundleArtifact(
                   replacedPartialPublication, replacedPartialPublicationBundlePath, bundleBytes, bundleDigest, &failure),
               "partial_publication_replacement_stage_is_verified");
  String replacedFinalBundlePath = {};
  String replacedFinalSHA256Path = {};
  String replacedStageSHA256Path = {};
  replacedFinalBundlePath.assign(replacedPartialPublication.bundlePath);
  replacedFinalSHA256Path.assign(replacedPartialPublication.sha256Path);
  replacedStageSHA256Path.assign(replacedPartialPublication.stageSHA256Path);
  std::error_code replacedSidecarDirectoryError = {};
  suite.expect(std::filesystem::create_directory(
                   std::filesystem::path(replacedFinalSHA256Path.c_str()), replacedSidecarDirectoryError) &&
                   replacedSidecarDirectoryError.value() == 0,
               "partial_publication_replacement_sidecar_target_is_directory");
  failure.clear();
  suite.expect(prodigyPublishPreparedBundleArtifact(replacedPartialPublication, &failure) == false &&
                   replacedPartialPublication.bundlePublished && replacedPartialPublication.sha256Published == false,
               "partial_publication_replacement_records_first_final_inode");
  String independentReplacementPath = {};
  independentReplacementPath.assign(tempDirectory);
  independentReplacementPath.append("/independent-bundle-replacement"_ctv);
  std::error_code independentReplacementCopyError = {};
  suite.expect(std::filesystem::copy_file(
                   std::filesystem::path(replacedFinalBundlePath.c_str()),
                   std::filesystem::path(independentReplacementPath.c_str()),
                   std::filesystem::copy_options::none,
                   independentReplacementCopyError) && independentReplacementCopyError.value() == 0,
               "partial_publication_independent_replacement_is_created");
  struct stat independentReplacementMetadata = {};
  suite.expect(::stat(independentReplacementPath.c_str(), &independentReplacementMetadata) == 0 &&
                   (independentReplacementMetadata.st_dev != replacedPartialPublication.publishedBundleDevice ||
                    independentReplacementMetadata.st_ino != replacedPartialPublication.publishedBundleInode),
               "partial_publication_independent_replacement_has_distinct_inode");
  suite.expect(::rename(independentReplacementPath.c_str(), replacedFinalBundlePath.c_str()) == 0,
               "partial_publication_independent_replacement_is_published");
  prodigyDiscardPreparedBundleArtifact(replacedPartialPublication);
  struct stat survivingReplacementMetadata = {};
  suite.expect(::stat(replacedFinalBundlePath.c_str(), &survivingReplacementMetadata) == 0 &&
                   survivingReplacementMetadata.st_dev == independentReplacementMetadata.st_dev &&
                   survivingReplacementMetadata.st_ino == independentReplacementMetadata.st_ino &&
                   fileExists(replacedStageSHA256Path) == false,
               "partial_publication_cleanup_preserves_independently_replaced_final_inode");
  suite.expect(::rmdir(replacedFinalSHA256Path.c_str()) == 0,
               "partial_publication_replacement_sidecar_target_cleanup");

  String competingBundlePath = {};
  competingBundlePath.assign(tempDirectory);
  competingBundlePath.append("/competing-stage.bundle.tar.zst"_ctv);
  ProdigyPreparedBundleArtifact competingBundle = {};
  suite.expect(prodigyPrepareBundleArtifact(competingBundle, competingBundlePath, bundleBytes, bundleDigest, &failure),
               "prepared_bundle_competing_stage_is_verified");
  String competingReplacementPath = {};
  competingReplacementPath.assign(tempDirectory);
  competingReplacementPath.append("/competing-stage-replacement"_ctv);
  std::error_code competingReplacementCopyError = {};
  suite.expect(std::filesystem::copy_file(
                   std::filesystem::path(competingBundle.stageBundlePath.c_str()),
                   std::filesystem::path(competingReplacementPath.c_str()),
                   std::filesystem::copy_options::none,
                   competingReplacementCopyError) && competingReplacementCopyError.value() == 0,
               "prepared_bundle_competing_replacement_is_created");
  struct stat competingReplacementMetadata = {};
  suite.expect(::stat(competingReplacementPath.c_str(), &competingReplacementMetadata) == 0 &&
                   (competingReplacementMetadata.st_dev != competingBundle.stageBundleDevice ||
                    competingReplacementMetadata.st_ino != competingBundle.stageBundleInode) &&
                   ::rename(competingReplacementPath.c_str(), competingBundle.stageBundlePath.c_str()) == 0,
               "prepared_bundle_competing_stage_replaces_inode");
  suite.expect(prodigyPublishPreparedBundleArtifact(competingBundle, &failure) == false,
               "prepared_bundle_rejects_replaced_stage_inode");
  String competingStagePath = {};
  competingStagePath.assign(competingBundle.stageBundlePath);
  prodigyDiscardPreparedBundleArtifact(competingBundle);
  struct stat survivingCompetingReplacementMetadata = {};
  suite.expect(::stat(competingStagePath.c_str(), &survivingCompetingReplacementMetadata) == 0 &&
                   survivingCompetingReplacementMetadata.st_dev == competingReplacementMetadata.st_dev &&
                   survivingCompetingReplacementMetadata.st_ino == competingReplacementMetadata.st_ino,
               "prepared_bundle_cleanup_preserves_competing_replacement");

  String stagedInstallRoot = {};
  stagedInstallRoot.assign(tempDirectory);
  stagedInstallRoot.append("/normal-stage-installed-root"_ctv);
  suite.expect(prodigyInstallBundleToRoot(stagedBundlePath, stagedInstallRoot, &failure),
               "normal_stage_then_install_bundle");
  suite.expect(failure.size() == 0, "normal_stage_then_install_clears_failure");
  ProdigyInstallRootPaths stagedInstallPaths = {};
  prodigyBuildInstallRootPaths(stagedInstallRoot, stagedInstallPaths);
  String stagedInstalledDigest = {};
  suite.expect(prodigyLoadBundleExpectedSHA256Hex(stagedInstallPaths.bundlePath, stagedInstalledDigest, &failure),
               "normal_stage_install_sidecar_readable");
  suite.expect(failure.size() == 0, "normal_stage_install_sidecar_clears_failure");
  suite.expect(stagedInstalledDigest == bundleDigest, "normal_stage_install_sidecar_matches_verified_digest");

  String mismatchedStagePath = {};
  mismatchedStagePath.assign(tempDirectory);
  mismatchedStagePath.append("/mismatched-stage.bundle.tar.zst"_ctv);
  String mismatchedDigest = bundleDigest;
  mismatchedDigest[0] = mismatchedDigest[0] == '0' ? '1' : '0';
  String mismatchedActualDigest = {};
  suite.expect(prodigyStageBundleWithExpectedSHA256(
                   mismatchedStagePath, bundleBytes, mismatchedDigest, mismatchedActualDigest, &failure) == false,
               "normal_stage_rejects_digest_mismatch");
  suite.expect(stringContains(failure, "mismatch"), "normal_stage_mismatch_reports_reason");
  String mismatchedSidecarPath = {};
  prodigyResolveBundleSHA256Path(mismatchedStagePath, mismatchedSidecarPath);
  suite.expect(fileExists(mismatchedSidecarPath) == false, "normal_stage_mismatch_does_not_publish_sidecar");
  String mismatchedSidecarContent = {};
  mismatchedSidecarContent.assign(mismatchedDigest);
  mismatchedSidecarContent.append('\n');
  suite.expect(Filesystem::openWriteAtClose(-1, mismatchedSidecarPath, mismatchedSidecarContent) == int(mismatchedSidecarContent.size()),
               "mismatched_sidecar_written_for_install_rejection");
  String mismatchedInstallRoot = {};
  mismatchedInstallRoot.assign(tempDirectory);
  mismatchedInstallRoot.append("/mismatched-sidecar-installed-root"_ctv);
  suite.expect(prodigyInstallBundleToRoot(mismatchedStagePath, mismatchedInstallRoot, &failure) == false,
               "install_rejects_mismatched_sha256_sidecar");
  suite.expect(stringContains(failure, "mismatch"), "install_mismatched_sidecar_reports_reason");
  ProdigyInstallRootPaths mismatchedInstallPaths = {};
  prodigyBuildInstallRootPaths(mismatchedInstallRoot, mismatchedInstallPaths);
  suite.expect(fileExists(mismatchedInstallPaths.bundlePath) == false,
               "install_mismatched_sidecar_does_not_publish_bundle");

  String missingSidecarBundlePath = {};
  missingSidecarBundlePath.assign(tempDirectory);
  missingSidecarBundlePath.append("/missing-sidecar.bundle.tar.zst"_ctv);
  suite.expect(Filesystem::openWriteAtClose(-1, missingSidecarBundlePath, bundleBytes) == int(bundleBytes.size()),
               "missing_sidecar_bundle_bytes_written");
  String missingSidecarInstallRoot = {};
  missingSidecarInstallRoot.assign(tempDirectory);
  missingSidecarInstallRoot.append("/missing-sidecar-installed-root"_ctv);
  suite.expect(prodigyInstallBundleToRoot(missingSidecarBundlePath, missingSidecarInstallRoot, &failure) == false,
               "install_rejects_missing_sha256_sidecar");
  suite.expect(stringContains(failure, "sidecar is not readable"), "install_missing_sidecar_reports_reason");
  ProdigyInstallRootPaths missingSidecarInstallPaths = {};
  prodigyBuildInstallRootPaths(missingSidecarInstallRoot, missingSidecarInstallPaths);
  suite.expect(fileExists(missingSidecarInstallPaths.bundlePath) == false,
               "install_missing_sidecar_does_not_publish_bundle");

  String installedResolverArtifactPath = {};
  installedResolverArtifactPath.assign(installRoot);
  installedResolverArtifactPath.append("/containers/prodigy-dns-resolver."_ctv);
  installedResolverArtifactPath.append(machineCpuArchitectureName(currentArchitecture));
  installedResolverArtifactPath.append(".container.zst"_ctv);
  suite.expect(fileExists(installedResolverArtifactPath), "installed_bundle_dns_resolver_container_exists");
  suite.expect(fileMode(installedResolverArtifactPath) == 0644,
               "installed_bundle_dns_resolver_container_mode_0644");

  String generatedResolverArtifactPath = PRODIGY_TEST_BINARY_DIR;
  if (generatedResolverArtifactPath.size() > 0 &&
      generatedResolverArtifactPath[generatedResolverArtifactPath.size() - 1] != '/')
  {
    generatedResolverArtifactPath.append('/');
  }
  generatedResolverArtifactPath.append("prodigy-dns-resolver."_ctv);
  generatedResolverArtifactPath.append(machineCpuArchitectureName(currentArchitecture));
  generatedResolverArtifactPath.append(".container.zst"_ctv);
  suite.expect(filesHaveEqualBytes(generatedResolverArtifactPath,
                                   installedResolverArtifactPath,
                                   &failure),
               "installed_bundle_dns_resolver_container_matches_generated_bytes");
  suite.expect(failure.size() == 0,
               "installed_bundle_dns_resolver_container_comparison_clears_failure");
  suite.expect(prodigyValidateDiscombobulatorContainerBlobHeader(
                   installedResolverArtifactPath, &failure),
               "installed_bundle_dns_resolver_container_has_supported_app_header");
  suite.expect(failure.size() == 0,
               "installed_bundle_dns_resolver_container_header_clears_failure");

  String installedResolverPlanPath = {};
  installedResolverPlanPath.assign(installRoot);
  installedResolverPlanPath.append("/containers/plans/prodigy-dns-resolver.deployment.plan.v1.json"_ctv);
  suite.expect(fileExists(installedResolverPlanPath), "installed_bundle_dns_resolver_plan_exists");
  suite.expect(fileMode(installedResolverPlanPath) == 0644,
               "installed_bundle_dns_resolver_plan_mode_0644");

  String generatedResolverPlanPath = PRODIGY_TEST_BINARY_DIR;
  if (generatedResolverPlanPath.size() > 0 &&
      generatedResolverPlanPath[generatedResolverPlanPath.size() - 1] != '/')
  {
    generatedResolverPlanPath.append('/');
  }
  generatedResolverPlanPath.append("prodigy-dns-resolver.deployment.plan.v1.json"_ctv);
  suite.expect(filesHaveEqualBytes(generatedResolverPlanPath,
                                   installedResolverPlanPath,
                                   &failure),
               "installed_bundle_dns_resolver_plan_matches_generated_bytes");
  suite.expect(failure.size() == 0,
               "installed_bundle_dns_resolver_plan_comparison_clears_failure");
  suite.expect(resolverPlanHasExpectedIdentity(installedResolverPlanPath),
               "installed_bundle_dns_resolver_plan_has_exact_identity");

  String installedLibstdcppPath = {};
  installedLibstdcppPath.assign(installPaths.libraryDirectory);
  installedLibstdcppPath.append("/libstdc++.so.6"_ctv);
  suite.expect(fileExists(installedLibstdcppPath) == false, "installed_bundle_excludes_host_libstdcpp");

  String installedLibgccPath = {};
  installedLibgccPath.assign(installPaths.libraryDirectory);
  installedLibgccPath.append("/libgcc_s.so.1"_ctv);
  suite.expect(fileExists(installedLibgccPath) == false, "installed_bundle_excludes_host_libgcc_s");

  static const char *requiredTools[] = {
      "fio",
      "iperf3",
      "sysbench",
      "lat_mem_rd",
      "bw_mem",
      "speedtest"};

  for (const char *requiredTool : requiredTools)
  {
    String installedToolPath = {};
    installedToolPath.assign(installPaths.toolsDirectory);
    installedToolPath.append('/');
    installedToolPath.append(requiredTool);
    suite.expect(fileExists(installedToolPath), requiredTool);
  }

  static const char *requiredObjects[] = {
      "balancer.ebpf.o",
      "host.ingress.router.ebpf.o",
      "host.egress.router.ebpf.o",
      "container.ingress.router.ebpf.o",
      "container.ingress.router.declared.ebpf.o",
      "container.egress.router.ebpf.o",
      "container.egress.router.declared.ebpf.o",
      "tunnel_to_nic.ebpf.o"};

  for (const char *requiredObject : requiredObjects)
  {
    String installedObjectPath = {};
    installedObjectPath.assign(installRoot);
    installedObjectPath.append('/');
    installedObjectPath.append(requiredObject);
    suite.expect(fileExists(installedObjectPath), requiredObject);
  }

  String cleanupCommand = {};
  cleanupCommand.assign("rm -rf "_ctv);
  prodigyAppendShellSingleQuoted(cleanupCommand, tempDirectory);
  suite.expect(prodigyRunLocalShellCommand(cleanupCommand), "cleanup_temp_directory");

  if (suite.failed != 0)
  {
    basics_log("bundle_artifact_unit failed=%d\n", suite.failed);
    return EXIT_FAILURE;
  }

  basics_log("bundle_artifact_unit ok\n");
  return EXIT_SUCCESS;
}
