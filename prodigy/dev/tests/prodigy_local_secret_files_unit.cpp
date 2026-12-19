#include <prodigy/remote.bootstrap.h>
#include <services/debug.h>

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <initializer_list>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <prodigy/dev/tests/test_scratch.h>

// Local staging helpers write bootstrap secrets and build the tree that is
// extracted onto a remote host's root filesystem.

class TestSuite {
public:

  int failed = 0;

  void expect(bool condition, const char *name)
  {
    std::fprintf(stderr, "%s: %s\n", condition ? "PASS" : "FAIL", name);
    failed += condition ? 0 : 1;
  }
};

static String text(const std::string& value)
{
  String result = {};
  result.assign(value.c_str());
  return result;
}

static mode_t modeOf(const std::string& path)
{
  struct stat status = {};
  return ::lstat(path.c_str(), &status) == 0 ? (status.st_mode & 07777) : mode_t(07777);
}

static void testStagedDirectoryModesIgnoreUmask(TestSuite& suite, const std::string& root)
{
  // Mothership runs with an owner-only umask. Staged parents become remote
  // directories, so their modes must be explicit.
  const mode_t previous = ::umask(077);
  const std::string leaf = root + "/stage/var/lib/prodigy/ssh";
  String failure = {};
  suite.expect(prodigyEnsureLocalDirectoryPath(text(leaf), 0700, &failure), "ensure_staged_directory");
  suite.expect(modeOf(root + "/stage") == 0755, "staged_parent_stage_public");
  suite.expect(modeOf(root + "/stage/var") == 0755, "staged_parent_var_public");
  suite.expect(modeOf(root + "/stage/var/lib") == 0755, "staged_parent_var_lib_public");
  suite.expect(modeOf(root + "/stage/var/lib/prodigy") == 0755, "staged_parent_prodigy_explicit");
  suite.expect(modeOf(leaf) == 0700, "staged_leaf_uses_requested_mode");
  ::umask(previous);
}

static std::string readAll(const std::string& path)
{
  std::string contents;
  FILE *file = std::fopen(path.c_str(), "rb");
  if (file == nullptr)
  {
    return "<missing>";
  }
  char buffer[256];
  size_t bytes = 0;
  while ((bytes = std::fread(buffer, 1, sizeof(buffer), file)) > 0)
  {
    contents.append(buffer, bytes);
  }
  std::fclose(file);
  return contents;
}

static bool directoryHasOnly(const std::string& directory, std::initializer_list<const char *> names)
{
  size_t count = 0;
  for (const auto& entry : std::filesystem::directory_iterator(directory))
  {
    bool expected = false;
    for (const char *name : names)
    {
      expected = expected || entry.path().filename() == name;
    }
    if (expected == false)
    {
      std::fprintf(stderr, "unexpected entry %s\n", entry.path().c_str());
      return false;
    }
    count += 1;
  }
  return count == names.size();
}

static void testWriteLocalFileIsPrivateAndAtomic(TestSuite& suite, const std::string& root)
{
  const mode_t previous = ::umask(022);
  const std::string directory = root + "/write";
  std::filesystem::create_directories(directory);
  ::chmod(directory.c_str(), 0700);
  String failure = {};

  const std::string secret = directory + "/bootstrap_ed25519";
  suite.expect(prodigyWriteLocalFile(text(secret), "private-key"_ctv, 0600, &failure), "write_secret_file");
  suite.expect(readAll(secret) == "private-key" && modeOf(secret) == 0600, "secret_file_owner_only");
  suite.expect(modeOf(directory) == 0700, "write_keeps_existing_private_parent_mode");

  // A planted symlink at the destination is replaced, never followed.
  const std::string victim = root + "/victim";
  {
    FILE *file = std::fopen(victim.c_str(), "wb");
    if (file) { std::fputs("victim", file); std::fclose(file); }
  }
  const std::string planted = directory + "/boot.json";
  suite.expect(::symlink(victim.c_str(), planted.c_str()) == 0, "planted_symlink_fixture");
  suite.expect(prodigyWriteLocalFile(text(planted), "boot-state"_ctv, 0600, &failure), "write_over_planted_symlink");
  struct stat plantedStatus = {};
  suite.expect(::lstat(planted.c_str(), &plantedStatus) == 0 && S_ISREG(plantedStatus.st_mode), "planted_symlink_replaced_by_regular_file");
  suite.expect(readAll(victim) == "victim", "planted_symlink_target_untouched");
  suite.expect(readAll(planted) == "boot-state" && modeOf(planted) == 0600, "planted_destination_owner_only");

  // An existing public file is replaced with the requested mode.
  const std::string existing = directory + "/transport.tls.json";
  {
    FILE *file = std::fopen(existing.c_str(), "wb");
    if (file) { std::fputs("old-public-contents-that-are-longer", file); std::fclose(file); }
    ::chmod(existing.c_str(), 0644);
  }
  suite.expect(prodigyWriteLocalFile(text(existing), "new"_ctv, 0600, &failure), "replace_existing_file");
  suite.expect(readAll(existing) == "new" && modeOf(existing) == 0600, "replaced_file_owner_only");

  const std::string unit = directory + "/prodigy.service.tmp";
  suite.expect(prodigyWriteLocalFile(text(unit), "[Unit]\n"_ctv, 0644, &failure), "write_public_file");
  suite.expect(modeOf(unit) == 0644, "public_file_keeps_requested_mode");

  suite.expect(directoryHasOnly(directory, {"bootstrap_ed25519", "boot.json", "transport.tls.json", "prodigy.service.tmp"}),
               "write_leaves_no_temporary_files");

  suite.expect(prodigyWriteLocalFile(text(directory), "x"_ctv, 0600, &failure) == false && modeOf(directory) == 0700,
               "write_refuses_to_replace_directory");
  ::umask(previous);
}

static void testStagePathsAreCanonical(TestSuite& suite)
{
  String staged = {};
  String failure = {};
  suite.expect(prodigyBuildRemoteBootstrapStagePath("/tmp/stage/root"_ctv, "/var/lib/prodigy/boot.json"_ctv, staged, &failure) &&
                   staged.equals("/tmp/stage/root/var/lib/prodigy/boot.json"_ctv),
               "stage_path_maps_canonical_remote_path");

  for (const char *remote : {"/var/lib/prodigy/../../../etc/cron.d/x", "var/lib/prodigy/boot.json", "/var/lib/./prodigy/boot.json",
                             "/var//lib/prodigy/boot.json", "/var/lib/prodigy/", "/", "", "/.."})
  {
    staged.assign("stale"_ctv);
    String remotePath = {};
    remotePath.assign(remote);
    std::string name = std::string("stage_path_rejects_noncanonical ") + remote;
    suite.expect(prodigyBuildRemoteBootstrapStagePath("/tmp/stage/root"_ctv, remotePath, staged, &failure) == false &&
                     staged.size() == 0 && failure.size() > 0,
                 name.c_str());
  }

  String embeddedNul = {};
  embeddedNul.append(reinterpret_cast<const uint8_t *>("/var/lib\0/x"), 11);
  suite.expect(prodigyBuildRemoteBootstrapStagePath("/tmp/stage/root"_ctv, embeddedNul, staged, &failure) == false,
               "stage_path_rejects_embedded_nul");

  suite.expect(prodigyRemoteBootstrapAbsolutePathCanonical("/etc/prodigy/keys/ops_bootstrap_ed25519"_ctv),
               "custom_absolute_key_path_is_canonical");
}

int main(void)
{
  TestSuite suite;

  std::string scratchTemplate = prodigyTestScratchTemplate("prodigy-local-secret-files-XXXXXX");
  char *scratch = scratchTemplate.data();
  if (::mkdtemp(scratch) == nullptr)
  {
    std::fprintf(stderr, "mkdtemp failed\n");
    return EXIT_FAILURE;
  }
  const std::string root(scratch);

  testStagedDirectoryModesIgnoreUmask(suite, root);
  testWriteLocalFileIsPrivateAndAtomic(suite, root);
  testStagePathsAreCanonical(suite);

  std::error_code cleanupError = {};
  std::filesystem::remove_all(root, cleanupError);
  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
