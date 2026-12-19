#include <prodigy/persistent.state.h>
#include <services/debug.h>

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <prodigy/dev/tests/test_scratch.h>

// Persistent Prodigy state holds TLS keys and SSH credentials. These cases
// prove the store is owner-only regardless of the caller's umask and refuses
// directories another local user could read through or rewrite.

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

static bool treeIsOwnerOnly(const std::string& root)
{
  if (modeOf(root) != 0700)
  {
    return false;
  }

  std::error_code error = {};
  uint64_t entries = 0;
  for (std::filesystem::recursive_directory_iterator iterator(root, error), end; error.value() == 0 && iterator != end; iterator.increment(error))
  {
    struct stat status = {};
    if (::lstat(iterator->path().c_str(), &status) != 0)
    {
      return false;
    }
    const mode_t expected = S_ISDIR(status.st_mode) ? 0700 : (S_ISREG(status.st_mode) ? 0600 : 0);
    if (expected == 0 || (status.st_mode & 07777) != expected)
    {
      std::fprintf(stderr, "not owner-only: %s mode=%o\n", iterator->path().c_str(), unsigned(status.st_mode & 07777));
      return false;
    }
    entries += 1;
  }
  return error.value() == 0 && entries > 0;
}

static ProdigyPersistentBootState secretBootState(void)
{
  ProdigyPersistentBootState state = {};
  state.bootstrapConfig.nodeRole = ProdigyBootstrapNodeRole::brain;
  state.bootstrapConfig.controlSocketPath = "/run/prodigy/control.sock"_ctv;
  state.bootstrapSshUser = "root"_ctv;
  // Owned copies: the store securely clears secret buffers.
  state.bootstrapSshKeyPackage.privateKeyOpenSSH.assign("-----BEGIN OPENSSH PRIVATE KEY-----\nsecret\n-----END OPENSSH PRIVATE KEY-----\n"_ctv);
  state.bootstrapSshKeyPackage.publicKeyOpenSSH.assign("ssh-ed25519 AAAA test"_ctv);
  return state;
}

static bool saveAndReload(const std::string& statePath, String& failure)
{
  ProdigyPersistentStateStore store(text(statePath));
  if (store.saveBootState(secretBootState(), &failure) == false)
  {
    return false;
  }
  ProdigyPersistentBootState loaded = {};
  bool ok = store.loadBootState(loaded, &failure) &&
            loaded.bootstrapSshKeyPackage.privateKeyOpenSSH.equals(secretBootState().bootstrapSshKeyPackage.privateKeyOpenSSH);
  store.close();
  return ok;
}

// Reopening runs the open-time restriction pass over everything the
// previous session's background flushes created.
static bool reopen(const std::string& statePath)
{
  ProdigyPersistentStateStore store(text(statePath));
  ProdigyPersistentBootState loaded = {};
  String failure = {};
  const bool ok = store.loadBootState(loaded, &failure);
  store.close();
  return ok;
}

static bool storeRejects(const std::string& statePath)
{
  ProdigyPersistentStateStore store(text(statePath));
  String failure = {};
  const bool saved = store.saveBootState(secretBootState(), &failure);
  ProdigyPersistentBootState loaded = {};
  String loadFailure = {};
  const bool loaded_ok = store.loadBootState(loaded, &loadFailure);
  store.close();
  std::fprintf(stderr, "  reject reason: %s / %s\n", failure.c_str(), loadFailure.c_str());
  return saved == false && loaded_ok == false && failure.size() > 0 &&
         loadFailure.equals("record not found"_ctv) == false;
}

int main(void)
{
  TestSuite suite;

  // The library must not rely on its host process's umask.
  ::umask(022);

  std::string scratchTemplate = prodigyTestScratchTemplate("prodigy-private-state-XXXXXX");
  char *scratch = scratchTemplate.data();
  if (::mkdtemp(scratch) == nullptr)
  {
    std::fprintf(stderr, "mkdtemp failed\n");
    return EXIT_FAILURE;
  }
  const std::string root(scratch);

  {
    // Under a permissive umask TidesDB's background flushes create public
    // file modes; the owner-only directories are what keep them private.
    const std::string statePath = root + "/fresh/var/lib/prodigy/state";
    String failure = {};
    suite.expect(saveAndReload(statePath, failure), "fresh_store_roundtrips_secret_boot_state");
    suite.expect(modeOf(root + "/fresh/var/lib/prodigy") == 0700, "fresh_store_creates_missing_parent_owner_only");
    suite.expect(modeOf(statePath) == 0700, "fresh_state_store_directory_owner_only");
    suite.expect(modeOf(statePath + ".secrets") == 0700, "fresh_secrets_store_directory_owner_only");
    suite.expect(reopen(statePath), "fresh_store_reopens");
  }

  {
    // Prodigy and Mothership run with umask 077: the whole tree is owner-only.
    const mode_t previous = ::umask(077);
    const std::string statePath = root + "/process-umask/state";
    String failure = {};
    suite.expect(saveAndReload(statePath, failure), "process_umask_store_roundtrips");
    suite.expect(treeIsOwnerOnly(statePath), "process_umask_state_store_tree_owner_only");
    suite.expect(treeIsOwnerOnly(statePath + ".secrets"), "process_umask_secrets_store_tree_owner_only");
    ::umask(previous);
  }

  {
    // An older release left TidesDB's public modes behind. The node keeps its
    // state and the store is tightened in place.
    const std::string statePath = root + "/legacy/state";
    std::filesystem::create_directories(statePath);
    ::chmod((root + "/legacy").c_str(), 0755);
    ::chmod(statePath.c_str(), 0755);
    FILE *legacy = std::fopen((statePath + "/legacy.record").c_str(), "w");
    if (legacy) std::fclose(legacy);
    ::chmod((statePath + "/legacy.record").c_str(), 0644);
    std::filesystem::create_directories(statePath + ".secrets");
    ::chmod((statePath + ".secrets").c_str(), 0755);
    String failure = {};
    suite.expect(saveAndReload(statePath, failure), "legacy_public_store_still_loads");
    suite.expect(modeOf(statePath + "/legacy.record") == 0600, "legacy_public_record_tightened");
    suite.expect(modeOf(statePath) == 0700 && modeOf(statePath + ".secrets") == 0700, "legacy_store_directories_tightened");
    suite.expect(modeOf(root + "/legacy") == 0755, "legacy_store_parent_left_alone");
  }

  {
    const std::string statePath = root + "/world-writable/state";
    std::filesystem::create_directories(statePath);
    ::chmod(statePath.c_str(), 0777);
    suite.expect(storeRejects(statePath), "group_world_writable_store_fails_closed");
    suite.expect(modeOf(statePath) == 0777, "group_world_writable_store_not_silently_repaired");
  }

  {
    const std::string target = root + "/symlink-target";
    const std::string statePath = root + "/symlink-state";
    std::filesystem::create_directories(target);
    ::chmod(target.c_str(), 0700);
    suite.expect(::symlink(target.c_str(), statePath.c_str()) == 0, "symlink_store_fixture");
    suite.expect(storeRejects(statePath), "symlinked_store_fails_closed");
  }

  {
    const std::string parent = root + "/open-parent";
    std::filesystem::create_directories(parent);
    ::chmod(parent.c_str(), 0777);
    suite.expect(storeRejects(parent + "/state"), "store_under_non_sticky_world_writable_parent_fails_closed");
  }

  {
    const std::string statePath = root + "/planted/state";
    std::filesystem::create_directories(statePath);
    ::chmod(statePath.c_str(), 0700);
    suite.expect(::symlink("/etc/passwd", (statePath + "/planted").c_str()) == 0, "planted_symlink_fixture");
    suite.expect(storeRejects(statePath), "store_containing_symlink_fails_closed");
  }

  if (::geteuid() == 0)
  {
    const std::string statePath = root + "/foreign/state";
    std::filesystem::create_directories(statePath);
    ::chmod(statePath.c_str(), 0700);
    suite.expect(::chown(statePath.c_str(), 65534, 65534) == 0, "foreign_owner_fixture");
    suite.expect(storeRejects(statePath), "store_owned_by_another_user_fails_closed");

    const std::string entryPath = root + "/foreign-entry/state";
    std::filesystem::create_directories(entryPath);
    ::chmod(entryPath.c_str(), 0700);
    FILE *foreign = std::fopen((entryPath + "/foreign.record").c_str(), "w");
    if (foreign) std::fclose(foreign);
    suite.expect(::chown((entryPath + "/foreign.record").c_str(), 65534, 65534) == 0, "foreign_entry_fixture");
    suite.expect(storeRejects(entryPath), "store_with_foreign_entry_fails_closed");
  }
  else
  {
    std::fprintf(stderr, "SKIP: foreign owner cases need root\n");
  }

  std::error_code cleanupError = {};
  std::filesystem::remove_all(root, cleanupError);
  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
