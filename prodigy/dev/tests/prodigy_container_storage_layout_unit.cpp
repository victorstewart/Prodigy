#include <networking/includes.h>
#include <services/debug.h>

#include <prodigy/neuron/container.storage.layout.h>
#include <prodigy/neuron/container.btrfs.grow.h>
#define PRODIGY_STORAGE_OWNERSHIP_TESTING 1
#include <prodigy/neuron/container.storage.ownership.h>
#include <prodigy/neuron/container.receive.h>
#include <prodigy/storage.usage.h>
#include <atomic>
#include <chrono>
#include <fstream>
#include <span>
#include <string_view>
#include <thread>
#include <linux/capability.h>
#include <prodigy/dev/tests/test_btrfs_fixture.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <prodigy/dev/tests/test_scratch.h>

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
      failed += 1;
    }
  }
};

static MachineDiskHardwareProfile makeDisk(const char *mountPath)
{
  MachineDiskHardwareProfile disk = {};
  disk.mountPath.assign(mountPath);
  return disk;
}

static void receiveLockTests(TestSuite& suite)
{
  std::string path = prodigyTestScratchTemplate("prodigy-receive-lock-XXXXXX");
  suite.expect(mkdtemp(path.data()) != nullptr, "receive lock fixture");
  if (suite.failed) return;
  ProdigyBundleArtifactFD inherited, contender;
  contender = open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  {
    ProdigyBundleArtifactFD store;
    store = open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    ProdigyReceive::ExclusiveLock lock(store);
    // As with a clone before exec, this descriptor keeps the same open file
    // description alive after the worker closes its own descriptor.
    inherited = fcntl(store, F_DUPFD_CLOEXEC, 0);
    suite.expect(lock && inherited >= 0 && contender >= 0, "receiver holds shared description");
    suite.expect(!ProdigyReceive::ExclusiveLock(contender), "concurrent receiver excluded");
  }
  ProdigyReceive::ExclusiveLock next(contender);
  suite.expect(next && inherited >= 0, "next receive proceeds before startup child exec");
  suite.expect(!ProdigyReceive::ExclusiveLock(inherited), "new receiver owns exclusive lock");
  suite.expect(!rmdir(path.c_str()), "receive lock fixture removed");
}

static void storageOwnershipUnitTests(TestSuite& suite)
{
  if (geteuid() != 0) { basics_log("SKIP: storage ownership UID fixtures require root\n"); return; }
  std::string pathTemplate = prodigyTestScratchTemplate("prodigy-ownership-unit-XXXXXX");
  char *path = pathTemplate.data();
  char *created = mkdtemp(path);
  suite.expect(created != nullptr, "ownership fixture directory");
  if (!created) return;
  const auto root = std::filesystem::path(created);
  std::filesystem::create_directories(root / "source/kvdb");
  { std::ofstream out(root / "source/kvdb/value"); out << "persisted account bytes\n"; }
  std::filesystem::copy(root / "source", root / "copy", std::filesystem::copy_options::recursive);
  for (const char *tree : {"source", "copy"}) {
    int sparse = open((root / tree / "kvdb/sparse").c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    suite.expect(sparse >= 0 && !ftruncate(sparse, off_t(1) << 46) &&
                 pwrite(sparse, "retained", 8, off_t(1) << 40) == 8, "ownership creates sparse HSE-sized fixture");
    if (sparse >= 0) close(sparse);
    for (const auto& entry : std::filesystem::recursive_directory_iterator(root / tree)) {
      chown(entry.path().c_str(), 65535, 65535);
      chmod(entry.path().c_str(), entry.is_directory() ? 0700 : 0600);
    }
    chown((root / tree).c_str(), 131070, 131070);
    chmod((root / tree).c_str(), 0700);
  }
  int source = open((root / "source").c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  int copy = open((root / "copy").c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  String error;
  ProdigyStorageOwnership::Tree before, after;
  suite.expect(ProdigyStorageOwnership::inspect(source, 131070, before, true, &error) && before.priorUID == 65535,
               "ownership recognizes new root and inherited private descendants");
  suite.expect(ProdigyStorageOwnership::normalize(copy, 65535, 131070, &error) &&
               ProdigyStorageOwnership::inspect(copy, 131070, after, true, &error) &&
               !after.priorUID && before.manifest == after.manifest,
               "ownership normalization preserves nested bytes and modes");
  struct stat original {};
  stat((root / "source/kvdb").c_str(), &original);
  suite.expect(original.st_uid == 65535 && (original.st_mode & 0777) == 0700,
               "ownership normalization leaves original source unchanged");
  symlink("/etc/passwd", (root / "copy/escape").c_str());
  lchown((root / "copy/escape").c_str(), 131071, 131072);
  chown((root / "copy/kvdb/value").c_str(), 131071, 131072);
  suite.expect(ProdigyStorageOwnership::inspect(copy, 131070, after, false, &error, true) && !after.priorUID,
               "ownership leaves already mapped multi-user application data alone");
  chown((root / "copy/kvdb/value").c_str(), 131070, 131070);
  suite.expect(!ProdigyStorageOwnership::inspect(copy, 131070, after, false, &error), "ownership rejects symlink traversal during conversion");
  unlink((root / "copy/escape").c_str());
  chmod((root / "copy/kvdb/value").c_str(), 0666);
  suite.expect(!ProdigyStorageOwnership::inspect(copy, 131070, after, false, &error), "ownership rejects foreign-writable file");
  chmod((root / "copy/kvdb/value").c_str(), 0600);
  chown((root / "copy/kvdb").c_str(), 196605, 196605);
  chown((root / "copy/kvdb/value").c_str(), 262140, 262140);
  suite.expect(!ProdigyStorageOwnership::inspect(copy, 131070, after, false, &error), "ownership rejects ambiguous predecessor identities");
  close(source); close(copy);
  std::filesystem::remove_all(root);
}
static bool ownershipSnapshot(const String& source, const String& target, String *error)
{
  String sourceText(source), targetText(target);
  pid_t child = fork();
  if (!child) { execlp("btrfs", "btrfs", "subvolume", "snapshot", sourceText.c_str(), targetText.c_str(), (char *)nullptr); _exit(127); }
  int status = 0;
  pid_t result;
  do result = waitpid(child, &status, 0); while (result < 0 && errno == EINTR);
  if (child <= 0 || result != child || !WIFEXITED(status) || WEXITSTATUS(status))
    return ProdigyStorageOwnership::fail(error, "fixture snapshot failed");
  return true;
}
// Only the freshly formatted, empty loop image owned by the registered
// fixture may exercise the installer's quota change.
static bool testSimpleQuotaBoot(TestSuite& suite, const std::filesystem::path& mount)
{
  using namespace ProdigyBtrfs;
  const int fd = prodigyTestOpenBtrfsFixture(mount);
  const bool owned = fd >= 0;
  suite.expect(owned, "boot fixture loop matches private image");
  const bool disabled = owned && readQuotaMode(fd) == QuotaMode::disabled;
  suite.expect(disabled, "fresh Btrfs starts with quotas disabled");
  const bool active = disabled && ensureSimpleQuotaMode(fd) && readQuotaMode(fd) == QuotaMode::simple;
  suite.expect(active, "installer activates simple quotas");
  const bool repeated = active && ensureSimpleQuotaMode(fd) && readQuotaMode(fd) == QuotaMode::simple;
  if (owned) close(fd);
  return repeated;
}

static int receiveStore(int pool)
{
  const int fd = openat(pool, "receive-store", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (fd >= 0 && flock(fd, LOCK_EX | LOCK_NB)) { close(fd); return -1; }
  return fd;
}

static bool noReceiveOwner(int store)
{
  return fgetxattr(store, ProdigyReceive::attribute, nullptr, 0) < 0 && errno == ENODATA;
}

// Only the child's exact checkpoint exit counts. Do not unwind C++ cleanup.
// Reopen after waitpid so neither a lease nor a descriptor survives recovery.
static bool receiveRefusals(int store, const std::filesystem::path& root)
{
  using namespace ProdigyReceive;
  constexpr char malformed[] = "unknown version";
  char retained[sizeof(malformed)] = {};
  Intent intent = {}, other = {};
  if (fsetxattr(store, attribute, malformed, sizeof(malformed), XATTR_CREATE) || recover(store) ||
      begin(store, intent) || fgetxattr(store, attribute, retained, sizeof(retained)) != sizeof(retained) ||
      std::memcmp(retained, malformed, sizeof(retained)) || !std::filesystem::is_empty(root) ||
      fremovexattr(store, attribute)) return false;
  // This process holds the store flock for every receive, so its own
  // leftover intent belongs to a failed finish() and is retired at once.
  if (!begin(store, intent) || !recover(store) || !noReceiveOwner(store) || !std::filesystem::is_empty(root))
    return false;
  // Another live creator's intent is never taken over.
  int ready[2], release[2];
  if (pipe(ready) || pipe(release)) return false;
  const pid_t child = fork();
  if (child < 0) return false;
  if (!child)
  {
    Intent owned = {};
    char byte = begin(store, owned) ? 1 : 0;
    if (write(ready[1], &byte, 1) != 1 || read(release[0], &byte, 1) != 1) _exit(1);
    _exit(0);
  }
  char began = 0;
  const bool foreignLive = read(ready[0], &began, 1) == 1 && began && !recover(store) &&
                           fgetxattr(store, attribute, nullptr, 0) > 0;
  char go = 1;
  int status = 0;
  const bool released = write(release[1], &go, 1) == 1 && waitpid(child, &status, 0) == child &&
                        WIFEXITED(status) && !WEXITSTATUS(status);
  for (int fd : {ready[0], ready[1], release[0], release[1]}) close(fd);
  // Once that creator has exited, its intent is retired by the next receiver.
  if (!foreignLive || !released || !recover(store) || !noReceiveOwner(store) || !std::filesystem::is_empty(root))
    return false;
  if (!begin(store, intent) || begin(store, other)) return false;
  other = intent;
  other.generation[0] ^= 1;
  if (finish(store, other)) return false;
  const auto scratch = root / intent.name();
  const auto marker = scratch / ".prodigy-private/create.pending";
  const auto foreign = scratch / "unrelated";
  if (mkdir(foreign.c_str(), 0700) || finish(store, intent) || !std::filesystem::is_regular_file(marker) ||
      !std::filesystem::is_directory(scratch / "workspace") || fgetxattr(store, attribute, nullptr, 0) <= 0 ||
      rmdir(foreign.c_str()) || !finish(store, intent) || !noReceiveOwner(store)) return false;
  // Neither an old unmarked directory nor a new-looking name is ownership.
  for (const auto& path : {root / ".receive.abc123", scratch})
  {
    struct stat before = {}, after = {};
    const bool legacy = path != scratch;
    if (mkdir(path.c_str(), 0700) || lstat(path.c_str(), &before) || recover(store) != legacy ||
        lstat(path.c_str(), &after) || before.st_ino != after.st_ino || rmdir(path.c_str())) return false;
  }
  return std::filesystem::is_empty(root) && noReceiveOwner(store);
}

static void ownershipTransferTests(TestSuite& suite, const char *fixture)
{
  const std::filesystem::path parent(fixture);
  const String artifact("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv);
  for (uint8_t phase = 0; phase != 4; ++phase) {
    auto root = parent / ("phase-" + std::to_string(phase));
    std::filesystem::create_directory(root);
    String rootPath; rootPath.assign(root.string().c_str());
    auto data = root / "data";
    pid_t child = fork();
    if (!child) { execlp("btrfs", "btrfs", "subvolume", "create", data.c_str(), (char *)nullptr); _exit(127); }
    int status = 0; while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
    suite.expect(WIFEXITED(status) && !WEXITSTATUS(status), "ownership creates real Btrfs data fixture");
    std::filesystem::create_directory(data / "kvdb");
    {
      // A subvolume below the top level, and a directory inside it, report
      // that subvolume's tree ID (top level is 5, the first subvolume 256+).
      int dataFD = open(data.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
      int innerFD = open((data / "kvdb").c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
      const uint64_t dataID = dataFD >= 0 ? ProdigyStorageOwnership::subvolumeID(dataFD) : 0;
      suite.expect(dataID >= 256 && innerFD >= 0 && ProdigyStorageOwnership::subvolumeID(innerFD) == dataID,
                   "ownership reads the tree ID of a nested Btrfs subvolume");
      if (phase == 0)
      {
        constexpr uint64_t bytes = 64ULL << 20;
        suite.expect(ProdigyBtrfs::enforceSimpleLimit(dataFD, bytes, true) &&
                     ProdigyBtrfs::enforceSimpleLimit(dataFD, bytes, false),
                     "quota applies and reads back on the writable data subvolume");
        suite.expect(!ProdigyBtrfs::enforceSimpleLimit(dataFD, bytes * 2, false) &&
                     !ProdigyBtrfs::enforceSimpleLimit(innerFD, bytes, false),
                     "quota rejects mismatched grant and non-root directory");
      }
      if (dataFD >= 0) close(dataFD);
      if (innerFD >= 0) close(innerFD);
    }
    { std::ofstream out(data / "kvdb/value"); out << "retained account fixture\n"; }
    int sparse = open((data / "kvdb/sparse").c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    suite.expect(sparse >= 0 && !ftruncate(sparse, off_t(1) << 46) &&
                 pwrite(sparse, "retained", 8, off_t(1) << 40) == 8,
                 "ownership Btrfs transaction keeps HSE-sized sparse data");
    if (sparse >= 0) close(sparse);
    chown((data / "kvdb/sparse").c_str(), 65535, 65535);
    chown(data.c_str(), 131070, 131070); chmod(data.c_str(), 0755);
    chown((data / "kvdb").c_str(), 65535, 65535); chmod((data / "kvdb").c_str(), 0700);
    chown((data / "kvdb/value").c_str(), 65535, 65535); chmod((data / "kvdb/value").c_str(), 0600);
    int owner = open(root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    String error;
    const uint128_t uuid = 123 + phase;
    ProdigyStorageOwnership::interruptAfterPhase = phase;
    suite.expect(!ProdigyStorageOwnership::transfer(owner, rootPath, uuid, 666, 131070, artifact, 1234,
                  ownershipSnapshot, &error), "ownership interruption stops before application launch");
    suite.expect(ProdigyStorageOwnership::transfer(owner, rootPath, uuid, 666, 131070, artifact, 1234,
                  ownershipSnapshot, &error), "ownership resumes each durable transaction boundary");
    struct stat current {}, retained {};
    stat((data / "kvdb").c_str(), &current);
    auto backup = root / (".ownership-" + std::to_string(123 + phase) + ".source/kvdb");
    stat(backup.c_str(), &retained);
    suite.expect(current.st_uid == 131070 && retained.st_uid == 65535,
                 "ownership publishes new UID and retains original private source");
    { std::ofstream out(data / "kvdb/value", std::ios::app); out << "subsequent application write\n"; }
    chown((data / "kvdb/value").c_str(), 131071, 131072);
    symlink("value", (data / "kvdb/application-link").c_str());
    lchown((data / "kvdb/application-link").c_str(), 131071, 131072);
    suite.expect(ProdigyStorageOwnership::transfer(owner, rootPath, uuid, 666, 131070, artifact, 1234,
                  ownershipSnapshot, &error), "ownership completed receipt permits subsequent application data");
    suite.expect(!ProdigyStorageOwnership::transfer(owner, rootPath, uuid, 666, 131070,
                  String("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"_ctv), 1234,
                  ownershipSnapshot, &error), "ownership receipt rejects changed artifact identity");
    close(owner);
  }
}


enum class StorageFixture { combined, receiveOnly, swapOwnership };

static void storageOwnershipBtrfsTests(TestSuite& suite, const char *fixture, StorageFixture mode)
{
  const std::filesystem::path parent(fixture);
  const bool ready = testSimpleQuotaBoot(suite, parent);
  suite.expect(ready, "repeat installer run retains simple quotas");
  if (!ready) return;
  if (mode != StorageFixture::receiveOnly) ownershipTransferTests(suite, fixture);
  if (mode == StorageFixture::swapOwnership) return;
  ProdigyBundleArtifactFD pool, store;
  pool = open(fixture, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  const bool created = pool >= 0 && !mkdirat(pool, "receive-store", 0700);
  store = created ? receiveStore(pool) : -1;
  suite.expect(store >= 0 && receiveRefusals(store, parent / "receive-store"),
               "receive preserves live, malformed, foreign and unowned state");
}

// Admission charges every unused live grant and the whole next grant until
// the received bytes are known; publication credits only bytes written.
static void receiveCapacityTests(TestSuite& suite)
{
  constexpr uint64_t mib = 1ULL << 20;
  constexpr uint64_t raw = 16384 * mib, grant = 64 * mib, committed = 8192 * mib, unused = 1024 * mib;
  suite.expect(prodigyArtifactReceiveFits(raw, unused + grant, committed, unused, grant) &&
               !prodigyArtifactReceiveFits(raw, unused + grant - 1, committed, unused, grant),
               "receive needs the whole grant beyond every unused live grant");
  suite.expect(prodigyArtifactReceiveFits(raw, unused + grant / 2, committed, unused, grant, grant / 2) &&
               !prodigyArtifactReceiveFits(raw, unused + grant / 2 - 1, committed, unused, grant, grant / 2),
               "publication credits only the bytes already received");
  suite.expect(!prodigyArtifactReceiveFits(raw, raw, raw - grant + 1, 0, grant) &&
               prodigyArtifactReceiveFits(raw, raw, raw - grant, 0, grant),
               "receive cannot overcommit the quota root");
  suite.expect(!prodigyArtifactReceiveFits(raw, raw, committed, 0, 0) &&
               !prodigyArtifactReceiveFits(raw, raw, committed, 0, grant, grant + 1) &&
               !prodigyArtifactReceiveFits(raw, raw, committed, committed + 1, grant) &&
               !prodigyArtifactReceiveFits(raw, unused - 1, committed, unused, grant),
               "receive refuses empty, overwritten, inconsistent or short accounting");
}

// Adoption, teardown and restart all change eligibility independently of
// whether a directory still happens to exist at the old path.
static_assert([] {
  struct Payload {
    bool storageTurnHeld = false, pendingDestroy = false, storageUsesLoopFilesystem = false;
    std::string_view storageRootPath, storagePayloadPath;
    std::span<const int> storageLoopDevices;
  } owner = {};
  if (prodigyStoragePayloadPublished(owner)) return false;
  owner.storageRootPath = owner.storagePayloadPath = "/legacy";
  if (!prodigyStoragePayloadPublished(owner)) return false;
  owner.storageUsesLoopFilesystem = true;
  owner.storageRootPath = "/volume";
  owner.storagePayloadPath = "/volume/data";
  if (prodigyStoragePayloadPublished(owner)) return false;
  const int member[] = {1};
  owner.storageLoopDevices = member;
  if (!prodigyStoragePayloadPublished(owner)) return false;
  owner.storageTurnHeld = true;
  if (prodigyStoragePayloadPublished(owner)) return false;
  owner.storageTurnHeld = false;
  owner.pendingDestroy = true;
  return !prodigyStoragePayloadPublished(owner);
}(), "storage telemetry requires a published payload outside a storage turn");

// The storage usage walk races the store. A file or directory removed between
// being listed and being inspected counts as zero and the walk stays complete,
// so a store under write load always gets a sample. An entry that cannot be
// read (EACCES) still makes a complete walk fail, and only that.
static void storageUsageWalkTests(TestSuite& suite)
{
  const char *tmp = std::getenv("TMPDIR");
  std::string pattern = std::string(tmp && tmp[0] ? tmp : "/tmp") + "/prodigy-storage-walk-XXXXXX";
  if (::mkdtemp(pattern.data()) == nullptr)
  {
    suite.expect(false, "storage_usage_walk_creates_fixture");
    return;
  }
  const std::filesystem::path root = pattern;
  // A file that stays: every walk must count at least its blocks.
  // Incompressible content, synced, so its allocation is real and stable.
  uint64_t steadyBytes = 0;
  {
    std::string content(65536, '\0');
    uint32_t seed = 0x9e3779b9u;
    for (char& byte : content)
    {
      seed = seed * 1664525u + 1013904223u;
      byte = char(seed >> 24);
    }
    const int fd = ::open((root / "steady").c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    struct stat steady = {};
    if (fd >= 0 && ::write(fd, content.data(), content.size()) == ssize_t(content.size()) && ::fsync(fd) == 0 &&
        ::fstat(fd, &steady) == 0)
      steadyBytes = uint64_t(steady.st_blocks) * 512;
    if (fd >= 0) ::close(fd);
  }
  suite.expect(steadyBytes > 0, "storage_usage_walk_fixture_has_allocated_blocks");

  std::atomic<bool> stop {false};
  std::atomic<uint64_t> churned {0};
  std::thread churn([&] {
    const std::string block(4096, 'y');
    for (uint64_t round = 0; !stop.load(std::memory_order_relaxed); ++round)
    {
      const std::filesystem::path directory = root / ("d" + std::to_string(round % 8));
      const std::filesystem::path nested = directory / "nested";
      std::error_code ignored;
      std::filesystem::create_directories(nested, ignored);
      for (int index = 0; index < 4; ++index)
      {
        std::ofstream(directory / ("f" + std::to_string(index))) << block;
        std::ofstream(nested / ("g" + std::to_string(index))) << block;
        std::ofstream(root / ("r" + std::to_string(index))) << block;
      }
      for (int index = 0; index < 4; ++index)
      {
        ::unlink((directory / ("f" + std::to_string(index))).c_str());
        ::unlink((nested / ("g" + std::to_string(index))).c_str());
        ::unlink((root / ("r" + std::to_string(index))).c_str());
      }
      ::rmdir(nested.c_str());
      ::rmdir(directory.c_str());
      churned.fetch_add(1, std::memory_order_relaxed);
    }
  });
  // A telemetry walk (the Neuron's storage metric) must not stop early
  // either: a truncated walk under-reports what the store holds.
  uint32_t walks = 0, incomplete = 0, truncated = 0;
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
  while (std::chrono::steady_clock::now() < deadline)
  {
    uint64_t bytes = 0;
    if (!prodigyApproximateAllocatedStorageBytes(root, bytes, nullptr, true) || bytes < steadyBytes) ++incomplete;
    bytes = 0;
    if (!prodigyApproximateAllocatedStorageBytes(root, bytes) || bytes < steadyBytes) ++truncated;
    ++walks;
  }
  stop.store(true);
  churn.join();
  std::fprintf(stderr, "storage-usage-walk walks=%u incomplete=%u truncated=%u churnRounds=%llu\n", walks, incomplete,
               truncated, (unsigned long long)churned.load());
  suite.expect(walks > 100 && churned.load() > 100 && incomplete == 0,
               "storage_usage_walk_under_concurrent_create_and_unlink_is_always_complete");
  suite.expect(walks > 100 && truncated == 0, "storage_usage_telemetry_walk_under_concurrent_unlink_never_stops_early");

  // An unreadable directory. Root reads anything through CAP_DAC_OVERRIDE and
  // CAP_DAC_READ_SEARCH, so the child walks without them.
  const std::filesystem::path locked = root / "locked";
  std::filesystem::create_directory(locked);
  std::ofstream(locked / "secret") << std::string(4096, 'z');
  ::chmod(locked.c_str(), 0);
  const pid_t child = ::fork();
  if (child == 0)
  {
    if (::geteuid() == 0)
    {
      __user_cap_header_struct header = {_LINUX_CAPABILITY_VERSION_3, 0};
      __user_cap_data_struct data[2] = {};
      if (::syscall(SYS_capget, &header, data) != 0) ::_exit(10);
      data[0].effective &= ~((1u << CAP_DAC_OVERRIDE) | (1u << CAP_DAC_READ_SEARCH));
      if (::syscall(SYS_capset, &header, data) != 0) ::_exit(11);
    }
    uint64_t strict = 42, telemetry = 0;
    const bool strictRefused = !prodigyApproximateAllocatedStorageBytes(root, strict, nullptr, true) && strict == 42;
    const bool telemetryCounted = prodigyApproximateAllocatedStorageBytes(root, telemetry) && telemetry >= steadyBytes;
    ::_exit((strictRefused ? 0 : 1) | (telemetryCounted ? 0 : 2));
  }
  int status = -1;
  const bool waited = child > 0 && ::waitpid(child, &status, 0) == child && WIFEXITED(status);
  suite.expect(waited && WEXITSTATUS(status) == 0,
               "storage_usage_walk_unreadable_directory_fails_a_complete_walk_and_is_skipped_otherwise");
  if (waited && WEXITSTATUS(status) != 0) std::fprintf(stderr, "storage-usage-walk permission child status=%d\n", WEXITSTATUS(status));
  ::chmod(locked.c_str(), 0700);
  std::error_code ignored;
  std::filesystem::remove_all(root, ignored);
}

int main(int argc, char **argv)
{
  if (argc < 1 || argc > 3 || (argc > 1 && (!argv[1][0] || argv[1][0] == '-'))) return EXIT_FAILURE;
  TestSuite suite = {};
  if (argc == 3)
  {
    StorageFixture mode;
    if (!std::strcmp(argv[2], "--receive-only")) mode = StorageFixture::receiveOnly;
    else if (!std::strcmp(argv[2], "--swap-ownership")) mode = StorageFixture::swapOwnership;
    else return EXIT_FAILURE;
    storageOwnershipBtrfsTests(suite, argv[1], mode);
    if (suite.failed) return EXIT_FAILURE;
    std::fprintf(stderr, "storage-fixture mode=%s ok=1\n", argv[2] + 2);
    return EXIT_SUCCESS;
  }
  receiveLockTests(suite);
  receiveCapacityTests(suite);
  storageOwnershipUnitTests(suite);
  storageUsageWalkTests(suite);
  if (argc == 2) storageOwnershipBtrfsTests(suite, argv[1], StorageFixture::combined);

  {
    Vector<MachineDiskHardwareProfile> disks;
    disks.push_back(makeDisk("/"));
    disks.push_back(makeDisk("/boot"));
    disks.push_back(makeDisk("/boot/efi"));
    disks.push_back(makeDisk("/efi"));

    Vector<String> mountPaths;
    prodigyCollectUniqueContainerStorageMountPaths(disks, mountPaths);
    Vector<ProdigyContainerStorageDevicePlan> devices;
    prodigyBuildContainerStorageDevicePlan(mountPaths, "1234"_ctv, 512, devices);

    suite.expect(mountPaths.empty(), "container_storage_boot_only_inventory_has_no_storage_mounts");
    suite.expect(devices.empty(), "container_storage_boot_only_inventory_preserves_direct_backend");
  }

  {
    Vector<MachineDiskHardwareProfile> disks;
    disks.push_back(makeDisk("/"));
    disks.push_back(makeDisk("/boot"));
    disks.push_back(makeDisk("/boot/efi"));
    disks.push_back(makeDisk("/efi"));
    disks.push_back(makeDisk("/containers"));
    disks.push_back(makeDisk("/mnt/data-b"));
    disks.push_back(makeDisk("/mnt/data-a"));
    disks.push_back(makeDisk("/mnt/data-b"));

    Vector<String> mountPaths;
    prodigyCollectUniqueContainerStorageMountPaths(disks, mountPaths);

    suite.expect(mountPaths.size() == 2, "container_storage_mount_paths_filter_reserved_and_dedupe");
    suite.expect(mountPaths[0] == "/mnt/data-a"_ctv, "container_storage_mount_paths_sorts_first");
    suite.expect(mountPaths[1] == "/mnt/data-b"_ctv, "container_storage_mount_paths_sorts_second");

    Vector<ProdigyContainerStorageDevicePlan> devices;
    prodigyBuildContainerStorageDevicePlan(mountPaths, "1234"_ctv, 512, devices);
    suite.expect(devices.size() == 2, "container_storage_mixed_boot_inventory_keeps_data_devices");
    if (devices.size() == 2)
    {
      suite.expect(devices[0].backingFilePath == "/mnt/data-a/.prodigy/container-storage/1234.btrfs.loop"_ctv &&
                       devices[1].backingFilePath == "/mnt/data-b/.prodigy/container-storage/1234.btrfs.loop"_ctv &&
                       devices[0].sizeMB == 256 && devices[1].sizeMB == 256,
                   "container_storage_mixed_boot_inventory_preserves_data_backing_layout");
    }
  }

  // A grant below the loop minimum is backed by exactly one minimum device;
  // the backing is what every charge and every loop file uses.
  suite.expect(prodigyContainerStorageBackingMB(0) == 0 && prodigySelectContainerStorageDeviceCount(0, 4) == 0,
               "container_storage_zero_grant_has_no_backing");
  {
    const uint32_t grants[] = {1, 64, 127, 128, 129};
    const uint32_t backing[] = {128, 128, 128, 128, 129};
    Vector<String> mountPaths;
    mountPaths.push_back("/mnt/a"_ctv);
    mountPaths.push_back("/mnt/b"_ctv);
    for (size_t index = 0; index < 5; ++index)
    {
      Vector<ProdigyContainerStorageDevicePlan> devices;
      prodigyBuildContainerStorageDevicePlan(mountPaths, "1234"_ctv, grants[index], devices);
      Vector<uint64_t> split;
      suite.expect(prodigyContainerStorageBackingMB(grants[index]) == backing[index] &&
                       prodigySelectContainerStorageDeviceCount(grants[index], 4) == 1 &&
                       prodigySelectContainerStorageDeviceCount(grants[index], 1) == 1 &&
                       devices.size() == 1 && devices[0].mountPath == "/mnt/a"_ctv && devices[0].sizeMB == backing[index] &&
                       prodigySplitContainerStorageBacking(grants[index], 1, split) && split.size() == 1 && split[0] == backing[index],
                   "container_storage_small_grant_backed_by_one_minimum_device");
    }
  }
  suite.expect(prodigySelectContainerStorageDeviceCount(128, 4) == 1, "container_storage_device_count_single_device_floor");
  suite.expect(prodigySelectContainerStorageDeviceCount(300, 3) == 2, "container_storage_device_count_limits_by_minimum_device_size");
  suite.expect(prodigySelectContainerStorageDeviceCount(768, 5) == 5, "container_storage_device_count_uses_all_when_large_enough");

  {
    Vector<String> mountPaths;
    mountPaths.push_back("/mnt/a"_ctv);
    mountPaths.push_back("/mnt/b"_ctv);
    mountPaths.push_back("/mnt/c"_ctv);

    Vector<ProdigyContainerStorageDevicePlan> devices;
    prodigyBuildContainerStorageDevicePlan(mountPaths, "1234"_ctv, 300, devices);

    suite.expect(devices.size() == 2, "container_storage_plan_chooses_two_devices");
    suite.expect(devices[0].mountPath == "/mnt/a"_ctv, "container_storage_plan_first_mount_path");
    suite.expect(devices[1].mountPath == "/mnt/b"_ctv, "container_storage_plan_second_mount_path");
    suite.expect(devices[0].sizeMB == 150, "container_storage_plan_first_size");
    suite.expect(devices[1].sizeMB == 150, "container_storage_plan_second_size");
    suite.expect(devices[0].backingFilePath == "/mnt/a/.prodigy/container-storage/1234.btrfs.loop"_ctv, "container_storage_plan_first_backing_path");
    suite.expect(devices[1].backingFilePath == "/mnt/b/.prodigy/container-storage/1234.btrfs.loop"_ctv, "container_storage_plan_second_backing_path");
  }

  {
    Vector<uint64_t> perDeviceMB;
    bool split = prodigySplitContainerStorageAcrossDevices(385, 3, perDeviceMB);
    suite.expect(split, "container_storage_split_succeeds");
    suite.expect(perDeviceMB.size() == 3, "container_storage_split_count");
    suite.expect(perDeviceMB[0] == 129, "container_storage_split_first_remainder");
    suite.expect(perDeviceMB[1] == 128, "container_storage_split_second_remainder");
    suite.expect(perDeviceMB[2] == 128, "container_storage_split_third_remainder");
  }

  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
