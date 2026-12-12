#include <networking/includes.h>
#include <services/debug.h>

#include <prodigy/neuron/container.storage.layout.h>
#include <prodigy/neuron/container.btrfs.grow.h>
#define PRODIGY_STORAGE_OWNERSHIP_TESTING 1
#include <prodigy/neuron/container.storage.ownership.h>
#include <prodigy/neuron/container.receive.h>
#include <prodigy/container.inplace.update.h>
#include <prodigy/neuron/container.inplace.root.h>
#include <chrono>
#include <fstream>
#include <linux/loop.h>
#include <sys/wait.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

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

static void storageOwnershipUnitTests(TestSuite& suite)
{
  if (geteuid() != 0) { basics_log("SKIP: storage ownership UID fixtures require root\n"); return; }
  char path[] = "/tmp/prodigy-ownership-unit-XXXXXX";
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
// fixture may exercise the boot-time quota change.
static bool testSimpleQuotaBoot(TestSuite& suite, const std::filesystem::path& mount)
{
  using namespace ProdigyBtrfs;
  struct stat image = {};
  if (mount.filename() != "mount" || lstat((mount.parent_path() / "fixture.btrfs").c_str(), &image) ||
      !S_ISREG(image.st_mode) || image.st_nlink != 1 || !std::filesystem::is_empty(mount)) return false;
  const int fd = open(mount.c_str(), O_DIRECTORY | O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) return false;
  struct btrfs_ioctl_dev_info_args device = {};
  device.devid = 1;
  const int loop = ioctl(fd, BTRFS_IOC_DEV_INFO, &device) == 0
                       ? open(reinterpret_cast<const char *>(device.path), O_RDONLY | O_CLOEXEC | O_NOFOLLOW)
                       : -1;
  struct loop_info64 backing = {};
  const bool owned = loop >= 0 && ioctl(loop, LOOP_GET_STATUS64, &backing) == 0 &&
                     backing.lo_device == image.st_dev && backing.lo_inode == image.st_ino;
  if (loop >= 0) close(loop);
  suite.expect(owned, "boot fixture loop matches private image");
  const bool disabled = owned && readQuotaMode(fd) == QuotaMode::disabled;
  suite.expect(disabled, "fresh Btrfs starts with quotas disabled");
  const bool active = disabled && ensureSimpleQuotaMode(fd) && readQuotaMode(fd) == QuotaMode::simple;
  suite.expect(active, "Neuron boot activates simple quotas");
  const bool repeated = active && ensureSimpleQuotaMode(fd) && readQuotaMode(fd) == QuotaMode::simple;
  close(fd);
  return repeated;
}

// Exercise the actual exchange/rollback sequence on the fixture's private
// filesystem. Only process start and plan adoption are simulated. A removed
// pathname alone does not prove the old tree or its data charge is gone.
struct BtrfsImageSwap {
  static constexpr uint64_t grant = 64ULL << 20, payload = 32ULL << 20;
  static constexpr const char *live = "1234", *staged = "1234.inplace";
  int pool;
  bool abortStart;
  uint64_t previous, candidate;
  bool restoring = false, started = false, retired = false, acknowledged = false;

  static uint64_t image(int pool, const char *name, bool create)
  {
    if (create)
    {
      struct btrfs_ioctl_vol_args args = {};
      std::snprintf(args.name, sizeof(args.name), "%s", name);
      if (ioctl(pool, BTRFS_IOC_SUBVOL_CREATE, &args)) return 0;
    }
    ProdigyBundleArtifactFD root, file;
    root = openat(pool, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (root < 0 || !ProdigyBtrfs::enforceSimpleLimit(root, grant, create)) return 0;
    const uint64_t id = ProdigyStorageOwnership::subvolumeID(root);
    if (id < BTRFS_FIRST_FREE_OBJECTID) return 0;
    file = openat(root, "payload", O_NOFOLLOW | O_CLOEXEC | (create ? O_RDWR | O_CREAT | O_EXCL : O_RDONLY), 0600);
    if (file < 0 || (create && (fallocate(file, 0, 0, payload) ||
        pwrite(file, &id, sizeof(id), 0) != sizeof(id) || syncfs(file)))) return 0;
    uint64_t marker = 0;
    struct btrfs_qgroup_info_item charge = {};
    if (pread(file, &marker, sizeof(marker), 0) != sizeof(marker) || marker != id ||
        ProdigyBtrfs::readQuotaItem(pool, BTRFS_QGROUP_INFO_KEY, id, charge) ||
        charge.excl != charge.rfer || le64toh(charge.excl) < payload || le64toh(charge.rfer) > grant) return 0;
    return id;
  }

  // This freshly formatted fixture has separate data and metadata groups.
  static bool dataUsed(int pool, uint64_t& used)
  {
    constexpr unsigned slots = 64;
    std::vector<uint64_t> buffer((sizeof(btrfs_ioctl_space_args) + slots * sizeof(btrfs_ioctl_space_info) + 7) / 8);
    auto *info = reinterpret_cast<btrfs_ioctl_space_args *>(buffer.data());
    info->space_slots = slots;
    if (ioctl(pool, BTRFS_IOC_SPACE_INFO, info) || info->total_spaces > slots) return false;
    used = 0;
    for (uint64_t i = 0; i < info->total_spaces; ++i)
    {
      const auto& group = info->spaces[i];
      if (!(group.flags & BTRFS_BLOCK_GROUP_DATA)) continue;
      if (group.flags & BTRFS_BLOCK_GROUP_METADATA) return false;
      used += group.used_bytes;
    }
    return used >= payload;
  }

  bool both(bool swapped) const
  {
    return image(pool, live, false) == (swapped ? candidate : previous) &&
           image(pool, staged, false) == (swapped ? previous : candidate);
  }
  bool exchangeArtifact(String&)
  {
    return both(restoring) && renameat2(pool, staged, pool, live, RENAME_EXCHANGE) == 0 && both(!restoring);
  }
  bool adoptPlan(String&) { return both(true); }
  bool restorePlan(String&) { restoring = true; return both(true); }
  bool startProcess(String&)
  {
    if (!both(!restoring) || (abortStart && !restoring)) return false;
    started = true;
    return true;
  }
  void retireArtifact()
  {
    if (!started || !both(!restoring)) return;
    struct btrfs_ioctl_vol_args args = {};
    std::snprintf(args.name, sizeof(args.name), "%s", staged);
    retired = ioctl(pool, BTRFS_IOC_SNAP_DESTROY, &args) == 0;
  }
  void reportReceipt(ContainerInPlaceUpdateResult result, const String&)
  {
    acknowledged = retired && result == (abortStart ? ContainerInPlaceUpdateResult::rolledBack
                                                   : ContainerInPlaceUpdateResult::applied);
  }

  // The delete receipt precedes asynchronous cleaning. Wait only for the
  // retired tree, then independently verify its absence, charge and DATA.
  bool waitForRetiredTree(uint64_t removed) const
  {
#if defined(BTRFS_IOC_SUBVOL_SYNC_WAIT) && defined(BTRFS_SUBVOL_SYNC_WAIT_FOR_ONE)
    using Clock = std::chrono::steady_clock;
    auto barrier = [&](const char *stage, unsigned long request, void *args) {
      const auto start = Clock::now();
      const int rc = ioctl(pool, request, args);
      const int error = rc < 0 ? errno : 0;
      const auto elapsed = std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - start);
      std::fprintf(stderr, "swap-sync stage=%s removed=%llu rc=%d error=%d elapsed_ns=%lld\n",
                   stage, (unsigned long long)removed, rc, error, (long long)elapsed.count());
      // The cleaner may already have removed this ID. Only the subsequent
      // physical checks can confirm that, never ENOENT alone.
      return rc == 0 || (request == BTRFS_IOC_SUBVOL_SYNC_WAIT && rc == -1 && error == ENOENT);
    };
    struct btrfs_ioctl_subvol_wait wait = {};
    wait.subvolid = removed;
    wait.mode = BTRFS_SUBVOL_SYNC_WAIT_FOR_ONE;
    return barrier("before", BTRFS_IOC_SYNC, nullptr) &&
           barrier("wait-one", BTRFS_IOC_SUBVOL_SYNC_WAIT, &wait) &&
           barrier("after", BTRFS_IOC_SYNC, nullptr);
#else
    std::fprintf(stderr, "swap-sync unsupported headers removed=%llu\n", (unsigned long long)removed);
    return false;
#endif
  }

  bool released(uint64_t baseline) const
  {
    const uint64_t removed = abortStart ? candidate : previous;
    if (!waitForRetiredTree(removed)) return false;
    auto absent = [&](uint64_t tree, uint64_t object, uint32_t type, uint64_t first, uint64_t last) {
      struct btrfs_ioctl_search_args search = {};
      search.key.tree_id = tree;
      search.key.min_objectid = search.key.max_objectid = object;
      search.key.min_type = search.key.max_type = type;
      search.key.min_offset = first;
      search.key.max_offset = last;
      search.key.max_transid = UINT64_MAX;
      search.key.nr_items = 1;
      return ioctl(pool, BTRFS_IOC_TREE_SEARCH, &search) == 0 && !search.key.nr_items;
    };
    const uint64_t expected = abortStart ? previous : candidate;
    uint64_t used = 0;
    int rootGone = -1, quotaGone = -1, readError = -1;
    struct btrfs_qgroup_info_item charge = {};
    auto report = [&](const char *stage, int attempts, uint64_t observed, bool ok) {
      const int saved = errno;
      std::fprintf(stderr, "swap-release stage=%s attempts=%d ok=%d removed=%llu live=%llu expected=%llu "
                   "used=%llu baseline=%llu last_errno=%d root_absent=%d quota_absent=%d "
                   "read_error=%d rfer=%llu excl=%llu zero=%d\n",
                   stage, attempts, ok, (unsigned long long)removed, (unsigned long long)observed,
                   (unsigned long long)expected, (unsigned long long)used, (unsigned long long)baseline, saved,
                   rootGone, quotaGone, readError, (unsigned long long)le64toh(charge.rfer),
                   (unsigned long long)le64toh(charge.excl), !readError && !charge.rfer && !charge.excl);
      // A skipped predicate (-1) isn't evidence of presence. After failure
      // only, probe both trees separately from the last attempt.
      if (!ok && quotaGone < 0)
      {
        const bool root = absent(BTRFS_ROOT_TREE_OBJECTID, removed, BTRFS_ROOT_ITEM_KEY, 0, UINT64_MAX);
        const bool quota = absent(BTRFS_QUOTA_TREE_OBJECTID, 0, BTRFS_QGROUP_INFO_KEY, removed, removed);
        std::fprintf(stderr, "swap-post-failure root_absent=%d quota_absent=%d last_errno=%d\n", root, quota, errno);
      }
      errno = saved;
      return ok;
    };
    // Subvolume deletion is asynchronous. A cleanly absent qgroup or a
    // zero charge is acceptable. Never turn an ioctl error into a release.
    for (int attempt = 0; attempt < 100; ++attempt)
    {
      used = 0;
      charge = {};
      rootGone = quotaGone = readError = -1;
      if (syncfs(pool)) return report("syncfs", attempt + 1, 0, false);
      if (!dataUsed(pool, used)) return report("data-used", attempt + 1, 0, false);
      if (used == baseline &&
          (rootGone = absent(BTRFS_ROOT_TREE_OBJECTID, removed, BTRFS_ROOT_ITEM_KEY, 0, UINT64_MAX)) &&
          ((quotaGone = absent(BTRFS_QUOTA_TREE_OBJECTID, 0, BTRFS_QGROUP_INFO_KEY, removed, removed)) ||
           (!(readError = ProdigyBtrfs::readQuotaItem(pool, BTRFS_QGROUP_INFO_KEY, removed, charge)) &&
            !charge.rfer && !charge.excl)))
      {
        const auto observed = image(pool, live, false);
        return report("live", attempt + 1, observed, observed == expected);
      }
      usleep(50000);
    }
    return report("timeout", 100, 0, false);
  }
};

// This runs while both imageSwapTests roots exist in the private loop image.
// Child-only checkpoints bypass destructors. Exiting after link demonstrates
// process interruption, not persistence across power loss.
static bool journalPublicationTests(int pool, uint64_t live, uint64_t staged)
{
  constexpr const char *final = "1234.inplace.journal", *temporary = "1234.inplace.journal.tmp";
  const ContainerInPlaceArtifactJournal record {UINT64_MAX - 1, UINT64_MAX, live, staged};
  String encoded, failure;
  record.encode(encoded);
  bool retain = true;
  if (prodigyPublishContainerInPlaceJournal(pool, 1234, {}, retain, failure) || retain || !failure.size()) return false;
  retain = true;
  failure.clear();
  if (prodigyPublishContainerInPlaceJournal(-1, 1234, record, retain, failure) || retain || !failure.size()) return false;

  auto matches = [&](const char *name, const struct stat& original, const void *data, size_t size,
                     String *actual = nullptr) {
    ProdigyBundleArtifactFD file;
    file = openat(pool, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    struct stat current = {};
    char bytes[128];
    const bool ok = file >= 0 && !fstat(file, &current) && S_ISREG(current.st_mode) && current.st_nlink == 1 &&
                    original.st_dev == current.st_dev && original.st_ino == current.st_ino &&
                    read(file, bytes, sizeof(bytes)) == ssize_t(size) && !std::memcmp(bytes, data, size);
    if (ok && actual) actual->assign(reinterpret_cast<const uint8_t *>(bytes), size);
    return ok;
  };
  struct stat stale = {};
  // Exit before link, after link, after sync, then require a real parent sync failure.
  for (unsigned phase = 0; phase < 4; ++phase)
  {
    std::fprintf(stderr, "journal-publication phase=%u live=%llu staged=%llu\n", phase,
                 (unsigned long long)live, (unsigned long long)staged);
    if (phase == 2)
    {
      ProdigyBundleArtifactFD file;
      file = openat(pool, temporary, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
      if (file < 0 || write(file, "stale", 5) != 5 || fsync(file) || fstat(file, &stale) || fsync(pool)) return false;
    }
    const pid_t child = fork();
    if (child < 0) return false;
    if (!child)
    {
      static const int directory = pool;
      static const unsigned stop = phase;
      static unsigned step = 0;
      static struct stat anonymous = {};
      prodigyInPlaceJournalCheckpoint = [](int fd, bool linked) {
        struct stat current = {};
        const int flags = fcntl(fd, F_GETFL);
        if (step != unsigned(linked) || flags < 0 || (flags & O_TMPFILE) != O_TMPFILE ||
            fstat(fd, &current) || !S_ISREG(current.st_mode) || current.st_nlink != unsigned(linked)) _exit(1);
        if (!linked) anonymous = current;
        else
        {
          struct stat named = {};
          if (fstatat(directory, final, &named, AT_SYMLINK_NOFOLLOW) ||
              named.st_dev != anonymous.st_dev || named.st_ino != anonymous.st_ino ||
              current.st_dev != anonymous.st_dev || current.st_ino != anonymous.st_ino) _exit(2);
        }
        if (step++ == stop) _exit(100 + stop);
      };
      bool keep = false;
      String error;
      // O_PATH permits relative creation and linking, but not directory fsync.
      const int parent = phase == 3 ? openat(pool, ".", O_PATH | O_DIRECTORY | O_CLOEXEC) : pool;
      const bool published = prodigyPublishContainerInPlaceJournal(parent, 1234, record, keep, error);
      if (phase < 2 || step != 2 || !keep || published != (phase == 2) || bool(error.size()) != (phase == 3))
        _exit(3);
      _exit(100 + phase);
    }
    int status = 0;
    pid_t result;
    do result = waitpid(child, &status, 0); while (result < 0 && errno == EINTR);
    if (result != child || !WIFEXITED(status) || WEXITSTATUS(status) != int(100 + phase)) return false;

    ProdigyBundleArtifactFD scan;
    scan = openat(pool, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    Vector<String> names;
    if (scan < 0 || !ProdigyReceive::listDirectoryEntriesAt(scan, names) || names.size() != 2u + (phase != 0) + (phase == 2) ||
        BtrfsImageSwap::image(pool, BtrfsImageSwap::live, false) != live ||
        BtrfsImageSwap::image(pool, BtrfsImageSwap::staged, false) != staged) return false;
    if (!phase) continue;
    struct stat original = {};
    String actual;
    ContainerInPlaceArtifactJournal recovered = {};
    if (fstatat(pool, final, &original, AT_SYMLINK_NOFOLLOW) ||
        !matches(final, original, encoded.data(), encoded.size(), &actual) || !recovered.decode(actual) ||
        recovered.liveRoot != live || recovered.stagedRoot != staged ||
        recovered.liveDeploymentID != record.liveDeploymentID ||
        recovered.stagedDeploymentID != record.stagedDeploymentID) return false;
    // A later attempt with a different deployment cannot replace this owner.
    auto unrelated = record;
    unrelated.stagedDeploymentID = 42;
    failure.clear();
    retain = false;
    if (prodigyPublishContainerInPlaceJournal(pool, 1234, unrelated, retain, failure) ||
        !retain || !failure.size() || !matches(final, original, encoded.data(), encoded.size()) ||
        (phase == 2 && !matches(temporary, stale, "stale", 5)) || unlinkat(pool, final, 0) ||
        (phase == 2 && unlinkat(pool, temporary, 0)) || fsync(pool)) return false;
  }
  return true;
}

static bool imageSwapTests(int pool, TestSuite& suite)
{
  using Swap = BtrfsImageSwap;
  uint64_t live = Swap::image(pool, Swap::live, true), baseline = 0;
  if (!live || !Swap::dataUsed(pool, baseline))
  {
    std::fprintf(stderr, "swap-baseline live=%llu used=%llu last_errno=%d\n",
                 (unsigned long long)live, (unsigned long long)baseline, errno);
    return false;
  }
  for (bool abortStart : {false, true})
  {
    uint64_t candidate = Swap::image(pool, Swap::staged, true), overlap = 0;
    if (!candidate || candidate == live || !Swap::dataUsed(pool, overlap) || overlap != baseline + Swap::payload)
    {
      std::fprintf(stderr, "swap-overlap abort=%d candidate=%llu used=%llu baseline=%llu payload=%llu last_errno=%d\n",
                   abortStart, (unsigned long long)candidate, (unsigned long long)overlap,
                   (unsigned long long)baseline, (unsigned long long)Swap::payload, errno);
      return false;
    }
    if (!abortStart)
    {
      const bool published = journalPublicationTests(pool, live, candidate);
      std::fprintf(stderr, "journal-result ok=%d last_errno=%d\n", published, errno);
      suite.expect(published, "anonymous in-place journal survives process exits without replacing unrelated files");
      if (!published) return false;
    }
    Swap swap {pool, abortStart, live, candidate};
    const auto result = prodigyCompleteContainerInPlaceUpdate(swap);
    const bool passed = result == (abortStart ? ContainerInPlaceUpdateResult::rolledBack
                                              : ContainerInPlaceUpdateResult::applied) &&
                        swap.acknowledged && swap.released(baseline);
    std::fprintf(stderr, "swap-result abort=%d actual=%u expected=%u started=%d restoring=%d retired=%d ack=%d "
                 "used_overlap=%llu baseline=%llu ok=%d last_errno=%d\n", abortStart, unsigned(result),
                 unsigned(abortStart ? ContainerInPlaceUpdateResult::rolledBack : ContainerInPlaceUpdateResult::applied),
                 swap.started, swap.restoring, swap.retired, swap.acknowledged, (unsigned long long)overlap,
                 (unsigned long long)baseline, passed, errno);
    suite.expect(passed, abortStart ? "aborted swap restores the original tree and releases the failed candidate"
                                    : "applied swap retains the new tree and releases the predecessor");
    if (!passed) return false;
    if (!abortStart) live = candidate;
  }
  return true;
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
static bool receiveInterruption(int pool, const std::filesystem::path& root, uint8_t phase)
{
  using namespace ProdigyReceive;
  const pid_t child = fork();
  if (child < 0) return false;
  if (!child)
  {
    const int store = receiveStore(pool);
    if (store < 0) _exit(1);
    interruptAfterPhase = phase;
    interrupt = [](uint8_t at) { _exit(100 + at); };
    Intent intent = {};
    if (!begin(store, intent)) _exit(2);
    const int scratch = openat(store, intent.name().c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct btrfs_ioctl_vol_args args = {};
    std::strcpy(args.name, "candidate");
    if (scratch < 0 || ioctl(scratch, BTRFS_IOC_SUBVOL_CREATE, &args) || syncfs(scratch)) _exit(3);
    close(scratch);
    if (!phase) _exit(100); // Prepared, with an unpublished subvolume.
    (void)finish(store, intent);
    _exit(4);
  }
  int status = 0;
  pid_t result;
  do result = waitpid(child, &status, 0); while (result < 0 && errno == EINTR);
  if (result != child || !WIFEXITED(status) || WEXITSTATUS(status) != 100 + phase)
  {
    std::fprintf(stderr, "receive-child phase=%u waited=%d status=%d expected_exit=%d last_errno=%d\n",
                 unsigned(phase), result == child, status, 100 + phase, errno);
    return false;
  }
  ProdigyBundleArtifactFD store;
  store = receiveStore(pool);
  if (store < 0) return false;
  if (phase < 16)
  {
    Intent intent = {};
    if (fgetxattr(store, attribute, &intent, sizeof(intent)) != sizeof(intent) || intent.pid != uint64_t(child))
      return false;
    const auto scratch = root / intent.name();
    const auto metadata = scratch / ".prodigy-private";
    const auto marker = metadata / "create.pending";
    const uint8_t cut = phase ? phase : 8;
    if (std::filesystem::exists(scratch) != (cut >= 3 && cut < 14) ||
        std::filesystem::exists(metadata) != (cut >= 4 && cut < 13) ||
        std::filesystem::exists(scratch / "workspace") != (cut >= 5 && cut < 11) ||
        std::filesystem::exists(marker) != (cut >= 6 && cut < 12) ||
        (cut >= 6 && cut < 12 && (std::filesystem::file_size(marker) == 0) != (cut == 6)) ||
        std::filesystem::exists(scratch / "candidate") != (phase == 0)) return false;
  }
  else if (!noReceiveOwner(store)) return false;
  return recover(store) && noReceiveOwner(store) && std::filesystem::is_empty(root) && recover(store);
}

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
  if (!begin(store, intent) || recover(store) || begin(store, other)) return false;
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

// Both installation and in-place upgrade enter the same ownership primitives.
// Measure only their metadata and synchronous barriers, with no image extraction
// between begin and finish. Keep the predecessor live throughout the upgrade.
// The prior schedule uses shared preparation and retirement checks. The
// durable owner adds store fsyncs before mkdir and after clearing the intent.
static bool receiveOwnershipCost(int store, const std::filesystem::path& root, uint64_t previous)
{
  using namespace ProdigyReceive;
  using Clock = std::chrono::steady_clock;
  using Swap = BtrfsImageSwap;
  const char *entry = previous ? "upgrade" : "install";
  constexpr unsigned count = 30;
  for (unsigned pair = 0; pair < count; ++pair)
  {
    for (unsigned position = 0; position < 2; ++position)
    {
      const bool durable = (pair + position) % 2;
      Intent intent = {};
      std::string name;
      // Common admission sync outside the changed section. Both variants
      // include their own marker syncfs and final store fsync in the timing.
      if (syncfs(store))
      {
        std::fprintf(stderr, "receive-sync entry=%s pair=%u position=%u last_errno=%d\n", entry, pair, position, errno);
        return false;
      }
      const auto start = Clock::now();
      const bool began = durable ? begin(store, intent) : baselineBegin(store, name);
      const auto prepared = Clock::now();
      const bool finished = began && (durable ? finish(store, intent) : baselineFinish(store, name));
      const auto end = Clock::now();
      auto ns = [](Clock::duration d) -> long long {
        return std::chrono::duration_cast<std::chrono::nanoseconds>(d).count();
      };
      bool ok = finished && noReceiveOwner(store);
      for (const auto& child : std::filesystem::directory_iterator(root))
        if (!previous || child.path().filename() != Swap::live) ok = false;
      if (previous && Swap::image(store, Swap::live, false) != previous) ok = false;
      std::fprintf(stderr, "receive-cost entry=%s pair=%u position=%u mode=%s begin_ns=%lld retire_ns=%lld total_ns=%lld began=%d ok=%d\n",
                   entry, pair, position, durable ? "durable" : "prior_schedule", ns(prepared - start), ns(end - prepared),
                   ns(end - start), int(began), int(ok));
      if (!ok)
      {
        std::fprintf(stderr, "receive-check finished=%d last_errno=%d\n", finished, errno);
        return false;
      }
    }
  }
  return true;
}

static bool receiveOwnershipTests(int pool, const std::filesystem::path& parent, TestSuite& suite)
{
  const auto root = parent / "receive-store";
  if (mkdirat(pool, "receive-store", 0700))
  {
    std::fprintf(stderr, "receive-mkdir last_errno=%d\n", errno);
    return false;
  }
  for (uint8_t phase = 0; phase <= 17; ++phase)
  {
    const bool ok = receiveInterruption(pool, root, phase);
    if (!ok) std::fprintf(stderr, "receive-cut phase=%u last_errno=%d\n", unsigned(phase), errno);
    std::fprintf(stderr, "receive-restart phase=%u ok=%d\n", unsigned(phase), int(ok));
    if (!ok) return false;
  }
  ProdigyBundleArtifactFD store;
  store = receiveStore(pool);
  const bool protectedStore = store >= 0 && receiveRefusals(store, root);
  if (!protectedStore) std::fprintf(stderr, "receive-refusals opened=%d last_errno=%d\n", store >= 0, errno);
  suite.expect(protectedStore, "receive preserves live, malformed, foreign and unowned state");
  if (!protectedStore || !receiveOwnershipCost(store, root, 0)) return false;
  const auto previous = BtrfsImageSwap::image(store, BtrfsImageSwap::live, true);
  if (!previous) std::fprintf(stderr, "receive-previous last_errno=%d\n", errno);
  return previous && receiveOwnershipCost(store, root, previous);
}

static bool swapOwnershipTests(TestSuite& suite, const char *fixture, const std::filesystem::path& parent)
{
  {
    ProdigyBundleArtifactFD pool;
    pool = open(fixture, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    const bool reclaimed = pool >= 0 && imageSwapTests(pool, suite);
    suite.expect(reclaimed, "image fixture waits for physical reclamation before reuse");
    if (!reclaimed) return false;
  }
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
  return true;
}

enum class StorageFixture { combined, receiveOnly, swapOwnership };

static void storageOwnershipBtrfsTests(TestSuite& suite, const char *fixture, StorageFixture mode)
{
  const std::filesystem::path parent(fixture);
  const bool ready = testSimpleQuotaBoot(suite, parent);
  suite.expect(ready, "repeat Neuron boot retains simple quotas");
  if (!ready) return;
  if (mode != StorageFixture::receiveOnly && !swapOwnershipTests(suite, fixture, parent)) return;
  if (mode == StorageFixture::swapOwnership) return;
  ProdigyBundleArtifactFD pool;
  pool = open(fixture, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  suite.expect(pool >= 0 && receiveOwnershipTests(pool, parent, suite),
               "receive recovers every process exit and retires both install and upgrade owners");
}

static void receivedImageTests(TestSuite& suite)
{
  constexpr uint64_t mib = 1ULL << 20;
  constexpr uint64_t raw = 16384 * mib, grant = 64 * mib, room = 2048 * mib;
  suite.expect(prodigyArtifactReceiveFits(raw, room + 2 * grant, 8192 * mib - grant, grant, grant),
               "receive fits full quota plus physical stage at exact boundary");
  suite.expect(!prodigyArtifactReceiveFits(raw, raw, 8192 * mib, 0, grant),
               "receive charges predecessor until actual retirement");
  suite.expect(prodigyArtifactReceiveFits(raw, room + grant, 8192 * mib, grant, grant, true) &&
               prodigyArtifactScratchBytes(grant, true) == 1984 * mib &&
               prodigyArtifactScratchBytes(1024 * mib, true) == 1024 * mib,
               "equal local predecessor shares the fixed workspace with its temporary replacement");
  // Recheck after copying into the final pool. Charge all unused live
  // grants including the rollback root, credit only actual candidate bytes.
  for (const uint64_t next : {grant, uint64_t(1024 * mib)})
  {
    const uint64_t committed = 8192 * mib, unused = committed - next / 2;
    for (const uint64_t written : {uint64_t(0), next / 2, next})
    {
      const uint64_t needed = room + unused - written;
      suite.expect(prodigyArtifactReceiveFits(raw, needed, committed, unused, next, true, written) &&
                   !prodigyArtifactReceiveFits(raw, needed - 1, committed, unused, next, true, written) &&
                   !prodigyArtifactReceiveFits(raw, raw, committed, unused, next, true, next + 1),
                   "full commitment protects rollback and every unused grant at publish");
    }
  }
  suite.expect(prodigyArtifactBackingBytes(room, 16384) == 2047 * mib &&
               prodigyArtifactBackingBytes(prodigyArtifactScratchBytes(grant, true), 16384) == 1983 * mib &&
               prodigyArtifactBackingBytes(prodigyArtifactScratchBytes(1024 * mib, true), 16384) == 1023 * mib,
               "scratch includes measured top-level metadata and temporary image inside the single allowance");
  suite.expect(prodigyArtifactBackingBytes(room, mib) == room - mib &&
               prodigyArtifactBackingBytes(room, mib + 1) == room - 2 * mib &&
               !prodigyArtifactBackingBytes(room, 0) && !prodigyArtifactBackingBytes(room, room) &&
               !prodigyArtifactBackingBytes(room, UINT64_MAX) && !prodigyArtifactBackingBytes(UINT64_MAX, 1),
               "scratch rounds charged overhead up and rejects unknown or overflowing limits");
  suite.expect(!prodigyArtifactReceiveFits(raw, room + grant - 1, 8192 * mib, grant, grant, true) &&
               !prodigyArtifactReceiveFits(raw, raw, 0, 0, grant, true) &&
               !prodigyArtifactReceiveFits(raw, raw, 8192 * mib, 0, 1025 * mib, true),
               "equal overlap requires every byte, the old grant and the supported cap");
  suite.expect(!prodigyArtifactReceiveFits(raw, room + 2 * grant - 1, 8192 * mib - grant, grant, grant),
               "receive protects unused active grants from staging");
  suite.expect(!prodigyArtifactReceiveFits(raw, room - 1, 0, 0, grant) &&
               !prodigyArtifactReceiveFits(UINT64_MAX, UINT64_MAX, UINT64_MAX, 0, 1),
               "receive refuses short or overflowing capacity");

  char path[] = "/tmp/prodigy-receive-copy-XXXXXX";
  const char *created = mkdtemp(path);
  suite.expect(created != nullptr, "receive creates private copy fixture");
  if (!created) return;
  const std::filesystem::path root(created), source = root / "source", target = root / "copy";
  std::filesystem::create_directories(source / "rootfs");
  std::filesystem::create_directory(target);
  const auto original = source / "rootfs/file", copied = target / "rootfs/file";
  int fd = open(original.c_str(), O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0755);
  suite.expect(fd >= 0 && !ftruncate(fd, 8 * mib) && pwrite(fd, "abc", 3, 2 * mib) == 3 &&
               !fsetxattr(fd, "user.prodigy", "preserve", 8, 0) &&
               !link(original.c_str(), (source / "rootfs/alias").c_str()) &&
               !symlink("file", (source / "rootfs/ref").c_str()), "receive fixture has sparse bytes, attributes and links");
  if (fd >= 0) close(fd);
  auto run = [](std::vector<char *>& args) {
    pid_t child = fork();
    if (!child) { execvp(args[0], args.data()); _exit(127); }
    int status = 0;
    pid_t waited;
    do waited = child > 0 ? waitpid(child, &status, 0) : -1; while (child > 0 && waited < 0 && errno == EINTR);
    return child > 0 && waited == child && WIFEXITED(status) && !WEXITSTATUS(status);
  };
  String failure;
  using namespace ProdigyStorageOwnership;
  const bool copiedOK = copyArtifact(source.c_str(), target.c_str(), 4, run, &failure);
  suite.expect(copiedOK, "receive proves durable logical copy with hardlinks, symlink, sparse extents and xattrs");
  if (copiedOK) {
    suite.expect(!verifyArtifactCopy(source.string(), target.string(), 3), "receive enforces entry bound");
    suite.expect(!removexattr(copied.c_str(), "user.prodigy") &&
                 !verifyArtifactCopy(source.string(), target.string(), 4), "receive rejects missing xattr");
    struct stat meta {};
    suite.expect(!stat(original.c_str(), &meta) && !setxattr(copied.c_str(), "user.prodigy", "preserve", 8, 0),
                 "receive restores fixture attribute");
    fd = open(copied.c_str(), O_WRONLY | O_CLOEXEC);
    const timespec times[] = {meta.st_atim, meta.st_mtim};
    suite.expect(fd >= 0 && pwrite(fd, "aba", 3, 2 * mib) == 3 && !futimens(fd, times) &&
                 !verifyArtifactCopy(source.string(), target.string(), 4), "receive rejects changed bytes despite equal metadata");
    if (fd >= 0) close(fd);
    std::filesystem::remove(target / "rootfs/alias");
    suite.expect(!verifyArtifactCopy(source.string(), target.string(), 4), "receive rejects missing linked name");
  }
  std::filesystem::remove_all(root);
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
  receivedImageTests(suite);
  storageOwnershipUnitTests(suite);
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

  suite.expect(prodigySelectContainerStorageDeviceCount(64, 4) == 0, "container_storage_device_count_rejects_too_small_total");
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
