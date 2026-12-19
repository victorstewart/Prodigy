#pragma once

#include <prodigy/child.process.signal.h>
#include <prodigy/neuron/container.storage.ownership.h>
#include <sys/file.h>
#include <sys/random.h>
#include <signal.h>
#include <limits>
#include <linux/btrfs_tree.h>

// The store flock serializes receivers. The versioned store attribute binds
// one private directory across exits, including before its marker exists.
// btrfs receive writes only into that directory's workspace; any subvolume
// left there by an interrupted receive is destroyed before the intent ends.
namespace ProdigyReceive
{
  // A startup child can inherit the same open file description before exec.
  // Release the lock when the worker finishes, even if that child still holds
  // a reference. The borrowed descriptor must outlive this guard.
  class ExclusiveLock {
    int held;
  public:
    explicit ExclusiveLock(int fd) : held(fd >= 0 && !flock(fd, LOCK_EX | LOCK_NB) ? fd : -1) {}
    ExclusiveLock(const ExclusiveLock&) = delete;
    ExclusiveLock& operator=(const ExclusiveLock&) = delete;
    explicit operator bool() const { return held >= 0; }
    ~ExclusiveLock()
    {
      if (held >= 0)
        while (flock(held, LOCK_UN) && errno == EINTR) {}
    }
  };

  inline constexpr char attribute[] = "user.prodigy.receive.v1";
  inline constexpr char prefix[] = ".receive.v1.";

  struct Intent {
    std::array<uint8_t, 16> generation = {};
    uint64_t inode = 0, pid = 0, start = 0;
    bool operator==(const Intent&) const = default;

    std::string name() const
    {
      std::string result = prefix;
      constexpr char hex[] = "0123456789abcdef";
      for (uint8_t byte : generation)
      {
        result += hex[byte >> 4];
        result += hex[byte & 15];
      }
      return result;
    }
  };
  static_assert(sizeof(Intent) == 40);

  static inline bool writeToFileDescriptor(int fd, const String& payload, String *failureReport = nullptr)
  {
    if (fd < 0)
    {
      if (failureReport)
      {
        failureReport->assign("file descriptor is invalid"_ctv);
      }
      return false;
    }

    uint64_t written = 0;
    while (written < payload.size())
    {
      ssize_t bytesWritten = write(fd, payload.data() + written, payload.size() - written);
      if (bytesWritten < 0)
      {
        if (errno == EINTR)
        {
          continue;
        }

        if (failureReport)
        {
          failureReport->snprintf<"write failed errno={itoa}({})"_ctv>(errno, String(strerror(errno)));
        }
        return false;
      }

      written += uint64_t(bytesWritten);
    }

    return true;
  }

  static inline bool readProcessStartTime(pid_t pid, uint64_t& startTime)
  {
    startTime = 0;
    if (pid <= 0)
    {
      return false;
    }

    String path = {};
    path.snprintf<"/proc/{itoa}/stat"_ctv>(uint64_t(pid));
    String contents = {};
    Filesystem::openReadAtClose(-1, path, contents);
    if (contents.size() == 0)
    {
      return false;
    }

    const char *terminal = contents.c_str() + contents.size();
    const char *closing = std::strrchr(contents.c_str(), ')');
    if (closing == nullptr || closing + 2 >= terminal || closing[1] != ' ' || closing[2] == 'Z')
    {
      return false;
    }

    // The suffix starts at field 3 (state); starttime is field 22.
    const char *cursor = closing + 2;
    for (uint32_t field = 3; field < 22; ++field)
    {
      while (cursor < terminal && *cursor != ' ') ++cursor;
      while (cursor < terminal && *cursor == ' ') ++cursor;
      if (cursor >= terminal)
      {
        return false;
      }
    }

    errno = 0;
    char *tail = nullptr;
    unsigned long long parsed = std::strtoull(cursor, &tail, 10);
    if (errno != 0 || tail == cursor || parsed == 0 ||
        (tail < terminal && *tail != ' ' && *tail != '\n'))
    {
      return false;
    }
    startTime = uint64_t(parsed);
    return true;
  }

  static inline String pendingCreatePayload(pid_t creatorPID, uint64_t creatorStartTime)
  {
    String payload = {};
    payload.assignItoa(uint64_t(creatorPID));
    payload.append(' ');
    String startTimeText = {};
    startTimeText.assignItoa(creatorStartTime);
    payload.append(startTimeText);
    payload.append("\n"_ctv);
    return payload;
  }

  static inline bool isLivePendingCreateOwner(pid_t creatorPID, uint64_t creatorStartTime)
  {
    if (creatorPID <= 0)
    {
      return false;
    }

    if (creatorStartTime != 0)
    {
      uint64_t observedStartTime = 0;
      if (readProcessStartTime(creatorPID, observedStartTime))
      {
        return observedStartTime == creatorStartTime;
      }
    }

    if (prodigySignalProcess(creatorPID, 0) == 0)
    {
      return true;
    }

    // Preserve the artifact on any indeterminate liveness result. ESRCH is the
    // only proof that a legacy PID-only owner no longer exists.
    return errno != ESRCH;
  }

  static inline bool storeLease(int store, struct stat& info)
  {
    return store >= 0 && !fstat(store, &info) && S_ISDIR(info.st_mode) && !info.st_uid &&
           !(info.st_mode & 0022) && !flock(store, LOCK_EX | LOCK_NB);
  }

  static inline bool privateDirectory(int parent, const char *name, dev_t device, ProdigyBundleArtifactFD& fd)
  {
    struct stat info = {};
    fd = ProdigyStorageOwnership::openEntry(parent, name, true);
    return fd >= 0 && !fstat(fd, &info) && info.st_dev == device && !info.st_uid &&
           (info.st_mode & 07777) == 0700;
  }

  // Admitting a prefix covers a short write only under the exact durable
  // intent. No received subvolume may exist before a full, synced marker.
  static inline bool markerMatches(int metadata, const Intent& intent, dev_t device, bool complete)
  {
    struct stat info = {};
    if (fstatat(metadata, "create.pending", &info, AT_SYMLINK_NOFOLLOW) || !S_ISREG(info.st_mode) ||
        info.st_dev != device || info.st_uid || (info.st_mode & 07777) != 0600 || info.st_nlink != 1)
      return false;
    const String expected = pendingCreatePayload(pid_t(intent.pid), intent.start);
    if (info.st_size < 0 || uint64_t(info.st_size) > expected.size() ||
        (complete && uint64_t(info.st_size) != expected.size())) return false;
    ProdigyBundleArtifactFD file;
    file = ProdigyStorageOwnership::openEntry(metadata, "create.pending", false);
    char bytes[64];
    return file >= 0 && read(file, bytes, sizeof(bytes)) == info.st_size &&
           !memcmp(bytes, expected.data(), size_t(info.st_size));
  }

  // A subvolume btrfs receive created directly in this workspace: never a
  // mount, a link, another filesystem or a tree that lives anywhere else.
  static inline uint64_t receivedSubvolume(int workspace, const char *name)
  {
    ProdigyBundleArtifactFD child;
    child = openat(workspace, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    struct stat parent = {}, root = {};
    struct statx mount = {}, childMount = {};
    struct btrfs_ioctl_get_subvol_info_args volume = {};
    uint128_t filesystem = 0, childFilesystem = 0;
    const auto tree = ProdigyStorageOwnership::subvolumeID(workspace);
    if (child < 0 || !tree || fstat(workspace, &parent) || fstat(child, &root) ||
        root.st_ino != BTRFS_FIRST_FREE_OBJECTID ||
        statx(workspace, "", AT_EMPTY_PATH, STATX_MNT_ID, &mount) ||
        statx(child, "", AT_EMPTY_PATH, STATX_MNT_ID, &childMount) ||
        !(mount.stx_mask & childMount.stx_mask & STATX_MNT_ID) || mount.stx_mnt_id != childMount.stx_mnt_id ||
        !ProdigyStorageOwnership::filesystemID(workspace, filesystem) ||
        !ProdigyStorageOwnership::filesystemID(child, childFilesystem) || filesystem != childFilesystem ||
        ioctl(child, BTRFS_IOC_GET_SUBVOL_INFO, &volume) < 0 || volume.treeid < BTRFS_FIRST_FREE_OBJECTID ||
        volume.parent_id != tree || volume.dirid != parent.st_ino ||
        strcmp(reinterpret_cast<const char *>(volume.name), name)) return 0;
    return volume.treeid;
  }

  // The marker is complete and synced before btrfs receive starts.
  static inline bool prepare(int store, const std::string& name, pid_t pid, uint64_t start, String *failure)
  {
    ProdigyBundleArtifactFD scratch, metadata, marker;
    scratch = ProdigyStorageOwnership::openEntry(store, name, true);
    if (scratch < 0 || mkdirat(scratch, ".prodigy-private", 0700) || mkdirat(scratch, "workspace", 0700)) return false;
    metadata = ProdigyStorageOwnership::openEntry(scratch, ".prodigy-private", true);
    if (metadata < 0) return false;
    marker = openat(metadata, "create.pending", O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (marker < 0 || !writeToFileDescriptor(marker, pendingCreatePayload(pid, start), failure)) return false;
    marker = -1;
    return !syncfs(store);
  }

  static inline bool listDirectoryEntriesAt(int directoryFD, Vector<String>& entries, String *failureReport = nullptr)
  {
    entries.clear();
    if (directoryFD < 0)
    {
      if (failureReport)
      {
        failureReport->assign("directory fd is invalid"_ctv);
      }
      return false;
    }

    int iteratorFD = dup(directoryFD);
    if (iteratorFD < 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"failed to duplicate directory fd errno={itoa}({})"_ctv>(errno, String(strerror(errno)));
      }
      return false;
    }

    DIR *dir = fdopendir(iteratorFD);
    if (dir == nullptr)
    {
      if (failureReport)
      {
        failureReport->snprintf<"fdopendir failed errno={itoa}({})"_ctv>(errno, String(strerror(errno)));
      }
      close(iteratorFD);
      return false;
    }

    bool ok = true;
    errno = 0;
    while (struct dirent *entry = readdir(dir))
    {
      const char *name = entry->d_name;
      if (name == nullptr || name[0] == '\0')
      {
        continue;
      }

      if ((name[0] == '.' && name[1] == '\0') || (name[0] == '.' && name[1] == '.' && name[2] == '\0'))
      {
        continue;
      }

      String entryName = {};
      entryName.assign(name);
      entries.push_back(entryName);
      errno = 0;
    }

    if (errno != 0)
    {
      ok = false;
      if (failureReport)
      {
        failureReport->snprintf<"readdir failed errno={itoa}({})"_ctv>(errno, String(strerror(errno)));
      }
    }

    closedir(dir);
    return ok;
  }

  // Retain the inspected descriptors across validation and removal. Legacy
  // scratch has no intent and still needs a complete abandoned marker.
  struct Scratch {
    ProdigyBundleArtifactFD root, metadata, work;
    bool workspace = false, marker = false;
    Vector<String> received;

    bool inspect(int store, const char *name, const Intent *intent)
    {
      struct stat parent = {};
      if (fstat(store, &parent) || !privateDirectory(store, name, parent.st_dev, root)) return false;
      Vector<String> entries;
      if (!listDirectoryEntriesAt(root, entries)) return false;
      bool hasPrivate = false;
      for (const auto& entry : entries)
      {
        if (entry == "workspace"_ctv) workspace = true;
        else if (entry == ".prodigy-private"_ctv) hasPrivate = true;
        else return false;
      }
      if (!hasPrivate) return intent && entries.empty();
      if (workspace)
      {
        if (!privateDirectory(root, "workspace", parent.st_dev, work) ||
            !listDirectoryEntriesAt(work, received)) return false;
        // An interrupted receive leaves only the subvolume it was creating.
        for (auto& child : received)
          if (!receivedSubvolume(work, child.c_str())) return false;
      }
      if (!privateDirectory(root, ".prodigy-private", parent.st_dev, metadata) ||
          !listDirectoryEntriesAt(metadata, entries)) return false;
      if (entries.empty()) return intent && received.empty();
      if (entries.size() != 1 || entries[0] != "create.pending"_ctv) return false;
      marker = true;
      struct stat info = {};
      if (intent) return markerMatches(metadata, *intent, parent.st_dev, !received.empty());
      return !fstatat(metadata, "create.pending", &info, AT_SYMLINK_NOFOLLOW) &&
             S_ISREG(info.st_mode) && !info.st_uid && info.st_nlink == 1 &&
             info.st_dev == parent.st_dev && (info.st_mode & 07777) == 0600;
    }

    bool retire(int store, const char *name)
    {
      struct stat opened = {}, current = {};
      if (fstat(root, &opened) || fstatat(store, name, &current, AT_SYMLINK_NOFOLLOW) ||
          current.st_dev != opened.st_dev || current.st_ino != opened.st_ino) return false;
      for (auto& child : received)
      {
        // Destroy by the inspected ID, never whatever now holds the name.
        struct btrfs_ioctl_vol_args_v2 args = {};
        args.flags = BTRFS_SUBVOL_SPEC_BY_ID;
        args.subvolid = receivedSubvolume(work, child.c_str());
        if (!args.subvolid || ioctl(work, BTRFS_IOC_SNAP_DESTROY_V2, &args)) return false;
      }
      if (!received.empty() && syncfs(root)) return false;
      if (workspace && unlinkat(root, "workspace", AT_REMOVEDIR)) return false;
      if (marker && unlinkat(metadata, "create.pending", 0)) return false;
      if (metadata >= 0 && unlinkat(root, ".prodigy-private", AT_REMOVEDIR)) return false;
      return !unlinkat(store, name, AT_REMOVEDIR) && !fsync(store);
    }
  };

  static inline bool readIntent(int store, const struct stat& info, Intent& intent, bool& found)
  {
    ssize_t bytes = fgetxattr(store, attribute, &intent, sizeof(intent));
    found = bytes >= 0;
    if (!found) return errno == ENODATA;
    return bytes == ssize_t(sizeof(intent)) && intent.inode == info.st_ino && intent.pid &&
           intent.pid <= uint64_t(std::numeric_limits<pid_t>::max()) && intent.start &&
           intent.generation != std::array<uint8_t, 16>{};
  }

  static inline bool release(int store, const Intent& intent, String *failure)
  {
    const auto name = intent.name();
    struct stat info = {};
    if (fstatat(store, name.c_str(), &info, AT_SYMLINK_NOFOLLOW) == 0)
    {
      Scratch scratch;
      if (!scratch.inspect(store, name.c_str(), &intent) || !scratch.retire(store, name.c_str()))
        return ProdigyStorageOwnership::fail(failure, "cannot verify or retire owned receive directory");
    }
    else if (errno != ENOENT || fsync(store))
      return ProdigyStorageOwnership::fail(failure, "cannot confirm receive directory retirement");

    // The preceding fsync covers a crash after rmdir. Never drop a different
    // generation, even if a previous attempt stopped just before removing it.
    Intent current;
    bool found = false;
    if (fstat(store, &info) || !readIntent(store, info, current, found) || !found || current != intent ||
        fremovexattr(store, attribute) || fsync(store))
      return ProdigyStorageOwnership::fail(failure, "cannot durably clear receive ownership");
    return true;
  }

  static inline bool ownIntent(const Intent& intent)
  {
    uint64_t start = 0;
    return intent.pid == uint64_t(getpid()) && readProcessStartTime(getpid(), start) && start == intent.start;
  }

  // The caller holds the store flock. Every receive in this process holds it
  // for its whole duration, so an intent of this very process that is still
  // present here belongs to an attempt whose finish() failed: retire it now
  // instead of waiting for a restart.
  static inline bool recover(int store, String *failure = nullptr, Vector<String> *inventory = nullptr)
  {
    struct stat info = {};
    Intent intent;
    bool found = false;
    Vector<String> local;
    auto& entries = inventory ? *inventory : local;
    ProdigyBundleArtifactFD scan;
    scan = openat(store, ".", O_DIRECTORY | O_RDONLY | O_CLOEXEC);
    if (!storeLease(store, info) || !readIntent(store, info, intent, found) ||
        scan < 0 || !listDirectoryEntriesAt(scan, entries, failure))
      return ProdigyStorageOwnership::fail(failure, "cannot establish receive ownership");
    const auto name = intent.name();
    for (auto& entry : entries)
    {
      if (entry.size() < sizeof(prefix) - 1 || memcmp(entry.data(), prefix, sizeof(prefix) - 1)) continue;
      if (!found || name != entry.c_str())
        return ProdigyStorageOwnership::fail(failure, "receive directory has no matching ownership intent");
    }
    if (!found) return true;
    if (!ownIntent(intent) && isLivePendingCreateOwner(pid_t(intent.pid), intent.start))
      return ProdigyStorageOwnership::fail(failure, "private receive creator may still be live");
    return release(store, intent, failure);
  }

  static inline bool finish(int store, const Intent& intent, String *failure = nullptr)
  {
    struct stat info = {};
    Intent current;
    bool found = false;
    if (!storeLease(store, info) || !readIntent(store, info, current, found) || !found ||
        current != intent || !ownIntent(intent))
      return ProdigyStorageOwnership::fail(failure, "private receive creator identity changed");
    return release(store, intent, failure);
  }

  static inline bool begin(int store, Intent& intent, String *failure = nullptr)
  {
    struct stat info = {};
    Intent next;
    next.pid = uint64_t(getpid());
    if (!storeLease(store, info) || !readProcessStartTime(getpid(), next.start) ||
        getrandom(next.generation.data(), next.generation.size(), 0) != ssize_t(next.generation.size()) ||
        next.generation == std::array<uint8_t, 16>{})
      return ProdigyStorageOwnership::fail(failure, "cannot acquire private receive ownership");
    next.inode = info.st_ino;
    const auto name = next.name();
    if (!fstatat(store, name.c_str(), &info, AT_SYMLINK_NOFOLLOW) || errno != ENOENT ||
        fsetxattr(store, attribute, &next, sizeof(next), XATTR_CREATE) || fsync(store))
      return ProdigyStorageOwnership::fail(failure, "cannot durably reserve private receive directory");
    intent = next;
    if (mkdirat(store, name.c_str(), 0700))
      return ProdigyStorageOwnership::fail(failure, "cannot create private receive directory");
    if (prepare(store, name, getpid(), intent.start, failure)) return true;
    // Only this creator may unwind a failed setup, after the directory
    // was actually created. Recovery must reject a still-live creator.
    if (!finish(store, intent, failure)) return false;
    return ProdigyStorageOwnership::fail(failure, "cannot prepare private receive directory");
  }
}
