#pragma once

#include <prodigy/neuron/container.storage.ownership.h>
#include <sys/file.h>
#include <sys/random.h>
#include <signal.h>
#include <limits>
#include <linux/btrfs_tree.h>

// The store flock serializes receivers. The versioned store attribute binds
// one private directory across exits, including before its marker exists.
namespace ProdigyReceive
{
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

#if defined(PRODIGY_STORAGE_OWNERSHIP_TESTING)
  inline uint8_t interruptAfterPhase = 255;
  inline void (*interrupt)(uint8_t) = nullptr;
  static inline bool checkpoint(uint8_t phase)
  {
    if (interruptAfterPhase != phase) return true;
    interruptAfterPhase = 255;
    if (interrupt) interrupt(phase);
    return false;
  }
#else
  static inline bool checkpoint(uint8_t) { return true; }
#endif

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

    if (kill(creatorPID, 0) == 0)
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
  // intent. The candidate must never exist before a full, synced marker.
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

  static inline bool ownedCandidate(int scratch)
  {
    ProdigyBundleArtifactFD candidate;
    candidate = openat(scratch, "candidate", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    struct stat parent = {}, child = {};
    struct statx mount = {}, childMount = {};
    struct btrfs_ioctl_get_subvol_info_args volume = {};
    uint128_t filesystem = 0, childFilesystem = 0;
    const auto tree = ProdigyStorageOwnership::subvolumeID(scratch);
    return candidate >= 0 && tree && !fstat(scratch, &parent) && !fstat(candidate, &child) &&
           child.st_ino == BTRFS_FIRST_FREE_OBJECTID && !child.st_uid &&
           !statx(scratch, "", AT_EMPTY_PATH, STATX_MNT_ID, &mount) &&
           !statx(candidate, "", AT_EMPTY_PATH, STATX_MNT_ID, &childMount) &&
           (mount.stx_mask & childMount.stx_mask & STATX_MNT_ID) && mount.stx_mnt_id == childMount.stx_mnt_id &&
           ProdigyStorageOwnership::filesystemID(scratch, filesystem) &&
           ProdigyStorageOwnership::filesystemID(candidate, childFilesystem) && filesystem == childFilesystem &&
           ioctl(candidate, BTRFS_IOC_GET_SUBVOL_INFO, &volume) >= 0 &&
           volume.treeid >= BTRFS_FIRST_FREE_OBJECTID && volume.parent_id == tree && volume.dirid == parent.st_ino &&
           !strcmp(reinterpret_cast<const char *>(volume.name), "candidate");
  }

  static inline bool prepare(int store, const std::string& name, pid_t pid, uint64_t start, String *failure)
  {
    ProdigyBundleArtifactFD scratch, metadata, marker;
    scratch = ProdigyStorageOwnership::openEntry(store, name, true);
    if (scratch < 0 || mkdirat(scratch, ".prodigy-private", 0700) || !checkpoint(4) ||
        mkdirat(scratch, "workspace", 0700) || !checkpoint(5)) return false;
    metadata = ProdigyStorageOwnership::openEntry(scratch, ".prodigy-private", true);
    if (metadata < 0) return false;
    marker = openat(metadata, "create.pending", O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (marker < 0 || !checkpoint(6) ||
        !writeToFileDescriptor(marker, pendingCreatePayload(pid, start), failure) || !checkpoint(7)) return false;
    marker = -1;
    return !syncfs(store) && checkpoint(8);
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
    ProdigyBundleArtifactFD root, metadata;
    bool workspace = false, marker = false, candidate = false;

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
        else if (entry == "candidate"_ctv) candidate = true;
        else return false;
      }
      if (!hasPrivate) return intent && entries.empty();
      if (workspace)
      {
        ProdigyBundleArtifactFD directory;
        if (!privateDirectory(root, "workspace", parent.st_dev, directory) ||
            !listDirectoryEntriesAt(directory, entries) || !entries.empty()) return false;
      }
      if (!privateDirectory(root, ".prodigy-private", parent.st_dev, metadata) ||
          !listDirectoryEntriesAt(metadata, entries)) return false;
      if (entries.empty()) return intent && !candidate;
      if (entries.size() != 1 || entries[0] != "create.pending"_ctv) return false;
      marker = true;
      struct stat info = {};
      if (intent)
      {
        if (!markerMatches(metadata, *intent, parent.st_dev, candidate)) return false;
      }
      else if (fstatat(metadata, "create.pending", &info, AT_SYMLINK_NOFOLLOW) ||
               !S_ISREG(info.st_mode) || info.st_uid || info.st_nlink != 1 ||
               info.st_dev != parent.st_dev || (info.st_mode & 07777) != 0600) return false;
      return !candidate || (workspace && ownedCandidate(root));
    }

    bool retire(int store, const char *name)
    {
      struct stat opened = {}, current = {};
      if (fstat(root, &opened) || fstatat(store, name, &current, AT_SYMLINK_NOFOLLOW) ||
          current.st_dev != opened.st_dev || current.st_ino != opened.st_ino) return false;
      if (candidate)
      {
        struct btrfs_ioctl_vol_args args = {};
        strcpy(args.name, "candidate");
        if (ioctl(root, BTRFS_IOC_SNAP_DESTROY, &args) || !checkpoint(9) ||
            syncfs(root) || !checkpoint(10)) return false;
      }
      if (workspace && (unlinkat(root, "workspace", AT_REMOVEDIR) || !checkpoint(11))) return false;
      if (marker && (unlinkat(metadata, "create.pending", 0) || !checkpoint(12))) return false;
      if (metadata >= 0 && (unlinkat(root, ".prodigy-private", AT_REMOVEDIR) || !checkpoint(13))) return false;
      return !unlinkat(store, name, AT_REMOVEDIR) && checkpoint(14) && !fsync(store) && checkpoint(15);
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
    else if (errno != ENOENT || fsync(store) || !checkpoint(15))
      return ProdigyStorageOwnership::fail(failure, "cannot confirm receive directory retirement");

    // The preceding fsync covers a crash after rmdir. Never drop a different
    // generation, even if a previous attempt stopped just before removing it.
    Intent current;
    bool found = false;
    if (fstat(store, &info) || !readIntent(store, info, current, found) || !found || current != intent ||
        fremovexattr(store, attribute) || !checkpoint(16) || fsync(store) || !checkpoint(17))
      return ProdigyStorageOwnership::fail(failure, "cannot durably clear receive ownership");
    return true;
  }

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
    if (isLivePendingCreateOwner(pid_t(intent.pid), intent.start))
      return ProdigyStorageOwnership::fail(failure, "private receive creator may still be live");
    return release(store, intent, failure);
  }

  static inline bool finish(int store, const Intent& intent, String *failure = nullptr)
  {
    struct stat info = {};
    Intent current;
    bool found = false;
    uint64_t start = 0;
    if (!storeLease(store, info) || !readIntent(store, info, current, found) || !found ||
        current != intent || intent.pid != uint64_t(getpid()) ||
        !readProcessStartTime(getpid(), start) || start != intent.start)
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
        fsetxattr(store, attribute, &next, sizeof(next), XATTR_CREATE) || !checkpoint(1) ||
        fsync(store) || !checkpoint(2))
      return ProdigyStorageOwnership::fail(failure, "cannot durably reserve private receive directory");
    intent = next;
    if (mkdirat(store, name.c_str(), 0700) || !checkpoint(3))
      return ProdigyStorageOwnership::fail(failure, "cannot create private receive directory");
#if defined(PRODIGY_STORAGE_OWNERSHIP_TESTING)
    const auto cut = interruptAfterPhase;
#endif
    if (prepare(store, name, getpid(), intent.start, failure)) return true;
#if defined(PRODIGY_STORAGE_OWNERSHIP_TESTING)
    if (cut != 255 && interruptAfterPhase == 255) return false;
#endif
    // Only this creator may unwind a failed setup, after the directory
    // was actually created. Recovery must reject a still-live creator.
    if (!finish(store, intent, failure)) return false;
    return ProdigyStorageOwnership::fail(failure, "cannot prepare private receive directory");
  }

#if defined(PRODIGY_STORAGE_OWNERSHIP_TESTING)
  static inline bool baselineBegin(int store, std::string& name)
  {
    struct stat info = {};
    uint64_t start = 0;
    std::string pattern = "/proc/self/fd/" + std::to_string(store) + "/.receive.XXXXXX";
    if (!storeLease(store, info) || !readProcessStartTime(getpid(), start) || !mkdtemp(pattern.data())) return false;
    name = pattern.substr(pattern.rfind('/') + 1);
    return prepare(store, name, getpid(), start, nullptr);
  }

  static inline bool baselineFinish(int store, const std::string& name)
  {
    Scratch scratch;
    return scratch.inspect(store, name.c_str(), nullptr) && !scratch.candidate && scratch.retire(store, name.c_str());
  }
#endif
}
