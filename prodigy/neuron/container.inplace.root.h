#pragma once

#include <prodigy/container.inplace.update.h>
#include <prodigy/neuron/container.btrfs.grow.h>
#include <prodigy/neuron/container.storage.ownership.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

// Reads the identity an in-place artifact root keeps across rename
// (prodigyContainerArtifactRootIdentity) from the filesystem.
static inline bool prodigyReadContainerArtifactRootIdentity(const char *path, uint64_t& identity)
{
  struct stat status = {};
  if (::lstat(path, &status) != 0 || S_ISDIR(status.st_mode) == false) return false;
  uint64_t subvolume = 0;
  if (uint64_t(status.st_ino) == prodigyBtrfsSubvolumeRootInode)
  {
    int root = ::open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (root < 0) return false;
    subvolume = ProdigyStorageOwnership::subvolumeID(root);
    ::close(root);
  }
  identity = prodigyContainerArtifactRootIdentity(uint64_t(status.st_ino), subvolume);
  return true;
}

static inline String prodigyContainerInPlaceJournalName(uint128_t uuid)
{
  String name;
  name.assignItoa(uuid);
  name.append(".inplace.journal"_ctv);
  return name;
}

#if defined(PRODIGY_STORAGE_OWNERSHIP_TESTING)
inline void (*prodigyInPlaceJournalCheckpoint)(int fd, bool linked) = nullptr;
#endif

// Publish only a fully synced v1 record. Before link the inode has no name
// to recover. Once publication is uncertain, preserve both roots and any
// existing journal for the recovery owner.
static inline bool prodigyPublishContainerInPlaceJournal(int parent, uint128_t uuid,
                                                         const ContainerInPlaceArtifactJournal& journal,
                                                         bool& retainStaging, String& failure)
{
  retainStaging = false;
  if (!uuid || !journal.complete(failure)) return false;
  String encoded;
  journal.encode(encoded);
  String name = prodigyContainerInPlaceJournalName(uuid);
  ProdigyBundleArtifactFD file;
  file = openat(parent, ".", O_TMPFILE | O_WRONLY | O_CLOEXEC, 0600);
  if (file < 0)
  {
    failure.snprintf<"in-place artifact journal open failed errno={itoa}"_ctv>(uint64_t(errno));
    return false;
  }
  const ssize_t written = ::write(file, encoded.data(), encoded.size());
  if (written != ssize_t(encoded.size()) || fsync(file))
  {
    failure.snprintf<"in-place artifact journal write or sync failed errno={itoa}"_ctv>(
        uint64_t(written >= 0 && written != ssize_t(encoded.size()) ? EIO : errno));
    return false;
  }
#if defined(PRODIGY_STORAGE_OWNERSHIP_TESTING)
  if (prodigyInPlaceJournalCheckpoint) prodigyInPlaceJournalCheckpoint(file, false);
#endif
  retainStaging = true;
  if (linkat(file, "", parent, name.c_str(), AT_EMPTY_PATH))
  {
    failure.snprintf<"in-place artifact journal link failed errno={itoa}"_ctv>(uint64_t(errno));
    return false;
  }
#if defined(PRODIGY_STORAGE_OWNERSHIP_TESTING)
  if (prodigyInPlaceJournalCheckpoint) prodigyInPlaceJournalCheckpoint(file, true);
#endif
  if (fsync(parent))
  {
    failure.snprintf<"in-place artifact journal directory sync failed errno={itoa}"_ctv>(uint64_t(errno));
    return false;
  }
  return true;
}

// The owner verifies pool identity and matches the journal and names under
// the store lock. A missing name on retry still requires physical proof.
class ProdigyInPlaceRetirement {
  friend class ContainerManager;
#if defined(PRODIGY_STORAGE_OWNERSHIP_TESTING)
  friend struct BtrfsImageSwap;
#endif

  // Called with a verified pool and pair. readPair refreshes both IDs
  // in place. Only a revalidated orientation is eligible for retirement.
  template <typename VerifyProcessRoot, typename Exchange, typename ReadPair, typename ReadJournal>
  static const char *orient(const ContainerInPlaceArtifactJournal& journal, const uint64_t& liveID,
                            const uint64_t& stagedID, uint64_t expectedDeploymentID, bool processRunning,
                            VerifyProcessRoot&& verifyProcessRoot, Exchange&& exchange,
                            ReadPair&& readPair, ReadJournal&& readJournal)
  {
    using Resolution = ContainerInPlaceStagingResolution;
    auto resolve = [&]() {
      return prodigyResolveContainerInPlaceStaging(&journal, liveID, stagedID, expectedDeploymentID, processRunning);
    };
    const auto choice = resolve();
    if (choice == Resolution::unresolved || (processRunning && !verifyProcessRoot()))
      return "root or deployment mismatch";
    if (choice == Resolution::exchangeThenRetireStaging)
    {
      const uint64_t previous = liveID;
      ContainerInPlaceArtifactJournal check;
      if (exchange() || !readPair() || stagedID != previous || resolve() != Resolution::retireStaging ||
          !readJournal(check) || check != journal)
        return "exchange failed or unverified";
    }
    return nullptr;
  }

  // A successful delete schedules asynchronous cleaning. Neither disappearance
  // of a pathname nor a missed wait on an already cleaned ID proves release.
  static bool release(int pool, uint64_t removed, uint64_t observed)
  {
    if (removed < BTRFS_FIRST_FREE_OBJECTID || (observed && observed != removed)) return false;
    if (observed)
    {
      struct btrfs_ioctl_vol_args_v2 args = {};
      args.flags = BTRFS_SUBVOL_SPEC_BY_ID;
      args.subvolid = removed;
      if (ioctl(pool, BTRFS_IOC_SNAP_DESTROY_V2, &args)) return false;
    }
#if defined(BTRFS_IOC_SUBVOL_SYNC_WAIT) && defined(BTRFS_SUBVOL_SYNC_WAIT_FOR_ONE)
    struct btrfs_ioctl_subvol_wait wait = {};
    wait.subvolid = removed;
    wait.mode = BTRFS_SUBVOL_SYNC_WAIT_FOR_ONE;
    if (ioctl(pool, BTRFS_IOC_SYNC) ||
        (ioctl(pool, BTRFS_IOC_SUBVOL_SYNC_WAIT, &wait) && errno != ENOENT) ||
        ioctl(pool, BTRFS_IOC_SYNC) ||
        ProdigyBtrfs::readQuotaMode(pool) != ProdigyBtrfs::QuotaMode::simple) return false;

    auto count = [&](uint64_t tree, uint64_t object, uint32_t type, uint64_t first, uint64_t last) {
      struct btrfs_ioctl_search_args search = {};
      search.key.tree_id = tree;
      search.key.min_objectid = search.key.max_objectid = object;
      search.key.min_type = search.key.max_type = type;
      search.key.min_offset = first;
      search.key.max_offset = last;
      search.key.max_transid = UINT64_MAX;
      search.key.nr_items = 1;
      return ioctl(pool, BTRFS_IOC_TREE_SEARCH, &search) ? -1 : int(search.key.nr_items);
    };
    if (count(BTRFS_ROOT_TREE_OBJECTID, removed, BTRFS_ROOT_ITEM_KEY, 0, UINT64_MAX) != 0) return false;
    const int quota = count(BTRFS_QUOTA_TREE_OBJECTID, 0, BTRFS_QGROUP_INFO_KEY, removed, removed);
    if (quota != 1) return quota == 0;
    struct btrfs_qgroup_info_item charge = {};
    return !ProdigyBtrfs::readQuotaItem(pool, BTRFS_QGROUP_INFO_KEY, removed, charge) &&
           !charge.rfer && !charge.excl;
#else
    (void)pool;
    (void)removed;
    return false;
#endif
  }
};
