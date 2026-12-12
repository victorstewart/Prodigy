#pragma once

#include <prodigy/container.inplace.update.h>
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
