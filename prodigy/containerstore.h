#pragma once

#include <prodigy/bundle.artifact.h>
#include <prodigy/container.contract.h>
#include <prodigy/container.store.root.h>
#include <prodigy/directory.tree.h>

#include <cerrno>
#include <charconv>
#include <dirent.h>
#include <cstring>
#include <filesystem>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

class ContainerStore {
public:
  // Set at Neuron boot, before any worker or colocated Brain starts. A
  // managed store without its original proof remains unavailable. Never
  // redirect such a write to the parent used for extraction and recovery.
  using DownloadVerifier = bool (*)(int, uint64_t&);
  static constexpr char downloadChildName[] = "images";

  static void selectManagedDownloads(DownloadVerifier verifier)
  {
    imageDirectory = ContainerStoreRoot::appEntry(String(downloadChildName));
    verifyDownload = verifier;
  }

  static bool managedDownloads() { return imageDirectory.size() != 0; }

  // Worker only. The filesystem enforces the shared limit across processes.
  // This check lets outstanding deletions settle before refusing a request.
  static bool downloadReady(uint64_t bytes, bool waitForRelease = false)
  {
    if (!managedDownloads()) return true;
    if (!verifyDownload) return false;
    uint64_t available = 0;
    if (!verifyDownload(-1, available)) return false;
    if (available >= bytes) return true;
    if (!waitForRelease) return false;
    ProdigyBundleArtifactFD dir;
    dir = ::open(imageDirectory.c_str(), O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    return dir >= 0 && !::syncfs(dir) && verifyDownload(dir, available) && available >= bytes;
  }

private:
  static inline String imageDirectory;
  static inline DownloadVerifier verifyDownload = nullptr;

  static const String& imageRoot()
  {
    return managedDownloads() ? imageDirectory : ContainerStoreRoot::app();
  }

  static inline bytell_hash_set<uint64_t> contents;

  struct AdoptedAppArtifactIdentity {
    String path;
    String sha256;
    uint64_t bytes = 0;
    dev_t device = 0;
    ino_t inode = 0;
  };
  static inline bytell_hash_map<uint64_t, AdoptedAppArtifactIdentity> adoptedAppArtifactIdentities;

  static String errnoString(int err)
  {
    String text = {};
    text.assign(strerror(err));
    return text;
  }

  static String pathForContainerImageWithinRoot(const String& storeRoot, uint64_t deploymentID)
  {
    String path = {};
    path.assign(storeRoot);
    if (path.size() == 0 || path[path.size() - 1] != '/')
    {
      path.append('/');
    }

    String filename = {};
    filename.snprintf<"{itoa}.zst"_ctv>(deploymentID);
    path.append(filename);
    return path;
  }

  static bool writeAll(int fd, const String& payload, String *failureReport = nullptr)
  {
    uint64_t written = 0;
    while (written < payload.size())
    {
      ssize_t result = ::write(fd, payload.data() + written, size_t(payload.size() - written));
      if (result > 0)
      {
        written += uint64_t(result);
        continue;
      }

      if (result < 0 && errno == EINTR)
      {
        continue;
      }

      if (failureReport)
      {
        int err = errno;
        failureReport->snprintf<"blob write failed errno={itoa}({})"_ctv>(uint64_t(err), errnoString(err));
      }
      return false;
    }

    return true;
  }

  static bool fsyncParentDirectory(const String& finalPath, String *failureReport = nullptr)
  {
    String parentPath = {};
    prodigyDirname(finalPath, parentPath);
    if (parentPath.size() == 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"blob parent directory is missing for {}"_ctv>(finalPath);
      }
      return false;
    }

    int dirfd = Filesystem::openDirectoryAt(-1, parentPath, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0)
    {
      if (failureReport)
      {
        int err = errno;
        failureReport->snprintf<"failed to open blob parent directory {} errno={itoa}({})"_ctv>(parentPath, uint64_t(err), errnoString(err));
      }
      return false;
    }

    bool ok = (::fsync(dirfd) == 0);
    int syncErrno = errno;
    ::close(dirfd);
    if (ok == false && failureReport)
    {
      failureReport->snprintf<"failed to fsync blob parent directory {} errno={itoa}({})"_ctv>(parentPath, uint64_t(syncErrno), errnoString(syncErrno));
    }

    return ok;
  }

  static bool atomicWriteFile(const String& finalPath, const String& payload, String *failureReport = nullptr,
                              bool managedBlob = false)
  {
    String parentPath = {};
    prodigyDirname(finalPath, parentPath);
    if (parentPath.size() == 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"blob parent directory is missing for {}"_ctv>(finalPath);
      }
      return false;
    }

    if (managedBlob ? parentPath != imageDirectory : !ensureDirectoryTree(parentPath, 0755, failureReport))
    {
      return false;
    }

    String tempPath = {};
    tempPath.assign(parentPath);
    if (tempPath[tempPath.size() - 1] != '/')
    {
      tempPath.append('/');
    }
    tempPath.append(".containerstore.tmp.XXXXXX"_ctv);
    tempPath.addNullTerminator();

    int fd = ::mkstemp(reinterpret_cast<char *>(tempPath.data()));
    if (fd < 0)
    {
      if (failureReport)
      {
        int err = errno;
        failureReport->snprintf<"failed to create temporary blob path for {} errno={itoa}({})"_ctv>(finalPath, uint64_t(err), errnoString(err));
      }
      return false;
    }

    bool ok = true;
    String createdTempPath = {};
    createdTempPath.assign(reinterpret_cast<const char *>(tempPath.data()));

    if (::fchmod(fd, S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH) != 0)
    {
      ok = false;
      if (failureReport)
      {
        int err = errno;
        failureReport->snprintf<"failed to chmod temporary blob {} errno={itoa}({})"_ctv>(createdTempPath, uint64_t(err), errnoString(err));
      }
    }

    if (ok && managedBlob)
    {
      uint64_t available = 0;
      // This is the actual inode, including during a duplicate publication.
      // Reserve the payload before copying it. No accounting by filename or
      // credit for expected unlink, retention or rollback is needed.
      if (!verifyDownload || !verifyDownload(fd, available) || available < payload.size() ||
          ::fallocate(fd, 0, 0, off_t(payload.size())))
      {
        ok = false;
        if (failureReport) failureReport->assign("download storage unavailable for full artifact"_ctv);
      }
    }

    if (ok && writeAll(fd, payload, failureReport) == false)
    {
      ok = false;
    }

    if (ok && ::fsync(fd) != 0)
    {
      ok = false;
      if (failureReport)
      {
        int err = errno;
        failureReport->snprintf<"failed to fsync temporary blob {} errno={itoa}({})"_ctv>(createdTempPath, uint64_t(err), errnoString(err));
      }
    }

    if (::close(fd) != 0 && ok)
    {
      ok = false;
      if (failureReport)
      {
        int err = errno;
        failureReport->snprintf<"failed to close temporary blob {} errno={itoa}({})"_ctv>(createdTempPath, uint64_t(err), errnoString(err));
      }
    }

    String finalPathText = {};
    finalPathText.assign(finalPath);
    if (ok && ::rename(createdTempPath.c_str(), finalPathText.c_str()) != 0)
    {
      ok = false;
      if (failureReport)
      {
        int err = errno;
        failureReport->snprintf<"failed to rename temporary blob {} -> {} errno={itoa}({})"_ctv>(createdTempPath, finalPath, uint64_t(err), errnoString(err));
      }
    }

    if (ok && fsyncParentDirectory(finalPath, failureReport) == false)
    {
      ok = false;
    }

    if (ok == false)
    {
      (void)::unlink(createdTempPath.c_str());
    }

    return ok;
  }

  static bool verifyStoredBlobAtPath(
      const String& finalPath,
      const String& expectedDigest,
      uint64_t expectedBytes,
      String *actualDigest = nullptr,
      uint64_t *actualBytes = nullptr,
      String *failureReport = nullptr)
  {
    if (failureReport)
    {
      failureReport->clear();
    }
    if (actualDigest)
    {
      actualDigest->clear();
    }
    if (actualBytes)
    {
      *actualBytes = 0;
    }

    if (prodigyFileReadable(finalPath) == false)
    {
      if (failureReport)
      {
        failureReport->snprintf<"container blob is not readable: {}"_ctv>(finalPath);
      }
      return false;
    }

    String computedDigest = {};
    uint64_t computedBytes = 0;
    if (prodigyFileMatchesExpectedSHA256HexAndSize(finalPath, expectedDigest, expectedBytes, computedDigest, &computedBytes, failureReport) == false)
    {
      if (actualDigest)
      {
        *actualDigest = std::move(computedDigest);
      }
      if (actualBytes)
      {
        *actualBytes = computedBytes;
      }
      return false;
    }

    if (actualDigest)
    {
      *actualDigest = std::move(computedDigest);
    }
    if (actualBytes)
    {
      *actualBytes = computedBytes;
    }
    return true;
  }

  static bool storeBlobAtPath(
      const String& finalPath,
      const String& containerBlob,
      String *actualDigest = nullptr,
      uint64_t *actualBytes = nullptr,
      const String *expectedDigest = nullptr,
      const uint64_t *expectedBytes = nullptr,
      String *failureReport = nullptr)
  {
    if (failureReport)
    {
      failureReport->clear();
    }
    if (actualDigest)
    {
      actualDigest->clear();
    }
    if (actualBytes)
    {
      *actualBytes = 0;
    }

    String computedDigest = {};
    if (prodigyComputeSHA256Hex(containerBlob, computedDigest, failureReport) == false)
    {
      return false;
    }

    uint64_t payloadBytes = containerBlob.size();
    if (expectedDigest != nullptr)
    {
      if (prodigyIsSHA256HexDigest(*expectedDigest) == false)
      {
        if (failureReport)
        {
          failureReport->snprintf<"expected container blob sha256 is invalid: {}"_ctv>(*expectedDigest);
        }
        return false;
      }

      if (computedDigest != *expectedDigest)
      {
        if (failureReport)
        {
          failureReport->snprintf<"container blob sha256 mismatch expected={} actual={}"_ctv>(*expectedDigest, computedDigest);
        }
        return false;
      }
    }

    if (expectedBytes != nullptr && payloadBytes != *expectedBytes)
    {
      if (failureReport)
      {
        failureReport->snprintf<"container blob size mismatch expected={itoa} actual={itoa}"_ctv>(*expectedBytes, payloadBytes);
      }
      return false;
    }

    if (atomicWriteFile(finalPath, containerBlob, failureReport, managedDownloads()) == false)
    {
      return false;
    }

    String verifiedDigest = {};
    uint64_t verifiedBytes = 0;
    if (verifyStoredBlobAtPath(finalPath, computedDigest, payloadBytes, &verifiedDigest, &verifiedBytes, failureReport) == false)
    {
      (void)Filesystem::eraseFile(finalPath);
      (void)fsyncParentDirectory(finalPath);
      return false;
    }

    if (actualDigest != nullptr)
    {
      *actualDigest = std::move(verifiedDigest);
    }

    if (actualBytes != nullptr)
    {
      *actualBytes = verifiedBytes;
    }

    return true;
  }

  static bool validateAppContainerArtifactContract(const String& containerBlob, String *failureReport = nullptr)
  {
    String headerText = prodigyDiscombobulatorBlobHeaderText();
    String header = {};
    header.assign(containerBlob.substr(0, headerText.size(), Copy::yes));
    if (prodigyValidateDiscombobulatorBlobHeaderText(header, failureReport) == false)
    {
      return false;
    }
    // A blob that is exactly the contract header carries no zstd/Btrfs
    // payload.
    if (containerBlob.size() <= headerText.size())
    {
      if (failureReport)
      {
        failureReport->assign("app container artifact payload required"_ctv);
      }
      return false;
    }
    return true;
  }

  static bool storeAppContainerBlobAtPath(
      const String& finalPath,
      const String& containerBlob,
      String *actualDigest = nullptr,
      uint64_t *actualBytes = nullptr,
      const String *expectedDigest = nullptr,
      const uint64_t *expectedBytes = nullptr,
      String *failureReport = nullptr)
  {
    if (failureReport)
    {
      failureReport->clear();
    }
    if (actualDigest)
    {
      actualDigest->clear();
    }
    if (actualBytes)
    {
      *actualBytes = 0;
    }
    if (validateAppContainerArtifactContract(containerBlob, failureReport) == false)
    {
      return false;
    }

    return storeBlobAtPath(finalPath, containerBlob, actualDigest, actualBytes, expectedDigest, expectedBytes, failureReport);
  }

  static bool containsAtPath(uint64_t deploymentID, const String& path)
  {
    if (contents.contains(deploymentID))
    {
      if (prodigyFileReadable(path))
      {
        return true;
      }

      contents.erase(deploymentID);
      adoptedAppArtifactIdentities.erase(deploymentID);
      return false;
    }

    if (prodigyFileReadable(path))
    {
      contents.insert(deploymentID);
      return true;
    }

    return false;
  }

public:

  // Every state directory is created with all of its ancestors and a named
  // failure; see prodigyEnsureDirectoryTree.
  static bool ensureDirectoryTree(const String& path, mode_t mode, String *failureReport = nullptr)
  {
    return prodigyEnsureDirectoryTree(path, mode, failureReport);
  }

  struct PreparedAppArtifact {
    uint64_t deploymentID = 0;
    String stagePath = {};
    String finalPath = {};
    String sha256 = {};
    uint64_t bytes = 0;
    dev_t device = 0;
    ino_t inode = 0;
    dev_t publishedDevice = 0;
    ino_t publishedInode = 0;
    bool prepared = false;
    bool published = false;
    bool reusedExisting = false;
    bool downloadBlocked = false;
    uint64_t retrySpace = 0;

    // Wait for an actual increase when kernel allocation failed despite
    // the last observed charge. Never debit the same failed attempt twice.
    void waitForStorage(uint64_t requested)
    {
      downloadBlocked = true;
      retrySpace = requested;
      uint64_t available = 0;
      if (verifyDownload && verifyDownload(-1, available) && available >= requested &&
          available != UINT64_MAX) retrySpace = available + 1;
    }
  };

  // Worker-thread only: validates, writes, fsyncs, and verifies an isolated
  // stage. It deliberately never updates `contents` or the live final path.
  static bool prepareAppArtifactAtPath(
      PreparedAppArtifact& prepared,
      uint64_t deploymentID,
      const String& stagePath,
      const String& containerBlob,
      const String& expectedDigest,
      uint64_t expectedBytes,
      String *failureReport = nullptr)
  {
    prepared = {};
    String mutableStagePath = {};
    mutableStagePath.assign(stagePath);
    String stageParent = {};
    String finalParent = {};
    String finalPath = pathForContainerImage(deploymentID);
    prodigyDirname(mutableStagePath, stageParent);
    prodigyDirname(finalPath, finalParent);
    if (mutableStagePath.size() == 0 || expectedDigest.size() == 0 || stageParent != finalParent ||
        storeAppContainerBlobAtPath(mutableStagePath, containerBlob, nullptr, nullptr, &expectedDigest, &expectedBytes, failureReport) == false)
    {
      if (stageParent != finalParent && failureReport) failureReport->assign("prepared container artifact must stage in final store directory"_ctv);
      return false;
    }
    struct stat metadata = {};
    if (::stat(mutableStagePath.c_str(), &metadata) != 0)
    {
      if (failureReport) failureReport->assign("prepared container artifact disappeared after verification"_ctv);
      return false;
    }
    prepared.deploymentID = deploymentID;
    prepared.stagePath = mutableStagePath;
    prepared.finalPath = finalPath;
    prepared.sha256 = expectedDigest;
    prepared.bytes = expectedBytes;
    prepared.device = metadata.st_dev;
    prepared.inode = metadata.st_ino;
    prepared.prepared = true;
    return true;
  }

  // All inbound roles stage beside the final inode. The kernel accounts
  // retained, interrupted and concurrent writes, including a duplicate
  // attempt until its private inode is actually gone.
  static bool prepareDownloadedAppArtifact(
      PreparedAppArtifact& prepared, uint64_t deploymentID, const String& stageSuffix,
      const String& blob, const String& digest, uint64_t expectedBytes, String& failure)
  {
    prepared = {};
    String path = pathForContainerImage(deploymentID);
    struct stat existing = {};
    if (managedDownloads() && !::lstat(path.c_str(), &existing))
    {
      // A verified duplicate needs neither an extra inode nor a reservation.
      // Recheck it on the publication worker after Ring authorization.
      String actual;
      if (!downloadReady(0))
      {
        prepared.downloadBlocked = true;
        failure.assign("download storage proof unavailable"_ctv);
        return false;
      }
      if (!S_ISREG(existing.st_mode) || expectedBytes != blob.size() ||
          !validateAppContainerArtifactContract(blob, &failure) ||
          !prodigyComputeSHA256Hex(blob, actual, &failure) || actual != digest ||
          !verifyStoredBlobAtPath(path, digest, expectedBytes, nullptr, nullptr, &failure)) return false;
      prepared.deploymentID = deploymentID;
      prepared.finalPath = path;
      prepared.sha256 = digest;
      prepared.bytes = expectedBytes;
      prepared.device = existing.st_dev;
      prepared.inode = existing.st_ino;
      prepared.prepared = prepared.reusedExisting = true;
      return true;
    }
    if (!downloadReady(blob.size(), true))
    {
      prepared.downloadBlocked = true;
      failure.assign("waiting for download capacity before artifact staging"_ctv);
      return false;
    }
    path.append(stageSuffix);
    path.addNullTerminator();
    int fd = ::mkstemp(reinterpret_cast<char *>(path.data()));
    if (fd < 0)
    {
      if (managedDownloads() && (errno == EDQUOT || errno == ENOSPC))
        prepared.waitForStorage(blob.size());
      failure.assign("container artifact stage creation failed"_ctv);
      return false;
    }
    ::close(fd);
    if (prepareAppArtifactAtPath(prepared, deploymentID, path, blob, digest, expectedBytes, &failure)) return true;
    const int error = errno;
    (void)::unlink(path.c_str());
    if (managedDownloads() && (error == EDQUOT || error == ENOSPC ||
        failure == "download storage unavailable for full artifact"_ctv || !downloadReady(blob.size())))
      prepared.waitForStorage(blob.size());
    return false;
  }

  // Worker-thread only, after the Ring owner has granted publication. Never
  // replaces an existing final path; this prevents a late job overwriting a
  // replacement artifact. Parent fsync remains off the Ring.
  static bool publishPreparedAppArtifact(PreparedAppArtifact& prepared, String *failureReport = nullptr)
  {
    if (!downloadReady(0, false))
    {
      prepared.downloadBlocked = true;
      if (failureReport) failureReport->assign("download storage proof changed before publication"_ctv);
      return false;
    }
    if (prepared.prepared && !prepared.published && prepared.reusedExisting && prepared.stagePath.empty())
    {
      struct stat actual = {};
      if (!verifyStoredBlobAtPath(prepared.finalPath, prepared.sha256, prepared.bytes, nullptr, nullptr, failureReport) ||
          ::lstat(prepared.finalPath.c_str(), &actual) || !S_ISREG(actual.st_mode) ||
          actual.st_dev != prepared.device || actual.st_ino != prepared.inode) return false;
      prepared.publishedDevice = actual.st_dev;
      prepared.publishedInode = actual.st_ino;
      prepared.published = true;
      return true;
    }
    if (prepared.prepared == false || prepared.published ||
        verifyStoredBlobAtPath(prepared.stagePath, prepared.sha256, prepared.bytes, nullptr, nullptr, failureReport) == false)
    {
      return false;
    }
    struct stat stage = {};
    if (::stat(prepared.stagePath.c_str(), &stage) != 0 || stage.st_dev != prepared.device || stage.st_ino != prepared.inode)
    {
      if (failureReport) failureReport->assign("prepared container artifact identity changed before publish"_ctv);
      return false;
    }
    // link(2) is an atomic no-replace publish because stage and final share the
    // store directory. The unlink only removes our verified staging name.
    if (::link(prepared.stagePath.c_str(), prepared.finalPath.c_str()) != 0)
    {
      const int linkError = errno;
      if (managedDownloads() && (linkError == EDQUOT || linkError == ENOSPC))
        prepared.waitForStorage(prepared.bytes);
      errno = linkError;
      // Duplicate stores are idempotent only when the existing immutable
      // artifact independently verifies as the exact expected bytes. It is
      // never ours to delete during late completion cleanup.
      if (errno == EEXIST && verifyStoredBlobAtPath(prepared.finalPath, prepared.sha256, prepared.bytes, nullptr, nullptr, failureReport))
      {
        struct stat existing = {};
        if (::stat(prepared.finalPath.c_str(), &existing) == 0)
        {
          prepared.published = true;
          prepared.reusedExisting = true;
          prepared.publishedDevice = existing.st_dev;
          prepared.publishedInode = existing.st_ino;
          if (::unlink(prepared.stagePath.c_str()) == 0)
          {
            return fsyncParentDirectory(prepared.finalPath, failureReport);
          }
        }
      }
      if (failureReport && failureReport->size() == 0)
      {
        int err = errno;
        failureReport->snprintf<"container artifact publish refused errno={itoa}({})"_ctv>(uint64_t(err), errnoString(err));
      }
      return false;
    }
    // From this point finalPath is a store-owned immutable inode, even if
    // staging cleanup below reports an error. It is never rolled back by a
    // stale asynchronous request.
    prepared.published = true;
    prepared.publishedDevice = prepared.device;
    prepared.publishedInode = prepared.inode;
    if (::unlink(prepared.stagePath.c_str()) != 0 || fsyncParentDirectory(prepared.finalPath, failureReport) == false)
    {
      return false;
    }
    struct stat finalMetadata = {};
    if (::stat(prepared.finalPath.c_str(), &finalMetadata) != 0 || finalMetadata.st_dev != prepared.device || finalMetadata.st_ino != prepared.inode)
    {
      if (failureReport) failureReport->assign("published container artifact identity changed"_ctv);
      return false;
    }
    prepared.publishedDevice = finalMetadata.st_dev;
    prepared.publishedInode = finalMetadata.st_ino;
    return true;
  }

  // Ring-thread only, after a second caller authority/epoch check. This is the
  // sole point where an asynchronously published artifact enters the cache.
  static bool adoptPreparedAppArtifact(const PreparedAppArtifact& prepared)
  {
    if (prepared.prepared == false || prepared.published == false) return false;
    String finalPath = {};
    finalPath.assign(prepared.finalPath);
    struct stat metadata = {};
    if (::stat(finalPath.c_str(), &metadata) != 0 || metadata.st_dev != prepared.publishedDevice || metadata.st_ino != prepared.publishedInode) return false;
    contents.insert(prepared.deploymentID);
    AdoptedAppArtifactIdentity identity;
    identity.path = finalPath;
    identity.sha256 = prepared.sha256;
    identity.bytes = prepared.bytes;
    identity.device = metadata.st_dev;
    identity.inode = metadata.st_ino;
    adoptedAppArtifactIdentities.insert_or_assign(prepared.deploymentID, std::move(identity));
    return true;
  }

  // Worker-thread only. Before publication, removes only this operation's
  // staging inode. A published immutable final path can be shared by another
  // accepted request, so normal ContainerStore lifecycle owns its removal.
  // Parent fsync stays off the Ring.
  // Removes regular files named "<deploymentID>.zst<marker><6 mkstemp
  // characters>" directly in the store directory, unless owned(deploymentID)
  // says a live preparation may hold that deployment's stage.  Final
  // artifacts and every other writer's temporaries never match the pattern.
  // Returns the number of files removed.
  template <typename Owned>
  static uint32_t sweepOrphanedStageFiles(const char *marker, Owned&& owned)
  {
    String root = {};
    if (managedDownloads() && !verifyDownload) return 0;
    root.assign(imageRoot());
    const int rootFD = ::open(root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (rootFD < 0) return 0;
    DIR *directory = ::fdopendir(rootFD);
    if (directory == nullptr)
    {
      ::close(rootFD);
      return 0;
    }
    const size_t markerLength = std::strlen(marker);
    uint32_t removed = 0;
    while (const struct dirent *entry = ::readdir(directory))
    {
      const char *name = entry->d_name;
      size_t digits = 0;
      while (name[digits] >= '0' && name[digits] <= '9') ++digits;
      // The deployment ID is written by itoa: 1-20 digits, no leading zero.
      if (digits == 0 || digits > 20 || (name[0] == '0' && digits > 1)) continue;
      if (std::strncmp(name + digits, ".zst", 4) != 0) continue;
      const char *suffix = name + digits + 4;
      if (std::strncmp(suffix, marker, markerLength) != 0) continue;
      const char *unique = suffix + markerLength;
      if (std::strlen(unique) != 6) continue;
      bool mkstempSuffix = true;
      for (size_t index = 0; index < 6; ++index)
      {
        const char c = unique[index];
        mkstempSuffix = mkstempSuffix && ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'));
      }
      uint64_t deploymentID = 0;
      if (mkstempSuffix == false || std::from_chars(name, name + digits, deploymentID).ec != std::errc{} || owned(deploymentID)) continue;
      struct stat metadata = {};
      if (::fstatat(rootFD, name, &metadata, AT_SYMLINK_NOFOLLOW) != 0 || S_ISREG(metadata.st_mode) == false) continue;
      if (::unlinkat(rootFD, name, 0) == 0) removed += 1;
    }
    if (removed > 0) (void)::fsync(rootFD);
    ::closedir(directory);
    return removed;
  }

  static void discardPreparedAppArtifact(PreparedAppArtifact& prepared)
  {
    String path = {};
    path.assign(prepared.stagePath);
    struct stat metadata = {};
    if (path.size() && ::stat(path.c_str(), &metadata) == 0 &&
        metadata.st_dev == prepared.device && metadata.st_ino == prepared.inode)
    {
      (void)::unlink(path.c_str());
      (void)fsyncParentDirectory(path);
    }
    prepared = {};
  }

  static inline bool autoDestroy; // false if brain, else true

  static bool atomicWriteRuntimeFile(const String& finalPath, const String& payload, String *failureReport = nullptr)
  {
    return atomicWriteFile(finalPath, payload, failureReport);
  }

  static bool removeRuntimeFile(const String& path, String *failureReport = nullptr)
  {
    String terminatedPath(path);
    if (::unlink(terminatedPath.c_str()) != 0 && errno != ENOENT)
    {
      if (failureReport) failureReport->assign("could not unlink runtime journal"_ctv);
      return false;
    }
    return fsyncParentDirectory(path, failureReport);
  }

  static String pathForContainerImage(uint64_t deploymentID)
  {
    return pathForContainerImageWithinRoot(imageRoot(), deploymentID);
  }

#if PRODIGY_DEBUG

  static bool debugCacheContains(uint64_t deploymentID)
  {
    return contents.contains(deploymentID);
  }
#endif

  static void get(uint64_t deploymentID, String& containerBlob)
  {
    Filesystem::openReadAtClose(-1, pathForContainerImage(deploymentID), containerBlob);
  }

  static bool store(
      uint64_t deploymentID,
      const String& containerBlob,
      String *actualDigest = nullptr,
      uint64_t *actualBytes = nullptr,
      const String *expectedDigest = nullptr,
      const uint64_t *expectedBytes = nullptr,
      String *failureReport = nullptr)
  {
    if (!downloadReady(containerBlob.size()))
    {
      if (failureReport) failureReport->assign("download storage unavailable"_ctv);
      return false;
    }
    if (storeAppContainerBlobAtPath(
            pathForContainerImage(deploymentID),
            containerBlob,
            actualDigest,
            actualBytes,
            expectedDigest,
            expectedBytes,
            failureReport) == false)
    {
      return false;
    }

    contents.insert(deploymentID);
    return true;
  }

  static bool verify(
      uint64_t deploymentID,
      const String& expectedDigest,
      uint64_t expectedBytes,
      String *actualDigest = nullptr,
      uint64_t *actualBytes = nullptr,
      String *failureReport = nullptr)
  {
    return verifyStoredBlobAtPath(
        pathForContainerImage(deploymentID),
        expectedDigest,
        expectedBytes,
        actualDigest,
        actualBytes,
        failureReport);
  }

  static bool clone(uint64_t sourceDeploymentID, uint64_t targetDeploymentID)
  {
    if (sourceDeploymentID == targetDeploymentID)
    {
      if (contains(targetDeploymentID))
      {
        return true;
      }

      String existingBlob;
      get(sourceDeploymentID, existingBlob);

      if (existingBlob.size() == 0)
      {
        return false;
      }

      contents.insert(targetDeploymentID);
      return true;
    }

    String containerBlob;
    get(sourceDeploymentID, containerBlob);

    if (containerBlob.size() == 0)
    {
      return false;
    }

    return store(targetDeploymentID, containerBlob);
  }

  static bool contains(uint64_t deploymentID)
  {
    return containsAtPath(deploymentID, pathForContainerImage(deploymentID));
  }

  // Ring-safe readiness check for an artifact that was admitted through the
  // verified worker pipeline. A process restart deliberately loses this
  // receipt and must re-stage/re-adopt before it can attest the exact image.
  static bool containsAppArtifactBytes(
      uint64_t deploymentID, uint64_t expectedBytes, const String *expectedDigest = nullptr)
  {
    String path = pathForContainerImage(deploymentID);
    if (!expectedBytes || !containsAtPath(deploymentID, path)) return false;
    struct stat metadata = {};
    if (::stat(path.c_str(), &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        uint64_t(metadata.st_size) != expectedBytes) return false;
    if (!expectedDigest) return true;
    const auto adopted = adoptedAppArtifactIdentities.find(deploymentID);
    return adopted != adoptedAppArtifactIdentities.end() && adopted->second.path == path &&
        adopted->second.sha256 == *expectedDigest && adopted->second.bytes == expectedBytes &&
        adopted->second.device == metadata.st_dev && adopted->second.inode == metadata.st_ino;
  }

  static void destroy(uint64_t deploymentID)
  {
    contents.erase(deploymentID);
    adoptedAppArtifactIdentities.erase(deploymentID);
    if (!managedDownloads() || verifyDownload) Filesystem::eraseFile(pathForContainerImage(deploymentID));
  }
};
