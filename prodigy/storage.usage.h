#pragma once

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <limits>

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

// Only a published payload is eligible. Check the Ring-owned turn before
// touching backend fields that cold preparation can modify on its worker.
// A legacy direct payload has no loop members.
inline constexpr bool prodigyStoragePayloadPublished(const auto& owner)
{
  return !owner.storageTurnHeld && !owner.pendingDestroy && !owner.storagePayloadPath.empty() &&
         (!owner.storageUsesLoopFilesystem || (!owner.storageRootPath.empty() && !owner.storageLoopDevices.empty()));
}

// Estimate the allocated bytes of regular files, excluding holes. Shared or
// hard-linked extents may count more than once. A live tree walk races the
// store: a file or directory removed between being listed and being inspected
// (ENOENT, or ENOTDIR when a directory was replaced) is simply gone and counts
// as zero, and the walk stays complete. Admission control requires a complete
// walk: any other failure to inspect an entry (EACCES, EIO, ...) discards the
// sample. Without requireComplete such an entry is skipped.
inline bool prodigyStorageEntryVanished(int error)
{
  return error == ENOENT || error == ENOTDIR;
}

inline bool prodigyApproximateAllocatedStorageBytesAt(int directoryFD, uint64_t& totalBytes,
                                                      const std::atomic<bool> *stop, bool requireComplete)
{
  const auto addAllocation = [&totalBytes](const struct stat& file) {
    constexpr uint64_t bytesPerBlock = 512;
    const uint64_t blocks = static_cast<uint64_t>(file.st_blocks);
    const uint64_t remaining = std::numeric_limits<uint64_t>::max() - totalBytes;
    totalBytes += blocks <= remaining / bytesPerBlock ? blocks * bytesPerBlock : remaining;
  };
  // A failure to inspect an entry: fatal only when the walk must be complete.
  const auto unreadable = [&](int error) -> bool {
    return prodigyStorageEntryVanished(error) || !requireComplete;
  };

  DIR *directory = ::fdopendir(directoryFD);
  if (directory == nullptr)
  {
    const int error = errno;
    ::close(directoryFD);
    return unreadable(error);
  }
  bool ok = true;
  while (ok)
  {
    if (stop && stop->load(std::memory_order_relaxed))
    {
      ok = false;
      break;
    }
    errno = 0;
    const struct dirent *entry = ::readdir(directory);
    if (entry == nullptr)
    {
      if (errno != 0) ok = unreadable(errno);
      break;
    }
    if (std::strcmp(entry->d_name, ".") == 0 || std::strcmp(entry->d_name, "..") == 0) continue;
    struct stat status = {};
    if (::fstatat(::dirfd(directory), entry->d_name, &status, AT_SYMLINK_NOFOLLOW) != 0)
    {
      ok = unreadable(errno);
      continue;
    }
    if (S_ISREG(status.st_mode))
    {
      addAllocation(status);
    }
    else if (S_ISDIR(status.st_mode))
    {
      const int child = ::openat(::dirfd(directory), entry->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
      if (child < 0)
      {
        ok = unreadable(errno);
        continue;
      }
      ok = prodigyApproximateAllocatedStorageBytesAt(child, totalBytes, stop, requireComplete);
    }
  }
  ::closedir(directory);
  return ok;
}

inline bool prodigyApproximateAllocatedStorageBytes(const std::filesystem::path& path, uint64_t& usageBytes,
                                                    const std::atomic<bool> *stop = nullptr, bool requireComplete = false)
{
  const auto stopped = [stop] { return stop && stop->load(std::memory_order_relaxed); };
  if (stopped())
  {
    return false;
  }

  struct stat status = {};
  if (::stat(path.c_str(), &status) != 0)
  {
    return false;
  }

  uint64_t totalBytes = 0;
  if (S_ISREG(status.st_mode))
  {
    constexpr uint64_t bytesPerBlock = 512;
    const uint64_t blocks = static_cast<uint64_t>(status.st_blocks);
    totalBytes = blocks <= std::numeric_limits<uint64_t>::max() / bytesPerBlock ? blocks * bytesPerBlock
                                                                                : std::numeric_limits<uint64_t>::max();
  }
  else
  {
    if (!S_ISDIR(status.st_mode))
    {
      return false;
    }
    const int root = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (root < 0)
    {
      return false;
    }
    if (!prodigyApproximateAllocatedStorageBytesAt(root, totalBytes, stop, requireComplete))
    {
      return false;
    }
  }

  if (stopped())
  {
    return false;
  }
  usageBytes = totalBytes;
  return true;
}
