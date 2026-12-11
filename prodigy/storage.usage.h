#pragma once

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <limits>

#include <sys/stat.h>

// Estimate the allocated bytes of regular files, excluding holes. Shared or
// hard-linked extents may count more than once. A live tree walk may miss files
// that disappear or cannot be read.
inline bool prodigyApproximateAllocatedStorageBytes(const std::filesystem::path& path, uint64_t& usageBytes,
                                                    const std::atomic<bool> *stop = nullptr)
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
  const auto addAllocation = [&totalBytes](const struct stat& file) {
    constexpr uint64_t bytesPerBlock = 512;
    const uint64_t blocks = static_cast<uint64_t>(file.st_blocks);
    const uint64_t remaining = std::numeric_limits<uint64_t>::max() - totalBytes;
    totalBytes += blocks <= remaining / bytesPerBlock ? blocks * bytesPerBlock : remaining;
  };

  if (S_ISREG(status.st_mode))
  {
    addAllocation(status);
  }
  else
  {
    if (!S_ISDIR(status.st_mode))
    {
      return false;
    }

    namespace fs = std::filesystem;
    std::error_code error;
    fs::recursive_directory_iterator entry(path, fs::directory_options::skip_permission_denied, error);
    if (error)
    {
      return false;
    }

    for (; entry != fs::recursive_directory_iterator(); entry.increment(error))
    {
      if (stopped())
      {
        return false;
      }
      if (::lstat(entry->path().c_str(), &status) == 0 && S_ISREG(status.st_mode))
      {
        addAllocation(status);
      }
    }
  }

  if (stopped())
  {
    return false;
  }
  usageBytes = totalBytes;
  return true;
}
