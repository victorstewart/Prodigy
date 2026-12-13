#pragma once

#if defined(PRODIGY_QUALIFY_FINAL_LOGS) && PRODIGY_QUALIFY_FINAL_LOGS
#include <prodigy/sha256.digest.h>
#include <fcntl.h>
#include <memory>
#include <new>
#include <sys/stat.h>
#include <unistd.h>

// The caller verifies final writer exit and retains the birth-bound descriptor
// through this call. A stable file alone cannot establish writer exit.
static inline bool prodigyQualifyFinalOutput(int fd, dev_t expectedDevice, ino_t expectedInode,
                                             uint64_t& bytes, String& digest)
{
  bytes = 0;
  digest.clear();
  constexpr off_t limit = 4 * 1024 * 1024;
  auto inspect = [&](struct stat& st) {
    const int flags = ::fcntl(fd, F_GETFL);
    return flags >= 0 && (flags & O_ACCMODE) == O_RDONLY &&
           ::fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == 1 &&
           st.st_dev == expectedDevice && st.st_ino == expectedInode &&
           st.st_size >= 0 && st.st_size <= limit;
  };

  struct stat before = {}, after = {};
  if (!inspect(before)) return false;

  // One extra byte checks EOF, including for an empty stream. Refuse short
  // reads and interruptions instead of extending the shutdown path.
  const size_t size = static_cast<size_t>(before.st_size);
  std::unique_ptr<uint8_t[]> buffer(new (std::nothrow) uint8_t[size + 1]);
  if (!buffer || ::pread(fd, buffer.get(), size + 1, 0) != before.st_size ||
      !prodigyComputeSHA256Hex(buffer.get(), size, digest))
    return false;

  auto sameTime = [](const timespec& a, const timespec& b) {
    return a.tv_sec == b.tv_sec && a.tv_nsec == b.tv_nsec;
  };
  if (!inspect(after) || before.st_size != after.st_size ||
#if defined(__APPLE__)
      !sameTime(before.st_mtimespec, after.st_mtimespec) ||
      !sameTime(before.st_ctimespec, after.st_ctimespec))
#else
      !sameTime(before.st_mtim, after.st_mtim) ||
      !sameTime(before.st_ctim, after.st_ctim))
#endif
  {
    digest.clear();
    return false;
  }
  bytes = size;
  return true;
}
#endif
