#pragma once

#include <charconv>
#include <cerrno>
#include <cstdint>
#include <fcntl.h>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>

// A container's working set is the cgroup v2 charge (memory.current) minus
// memory.stat's inactive_file: the page cache the kernel reclaims first when
// the cgroup approaches memory.high or memory.max. This is the kubelet and
// cAdvisor working-set definition. It starts from the charged total the limit
// is enforced against, so anon, kernel, sock, shmem and any later charge type
// stay counted without enumerating memory.stat fields that differ between
// kernels; only the one clearly reclaimable bucket is removed. Hot file pages
// on the active list stay counted because evicting them costs the workload.
inline bool prodigyParseCgroupUnsigned(std::string_view text, uint64_t& value)
{
  while (!text.empty() && (text.back() == '\n' || text.back() == ' ')) text.remove_suffix(1);
  const auto end = text.data() + text.size();
  const auto parsed = std::from_chars(text.data(), end, value);
  return !text.empty() && parsed.ec == std::errc() && parsed.ptr == end;
}

// A timeout can only reclaim an unused grant when the full margin is
// available. Round the charge up so a partial MiB never counts as free.
inline uint64_t prodigyContainerMemoryCurrentMiB(std::string_view current)
{
  uint64_t bytes = 0;
  if (current.empty() || !prodigyParseCgroupUnsigned(current, bytes)) return UINT64_MAX;
  constexpr uint64_t MiB = 1024 * 1024;
  return bytes / MiB + (bytes % MiB != 0);
}

inline bool prodigyMemoryStatValue(std::string_view memoryStat, std::string_view key, uint64_t& value)
{
  while (!memoryStat.empty())
  {
    const size_t newline = memoryStat.find('\n');
    std::string_view line = memoryStat.substr(0, newline);
    memoryStat.remove_prefix(newline == std::string_view::npos ? memoryStat.size() : newline + 1);
    if (line.size() <= key.size() || line.substr(0, key.size()) != key || line[key.size()] != ' ') continue;
    return prodigyParseCgroupUnsigned(line.substr(key.size() + 1), value);
  }
  return false;
}

// Fails closed: without both files no working set is reported, rather than
// reporting the page-cache-inclusive charge as used memory.
inline bool prodigyContainerMemoryWorkingSetBytes(std::string_view memoryCurrent, std::string_view memoryStat,
                                                  uint64_t& workingSetBytes)
{
  uint64_t current = 0;
  uint64_t inactiveFile = 0;
  if (!prodigyParseCgroupUnsigned(memoryCurrent, current) ||
      !prodigyMemoryStatValue(memoryStat, "inactive_file", inactiveFile)) return false;
  // memory.stat is per-CPU batched and can briefly exceed the charge.
  workingSetBytes = inactiveFile < current ? current - inactiveFile : 0;
  return true;
}

// Returns a diagnostic if any part of the cgroup update cannot be verified.
template<typename ReadLimit, typename WriteLimit>
inline const char *prodigyApplyContainerMemoryLimit(uint32_t memoryMiB,
                                                   ReadLimit readLimit, WriteLimit writeLimit)
{
  auto parseBytes = [](std::string_view text, uint64_t& value) {
    const auto end = text.data() + text.size();
    const auto parsed = std::from_chars(text.data(), end, value);
    return parsed.ec == std::errc() && parsed.ptr == end;
  };

  const uint64_t targetBytes = uint64_t(memoryMiB) * 1024 * 1024;
  const std::string target = std::to_string(targetBytes);
  const std::string oldMax = readLimit("memory.max");
  const std::string oldLow = readLimit("memory.low");
  const std::string oldHigh = readLimit("memory.high");
  uint64_t oldMaxBytes = 0;
  if (memoryMiB == 0 || oldLow.empty() || oldHigh.empty() ||
      (oldMax != "max" && !parseBytes(oldMax, oldMaxBytes)))
    return "could not read the current container memory limits";

  // A shrink is judged against the same working set the memory scaler sees.
  // The kernel reclaims the excluded inactive page cache under the new limit.
  if (oldMax == "max" || targetBytes < oldMaxBytes)
  {
    uint64_t workingSet = 0;
    if (!prodigyContainerMemoryWorkingSetBytes(readLimit("memory.current"), readLimit("memory.stat"), workingSet) ||
        workingSet >= targetBytes)
      return "container memory working set is at or above the requested hard limit";
  }

  if (writeLimit("memory.low", target) && writeLimit("memory.high", target) &&
      (oldMax == target || writeLimit("memory.max", target)))
    return nullptr;

  // A write can change a limit even when its readback fails. Restore every
  // changed control, including the hard limit, and verify them individually.
  auto restore = [&](const char *name, const std::string& original) {
    return readLimit(name) == original || writeLimit(name, original);
  };
  const bool restoredMax = restore("memory.max", oldMax);
  const bool restoredHigh = restore("memory.high", oldHigh);
  const bool restoredLow = restore("memory.low", oldLow);
  if (!restoredMax || !restoredHigh || !restoredLow)
    return "could not restore and verify the original container memory limits";
  return "could not apply and verify the container memory limits";
}

// Limits fit in one short read; memory.stat is a few KiB of key/value lines.
inline std::string prodigyReadCgroupTextAt(int cgroupFD, const char *name)
{
  const int fd = openat(cgroupFD, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) return {};
  std::string contents;
  char buffer[4096];
  ssize_t size = 0;
  while ((size = read(fd, buffer, sizeof(buffer))) > 0 && contents.size() < 65536)
    contents.append(buffer, size_t(size));
  close(fd);
  if (size < 0 || contents.empty() || contents.size() >= 65536) return {};
  if (contents.back() == '\n') contents.pop_back();
  return contents;
}

inline bool prodigyWriteVerifiedCgroupFileAt(int cgroupFD, const char *name, const std::string& bytes)
{
  // Avoid synchronous reclaim when updating the cgroup of a running app.
  const int fd = openat(cgroupFD, name, O_WRONLY | O_TRUNC | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) return false;
  const bool written = write(fd, bytes.data(), bytes.size()) == ssize_t(bytes.size());
  close(fd);
  return written && prodigyReadCgroupTextAt(cgroupFD, name) == bytes;
}

inline const char *prodigyApplyContainerMemoryLimitAt(int sliceFD, uint32_t memoryMiB)
{
  auto readLimit = [&](const char *name) -> std::string { return prodigyReadCgroupTextAt(sliceFD, name); };
  auto writeLimit = [&](const char *name, const std::string& bytes) { return prodigyWriteVerifiedCgroupFileAt(sliceFD, name, bytes); };
  return prodigyApplyContainerMemoryLimit(memoryMiB, readLimit, writeLimit);
}

// The background child cgroup's limits: memory.max at its share of the
// container, memory.high at 7/8 of that so the kernel reclaims the child's
// page cache before it reaches the hard limit. A shrink below the child's
// charge reclaims, or OOM-kills only the child; the container is untouched.
inline const char *prodigyApplyBackgroundChildMemoryLimitAt(int childFD, uint32_t childMemoryMiB)
{
  if (childFD < 0 || childMemoryMiB == 0) return "the background child cgroup is unavailable";
  const auto oldHigh = prodigyReadCgroupTextAt(childFD, "memory.high");
  const auto oldMax = prodigyReadCgroupTextAt(childFD, "memory.max");
  if (oldHigh.empty() || oldMax.empty()) return "cannot read the background child memory limits";
  const uint64_t maxBytes = uint64_t(childMemoryMiB) * 1024 * 1024;
  if (prodigyWriteVerifiedCgroupFileAt(childFD, "memory.high", std::to_string((maxBytes / 8) * 7)) &&
      prodigyWriteVerifiedCgroupFileAt(childFD, "memory.max", std::to_string(maxBytes)))
    return nullptr;
  // A failed readback can follow a successful write. Restore both controls
  // before the caller rolls the slice back to its previous limit.
  const bool restoredMax = prodigyReadCgroupTextAt(childFD, "memory.max") == oldMax ||
                           prodigyWriteVerifiedCgroupFileAt(childFD, "memory.max", oldMax);
  const bool restoredHigh = prodigyReadCgroupTextAt(childFD, "memory.high") == oldHigh ||
                            prodigyWriteVerifiedCgroupFileAt(childFD, "memory.high", oldHigh);
  if (!restoredMax || !restoredHigh) return "could not restore the background child memory limits";
  return "could not apply and verify the background child memory limits";
}

// The background child cgroup beside the container's leaf: one process, the
// memory share above, no swap, and cpu.idle with no cpu.max of its own so it
// runs only on CPU the main process leaves unused inside the container's
// grant. Its cgroup.procs belongs to the container's execution ID so the main
// process can start the child straight into it with CLONE_INTO_CGROUP. The
// slice must already delegate +cpu +memory +pids. Returns the child's
// directory fd, or -1 with the cgroup removed again.
inline int prodigyCreateBackgroundChildCgroupAt(int sliceFD, uint32_t childMemoryMiB, uid_t executionID)
{
  if (mkdirat(sliceFD, "background", 0755) != 0 && errno != EEXIST) return -1;
  const int child = openat(sliceFD, "background", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (child < 0) return -1;
  if (prodigyWriteVerifiedCgroupFileAt(child, "pids.max", "1") &&
      prodigyWriteVerifiedCgroupFileAt(child, "memory.swap.max", "0") &&
      prodigyApplyBackgroundChildMemoryLimitAt(child, childMemoryMiB) == nullptr &&
      prodigyWriteVerifiedCgroupFileAt(child, "cpu.idle", "1") &&
      fchownat(child, "cgroup.procs", executionID, executionID, 0) == 0)
    return child;
  close(child);
  (void)unlinkat(sliceFD, "background", AT_REMOVEDIR);
  return -1;
}

// A container memory change and its background child's share move together.
// If the child's limit cannot follow, the container's goes back to
// previousMemoryMiB, so the two never disagree.
inline const char *prodigyApplyContainerMemoryWithBackgroundChildAt(int sliceFD, int childFD, uint32_t memoryMiB,
                                                                     uint32_t backgroundPercent, uint32_t previousMemoryMiB)
{
  const char *failure = prodigyApplyContainerMemoryLimitAt(sliceFD, memoryMiB);
  if (failure != nullptr || backgroundPercent == 0) return failure;
  failure = prodigyApplyBackgroundChildMemoryLimitAt(childFD, uint32_t((uint64_t(memoryMiB) * backgroundPercent) / 100));
  if (failure != nullptr && memoryMiB != previousMemoryMiB &&
      prodigyApplyContainerMemoryLimitAt(sliceFD, previousMemoryMiB) != nullptr)
    return "background child memory update failed and the container limit could not be restored";
  return failure;
}

inline bool prodigyCgroupWorkingSetBytesAt(int cgroupFD, uint64_t& workingSetBytes)
{
  const std::string current = prodigyReadCgroupTextAt(cgroupFD, "memory.current");
  const std::string stat = prodigyReadCgroupTextAt(cgroupFD, "memory.stat");
  return !current.empty() && !stat.empty() && prodigyContainerMemoryWorkingSetBytes(current, stat, workingSetBytes);
}

// The memory the scaler judges: the container's working set without its
// background child's own charge, which is reported apart.
inline bool prodigyContainerScalerWorkingSetBytesAt(int sliceFD, int backgroundChildFD, uint64_t& workingSetBytes)
{
  if (!prodigyCgroupWorkingSetBytesAt(sliceFD, workingSetBytes)) return false;
  if (backgroundChildFD < 0) return true;
  uint64_t childBytes = 0;
  if (!prodigyCgroupWorkingSetBytesAt(backgroundChildFD, childBytes)) return false;
  workingSetBytes = childBytes < workingSetBytes ? workingSetBytes - childBytes : 0;
  return true;
}

// cgroup.events' populated flag; false when it cannot be read.
inline bool prodigyCgroupPopulatedAt(int cgroupFD, bool& populated)
{
  const std::string events = prodigyReadCgroupTextAt(cgroupFD, "cgroup.events");
  if (events.find("populated 0") != std::string::npos) populated = false;
  else if (events.find("populated 1") != std::string::npos) populated = true;
  else return false;
  return true;
}

// Kills every process in a cgroup and its descendants at once, including a
// fork racing the kill (cgroup.kill, Linux 5.14+).
inline bool prodigyKillCgroupTreeAt(int cgroupFD)
{
  const int fd = openat(cgroupFD, "cgroup.kill", O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) return false;
  const bool written = write(fd, "1", 1) == 1;
  close(fd);
  return written;
}

// While a container's background child is populated, the copy-on-write growth
// it causes lands on the main process's cgroup and is transient: it returns
// when the child exits. Memory samples taken then would read as a need the
// steady state does not have, and memory never scales down, so they stay out
// of the scaler's window. A child populated for longer than one scaler window
// (the default 300 s lookback) no longer blinds the scaler: sampling resumes
// and the caller reports it once.
constexpr uint64_t prodigyBackgroundChildSampleExclusionLimitNs = 300ULL * 1'000'000'000ULL;

// Returns whether this memory sample belongs in the scaler's window.
inline bool prodigyBackgroundChildAdmitsMemorySample(bool populated, uint64_t nowNs, uint64_t& populatedSinceNs,
                                                     bool& pastWindowReported, bool& reportPastWindow)
{
  reportPastWindow = false;
  if (populated == false)
  {
    populatedSinceNs = 0;
    pastWindowReported = false;
    return true;
  }
  if (populatedSinceNs == 0 || populatedSinceNs > nowNs) populatedSinceNs = nowNs;
  if (nowNs - populatedSinceNs < prodigyBackgroundChildSampleExclusionLimitNs) return false;
  if (pastWindowReported == false)
  {
    pastWindowReported = true;
    reportPastWindow = true;
  }
  return true;
}

// memory.events' oom_kill count.
inline bool prodigyCgroupOOMKills(std::string_view memoryEvents, uint64_t& kills)
{
  return prodigyMemoryStatValue(memoryEvents, "oom_kill", kills);
}
