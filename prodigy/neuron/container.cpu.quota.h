#pragma once

#include <cstdint>
#include <fcntl.h>
#include <string>
#include <unistd.h>

// A shared-CPU container is not pinned. Its slice's cpuset.cpus is the whole
// containers slice CPU set; each isolated container's slice is a partition
// root with exclusive use of its cores, so in production the shared slice's
// effective CPUs are the cores no isolated container holds. (A test cluster
// that overcommits CPUs creates no partitions, so there they overlap.) Two
// cgroup v2 cpu files carry its grant:
//
// - cpu.max is the ceiling: requested millicores' worth of CPU time in every
//   100 ms period. A container that spends its quota early stalls only until
//   the period ends.
// - cpu.weight is the floor: one core is the kernel's default weight of 100,
//   so siblings under contention divide the shared cores in proportion to
//   their requests. The Brain admits shared requests up to the free cores
//   times the cluster's overcommit ratio (1.0 to 2.0), so under full
//   contention each container still gets at least request / ratio.
constexpr static uint64_t prodigySharedCPUQuotaPeriodUS = 100'000;
// The kernel refuses a cpu.max quota under 1 ms.
constexpr static uint64_t prodigySharedCPUQuotaMinUS = 1'000;
constexpr static uint64_t prodigySharedCPUWeightMin = 1;
constexpr static uint64_t prodigySharedCPUWeightMax = 10'000;

// The quota is requestedMillis / 1000 cores of the period. A request under 10
// millicores would fall below the kernel's 1 ms minimum, so its ceiling is
// raised to 10 millicores; the Brain still charges what was requested.
inline uint64_t prodigySharedCPUQuotaUS(uint64_t requestedMillis)
{
  const uint64_t quota = requestedMillis * prodigySharedCPUQuotaPeriodUS / 1'000;
  return quota < prodigySharedCPUQuotaMinUS ? prodigySharedCPUQuotaMinUS : quota;
}

inline std::string prodigySharedCPUQuotaString(uint64_t requestedMillis)
{
  return std::to_string(prodigySharedCPUQuotaUS(requestedMillis)) + " " + std::to_string(prodigySharedCPUQuotaPeriodUS);
}

// One core (1000 millicores) is weight 100, rounded to the nearest unit.
// Clamped to the kernel's 1..10000: a request under 5 millicores counts as
// 10, and a request over 100 cores counts as 100 cores, so such a container's
// floor under contention is smaller than request / ratio.
inline uint64_t prodigySharedCPUWeight(uint64_t requestedMillis)
{
  const uint64_t weight = (requestedMillis + 5) / 10;
  if (weight < prodigySharedCPUWeightMin) return prodigySharedCPUWeightMin;
  if (weight > prodigySharedCPUWeightMax) return prodigySharedCPUWeightMax;
  return weight;
}

inline std::string prodigySharedCPUWeightString(uint64_t requestedMillis)
{
  return std::to_string(prodigySharedCPUWeight(requestedMillis));
}

// Write one cgroup file at a slice and read it back. Returns nullptr when
// the file holds exactly value afterwards.
inline const char *prodigyWriteSharedCPUSettingAt(int sliceFD, const char *name, const std::string& value,
                                                  const char *openFailure, const char *writeFailure,
                                                  const char *readFailure, const char *mismatch)
{
  // O_TRUNC is what a shell redirect uses on cgroupfs; it also keeps a plain
  // file fixture exact.
  const int fd = openat(sliceFD, name, O_WRONLY | O_TRUNC | O_CLOEXEC);
  if (fd < 0) return openFailure;
  const ssize_t written = write(fd, value.data(), value.size());
  close(fd);
  if (written != ssize_t(value.size())) return writeFailure;

  const int readFD = openat(sliceFD, name, O_RDONLY | O_CLOEXEC);
  if (readFD < 0) return readFailure;
  char buffer[64] = {};
  const ssize_t got = read(readFD, buffer, sizeof(buffer) - 1);
  close(readFD);
  std::string observed(buffer, got > 0 ? size_t(got) : 0);
  while (!observed.empty() && (observed.back() == '\n' || observed.back() == ' ')) observed.pop_back();
  return observed == value ? nullptr : mismatch;
}

// Apply a shared-CPU grant to a slice: its cpu.max ceiling and its cpu.weight
// floor, each read back. Every path that sets a shared grant (creation, an
// in-place core step, adoption after a Neuron restart) comes through here.
// Returns nullptr on success, otherwise why the grant was not applied.
inline const char *prodigyApplySharedCPUQuotaAt(int sliceFD, uint64_t requestedMillis)
{
  if (sliceFD < 0) return "container cgroup slice is unavailable";
  if (requestedMillis == 0 || requestedMillis > UINT32_MAX) return "shared CPU quota is out of range";
  if (const char *failure = prodigyWriteSharedCPUSettingAt(
          sliceFD, "cpu.max", prodigySharedCPUQuotaString(requestedMillis),
          "failed to open container cpu.max", "failed to write container cpu.max",
          "failed to read back container cpu.max", "container cpu.max did not take the requested quota"))
    return failure;
  return prodigyWriteSharedCPUSettingAt(
      sliceFD, "cpu.weight", prodigySharedCPUWeightString(requestedMillis),
      "failed to open container cpu.weight", "failed to write container cpu.weight",
      "failed to read back container cpu.weight", "container cpu.weight did not take the requested weight");
}
