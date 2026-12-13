#pragma once

#include <cstdint>
#include <dirent.h>
#include <fcntl.h>
#include <string>
#include <unistd.h>
#include <utility>
#include <vector>

// containers.slice is a cpuset partition root over every non-reserved CPU,
// so host tasks never run there and the scheduler load-balances inside it.
// Each isolated container's slice is a root partition of its own cores, which
// the kernel then removes from every other slice. A shared-CPU container is
// not pinned and leaves its slice's cpuset.cpus empty, so it inherits exactly
// the containers.slice cores no isolated container holds. (A test cluster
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

// Read a cgroup file at a directory, without its trailing newline.
inline std::string prodigyReadCgroupFileAt(int directoryFD, const char *name)
{
  const int fd = openat(directoryFD, name, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return {};
  char buffer[256] = {};
  const ssize_t got = read(fd, buffer, sizeof(buffer) - 1);
  close(fd);
  std::string value(buffer, got > 0 ? size_t(got) : 0);
  while (!value.empty() && (value.back() == '\n' || value.back() == ' ')) value.pop_back();
  return value;
}

inline bool prodigyWriteCgroupFileAt(int directoryFD, const char *name, const std::string& value)
{
  const int fd = openat(directoryFD, name, O_WRONLY | O_TRUNC | O_CLOEXEC);
  if (fd < 0) return false;
  const ssize_t written = write(fd, value.data(), value.size());
  close(fd);
  return written == ssize_t(value.size());
}

// Make a slice a root partition and confirm the kernel accepted it. A write
// the kernel cannot honour still succeeds and reads back as
// "root invalid (<reason>)": the kernel then gives the slice no exclusive
// cores and no scheduler domain. Returns nullptr when the partition is valid,
// otherwise the kernel's read-back.
inline const char *prodigyRequireRootPartitionAt(int sliceFD, std::string& observed)
{
  observed.clear();
  if (!prodigyWriteCgroupFileAt(sliceFD, "cpuset.cpus.partition", "root"))
    return "failed to write cpuset.cpus.partition=root";
  observed = prodigyReadCgroupFileAt(sliceFD, "cpuset.cpus.partition");
  return observed == "root" ? nullptr : "cpuset partition is not a valid root";
}

// Arrange containers.slice, which may already hold running containers from an
// earlier Neuron:
// 1. A member child (a shared-CPU slice) gets an empty cpuset.cpus. An older
//    Neuron wrote the whole container set there, and a sibling partition
//    whose cores another slice lists in cpuset.cpus is invalid ("Cpu list in
//    cpuset.cpus not exclusive") once the kernel revalidates it.
// 2. containers.slice becomes a root partition. An older Neuron made it
//    "isolated", which gives its CPUs no load balancing and makes every child
//    root partition invalid ("Root partition is not allowed with isolated
//    parent").
// 3. Every child root partition is rewritten so the kernel revalidates it.
// Returns false only when containers.slice itself is not a valid root.
// childFailures names any child partition that stays invalid.
inline bool prodigyArrangeContainerCPUPartitions(int containersFD, std::string& failure, std::string& childFailures)
{
  failure.clear();
  childFailures.clear();
  std::vector<std::string> children;
  const int listFD = openat(containersFD, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (listFD < 0)
  {
    failure = "failed to list containers cgroup";
    return false;
  }
  if (DIR *directory = fdopendir(listFD))
  {
    while (const dirent *entry = readdir(directory))
    {
      const std::string name = entry->d_name;
      if (entry->d_type == DT_DIR && name != "." && name != "..") children.push_back(name);
    }
    closedir(directory);
  }
  else
  {
    close(listFD);
    failure = "failed to list containers cgroup";
    return false;
  }

  std::vector<std::pair<std::string, int>> childFDs;
  for (const std::string& name : children)
  {
    const int childFD = openat(containersFD, name.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (childFD < 0)
    {
      childFailures += name + ": failed to open; ";
      continue;
    }
    if (prodigyReadCgroupFileAt(childFD, "cpuset.cpus.partition") == "member" &&
        !prodigyReadCgroupFileAt(childFD, "cpuset.cpus").empty() &&
        !prodigyWriteCgroupFileAt(childFD, "cpuset.cpus", "\n"))
      childFailures += name + ": failed to clear cpuset.cpus; ";
    childFDs.emplace_back(name, childFD);
  }

  std::string observed;
  if (prodigyRequireRootPartitionAt(containersFD, observed) != nullptr)
  {
    failure = "containers cgroup partition is not a valid root: " + observed;
    for (const auto& child : childFDs) close(child.second);
    return false;
  }

  for (const auto& [name, childFD] : childFDs)
  {
    if (prodigyReadCgroupFileAt(childFD, "cpuset.cpus.partition").rfind("root", 0) == 0 &&
        prodigyRequireRootPartitionAt(childFD, observed) != nullptr)
      childFailures += name + ": " + observed + "; ";
    close(childFD);
  }
  return true;
}

// runtime.container.cpu_util_pct is CPU time used against the container's
// grant (its shared request or its dedicated cores), plus the share of wall
// time in which at least one of its threads was runnable but waiting for a
// CPU (the "some" total in the slice's cpu.pressure), capped at 100%.
// A container held to its floor by busier neighbours (possible only when the
// overcommit ratio is above 1.0) uses less than its grant while it waits, so
// usage alone reads it as idle; the waiting counts as demand. A container
// that never waits reads exactly its usage, which is every container below
// its ceiling at ratio 1.0. One at its ceiling already reads 100%.
inline bool prodigyParseCpuPressureSomeTotalUsec(const std::string& text, uint64_t& totalUsec)
{
  const size_t line = text.rfind("some ", 0) == 0 ? 0 : text.find("\nsome ");
  if (line == std::string::npos) return false;
  const size_t end = text.find('\n', line + 1);
  const size_t key = text.find(" total=", line);
  if (key == std::string::npos || (end != std::string::npos && key > end)) return false;
  size_t cursor = key + 7;
  if (cursor >= text.size() || text[cursor] < '0' || text[cursor] > '9') return false;
  uint64_t value = 0;
  while (cursor < text.size() && text[cursor] >= '0' && text[cursor] <= '9')
  {
    value = value * 10 + uint64_t(text[cursor] - '0');
    cursor += 1;
  }
  totalUsec = value;
  return true;
}

inline uint64_t prodigyContainerCpuDemandPct(uint64_t usageDeltaUsec, uint64_t waitDeltaUsec, double elapsedUsec, double grantCores)
{
  if (elapsedUsec <= 0.0) return 0;
  if (grantCores <= 0.0) grantCores = 1.0;
  double util = (double(usageDeltaUsec) * 100.0) / (elapsedUsec * grantCores) + (double(waitDeltaUsec) * 100.0) / elapsedUsec;
  if (util < 0.0) util = 0.0;
  if (util > 100.0) util = 100.0;
  return uint64_t(util + 0.5);
}
