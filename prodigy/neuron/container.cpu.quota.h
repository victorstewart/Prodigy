#pragma once

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <sched.h>
#include <string>
#include <sys/syscall.h>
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

// Apply a shared-CPU grant to a slice: its cpu.max ceiling and its cpu.weight
// floor, each read back. Every path that sets a shared grant (creation, an
// in-place core step, adoption after a Neuron restart) comes through here.
// Returns nullptr on success, otherwise why the grant was not applied.
inline const char *prodigyApplySharedCPUQuotaAt(int sliceFD, uint64_t requestedMillis)
{
  if (sliceFD < 0) return "container cgroup slice is unavailable";
  if (requestedMillis == 0 || requestedMillis > UINT32_MAX) return "shared CPU quota is out of range";
  // A refused resize must keep the running slice's actual grant, including
  // a legacy quota period. Read both before changing either.
  const auto quota = prodigyReadCgroupFileAt(sliceFD, "cpu.max");
  const auto weight = prodigyReadCgroupFileAt(sliceFD, "cpu.weight");
  if (quota.empty()) return "failed to read container cpu.max";
  if (weight.empty()) return "failed to read container cpu.weight";

  const char *failure = prodigyWriteSharedCPUSettingAt(
      sliceFD, "cpu.max", prodigySharedCPUQuotaString(requestedMillis),
      "failed to open container cpu.max", "failed to write container cpu.max",
      "failed to read back container cpu.max", "container cpu.max did not take the requested quota");
  if (!failure)
    failure = prodigyWriteSharedCPUSettingAt(
        sliceFD, "cpu.weight", prodigySharedCPUWeightString(requestedMillis),
        "failed to open container cpu.weight", "failed to write container cpu.weight",
        "failed to read back container cpu.weight", "container cpu.weight did not take the requested weight");
  if (!failure) return nullptr;

  // A write may have succeeded even if its read-back failed. Attempt both
  // restorations independently and report any grant we cannot verify.
  auto restore = [sliceFD](const char *name, const std::string& previous) {
    if (prodigyReadCgroupFileAt(sliceFD, name) == previous) return true;
    return prodigyWriteCgroupFileAt(sliceFD, name, previous) && prodigyReadCgroupFileAt(sliceFD, name) == previous;
  };
  const bool quotaRestored = restore("cpu.max", quota);
  const bool weightRestored = restore("cpu.weight", weight);
  return quotaRestored && weightRestored ? failure : "failed to restore previous container CPU grant";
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

// A Linux CPU list ("3-4,6") as the CPUs it names; false if malformed.
inline bool prodigyParseCPUListText(const std::string& text, std::vector<uint16_t>& cpus)
{
  cpus.clear();
  size_t cursor = 0;
  while (cursor < text.size())
  {
    unsigned first = 0, last = 0;
    size_t start = cursor;
    while (cursor < text.size() && text[cursor] >= '0' && text[cursor] <= '9') first = first * 10 + unsigned(text[cursor++] - '0');
    if (cursor == start || first >= CPU_SETSIZE) return false;
    last = first;
    if (cursor < text.size() && text[cursor] == '-')
    {
      start = ++cursor;
      last = 0;
      while (cursor < text.size() && text[cursor] >= '0' && text[cursor] <= '9') last = last * 10 + unsigned(text[cursor++] - '0');
      if (cursor == start || last < first || last >= CPU_SETSIZE) return false;
    }
    for (unsigned cpu = first; cpu <= last; ++cpu) cpus.push_back(uint16_t(cpu));
    if (cursor < text.size() && text[cursor] != ',') return false;
    if (cursor < text.size()) cursor += 1;
  }
  return true;
}

// Make a dedicated container's slice a root partition and confirm it holds
// exactly [first, first + count). A partition whose cpuset.cpus overlaps a
// sibling partition's cores stays a valid "root" on 7.1 and 7.3 but silently
// owns only the cores left over, so the partition state alone does not prove
// the grant. Returns nullptr when the partition is valid and exact.
inline const char *prodigyRequireDedicatedCoresAt(int sliceFD, uint16_t first, uint16_t count, std::string& observed)
{
  if (const char *failure = prodigyRequireRootPartitionAt(sliceFD, observed)) return failure;
  const std::string exclusive = prodigyReadCgroupFileAt(sliceFD, "cpuset.cpus.exclusive.effective");
  std::vector<uint16_t> cpus;
  bool exact = prodigyParseCPUListText(exclusive, cpus) && cpus.size() == count;
  for (uint16_t index = 0; exact && index < count; ++index) exact = cpus[index] == first + index;
  if (exact) return nullptr;
  observed = "root, exclusive cores " + (exclusive.empty() ? std::string("none") : exclusive);
  return "cpuset partition does not hold every requested core";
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

// A thread of a dedicated container that pinned itself to one of its cores.
struct ProdigyPinnedThread {
  pid_t tid = 0;
  uint16_t core = 0;
};

// The thread IDs listed in a cgroup's cgroup.threads. Every line must be one
// decimal ID above 1 that fits a pid_t: the kernel lists only its own
// members' host thread IDs, and neither 0 nor init (1) is ever one of a
// container's, so anything else is refused rather than acted on.
inline bool prodigyReadCgroupThreadIDsAt(int cgroupFD, std::vector<pid_t>& tids, std::string& failure)
{
  tids.clear();
  const int fd = openat(cgroupFD, "cgroup.threads", O_RDONLY | O_CLOEXEC);
  if (fd < 0)
  {
    failure = std::string("cannot open cgroup.threads: ") + std::strerror(errno);
    return false;
  }
  std::string text;
  char buffer[4096];
  for (ssize_t got; (got = read(fd, buffer, sizeof(buffer))) != 0;)
  {
    if (got < 0)
    {
      if (errno == EINTR) continue;
      failure = std::string("cannot read cgroup.threads: ") + std::strerror(errno);
      close(fd);
      return false;
    }
    text.append(buffer, size_t(got));
  }
  close(fd);

  size_t cursor = 0;
  while (cursor < text.size())
  {
    uint64_t tid = 0;
    const size_t start = cursor;
    while (cursor < text.size() && text[cursor] >= '0' && text[cursor] <= '9' && tid <= uint64_t(INT32_MAX))
    {
      tid = tid * 10 + uint64_t(text[cursor] - '0');
      cursor += 1;
    }
    if (cursor == start || cursor >= text.size() || text[cursor] != '\n' || tid <= 1 || tid > uint64_t(INT32_MAX))
    {
      failure = "malformed cgroup.threads";
      return false;
    }
    cursor += 1;
    tids.push_back(pid_t(tid));
  }
  return true;
}

// Every thread in leafFD's cgroup.threads whose affinity is exactly one CPU.
// A thread that exits while it is read is skipped; any other failure to read
// a thread's affinity fails the whole read.
inline bool prodigyReadPinnedThreadsAt(int leafFD, std::vector<ProdigyPinnedThread>& pinned, std::string& failure)
{
  pinned.clear();
  std::vector<pid_t> tids;
  if (prodigyReadCgroupThreadIDsAt(leafFD, tids, failure) == false) return false;
  for (pid_t tid : tids)
  {
    cpu_set_t set;
    CPU_ZERO(&set);
    if (sched_getaffinity(tid, sizeof(set), &set) != 0)
    {
      if (errno == ESRCH) continue;
      failure = "cannot read affinity of thread " + std::to_string(tid) + ": " + std::strerror(errno);
      return false;
    }
    if (CPU_COUNT(&set) != 1) continue;
    for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu)
    {
      if (CPU_ISSET(cpu, &set))
      {
        pinned.push_back({tid, uint16_t(cpu)});
        break;
      }
    }
  }
  return true;
}

inline std::string prodigyCPURangeText(uint16_t first, uint16_t count)
{
  return std::to_string(first) + "-" + std::to_string(unsigned(first) + count - 1);
}

#ifndef PIDFD_THREAD
#define PIDFD_THREAD O_EXCL // linux/pidfd.h, kernel 6.9
#endif

// Whether the thread a PIDFD_THREAD pidfd names is still alive.
inline bool prodigyPidfdThreadAlive(int pidfd)
{
  return syscall(SYS_pidfd_send_signal, pidfd, 0, nullptr, 0) == 0;
}

// Pin one thread to core. tid names the thread, and pidfd (PIDFD_THREAD) is
// the thread that held tid when its membership was confirmed. A thread ID is
// never reused while its thread lives, so a live pidfd after the call proves
// the pin reached that thread. If the thread died, tid may already name
// another thread, outside the container: that thread's affinity, read just
// before the call, is put back. pinned says whether the thread was pinned; a
// thread that is gone is not a failure.
inline bool prodigyPinThreadCheckedAt(pid_t tid, int pidfd, int core, bool& pinned, std::string& failure)
{
  pinned = false;
  cpu_set_t previous;
  CPU_ZERO(&previous);
  if (sched_getaffinity(tid, sizeof(previous), &previous) != 0)
  {
    if (errno == ESRCH) return true;
    failure = "cannot read affinity of thread " + std::to_string(tid) + ": " + std::strerror(errno);
    return false;
  }
  cpu_set_t set;
  CPU_ZERO(&set);
  CPU_SET(core, &set);
  if (sched_setaffinity(tid, sizeof(set), &set) != 0)
  {
    const int error = errno;
    // ESRCH, or EINVAL from a thread outside the container: ours is gone and
    // nothing changed.
    if (error == ESRCH || (error == EINVAL && prodigyPidfdThreadAlive(pidfd) == false)) return true;
    failure = "cannot pin thread " + std::to_string(tid) + " to core " + std::to_string(core) + ": " + std::strerror(error);
    return false;
  }
  if (prodigyPidfdThreadAlive(pidfd))
  {
    pinned = true;
    return true;
  }
  (void)sched_setaffinity(tid, sizeof(previous), &previous);
  return true;
}

// Pin each thread to its core moved by (to - from). Each thread is first held
// by a PIDFD_THREAD pidfd, then its ID must still be listed in leafFD's
// cgroup.threads, so a thread that exited is not re-pinned and a thread ID
// the kernel reused outside the container is never touched.
inline bool prodigyRepinThreadsAt(int leafFD, const std::vector<ProdigyPinnedThread>& threads, uint16_t from, uint16_t to, std::string& failure)
{
  struct Held {
    pid_t tid;
    int core;
    int pidfd;
  };
  std::vector<Held> held;
  auto release = [&] {
    for (const Held& thread : held) close(thread.pidfd);
  };
  for (const ProdigyPinnedThread& thread : threads)
  {
    const int pidfd = int(syscall(SYS_pidfd_open, thread.tid, PIDFD_THREAD));
    if (pidfd < 0)
    {
      if (errno == ESRCH) continue;
      failure = "cannot open a pidfd for thread " + std::to_string(thread.tid) + ": " + std::strerror(errno);
      release();
      return false;
    }
    held.push_back({thread.tid, int(thread.core) - int(from) + int(to), pidfd});
  }
  std::vector<pid_t> members;
  if (prodigyReadCgroupThreadIDsAt(leafFD, members, failure) == false)
  {
    release();
    return false;
  }
  for (const Held& thread : held)
  {
    bool member = false;
    for (pid_t tid : members) member = member || tid == thread.tid;
    bool pinned = false;
    if (member && prodigyPinThreadCheckedAt(thread.tid, thread.pidfd, thread.core, pinned, failure) == false)
    {
      release();
      return false;
    }
  }
  release();
  return true;
}

// Freeze a cgroup and wait, at most a second, for the kernel to report it
// frozen; froze says the caller must thaw it. Nothing but a dedicated-core
// move freezes a container's slice, so one found already frozen was left by a
// Neuron that died during a move: this caller takes it over and thaws it too.
inline bool prodigyFreezeCgroupAt(int cgroupFD, bool& froze, std::string& failure)
{
  froze = false;
  if (prodigyWriteCgroupFileAt(cgroupFD, "cgroup.freeze", "1") == false)
  {
    failure = std::string("cannot freeze the container: ") + std::strerror(errno);
    return false;
  }
  froze = true;
  for (int attempt = 0; attempt < 1000; ++attempt)
  {
    const std::string events = prodigyReadCgroupFileAt(cgroupFD, "cgroup.events");
    if (events.find("frozen 1") != std::string::npos) return true;
    usleep(1000);
  }
  (void)prodigyWriteCgroupFileAt(cgroupFD, "cgroup.freeze", "0");
  froze = false;
  failure = "the container did not freeze within a second";
  return false;
}

// Thaw a cgroup if it is frozen. Returns nullptr on success; thawed says
// whether it was frozen. A cgroup without cgroup.freeze (the root) is never
// frozen.
inline const char *prodigyThawCgroupAt(int cgroupFD, bool& thawed)
{
  thawed = false;
  if (cgroupFD < 0) return "cannot open the container's cgroup";
  if (prodigyReadCgroupFileAt(cgroupFD, "cgroup.freeze") != "1") return nullptr;
  if (prodigyWriteCgroupFileAt(cgroupFD, "cgroup.freeze", "0") == false) return "cannot write cgroup.freeze=0";
  thawed = true;
  return nullptr;
}

// Move a dedicated container's cores from [from, from + count) to
// [to, to + count) and keep each thread pinned to one of them on the
// corresponding core of the new range. Pinned cores are read before the
// cpuset write, because the kernel rewrites every thread's affinity at that
// write. The container is frozen for the move, so no thread can pin itself
// between that read and the write and be left behind; a thread that pins
// itself after the move reads the new range (prodigyContainerCurrentCPURange).
// If the partition is invalid afterwards (when requirePartition), or a thread
// cannot be pinned, the old range and pins are put back and the move fails.
inline bool prodigyMoveDedicatedCoresFrozenAt(int sliceFD, uint16_t from, uint16_t to, uint16_t count, bool requirePartition, std::string& failure);

inline bool prodigyMoveDedicatedCoresAt(int sliceFD, uint16_t from, uint16_t to, uint16_t count, bool requirePartition, std::string& failure)
{
  failure.clear();
  if (count == 0 || unsigned(from) + count > CPU_SETSIZE || unsigned(to) + count > CPU_SETSIZE)
  {
    failure = "invalid core range";
    return false;
  }
  bool froze = false;
  if (prodigyFreezeCgroupAt(sliceFD, froze, failure) == false) return false;
  const bool moved = prodigyMoveDedicatedCoresFrozenAt(sliceFD, from, to, count, requirePartition, failure);
  // The result says where the cores are; a failure to thaw is reported in
  // failure either way.
  if (froze && prodigyWriteCgroupFileAt(sliceFD, "cgroup.freeze", "0") == false)
  {
    failure += std::string(failure.empty() ? "" : "; ") + "cannot thaw the container: " + std::strerror(errno);
  }
  return moved;
}

inline bool prodigyMoveDedicatedCoresFrozenAt(int sliceFD, uint16_t from, uint16_t to, uint16_t count, bool requirePartition, std::string& failure)
{
  const int leafFD = openat(sliceFD, "leaf", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (leafFD < 0)
  {
    failure = std::string("cannot open leaf cgroup: ") + std::strerror(errno);
    return false;
  }
  std::vector<ProdigyPinnedThread> pinned;
  if (prodigyReadPinnedThreadsAt(leafFD, pinned, failure) == false)
  {
    close(leafFD);
    return false;
  }
  for (const ProdigyPinnedThread& thread : pinned)
  {
    if (thread.core < from || thread.core >= from + count)
    {
      failure = "thread " + std::to_string(thread.tid) + " is pinned to core " + std::to_string(thread.core) +
          " outside its cores " + prodigyCPURangeText(from, count);
      close(leafFD);
      return false;
    }
  }

  if (prodigyWriteCgroupFileAt(sliceFD, "cpuset.cpus", prodigyCPURangeText(to, count)) == false)
  {
    failure = std::string("cannot write cpuset.cpus: ") + std::strerror(errno);
    close(leafFD);
    return false;
  }
  std::string partition;
  if (requirePartition && prodigyRequireDedicatedCoresAt(sliceFD, to, count, partition) != nullptr)
  {
    failure = "partition for " + prodigyCPURangeText(to, count) + " is " + partition;
  }
  else if (prodigyRepinThreadsAt(leafFD, pinned, from, to, failure))
  {
    close(leafFD);
    return true;
  }

  // Put the container back where it was.
  std::string restoreFailure;
  if (prodigyWriteCgroupFileAt(sliceFD, "cpuset.cpus", prodigyCPURangeText(from, count)) == false)
  {
    restoreFailure = "; cannot restore cpuset.cpus";
  }
  else if (requirePartition && prodigyRequireDedicatedCoresAt(sliceFD, from, count, partition) != nullptr)
  {
    restoreFailure = "; restored partition is " + partition;
  }
  else if (prodigyRepinThreadsAt(leafFD, pinned, from, from, restoreFailure) == false)
  {
    restoreFailure = "; " + restoreFailure;
  }
  close(leafFD);
  failure += restoreFailure;
  return false;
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
