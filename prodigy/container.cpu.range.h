#pragma once

#include <cerrno>
#include <pthread.h>
#include <sched.h>

// A dedicated-CPU container's cores, as the kernel holds them now. The Neuron
// may move a container's cores while it runs (defrag compacts them to the
// left, an in-place step extends them), so the launch parameters' lowCPU and
// highCPU describe only the cores the container started on. A container that
// pins a thread reads its range here, at that moment.
//
// Containers do not mount cgroupfs, so the range comes from the scheduler: a
// short-lived probe thread asks for every CPU and the kernel clamps the
// request to the container's cpuset. A shared-CPU container may not set its
// affinity; its probe reads the affinity it already has, which is the shared
// cores, not a range it owns.

struct ProdigyContainerCPURange {
  int lowCPU = -1;
  int highCPU = -1;

  bool operator==(const ProdigyContainerCPURange& other) const
  {
    return lowCPU == other.lowCPU && highCPU == other.highCPU;
  }
};

inline void *prodigyContainerCPURangeProbe(void *argument)
{
  cpu_set_t *set = static_cast<cpu_set_t *>(argument);
  cpu_set_t every;
  CPU_ZERO(&every);
  for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu) CPU_SET(cpu, &every);
  (void)sched_setaffinity(0, sizeof(every), &every);
  CPU_ZERO(set);
  if (sched_getaffinity(0, sizeof(*set), set) != 0) CPU_ZERO(set);
  return nullptr;
}

// The container's current cores, which must be one contiguous range.
inline bool prodigyContainerCurrentCPURange(ProdigyContainerCPURange& range)
{
  range = {};
  cpu_set_t set;
  CPU_ZERO(&set);
  pthread_t probe;
  if (pthread_create(&probe, nullptr, prodigyContainerCPURangeProbe, &set) != 0) return false;
  if (pthread_join(probe, nullptr) != 0) return false;
  for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu)
  {
    if (CPU_ISSET(cpu, &set) == 0) continue;
    if (range.lowCPU < 0) range.lowCPU = cpu;
    else if (cpu != range.highCPU + 1) return false;
    range.highCPU = cpu;
  }
  return range.lowCPU >= 0;
}

// Pin the calling thread to the index-th core of the container's current
// range, for example a worker started for a core the container has just been
// given. The range is read again after pinning: if the Neuron moved the cores
// in between, the thread is pinned again on the new range. A move that
// happens after this returns is the Neuron's to follow: it re-pins every
// pinned thread of a container it moves to the same index.
inline bool prodigyPinThisThreadToContainerCPUIndex(unsigned index, int *pinnedCPU = nullptr)
{
  for (int attempt = 0; attempt < 16; ++attempt)
  {
    ProdigyContainerCPURange before, after;
    if (prodigyContainerCurrentCPURange(before) == false) return false;
    const int cpu = before.lowCPU + int(index);
    if (cpu > before.highCPU)
    {
      errno = ERANGE;
      return false;
    }
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    if (sched_setaffinity(0, sizeof(set), &set) != 0)
    {
      // EINVAL: the core left the container between the read and the pin.
      if (errno == EINVAL) continue;
      return false;
    }
    if (prodigyContainerCurrentCPURange(after) == false) return false;
    if (after == before)
    {
      if (pinnedCPU) *pinnedCPU = cpu;
      return true;
    }
  }
  errno = EAGAIN;
  return false;
}
