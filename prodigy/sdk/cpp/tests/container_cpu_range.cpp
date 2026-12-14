// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0

// NeuronHub::currentCPURange and pinThisThreadToCPUIndex on the test's own
// cpuset: the range is contiguous on a build host, a thread pins to its last
// index and reads back exactly that core, and an index past the range is
// refused. Each check runs on its own thread, so the main thread keeps its
// affinity.

#include "../neuron_hub.h"

#include <iostream>
#include <thread>

#if defined(__linux__)
#include <sched.h>
#endif

int main()
{
#if defined(__linux__)
  int failures = 0;
  auto expect = [&](bool condition, const char *message) {
    if (condition) return;
    std::cerr << "FAIL: " << message << '\n';
    failures += 1;
  };
  std::thread([&] {
    ProdigySDK::ContainerCPURange range;
    if (ProdigySDK::NeuronHub::currentCPURange(range) == false)
    {
      std::cout << "SKIP: this host's cpuset is not one contiguous range\n";
      return;
    }
    expect(range.lowCPU >= 0 && range.highCPU >= range.lowCPU, "the current range is readable");
    int pinned = -1;
    expect(ProdigySDK::NeuronHub::pinThisThreadToCPUIndex(unsigned(range.highCPU - range.lowCPU), &pinned) && pinned == range.highCPU,
           "pinning to the last index pins to the last core");
    cpu_set_t set;
    CPU_ZERO(&set);
    expect(sched_getaffinity(0, sizeof(set), &set) == 0 && CPU_COUNT(&set) == 1 && CPU_ISSET(range.highCPU, &set),
           "the pinned thread is on exactly its core");
    ProdigySDK::ContainerCPURange again;
    expect(ProdigySDK::NeuronHub::currentCPURange(again) && again == range, "a pinned thread still reads the whole range");
    errno = 0;
    expect(ProdigySDK::NeuronHub::pinThisThreadToCPUIndex(unsigned(range.highCPU - range.lowCPU) + 1) == false && errno == ERANGE,
           "an index past the range is refused");
  }).join();
  if (failures != 0) return 1;
  std::cout << "PASS: container CPU range helpers\n";
#else
  std::cout << "SKIP: the container CPU range helpers are Linux only\n";
#endif
  return 0;
}
