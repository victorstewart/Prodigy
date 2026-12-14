#include <includes.h>
#include <networking/socket.h>
#include <networking/stream.h>
#include <networking/message.h>
#include <networking/multiplexer.h>
#include <networking/ring.h>
#include <prodigy/dev/tests/test_selector.h>

#include <prodigy/artifact.io.h>
#include <prodigy/dev/tests/container_store_test_root.h>
#include <prodigy/neuron/neuron.h>

#include <atomic>
#include <array>
#include <algorithm>
#include <cerrno>
#include <condition_variable>
#include <chrono>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <map>
#include <new>
#include <thread>
#include <unordered_map>
#include <vector>
#include <sys/eventfd.h>
#include <unistd.h>

class TestSuite {
public:
  int failed = 0;
  void expect(bool value, const char *name)
  {
    if (!value)
    {
      dprintf(STDERR_FILENO, "FAIL: %s\n", name);
      ++failed;
    }
  }
};

static uint64_t timeoutCallbackSerial = 0;

class TestRingDispatcher final : public RingDispatcher {
public:
  void timeoutHandler(TimeoutPacket *packet, int result) override
  {
    ++timeoutCallbackSerial;
    RingDispatcher::timeoutHandler(packet, result);
  }
};

class TestRing final : public TimeoutDispatcher {
public:
  TestRingDispatcher dispatcher;
  TimeoutPacket tick = {};
  TimeoutPacket control = {};
  std::function<void()> tickAction = {};
  std::function<void()> controlAction = {};

  TestRing()
  {
    Ring::interfacer = &dispatcher;
    Ring::lifecycler = &dispatcher;
    Ring::exit = false;
    Ring::shuttingDown = false;
    Ring::createRing(64, 128, 8, 2, -1, -1, 8);
    tick.dispatcher = this;
    control.dispatcher = this;
  }

  ~TestRing()
  {
    Ring::shutdownForExec();
    Ring::interfacer = nullptr;
    Ring::lifecycler = nullptr;
    RingDispatcher::dispatcher = nullptr;
    Ring::exit = false;
    Ring::shuttingDown = false;
  }

  void arm(TimeoutPacket& packet, uint64_t milliseconds)
  {
    packet.clear();
    packet.setTimeoutMs(milliseconds);
    Ring::queueTimeout(&packet);
  }

  void dispatchTimeout(TimeoutPacket *packet) override
  {
    if (packet == &tick && tickAction) tickAction();
    if (packet == &control && controlAction) controlAction();
  }

  bool runUntil(const std::function<bool()>& done, uint64_t timeoutMs = 1500)
  {
    bool timedOut = false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    Ring::exit = false;
    tickAction = [&] {
      if (done())
      {
        Ring::exit = true;
        return;
      }
      if (std::chrono::steady_clock::now() >= deadline)
      {
        timedOut = true;
        Ring::exit = true;
        return;
      }
      arm(tick, 1);
    };
    arm(tick, 1);
    Ring::start();
    tickAction = {};
    Ring::exit = false;
    return !timedOut && done();
  }

  bool runUntilWithControl(const std::function<bool()>& done, std::vector<uint64_t>& controlIntervals,
                           uint64_t timeoutMs = 1500, const std::function<void()>& onControl = {})
  {
    bool timedOut = false;
    uint64_t previousControl = 0;
    const auto started = std::chrono::steady_clock::now();
    const auto deadline = started + std::chrono::milliseconds(timeoutMs);
    Ring::exit = false;
    controlAction = [&] {
      const uint64_t now = uint64_t(std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now().time_since_epoch()).count());
      if (previousControl != 0) controlIntervals.push_back(now - previousControl);
      previousControl = now;
      if (onControl) onControl();
      if (!done() && std::chrono::steady_clock::now() < deadline) arm(control, 1);
    };
    tickAction = [&] {
      if (done())
      {
        Ring::exit = true;
        return;
      }
      if (std::chrono::steady_clock::now() >= deadline)
      {
        timedOut = true;
        Ring::exit = true;
        return;
      }
      arm(tick, 1);
    };
    arm(control, 1);
    arm(tick, 1);
    Ring::start();
    tickAction = {};
    controlAction = {};
    control.clear();
    Ring::exit = false;
    return !timedOut && done();
  }

};

struct FakeBPFKernel {
  static constexpr uint64_t quicSyscallCostUs = 50;
  uint64_t quicDelayUs = quicSyscallCostUs;
  uint64_t routingDelayUs = 0;
  uint32_t routingOperations = 0;
  uint32_t routingUpdates = 0;
  uint32_t routingDeletes = 0;
  // Slow-map diagnostics record the actual duration of only the fake routing
  // calls that deliberately sleep.  Map-info and lookup accounting remains
  // separate because those hooks are not delayed by this workload.
  uint64_t delayedRoutingCalls = 0;
  uint64_t delayedRoutingTotalUs = 0;
  uint64_t delayedRoutingMaximumUs = 0;
  std::unordered_map<int, uint32_t> routingLookups = {};
  bool failRouting = false;
  bool failRoutingLookup = false;
  bool failRoutingNext = false;
  bool failRoutingUpdate = false;
  bool failRoutingDelete = false;
  bool routerOmitsEgressMaps = false;
  bool requireRetiredPortalsBeforeRingPublication = false;
  bool retiredPortalPresentAtRingPublication = false;
  std::vector<std::string> retiredPortalKeys = {};
  struct Publication {
    int programFD = -1;
    uint32_t slot = 0;
    int innerFD = -1;
    container_id firstEntry = {};
    uint32_t updateCount = 0;
  };

  std::mutex mutex = {};
  std::condition_variable condition = {};
  bool holdInner = false;
  bool workerEntered = false;
  bool releaseInner = false;
  bool failInner = false;
  bool failOuter = false;
  bool failMetadata = false;
  bool failQuicLookup = false;
  bool failQuicUpdate = false;
  std::vector<int> createdInner = {};
  std::unordered_map<int, container_id> firstEntry = {};
  std::unordered_map<int, uint32_t> innerUpdates = {};
  std::vector<Publication> publications = {};
  // Outer maps retain inner-map objects after the userspace FD closes.
  // Keep their current entries separate from historical publication receipts.
  std::unordered_map<uint32_t, std::map<uint32_t, Publication>> outerMaps = {};

  struct QuicMap {
    uint32_t id = 0;
    std::array<quic_cid_aes_decrypt_state, MAX_PORTALS * 2> entries = {};
    std::vector<uint32_t> lookedUp = {};
    std::vector<uint32_t> updated = {};
  };
  std::unordered_map<uint32_t, QuicMap> quicMaps = {};
  uint32_t routerQuicMapID = 71001;
  uint32_t ingressQuicMapID = 71002;
  std::vector<uint32_t> quicOperationBatches = {};
  std::vector<uint32_t> combinedRoutingOperationBatches = {};
  uint64_t lastQuicCallbackSerial = 0;
  uint64_t lastCombinedRoutingCallbackSerial = 0;
  uint32_t quicMapInfoQueries = 0;
  std::unordered_map<uint32_t, std::map<std::string, std::string>> routingMaps = {};
  std::unordered_map<int, uint32_t> routingMapIDs = {};

  void reset(void)
  {
    std::lock_guard lock(mutex);
    quicDelayUs = quicSyscallCostUs;
    routingDelayUs = 0;
    routingOperations = 0;
    routingUpdates = routingDeletes = 0;
    delayedRoutingCalls = delayedRoutingTotalUs = delayedRoutingMaximumUs = 0;
    routingLookups.clear();
    failRouting = false;
    failRoutingLookup = false;
    failRoutingNext = false;
    failRoutingUpdate = false;
    failRoutingDelete = false;
    routerOmitsEgressMaps = false;
    requireRetiredPortalsBeforeRingPublication = false;
    retiredPortalPresentAtRingPublication = false;
    retiredPortalKeys.clear();
    holdInner = false;
    workerEntered = false;
    releaseInner = false;
    failInner = false;
    failOuter = false;
    failMetadata = false;
    failQuicLookup = false;
    failQuicUpdate = false;
    createdInner.clear();
    firstEntry.clear();
    innerUpdates.clear();
    publications.clear();
    outerMaps.clear();
    quicMaps.clear();
    routerQuicMapID = 71001;
    ingressQuicMapID = 71002;
    quicOperationBatches.clear();
    combinedRoutingOperationBatches.clear();
    lastQuicCallbackSerial = 0;
    lastCombinedRoutingCallbackSerial = 0;
    quicMapInfoQueries = 0;
    routingMaps.clear();
    routingMapIDs.clear();
  }

  uint32_t mapIDForFD(int fd) const
  {
    if (fd == 7021) return routerQuicMapID;
    if (fd == 7022) return ingressQuicMapID;
    if (const auto found = routingMapIDs.find(fd); found != routingMapIDs.end()) return found->second;
    if (fd == 7001 || fd == 7002 || (fd >= 7011 && fd <= 7052)) return uint32_t(80000 + fd);
    return 0;
  }

  QuicMap& quicMapForFD(int fd)
  {
    const uint32_t id = mapIDForFD(fd);
    QuicMap& map = quicMaps[id];
    map.id = id;
    return map;
  }

  void replaceRouterQuicMap(uint32_t id)
  {
    std::lock_guard lock(mutex);
    routerQuicMapID = id;
    quicMaps[id].id = id;
  }

  void replaceRoutingMap(int fd, uint32_t id)
  {
    std::lock_guard lock(mutex);
    routingMapIDs.insert_or_assign(fd, id);
    routingMaps[id].clear();
    outerMaps[id].clear();
  }

  void clearRoutingTrace(void)
  {
    std::lock_guard lock(mutex);
    routingOperations = routingUpdates = routingDeletes = 0;
    routingLookups.clear();
    delayedRoutingCalls = delayedRoutingTotalUs = delayedRoutingMaximumUs = 0;
  }

  struct DelayedRoutingSnapshot {
    uint64_t calls = 0;
    uint64_t totalUs = 0;
    uint64_t maximumUs = 0;
  };

  void delayRoutingCall(void)
  {
    uint64_t delayUs = 0;
    {
      std::lock_guard lock(mutex);
      delayUs = routingDelayUs;
    }
    if (delayUs == 0) return;
    const auto started = std::chrono::steady_clock::now();
    std::this_thread::sleep_for(std::chrono::microseconds(delayUs));
    const uint64_t elapsedUs = uint64_t(std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now() - started).count());
    std::lock_guard lock(mutex);
    ++delayedRoutingCalls;
    delayedRoutingTotalUs += elapsedUs;
    delayedRoutingMaximumUs = std::max(delayedRoutingMaximumUs, elapsedUs);
  }

  DelayedRoutingSnapshot delayedRoutingSnapshot(void)
  {
    std::lock_guard lock(mutex);
    return {delayedRoutingCalls, delayedRoutingTotalUs, delayedRoutingMaximumUs};
  }

  template <typename Key, typename Value>
  void seedRouting(int fd, const Key& key, const Value& value)
  {
    std::lock_guard lock(mutex);
    routingMaps[mapIDForFD(fd)].insert_or_assign(
        std::string(reinterpret_cast<const char*>(&key), sizeof(key)),
        std::string(reinterpret_cast<const char*>(&value), sizeof(value)));
  }

  template <typename Key>
  bool routingContains(int fd, const Key& key)
  {
    std::lock_guard lock(mutex);
    const auto map = routingMaps.find(mapIDForFD(fd));
    return map != routingMaps.end() && map->second.contains(std::string(reinterpret_cast<const char*>(&key), sizeof(key)));
  }

  void requirePortalRetirementBeforeRingPublication(const portal_definition& first,
                                                    const portal_definition& second)
  {
    std::lock_guard lock(mutex);
    requireRetiredPortalsBeforeRingPublication = true;
    retiredPortalPresentAtRingPublication = false;
    retiredPortalKeys = {
        std::string(reinterpret_cast<const char*>(&first), sizeof(first)),
        std::string(reinterpret_cast<const char*>(&second), sizeof(second))};
  }

  bool retiredPortalsAbsentAtAllRingPublications(void)
  {
    std::lock_guard lock(mutex);
    return !retiredPortalPresentAtRingPublication;
  }

  template <typename Key, typename Value>
  bool routingValueEquals(int fd, const Key& key, const Value& value)
  {
    std::lock_guard lock(mutex);
    const auto map = routingMaps.find(mapIDForFD(fd));
    if (map == routingMaps.end()) return false;
    const auto found = map->second.find(std::string(reinterpret_cast<const char*>(&key), sizeof(key)));
    return found != map->second.end() && found->second ==
        std::string(reinterpret_cast<const char*>(&value), sizeof(value));
  }

  // True when a map holds a value of exactly `size` zero bytes.
  bool routingHoldsZeroValue(int fd, size_t size)
  {
    std::lock_guard lock(mutex);
    const auto map = routingMaps.find(mapIDForFD(fd));
    if (map == routingMaps.end()) return false;
    for (const auto& [key, value] : map->second)
    {
      (void)key;
      if (value.size() == size && value.find_first_not_of('\0') == std::string::npos) return true;
    }
    return false;
  }

  uint32_t routingLookupCount(int fd)
  {
    std::lock_guard lock(mutex);
    return routingLookups[fd];
  }

  void seedQuic(int fd, uint32_t index, const quic_cid_aes_decrypt_state& value)
  {
    std::lock_guard lock(mutex);
    quicMapForFD(fd).entries[index] = value;
  }

  void clearQuicTrace(void)
  {
    std::lock_guard lock(mutex);
    for (auto& [id, map] : quicMaps)
    {
      (void)id;
      map.lookedUp.clear();
      map.updated.clear();
    }
    quicOperationBatches.clear();
    combinedRoutingOperationBatches.clear();
    lastQuicCallbackSerial = 0;
    lastCombinedRoutingCallbackSerial = 0;
    quicMapInfoQueries = 0;
  }

  void noteQuicOperation(void)
  {
    if (quicOperationBatches.empty() || timeoutCallbackSerial != lastQuicCallbackSerial)
    {
      quicOperationBatches.push_back(0);
    }
    quicOperationBatches.back() += 1;
    lastQuicCallbackSerial = timeoutCallbackSerial;
    noteCombinedRoutingOperation();
  }

  void noteRoutingOperation(void)
  {
    noteCombinedRoutingOperation();
  }

  void noteCombinedRoutingOperation(void)
  {
    if (combinedRoutingOperationBatches.empty() || timeoutCallbackSerial != lastCombinedRoutingCallbackSerial)
      combinedRoutingOperationBatches.push_back(0);
    combinedRoutingOperationBatches.back() += 1;
    lastCombinedRoutingCallbackSerial = timeoutCallbackSerial;
  }

  uint32_t quicMapInfoCount(void)
  {
    std::lock_guard lock(mutex);
    return quicMapInfoQueries;
  }

  uint32_t largestQuicOperationBatch(void)
  {
    std::lock_guard lock(mutex);
    uint32_t largest = 0;
    for (uint32_t count : quicOperationBatches) largest = std::max(largest, count);
    return largest;
  }

  uint32_t largestCombinedRoutingOperationBatch(void)
  {
    std::lock_guard lock(mutex);
    uint32_t largest = 0;
    for (uint32_t count : combinedRoutingOperationBatches) largest = std::max(largest, count);
    return largest;
  }

  uint32_t quicUpdateCount(int fd)
  {
    std::lock_guard lock(mutex);
    return uint32_t(quicMapForFD(fd).updated.size());
  }

  uint32_t quicLookupCount(int fd)
  {
    std::lock_guard lock(mutex);
    return uint32_t(quicMapForFD(fd).lookedUp.size());
  }

  bool quicUpdatedIndex(int fd, uint32_t index)
  {
    std::lock_guard lock(mutex);
    const auto& updates = quicMapForFD(fd).updated;
    return std::find(updates.begin(), updates.end(), index) != updates.end();
  }

  bool quicEquals(int fd, uint32_t index, const quic_cid_aes_decrypt_state& expected)
  {
    std::lock_guard lock(mutex);
    return std::memcmp(&quicMapForFD(fd).entries[index], &expected, sizeof(expected)) == 0;
  }

  void hold(void)
  {
    std::lock_guard lock(mutex);
    holdInner = true;
    workerEntered = false;
    releaseInner = false;
  }

  bool entered(void)
  {
    std::lock_guard lock(mutex);
    return workerEntered;
  }

  void release(void)
  {
    {
      std::lock_guard lock(mutex);
      releaseInner = true;
    }
    condition.notify_all();
  }

  bool noPublication(void)
  {
    std::lock_guard lock(mutex);
    return publications.empty();
  }

  std::vector<Publication> published(void)
  {
    std::lock_guard lock(mutex);
    return publications;
  }

  void clearPublications(void)
  {
    std::lock_guard lock(mutex);
    publications.clear();
  }

  bool outerSlotPresent(int fd, uint32_t slot)
  {
    std::lock_guard lock(mutex);
    const auto map = outerMaps.find(mapIDForFD(fd));
    return map != outerMaps.end() && map->second.contains(slot);
  }

  bool outerSlotComplete(int fd, uint32_t slot, uint8_t fragment)
  {
    std::lock_guard lock(mutex);
    const auto map = outerMaps.find(mapIDForFD(fd));
    if (map == outerMaps.end()) return false;
    const auto entry = map->second.find(slot);
    return entry != map->second.end() && innerMapComplete(entry->second) &&
        firstEntryEquals(entry->second, fragment);
  }

  bool allCreatedInnerClosed(void)
  {
    std::lock_guard lock(mutex);
    for (int fd : createdInner)
    {
      if (fcntl(fd, F_GETFD) >= 0) return false;
    }
    return true;
  }

  static bool innerMapComplete(const Publication& publication)
  {
    return publication.updateCount == RING_SIZE;
  }

  static bool firstEntryEquals(const Publication& publication, uint8_t containerFragment)
  {
    return publication.firstEntry.hasID && publication.firstEntry.value[4] == containerFragment;
  }
};

static FakeBPFKernel fakeKernel = {};
static constexpr int routerRingMapFD = 7001;
static constexpr int ingressRingMapFD = 7002;
static constexpr int routerPortalMapFD = 7011;
static constexpr int ingressPortalMapFD = 7012;
static constexpr int routerQuicMapFD = 7021;
static constexpr int ingressQuicMapFD = 7022;
static constexpr int routerTargetMapFD = 7031;
static constexpr int ingressTargetMapFD = 7032;
static constexpr int routerEgressMapFD = 7041;
static constexpr int ingressEgressMapFD = 7042;
static constexpr int routerEgress4MapFD = 7051;
static constexpr int ingressEgress4MapFD = 7052;
static constexpr uintptr_t unavailableMapSentinel = 7099;

static bool isRoutingMapFD(int fd)
{
  return fd == routerPortalMapFD || fd == ingressPortalMapFD ||
         fd == routerTargetMapFD || fd == ingressTargetMapFD ||
         fd == routerEgressMapFD || fd == ingressEgressMapFD ||
         fd == routerEgress4MapFD || fd == ingressEgress4MapFD;
}

static size_t routingKeySize(int fd)
{
  if (fd == routerPortalMapFD || fd == ingressPortalMapFD) return sizeof(portal_definition);
  if (fd == routerTargetMapFD || fd == ingressTargetMapFD) return sizeof(switchboard_wormhole_target_key);
  if (fd == routerEgressMapFD || fd == ingressEgressMapFD) return sizeof(switchboard_wormhole_egress_key);
  return sizeof(switchboard_wormhole_egress4_key);
}

static size_t routingValueSize(int fd)
{
  if (fd == routerPortalMapFD || fd == ingressPortalMapFD) return sizeof(portal_meta);
  if (fd == routerTargetMapFD || fd == ingressTargetMapFD) return sizeof(__u16);
  return sizeof(switchboard_wormhole_egress_binding);
}

extern "C" int __wrap_bpf_map_create(enum bpf_map_type, const char *, __u32, __u32, __u32, const struct bpf_map_create_opts *)
{
  int fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  if (fd >= 0)
  {
    std::lock_guard lock(fakeKernel.mutex);
    // eventfd numbers can be recycled after a stale result closes its map.
    // The maps below describe the current descriptor incarnation only; every
    // publication preserves its own immutable evidence before later reuse.
    fakeKernel.firstEntry.erase(fd);
    fakeKernel.innerUpdates.erase(fd);
    fakeKernel.createdInner.push_back(fd);
  }
  return fd;
}

extern "C" int __wrap_bpf_map_update_elem(int fd, const void *key, const void *value, __u64)
{
  if (fd == routerRingMapFD || fd == ingressRingMapFD)
  {
    if (!key || !value) { errno = EINVAL; return -1; }
    const uint32_t slot = *reinterpret_cast<const uint32_t *>(key);
    const int innerFD = *reinterpret_cast<const int *>(value);
    std::lock_guard lock(fakeKernel.mutex);
    fakeKernel.routingOperations += 1;
    fakeKernel.routingUpdates += 1;
    fakeKernel.noteRoutingOperation();
    if (slot >= MAX_PORTALS) { errno = E2BIG; return -1; }
    if (innerFD < 0 || !fakeKernel.innerUpdates.contains(innerFD) || fcntl(innerFD, F_GETFD) < 0)
    { errno = EBADF; return -1; }
    if (fakeKernel.requireRetiredPortalsBeforeRingPublication)
    {
      const int portalFD = fd == routerRingMapFD ? routerPortalMapFD : ingressPortalMapFD;
      const auto maps = fakeKernel.routingMaps.find(fakeKernel.mapIDForFD(portalFD));
      if (maps != fakeKernel.routingMaps.end())
        for (const auto& retired : fakeKernel.retiredPortalKeys)
          if (maps->second.contains(retired)) fakeKernel.retiredPortalPresentAtRingPublication = true;
    }
    if (fakeKernel.failOuter && fd == ingressRingMapFD)
    {
      errno = EIO;
      return -1;
    }
    const auto entry = fakeKernel.firstEntry.find(innerFD);
    const auto updates = fakeKernel.innerUpdates.find(innerFD);
    const FakeBPFKernel::Publication publication = {
        fd, slot, innerFD,
        entry == fakeKernel.firstEntry.end() ? container_id{} : entry->second,
        updates == fakeKernel.innerUpdates.end() ? 0u : updates->second};
    fakeKernel.outerMaps[fakeKernel.mapIDForFD(fd)].insert_or_assign(slot, publication);
    fakeKernel.publications.push_back(publication);
    return 0;
  }

  if (isRoutingMapFD(fd))
  {
    fakeKernel.delayRoutingCall();
    std::lock_guard lock(fakeKernel.mutex);
    fakeKernel.routingOperations += 1;
    fakeKernel.routingUpdates += 1;
    fakeKernel.noteRoutingOperation();
    if ((fakeKernel.failMetadata && (fd == routerPortalMapFD || fd == ingressPortalMapFD)) ||
        fakeKernel.failRouting || fakeKernel.failRoutingUpdate)
    {
      errno = EIO;
      return -1;
    }
    const std::string rawKey(static_cast<const char *>(key), routingKeySize(fd));
    const std::string rawValue(static_cast<const char *>(value), routingValueSize(fd));
    fakeKernel.routingMaps[fakeKernel.mapIDForFD(fd)].insert_or_assign(rawKey, rawValue);
    return 0;
  }

  if (fd == routerQuicMapFD || fd == ingressQuicMapFD)
  {
    const uint32_t index = *reinterpret_cast<const uint32_t *>(key);
    const auto decodedValue = *reinterpret_cast<const quic_cid_aes_decrypt_state *>(value);
    if (fakeKernel.quicDelayUs) std::this_thread::sleep_for(std::chrono::microseconds(fakeKernel.quicDelayUs));
    std::lock_guard lock(fakeKernel.mutex);
    if (fakeKernel.failQuicUpdate)
    {
      errno = EIO;
      return -1;
    }
    auto& map = fakeKernel.quicMapForFD(fd);
    map.entries[index] = decodedValue;
    map.updated.push_back(index);
    fakeKernel.noteQuicOperation();
    return 0;
  }

  const uint32_t index = *reinterpret_cast<const uint32_t *>(key);
  const container_id entry = *reinterpret_cast<const container_id *>(value);
  std::unique_lock lock(fakeKernel.mutex);
  if (fakeKernel.holdInner && fakeKernel.releaseInner == false && index == 0)
  {
    fakeKernel.workerEntered = true;
    fakeKernel.condition.notify_all();
    fakeKernel.condition.wait(lock, [] { return fakeKernel.releaseInner; });
  }
  if (fakeKernel.failInner)
  {
    errno = EIO;
    return -1;
  }
  if (index == 0) fakeKernel.firstEntry.insert_or_assign(fd, entry);
  fakeKernel.innerUpdates[fd] += 1;
  return 0;
}

extern "C" struct bpf_map *__wrap_bpf_object__find_map_by_name(const struct bpf_object *object, const char *name)
{
  const uintptr_t program = reinterpret_cast<uintptr_t>(object);
  const bool rings = name != nullptr && std::strcmp(name, "cid_rings") == 0;
  const bool quic = name != nullptr && std::strcmp(name, "quic_cid_dec") == 0;
  const bool targets = name != nullptr && std::strcmp(name, "wh_targets") == 0;
  const bool egress = name != nullptr && std::strcmp(name, "wh_egress") == 0;
  const bool egress4 = name != nullptr && std::strcmp(name, "wh_egress4") == 0;
  const bool portals = name != nullptr && std::strcmp(name, "ext_portals") == 0;
  // Neuron also asks about overlay maps; this fixture owns only portal maps.
  // A null lookup makes BPFProgram enumerate the ELF through real libbpf,
  // which cannot dereference these fake object identities. Model an ELF map
  // without a live FD instead, preserving the unavailable-map result.
  if (!rings && !quic && !targets && !egress && !egress4 && !portals)
    return program == routerRingMapFD || program == ingressRingMapFD
        ? reinterpret_cast<struct bpf_map *>(unavailableMapSentinel) : nullptr;
  if (program == routerRingMapFD)
  {
    return reinterpret_cast<struct bpf_map *>(rings ? uintptr_t(routerRingMapFD) : quic ? uintptr_t(routerQuicMapFD) : targets ? uintptr_t(routerTargetMapFD) : egress ? uintptr_t(routerEgressMapFD) : egress4 ? uintptr_t(routerEgress4MapFD) : uintptr_t(routerPortalMapFD));
  }
  if (program == ingressRingMapFD) return reinterpret_cast<struct bpf_map *>(rings ? uintptr_t(ingressRingMapFD) : quic ? uintptr_t(ingressQuicMapFD) : targets ? uintptr_t(ingressTargetMapFD) : egress ? uintptr_t(ingressEgressMapFD) : egress4 ? uintptr_t(ingressEgress4MapFD) : uintptr_t(ingressPortalMapFD));
  return nullptr;
}

extern "C" int __wrap_bpf_map__fd(const struct bpf_map *map)
{
  if (reinterpret_cast<uintptr_t>(map) == unavailableMapSentinel) return -1;
  const int fd = int(reinterpret_cast<uintptr_t>(map));
  // The ELF may declare these maps, but an adopted balancer has no live FDs
  // for maps its BPF instructions never reference.
  if (fakeKernel.routerOmitsEgressMaps && (fd == routerEgressMapFD || fd == routerEgress4MapFD))
    return -1;
  return fd;
}

extern "C" int __wrap_bpf_map_get_info_by_fd(int fd, void *info, __u32 *infoLen)
{
  if ((fd == routerQuicMapFD || fd == ingressQuicMapFD) && info != nullptr && infoLen != nullptr && *infoLen >= sizeof(bpf_map_info))
  {
    if (fakeKernel.quicDelayUs) std::this_thread::sleep_for(std::chrono::microseconds(fakeKernel.quicDelayUs));
    std::lock_guard lock(fakeKernel.mutex);
    fakeKernel.quicMapInfoQueries += 1;
    fakeKernel.noteQuicOperation();
    auto *mapInfo = static_cast<bpf_map_info *>(info);
    *mapInfo = {};
    mapInfo->id = fakeKernel.mapIDForFD(fd);
    mapInfo->type = BPF_MAP_TYPE_ARRAY;
    mapInfo->key_size = sizeof(uint32_t);
    mapInfo->value_size = sizeof(quic_cid_aes_decrypt_state);
    mapInfo->max_entries = MAX_PORTALS * 2;
    return 0;
  }
  if ((fd == routerRingMapFD || fd == ingressRingMapFD) && info != nullptr && infoLen != nullptr && *infoLen >= sizeof(bpf_map_info))
  {
    std::lock_guard lock(fakeKernel.mutex);
    fakeKernel.routingOperations += 1;
    fakeKernel.noteRoutingOperation();
    auto *mapInfo = static_cast<bpf_map_info *>(info);
    *mapInfo = {};
    mapInfo->id = fakeKernel.mapIDForFD(fd);
    mapInfo->type = BPF_MAP_TYPE_ARRAY_OF_MAPS;
    mapInfo->key_size = sizeof(uint32_t);
    mapInfo->value_size = sizeof(int);
    mapInfo->max_entries = MAX_PORTALS;
    return 0;
  }
  if (isRoutingMapFD(fd) && info != nullptr && infoLen != nullptr && *infoLen >= sizeof(bpf_map_info))
  {
    std::lock_guard lock(fakeKernel.mutex);
    fakeKernel.routingOperations += 1;
    fakeKernel.noteRoutingOperation();
    auto *mapInfo = static_cast<bpf_map_info *>(info);
    *mapInfo = {};
    mapInfo->id = fakeKernel.mapIDForFD(fd);
    mapInfo->type = BPF_MAP_TYPE_HASH;
    mapInfo->max_entries = 4096;
    if (fd == routerPortalMapFD || fd == ingressPortalMapFD)
    { mapInfo->key_size = sizeof(portal_definition); mapInfo->value_size = sizeof(portal_meta); }
    else if (fd == routerTargetMapFD || fd == ingressTargetMapFD)
    { mapInfo->key_size = sizeof(switchboard_wormhole_target_key); mapInfo->value_size = sizeof(__u16); }
    else if (fd == routerEgressMapFD || fd == ingressEgressMapFD)
    { mapInfo->key_size = sizeof(switchboard_wormhole_egress_key); mapInfo->value_size = sizeof(switchboard_wormhole_egress_binding); }
    else
    { mapInfo->key_size = sizeof(switchboard_wormhole_egress4_key); mapInfo->value_size = sizeof(switchboard_wormhole_egress_binding); }
    return 0;
  }
  errno = EBADF;
  return -1;
}

extern "C" int __wrap_bpf_map_lookup_elem(int fd, const void *key, void *value)
{
  if ((fd == routerQuicMapFD || fd == ingressQuicMapFD) && key != nullptr && value != nullptr)
  {
    const uint32_t index = *static_cast<const uint32_t *>(key);
    if (fakeKernel.quicDelayUs) std::this_thread::sleep_for(std::chrono::microseconds(fakeKernel.quicDelayUs));
    std::lock_guard lock(fakeKernel.mutex);
    if (fakeKernel.failQuicLookup || index >= MAX_PORTALS * 2)
    {
      errno = EIO;
      return -1;
    }
    auto& map = fakeKernel.quicMapForFD(fd);
    *static_cast<quic_cid_aes_decrypt_state *>(value) = map.entries[index];
    map.lookedUp.push_back(index);
    fakeKernel.noteQuicOperation();
    return 0;
  }
  if (isRoutingMapFD(fd) && key != nullptr && value != nullptr)
  {
    std::lock_guard lock(fakeKernel.mutex);
    fakeKernel.routingOperations += 1;
    fakeKernel.noteRoutingOperation();
    fakeKernel.routingLookups[fd] += 1;
    if (fakeKernel.failRouting || fakeKernel.failRoutingLookup) { errno = EIO; return -1; }
    const auto& map = fakeKernel.routingMaps[fakeKernel.mapIDForFD(fd)];
    const auto found = map.find(std::string(static_cast<const char *>(key), routingKeySize(fd)));
    if (found == map.end()) { errno = ENOENT; return -1; }
    std::memcpy(value, found->second.data(), routingValueSize(fd));
    return 0;
  }
  errno = EBADF;
  return -1;
}

extern "C" int __wrap_bpf_map_get_next_key(int fd, const void *key, void *next)
{
  if (isRoutingMapFD(fd))
  {
    fakeKernel.delayRoutingCall();
    std::lock_guard lock(fakeKernel.mutex);
    fakeKernel.routingOperations += 1;
    fakeKernel.noteRoutingOperation();
    if (fakeKernel.failRouting || fakeKernel.failRoutingNext) { errno = EIO; return -1; }
    const auto& map = fakeKernel.routingMaps[fakeKernel.mapIDForFD(fd)];
    auto found = key == nullptr ? map.begin() : map.upper_bound(std::string(static_cast<const char *>(key), routingKeySize(fd)));
    if (found == map.end()) { errno = ENOENT; return -1; }
    std::memcpy(next, found->first.data(), routingKeySize(fd));
    return 0;
  }
  errno = EBADF;
  return -1;
}

extern "C" int __wrap_bpf_map_delete_elem(int fd, const void *key)
{
  if (fd == routerRingMapFD || fd == ingressRingMapFD)
  {
    if (!key) { errno = EINVAL; return -1; }
    fakeKernel.delayRoutingCall();
    std::lock_guard lock(fakeKernel.mutex);
    fakeKernel.routingOperations += 1;
    fakeKernel.routingDeletes += 1;
    fakeKernel.noteRoutingOperation();
    if (fakeKernel.failRouting || fakeKernel.failRoutingDelete) { errno = EIO; return -1; }
    const uint32_t slot = *static_cast<const uint32_t *>(key);
    if (slot >= MAX_PORTALS) { errno = E2BIG; return -1; }
    auto& map = fakeKernel.outerMaps[fakeKernel.mapIDForFD(fd)];
    if (!map.erase(slot)) { errno = ENOENT; return -1; }
    return 0;
  }
  if (isRoutingMapFD(fd))
  {
    fakeKernel.delayRoutingCall();
    std::lock_guard lock(fakeKernel.mutex);
    fakeKernel.routingOperations += 1;
    fakeKernel.routingDeletes += 1;
    fakeKernel.noteRoutingOperation();
    if (fakeKernel.failRouting || fakeKernel.failRoutingDelete) { errno = EIO; return -1; }
    auto& map = fakeKernel.routingMaps[fakeKernel.mapIDForFD(fd)];
    if (map.erase(std::string(static_cast<const char *>(key), routingKeySize(fd))) == 0) { errno = ENOENT; return -1; }
    return 0;
  }
  errno = EBADF;
  return -1;
}

class SwitchboardRingTestAccess {
public:
  static void retainFakeBoundary(Switchboard& board, EthDevice *device)
  {
    board.additionalIngressEth = device;
  }
  static String resolveBalancerObjectPath(void)
  {
    return Switchboard::resolveBalancerObjectPath();
  }

  static void setPendingRetainedOwner(Switchboard& board, uint32_t containerID, bool pending)
  {
    if (pending) board.retainedWorkerWormholeOwners.insert(containerID);
    else board.retainedWorkerWormholeOwners.erase(containerID);
  }
  static void installPrograms(Switchboard& board, BPFProgram& router, BPFProgram& ingress)
  {
    router.obj = reinterpret_cast<struct bpf_object *>(uintptr_t(routerRingMapFD));
    ingress.obj = reinterpret_cast<struct bpf_object *>(uintptr_t(ingressRingMapFD));
    board.bpf_router = &router;
    board.host_ingress = &ingress;
  }

  static SwitchboardPortal *addPortal(Switchboard& board, uint32_t containerID,
                                       uint16_t externalPort = 443, bool isQuic = false)
  {
    auto *portal = new SwitchboardPortal();
    portal->address = IPAddress("2001:db8::44", true);
    portal->port = externalPort;
    portal->proto = IPPROTO_TCP;
    portal->isQuic = isQuic;
    portal->slot = 9;
    auto *wormhole = new switchboard_runtime::Wormhole();
    wormhole->containerID = containerID;
    wormhole->port = uint16_t(8000 + (containerID & 0xFF));
    wormhole->proto = IPPROTO_TCP;
    wormhole->ownerGeneration = 1;
    wormhole->weight = 1;
    wormhole->portal = portal;
    portal->wormholes.insert(wormhole);
    board.portals.insert(portal);
    board.wormholesByContainer.emplace(containerID, wormhole);
    return portal;
  }

  static void replaceEndpoint(Switchboard& board, SwitchboardPortal *portal, uint32_t containerID)
  {
    for (auto *wormhole : portal->wormholes)
    {
      portal->wormholes.erase(wormhole);
      board.wormholesByContainer.eraseEntry(wormhole->containerID, wormhole);
      delete wormhole;
      break;
    }
    auto *wormhole = new switchboard_runtime::Wormhole();
    wormhole->containerID = containerID;
    // A target row always names a real port; a zero port fails closed.
    wormhole->port = uint16_t(8000 + (containerID & 0xFF));
    wormhole->proto = portal->proto;
    wormhole->weight = 1;
    wormhole->portal = portal;
    portal->wormholes.insert(wormhole);
    board.wormholesByContainer.emplace(containerID, wormhole);
  }

  static void accountContainer(Switchboard& board, uint32_t containerID)
  {
    board.noteRuntimeContainerAccounted(containerID);
  }

  static bool adoptingInheritedRuntime(const Switchboard& board) { return board.inheritedRuntimeAdopting; }

  static void useSecondEgressProgram(Switchboard& board, BPFProgram *program)
  {
    board.host_egress = program;
  }
  static void forgetAdoptedState(Switchboard& board)
  {
    board.runtimeMaps.clear();
    board.runtimeDesired = {};
    ++board.runtimeGeneration;
  }

  static void addReplica(Switchboard& board, SwitchboardPortal *portal, uint32_t containerID,
                         uint16_t port, uint64_t generation)
  {
    auto *wormhole = new switchboard_runtime::Wormhole();
    wormhole->containerID = containerID;
    wormhole->port = port;
    wormhole->proto = IPPROTO_TCP;
    wormhole->ownerGeneration = generation;
    wormhole->weight = 1;
    wormhole->portal = portal;
    portal->wormholes.insert(wormhole);
    board.wormholesByContainer.emplace(containerID, wormhole);
  }

  static void setPortalProto(SwitchboardPortal *portal, uint8_t proto)
  {
    portal->proto = proto;
    for (auto *wormhole : portal->wormholes)
      if (wormhole) wormhole->proto = proto;
  }

  static bool endpointRetired(Switchboard& board, uint32_t containerID)
  {
    auto it = board.wormholesByContainer.find(containerID);
    if (it == board.wormholesByContainer.end()) return false;
    for (const auto *wormhole : it->second)
      if (wormhole && wormhole->retired) return true;
    return false;
  }

  static void removeReplica(Switchboard& board, SwitchboardPortal *portal, uint32_t containerID)
  {
    for (auto *wormhole : portal->wormholes)
      if (wormhole && wormhole->containerID == containerID)
      { board.closeWormhole(wormhole); return; }
  }

  static bool generate(Switchboard& board, SwitchboardPortal *portal)
  {
    return board.generateRingForPortal(portal);
  }

  static size_t ringEndpointCount(Switchboard& board, SwitchboardPortal *portal)
  {
    auto it = board.portalRings.find(portal);
    return it == board.portalRings.end() ? size_t(-1) : it->second.endpoints.size();
  }

  static uint64_t ringGeneration(Switchboard& board, SwitchboardPortal *portal)
  {
    auto it = board.portalRings.find(portal);
    return it == board.portalRings.end() ? 0 : it->second.generation;
  }

  static bool recordListenerRevision(Switchboard& board, uint32_t containerID, const Wormhole& listener)
  {
    SwitchboardWormholeDesiredState prior = {};
    prior.wormholes.push_back(listener);
    String bytes = {}, revision = {};
    if (!prodigyEncodeWormholeDesiredState(prior, bytes) ||
        !prodigyComputeWormholeDesiredStateRevision(containerID, bytes, revision)) return false;
    board.wormholeRevisionByContainer.insert_or_assign(containerID, revision);
    return true;
  }

  static void seedRevision(Switchboard& board, uint32_t containerID)
  {
    board.wormholeRevisionByContainer.insert_or_assign(containerID, "admitted"_ctv);
  }

  static bool revisionsEmpty(const Switchboard& board) { return board.wormholeRevisionByContainer.empty(); }

  static void installRouterOnly(Switchboard& board, BPFProgram& router)
  {
    router.obj = reinterpret_cast<struct bpf_object *>(uintptr_t(routerRingMapFD));
    board.bpf_router = &router;
    board.host_ingress = nullptr;
  }

  static void configureQuicPortal(Switchboard& board, SwitchboardPortal *portal, uint128_t first, uint128_t second)
  {
    if (!portal->isQuic)
    {
      board.portals.erase(portal);
      portal->isQuic = true;
      board.portals.insert(portal);
    }
    portal->hasQuicCidKeyState = true;
    (void)wormholeQuicCidForceKeyMaterialPhase(first, 0);
    (void)wormholeQuicCidForceKeyMaterialPhase(second, 1);
    portal->quicCidKeyMaterialByIndex[0] = first;
    portal->quicCidKeyMaterialByIndex[1] = second;
  }

  static quic_cid_aes_decrypt_state quicState(uint128_t key)
  {
    quic_cid_aes_decrypt_state state = {};
    Switchboard::buildQuicCidDecryptState(key, state);
    return state;
  }

  static void setPortalAddress(Switchboard& board, SwitchboardPortal *portal, const IPAddress& address)
  {
    board.portals.erase(portal);
    portal->address = address;
    board.portals.insert(portal);
  }

  static void setPortalPort(Switchboard& board, SwitchboardPortal *portal, uint16_t port)
  {
    board.portals.erase(portal);
    portal->port = port;
    board.portals.insert(portal);
  }

  static size_t portalCount(const Switchboard& board) { return board.portals.size(); }

  static uint32_t quicIndex(const SwitchboardPortal *portal, uint128_t key)
  {
    return quicCidPortalDecryptMapIndex(portal->slot, wormholeQuicCidKeyMaterialPhase(key));
  }

  static void syncPeerRuntime(Switchboard& board, BPFProgram& peer)
  {
    board.syncPeerProgramRuntimeRouting(&peer);
  }

  static bool targetKey(const Switchboard& board, const SwitchboardPortal *portal,
                        uint32_t containerID, switchboard_wormhole_target_key& key)
  {
    return board.buildWormholeTargetKey(portal, containerID, key);
  }

  static bool egressKey(const Switchboard& board, uint32_t containerID,
                        uint16_t containerPort, uint8_t proto,
                        switchboard_wormhole_egress_key& key, bool ipv4 = false)
  {
    return board.buildWormholeEgressKey(containerID, containerPort, proto, key, ipv4);
  }

  static bool retainedRowValid(const Switchboard& board, const Switchboard::RetainedWormholeEndpoint& row,
                               const Wormhole& wormhole)
  {
    return board.retainedEndpointRowValid(row, wormhole);
  }

  static bool retainedBoundaryMapIDs(const Switchboard& board, Switchboard::RetainedWormholeEndpoint& row,
                                     const Wormhole& wormhole)
  {
    return board.readRetainedBoundaryMapIDs(row, wormhole, nullptr, false);
  }

  static uint8_t datacenterFragment(const Switchboard& board) { return board.subnet.dpfx; }

  static bool egress4Key(const Switchboard& board, const IPAddress& externalAddress,
                         uint16_t containerPort, uint8_t proto,
                         switchboard_wormhole_egress4_key& key)
  {
    return board.buildWormholeEgress4Key(externalAddress, containerPort, proto, key);
  }

  static void syncQuicOnly(Switchboard& board)
  {
    board.syncAllPortalQuicCidDecryptStates();
  }

  static void detachRouterOnly(Switchboard& board, BPFProgram& router)
  {
    board.bpf_router = nullptr;
    board.host_ingress = nullptr;
    router.obj = nullptr;
  }

  static void detachFakePrograms(Switchboard& board, BPFProgram& router, BPFProgram& ingress)
  {
    board.bpf_router = nullptr;
    board.host_ingress = nullptr;
    router.obj = nullptr;
    ingress.obj = nullptr;
  }
};

static void verifyExecutableSiblingBalancerObjectPath(TestSuite& suite)
{
  const char *savedOverride = std::getenv("SWITCHBOARD_BALANCER_OBJ");
  String savedOverrideText = {};
  if (savedOverride)
  {
    savedOverrideText.assign(savedOverride);
  }
  ::unsetenv("SWITCHBOARD_BALANCER_OBJ");

  String executablePath = {};
  String siblingPath = {};
  bool fixtureCreated = false;
  bool fixtureOwned = false;
  const bool executableResolved = prodigyResolveCurrentExecutablePath(executablePath);
  if (executableResolved)
  {
    prodigyDirname(executablePath, siblingPath);
    if (siblingPath.size() > 0 && siblingPath[siblingPath.size() - 1] != '/')
    {
      siblingPath.append('/');
    }
    siblingPath.append("balancer.ebpf.o"_ctv);
    int fixture = ::open(siblingPath.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fixture >= 0)
    {
      fixtureOwned = true;
      fixtureCreated = ::write(fixture, "bpf", 3) == 3;
      ::close(fixture);
    }
    else if (errno == EEXIST)
    {
      fixtureCreated = true;
    }
  }

  char originalCwd[PATH_MAX] = {};
  const bool cwdCaptured = ::getcwd(originalCwd, sizeof(originalCwd)) != nullptr;
  const bool switchedToRoot = cwdCaptured && ::chdir("/") == 0;
  String resolvedPath = {};
  if (switchedToRoot)
  {
    resolvedPath = SwitchboardRingTestAccess::resolveBalancerObjectPath();
    (void)::chdir(originalCwd);
  }

  suite.expect(executableResolved && fixtureCreated && switchedToRoot && resolvedPath.equals(siblingPath),
               "switchboard_balancer_object_resolves_executable_sibling_from_root_cwd");
  if (fixtureOwned && siblingPath.size() > 0)
  {
    (void)::unlink(siblingPath.c_str());
  }
  if (savedOverride)
  {
    ::setenv("SWITCHBOARD_BALANCER_OBJ", savedOverrideText.c_str(), 1);
  }
}

static bool runQuicUntilSettled(TestRing& ring, bool& receipt, bool& receiptValue)
{
  return ring.runUntil([&] { return receipt; }, 1500) && receipt && receiptValue;
}

static void printSamples(const char *label, const std::vector<uint64_t>& samples)
{
  dprintf(STDERR_FILENO, "%s", label);
  for (uint64_t sample : samples) dprintf(STDERR_FILENO, "%llu,", static_cast<unsigned long long>(sample));
  dprintf(STDERR_FILENO, "\n");
}

static void runQuicCidResetCancelsPending(TestSuite& suite)
{
  TestRing ring = {};
  BPFProgram router = {};
  EthDevice eth = {};
  Switchboard board(eth);
  SwitchboardRingTestAccess::installRouterOnly(board, router);
  fakeKernel.reset();
  auto *portal = SwitchboardRingTestAccess::addPortal(board, 0x01020304u);
  SwitchboardRingTestAccess::configureQuicPortal(board, portal, uint128_t(0x6101), uint128_t(0x6202));
  bool receipt = false;
  bool receiptValue = true;
  board.whenRingsReady(319, [&](bool ready) { receipt = true; receiptValue = ready; });
  SwitchboardRingTestAccess::syncPeerRuntime(board, router);
  suite.expect(fakeKernel.quicLookupCount(routerQuicMapFD) == 0 && fakeKernel.quicUpdateCount(routerQuicMapFD) == 0 && !receipt,
               "switchboard_quic_reset_fixture_defers_pending_work_before_ring_turn");
  board.resetState();
  const bool quiesceBlockedBeforeTerminalWake = !board.quiesceRingPreparationForExec();
  const bool quiescedAfterTerminalWake = ring.runUntil([&] { return board.quiesceRingPreparationForExec(); });
  suite.expect(receipt && !receiptValue && quiesceBlockedBeforeTerminalWake && quiescedAfterTerminalWake,
               "switchboard_quic_reset_cancels_pending_receipt_then_drains_terminal_wake_before_quiesce");
  suite.expect(fakeKernel.quicLookupCount(routerQuicMapFD) == 0 && fakeKernel.quicUpdateCount(routerQuicMapFD) == 0,
               "switchboard_quic_reset_prevents_late_map_mutation");
  suite.expect(ring.runUntil([&] { return board.quiesceRingPreparationForExec(); }),
               "switchboard_quic_fixture_drains_all_preparation_and_wakes_before_teardown");
  SwitchboardRingTestAccess::detachRouterOnly(board, router);
}

static void runQuicCidEmptyAdoptedMap(TestSuite& suite)
{
  TestRing ring = {};
  BPFProgram router = {};
  EthDevice eth = {};
  Switchboard board(eth);
  SwitchboardRingTestAccess::installRouterOnly(board, router);
  fakeKernel.reset();

  constexpr uint32_t staleIndex = 77;
  quic_cid_aes_decrypt_state stale = {};
  stale.rk[0] = 0xdecafbad;
  fakeKernel.seedQuic(routerQuicMapFD, staleIndex, stale);
  bool receipt = false;
  bool receiptValue = false;
  SwitchboardRingTestAccess::syncPeerRuntime(board, router);
  board.whenRingsReady(320, [&](bool ready) { receipt = true; receiptValue = ready; });
  suite.expect(fakeKernel.quicLookupCount(routerQuicMapFD) == 0 && fakeKernel.quicUpdateCount(routerQuicMapFD) == 0 && !receipt,
               "switchboard_quic_empty_adopted_map_defers_scan_before_ring_turn");
  suite.expect(runQuicUntilSettled(ring, receipt, receiptValue) &&
                   fakeKernel.quicEquals(routerQuicMapFD, staleIndex, quic_cid_aes_decrypt_state{}) &&
                   fakeKernel.quicUpdateCount(routerQuicMapFD) == 1 && fakeKernel.largestQuicOperationBatch() <= 32,
               "switchboard_quic_empty_adopted_map_removes_stale_key_in_bounded_turns");
  suite.expect(ring.runUntil([&] { return board.quiesceRingPreparationForExec(); }),
               "switchboard_quic_fixture_drains_all_preparation_and_wakes_before_teardown");
  SwitchboardRingTestAccess::detachRouterOnly(board, router);
}

static void runQuicCidTwoProgramCoalescing(TestSuite& suite)
{
  TestRing ring = {};
  BPFProgram router = {}, ingress = {};
  EthDevice eth = {};
  Switchboard board(eth);
  SwitchboardRingTestAccess::installPrograms(board, router, ingress);
  fakeKernel.reset();

  auto *portal = SwitchboardRingTestAccess::addPortal(board, 0x11121314u);
  constexpr uint128_t firstKey = uint128_t(0x7101);
  constexpr uint128_t secondKey = uint128_t(0x7202);
  SwitchboardRingTestAccess::configureQuicPortal(board, portal, firstKey, secondKey);
  const uint32_t firstIndex = SwitchboardRingTestAccess::quicIndex(portal, portal->quicCidKeyMaterialByIndex[0]);
  const uint32_t secondIndex = SwitchboardRingTestAccess::quicIndex(portal, portal->quicCidKeyMaterialByIndex[1]);
  const uint32_t staleIndex = quicCidPortalDecryptMapIndex(portal->slot + 5, 0);
  const auto firstExpected = SwitchboardRingTestAccess::quicState(portal->quicCidKeyMaterialByIndex[0]);
  quic_cid_aes_decrypt_state stale = {};
  stale.rk[0] = 0xbeefcafe;
  for (int fd : {routerQuicMapFD, ingressQuicMapFD})
  {
    fakeKernel.seedQuic(fd, firstIndex, firstExpected);
    fakeKernel.seedQuic(fd, staleIndex, stale);
  }

  bool receipt = false;
  bool receiptValue = false;
  board.whenRingsReady(327, [&](bool ready) { receipt = true; receiptValue = ready; });
  SwitchboardRingTestAccess::syncPeerRuntime(board, router);
  SwitchboardRingTestAccess::syncPeerRuntime(board, ingress);
  uint128_t latestSecond = uint128_t(0x7303);
  (void)wormholeQuicCidForceKeyMaterialPhase(latestSecond, 1);
  portal->quicCidKeyMaterialByIndex[1] = latestSecond;
  SwitchboardRingTestAccess::syncPeerRuntime(board, router);
  SwitchboardRingTestAccess::syncPeerRuntime(board, ingress);
  suite.expect(fakeKernel.quicLookupCount(routerQuicMapFD) == 0 && fakeKernel.quicLookupCount(ingressQuicMapFD) == 0 &&
                   fakeKernel.quicUpdateCount(routerQuicMapFD) == 0 && fakeKernel.quicUpdateCount(ingressQuicMapFD) == 0 && !receipt,
               "switchboard_quic_two_program_requests_defer_and_coalesce_before_ring_turn");
  suite.expect(runQuicUntilSettled(ring, receipt, receiptValue) &&
                   fakeKernel.quicUpdateCount(routerQuicMapFD) == 2 && fakeKernel.quicUpdateCount(ingressQuicMapFD) == 2 &&
                   !fakeKernel.quicUpdatedIndex(routerQuicMapFD, firstIndex) && !fakeKernel.quicUpdatedIndex(ingressQuicMapFD, firstIndex) &&
                   fakeKernel.quicEquals(routerQuicMapFD, secondIndex, SwitchboardRingTestAccess::quicState(latestSecond)) &&
                   fakeKernel.quicEquals(ingressQuicMapFD, secondIndex, SwitchboardRingTestAccess::quicState(latestSecond)) &&
                   fakeKernel.quicEquals(routerQuicMapFD, staleIndex, quic_cid_aes_decrypt_state{}) &&
                   fakeKernel.quicEquals(ingressQuicMapFD, staleIndex, quic_cid_aes_decrypt_state{}),
               "switchboard_quic_two_programs_publish_only_latest_sparse_delta_to_router_and_ingress");
  const uint32_t initialMapInfoQueries = fakeKernel.quicMapInfoCount();
  // Each active callback revalidates its current map once. The only extra
  // query is the transition to the second program within the same callback.
  // Count actual callbacks: elapsed-time yields need not consume all 32 ops.
  const size_t initialRoutingTurns = fakeKernel.quicOperationBatches.size();
  suite.expect(initialMapInfoQueries >= 2 && initialMapInfoQueries >= initialRoutingTurns &&
                   initialMapInfoQueries <= initialRoutingTurns + 1,
               "switchboard_quic_two_program_scan_bounds_map_identity_queries_by_turns_plus_programs");
  dprintf(STDERR_FILENO, "QUIC_RECONCILIATION_TWO_PROGRAM_METADATA_QUERIES=%u TURNS=%zu\n",
          initialMapInfoQueries, initialRoutingTurns);

  fakeKernel.clearQuicTrace();
  for (uint32_t request = 0; request < 30; ++request)
  {
    SwitchboardRingTestAccess::syncPeerRuntime(board, router);
    SwitchboardRingTestAccess::syncPeerRuntime(board, ingress);
  }
  suite.expect(fakeKernel.quicLookupCount(routerQuicMapFD) == 0 && fakeKernel.quicLookupCount(ingressQuicMapFD) == 0 &&
                   fakeKernel.quicUpdateCount(routerQuicMapFD) == 0 && fakeKernel.quicUpdateCount(ingressQuicMapFD) == 0 &&
                   fakeKernel.quicMapInfoCount() == 0,
               "switchboard_quic_two_program_unchanged_burst_skips_rescan_and_writes_after_convergence");

  uint128_t rotatedFirst = uint128_t(0x7404);
  (void)wormholeQuicCidForceKeyMaterialPhase(rotatedFirst, 0);
  portal->quicCidKeyMaterialByIndex[0] = rotatedFirst;
  receipt = false;
  receiptValue = false;
  board.whenRingsReady(328, [&](bool ready) { receipt = true; receiptValue = ready; });
  fakeKernel.clearQuicTrace();
  SwitchboardRingTestAccess::syncPeerRuntime(board, router);
  SwitchboardRingTestAccess::syncPeerRuntime(board, ingress);
  SwitchboardRingTestAccess::syncPeerRuntime(board, router);
  SwitchboardRingTestAccess::syncPeerRuntime(board, ingress);
  suite.expect(runQuicUntilSettled(ring, receipt, receiptValue) &&
                   fakeKernel.quicUpdateCount(routerQuicMapFD) == 1 && fakeKernel.quicUpdateCount(ingressQuicMapFD) == 1 &&
                   fakeKernel.quicEquals(routerQuicMapFD, firstIndex, SwitchboardRingTestAccess::quicState(rotatedFirst)) &&
                   fakeKernel.quicEquals(ingressQuicMapFD, firstIndex, SwitchboardRingTestAccess::quicState(rotatedFirst)),
               "switchboard_quic_two_program_latest_change_updates_one_slot_per_program_once");

  suite.expect(ring.runUntil([&] { return board.quiesceRingPreparationForExec(); }),
               "switchboard_quic_two_program_quiesces_before_ring_shutdown");
  suite.expect(ring.runUntil([&] { return board.quiesceRingPreparationForExec(); }),
               "switchboard_quic_fixture_drains_all_preparation_and_wakes_before_teardown");
  SwitchboardRingTestAccess::detachFakePrograms(board, router, ingress);
}

static void runQuicCidSparseReconciliation(TestSuite& suite)
{
  TestRing ring = {};
  BPFProgram router = {};
  EthDevice eth = {};
  Switchboard board(eth);
  SwitchboardRingTestAccess::installRouterOnly(board, router);
  fakeKernel.reset();

  auto *portal = SwitchboardRingTestAccess::addPortal(board, 0x01020304u);
  constexpr uint128_t firstKey = uint128_t(0x1001);
  constexpr uint128_t secondKey = uint128_t(0x2002);
  SwitchboardRingTestAccess::configureQuicPortal(board, portal, firstKey, secondKey);
  const uint32_t firstIndex = SwitchboardRingTestAccess::quicIndex(portal, portal->quicCidKeyMaterialByIndex[0]);
  const uint32_t secondIndex = SwitchboardRingTestAccess::quicIndex(portal, portal->quicCidKeyMaterialByIndex[1]);
  const uint32_t staleIndex = quicCidPortalDecryptMapIndex(portal->slot + 3, 0);
  quic_cid_aes_decrypt_state stale = {};
  stale.rk[0] = 0xfeedbeef;
  const auto firstExpected = SwitchboardRingTestAccess::quicState(portal->quicCidKeyMaterialByIndex[0]);
  fakeKernel.seedQuic(routerQuicMapFD, firstIndex, firstExpected);
  fakeKernel.seedQuic(routerQuicMapFD, staleIndex, stale);

  bool receipt = false;
  bool receiptValue = false;
  board.whenRingsReady(321, [&](bool ready) { receipt = true; receiptValue = ready; });
  SwitchboardRingTestAccess::syncPeerRuntime(board, router);
  uint128_t coalesced = uint128_t(0x5005);
  (void)wormholeQuicCidForceKeyMaterialPhase(coalesced, 1);
  portal->quicCidKeyMaterialByIndex[1] = coalesced;
  SwitchboardRingTestAccess::syncPeerRuntime(board, router);
  suite.expect(fakeKernel.quicLookupCount(routerQuicMapFD) == 0 && fakeKernel.quicUpdateCount(routerQuicMapFD) == 0 && !receipt,
               "switchboard_quic_reconcile_defers_and_coalesces_latest_desired_state_before_ring_turn");
  std::vector<uint64_t> controlIntervals = {};
  const bool initialSettled = ring.runUntilWithControl([&] { return receipt; }, controlIntervals, 1500);
  std::vector<uint64_t> sortedControl = controlIntervals;
  std::sort(sortedControl.begin(), sortedControl.end());
  const uint64_t controlP95 = sortedControl.empty() ? UINT64_MAX : sortedControl[(sortedControl.size() * 95) / 100];
  const uint64_t controlMax = sortedControl.empty() ? UINT64_MAX : sortedControl.back();
  suite.expect(initialSettled && receiptValue && controlIntervals.size() >= 30 && controlP95 < 10'000 && controlMax < 50'000 &&
                   fakeKernel.largestQuicOperationBatch() <= 32,
               "switchboard_quic_reconcile_keeps_30_control_intervals_under_10ms_p95_50ms_max");
  const auto secondExpected = SwitchboardRingTestAccess::quicState(coalesced);
  suite.expect(fakeKernel.quicEquals(routerQuicMapFD, firstIndex, firstExpected) &&
                   fakeKernel.quicEquals(routerQuicMapFD, secondIndex, secondExpected) &&
                   fakeKernel.quicEquals(routerQuicMapFD, staleIndex, quic_cid_aes_decrypt_state{}),
               "switchboard_quic_reconcile_preserves_desired_and_clears_adopted_stale_slot");
  suite.expect(fakeKernel.quicUpdateCount(routerQuicMapFD) == 2 && !fakeKernel.quicUpdatedIndex(routerQuicMapFD, firstIndex),
               "switchboard_quic_reconcile_keeps_adopted_valid_slot_and_updates_only_missing_stale_slots");
  const uint32_t initialScanReads = fakeKernel.quicLookupCount(routerQuicMapFD);
  const uint32_t initialSparseWrites = fakeKernel.quicUpdateCount(routerQuicMapFD);

  fakeKernel.clearQuicTrace();
  std::vector<uint64_t> unchangedRequestMicros = {};
  unchangedRequestMicros.reserve(30);
  for (uint32_t sample = 0; sample < 30; ++sample)
  {
    const auto began = std::chrono::steady_clock::now();
    SwitchboardRingTestAccess::syncPeerRuntime(board, router);
    unchangedRequestMicros.push_back(uint64_t(std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now() - began).count()));
  }
  const std::vector<uint64_t> unchangedRequestRaw = unchangedRequestMicros;
  std::sort(unchangedRequestMicros.begin(), unchangedRequestMicros.end());
  const uint64_t unchangedP95 = unchangedRequestMicros[(unchangedRequestMicros.size() * 95) / 100];
  suite.expect(fakeKernel.quicUpdateCount(routerQuicMapFD) == 0 && unchangedP95 < 10'000,
               "switchboard_quic_reconcile_unchanged_runtime_has_no_redundant_writes");

  uint128_t rotated = uint128_t(0x3003);
  (void)wormholeQuicCidForceKeyMaterialPhase(rotated, 0);
  portal->quicCidKeyMaterialByIndex[0] = rotated;
  receipt = false;
  receiptValue = false;
  board.whenRingsReady(322, [&](bool ready) { receipt = true; receiptValue = ready; });
  fakeKernel.clearQuicTrace();
  SwitchboardRingTestAccess::syncPeerRuntime(board, router);
  suite.expect(runQuicUntilSettled(ring, receipt, receiptValue) && fakeKernel.quicUpdateCount(routerQuicMapFD) == 1 &&
                   fakeKernel.quicEquals(routerQuicMapFD, firstIndex, SwitchboardRingTestAccess::quicState(rotated)),
               "switchboard_quic_reconcile_rotates_only_changed_key_slot");

  uint128_t retryKey = uint128_t(0x4004);
  (void)wormholeQuicCidForceKeyMaterialPhase(retryKey, 1);
  portal->quicCidKeyMaterialByIndex[1] = retryKey;
  receipt = false;
  receiptValue = true;
  board.whenRingsReady(323, [&](bool ready) { receipt = true; receiptValue = ready; });
  fakeKernel.clearQuicTrace();
  fakeKernel.failQuicUpdate = true;
  SwitchboardRingTestAccess::syncPeerRuntime(board, router);
  suite.expect(ring.runUntil([&] { return receipt; }, 1500) && !receiptValue,
               "switchboard_quic_reconcile_map_write_failure_rejects_readiness_receipt");
  fakeKernel.failQuicUpdate = false;
  receipt = false;
  receiptValue = false;
  board.whenRingsReady(324, [&](bool ready) { receipt = true; receiptValue = ready; });
  fakeKernel.clearQuicTrace();
  SwitchboardRingTestAccess::syncPeerRuntime(board, router);
  suite.expect(runQuicUntilSettled(ring, receipt, receiptValue) && fakeKernel.quicUpdateCount(routerQuicMapFD) == 1 &&
                   fakeKernel.quicEquals(routerQuicMapFD, secondIndex, SwitchboardRingTestAccess::quicState(retryKey)),
               "switchboard_quic_reconcile_same_map_recovers_after_write_failure");

  // The FD remains stable while its kernel map identity changes, as happens
  // when a preattached program is replaced.  The old mirror must not be reused.
  fakeKernel.replaceRouterQuicMap(72001);
  receipt = false;
  receiptValue = false;
  board.whenRingsReady(325, [&](bool ready) { receipt = true; receiptValue = ready; });
  fakeKernel.clearQuicTrace();
  SwitchboardRingTestAccess::syncPeerRuntime(board, router);
  suite.expect(runQuicUntilSettled(ring, receipt, receiptValue) &&
                   fakeKernel.quicUpdateCount(routerQuicMapFD) == 2,
               "switchboard_quic_reconcile_replaces_map_identity_despite_fd_reuse");

  portal->slot += 7;
  const uint32_t movedFirstIndex = SwitchboardRingTestAccess::quicIndex(portal, portal->quicCidKeyMaterialByIndex[0]);
  const uint32_t movedSecondIndex = SwitchboardRingTestAccess::quicIndex(portal, portal->quicCidKeyMaterialByIndex[1]);
  receipt = false;
  receiptValue = false;
  board.whenRingsReady(326, [&](bool ready) { receipt = true; receiptValue = ready; });
  fakeKernel.clearQuicTrace();
  SwitchboardRingTestAccess::syncPeerRuntime(board, router);
  suite.expect(runQuicUntilSettled(ring, receipt, receiptValue) && fakeKernel.quicUpdateCount(routerQuicMapFD) == 4 &&
                   fakeKernel.quicEquals(routerQuicMapFD, firstIndex, quic_cid_aes_decrypt_state{}) &&
                   fakeKernel.quicEquals(routerQuicMapFD, secondIndex, quic_cid_aes_decrypt_state{}) &&
                   fakeKernel.quicEquals(routerQuicMapFD, movedFirstIndex, SwitchboardRingTestAccess::quicState(rotated)) &&
                   fakeKernel.quicEquals(routerQuicMapFD, movedSecondIndex, SwitchboardRingTestAccess::quicState(retryKey)),
               "switchboard_quic_reconcile_slot_move_clears_old_and_installs_new_slots_before_receipt");

  portal->hasQuicCidKeyState = false;
  receipt = false;
  receiptValue = false;
  board.whenRingsReady(326, [&](bool ready) { receipt = true; receiptValue = ready; });
  fakeKernel.clearQuicTrace();
  SwitchboardRingTestAccess::syncPeerRuntime(board, router);
  suite.expect(runQuicUntilSettled(ring, receipt, receiptValue) && fakeKernel.quicUpdateCount(routerQuicMapFD) == 2 &&
                   fakeKernel.quicEquals(routerQuicMapFD, movedFirstIndex, quic_cid_aes_decrypt_state{}) &&
                   fakeKernel.quicEquals(routerQuicMapFD, movedSecondIndex, quic_cid_aes_decrypt_state{}),
               "switchboard_quic_reconcile_deletion_removes_only_prior_key_slots");

  dprintf(STDERR_FILENO,
          "QUIC_RECONCILIATION_SUMMARY artificial_syscall_cost_us=%llu control_samples=%zu control_p95_us=%llu control_max_us=%llu unchanged_samples=%zu unchanged_p95_us=%llu lookups=%u writes=%u\n",
          static_cast<unsigned long long>(FakeBPFKernel::quicSyscallCostUs),
          controlIntervals.size(),
          static_cast<unsigned long long>(controlP95),
          static_cast<unsigned long long>(controlMax),
          unchangedRequestMicros.size(),
          static_cast<unsigned long long>(unchangedP95),
          initialScanReads,
          initialSparseWrites);
  printSamples("QUIC_RECONCILIATION_CONTROL_RAW_US=", controlIntervals);
  printSamples("QUIC_RECONCILIATION_UNCHANGED_REQUEST_RAW_US=", unchangedRequestRaw);

  suite.expect(ring.runUntil([&] { return board.quiesceRingPreparationForExec(); }),
               "switchboard_quic_fixture_drains_all_preparation_and_wakes_before_teardown");
  SwitchboardRingTestAccess::detachRouterOnly(board, router);
}

static void runQuicCidMapReplacementDuringScan(TestSuite& suite)
{
  TestRing ring = {};
  BPFProgram router = {};
  EthDevice eth = {};
  Switchboard board(eth);
  SwitchboardRingTestAccess::installRouterOnly(board, router);
  fakeKernel.reset();
  quic_cid_aes_decrypt_state stale = {};
  stale.rk[0] = 0xf00dbabe;
  fakeKernel.seedQuic(routerQuicMapFD, 1000, stale);
  bool receipt = false, receiptValue = false, replaced = false;
  SwitchboardRingTestAccess::syncPeerRuntime(board, router);
  board.whenRingsReady(330, [&](bool ready) { receipt = true; receiptValue = ready; });
  std::vector<uint64_t> intervals;
  const bool finished = ring.runUntilWithControl([&] { return receipt; }, intervals, 1500, [&] {
    if (!replaced && fakeKernel.quicLookupCount(routerQuicMapFD) >= 128)
    {
      suite.expect(!receipt, "switchboard_quic_replacement_scan_has_no_early_receipt");
      fakeKernel.replaceRouterQuicMap(73001);
      fakeKernel.seedQuic(routerQuicMapFD, 1200, stale);
      replaced = true;
    }
  });
  suite.expect(finished && replaced && receiptValue &&
                   fakeKernel.quicLookupCount(routerQuicMapFD) == MAX_PORTALS * 2 &&
                   fakeKernel.quicUpdateCount(routerQuicMapFD) == 1 &&
                   fakeKernel.quicEquals(routerQuicMapFD, 1200, quic_cid_aes_decrypt_state{}),
               "switchboard_quic_replacement_during_scan_prunes_abandoned_map_and_converges");
  suite.expect(ring.runUntil([&] { return board.quiesceRingPreparationForExec(); }),
               "switchboard_quic_fixture_drains_replacement_scan_before_teardown");
  SwitchboardRingTestAccess::detachRouterOnly(board, router);
}

static uint64_t currentThreadCpuNanos(void)
{
  timespec value = {};
  if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &value) != 0) std::abort();
  return uint64_t(value.tv_sec) * 1'000'000'000 + uint64_t(value.tv_nsec);
}

static void runQuicCidCpuWorkload(TestSuite& suite)
{
  // Keep syscall delay out of this workload so repeated key expansion and
  // desired-state traversal cannot hide behind injected kernel latency.
  constexpr uint32_t portalCount = 128;
  constexpr uint32_t sampleCount = 30;
  std::vector<uint64_t> coldCpu, warmCpu, coldWall, warmWall;
  for (uint32_t sample = 0; sample < sampleCount; ++sample)
  {
    TestRing ring = {};
    BPFProgram router = {}, ingress = {};
    EthDevice eth = {};
    Switchboard board(eth);
    SwitchboardRingTestAccess::installPrograms(board, router, ingress);
    fakeKernel.reset();
    fakeKernel.quicDelayUs = 0;
    for (uint32_t i = 0; i < portalCount; ++i)
    {
      auto *portal = SwitchboardRingTestAccess::addPortal(board, 0x03000000u + i, uint16_t(42000 + i), true);
      portal->slot = i;
      SwitchboardRingTestAccess::configureQuicPortal(board, portal, uint128_t(i + 1), uint128_t(i + 129));
    }
    for (bool cold : {true, false})
    {
      bool receipt = false, receiptValue = false;
      fakeKernel.clearQuicTrace();
      const uint64_t cpuStart = currentThreadCpuNanos();
      const auto wallStart = std::chrono::steady_clock::now();
      SwitchboardRingTestAccess::syncQuicOnly(board);
      board.whenRingsReady(340, [&](bool ready) { receipt = true; receiptValue = ready; });
      const bool ready = runQuicUntilSettled(ring, receipt, receiptValue);
      const uint64_t wallNanos = uint64_t(std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::steady_clock::now() - wallStart).count());
      const uint64_t cpuNanos = currentThreadCpuNanos() - cpuStart;
      (cold ? coldCpu : warmCpu).push_back(cpuNanos);
      (cold ? coldWall : warmWall).push_back(wallNanos);
      suite.expect(ready, "switchboard_quic_cpu_workload_converges_before_receipt");
      for (int fd : {routerQuicMapFD, ingressQuicMapFD})
      {
        suite.expect(fakeKernel.quicLookupCount(fd) == (cold ? MAX_PORTALS * 2 : 0) &&
                         fakeKernel.quicUpdateCount(fd) == (cold ? portalCount * 2 : 0),
                     "switchboard_quic_cpu_workload_scans_once_then_skips_unchanged_maps");
      }
      suite.expect(fakeKernel.largestQuicOperationBatch() <= 32,
                   "switchboard_quic_cpu_workload_respects_total_syscall_budget");
    }
    suite.expect(ring.runUntil([&] { return board.quiesceRingPreparationForExec(); }),
                 "switchboard_quic_cpu_workload_drains_before_teardown");
    SwitchboardRingTestAccess::detachFakePrograms(board, router, ingress);
  }
  dprintf(STDERR_FILENO, "QUIC_CPU_WORKLOAD portals=%u programs=2 samples=%u artificial_syscall_cost_us=0\n",
          portalCount, sampleCount);
  printSamples("QUIC_CPU_COLD_RAW_NS=", coldCpu);
  printSamples("QUIC_CPU_WARM_RAW_NS=", warmCpu);
  printSamples("QUIC_WALL_COLD_RAW_NS=", coldWall);
  printSamples("QUIC_WALL_WARM_RAW_NS=", warmWall);
}

static bool waitForWorkerGate(void)
{
  std::unique_lock lock(fakeKernel.mutex);
  return fakeKernel.condition.wait_for(lock, std::chrono::seconds(1), [] { return fakeKernel.workerEntered; });
}

static void runOwnerPublicationSuccess(TestSuite& suite)
{
  TestRing ring = {};
  BPFProgram router = {}, ingress = {};
  EthDevice eth = {};
  Switchboard board(eth);
  SwitchboardRingTestAccess::installPrograms(board, router, ingress);
  auto *portal = SwitchboardRingTestAccess::addPortal(board, 0x01020304u);
  fakeKernel.reset();
  fakeKernel.hold();
  bool brainReceipt = false, brainValue = false;
  int obsoleteRefreshes = 0, latestRefreshes = 0;
  bool latestRefreshValue = false;
  suite.expect(SwitchboardRingTestAccess::generate(board, portal), "switchboard_ring_owner_admits_held_generation");
  board.whenRingsReady(123, [&](bool ready) { brainReceipt = true; brainValue = ready; });
  board.whenRingsReady(123, [&](bool) { ++obsoleteRefreshes; }, Switchboard::RingConsumer::containerRefresh);
  board.whenRingsReady(123, [&](bool ready) { ++latestRefreshes; latestRefreshValue = ready; },
                       Switchboard::RingConsumer::containerRefresh);
  suite.expect(waitForWorkerGate() && !brainReceipt && obsoleteRefreshes == 0 && latestRefreshes == 0 &&
                   fakeKernel.noPublication(),
               "switchboard_ring_owner_never_publishes_or_receipts_before_preparation");
  fakeKernel.release();
  suite.expect(ring.runUntil([&] { return brainReceipt && latestRefreshes == 1; }) && brainValue &&
                   latestRefreshValue && obsoleteRefreshes == 0,
               "switchboard_ring_owner_keeps_brain_receipt_and_latest_container_refresh_separate");
  const auto published = fakeKernel.published();
  suite.expect(published.size() == 2 && published[0].innerFD == published[1].innerFD &&
                   FakeBPFKernel::firstEntryEquals(published[0], 0x01) &&
                   FakeBPFKernel::innerMapComplete(published[0]) &&
                   fcntl(published[0].innerFD, F_GETFD) >= 0,
               "switchboard_ring_owner_publishes_one_complete_inner_fd_to_all_programs");
  suite.expect(ring.runUntil([&] { return board.quiesceRingPreparationForExec(); }),
               "switchboard_ring_owner_quiesces_preparation_before_ring_shutdown");
  SwitchboardRingTestAccess::detachFakePrograms(board, router, ingress);
}

static void runOwnerStaleGeneration(TestSuite& suite)
{
  TestRing ring = {};
  BPFProgram router = {}, ingress = {};
  EthDevice eth = {};
  Switchboard board(eth);
  SwitchboardRingTestAccess::installPrograms(board, router, ingress);
  auto *portal = SwitchboardRingTestAccess::addPortal(board, 0x01020304u);
  fakeKernel.reset(); fakeKernel.hold();
  bool receipt = false, receiptValue = false;
  suite.expect(SwitchboardRingTestAccess::generate(board, portal), "switchboard_ring_owner_admits_first_generation");
  board.whenRingsReady(123, [&](bool ready) { receipt = true; receiptValue = ready; });
  suite.expect(waitForWorkerGate(), "switchboard_ring_owner_holds_first_generation");
  SwitchboardRingTestAccess::replaceEndpoint(board, portal, 0x05060708u);
  suite.expect(SwitchboardRingTestAccess::generate(board, portal), "switchboard_ring_owner_coalesces_new_generation_while_held");
  fakeKernel.release();
  suite.expect(ring.runUntil([&] { return receipt; }) && receiptValue,
               "switchboard_ring_owner_receipts_only_current_generation");
  const auto published = fakeKernel.published();
  bool onlyLatest = published.size() == 2;
  for (const auto& publication : published)
    onlyLatest = onlyLatest && FakeBPFKernel::firstEntryEquals(publication, 0x05) && FakeBPFKernel::innerMapComplete(publication);
  suite.expect(onlyLatest, "switchboard_ring_owner_never_publishes_stale_generation");
  suite.expect(ring.runUntil([&] { return board.quiesceRingPreparationForExec(); }),
               "switchboard_ring_owner_quiesces_preparation_before_ring_shutdown");
  SwitchboardRingTestAccess::detachFakePrograms(board, router, ingress);
}

static void runOwnerResetCancelsLateWorker(TestSuite& suite)
{
  TestRing ring = {};
  BPFProgram router = {}, ingress = {};
  EthDevice eth = {};
  Switchboard board(eth);
  SwitchboardRingTestAccess::installPrograms(board, router, ingress);
  auto *portal = SwitchboardRingTestAccess::addPortal(board, 0x01020304u);
  fakeKernel.reset(); fakeKernel.hold();
  bool brainReceipt = false, brainValue = true;
  bool refreshReceipt = false, refreshValue = true;
  suite.expect(SwitchboardRingTestAccess::generate(board, portal), "switchboard_ring_owner_admits_reset_candidate");
  board.whenRingsReady(123, [&](bool ready) { brainReceipt = true; brainValue = ready; });
  board.whenRingsReady(123, [&](bool ready) { refreshReceipt = true; refreshValue = ready; },
                       Switchboard::RingConsumer::containerRefresh);
  suite.expect(waitForWorkerGate(), "switchboard_ring_owner_holds_reset_candidate");
  SwitchboardRingTestAccess::detachFakePrograms(board, router, ingress);
  board.resetState();
  suite.expect(brainReceipt && !brainValue && refreshReceipt && !refreshValue && fakeKernel.noPublication(),
               "switchboard_ring_owner_reset_cancels_each_consumer_before_late_worker_result");
  fakeKernel.release();
  suite.expect(ring.runUntil([&] { return fakeKernel.allCreatedInnerClosed(); }, 1500),
               "switchboard_ring_owner_drains_late_reset_result");
  suite.expect(fakeKernel.allCreatedInnerClosed(), "switchboard_ring_owner_reset_closes_unpublished_late_inner_map");
  suite.expect(ring.runUntil([&] { return board.quiesceRingPreparationForExec(); }),
               "switchboard_ring_owner_reset_quiesces_preparation_before_ring_shutdown");
}

enum class PublicationFailure { Inner, Outer, Metadata };

static void runOwnerFailuresRetry(TestSuite& suite, PublicationFailure failure)
{
  TestRing ring = {};
  BPFProgram router = {}, ingress = {};
  EthDevice eth = {};
  Switchboard board(eth);
  SwitchboardRingTestAccess::installPrograms(board, router, ingress);
  auto *portal = SwitchboardRingTestAccess::addPortal(board, 0x01020304u);
  fakeKernel.reset();
  if (failure == PublicationFailure::Inner)
  {
    fakeKernel.failInner = true;
    fakeKernel.hold();
  }
  if (failure == PublicationFailure::Outer) fakeKernel.failOuter = true;
  if (failure == PublicationFailure::Metadata) fakeKernel.failMetadata = true;
  SwitchboardRingTestAccess::seedRevision(board, 123);
  bool failedReceipt = false, failedValue = true;
  suite.expect(SwitchboardRingTestAccess::generate(board, portal), "switchboard_ring_owner_admits_failure_candidate");
  board.whenRingsReady(123, [&](bool ready) { failedReceipt = true; failedValue = ready; });
  if (failure == PublicationFailure::Inner)
  {
    suite.expect(ring.runUntil([&] {
                   return fakeKernel.entered() &&
                          fakeKernel.quicLookupCount(routerQuicMapFD) == MAX_PORTALS * 2 &&
                          fakeKernel.quicLookupCount(ingressQuicMapFD) == MAX_PORTALS * 2;
                 }) && !failedReceipt,
                 "switchboard_ring_owner_delayed_failure_waits_until_quic_wake_finishes");
    fakeKernel.release();
  }
  const bool failedAsExpected = ring.runUntil([&] { return failedReceipt; }) && !failedValue &&
                                SwitchboardRingTestAccess::revisionsEmpty(board);
  const bool noOuterPublication = fakeKernel.noPublication();
  suite.expect(failedAsExpected &&
                   (failure == PublicationFailure::Inner ? noOuterPublication : !noOuterPublication),
               failure == PublicationFailure::Inner ? "switchboard_ring_owner_inner_failure_reports_false_and_clears_revision" :
               failure == PublicationFailure::Outer ? "switchboard_ring_owner_outer_failure_reports_false_and_clears_revision" :
                                                    "switchboard_ring_owner_metadata_failure_reports_false_and_clears_revision");
  fakeKernel.failInner = false;
  fakeKernel.failOuter = false;
  fakeKernel.failMetadata = false;
  fakeKernel.clearPublications();
  bool retryReceipt = false, retryValue = false;
  suite.expect(SwitchboardRingTestAccess::generate(board, portal), "switchboard_ring_owner_retries_failed_generation");
  board.whenRingsReady(123, [&](bool ready) { retryReceipt = true; retryValue = ready; });
  const size_t expectedRetryPublications = failure == PublicationFailure::Inner ? 2 : 1;
  suite.expect(ring.runUntil([&] { return retryReceipt; }) && retryValue &&
                   fakeKernel.published().size() == expectedRetryPublications,
               failure == PublicationFailure::Inner ? "switchboard_ring_owner_inner_failure_retry_publishes" :
               failure == PublicationFailure::Outer ? "switchboard_ring_owner_outer_failure_retry_publishes" :
                                                    "switchboard_ring_owner_metadata_failure_retry_publishes");
  suite.expect(ring.runUntil([&] { return board.quiesceRingPreparationForExec(); }),
               "switchboard_ring_owner_quiesces_preparation_before_ring_shutdown");
  SwitchboardRingTestAccess::detachFakePrograms(board, router, ingress);
}

static void runNonQuicBalancerOptionalEgressMaps(TestSuite& suite)
{
  TestRing ring = {};
  BPFProgram router = {}, ingress = {};
  EthDevice eth = {};
  Switchboard board(eth);
  SwitchboardRingTestAccess::installPrograms(board, router, ingress);
  fakeKernel.reset();
  fakeKernel.routerOmitsEgressMaps = true;
  constexpr uint32_t containerID = 0x03000091u;
  auto *portal = SwitchboardRingTestAccess::addPortal(board, containerID);
  SwitchboardRingTestAccess::setPortalAddress(board, portal, IPAddress("198.18.0.91", false));
  suite.expect(SwitchboardRingTestAccess::generate(board, portal),
               "switchboard_nonquic_balancer_missing_egress_admits_portal_ring");
  switchboard_wormhole_egress_key key = {};
  switchboard_wormhole_egress4_key key4 = {};
  switchboard_wormhole_egress_binding binding = {};
  const uint16_t containerPort = uint16_t(8000 + (containerID & 0xFF));
  const bool expectedEgress = SwitchboardRingTestAccess::egressKey(
      board, containerID, containerPort, IPPROTO_TCP, key, true) &&
      SwitchboardRingTestAccess::egress4Key(board, portal->address, containerPort,
                                            IPPROTO_TCP, key4) &&
      switchboardBuildWormholeEgressBinding(portal->address, portal->port,
                                             IPPROTO_TCP, 1, binding);
  bool receipt = false, receiptValue = false;
  board.whenRingsReady(570, [&](bool ready) { receipt = true; receiptValue = ready; });
  SwitchboardRingTestAccess::syncPeerRuntime(board, router);
  SwitchboardRingTestAccess::syncPeerRuntime(board, ingress);
  suite.expect(expectedEgress && ring.runUntil([&] { return receipt; }) && receiptValue &&
                   fakeKernel.routingValueEquals(ingressEgressMapFD, key, binding) &&
                   fakeKernel.routingValueEquals(ingressEgress4MapFD, key4, binding) &&
                   !fakeKernel.routingContains(routerEgressMapFD, key) &&
                   !fakeKernel.routingContains(routerEgress4MapFD, key4),
               "switchboard_nonquic_balancer_missing_egress_preserves_readiness_and_populates_host_ingress");
  suite.expect(ring.runUntil([&] { return board.quiesceRingPreparationForExec(); }),
               "switchboard_nonquic_balancer_missing_egress_drains_before_teardown");
  SwitchboardRingTestAccess::detachFakePrograms(board, router, ingress);
}

static void runIPv4SharedOwnerPublication(TestSuite& suite)
{
  TestRing ring = {};
  BPFProgram router = {}, ingress = {};
  EthDevice eth = {};
  Switchboard board(eth);
  SwitchboardRingTestAccess::installPrograms(board, router, ingress);
  fakeKernel.reset();
  SwitchboardRingTestAccess::useSecondEgressProgram(board, &router);
  constexpr uint32_t first = 0x030000a1u, second = 0x040000a1u;
  auto *portal = SwitchboardRingTestAccess::addPortal(board, first);
  SwitchboardRingTestAccess::setPortalAddress(board, portal, IPAddress("198.18.0.161", false));
  const uint16_t port = uint16_t(8000 + (first & 0xff));
  SwitchboardRingTestAccess::addReplica(board, portal, second, port, 9);
  auto settle = [&](uint64_t token) {
    bool receipt = false, value = false;
    board.whenRingsReady(token, [&](bool ready) { receipt = true; value = ready; });
    SwitchboardRingTestAccess::generate(board, portal);
    SwitchboardRingTestAccess::syncPeerRuntime(board, router);
    SwitchboardRingTestAccess::syncPeerRuntime(board, ingress);
    return ring.runUntil([&] { return receipt; }, 1500) && value;
  };
  switchboard_wormhole_egress4_key key = {};
  switchboard_wormhole_egress_binding cold = {};
  const bool keyed = SwitchboardRingTestAccess::egress4Key(board, portal->address, port, IPPROTO_TCP, key) &&
      switchboardBuildWormholeEgressBinding(portal->address, portal->port, IPPROTO_TCP, 1, cold);
  suite.expect(keyed && settle(9801) && fakeKernel.routingContains(routerEgress4MapFD, key),
               "switchboard_ipv4_shared_owner_cold_two_replica_publication_succeeds");
  suite.expect(fakeKernel.routingValueEquals(routerEgress4MapFD, key, cold) &&
                   fakeKernel.routingValueEquals(ingressEgress4MapFD, key, cold),
               "switchboard_ipv4_shared_owner_cold_publication_is_deterministic");
  SwitchboardWormholeDesiredState drain = {};
  Wormhole listener = {};
  listener.externalAddress = portal->address;
  listener.externalPort = portal->port;
  listener.containerPort = port;
  listener.layer4 = IPPROTO_TCP;
  drain.retirement = SwitchboardWormholeRetirement::drain;
  drain.replacementSourceUUID = 123;
  drain.replacementSuccessorDeploymentID = 42;
  drain.replacementWaiterDeploymentID = 43;
  drain.wormholes.push_back(listener);
  suite.expect(SwitchboardRingTestAccess::recordListenerRevision(board, first, listener) &&
               SwitchboardRingTestAccess::recordListenerRevision(board, second, listener),
               "switchboard_tcp_drain_uses_applied_listener_revisions");
  auto rejectedDrain = [&](uint32_t id, const SwitchboardWormholeDesiredState& requested) {
    bool rejected = false;
    board.drainRetiringWormholes(id, requested, [&](bool ok) { rejected = !ok; });
    return rejected;
  };
  auto mismatch = drain;
  ++mismatch.wormholes[0].externalPort;
  suite.expect(rejectedDrain(first, mismatch) && rejectedDrain(0x880000a1u, drain),
               "switchboard_tcp_drain_rejects_unapplied_listener_and_missing_target");
  bool drainAck = false, drainSucceeded = false;
  board.drainRetiringWormholes(first, drain, [&](bool ok) { drainAck = true; drainSucceeded = ok; });
  switchboard_wormhole_target_key heldTarget = {};
  suite.expect(ring.runUntil([&] { return drainAck; }, 1500) && drainSucceeded &&
               fakeKernel.outerSlotComplete(routerRingMapFD, portal->slot, 4) &&
               fakeKernel.outerSlotComplete(ingressRingMapFD, portal->slot, 4) &&
               SwitchboardRingTestAccess::targetKey(board, portal, first, heldTarget) &&
               fakeKernel.routingContains(ingressTargetMapFD, heldTarget),
               "switchboard_tcp_drain_replaces_new_flow_ring_and_retains_established_target_before_ack");
  suite.expect(rejectedDrain(second, drain),
               "switchboard_tcp_drain_refuses_withdrawal_of_last_accepting_target");
  SwitchboardRingTestAccess::removeReplica(board, portal, first);
  suite.expect(settle(9802) && fakeKernel.routingValueEquals(routerEgress4MapFD, key, cold),
               "switchboard_ipv4_shared_owner_removal_retains_adopted_generation");
  switchboard_wormhole_egress_binding conflicting = cold;
  conflicting.owner_generation = 77;
  (void)bpf_map_update_elem(routerEgress4MapFD, &key, &conflicting, BPF_ANY);
  SwitchboardRingTestAccess::forgetAdoptedState(board);
  bool rejected = false, rejectedValue = true;
  board.whenRingsReady(9803, [&](bool ready) { rejected = true; rejectedValue = ready; });
  SwitchboardRingTestAccess::syncPeerRuntime(board, router);
  SwitchboardRingTestAccess::syncPeerRuntime(board, ingress);
  suite.expect(ring.runUntil([&] { return rejected; }, 1500) && !rejectedValue,
               "switchboard_ipv4_shared_owner_conflicting_retained_maps_fail_closed");
  SwitchboardRingTestAccess::removeReplica(board, portal, second);
  suite.expect(ring.runUntil([&] { return board.quiesceRingPreparationForExec(); }),
               "switchboard_ipv4_shared_owner_group_removal_quiesces");
  SwitchboardRingTestAccess::useSecondEgressProgram(board, nullptr);
  SwitchboardRingTestAccess::detachFakePrograms(board, router, ingress);
}

// One retirement marker for every protocol: a UDP source drains from the
// rings, a restore before its stop returns it, and at its stop its target row
// is deleted (never written as a zero port) while its egress binding stays.
static void runUDPRetirementPublication(TestSuite& suite)
{
  TestRing ring = {};
  BPFProgram router = {}, ingress = {};
  EthDevice eth = {};
  Switchboard board(eth);
  SwitchboardRingTestAccess::installPrograms(board, router, ingress);
  fakeKernel.reset();
  SwitchboardRingTestAccess::useSecondEgressProgram(board, &router);
  constexpr uint32_t first = 0x030000a2u, second = 0x040000a2u;
  auto *portal = SwitchboardRingTestAccess::addPortal(board, first);
  SwitchboardRingTestAccess::setPortalAddress(board, portal, IPAddress("198.18.0.162", false));
  const uint16_t port = uint16_t(8000 + (first & 0xff));
  SwitchboardRingTestAccess::addReplica(board, portal, second, port, 9);
  SwitchboardRingTestAccess::setPortalProto(portal, IPPROTO_UDP);
  auto settle = [&](uint64_t token) {
    bool receipt = false, value = false;
    board.whenRingsReady(token, [&](bool ready) { receipt = true; value = ready; });
    SwitchboardRingTestAccess::generate(board, portal);
    SwitchboardRingTestAccess::syncPeerRuntime(board, router);
    SwitchboardRingTestAccess::syncPeerRuntime(board, ingress);
    return ring.runUntil([&] { return receipt; }, 1500) && value;
  };
  switchboard_wormhole_target_key firstTarget = {}, secondTarget = {};
  switchboard_wormhole_egress4_key egress4 = {};
  suite.expect(settle(9811) && SwitchboardRingTestAccess::targetKey(board, portal, first, firstTarget) &&
                   SwitchboardRingTestAccess::targetKey(board, portal, second, secondTarget) &&
                   SwitchboardRingTestAccess::egress4Key(board, portal->address, port, IPPROTO_UDP, egress4) &&
                   fakeKernel.routingContains(ingressTargetMapFD, firstTarget) &&
                   fakeKernel.routingContains(ingressTargetMapFD, secondTarget) &&
                   SwitchboardRingTestAccess::ringEndpointCount(board, portal) == 2,
               "switchboard_udp_retirement_fixture_publishes_two_targets");
  SwitchboardWormholeDesiredState drain = {};
  Wormhole listener = {};
  listener.externalAddress = portal->address;
  listener.externalPort = portal->port;
  listener.containerPort = port;
  listener.layer4 = IPPROTO_UDP;
  drain.retirement = SwitchboardWormholeRetirement::drain;
  drain.replacementSourceUUID = 124;
  drain.replacementSuccessorDeploymentID = 44;
  drain.replacementWaiterDeploymentID = 45;
  drain.wormholes.push_back(listener);
  suite.expect(SwitchboardRingTestAccess::recordListenerRevision(board, first, listener) &&
                   SwitchboardRingTestAccess::recordListenerRevision(board, second, listener),
               "switchboard_udp_retirement_uses_applied_listener_revisions");
  auto transition = [&](auto&& start) {
    bool ack = false, ok = false;
    start([&](bool ready) { ack = true; ok = ready; });
    SwitchboardRingTestAccess::syncPeerRuntime(board, router);
    SwitchboardRingTestAccess::syncPeerRuntime(board, ingress);
    return ring.runUntil([&] { return ack; }, 1500) && ok;
  };
  bool retiredBeforeDrain = true;
  board.retireDrainedUDPTargets(first, [&](bool ok) { retiredBeforeDrain = ok; });
  suite.expect(!retiredBeforeDrain && !SwitchboardRingTestAccess::endpointRetired(board, first),
               "switchboard_udp_target_retirement_requires_a_drained_source");
  suite.expect(transition([&](auto done) { board.drainRetiringWormholes(first, drain, done); }) &&
                   SwitchboardRingTestAccess::ringEndpointCount(board, portal) == 1 &&
                   fakeKernel.routingContains(ingressTargetMapFD, firstTarget),
               "switchboard_udp_drain_leaves_new_flow_ring_and_keeps_target");
  SwitchboardWormholeDesiredState restore = drain;
  restore.retirement = SwitchboardWormholeRetirement::restore;
  suite.expect(transition([&](auto done) { board.restoreRetiringWormholes(first, restore, done); }) &&
                   SwitchboardRingTestAccess::ringEndpointCount(board, portal) == 2 &&
                   fakeKernel.routingContains(ingressTargetMapFD, firstTarget),
               "switchboard_udp_restore_returns_source_to_new_flow_ring");
  suite.expect(transition([&](auto done) { board.drainRetiringWormholes(first, drain, done); }) &&
                   SwitchboardRingTestAccess::ringEndpointCount(board, portal) == 1,
               "switchboard_udp_drains_again_after_restore");
  suite.expect(transition([&](auto done) { board.retireDrainedUDPTargets(first, done); }) &&
                   SwitchboardRingTestAccess::endpointRetired(board, first) &&
                   !fakeKernel.routingContains(ingressTargetMapFD, firstTarget) &&
                   !fakeKernel.routingContains(routerTargetMapFD, firstTarget) &&
                   fakeKernel.routingContains(ingressTargetMapFD, secondTarget) &&
                   fakeKernel.routingContains(ingressEgress4MapFD, egress4),
               "switchboard_udp_retirement_deletes_target_row_and_keeps_egress_binding");
  suite.expect(!fakeKernel.routingHoldsZeroValue(ingressTargetMapFD, sizeof(__u16)) &&
                   !fakeKernel.routingHoldsZeroValue(routerTargetMapFD, sizeof(__u16)),
               "switchboard_no_path_writes_a_zero_target_port");
  bool restoredAfterStop = true;
  board.restoreRetiringWormholes(first, restore, [&](bool ok) { restoredAfterStop = ok; });
  suite.expect(!restoredAfterStop && !fakeKernel.routingContains(ingressTargetMapFD, firstTarget),
               "switchboard_restore_never_readds_a_retired_target");
  // A zero port can never be published: reconciliation fails closed.
  SwitchboardRingTestAccess::addReplica(board, portal, 0x050000a2u, 0, 11);
  SwitchboardRingTestAccess::setPortalProto(portal, IPPROTO_UDP);
  suite.expect(!settle(9812) && !fakeKernel.routingHoldsZeroValue(ingressTargetMapFD, sizeof(__u16)),
               "switchboard_zero_target_port_fails_reconciliation_closed");
  SwitchboardRingTestAccess::removeReplica(board, portal, 0x050000a2u);
  SwitchboardRingTestAccess::removeReplica(board, portal, first);
  SwitchboardRingTestAccess::removeReplica(board, portal, second);
  suite.expect(ring.runUntil([&] { return board.quiesceRingPreparationForExec(); }),
               "switchboard_udp_retirement_group_removal_quiesces");
  SwitchboardRingTestAccess::useSecondEgressProgram(board, nullptr);
  SwitchboardRingTestAccess::detachFakePrograms(board, router, ingress);
}

static void runIPv6EgressBindingPublication(TestSuite& suite)
{
  TestRing ring = {};
  BPFProgram router = {}, ingress = {};
  EthDevice eth = {};
  Switchboard board(eth);
  SwitchboardRingTestAccess::installPrograms(board, router, ingress);
  fakeKernel.reset();

  constexpr uint32_t containerID = 0x03000092u;
  auto *portal = SwitchboardRingTestAccess::addPortal(board, containerID);
  switchboard_wormhole_egress_key key = {};
  switchboard_wormhole_egress_binding binding = {};
  const uint16_t containerPort = uint16_t(8000 + (containerID & 0xFF));
  const bool expectedEgress = SwitchboardRingTestAccess::egressKey(
      board, containerID, containerPort, IPPROTO_TCP, key) &&
      switchboardBuildWormholeEgressBinding(portal->address, portal->port, IPPROTO_TCP, 1, binding);
  suite.expect(expectedEgress && binding.reserved_admission_profile == 0 && binding.reserved_admission == 0,
               "switchboard_ipv6_egress_binding_leaves_retired_admission_bytes_zero");

  suite.expect(SwitchboardRingTestAccess::generate(board, portal),
               "switchboard_ipv6_egress_binding_admits_portal_ring");
  bool receipt = false, receiptValue = false;
  board.whenRingsReady(571, [&](bool ready) { receipt = true; receiptValue = ready; });
  SwitchboardRingTestAccess::syncPeerRuntime(board, router);
  SwitchboardRingTestAccess::syncPeerRuntime(board, ingress);
  suite.expect(expectedEgress && ring.runUntil([&] { return receipt; }) && receiptValue &&
                   fakeKernel.routingValueEquals(ingressEgressMapFD, key, binding),
               "switchboard_ipv6_egress_binding_reconciles_exact_binding_to_active_egress_owner");
  suite.expect(ring.runUntil([&] { return board.quiesceRingPreparationForExec(); }),
               "switchboard_ipv6_egress_binding_drains_before_teardown");
  SwitchboardRingTestAccess::detachFakePrograms(board, router, ingress);
}

// Neuron withholds new-flow admission from its own container until that
// container is accepted healthy, and again once it fails or stops. The
// endpoint's egress binding is published throughout; only ring membership
// follows the verdict, and a ring with no eligible endpoint selects nothing.
static void runLocalIngressAdmissionFollowsNeuronVerdict(TestSuite& suite)
{
  TestRing ring = {};
  BPFProgram router = {}, ingress = {};
  EthDevice eth = {};
  Switchboard board(eth);
  SwitchboardRingTestAccess::installPrograms(board, router, ingress);
  fakeKernel.reset();

  constexpr uint32_t containerID = 0x03000093u;
  using Verdict = Switchboard::IngressAdmission;
  Verdict verdict = Verdict::withhold;
  board.ingressAdmission = [&](uint32_t id) { return id == containerID ? verdict : Verdict::admit; };
  auto *portal = SwitchboardRingTestAccess::addPortal(board, containerID);
  switchboard_wormhole_egress_key key = {};
  switchboard_wormhole_egress_binding binding = {};
  const bool expectedEgress = SwitchboardRingTestAccess::egressKey(
      board, containerID, uint16_t(8000 + (containerID & 0xFF)), IPPROTO_TCP, key) &&
      switchboardBuildWormholeEgressBinding(portal->address, portal->port, IPPROTO_TCP, 1, binding);

  auto settle = [&](const char *name) -> std::vector<FakeBPFKernel::Publication> {
    bool receipt = false, receiptValue = false;
    board.whenRingsReady(572, [&](bool ready) { receipt = true; receiptValue = ready; });
    SwitchboardRingTestAccess::syncPeerRuntime(board, router);
    SwitchboardRingTestAccess::syncPeerRuntime(board, ingress);
    suite.expect(ring.runUntil([&] { return receipt; }) && receiptValue, name);
    return fakeKernel.published();
  };
  auto ringSelects = [](const std::vector<FakeBPFKernel::Publication>& published, bool expected) {
    if (published.empty()) return false;
    for (const auto& publication : published)
      if (!FakeBPFKernel::innerMapComplete(publication) || publication.firstEntry.hasID != expected ||
          (expected && !FakeBPFKernel::firstEntryEquals(publication, 0x03))) return false;
    return true;
  };

  suite.expect(SwitchboardRingTestAccess::generate(board, portal), "switchboard_withheld_endpoint_admits_portal_ring");
  auto published = settle("switchboard_withheld_endpoint_ring_settles");
  suite.expect(SwitchboardRingTestAccess::ringEndpointCount(board, portal) == 0 && ringSelects(published, false),
               "switchboard_withheld_endpoint_is_absent_from_the_new_flow_ring");
  suite.expect(expectedEgress && fakeKernel.routingValueEquals(ingressEgressMapFD, key, binding),
               "switchboard_withheld_endpoint_keeps_its_egress_binding_from_launch");

  verdict = Verdict::admit;
  fakeKernel.clearPublications();
  board.refreshIngressAdmission(containerID);
  published = settle("switchboard_admitted_endpoint_ring_settles");
  suite.expect(SwitchboardRingTestAccess::ringEndpointCount(board, portal) == 1 && ringSelects(published, true),
               "switchboard_admitted_endpoint_enters_the_new_flow_ring");

  // An owner Neuron does not track yet (before its restore push) is
  // undecided: a ring rebuilt in that window keeps its admitted entry.
  verdict = Verdict::undecided;
  board.refreshIngressAdmission(containerID);
  suite.expect(SwitchboardRingTestAccess::generate(board, portal),
               "switchboard_undecided_admitted_endpoint_ring_regenerates");
  (void)settle("switchboard_undecided_admitted_endpoint_ring_settles");
  suite.expect(SwitchboardRingTestAccess::ringEndpointCount(board, portal) == 1,
               "switchboard_undecided_endpoint_keeps_its_admitted_ring_entry");

  verdict = Verdict::withhold;
  fakeKernel.clearPublications();
  board.refreshIngressAdmission(containerID);
  published = settle("switchboard_withdrawn_endpoint_ring_settles");
  suite.expect(SwitchboardRingTestAccess::ringEndpointCount(board, portal) == 0 && ringSelects(published, false) &&
                   fakeKernel.routingValueEquals(ingressEgressMapFD, key, binding),
               "switchboard_withdrawn_endpoint_leaves_the_ring_and_keeps_its_egress_binding");

  // ...and never admits an endpoint that was not admitted before.
  verdict = Verdict::undecided;
  board.refreshIngressAdmission(containerID);
  suite.expect(SwitchboardRingTestAccess::generate(board, portal),
               "switchboard_undecided_withheld_endpoint_ring_regenerates");
  (void)settle("switchboard_undecided_withheld_endpoint_ring_settles");
  suite.expect(SwitchboardRingTestAccess::ringEndpointCount(board, portal) == 0,
               "switchboard_undecided_endpoint_is_not_admitted_without_a_verdict");

  suite.expect(ring.runUntil([&] { return board.quiesceRingPreparationForExec(); }),
               "switchboard_withheld_endpoint_drains_before_teardown");
  SwitchboardRingTestAccess::detachFakePrograms(board, router, ingress);
}

static void runPortalIdentityIgnoresPadding(TestSuite& suite)
{
  alignas(SwitchboardPortal) std::array<uint8_t, sizeof(SwitchboardPortal)> firstStorage = {};
  alignas(SwitchboardPortal) std::array<uint8_t, sizeof(SwitchboardPortal)> secondStorage = {};
  std::memset(firstStorage.data(), 0x5a, firstStorage.size());
  std::memset(secondStorage.data(), 0xa5, secondStorage.size());
  auto *first = new(firstStorage.data()) SwitchboardPortal();
  auto *second = new(secondStorage.data()) SwitchboardPortal();
  for (SwitchboardPortal *portal : {first, second})
  {
    portal->address = IPAddress("2001:db8::94", true);
    portal->port = 9443;
    portal->proto = IPPROTO_TCP;
    portal->isQuic = false;
  }
  const auto poisonIdentityPadding = [](SwitchboardPortal *portal, uint8_t value) {
    uint8_t *addressPadding = reinterpret_cast<uint8_t *>(&portal->address.is6) + sizeof(portal->address.is6);
    uint8_t *addressEnd = reinterpret_cast<uint8_t *>(&portal->address) + sizeof(portal->address);
    if (addressPadding < addressEnd) std::memset(addressPadding, value, size_t(addressEnd - addressPadding));
    uint8_t *portalPadding = reinterpret_cast<uint8_t *>(&portal->isQuic) + sizeof(portal->isQuic);
    uint8_t *wormholes = reinterpret_cast<uint8_t *>(&portal->wormholes);
    if (portalPadding < wormholes) std::memset(portalPadding, value, size_t(wormholes - portalPadding));
  };
  poisonIdentityPadding(first, 0x11);
  poisonIdentityPadding(second, 0xee);

  suite.expect(first->equals(*second),
               "switchboard_portal_identity_ignores_distinct_object_padding_for_equality");
  suite.expect(first->hash() == second->hash(),
               "switchboard_portal_identity_ignores_distinct_object_padding_for_hash");
  SwitchboardPortalSet portals = {};
  portals.insert(first);
  portals.insert(second);
  suite.expect(portals.size() == 1 && portals.find(second) != portals.end(),
               "switchboard_portal_identity_uses_semantic_pointer_set_lookup");
  portals.clear();
  first->~SwitchboardPortal();
  second->~SwitchboardPortal();
}

static void runPortalMetadataPublication(TestSuite& suite)
{
  const auto publish = [&](uint32_t containerID, bool quic, uint64_t receiptID, const char *name) {
    TestRing ring = {};
    BPFProgram router = {}, ingress = {};
    EthDevice eth = {};
    Switchboard board(eth);
    SwitchboardRingTestAccess::installPrograms(board, router, ingress);
    fakeKernel.reset();

    auto *portal = SwitchboardRingTestAccess::addPortal(board, containerID);
    if (quic) SwitchboardRingTestAccess::configureQuicPortal(board, portal, uint128_t(0x8711), uint128_t(0x8722));
    const portal_meta expected = {.flags = uint32_t(quic ? F_QUIC_PORTAL : 0), .slot = portal->slot};
    const portal_definition definition = portal->generatePortalDefinition();
    bool receipt = false, receiptValue = false;
    suite.expect(!portal->wormholes.empty() && SwitchboardRingTestAccess::generate(board, portal),
                 "switchboard_portal_metadata_admits_ring");
    board.whenRingsReady(receiptID, [&](bool ready) { receipt = true; receiptValue = ready; });
    SwitchboardRingTestAccess::syncPeerRuntime(board, router);
    SwitchboardRingTestAccess::syncPeerRuntime(board, ingress);
    // The retired portal flag bit is never published.
    suite.expect(ring.runUntil([&] { return receipt; }) && receiptValue &&
                     (expected.flags & F_RETIRED_PORTAL_FLAGS) == 0 &&
                     fakeKernel.routingValueEquals(routerPortalMapFD, definition, expected) &&
                     fakeKernel.routingValueEquals(ingressPortalMapFD, definition, expected),
                 name);
    suite.expect(ring.runUntil([&] { return board.quiesceRingPreparationForExec(); }),
                 "switchboard_portal_metadata_drains_before_teardown");
    SwitchboardRingTestAccess::detachFakePrograms(board, router, ingress);
  };

  publish(0x03000094u, false, 572, "switchboard_portal_metadata_publishes_ordinary_tcp_without_flags");
  publish(0x03000096u, true, 574, "switchboard_portal_metadata_publishes_quic_flag_only");
}

static void runNonQuicRoutingFanoutRequestDeferral(TestSuite& suite)
{
  TestRing ring = {};
  BPFProgram router = {}, ingress = {};
  EthDevice eth = {};
  Switchboard board(eth);
  SwitchboardRingTestAccess::installPrograms(board, router, ingress);
  fakeKernel.reset();
  fakeKernel.routingDelayUs = 150;
  for (uint32_t index = 0; index < 13; ++index)
  {
    auto *portal = SwitchboardRingTestAccess::addPortal(board, 0x03000000u + index, uint16_t(40000 + index));
    portal->slot = index;
    suite.expect(SwitchboardRingTestAccess::generate(board, portal),
                 "switchboard_nonquic_fanout_admits_portal_ring");
  }
  suite.expect(SwitchboardRingTestAccess::portalCount(board) == 13,
               "switchboard_nonquic_fanout_preserves_distinct_portal_tuples");
  bool receipt = false, receiptValue = false;
  std::vector<uint64_t> submissionIntervals = {};
  board.whenRingsReady(401, [&](bool ready) { receipt = true; receiptValue = ready; });
  for (uint32_t request = 0; request < 30; ++request)
  {
    const auto submitted = std::chrono::steady_clock::now();
    SwitchboardRingTestAccess::syncPeerRuntime(board, router);
    SwitchboardRingTestAccess::syncPeerRuntime(board, ingress);
    submissionIntervals.push_back(uint64_t(std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now() - submitted).count()));
  }
  suite.expect(fakeKernel.routingOperations == 0 && !receipt,
               "switchboard_nonquic_fanout_coalesces_requests_without_inline_map_work");
  std::vector<uint64_t> controlIntervals = {};
  const bool settled = ring.runUntilWithControl([&] { return receipt; }, controlIntervals, 1500);
  std::vector<uint64_t> sortedControlIntervals = controlIntervals;
  std::sort(sortedControlIntervals.begin(), sortedControlIntervals.end());
  const uint64_t p95 = sortedControlIntervals.empty() ? UINT64_MAX : sortedControlIntervals[(sortedControlIntervals.size() * 95) / 100];
  const uint64_t maximum = sortedControlIntervals.empty() ? UINT64_MAX : sortedControlIntervals.back();
  suite.expect(settled && receiptValue && controlIntervals.size() >= 30 && p95 < 10'000 && maximum < 50'000,
               "switchboard_nonquic_fanout_receipts_after_bounded_convergence_with_control_continuity");
  suite.expect(fakeKernel.largestCombinedRoutingOperationBatch() <= 32,
               "switchboard_nonquic_and_quic_share_at_most_thirty_two_map_operations_per_callback");
  dprintf(STDERR_FILENO, "NONQUIC_FANOUT_CONTROL_SAMPLES=%zu P95_US=%llu MAX_US=%llu OPS=%u\n",
          controlIntervals.size(), static_cast<unsigned long long>(p95), static_cast<unsigned long long>(maximum),
          fakeKernel.routingOperations);
  dprintf(STDERR_FILENO, "NONQUIC_FANOUT_MAX_COMBINED_OPERATIONS=%u\n", fakeKernel.largestCombinedRoutingOperationBatch());
  printSamples("NONQUIC_FANOUT_CONTROL_RAW_US=", controlIntervals);
  printSamples("NONQUIC_FANOUT_SUBMISSION_RAW_US=", submissionIntervals);
  fakeKernel.clearRoutingTrace();
  bool warmReceipt = false, warmValue = false;
  board.whenRingsReady(402, [&](bool ready) { warmReceipt = true; warmValue = ready; });
  for (uint32_t request = 0; request < 30; ++request)
  {
    SwitchboardRingTestAccess::syncPeerRuntime(board, router);
    SwitchboardRingTestAccess::syncPeerRuntime(board, ingress);
  }
  suite.expect(ring.runUntil([&] { return warmReceipt; }) && warmValue &&
                   fakeKernel.routingUpdates == 0 && fakeKernel.routingDeletes == 0,
               "switchboard_nonquic_fanout_warm_thirty_replays_make_zero_map_mutations");
  dprintf(STDERR_FILENO, "NONQUIC_FANOUT_WARM_UPDATES=%u DELETES=%u\n", fakeKernel.routingUpdates, fakeKernel.routingDeletes);
  suite.expect(ring.runUntil([&] { return board.quiesceRingPreparationForExec(); }),
               "switchboard_nonquic_fanout_drains_before_teardown");
  SwitchboardRingTestAccess::detachFakePrograms(board, router, ingress);
}

static void runNonQuicRoutingSlowMapDeadline(TestSuite& suite)
{
  constexpr uint32_t workloadCount = 30;
  constexpr uint32_t portalCount = 13;
  std::vector<uint64_t> controlIntervals = {};
  uint32_t completedWorkloads = 0;
  bool everyReceiptWasCurrent = true;
  bool everyReceiptObservedAppliedState = true;
  bool everyWorkloadDeferredItsReceipt = true;
  bool everyWorkloadRespectedOperationBudget = true;
  uint64_t delayedRoutingCalls = 0;
  uint64_t delayedRoutingTotalUs = 0;
  uint64_t delayedRoutingMaximumUs = 0;
  uint64_t controlIntervalsWithDelayedRouting = 0;
  uint64_t slowControlIntervals = 0;
  uint64_t slowControlIntervalsWithOneDelayedRoutingCall = 0;
  uint64_t slowControlIntervalsWithMultipleDelayedRoutingCalls = 0;
  uint64_t slowControlIntervalsWithoutDelayedRoutingCalls = 0;
  uint64_t maximumDelayedRoutingCallsPerControlInterval = 0;

  for (uint32_t workload = 0; workload < workloadCount; ++workload)
  {
    TestRing ring = {};
    BPFProgram router = {}, ingress = {};
    EthDevice eth = {};
    Switchboard board(eth);
    SwitchboardRingTestAccess::installPrograms(board, router, ingress);
    fakeKernel.reset();
    // The artificial delay covers the routing hash-map get-next, update, and
    // delete hooks.  Ring-array publication and map-info calls are not
    // delayed. A count-only 32-operation continuation still blocks the
    // control timer for roughly 32ms here; the elapsed deadline must yield.
    fakeKernel.routingDelayUs = 1'000;
    fakeKernel.quicDelayUs = 0;
    std::vector<std::pair<portal_definition, portal_meta>> expectedPortals = {};
    for (uint32_t index = 0; index < portalCount; ++index)
    {
      auto *portal = SwitchboardRingTestAccess::addPortal(board,
          0x03010000u + workload * portalCount + index, uint16_t(41000 + index));
      portal->slot = index;
      suite.expect(SwitchboardRingTestAccess::generate(board, portal),
                   "switchboard_nonquic_slow_map_admits_portal_ring");
      expectedPortals.emplace_back(portal->generatePortalDefinition(),
          portal_meta{.flags = 0, .slot = portal->slot});
    }

    bool receipt = false, receiptValue = false;
    board.whenRingsReady(600 + workload, [&](bool ready) {
      receipt = true;
      receiptValue = ready;
    });
    SwitchboardRingTestAccess::syncPeerRuntime(board, router);
    SwitchboardRingTestAccess::syncPeerRuntime(board, ingress);
    const bool deferred = !receipt && fakeKernel.routingOperations == 0;
    everyWorkloadDeferredItsReceipt &= deferred;
    suite.expect(deferred,
                 "switchboard_nonquic_slow_map_does_not_ack_before_applied_reconciliation");

    std::vector<uint64_t> workloadControlIntervals = {};
    FakeBPFKernel::DelayedRoutingSnapshot previousDelayedRouting = fakeKernel.delayedRoutingSnapshot();
    const bool settled = ring.runUntilWithControl([&] { return receipt; }, workloadControlIntervals, 1'500, [&] {
      const FakeBPFKernel::DelayedRoutingSnapshot currentDelayedRouting = fakeKernel.delayedRoutingSnapshot();
      // The first control dispatch establishes the interval origin.  Later
      // dispatches have the matching elapsed sample appended by TestRing.
      if (!workloadControlIntervals.empty())
      {
        const uint64_t delayedCalls = currentDelayedRouting.calls - previousDelayedRouting.calls;
        maximumDelayedRoutingCallsPerControlInterval =
            std::max(maximumDelayedRoutingCallsPerControlInterval, delayedCalls);
        if (delayedCalls != 0) ++controlIntervalsWithDelayedRouting;
        if (workloadControlIntervals.back() >= 3'000)
        {
          ++slowControlIntervals;
          if (delayedCalls == 0) ++slowControlIntervalsWithoutDelayedRoutingCalls;
          else if (delayedCalls == 1) ++slowControlIntervalsWithOneDelayedRoutingCall;
          else ++slowControlIntervalsWithMultipleDelayedRoutingCalls;
        }
      }
      previousDelayedRouting = currentDelayedRouting;
    });
    controlIntervals.insert(controlIntervals.end(), workloadControlIntervals.begin(), workloadControlIntervals.end());
    const FakeBPFKernel::DelayedRoutingSnapshot measuredDelayedRouting = fakeKernel.delayedRoutingSnapshot();
    delayedRoutingCalls += measuredDelayedRouting.calls;
    delayedRoutingTotalUs += measuredDelayedRouting.totalUs;
    delayedRoutingMaximumUs = std::max(delayedRoutingMaximumUs, measuredDelayedRouting.maximumUs);
    const bool currentReceipt = settled && receiptValue;
    bool appliedCurrentState = currentReceipt;
    for (const auto& [definition, meta] : expectedPortals)
    {
      appliedCurrentState &= fakeKernel.routingValueEquals(routerPortalMapFD, definition, meta) &&
                             fakeKernel.routingValueEquals(ingressPortalMapFD, definition, meta);
    }
    const auto publications = fakeKernel.published();
    appliedCurrentState &= publications.size() == portalCount * 2;
    for (const auto& publication : publications)
      appliedCurrentState &= FakeBPFKernel::innerMapComplete(publication);
    everyReceiptWasCurrent &= currentReceipt;
    everyReceiptObservedAppliedState &= appliedCurrentState;
    everyWorkloadRespectedOperationBudget &= fakeKernel.largestCombinedRoutingOperationBatch() <= 32;
    suite.expect(currentReceipt,
                 "switchboard_nonquic_slow_map_receipt_waits_for_current_applied_reconciliation");
    suite.expect(appliedCurrentState,
                 "switchboard_nonquic_slow_map_receipt_observes_all_current_portal_maps_and_complete_rings");
    suite.expect(fakeKernel.largestCombinedRoutingOperationBatch() <= 32,
                 "switchboard_nonquic_slow_map_keeps_shared_map_operation_ceiling");
    completedWorkloads += currentReceipt ? 1 : 0;
    suite.expect(ring.runUntil([&] { return board.quiesceRingPreparationForExec(); }),
                 "switchboard_nonquic_slow_map_drains_before_workload_teardown");
    SwitchboardRingTestAccess::detachFakePrograms(board, router, ingress);
  }

  std::vector<uint64_t> sortedControlIntervals = controlIntervals;
  std::sort(sortedControlIntervals.begin(), sortedControlIntervals.end());
  const uint64_t p95 = sortedControlIntervals.empty() ? UINT64_MAX :
      sortedControlIntervals[(sortedControlIntervals.size() * 95) / 100];
  const uint64_t maximum = sortedControlIntervals.empty() ? UINT64_MAX : sortedControlIntervals.back();
  const bool timingAndSamplingPassed = controlIntervals.size() >= workloadCount &&
                                       p95 < 3'000 && maximum < 50'000;
  const bool passed = completedWorkloads == workloadCount && everyReceiptWasCurrent &&
                      everyReceiptObservedAppliedState &&
                      everyWorkloadDeferredItsReceipt && everyWorkloadRespectedOperationBudget &&
                      timingAndSamplingPassed;
  suite.expect(passed,
               "switchboard_nonquic_slow_map_elapsed_deadline_preserves_control_p95");
  dprintf(STDERR_FILENO,
          "NONQUIC_SLOW_MAP_WORKLOADS=%u DELAY_US=1000 CONTROL_SAMPLES=%zu P95_US=%llu MAX_US=%llu FAILED=%u\n",
          completedWorkloads, controlIntervals.size(), static_cast<unsigned long long>(p95),
          static_cast<unsigned long long>(maximum), unsigned(!everyReceiptWasCurrent ||
          !everyReceiptObservedAppliedState || !everyWorkloadDeferredItsReceipt ||
          !everyWorkloadRespectedOperationBudget || completedWorkloads != workloadCount ||
          !timingAndSamplingPassed));
  dprintf(STDERR_FILENO,
          "NONQUIC_SLOW_MAP_DELAYED_CALLS=%llu DELAY_TOTAL_US=%llu DELAY_MAX_US=%llu "
          "CONTROL_WITH_DELAYED_CALLS=%llu CONTROL_MAX_DELAYED_CALLS=%llu "
          "SLOW_INTERVALS=%llu SLOW_ZERO=%llu SLOW_ONE=%llu SLOW_MULTIPLE=%llu\n",
          static_cast<unsigned long long>(delayedRoutingCalls),
          static_cast<unsigned long long>(delayedRoutingTotalUs),
          static_cast<unsigned long long>(delayedRoutingMaximumUs),
          static_cast<unsigned long long>(controlIntervalsWithDelayedRouting),
          static_cast<unsigned long long>(maximumDelayedRoutingCallsPerControlInterval),
          static_cast<unsigned long long>(slowControlIntervals),
          static_cast<unsigned long long>(slowControlIntervalsWithoutDelayedRoutingCalls),
          static_cast<unsigned long long>(slowControlIntervalsWithOneDelayedRoutingCall),
          static_cast<unsigned long long>(slowControlIntervalsWithMultipleDelayedRoutingCalls));
  printSamples("NONQUIC_SLOW_MAP_CONTROL_RAW_US=", controlIntervals);
}

static void runNonQuicRoutingAdoptionSupersessionAndReplacement(TestSuite& suite)
{
  TestRing ring = {};
  BPFProgram router = {}, ingress = {};
  EthDevice eth = {};
  Switchboard board(eth);
  SwitchboardRingTestAccess::installPrograms(board, router, ingress);
  fakeKernel.reset();
  auto *portal = SwitchboardRingTestAccess::addPortal(board, 0x03000101u);
  portal->slot = 41;
  suite.expect(SwitchboardRingTestAccess::generate(board, portal),
               "switchboard_nonquic_adoption_admits_portal_ring");
  const portal_definition desired = portal->generatePortalDefinition();
  portal_definition stale = desired;
  stale.port ^= 1;
  const portal_meta desiredMeta = {.flags = 0, .slot = portal->slot};
  const portal_meta staleMeta = {.flags = 0, .slot = 777};
  fakeKernel.seedRouting(routerPortalMapFD, desired, desiredMeta);
  fakeKernel.seedRouting(routerPortalMapFD, stale, staleMeta);

  bool adoptionReceipt = false, adoptionValue = false;
  board.whenRingsReady(510, [&](bool ready) { adoptionReceipt = true; adoptionValue = ready; });
  SwitchboardRingTestAccess::syncPeerRuntime(board, router);
  SwitchboardRingTestAccess::syncPeerRuntime(board, ingress);
  suite.expect(ring.runUntil([&] { return adoptionReceipt; }) && adoptionValue &&
                   fakeKernel.routingValueEquals(routerPortalMapFD, desired, desiredMeta) &&
                   !fakeKernel.routingContains(routerPortalMapFD, stale),
               "switchboard_nonquic_adoption_preserves_valid_entry_and_deletes_stale_entry");

  // Replace an already converged map before seeding the next adoption; an
  // external edit to a still-owned identity does not invalidate its mirror.
  fakeKernel.replaceRoutingMap(routerPortalMapFD, 99000);
  fakeKernel.seedRouting(routerPortalMapFD, desired, desiredMeta);
  fakeKernel.seedRouting(routerPortalMapFD, stale, staleMeta);
  fakeKernel.routingDelayUs = 50;
  for (uint16_t index = 2; index < 42; ++index)
  {
    portal_definition extra = stale;
    extra.port ^= index;
    fakeKernel.seedRouting(routerPortalMapFD, extra, staleMeta);
  }
  fakeKernel.clearRoutingTrace();
  bool replacementReceipt = false, replacementValue = false;
  board.whenRingsReady(512, [&](bool ready) { replacementReceipt = true; replacementValue = ready; });
  SwitchboardRingTestAccess::syncPeerRuntime(board, router);
  bool replacedDuringAdoption = false;
  std::vector<uint64_t> adoptionControl = {};
  suite.expect(ring.runUntilWithControl([&] { return replacementReceipt; }, adoptionControl, 1500, [&] {
                 if (!replacedDuringAdoption && fakeKernel.routingLookupCount(routerPortalMapFD) != 0)
                 {
                   fakeKernel.replaceRoutingMap(routerPortalMapFD, 99001);
                   fakeKernel.seedRouting(routerPortalMapFD, desired, desiredMeta);
                   fakeKernel.seedRouting(routerPortalMapFD, stale, staleMeta);
                   for (uint16_t index = 2; index < 42; ++index)
                   {
                     portal_definition extra = stale;
                     extra.port ^= index;
                     fakeKernel.seedRouting(routerPortalMapFD, extra, staleMeta);
                   }
                   SwitchboardRingTestAccess::syncPeerRuntime(board, router);
                   replacedDuringAdoption = true;
                 }
               }) && replacementValue && replacedDuringAdoption &&
                   fakeKernel.routingValueEquals(routerPortalMapFD, desired, desiredMeta) &&
                   !fakeKernel.routingContains(routerPortalMapFD, stale),
               "switchboard_nonquic_map_replacement_during_partial_adoption_reconciles_valid_and_stale_entries");

  bool obsoleteReceipt = false;
  bool latestReceipt = false, latestValue = false;
  board.whenRingsReady(511, [&](bool) { obsoleteReceipt = true; });
  SwitchboardRingTestAccess::syncPeerRuntime(board, router);
  SwitchboardRingTestAccess::setPortalPort(board, portal, 8443);
  const portal_definition replacement = portal->generatePortalDefinition();
  board.whenRingsReady(511, [&](bool ready) { latestReceipt = true; latestValue = ready; });
  SwitchboardRingTestAccess::syncPeerRuntime(board, router);
  suite.expect(ring.runUntil([&] { return latestReceipt; }) && latestValue && !obsoleteReceipt &&
                   fakeKernel.routingContains(routerPortalMapFD, replacement) &&
                   !fakeKernel.routingContains(routerPortalMapFD, desired),
               "switchboard_nonquic_changed_state_supersedes_pending_receipt_with_latest_map_contents");

  suite.expect(ring.runUntil([&] { return board.quiesceRingPreparationForExec(); }),
               "switchboard_nonquic_adoption_drains_before_teardown");
  SwitchboardRingTestAccess::detachFakePrograms(board, router, ingress);
}

enum class RoutingFailure { Lookup, Next, Update, Delete };

static void runNonQuicRoutingFailureRetry(TestSuite& suite, RoutingFailure failure)
{
  TestRing ring = {};
  BPFProgram router = {}, ingress = {};
  EthDevice eth = {};
  Switchboard board(eth);
  SwitchboardRingTestAccess::installPrograms(board, router, ingress);
  fakeKernel.reset();
  auto *portal = SwitchboardRingTestAccess::addPortal(board, 0x03000201u);
  portal->slot = 51;
  suite.expect(SwitchboardRingTestAccess::generate(board, portal),
               "switchboard_nonquic_failure_admits_portal_ring");
  portal_definition stale = portal->generatePortalDefinition();
  stale.port ^= 1;
  fakeKernel.seedRouting(routerPortalMapFD, stale, portal_meta{.flags = 0, .slot = 778});
  fakeKernel.failRoutingLookup = failure == RoutingFailure::Lookup;
  fakeKernel.failRoutingNext = failure == RoutingFailure::Next;
  fakeKernel.failRoutingUpdate = failure == RoutingFailure::Update;
  fakeKernel.failRoutingDelete = failure == RoutingFailure::Delete;
  bool failedReceipt = false, failedValue = true;
  board.whenRingsReady(520, [&](bool ready) { failedReceipt = true; failedValue = ready; });
  SwitchboardRingTestAccess::syncPeerRuntime(board, router);
  suite.expect(ring.runUntil([&] { return failedReceipt; }) && !failedValue,
               failure == RoutingFailure::Lookup ? "switchboard_nonquic_lookup_failure_returns_false_receipt" :
               failure == RoutingFailure::Next ? "switchboard_nonquic_getnext_failure_returns_false_receipt" :
               failure == RoutingFailure::Update ? "switchboard_nonquic_update_failure_returns_false_receipt" :
                                                    "switchboard_nonquic_delete_failure_returns_false_receipt");
  fakeKernel.clearRoutingTrace();
  const auto noRetryDeadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(10);
  suite.expect(ring.runUntil([&] { return std::chrono::steady_clock::now() >= noRetryDeadline; }, 100) &&
                   fakeKernel.routingOperations == 0,
               "switchboard_nonquic_failure_does_not_busy_retry_without_new_request");
  fakeKernel.failRoutingLookup = fakeKernel.failRoutingNext = false;
  fakeKernel.failRoutingUpdate = fakeKernel.failRoutingDelete = false;
  bool retryReceipt = false, retryValue = false;
  board.whenRingsReady(521, [&](bool ready) { retryReceipt = true; retryValue = ready; });
  SwitchboardRingTestAccess::syncPeerRuntime(board, router);
  suite.expect(ring.runUntil([&] { return retryReceipt; }) && retryValue,
               "switchboard_nonquic_explicit_request_retries_failed_map_reconciliation");
  suite.expect(ring.runUntil([&] { return board.quiesceRingPreparationForExec(); }),
               "switchboard_nonquic_failure_retry_drains_before_teardown");
  SwitchboardRingTestAccess::detachFakePrograms(board, router, ingress);
}

static void runNonQuicRoutingCancellation(TestSuite& suite)
{
  TestRing ring = {};
  BPFProgram router = {}, ingress = {};
  EthDevice eth = {};
  Switchboard board(eth);
  SwitchboardRingTestAccess::installPrograms(board, router, ingress);
  fakeKernel.reset();
  auto *portal = SwitchboardRingTestAccess::addPortal(board, 0x03000301u);
  suite.expect(SwitchboardRingTestAccess::generate(board, portal),
               "switchboard_nonquic_cancellation_admits_portal_ring");
  bool receipt = false, receiptValue = true;
  board.whenRingsReady(530, [&](bool ready) { receipt = true; receiptValue = ready; });
  SwitchboardRingTestAccess::syncPeerRuntime(board, router);
  board.resetState();
  const bool blocked = !board.quiesceRingPreparationForExec();
  suite.expect(receipt && !receiptValue && blocked &&
                   ring.runUntil([&] { return board.quiesceRingPreparationForExec(); }),
               "switchboard_nonquic_cancellation_fails_receipt_and_drains_terminal_wake");
  SwitchboardRingTestAccess::detachFakePrograms(board, router, ingress);
}

static void runNonQuicPortalRetirementBeforeRingReassignment(TestSuite& suite)
{
  TestRing ring = {};
  BPFProgram router = {}, ingress = {};
  EthDevice eth = {};
  Switchboard board(eth);
  SwitchboardRingTestAccess::installPrograms(board, router, ingress);
  fakeKernel.reset();
  auto *first = SwitchboardRingTestAccess::addPortal(board, 0x03000401u, 4401);
  auto *second = SwitchboardRingTestAccess::addPortal(board, 0x03000402u, 4402);
  first->slot = 9;
  second->slot = 10;
  suite.expect(SwitchboardRingTestAccess::generate(board, first) &&
                   SwitchboardRingTestAccess::generate(board, second),
               "switchboard_nonquic_retirement_admits_two_initial_portal_rings");
  const portal_definition firstDefinition = first->generatePortalDefinition();
  const portal_definition secondDefinition = second->generatePortalDefinition();
  bool initialReceipt = false, initialValue = false;
  board.whenRingsReady(540, [&](bool ready) { initialReceipt = true; initialValue = ready; });
  SwitchboardRingTestAccess::syncPeerRuntime(board, router);
  SwitchboardRingTestAccess::syncPeerRuntime(board, ingress);
  suite.expect(ring.runUntil([&] { return initialReceipt; }) && initialValue,
               "switchboard_nonquic_retirement_publishes_initial_two_portal_state");

  fakeKernel.requirePortalRetirementBeforeRingPublication(firstDefinition, secondDefinition);
  std::swap(first->slot, second->slot);
  suite.expect(SwitchboardRingTestAccess::generate(board, first) &&
                   SwitchboardRingTestAccess::generate(board, second),
               "switchboard_nonquic_retirement_admits_swapped_slot_rings");
  bool obsoleteReceipt = false;
  bool receipt = false, receiptValue = false;
  board.whenRingsReady(541, [&](bool) { obsoleteReceipt = true; });
  board.whenRingsReady(541, [&](bool ready) { receipt = true; receiptValue = ready; });
  SwitchboardRingTestAccess::syncPeerRuntime(board, router);
  SwitchboardRingTestAccess::syncPeerRuntime(board, ingress);
  suite.expect(!receipt && ring.runUntil([&] { return receipt; }) && receiptValue && !obsoleteReceipt,
               "switchboard_nonquic_retirement_holds_latest_receipt_until_reassignment_converges");
  const portal_meta firstMeta = {.flags = 0, .slot = first->slot};
  const portal_meta secondMeta = {.flags = 0, .slot = second->slot};
  switchboard_wormhole_target_key firstTarget = {}, secondTarget = {};
  const bool targetsBuilt = SwitchboardRingTestAccess::targetKey(board, first, 0x03000401u, firstTarget) &&
                            SwitchboardRingTestAccess::targetKey(board, second, 0x03000402u, secondTarget);
  const __u16 firstPort = htons(uint16_t(8000 + (0x03000401u & 0xFF)));
  const __u16 secondPort = htons(uint16_t(8000 + (0x03000402u & 0xFF)));
  suite.expect(fakeKernel.retiredPortalsAbsentAtAllRingPublications() &&
                   fakeKernel.routingValueEquals(routerPortalMapFD, firstDefinition, firstMeta) &&
                   fakeKernel.routingValueEquals(routerPortalMapFD, secondDefinition, secondMeta) &&
                   targetsBuilt &&
                   fakeKernel.routingValueEquals(routerTargetMapFD, firstTarget, firstPort) &&
                   fakeKernel.routingValueEquals(routerTargetMapFD, secondTarget, secondPort),
               "switchboard_nonquic_retirement_removes_old_portals_before_cid_write_then_restores_final_portals_and_targets");
  suite.expect(ring.runUntil([&] { return board.quiesceRingPreparationForExec(); }),
               "switchboard_nonquic_retirement_drains_before_teardown");
  SwitchboardRingTestAccess::detachFakePrograms(board, router, ingress);
}

class PortalReplayNeuron final : public Neuron {
public:
  Switchboard& prepare(uint128_t localMachineUUID, uint8_t localDatacenterFragment,
                       BPFProgram& router, BPFProgram& ingress)
  {
    uuid = localMachineUUID;
    eth.ifidx = 2; eth.mtu = 9000;
    lcsubnet6.dpfx = localDatacenterFragment;
    lcsubnet6.mpfx[0] = 1; lcsubnet6.mpfx[1] = 2; lcsubnet6.mpfx[2] = 3;
    switchboard = std::make_unique<Switchboard>(eth);
    switchboard->setLocalContainerSubnet(lcsubnet6);
    SwitchboardRingTestAccess::installPrograms(*switchboard, router, ingress);
    // Keep the fake XDP identity installed across the ordinary reset, as an
    // existing secondary ingress does. No real interface is opened or attached.
    SwitchboardRingTestAccess::retainFakeBoundary(*switchboard, &eth);
    tcx_ingress_program = &ingress;
    // This fake router already owns the ingress and egress binding maps.
    // Typed portal admission requires both host routing roles to be present.
    tcx_egress_program = &ingress;
    return *switchboard;
  }

  bool resetThroughControlOwner(SwitchboardLocalWormholeSnapshot *snapshot = nullptr)
  {
    String frame = {};
    if (snapshot)
    {
      String encoded;
      if (!BitseryEngine::serialize(encoded, *snapshot)) return false;
      Message::construct(frame, NeuronTopic::resetSwitchboardState, encoded);
    }
    else
      Message::appendEcho(frame, static_cast<uint16_t>(NeuronTopic::resetSwitchboardState));
    neuronHandler(reinterpret_cast<Message *>(frame.data()));
    return true;
  }

  void trackCheckpointRuntime(NeuronBrainControlStream& control, Container& container)
  {
    isBrain = true;
    brain = &control;
    containers.insert_or_assign(container.plan.uuid, &container);
  }

  bool applyCheckpointListener(Container& container, const SwitchboardWormholeDesiredState& desired)
  {
    return applyContainerSwitchboardWormholes(&container, desired);
  }

  SwitchboardLocalWormholeOwner checkpointOwner(Container& container)
  {
    return localSwitchboardWormholeOwner(&container);
  }

  void finish(BPFProgram& router, BPFProgram& ingress)
  {
    containers.clear();
    brain = nullptr;
    SwitchboardRingTestAccess::retainFakeBoundary(*switchboard, nullptr);
    SwitchboardRingTestAccess::detachFakePrograms(*switchboard, router, ingress);
    tcx_ingress_program = nullptr;
    tcx_egress_program = nullptr;
    switchboard->setHostEgressRouter(nullptr);
  }
};

static void runWormholeRingIdentityHashIsMachineIndependent(TestSuite& suite)
{
  // Every machine must build the same Maglev ring for the same backends, or
  // ECMP/anycast moves send hash-fallback flows to a different backend.
  switchboard_runtime::Wormhole first = {};
  first.containerID = 0x0116255bu;
  first.port = htons(8443);
  first.proto = IPPROTO_TCP;
  first.weight = 1;
  first.ownerGeneration = 7;
  first.portal = reinterpret_cast<SwitchboardPortal *>(uintptr_t(0x1000));

  switchboard_runtime::Wormhole second = first;
  second.weight = 9;
  second.ownerGeneration = 99;
  second.portal = reinterpret_cast<SwitchboardPortal *>(uintptr_t(0x2000));

  uint64_t otherThreadHash = 0;
  std::thread worker([&] { otherThreadHash = second.hash(); });
  worker.join();

  suite.expect(first.hash() == second.hash() && first.hash() == otherThreadHash,
               "switchboard_wormhole_ring_hash_ignores_pointer_generation_weight_and_thread");

  switchboard_runtime::Wormhole otherPort = first;
  otherPort.port = htons(8444);
  switchboard_runtime::Wormhole otherContainer = first;
  otherContainer.containerID = 0x0116255cu;
  suite.expect(first.hash() != otherPort.hash() && first.hash() != otherContainer.hash(),
               "switchboard_wormhole_ring_hash_distinguishes_backend_identity");

  uint8_t identity[7] = {};
  std::memcpy(identity, &first.containerID, 4);
  std::memcpy(identity + 4, &first.port, 2);
  std::memcpy(identity + 6, &first.proto, 1);
  suite.expect(first.hash() == Hasher::hash(identity, sizeof(identity), Hasher::defaultGlobalSeed()),
               "switchboard_wormhole_ring_hash_uses_process_stable_global_seed");
}

static void runRingRepublishesOwnerChangeWithStableIdentity(TestSuite& suite)
{
  // The Maglev identity hash ignores the owner generation, so ring change
  // detection must still see an owner change on the same backend identity.
  TestRing ring = {};
  BPFProgram router = {}, ingress = {};
  EthDevice eth = {};
  Switchboard board(eth);
  SwitchboardRingTestAccess::installPrograms(board, router, ingress);
  fakeKernel.reset();
  auto *portal = SwitchboardRingTestAccess::addPortal(board, 0x01070809u);
  suite.expect(SwitchboardRingTestAccess::generate(board, portal), "switchboard_ring_owner_change_admits_first_generation");
  const uint64_t first = SwitchboardRingTestAccess::ringGeneration(board, portal);
  suite.expect(SwitchboardRingTestAccess::generate(board, portal) &&
                   SwitchboardRingTestAccess::ringGeneration(board, portal) == first,
               "switchboard_ring_unchanged_backend_keeps_generation");
  switchboard_runtime::Wormhole *wormhole = *portal->wormholes.begin();
  const uint64_t identityHash = wormhole->hash();
  wormhole->ownerGeneration += 1;
  suite.expect(SwitchboardRingTestAccess::generate(board, portal) && wormhole->hash() == identityHash &&
                   SwitchboardRingTestAccess::ringGeneration(board, portal) > first,
               "switchboard_ring_owner_change_with_stable_identity_starts_new_generation");
  suite.expect(ring.runUntil([&] { return board.quiesceRingPreparationForExec(); }),
               "switchboard_ring_owner_change_drains_before_teardown");
  SwitchboardRingTestAccess::detachFakePrograms(board, router, ingress);
}

static void runTCPInventoryReplayOwnerReproduction(TestSuite& suite)
{
  TestRing ring = {};
  fakeKernel.reset();
  BPFProgram router = {}, ingress = {};
  PortalReplayNeuron neuron;
  Switchboard& board = neuron.prepare(0x2468, 3, router, ingress);
  NeuronBrainControlStream control;
  control.connected = true;
  control.isFixedFile = true;
  control.fslot = 0;
  control.pendingSend = true;
  control.ioGeneration = 7;
  Container container;
  container.plan.uuid = 0x5eed;
  container.plan.fragment = 2;
  container.plan.state = ContainerState::healthy;
  container.plan.runtimeReady = true;
  container.pid = 4242;
  container.pidfd = 0; // Fake process identity for the wrapped-map fixture.
  neuron.trackCheckpointRuntime(control, container);

  constexpr uint32_t containerID = 0x02010203u;
  Wormhole listener = {};
  listener.externalAddress = IPAddress("2001:db8::44", true);
  listener.externalPort = 443;
  listener.containerPort = 8443;
  listener.layer4 = IPPROTO_TCP;
  SwitchboardWormholeDesiredState desired = {};
  desired.wormholes.push_back(listener);
  container.plan.wormholes = desired.wormholes;
  Vector<IPPrefix> prefixes = {};
  prefixes.push_back(IPPrefix("2001:db8::44", true, 128));
  board.setHostedIngressPrefixes(prefixes);

  const auto settle = [&]() {
    bool receipt = false, result = false;
    board.whenRingsReady(containerID, [&](bool ready) { receipt = true; result = ready; });
    return ring.runUntil([&] { return receipt; }) && result;
  };
  switchboard_wormhole_egress_key key = {};
  const bool keyBuilt = SwitchboardRingTestAccess::egressKey(board, containerID, listener.containerPort, IPPROTO_TCP, key);
  const auto read = [&](switchboard_wormhole_egress_binding& binding) {
    return keyBuilt && bpf_map_lookup_elem(ingressEgressMapFD, &key, &binding) == 0 && binding.owner_generation;
  };
  const auto open = [&]() { return neuron.applyCheckpointListener(container, desired); };
  switchboard_wormhole_egress_binding initial = {}, duplicate = {}, retained = {}, replayed = {};
  suite.expect(open() && settle() && read(initial), "tcp_inventory_replay_fixture_publishes_initial_endpoint_owner");
  suite.expect(open() && settle() && read(duplicate) && duplicate.owner_generation == initial.owner_generation,
      "tcp_inventory_replay_exact_refresh_without_reset_keeps_established_owner");

  SwitchboardLocalWormholeSnapshot proof;
  proof.owners.emplace_back();
  auto& known = proof.owners.back();
  known.containerID = containerID;
  known.containerUUID = container.plan.uuid;
  String encoded;
  const bool proofReady = prodigyEncodeWormholeDesiredState(desired, encoded) &&
      prodigyComputeWormholeDesiredStateRevision(containerID, encoded, known.revision);
  const auto current = [&](const auto&) { return neuron.checkpointOwner(container); };
  const bool preserve = proofReady && board.canRetainLocalWormholes(proof, current);
  suite.expect(preserve, "tcp_checkpoint_exact_local_process_and_stream_proof_accepts_retention");
  suite.expect(neuron.resetThroughControlOwner(&proof), "tcp_checkpoint_dispatches_versioned_reset");
  board.setHostedIngressPrefixes(prefixes);
  suite.expect(open() && settle() && read(retained) && retained.owner_generation == initial.owner_generation,
      "tcp_checkpoint_warm_reset_republishes_exact_owner_without_rotating_generation");

  auto changed = proof;
  changed.owners[0].revision.clear();
  suite.expect(!board.canRetainLocalWormholes(changed, current),
      "tcp_checkpoint_changed_or_unproven_route_revision_cannot_be_retained");
  changed = proof;
  changed.owners[0].containerUUID++;
  suite.expect(!board.canRetainLocalWormholes(changed, current),
      "tcp_checkpoint_changed_container_uuid_cannot_keep_previous_owner");
  ++container.switchboardRuntimeIncarnation;
  suite.expect(!board.canRetainLocalWormholes(proof, current),
      "tcp_checkpoint_new_process_under_same_uuid_cannot_keep_previous_owner");
  --container.switchboardRuntimeIncarnation;
  ++control.ioGeneration;
  suite.expect(!board.canRetainLocalWormholes(proof, current),
      "tcp_checkpoint_reused_control_stream_with_new_io_generation_cannot_keep_earlier_owner");
  --control.ioGeneration;
  const auto originalConnection = control.connectionLifetime;
  control.connectionLifetime = std::make_shared<uint8_t>(0);
  suite.expect(!board.canRetainLocalWormholes(proof, current),
      "tcp_checkpoint_reconnect_cannot_keep_earlier_stream_owner");
  control.connectionLifetime = originalConnection;

  auto replacementOwner = neuron.checkpointOwner(container);
  ++replacementOwner.containerUUID;
  suite.expect(board.openWormholes(containerID, desired, replacementOwner) ==
                   SwitchboardWormholeOperationStatus::rejected &&
               read(retained) && retained.owner_generation == initial.owner_generation,
      "tcp_checkpoint_identical_revision_from_another_container_cannot_adopt_live_owner");

  constexpr uint32_t staleID = 0x03010203u;
  // The local endpoint was claimed before a second owner in the exec carrier.
  SwitchboardRingTestAccess::setPendingRetainedOwner(board, staleID, true);
  board.resetState(false);
  SwitchboardRingTestAccess::setPendingRetainedOwner(board, staleID, false);
  suite.expect(settle() && read(retained) && retained.owner_generation == initial.owner_generation,
      "tcp_checkpoint_empty_reset_during_adoption_keeps_already_claimed_endpoint");

  auto stale = desired;
  stale.wormholes[0].externalPort++;
  switchboard_wormhole_egress_key staleKey = {};
  suite.expect(board.openWormholes(staleID, stale) == SwitchboardWormholeOperationStatus::applied && settle() &&
      SwitchboardRingTestAccess::egressKey(board, staleID, listener.containerPort, IPPROTO_TCP, staleKey) &&
      fakeKernel.routingContains(ingressEgressMapFD, staleKey), "tcp_checkpoint_fixture_publishes_stale_route");
  const bool preserveWithStale = board.canRetainLocalWormholes(proof, current);
  suite.expect(!preserveWithStale, "tcp_checkpoint_additional_stale_route_forces_full_reset");
  suite.expect(neuron.resetThroughControlOwner(&proof), "tcp_checkpoint_dispatches_stale_owner_fallback_reset");
  suite.expect(ring.runUntil([&] {
      return !fakeKernel.routingContains(ingressEgressMapFD, key) &&
             !fakeKernel.routingContains(ingressEgressMapFD, staleKey);
    }),
      "tcp_inventory_full_reset_withdraws_live_bindings_even_without_replay");
  board.setHostedIngressPrefixes(prefixes);
  suite.expect(open() && settle() && read(replayed) && !fakeKernel.routingContains(ingressEgressMapFD, staleKey),
      "tcp_inventory_replay_full_reset_reconciles_unlisted_stale_route");
  suite.expect(replayed.port == initial.port && replayed.proto == initial.proto &&
      std::memcmp(replayed.addr6, initial.addr6, sizeof(initial.addr6)) == 0 &&
      replayed.owner_generation != initial.owner_generation,
      "tcp_inventory_replay_full_reset_changes_owner_generation_at_identical_endpoint");

  const auto previousOwner = neuron.checkpointOwner(container);
  auto restartedOwner = previousOwner;
  ++restartedOwner.incarnation;
  switchboard_wormhole_egress_binding restarted = {};
  suite.expect(board.openWormholes(containerID, desired, restartedOwner) ==
                   SwitchboardWormholeOperationStatus::applied &&
               settle() && read(restarted) && restarted.owner_generation != replayed.owner_generation,
      "tcp_inventory_restart_republishes_same_route_with_a_fresh_generation");
  suite.expect(board.openWormholes(containerID, desired, previousOwner) ==
                   SwitchboardWormholeOperationStatus::rejected,
      "tcp_inventory_restart_rejects_replay_by_the_superseded_process");
  dprintf(STDERR_FILENO, "TCP_INVENTORY_REPLAY_OWNERS initial=%llu duplicate=%llu warm=%llu reset=%llu\n",
      (unsigned long long)initial.owner_generation, (unsigned long long)duplicate.owner_generation,
      (unsigned long long)retained.owner_generation, (unsigned long long)replayed.owner_generation);
  suite.expect(ring.runUntil([&] { return board.quiesceRingPreparationForExec(); }),
      "tcp_inventory_replay_completes_fake_ring_tasks");
  container.pidfd = -1;
  neuron.finish(router, ingress);
}

static void runRetainedEndpointIdentityMatching(TestSuite& suite)
{
  Switchboard::RetainedWormholeEndpoint row = {};
  row.containerUUID = 0x711;
  row.containerID = 0x01020304;
  row.protocol = IPPROTO_TCP;
  row.containerPort = 8443;
  row.externalPort = 443;
  row.externalAddress = IPAddress("2001:db8::711", true);
  Vector<Switchboard::RetainedWormholeEndpoint> rows = {row};
  Wormhole requested = {};
  requested.containerPort = row.containerPort;
  requested.externalPort = row.externalPort;
  requested.externalAddress = row.externalAddress;
  requested.layer4 = IPPROTO_TCP;
  suite.expect(Switchboard::matchingRetainedEndpoint(rows, row.containerID, requested) == &rows.front(),
               "retained_endpoint_matches_exact_tcp_identity");

  rows.push_back(row);
  suite.expect(Switchboard::matchingRetainedEndpoint(rows, row.containerID, requested) == nullptr,
               "retained_endpoint_rejects_ambiguous_duplicate_identity");
  rows.resize(1);
  suite.expect(Switchboard::matchingRetainedEndpoint(rows, row.containerID + 1, requested) == nullptr,
               "retained_endpoint_rejects_another_container_with_the_same_listener");

  auto quic = row;
  quic.protocol = IPPROTO_UDP;
  rows.push_back(quic);
  requested.layer4 = IPPROTO_UDP;
  requested.isQuic = true;
  suite.expect(Switchboard::matchingRetainedEndpoint(rows, row.containerID, requested) == nullptr,
               "retained_endpoint_rejects_quic_without_decrypt_phases");
  requested.hasQuicCidKeyState = true;
  requested.quicCidKeyState.keyMaterialByIndex[0] = uint128_t(2) << 64;
  requested.quicCidKeyState.keyMaterialByIndex[1] = uint128_t(3) << 64;
  wormholeQuicCidForceKeyMaterialPhase(requested.quicCidKeyState.keyMaterialByIndex[0], 0);
  wormholeQuicCidForceKeyMaterialPhase(requested.quicCidKeyState.keyMaterialByIndex[1], 1);
  suite.expect(Switchboard::matchingRetainedEndpoint(rows, row.containerID, requested) == &rows.back(),
               "retained_endpoint_distinguishes_quic_from_tcp_on_the_same_port");
  requested.isQuic = false;
  suite.expect(Switchboard::matchingRetainedEndpoint(rows, row.containerID, requested) == nullptr,
               "retained_endpoint_rejects_unkeyed_udp");
}

// A worker serving an IPv4 public wormhole must prove the same retained
// endpoint maps as an IPv6 one before an in-place exec: its egress entry is
// keyed as IPv4, and its portal's published IPv4 binding must be present.
static void runRetainedIPv4EndpointProof(TestSuite& suite)
{
  TestRing ring = {};
  BPFProgram router = {}, ingress = {};
  EthDevice eth = {};
  Switchboard board(eth);
  SwitchboardRingTestAccess::installPrograms(board, router, ingress);
  fakeKernel.reset();
  constexpr uint32_t containerID = 0x030000b1u;
  auto *portal = SwitchboardRingTestAccess::addPortal(board, containerID);
  SwitchboardRingTestAccess::setPortalAddress(board, portal, IPAddress("198.18.0.177", false));
  const uint16_t containerPort = uint16_t(8000 + (containerID & 0xFF));
  bool receipt = false, ready = false;
  board.whenRingsReady(9901, [&](bool value) { receipt = true; ready = value; });
  SwitchboardRingTestAccess::generate(board, portal);
  SwitchboardRingTestAccess::syncPeerRuntime(board, router);
  SwitchboardRingTestAccess::syncPeerRuntime(board, ingress);
  suite.expect(ring.runUntil([&] { return receipt; }, 1500) && ready,
               "retained_ipv4_endpoint_fixture_publishes_portal");

  Switchboard::RetainedWormholeEndpoint row = {};
  row.containerID = containerID;
  row.portalSlot = portal->slot;
  row.datacenterFragment = SwitchboardRingTestAccess::datacenterFragment(board);
  row.protocol = IPPROTO_TCP;
  row.containerPort = containerPort;
  row.externalPort = portal->port;
  row.externalAddress = portal->address;
  row.revision.assign("abababababababababababababababababababababababababababababababab"_ctv);
  row.ownerGeneration = 1;
  Wormhole requested = {};
  requested.externalAddress = portal->address;
  requested.externalPort = portal->port;
  requested.containerPort = containerPort;
  requested.layer4 = IPPROTO_TCP;

  suite.expect(SwitchboardRingTestAccess::retainedRowValid(board, row, requested),
               "retained_ipv4_endpoint_row_is_retainable");
  suite.expect(SwitchboardRingTestAccess::retainedBoundaryMapIDs(board, row, requested) &&
                   row.mapIDs[2] != 0 && row.mapIDs[3] == 0 && row.mapIDs[4] != 0 && row.mapIDs[5] != 0,
               "retained_ipv4_endpoint_proves_ipv4_keyed_boundary_maps");

  auto unpublished = row;
  unpublished.ownerGeneration = 2;
  suite.expect(!SwitchboardRingTestAccess::retainedBoundaryMapIDs(board, unpublished, requested),
               "retained_ipv4_endpoint_rejects_another_owner_generation");
  auto nullAddress = row;
  nullAddress.externalAddress = IPAddress();
  suite.expect(!SwitchboardRingTestAccess::retainedRowValid(board, nullAddress, requested),
               "retained_ipv4_endpoint_rejects_a_null_address");

  switchboard_wormhole_egress4_key key4 = {};
  switchboard_wormhole_egress_binding published = {};
  const bool keyed = SwitchboardRingTestAccess::egress4Key(board, portal->address, containerPort, IPPROTO_TCP, key4) &&
      bpf_map_lookup_elem(ingressEgress4MapFD, &key4, &published) == 0;
  (void)bpf_map_delete_elem(ingressEgress4MapFD, &key4);
  auto withoutPortalBinding = row;
  suite.expect(keyed && !SwitchboardRingTestAccess::retainedBoundaryMapIDs(board, withoutPortalBinding, requested),
               "retained_ipv4_endpoint_requires_the_published_portal_binding");
  (void)bpf_map_update_elem(ingressEgress4MapFD, &key4, &published, BPF_ANY);
  auto restored = row;
  suite.expect(SwitchboardRingTestAccess::retainedBoundaryMapIDs(board, restored, requested) &&
                   restored.mapIDs == row.mapIDs,
               "retained_ipv4_endpoint_proof_is_stable_across_rereads");

  suite.expect(ring.runUntil([&] { return board.quiesceRingPreparationForExec(); }),
               "retained_ipv4_endpoint_fixture_quiesces");
  SwitchboardRingTestAccess::detachFakePrograms(board, router, ingress);
}

// A replacement process (exec successor or restarted Neuron) adopts its
// predecessor's live routing rows while its own desired state is still being
// rebuilt by the master, one container at a time. Withdrawing against that
// partial state dropped live probes during the serial-upgrade release gate.
static void runInheritedRuntimeAdoptionKeepsRowsUntilAccounted(TestSuite& suite)
{
  TestRing ring = {};
  BPFProgram router = {}, ingress = {};
  EthDevice eth = {};
  Switchboard board(eth);
  SwitchboardRingTestAccess::installPrograms(board, router, ingress);
  fakeKernel.reset();
  constexpr uint32_t served = 0x03000601u, departed = 0x03000602u, unaccounted = 0x03000603u;
  auto inherited = [&](uint32_t containerID, uint16_t externalPort, uint32_t slot,
                       portal_definition& definition, switchboard_wormhole_target_key& target) {
    SwitchboardPortal shape = {};
    shape.address = IPAddress("2001:db8::44", true);
    shape.port = externalPort;
    shape.proto = IPPROTO_TCP;
    shape.slot = slot;
    definition = shape.generatePortalDefinition();
    const bool built = SwitchboardRingTestAccess::targetKey(board, &shape, containerID, target);
    fakeKernel.seedRouting(routerPortalMapFD, definition, portal_meta{.flags = 0, .slot = slot});
    fakeKernel.seedRouting(routerTargetMapFD, target, __u16(htons(uint16_t(8000 + (containerID & 0xFF)))));
    return built;
  };
  portal_definition servedPortal = {}, departedPortal = {};
  switchboard_wormhole_target_key servedTarget = {}, departedTarget = {};
  suite.expect(inherited(served, 4601, 9, servedPortal, servedTarget) &&
                   inherited(departed, 4602, 10, departedPortal, departedTarget),
               "switchboard_inherited_rows_seeded");
  const uint32_t inheritedQuicIndex = quicCidPortalDecryptMapIndex(30, 0);
  quic_cid_aes_decrypt_state inheritedQuic = {};
  inheritedQuic.rk[0] = 0xfeedbeef;
  fakeKernel.seedQuic(routerQuicMapFD, inheritedQuicIndex, inheritedQuic);

  auto settle = [&](uint64_t receiptID) {
    bool receipt = false, value = false;
    board.whenRingsReady(receiptID, [&](bool ready) { receipt = true; value = ready; });
    SwitchboardRingTestAccess::syncPeerRuntime(board, router);
    return ring.runUntil([&] { return receipt; }) && value;
  };

  // Nothing is desired yet: the master has not replayed this machine.
  suite.expect(settle(610) && fakeKernel.routingDeletes == 0 &&
                   fakeKernel.routingContains(routerPortalMapFD, servedPortal) &&
                   fakeKernel.routingContains(routerTargetMapFD, servedTarget) &&
                   fakeKernel.routingContains(routerPortalMapFD, departedPortal) &&
                   fakeKernel.routingContains(routerTargetMapFD, departedTarget) &&
                   SwitchboardRingTestAccess::adoptingInheritedRuntime(board),
               "switchboard_inherited_rows_stay_in_service_before_master_replay");
  suite.expect(fakeKernel.quicEquals(routerQuicMapFD, inheritedQuicIndex, inheritedQuic),
               "switchboard_inherited_quic_slot_stays_in_service_before_master_replay");

  // The master replays one container; the other is still unaccounted.
  auto *portal = SwitchboardRingTestAccess::addPortal(board, served, 4601);
  portal->slot = 9;
  suite.expect(SwitchboardRingTestAccess::generate(board, portal), "switchboard_inherited_replay_admits_ring");
  SwitchboardRingTestAccess::accountContainer(board, served);
  suite.expect(settle(611) && fakeKernel.routingContains(routerPortalMapFD, servedPortal) &&
                   fakeKernel.routingContains(routerTargetMapFD, servedTarget) &&
                   fakeKernel.routingContains(routerPortalMapFD, departedPortal) &&
                   fakeKernel.routingContains(routerTargetMapFD, departedTarget),
               "switchboard_inherited_rows_of_unaccounted_container_survive_partial_replay");

  // The departed container's close accounts for it; adoption then ends and
  // the next pass withdraws exactly its rows.
  board.closeWormholesToContainer(departed);
  suite.expect(settle(612) && !SwitchboardRingTestAccess::adoptingInheritedRuntime(board) &&
                   fakeKernel.routingContains(routerPortalMapFD, servedPortal) &&
                   fakeKernel.routingContains(routerTargetMapFD, servedTarget) &&
                   !fakeKernel.routingContains(routerPortalMapFD, departedPortal) &&
                   !fakeKernel.routingContains(routerTargetMapFD, departedTarget) &&
                   fakeKernel.quicEquals(routerQuicMapFD, inheritedQuicIndex, quic_cid_aes_decrypt_state{}),
               "switchboard_inherited_rows_withdrawn_once_every_container_is_accounted");
  suite.expect(ring.runUntil([&] { return board.quiesceRingPreparationForExec(); }),
               "switchboard_inherited_adoption_drains_before_teardown");
  SwitchboardRingTestAccess::detachFakePrograms(board, router, ingress);

  // While adoption lasts, an inherited definition whose slot another desired
  // portal now owns is still withdrawn before that slot's ring is replaced.
  Switchboard collided(eth);
  SwitchboardRingTestAccess::installPrograms(collided, router, ingress);
  fakeKernel.reset();
  {
    SwitchboardPortal shape = {};
    shape.address = IPAddress("2001:db8::44", true);
    shape.port = 4703;
    shape.proto = IPPROTO_TCP;
    shape.slot = 11;
    switchboard_wormhole_target_key target = {};
    (void)SwitchboardRingTestAccess::targetKey(collided, &shape, unaccounted, target);
    fakeKernel.seedRouting(routerTargetMapFD, target, __u16(htons(8003)));
  }
  portal_definition stale = {};
  {
    SwitchboardPortal shape = {};
    shape.address = IPAddress("2001:db8::44", true);
    shape.port = 4704;
    shape.proto = IPPROTO_TCP;
    stale = shape.generatePortalDefinition();
    fakeKernel.seedRouting(routerPortalMapFD, stale, portal_meta{.flags = 0, .slot = 12});
  }
  auto *owner = SwitchboardRingTestAccess::addPortal(collided, served, 4601);
  owner->slot = 12;
  suite.expect(SwitchboardRingTestAccess::generate(collided, owner), "switchboard_inherited_collision_admits_ring");
  SwitchboardRingTestAccess::accountContainer(collided, served);
  bool receipt = false, value = false;
  collided.whenRingsReady(613, [&](bool ready) { receipt = true; value = ready; });
  SwitchboardRingTestAccess::syncPeerRuntime(collided, router);
  suite.expect(ring.runUntil([&] { return receipt; }) && value &&
                   SwitchboardRingTestAccess::adoptingInheritedRuntime(collided) &&
                   !fakeKernel.routingContains(routerPortalMapFD, stale) &&
                   fakeKernel.routingContains(routerPortalMapFD, owner->generatePortalDefinition()),
               "switchboard_inherited_definition_on_a_reassigned_slot_is_withdrawn_during_adoption");
  suite.expect(ring.runUntil([&] { return collided.quiesceRingPreparationForExec(); }),
               "switchboard_inherited_collision_drains_before_teardown");
  SwitchboardRingTestAccess::detachFakePrograms(collided, router, ingress);
}

int main()
{
  if (prodigyTestSelectorsKnown("PRODIGY_TEST_ONLY", {"tcp-inventory-replay-owner"}) == false) return 2;
  if (ContainerStoreTestRoot::install() == false) return EXIT_FAILURE;
  TestSuite suite = {};
  if (const char *only = getenv("PRODIGY_TEST_ONLY"); only && std::strcmp(only, "tcp-inventory-replay-owner") == 0)
  {
    runTCPInventoryReplayOwnerReproduction(suite);
    dprintf(STDERR_FILENO, "TCP_INVENTORY_REPLAY_RESULT failed_assertions=%d\n", suite.failed);
    return suite.failed == 0 ? 0 : 1;
  }
  runWormholeRingIdentityHashIsMachineIndependent(suite);
  runRingRepublishesOwnerChangeWithStableIdentity(suite);
  runTCPInventoryReplayOwnerReproduction(suite);
  runRetainedEndpointIdentityMatching(suite);
  runRetainedIPv4EndpointProof(suite);
  verifyExecutableSiblingBalancerObjectPath(suite);
  runOwnerPublicationSuccess(suite);
  runOwnerStaleGeneration(suite);
  runOwnerResetCancelsLateWorker(suite);
  runOwnerFailuresRetry(suite, PublicationFailure::Inner);
  runOwnerFailuresRetry(suite, PublicationFailure::Outer);
  runOwnerFailuresRetry(suite, PublicationFailure::Metadata);
  runNonQuicBalancerOptionalEgressMaps(suite);
  runIPv4SharedOwnerPublication(suite);
  runUDPRetirementPublication(suite);
  runIPv6EgressBindingPublication(suite);
  runLocalIngressAdmissionFollowsNeuronVerdict(suite);
  runPortalIdentityIgnoresPadding(suite);
  runPortalMetadataPublication(suite);
  runNonQuicRoutingFanoutRequestDeferral(suite);
  runNonQuicRoutingSlowMapDeadline(suite);
  runNonQuicRoutingAdoptionSupersessionAndReplacement(suite);
  runNonQuicRoutingFailureRetry(suite, RoutingFailure::Lookup);
  runNonQuicRoutingFailureRetry(suite, RoutingFailure::Next);
  runNonQuicRoutingFailureRetry(suite, RoutingFailure::Update);
  runNonQuicRoutingFailureRetry(suite, RoutingFailure::Delete);
  runNonQuicRoutingCancellation(suite);
  runNonQuicPortalRetirementBeforeRingReassignment(suite);
  runInheritedRuntimeAdoptionKeepsRowsUntilAccounted(suite);
  runQuicCidResetCancelsPending(suite);
  runQuicCidEmptyAdoptedMap(suite);
  runQuicCidTwoProgramCoalescing(suite);
  runQuicCidSparseReconciliation(suite);
  runQuicCidMapReplacementDuringScan(suite);
  runQuicCidCpuWorkload(suite);
  dprintf(STDERR_FILENO, "QUIC_RECONCILIATION_RESULT failed_assertions=%d\n", suite.failed);
  return suite.failed == 0 ? 0 : 1;
}
