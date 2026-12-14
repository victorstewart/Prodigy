#pragma once

#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <array>
#include <mutex>
#include <utility>
#include <fcntl.h>
#include <services/bitsery.h>
#include <services/debug.h>
#include <sys/stat.h>
#include <unistd.h>

#include <ebpf/common/structs.h>

#include <prodigy/types.h>
#include <switchboard/common/constants.h>
#include <switchboard/common/structs.h>
#include <switchboard/kernel/structs.h>

static constexpr uint32_t switchboardDevelopmentWhiteholeMapEntries = 4096;

static inline void switchboardConfigureDevelopmentWhiteholeMapAllocation(struct bpf_object *object)
{
  const char *devMode = std::getenv("PRODIGY_DEV_MODE");
  if (object == nullptr || devMode == nullptr || std::strcmp(devMode, "1") != 0)
  {
    return;
  }

  static constexpr std::array<const char *, 3> mapNames = {"wh_targets", "wh_egress", "wh_egress4"};
  for (const char *mapName : mapNames)
  {
    struct bpf_map *map = bpf_object__find_map_by_name(object, mapName);
    if (map &&
        (bpf_map__set_max_entries(map, switchboardDevelopmentWhiteholeMapEntries) != 0 ||
         bpf_map__set_map_flags(map, bpf_map__map_flags(map) | BPF_F_NO_PREALLOC) != 0))
    {
      basics_log("Switchboard failed to configure bounded sparse development map name=%s errno=%d\n", mapName, errno);
    }
  }
}

static constexpr bool switchboardPortalCountWithinCapacity(uint64_t count)
{
  return count <= MAX_PORTALS;
}

static String switchboardSerializeWormholeFleet(const Vector<Wormhole>& wormholes)
{
  Vector<Wormhole> copy = wormholes;
  String serialized = {};
  BitseryEngine::serialize(serialized, copy);
  return serialized;
}

template <typename Open, typename Restore, typename Close>
static SwitchboardWormholeOperationStatus switchboardReplaceWormholesTransaction(const Vector<Wormhole>& previous,
                                                                                  const Vector<Wormhole>& desired,
                                                                                  Open&& open,
                                                                                  Restore&& restore,
                                                                                  Close&& close)
{
  close();
  for (const Wormhole& wormhole : desired)
  {
    if (open(wormhole))
    {
      continue;
    }

    close();
    for (const Wormhole& prior : previous)
    {
      if (restore(prior) == false)
      {
        close();
        return SwitchboardWormholeOperationStatus::rollbackFailed;
      }
    }
    return SwitchboardWormholeOperationStatus::rejected;
  }
  return SwitchboardWormholeOperationStatus::applied;
}

template <typename Open, typename Close>
static SwitchboardWormholeOperationStatus switchboardReplaceWormholesTransaction(const Vector<Wormhole>& previous,
                                                                                  const Vector<Wormhole>& desired,
                                                                                  Open&& open,
                                                                                  Close&& close)
{
  return switchboardReplaceWormholesTransaction(previous, desired, open, open, close);
}

struct SwitchboardWormholeFlowMapGCCursor {
  switchboard_wormhole_flow_key batch = {};
  switchboard_wormhole_flow_key deferred = {};
  bool active = false;
  bool deferredExpired = false;
};

struct SwitchboardWormholeFlowGCCursor {
  SwitchboardWormholeFlowMapGCCursor established = {};
  SwitchboardWormholeFlowMapGCCursor pending = {};
};

static inline bool switchboardPortalDefinitionEquals(const portal_definition& lhs, const portal_definition& rhs)
{
  return lhs.port == rhs.port && lhs.proto == rhs.proto && std::memcmp(lhs.addr6, rhs.addr6, sizeof(lhs.addr6)) == 0;
}

static inline bool switchboardWhiteholeBindingEquals(const switchboard_whitehole_binding& lhs, const switchboard_whitehole_binding& rhs)
{
  return lhs.nonce == rhs.nonce && lhs.container.hasID == rhs.container.hasID && std::memcmp(lhs.container.value, rhs.container.value, sizeof(lhs.container.value)) == 0;
}

static inline uint8_t switchboardTransportProtocol(ExternalAddressTransport transport)
{
  return (transport == ExternalAddressTransport::quic) ? uint8_t(IPPROTO_UDP) : uint8_t(IPPROTO_TCP);
}

static inline uint16_t switchboardPortalKeyPort(uint16_t hostPort)
{
  return htons(hostPort);
}

static inline bool switchboardMakeWhiteholeBindingKey(const IPAddress& address, uint16_t sourcePort, ExternalAddressTransport transport, portal_definition& key)
{
  key = {};
  if (address.isNull() || sourcePort == 0)
  {
    return false;
  }

  std::memcpy(key.addr6, address.v6, sizeof(key.addr6));
  key.port = switchboardPortalKeyPort(sourcePort);
  key.proto = switchboardTransportProtocol(transport);
  return true;
}

static inline bool switchboardBuildWhiteholeBindingValue(uint32_t containerID, const local_container_subnet6& subnet, uint64_t nonce, switchboard_whitehole_binding& binding)
{
  binding = {};
  if (subnet.dpfx == 0 || containerID == 0 || nonce == 0)
  {
    return false;
  }

  binding.container.hasID = true;
  binding.container.value[0] = subnet.dpfx;
  binding.container.value[1] = uint8_t((containerID >> 16) & 0xffu);
  binding.container.value[2] = uint8_t((containerID >> 8) & 0xffu);
  binding.container.value[3] = uint8_t(containerID & 0xffu);
  binding.container.value[4] = uint8_t((containerID >> 24) & 0xffu);
  binding.nonce = nonce;
  return true;
}

static inline bool switchboardBuildWhiteholeBinding(const Whitehole& whitehole,
                                                    uint32_t containerID,
                                                    const local_container_subnet6& subnet,
                                                    portal_definition& key,
                                                    switchboard_whitehole_binding& binding)
{
  if (switchboardMakeWhiteholeBindingKey(whitehole.address, whitehole.sourcePort, whitehole.transport, key) == false)
  {
    return false;
  }

  return switchboardBuildWhiteholeBindingValue(containerID, subnet, whitehole.bindingNonce, binding);
}

static inline void switchboardWhiteholeReplyFlowPinPath(String& path, uint32_t ifindex)
{
  path.snprintf<"/sys/fs/bpf/prodigy_whitehole_reply_flows_{itoa}"_ctv>(ifindex);
}

static inline void switchboardWormholeFlowPinPath(String& path, uint32_t ifindex)
{
  path.snprintf<"/sys/fs/bpf/prodigy_wormhole_flows_{itoa}"_ctv>(ifindex);
}

static inline void switchboardWormholePendingFlowPinPath(String& path, uint32_t ifindex)
{
  path.snprintf<"/sys/fs/bpf/prodigy_wormhole_pending_flows_{itoa}"_ctv>(ifindex);
}

static inline void switchboardWormholeTargetPinPathAt(String& path, StringType auto&& root, uint32_t ifindex)
{
  path.snprintf<"{}/prodigy_wormhole_targets_{itoa}"_ctv>(root, ifindex);
}

static inline void switchboardWormholeTargetPinPath(String& path, uint32_t ifindex)
{
  switchboardWormholeTargetPinPathAt(path, "/sys/fs/bpf"_ctv, ifindex);
}

static inline uint32_t switchboardKernelMapID(int fd)
{
  struct bpf_map_info info = {};
  __u32 bytes = sizeof(info);
  return fd >= 0 && bpf_map_get_info_by_fd(fd, &info, &bytes) == 0 ? uint32_t(info.id) : 0u;
}

// The GC runs on the Ring every 100ms. Its maps are shared with attached
// programs, so retain an FD only while the bpffs pin still names that map. A
// pin replacement unlinks and recreates the bpffs dentry; its device/inode
// pair is the generation checked before every sweep. An absent pin drops the
// cached FD instead of allowing a superseded, unpinned map to be swept.
class SwitchboardWormholeFlowGCPinnedMaps {
  struct Map {
    String path;
    int fd = -1;
    int pinFD = -1;
    dev_t device = 0;
    ino_t inode = 0;
    bool validated = false;

    void release()
    {
      if (fd >= 0) ::close(fd);
      if (pinFD >= 0) ::close(pinFD);
      fd = pinFD = -1;
      validated = false;
    }

    int verifiedFD(bool (*validator)(int), bool& changed)
    {
      struct stat before = {};
      if (::stat(path.c_str(), &before) != 0)
      {
        changed = fd >= 0;
        release();
        return -1;
      }
      if (fd < 0 || device != before.st_dev || inode != before.st_ino)
      {
        changed = true;
        release();
        pinFD = ::open(path.c_str(), O_PATH | O_CLOEXEC);
        struct stat held = {};
        if (pinFD < 0 || ::fstat(pinFD, &held) != 0 ||
            held.st_dev != before.st_dev || held.st_ino != before.st_ino)
        {
          release();
          return -1;
        }
        fd = bpf_obj_get(path.c_str());
        struct stat after = {};
        if (fd < 0 || ::stat(path.c_str(), &after) != 0 ||
            held.st_dev != after.st_dev || held.st_ino != after.st_ino)
        {
          release();
          return -1;
        }
        device = held.st_dev;
        inode = held.st_ino;
      }
      if (!validated) validated = validator(fd);
      return validated ? fd : -1;
    }
  };

  Map established, pending;

public:
  explicit SwitchboardWormholeFlowGCPinnedMaps(uint32_t ifindex)
  {
    switchboardWormholeFlowPinPath(established.path, ifindex);
    switchboardWormholePendingFlowPinPath(pending.path, ifindex);
  }
  SwitchboardWormholeFlowGCPinnedMaps(const SwitchboardWormholeFlowGCPinnedMaps&) = delete;
  SwitchboardWormholeFlowGCPinnedMaps& operator=(const SwitchboardWormholeFlowGCPinnedMaps&) = delete;
  ~SwitchboardWormholeFlowGCPinnedMaps() { reset(); }

  void reset()
  {
    established.release();
    pending.release();
  }

  template <typename Name, typename Callback>
  void openVerifiedMap(const Name& name, bool (*validator)(int), Callback&& callback)
  {
    Map *map = nullptr;
    if (name.equal("wh_flows"_ctv)) map = &established;
    else if (name.equal("wh_pending"_ctv)) map = &pending;
    bool changed = false;
    const int fd = map ? map->verifiedFD(validator, changed) : -1;
    callback(fd, changed);
  }
};

template <typename Program, typename Name, typename Callback>
static inline void switchboardOpenVerifiedWormholeGCMap(Program *program, Name&& name,
                                                        bool (*validator)(int), Callback&& callback)
{
  program->openMap(std::forward<Name>(name), [&](int fd) { callback(validator(fd) ? fd : -1, false); });
}

template <typename Name, typename Callback>
static inline void switchboardOpenVerifiedWormholeGCMap(SwitchboardWormholeFlowGCPinnedMaps *maps, Name&& name,
                                                        bool (*validator)(int), Callback&& callback)
{
  maps->openVerifiedMap(std::forward<Name>(name), validator, std::forward<Callback>(callback));
}

static inline bool switchboardWormholeEstablishedFlowMapCompatibleFD(int fd)
{
  struct bpf_map_info info = {};
  __u32 bytes = sizeof(info);
  return fd >= 0 && bpf_map_get_info_by_fd(fd, &info, &bytes) == 0 &&
         info.type == BPF_MAP_TYPE_HASH &&
         info.key_size == sizeof(switchboard_wormhole_flow_key) &&
         info.value_size == sizeof(switchboard_wormhole_flow) &&
         info.max_entries == WORMHOLE_FLOW_MAX_ENTRIES &&
         (info.map_flags & BPF_F_NO_PREALLOC) != 0;
}

static inline bool switchboardWormholePendingFlowMapCompatibleFD(int fd)
{
  struct bpf_map_info info = {};
  __u32 bytes = sizeof(info);
  return fd >= 0 && bpf_map_get_info_by_fd(fd, &info, &bytes) == 0 &&
         info.type == BPF_MAP_TYPE_LRU_HASH &&
         info.key_size == sizeof(switchboard_wormhole_flow_key) &&
         info.value_size == sizeof(switchboard_wormhole_flow) &&
         info.max_entries == WORMHOLE_PENDING_FLOW_MAX_ENTRIES;
}

static inline bool switchboardWormholeTargetMapCompatibleFD(int fd)
{
  struct bpf_map_info info = {};
  __u32 bytes = sizeof(info);
  return fd >= 0 && bpf_map_get_info_by_fd(fd, &info, &bytes) == 0 &&
         info.type == BPF_MAP_TYPE_HASH && info.key_size == sizeof(switchboard_wormhole_target_key) &&
         info.value_size == sizeof(__u16) &&
         ((info.max_entries == MAX_PORTALS * 256 && info.map_flags == 0) ||
          (info.max_entries == switchboardDevelopmentWhiteholeMapEntries && info.map_flags == BPF_F_NO_PREALLOC));
}

static inline bool switchboardPinnedWormholeFlowMapsCompatible(uint32_t ifindex)
{
  if (ifindex == 0)
  {
    return false;
  }
  String establishedPath = {};
  String pendingPath = {};
  switchboardWormholeFlowPinPath(establishedPath, ifindex);
  switchboardWormholePendingFlowPinPath(pendingPath, ifindex);
  int establishedFD = bpf_obj_get(establishedPath.c_str());
  int pendingFD = bpf_obj_get(pendingPath.c_str());
  bool compatible = switchboardWormholeEstablishedFlowMapCompatibleFD(establishedFD) &&
                    switchboardWormholePendingFlowMapCompatibleFD(pendingFD);
  if (establishedFD >= 0)
  {
    ::close(establishedFD);
  }
  if (pendingFD >= 0)
  {
    ::close(pendingFD);
  }
  return compatible;
}

template <typename Program>
static inline bool switchboardProgramHasCompatibleWormholeFlowMaps(Program *program)
{
  bool established = false;
  bool pending = false;
  if (program)
  {
    program->openMap("wh_flows"_ctv, [&](int mapFD) -> void {
      established = switchboardWormholeEstablishedFlowMapCompatibleFD(mapFD);
    });
    program->openMap("wh_pending"_ctv, [&](int mapFD) -> void {
      pending = switchboardWormholePendingFlowMapCompatibleFD(mapFD);
    });
  }
  return established && pending;
}

template <typename Program>
static inline bool switchboardCleanupExpiredWormholeFlowMap(Program *program,
                                                             const char *mapName,
                                                             bool (*compatible)(int),
                                                             uint64_t reclaimBeforeNs,
                                                             SwitchboardWormholeFlowMapGCCursor& cursor,
                                                             uint32_t& deleted)
{
  bool cleaned = false;
  switchboardOpenVerifiedWormholeGCMap(program, String(mapName), compatible, [&](int mapFD, bool changed) -> void {
    if (changed) cursor = {};
    if (mapFD < 0)
    {
      return;
    }

    static thread_local std::array<switchboard_wormhole_flow_key, WORMHOLE_FLOW_GC_BATCH_SIZE> keys = {};
    static thread_local std::array<switchboard_wormhole_flow, WORMHOLE_FLOW_GC_BATCH_SIZE> values = {};
    switchboard_wormhole_flow_key nextBatch = {};
    __u32 count = WORMHOLE_FLOW_GC_BATCH_SIZE;
    errno = 0;
    int result = bpf_map_lookup_batch(mapFD,
                                      cursor.active ? &cursor.batch : nullptr,
                                      &nextBatch,
                                      keys.data(),
                                      values.data(),
                                      &count,
                                      nullptr);
    int lookupErrno = errno;
    // Packet paths never replace an expired key. Physical deletion trails the
    // logical deadline by a full non-sleeping BPF execution grace, then re-reads
    // under the single-sweeper lock so a completed pre-deadline refresh wins.
    if (result != 0 && lookupErrno != ENOENT)
    {
      if (cursor.deferredExpired)
      {
        switchboard_wormhole_flow current = {};
        if (bpf_map_lookup_elem(mapFD, &cursor.deferred, &current) == 0 && current.expiresAtNs <= reclaimBeforeNs)
        {
          deleted += bpf_map_delete_elem(mapFD, &cursor.deferred) == 0 ? 1u : 0u;
        }
      }
      cursor = {};
      basics_log("Switchboard %s batch gc failed errno=%d\n", mapName, lookupErrno);
      return;
    }

    if (cursor.deferredExpired)
    {
      switchboard_wormhole_flow current = {};
      if (bpf_map_lookup_elem(mapFD, &cursor.deferred, &current) == 0 && current.expiresAtNs <= reclaimBeforeNs)
      {
        deleted += bpf_map_delete_elem(mapFD, &cursor.deferred) == 0 ? 1u : 0u;
      }
    }
    cursor.deferredExpired = false;

    const bool more = result == 0 && count != 0;
    for (__u32 index = 0; index < count; ++index)
    {
      if (values[index].expiresAtNs > reclaimBeforeNs)
      {
        continue;
      }

      if (more && index + 1 == count)
      {
        cursor.deferred = keys[index];
        cursor.deferredExpired = true;
      }
      else
      {
        switchboard_wormhole_flow current = {};
        if (bpf_map_lookup_elem(mapFD, &keys[index], &current) == 0 && current.expiresAtNs <= reclaimBeforeNs)
        {
          deleted += bpf_map_delete_elem(mapFD, &keys[index]) == 0 ? 1u : 0u;
        }
      }
    }

    cursor.active = more;
    if (more)
    {
      cursor.batch = nextBatch;
    }
    cleaned = true;
  });
  return cleaned;
}

template <typename Program>
static inline bool switchboardCleanupExpiredWormholeFlows(Program *program,
                                                          uint64_t nowNs,
                                                          SwitchboardWormholeFlowGCCursor& cursor,
                                                          uint32_t *deletedCount = nullptr)
{
  if (program == nullptr || nowNs == 0)
  {
    return false;
  }

  // Conditional hash deletion is unavailable. One process-wide sweeper avoids
  // an ABA where a second cursor could delete a live owner reinserted by BPF.
  static std::mutex sweepMutex;
  const std::lock_guard<std::mutex> sweepGuard(sweepMutex);
  const uint64_t reclaimBeforeNs = nowNs > WORMHOLE_FLOW_RECLAIM_GRACE_NS
                                       ? nowNs - WORMHOLE_FLOW_RECLAIM_GRACE_NS
                                       : 0;

  uint32_t deleted = 0;
  bool establishedCleaned = switchboardCleanupExpiredWormholeFlowMap(program,
                                                                      "wh_flows",
                                                                      switchboardWormholeEstablishedFlowMapCompatibleFD,
                                                                      reclaimBeforeNs,
                                                                      cursor.established,
                                                                      deleted);
  bool pendingCleaned = switchboardCleanupExpiredWormholeFlowMap(program,
                                                                  "wh_pending",
                                                                  switchboardWormholePendingFlowMapCompatibleFD,
                                                                  reclaimBeforeNs,
                                                                  cursor.pending,
                                                                  deleted);

  if (deletedCount)
  {
    *deletedCount = deleted;
  }
  return establishedCleaned && pendingCleaned;
}

template <typename Program>
static inline bool switchboardPinProgramMap(Program *program, uint32_t ifindex, const char *mapName, void (*pinPath)(String&, uint32_t))
{
  if (program == nullptr || ifindex == 0)
  {
    return false;
  }

  bool pinned = false;
  String path = {};
  pinPath(path, ifindex);
  int existingFD = bpf_obj_get(path.c_str());
  uint32_t existingID = switchboardKernelMapID(existingFD);

  program->openMap(String(mapName), [&](int map_fd) -> void {
    if (map_fd < 0)
    {
      basics_log("Switchboard missing %s map for pin ifidx=%u\n", mapName, ifindex);
      return;
    }

    if (existingID != 0 && existingID == switchboardKernelMapID(map_fd))
    {
      pinned = true;
      return;
    }
    (void)unlink(path.c_str());
    int result = bpf_obj_pin(map_fd, path.c_str());
    pinned = (result == 0);
    if (result != 0)
    {
      basics_log("Switchboard %s pin failed ifidx=%u path=%s errno=%d\n",
                 mapName,
                 ifindex,
                 path.c_str(),
                 errno);
    }
  });

  if (existingFD >= 0)
  {
    ::close(existingFD);
  }

  return pinned;
}

// A second host interface may share a program but must never create a second
// authority map set. Alias only an already-pinned source map; an existing
// destination pin is acceptable solely when it names that exact map.
static inline bool switchboardAliasPinnedProgramMap(uint32_t sourceIfindex, uint32_t destinationIfindex,
                                                     void (*pinPath)(String&, uint32_t))
{
  if (sourceIfindex == 0 || destinationIfindex == 0 || sourceIfindex == destinationIfindex) return false;
  String sourcePath = {}, destinationPath = {};
  pinPath(sourcePath, sourceIfindex);
  pinPath(destinationPath, destinationIfindex);
  int sourceFD = bpf_obj_get(sourcePath.c_str());
  if (sourceFD < 0) return false;
  const uint32_t sourceID = switchboardKernelMapID(sourceFD);
  int destinationFD = bpf_obj_get(destinationPath.c_str());
  const uint32_t destinationID = switchboardKernelMapID(destinationFD);
  const bool matched = sourceID != 0 &&
      ((destinationFD >= 0 && destinationID == sourceID) ||
       (destinationFD < 0 && errno == ENOENT && bpf_obj_pin(sourceFD, destinationPath.c_str()) == 0));
  if (destinationFD >= 0) ::close(destinationFD);
  ::close(sourceFD);
  return matched;
}

static inline bool switchboardReusePinnedProgramMap(struct bpf_object *obj, uint32_t ifindex, const char *mapName, void (*pinPath)(String&, uint32_t), Vector<int>& inner_map_fds,
                                                    bool (*compatible)(int) = nullptr)
{
  if (obj == nullptr || ifindex == 0)
  {
    return false;
  }

  String path = {};
  pinPath(path, ifindex);

  int pinnedMapFD = bpf_obj_get(path.c_str());
  if (pinnedMapFD < 0)
  {
    basics_log("Switchboard %s pinned map open failed ifidx=%u path=%s errno=%d\n",
               mapName,
               ifindex,
               path.c_str(),
               errno);
    return false;
  }

  struct bpf_map *map = bpf_object__find_map_by_name(obj, mapName);
  if (map == nullptr)
  {
    basics_log("Switchboard %s map missing while reusing pinned fd ifidx=%u\n", mapName, ifindex);
    ::close(pinnedMapFD);
    return false;
  }

  if ((compatible && !compatible(pinnedMapFD)) || bpf_map__reuse_fd(map, pinnedMapFD) != 0)
  {
    basics_log("Switchboard %s map reuse failed ifidx=%u fd=%d errno=%d\n",
               mapName,
               ifindex,
               pinnedMapFD,
               errno);
    ::close(pinnedMapFD);
    return false;
  }

  inner_map_fds.push_back(pinnedMapFD);
  return true;
}

template <typename Program>
static inline bool switchboardProgramUsesPinnedMap(Program *program,
                                                   uint32_t ifindex,
                                                   const char *mapName,
                                                   void (*pinPath)(String&, uint32_t))
{
  if (program == nullptr || ifindex == 0)
  {
    return false;
  }

  String path = {};
  pinPath(path, ifindex);
  int pinnedFD = bpf_obj_get(path.c_str());
  uint32_t pinnedID = switchboardKernelMapID(pinnedFD);
  uint32_t programID = 0;
  program->openMap(String(mapName), [&](int mapFD) -> void {
    programID = switchboardKernelMapID(mapFD);
  });
  if (pinnedFD >= 0)
  {
    ::close(pinnedFD);
  }
  return pinnedID != 0 && pinnedID == programID;
}

template <typename Program>
static inline bool switchboardPinSharedMap(Program *program, uint32_t ifindex,
                                            const char *name, void (*pinPath)(String&, uint32_t))
{
  if (program == nullptr || ifindex == 0) return false;
  String path = {};
  pinPath(path, ifindex);
  int existingFD = bpf_obj_get(path.c_str());
  if (existingFD >= 0) {
    ::close(existingFD);
    return switchboardProgramUsesPinnedMap(program, ifindex, name, pinPath);
  }
  if (errno != ENOENT) return false;
  bool pinned = false;
  program->openMap(String(name), [&](int mapFD) -> void {
    if (mapFD >= 0) pinned = bpf_obj_pin(mapFD, path.c_str()) == 0;
  });
  return pinned;
}

template <typename Program>
static inline bool switchboardPinWhiteholeReplyFlowMap(Program *program, uint32_t ifindex)
{
  return switchboardPinSharedMap(program, ifindex, "white_replies", switchboardWhiteholeReplyFlowPinPath);
}

template <typename Program>
static inline bool switchboardProgramUsesPinnedWhiteholeReplyFlowMap(Program *program, uint32_t ifindex)
{
  return switchboardProgramUsesPinnedMap(program, ifindex, "white_replies", switchboardWhiteholeReplyFlowPinPath);
}

static inline bool switchboardReusePinnedWhiteholeReplyFlowMap(struct bpf_object *obj, uint32_t ifindex, Vector<int>& inner_map_fds)
{
  return switchboardReusePinnedProgramMap(obj, ifindex, "white_replies", switchboardWhiteholeReplyFlowPinPath, inner_map_fds);
}

template <typename Program>
static inline bool switchboardProgramUsesPinnedWormholeTargets(Program *program, uint32_t ifindex)
{
  // Reopening ct_ingress exposes only the maps the kernel retained. It
  // classifies private flows but never selects a public portal.
  if (!program || !ifindex) return false;
  if constexpr (requires { program->prog; })
  {
    const char *name = program->prog ? bpf_program__name(program->prog) : nullptr;
    if (name && std::strcmp(name, "ct_ingress") == 0) return true;
  }
  return switchboardProgramUsesPinnedMap(program, ifindex, "wh_targets", switchboardWormholeTargetPinPath);
}

template <typename Program>
static inline bool switchboardProgramUsesPinnedWormholeFlowMaps(Program *program, uint32_t ifindex)
{
  return switchboardProgramHasCompatibleWormholeFlowMaps(program) &&
         switchboardProgramUsesPinnedWormholeTargets(program, ifindex) &&
         switchboardProgramUsesPinnedMap(program, ifindex, "wh_flows", switchboardWormholeFlowPinPath) &&
         switchboardProgramUsesPinnedMap(program, ifindex, "wh_pending", switchboardWormholePendingFlowPinPath);
}

template <typename Program>
static inline bool switchboardPinWormholeFlowMaps(Program *program, uint32_t ifindex)
{
  if (!switchboardProgramHasCompatibleWormholeFlowMaps(program)) return false;
  bool compatible = false;
  program->openMap("wh_targets"_ctv, [&](int fd) { compatible = switchboardWormholeTargetMapCompatibleFD(fd); });
  return compatible &&
         switchboardPinSharedMap(program, ifindex, "wh_targets", switchboardWormholeTargetPinPath) &&
         switchboardPinProgramMap(program, ifindex, "wh_flows", switchboardWormholeFlowPinPath) &&
         switchboardPinProgramMap(program, ifindex, "wh_pending", switchboardWormholePendingFlowPinPath);
}

static inline bool switchboardAliasPinnedWormholeFlowMaps(uint32_t sourceIfindex, uint32_t destinationIfindex)
{
  return switchboardAliasPinnedProgramMap(sourceIfindex, destinationIfindex, switchboardWormholeTargetPinPath) &&
         switchboardAliasPinnedProgramMap(sourceIfindex, destinationIfindex, switchboardWormholeFlowPinPath) &&
         switchboardAliasPinnedProgramMap(sourceIfindex, destinationIfindex, switchboardWormholePendingFlowPinPath);
}

static inline bool switchboardReusePinnedWormholeFlowMaps(struct bpf_object *obj, uint32_t ifindex, Vector<int>& inner_map_fds)
{
  if (switchboardPinnedWormholeFlowMapsCompatible(ifindex) == false)
  {
    return false;
  }
  return switchboardReusePinnedProgramMap(obj, ifindex, "wh_targets", switchboardWormholeTargetPinPath, inner_map_fds,
                                           switchboardWormholeTargetMapCompatibleFD) &&
         switchboardReusePinnedProgramMap(obj, ifindex, "wh_flows", switchboardWormholeFlowPinPath, inner_map_fds) &&
         switchboardReusePinnedProgramMap(obj, ifindex, "wh_pending", switchboardWormholePendingFlowPinPath, inner_map_fds);
}
