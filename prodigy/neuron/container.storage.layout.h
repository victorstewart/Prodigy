#pragma once

#include <algorithm>
#include <cstdint>
#include <cstring>

#include <prodigy/container.store.root.h>
#include <prodigy/machine.hardware.types.h>

// Every image grant stays physically backed. Capacity covers all grants, and
// free space covers every unused byte of the existing grants plus the next
// one, less what that candidate already wrote when it is rechecked before
// publication. Nothing is withheld by size or role.
static inline bool prodigyArtifactReceiveFits(uint64_t raw, uint64_t free, uint64_t committed,
                                             uint64_t unused, uint64_t next, uint64_t written = 0)
{
  return next && written <= next && unused <= committed && committed <= raw && raw - committed >= next &&
         free >= unused && free - unused >= next - written;
}

class ProdigyContainerStorageDevicePlan {
public:

  String mountPath;
  String backingFilePath;
  uint64_t sizeMB = 0;
};

static inline bool prodigyContainerStorageMountPathIsReserved(const String& mountPath)
{
  if (mountPath.size() == 0 || mountPath.equal("/"_ctv) || mountPath.equal("/boot"_ctv) ||
      mountPath.equal("/boot/efi"_ctv) || mountPath.equal("/efi"_ctv))
  {
    return true;
  }

  const String containersPrefix = String(ContainerStoreRoot::productionContainers);
  size_t prefixLength = containersPrefix.size();
  if (mountPath.size() >= prefixLength && memcmp(mountPath.data(), containersPrefix.data(), prefixLength) == 0)
  {
    if (mountPath.size() == prefixLength || mountPath[prefixLength] == '/')
    {
      return true;
    }
  }

  return false;
}

static inline void prodigyCollectUniqueContainerStorageMountPaths(const Vector<MachineDiskHardwareProfile>& disks, Vector<String>& mountPaths)
{
  mountPaths.clear();

  for (const MachineDiskHardwareProfile& disk : disks)
  {
    if (prodigyContainerStorageMountPathIsReserved(disk.mountPath))
    {
      continue;
    }

    bool duplicate = false;
    for (const String& existing : mountPaths)
    {
      if (existing.equals(disk.mountPath))
      {
        duplicate = true;
        break;
      }
    }

    if (duplicate == false)
    {
      mountPaths.push_back(disk.mountPath);
    }
  }

  std::sort(mountPaths.begin(), mountPaths.end(), [](const String& lhs, const String& rhs) -> bool {
    size_t common = std::min(lhs.size(), rhs.size());
    int cmp = memcmp(lhs.data(), rhs.data(), common);
    if (cmp != 0)
    {
      return cmp < 0;
    }

    return lhs.size() < rhs.size();
  });
}

// Devices for a grant: each carries at least the loop minimum of the
// grant's backing, so a grant at or below the minimum gets exactly one.
static inline uint32_t prodigySelectContainerStorageDeviceCount(uint32_t targetStorageMB, uint32_t availableMountCount)
{
  if (targetStorageMB == 0 || availableMountCount == 0)
  {
    return 0;
  }

  uint32_t maxDevicesByMinimumSize = prodigyContainerStorageBackingMB(targetStorageMB) / prodigyContainerStorageLoopMinimumDeviceMB;
  return std::min(availableMountCount, maxDevicesByMinimumSize);
}

static inline bool prodigySplitContainerStorageAcrossDevices(uint32_t targetStorageMB, uint32_t deviceCount, Vector<uint64_t>& perDeviceMB)
{
  perDeviceMB.clear();

  if (targetStorageMB == 0 || deviceCount == 0)
  {
    return false;
  }

  perDeviceMB.reserve(deviceCount);

  uint64_t base = targetStorageMB / deviceCount;
  uint32_t remainder = targetStorageMB % deviceCount;

  for (uint32_t index = 0; index < deviceCount; ++index)
  {
    uint64_t sizeMB = base;
    if (index < remainder)
    {
      sizeMB += 1;
    }

    perDeviceMB.push_back(sizeMB);
  }

  return true;
}

// Per-device loop sizes for a grant: its backing, split as evenly as
// possible with the first devices taking one extra MiB.
static inline bool prodigySplitContainerStorageBacking(uint32_t targetStorageMB, uint32_t deviceCount, Vector<uint64_t>& perDeviceMB)
{
  return prodigySplitContainerStorageAcrossDevices(prodigyContainerStorageBackingMB(targetStorageMB), deviceCount, perDeviceMB);
}

static inline void prodigyContainerStorageRootPathForName(const String& containerName, String& path)
{
  (void)ContainerStoreRoot::storageEntry(containerName, path, "storage root");
}

static inline void prodigyContainerStoragePayloadPathForName(const String& containerName, String& path)
{
  (void)ContainerStoreRoot::storageEntry(containerName, path, "storage payload", "/data");
}

static inline void prodigyContainerStorageBackingFilePathForMount(const String& mountPath, const String& containerName, String& path)
{
  path.snprintf<"{}/.prodigy/container-storage/{}.btrfs.loop"_ctv>(mountPath, containerName);
}

static inline void prodigyBuildContainerStorageDevicePlan(const Vector<String>& mountPaths, const String& containerName, uint32_t targetStorageMB, Vector<ProdigyContainerStorageDevicePlan>& devices)
{
  devices.clear();

  uint32_t deviceCount = prodigySelectContainerStorageDeviceCount(targetStorageMB, uint32_t(mountPaths.size()));
  if (deviceCount == 0)
  {
    return;
  }

  Vector<uint64_t> perDeviceMB;
  if (prodigySplitContainerStorageBacking(targetStorageMB, deviceCount, perDeviceMB) == false)
  {
    return;
  }

  devices.reserve(deviceCount);

  for (uint32_t index = 0; index < deviceCount; ++index)
  {
    ProdigyContainerStorageDevicePlan plan = {};
    plan.mountPath = mountPaths[index];
    prodigyContainerStorageBackingFilePathForMount(plan.mountPath, containerName, plan.backingFilePath);
    plan.sizeMB = perDeviceMB[index];
    devices.push_back(std::move(plan));
  }
}
