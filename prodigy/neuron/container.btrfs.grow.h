#pragma once

#include <cstdint>
#include <cstdio>
#include <linux/btrfs.h>
#include <span>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <vector>

struct ProdigyBtrfsGrowthTarget {
  const char *loopPath;
  uint64_t minimumBytes;
};

inline const char *prodigyContainerBtrfsMembersAt(int rootFD, std::span<struct btrfs_ioctl_dev_info_args> members)
{
  struct btrfs_ioctl_fs_info_args filesystem = {};
  // Neuron creates the loop filesystem and never replaces or adds member devices.
  if (members.empty() || ioctl(rootFD, BTRFS_IOC_FS_INFO, &filesystem) != 0 ||
      filesystem.num_devices != members.size() || filesystem.max_id != members.size())
    return "mounted Btrfs devices do not match the storage plan";

  for (size_t index = 0; index < members.size(); ++index)
  {
    members[index].devid = index + 1;
    if (ioctl(rootFD, BTRFS_IOC_DEV_INFO, &members[index]) != 0)
      return "could not read all mounted Btrfs devices";
  }

  return nullptr;
}

inline const char *prodigyGrowContainerBtrfsAt(int rootFD, std::span<const ProdigyBtrfsGrowthTarget> targets)
{
  std::vector<struct btrfs_ioctl_dev_info_args> members(targets.size());
  if (const char *failure = prodigyContainerBtrfsMembersAt(rootFD, members)) return failure;
  std::vector<size_t> targetMembers;
  for (const auto& target : targets)
  {
    struct stat loop = {};
    if (stat(target.loopPath, &loop) != 0 || S_ISBLK(loop.st_mode) == false)
      return "could not identify the loop device for Btrfs growth";
    size_t index = 0;
    for (; index < members.size(); ++index)
    {
      struct stat member = {};
      if (stat(reinterpret_cast<const char *>(members[index].path), &member) == 0 &&
          S_ISBLK(member.st_mode) && member.st_rdev == loop.st_rdev)
        break;
    }
    if (index == members.size()) return "loop device is absent from the mounted Btrfs filesystem";
    for (size_t matched : targetMembers)
      if (matched == index) return "the storage plan repeats a mounted Btrfs device";
    targetMembers.push_back(index);
  }

  for (size_t index = 0; index < targets.size(); ++index)
  {
    auto& member = members[targetMembers[index]];
    if (member.total_bytes >= targets[index].minimumBytes) continue;
    struct btrfs_ioctl_vol_args resize = {};
    snprintf(resize.name, sizeof(resize.name), "%llu:%llu",
             (unsigned long long)member.devid, (unsigned long long)targets[index].minimumBytes);
    if (ioctl(rootFD, BTRFS_IOC_RESIZE, &resize) != 0)
      return "could not grow the selected Btrfs device";
    if (ioctl(rootFD, BTRFS_IOC_DEV_INFO, &member) != 0 || member.total_bytes < targets[index].minimumBytes)
      return "Btrfs device did not reach the requested capacity";
  }
  return nullptr;
}
