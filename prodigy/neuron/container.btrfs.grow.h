#pragma once

#include <cstdint>
#include <cstdio>
#include <cerrno>
#include <cstring>
#include <endian.h>
#include <linux/btrfs.h>
#include <linux/btrfs_tree.h>
#include <span>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <vector>

constexpr uint64_t prodigyRemoteContainerPoolDefaultBytes = 16ULL << 30;
constexpr uint64_t prodigyRemoteContainerPoolRootReserveBytes = 16ULL << 30;
constexpr char prodigyRemoteContainerPoolProtocol[] = "PRODIGY_ARTIFACT_POOL_VERIFIED_V1";

namespace ProdigyBtrfs {
inline bool poolTargetSupported(uint64_t bytes)
{
  return bytes >= prodigyRemoteContainerPoolDefaultBytes &&
         bytes <= uint64_t(INT64_MAX) - prodigyRemoteContainerPoolRootReserveBytes && !(bytes & ((1ULL << 20) - 1));
}

inline bool poolReservationFits(uint64_t target, uint64_t backed, uint64_t available)
{
  return poolTargetSupported(target) && backed <= target &&
         available >= target - backed + prodigyRemoteContainerPoolRootReserveBytes;
}

enum class QuotaMode { unknown, disabled, traditional, simple };

inline QuotaMode classifyQuotaMode(uint64_t statusFlags, uint64_t incompatFlags)
{
  const bool feature = incompatFlags & BTRFS_FEATURE_INCOMPAT_SIMPLE_QUOTA;
  if (feature && statusFlags == (BTRFS_QGROUP_STATUS_FLAG_ON | BTRFS_QGROUP_STATUS_FLAG_SIMPLE_MODE))
    return QuotaMode::simple;
  if (!feature && statusFlags == BTRFS_QGROUP_STATUS_FLAG_ON) return QuotaMode::traditional;
  return QuotaMode::unknown;
}

inline bool quotaKeyMatches(const struct btrfs_ioctl_search_header& item, uint32_t type, uint64_t id)
{
  return item.objectid == 0 && item.type == type && item.offset == id;
}

template <typename Item>
inline int readQuotaItem(int fd, uint32_t type, uint64_t id, Item& item)
{
  struct btrfs_ioctl_search_args search = {};
  search.key.tree_id = BTRFS_QUOTA_TREE_OBJECTID;
  search.key.min_type = search.key.max_type = type;
  search.key.min_offset = search.key.max_offset = id;
  search.key.max_transid = UINT64_MAX;
  search.key.nr_items = 1;
  if (ioctl(fd, BTRFS_IOC_TREE_SEARCH, &search) < 0) return errno;
  struct btrfs_ioctl_search_header header = {};
  memcpy(&header, search.buf, sizeof(header));
  if (search.key.nr_items != 1 || !quotaKeyMatches(header, type, id) ||
      header.len < sizeof(item) || header.len > sizeof(search.buf) - sizeof(header))
    return EIO;
  memcpy(&item, search.buf + sizeof(header), sizeof(item));
  return 0;
}

inline QuotaMode readQuotaMode(int fd)
{
  struct btrfs_ioctl_feature_flags features = {};
  if (ioctl(fd, BTRFS_IOC_GET_FEATURES, &features) < 0) return QuotaMode::unknown;
  struct btrfs_qgroup_status_item status = {};
  const int error = readQuotaItem(fd, BTRFS_QGROUP_STATUS_KEY, 0, status);
  // Only an absent quota tree is an invitation to enable. A missing
  // status item inside an existing tree is an inconsistent observation.
  if (error == ENOENT && !(features.incompat_flags & BTRFS_FEATURE_INCOMPAT_SIMPLE_QUOTA))
    return QuotaMode::disabled;
  if (error || le64toh(status.version) != BTRFS_QGROUP_STATUS_VERSION) return QuotaMode::unknown;
  return classifyQuotaMode(le64toh(status.flags), features.incompat_flags);
}

template <typename Read, typename Enable>
inline bool ensureSimpleQuotaMode(Read&& read, Enable&& enable)
{
  const QuotaMode mode = read();
  return mode == QuotaMode::simple ||
         (mode == QuotaMode::disabled && enable() && read() == QuotaMode::simple);
}

inline bool ensureSimpleQuotaMode(int fd)
{
  return ensureSimpleQuotaMode([&] { return readQuotaMode(fd); }, [&] {
    struct btrfs_ioctl_quota_ctl_args ctl = {};
    ctl.cmd = BTRFS_QUOTA_CTL_ENABLE_SIMPLE_QUOTA;
    return ioctl(fd, BTRFS_IOC_QUOTA_CTL, &ctl) == 0 && ioctl(fd, BTRFS_IOC_SYNC) == 0;
  });
}

inline bool simpleQuotaLimitMatches(uint64_t flags, uint64_t maxReferenced, uint64_t bytes)
{
  return bytes && (flags & BTRFS_QGROUP_LIMIT_MAX_RFER) && maxReferenced == bytes;
}

// Check the level-zero qgroup of this actual writable subvolume. A successful
// limit command by itself proves neither quota mode nor the selected owner.
// Only the dedicated managed loop opts into its top-level tree. All
// ordinary calls continue to require a real child subvolume.
inline bool enforceSimpleLimit(int fd, uint64_t bytes, bool apply, uint64_t requiredTree = 0)
{
  struct stat root = {};
  struct btrfs_ioctl_get_subvol_info_args info = {};
  uint64_t subvolumeFlags = 0;
  if (!bytes || fstat(fd, &root) != 0 || !S_ISDIR(root.st_mode) || root.st_ino != BTRFS_FIRST_FREE_OBJECTID ||
      ioctl(fd, BTRFS_IOC_GET_SUBVOL_INFO, &info) < 0 ||
      (requiredTree && info.treeid != requiredTree) ||
      (info.treeid < BTRFS_FIRST_FREE_OBJECTID && requiredTree != BTRFS_FS_TREE_OBJECTID) ||
      ioctl(fd, BTRFS_IOC_SUBVOL_GETFLAGS, &subvolumeFlags) < 0 || (subvolumeFlags & BTRFS_SUBVOL_RDONLY) ||
      readQuotaMode(fd) != QuotaMode::simple)
    return false;
  auto matches = [&] {
    struct btrfs_qgroup_limit_item limit = {};
    return !readQuotaItem(fd, BTRFS_QGROUP_LIMIT_KEY, info.treeid, limit) &&
           (!requiredTree || le64toh(limit.flags) == BTRFS_QGROUP_LIMIT_MAX_RFER) &&
           simpleQuotaLimitMatches(le64toh(limit.flags), le64toh(limit.max_rfer), bytes);
  };
  if (matches()) return true;
  if (!apply) return false;
  struct btrfs_ioctl_qgroup_limit_args limit = {};
  limit.qgroupid = info.treeid;
  limit.lim.flags = BTRFS_QGROUP_LIMIT_MAX_RFER;
  limit.lim.max_rfer = bytes;
  return ioctl(fd, BTRFS_IOC_QGROUP_LIMIT, &limit) == 0 && ioctl(fd, BTRFS_IOC_SYNC) == 0 &&
         readQuotaMode(fd) == QuotaMode::simple && matches();
}
} // namespace ProdigyBtrfs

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
