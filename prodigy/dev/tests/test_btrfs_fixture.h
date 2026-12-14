#pragma once

#include "test_host_path_guard.h"
#include <fcntl.h>
#include <linux/btrfs.h>
#include <linux/loop.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

// Quota operations affect the whole filesystem. Check the backing image
// even for the child-subvolume layout of the containers fixture.
static inline int prodigyTestOpenBtrfsFixture(const std::filesystem::path& root)
{
  std::error_code error;
  const auto mount = prodigyTestBtrfsMount(root);
  if (mount.empty() || std::filesystem::canonical(root, error) != root || error ||
      !std::filesystem::is_empty(root, error) || error) return -1;
  struct stat image = {};
  if (lstat((mount.parent_path() / "fixture.btrfs").c_str(), &image) ||
      !S_ISREG(image.st_mode) || image.st_uid != geteuid() || image.st_nlink != 1) return -1;
  const int fd = open(root.c_str(), O_DIRECTORY | O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) return -1;
  struct btrfs_ioctl_dev_info_args device = {};
  device.devid = 1;
  const int loop = ioctl(fd, BTRFS_IOC_DEV_INFO, &device) == 0
                       ? open(reinterpret_cast<const char *>(device.path), O_RDONLY | O_CLOEXEC | O_NOFOLLOW)
                       : -1;
  struct loop_info64 backing = {};
  const bool owned = loop >= 0 && ioctl(loop, LOOP_GET_STATUS64, &backing) == 0 &&
                     backing.lo_device == image.st_dev && backing.lo_inode == image.st_ino;
  if (loop >= 0) close(loop);
  if (owned) return fd;
  close(fd);
  return -1;
}
