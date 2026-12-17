#pragma once

#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static inline int prodigyTestPrivateNamespace(ino_t user, ino_t mount)
{
  // The initial mount inode differs between kernels. Fail closed
  // throughout the observed range, including 4026531832 and 4026531841.
  const ino_t lastInitial = 4026531841ULL;
  return user && mount && (user > lastInitial || mount > lastInitial);
}

// The caller supplies the path it obtained from /proc/self/cgroup, or the
// hierarchy root for a partition test. A delegation never covers the latter.
static inline int prodigyTestCgroupAllowed(int privateNamespace, int cgroup2, int hierarchyRoot,
                                          int delegated, int disposable)
{
  return privateNamespace && cgroup2 && (disposable || (!hierarchyRoot && delegated));
}

// Reads one /proc/self/mountinfo line (modified in place). When its mount
// point is exactly path, sets *privateTmpfs to whether it is a tmpfs with no
// shared: peer group, so nothing written below it reaches the host's mounts.
// Format: id parent major:minor root mountpoint options [optional...] - fstype ...
static inline void prodigyTestMountinfoLine(char *line, const char *path, int *privateTmpfs)
{
  char *save = NULL;
  char *token = strtok_r(line, " \n", &save);
  for (int field = 1; token && field <= 4; ++field) token = strtok_r(NULL, " \n", &save);
  if (token == NULL || strcmp(token, path) != 0) return;
  (void)strtok_r(NULL, " \n", &save); // mount options
  int shared = 0;
  const char *fstype = NULL;
  while ((token = strtok_r(NULL, " \n", &save)))
  {
    if (strcmp(token, "-") == 0) { fstype = strtok_r(NULL, " \n", &save); break; }
    if (strncmp(token, "shared:", 7) == 0) shared = 1;
  }
  *privateTmpfs = fstype && strcmp(fstype, "tmpfs") == 0 && !shared;
}

// A host path a root test may write needs no proof when it does not exist;
// otherwise the unit must redirect it or find a private tmpfs over it.
static inline int prodigyTestHostPathAllowed(int exists, int redirects, int privateTmpfs)
{
  return !exists || redirects || privateTmpfs;
}

static inline int prodigyTestValidMarker(const struct stat *metadata, const char *text, ssize_t length)
{
  const char expected[] = "prodigy-disposable-linux-v1";
  if (!S_ISREG(metadata->st_mode) || metadata->st_uid != 0 || (metadata->st_mode & (S_IWGRP | S_IWOTH)))
    return 0;
  if (length > 0 && text[length - 1] == '\n') --length;
  return length == (ssize_t)sizeof(expected) - 1 && memcmp(text, expected, sizeof(expected) - 1) == 0;
}

// The existing administrator-owned boundary marker, checked on the opened
// descriptor. An environment setting or a symlink cannot substitute for it.
static inline int verifiedDisposableLinuxMarker(void)
{
  const int fd = open("/run/prodigy-disposable-linux", O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
  if (fd < 0) return 0;
  struct stat metadata;
  char text[64];
  const int valid = fstat(fd, &metadata) == 0 && metadata.st_size > 0 && metadata.st_size < (off_t)sizeof(text) &&
                    read(fd, text, sizeof(text)) == metadata.st_size &&
                    prodigyTestValidMarker(&metadata, text, metadata.st_size);
  close(fd);
  return valid;
}

#ifdef __cplusplus
#include <filesystem>

// Check the resolved parent before making a scratch directory. A redirect
// into a fixed production tree, including through a symlink, is not isolation.
static inline bool prodigyTestPrivateScratchParent(const std::filesystem::path& parent)
{
  if (!parent.is_absolute() || parent == "/" || parent == "/run") return false;
  for (const auto *root : {"/containers", "/run/prodigy", "/sys/fs/cgroup"})
  {
    const auto relative = parent.lexically_relative(root);
    if (!relative.empty() && *relative.begin() != "..") return false;
  }
  return true;
}

// The Btrfs runner passes either its mount or the machine subvolume.
static inline std::filesystem::path prodigyTestBtrfsMount(const std::filesystem::path& root)
{
  const auto mount = root.filename() == "machine" ? root.parent_path() : root;
  if (mount.filename() != "mount" || !prodigyTestPrivateScratchParent(mount.parent_path())) return {};
  return mount;
}

extern "C"
#endif
void prodigyTestRequireCgroupBoundary(const char *path);
