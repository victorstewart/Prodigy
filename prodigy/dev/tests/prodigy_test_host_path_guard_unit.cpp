// Simulated inputs only. Never open the machine's marker or cgroup tree.
#include "test_host_path_guard.h"
#include <cstdio>

int main()
{
  int failures = 0;
  auto expect = [&](bool ok, const char *name) {
    if (!ok) std::fprintf(stderr, "FAIL: %s\n", name);
    failures += !ok;
  };

  expect(!prodigyTestPrivateNamespace(0, 4026532980ULL), "missing user namespace");
  expect(!prodigyTestPrivateNamespace(4026531837ULL, 4026531832ULL), "initial mount on guest kernel");
  expect(!prodigyTestPrivateNamespace(4026531837ULL, 4026531841ULL), "older initial mount");
  expect(prodigyTestPrivateNamespace(4026531837ULL, 4026532980ULL), "private mount");
  expect(prodigyTestPrivateNamespace(4026532981ULL, 4026531832ULL), "private user");

  expect(!prodigyTestCgroupAllowed(false, true, true, false, true), "initial namespaces");
  expect(!prodigyTestCgroupAllowed(true, false, false, true, false), "wrong filesystem");
  expect(!prodigyTestCgroupAllowed(true, true, false, false, false), "scope name alone");
  expect(!prodigyTestCgroupAllowed(true, true, true, true, false), "delegation cannot cover root");
  expect(prodigyTestCgroupAllowed(true, true, false, true, false), "delegated scope");
  expect(prodigyTestCgroupAllowed(true, true, true, false, true), "disposable guest");

  struct stat metadata = {};
  metadata.st_mode = S_IFREG | 0644;
  const char marker[] = "prodigy-disposable-linux-v1\n";
  auto valid = [&]() { return prodigyTestValidMarker(&metadata, marker, sizeof(marker) - 1); };
  expect(valid(), "root-owned marker");
  expect(!prodigyTestValidMarker(&metadata, marker, sizeof(marker)), "trailing garbage");
  metadata.st_uid = 42;
  expect(!valid(), "wrong marker owner");
  metadata.st_uid = 0;
  metadata.st_mode |= S_IWGRP;
  expect(!valid(), "writable marker");
  metadata.st_mode = S_IFLNK | 0600;
  expect(!valid(), "marker symlink");

  auto mountinfo = [](const char *text, const char *path, int initial) {
    char line[512];
    std::snprintf(line, sizeof(line), "%s", text);
    int privateTmpfs = initial;
    prodigyTestMountinfoLine(line, path, &privateTmpfs);
    return privateTmpfs;
  };
  expect(mountinfo("812 700 0:91 / /containers rw,relatime - tmpfs tmpfs rw\n", "/containers", 0),
         "private tmpfs over the store");
  expect(!mountinfo("812 700 0:91 / /containers rw,relatime shared:4 - tmpfs tmpfs rw\n", "/containers", 0),
         "shared tmpfs propagates to the host");
  expect(!mountinfo("812 700 0:91 / /containers rw master:2 shared:9 - tmpfs tmpfs rw\n", "/containers", 0),
         "shared after a master tag");
  expect(!mountinfo("812 700 8:2 / /containers rw,relatime - btrfs /dev/sda2 rw\n", "/containers", 0),
         "host Btrfs is not a private root");
  expect(!mountinfo("812 700 8:2 / /containers rw,relatime - btrfs /dev/sda2 rw\n", "/containers", 1),
         "a later host mount hides an earlier tmpfs");
  expect(mountinfo("812 700 0:91 / /containers/x rw - tmpfs tmpfs rw\n", "/containers", 1),
         "another mount point leaves the answer alone");
  expect(!mountinfo("812 700 0:91 / /containers rw", "/containers", 0), "truncated line");
  expect(prodigyTestHostPathAllowed(0, 0, 0), "absent path holds no host data");
  expect(!prodigyTestHostPathAllowed(1, 0, 0), "existing host path without proof");
  expect(prodigyTestHostPathAllowed(1, 1, 0), "redirected container store");
  expect(prodigyTestHostPathAllowed(1, 0, 1), "private tmpfs root");

  for (const auto *path : {"/", "/containers", "/containers/child", "/run", "/run/prodigy", "/sys/fs/cgroup/job", "relative"})
    expect(!prodigyTestPrivateScratchParent(path), path);
  expect(prodigyTestPrivateScratchParent("/containers-other"), "component boundary");
  expect(prodigyTestPrivateScratchParent("/tmp/run"), "private scratch");
  expect(prodigyTestBtrfsMount("/").empty(), "host root is not a fixture");
  expect(prodigyTestBtrfsMount("/containers/mount").empty(), "production store is not scratch");
  expect(prodigyTestBtrfsMount("/tmp/job/mount") == "/tmp/job/mount", "image root");
  expect(prodigyTestBtrfsMount("/tmp/job/mount/machine") == "/tmp/job/mount", "machine subvolume");
  return failures != 0;
}
