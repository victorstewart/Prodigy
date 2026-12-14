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
