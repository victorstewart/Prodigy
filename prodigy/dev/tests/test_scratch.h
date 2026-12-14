#pragma once

// Test-only scratch directories. A test's scratch belongs under TMPDIR, which
// the test build points at its own build tree (prodigy/dev/CMakeLists.txt), so
// parallel tests never fill a small /tmp tmpfs. Each caller still creates its
// directory with mkdtemp and removes it when it finishes.

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <string_view>

#include <sys/un.h>

static inline std::string prodigyTestScratchTemplate(const char *name)
{
  const char *root = std::getenv("TMPDIR");
  std::string path = (root && root[0]) ? root : "/tmp";
  std::error_code error = {};
  std::filesystem::create_directories(path, error);
  if (path.back() != '/') path.push_back('/');
  path.append(name);
  return path;
}

// A Unix socket path longer than sockaddr_un::sun_path cannot be bound or
// connected. A test that puts one under a deep scratch root would otherwise see
// only the fallback it takes when the connect fails, so it stops here with the
// real cause.
static inline void prodigyTestRequireSocketPathFits(std::string_view path)
{
  if (path.size() < sizeof(sockaddr_un {}.sun_path)) return;
  std::fprintf(stderr, "FAIL: Unix socket path is %zu bytes; sun_path holds at most %zu: %.*s\n",
               path.size(), sizeof(sockaddr_un {}.sun_path) - 1, int(path.size()), path.data());
  std::exit(EXIT_FAILURE);
}
