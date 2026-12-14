#pragma once

// Test-only scratch directories. A test's scratch belongs under TMPDIR, which
// the test build points at its own build tree (prodigy/dev/CMakeLists.txt), so
// parallel tests never fill a small /tmp tmpfs. Each caller still creates its
// directory with mkdtemp and removes it when it finishes.

#include <cstdlib>
#include <filesystem>
#include <string>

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
