#pragma once

#include <cerrno>
#include <charconv>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>

#include <networking/includes.h>

// First-boot inputs carry bootstrap SSH keys and cluster authority. They are
// accepted only from private files: process arguments are readable by every
// local user through /proc/<pid>/cmdline.

class ProdigyStartupArguments {
public:

  bool haveNetdev = false;
  String netdev;
  String bootJSONPath;
  String transportTLSJSONPath;
  bool persistOnly = false;
  bool printBootState = false;
  bool resetBrainSnapshot = false;
  uint32_t authorityCommitTimeoutMs = 0;
};

// Arguments that the runtime itself consumes later (for example --isolated)
// are left for Prodigy::prepare.
static inline bool prodigyParseStartupArguments(int argc, char *argv[], ProdigyStartupArguments& arguments, String& failure)
{
  arguments = {};
  failure.clear();

  constexpr std::string_view timeoutOption = "--authority-commit-timeout-ms";
  for (int i = 1; i < argc; ++i)
  {
    const char *arg = argv[i];

    if (std::strncmp(arg, "--netdev=", 9) == 0)
    {
      arguments.haveNetdev = true;
      arguments.netdev.assign(arg + 9);
    }
    else if (std::strcmp(arg, "--boot-json") == 0 || std::strncmp(arg, "--boot-json=", 12) == 0)
    {
      failure.assign("--boot-json is not accepted because process arguments are visible to every local user; use --boot-json-path with a private file"_ctv);
      return false;
    }
    else if (std::strncmp(arg, "--boot-json-path=", 17) == 0)
    {
      arguments.bootJSONPath.assign(arg + 17);
    }
    else if (std::strcmp(arg, "--persist-only") == 0)
    {
      arguments.persistOnly = true;
    }
    else if (std::strncmp(arg, "--transport-tls-json-path=", 26) == 0)
    {
      arguments.transportTLSJSONPath.assign(arg + 26);
    }
    else if (std::strcmp(arg, "--reset-brain-snapshot") == 0)
    {
      arguments.resetBrainSnapshot = true;
    }
    else if (std::strcmp(arg, "--print-boot-state") == 0)
    {
      arguments.printBootState = true;
    }
    else if (std::string_view value(arg); value.starts_with(timeoutOption))
    {
      if (arguments.authorityCommitTimeoutMs != 0)
      {
        failure.assign("--authority-commit-timeout-ms may only be specified once"_ctv);
        return false;
      }
      value.remove_prefix(timeoutOption.size());
      if (!value.starts_with('='))
      {
        failure.assign("expected --authority-commit-timeout-ms=<milliseconds>"_ctv);
        return false;
      }
      value.remove_prefix(1);
      uint32_t timeout = 0;
      const auto end = value.data() + value.size();
      const auto parsed = std::from_chars(value.data(), end, timeout);
      if (parsed.ec != std::errc{} || parsed.ptr != end || timeout == 0)
      {
        failure.assign("--authority-commit-timeout-ms requires a decimal value from 1 to 4294967295"_ctv);
        return false;
      }
      arguments.authorityCommitTimeoutMs = timeout;
    }
  }

  if (arguments.authorityCommitTimeoutMs != 0 &&
      (arguments.persistOnly || arguments.printBootState || arguments.resetBrainSnapshot))
  {
    failure.assign("--authority-commit-timeout-ms conflicts with --persist-only, --print-boot-state and --reset-brain-snapshot"_ctv);
    return false;
  }

  return true;
}

constexpr uint64_t prodigyPrivateInputFileMaximumBytes = 1024ULL * 1024ULL;

// Reads a boot or transport TLS input. The file must be a regular file (never
// a symlink, FIFO, or device) owned by this user that no other user can
// rewrite, and no larger than 1 MiB.
static inline bool prodigyReadPrivateInputFile(const String& path, String& content, String& failure)
{
  content.clear();
  failure.clear();

  String pathText = {};
  pathText.assign(path);
  int fd = ::open(pathText.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY);
  if (fd < 0)
  {
    failure.snprintf<"failed to open {} errno={itoa}"_ctv>(path, uint64_t(errno));
    return false;
  }

  struct stat status = {};
  if (::fstat(fd, &status) != 0)
  {
    failure.snprintf<"failed to inspect {} errno={itoa}"_ctv>(path, uint64_t(errno));
    ::close(fd);
    return false;
  }

  if (S_ISREG(status.st_mode) == false)
  {
    failure.snprintf<"{} must be a regular file"_ctv>(path);
    ::close(fd);
    return false;
  }

  if (status.st_uid != ::geteuid())
  {
    failure.snprintf<"{} must be owned by the current user"_ctv>(path);
    ::close(fd);
    return false;
  }

  if ((status.st_mode & (S_IWGRP | S_IWOTH)) != 0)
  {
    failure.snprintf<"{} must not be group or world writable"_ctv>(path);
    ::close(fd);
    return false;
  }

  if (status.st_size < 0 || uint64_t(status.st_size) > prodigyPrivateInputFileMaximumBytes)
  {
    failure.snprintf<"{} exceeds the 1 MiB input limit"_ctv>(path);
    ::close(fd);
    return false;
  }

  char buffer[4096] = {};
  for (;;)
  {
    ssize_t readBytes = ::read(fd, buffer, sizeof(buffer));
    if (readBytes < 0 && errno == EINTR)
    {
      continue;
    }
    if (readBytes < 0)
    {
      failure.snprintf<"failed to read {} errno={itoa}"_ctv>(path, uint64_t(errno));
      ::close(fd);
      content.clear();
      return false;
    }
    if (readBytes == 0)
    {
      break;
    }
    // The file may grow after fstat; the limit applies to what is read.
    if (content.size() + uint64_t(readBytes) > prodigyPrivateInputFileMaximumBytes)
    {
      failure.snprintf<"{} exceeds the 1 MiB input limit"_ctv>(path);
      ::close(fd);
      content.clear();
      return false;
    }
    content.append(reinterpret_cast<const uint8_t *>(buffer), uint64_t(readBytes));
  }

  ::close(fd);
  return true;
}
