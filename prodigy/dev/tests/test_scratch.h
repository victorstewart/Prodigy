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

#include <csignal>
#include <cstring>

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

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

// Scratch for a unit that writes a lot (gigabytes of fixture data). It lives
// in one directory per unit under TMPDIR, <TMPDIR>/<unit>.scratch, used only
// once claim() proves it is this user's own real directory, and held by an
// exclusive flock on that directory while the unit runs:
// - on normal exit the destructor removes the directory;
// - on SIGTERM, SIGINT or SIGHUP (what the reaping wrapper and ctest send) the
//   handler removes it with rm -rf from a forked child (fork, execv and
//   waitpid are async-signal-safe), then lets the signal take its default
//   action;
// - after SIGKILL nothing in the process runs, so the next run of the unit,
//   once it holds the lock, removes what the killed run left.
// A second live instance finds the lock held and refuses to start.
class ProdigyTestOwnedScratch
{
public:
  explicit ProdigyTestOwnedScratch(const char *unit)
  {
    // This scratch holds gigabytes, so it never falls back to a shared /tmp:
    // the caller (ctest, or whoever runs the unit by hand) names its own root.
    const char *configured = std::getenv("TMPDIR");
    if (configured == nullptr || configured[0] == '\0')
    {
      std::fprintf(stderr, "FAIL: %s writes large scratch; set TMPDIR to a directory you own\n", unit);
      std::exit(EXIT_FAILURE);
    }
    root_ = prodigyTestScratchTemplate(unit) + ".scratch";
    std::string failure;
    if (claim(root_, lock_, failure) == false)
    {
      std::fprintf(stderr, "FAIL: %s\n", failure.c_str());
      std::exit(EXIT_FAILURE);
    }
    // Proven ours and locked: whatever is inside was left by a killed run.
    std::error_code error = {};
    for (const auto& entry : std::filesystem::directory_iterator(root_, error))
    {
      if (entry.path().filename() == marker) continue;
      std::filesystem::remove_all(entry.path(), error);
      if (error) break;
    }
    if (error)
    {
      std::fprintf(stderr, "FAIL: cannot reclaim %s: %s\n", root_.c_str(), error.message().c_str());
      std::exit(EXIT_FAILURE);
    }
    if (root_.size() >= handlerRootSize)
    {
      std::fprintf(stderr, "FAIL: scratch path too long for the signal cleanup: %s\n", root_.c_str());
      std::exit(EXIT_FAILURE);
    }
    owner = ::getpid();
    std::memcpy(handlerRoot(), root_.c_str(), root_.size() + 1);
    struct sigaction action = {};
    action.sa_handler = &ProdigyTestOwnedScratch::onSignal;
    sigemptyset(&action.sa_mask);
    for (int signal : {SIGTERM, SIGINT, SIGHUP}) ::sigaction(signal, &action, nullptr);
  }

  // Creates the root, or accepts an existing one only when it is provably
  // this user's: a real directory (not a symlink), owned by geteuid(), with no
  // group or other write. It then holds the directory open (O_NOFOLLOW, same
  // device and inode as the lstat) and takes an exclusive flock on it. On any
  // failure nothing is deleted and fd stays -1. TMPDIR may be the
  // world-writable /tmp, so the name alone proves nothing.
  static bool claim(const std::string& root, int& fd, std::string& failure)
  {
    fd = -1;
    const bool created = ::mkdir(root.c_str(), 0700) == 0;
    if (!created && errno != EEXIST)
    {
      failure = "cannot create " + root + ": " + std::strerror(errno);
      return false;
    }
    struct stat named = {};
    if (::lstat(root.c_str(), &named) != 0)
    {
      failure = "cannot lstat " + root + ": " + std::strerror(errno);
      return false;
    }
    if (S_ISDIR(named.st_mode) == false)
    {
      failure = root + " is not a real directory (a symlink or another file); refusing to use or delete it";
      return false;
    }
    if (named.st_uid != ::geteuid() || (named.st_mode & (S_IWGRP | S_IWOTH)) != 0)
    {
      failure = root + " is owned by another user or writable by group or others; refusing to use or delete it";
      return false;
    }
    const int opened = ::open(root.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct stat held = {};
    if (opened < 0 || ::fstat(opened, &held) != 0 || held.st_dev != named.st_dev || held.st_ino != named.st_ino)
    {
      if (opened >= 0) ::close(opened);
      failure = root + " changed while it was being checked; refusing to use or delete it";
      return false;
    }
    if (::flock(opened, LOCK_EX | LOCK_NB) != 0)
    {
      ::close(opened);
      failure = root + " is held by another live instance";
      return false;
    }
    // Ownership of a predictable path alone does not prove that a previous
    // run created it. Only mark new roots, and retain the marker across sweeps.
    struct stat stamp = {};
    if ((created && ::mkdirat(opened, marker, 0700) != 0) ||
        ::fstatat(opened, marker, &stamp, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISDIR(stamp.st_mode) || stamp.st_uid != ::geteuid())
    {
      ::close(opened);
      failure = root + " has no owned scratch marker; refusing to delete it";
      return false;
    }
    fd = opened;
    return true;
  }

  ~ProdigyTestOwnedScratch()
  {
    if (::getpid() != owner) return;
    struct sigaction action = {};
    action.sa_handler = SIG_DFL;
    for (int signal : {SIGTERM, SIGINT, SIGHUP}) ::sigaction(signal, &action, nullptr);
    handlerRoot()[0] = '\0';
    std::error_code error = {};
    std::filesystem::remove_all(root_, error);
    if (lock_ >= 0) ::close(lock_);
  }

  ProdigyTestOwnedScratch(const ProdigyTestOwnedScratch&) = delete;
  ProdigyTestOwnedScratch& operator=(const ProdigyTestOwnedScratch&) = delete;

  // A fresh private directory (mkdtemp, mode 0700) inside the owned root.
  std::string directory(const char *name) const
  {
    std::string path = root_ + "/" + name + "-XXXXXX";
    if (::mkdtemp(path.data()) == nullptr)
    {
      std::fprintf(stderr, "FAIL: mkdtemp(%s): %s\n", path.c_str(), std::strerror(errno));
      std::exit(EXIT_FAILURE);
    }
    return path;
  }

private:
  static constexpr const char *marker = ".prodigy-owned-scratch";
  static inline volatile sig_atomic_t owner = 0;
  static constexpr size_t handlerRootSize = 4096;

  static char *handlerRoot()
  {
    static char root[handlerRootSize] = {};
    return root;
  }

  static void onSignal(int signal)
  {
    const char *root = handlerRoot();
    if (::getpid() == owner && root[0] != '\0')
    {
      const pid_t child = ::fork();
      if (child == 0)
      {
        char *const arguments[] = {const_cast<char *>("rm"), const_cast<char *>("-rf"), const_cast<char *>("--"),
                                   const_cast<char *>(root), nullptr};
        ::execv("/bin/rm", arguments);
        ::_exit(127);
      }
      if (child > 0) (void)::waitpid(child, nullptr, 0);
    }
    ::signal(signal, SIG_DFL);
    ::raise(signal);
  }

  std::string root_;
  int lock_ = -1;
};
