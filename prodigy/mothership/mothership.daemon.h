#pragma once

// The Mothership daemon: the single owner of Mothership's control stores (the
// cluster registry, provider credentials and ACME accounts).
//
// TidesDB admits one opener per store, and opening one with full durability
// costs about 120 ms of synchronous I/O.  A Mothership command used to open
// each store itself, several times per command, so overlapping commands (the
// harness polling status while updateProdigy runs) queued on the store and
// starved.  Now one on-demand daemon per Mothership state directory opens every
// store once, prepares it once (the inline-values preparation and any rewrite
// run at that open) and keeps it open.  A command reaches it through a
// MothershipStoreBackend: every store operation is one short critical section
// in the daemon, and a MothershipStoreSection makes a whole registry method
// atomic.  Neither is ever held across network, SSH or provider I/O.
//
// Commands themselves still run in the invoking process.  They depend on that
// process's namespaces, cgroup, credentials, controlling terminal, signals,
// file descriptors and environment, which a long-lived daemon started by some
// earlier command cannot reproduce; running them there would let a command
// issued inside an isolated test namespace act in the daemon's namespaces.
// So stdout, stderr, exit status, Ctrl-C and a killed command behave exactly as
// before, and only store access crosses the socket.
//
// Lifecycle:
//   * The socket lives in a private (0700, owner-only) directory: <state>/daemon,
//     or a per-state directory under XDG_RUNTIME_DIR (else /tmp) when that path
//     is too long for a unix socket.  PRODIGY_MOTHERSHIP_DAEMON_DIR overrides it.
//   * A client that finds no daemon takes the directory's single-instance lock
//     and starts `<self> --daemon`, handing it the locked descriptor; others
//     wait for the socket.  A daemon only binds (removing a stale socket) while
//     it holds that lock, so concurrent commands create exactly one daemon.
//   * Both sides accept only a peer with their own uid (SO_PEERCRED /
//     getpeereid).
//   * A client must run the daemon's exact binary (same file identity, else
//     same SHA-256).  On a mismatch it asks the daemon to drain (serve the
//     commands it already has, admit no new one, then exit) and starts a fresh
//     daemon once the old one has released the lock.
//   * The daemon exits after PRODIGY_MOTHERSHIP_DAEMON_IDLE_SECONDS (300) with
//     no connected command, never while its registry records a test cluster
//     whose provider is still running (a record alone does not hold it), and
//     at once (when idle) if its state directory disappears.
//     `mothership stop` drains it; SIGTERM interrupts its connected commands
//     as Ctrl-C would, then exits.  Exit stops accepting, removes the socket,
//     releases the lock, then closes the stores.  A client that connects during
//     shutdown is refused and starts the next daemon.

#include <prodigy/child.process.signal.h>
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include <fcntl.h>
#include <poll.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#if defined(__linux__)
#include <sys/prctl.h>
#endif
#include <unistd.h>

#if defined(__APPLE__)
#include <mach-o/dyld.h>
#include <sys/ucred.h>
#endif

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <prodigy/mothership/mothership.tidesdb.inline.store.h>
#include <prodigy/child.process.signal.h>

extern char **environ;

namespace MothershipDaemon {

constexpr uint32_t protocolVersion = 1;
constexpr uint32_t maxFrameBytes = 256u << 20;
constexpr const char *daemonFlag = "--daemon";
constexpr const char *lockFDEnvironment = "PRODIGY_MOTHERSHIP_DAEMON_LOCK_FD";

enum class Op : uint8_t {
  hello = 1,
  attach = 2,
  read = 3,
  write = 4,
  remove = 5,
  listValues = 6,
  sectionBegin = 7,
  sectionEnd = 8,
  repair = 9,
  status = 10
};

enum class Intent : uint8_t {
  session = 0,
  drain = 1,
  status = 2
};

enum class Reply : uint8_t {
  ok = 0,
  failed = 1,
  needDigest = 2,
  versionMismatch = 3,
  refusedDraining = 4,
  refusedShutdown = 5
};

inline int64_t nowMs(void)
{
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

inline int64_t environmentInteger(const char *name, int64_t fallback, int64_t minimum, int64_t maximum)
{
  const char *text = ::getenv(name);
  if (text == nullptr || text[0] == '\0') return fallback;
  char *end = nullptr;
  const long long value = std::strtoll(text, &end, 10);
  if (end == text || *end != '\0') return fallback;
  return std::clamp<int64_t>(value, minimum, maximum);
}

inline int64_t idleMs(void) { return environmentInteger("PRODIGY_MOTHERSHIP_DAEMON_IDLE_SECONDS", 300, 0, 86'400 * 7) * 1000; }
inline int64_t drainWaitMs(void) { return environmentInteger("PRODIGY_MOTHERSHIP_DAEMON_DRAIN_WAIT_SECONDS", 3600, 1, 86'400 * 7) * 1000; }
inline int64_t sectionWaitMs(void) { return environmentInteger("PRODIGY_MOTHERSHIP_DAEMON_SECTION_WAIT_SECONDS", 60, 1, 3600) * 1000; }
inline int64_t startWaitMs(void) { return environmentInteger("PRODIGY_MOTHERSHIP_DAEMON_START_WAIT_SECONDS", 30, 1, 3600) * 1000; }
// Test-only: how long a shutting-down daemon keeps refusing connections
// before it closes its socket, so a test can connect inside that window.
inline int64_t shutdownHoldMs(void) { return environmentInteger("PRODIGY_MOTHERSHIP_DAEMON_TEST_SHUTDOWN_HOLD_MS", 0, 0, 60'000); }
// How long a SIGTERM'd daemon waits for interrupted commands to disconnect.
constexpr int64_t terminateGraceMs = 10'000;

inline std::string hexEncode(const uint8_t *bytes, size_t size)
{
  static constexpr char digits[] = "0123456789abcdef";
  std::string hex;
  hex.reserve(size * 2);
  for (size_t index = 0; index < size; ++index)
  {
    hex.push_back(digits[bytes[index] >> 4]);
    hex.push_back(digits[bytes[index] & 0xf]);
  }
  return hex;
}

inline bool sha256File(const std::string& path, std::string& hex)
{
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  EVP_MD_CTX *context = EVP_MD_CTX_new();
  bool ok = context && EVP_DigestInit_ex(context, EVP_sha256(), nullptr) == 1;
  std::vector<uint8_t> buffer(1 << 20);
  while (ok)
  {
    const ssize_t got = ::read(fd, buffer.data(), buffer.size());
    if (got < 0 && errno == EINTR) continue;
    if (got < 0) ok = false;
    if (got <= 0) break;
    ok = EVP_DigestUpdate(context, buffer.data(), size_t(got)) == 1;
  }
  uint8_t digest[EVP_MAX_MD_SIZE];
  unsigned int size = 0;
  ok = ok && EVP_DigestFinal_ex(context, digest, &size) == 1;
  if (context) EVP_MD_CTX_free(context);
  ::close(fd);
  if (ok) hex = hexEncode(digest, size);
  return ok;
}

inline std::string sha256Text(const std::string& text)
{
  uint8_t digest[EVP_MAX_MD_SIZE];
  unsigned int size = 0;
  if (EVP_Digest(text.data(), text.size(), digest, &size, EVP_sha256(), nullptr) != 1) return {};
  return hexEncode(digest, size);
}

// The running executable.  On Linux /proc/self/exe names the image this
// process runs even after its file was replaced, so exec'ing it starts the
// same binary.
inline std::string selfExecutable(void)
{
#if defined(__APPLE__)
  uint32_t size = 0;
  (void)_NSGetExecutablePath(nullptr, &size);
  std::string path(size, '\0');
  if (size == 0 || _NSGetExecutablePath(path.data(), &size) != 0) return {};
  path.resize(std::strlen(path.c_str()));
  char resolved[PATH_MAX] = {};
  return ::realpath(path.c_str(), resolved) ? std::string(resolved) : path;
#else
  return "/proc/self/exe";
#endif
}

// The Mothership executable that serves this process's stores.  A Mothership
// command serves its own stores; a test program that inspects the stores
// between Mothership commands names the mothership binary instead, so it
// reaches the same daemon those commands do rather than a second opener.
inline std::string& namedDaemonExecutable(void) { static std::string path; return path; }

inline std::string daemonExecutable(void)
{
  const std::string& named = namedDaemonExecutable();
  return named.empty() ? selfExecutable() : named;
}

// A cheap identity of the daemon executable file: two processes with the same
// one run the same bytes.  Different identities fall back to comparing SHA-256.
inline std::string executableIdentity(void)
{
  struct stat st = {};
  if (::stat(daemonExecutable().c_str(), &st) != 0) return {};
#if defined(__APPLE__)
  const auto mtime = st.st_mtimespec;
  const auto ctime = st.st_ctimespec;
#else
  const auto mtime = st.st_mtim;
  const auto ctime = st.st_ctim;
#endif
  char text[192] = {};
  std::snprintf(text, sizeof(text), "%llu:%llu:%lld:%lld.%09ld:%lld.%09ld", (unsigned long long)st.st_dev, (unsigned long long)st.st_ino,
                (long long)st.st_size, (long long)mtime.tv_sec, long(mtime.tv_nsec), (long long)ctime.tv_sec, long(ctime.tv_nsec));
  return text;
}

inline const std::string& executableDigest(void)
{
  static std::once_flag once;
  static std::string digest;
  std::call_once(once, [] { (void)sha256File(daemonExecutable(), digest); });
  return digest;
}

inline bool randomToken(std::string& token)
{
  uint8_t bytes[16] = {};
  if (RAND_bytes(bytes, sizeof(bytes)) != 1) return false;
  token = hexEncode(bytes, sizeof(bytes));
  return true;
}

// Absolute form of a client-relative path; the daemon runs from "/".
inline std::string absolutePath(const std::string& path)
{
  if (path.empty() || path[0] == '/') return path;
  char cwd[PATH_MAX] = {};
  if (::getcwd(cwd, sizeof(cwd)) == nullptr) return path;
  return std::string(cwd) + "/" + path;
}

// Matches every control store's default location (see the registries'
// resolveDefaultDBPath): the daemon serves one state directory.
inline std::string stateDirectory(void)
{
  if (const char *overridePath = ::getenv("PRODIGY_MOTHERSHIP_TIDESDB_PATH"); overridePath && overridePath[0] != '\0')
    return absolutePath(overridePath);
  if (const char *home = ::getenv("HOME"); home && home[0] != '\0') return absolutePath(std::string(home) + "/.prodigy/mothership");
  return "/tmp/prodigy-mothership";
}

struct Paths {
  std::string state;
  std::string directory;
  std::string socket;
  std::string lock;
  std::string log;
  std::string pid;
};

inline bool makePrivateDirectory(const std::string& path, std::string& why)
{
  if (!MothershipInlineTidesDBStore::ensureDirectoryHierarchy(MothershipInlineTidesDBStore::parentOf(path)))
  {
    why = "cannot create " + MothershipInlineTidesDBStore::parentOf(path);
    return false;
  }
  if (::mkdir(path.c_str(), 0700) != 0 && errno != EEXIST)
  {
    why = "cannot create " + path + ": " + std::strerror(errno);
    return false;
  }
  struct stat st = {};
  if (::lstat(path.c_str(), &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != ::geteuid() || (st.st_mode & 0077) != 0)
  {
    why = "Mothership daemon directory " + path + " is not a private directory owned by this user";
    return false;
  }
  return true;
}

inline bool resolvePaths(Paths& paths, std::string& why, bool create = true)
{
  paths = {};
  paths.state = stateDirectory();
  if (const char *overrideDirectory = ::getenv("PRODIGY_MOTHERSHIP_DAEMON_DIR"); overrideDirectory && overrideDirectory[0] != '\0')
  {
    paths.directory = absolutePath(overrideDirectory);
  }
  else
  {
    paths.directory = paths.state + "/daemon";
    if (paths.directory.size() + 6 >= sizeof(sockaddr_un::sun_path))
    {
      std::string base;
      const char *runtime = ::getenv("XDG_RUNTIME_DIR");
      struct stat st = {};
      if (runtime && runtime[0] == '/' && ::lstat(runtime, &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == ::geteuid() && (st.st_mode & 0077) == 0)
        base = std::string(runtime) + "/prodigy-mothership";
      else
        base = "/tmp/prodigy-mothership-daemon-" + std::to_string(::geteuid());
      if (create && !makePrivateDirectory(base, why)) return false;
      paths.directory = base + "/" + sha256Text(paths.state).substr(0, 24);
    }
  }
  paths.socket = paths.directory + "/sock";
  paths.lock = paths.directory + "/lock";
  paths.log = paths.directory + "/daemon.log";
  paths.pid = paths.directory + "/daemon.pid";
  if (paths.socket.size() >= sizeof(sockaddr_un::sun_path))
  {
    why = "Mothership daemon socket path is too long: " + paths.socket;
    return false;
  }
  return !create || makePrivateDirectory(paths.directory, why);
}

inline bool peerCredentials(int fd, uid_t& uid, pid_t& pid)
{
  pid = 0;
#if defined(__linux__)
  struct ucred credentials = {};
  socklen_t size = sizeof(credentials);
  if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &credentials, &size) != 0 || size != sizeof(credentials)) return false;
  uid = credentials.uid;
  pid = credentials.pid;
  return true;
#else
  gid_t gid = 0;
  if (::getpeereid(fd, &uid, &gid) != 0) return false;
#if defined(LOCAL_PEERPID)
  socklen_t size = sizeof(pid);
  if (::getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &size) != 0) pid = 0;
#endif
  return true;
#endif
}

inline bool samePeer(int fd, pid_t *pid = nullptr)
{
  uid_t uid = 0;
  pid_t peer = 0;
  if (!peerCredentials(fd, uid, peer) || uid != ::geteuid()) return false;
  if (pid) *pid = peer;
  return true;
}

// ---- framing ---------------------------------------------------------------

inline bool writeAll(int fd, const void *data, size_t size)
{
  const uint8_t *bytes = static_cast<const uint8_t *>(data);
  while (size > 0)
  {
#if defined(MSG_NOSIGNAL)
    const ssize_t sent = ::send(fd, bytes, size, MSG_NOSIGNAL);
#else
    const ssize_t sent = ::send(fd, bytes, size, 0);
#endif
    if (sent < 0 && errno == EINTR) continue;
    if (sent <= 0) return false;
    bytes += sent;
    size -= size_t(sent);
  }
  return true;
}

inline bool readAll(int fd, void *data, size_t size)
{
  uint8_t *bytes = static_cast<uint8_t *>(data);
  while (size > 0)
  {
    const ssize_t got = ::recv(fd, bytes, size, 0);
    if (got < 0 && errno == EINTR) continue;
    if (got <= 0) return false;
    bytes += got;
    size -= size_t(got);
  }
  return true;
}

inline bool sendFrame(int fd, const std::string& payload)
{
  if (payload.size() > maxFrameBytes) return false;
  const uint32_t size = uint32_t(payload.size());
  const uint8_t header[4] = {uint8_t(size), uint8_t(size >> 8), uint8_t(size >> 16), uint8_t(size >> 24)};
  return writeAll(fd, header, sizeof(header)) && writeAll(fd, payload.data(), payload.size());
}

inline bool receiveFrame(int fd, std::string& payload)
{
  uint8_t header[4] = {};
  if (!readAll(fd, header, sizeof(header))) return false;
  const uint32_t size = uint32_t(header[0]) | (uint32_t(header[1]) << 8) | (uint32_t(header[2]) << 16) | (uint32_t(header[3]) << 24);
  if (size > maxFrameBytes) return false;
  payload.resize(size);
  return size == 0 || readAll(fd, payload.data(), size);
}

class Writer {
public:
  std::string bytes;
  void u8(uint8_t value) { bytes.push_back(char(value)); }
  void u32(uint32_t value) { for (int shift = 0; shift < 32; shift += 8) bytes.push_back(char(uint8_t(value >> shift))); }
  void u64(uint64_t value) { for (int shift = 0; shift < 64; shift += 8) bytes.push_back(char(uint8_t(value >> shift))); }
  void text(const void *data, size_t size) { u32(uint32_t(size)); bytes.append(static_cast<const char *>(data), size); }
  void text(const std::string& value) { text(value.data(), value.size()); }
  void text(const String& value) { text(value.data(), value.size()); }
  void identity(const MothershipStoreIdentity& store)
  {
    text(store.path);
    u32(uint32_t(store.families.size()));
    for (const std::string& family : store.families) text(family);
    u8(store.durability);
  }
};

class Reader {
  const std::string& bytes;
  size_t at = 0;
public:
  bool ok = true;
  explicit Reader(const std::string& payload) : bytes(payload) {}
  bool done(void) const { return ok && at == bytes.size(); }
  uint8_t u8(void)
  {
    if (!ok || at + 1 > bytes.size()) { ok = false; return 0; }
    return uint8_t(bytes[at++]);
  }
  uint32_t u32(void)
  {
    uint32_t value = 0;
    for (int shift = 0; shift < 32; shift += 8) value |= uint32_t(u8()) << shift;
    return value;
  }
  uint64_t u64(void)
  {
    uint64_t value = 0;
    for (int shift = 0; shift < 64; shift += 8) value |= uint64_t(u8()) << shift;
    return value;
  }
  bool text(std::string& value)
  {
    const uint32_t size = u32();
    if (!ok || bytes.size() - at < size) { ok = false; return false; }
    value.assign(bytes, at, size);
    at += size;
    return true;
  }
  bool text(String& value)
  {
    std::string copy;
    if (!text(copy)) return false;
    value.assign(copy.data(), copy.size());
    return true;
  }
  bool identity(MothershipStoreIdentity& store)
  {
    store = {};
    if (!text(store.path)) return false;
    const uint32_t count = u32();
    if (!ok || count > 4096) { ok = false; return false; }
    for (uint32_t index = 0; index < count; ++index)
    {
      std::string family;
      if (!text(family)) return false;
      store.families.push_back(std::move(family));
    }
    store.durability = u8();
    return ok;
  }
};

inline void writeReport(Writer& out, const MothershipInlineTidesDBReport& report)
{
  out.u32(report.familiesCreated);
  out.u32(report.familiesConverted);
  out.u8(report.rewritten ? 1 : 0);
  out.u8(report.mergedAtCap ? 1 : 0);
  out.u64(report.segmentsBefore);
  out.u64(report.segmentsAfter);
  out.u64(report.records);
  out.u32(report.families);
  out.text(report.backupPath);
}

inline void readReport(Reader& in, MothershipInlineTidesDBReport& report)
{
  report.familiesCreated = in.u32();
  report.familiesConverted = in.u32();
  report.rewritten = in.u8() != 0;
  report.mergedAtCap = in.u8() != 0;
  report.segmentsBefore = in.u64();
  report.segmentsAfter = in.u64();
  report.records = in.u64();
  report.families = in.u32();
  (void)in.text(report.backupPath);
}

inline bool fail(String *failure, const std::string& message)
{
  if (failure) failure->assign(message.c_str());
  return false;
}

// ---- the daemon's store table ----------------------------------------------

// Every control store the daemon has open. One mutex covers only bookkeeping
// (the store map and the section owner) and is never held across store I/O.
// A section owner (one client connection or one daemon thread) excludes every
// other caller until it ends its section or disconnects.
//
// Each store is touched only by its own store thread.  The Basics TidesDB
// wrapper caches column families in a hash map seeded per thread, so a handle
// used from several threads loses (and can loop on) its own entries;
// connection threads therefore hand each store operation to that store's
// thread, in a first-in first-out queue.  A long operation on one store (an
// open that rewrites it, a repair, the wait for a predecessor daemon's flock)
// holds only that store's thread.
//
// Every request has one deadline, now plus the section wait, covering its wait
// for the section, its place in the queue and its own operation's start.  A
// request whose operation has not started by then is cancelled: the store
// thread decides "started" and the caller decides "cancelled" under the same
// queue lock, so a caller told that the store was held past the section wait
// never has its operation run later.  Once started, the caller waits for its
// own operation to finish (its references live on the caller's stack).
//
// Ordering: an operation is queued while the bookkeeping mutex is held after
// its section check, so every operation admitted before a section begins is
// queued, on every store, ahead of all of that section's operations.  Each
// store executes its queue in order and a reply is sent only after the
// operation completed, so each store stays linearizable and, because
// linearizability composes across objects, so does the set of stores.  No
// caller depends on two concurrent requests to different stores completing in
// submission order: a client issues one request at a time and waits for it.
class StoreTable {
private:

  struct Task {
    std::function<void()> work;
    bool started = false;
    bool cancelled = false;
    bool done = false;
  };

  struct Entry {
    MothershipStoreIdentity identity;
    std::unique_ptr<MothershipInlineTidesDB> db;
    // Touched only by this store's thread.
    bool ready = false;
    uint64_t device = 0;
    uint64_t inode = 0;

    std::mutex queueMutex;
    std::condition_variable queueReady;
    std::condition_variable taskDone;
    std::deque<std::shared_ptr<Task>> queue;
    bool stopping = false;
    std::thread worker;
  };

  std::mutex mutex;
  std::condition_variable turn;
  uint64_t owner = 0;
  uint32_t depth = 0;
  bool closed = false;
  std::map<std::string, std::unique_ptr<Entry>> stores;
  int64_t sectionWait = 60'000;

  using Clock = std::chrono::steady_clock;

  static void workerLoop(Entry *entry)
  {
    std::unique_lock<std::mutex> lock(entry->queueMutex);
    for (;;)
    {
      entry->queueReady.wait(lock, [&] { return !entry->queue.empty() || entry->stopping; });
      if (entry->queue.empty()) return;
      std::shared_ptr<Task> task = std::move(entry->queue.front());
      entry->queue.pop_front();
      if (task->cancelled) continue;
      task->started = true;
      lock.unlock();
      task->work();
      lock.lock();
      task->done = true;
      entry->taskDone.notify_all();
    }
  }

  static std::shared_ptr<Task> enqueue(Entry& entry, std::function<void()> work)
  {
    auto task = std::make_shared<Task>();
    task->work = std::move(work);
    std::lock_guard<std::mutex> lock(entry.queueMutex);
    entry.queue.push_back(task);
    entry.queueReady.notify_one();
    return task;
  }

  static std::string heldPastSectionWait(void)
  {
    return MothershipInlineTidesDBStore::openFailure(TDB_ERR_LOCKED) +
           ": another Mothership command held the registry past the section wait";
  }

  // Waits for the caller's own task. Not started by the deadline: cancelled
  // and reported as held past the section wait. Started: waits for it.
  static bool await(Entry& entry, const std::shared_ptr<Task>& task, Clock::time_point deadline, String *failure)
  {
    std::unique_lock<std::mutex> lock(entry.queueMutex);
    if (!entry.taskDone.wait_until(lock, deadline, [&] { return task->done || task->cancelled; }))
    {
      if (!task->started)
      {
        task->cancelled = true;
        return fail(failure, heldPastSectionWait());
      }
      entry.taskDone.wait(lock, [&] { return task->done; });
    }
    if (!task->done) return fail(failure, "Mothership daemon is shutting down");
    return true;
  }

  bool waitTurn(std::unique_lock<std::mutex>& lock, uint64_t who, Clock::time_point deadline, String *failure)
  {
    while (!closed && owner != 0 && owner != who)
    {
      if (turn.wait_until(lock, deadline) == std::cv_status::timeout && owner != 0 && owner != who)
        return fail(failure, heldPastSectionWait());
    }
    if (closed) return fail(failure, "Mothership daemon is shutting down");
    return true;
  }

  // Under `mutex`: the entry for a store, created (with its thread) on first use.
  Entry *entryFor(const MothershipStoreIdentity& store, String *failure)
  {
    if (store.path.empty() || store.path[0] != '/') { fail(failure, "Mothership store path must be absolute"); return nullptr; }
    auto found = stores.find(store.path);
    if (found == stores.end())
    {
      auto entry = std::make_unique<Entry>();
      entry->identity = store;
      String path;
      path.assign(store.path.data(), store.path.size());
      entry->db = std::make_unique<MothershipInlineTidesDB>(path, TidesDB::Durability(store.durability), store.families,
                                                            MothershipInlineTidesDB::Role::owner);
      Entry *raw = entry.get();
      entry->worker = std::thread([raw] { workerLoop(raw); });
      found = stores.emplace(store.path, std::move(entry)).first;
    }
    Entry *entry = found->second.get();
    if (entry->identity.families != store.families || entry->identity.durability != store.durability)
    {
      fail(failure, "Mothership store " + store.path + " is already open with a different declaration");
      return nullptr;
    }
    return entry;
  }

  // On the store's thread.
  static bool openOnStoreThread(Entry& entry, String *failure)
  {
    if (entry.ready) return true;
    if (!entry.db->prepare(failure, false, nullptr, mothershipInlineTidesDBOwnerHandoffWaitMs)) return false;
    struct stat st = {};
    if (::stat(entry.identity.path.c_str(), &st) != 0) return fail(failure, "Mothership store vanished: " + entry.identity.path);
    entry.device = uint64_t(st.st_dev);
    entry.inode = uint64_t(st.st_ino);
    entry.ready = true;
    return true;
  }

  // On the store's thread.
  static bool repairOnStoreThread(Entry& entry, bool forceRewrite, MothershipInlineTidesDBReport& report, String *failure)
  {
    if (!openOnStoreThread(entry, failure)) return false;
    entry.db->close();
    entry.ready = false;
    if (!entry.db->prepare(failure, forceRewrite, &report, mothershipInlineTidesDBOwnerHandoffWaitMs)) return false;
    struct stat st = {};
    if (::stat(entry.identity.path.c_str(), &st) != 0) return fail(failure, "Mothership store vanished: " + entry.identity.path);
    entry.device = uint64_t(st.st_dev);
    entry.inode = uint64_t(st.st_ino);
    entry.ready = true;
    return true;
  }

  // Admits one request (section check and queueing under `mutex`), then
  // waits for it without holding `mutex`.
  bool submit(uint64_t who, const MothershipStoreIdentity& store, String *failure, const std::function<void(Entry&)>& work)
  {
    const Clock::time_point deadline = Clock::now() + std::chrono::milliseconds(sectionWait);
    Entry *entry = nullptr;
    std::shared_ptr<Task> task;
    {
      std::unique_lock<std::mutex> lock(mutex);
      if (!waitTurn(lock, who, deadline, failure)) return false;
      entry = entryFor(store, failure);
      if (!entry) return false;
      task = enqueue(*entry, [entry, &work] { work(*entry); });
    }
    return await(*entry, task, deadline, failure);
  }

public:

  StoreTable() = default;

  ~StoreTable() { closeAll(); }

  StoreTable(const StoreTable&) = delete;
  StoreTable& operator=(const StoreTable&) = delete;

  void configure(int64_t waitMs) { sectionWait = waitMs; }

  bool attach(uint64_t who, const MothershipStoreIdentity& store, uint64_t& device, uint64_t& inode, String *failure)
  {
    bool ok = false;
    if (!submit(who, store, failure, [&](Entry& entry) {
          ok = openOnStoreThread(entry, failure);
          device = entry.device;
          inode = entry.inode;
        }))
      return false;
    return ok;
  }

  bool repair(uint64_t who, const MothershipStoreIdentity& store, bool forceRewrite, MothershipInlineTidesDBReport& report, String *failure)
  {
    bool repaired = false;
    if (!submit(who, store, failure, [&](Entry& entry) { repaired = repairOnStoreThread(entry, forceRewrite, report, failure); }))
      return false;
    return repaired;
  }

  template <typename Operation>
  bool run(uint64_t who, const MothershipStoreIdentity& store, String *failure, Operation&& operation)
  {
    bool ok = false;
    if (!submit(who, store, failure, [&](Entry& entry) { ok = openOnStoreThread(entry, failure) && operation(*entry.db); }))
      return false;
    return ok;
  }

  bool beginSection(uint64_t who, String *failure)
  {
    std::unique_lock<std::mutex> lock(mutex);
    if (!waitTurn(lock, who, Clock::now() + std::chrono::milliseconds(sectionWait), failure)) return false;
    owner = who;
    ++depth;
    return true;
  }

  void endSection(uint64_t who)
  {
    std::lock_guard<std::mutex> lock(mutex);
    if (owner != who || depth == 0) return;
    if (--depth == 0)
    {
      owner = 0;
      turn.notify_all();
    }
  }

  // A disconnected client (a finished or killed command) gives up its section.
  void release(uint64_t who)
  {
    std::lock_guard<std::mutex> lock(mutex);
    if (owner != who) return;
    owner = 0;
    depth = 0;
    turn.notify_all();
  }

  // Refuses new requests and cancels every queued one that has not started,
  // so callers waiting for a section or a queue slot return at once. An
  // operation already running completes.
  void beginClose(void)
  {
    std::lock_guard<std::mutex> lock(mutex);
    closed = true;
    turn.notify_all();
    for (auto& [path, entry] : stores)
    {
      std::lock_guard<std::mutex> queueLock(entry->queueMutex);
      for (auto& task : entry->queue) task->cancelled = true;
      entry->queue.clear();
      entry->taskDone.notify_all();
    }
  }

  // Closes every store on its own thread and joins the threads. A store
  // operation already running is waited for: a rewrite either completes or
  // has not yet exchanged the rewritten tree for the live one, which it does
  // with one atomic rename (MothershipInlineTidesDBStore::rewrite's exchange),
  // so the store is never left half rewritten.
  void closeAll(void)
  {
    beginClose();
    std::vector<Entry *> entries;
    {
      std::lock_guard<std::mutex> lock(mutex);
      for (auto& [path, entry] : stores) entries.push_back(entry.get());
    }
    for (Entry *entry : entries)
    {
      {
        std::lock_guard<std::mutex> queueLock(entry->queueMutex);
        if (!entry->stopping)
        {
          auto task = std::make_shared<Task>();
          task->work = [entry] { entry->db->close(); };
          entry->queue.push_back(task);
          entry->stopping = true;
          entry->queueReady.notify_all();
        }
      }
      if (entry->worker.joinable()) entry->worker.join();
    }
  }
};

// The daemon's own registry use (its idle check) goes through this backend so
// it shares the store table's handles and sections.
class LocalBackend final : public MothershipStoreBackend {
private:

  StoreTable& table;

  static uint64_t self(void)
  {
    static std::atomic<uint64_t> next{1};
    thread_local uint64_t id = (uint64_t(1) << 63) | next.fetch_add(1);
    return id;
  }

public:

  explicit LocalBackend(StoreTable& stores) : table(stores) {}

  bool attach(const MothershipStoreIdentity& store, String *failure) override
  {
    uint64_t device = 0, inode = 0;
    return table.attach(self(), store, device, inode, failure);
  }

  bool repair(const MothershipStoreIdentity& store, bool forceRewrite, MothershipInlineTidesDBReport& report, String *failure) override
  {
    return table.repair(self(), store, forceRewrite, report, failure);
  }

  bool read(const MothershipStoreIdentity& store, const String& family, const String& key, String& value, String *failure) override
  {
    return table.run(self(), store, failure, [&](MothershipInlineTidesDB& db) { return db.read(family, key, value, failure); });
  }

  bool write(const MothershipStoreIdentity& store, const String& family, const String& key, const String& value, String *failure) override
  {
    return table.run(self(), store, failure, [&](MothershipInlineTidesDB& db) { return db.write(family, key, value, failure); });
  }

  bool remove(const MothershipStoreIdentity& store, const String& family, const String& key, String *failure) override
  {
    return table.run(self(), store, failure, [&](MothershipInlineTidesDB& db) { return db.remove(family, key, failure); });
  }

  bool listValues(const MothershipStoreIdentity& store, const String& family, Vector<String>& values, String *failure) override
  {
    return table.run(self(), store, failure, [&](MothershipInlineTidesDB& db) { return db.listValues(family, values, failure); });
  }

  bool beginSection(String *failure) override { return table.beginSection(self(), failure); }
  void endSection(void) override { table.endSection(self()); }
};

// ---- the daemon -------------------------------------------------------------

struct Hooks {
  // Opens the default control stores once at start (through the installed
  // local backend), so preparation and any store rewrite run then.  Runs on
  // its own thread: the daemon accepts commands meanwhile, and a command for
  // a store being prepared queues behind that preparation.
  std::function<void(const std::string& stateDirectory)> warm;
  // True while the registry records something the daemon must outlive (a test
  // cluster whose provider is still running).  Called only when otherwise
  // idle, on its own thread; the daemon stays up until it answers.
  std::function<bool(const std::string& stateDirectory)> ownsLiveResources;
};

inline int selfPipe[2] = {-1, -1};

inline void signalHandler(int signal)
{
  const uint8_t byte = uint8_t(signal);
  const int saved = errno;
  if (selfPipe[1] >= 0) (void)!::write(selfPipe[1], &byte, 1);
  errno = saved;
}

class Server {
private:

  struct Connection {
    int fd = -1;
    uint64_t id = 0;
    pid_t pid = 0;
    bool session = false;
    std::atomic<bool> finished{false};
    std::thread thread;
  };

  Paths paths;
  Hooks hooks;
  StoreTable stores;
  int listener = -1;
  int lockFD = -1;
  struct stat socketIdentity = {};
  struct stat stateIdentity = {};
  bool stateKnown = false;
  std::string identity;
  std::string digest;

  std::mutex stateMutex;
  std::list<std::unique_ptr<Connection>> connections;
  std::set<std::string> issuedTokens;
  uint64_t nextConnection = 1;
  bool draining = false;
  bool shuttingDown = false;
  int64_t lastActivityMs = 0;
  int64_t terminateDeadlineMs = 0;
  int64_t nextResourceCheckMs = 0;
  bool ownsResources = false;

  // The store hooks run off the event thread: warm must not delay the first
  // accept, and the idle-time resource check must not hold the poll loop
  // behind a store that is being rewritten or repaired.
  std::thread warmThread;
  std::thread resourceThread;
  std::atomic<bool> resourceCheckFinished{false};
  std::atomic<bool> resourceCheckAnswer{true};
  bool resourceCheckRunning = false;
  bool resourceCheckOverdueLogged = false;
  int64_t resourceCheckStartedMs = 0;
  static constexpr int64_t resourceCheckDeadlineMs = 2'000;

  void log(const std::string& line)
  {
    struct stat st = {};
    const int flags = O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW |
        ((::stat(paths.log.c_str(), &st) == 0 && st.st_size > (1 << 20)) ? O_TRUNC : 0);
    const int fd = ::open(paths.log.c_str(), flags, 0600);
    if (fd < 0) return;
    const int64_t wallMs = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    const std::string text = line + " at=" + std::to_string(wallMs) + "\n";
    (void)!::write(fd, text.data(), text.size());
    ::close(fd);
  }

  size_t liveConnections(void)
  {
    // Only admitted commands count: a client probing the daemon (a status,
    // drain or refused hello) must not hold off a drain or an idle exit.
    size_t live = 0;
    for (auto& connection : connections)
      if (!connection->finished.load() && connection->session) ++live;
    return live;
  }

  void reap(void)
  {
    for (auto it = connections.begin(); it != connections.end();)
    {
      if ((*it)->finished.load())
      {
        if ((*it)->thread.joinable()) (*it)->thread.join();
        it = connections.erase(it);
      }
      else ++it;
    }
  }

  bool replyStatus(int fd, Reply status, const std::string& message = {})
  {
    Writer out;
    out.u8(uint8_t(status));
    out.text(message);
    return sendFrame(fd, out.bytes);
  }

  // Returns false when the connection must close.
  bool hello(Connection& connection, const std::string& request)
  {
    Reader in(request);
    const Op op = Op(in.u8());
    const uint32_t version = in.u32();
    std::string clientIdentity, clientDigest, token;
    in.text(clientIdentity);
    in.text(clientDigest);
    in.text(token);
    const Intent intent = Intent(in.u8());
    if (op != Op::hello || !in.done()) return false;

    Writer out;
    auto answer = [&](Reply status, const std::string& message) {
      out.u8(uint8_t(status));
      out.text(message);
      out.u64(uint64_t(::getpid()));
      out.text(digest);
      out.text(token);
      return sendFrame(connection.fd, out.bytes);
    };

    std::lock_guard<std::mutex> lock(stateMutex);
    if (intent == Intent::status)
    {
      (void)answer(Reply::ok, draining ? "draining" : (shuttingDown ? "shutting-down" : "serving"));
      return false;
    }
    if (intent == Intent::drain)
    {
      if (shuttingDown) { (void)answer(Reply::refusedShutdown, "shutting down"); return false; }
      if (!draining) log("drain requested pid=" + std::to_string(connection.pid));
      draining = true;
      (void)answer(Reply::ok, "draining");
      return false;
    }
    if (shuttingDown) { (void)answer(Reply::refusedShutdown, "shutting down"); return false; }
    if (version != protocolVersion) { (void)answer(Reply::versionMismatch, "protocol differs"); return false; }
    // A draining daemon still serves the commands it admitted, including new
    // threads and forks of them, which present the session token they got.
    if (draining && (token.empty() || issuedTokens.count(token) == 0)) { (void)answer(Reply::refusedDraining, "draining"); return false; }
    if (clientIdentity != identity)
    {
      if (clientDigest.empty()) return answer(Reply::needDigest, "digest required");
      if (clientDigest != digest) { (void)answer(Reply::versionMismatch, "binary differs"); return false; }
    }
    if (token.empty() || issuedTokens.count(token) == 0)
    {
      if (!randomToken(token)) { (void)answer(Reply::failed, "cannot issue a session token"); return false; }
      issuedTokens.insert(token);
    }
    connection.session = true;
    return answer(Reply::ok, "serving");
  }

  bool dispatch(Connection& connection, const std::string& request)
  {
    Reader in(request);
    const Op op = Op(in.u8());
    Writer out;
    String failure;
    bool ok = false;
    switch (op)
    {
      case Op::attach:
      {
        MothershipStoreIdentity store;
        uint64_t device = 0, inode = 0;
        if (!in.identity(store) || !in.done()) return false;
        ok = stores.attach(connection.id, store, device, inode, &failure);
        out.u8(uint8_t(ok ? Reply::ok : Reply::failed));
        out.text(failure);
        out.u64(device);
        out.u64(inode);
        break;
      }
      case Op::repair:
      {
        MothershipStoreIdentity store;
        if (!in.identity(store)) return false;
        const bool forceRewrite = in.u8() != 0;
        if (!in.done()) return false;
        MothershipInlineTidesDBReport report = {};
        ok = stores.repair(connection.id, store, forceRewrite, report, &failure);
        out.u8(uint8_t(ok ? Reply::ok : Reply::failed));
        out.text(failure);
        writeReport(out, report);
        break;
      }
      case Op::read:
      case Op::write:
      case Op::remove:
      case Op::listValues:
      {
        MothershipStoreIdentity store;
        String family, key, value;
        if (!in.identity(store) || !in.text(family)) return false;
        if (op != Op::listValues && !in.text(key)) return false;
        if (op == Op::write && !in.text(value)) return false;
        if (!in.done()) return false;
        Vector<String> values;
        ok = stores.run(connection.id, store, &failure, [&](MothershipInlineTidesDB& db) {
          switch (op)
          {
            case Op::read: return db.read(family, key, value, &failure);
            case Op::write: return db.write(family, key, value, &failure);
            case Op::remove: return db.remove(family, key, &failure);
            default: return db.listValues(family, values, &failure);
          }
        });
        out.u8(uint8_t(ok ? Reply::ok : Reply::failed));
        out.text(failure);
        if (ok && op == Op::read) out.text(value);
        if (ok && op == Op::listValues)
        {
          out.u32(uint32_t(values.size()));
          for (const String& item : values) out.text(item);
        }
        break;
      }
      case Op::sectionBegin:
        if (!in.done()) return false;
        ok = stores.beginSection(connection.id, &failure);
        out.u8(uint8_t(ok ? Reply::ok : Reply::failed));
        out.text(failure);
        break;
      case Op::sectionEnd:
        if (!in.done()) return false;
        stores.endSection(connection.id);
        out.u8(uint8_t(Reply::ok));
        out.text(std::string());
        break;
      default:
        return false;
    }
    return sendFrame(connection.fd, out.bytes);
  }

  void serve(Connection *connection)
  {
    std::string request;
    bool admitted = false;
    // A peer must say hello within the start wait; an admitted session then
    // has no receive bound (it may sit between store operations).
    const int64_t helloWaitMs = startWaitMs();
    struct timeval helloBound = {time_t(helloWaitMs / 1000), suseconds_t((helloWaitMs % 1000) * 1000)};
    (void)::setsockopt(connection->fd, SOL_SOCKET, SO_RCVTIMEO, &helloBound, sizeof(helloBound));
    while (receiveFrame(connection->fd, request))
    {
      if (!admitted)
      {
        if (!hello(*connection, request)) break;
        admitted = connection->session;
        struct timeval unbounded = {0, 0};
        (void)::setsockopt(connection->fd, SOL_SOCKET, SO_RCVTIMEO, &unbounded, sizeof(unbounded));
        continue;
      }
      if (!dispatch(*connection, request)) break;
    }
    stores.release(connection->id);
    ::shutdown(connection->fd, SHUT_RDWR);
    {
      std::lock_guard<std::mutex> lock(stateMutex);
      ::close(connection->fd);
      connection->fd = -1;
      lastActivityMs = nowMs();
    }
    connection->finished.store(true);
  }

  void accept(void)
  {
    for (;;)
    {
      const int fd = ::accept(listener, nullptr, nullptr);
      if (fd < 0) return;
      (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
      pid_t pid = 0;
      if (!samePeer(fd, &pid))
      {
        // Never serve another uid: drop it before reading a byte.
        log("refused a peer with a different uid");
        ::close(fd);
        continue;
      }
      std::lock_guard<std::mutex> lock(stateMutex);
      auto connection = std::make_unique<Connection>();
      connection->fd = fd;
      connection->id = nextConnection++;
      connection->pid = pid;
      Connection *raw = connection.get();
      connection->thread = std::thread([this, raw] { serve(raw); });
      connections.push_back(std::move(connection));
      lastActivityMs = nowMs();
    }
  }

  bool socketStillOurs(void)
  {
    struct stat st = {};
    return ::lstat(paths.socket.c_str(), &st) == 0 && st.st_dev == socketIdentity.st_dev && st.st_ino == socketIdentity.st_ino;
  }

  bool stateStillPresent(void)
  {
    struct stat st = {};
    if (::stat(paths.state.c_str(), &st) != 0) return !stateKnown && errno != ENOENT;
    if (!stateKnown) { stateIdentity = st; stateKnown = true; }
    return st.st_dev == stateIdentity.st_dev && st.st_ino == stateIdentity.st_ino;
  }

  void interruptCommands(void)
  {
    std::lock_guard<std::mutex> lock(stateMutex);
    draining = true;
    terminateDeadlineMs = nowMs() + terminateGraceMs;
    for (auto& connection : connections)
      if (!connection->finished.load() && connection->session && connection->pid > 1 && connection->pid != ::getpid())
        (void)prodigySignalProcess(connection->pid, SIGINT);
  }

  // Runs hooks.ownsLiveResources on its own thread and never waits for it.
  // Until an answer arrives the daemon counts as owning resources (it stays
  // up), which is the safe side; an answer later than resourceCheckDeadlineMs
  // is logged once per occurrence so an operator can see why it stays up.
  //
  // An answer is about the state when the check started. A client that
  // connected after that may have created resources, so such an answer is
  // discarded and the next idle tick asks again.
  bool checkLiveResources(int64_t now, int64_t lastActivity)
  {
    if (!resourceCheckRunning)
    {
      resourceCheckRunning = true;
      resourceCheckOverdueLogged = false;
      resourceCheckStartedMs = now;
      resourceCheckFinished.store(false);
      resourceThread = std::thread([this] {
        resourceCheckAnswer.store(hooks.ownsLiveResources(paths.state));
        resourceCheckFinished.store(true);
      });
      nextResourceCheckMs = now;
      return true;
    }
    if (resourceCheckFinished.load())
    {
      resourceThread.join();
      resourceCheckRunning = false;
      if (lastActivity >= resourceCheckStartedMs)
      {
        nextResourceCheckMs = now;
        return true;
      }
      nextResourceCheckMs = now + 5'000;
      return resourceCheckAnswer.load();
    }
    if (!resourceCheckOverdueLogged && now - resourceCheckStartedMs >= resourceCheckDeadlineMs)
    {
      resourceCheckOverdueLogged = true;
      log("error: live-resource check did not answer within " + std::to_string(resourceCheckDeadlineMs) +
          " ms; staying up until it does");
    }
    nextResourceCheckMs = now;
    return true;
  }

  int shutdown(const std::string& reason)
  {
    {
      std::lock_guard<std::mutex> lock(stateMutex);
      shuttingDown = true;
    }
    log("shutdown pid=" + std::to_string(::getpid()) + " reason=" + reason);
    // Keep refusing (rather than closing) while the test hold lasts.
    const int64_t holdUntil = nowMs() + shutdownHoldMs();
    while (nowMs() < holdUntil)
    {
      struct pollfd event = {listener, POLLIN, 0};
      if (::poll(&event, 1, 20) > 0) accept();
    }
    if (socketStillOurs()) (void)::unlink(paths.socket.c_str());
    ::close(listener);
    listener = -1;
    (void)::unlink(paths.pid.c_str());
    {
      std::lock_guard<std::mutex> lock(stateMutex);
      for (auto& connection : connections)
        if (connection->fd >= 0) ::shutdown(connection->fd, SHUT_RDWR);
    }
    // Callers waiting for a section or for a queued store operation return
    // now; an operation already running on a store's thread completes.
    stores.beginClose();
    for (auto& connection : connections)
      if (connection->thread.joinable()) connection->thread.join();
    connections.clear();
    if (warmThread.joinable()) warmThread.join();
    if (resourceThread.joinable()) resourceThread.join();
    // Release the lock first so the next daemon can start; it waits a bounded
    // time for these stores to close.
    ::close(lockFD);
    lockFD = -1;
    stores.closeAll();
    log("exit pid=" + std::to_string(::getpid()));
    return 0;
  }

public:

  Server(const Paths& resolved, Hooks callbacks, int heldLock) : paths(resolved), hooks(std::move(callbacks)), lockFD(heldLock)
  {
    stores.configure(sectionWaitMs());
  }

  StoreTable& table(void) { return stores; }

  int run(void)
  {
    identity = executableIdentity();
    digest = executableDigest();
    if (identity.empty() || digest.empty())
    {
      log("cannot identify the daemon executable");
      return 1;
    }

    // The lock is held, so whatever socket is there is stale.
    (void)::unlink(paths.socket.c_str());
    listener = ::socket(AF_UNIX, SOCK_STREAM, 0);
    sockaddr_un address = {};
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, paths.socket.c_str(), paths.socket.size() + 1);
    if (listener < 0 || ::fcntl(listener, F_SETFD, FD_CLOEXEC) != 0 ||
        ::bind(listener, reinterpret_cast<sockaddr *>(&address), socklen_t(sizeof(address))) != 0 ||
        ::chmod(paths.socket.c_str(), 0600) != 0 || ::listen(listener, 256) != 0 ||
        ::fcntl(listener, F_SETFL, ::fcntl(listener, F_GETFL) | O_NONBLOCK) != 0 || ::lstat(paths.socket.c_str(), &socketIdentity) != 0)
    {
      log(std::string("cannot listen on ") + paths.socket + ": " + std::strerror(errno));
      return 1;
    }
    {
      const int fd = ::open(paths.pid.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
      if (fd >= 0)
      {
        const std::string text = std::to_string(::getpid()) + "\n";
        (void)!::write(fd, text.data(), text.size());
        ::close(fd);
      }
    }
    log("start pid=" + std::to_string(::getpid()) + " sha256=" + digest + " state=" + paths.state);
    if (hooks.warm) warmThread = std::thread([this] { hooks.warm(paths.state); });
    (void)stateStillPresent();
    lastActivityMs = nowMs();

    for (;;)
    {
      struct pollfd events[2] = {{listener, POLLIN, 0}, {selfPipe[0], POLLIN, 0}};
      const int ready = ::poll(events, 2, 200);
      if (ready > 0 && (events[1].revents & POLLIN))
      {
        uint8_t signals[16];
        const ssize_t got = ::read(selfPipe[0], signals, sizeof(signals));
        for (ssize_t index = 0; index < got; ++index)
          if (signals[index] == SIGTERM || signals[index] == SIGINT)
          {
            log("terminate requested");
            interruptCommands();
          }
      }
      if (ready > 0 && (events[0].revents & POLLIN)) accept();
      // TidesDB's background threads open log and table files without
      // O_CLOEXEC long after a store opened; keep every descriptor
      // close-on-exec (the daemon never wants one inherited).
      MothershipInlineTidesDBStore::markNewDescriptorsCloseOnExec({STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO});

      size_t live = 0;
      bool drain = false;
      int64_t idleSince = 0, terminateBy = 0;
      {
        std::lock_guard<std::mutex> lock(stateMutex);
        reap();
        live = liveConnections();
        drain = draining;
        idleSince = lastActivityMs;
        terminateBy = terminateDeadlineMs;
      }
      const int64_t now = nowMs();
      if (terminateBy != 0 && (live == 0 || now >= terminateBy)) return shutdown("terminated");
      if (drain && live == 0) return shutdown("drained");
      if (live != 0) continue;
      if (!stateStillPresent()) return shutdown("state directory removed");
      if (!socketStillOurs()) return shutdown("socket removed");
      if (now - idleSince < idleMs()) continue;
      if (hooks.ownsLiveResources && now >= nextResourceCheckMs) ownsResources = checkLiveResources(now, idleSince);
      if (!ownsResources) return shutdown("idle");
    }
  }
};

inline void closeInheritedDescriptors(int keep)
{
  for (int descriptor : MothershipInlineTidesDBStore::openDescriptors())
    if (descriptor > STDERR_FILENO && descriptor != keep) ::close(descriptor);
}

// `<self> --daemon <directory>`; started only by a client holding the lock.
inline int daemonMain(int argc, char *argv[], Hooks hooks)
{
  if (argc < 3 || std::strcmp(argv[1], daemonFlag) != 0) return 2;
  int lockFD = -1;
  if (const char *inherited = ::getenv(lockFDEnvironment); inherited && inherited[0] != '\0') lockFD = std::atoi(inherited);
  ::unsetenv(lockFDEnvironment);
  closeInheritedDescriptors(lockFD);

  Paths paths;
  std::string why;
  if (!resolvePaths(paths, why) || paths.directory != argv[2]) return 2;
  if (lockFD < 0)
  {
    lockFD = ::open(paths.lock.c_str(), O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (lockFD < 0) return 2;
  }
  // The client passes the descriptor it locked; flock on that same open file
  // description succeeds.  Anything else means another daemon owns the lock.
  if (::flock(lockFD, LOCK_EX | LOCK_NB) != 0) return 0;
  (void)::fcntl(lockFD, F_SETFD, FD_CLOEXEC);
  if (::chdir("/") != 0) return 2;
#if defined(__linux__)
  // Started through /proc/self/exe, it would otherwise show as "exe".
  (void)::prctl(PR_SET_NAME, "mothershipd");
#endif

  if (::pipe(selfPipe) != 0) return 2;
  for (int fd : selfPipe)
  {
    (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
    (void)::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL) | O_NONBLOCK);
  }
  struct sigaction action = {};
  action.sa_handler = signalHandler;
  sigemptyset(&action.sa_mask);
  (void)::sigaction(SIGTERM, &action, nullptr);
  (void)::sigaction(SIGINT, &action, nullptr);
  ::signal(SIGPIPE, SIG_IGN);
  ::signal(SIGHUP, SIG_IGN);

  Server server(paths, std::move(hooks), lockFD);
  static std::unique_ptr<LocalBackend> local;
  local = std::make_unique<LocalBackend>(server.table());
  MothershipInlineTidesDBStore::backend() = local.get();
  MothershipInlineTidesDBStore::directOpenForbidden() = true;
  const int status = server.run();
  MothershipInlineTidesDBStore::backend() = nullptr;
  return status;
}

// ---- the client -------------------------------------------------------------

struct HelloResult {
  Reply status = Reply::failed;
  std::string message;
  pid_t pid = 0;
  std::string digest;
  std::string token;
};

inline int connectSocket(const std::string& path)
{
#if defined(SOCK_CLOEXEC)
  const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
#else
  const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd >= 0) (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
#endif
  if (fd < 0) return -1;
#if defined(SO_NOSIGPIPE)
  const int one = 1;
  (void)::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
  sockaddr_un address = {};
  address.sun_family = AF_UNIX;
  std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
  int rc = 0;
  do { rc = ::connect(fd, reinterpret_cast<sockaddr *>(&address), socklen_t(sizeof(address))); } while (rc != 0 && errno == EINTR);
  if (rc != 0 || !samePeer(fd))
  {
    ::close(fd);
    return -1;
  }
  return fd;
}

inline bool exchangeHello(int fd, Intent intent, const std::string& token, bool withDigest, HelloResult& result)
{
  Writer out;
  out.u8(uint8_t(Op::hello));
  out.u32(protocolVersion);
  out.text(executableIdentity());
  out.text(withDigest ? executableDigest() : std::string());
  out.text(token);
  out.u8(uint8_t(intent));
  std::string reply;
  if (!sendFrame(fd, out.bytes) || !receiveFrame(fd, reply)) return false;
  Reader in(reply);
  result.status = Reply(in.u8());
  in.text(result.message);
  result.pid = pid_t(in.u64());
  in.text(result.digest);
  in.text(result.token);
  return in.done();
}

// The hello is bounded by the start wait: a daemon that accepted (or whose
// backlog holds) the connection but never answers, because it is stuck or
// still warming its stores, makes the command retry and then fail with
// "unavailable" instead of waiting forever. The bound is cleared after the
// hello so a session keeps the timeouts its caller sets.
inline bool hello(int fd, Intent intent, const std::string& token, HelloResult& result)
{
  const int64_t waitMs = startWaitMs();
  struct timeval bounded = {time_t(waitMs / 1000), suseconds_t((waitMs % 1000) * 1000)};
  struct timeval unbounded = {0, 0};
  (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &bounded, sizeof(bounded));
  (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &bounded, sizeof(bounded));
  bool answered = exchangeHello(fd, intent, token, false, result);
  if (answered && result.status == Reply::needDigest)
    answered = exchangeHello(fd, intent, token, true, result) && result.status != Reply::needDigest;
  (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &unbounded, sizeof(unbounded));
  (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &unbounded, sizeof(unbounded));
  return answered;
}

inline bool tryLock(const std::string& path, int& fd)
{
  fd = ::open(path.c_str(), O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (fd < 0) return false;
  if (::flock(fd, LOCK_EX | LOCK_NB) == 0) return true;
  ::close(fd);
  fd = -1;
  return false;
}

// Starts `<daemon executable> --daemon <dir>` fully detached (own session,
// stdio on /dev/null, no inherited descriptor but the lock it now owns).
inline bool spawnDaemon(const Paths& paths, int lockFD)
{
  const std::string executable = daemonExecutable();
  std::vector<std::string> environment;
  const std::string lockVariable = std::string(lockFDEnvironment) + "=";
  for (char **entry = environ; entry && *entry; ++entry)
    if (std::strncmp(*entry, lockVariable.c_str(), lockVariable.size()) != 0) environment.emplace_back(*entry);
  environment.push_back(lockVariable + "3");
  std::vector<char *> envp;
  for (std::string& entry : environment) envp.push_back(entry.data());
  envp.push_back(nullptr);
  std::string name = "mothership", flag = daemonFlag, directory = paths.directory;
  char *argv[] = {name.data(), flag.data(), directory.data(), nullptr};
  const int null = ::open("/dev/null", O_RDWR | O_CLOEXEC);
  if (null < 0) return false;

  const pid_t child = ::fork();
  if (child == 0)
  {
    (void)::setsid();
    const pid_t grandchild = ::fork();
    if (grandchild != 0) ::_exit(grandchild < 0 ? 1 : 0);
    if (::dup2(null, STDIN_FILENO) < 0 || ::dup2(null, STDOUT_FILENO) < 0 || ::dup2(null, STDERR_FILENO) < 0) ::_exit(126);
    if (lockFD != 3)
    {
      if (::dup2(lockFD, 3) < 0) ::_exit(126);
    }
    else (void)::fcntl(3, F_SETFD, 0);
    ::execve(executable.c_str(), argv, envp.data());
    ::_exit(127);
  }
  ::close(null);
  if (child < 0) return false;
  int status = 0;
  while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {}
  return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

inline std::mutex& tokenMutex(void) { static std::mutex mutex; return mutex; }
inline std::string& sessionToken(void) { static std::string token; return token; }

// Connects to the daemon for this state directory, starting it if needed.
// Returns the connected descriptor or -1 with why set.
inline int connectSession(std::string& why)
{
  Paths paths;
  if (!resolvePaths(paths, why)) return -1;
  int64_t deadline = nowMs() + startWaitMs();
  bool waitingForDrain = false;
  uint32_t spawned = 0;
  std::string last = "no daemon is listening";
  int64_t nextProbeMs = 0;
  for (uint32_t attempt = 0;; ++attempt)
  {
    // While a daemon drains, wait for its lock and only now and then ask
    // again: the drain is quicker without a stream of probes.
    const bool probe = !waitingForDrain || nowMs() >= nextProbeMs;
    if (probe && waitingForDrain) nextProbeMs = nowMs() + 500;
    const int fd = probe ? connectSocket(paths.socket) : -1;
    if (fd >= 0)
    {
      std::string token;
      {
        std::lock_guard<std::mutex> lock(tokenMutex());
        token = sessionToken();
      }
      HelloResult result;
      if (hello(fd, Intent::session, token, result))
      {
        if (result.status == Reply::ok)
        {
          std::lock_guard<std::mutex> lock(tokenMutex());
          sessionToken() = result.token;
          return fd;
        }
        if (result.status == Reply::versionMismatch)
        {
          // Ask the old daemon to drain, then start ours once it is gone.
          ::close(fd);
          const int drainFD = connectSocket(paths.socket);
          HelloResult drained;
          if (drainFD >= 0) (void)hello(drainFD, Intent::drain, std::string(), drained);
          if (drainFD >= 0) ::close(drainFD);
          if (!waitingForDrain) deadline = nowMs() + drainWaitMs();
          waitingForDrain = true;
          last = "an older Mothership daemon (pid " + std::to_string(result.pid) + ") is draining";
        }
        else
        {
          ::close(fd);
          last = "the Mothership daemon is " + result.message;
          if (result.status == Reply::refusedDraining && !waitingForDrain)
          {
            deadline = nowMs() + drainWaitMs();
            waitingForDrain = true;
          }
        }
      }
      else
      {
        ::close(fd);
        last = "the Mothership daemon closed the connection or did not answer";
      }
    }
    int lockFD = -1;
    if (tryLock(paths.lock, lockFD))
    {
      const bool started = spawned < 3 && spawnDaemon(paths, lockFD);
      ::close(lockFD);
      if (started)
      {
        ++spawned;
        nextProbeMs = 0;
      }
      else last = "cannot start the Mothership daemon (see " + paths.log + ")";
    }
    if (nowMs() >= deadline)
    {
      why = "Mothership daemon unavailable at " + paths.directory + ": " + last;
      return -1;
    }
    ::usleep(attempt < 50 ? 2'000 : 20'000);
  }
}

class ClientBackend final : public MothershipStoreBackend {
private:

  struct Connection {
    int fd = -1;
    pid_t pid = 0;
    std::set<std::string> attached;
    bool inSection = false;
    bool broken = false;
    std::string brokenReason;
    ~Connection() { if (fd >= 0) ::close(fd); }
  };

  // One connection per thread: sections are per thread, and a forked child
  // gets its own.
  static Connection& connection(void)
  {
    thread_local Connection current;
    if (current.pid != ::getpid())
    {
      if (current.fd >= 0) ::close(current.fd);
      current.fd = -1;
      current.attached.clear();
      current.inSection = current.broken = false;
      current.pid = ::getpid();
    }
    return current;
  }

  static void drop(Connection& current, const std::string& reason)
  {
    if (current.fd >= 0) ::close(current.fd);
    current.fd = -1;
    current.attached.clear();
    if (current.inSection)
    {
      // The daemon released this section with the connection; the rest of
      // the registry method must not run unprotected.
      current.broken = true;
      current.brokenReason = reason;
    }
  }

  static bool ensure(Connection& current, String *failure)
  {
    if (current.broken) return fail(failure, current.brokenReason);
    if (current.fd >= 0) return true;
    std::string why;
    current.fd = connectSession(why);
    if (current.fd < 0) return fail(failure, why);
    const int64_t waitSeconds = sectionWaitMs() / 1000 + 60;
    struct timeval timeout = {time_t(waitSeconds), 0};
    (void)::setsockopt(current.fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    return true;
  }

  // One request/response.  Returns false with failure set on a transport
  // error (the connection is dropped) and sets daemonFailed when the daemon
  // answered with a failure.
  static bool exchange(Connection& current, const std::string& request, std::string& reply, String *failure)
  {
    if (!ensure(current, failure)) return false;
    if (sendFrame(current.fd, request) && receiveFrame(current.fd, reply)) return true;
    drop(current, "Mothership daemon connection lost");
    return fail(failure, "Mothership daemon connection lost");
  }

  static bool attachOn(Connection& current, const MothershipStoreIdentity& store, String *failure)
  {
    if (current.attached.count(store.path)) return true;
    Writer out;
    out.u8(uint8_t(Op::attach));
    out.identity(store);
    std::string reply;
    if (!exchange(current, out.bytes, reply, failure)) return false;
    Reader in(reply);
    const Reply status = Reply(in.u8());
    std::string message;
    in.text(message);
    const uint64_t device = in.u64();
    const uint64_t inode = in.u64();
    if (!in.done()) return fail(failure, "malformed Mothership daemon reply");
    if (status != Reply::ok) return fail(failure, message);
    // The daemon may run in other namespaces: insist it opened the very store
    // this process would have opened.
    struct stat st = {};
    if (::stat(store.path.c_str(), &st) != 0 || uint64_t(st.st_dev) != device || uint64_t(st.st_ino) != inode)
      return fail(failure, "Mothership daemon serves a different store at " + store.path);
    current.attached.insert(store.path);
    return true;
  }

  static MothershipStoreIdentity normalized(const MothershipStoreIdentity& store)
  {
    MothershipStoreIdentity absolute = store;
    absolute.path = absolutePath(store.path);
    return absolute;
  }

  static bool lost(const String& transport)
  {
    return MothershipInlineTidesDBStore::text(transport) == "Mothership daemon connection lost";
  }

  // Runs one store request.  A request that cannot change the store retries
  // once on a fresh connection when the daemon went away outside a section.
  template <typename Build, typename Parse>
  static bool call(const MothershipStoreIdentity& requested, bool idempotent, bool attachFirst, String *failure, Build&& build, Parse&& parse)
  {
    const MothershipStoreIdentity store = normalized(requested);
    for (int attempt = 0; attempt < 2; ++attempt)
    {
      Connection& current = connection();
      const bool retryable = idempotent && !current.inSection && attempt == 0;
      String transport;
      if (attachFirst && !attachOn(current, store, &transport))
      {
        if (retryable && lost(transport)) continue;
        return fail(failure, MothershipInlineTidesDBStore::text(transport));
      }
      Writer out;
      build(out, store);
      std::string reply;
      if (!exchange(current, out.bytes, reply, &transport))
      {
        if (retryable && lost(transport)) continue;
        return fail(failure, MothershipInlineTidesDBStore::text(transport));
      }
      Reader in(reply);
      const Reply status = Reply(in.u8());
      std::string message;
      in.text(message);
      if (status != Reply::ok)
      {
        if (failure) failure->assign(message.c_str());
        return false;
      }
      if (!parse(in) || !in.done()) return fail(failure, "malformed Mothership daemon reply");
      if (failure) failure->clear();
      return true;
    }
    return false;
  }

public:

  bool attach(const MothershipStoreIdentity& requested, String *failure) override
  {
    const MothershipStoreIdentity store = normalized(requested);
    for (int attempt = 0; attempt < 2; ++attempt)
    {
      Connection& current = connection();
      String transport;
      if (attachOn(current, store, &transport))
      {
        if (failure) failure->clear();
        return true;
      }
      if (current.inSection || attempt == 1 || !lost(transport)) return fail(failure, MothershipInlineTidesDBStore::text(transport));
    }
    return false;
  }

  // A store too damaged to open is exactly what repair is for, so it does not
  // attach first.
  bool repair(const MothershipStoreIdentity& store, bool forceRewrite, MothershipInlineTidesDBReport& report, String *failure) override
  {
    return call(store, false, false, failure,
                [&](Writer& out, const MothershipStoreIdentity& absolute) {
                  out.u8(uint8_t(Op::repair));
                  out.identity(absolute);
                  out.u8(forceRewrite ? 1 : 0);
                },
                [&](Reader& in) {
                  readReport(in, report);
                  return in.ok;
                });
  }

  bool read(const MothershipStoreIdentity& store, const String& family, const String& key, String& value, String *failure) override
  {
    value.clear();
    return call(store, true, true, failure,
                [&](Writer& out, const MothershipStoreIdentity& absolute) {
                  out.u8(uint8_t(Op::read));
                  out.identity(absolute);
                  out.text(family);
                  out.text(key);
                },
                [&](Reader& in) { return in.text(value); });
  }

  bool write(const MothershipStoreIdentity& store, const String& family, const String& key, const String& value, String *failure) override
  {
    return call(store, false, true, failure,
                [&](Writer& out, const MothershipStoreIdentity& absolute) {
                  out.u8(uint8_t(Op::write));
                  out.identity(absolute);
                  out.text(family);
                  out.text(key);
                  out.text(value);
                },
                [](Reader&) { return true; });
  }

  bool remove(const MothershipStoreIdentity& store, const String& family, const String& key, String *failure) override
  {
    return call(store, false, true, failure,
                [&](Writer& out, const MothershipStoreIdentity& absolute) {
                  out.u8(uint8_t(Op::remove));
                  out.identity(absolute);
                  out.text(family);
                  out.text(key);
                },
                [](Reader&) { return true; });
  }

  bool listValues(const MothershipStoreIdentity& store, const String& family, Vector<String>& values, String *failure) override
  {
    values.clear();
    return call(store, true, true, failure,
                [&](Writer& out, const MothershipStoreIdentity& absolute) {
                  out.u8(uint8_t(Op::listValues));
                  out.identity(absolute);
                  out.text(family);
                },
                [&](Reader& in) {
                  const uint32_t count = in.u32();
                  for (uint32_t index = 0; in.ok && index < count; ++index)
                  {
                    String item;
                    if (!in.text(item)) return false;
                    values.push_back(item);
                  }
                  return in.ok;
                });
  }

  bool beginSection(String *failure) override
  {
    Connection& current = connection();
    current.inSection = true;
    current.broken = false;
    Writer out;
    out.u8(uint8_t(Op::sectionBegin));
    std::string reply;
    String transport;
    if (!exchange(current, out.bytes, reply, &transport))
    {
      current.broken = true;
      current.brokenReason = MothershipInlineTidesDBStore::text(transport);
      return fail(failure, current.brokenReason);
    }
    Reader in(reply);
    const Reply status = Reply(in.u8());
    std::string message;
    in.text(message);
    if (status == Reply::ok) return true;
    // Without the section the method's operations must not run.
    current.broken = true;
    current.brokenReason = message;
    return fail(failure, message);
  }

  void endSection(void) override
  {
    Connection& current = connection();
    const bool held = current.inSection && !current.broken;
    current.inSection = false;
    current.broken = false;
    current.brokenReason.clear();
    if (!held || current.fd < 0) return;
    Writer out;
    out.u8(uint8_t(Op::sectionEnd));
    std::string reply;
    if (!sendFrame(current.fd, out.bytes) || !receiveFrame(current.fd, reply)) drop(current, "Mothership daemon connection lost");
  }
};

// Every Mothership process but the daemon: reach the stores only through it.
// A program other than mothership names the mothership executable whose
// daemon serves it; call this before any store access.
inline void installClient(const char *mothershipExecutable = nullptr)
{
  if (mothershipExecutable && mothershipExecutable[0] != 0) namedDaemonExecutable() = mothershipExecutable;
  static ClientBackend client;
  MothershipInlineTidesDBStore::backend() = &client;
  MothershipInlineTidesDBStore::directOpenForbidden() = true;
}

// `mothership stop`: drain the daemon (it serves its connected commands to
// completion, admits no new one) and wait until it has exited.
inline int stopCommand(void)
{
  Paths paths;
  std::string why;
  if (!resolvePaths(paths, why, false))
  {
    std::fprintf(stderr, "stop success=0 failure=%s\n", why.c_str());
    return EXIT_FAILURE;
  }
  struct stat st = {};
  if (::lstat(paths.directory.c_str(), &st) != 0)
  {
    std::printf("stop success=1 running=0\n");
    return EXIT_SUCCESS;
  }
  if (!S_ISDIR(st.st_mode) || st.st_uid != ::geteuid() || (st.st_mode & 0077) != 0)
  {
    std::fprintf(stderr, "stop success=0 failure=Mothership daemon directory %s is not a private directory owned by this user\n", paths.directory.c_str());
    return EXIT_FAILURE;
  }
  HelloResult result;
  const int fd = connectSocket(paths.socket);
  const bool reached = fd >= 0 && hello(fd, Intent::drain, std::string(), result) &&
      (result.status == Reply::ok || result.status == Reply::refusedShutdown);
  if (fd >= 0) ::close(fd);
  if (!reached)
  {
    std::printf("stop success=1 running=0\n");
    return EXIT_SUCCESS;
  }
  const int64_t deadline = nowMs() + drainWaitMs();
  for (;;)
  {
    int lockFD = -1;
    if (tryLock(paths.lock, lockFD))
    {
      ::close(lockFD);
      // The daemon releases its lock before closing its stores; report it
      // stopped once the process itself has finished. The daemon is not this
      // process's child, and whatever adopted it may never reap it, so an
      // exited daemon left as a zombie counts as finished.
      const int64_t exitDeadline = nowMs() + 10'000;
      while (result.pid > 1 && nowMs() < exitDeadline && !prodigyProcessFinished(result.pid)) ::usleep(5'000);
      std::printf("stop success=1 running=1 pid=%lld\n", (long long)result.pid);
      return EXIT_SUCCESS;
    }
    if (nowMs() >= deadline)
    {
      std::fprintf(stderr, "stop success=0 failure=Mothership daemon pid %lld is still draining\n", (long long)result.pid);
      return EXIT_FAILURE;
    }
    ::usleep(20'000);
  }
}

} // namespace MothershipDaemon
