#pragma once

// Mothership's control stores (cluster registry, provider credentials, ACME
// accounts) were once opened by every command.  TidesDB 10 starts a fresh value-log segment
// on every tidesdb_open, and a family that separates values at or above the
// database threshold (1 KiB by default) leaves one sealed segment behind for
// every open that persisted such a value.  Dead values are reclaimed only once
// a whole segment's worth of garbage (256 MiB) accumulates, so a registry of a
// few KiB records grows one segment per command until it reaches the engine's
// VLOG_MAX_SEGMENTS (4096) and tidesdb_open fails forever after.
//
// Every family of these stores therefore keeps its values inline in the klog,
// through the owner every Prodigy TidesDB store shares
// (prodigy/tidesdb.inline.store.h).  MothershipInlineTidesDB prepares the
// store with it before the Basics wrapper ever opens it.
//
// Preparation runs under <path>.store-format.lock and a rewrite additionally
// holds the store's own TidesDB LOCK, so no handle of any binary can open the
// store while it is copied or swapped.
//
// One process owns a store: the Mothership daemon (mothership.daemon.h) opens
// every control store once, keeps it open, and serves every Mothership command
// through a MothershipStoreBackend.  The store-format lock is that owner's
// single-opener guard: it is held from preparation until close and a second
// process that tries to open the store fails closed at once instead of
// queueing.  Processes without a backend (unit tests) open stores directly
// under the same guard.

#include <algorithm>
#include <cctype>
#include <memory>
#include <mutex>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <string>
#include <system_error>
#include <vector>

#include <dirent.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/evp.h>

#include <databases/embedded/tidesdb.h>
#include <prodigy/tidesdb.inline.store.h>
constexpr uint64_t mothershipTidesDBValueLogSegmentCap = prodigyTidesDBValueLogSegmentCap;
constexpr uint64_t mothershipInlineTidesDBRewriteSegmentThreshold = prodigyInlineTidesDBRewriteSegmentThreshold;
constexpr const char *mothershipInlineTidesDBRepairCommand = "mothership repairRegistryStore";
// How long the Mothership daemon waits for a predecessor daemon that is closing
// the store.  Every other opener fails closed at once.
constexpr int64_t mothershipInlineTidesDBOwnerHandoffWaitMs = 30'000;

using MothershipInlineTidesDBReport = ProdigyInlineTidesDBReport;

namespace MothershipInlineTidesDBStore {

using namespace ProdigyInlineTidesDBStore;

inline std::string repairAdvice(void)
{
  return "; stop every Mothership process using it and run `" + std::string(mothershipInlineTidesDBRepairCommand) +
      "`, or set PRODIGY_MOTHERSHIP_TIDESDB_PATH to its parent directory first";
}

inline bool rewrite(const std::string& path, const std::vector<std::string>& declared, MothershipInlineTidesDBReport& report, String *failure)
{
  return ProdigyInlineTidesDBStore::rewrite(path, declared, report, failure, "Mothership", repairAdvice());
}

inline bool prepare(const std::string& path, const std::vector<std::string>& declared, bool forceRewrite,
                    MothershipInlineTidesDBReport& report, String *failure)
{
  return ProdigyInlineTidesDBStore::prepare(path, declared, forceRewrite, report, failure, "Mothership", repairAdvice());
}

} // namespace MothershipInlineTidesDBStore

// Names one control store exactly as its handle declared it, so the owner opens
// it with the same families and durability the handle would have.
struct MothershipStoreIdentity {
  std::string path;
  std::vector<std::string> families; // sorted, unique
  uint8_t durability = 0;
};

// Serves control-store access to a process that does not own the stores.  The
// Mothership binary installs one before any command runs: commands reach the
// daemon's single open handle, and the daemon reaches its own store table.
// Every operation is one short critical section in the owner; a
// MothershipStoreSection widens that to one whole registry method.
class MothershipStoreBackend {
public:
  virtual ~MothershipStoreBackend() = default;
  virtual bool attach(const MothershipStoreIdentity& store, String *failure) = 0;
  // Closes, re-prepares (optionally rewriting) and reopens the store.
  virtual bool repair(const MothershipStoreIdentity& store, bool forceRewrite, MothershipInlineTidesDBReport& report, String *failure) = 0;
  virtual bool read(const MothershipStoreIdentity& store, const String& family, const String& key, String& value, String *failure) = 0;
  virtual bool write(const MothershipStoreIdentity& store, const String& family, const String& key, const String& value, String *failure) = 0;
  virtual bool remove(const MothershipStoreIdentity& store, const String& family, const String& key, String *failure) = 0;
  virtual bool listValues(const MothershipStoreIdentity& store, const String& family, Vector<String>& values, String *failure) = 0;
  // Excludes every other caller's store operations until the matching end.
  // Never held across network, SSH or provider I/O, or while waiting on a
  // file lock: registry methods take those first.
  virtual bool beginSection(String *failure) = 0;
  virtual void endSection(void) = 0;
};

namespace MothershipInlineTidesDBStore {

inline MothershipStoreBackend*& backend(void)
{
  static MothershipStoreBackend *installed = nullptr;
  return installed;
}

// Set by a process that must never open a control store itself (every
// Mothership process but the daemon).  A client handle without a backend then
// fails closed instead of opening the store.
inline bool& directOpenForbidden(void)
{
  static bool forbidden = false;
  return forbidden;
}

inline uint32_t& sectionDepth(void)
{
  thread_local uint32_t depth = 0;
  return depth;
}

inline bool insideSection(void)
{
  return sectionDepth() > 0;
}

// Without a backend (unit tests opening a store directly) a section only
// serializes this process's threads; the single-opener guard excludes others.
inline std::recursive_mutex& directSectionMutex(void)
{
  static std::recursive_mutex mutex;
  return mutex;
}

inline std::vector<int> openDescriptors(void)
{
  std::vector<int> descriptors;
#if defined(__linux__)
  const char *directory = "/proc/self/fd";
#else
  const char *directory = "/dev/fd";
#endif
  DIR *handle = ::opendir(directory);
  if (handle == nullptr) return descriptors;
  const int own = ::dirfd(handle);
  for (struct dirent *entry = ::readdir(handle); entry != nullptr; entry = ::readdir(handle))
  {
    char *end = nullptr;
    const long value = std::strtol(entry->d_name, &end, 10);
    if (end == entry->d_name || *end != '\0' || value < 0 || value == own) continue;
    descriptors.push_back(int(value));
  }
  ::closedir(handle);
  std::sort(descriptors.begin(), descriptors.end());
  return descriptors;
}

// TidesDB opens its manifest, WAL and log files without O_CLOEXEC.  Mark every
// descriptor an open created close-on-exec so no exec'd child inherits a
// store handle.
inline void markNewDescriptorsCloseOnExec(const std::vector<int>& before)
{
  for (int descriptor : openDescriptors())
  {
    if (std::binary_search(before.begin(), before.end(), descriptor)) continue;
    const int flags = ::fcntl(descriptor, F_GETFD);
    if (flags >= 0 && (flags & FD_CLOEXEC) == 0) (void)::fcntl(descriptor, F_SETFD, flags | FD_CLOEXEC);
  }
}

} // namespace MothershipInlineTidesDBStore

// Makes one registry method atomic against every other Mothership command:
// reentrant per thread, so nested registry calls share the outermost section.
class MothershipStoreSection {
private:

  MothershipStoreBackend *heldBackend = nullptr;
  bool outermost = false;

public:

  MothershipStoreSection()
  {
    if (MothershipInlineTidesDBStore::sectionDepth()++ != 0) return;
    outermost = true;
    heldBackend = MothershipInlineTidesDBStore::backend();
    if (heldBackend) (void)heldBackend->beginSection(nullptr);
    else MothershipInlineTidesDBStore::directSectionMutex().lock();
  }

  MothershipStoreSection(const MothershipStoreSection&) = delete;
  MothershipStoreSection& operator=(const MothershipStoreSection&) = delete;

  ~MothershipStoreSection()
  {
    --MothershipInlineTidesDBStore::sectionDepth();
    if (!outermost) return;
    if (heldBackend) heldBackend->endSection();
    else MothershipInlineTidesDBStore::directSectionMutex().unlock();
  }
};

// The Basics wrapper for a Mothership control store whose families are all
// declared up front and kept inline.  Hides the wrapper's data operations so
// that the first one prepares the store and an undeclared family (which the
// wrapper would create with value separation) fails closed.
//
// A client handle (every registry) forwards to the installed backend when
// there is one.  Only an owner handle, which the daemon's store table alone
// constructs, opens the store itself while a backend is installed.
class MothershipInlineTidesDB : public TidesDB {
public:

  enum class Role : uint8_t {
    client,
    owner
  };

private:

  std::vector<std::string> declaredFamilies;
  uint8_t durabilityCode = 0;
  Role role = Role::client;
  bool prepared = false;
  // The store-format lock, held from preparation until close.
  MothershipInlineTidesDBStore::FileLock accessLock;
  std::string accessStore;

  MothershipStoreBackend *forwarding(void) const
  {
    return role == Role::client ? MothershipInlineTidesDBStore::backend() : nullptr;
  }

  bool admit(const String& columnFamilyName, String *failure)
  {
    if (!std::binary_search(declaredFamilies.begin(), declaredFamilies.end(), MothershipInlineTidesDBStore::text(columnFamilyName)))
      return MothershipInlineTidesDBStore::fail(failure, "column family " + MothershipInlineTidesDBStore::text(columnFamilyName) +
                                                             " is not declared for the inline Mothership store");
    return prepare(failure);
  }

public:

  MothershipInlineTidesDB(const String& path, Durability durability, std::vector<std::string> families, Role handleRole = Role::client)
      : TidesDB(path, durability), declaredFamilies(std::move(families)), durabilityCode(uint8_t(durability)), role(handleRole)
  {
    std::sort(declaredFamilies.begin(), declaredFamilies.end());
    declaredFamilies.erase(std::unique(declaredFamilies.begin(), declaredFamilies.end()), declaredFamilies.end());
  }

  ~MothershipInlineTidesDB()
  {
    close();
  }

  const std::vector<std::string>& families(void) const
  {
    return declaredFamilies;
  }

  MothershipStoreIdentity identity(void) const
  {
    MothershipStoreIdentity store = {};
    store.path = MothershipInlineTidesDBStore::text(path());
    store.families = declaredFamilies;
    store.durability = durabilityCode;
    return store;
  }

  // Scopes one registry method; see MothershipStoreSection.
  MothershipStoreSection section(void) const
  {
    return MothershipStoreSection();
  }

  // Closes the store before releasing the access lock, so the next owner that
  // takes the lock always finds the store closed.
  void close(void)
  {
    TidesDB::close();
    prepared = false;
    MothershipInlineTidesDBStore::unlockStoreAccess(accessLock, accessStore);
    accessStore.clear();
  }

  // Prepares the store (creating, converting or rewriting it as needed) and
  // opens it through the wrapper while still holding the store-format lock.
  // A forwarding handle asks the owner instead.  ownerWaitMs is the bounded
  // wait an owner allows a predecessor that is closing the store.
  bool prepare(String *failure = nullptr, bool forceRewrite = false, MothershipInlineTidesDBReport *report = nullptr,
               int64_t ownerWaitMs = 0)
  {
    if (MothershipStoreBackend *backend = forwarding())
    {
      MothershipInlineTidesDBReport local = {};
      if (forceRewrite || report) return backend->repair(identity(), forceRewrite, report ? *report : local, failure);
      return backend->attach(identity(), failure);
    }
    if (role == Role::client && MothershipInlineTidesDBStore::directOpenForbidden())
      return MothershipInlineTidesDBStore::fail(failure, "Mothership control stores are opened only by the Mothership daemon");
    if (prepared && !forceRewrite) return true;
    if (forceRewrite) TidesDB::close();
    const std::string store = MothershipInlineTidesDBStore::text(path());
    std::string why;
    if (!MothershipInlineTidesDBStore::ensureDirectoryHierarchy(MothershipInlineTidesDBStore::parentOf(store)))
      return MothershipInlineTidesDBStore::fail(failure, "failed to create tidesdb directory");
    if (accessLock.fd < 0)
    {
      const int locked = MothershipInlineTidesDBStore::lockStoreAccess(accessLock, store, ownerWaitMs, why);
      if (locked == TDB_ERR_LOCKED) return MothershipInlineTidesDBStore::fail(failure, MothershipInlineTidesDBStore::openFailure(locked));
      if (locked != TDB_SUCCESS) return MothershipInlineTidesDBStore::fail(failure, why);
      accessStore = store;
    }
    MothershipInlineTidesDBReport local = {};
    MothershipInlineTidesDBReport& outcome = report ? *report : local;
    const std::vector<int> before = MothershipInlineTidesDBStore::openDescriptors();
    if (!MothershipInlineTidesDBStore::prepare(store, declaredFamilies, forceRewrite, outcome, failure) || !TidesDB::open(failure))
    {
      close();
      return false;
    }
    MothershipInlineTidesDBStore::markNewDescriptorsCloseOnExec(before);
    prepared = true;
    return true;
  }

  bool write(const String& columnFamilyName, const String& key, const String& value, String *failure = nullptr)
  {
    if (!admit(columnFamilyName, failure)) return false;
    if (MothershipStoreBackend *backend = forwarding()) return backend->write(identity(), columnFamilyName, key, value, failure);
    return TidesDB::write(columnFamilyName, key, value, failure);
  }

  bool read(const String& columnFamilyName, const String& key, String& value, String *failure = nullptr)
  {
    value.clear();
    if (!admit(columnFamilyName, failure)) return false;
    if (MothershipStoreBackend *backend = forwarding()) return backend->read(identity(), columnFamilyName, key, value, failure);
    return TidesDB::read(columnFamilyName, key, value, failure);
  }

  bool remove(const String& columnFamilyName, const String& key, String *failure = nullptr)
  {
    if (!admit(columnFamilyName, failure)) return false;
    if (MothershipStoreBackend *backend = forwarding()) return backend->remove(identity(), columnFamilyName, key, failure);
    return TidesDB::remove(columnFamilyName, key, failure);
  }

  bool listValues(const String& columnFamilyName, Vector<String>& values, String *failure = nullptr)
  {
    values.clear();
    if (!admit(columnFamilyName, failure)) return false;
    if (MothershipStoreBackend *backend = forwarding()) return backend->listValues(identity(), columnFamilyName, values, failure);
    return TidesDB::listValues(columnFamilyName, values, failure);
  }
};
