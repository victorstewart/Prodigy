#pragma once

// Every TidesDB store Prodigy writes keeps its values inline in the klog: the
// Mothership control stores (cluster registry, provider credentials, ACME
// accounts) and the Brain's persistent state and secrets stores.  This header
// is their one owner of that rule.  An owner calls prepare() before the Basics
// wrapper, which can only create families with the default (separating)
// config, ever opens the store:
//
//   * missing declared families are created with keep_values_inline = 1;
//   * existing families that separate values are switched to inline in place
//     (tidesdb_cf_update_runtime_config, persisted in the manifest);
//   * a store that already carries more than a handful of value-log segments,
//     including one at the engine cap that TidesDB can no longer open, is
//     rewritten record by record into a fresh inline store, verified, fsynced
//     and atomically exchanged into place.  The old directory is kept beside
//     it as <path>.pre-inline-<UTC>-<pid>-<ns> and is never deleted
//     automatically.
//
// Two faults make value separation unusable for these stores.  TidesDB 10
// starts a fresh value-log segment on every tidesdb_open and reclaims dead
// values only once a whole segment's worth (256 MiB) accumulates, so a small
// store that separates grows one segment per open until it reaches the
// engine's VLOG_MAX_SEGMENTS (4096) and tidesdb_open fails forever after.
// And value-log reclaim races a concurrent flush (see prepare() below), which
// unlinks segments that acknowledged writes still name.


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

// TidesDB 10 src/sstable/vlog.h VLOG_MAX_SEGMENTS: an open needs one free slot
// beyond the sealed segments it adopts.
constexpr uint64_t prodigyTidesDBValueLogSegmentCap = 4096;
// An inline store settles at one segment.  Anything above this is history
// from value separation and is rewritten away long before the engine cap.
constexpr uint64_t prodigyInlineTidesDBRewriteSegmentThreshold = 16;

struct ProdigyInlineTidesDBReport {
  uint32_t familiesCreated = 0;
  uint32_t familiesConverted = 0;
  bool rewritten = false;
  bool mergedAtCap = false;
  uint64_t segmentsBefore = 0;
  uint64_t segmentsAfter = 0;
  uint64_t records = 0;
  uint32_t families = 0;
  std::string backupPath;
};

namespace ProdigyInlineTidesDBStore {

inline const char *describe(int rc)
{
  switch (rc)
  {
    case TDB_SUCCESS: return "success";
    case TDB_ERR_MEMORY: return "memory error";
    case TDB_ERR_INVALID_ARGS: return "invalid args";
    case TDB_ERR_NOT_FOUND: return "not found";
    case TDB_ERR_IO: return "i/o error";
    case TDB_ERR_CORRUPTION: return "corruption";
    case TDB_ERR_EXISTS: return "already exists";
    case TDB_ERR_CONFLICT: return "conflict";
    case TDB_ERR_TOO_LARGE: return "too large";
    case TDB_ERR_MEMORY_LIMIT: return "memory limit";
    case TDB_ERR_INVALID_DB: return "invalid database";
    case TDB_ERR_LOCKED: return "locked";
    default: return "unknown";
  }
}

inline bool fail(String *failure, const std::string& message)
{
  if (failure) failure->assign(message.c_str());
  return false;
}

// Matches the Basics wrapper's wording so callers that retry a held registry
// ("tidesdb_open failed: locked (-12)") keep working.
inline std::string openFailure(int rc)
{
  return std::string("tidesdb_open failed: ") + describe(rc) + " (" + std::to_string(rc) + ")";
}

inline std::string text(const String& value)
{
  return std::string(reinterpret_cast<const char *>(value.data()), value.size());
}

inline bool segmentNumber(const char *name, uint64_t *number)
{
  const size_t length = std::strlen(name);
  constexpr size_t extension = 5; // ".vlog"
  if (length <= extension || length > 20 + extension || std::strcmp(name + length - extension, ".vlog") != 0) return false;
  uint64_t value = 0;
  for (size_t index = 0; index + extension < length; ++index)
  {
    if (!std::isdigit(static_cast<unsigned char>(name[index]))) return false;
    value = value * 10 + uint64_t(name[index] - '0');
  }
  *number = value;
  return true;
}

struct Segment {
  uint64_t number = 0;
  std::string name;
  uint64_t size = 0;
};

// Sealed segments holding nothing but the 8-byte block-manager header are
// removed by TidesDB on its next open and do not count against the cap.
inline bool listSegments(const std::string& directory, std::vector<Segment>& segments, std::string& why)
{
  segments.clear();
  DIR *handle = ::opendir(directory.c_str());
  if (handle == nullptr)
  {
    if (errno == ENOENT) return true;
    why = "cannot list " + directory + ": " + std::strerror(errno);
    return false;
  }
  for (struct dirent *entry = ::readdir(handle); entry != nullptr; entry = ::readdir(handle))
  {
    Segment segment = {};
    if (!segmentNumber(entry->d_name, &segment.number)) continue;
    struct stat st = {};
    const std::string path = directory + "/" + entry->d_name;
    if (::lstat(path.c_str(), &st) != 0 || !S_ISREG(st.st_mode))
    {
      ::closedir(handle);
      why = "unexpected value-log entry " + path;
      return false;
    }
    segment.name = entry->d_name;
    segment.size = uint64_t(st.st_size);
    segments.push_back(segment);
  }
  ::closedir(handle);
  std::sort(segments.begin(), segments.end(), [](const Segment& a, const Segment& b) { return a.number < b.number; });
  return true;
}

inline uint64_t occupiedSegmentCount(const std::vector<Segment>& segments)
{
  uint64_t count = 0;
  for (const Segment& segment : segments) if (segment.size > 8) ++count;
  return count;
}

struct FileLock {
  int fd = -1;
  FileLock() = default;
  FileLock(const FileLock&) = delete;
  FileLock& operator=(const FileLock&) = delete;
  ~FileLock() { release(); }
  void release(void) { if (fd >= 0) { ::close(fd); fd = -1; } }
};

// Stores this process already holds open. A second handle on one of them
// cannot be granted, so it fails at once as TidesDB always did.
inline std::mutex& heldStoresMutex(void) { static std::mutex mutex; return mutex; }
inline std::vector<std::string>& heldStores(void) { static std::vector<std::string> stores; return stores; }

// Takes the store's single-opener guard.  Another process holding it means
// another owner has the store open, so the open fails closed with
// TDB_ERR_LOCKED; there is no cross-process queue.  Only the daemon passes a
// nonzero waitMs, to let a predecessor daemon that already stopped serving
// finish closing the store.  It polls so that wait stays bounded.
inline int lockStoreAccess(FileLock& lock, const std::string& store, int64_t waitMs, std::string& why)
{
  const std::string path = store + ".store-format.lock";
  {
    std::lock_guard<std::mutex> guard(heldStoresMutex());
    if (std::find(heldStores().begin(), heldStores().end(), store) != heldStores().end()) return TDB_ERR_LOCKED;
  }
  lock.fd = ::open(path.c_str(), O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (lock.fd < 0)
  {
    why = "store format lock unavailable: " + path;
    return TDB_ERR_IO;
  }
  timespec start = {};
  ::clock_gettime(CLOCK_MONOTONIC, &start);
  for (;;)
  {
    if (::flock(lock.fd, LOCK_EX | LOCK_NB) == 0) break;
    if (errno != EWOULDBLOCK && errno != EINTR)
    {
      why = "store format lock unavailable: " + path;
      lock.release();
      return TDB_ERR_IO;
    }
    timespec now = {};
    ::clock_gettime(CLOCK_MONOTONIC, &now);
    const int64_t elapsedMs = int64_t(now.tv_sec - start.tv_sec) * 1000 + (now.tv_nsec - start.tv_nsec) / 1'000'000;
    if (elapsedMs >= waitMs)
    {
      lock.release();
      return TDB_ERR_LOCKED;
    }
    ::usleep(5'000);
  }
  std::lock_guard<std::mutex> guard(heldStoresMutex());
  heldStores().push_back(store);
  return TDB_SUCCESS;
}

inline void unlockStoreAccess(FileLock& lock, const std::string& store)
{
  if (lock.fd < 0) return;
  {
    std::lock_guard<std::mutex> guard(heldStoresMutex());
    auto held = std::find(heldStores().begin(), heldStores().end(), store);
    if (held != heldStores().end()) heldStores().erase(held);
  }
  lock.release();
}

// Takes the same lock TidesDB takes on <store>/LOCK (an open-file-description
// lock where the platform has one, flock otherwise), so no handle of any
// binary can hold the store open while it is copied and exchanged.
inline int lockStoreDirectory(FileLock& lock, const std::string& store)
{
  const std::string path = store + "/LOCK";
  lock.fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0644);
  if (lock.fd < 0) return TDB_ERR_IO;
#if defined(F_OFD_SETLK)
  struct flock request = {};
  request.l_type = F_WRLCK;
  request.l_whence = SEEK_SET;
  const int locked = ::fcntl(lock.fd, F_OFD_SETLK, &request);
#else
  const int locked = ::flock(lock.fd, LOCK_EX | LOCK_NB);
#endif
  if (locked == 0) return TDB_SUCCESS;
  const int error = errno;
  lock.release();
  return (error == EWOULDBLOCK || error == EAGAIN || error == EACCES) ? TDB_ERR_LOCKED : TDB_ERR_IO;
}

inline bool ensureDirectoryHierarchy(const std::string& path)
{
  for (size_t index = 1; index <= path.size(); ++index)
  {
    if (index != path.size() && path[index] != '/') continue;
    const std::string prefix = path.substr(0, index);
    if (prefix.empty() || prefix == "/") continue;
    if (::mkdir(prefix.c_str(), 0755) != 0 && errno != EEXIST) return false;
  }
  return true;
}

// reclaimDisabled opens the store with value-log reclaim switched off for that
// handle, for every open this owner makes of a store that may still hold
// separated values: a copy whose segments were merged for recovery while it is
// being read, and a store being converted in place.
inline int openStore(const std::string& path, bool reclaimDisabled, tidesdb_t **db)
{
  tidesdb_config_t config = tidesdb_default_config();
  config.db_path = const_cast<char *>(path.c_str());
  config.log_level = TDB_LOG_NONE;
  config.num_flush_threads = 1;
  config.num_compaction_threads = 1;
  config.memtable_sync_mode = TDB_SYNC_FULL;
  // Value-log reclaim waits for a segment's worth of garbage.  Making that
  // unreachable keeps the engine from reclaiming anything through this handle.
  if (reclaimDisabled) config.vlog_segment_size = size_t(1) << 60;
  *db = nullptr;
  return tidesdb_open(&config, db);
}

inline tidesdb_column_family_config_t inlineFamilyConfig(void)
{
  tidesdb_column_family_config_t config = tidesdb_default_column_family_config();
  config.keep_values_inline = 1;
  return config;
}

inline bool listFamilies(tidesdb_t *db, std::vector<std::string>& names, std::string& why)
{
  names.clear();
  char **list = nullptr;
  int count = 0;
  const int rc = tidesdb_list_column_families(db, &list, &count);
  if (rc != TDB_SUCCESS || count < 0)
  {
    why = std::string("tidesdb_list_column_families failed: ") + describe(rc);
    return false;
  }
  for (int index = 0; index < count; ++index)
  {
    if (list[index] != nullptr) names.emplace_back(list[index]);
    tidesdb_free(list[index]);
  }
  tidesdb_free(list);
  std::sort(names.begin(), names.end());
  return true;
}

inline int familyInline(tidesdb_column_family_t *family, bool& keepsInline, tidesdb_column_family_config_t *config = nullptr)
{
  tidesdb_cf_stats_t stats = {};
  int rc = TDB_ERR_LOCKED;
  for (int attempt = 0; attempt < 50 && rc == TDB_ERR_LOCKED; ++attempt)
  {
    rc = tidesdb_get_cf_stats(family, &stats);
    if (rc == TDB_ERR_LOCKED) ::usleep(20'000);
  }
  if (rc != TDB_SUCCESS) return rc;
  keepsInline = stats.config.keep_values_inline != 0;
  if (config) *config = stats.config;
  return TDB_SUCCESS;
}

// Ordered family -> (count, SHA-256 over u32le key size, key, u32le value
// size, value) digest of one store, read through TidesDB.
struct FamilyDigest {
  std::string name;
  uint64_t records = 0;
  std::string sha256;
};

class Digest {
  EVP_MD_CTX *context = nullptr;
public:
  Digest() { context = EVP_MD_CTX_new(); if (context && EVP_DigestInit_ex(context, EVP_sha256(), nullptr) != 1) { EVP_MD_CTX_free(context); context = nullptr; } }
  ~Digest() { if (context) EVP_MD_CTX_free(context); }
  Digest(const Digest&) = delete;
  Digest& operator=(const Digest&) = delete;
  bool valid(void) const { return context != nullptr; }
  bool update(const uint8_t *bytes, size_t size)
  {
    uint8_t length[4] = {uint8_t(size), uint8_t(size >> 8), uint8_t(size >> 16), uint8_t(size >> 24)};
    return context && size <= UINT32_MAX && EVP_DigestUpdate(context, length, sizeof(length)) == 1 &&
        (size == 0 || EVP_DigestUpdate(context, bytes, size) == 1);
  }
  bool finish(std::string& hex)
  {
    uint8_t out[EVP_MAX_MD_SIZE];
    unsigned int size = 0;
    if (!context || EVP_DigestFinal_ex(context, out, &size) != 1) return false;
    static constexpr char digits[] = "0123456789abcdef";
    hex.clear();
    for (unsigned int index = 0; index < size; ++index) { hex.push_back(digits[out[index] >> 4]); hex.push_back(digits[out[index] & 0xf]); }
    return true;
  }
};

// Streams every record of one family.  When target is set each record is also
// written there; batches commit every 512 records or 16 MiB.
inline bool copyFamily(tidesdb_t *source, const std::string& name, tidesdb_t *target, FamilyDigest& digest, std::string& why)
{
  digest = {};
  digest.name = name;
  tidesdb_column_family_t *family = tidesdb_get_column_family(source, name.c_str());
  tidesdb_column_family_t *targetFamily = target ? tidesdb_get_column_family(target, name.c_str()) : nullptr;
  if (family == nullptr || (target && targetFamily == nullptr)) { why = "column family vanished: " + name; return false; }
  Digest sha;
  tidesdb_txn_t *read = nullptr, *write = nullptr;
  tidesdb_iter_t *iterator = nullptr;
  uint64_t batchRecords = 0, batchBytes = 0;
  bool ok = false;
  int rc = TDB_SUCCESS;
  auto commit = [&]() -> bool {
    if (write == nullptr) return true;
    rc = tidesdb_txn_commit(write);
    tidesdb_txn_free(write);
    write = nullptr;
    batchRecords = batchBytes = 0;
    return rc == TDB_SUCCESS;
  };
  if (!sha.valid() || (rc = tidesdb_txn_begin(source, &read)) != TDB_SUCCESS ||
      (rc = tidesdb_iter_new(read, family, &iterator)) != TDB_SUCCESS)
  {
    why = "cannot iterate " + name + ": " + describe(rc);
    goto done;
  }
  rc = tidesdb_iter_seek_to_first(iterator);
  if (rc != TDB_SUCCESS && rc != TDB_ERR_NOT_FOUND) { why = "cannot seek " + name + ": " + describe(rc); goto done; }
  while (tidesdb_iter_valid(iterator))
  {
    uint8_t *key = nullptr, *value = nullptr;
    size_t keySize = 0, valueSize = 0;
    time_t expiry = -1;
    rc = tidesdb_iter_key_value(iterator, &key, &keySize, &value, &valueSize);
    if (rc != TDB_SUCCESS) { why = "cannot read a record of " + name + ": " + describe(rc); goto done; }
    // These stores never write expiring records; refusing them keeps the copy exact.
    if (tidesdb_iter_ttl(iterator, &expiry) != TDB_SUCCESS || expiry != -1)
    {
      tidesdb_free(key); tidesdb_free(value);
      why = "expiring record in " + name + " cannot be copied exactly";
      goto done;
    }
    const bool hashed = sha.update(key, keySize) && sha.update(value, valueSize);
    if (hashed && target)
    {
      if (write == nullptr && (rc = tidesdb_txn_begin(target, &write)) != TDB_SUCCESS) write = nullptr;
      if (write != nullptr) rc = tidesdb_txn_put(write, targetFamily, key, keySize, value, valueSize, 0);
    }
    tidesdb_free(key);
    tidesdb_free(value);
    if (!hashed || rc != TDB_SUCCESS) { why = "cannot copy a record of " + name + ": " + describe(rc); goto done; }
    ++digest.records;
    batchBytes += keySize + valueSize;
    if (target && (++batchRecords >= 512 || batchBytes >= (16u << 20)) && !commit())
    {
      why = "cannot commit records of " + name + ": " + describe(rc);
      goto done;
    }
    rc = tidesdb_iter_next(iterator);
    if (rc != TDB_SUCCESS)
    {
      if (rc != TDB_ERR_NOT_FOUND) { why = "cannot advance " + name + ": " + describe(rc); goto done; }
      break;
    }
  }
  if (!commit()) { why = "cannot commit records of " + name + ": " + describe(rc); goto done; }
  ok = sha.finish(digest.sha256);
  if (!ok) why = "digest failed";
done:
  if (write) { (void)tidesdb_txn_rollback(write); tidesdb_txn_free(write); }
  if (iterator) tidesdb_iter_free(iterator);
  if (read) { (void)tidesdb_txn_rollback(read); tidesdb_txn_free(read); }
  return ok;
}

inline bool digestStore(tidesdb_t *db, const std::vector<std::string>& families, std::vector<FamilyDigest>& digests, std::string& why)
{
  digests.clear();
  for (const std::string& name : families)
  {
    FamilyDigest digest = {};
    if (!copyFamily(db, name, nullptr, digest, why)) return false;
    digests.push_back(digest);
  }
  return true;
}

inline bool readFile(const std::string& path, std::string& bytes)
{
  bytes.clear();
  FILE *file = std::fopen(path.c_str(), "rb");
  if (file == nullptr) return false;
  char buffer[1 << 16];
  size_t got = 0;
  while ((got = std::fread(buffer, 1, sizeof(buffer), file)) > 0) bytes.append(buffer, got);
  const bool ok = std::ferror(file) == 0;
  std::fclose(file);
  return ok;
}

inline uint32_t le32(const std::string& bytes, size_t at)
{
  return uint32_t(uint8_t(bytes[at])) | (uint32_t(uint8_t(bytes[at + 1])) << 8) |
      (uint32_t(uint8_t(bytes[at + 2])) << 16) | (uint32_t(uint8_t(bytes[at + 3])) << 24);
}

// Validates a TidesDB 10 block-manager file ([magic "BDT"][version 10][pad4]
// then [size][checksum][payload][size][magic "BTDB"] blocks) and returns the end
// of its last block.  A crash-preallocated zero tail is allowed; any other
// unparseable byte makes the file ineligible for merging.
inline bool blockManagerEnd(const std::string& bytes, size_t& end)
{
  constexpr size_t header = 8, frame = 16;
  if (bytes.size() < header || uint8_t(bytes[0]) != 0x42 || uint8_t(bytes[1]) != 0x44 || uint8_t(bytes[2]) != 0x54 || uint8_t(bytes[3]) != 10) return false;
  size_t at = header;
  while (at < bytes.size())
  {
    if (bytes.find_first_not_of('\0', at) == std::string::npos) break;
    if (bytes.size() - at < frame) return false;
    const uint32_t size = le32(bytes, at);
    if (bytes.size() - at - frame < size) return false;
    const size_t footer = at + 8 + size;
    if (le32(bytes, footer) != size || le32(bytes, footer + 4) != 0x42445442u) return false;
    at = footer + 8;
  }
  end = at;
  return true;
}

inline bool fsyncPath(const std::string& path, bool directory)
{
  const int fd = ::open(path.c_str(), (directory ? (O_RDONLY | O_DIRECTORY) : O_RDONLY) | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) return false;
  const bool ok = ::fsync(fd) == 0;
  ::close(fd);
  return ok;
}

inline std::string parentOf(const std::string& path)
{
  const size_t slash = path.find_last_of('/');
  if (slash == std::string::npos) return ".";
  return slash == 0 ? "/" : path.substr(0, slash);
}

// A store at the cap cannot be opened because recovery adopts every sealed
// segment and then needs one more slot for appends.  Values are found by the
// id stamped in each block, never by segment, so concatenating two adjacent
// segments' blocks into the lower-numbered file keeps every value readable and
// keeps the newest-wins order among duplicate ids.  This runs only on a scratch
// copy; the live store is never edited.
inline bool mergeAdjacentSegments(const std::string& directory, std::string& why)
{
  std::vector<Segment> segments;
  if (!listSegments(directory, segments, why)) return false;
  for (size_t index = 0; index + 1 < segments.size() && index < 256; ++index)
  {
    const Segment& lower = segments[index];
    const Segment& upper = segments[index + 1];
    if (lower.size > (512u << 20) || upper.size > (512u << 20)) continue;
    std::string first, second;
    size_t firstEnd = 0, secondEnd = 0;
    if (!readFile(directory + "/" + lower.name, first) || !readFile(directory + "/" + upper.name, second) ||
        !blockManagerEnd(first, firstEnd) || !blockManagerEnd(second, secondEnd)) continue;
    first.resize(firstEnd);
    first.append(second, 8, secondEnd - 8);
    const std::string staging = directory + "/" + lower.name + ".merge";
    FILE *file = std::fopen(staging.c_str(), "wb");
    const bool written = file && std::fwrite(first.data(), 1, first.size(), file) == first.size();
    if (file) std::fclose(file);
    if (!written || ::rename(staging.c_str(), (directory + "/" + lower.name).c_str()) != 0 ||
        ::unlink((directory + "/" + upper.name).c_str()) != 0)
    {
      why = "cannot merge value-log segments in the scratch copy";
      return false;
    }
    return true;
  }
  why = "no adjacent pair of TidesDB 10 value-log segments could be merged";
  return false;
}

inline bool copyTree(const std::string& from, const std::string& to, std::string& why)
{
  namespace fs = std::filesystem;
  std::error_code error;
  if (::mkdir(to.c_str(), 0700) != 0) { why = "cannot create " + to + ": " + std::strerror(errno); return false; }
  for (fs::recursive_directory_iterator it(from, error), end; !error && it != end; it.increment(error))
  {
    const fs::path target = fs::path(to) / it->path().lexically_relative(from);
    const fs::file_status status = it->symlink_status(error);
    if (error) break;
    if (fs::is_directory(status))
    {
      if (::mkdir(target.c_str(), 0700) != 0) { why = "cannot create " + target.string(); return false; }
    }
    else if (fs::is_regular_file(status))
    {
      if (!fs::copy_file(it->path(), target, fs::copy_options::none, error)) break;
    }
    else
    {
      why = "unexpected entry in TidesDB store: " + it->path().string();
      return false;
    }
  }
  if (error) { why = "cannot copy " + from + ": " + error.message(); return false; }
  return true;
}

inline bool fsyncTree(const std::string& root)
{
  namespace fs = std::filesystem;
  std::error_code error;
  for (fs::recursive_directory_iterator it(root, error), end; !error && it != end; it.increment(error))
  {
    const fs::file_status status = it->symlink_status(error);
    if (error || !fsyncPath(it->path().string(), fs::is_directory(status))) return false;
  }
  return !error && fsyncPath(root, true);
}

inline void removeTree(const std::string& path)
{
  std::error_code ignored;
  std::filesystem::remove_all(path, ignored);
}

inline std::string stamp(void)
{
  char buffer[32] = {};
  struct timespec now = {};
  ::clock_gettime(CLOCK_REALTIME, &now);
  struct tm utc = {};
  ::gmtime_r(&now.tv_sec, &utc);
  std::strftime(buffer, sizeof(buffer), "%Y%m%dT%H%M%SZ", &utc);
  return std::string(buffer) + "-" + std::to_string(::getpid()) + "-" + std::to_string(now.tv_nsec);
}

inline bool exchange(const std::string& a, const std::string& b)
{
#if defined(__linux__) && defined(RENAME_EXCHANGE)
  return ::renameat2(AT_FDCWD, a.c_str(), AT_FDCWD, b.c_str(), RENAME_EXCHANGE) == 0;
#else
  (void)a; (void)b;
  errno = ENOTSUP;
  return false;
#endif
}

inline bool closeStore(tidesdb_t *& db)
{
  if (db == nullptr) return true;
  const int rc = tidesdb_close(db);
  db = nullptr;
  return rc == TDB_SUCCESS;
}

// Rewrites <path> into a fresh store whose every family keeps values inline.
// The caller holds the store-format lock, or is the store's only opener.
// owner names the store's owner in a failure and advice tells the operator how
// to retry it.
inline bool rewrite(const std::string& path, const std::vector<std::string>& declared, ProdigyInlineTidesDBReport& report, String *failure,
                    const std::string& owner, const std::string& advice)
{
  std::string why;
  FileLock storeLock;
  const int locked = lockStoreDirectory(storeLock, path);
  if (locked != TDB_SUCCESS) return fail(failure, openFailure(locked));

  struct stat original = {};
  if (::lstat(path.c_str(), &original) != 0 || !S_ISDIR(original.st_mode)) return fail(failure, "TidesDB store is not a directory: " + path);

  const std::string suffix = stamp();
  const std::string scratch = path + ".inline-repair-" + suffix + ".source";
  const std::string fresh = path + ".inline-repair-" + suffix + ".rewrite";
  const std::string backup = path + ".pre-inline-" + suffix;
  tidesdb_t *source = nullptr, *target = nullptr;
  std::vector<std::string> families;
  std::vector<FamilyDigest> copied, verified;
  std::vector<Segment> segments;
  bool scratchCreated = false, freshCreated = false;
  auto abandon = [&](const std::string& reason) -> bool {
    (void)closeStore(target);
    (void)closeStore(source);
    // Only this attempt's own copies are removed; the live store is untouched.
    if (freshCreated) removeTree(fresh);
    if (scratchCreated) removeTree(scratch);
    return fail(failure, owner + " TidesDB store rewrite failed: " + reason + " (store " + path + " left unchanged" + advice + ")");
  };

  if (!listSegments(path, segments, why)) return abandon(why);
  report.segmentsBefore = occupiedSegmentCount(segments);
  scratchCreated = ::access(scratch.c_str(), F_OK) != 0;
  if (!scratchCreated || !copyTree(path, scratch, why)) return abandon(scratchCreated ? why : "scratch copy already exists: " + scratch);

  int rc = openStore(scratch, true, &source);
  if (rc != TDB_SUCCESS && report.segmentsBefore + 1 >= prodigyTidesDBValueLogSegmentCap)
  {
    if (!mergeAdjacentSegments(scratch, why)) return abandon("store is at the value-log segment cap and " + why);
    report.mergedAtCap = true;
    rc = openStore(scratch, true, &source);
  }
  if (rc != TDB_SUCCESS) return abandon("cannot open a copy of the store: " + openFailure(rc));

  if (!listFamilies(source, families, why)) return abandon(why);
  families.insert(families.end(), declared.begin(), declared.end());
  std::sort(families.begin(), families.end());
  families.erase(std::unique(families.begin(), families.end()), families.end());

  if (::mkdir(fresh.c_str(), 0700) != 0) return abandon("cannot create " + fresh);
  freshCreated = true;
  if (::chmod(fresh.c_str(), original.st_mode & 07777) != 0) return abandon("cannot set the mode of " + fresh);
  if ((rc = openStore(fresh, false, &target)) != TDB_SUCCESS) return abandon("cannot create the rewritten store: " + openFailure(rc));
  const tidesdb_column_family_config_t inlineConfig = inlineFamilyConfig();
  for (const std::string& name : families)
  {
    if (tidesdb_get_column_family(source, name.c_str()) == nullptr &&
        (rc = tidesdb_create_column_family(source, name.c_str(), &inlineConfig)) != TDB_SUCCESS && rc != TDB_ERR_EXISTS)
      return abandon("cannot stage family " + name + ": " + describe(rc));
    if ((rc = tidesdb_create_column_family(target, name.c_str(), &inlineConfig)) != TDB_SUCCESS)
      return abandon("cannot create family " + name + ": " + describe(rc));
  }
  for (const std::string& name : families)
  {
    FamilyDigest digest = {};
    if (!copyFamily(source, name, target, digest, why)) return abandon(why);
    copied.push_back(digest);
    report.records += digest.records;
  }
  if ((rc = tidesdb_checkpoint(target)) != TDB_SUCCESS) return abandon(std::string("checkpoint failed: ") + describe(rc));
  if (!closeStore(target) || !closeStore(source)) return abandon("close failed");

  // Read the rewritten store back through a fresh handle before it replaces anything.
  if ((rc = openStore(fresh, false, &target)) != TDB_SUCCESS) return abandon("cannot reopen the rewritten store: " + openFailure(rc));
  std::vector<std::string> rewrittenFamilies;
  if (!listFamilies(target, rewrittenFamilies, why) || rewrittenFamilies != families) return abandon("rewritten family set differs");
  for (const std::string& name : families)
  {
    bool keepsInline = false;
    if ((rc = familyInline(tidesdb_get_column_family(target, name.c_str()), keepsInline)) != TDB_SUCCESS || !keepsInline)
      return abandon("rewritten family is not inline: " + name);
  }
  if (!digestStore(target, families, verified, why)) return abandon(why);
  for (size_t index = 0; index < families.size(); ++index)
    if (verified[index].records != copied[index].records || verified[index].sha256 != copied[index].sha256)
      return abandon("rewritten records differ in family " + families[index]);
  if (!closeStore(target)) return abandon("close failed");
  if (!listSegments(fresh, segments, why)) return abandon(why);
  report.segmentsAfter = occupiedSegmentCount(segments);
  if (report.segmentsAfter > 2) return abandon("rewritten store still separates values");
  if (!fsyncTree(fresh)) return abandon("cannot fsync the rewritten store");

  if (!exchange(fresh, path)) return abandon(std::string("cannot atomically exchange the rewritten store: ") + std::strerror(errno));
  freshCreated = false;
  // From here the live path holds the verified store and <fresh> holds the old
  // directory, which only ever gets renamed: it is the operator's backup.
  (void)fsyncPath(parentOf(path), true);
  if (::rename(fresh.c_str(), backup.c_str()) == 0) report.backupPath = backup;
  else report.backupPath = fresh;
  (void)fsyncPath(parentOf(path), true);
  removeTree(scratch);
  report.rewritten = true;
  report.families = uint32_t(families.size());
  return true;
}

// Prepares <path> so every family keeps values inline.  Safe to call on every
// open; the common case is one open/close that finds nothing to do.
//
// Nothing stored by Prodigy may depend on TidesDB's value-log reclaim.  In
// TidesDB 10.2 (pin 3f2ca62f, unchanged in 10.2.2) a reclaim pass restates
// segment liveness from the installed tables before it reads the floors that
// in-flight flushes hold.  A flush that installs its table and gives back its
// floors between the two has every segment it wrote unlinked, so its keys
// read back as an I/O error.  Each open zeroes every segment's liveness, so the
// first pass after an open races the flush of the recovered write-ahead log.
// Inline values never enter the value log.  The in-place conversion below opens
// with reclaim disabled, so the legacy references that open replays reach an
// installed table before any handle can reclaim, and from then on every
// separated value a store still holds is named only by installed tables.
inline bool prepare(const std::string& path, const std::vector<std::string>& declared, bool forceRewrite,
                    ProdigyInlineTidesDBReport& report, String *failure, const std::string& owner, const std::string& advice)
{
  report = {};
  std::string why;
  if (path.empty()) return fail(failure, "tidesdb path required");
  if (!ensureDirectoryHierarchy(path)) return fail(failure, "failed to create tidesdb directory");

  std::vector<Segment> segments;
  if (!listSegments(path, segments, why)) return fail(failure, why);
  report.segmentsBefore = occupiedSegmentCount(segments);
  if (forceRewrite || report.segmentsBefore > prodigyInlineTidesDBRewriteSegmentThreshold)
    return rewrite(path, declared, report, failure, owner, advice);

  tidesdb_t *db = nullptr;
  int rc = openStore(path, true, &db);
  if (rc != TDB_SUCCESS) return fail(failure, openFailure(rc));
  const tidesdb_column_family_config_t inlineConfig = inlineFamilyConfig();
  std::vector<std::string> existing;
  if (!listFamilies(db, existing, why)) { (void)closeStore(db); return fail(failure, why); }
  for (const std::string& name : declared)
  {
    if (std::binary_search(existing.begin(), existing.end(), name)) continue;
    rc = tidesdb_create_column_family(db, name.c_str(), &inlineConfig);
    if (rc != TDB_SUCCESS && rc != TDB_ERR_EXISTS)
    {
      (void)closeStore(db);
      return fail(failure, "tidesdb column family init failed: " + std::string(describe(rc)) + " (" + std::to_string(rc) + ")");
    }
    ++report.familiesCreated;
  }
  for (const std::string& name : existing)
  {
    tidesdb_column_family_t *family = tidesdb_get_column_family(db, name.c_str());
    tidesdb_column_family_config_t config = {};
    bool keepsInline = false;
    rc = family ? familyInline(family, keepsInline, &config) : TDB_ERR_NOT_FOUND;
    if (rc == TDB_SUCCESS && !keepsInline)
    {
      // Old values stay where they are and remain readable; new flushes keep
      // values in the klog, so this store stops gaining a segment per open.
      config.keep_values_inline = 1;
      config.commit_hook_fn = nullptr;
      config.commit_hook_ctx = nullptr;
      rc = TDB_ERR_LOCKED;
      for (int attempt = 0; attempt < 50 && rc == TDB_ERR_LOCKED; ++attempt)
      {
        rc = tidesdb_cf_update_runtime_config(db, family, &config, 1);
        if (rc == TDB_ERR_LOCKED) ::usleep(20'000);
      }
      if (rc == TDB_SUCCESS) ++report.familiesConverted;
    }
    if (rc != TDB_SUCCESS)
    {
      (void)closeStore(db);
      return fail(failure, "cannot keep values inline in column family " + name + ": " + describe(rc));
    }
  }
  report.families = uint32_t(std::max(existing.size(), declared.size()));
  // A store that still holds separated values may have replayed references
  // to them from its write-ahead log.  Install them in a table now, while this
  // handle cannot reclaim, rather than leave them for the next open to flush
  // alongside its first reclaim pass.
  if (report.segmentsBefore > 0)
  {
    rc = TDB_ERR_LOCKED;
    for (int attempt = 0; attempt < 50 && rc == TDB_ERR_LOCKED; ++attempt) rc = tidesdb_flush_memtable(db);
    if (rc != TDB_SUCCESS)
    {
      (void)closeStore(db);
      return fail(failure, "cannot flush the replayed write-ahead log: " + std::string(describe(rc)));
    }
  }
  if (!closeStore(db)) return fail(failure, "tidesdb_close failed");
  return true;
}

} // namespace ProdigyInlineTidesDBStore
