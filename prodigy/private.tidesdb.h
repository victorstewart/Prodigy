#pragma once

#include <cerrno>
#include <cstring>
#include <algorithm>
#include <filesystem>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#include <databases/embedded/tidesdb.h>
#include <prodigy/tidesdb.inline.store.h>

// Prodigy's TidesDB stores hold TLS private keys, provider credentials, and
// bootstrap SSH keys. TidesDB itself creates its hierarchy with public modes,
// so every Prodigy store is prepared here before TidesDB may open it.
//
// The store directory must be a real directory owned by the effective user
// whose parent cannot be rewritten by another user. Anything group or world
// writable, owned by someone else, or reached through a symlink fails closed.
// Group/world read bits left by older releases are removed in place so an
// upgraded node keeps its state instead of refusing to start.

static inline void prodigyPrivateStateSetFailure(String *failure, const char *reason, const std::string& path)
{
  if (failure)
  {
    failure->snprintf<"{}: {}"_ctv>(String(reason), String(path.c_str()));
  }
}

static inline bool prodigyPrivateStateParentSafe(const std::string& directory, String *failure)
{
  std::string parent = std::filesystem::path(directory).parent_path().string();
  if (parent.empty())
  {
    parent = ".";
  }

  struct stat status = {};
  if (::stat(parent.c_str(), &status) != 0 || S_ISDIR(status.st_mode) == false)
  {
    prodigyPrivateStateSetFailure(failure, "persistent state parent is not a directory", parent);
    return false;
  }

  // A sticky shared parent such as /tmp prevents other users from replacing
  // the store directory; any other writable parent would let them swap it.
  const bool writableByOthers = (status.st_mode & (S_IWGRP | S_IWOTH)) != 0;
  if ((status.st_uid != ::geteuid() && status.st_uid != 0) ||
      (writableByOthers && (status.st_mode & S_ISVTX) == 0))
  {
    prodigyPrivateStateSetFailure(failure, "persistent state parent is writable by another user", parent);
    return false;
  }

  return true;
}

static inline bool prodigyCreatePrivateStateAncestors(const std::string& directory, String *failure)
{
  std::string parent = std::filesystem::path(directory).parent_path().string();
  if (parent.empty() || parent == "/")
  {
    return true;
  }

  struct stat status = {};
  if (::stat(parent.c_str(), &status) == 0)
  {
    return true;
  }

  if (errno != ENOENT || prodigyCreatePrivateStateAncestors(parent, failure) == false)
  {
    if (failure && failure->size() == 0)
    {
      prodigyPrivateStateSetFailure(failure, "failed to inspect persistent state parent", parent);
    }
    return false;
  }

  if (::mkdir(parent.c_str(), 0700) != 0 && errno != EEXIST)
  {
    prodigyPrivateStateSetFailure(failure, "failed to create persistent state parent", parent);
    return false;
  }

  return true;
}

static inline bool prodigyRestrictPrivateStateEntry(const std::string& path, const struct stat& status, String *failure)
{
  if (status.st_uid != ::geteuid())
  {
    prodigyPrivateStateSetFailure(failure, "persistent state entry is owned by another user", path);
    return false;
  }

  mode_t required = 0;
  if (S_ISDIR(status.st_mode))
  {
    required = 0700;
  }
  else if (S_ISREG(status.st_mode))
  {
    required = 0600;
  }
  else
  {
    prodigyPrivateStateSetFailure(failure, "persistent state entry is not a regular file or directory", path);
    return false;
  }

  if ((status.st_mode & (S_IWGRP | S_IWOTH)) != 0)
  {
    prodigyPrivateStateSetFailure(failure, "persistent state entry is group or world writable", path);
    return false;
  }

  if ((status.st_mode & 07777) != required && ::chmod(path.c_str(), required) != 0)
  {
    prodigyPrivateStateSetFailure(failure, "failed to restrict persistent state entry", path);
    return false;
  }

  return true;
}

static inline bool prodigyPreparePrivateStateDirectory(const String& path, String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }

  if (path.size() == 0)
  {
    if (failure)
    {
      failure->assign("persistent state path required"_ctv);
    }
    return false;
  }

  std::string directory(reinterpret_cast<const char *>(path.data()), size_t(path.size()));
  while (directory.size() > 1 && directory.back() == '/')
  {
    directory.pop_back();
  }

  if (prodigyCreatePrivateStateAncestors(directory, failure) == false ||
      prodigyPrivateStateParentSafe(directory, failure) == false)
  {
    return false;
  }

  if (::mkdir(directory.c_str(), 0700) != 0 && errno != EEXIST)
  {
    prodigyPrivateStateSetFailure(failure, "failed to create persistent state directory", directory);
    return false;
  }

  struct stat status = {};
  if (::lstat(directory.c_str(), &status) != 0 || S_ISDIR(status.st_mode) == false)
  {
    prodigyPrivateStateSetFailure(failure, "persistent state path is not a directory", directory);
    return false;
  }

  if (prodigyRestrictPrivateStateEntry(directory, status, failure) == false)
  {
    return false;
  }

  std::error_code error = {};
  std::filesystem::recursive_directory_iterator iterator(directory, std::filesystem::directory_options::none, error);
  const std::filesystem::recursive_directory_iterator end = {};
  while (error.value() == 0 && iterator != end)
  {
    const std::string entry = iterator->path().string();
    struct stat entryStatus = {};
    if (::lstat(entry.c_str(), &entryStatus) != 0)
    {
      prodigyPrivateStateSetFailure(failure, "failed to inspect persistent state entry", entry);
      return false;
    }

    if (prodigyRestrictPrivateStateEntry(entry, entryStatus, failure) == false)
    {
      return false;
    }

    iterator.increment(error);
  }

  if (error.value() != 0)
  {
    prodigyPrivateStateSetFailure(failure, "failed to walk persistent state directory", directory);
    return false;
  }

  return true;
}

// TidesDB opens lazily on its first operation. Every entry point used by
// Prodigy verifies the directory first, once per open path.
//
// Every family is declared up front and keeps its values inline, through the
// owner all Prodigy TidesDB stores share (prodigy/tidesdb.inline.store.h): the
// store is prepared before the Basics wrapper opens it, and an undeclared
// family, which the wrapper would create with value separation on, is refused.
class ProdigyPrivateTidesDB : public TidesDB {
private:

  bool prepared = false;
  std::vector<std::string> declaredFamilies; // sorted, unique

  bool declared(const String& columnFamilyName, String *failure)
  {
    const std::string name(reinterpret_cast<const char *>(columnFamilyName.data()), columnFamilyName.size());
    if (std::binary_search(declaredFamilies.begin(), declaredFamilies.end(), name))
    {
      return true;
    }

    if (failure)
    {
      failure->snprintf<"column family {} is not declared for the Prodigy private store"_ctv>(columnFamilyName);
    }
    return false;
  }

  bool preparePrivateDirectory(String *failure)
  {
    if (prepared)
    {
      return true;
    }

    if (prodigyPreparePrivateStateDirectory(path(), failure) == false)
    {
      return false;
    }

    const std::string storePath(reinterpret_cast<const char *>(path().data()), path().size());
    ProdigyInlineTidesDBReport report = {};
    if (ProdigyInlineTidesDBStore::prepare(storePath, declaredFamilies, false, report, failure, "Prodigy persistent state",
                                           "; stop the Prodigy process using it and start it again to retry") == false)
    {
      return false;
    }

    // Preparing and opening create TidesDB's WAL and manifest with the
    // process umask. Restrict what they created too; the 0700 directory
    // already keeps files created later by flushes away from other users.
    if (!TidesDB::open(failure)) return false;
    if (!prodigyPreparePrivateStateDirectory(path(), failure))
    {
      // A retry must be able to run inline preparation without competing
      // with a handle we never admitted.
      TidesDB::close();
      return false;
    }

    prepared = true;
    return true;
  }

public:

  ProdigyPrivateTidesDB(const String& path, Durability requestedDurability, uint64_t requestedLogicalWriteFlushByteBudget,
                        std::vector<std::string> families)
      : TidesDB(path, requestedDurability, requestedLogicalWriteFlushByteBudget), declaredFamilies(std::move(families))
  {
    std::sort(declaredFamilies.begin(), declaredFamilies.end());
    declaredFamilies.erase(std::unique(declaredFamilies.begin(), declaredFamilies.end()), declaredFamilies.end());
  }

  void setPath(const String& path)
  {
    if (path != TidesDB::path())
    {
      prepared = false;
    }
    TidesDB::setPath(path);
  }

  void close(void)
  {
    TidesDB::close();
    prepared = false;
  }

  bool open(String *failure = nullptr)
  {
    return preparePrivateDirectory(failure);
  }

  bool flushMemtable(String *failure = nullptr)
  {
    return preparePrivateDirectory(failure) && TidesDB::flushMemtable(failure);
  }

  bool write(const String& columnFamilyName, const String& key, const String& value, String *failure = nullptr)
  {
    return declared(columnFamilyName, failure) && preparePrivateDirectory(failure) && TidesDB::write(columnFamilyName, key, value, failure);
  }

  bool read(const String& columnFamilyName, const String& key, String& value, String *failure = nullptr)
  {
    return declared(columnFamilyName, failure) && preparePrivateDirectory(failure) && TidesDB::read(columnFamilyName, key, value, failure);
  }

  bool remove(const String& columnFamilyName, const String& key, String *failure = nullptr)
  {
    return declared(columnFamilyName, failure) && preparePrivateDirectory(failure) && TidesDB::remove(columnFamilyName, key, failure);
  }

  bool listValues(const String& columnFamilyName, Vector<String>& values, String *failure = nullptr)
  {
    return declared(columnFamilyName, failure) && preparePrivateDirectory(failure) && TidesDB::listValues(columnFamilyName, values, failure);
  }
};
