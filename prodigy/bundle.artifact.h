#pragma once

#include <macros/bytes.h>
#include <networking/includes.h>
#include <services/filesystem.h>

#include <prodigy/build.identity.h>
#include <prodigy/sha256.digest.h>

#include <openssl/evp.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <mutex>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/fs.h>
#endif

static inline bool prodigyResolveCurrentExecutablePath(String& executablePath)
{
  char path[PATH_MAX] = {};
  ssize_t result = readlink("/proc/self/exe", path, sizeof(path) - 1);
  if (result <= 0 || uint64_t(result) >= sizeof(path) - 1)
  {
    return false;
  }

  path[result] = '\0';
  executablePath.assign(path);
  return true;
}

static inline bool prodigyExecutableInstallRootPathIsValid(const String& executablePath, String& installRoot, String *failure = nullptr)
{
  installRoot.clear();
  if (failure) failure->clear();

  const String deletedSuffix = " (deleted)"_ctv;
  if (executablePath.size() == 0 || executablePath[0] != '/' ||
      (executablePath.size() >= deletedSuffix.size() &&
       std::memcmp(executablePath.data() + executablePath.size() - deletedSuffix.size(), deletedSuffix.data(), size_t(deletedSuffix.size())) == 0))
  {
    if (failure) failure->assign("current prodigy executable path is not an installed absolute path"_ctv);
    return false;
  }

  int64_t slash = -1;
  for (int64_t index = int64_t(executablePath.size()) - 1; index >= 0; --index)
  {
    if (executablePath[uint64_t(index)] == '/')
    {
      slash = index;
      break;
    }
  }
  if (slash <= 0 || uint64_t(slash + 1) + uint64_t("prodigy"_ctv.size()) != executablePath.size() ||
      std::memcmp(executablePath.data() + slash + 1, "prodigy"_ctv.data(), size_t("prodigy"_ctv.size())) != 0)
  {
    if (failure) failure->assign("current executable must be a non-root installed prodigy binary"_ctv);
    return false;
  }

  for (uint64_t index = 1; index < uint64_t(slash);)
  {
    const uint64_t componentStart = index;
    while (index < uint64_t(slash) && executablePath[index] != '/') ++index;
    const uint64_t componentBytes = index - componentStart;
    if (componentBytes == 0 || (componentBytes == 1 && executablePath[componentStart] == '.') ||
        (componentBytes == 2 && executablePath[componentStart] == '.' && executablePath[componentStart + 1] == '.'))
    {
      if (failure) failure->assign("current executable path contains an unsafe install-root component"_ctv);
      return false;
    }
    ++index;
  }

  installRoot.assign(executablePath.substr(0, uint64_t(slash), Copy::yes));
  return true;
}

static inline bool prodigyResolveInstallRootForExecutable(const String& executablePath, String& installRoot, String *failure = nullptr)
{
  if (prodigyExecutableInstallRootPathIsValid(executablePath, installRoot, failure) == false)
  {
    return false;
  }

  String executableText = {};
  executableText.assign(executablePath);
  String rootText = {};
  rootText.assign(installRoot);
  String bundlePath = {};
  bundlePath.snprintf<"{}/prodigy.bundle.tar.zst"_ctv>(installRoot);
  String bundleSHA256Path = {};
  bundleSHA256Path.snprintf<"{}.sha256"_ctv>(bundlePath);
  struct stat executableMetadata = {};
  struct stat rootMetadata = {};
  struct stat bundleMetadata = {};
  struct stat bundleSHA256Metadata = {};
  if (::lstat(executableText.c_str(), &executableMetadata) != 0 || S_ISREG(executableMetadata.st_mode) == false ||
      ::lstat(rootText.c_str(), &rootMetadata) != 0 || S_ISDIR(rootMetadata.st_mode) == false ||
      ::lstat(bundlePath.c_str(), &bundleMetadata) != 0 || S_ISREG(bundleMetadata.st_mode) == false ||
      ::lstat(bundleSHA256Path.c_str(), &bundleSHA256Metadata) != 0 || S_ISREG(bundleSHA256Metadata.st_mode) == false)
  {
    installRoot.clear();
    if (failure) failure->assign("current prodigy executable, install root, and installed bundle must be regular non-symlink entries"_ctv);
    return false;
  }
  return true;
}

static inline bool prodigyResolveCurrentInstallRoot(String& installRoot, String *failure = nullptr)
{
  String executablePath = {};
  if (prodigyResolveCurrentExecutablePath(executablePath) == false)
  {
    installRoot.clear();
    if (failure) failure->assign("unable to resolve current prodigy executable"_ctv);
    return false;
  }
  return prodigyResolveInstallRootForExecutable(executablePath, installRoot, failure);
}

static inline void prodigyAppendShellSingleQuoted(String& command, const String& value)
{
  command.append('\'');

  for (uint64_t index = 0; index < value.size(); ++index)
  {
    if (value[index] == '\'')
    {
      command.append("'\"'\"'"_ctv);
    }
    else
    {
      command.append(value[index]);
    }
  }

  command.append('\'');
}

static inline void prodigyDirname(const String& path, String& parent)
{
  parent.clear();

  if (path.size() == 0)
  {
    return;
  }

  int64_t slash = -1;
  for (int64_t index = int64_t(path.size()) - 1; index >= 0; --index)
  {
    if (path[uint64_t(index)] == '/')
    {
      slash = index;
      break;
    }
  }

  if (slash < 0)
  {
    parent.assign("."_ctv);
    return;
  }

  if (slash == 0)
  {
    parent.assign("/"_ctv);
    return;
  }

  parent.assign(path.substr(0, slash, Copy::yes));
}

static inline bool prodigyRunLocalShellCommand(const String& command, String *failure = nullptr)
{
  String commandText = {};
  commandText.assign("bash -lc "_ctv);
  prodigyAppendShellSingleQuoted(commandText, command);
  int rc = std::system(commandText.c_str());
  if (rc != 0)
  {
    if (failure)
    {
      failure->snprintf<"local command failed: {}"_ctv>(command);
    }
    return false;
  }

  if (failure)
  {
    failure->clear();
  }
  return true;
}

static inline bool prodigyFileReadable(const String& path)
{
  if (path.size() == 0)
  {
    return false;
  }

  String pathText = {};
  pathText.assign(path);
  return ::access(pathText.c_str(), R_OK) == 0;
}

static inline bool prodigyComputeWormholeDesiredStateRevision(uint32_t containerID,
                                                              const String& desired,
                                                              String& revision,
                                                              String *failure = nullptr)
{
  uint8_t framedID[4] = {
      uint8_t(containerID >> 24),
      uint8_t(containerID >> 16),
      uint8_t(containerID >> 8),
      uint8_t(containerID),
  };
  String payload = {};
  payload.reserve(sizeof(framedID) + desired.size());
  payload.append(framedID, sizeof(framedID));
  payload.append(desired);
  return prodigyComputeSHA256Hex(payload, revision, failure);
}

static inline void prodigyTrimTrailingASCIIWhitespace(String& text)
{
  while (text.size() > 0)
  {
    char ch = text[text.size() - 1];
    if (ch != '\n' && ch != '\r' && ch != '\t' && ch != ' ')
    {
      break;
    }

    text.resize(text.size() - 1);
  }
}

static inline void prodigyResolveBundleSHA256Path(const String& bundlePath, String& sha256Path)
{
  sha256Path.assign(bundlePath);
  sha256Path.append(".sha256"_ctv);
}

static inline bool prodigyLoadBundleExpectedSHA256Hex(const String& bundlePath, String& expectedDigest, String *failure = nullptr)
{
  expectedDigest.clear();
  if (failure)
  {
    failure->clear();
  }

  String sha256Path = {};
  prodigyResolveBundleSHA256Path(bundlePath, sha256Path);
  if (prodigyFileReadable(sha256Path) == false)
  {
    if (failure)
    {
      failure->snprintf<"bundle sha256 sidecar is not readable: {}"_ctv>(sha256Path);
    }
    return false;
  }

  String pathText = {};
  pathText.assign(sha256Path);
  Filesystem::openReadAtClose(-1, pathText, expectedDigest);
  prodigyTrimTrailingASCIIWhitespace(expectedDigest);
  if (prodigyIsSHA256HexDigest(expectedDigest) == false)
  {
    if (failure)
    {
      failure->snprintf<"bundle sha256 sidecar is invalid: {}"_ctv>(sha256Path);
    }
    expectedDigest.clear();
    return false;
  }

  return true;
}

static inline bool prodigyComputeFileSHA256Hex(const String& path, String& digest, uint64_t *actualBytes, String *failure = nullptr)
{
  digest.clear();
  if (failure)
  {
    failure->clear();
  }
  if (actualBytes)
  {
    *actualBytes = 0;
  }

  if (prodigyFileReadable(path) == false)
  {
    if (failure)
    {
      failure->snprintf<"sha256 source is not readable: {}"_ctv>(path);
    }
    return false;
  }

  String pathText = {};
  pathText.assign(path);

  int fd = ::open(pathText.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0)
  {
    if (failure)
    {
      failure->snprintf<"open failed for sha256 source: {} errno={itoa}"_ctv>(path, errno);
    }
    return false;
  }

  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  if (ctx == nullptr)
  {
    ::close(fd);
    if (failure)
    {
      failure->assign("EVP_MD_CTX_new failed"_ctv);
    }
    return false;
  }

  bool ok = true;
  uint64_t totalBytesRead = 0;
  if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1)
  {
    ok = false;
    if (failure)
    {
      failure->assign("EVP_DigestInit_ex failed"_ctv);
    }
  }

  uint8_t buffer[64_KB];
  while (ok)
  {
    ssize_t bytesRead = ::read(fd, buffer, sizeof(buffer));
    if (bytesRead == 0)
    {
      break;
    }

    if (bytesRead < 0)
    {
      if (errno == EINTR)
      {
        continue;
      }

      ok = false;
      if (failure)
      {
        failure->snprintf<"read failed for sha256 source: {} errno={itoa}"_ctv>(path, errno);
      }
      break;
    }

    if (EVP_DigestUpdate(ctx, buffer, size_t(bytesRead)) != 1)
    {
      ok = false;
      if (failure)
      {
        failure->assign("EVP_DigestUpdate failed"_ctv);
      }
      break;
    }

    totalBytesRead += uint64_t(bytesRead);
  }

  uint8_t rawDigest[EVP_MAX_MD_SIZE];
  unsigned int rawDigestSize = 0;
  if (ok && EVP_DigestFinal_ex(ctx, rawDigest, &rawDigestSize) != 1)
  {
    ok = false;
    if (failure)
    {
      failure->assign("EVP_DigestFinal_ex failed"_ctv);
    }
  }

  EVP_MD_CTX_free(ctx);
  ::close(fd);

  if (ok == false)
  {
    digest.clear();
    return false;
  }

  if (rawDigestSize != 32)
  {
    if (failure)
    {
      failure->snprintf<"unexpected sha256 size: {}"_ctv>(rawDigestSize);
    }
    digest.clear();
    return false;
  }

  digest.reserve(64);
  for (unsigned int index = 0; index < rawDigestSize; ++index)
  {
    prodigyAppendHexByte(digest, rawDigest[index]);
  }

  if (actualBytes)
  {
    *actualBytes = totalBytesRead;
  }

  return true;
}

static inline bool prodigyFileMatchesExpectedSHA256Hex(const String& path, const String& expectedDigest, String& actualDigest, String *failure = nullptr)
{
  actualDigest.clear();
  if (failure)
  {
    failure->clear();
  }

  if (prodigyIsSHA256HexDigest(expectedDigest) == false)
  {
    if (failure)
    {
      failure->snprintf<"expected sha256 is invalid: {}"_ctv>(expectedDigest);
    }
    return false;
  }

  if (prodigyComputeFileSHA256Hex(path, actualDigest, nullptr, failure) == false)
  {
    return false;
  }

  if (actualDigest != expectedDigest)
  {
    if (failure)
    {
      failure->snprintf<"sha256 mismatch expected={} actual={} path={}"_ctv>(expectedDigest, actualDigest, path);
    }
    return false;
  }

  return true;
}

static inline bool prodigyStageBundleWithExpectedSHA256(
    const String& bundlePath,
    const String& bundle,
    const String& expectedDigest,
    String& actualDigest,
    String *failure = nullptr)
{
  actualDigest.clear();
  if (failure)
  {
    failure->clear();
  }

  const int written = Filesystem::openWriteAtClose(-1, bundlePath, bundle);
  if (written < 0 || uint64_t(written) != bundle.size() ||
      prodigyFileMatchesExpectedSHA256Hex(bundlePath, expectedDigest, actualDigest, failure) == false)
  {
    if (failure && failure->empty())
    {
      failure->snprintf<"failed to stage bundle bytes={itoa} expected={itoa}"_ctv>(int64_t(written), uint64_t(bundle.size()));
    }
    return false;
  }

  String sidecarPath = {};
  prodigyResolveBundleSHA256Path(bundlePath, sidecarPath);
  String sidecarContent = {};
  sidecarContent.assign(expectedDigest);
  sidecarContent.append('\n');
  const int sidecarWritten = Filesystem::openWriteAtClose(-1, sidecarPath, sidecarContent);
  if (sidecarWritten < 0 || uint64_t(sidecarWritten) != sidecarContent.size())
  {
    if (failure)
    {
      failure->snprintf<"failed to stage bundle sha256 sidecar bytes={itoa} expected={itoa}"_ctv>(int64_t(sidecarWritten), uint64_t(sidecarContent.size()));
    }
    return false;
  }

  return true;
}

// Pin file identity for the asynchronous request lifetime, including successful
// requests whose prepared artifact is simply released after acknowledgment.
class ProdigyBundleArtifactFD {
  int fd = -1;
public:
  ProdigyBundleArtifactFD() = default;
  ProdigyBundleArtifactFD(const ProdigyBundleArtifactFD&) = delete;
  ProdigyBundleArtifactFD& operator=(const ProdigyBundleArtifactFD&) = delete;
  ProdigyBundleArtifactFD(ProdigyBundleArtifactFD&& other) noexcept : fd(other.fd) { other.fd = -1; }
  ProdigyBundleArtifactFD& operator=(ProdigyBundleArtifactFD&& other) noexcept
  {
    if (this != &other) { *this = other.fd; other.fd = -1; }
    return *this;
  }
  ProdigyBundleArtifactFD& operator=(int replacement)
  {
    if (fd >= 0) (void)::close(fd);
    fd = replacement;
    return *this;
  }
  operator int() const { return fd; }
  ~ProdigyBundleArtifactFD() { if (fd >= 0) (void)::close(fd); }
};

struct ProdigyPreparedBundleArtifact {
  String stageBundlePath = {};
  String stageSHA256Path = {};
  String bundlePath = {};
  String sha256Path = {};
  String sha256 = {};
  uint64_t bytes = 0;
  // Keep both created inodes open until this request publishes or discards
  // them. A pathname device/inode pair alone is not an ownership fence: an
  // unlinked inode can be reused before a later pathname check.
  ProdigyBundleArtifactFD stageBundleFD;
  ProdigyBundleArtifactFD stageSHA256FD;
  dev_t stageBundleDevice = 0;
  ino_t stageBundleInode = 0;
  dev_t stageSHA256Device = 0;
  ino_t stageSHA256Inode = 0;
  dev_t publishedBundleDevice = 0;
  ino_t publishedBundleInode = 0;
  dev_t publishedSHA256Device = 0;
  ino_t publishedSHA256Inode = 0;
  bool prepared = false;
  // Each rename is independently atomic. Keep ownership of either final inode
  // as soon as its rename and identity check succeed so partial publication can
  // discard only that exact inode.
  bool bundlePublished = false;
  bool sha256Published = false;
  bool published = false;
};

static inline bool prodigyBundleArtifactFDMatchesPath(int fd, const String& path, struct stat *metadata = nullptr)
{
  if (fd < 0 || path.empty()) return false;
  struct stat opened = {};
  struct stat named = {};
  String pathText = {};
  pathText.assign(path);
  if (::fstat(fd, &opened) != 0 || ::lstat(pathText.c_str(), &named) != 0 ||
      opened.st_dev != named.st_dev || opened.st_ino != named.st_ino)
  {
    return false;
  }
  if (metadata) *metadata = opened;
  return true;
}

static inline void prodigyDiscardBundleArtifactPathMatchingFD(const String& path, int fd)
{
  if (prodigyBundleArtifactFDMatchesPath(fd, path))
  {
    String pathText = {};
    pathText.assign(path);
    (void)::unlink(pathText.c_str());
  }
}

static inline void prodigyClosePreparedBundleArtifactFDs(ProdigyPreparedBundleArtifact& prepared)
{
  prepared.stageBundleFD = -1;
  prepared.stageSHA256FD = -1;
}

static inline bool prodigyFsyncBundleArtifactParent(const String& path, String *failure = nullptr)
{
  String parent = {};
  prodigyDirname(path, parent);
  String parentText = {};
  parentText.assign(parent);
  int fd = ::open(parentText.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (fd < 0 || ::fsync(fd) != 0)
  {
    const int error = errno;
    if (fd >= 0) (void)::close(fd);
    if (failure) failure->snprintf<"failed to fsync bundle artifact parent {} errno={itoa}"_ctv>(parent, uint64_t(error));
    return false;
  }
  (void)::close(fd);
  return true;
}

// Worker-thread only. The created staging names live beside the canonical
// targets, so the later individual renames stay on one filesystem. They are
// deliberately not presented as a pair-atomic publication.
static inline bool prodigyPrepareBundleArtifact(
    ProdigyPreparedBundleArtifact& prepared,
    const String& bundlePath,
    const String& bundle,
    const String& expectedDigest,
    String *failure = nullptr)
{
  prodigyClosePreparedBundleArtifactFDs(prepared);
  prepared = {};
  if (failure) failure->clear();
  // Preparation outlives the caller's views and publication needs C strings.
  prepared.bundlePath.assign(bundlePath);
  prodigyResolveBundleSHA256Path(bundlePath, prepared.sha256Path);
  // Default paths are read-only views; mkstemp needs an owned mutable template.
  prepared.stageBundlePath.assign(bundlePath);
  prepared.stageBundlePath.append(".incoming.XXXXXX"_ctv);
  prepared.stageBundlePath.addNullTerminator();
  prepared.stageBundleFD = ::mkstemp(reinterpret_cast<char *>(prepared.stageBundlePath.data()));
  if (prepared.stageBundleFD < 0 || ::fcntl(prepared.stageBundleFD, F_SETFD, FD_CLOEXEC) != 0)
  {
    if (prepared.stageBundleFD >= 0)
    {
      prodigyDiscardBundleArtifactPathMatchingFD(prepared.stageBundlePath, prepared.stageBundleFD);
      prodigyClosePreparedBundleArtifactFDs(prepared);
    }
    if (failure) failure->assign("bundle artifact stage creation failed"_ctv);
    return false;
  }
  const uint64_t createdStageBytes = std::strlen(reinterpret_cast<const char *>(prepared.stageBundlePath.data()));
  prepared.stageBundlePath = prepared.stageBundlePath.substr(0, createdStageBytes, Copy::yes);
  prodigyResolveBundleSHA256Path(prepared.stageBundlePath, prepared.stageSHA256Path);

  String actual = {};
  if (prodigyStageBundleWithExpectedSHA256(prepared.stageBundlePath, bundle, expectedDigest, actual, failure) == false)
  {
    prodigyDiscardBundleArtifactPathMatchingFD(prepared.stageBundlePath, prepared.stageBundleFD);
    prodigyClosePreparedBundleArtifactFDs(prepared);
    return false;
  }

  String stageSHA256Path = {};
  stageSHA256Path.assign(prepared.stageSHA256Path);
  prepared.stageSHA256FD = ::open(stageSHA256Path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (prepared.stageSHA256FD < 0 || ::fsync(prepared.stageBundleFD) != 0 ||
      ::fsync(prepared.stageSHA256FD) != 0)
  {
    if (failure && failure->empty()) failure->assign("bundle artifact stage durability failed"_ctv);
    prodigyDiscardBundleArtifactPathMatchingFD(prepared.stageBundlePath, prepared.stageBundleFD);
    prodigyDiscardBundleArtifactPathMatchingFD(prepared.stageSHA256Path, prepared.stageSHA256FD);
    prodigyClosePreparedBundleArtifactFDs(prepared);
    return false;
  }

  struct stat bundleMetadata = {};
  struct stat shaMetadata = {};
  if (!prodigyBundleArtifactFDMatchesPath(prepared.stageBundleFD, prepared.stageBundlePath, &bundleMetadata) ||
      !prodigyBundleArtifactFDMatchesPath(prepared.stageSHA256FD, prepared.stageSHA256Path, &shaMetadata))
  {
    if (failure) failure->assign("bundle artifact staging metadata unavailable"_ctv);
    prodigyDiscardBundleArtifactPathMatchingFD(prepared.stageBundlePath, prepared.stageBundleFD);
    prodigyDiscardBundleArtifactPathMatchingFD(prepared.stageSHA256Path, prepared.stageSHA256FD);
    prodigyClosePreparedBundleArtifactFDs(prepared);
    return false;
  }
  prepared.sha256 = actual;
  prepared.bytes = bundle.size();
  prepared.stageBundleDevice = bundleMetadata.st_dev;
  prepared.stageBundleInode = bundleMetadata.st_ino;
  prepared.stageSHA256Device = shaMetadata.st_dev;
  prepared.stageSHA256Inode = shaMetadata.st_ino;
  prepared.prepared = true;
  return true;
}

// Ring-thread only, after the owner has revalidated the exact source. This is
// metadata-only publication: all hashing and file fsync work happened while
// the files were isolated under their unique staging names. Bundle and sidecar
// renames are individually atomic, not pair-atomic.
static inline bool prodigyPublishPreparedBundleArtifact(ProdigyPreparedBundleArtifact& prepared, String *failure = nullptr)
{
  if (prepared.prepared == false || prepared.published)
  {
    return false;
  }
  struct stat bundleMetadata = {};
  struct stat shaMetadata = {};
  if (!prodigyBundleArtifactFDMatchesPath(prepared.stageBundleFD, prepared.stageBundlePath, &bundleMetadata) ||
      !prodigyBundleArtifactFDMatchesPath(prepared.stageSHA256FD, prepared.stageSHA256Path, &shaMetadata) ||
      bundleMetadata.st_dev != prepared.stageBundleDevice || bundleMetadata.st_ino != prepared.stageBundleInode ||
      shaMetadata.st_dev != prepared.stageSHA256Device || shaMetadata.st_ino != prepared.stageSHA256Inode ||
      uint64_t(bundleMetadata.st_size) != prepared.bytes)
  {
    if (failure && failure->empty()) failure->assign("bundle artifact stage identity or digest changed"_ctv);
    return false;
  }
  if (::rename(prepared.stageBundlePath.c_str(), prepared.bundlePath.c_str()) != 0)
  {
    if (failure && failure->empty()) failure->assign("bundle artifact publication failed"_ctv);
    return false;
  }
  if (!prodigyBundleArtifactFDMatchesPath(prepared.stageBundleFD, prepared.bundlePath, &bundleMetadata) ||
      bundleMetadata.st_dev != prepared.stageBundleDevice || bundleMetadata.st_ino != prepared.stageBundleInode)
  {
    if (failure) failure->assign("bundle artifact published identity changed"_ctv);
    return false;
  }
  prepared.publishedBundleDevice = bundleMetadata.st_dev;
  prepared.publishedBundleInode = bundleMetadata.st_ino;
  prepared.bundlePublished = true;

  if (::rename(prepared.stageSHA256Path.c_str(), prepared.sha256Path.c_str()) != 0)
  {
    if (failure && failure->empty()) failure->assign("bundle artifact publication failed"_ctv);
    return false;
  }
  if (!prodigyBundleArtifactFDMatchesPath(prepared.stageSHA256FD, prepared.sha256Path, &shaMetadata) ||
      shaMetadata.st_dev != prepared.stageSHA256Device || shaMetadata.st_ino != prepared.stageSHA256Inode)
  {
    if (failure) failure->assign("bundle artifact published identity changed"_ctv);
    return false;
  }
  prepared.publishedSHA256Device = shaMetadata.st_dev;
  prepared.publishedSHA256Inode = shaMetadata.st_ino;
  prepared.sha256Published = true;
  prepared.published = true;
  return true;
}

// Worker-thread only, after Ring publication. It refuses to acknowledge a
// replacement which displaced either member of the staged pair.
static inline bool prodigyFsyncPublishedBundleArtifact(const ProdigyPreparedBundleArtifact& prepared, String *failure = nullptr)
{
  struct stat bundleMetadata = {};
  struct stat shaMetadata = {};
  String bundlePath = {};
  String sha256Path = {};
  bundlePath.assign(prepared.bundlePath);
  sha256Path.assign(prepared.sha256Path);
  if (prepared.published == false ||
      !prodigyBundleArtifactFDMatchesPath(prepared.stageBundleFD, bundlePath, &bundleMetadata) ||
      !prodigyBundleArtifactFDMatchesPath(prepared.stageSHA256FD, sha256Path, &shaMetadata) ||
      bundleMetadata.st_dev != prepared.publishedBundleDevice || bundleMetadata.st_ino != prepared.publishedBundleInode ||
      shaMetadata.st_dev != prepared.publishedSHA256Device || shaMetadata.st_ino != prepared.publishedSHA256Inode)
  {
    if (failure) failure->assign("bundle artifact published identity changed before durability sync"_ctv);
    return false;
  }
  return prodigyFsyncBundleArtifactParent(prepared.bundlePath, failure);
}

// Worker-thread only. It removes only verified staging inodes and final inodes
// this request individually published. A renamed or replaced path is left
// untouched.
static inline void prodigyDiscardPreparedBundleArtifact(ProdigyPreparedBundleArtifact& prepared)
{
  prodigyDiscardBundleArtifactPathMatchingFD(prepared.stageBundlePath, prepared.stageBundleFD);
  prodigyDiscardBundleArtifactPathMatchingFD(prepared.stageSHA256Path, prepared.stageSHA256FD);
  if (prepared.bundlePublished)
  {
    prodigyDiscardBundleArtifactPathMatchingFD(prepared.bundlePath, prepared.stageBundleFD);
  }
  if (prepared.sha256Published)
  {
    prodigyDiscardBundleArtifactPathMatchingFD(prepared.sha256Path, prepared.stageSHA256FD);
  }
  prodigyClosePreparedBundleArtifactFDs(prepared);
  prepared = {};
}

static inline bool prodigyComputeFileSHA256Hex(const String& path, String& digest, String *failure = nullptr)
{
  return prodigyComputeFileSHA256Hex(path, digest, nullptr, failure);
}

// SHA-256 of a file that is only ever replaced by rename (installed and
// staged bundles), remembered by the file's identity: device, inode, size,
// and modification and change times to the nanosecond. Any write or
// replacement changes the identity, so a later call re-hashes. A digest is
// remembered only if the identity did not change while it was computed.
// Shared by the Ring and the artifact worker, which warms it, so a cluster
// report does not hash a release-sized bundle on the Ring every time.
struct ProdigyFileDigestIdentity
{
  dev_t device = 0;
  ino_t inode = 0;
  off_t size = 0;
  timespec modified = {};
  timespec changed = {};

  bool operator==(const ProdigyFileDigestIdentity& other) const
  {
    return device == other.device && inode == other.inode && size == other.size &&
           modified.tv_sec == other.modified.tv_sec && modified.tv_nsec == other.modified.tv_nsec &&
           changed.tv_sec == other.changed.tv_sec && changed.tv_nsec == other.changed.tv_nsec;
  }
};

static inline bool prodigyReadFileDigestIdentity(const String& path, ProdigyFileDigestIdentity& identity)
{
  String pathText = {};
  pathText.assign(path);
  struct stat status = {};
  if (::stat(pathText.c_str(), &status) != 0 || !S_ISREG(status.st_mode)) return false;
  identity.device = status.st_dev;
  identity.inode = status.st_ino;
  identity.size = status.st_size;
  identity.modified = status.st_mtim;
  identity.changed = status.st_ctim;
  return true;
}

static inline bool prodigyComputeFileSHA256HexCached(const String& path, String& digest, String *failure = nullptr)
{
  struct Entry
  {
    String path;
    ProdigyFileDigestIdentity identity;
    String digest;
  };
  static std::mutex lock;
  static Vector<Entry> entries;
  constexpr uint32_t maximumEntries = 8;

  ProdigyFileDigestIdentity before = {};
  const bool identified = prodigyReadFileDigestIdentity(path, before);
  if (identified)
  {
    std::lock_guard<std::mutex> guard(lock);
    for (const Entry& entry : entries)
    {
      if (entry.path == path && entry.identity == before)
      {
        digest.assign(entry.digest);
        if (failure) failure->clear();
        return true;
      }
    }
  }

  if (!prodigyComputeFileSHA256Hex(path, digest, nullptr, failure)) return false;

  ProdigyFileDigestIdentity after = {};
  if (identified && prodigyReadFileDigestIdentity(path, after) && after == before)
  {
    std::lock_guard<std::mutex> guard(lock);
    for (uint32_t index = 0; index < entries.size(); ++index)
    {
      if (entries[index].path == path)
      {
        entries.erase(entries.begin() + index);
        break;
      }
    }
    if (entries.size() >= maximumEntries) entries.erase(entries.begin());
    Entry entry = {};
    entry.path.assign(path);
    entry.identity = before;
    entry.digest.assign(digest);
    entries.push_back(std::move(entry));
  }
  return true;
}

static inline bool prodigyFileMatchesExpectedSHA256HexAndSize(
    const String& path,
    const String& expectedDigest,
    uint64_t expectedBytes,
    String& actualDigest,
    uint64_t *actualBytes = nullptr,
    String *failure = nullptr)
{
  actualDigest.clear();
  if (failure)
  {
    failure->clear();
  }
  if (actualBytes)
  {
    *actualBytes = 0;
  }

  if (prodigyIsSHA256HexDigest(expectedDigest) == false)
  {
    if (failure)
    {
      failure->snprintf<"expected sha256 is invalid: {}"_ctv>(expectedDigest);
    }
    return false;
  }

  uint64_t measuredBytes = 0;
  if (prodigyComputeFileSHA256Hex(path, actualDigest, &measuredBytes, failure) == false)
  {
    return false;
  }

  if (actualBytes)
  {
    *actualBytes = measuredBytes;
  }

  if (measuredBytes != expectedBytes)
  {
    if (failure)
    {
      failure->snprintf<"blob size mismatch expected={itoa} actual={itoa} path={}"_ctv>(expectedBytes, measuredBytes, path);
    }
    return false;
  }

  if (actualDigest != expectedDigest)
  {
    if (failure)
    {
      failure->snprintf<"sha256 mismatch expected={} actual={} path={}"_ctv>(expectedDigest, actualDigest, path);
    }
    return false;
  }

  return true;
}

static inline bool prodigyBundleMatchesExpectedSHA256Hex(const String& bundlePath, const String& expectedDigest, String& actualDigest, String *failure = nullptr)
{
  bool matched = prodigyFileMatchesExpectedSHA256Hex(bundlePath, expectedDigest, actualDigest, failure);
  if (matched || failure == nullptr || failure->size() == 0)
  {
    return matched;
  }

  String prefixed = {};
  prefixed.snprintf<"bundle {}"_ctv>(*failure);
  *failure = std::move(prefixed);
  return false;
}

static inline bool prodigyIsZstdFile(const String& path)
{
  if (path.size() == 0)
  {
    return false;
  }

  String pathText = {};
  pathText.assign(path);
  String header;
  header.reserve(4);
  Filesystem::openReadAtClose(-1, pathText, header, 4);

  return header.size() >= 4 && uint8_t(header[0]) == 0x28 && uint8_t(header[1]) == 0xB5 && uint8_t(header[2]) == 0x2F && uint8_t(header[3]) == 0xFD;
}

static inline String prodigyBundleFilename(MachineCpuArchitecture architecture)
{
  switch (architecture)
  {
    case MachineCpuArchitecture::x86_64:
      {
        return "prodigy.x86_64.bundle.tar.zst"_ctv;
      }
    case MachineCpuArchitecture::aarch64:
      {
        return "prodigy.aarch64.bundle.tar.zst"_ctv;
      }
    case MachineCpuArchitecture::riscv64:
      {
        return "prodigy.riscv64.bundle.tar.zst"_ctv;
      }
    default:
      {
        return "prodigy.bundle.tar.zst"_ctv;
      }
  }
}

static inline String prodigyBundleFilename(void)
{
  return prodigyBundleFilename(prodigyCurrentBuildMachineArchitecture());
}

static inline bool prodigyResolveBundleHomeDirectory(String& bundleHome, String *failure = nullptr)
{
  bundleHome.clear();
  if (failure)
  {
    failure->clear();
  }

  const char *xdgDataHome = std::getenv("XDG_DATA_HOME");
  if (xdgDataHome != nullptr && xdgDataHome[0] != '\0')
  {
    bundleHome.assign(xdgDataHome);
    if (bundleHome[bundleHome.size() - 1] != '/')
    {
      bundleHome.append('/');
    }
    bundleHome.append("prodigy"_ctv);
    return true;
  }

  const char *home = std::getenv("HOME");
  if (home != nullptr && home[0] != '\0')
  {
    bundleHome.assign(home);
    if (bundleHome.size() > 0 && bundleHome[bundleHome.size() - 1] != '/')
    {
      bundleHome.append('/');
    }
    bundleHome.append(".local/share/prodigy"_ctv);
    return true;
  }

  if (failure)
  {
    failure->assign("unable to resolve user prodigy bundle directory from XDG_DATA_HOME or HOME"_ctv);
  }
  return false;
}

// Unit tests point the staged update bundle below their own private root so a
// run never writes the host install path. Production never sets it.
static inline String& prodigyStagedBundlePathOverrideStorage(void)
{
  static String path = {};
  return path;
}

static inline void prodigySetStagedBundlePathOverride(const String& path)
{
  prodigyStagedBundlePathOverrideStorage().assign(path);
}

static inline String prodigyStagedBundlePath(void)
{
  const String& overridePath = prodigyStagedBundlePathOverrideStorage();
  if (overridePath.size() > 0)
  {
    return overridePath;
  }
  return "/root/prodigy.bundle.new.tar.zst"_ctv;
}

// This deliberately measures the two filesystems touched by the update
// transaction: the incoming bundle path and the installed-root replacement.
// `requiredBytes` is a release-contract bound for the total temporary usage on
// either filesystem.  Returning the smaller availability means a split-root
// installation must satisfy the bound on both filesystems.
static inline bool prodigyMeasureBundleUpdateFilesystemAvailabilityAtPaths(
    const String& stagedBundlePath, const String& installRoot,
    uint64_t& availableBytes, String *failure = nullptr)
{
  availableBytes = 0;
  if (failure) failure->clear();
  String stagedParent = {};
  prodigyDirname(stagedBundlePath, stagedParent);
  String installParent = {};
  prodigyDirname(installRoot, installParent);
  // Replacement roots are siblings (.new / .prev), so probe the parent rather
  // than a possibly separately mounted current install root.
  if (stagedBundlePath.empty() || installRoot.empty() || stagedParent.empty() || installParent.empty())
  {
    if (failure && failure->empty()) failure->assign("bundle update filesystem path is unavailable"_ctv);
    return false;
  }
  auto measure = [&](const String& path, uint64_t& bytes) {
    std::string native(reinterpret_cast<const char *>(path.data()), path.size());
    struct statvfs stat = {};
    if (::statvfs(native.c_str(), &stat) != 0 || stat.f_frsize == 0 ||
        uint64_t(stat.f_bavail) > UINT64_MAX / uint64_t(stat.f_frsize)) return false;
    bytes = uint64_t(stat.f_bavail) * uint64_t(stat.f_frsize);
    return true;
  };
  uint64_t stagedBytes = 0, installBytes = 0;
  if (!measure(stagedParent, stagedBytes) || !measure(installParent, installBytes))
  {
    if (failure) failure->assign("bundle update filesystem availability is unavailable"_ctv);
    return false;
  }
  availableBytes = std::min(stagedBytes, installBytes);
  return true;
}

static inline bool prodigyMeasureBundleUpdateFilesystemAvailability(
    const String& stagedBundlePath, uint64_t& availableBytes, String *failure = nullptr)
{
  String installRoot = {};
  if (!prodigyResolveCurrentInstallRoot(installRoot, failure))
  {
    availableBytes = 0;
    return false;
  }
  return prodigyMeasureBundleUpdateFilesystemAvailabilityAtPaths(stagedBundlePath, installRoot, availableBytes, failure);
}

class ProdigyInstallRootPaths {
public:

  String installRoot;
  String installRootTemp;
  String installRootPrevious;
  String binaryPath;
  String libraryDirectory;
  String toolsDirectory;
  String bundlePath;
  String bundleSHA256Path;
  String bundleTempPath;
  String bundleSHA256TempPath;
};

static inline void prodigyBuildInstallRootPaths(const String& installRoot, ProdigyInstallRootPaths& paths)
{
  paths = {};
  paths.installRoot.assign(installRoot);
  paths.installRootTemp.assign(installRoot);
  paths.installRootTemp.append(".new"_ctv);
  paths.installRootPrevious.assign(installRoot);
  paths.installRootPrevious.append(".prev"_ctv);
  paths.binaryPath.assign(installRoot);
  if (paths.binaryPath.size() > 0 && paths.binaryPath[paths.binaryPath.size() - 1] != '/')
  {
    paths.binaryPath.append('/');
  }
  paths.binaryPath.append("prodigy"_ctv);
  paths.libraryDirectory.assign(installRoot);
  if (paths.libraryDirectory.size() > 0 && paths.libraryDirectory[paths.libraryDirectory.size() - 1] != '/')
  {
    paths.libraryDirectory.append('/');
  }
  paths.libraryDirectory.append("lib"_ctv);
  paths.toolsDirectory.assign(installRoot);
  if (paths.toolsDirectory.size() > 0 && paths.toolsDirectory[paths.toolsDirectory.size() - 1] != '/')
  {
    paths.toolsDirectory.append('/');
  }
  paths.toolsDirectory.append("tools"_ctv);
  paths.bundlePath.assign(installRoot);
  if (paths.bundlePath.size() > 0 && paths.bundlePath[paths.bundlePath.size() - 1] != '/')
  {
    paths.bundlePath.append('/');
  }
  paths.bundlePath.append("prodigy.bundle.tar.zst"_ctv);
  prodigyResolveBundleSHA256Path(paths.bundlePath, paths.bundleSHA256Path);
  paths.bundleTempPath.assign(prodigyStagedBundlePath());
  prodigyResolveBundleSHA256Path(paths.bundleTempPath, paths.bundleSHA256TempPath);
}

static inline void prodigyResolveInstalledBundlePathForRoot(const String& installRoot, String& bundlePath)
{
  bundlePath.assign(installRoot);
  if (bundlePath.size() > 0 && bundlePath[bundlePath.size() - 1] != '/')
  {
    bundlePath.append('/');
  }
  bundlePath.append("prodigy.bundle.tar.zst"_ctv);
}

static inline bool prodigyResolveInstalledBundleDigestForExecutable(const String& executable, String& digest)
{
  digest.clear();
  if (executable.empty()) return false;
  String root, path, failure;
  prodigyDirname(executable, root);
  prodigyResolveInstalledBundlePathForRoot(root, path);
  return prodigyComputeFileSHA256HexCached(path, digest, &failure);
}

static inline void prodigyResolveBundlePathForExecutable(const String& localExecutablePath, MachineCpuArchitecture architecture, String& bundlePath)
{
  String executableDirectory = {};
  prodigyDirname(localExecutablePath, executableDirectory);
  bundlePath.assign(executableDirectory);
  if (bundlePath.size() > 0 && bundlePath[bundlePath.size() - 1] != '/')
  {
    bundlePath.append('/');
  }
  bundlePath.append(prodigyBundleFilename(architecture));
}

static inline void prodigyResolveBundlePathForDirectory(const String& directory, MachineCpuArchitecture architecture, String& bundlePath)
{
  bundlePath.assign(directory);
  if (bundlePath.size() > 0 && bundlePath[bundlePath.size() - 1] != '/')
  {
    bundlePath.append('/');
  }
  bundlePath.append(prodigyBundleFilename(architecture));
}

static inline void prodigyResolveBundlePathForExecutable(const String& localExecutablePath, String& bundlePath)
{
  prodigyResolveBundlePathForExecutable(localExecutablePath, prodigyCurrentBuildMachineArchitecture(), bundlePath);
}

static inline void prodigyResolveInstalledToolPathForRoot(const String& installRoot, const String& toolName, String& toolPath)
{
  toolPath.assign(installRoot);
  if (toolPath.size() > 0 && toolPath[toolPath.size() - 1] != '/')
  {
    toolPath.append('/');
  }
  toolPath.append("tools/"_ctv);
  toolPath.append(toolName);
}

static inline bool prodigyResolveBundledToolPathForExecutable(const String& localExecutablePath, const String& toolName, String& toolPath)
{
  String executableDirectory = {};
  prodigyDirname(localExecutablePath, executableDirectory);
  prodigyResolveInstalledToolPathForRoot(executableDirectory, toolName, toolPath);
  return prodigyFileReadable(toolPath);
}

static inline bool prodigyResolveBuiltBundleArtifact(const String& localExecutablePath, MachineCpuArchitecture architecture, String& bundlePath, String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }

  prodigyResolveBundlePathForExecutable(localExecutablePath, architecture, bundlePath);
  if (prodigyFileReadable(bundlePath))
  {
    return true;
  }

  if (failure)
  {
    failure->snprintf<"built prodigy bundle artifact is not readable: {}"_ctv>(bundlePath);
  }
  return false;
}

static inline bool prodigyResolveInstalledBundleArtifact(MachineCpuArchitecture architecture, String& bundlePath, String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }

  String bundleHome = {};
  if (prodigyResolveBundleHomeDirectory(bundleHome, failure) == false)
  {
    bundlePath.clear();
    return false;
  }

  prodigyResolveBundlePathForDirectory(bundleHome, architecture, bundlePath);
  if (prodigyFileReadable(bundlePath))
  {
    return true;
  }

  if (failure)
  {
    failure->snprintf<"installed prodigy bundle artifact is not readable for architecture={} path={}"_ctv>(
        String(machineCpuArchitectureName(architecture)),
        bundlePath);
  }
  return false;
}

static inline bool prodigyApproveBundleArtifact(const String& bundlePath, String& approvedDigest, String *failure = nullptr)
{
  approvedDigest.clear();
  if (failure)
  {
    failure->clear();
  }

  String expectedDigest = {};
  if (prodigyLoadBundleExpectedSHA256Hex(bundlePath, expectedDigest, failure) == false)
  {
    return false;
  }

  return prodigyBundleMatchesExpectedSHA256Hex(bundlePath, expectedDigest, approvedDigest, failure);
}

static inline bool prodigyResolveInstalledApprovedBundleArtifact(MachineCpuArchitecture architecture, String& bundlePath, String& approvedDigest, String *failure = nullptr)
{
  approvedDigest.clear();
  if (failure)
  {
    failure->clear();
  }

  if (prodigyResolveInstalledBundleArtifact(architecture, bundlePath, failure) == false)
  {
    bundlePath.clear();
    return false;
  }

  return prodigyApproveBundleArtifact(bundlePath, approvedDigest, failure);
}

static inline bool prodigyResolvePreferredBootstrapBundleArtifact(const String& localExecutablePath, MachineCpuArchitecture architecture, const String& installRoot, String& bundlePath, String *failure = nullptr)
{
  bundlePath.clear();
  if (failure)
  {
    failure->clear();
  }

  String builtFailure = {};
  if (localExecutablePath.size() > 0 && prodigyResolveBuiltBundleArtifact(localExecutablePath, architecture, bundlePath, &builtFailure))
  {
    return true;
  }

  String colocatedInstalledBundlePath = {};
  if (localExecutablePath.size() > 0 && architecture == prodigyCurrentBuildMachineArchitecture())
  {
    String localExecutableDirectory = {};
    prodigyDirname(localExecutablePath, localExecutableDirectory);
    prodigyResolveInstalledBundlePathForRoot(localExecutableDirectory, colocatedInstalledBundlePath);
    if (prodigyFileReadable(colocatedInstalledBundlePath))
    {
      bundlePath = colocatedInstalledBundlePath;
      return true;
    }
  }

  String installedFailure = {};
  if (prodigyResolveInstalledBundleArtifact(architecture, bundlePath, &installedFailure))
  {
    return true;
  }

  String fallbackBundlePath = {};
  prodigyResolveInstalledBundlePathForRoot(installRoot, fallbackBundlePath);
  if (prodigyFileReadable(fallbackBundlePath))
  {
    bundlePath = fallbackBundlePath;
    return true;
  }

  if (failure != nullptr)
  {
    if (builtFailure.size() > 0 && installedFailure.size() > 0)
    {
      failure->snprintf<"{}; {}; fallback installed bundle '{}' not readable"_ctv>(builtFailure, installedFailure, fallbackBundlePath);
    }
    else if (builtFailure.size() > 0)
    {
      failure->snprintf<"{}; fallback installed bundle '{}' not readable"_ctv>(builtFailure, fallbackBundlePath);
    }
    else if (installedFailure.size() > 0)
    {
      failure->snprintf<"{}; fallback installed bundle '{}' not readable"_ctv>(installedFailure, fallbackBundlePath);
    }
    else
    {
      failure->snprintf<"fallback installed bundle '{}' not readable"_ctv>(fallbackBundlePath);
    }
  }

  bundlePath.clear();
  return false;
}

static inline bool prodigyResolveBuiltBundleArtifact(const String& localExecutablePath, String& bundlePath, String *failure = nullptr)
{
  return prodigyResolveBuiltBundleArtifact(localExecutablePath, prodigyCurrentBuildMachineArchitecture(), bundlePath, failure);
}

static inline bool prodigyResolveBundleArtifactInput(const String& inputPath, MachineCpuArchitecture architecture, String& bundlePath, String *failure = nullptr)
{
  bundlePath.clear();
  if (failure)
  {
    failure->clear();
  }

  if (inputPath.size() == 0)
  {
    if (failure)
    {
      failure->assign("bundle or executable path required"_ctv);
    }
    return false;
  }

  if (prodigyFileReadable(inputPath) == false)
  {
    if (failure)
    {
      failure->snprintf<"bundle or executable path is not readable: {}"_ctv>(inputPath);
    }
    return false;
  }

  if (prodigyIsZstdFile(inputPath))
  {
    bundlePath = inputPath;
    return true;
  }

  String builtFailure = {};
  if (prodigyResolveBuiltBundleArtifact(inputPath, architecture, bundlePath, &builtFailure))
  {
    return true;
  }

  return prodigyResolveInstalledBundleArtifact(architecture, bundlePath, failure);
}

static inline bool prodigyResolveBundleArtifactInput(const String& inputPath, String& bundlePath, String *failure = nullptr)
{
  return prodigyResolveBundleArtifactInput(inputPath, prodigyCurrentBuildMachineArchitecture(), bundlePath, failure);
}

// The installer publishes a replacement with two renames (ROOT -> ROOT.prev,
// ROOT.new -> ROOT). A reset between them durably leaves no ROOT, only the
// last good copy in ROOT.prev. Put that copy back before anything else may
// delete ROOT.prev or exec from ROOT. Both the installer and the service's
// ExecStartPre run this, so the machine recovers without a reinstall.
static inline void prodigyAppendInstallRootRecoveryCommand(const String& installRoot, String& command)
{
  ProdigyInstallRootPaths paths = {};
  prodigyBuildInstallRootPaths(installRoot, paths);
  String installParent = {};
  prodigyDirname(paths.installRoot, installParent);
  command.append("if [ ! -e "_ctv);
  prodigyAppendShellSingleQuoted(command, paths.installRoot);
  command.append(" ] && [ -d "_ctv);
  prodigyAppendShellSingleQuoted(command, paths.installRootPrevious);
  command.append(" ]; then mv "_ctv);
  prodigyAppendShellSingleQuoted(command, paths.installRootPrevious);
  command.append(" "_ctv);
  prodigyAppendShellSingleQuoted(command, paths.installRoot);
  command.append(" && sync -f "_ctv);
  prodigyAppendShellSingleQuoted(command, installParent);
  command.append("; fi"_ctv);
}

class ProdigyPreparedBundleInstall;
static inline void prodigyBuildBundleExtractionCommand(const String& bundlePath, const String& targetRoot, String& command);
static inline bool prodigyDiscardPreparedBundleInstall(ProdigyPreparedBundleInstall& prepared, String *failure);

// Render the shared installer for execution locally or by Mothership's SSH owner.
// The caller must approve the bundle first. Remote callers additionally compare
// its uploaded digest before executing this command.
static inline void prodigyBuildBundleInstallCommand(const String& bundlePath, const String& installRoot, String& command)
{
  ProdigyInstallRootPaths paths = {};
  prodigyBuildInstallRootPaths(installRoot, paths);
  String bundleSHA256Path = {};
  prodigyResolveBundleSHA256Path(bundlePath, bundleSHA256Path);
  String tempBundlePath = {};
  prodigyResolveInstalledBundlePathForRoot(paths.installRootTemp, tempBundlePath);
  String tempBundleSHA256Path = {};
  prodigyResolveBundleSHA256Path(tempBundlePath, tempBundleSHA256Path);

  command.assign("set -eu; "_ctv);
  prodigyAppendInstallRootRecoveryCommand(installRoot, command);
  command.append("; rm -rf "_ctv);
  prodigyAppendShellSingleQuoted(command, paths.installRootTemp);
  command.append(" "_ctv);
  prodigyAppendShellSingleQuoted(command, paths.installRootPrevious);
  command.append("; "_ctv);
  String extraction = {};
  // Keep the administrative installer on the same extraction implementation as
  // the rollback-capable transaction below.
  prodigyBuildBundleExtractionCommand(bundlePath, paths.installRootTemp, extraction);
  command.append(extraction);
  // An unexpected machine reset can follow publication of the live root.
  // Make the extracted files and their directory entries durable
  // before publishing the replacement, then make every namespace transition
  // durable before the caller can exec it.
  command.append("; sync -f "_ctv);
  prodigyAppendShellSingleQuoted(command, paths.installRootTemp);
  command.append("; if [ -e "_ctv);
  prodigyAppendShellSingleQuoted(command, paths.installRoot);
  command.append(" ]; then mv "_ctv);
  prodigyAppendShellSingleQuoted(command, paths.installRoot);
  command.append(" "_ctv);
  prodigyAppendShellSingleQuoted(command, paths.installRootPrevious);
  command.append("; sync -f "_ctv);
  String installParent = {};
  prodigyDirname(paths.installRoot, installParent);
  prodigyAppendShellSingleQuoted(command, installParent);
  command.append("; fi; mv "_ctv);
  prodigyAppendShellSingleQuoted(command, paths.installRootTemp);
  command.append(" "_ctv);
  prodigyAppendShellSingleQuoted(command, paths.installRoot);
  command.append("; sync -f "_ctv);
  prodigyAppendShellSingleQuoted(command, installParent);
  command.append("; rm -rf "_ctv);
  prodigyAppendShellSingleQuoted(command, paths.installRootPrevious);
  command.append("; sync -f "_ctv);
  prodigyAppendShellSingleQuoted(command, installParent);

}

// Render only the private extraction and durability portion of installation.
// The target directory must be an owned, empty directory on the install
// filesystem. Publication is deliberately left to its caller.
static inline void prodigyBuildBundleExtractionCommand(const String& bundlePath, const String& targetRoot, String& command)
{
  String bundleSHA256Path = {};
  prodigyResolveBundleSHA256Path(bundlePath, bundleSHA256Path);
  String targetBundlePath = {};
  prodigyResolveInstalledBundlePathForRoot(targetRoot, targetBundlePath);
  String targetBundleSHA256Path = {};
  prodigyResolveBundleSHA256Path(targetBundlePath, targetBundleSHA256Path);

  command.assign("mkdir -p "_ctv);
  prodigyAppendShellSingleQuoted(command, targetRoot);
  command.append("; tar --zstd -xf "_ctv);
  prodigyAppendShellSingleQuoted(command, bundlePath);
  command.append(" -C "_ctv);
  prodigyAppendShellSingleQuoted(command, targetRoot);
  command.append("; install -m 0644 "_ctv);
  prodigyAppendShellSingleQuoted(command, bundlePath);
  command.append(" "_ctv);
  prodigyAppendShellSingleQuoted(command, targetBundlePath);
  command.append("; install -m 0644 "_ctv);
  prodigyAppendShellSingleQuoted(command, bundleSHA256Path);
  command.append(" "_ctv);
  prodigyAppendShellSingleQuoted(command, targetBundleSHA256Path);
  command.append("; sync -f "_ctv);
  prodigyAppendShellSingleQuoted(command, targetRoot);
}

class ProdigyPreparedBundleInstall {
public:
  // stageRoot is the successor before publication and the predecessor after
  // exchange. Both directory handles pin the exact identities across a failed
  // exec; they are deliberately CLOEXEC for a successful successor exec.
  String sourceRoot;
  String stageRoot;
  String bundleDigest;
  String executableDigest;
  ProdigyBundleArtifactFD sourceRootFD;
  ProdigyBundleArtifactFD stageRootFD;
  uint64_t sourceDevice = 0, sourceInode = 0;
  uint64_t stageDevice = 0, stageInode = 0;
  bool prepared = false;
  bool published = false;
  bool predecessorRetained = false;
  bool restoreCompleted = false;

  ProdigyPreparedBundleInstall() = default;
  ProdigyPreparedBundleInstall(const ProdigyPreparedBundleInstall&) = delete;
  ProdigyPreparedBundleInstall& operator=(const ProdigyPreparedBundleInstall&) = delete;
  ~ProdigyPreparedBundleInstall()
  {
    // An ArtifactIO cancellation can destroy its owning operation before the
    // Ring callback gets a chance to discard the private stage explicitly.
    // Never remove an exchanged predecessor.
    (void)prodigyDiscardPreparedBundleInstall(*this, nullptr);
  }
};

static inline void prodigyClearPreparedBundleInstall(ProdigyPreparedBundleInstall& prepared)
{
  prepared.sourceRoot.clear();
  prepared.stageRoot.clear();
  prepared.bundleDigest.clear();
  prepared.executableDigest.clear();
  prepared.sourceRootFD = -1;
  prepared.stageRootFD = -1;
  prepared.sourceDevice = prepared.sourceInode = prepared.stageDevice = prepared.stageInode = 0;
  prepared.prepared = prepared.published = prepared.predecessorRetained = prepared.restoreCompleted = false;
}

static inline bool prodigyPreparedBundleInstallIdentityMatchesPath(
    const String& path, int fd, uint64_t device, uint64_t inode)
{
  struct stat pinned = {}, named = {};
  String pathText;
  pathText.assign(path);
  return fd >= 0 && ::fstat(fd, &pinned) == 0 && ::lstat(pathText.c_str(), &named) == 0 &&
      S_ISDIR(pinned.st_mode) && S_ISDIR(named.st_mode) && uint64_t(pinned.st_dev) == device &&
      uint64_t(pinned.st_ino) == inode && uint64_t(named.st_dev) == device && uint64_t(named.st_ino) == inode;
}

static inline bool prodigyPreparedBundleInstallStageOwned(const ProdigyPreparedBundleInstall& prepared)
{
  String prefix = {};
  prefix.assign(prepared.sourceRoot);
  prefix.append(".incoming."_ctv);
  return prepared.prepared && prepared.stageRoot.size() > prefix.size() &&
      std::memcmp(prepared.stageRoot.data(), prefix.data(), size_t(prefix.size())) == 0 &&
      prodigyPreparedBundleInstallIdentityMatchesPath(prepared.stageRoot, prepared.stageRootFD,
          prepared.stageDevice, prepared.stageInode);
}

static inline bool prodigyFsyncInstallParent(const String& installRoot, String *failure = nullptr)
{
  String parent = {};
  prodigyDirname(installRoot, parent);
  int fd = ::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  int syncResult = -1;
  if (fd >= 0)
    do { syncResult = ::fsync(fd); } while (syncResult != 0 && errno == EINTR);
  if (syncResult != 0)
  {
    const int error = errno;
    if (fd >= 0) (void)::close(fd);
    if (failure) failure->snprintf<"failed to fsync install parent {} errno={itoa}"_ctv>(parent, uint64_t(error));
    return false;
  }
  (void)::close(fd);
  return true;
}

static inline bool prodigyInstalledRuntimeELF(const String& root, String& executableDigest, String *failure = nullptr)
{
  executableDigest.clear();
  ProdigyInstallRootPaths paths = {};
  prodigyBuildInstallRootPaths(root, paths);
  int fd = ::open(paths.binaryPath.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  struct stat metadata = {};
  uint8_t magic[4] = {};
  const bool valid = fd >= 0 && ::fstat(fd, &metadata) == 0 && S_ISREG(metadata.st_mode) &&
      (metadata.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)) != 0 &&
      ::read(fd, magic, sizeof(magic)) == ssize_t(sizeof(magic)) &&
      magic[0] == 0x7f && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F';
  if (fd >= 0) (void)::close(fd);
  if (!valid)
  {
    if (failure) failure->snprintf<"installed runtime is not a regular ELF executable: {}"_ctv>(paths.binaryPath);
    return false;
  }
  return prodigyComputeFileSHA256Hex(paths.binaryPath, executableDigest, failure);
}

// Prepare is reversible: it creates a unique same-parent stage, verifies the
// source archive and the extracted runtime, and never renames the live root.
static inline bool prodigyPrepareBundleInstall(const String& bundlePath, const String& installRoot,
                                               const String& expectedBundleDigest,
                                               const String& expectedExecutableDigest,
                                               ProdigyPreparedBundleInstall& prepared, String *failure = nullptr)
{
  if (failure) failure->clear();
  if (prepared.prepared)
  {
    if (failure) failure->assign("prepared install transaction must be fresh"_ctv);
    return false;
  }
  String expected = {}, actual = {};
  if (installRoot.empty() || expectedBundleDigest.size() != 64 || expectedExecutableDigest.size() != 64 ||
      prodigyLoadBundleExpectedSHA256Hex(bundlePath, expected, failure) == false ||
      prodigyBundleMatchesExpectedSHA256Hex(bundlePath, expected, actual, failure) == false) return false;
  if (expected != expectedBundleDigest || actual != expectedBundleDigest)
  {
    if (failure) failure->assign("approved bundle digest differs from staged artifact"_ctv);
    return false;
  }

  String sourcePath;
  sourcePath.assign(installRoot);
  int sourceRootFD = ::open(sourcePath.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  struct stat source = {};
  if (sourceRootFD < 0 || ::fstat(sourceRootFD, &source) != 0 || !S_ISDIR(source.st_mode))
  {
    if (sourceRootFD >= 0) (void)::close(sourceRootFD);
    if (failure) failure->assign("live source root identity is unavailable"_ctv);
    return false;
  }

  String templatePath = {};
  templatePath.assign(installRoot);
  templatePath.append(".incoming.XXXXXX"_ctv);
  std::string native(reinterpret_cast<const char *>(templatePath.data()), templatePath.size());
  char *stage = ::mkdtemp(native.data());
  if (stage == nullptr)
  {
    (void)::close(sourceRootFD);
    if (failure) failure->snprintf<"failed to create private install stage errno={itoa}"_ctv>(uint64_t(errno));
    return false;
  }

  prepared.sourceRoot.assign(installRoot);
  prepared.stageRoot.assign(stage);
  prepared.bundleDigest.assign(actual);
  prepared.sourceRootFD = sourceRootFD;
  prepared.stageRootFD = ::open(prepared.stageRoot.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  struct stat stageMetadata = {};
  if (prepared.stageRootFD < 0 || ::fstat(prepared.stageRootFD, &stageMetadata) != 0 || !S_ISDIR(stageMetadata.st_mode))
  {
    (void)::rmdir(prepared.stageRoot.c_str());
    prodigyClearPreparedBundleInstall(prepared);
    if (failure) failure->assign("private stage identity is unavailable"_ctv);
    return false;
  }
  prepared.sourceDevice = uint64_t(source.st_dev);
  prepared.sourceInode = uint64_t(source.st_ino);
  prepared.stageDevice = uint64_t(stageMetadata.st_dev);
  prepared.stageInode = uint64_t(stageMetadata.st_ino);
  prepared.prepared = true;
  String command = {};
  prodigyBuildBundleExtractionCommand(bundlePath, prepared.stageRoot, command);
  if (!prodigyRunLocalShellCommand(command, failure))
  {
    (void)prodigyDiscardPreparedBundleInstall(prepared, nullptr);
    return false;
  }

  ProdigyInstallRootPaths paths = {};
  prodigyBuildInstallRootPaths(prepared.stageRoot, paths);
  String stagedExpected = {}, stagedActual = {};
  if (prodigyLoadBundleExpectedSHA256Hex(paths.bundlePath, stagedExpected, failure) == false ||
      stagedExpected != actual || prodigyBundleMatchesExpectedSHA256Hex(paths.bundlePath, stagedExpected, stagedActual, failure) == false ||
      stagedActual != actual || prodigyInstalledRuntimeELF(prepared.stageRoot, prepared.executableDigest, failure) == false ||
      prepared.executableDigest != expectedExecutableDigest ||
      prodigyFsyncInstallParent(prepared.sourceRoot, failure) == false)
  {
    (void)prodigyDiscardPreparedBundleInstall(prepared, nullptr);
    return false;
  }
  return true;
}

static inline bool prodigyPreparedBundleInstallExchange(ProdigyPreparedBundleInstall& prepared, String *failure)
{
#ifdef __linux__
  if (::syscall(SYS_renameat2, AT_FDCWD, prepared.sourceRoot.c_str(), AT_FDCWD,
                prepared.stageRoot.c_str(), RENAME_EXCHANGE) != 0)
  {
    if (failure) failure->snprintf<"failed to exchange installed and staged roots errno={itoa}"_ctv>(uint64_t(errno));
    return false;
  }
  return true;
#else
  if (failure) failure->assign("atomic install-root exchange requires Linux renameat2"_ctv);
  return false;
#endif
}

// These predicates are intentionally path-plus-handle checks.  A failed exec
// retains CLOEXEC descriptors, so the worker can prove the predecessor still
// occupies stageRoot before restoring it and can prove sourceRoot afterward.
static inline bool prodigyPreparedBundleInstallPredecessorCurrent(const ProdigyPreparedBundleInstall& prepared)
{
  return prepared.prepared && prepared.published && prepared.predecessorRetained &&
      prodigyPreparedBundleInstallIdentityMatchesPath(prepared.sourceRoot, prepared.stageRootFD,
          prepared.stageDevice, prepared.stageInode) &&
      prodigyPreparedBundleInstallIdentityMatchesPath(prepared.stageRoot, prepared.sourceRootFD,
          prepared.sourceDevice, prepared.sourceInode);
}

static inline bool prodigyPreparedBundleInstallSourceRestored(const ProdigyPreparedBundleInstall& prepared)
{
  return prepared.prepared && !prepared.published && !prepared.predecessorRetained && prepared.restoreCompleted &&
      prodigyPreparedBundleInstallIdentityMatchesPath(prepared.sourceRoot, prepared.sourceRootFD,
          prepared.sourceDevice, prepared.sourceInode) &&
      prodigyPreparedBundleInstallIdentityMatchesPath(prepared.stageRoot, prepared.stageRootFD,
          prepared.stageDevice, prepared.stageInode);
}

// Publish swaps the verified stage with the predecessor atomically. The old
// root remains at stageRoot until either restore or explicit retirement.
static inline bool prodigyPublishPreparedBundleInstall(ProdigyPreparedBundleInstall& prepared, String *failure = nullptr)
{
  if (failure) failure->clear();
  if (!prodigyPreparedBundleInstallStageOwned(prepared) || prepared.published ||
      !prodigyPreparedBundleInstallIdentityMatchesPath(prepared.sourceRoot, prepared.sourceRootFD,
          prepared.sourceDevice, prepared.sourceInode)) return false;
  if (!prodigyPreparedBundleInstallExchange(prepared, failure)) return false;
  // The exchange is visible even if the following durability fence fails.
  prepared.published = true;
  prepared.predecessorRetained = true;
  return prodigyFsyncInstallParent(prepared.sourceRoot, failure);
}

// Restore is valid only while publication retained the predecessor stage.
static inline bool prodigyRestorePreparedBundleInstall(ProdigyPreparedBundleInstall& prepared, String *failure = nullptr)
{
  if (failure) failure->clear();
  // The exchange can succeed before the durability fence fails. Retry the
  // fence for the restored identities without exchanging the roots again.
  if (!prodigyPreparedBundleInstallSourceRestored(prepared))
  {
    if (!prodigyPreparedBundleInstallPredecessorCurrent(prepared) ||
        !prodigyPreparedBundleInstallExchange(prepared, failure)) return false;
    prepared.published = false;
    prepared.predecessorRetained = false;
    prepared.restoreCompleted = true;
  }
  return prodigyFsyncInstallParent(prepared.sourceRoot, failure);
}

static inline bool prodigyPreparedBundleInstallExecutableCurrent(int rootFD, int executableFD)
{
  struct stat pinned = {}, named = {};
  return executableFD >= 0 && ::fstat(executableFD, &pinned) == 0 &&
      ::fstatat(rootFD, "prodigy", &named, AT_SYMLINK_NOFOLLOW) == 0 &&
      S_ISREG(pinned.st_mode) && S_ISREG(named.st_mode) &&
      (pinned.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)) != 0 &&
      pinned.st_dev == named.st_dev && pinned.st_ino == named.st_ino;
}

static inline bool prodigyPinPreparedBundleInstallExecutable(
    int rootFD, const String& expectedSHA256, ProdigyBundleArtifactFD& executableFD)
{
  executableFD = ::openat(rootFD, "prodigy", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (prodigyPreparedBundleInstallExecutableCurrent(rootFD, executableFD))
  {
    String descriptorPath, digest;
    descriptorPath.snprintf<"/proc/self/fd/{itoa}"_ctv>(uint64_t(executableFD));
    if (prodigyComputeFileSHA256Hex(descriptorPath, digest) && digest == expectedSHA256) return true;
  }
  executableFD = -1;
  return false;
}

// A successful exec cannot retain the transaction's directory descriptors:
// they are deliberately CLOEXEC.  Carry only this bounded pathname plus the
// predecessor identity to the successor, and require the authenticated
// retirement owner to re-prove both before removing anything.
static inline bool prodigyPreparedBundleInstallPredecessorRecordValid(
    const String& installRoot, const String& stageRoot, uint64_t device, uint64_t inode)
{
  if (installRoot.empty() || installRoot[0] != '/' || !device || !inode) return false;
  String prefix = {};
  prefix.assign(installRoot);
  prefix.append(".incoming."_ctv);
  if (stageRoot.size() != prefix.size() + 6 ||
      std::memcmp(stageRoot.data(), prefix.data(), size_t(prefix.size())) != 0) return false;
  for (uint64_t index = prefix.size(); index < stageRoot.size(); ++index)
  {
    const char byte = stageRoot[index];
    if (!((byte >= '0' && byte <= '9') || (byte >= 'A' && byte <= 'Z') ||
          (byte >= 'a' && byte <= 'z'))) return false;
  }
  return true;
}

static inline bool prodigyCapturePreparedBundleInstallPredecessor(
    const ProdigyPreparedBundleInstall& prepared, String& stageRoot,
    uint64_t& device, uint64_t& inode)
{
  stageRoot.clear();
  device = inode = 0;
  const bool exactRoots = prepared.published
      ? prodigyPreparedBundleInstallPredecessorCurrent(prepared)
      : prodigyPreparedBundleInstallStageOwned(prepared) &&
          prodigyPreparedBundleInstallIdentityMatchesPath(prepared.sourceRoot, prepared.sourceRootFD,
              prepared.sourceDevice, prepared.sourceInode);
  if (!exactRoots || !prodigyPreparedBundleInstallPredecessorRecordValid(
          prepared.sourceRoot, prepared.stageRoot, prepared.sourceDevice, prepared.sourceInode)) return false;
  stageRoot.assign(prepared.stageRoot);
  device = prepared.sourceDevice;
  inode = prepared.sourceInode;
  return true;
}

static inline bool prodigyPreparedBundleInstallPredecessorCurrent(
    const String& installRoot, const String& stageRoot, uint64_t device, uint64_t inode)
{
  if (!prodigyPreparedBundleInstallPredecessorRecordValid(installRoot, stageRoot, device, inode)) return false;
  struct stat metadata = {};
  String stagePath = {};
  stagePath.assign(stageRoot);
  return ::lstat(stagePath.c_str(), &metadata) == 0 && S_ISDIR(metadata.st_mode) &&
      uint64_t(metadata.st_dev) == device && uint64_t(metadata.st_ino) == inode;
}

static inline bool prodigyRemovePreparedBundleDirectoryContentsAt(
    int directoryFD, uint64_t filesystemDevice, uint32_t depth, String *failure)
{
  if (depth > 64)
  {
    if (failure) failure->assign("retained predecessor directory depth exceeds the cleanup bound"_ctv);
    return false;
  }
  const int scanFD = ::dup(directoryFD);
  DIR *directory = scanFD >= 0 ? ::fdopendir(scanFD) : nullptr;
  if (!directory)
  {
    const int error = errno;
    if (scanFD >= 0) (void)::close(scanFD);
    if (failure) failure->snprintf<"cannot scan retained predecessor errno={itoa}"_ctv>(uint64_t(error));
    return false;
  }

  bool removed = true;
  errno = 0;
  while (removed)
  {
    dirent *entry = ::readdir(directory);
    if (!entry)
    {
      if (errno != 0)
      {
        if (failure) failure->snprintf<"cannot read retained predecessor errno={itoa}"_ctv>(uint64_t(errno));
        removed = false;
      }
      break;
    }
    if ((entry->d_name[0] == '.' && entry->d_name[1] == '\0') ||
        (entry->d_name[0] == '.' && entry->d_name[1] == '.' && entry->d_name[2] == '\0'))
    {
      errno = 0;
      continue;
    }

    struct stat before = {};
    if (::fstatat(directoryFD, entry->d_name, &before, AT_SYMLINK_NOFOLLOW) != 0)
    {
      if (failure) failure->snprintf<"cannot inspect retained predecessor entry errno={itoa}"_ctv>(uint64_t(errno));
      removed = false;
      break;
    }
    if (S_ISDIR(before.st_mode))
    {
      if (uint64_t(before.st_dev) != filesystemDevice)
      {
        if (failure) failure->assign("retained predecessor contains a cross-device directory"_ctv);
        removed = false;
        break;
      }
      const int childFD = ::openat(directoryFD, entry->d_name,
          O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
      struct stat pinned = {};
      if (childFD < 0 || ::fstat(childFD, &pinned) != 0 || !S_ISDIR(pinned.st_mode) ||
          pinned.st_dev != before.st_dev || pinned.st_ino != before.st_ino)
      {
        const int error = errno;
        if (childFD >= 0) (void)::close(childFD);
        if (failure) failure->snprintf<"retained predecessor entry changed before cleanup errno={itoa}"_ctv>(uint64_t(error));
        removed = false;
        break;
      }
      removed = prodigyRemovePreparedBundleDirectoryContentsAt(
          childFD, filesystemDevice, depth + 1, failure);
      (void)::close(childFD);
      struct stat current = {};
      if (!removed || ::fstatat(directoryFD, entry->d_name, &current, AT_SYMLINK_NOFOLLOW) != 0 ||
          !S_ISDIR(current.st_mode) || current.st_dev != before.st_dev || current.st_ino != before.st_ino ||
          ::unlinkat(directoryFD, entry->d_name, AT_REMOVEDIR) != 0)
      {
        if (removed && failure)
          failure->snprintf<"retained predecessor directory changed during cleanup errno={itoa}"_ctv>(uint64_t(errno));
        removed = false;
        break;
      }
    }
    else if (::unlinkat(directoryFD, entry->d_name, 0) != 0)
    {
      if (failure) failure->snprintf<"cannot remove retained predecessor entry errno={itoa}"_ctv>(uint64_t(errno));
      removed = false;
      break;
    }
    errno = 0;
  }
  (void)::closedir(directory);
  return removed;
}

static inline bool prodigyRetirePreparedBundleInstallPredecessor(
    const String& installRoot, const String& stageRoot, uint64_t device, uint64_t inode,
    String *failure = nullptr)
{
  if (failure) failure->clear();
  if (!prodigyPreparedBundleInstallPredecessorRecordValid(installRoot, stageRoot, device, inode))
  {
    if (failure) failure->assign("retained predecessor cleanup record is invalid"_ctv);
    return false;
  }
  String parent = {};
  prodigyDirname(stageRoot, parent);
  int64_t slash = -1;
  for (int64_t index = int64_t(stageRoot.size()) - 1; index >= 0; --index)
    if (stageRoot[uint64_t(index)] == '/') { slash = index; break; }
  if (slash < 0 || uint64_t(slash + 1) >= stageRoot.size())
  {
    if (failure) failure->assign("retained predecessor leaf is invalid"_ctv);
    return false;
  }
  std::string leaf(reinterpret_cast<const char *>(stageRoot.data() + slash + 1),
                   size_t(stageRoot.size() - uint64_t(slash + 1)));
  const int parentFD = ::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  const int predecessorFD = parentFD >= 0 ? ::openat(parentFD, leaf.c_str(),
      O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : -1;
  struct stat pinned = {}, named = {};
  const bool current = predecessorFD >= 0 && ::fstat(predecessorFD, &pinned) == 0 &&
      ::fstatat(parentFD, leaf.c_str(), &named, AT_SYMLINK_NOFOLLOW) == 0 &&
      S_ISDIR(pinned.st_mode) && S_ISDIR(named.st_mode) &&
      uint64_t(pinned.st_dev) == device && uint64_t(pinned.st_ino) == inode &&
      named.st_dev == pinned.st_dev && named.st_ino == pinned.st_ino;
  if (!current)
  {
    const int error = errno;
    if (predecessorFD >= 0) (void)::close(predecessorFD);
    if (parentFD >= 0) (void)::close(parentFD);
    if (failure) failure->snprintf<"retained predecessor identity is no longer current errno={itoa}"_ctv>(uint64_t(error));
    return false;
  }

  bool retired = prodigyRemovePreparedBundleDirectoryContentsAt(predecessorFD, device, 0, failure);
  struct stat finalPinned = {}, finalNamed = {};
  retired = retired && ::fstat(predecessorFD, &finalPinned) == 0 &&
      ::fstatat(parentFD, leaf.c_str(), &finalNamed, AT_SYMLINK_NOFOLLOW) == 0 &&
      S_ISDIR(finalPinned.st_mode) && S_ISDIR(finalNamed.st_mode) &&
      uint64_t(finalPinned.st_dev) == device && uint64_t(finalPinned.st_ino) == inode &&
      finalNamed.st_dev == finalPinned.st_dev && finalNamed.st_ino == finalPinned.st_ino &&
      ::unlinkat(parentFD, leaf.c_str(), AT_REMOVEDIR) == 0 && ::fsync(parentFD) == 0;
  if (!retired && failure && failure->empty())
    failure->snprintf<"cannot retire exact predecessor directory errno={itoa}"_ctv>(uint64_t(errno));
  (void)::close(predecessorFD);
  (void)::close(parentFD);
  return retired;
}

static inline bool prodigyDiscardPreparedBundleInstall(ProdigyPreparedBundleInstall& prepared, String *failure)
{
  if (failure) failure->clear();
  if (!prodigyPreparedBundleInstallStageOwned(prepared) || prepared.published || prepared.predecessorRetained) return false;
  if (!prodigyRetirePreparedBundleInstallPredecessor(prepared.sourceRoot, prepared.stageRoot,
          prepared.stageDevice, prepared.stageInode, failure)) return false;
  prodigyClearPreparedBundleInstall(prepared);
  return true;
}

// Keep one rollback root and a bounded receipt inside the private successor.
// A caller with release authority must re-prove the installed bundle,
// executable, and both directories before retiring the rollback root.
class ProdigySelfExecBundleRetirementRecord {
public:
  static constexpr uint32_t version = 1;
  String installRoot;
  String predecessorStageRoot;
  String targetBundleSHA256;
  String targetExecutableSHA256;
  uint64_t predecessorDevice = 0;
  uint64_t predecessorInode = 0;
  uint64_t targetDevice = 0;
  uint64_t targetInode = 0;
};

inline constexpr const char *prodigySelfExecBundleRetirementRecordName =
    ".prodigy-self-exec-retirement-v1";
inline constexpr char prodigySelfExecBundleRetirementMagic[] = "PRODIGY_SELFEXEC";
inline constexpr uint64_t prodigySelfExecBundleRetirementMaximumBytes =
    uint64_t(PATH_MAX) * 2 + 256;

static inline void prodigySelfExecBundleRecordAppendU32(String& payload, uint32_t value)
{
  for (uint32_t shift = 0; shift != 32; shift += 8) payload.append(char(value >> shift));
}

static inline void prodigySelfExecBundleRecordAppendU64(String& payload, uint64_t value)
{
  for (uint32_t shift = 0; shift != 64; shift += 8) payload.append(char(value >> shift));
}

static inline bool prodigySelfExecBundleRecordReadU32(
    const uint8_t *bytes, uint64_t size, uint64_t& offset, uint32_t& value)
{
  if (offset > size || size - offset < sizeof(uint32_t)) return false;
  value = 0;
  for (uint32_t index = 0; index != sizeof(uint32_t); ++index)
    value |= uint32_t(bytes[offset + index]) << (index * 8);
  offset += sizeof(uint32_t);
  return true;
}

static inline bool prodigySelfExecBundleRecordReadU64(
    const uint8_t *bytes, uint64_t size, uint64_t& offset, uint64_t& value)
{
  if (offset > size || size - offset < sizeof(uint64_t)) return false;
  value = 0;
  for (uint32_t index = 0; index != sizeof(uint64_t); ++index)
    value |= uint64_t(bytes[offset + index]) << (index * 8);
  offset += sizeof(uint64_t);
  return true;
}

static inline bool prodigySelfExecBundleRetirementRecordValid(
    const ProdigySelfExecBundleRetirementRecord& record)
{
  return record.installRoot.size() > 1 && record.installRoot.size() < PATH_MAX &&
      record.predecessorStageRoot.size() < PATH_MAX &&
      prodigyIsSHA256HexDigest(record.targetBundleSHA256) &&
      prodigyIsSHA256HexDigest(record.targetExecutableSHA256) &&
      record.targetDevice && record.targetInode &&
      prodigyPreparedBundleInstallPredecessorRecordValid(
          record.installRoot, record.predecessorStageRoot,
          record.predecessorDevice, record.predecessorInode);
}

static inline bool prodigySerializeSelfExecBundleRetirementRecord(
    const ProdigySelfExecBundleRetirementRecord& record, String& payload)
{
  payload.clear();
  if (!prodigySelfExecBundleRetirementRecordValid(record)) return false;
  payload.append(prodigySelfExecBundleRetirementMagic,
      sizeof(prodigySelfExecBundleRetirementMagic) - 1);
  prodigySelfExecBundleRecordAppendU32(payload, record.version);
  prodigySelfExecBundleRecordAppendU32(payload, uint32_t(record.installRoot.size()));
  prodigySelfExecBundleRecordAppendU32(payload, uint32_t(record.predecessorStageRoot.size()));
  prodigySelfExecBundleRecordAppendU64(payload, record.predecessorDevice);
  prodigySelfExecBundleRecordAppendU64(payload, record.predecessorInode);
  prodigySelfExecBundleRecordAppendU64(payload, record.targetDevice);
  prodigySelfExecBundleRecordAppendU64(payload, record.targetInode);
  payload.append(record.targetBundleSHA256);
  payload.append(record.targetExecutableSHA256);
  payload.append(record.installRoot);
  payload.append(record.predecessorStageRoot);
  return payload.size() <= prodigySelfExecBundleRetirementMaximumBytes;
}

static inline bool prodigyDeserializeSelfExecBundleRetirementRecord(
    const uint8_t *bytes, uint64_t size, ProdigySelfExecBundleRetirementRecord& record)
{
  record = {};
  constexpr uint64_t magicBytes = sizeof(prodigySelfExecBundleRetirementMagic) - 1;
  constexpr uint64_t digestBytes = 64;
  if (!bytes || size > prodigySelfExecBundleRetirementMaximumBytes ||
      size < magicBytes + 3 * sizeof(uint32_t) + 4 * sizeof(uint64_t) + 2 * digestBytes ||
      std::memcmp(bytes, prodigySelfExecBundleRetirementMagic, magicBytes) != 0) return false;
  uint64_t offset = magicBytes;
  uint32_t protocolVersion = 0, installBytes = 0, predecessorBytes = 0;
  if (!prodigySelfExecBundleRecordReadU32(bytes, size, offset, protocolVersion) ||
      !prodigySelfExecBundleRecordReadU32(bytes, size, offset, installBytes) ||
      !prodigySelfExecBundleRecordReadU32(bytes, size, offset, predecessorBytes) ||
      protocolVersion != ProdigySelfExecBundleRetirementRecord::version ||
      installBytes <= 1 || installBytes >= PATH_MAX || predecessorBytes >= PATH_MAX ||
      !prodigySelfExecBundleRecordReadU64(bytes, size, offset, record.predecessorDevice) ||
      !prodigySelfExecBundleRecordReadU64(bytes, size, offset, record.predecessorInode) ||
      !prodigySelfExecBundleRecordReadU64(bytes, size, offset, record.targetDevice) ||
      !prodigySelfExecBundleRecordReadU64(bytes, size, offset, record.targetInode) ||
      offset > size || size - offset != 2 * digestBytes + installBytes + predecessorBytes) return false;
  record.targetBundleSHA256.assign(
      reinterpret_cast<const char *>(bytes + offset), digestBytes);
  offset += digestBytes;
  record.targetExecutableSHA256.assign(
      reinterpret_cast<const char *>(bytes + offset), digestBytes);
  offset += digestBytes;
  record.installRoot.assign(reinterpret_cast<const char *>(bytes + offset), installBytes);
  offset += installBytes;
  record.predecessorStageRoot.assign(
      reinterpret_cast<const char *>(bytes + offset), predecessorBytes);
  return prodigySelfExecBundleRetirementRecordValid(record);
}

static inline bool prodigyWriteSelfExecBundleRecordAll(int fd, const String& payload)
{
  uint64_t offset = 0;
  while (offset < payload.size())
  {
    const ssize_t written = ::write(fd, payload.data() + offset, size_t(payload.size() - offset));
    if (written > 0) { offset += uint64_t(written); continue; }
    if (written < 0 && errno == EINTR) continue;
    return false;
  }
  return true;
}

static inline bool prodigyWriteSelfExecBundleRetirementRecord(
    const ProdigyPreparedBundleInstall& prepared, String *failure = nullptr)
{
  if (failure) failure->clear();
  ProdigySelfExecBundleRetirementRecord record;
  record.installRoot = prepared.sourceRoot;
  record.predecessorStageRoot = prepared.stageRoot;
  record.targetBundleSHA256 = prepared.bundleDigest;
  record.targetExecutableSHA256 = prepared.executableDigest;
  record.predecessorDevice = prepared.sourceDevice;
  record.predecessorInode = prepared.sourceInode;
  record.targetDevice = prepared.stageDevice;
  record.targetInode = prepared.stageInode;
  String payload;
  if (!prodigyPreparedBundleInstallStageOwned(prepared) ||
      !prodigySerializeSelfExecBundleRetirementRecord(record, payload))
  {
    if (failure) failure->assign("self-exec predecessor retirement record is invalid"_ctv);
    return false;
  }

  struct stat existing = {};
  if (::fstatat(prepared.sourceRootFD, prodigySelfExecBundleRetirementRecordName,
          &existing, AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT)
  {
    if (failure) failure->assign("a prior self-exec predecessor is still retained"_ctv);
    return false;
  }
  const int fd = ::openat(prepared.stageRootFD, prodigySelfExecBundleRetirementRecordName,
      O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (fd < 0)
  {
    if (failure) failure->snprintf<"cannot create self-exec retirement record errno={itoa}"_ctv>(uint64_t(errno));
    return false;
  }
  const bool durable = prodigyWriteSelfExecBundleRecordAll(fd, payload) &&
      ::fdatasync(fd) == 0 && ::fsync(prepared.stageRootFD) == 0;
  const int error = errno;
  (void)::close(fd);
  if (!durable)
  {
    (void)::unlinkat(prepared.stageRootFD, prodigySelfExecBundleRetirementRecordName, 0);
    (void)::fsync(prepared.stageRootFD);
    if (failure) failure->snprintf<"cannot persist self-exec retirement record errno={itoa}"_ctv>(uint64_t(error));
  }
  return durable;
}

static inline bool prodigyPrepareSelfExecBundleInstall(
    const String& bundlePath, const String& installRoot,
    const String& expectedBundleDigest, const String& expectedExecutableDigest,
    ProdigyPreparedBundleInstall& prepared, String *failure = nullptr)
{
  if (!prodigyPrepareBundleInstall(bundlePath, installRoot, expectedBundleDigest,
          expectedExecutableDigest, prepared, failure)) return false;
  if (prodigyWriteSelfExecBundleRetirementRecord(prepared, failure)) return true;
  (void)prodigyDiscardPreparedBundleInstall(prepared, nullptr);
  return false;
}

static inline bool prodigyReadSelfExecBundleRetirementRecord(
    int installRootFD, ProdigySelfExecBundleRetirementRecord& record,
    struct stat& recordIdentity, bool& present, String *failure = nullptr)
{
  present = false;
  record = {};
  recordIdentity = {};
  errno = 0;
  const int fd = ::openat(installRootFD, prodigySelfExecBundleRetirementRecordName,
      O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0)
  {
    if (errno == ENOENT) return true;
    if (failure) failure->snprintf<"cannot open self-exec retirement record errno={itoa}"_ctv>(uint64_t(errno));
    return false;
  }
  ProdigyBundleArtifactFD ownedFD;
  ownedFD = fd;
  if (::fstat(fd, &recordIdentity) != 0 || !S_ISREG(recordIdentity.st_mode) ||
      recordIdentity.st_nlink != 1 || recordIdentity.st_uid != ::geteuid() ||
      (recordIdentity.st_mode & 0777) != 0600 || recordIdentity.st_size <= 0 ||
      uint64_t(recordIdentity.st_size) > prodigySelfExecBundleRetirementMaximumBytes)
  {
    if (failure) failure->assign("self-exec retirement record metadata is invalid"_ctv);
    return false;
  }
  std::string payload(size_t(recordIdentity.st_size), '\0');
  uint64_t offset = 0;
  while (offset < uint64_t(recordIdentity.st_size))
  {
    const ssize_t bytes = ::read(fd, payload.data() + offset,
        size_t(uint64_t(recordIdentity.st_size) - offset));
    if (bytes > 0) { offset += uint64_t(bytes); continue; }
    if (bytes < 0 && errno == EINTR) continue;
    if (failure) failure->assign("cannot read complete self-exec retirement record"_ctv);
    return false;
  }
  struct stat confirmed = {};
  if (::fstat(fd, &confirmed) != 0 || confirmed.st_dev != recordIdentity.st_dev ||
      confirmed.st_ino != recordIdentity.st_ino || confirmed.st_size != recordIdentity.st_size ||
      !prodigyDeserializeSelfExecBundleRetirementRecord(
          reinterpret_cast<const uint8_t *>(payload.data()), payload.size(), record))
  {
    if (failure) failure->assign("self-exec retirement record changed or is malformed"_ctv);
    return false;
  }
  present = true;
  return true;
}

// This is deliberately not a common-startup action. A later Brain update
// invokes it with its own release authority after startup and reconciliation.
static inline bool prodigyRetirePriorSelfExecBundleInstall(
    const String& installRoot, const String& runningExecutablePath,
    bool& retired, String *failure = nullptr)
{
  retired = false;
  if (failure) failure->clear();
  String installRootText, runningExecutableText;
  installRootText.assign(installRoot);
  runningExecutableText.assign(runningExecutablePath);
  const int rootFD = ::open(installRootText.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (rootFD < 0)
  {
    if (failure) failure->assign("self-exec live install root is unavailable"_ctv);
    return false;
  }
  ProdigyBundleArtifactFD ownedRootFD;
  ownedRootFD = rootFD;
  struct stat rootIdentity = {}, recordIdentity = {};
  ProdigySelfExecBundleRetirementRecord record;
  bool present = false;
  if (::fstat(rootFD, &rootIdentity) != 0 || !S_ISDIR(rootIdentity.st_mode) ||
      !prodigyReadSelfExecBundleRetirementRecord(
          rootFD, record, recordIdentity, present, failure)) return false;
  if (!present) return true;

  ProdigyInstallRootPaths paths;
  prodigyBuildInstallRootPaths(installRoot, paths);
  String expectedBundle, actualBundle, installedExecutable, runningExecutable;
  struct stat namedRoot = {}, installedBinary = {}, runningBinary = {};
  const bool targetCurrent = record.installRoot == installRoot &&
      uint64_t(rootIdentity.st_dev) == record.targetDevice &&
      uint64_t(rootIdentity.st_ino) == record.targetInode &&
      ::lstat(installRootText.c_str(), &namedRoot) == 0 && S_ISDIR(namedRoot.st_mode) &&
      namedRoot.st_dev == rootIdentity.st_dev && namedRoot.st_ino == rootIdentity.st_ino &&
      ::stat(paths.binaryPath.c_str(), &installedBinary) == 0 && S_ISREG(installedBinary.st_mode) &&
      ::stat(runningExecutableText.c_str(), &runningBinary) == 0 && S_ISREG(runningBinary.st_mode) &&
      installedBinary.st_dev == runningBinary.st_dev && installedBinary.st_ino == runningBinary.st_ino &&
      prodigyLoadBundleExpectedSHA256Hex(paths.bundlePath, expectedBundle, failure) &&
      expectedBundle == record.targetBundleSHA256 &&
      prodigyBundleMatchesExpectedSHA256Hex(
          paths.bundlePath, record.targetBundleSHA256, actualBundle, failure) &&
      actualBundle == record.targetBundleSHA256 &&
      prodigyInstalledRuntimeELF(installRoot, installedExecutable, failure) &&
      installedExecutable == record.targetExecutableSHA256 &&
      prodigyComputeFileSHA256Hex(runningExecutablePath, runningExecutable, failure) &&
      runningExecutable == record.targetExecutableSHA256;
  if (!targetCurrent)
  {
    if (failure && failure->empty())
      failure->assign("running successor does not match its self-exec retirement record"_ctv);
    return false;
  }

  errno = 0;
  struct stat predecessor = {};
  if (::lstat(record.predecessorStageRoot.c_str(), &predecessor) == 0)
  {
    if (!S_ISDIR(predecessor.st_mode) ||
        uint64_t(predecessor.st_dev) != record.predecessorDevice ||
        uint64_t(predecessor.st_ino) != record.predecessorInode ||
        !prodigyRetirePreparedBundleInstallPredecessor(
            installRoot, record.predecessorStageRoot,
            record.predecessorDevice, record.predecessorInode, failure)) return false;
  }
  else if (errno != ENOENT)
  {
    if (failure) failure->assign("self-exec predecessor identity is unavailable"_ctv);
    return false;
  }
  else if (!prodigyFsyncInstallParent(installRoot, failure)) return false;

  struct stat confirmedRoot = {}, namedRecord = {};
  if (::fstat(rootFD, &confirmedRoot) != 0 ||
      confirmedRoot.st_dev != rootIdentity.st_dev || confirmedRoot.st_ino != rootIdentity.st_ino ||
      ::fstatat(rootFD, prodigySelfExecBundleRetirementRecordName,
          &namedRecord, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(namedRecord.st_mode) ||
      namedRecord.st_dev != recordIdentity.st_dev || namedRecord.st_ino != recordIdentity.st_ino ||
      ::unlinkat(rootFD, prodigySelfExecBundleRetirementRecordName, 0) != 0 ||
      ::fsync(rootFD) != 0)
  {
    if (failure) failure->assign("cannot retire exact self-exec retirement record"_ctv);
    return false;
  }
  retired = true;
  return true;
}

static inline bool prodigyInstallBundleToRoot(const String& bundlePath, const String& installRoot, String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }

  String expectedDigest = {};
  String actualDigest = {};
  if (prodigyLoadBundleExpectedSHA256Hex(bundlePath, expectedDigest, failure) == false ||
      prodigyBundleMatchesExpectedSHA256Hex(bundlePath, expectedDigest, actualDigest, failure) == false)
  {
    return false;
  }

  String command = {};
  prodigyBuildBundleInstallCommand(bundlePath, installRoot, command);
  return prodigyRunLocalShellCommand(command, failure);
}
