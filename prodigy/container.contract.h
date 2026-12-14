#pragma once

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <filesystem>
#include <linux/openat2.h>
#include <fstream>
#include <string>
#include <string_view>
#include <limits>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#include <services/filesystem.h>

// System container kinds. Value 1 was the retired Mothership tunnel provider
// and value 2 the retired cross-cluster MASQUE gateway. Both stay reserved
// (never reuse); no system container kind is valid, so a plan or artifact
// carrying any nonzero kind is invalid.
enum class SystemContainerKind : uint8_t {
  none = 0,
  reserved1 = 1,
  reserved2 = 2
};

// Fragment 254 was reserved for the retired Mothership tunnel provider. It is
// never allocated, so a container from an older release cannot collide with
// an ordinary allocation during an in-place upgrade.
constexpr static uint8_t prodigyRetiredSystemContainerFragment = 254;

inline constexpr uint64_t prodigySecureContainerResolveFlags =
    RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;

// Strict unsigned decimal parse for container directory names (UUIDs and
// failure timestamps). Rejects empty input, any non-digit and overflow.
static inline bool prodigyParseDecimal128(std::string_view text, uint128_t& value)
{
  value = 0;
  if (text.empty())
  {
    return false;
  }
  constexpr uint128_t maximum = ~uint128_t(0);
  for (const char digitCharacter : text)
  {
    if (digitCharacter < '0' || digitCharacter > '9')
    {
      return false;
    }
    uint8_t digit = uint8_t(digitCharacter - '0');
    if (value > (maximum - digit) / 10)
    {
      return false;
    }
    value = value * 10 + digit;
  }
  return true;
}

// Unit tests point container cgroup slices below their own private tree so a
// run never touches the host's cgroup hierarchy. Production never sets it.
static inline String& prodigyContainerCgroupRootOverrideStorage(void)
{
  static String root = {};
  return root;
}

static inline void prodigyContainerCgroupSlicePath(const String& containerName, String& path)
{
  const String& overrideRoot = prodigyContainerCgroupRootOverrideStorage();
  if (overrideRoot.size() > 0)
  {
    path.assign(overrideRoot);
    path.append("/"_ctv);
  }
  else
  {
    path.assign("/sys/fs/cgroup/containers.slice/"_ctv);
  }
  path.append(containerName);
  path.append(".slice"_ctv);
}

// The container UUID a containers.slice child is named for ("<decimal
// uuid>.slice"); false for any other name.
static inline bool prodigyContainerCgroupSliceUUID(std::string_view name, unsigned __int128& uuid)
{
  constexpr std::string_view suffix = ".slice";
  if (!name.ends_with(suffix) || name.size() == suffix.size() || name.size() - suffix.size() > 39) return false;
  name.remove_suffix(suffix.size());
  if (name.size() > 1 && name[0] == '0') return false;
  unsigned __int128 value = 0;
  for (char digit : name)
  {
    if (digit < '0' || digit > '9') return false;
    const unsigned __int128 next = value * 10 + unsigned(digit - '0');
    if (next / 10 != value) return false;
    value = next;
  }
  uuid = value;
  return value != 0;
}

// Removes a cgroup directory and its descendant cgroups, deepest first, with
// rmdir only: the kernel refuses (EBUSY) to remove a populated cgroup, so a
// populated tree stays, and nothing but directories is ever unlinked. Links
// are never followed. True once the directory is gone.
static inline bool prodigyRemoveEmptyCgroupTree(String path, uint32_t depth = 0)
{
  if (depth > 8) return false;
  const int directory = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (directory < 0) return errno == ENOENT;
  std::vector<String> children;
  if (DIR *entries = ::fdopendir(directory))
  {
    while (struct dirent *entry = ::readdir(entries))
    {
      if (entry->d_type != DT_DIR || std::strcmp(entry->d_name, ".") == 0 || std::strcmp(entry->d_name, "..") == 0) continue;
      String child = {};
      child.snprintf<"{}/{}"_ctv>(path, String(entry->d_name));
      children.push_back(std::move(child));
    }
    ::closedir(entries);
  }
  else
  {
    ::close(directory);
    return false;
  }
  for (String& child : children) (void)prodigyRemoveEmptyCgroupTree(child, depth + 1);
  return ::rmdir(path.c_str()) == 0 || errno == ENOENT;
}

// Removes every unpopulated containers.slice child named for a container that
// `owned` says has no live record, launch, restart or restore. A populated
// child stays (see prodigyRemoveEmptyCgroupTree), and so does any child that
// is not named "<uuid>.slice". Returns how many were removed.
template <typename Owned>
static uint32_t prodigyRemoveUnownedEmptyContainerCgroups(String root, Owned&& owned)
{
  uint32_t removed = 0;
  DIR *entries = ::opendir(root.c_str());
  if (entries == nullptr) return 0;
  std::vector<String> candidates;
  while (struct dirent *entry = ::readdir(entries))
  {
    unsigned __int128 uuid = 0;
    if (entry->d_type != DT_DIR || !prodigyContainerCgroupSliceUUID(entry->d_name, uuid) || owned(uuid)) continue;
    String child = {};
    child.snprintf<"{}/{}"_ctv>(root, String(entry->d_name));
    candidates.push_back(std::move(child));
  }
  ::closedir(entries);
  for (String& candidate : candidates)
  {
    if (prodigyRemoveEmptyCgroupTree(candidate))
    {
      std::fprintf(stderr, "neuron removed unowned empty container cgroup %s\n", candidate.c_str());
      removed += 1;
    }
  }
  return removed;
}

static inline void prodigyContainerCgroupProcLeafSuffix(const String& containerName, String& path)
{
  path.assign("/containers.slice/"_ctv);
  path.append(containerName);
  path.append(".slice/leaf"_ctv);
}

// A cold Neuron can have an empty in-memory inventory while its old children
// still run outside prodigy.service. Never advertise that inventory as complete
// until every populated owned cgroup has a matching live process owner.
template <typename OwnsProcess>
static bool prodigyContainerInventoryCgroupsOwned(
    const std::filesystem::path& root,
    OwnsProcess&& ownsProcess,
    String& failure)
{
  failure.clear();
  std::error_code error;
  const bool exists = std::filesystem::exists(root, error);
  if (!exists && !error)
  {
    return true; // A new machine has not created containers.slice yet.
  }
  auto reject = [&](const std::filesystem::path& path) {
    failure.snprintf<"container inventory cannot account for live cgroup {}; retained-container recovery is required"_ctv>(String(path.c_str()));
    return false;
  };
  if (error)
  {
    return reject(root);
  }
  std::filesystem::directory_iterator it(root, error), end;
  for (; !error && it != end; it.increment(error))
  {
    const auto status = it->symlink_status(error);
    if (error) break;
    if (std::filesystem::is_symlink(status)) return reject(it->path());
    if (!std::filesystem::is_directory(status)) continue;

    const auto path = it->path();
    std::ifstream events(path / "cgroup.events");
    std::string key;
    uint64_t value = 0;
    bool havePopulated = false, populated = false;
    while (events >> key >> value)
    {
      if (key == "populated")
      {
        if (havePopulated || value > 1) return reject(path);
        havePopulated = true;
        populated = value != 0;
      }
    }
    if (!havePopulated || events.bad()) return reject(path);
    if (!populated) continue;

    std::string name = path.filename().string();
    constexpr std::string_view suffix = ".slice";
    if (!name.ends_with(suffix)) return reject(path);
    name.resize(name.size() - suffix.size());
    // cgroup.procs is not PID-sorted and may include a container's children.
    // Require the actual tracked leader, rather than trusting a directory name.
    std::ifstream processes(path / "leaf" / "cgroup.procs");
    uint64_t pid = 0;
    bool owned = false;
    while (processes >> pid)
    {
      if (pid == 0 || pid > uint64_t(std::numeric_limits<pid_t>::max())) return reject(path);
      owned |= ownsProcess(name, pid_t(pid));
    }
    if (!owned || processes.bad() || !processes.eof()) return reject(path);
  }
  return error ? reject(root) : true;
}

static inline String prodigyContainerErrnoString(int err)
{
  String text = {};
  text.assign(strerror(err));
  return text;
}

constexpr static uint32_t prodigyDiscombobulatorAppContractVersion = 1;

// Report files a container can write (crashreport.txt, bootstage.txt) are
// read by the Neuron on its Ring when the container exits. The container
// controls them, so the read never follows a link, never opens a FIFO or
// device (O_NONBLOCK, regular files only) and takes at most maxBytes. Returns
// the bytes read; an unreadable or non-regular file reads as empty.
constexpr static uint64_t prodigyContainerReportFileMaximumBytes = 64 * 1024;

static inline void prodigyReadContainerReportFile(const String& path, String& output,
    uint64_t maxBytes = prodigyContainerReportFileMaximumBytes)
{
  output.clear();
  String pathText = {};
  pathText.assign(path);
  const int fd = ::open(pathText.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY);
  if (fd < 0) return;
  struct stat status = {};
  if (::fstat(fd, &status) != 0 || !S_ISREG(status.st_mode))
  {
    ::close(fd);
    return;
  }
  const uint64_t want = std::min<uint64_t>(maxBytes, uint64_t(status.st_size));
  if (want > 0)
  {
    output.reserve(want);
    uint8_t buffer[4096];
    while (output.size() < want)
    {
      const ssize_t got = ::read(fd, buffer, size_t(std::min<uint64_t>(sizeof(buffer), want - output.size())));
      if (got < 0 && errno == EINTR) continue;
      if (got <= 0) break;
      output.append(buffer, uint64_t(got));
    }
  }
  ::close(fd);
}

static inline String prodigyDiscombobulatorBlobHeaderText(void)
{
  String text = {};
  text.assign("PRODIGY-DISCOMBOBULATOR-APP-CONTAINER\n"_ctv);
  text.append("contract=prodigy-container-artifact\n"_ctv);
  text.append("contract_version=1\n"_ctv);
  text.append("\n"_ctv);
  return text;
}

static inline bool prodigyValidateDiscombobulatorBlobHeaderText(
    const String& header,
    String *failureReport = nullptr)
{
  if (header.equal(prodigyDiscombobulatorBlobHeaderText()) == false)
  {
    if (failureReport)
    {
      failureReport->assign("container blob is missing the supported Discombobulator app-container contract header"_ctv);
    }
    return false;
  }

  return true;
}

static inline bool prodigyOpenBlobPayloadAfterContractHeaderText(
    const String& blobPath,
    const String& expectedHeader,
    const char *contractDescription,
    int& fd,
    String *failureReport = nullptr)
{
  fd = -1;

  String blobPathText = {};
  blobPathText.assign(blobPath);
  int openedFD = open(blobPathText.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (openedFD < 0)
  {
    if (failureReport)
    {
      int err = errno;
      failureReport->snprintf<"failed to open container blob {} errno={itoa}({})"_ctv>(blobPath, uint64_t(err), prodigyContainerErrnoString(err));
    }
    return false;
  }

  String actualHeader = {};
  actualHeader.need(expectedHeader.size());
  uint64_t readBytes = 0;
  while (readBytes < expectedHeader.size())
  {
    char buffer[128];
    uint64_t remaining = expectedHeader.size() - readBytes;
    uint64_t chunk = remaining < sizeof(buffer) ? remaining : sizeof(buffer);
    ssize_t result = read(openedFD, buffer, size_t(chunk));
    if (result > 0)
    {
      actualHeader.append(buffer, uint64_t(result));
      readBytes += uint64_t(result);
      continue;
    }

    if (result == 0)
    {
      if (failureReport)
      {
        failureReport->snprintf<"container blob is missing the supported Discombobulator {} contract header: ended before header completed"_ctv>(String(contractDescription));
      }
      close(openedFD);
      return false;
    }

    if (errno == EINTR)
    {
      continue;
    }

    if (failureReport)
    {
      int err = errno;
      failureReport->snprintf<"failed to read container blob contract header errno={itoa}({})"_ctv>(uint64_t(err), prodigyContainerErrnoString(err));
    }
    close(openedFD);
    return false;
  }

  if (actualHeader.equal(expectedHeader) == false)
  {
    if (failureReport)
    {
      failureReport->snprintf<"container blob is missing the supported Discombobulator {} contract header"_ctv>(String(contractDescription));
    }
    close(openedFD);
    return false;
  }

  fd = openedFD;
  return true;
}

static inline bool prodigyOpenContainerBlobPayloadAfterContractHeader(
    const String& blobPath,
    int& fd,
    String *failureReport = nullptr)
{
  return prodigyOpenBlobPayloadAfterContractHeaderText(
      blobPath,
      prodigyDiscombobulatorBlobHeaderText(),
      "app-container",
      fd,
      failureReport);
}

static inline bool prodigyValidateDiscombobulatorContainerBlobHeader(
    const String& blobPath,
    String *failureReport = nullptr)
{
  int fd = -1;
  if (prodigyOpenContainerBlobPayloadAfterContractHeader(blobPath, fd, failureReport) == false)
  {
    return false;
  }

  close(fd);
  return true;
}
