#pragma once

#include <prodigy/bundle.upgrade.h>
#include <prodigy/containerstore.h>
#include <switchboard/switchboard.h>

#include <dirent.h>
#include <string>
#include <string_view>

// Neuron owns the durable userspace record. bpffs retains only kernel objects,
// so the pinned predecessor survives both exec and loss of the owning process.
struct ProdigyPrimaryBalancerHandoffJournal {
  enum class LoadResult { absent, valid, invalid };

  String sourceBundleSHA256, targetBundleSHA256, sourceObjectSHA256;
  Switchboard::PrimaryBalancerHandoffReceipt receipt;

  static String path()
  {
    // Build an owned string: a literal initializer is a fixed view that an
    // append cannot grow, which once left this path at "/var/lib/".
    String result = {};
    result.assign("/var/lib/"_ctv);
    result.append(ProdigyPrimaryBalancerHandoffJournalVarLibPath,
                  sizeof(ProdigyPrimaryBalancerHandoffJournalVarLibPath) - 1);
    return result;
  }

  bool persist(const String& journalPath, String& failure);
  static LoadResult load(String journalPath, ProdigyPrimaryBalancerHandoffJournal& result, String& failure);

  bool retire(Switchboard& owner, const String& journalPath, String& failure) const
  {
    return owner.releasePrimaryBalancerHandoff(receipt, &failure) &&
        ContainerStore::removeRuntimeFile(journalPath, &failure);
  }

  bool commitForNextAdmission(Switchboard& owner, const String& journalPath,
                              const String& admittedSource, uint128_t nextOperationID, String& failure)
  {
    using Phase = Switchboard::PrimaryBalancerHandoffReceipt::Phase;
    if (nextOperationID == 0 || nextOperationID == receipt.operationID ||
        targetBundleSHA256 != admittedSource ||
        (receipt.phase != Phase::verified && receipt.phase != Phase::committed) ||
        !owner.verifyPrimaryBalancerHandoff(receipt, true, &failure))
    {
      if (failure.empty()) failure.assign("previous primary balancer handoff lacks exact successor readback"_ctv);
      return false;
    }
    if (receipt.phase != Phase::committed)
    {
      receipt.phase = Phase::committed;
      if (!persist(journalPath, failure)) return false;
    }
    return retire(owner, journalPath, failure);
  }
};

// preparePrimaryBalancerHandoff pins both programs under
// <bpffs>/prodigy-primary-balancer-<operation> before Neuron persists the
// journal. A crash between the two leaves pins no journal names; they hold a
// never-attached successor and an extra reference to the predecessor. On
// start, before any new handoff, every such directory except the journal's
// own operation (keep, zero when there is no journal) is removed. Unpinning
// never detaches: the live attachment holds its own program. A directory
// holding anything but the two pins is left alone and reported.
static inline bool prodigySweepOrphanPrimaryBalancerHandoffPins(String bpffsRoot, uint128_t keep, String& failure)
{
  constexpr std::string_view prefix = "prodigy-primary-balancer-";
  String kept = {};
  if (keep != 0) kept.assignItoh(keep);
  DIR *directory = ::opendir(bpffsRoot.c_str());
  if (directory == nullptr)
  {
    failure.assign("cannot list bpffs for orphan primary balancer pins"_ctv);
    return false;
  }
  bool swept = true;
  while (struct dirent *entry = ::readdir(directory))
  {
    const std::string_view name = entry->d_name;
    if (name.size() <= prefix.size() || name.substr(0, prefix.size()) != prefix) continue;
    const std::string_view operation = name.substr(prefix.size());
    if (keep != 0 && operation == std::string_view(reinterpret_cast<const char *>(kept.data()), kept.size())) continue;
    std::string root = std::string(bpffsRoot.c_str()) + "/" + std::string(name);
    const bool removed = (::unlink((root + "/predecessor").c_str()) == 0 || errno == ENOENT) &&
                         (::unlink((root + "/successor").c_str()) == 0 || errno == ENOENT) &&
                         ::rmdir(root.c_str()) == 0;
    if (!removed)
    {
      std::fprintf(stderr, "primary balancer orphan pins at %s not removed: %s\n", root.c_str(), std::strerror(errno));
      std::fflush(stderr);
      failure.assign("orphan primary balancer handoff pins could not be removed"_ctv);
      swept = false;
    }
  }
  ::closedir(directory);
  return swept;
}

template <typename S>
static void serialize(S&& serializer, ProdigyPrimaryBalancerHandoffJournal& journal)
{
  prodigySerializePrimaryBalancerHandoffJournal(serializer, journal);
}

inline bool ProdigyPrimaryBalancerHandoffJournal::persist(const String& journalPath, String& failure)
{
  String bytes;
  if (!BitseryEngine::serialize(bytes, *this))
  {
    failure.assign("primary balancer handoff journal serialization failed"_ctv);
    return false;
  }
  return ContainerStore::atomicWriteRuntimeFile(journalPath, bytes, &failure);
}

inline ProdigyPrimaryBalancerHandoffJournal::LoadResult ProdigyPrimaryBalancerHandoffJournal::load(
    String journalPath, ProdigyPrimaryBalancerHandoffJournal& result, String& failure)
{
  using Phase = Switchboard::PrimaryBalancerHandoffReceipt::Phase;
  constexpr size_t maximumBytes = ProdigyPrimaryBalancerHandoffJournalMaximumBytes;
  const int fd = ::open(journalPath.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
  if (fd < 0 && errno == ENOENT) return LoadResult::absent;

  struct stat metadata = {};
  uint8_t bytes[maximumBytes + 1];
  const bool regular = fd >= 0 && ::fstat(fd, &metadata) == 0 && S_ISREG(metadata.st_mode) &&
      metadata.st_uid == ::geteuid() && (metadata.st_mode & (S_IWGRP | S_IWOTH)) == 0 &&
      metadata.st_size > 0 && uint64_t(metadata.st_size) <= maximumBytes;
  const ssize_t size = regular ? ::read(fd, bytes, sizeof(bytes)) : -1;
  if (fd >= 0) (void)::close(fd);
  String contents;
  if (size > 0 && size == metadata.st_size) contents.assign(bytes, size_t(size));
  if (!contents.empty() && BitseryEngine::deserializeSafe(contents, result) &&
      result.receipt.operationID != 0 && result.receipt.primaryIfindex != 0 &&
      result.receipt.predecessorPrimaryProgramID != 0 && result.receipt.successorPrimaryProgramID != 0 &&
      result.receipt.predecessorPrimaryProgramID != result.receipt.successorPrimaryProgramID &&
      result.receipt.phase <= Phase::committed &&
      prodigyIsSHA256HexDigest(result.receipt.operationBindingSHA256) &&
      prodigyIsSHA256HexDigest(result.receipt.targetObjectSHA256) &&
      prodigyIsSHA256HexDigest(result.sourceObjectSHA256) &&
      prodigyIsSHA256HexDigest(result.sourceBundleSHA256) && prodigyIsSHA256HexDigest(result.targetBundleSHA256) &&
      result.sourceBundleSHA256 != result.targetBundleSHA256) return LoadResult::valid;

  failure.assign("primary balancer handoff journal identity is invalid"_ctv);
  return LoadResult::invalid;
}
