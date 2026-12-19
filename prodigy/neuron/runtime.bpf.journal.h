#pragma once

#include <prodigy/runtime.bpf.handoff.h>
#include <prodigy/containerstore.h>

class ProdigyRuntimeBPFJournalStore {
  // Each serialized hook occupies 31 bytes. Leave room for object digests,
  // operation identity and vector lengths, with a hard limit before allocation.
  static constexpr size_t maximumBytes = 4096 + 32 * ProdigyRuntimeBPFHandoffMaximumHooks;

public:
  static String path()
  {
    String result = {};
    result.assign("/var/lib/"_ctv);
    result.append(ProdigyRuntimeBPFHandoffJournalVarLibPath, sizeof(ProdigyRuntimeBPFHandoffJournalVarLibPath) - 1);
    return result;
  }

  static bool load(const String& journalPath, ProdigyRuntimeBPFHandoffJournal& journal, bool& found, String& failure)
  {
    found = false;
    String terminatedPath(journalPath);
    const int fd = ::open(terminatedPath.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0 && errno == ENOENT) return true;

    struct stat metadata = {};
    String bytes = {};
    if (fd >= 0 && ::fstat(fd, &metadata) == 0 && S_ISREG(metadata.st_mode) &&
        metadata.st_uid == ::geteuid() && (metadata.st_mode & (S_IWGRP | S_IWOTH)) == 0 &&
        metadata.st_size > 0 && uint64_t(metadata.st_size) <= maximumBytes &&
        bytes.reserve(size_t(metadata.st_size) + 1))
    {
      bytes.resize(size_t(metadata.st_size) + 1);
      ssize_t count;
      do { count = ::read(fd, bytes.data(), bytes.size()); } while (count < 0 && errno == EINTR);
      if (count == metadata.st_size) bytes.resize(size_t(count));
      else bytes.clear();
    }
    if (fd >= 0) (void)::close(fd);

    ProdigyRuntimeBPFHandoffJournal decoded = {};
    if (bytes.empty() || !BitseryEngine::deserializeSafe(bytes, decoded) || !decoded.valid())
    {
      failure.assign("runtime BPF handoff journal is unreadable or invalid"_ctv);
      return false;
    }
    journal = std::move(decoded);
    found = true;
    return true;
  }

  static bool load(ProdigyRuntimeBPFHandoffJournal& journal, bool& found, String& failure)
  {
    return load(path(), journal, found, failure);
  }

  static bool persist(const String& journalPath, const ProdigyRuntimeBPFHandoffJournal& journal, String& failure)
  {
    String bytes = {};
    if (!journal.valid() || !BitseryEngine::serialize(bytes, const_cast<ProdigyRuntimeBPFHandoffJournal&>(journal)) ||
        bytes.size() > maximumBytes)
    {
      failure.assign("could not encode a valid runtime BPF handoff journal"_ctv);
      return false;
    }
    return ContainerStore::atomicWriteRuntimeFile(journalPath, bytes, &failure);
  }

  static bool persist(const ProdigyRuntimeBPFHandoffJournal& journal, String& failure)
  {
    return persist(path(), journal, failure);
  }

  static bool remove(const String& journalPath, String& failure)
  {
    return ContainerStore::removeRuntimeFile(journalPath, &failure);
  }

  static bool remove(String& failure) { return remove(path(), failure); }
};
