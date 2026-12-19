#pragma once

#include <prodigy/runtime.bpf.map.layout.h>

#include <bpf/bpf.h>
#include <linux/bpf.h>

#include <cerrno>
#include <string>
#include <unordered_map>

// Copy before swapping, then reconcile changes relative to that snapshot.
// Catch-up requires a stopped predecessor and serialized successor writes:
// BPF_EXIST guards against deletion but cannot compare and swap a value.
// A volatile snapshot cannot support recovery of writable maps after exec.
struct ProdigyBPFMapCopy {
  std::unordered_map<std::string, std::string> snapshot; // source key -> source value
  uint64_t copied = 0, inserted = 0, recopied = 0, removed = 0, keptSuccessorWrites = 0;
};

namespace ProdigyBPFMapCopyDetail {

inline bool perCPU(uint32_t type)
{
  return type == BPF_MAP_TYPE_PERCPU_HASH || type == BPF_MAP_TYPE_PERCPU_ARRAY || type == BPF_MAP_TYPE_LRU_PERCPU_HASH;
}

inline uint32_t valueBytes(uint32_t type, uint32_t size)
{
  if (!perCPU(type)) return size;
  const int cpus = libbpf_num_possible_cpus();
  if (cpus <= 0) return 0;
  const uint64_t bytes = uint64_t(cpus) * ((uint64_t(size) + 7) & ~uint64_t(7));
  return bytes > UINT32_MAX ? 0 : uint32_t(bytes);
}

inline void convertValue(const ProdigyBPFMapLayout& from, const ProdigyBPFMapLayout& to, const ProdigyBPFMapConversion& conversion,
                         const std::string& source, std::string& target)
{
  target.assign(valueBytes(to.type, to.valueSize), '\0');
  if (!perCPU(to.type))
  {
    prodigyConvertBPFRecord(conversion.value, reinterpret_cast<const uint8_t *>(source.data()), reinterpret_cast<uint8_t *>(target.data()));
    return;
  }
  const uint32_t fromStride = (from.valueSize + 7) & ~7u, toStride = (to.valueSize + 7) & ~7u;
  for (size_t cpu = 0; cpu * fromStride < source.size(); ++cpu)
  {
    prodigyConvertBPFRecord(conversion.value, reinterpret_cast<const uint8_t *>(source.data()) + cpu * fromStride,
                            reinterpret_cast<uint8_t *>(target.data()) + cpu * toStride);
  }
}

template <typename Visit>
inline bool forEachEntry(int fd, const ProdigyBPFMapLayout& layout, Visit&& visit, std::string& failure)
{
  std::string key(layout.keySize, '\0'), next(layout.keySize, '\0'), value(valueBytes(layout.type, layout.valueSize), '\0');
  if (key.empty() || value.empty())
  {
    failure = "invalid key or value buffer size for map " + layout.name;
    return false;
  }
  const void *previous = nullptr;
  // Deleting the cursor can restart a hash walk at the first entry.
  uint64_t remaining = uint64_t(layout.maxEntries) * 16;
  while (bpf_map_get_next_key(fd, previous, next.data()) == 0)
  {
    if (remaining-- == 0)
    {
      failure = "unstable key walk for map " + layout.name;
      return false;
    }
    key = next;
    previous = key.data();
    if (bpf_map_lookup_elem(fd, key.data(), value.data()) != 0)
    {
      if (errno == ENOENT) continue; // deleted while walking
      failure = "cannot read an entry of map " + layout.name;
      return false;
    }
    if (!visit(key, value)) return false;
  }
  if (errno != ENOENT)
  {
    failure = "cannot walk map " + layout.name;
    return false;
  }
  return true;
}

} // namespace ProdigyBPFMapCopyDetail

inline bool prodigyCopyBPFMap(int sourceFD, const ProdigyBPFMapLayout& from, int targetFD, const ProdigyBPFMapLayout& to,
                              const ProdigyBPFMapConversion& conversion, ProdigyBPFMapCopy& copy, std::string& failure)
{
  using namespace ProdigyBPFMapCopyDetail;
  copy = {};
  if (!valueBytes(to.type, to.valueSize))
  {
    failure = "invalid target value buffer size for map " + to.name;
    return false;
  }
  std::string targetKey(to.keySize, '\0'), targetValue;
  return forEachEntry(sourceFD, from, [&](const std::string& key, const std::string& value) {
    prodigyConvertBPFRecord(conversion.key, reinterpret_cast<const uint8_t *>(key.data()), reinterpret_cast<uint8_t *>(targetKey.data()));
    convertValue(from, to, conversion, value, targetValue);
    if (bpf_map_update_elem(targetFD, targetKey.data(), targetValue.data(), BPF_ANY) != 0)
    {
      failure = "cannot write an entry of map " + to.name;
      return false;
    }
    copy.snapshot[key] = value;
    ++copy.copied;
    return true;
  }, failure);
}

inline bool prodigyCatchUpBPFMap(int sourceFD, const ProdigyBPFMapLayout& from, int targetFD, const ProdigyBPFMapLayout& to,
                                 const ProdigyBPFMapConversion& conversion, ProdigyBPFMapCopy& copy, std::string& failure)
{
  using namespace ProdigyBPFMapCopyDetail;
  std::string targetKey(to.keySize, '\0'), targetValue, snapshotValue, current(valueBytes(to.type, to.valueSize), '\0');
  if (current.empty())
  {
    failure = "invalid target value buffer size for map " + to.name;
    return false;
  }
  const bool walked = forEachEntry(sourceFD, from, [&](const std::string& key, const std::string& value) {
    prodigyConvertBPFRecord(conversion.key, reinterpret_cast<const uint8_t *>(key.data()), reinterpret_cast<uint8_t *>(targetKey.data()));
    const auto snapshot = copy.snapshot.find(key);
    const bool present = bpf_map_lookup_elem(targetFD, targetKey.data(), current.data()) == 0;
    if (!present && errno != ENOENT)
    {
      failure = "cannot inspect successor map " + to.name;
      return false;
    }
    if (!present && snapshot != copy.snapshot.end())
    {
      ++copy.keptSuccessorWrites; // the successor deleted this key
      return true;
    }
    if (snapshot != copy.snapshot.end() && snapshot->second == value) return true; // unchanged during the copy
    if (present)
    {
      if (snapshot == copy.snapshot.end())
      {
        ++copy.keptSuccessorWrites; // the successor created it first
        return true;
      }
      convertValue(from, to, conversion, snapshot->second, snapshotValue);
      if (current != snapshotValue)
      {
        ++copy.keptSuccessorWrites;
        return true;
      }
    }
    convertValue(from, to, conversion, value, targetValue);
    if (bpf_map_update_elem(targetFD, targetKey.data(), targetValue.data(), present ? BPF_EXIST : BPF_NOEXIST) != 0)
    {
      if ((!present && errno == EEXIST) || (present && errno == ENOENT))
      {
        ++copy.keptSuccessorWrites;
        return true;
      }
      failure = "cannot write an entry of map " + to.name;
      return false;
    }
    ++(present ? copy.recopied : copy.inserted);
    return true;
  }, failure);
  if (!walked) return false;

  std::string probe(valueBytes(from.type, from.valueSize), '\0');
  for (const auto& [key, value] : copy.snapshot)
  {
    if (bpf_map_lookup_elem(sourceFD, key.data(), probe.data()) == 0) continue;
    if (errno != ENOENT)
    {
      failure = "cannot read an entry of map " + from.name;
      return false;
    }
    prodigyConvertBPFRecord(conversion.key, reinterpret_cast<const uint8_t *>(key.data()), reinterpret_cast<uint8_t *>(targetKey.data()));
    if (bpf_map_lookup_elem(targetFD, targetKey.data(), current.data()) != 0)
    {
      if (errno == ENOENT) continue;
      failure = "cannot inspect successor map " + to.name;
      return false;
    }
    convertValue(from, to, conversion, value, snapshotValue);
    if (current != snapshotValue)
    {
      ++copy.keptSuccessorWrites;
      continue;
    }
    if (bpf_map_delete_elem(targetFD, targetKey.data()) != 0 && errno != ENOENT)
    {
      failure = "cannot delete an entry of map " + to.name;
      return false;
    }
    ++copy.removed;
  }
  return true;
}
