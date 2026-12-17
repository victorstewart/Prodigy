#pragma once

#include <prodigy/runtime.bpf.map.layout.h>

#include <bpf/bpf.h>
#include <linux/bpf.h>

#include <string>
#include <unordered_map>

// Carries a retained map's entries into its successor's map across a live
// swap without losing a write:
//
//  1. Before the swap, copy every entry through the conversion and remember
//     the source value each copy was made from (the snapshot).
//  2. Swap the hooks. Until then only the predecessor wrote the old map;
//     from then on only the successor writes the new one.
//  3. Catch up: walk the old map again. A key the new map lacks was added
//     during the copy and is inserted. A key whose old value differs from
//     its snapshot was written during the copy; it is re-copied only while
//     the new map still holds the converted snapshot, so a write the
//     successor already made is never overwritten.
//  4. Deletions: a snapshot key the old map no longer holds was deleted (or
//     evicted) by the predecessor during the copy. It is removed from the new
//     map, again only while the new map still holds the converted snapshot,
//     so the copy never resurrects a deleted entry and never removes an
//     entry the successor wrote.
//
// The only race left is a successor write to that key between the catch-up's
// read and its write of the same entry; it is the same window any concurrent
// map update has, and the next successor write repairs it.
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
  return uint32_t(cpus > 0 ? cpus : 1) * ((size + 7) & ~7u);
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
  const void *previous = nullptr;
  while (bpf_map_get_next_key(fd, previous, next.data()) == 0)
  {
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
  const bool walked = forEachEntry(sourceFD, from, [&](const std::string& key, const std::string& value) {
    prodigyConvertBPFRecord(conversion.key, reinterpret_cast<const uint8_t *>(key.data()), reinterpret_cast<uint8_t *>(targetKey.data()));
    const auto snapshot = copy.snapshot.find(key);
    const bool present = bpf_map_lookup_elem(targetFD, targetKey.data(), current.data()) == 0;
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
    if (bpf_map_update_elem(targetFD, targetKey.data(), targetValue.data(), BPF_ANY) != 0)
    {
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
    if (bpf_map_lookup_elem(targetFD, targetKey.data(), current.data()) != 0) continue;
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
