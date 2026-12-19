#pragma once

#include <prodigy/runtime.bpf.map.copy.h>
#include <switchboard/runtime.bpf.attach.h>

#include <memory>

// Loads a successor program for a live hook from the installed object. The
// predecessor is whatever the hook runs now; its maps describe themselves
// through the kernel's BTF, so no source object is needed after an exec.
//
//   - a map whose layout is unchanged is the predecessor's own map, reused;
//   - a private map that changed is created new and filled from the
//     predecessor's map through the generic conversion (copy now, catch up
//     after the swap);
//   - a map the predecessor lacks starts empty;
//   - global data (.rodata, .data, .bss) is the successor's own.
// A refused conversion, or any layout change to a shared pinned map, fails
// with a named reason before anything is attached.
struct SwitchboardRuntimeBPFSuccessor {
  struct Converted {
    std::string name;
    int predecessorFD = -1;
    ProdigyBPFMapLayout from, to;
    ProdigyBPFMapConversion conversion;
    ProdigyBPFMapCopy copy;
  };
  std::unique_ptr<BPFProgram> program = std::make_unique<BPFProgram>();
  std::vector<Converted> converted;
  std::vector<int> predecessorMapFDs;

  ~SwitchboardRuntimeBPFSuccessor()
  {
    for (int fd : predecessorMapFDs)
      if (fd >= 0) ::close(fd);
  }

  // Borrowed for the lifetime of this object. Programs in one loaded ELF
  // share maps. Hooks originally loaded separately need separate successors.
  int programFD(const char *name) const
  {
    auto *entry = name && program && program->obj ? bpf_object__find_program_by_name(program->obj, name) : nullptr;
    return entry ? bpf_program__fd(entry) : -1;
  }

  uint32_t programID(void) const
  {
    bpf_prog_info info = {};
    __u32 length = sizeof(info);
    return program->prog_fd >= 0 && bpf_prog_get_info_by_fd(program->prog_fd, &info, &length) == 0 ? info.id : 0;
  }

  // After the swap: entries the predecessor wrote during the copy.
  bool catchUp(std::string& failure)
  {
    for (Converted& map : converted)
    {
      int successorFD = -1;
      program->openMap(String(map.to.name.c_str()), [&](int fd) { successorFD = fd; });
      if (successorFD < 0 || !prodigyCatchUpBPFMap(map.predecessorFD, map.from, successorFD, map.to, map.conversion, map.copy, failure))
      {
        if (failure.empty()) failure = "successor map " + map.to.name + " is unavailable";
        return false;
      }
    }
    return true;
  }
};

namespace SwitchboardRuntimeBPFSuccessorDetail {

inline bool mapIDsForProgram(int fd, std::vector<__u32>& mapIDs, std::string& failure)
{
  struct bpf_prog_info info = {};
  __u32 length = sizeof(info);
  if (fd < 0 || bpf_prog_get_info_by_fd(fd, &info, &length) != 0)
  {
    failure = "cannot read BPF program";
    return false;
  }
  mapIDs.resize(info.nr_map_ids);
  info = {};
  info.nr_map_ids = __u32(mapIDs.size());
  info.map_ids = uint64_t(uintptr_t(mapIDs.data()));
  length = sizeof(info);
  if (!mapIDs.empty() && (bpf_prog_get_info_by_fd(fd, &info, &length) != 0 || info.nr_map_ids != mapIDs.size()))
  {
    failure = "cannot list BPF program maps";
    return false;
  }
  return true;
}

} // namespace SwitchboardRuntimeBPFSuccessorDetail

template <size_t SharedCount>
inline bool switchboardLoadRuntimeBPFSuccessor(String objectPath, String programName, int predecessorProgramFD,
                                               const char *const (&shared)[SharedCount],
                                               SwitchboardRuntimeBPFSuccessor& successor, std::string& failure)
{
  using namespace SwitchboardRuntimeBPFSuccessorDetail;
  failure.clear();
  if (!successor.predecessorMapFDs.empty() || successor.program->prog_fd >= 0)
  {
    failure = "successor already prepared";
    return false;
  }
  std::vector<__u32> mapIDs;
  if (!mapIDsForProgram(predecessorProgramFD, mapIDs, failure)) return false;
  std::vector<ProdigyBPFMapLayout> source;
  for (__u32 id : mapIDs)
  {
    const int fd = bpf_map_get_fd_by_id(id);
    ProdigyBPFMapLayout layout;
    if (fd < 0 || !prodigyReadKernelBPFMapLayout(fd, layout, failure))
    {
      if (fd >= 0) ::close(fd);
      if (failure.empty()) failure = "cannot open a predecessor map";
      return false;
    }
    if (layout.name.find('.') != std::string::npos)
    {
      ::close(fd);
      continue;
    }
    if (std::any_of(source.begin(), source.end(), [&](const auto& old) { return old.name == layout.name; }))
    {
      ::close(fd);
      failure = "ambiguous predecessor map " + layout.name;
      return false;
    }
    successor.predecessorMapFDs.push_back(fd);
    source.push_back(std::move(layout));
  }

  // Plan against the object libbpf will actually load, after applying
  // exactly the same bounded development allocations as cold startup.
  auto candidate = std::make_unique<BPFProgram>();
  ProdigyRuntimeBPFObjectChange change;
  std::vector<ProdigyBPFMapLayout> target;
  const bool loaded = candidate->load(objectPath, programName, [&](struct bpf_object *object, Vector<int>&) {
    switchboardConfigureDevelopmentWhiteholeMapAllocation(object);
    if (!prodigyDescribeBPFObjectMaps(object, target, failure) ||
        !prodigyClassifyRuntimeBPFObjectChange(source, target, shared, change, failure)) return;
    for (size_t i = 0; i < change.maps.size(); ++i)
    {
      const auto& plan = change.maps[i];
      if (plan.added) continue;
      const auto from = std::find_if(source.begin(), source.end(), [&](const auto& old) { return old.name == plan.name; });
      const int fd = successor.predecessorMapFDs[from - source.begin()];
      if (plan.change == ProdigyBPFMapChange::convertible)
      {
        successor.converted.push_back({plan.name, fd, *from, target[i], plan.conversion, {}});
        continue;
      }
      auto *map = bpf_object__find_map_by_name(object, plan.name.c_str());
      if (!map || bpf_map__reuse_fd(map, fd) != 0)
      {
        failure = "cannot reuse predecessor map " + plan.name;
        return;
      }
    }
  });
  if (!failure.empty()) return false;
  if (!loaded || !candidate->prog || std::strcmp(bpf_program__name(candidate->prog), programName.c_str()) != 0)
  {
    failure = "cannot load successor " + std::string(programName.c_str()) + " with the predecessor's maps";
    return false;
  }

  // A multi-program ELF can declare maps unused by this hook. Only a
  // newly referenced shared map would silently fork pinned state.
  if (!mapIDsForProgram(candidate->prog_fd, mapIDs, failure)) return false;
  for (const auto& plan : change.maps)
  {
    if (!plan.added || std::find(std::begin(shared), std::end(shared), plan.name) == std::end(shared)) continue;
    auto *map = bpf_object__find_map_by_name(candidate->obj, plan.name.c_str());
    const uint32_t id = map ? switchboardKernelMapID(bpf_map__fd(map)) : 0;
    if (!id || std::find(mapIDs.begin(), mapIDs.end(), id) != mapIDs.end())
    {
      failure = "shared map " + plan.name + " has no predecessor identity";
      return false;
    }
  }

  // Pass 1 of each conversion while the predecessor still runs.
  for (auto& map : successor.converted)
  {
    int successorFD = -1;
    candidate->openMap(String(map.name.c_str()), [&](int fd) { successorFD = fd; });
    if (successorFD < 0 || !prodigyCopyBPFMap(map.predecessorFD, map.from, successorFD, map.to, map.conversion, map.copy, failure))
    {
      if (failure.empty()) failure = "successor map " + map.name + " is unavailable";
      return false;
    }
  }
  successor.program = std::move(candidate);
  return true;
}
