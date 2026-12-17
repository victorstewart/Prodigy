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

inline bool globalData(const std::string& name)
{
  return name.find(".rodata") != std::string::npos || name.find(".data") != std::string::npos ||
         name.find(".bss") != std::string::npos || name.find(".kconfig") != std::string::npos;
}

// Kernel map names are truncated to BPF_OBJ_NAME_LEN - 1 characters.
inline bool sameMapName(const std::string& kernelName, const std::string& objectName)
{
  const size_t limit = BPF_OBJ_NAME_LEN - 1;
  return kernelName == objectName.substr(0, std::min(objectName.size(), limit));
}

} // namespace SwitchboardRuntimeBPFSuccessorDetail

template <size_t SharedCount>
inline bool switchboardLoadRuntimeBPFSuccessor(String objectPath, String programName, int predecessorProgramFD,
                                               const char *const (&shared)[SharedCount],
                                               SwitchboardRuntimeBPFSuccessor& successor, std::string& failure)
{
  using namespace SwitchboardRuntimeBPFSuccessorDetail;
  std::vector<ProdigyBPFMapLayout> target;
  if (!prodigyReadBPFObjectMapLayouts(objectPath.c_str(), target, failure)) return false;

  // The predecessor's maps, from its program.
  struct bpf_prog_info info = {};
  __u32 length = sizeof(info);
  if (predecessorProgramFD < 0 || bpf_prog_get_info_by_fd(predecessorProgramFD, &info, &length) != 0)
  {
    failure = "cannot read the predecessor program";
    return false;
  }
  std::vector<__u32> mapIDs(info.nr_map_ids);
  info = {};
  info.nr_map_ids = __u32(mapIDs.size());
  info.map_ids = uint64_t(uintptr_t(mapIDs.data()));
  length = sizeof(info);
  if (!mapIDs.empty() && bpf_prog_get_info_by_fd(predecessorProgramFD, &info, &length) != 0)
  {
    failure = "cannot list the predecessor's maps";
    return false;
  }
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
    successor.predecessorMapFDs.push_back(fd);
    source.push_back(std::move(layout));
  }

  // Map by map: reuse, convert, or start empty.
  struct Plan {
    std::string name;
    int reuseFD = -1;
  };
  std::vector<Plan> plans;
  for (const ProdigyBPFMapLayout& to : target)
  {
    if (globalData(to.name)) continue;
    size_t index = 0;
    while (index < source.size() && !sameMapName(source[index].name, to.name)) ++index;
    if (index == source.size()) continue; // new: starts empty
    ProdigyBPFMapLayout from = source[index];
    from.name = to.name;
    ProdigyBPFMapConversion conversion;
    std::string reason;
    const ProdigyBPFMapChange change = prodigyPlanBPFMapConversion(from, to, conversion, reason);
    const bool isShared = std::find_if(std::begin(shared), std::end(shared), [&](const char *name) { return to.name == name; }) != std::end(shared);
    if (change == ProdigyBPFMapChange::refused)
    {
      failure = reason;
      return false;
    }
    if (change == ProdigyBPFMapChange::identical)
    {
      plans.push_back({to.name, successor.predecessorMapFDs[index]});
      continue;
    }
    if (isShared)
    {
      failure = "shared map " + to.name + " changed layout; every hook sharing it would need to change at once";
      return false;
    }
    successor.converted.push_back({to.name, successor.predecessorMapFDs[index], from, to, conversion, {}});
  }

  bool reused = true;
  if (!successor.program->load(objectPath, programName, [&](struct bpf_object *object, Vector<int>&) {
        for (const Plan& plan : plans)
        {
          struct bpf_map *map = bpf_object__find_map_by_name(object, plan.name.c_str());
          reused = reused && map && bpf_map__reuse_fd(map, plan.reuseFD) == 0;
        }
      }) || !reused)
  {
    failure = "successor " + std::string(reinterpret_cast<const char *>(programName.data()), programName.size()) + " could not be loaded with the predecessor's maps";
    return false;
  }

  // Pass 1 of each conversion while the predecessor still runs.
  for (auto& map : successor.converted)
  {
    int successorFD = -1;
    successor.program->openMap(String(map.name.c_str()), [&](int fd) { successorFD = fd; });
    if (successorFD < 0 || !prodigyCopyBPFMap(map.predecessorFD, map.from, successorFD, map.to, map.conversion, map.copy, failure))
    {
      if (failure.empty()) failure = "successor map " + map.name + " is unavailable";
      return false;
    }
  }
  return true;
}
