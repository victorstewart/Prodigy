// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <prodigy/neuron/runtime.bpf.journal.h>
#include <switchboard/runtime.bpf.inventory.h>
#include <switchboard/runtime.bpf.successor.h>
#include <dirent.h>
#include <map>
#include <set>
#include <string_view>

// Neuron prepares the handoff while it still owns every live hook. Pinning a
// program also retains its maps over the descriptor close at exec.
namespace ProdigyRuntimeBPFUpgrade {
using Journal = ProdigyRuntimeBPFHandoffJournal;
using Store = ProdigyRuntimeBPFJournalStore;
using Phase = ProdigyRuntimeBPFHandoffPhase;
using Outcome = ProdigyRuntimeBPFHandoffOutcome;
using Kernel = SwitchboardRuntimeBPFKernelBackend;
using Prepared = ProdigyPreparedPrimaryRuntimeBPFHandoff;

inline bool refuse(String& failure, const std::string& reason)
{
  failure.assign("runtime BPF handoff: "_ctv);
  failure.append(reason.c_str());
  return false;
}

inline Kernel backend()
{
  Kernel result;
  result.persistJournal = [](const Journal& journal, String& failure) { return Store::persist(journal, failure); };
  return result;
}

inline constexpr std::string_view pinPrefix = "prodigy-runtime-bpf-";
inline std::string directory(uint128_t operation)
{
  String token;
  token.assignItoh(operation);
  return std::string(pinPrefix) + std::string(token.c_str()).substr(2); // omit the 0x prefix
}

inline std::string pinPath(uint128_t operation, uint32_t id)
{
  return "/sys/fs/bpf/" + directory(operation) + "/prog-" + std::to_string(id);
}

// Only the reserved prog-ID names belong to a handoff. Never follow a
// symlink or recursively clear a directory with unknown contents.
inline bool removePins(int parent, const char *name, String& failure)
{
  const int fd = ::openat(parent, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) return errno == ENOENT || refuse(failure, "cannot open program pins");
  DIR *dir = ::fdopendir(fd);
  if (!dir)
  {
    ::close(fd);
    return refuse(failure, "cannot enumerate program pins");
  }
  bool ok = true;
  while (auto *entry = ::readdir(dir))
  {
    const std::string_view pin(entry->d_name);
    if (pin == "." || pin == "..") continue;
    if (!pin.starts_with("prog-") || pin.size() <= 5 || pin.size() > 15 ||
        pin.find_first_not_of("0123456789", 5) != pin.npos || ::unlinkat(fd, entry->d_name, 0) != 0)
    {
      ok = false;
      break;
    }
  }
  ::closedir(dir);
  return (ok && ::unlinkat(parent, name, AT_REMOVEDIR) == 0) || refuse(failure, "cannot release program pins");
}

inline bool sweep(uint128_t keep, String& failure, const char *root = "/sys/fs/bpf")
{
  DIR *dir = ::opendir(root);
  if (!dir) return refuse(failure, "cannot enumerate bpffs");
  bool ok = true;
  while (auto *entry = ::readdir(dir))
  {
    std::string_view name = entry->d_name;
    if (!name.starts_with(pinPrefix) || (keep && name == directory(keep))) continue;
    const auto token = name.substr(pinPrefix.size());
    if (token.empty() || token.size() > 32 || token.find_first_not_of("0123456789abcdefABCDEF") != token.npos) continue;
    if (!removePins(::dirfd(dir), entry->d_name, failure)) { ok = false; break; }
  }
  ::closedir(dir);
  return ok;
}

inline bool pinsCurrent(const Journal& journal, String& failure)
{
  std::set<uint32_t> seen;
  for (const auto& hook : journal.hooks)
    for (uint32_t id : {hook.predecessorProgramID, hook.successorProgramID})
    {
      if (!seen.insert(id).second) continue;
      const int fd = bpf_obj_get(pinPath(journal.operationID, id).c_str());
      struct bpf_prog_info info = {};
      __u32 length = sizeof(info);
      const bool matches = fd >= 0 && bpf_prog_get_info_by_fd(fd, &info, &length) == 0 && info.id == id;
      if (fd >= 0) ::close(fd);
      if (!matches) return refuse(failure, "program pin identity changed");
    }
  return true;
}

inline bool release(const Journal& journal, String& failure)
{
  // The decision was already read back. A crash after durable journal
  // removal leaves only orphan pins, which the next startup sweeps.
  if (!Store::remove(failure)) return false;
  return removePins(AT_FDCWD, ("/sys/fs/bpf/" + directory(journal.operationID)).c_str(), failure);
}

inline bool pinSuccessor(const String& path, const char *name, int predecessor, uint128_t operation,
                         bool convertsState, uint32_t& id, String& failure)
{
  SwitchboardRuntimeBPFSuccessor successor;
  std::string reason;
  if (!switchboardLoadRuntimeBPFSuccessor(path, String(name), predecessor, prodigyRuntimeBPFSharedMaps, successor, reason))
    return refuse(failure, std::string(name) + ": " + reason);
  for (const auto& map : successor.converted)
    if (!convertsState || !prodigyRuntimeBPFCanStageConversion(map.from))
      return refuse(failure, std::string(name) + ": cannot stage a conversion of " + map.name);
  id = successor.programID();
  return (id && bpf_obj_pin(successor.program->prog_fd, pinPath(operation, id).c_str()) == 0) ||
         refuse(failure, std::string("cannot retain successor of ") + name);
}

// A staged Brain can update private policy maps while the worker cohort
// transitions. At exec the old userspace writer has stopped. Build a fresh
// snapshot then, including deletions. Kernel writers are excluded at admission.
// Retain the prior pins until retirement. The first applying record publishes
// all refreshed IDs before any exchange, so either record is restartable.
template<class Resolve>
inline bool refreshPrepared(Journal& journal, Resolve resolve, String& failure)
{
  if (journal.phase != Phase::prepared) return true;
  std::array<bool, ProdigyRuntimeBPFHandoffMaximumObjects> refresh = {};
  for (const auto& obj : journal.objects) refresh[obj.object] = obj.convertsState;
  std::map<uint32_t, uint32_t> refreshed;
  Kernel kernel;
  for (auto& hook : journal.hooks)
  {
    if (!refresh[hook.object]) continue;
    const uint32_t live = kernel.attached(hook);
    if (!live && hook.containerUUID) continue;
    if (live != hook.predecessorProgramID) return refuse(failure, "prepared predecessor changed before exec");
    auto [it, first] = refreshed.try_emplace(live, 0);
    if (first)
    {
      ProdigyBundleArtifactFD fd;
      fd = bpf_obj_get(pinPath(journal.operationID, live).c_str());
      bpf_prog_info info = {};
      __u32 bytes = sizeof(info);
      String path = resolve(hook.object);
      if (path.empty() || fd < 0 || bpf_prog_get_info_by_fd(fd, &info, &bytes) != 0 || info.id != live)
        return refuse(failure, "cannot reopen prepared predecessor");
      if (!pinSuccessor(path, info.name, fd, journal.operationID, true, it->second, failure)) return false;
    }
    hook.successorProgramID = it->second;
  }
  return true;
}

inline String installedObject(const String& root, uint8_t object)
{
  String path(root);
  path.append('/');
  path.append(prodigyRetainedRuntimeObjects[object]);
  return path;
}

inline bool matchesInstalled(const Journal& journal, bool& target, String& root, String& failure)
{
  String bundle, digest;
  if (!prodigyResolveCurrentInstallRoot(root, &failure)) return false;
  prodigyResolveInstalledBundlePathForRoot(root, bundle);
  if (!prodigyComputeFileSHA256Hex(bundle, digest, &failure)) return false;
  target = digest == journal.targetBundleSHA256;
  if (!target && digest != journal.sourceBundleSHA256) return refuse(failure, "unrecognized installed bundle");
  for (const auto& obj : journal.objects)
  {
    String path = installedObject(root, obj.object);
    if (!prodigyComputeFileSHA256Hex(path, digest, &failure) ||
        digest != (target ? obj.targetSHA256 : obj.sourceSHA256))
      return refuse(failure, "installed object differs from journal: " + std::string(prodigyRetainedRuntimeObjects[obj.object]));
  }
  return true;
}

template<class Owner>
inline bool recover(uint128_t cluster, bool legacyActive, Owner owner, String& failure)
{
  Journal journal;
  bool found = false;
  if (!Store::load(journal, found, failure) || !sweep(found ? journal.operationID : 0, failure)) return false;
  if (!found) return true;
  if (legacyActive || (cluster && journal.clusterUUID != cluster))
    return refuse(failure, "conflicting handoff or cluster");
  bool target = false;
  String root;
  if (!matchesInstalled(journal, target, root, failure) || !pinsCurrent(journal, failure)) return false;
  if (target && !refreshPrepared(journal, [&](uint8_t object) { return installedObject(root, object); }, failure))
    return false;
  auto kernel = backend();
  const auto result = prodigyRecoverRuntimeBPFHandoff(journal, target, kernel, failure);
  if (result != (target ? Outcome::successor : Outcome::predecessor)) return false;
  Switchboard *board = owner();
  std::string why;
  if (!board || !switchboardAdoptRuntimeBPF(*board, journal, target, why)) return refuse(failure, why);
  if (!target || journal.phase == Phase::committed) return release(journal, failure);
  return true;
}

inline bool retire(uint128_t cluster, const String *installed, const String& source, uint128_t operation, String& failure)
{
  Journal journal;
  bool found = false;
  if (!Store::load(journal, found, failure)) return false;
  if (!found) return true;
  if (!operation || (cluster && cluster != journal.clusterUUID) || !installed || *installed != source)
    return refuse(failure, "cannot prove previous handoff ownership");
  if (journal.operationID == operation) return true;
  if (!pinsCurrent(journal, failure)) return false;
  auto kernel = backend();
  if (journal.sourceBundleSHA256 == source && journal.phase == Phase::prepared)
  {
    // An abandoned worker cohort never published the local successor.
    if (prodigyRecoverRuntimeBPFHandoff(journal, false, kernel, failure) != Outcome::predecessor) return false;
    return release(journal, failure);
  }
  if (journal.targetBundleSHA256 != source || (journal.phase != Phase::verified && journal.phase != Phase::committed))
    return refuse(failure, "cannot retire an unfinished operation");
  journal.phase = Phase::committed;
  // Committed recovery only reads back the selected generation.
  if (prodigyRecoverRuntimeBPFHandoff(journal, true, kernel, failure) != Outcome::successor ||
      !Store::persist(journal, failure)) return false;
  return release(journal, failure);
}

inline bool prepare(const Prepared& prepared, const std::vector<SwitchboardRuntimeBPFHook>& hooks,
                    Journal& journal, String& failure)
{
  journal.clusterUUID = prepared.clusterUUID;
  journal.operationID = prepared.operationID;
  journal.operationBindingSHA256 = prepared.bindingSHA256;
  journal.sourceBundleSHA256 = prepared.sourceBundleSHA256;
  journal.targetBundleSHA256 = prepared.targetBundleSHA256;
  std::array<const ProdigyRuntimeBPFObjectDelta *, ProdigyRuntimeBPFHandoffMaximumObjects> changes = {};
  for (const auto& delta : prepared.objects)
  {
    size_t index = 0;
    while (index < changes.size() && delta.object != prodigyRetainedRuntimeObjects[index]) ++index;
    if (index == changes.size() || changes[index]) return refuse(failure, "invalid object inventory");
    changes[index] = &delta;
    String digest;
    if (!prodigyComputeFileSHA256Hex(delta.sourcePath, digest, &failure) || digest != delta.sourceSHA256 ||
        !prodigyComputeFileSHA256Hex(delta.targetPath, digest, &failure) || digest != delta.targetSHA256)
      return refuse(failure, "object changed after approval: " + delta.object);
    journal.objects.push_back({uint8_t(index), delta.sourceSHA256, delta.targetSHA256, delta.convertsState});
  }
  if (!journal.valid()) return refuse(failure, "invalid approved binding");
  if (hooks.empty()) return true;
  const auto path = "/sys/fs/bpf/" + directory(journal.operationID);
  if (::mkdir(path.c_str(), 0700) != 0) return refuse(failure, "cannot reserve program pins");
  // One program may own multiple interfaces. Load its successor once so
  // all those interfaces continue to share the same map identities.
  std::map<uint32_t, uint32_t> replacements;
  for (const auto& live : hooks)
  {
    auto hook = live.hook;
    if (hook.object >= changes.size() || !changes[hook.object] || !live.owner || !live.programName)
      return refuse(failure, "hook absent from approved inventory");
    auto [it, first] = replacements.try_emplace(hook.predecessorProgramID, 0);
    if (first)
    {
      const auto& delta = *changes[hook.object];
      if (!pinSuccessor(delta.targetPath, live.programName, live.owner->prog_fd, journal.operationID,
                        delta.convertsState, it->second, failure)) return false;
      if (bpf_obj_pin(live.owner->prog_fd, pinPath(journal.operationID, hook.predecessorProgramID).c_str()) != 0)
        return refuse(failure, "cannot retain predecessor of " + delta.object);
    }
    hook.successorProgramID = it->second;
    journal.hooks.push_back(hook);
  }
  return journal.valid() || refuse(failure, "invalid prepared hook inventory");
}

template<class Containers>
inline bool apply(Switchboard& board, const Containers& containers, const Prepared& prepared,
                  bool exchangeNow, String& failure)
{
  Journal journal;
  bool found = false;
  if (!Store::load(journal, found, failure)) return false;
  if (found)
  {
    if (journal.operationID != prepared.operationID || journal.clusterUUID != prepared.clusterUUID ||
        journal.operationBindingSHA256 != prepared.bindingSHA256 ||
        journal.sourceBundleSHA256 != prepared.sourceBundleSHA256 || journal.targetBundleSHA256 != prepared.targetBundleSHA256)
      return refuse(failure, "another operation owns the pins");
    if (!pinsCurrent(journal, failure)) return false;
    if (journal.phase == Phase::verified)
    {
      auto kernel = backend();
      journal.phase = Phase::committed;
      return prodigyRecoverRuntimeBPFHandoff(journal, true, kernel, failure) == Outcome::successor;
    }
    if (journal.phase != Phase::prepared) return refuse(failure, "operation needs startup recovery");
  }
  else
  {
    if (!sweep(0, failure)) return false;
    std::vector<SwitchboardRuntimeBPFHook> hooks;
    std::string reason;
    if (!switchboardInventoryRuntimeBPF(board, containers, prepared.objects, hooks, reason)) return refuse(failure, reason);
    if (!prepare(prepared, hooks, journal, failure))
    {
      String ignored;
      (void)sweep(0, ignored);
      return false;
    }
    // A failed directory sync may have published the record. Leave its
    // pins in place until a subsequent load proves the record absent.
    if (!Store::persist(journal, failure)) return false;
  }
  if (!exchangeNow) return true;
  if (found && !refreshPrepared(journal, [&](uint8_t index) {
        for (const auto& delta : prepared.objects)
          if (delta.object == prodigyRetainedRuntimeObjects[index])
          {
            String digest;
            if (prodigyComputeFileSHA256Hex(delta.targetPath, digest, &failure) && digest == delta.targetSHA256)
              return delta.targetPath;
          }
        return String{};
      }, failure)) return false;
  auto kernel = backend();
  const auto outcome = prodigyApplyRuntimeBPFHandoff(journal, kernel, failure);
  if (outcome == Outcome::successor) return true;
  if (outcome == Outcome::predecessor)
  {
    String cleanup;
    if (!release(journal, cleanup)) failure.append(cleanup);
  }
  return false;
}

} // namespace ProdigyRuntimeBPFUpgrade
