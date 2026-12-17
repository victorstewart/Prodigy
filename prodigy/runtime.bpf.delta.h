#pragma once

#include <prodigy/bundle.upgrade.h>
#include <prodigy/runtime.bpf.map.layout.h>

#include <string>
#include <vector>

// One retained runtime object that differs between two approved bundles, and
// whether its successor must carry converted map state across the swap.
struct ProdigyRuntimeBPFObjectDelta {
  std::string object;
  String sourceSHA256, targetSHA256;
  bool convertsState = false;
};

// Classifies every retained object of two approved bundles. An unchanged
// object is proved byte-equal. A changed one is admitted when each of its maps
// is unchanged, generically convertible, new or dropped, and no map shared
// through bpffs pins changes layout (phase 1). Anything else is refused with
// the object and the reason.
static inline bool prodigyClassifyRuntimeBPFObjectDeltas(const ProdigyApprovedUpgradeBundle& source,
                                                         const ProdigyApprovedUpgradeBundle& target,
                                                         std::vector<ProdigyRuntimeBPFObjectDelta>& deltas,
                                                         String *failure = nullptr)
{
  deltas.clear();
  if (failure) failure->clear();
  ProdigyRuntimeBundleMembers before = {}, after = {};
  if (!prodigyListRuntimeBundleMembers(source.retainedSnapshotPath, before, failure) ||
      !prodigyListRuntimeBundleMembers(target.retainedSnapshotPath, after, failure)) return false;
  auto refuse = [&](const char *object, const std::string& reason) {
    deltas.clear();
    if (failure)
    {
      failure->assign("same-cluster runtime BPF change is refused: "_ctv);
      failure->append(object);
      failure->append(": "_ctv);
      failure->append(reason.data(), reason.size());
    }
    return false;
  };
  for (size_t i = 0; i < before.size(); ++i)
  {
    const char *object = prodigyRetainedRuntimeObjects[i];
    if (before[i].empty() && after[i].empty()) continue;
    if (before[i].empty() || after[i].empty()) return refuse(object, "missing from one bundle");
    ProdigyRuntimeBPFObjectDelta delta;
    delta.object = object;
    if (!prodigyRuntimeBundleMemberDigest(source.retainedSnapshotPath, before[i], delta.sourceSHA256, failure) ||
        !prodigyRuntimeBundleMemberDigest(target.retainedSnapshotPath, after[i], delta.targetSHA256, failure)) return false;
    if (delta.sourceSHA256 == delta.targetSHA256) continue;

    // libbpf names global-data maps from the stem before the first dot, so
    // both extracted copies keep the installed stem.
    const std::string stem = std::string(object).substr(0, std::string(object).find('.'));
    String sourcePath, targetPath, entry;
    entry.assign(object);
    std::vector<ProdigyBPFMapLayout> from, to;
    std::string reason;
    const bool extracted = prodigyExtractFlatBundleEntryEitherPrefix(source.retainedSnapshotPath, entry, sourcePath, 64ULL * 1024 * 1024, failure, stem.c_str()) &&
                           prodigyExtractFlatBundleEntryEitherPrefix(target.retainedSnapshotPath, entry, targetPath, 64ULL * 1024 * 1024, failure, stem.c_str());
    const bool read = extracted && prodigyReadBPFObjectMapLayouts(sourcePath.c_str(), from, reason) &&
                      prodigyReadBPFObjectMapLayouts(targetPath.c_str(), to, reason);
    if (!sourcePath.empty()) (void)::unlink(sourcePath.c_str());
    if (!targetPath.empty()) (void)::unlink(targetPath.c_str());
    if (!extracted) return false;
    if (!read) return refuse(object, reason);
    ProdigyRuntimeBPFObjectChange change;
    if (!prodigyClassifyRuntimeBPFObjectChange(from, to, prodigyRuntimeBPFSharedMaps, change, reason)) return refuse(object, reason);
    delta.convertsState = change.convertsState;
    deltas.push_back(std::move(delta));
  }
  return true;
}
