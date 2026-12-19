#pragma once

#include <prodigy/bundle.artifact.h>
#include <prodigy/mothership/mothership.upgrade.contract.h>
#include <prodigy/runtime.bpf.map.layout.h>

// Warm exec retains these runtime hooks. Test VDCs can use the development
// ingress object and retain provider-owned boundary and peer hooks as well.
inline constexpr const char *prodigyRetainedRuntimeObjects[] = {
  "balancer.ebpf.o", "host.ingress.router.ebpf.o", "host.egress.router.ebpf.o",
  "container.ingress.router.ebpf.o", "container.ingress.router.declared.ebpf.o",
  "container.egress.router.ebpf.o", "container.egress.router.declared.ebpf.o",
  "host.ingress.router.dev.ebpf.o", "fake_ipv4_boundary_nat.ebpf.o",
  "vdc_peer_pass.ebpf.o"
};

inline constexpr uint64_t prodigyRuntimeBPFObjectSizeLimit = 64ULL * 1024 * 1024;

struct ProdigyRuntimeBPFObjectDelta {
  std::string object;
  String sourcePath, targetPath, sourceSHA256, targetSHA256;
  bool convertsState = false;

  void removeExtractedFiles()
  {
    if (!sourcePath.empty()) (void)::unlink(sourcePath.c_str());
    if (!targetPath.empty()) (void)::unlink(targetPath.c_str());
  }
};

// Process the inventory in protocol order. Each digest binds names, absence
// and unchanged bytes too, so a staged worker must present the same inventory.
template <typename Resolve>
static inline bool prodigyClassifyRuntimeBPFObjectDeltas(
    Resolve&& resolve, bool extracted, bool compatible, bool legacyPrimary,
    std::vector<ProdigyRuntimeBPFObjectDelta>& objects, ProdigyRuntimeBPFDelta& delta, String *failure)
{
  String source, target;
  source.assign("prodigy.runtime-bpf-inventory.v1\n"_ctv);
  target.assign(source);
  auto refuse = [&](const std::string& object, const std::string& reason) {
    if (failure)
    {
      failure->assign("same-cluster runtime BPF change is refused: "_ctv);
      failure->append(object.c_str());
      failure->append(": "_ctv);
      failure->append(reason.c_str());
    }
    return false;
  };
  auto digest = [&](String& path, String& hash) {
    if (path.empty()) return true;
    struct stat metadata = {};
    return ::lstat(path.c_str(), &metadata) == 0 && S_ISREG(metadata.st_mode) && metadata.st_size > 0 &&
        uint64_t(metadata.st_size) <= prodigyRuntimeBPFObjectSizeLimit &&
        prodigyComputeFileSHA256Hex(path, hash, failure) && prodigyIsSHA256HexDigest(hash);
  };
  for (size_t i = 0; i < std::size(prodigyRetainedRuntimeObjects); ++i)
  {
    auto& entry = objects.emplace_back();
    entry.object = prodigyRetainedRuntimeObjects[i];
    if (!resolve(i, false, entry.sourcePath) || !resolve(i, true, entry.targetPath))
      return refuse(entry.object, "cannot obtain runtime object");
    if (entry.sourcePath.empty() != entry.targetPath.empty()) return refuse(entry.object, "missing from one bundle");
    if (!digest(entry.sourcePath, entry.sourceSHA256) || !digest(entry.targetPath, entry.targetSHA256))
      return refuse(entry.object, "invalid runtime object");
    String name;
    name.assign(entry.object.c_str());
    mothershipUpgradeAppendField(source, name);
    mothershipUpgradeAppendField(source, entry.sourceSHA256);
    mothershipUpgradeAppendField(target, name);
    mothershipUpgradeAppendField(target, entry.targetSHA256);
    if (entry.sourceSHA256 == entry.targetSHA256)
    {
      if (extracted) entry.removeExtractedFiles();
      objects.pop_back();
    }
    else if (entry.object == "fake_ipv4_boundary_nat.ebpf.o" || entry.object == "vdc_peer_pass.ebpf.o")
      return refuse(entry.object, "owned by the virtual datacenter provider");
  }
  if (objects.empty()) return true;
  if (legacyPrimary && objects.size() == 1 && objects.front().object == "balancer.ebpf.o")
  {
    delta.kind = ProdigyRuntimeBPFDeltaClass::primaryBalancer;
    delta.sourceSHA256 = objects.front().sourceSHA256;
    delta.targetSHA256 = objects.front().targetSHA256;
    return true;
  }
  if (!compatible) return refuse(objects.front().object, "requires runtime BPF handoff support and a compatible data plane");
  for (auto& entry : objects)
  {
    std::vector<ProdigyBPFMapLayout> from, to;
    std::string reason;
    ProdigyRuntimeBPFObjectChange change;
    if (!prodigyReadBPFObjectMapLayouts(entry.sourcePath.c_str(), from, reason) ||
        !prodigyReadBPFObjectMapLayouts(entry.targetPath.c_str(), to, reason) ||
        !prodigyClassifyRuntimeBPFObjectChange(from, to, prodigyRuntimeBPFSharedMaps, change, reason))
      return refuse(entry.object, reason);
    for (size_t i = 0; i < change.maps.size(); ++i)
      if (!change.maps[i].added && change.maps[i].change == ProdigyBPFMapChange::convertible &&
          !prodigyRuntimeBPFCanStageConversion(to[i]))
        return refuse(entry.object, "map " + to[i].name + " requires a writer fence for conversion");
    entry.convertsState = change.convertsState;
  }
  if (!prodigyComputeSHA256Hex(source, delta.sourceSHA256, failure) ||
      !prodigyComputeSHA256Hex(target, delta.targetSHA256, failure) || delta.sourceSHA256 == delta.targetSHA256)
  {
    delta = {};
    return refuse(objects.front().object, "cannot bind runtime inventories");
  }
  delta.kind = ProdigyRuntimeBPFDeltaClass::runtimeObjects;
  return true;
}
