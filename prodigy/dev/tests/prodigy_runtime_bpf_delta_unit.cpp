// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0
//
// Bundle-level classification of a live runtime BPF change, from approved
// bundle archives holding real compiled objects. Unprivileged.
#include <prodigy/dev/tests/test_scratch.h>
#include <networking/includes.h>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <services/debug.h>

#include <prodigy/bundle.upgrade.h>

namespace {

unsigned failures = 0;

void expect(bool ok, const char *name)
{
  std::printf("%s: %s\n", ok ? "ok" : "FAIL", name);
  if (!ok) ++failures;
}

} // namespace

int main(int argc, char **argv)
{
  if (argc != 5)
  {
    std::fprintf(stderr, "usage: %s v0.o v1.o v2.o v3.o\n", argv[0]);
    return 2;
  }
  std::string directoryPath = prodigyTestScratchTemplate("prodigy-runtime-bpf-delta-XXXXXX");
  if (!::mkdtemp(directoryPath.data()))
  {
    std::fprintf(stderr, "cannot create scratch\n");
    return 2;
  }
  const std::filesystem::path root(directoryPath.c_str());
  constexpr auto router = "container.egress.router.ebpf.o";
  constexpr auto balancer = "balancer.ebpf.o";
  constexpr auto provider = "vdc_peer_pass.ebpf.o";
  auto archive = [&](const char *name, const char *generation, ProdigyApprovedUpgradeBundle& bundle,
                     const char *primary = nullptr, const char *peer = nullptr) {
    const auto directoryPath = root / name;
    std::filesystem::create_directory(directoryPath);
    std::filesystem::copy_file(generation, directoryPath / router);
    if (primary) std::filesystem::copy_file(primary, directoryPath / balancer);
    if (peer) std::filesystem::copy_file(peer, directoryPath / provider);
    String command, directory;
    bundle.retainedSnapshotPath.assign((root / (std::string(name) + ".zst")).c_str());
    directory.assign(directoryPath.c_str());
    command.assign("tar --zstd -cf "_ctv);
    prodigyAppendShellSingleQuoted(command, bundle.retainedSnapshotPath);
    command.append(" -C "_ctv);
    prodigyAppendShellSingleQuoted(command, directory);
    command.append(" ."_ctv);
    bundle.contract.runtimeBPFHandoffVersion = 1;
    bundle.contract.compatibility.dataPlane = MothershipUpgradeCompatibilityState::compatible;
    return prodigyRunLocalShellCommand(command) &&
           prodigyComputeFileSHA256Hex(bundle.retainedSnapshotPath, bundle.bundleSHA256);
  };
  ProdigyApprovedUpgradeBundle v0, v0again, v1, v2, v3, before, after, boundary, primary;
  const bool prepared = archive("v0", argv[1], v0) && archive("v0again", argv[1], v0again) &&
      archive("v1", argv[2], v1) && archive("v2", argv[3], v2) && archive("v3", argv[4], v3) &&
      archive("before", argv[1], before, argv[1], argv[1]) &&
      archive("after", argv[2], after, argv[2], argv[1]) &&
      archive("primary", argv[1], primary, argv[2], argv[1]) &&
      archive("boundary", argv[1], boundary, argv[1], argv[2]);
  expect(prepared, "fixture_archives");
  if (prepared)
  {
    String failure;
    ProdigyRuntimeBPFDelta delta;
    expect(prodigyClassifySameClusterRuntimeBPFDelta(v0, v0again, delta, &failure) && delta.empty(),
           "identical_objects_have_no_delta");
    ProdigyPreparedPrimaryRuntimeBPFHandoff single;
    const auto& deltas = single.objects;
    expect(prodigyClassifySameClusterRuntimeBPFDelta(v0, v1, delta, &failure, &single) &&
               delta.kind == ProdigyRuntimeBPFDeltaClass::runtimeObjects && deltas.size() == 1 &&
               deltas[0].object == router && deltas[0].convertsState &&
               prodigyIsSHA256HexDigest(deltas[0].sourceSHA256) && prodigyIsSHA256HexDigest(deltas[0].targetSHA256) &&
               deltas[0].sourceSHA256 != deltas[0].targetSHA256,
           "a_generic_layout_change_is_admitted_with_both_digests");
    expect(!prodigyClassifySameClusterRuntimeBPFDelta(v0, v2, delta, &failure) && delta.empty() &&
               std::strstr(failure.c_str(), router) && std::strstr(failure.c_str(), "packets"),
           "a_shrunk_field_is_refused_naming_object_and_field");
    expect(!prodigyClassifySameClusterRuntimeBPFDelta(v0, v3, delta, &failure) &&
               std::strstr(failure.c_str(), "fixture_flows"), "a_changed_map_type_is_refused");
    expect(!prodigyClassifySameClusterRuntimeBPFDelta(before, boundary, delta, &failure) &&
               std::strstr(failure.c_str(), provider), "provider_change_is_refused");
    expect(prodigyClassifySameClusterRuntimeBPFDelta(before, primary, delta, &failure) &&
               delta.kind == ProdigyRuntimeBPFDeltaClass::runtimeObjects, "modern_balancer_uses_the_common_journal");
    primary.contract.compatibility.dataPlane = MothershipUpgradeCompatibilityState::incompatible;
    expect(!prodigyClassifySameClusterRuntimeBPFDelta(before, primary, delta, &failure),
           "incompatible_balancer_cannot_fall_back_to_legacy");
    before.contract.runtimeBPFHandoffVersion = 0;
    expect(!prodigyClassifySameClusterRuntimeBPFDelta(before, after, delta, &failure), "old_source_is_refused");
    before.contract.runtimeBPFHandoffVersion = 1;
    after.contract.compatibility.dataPlane = MothershipUpgradeCompatibilityState::unknown;
    expect(!prodigyClassifySameClusterRuntimeBPFDelta(before, after, delta, &failure), "unknown_data_plane_is_refused");
    after.contract.compatibility.dataPlane = MothershipUpgradeCompatibilityState::compatible;
    expect(prodigyClassifySameClusterRuntimeBPFDelta(before, after, delta, &failure) &&
               delta.kind == ProdigyRuntimeBPFDeltaClass::runtimeObjects, "mixed_change_uses_inventory_binding");

    ProdigyAdmittedUpdateRequest request;
    request.version = 5;
    request.operationID.assignItoh(uint128_t(1));
    request.runtimeBPFDelta = delta;
    request.sourceBundleSHA256 = before.bundleSHA256;
    request.targetBundleSHA256 = after.bundleSHA256;
    request.targetContractSHA256 = after.contract.contractSHA256 = delta.targetSHA256;
    std::string retainedPath;
    {
      ProdigyPreparedPrimaryRuntimeBPFHandoff handoff;
      expect(prodigyPreparePrimaryRuntimeBPFHandoff(request, 2, 1, before, after, handoff, failure) &&
                 handoff.objects.size() == 2 && handoff.objects.front().object == balancer &&
                 handoff.objects.back().object == router && handoff.sourceObjectPath.empty(),
             "mixed_handoff_retains_each_changed_object");
      if (!handoff.objects.empty()) retainedPath = handoff.objects.back().targetPath.c_str();
      request.runtimeBPFDelta.kind = ProdigyRuntimeBPFDeltaClass::primaryBalancer;
      String binding;
      expect(prodigyPrimaryRuntimeBPFOperationBinding(request, 2, 1, binding) && binding != handoff.bindingSHA256,
             "operation_binding_distinguishes_delta_kinds");
    }
    expect(!retainedPath.empty() && !std::filesystem::exists(retainedPath), "retained_object_is_released");
    String sourceRoot, stageRoot;
    sourceRoot.assign((root / "before").c_str());
    stageRoot.assign((root / "after").c_str());
    {
      ProdigyPreparedPrimaryRuntimeBPFHandoff installed;
      expect(prodigyPrepareInstalledRuntimeBPFObjects(delta, sourceRoot, stageRoot, installed, failure) &&
                 !installed.ownsObjectPaths && installed.objects.size() == 2,
             "installed_worker_rederives_approved_inventory");
    }
    expect(std::filesystem::exists(root / "after" / router), "borrowed_object_is_preserved");
    std::filesystem::remove(root / "before" / provider);
    std::filesystem::remove(root / "after" / provider);
    ProdigyPreparedPrimaryRuntimeBPFHandoff changed;
    expect(!prodigyPrepareInstalledRuntimeBPFObjects(delta, sourceRoot, stageRoot, changed, failure) &&
               changed.objects.empty(), "omitting_an_unchanged_object_invalidates_the_proof");
  }
  std::filesystem::remove_all(root);
  std::printf("failures=%u\n", failures);
  return failures == 0 ? 0 : 1;
}
