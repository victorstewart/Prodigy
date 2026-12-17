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

#include <prodigy/runtime.bpf.delta.h>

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
  // Each archive holds one retained object, the egress router, at the given
  // layout generation.
  auto archive = [&](const char *name, const char *generation, ProdigyApprovedUpgradeBundle& bundle) {
    std::error_code error;
    std::filesystem::remove(root / "container.egress.router.ebpf.o", error);
    std::filesystem::copy_file(generation, root / "container.egress.router.ebpf.o", error);
    if (error) return false;
    String path, command, directory;
    path.assign((root / name).c_str());
    directory.assign(root.c_str());
    command.assign("tar --zstd -cf "_ctv);
    prodigyAppendShellSingleQuoted(command, path);
    command.append(" -C "_ctv);
    prodigyAppendShellSingleQuoted(command, directory);
    command.append(" ./container.egress.router.ebpf.o"_ctv);
    bundle.retainedSnapshotPath.assign(path);
    return prodigyRunLocalShellCommand(command);
  };
  ProdigyApprovedUpgradeBundle v0, v0again, v1, v2, v3;
  const bool prepared = archive("v0.zst", argv[1], v0) && archive("v0again.zst", argv[1], v0again) && archive("v1.zst", argv[2], v1) &&
                        archive("v2.zst", argv[3], v2) && archive("v3.zst", argv[4], v3);
  expect(prepared, "fixture_archives");
  if (prepared)
  {
    std::vector<ProdigyRuntimeBPFObjectDelta> deltas;
    String failure;
    expect(prodigyClassifyRuntimeBPFObjectDeltas(v0, v0again, deltas, &failure) && deltas.empty(), "identical_objects_have_no_delta");

    expect(prodigyClassifyRuntimeBPFObjectDeltas(v0, v1, deltas, &failure) && deltas.size() == 1 &&
               deltas[0].object == "container.egress.router.ebpf.o" && deltas[0].convertsState &&
               prodigyIsSHA256HexDigest(deltas[0].sourceSHA256) && prodigyIsSHA256HexDigest(deltas[0].targetSHA256) &&
               deltas[0].sourceSHA256 != deltas[0].targetSHA256,
           "a_generic_layout_change_is_admitted_with_both_digests");

    expect(!prodigyClassifyRuntimeBPFObjectDeltas(v0, v2, deltas, &failure) && deltas.empty() &&
               std::strstr(failure.c_str(), "container.egress.router.ebpf.o") && std::strstr(failure.c_str(), "packets"),
           "a_shrunk_field_is_refused_naming_object_and_field");
    std::printf("  refusal: %s\n", failure.c_str());

    expect(!prodigyClassifyRuntimeBPFObjectDeltas(v0, v3, deltas, &failure) && std::strstr(failure.c_str(), "fixture_flows"),
           "a_changed_map_type_is_refused");
  }
  std::filesystem::remove_all(root);
  std::printf("failures=%u\n", failures);
  return failures == 0 ? 0 : 1;
}
