// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0
//
// The generic map conversion of a live runtime BPF upgrade, read from real
// compiled objects (runtime_bpf_layout_fixture.ebpf.c, four generations).
// Unprivileged: objects are opened, never loaded.
#include <prodigy/runtime.bpf.map.layout.h>

#include <cstdio>

namespace {

unsigned failures = 0;

void expect(bool ok, const char *name)
{
  std::printf("%s: %s\n", ok ? "ok" : "FAIL", name);
  if (!ok) ++failures;
}

const ProdigyBPFMapLayout *find(const std::vector<ProdigyBPFMapLayout>& layouts, const char *name)
{
  for (const auto& layout : layouts)
    if (layout.name == name) return &layout;
  return nullptr;
}

struct FlowV0 {
  uint32_t packets;
  int32_t delta;
  uint32_t ring, generation;
  uint32_t retired;
};

struct FlowV1 {
  uint64_t packets;
  int64_t delta;
  uint32_t ring, generation;
  uint32_t weight;
  uint32_t fresh;
};

} // namespace

int main(int argc, char **argv)
{
  if (argc != 5)
  {
    std::fprintf(stderr, "usage: %s v0.o v1.o v2.o v3.o\n", argv[0]);
    return 2;
  }
  std::vector<ProdigyBPFMapLayout> generations[4];
  for (int index = 0; index < 4; ++index)
  {
    std::string failure;
    expect(prodigyReadBPFObjectMapLayouts(argv[index + 1], generations[index], failure), "object_layouts_read_from_btf");
    if (!failure.empty()) std::printf("  %s\n", failure.c_str());
  }
  const auto *v0 = find(generations[0], "fixture_flows"), *v1 = find(generations[1], "fixture_flows");
  const auto *v2 = find(generations[2], "fixture_flows"), *v3 = find(generations[3], "fixture_flows");
  if (!v0 || !v1 || !v2 || !v3)
  {
    std::printf("FAIL: fixture maps missing\n");
    return 1;
  }
  expect(v0->value.described && v0->value.fields.size() == 5 && v0->value.fields[2].name == "owner.ring",
         "nested_fields_flatten_by_name");

  ProdigyBPFMapConversion conversion;
  std::string reason;
  expect(prodigyPlanBPFMapConversion(*v0, *v0, conversion, reason) == ProdigyBPFMapChange::identical,
         "an_unchanged_map_is_identical");
  const auto *config0 = find(generations[0], "fixture_config"), *config1 = find(generations[1], "fixture_config");
  expect(config0 && config1 && prodigyPlanBPFMapConversion(*config0, *config1, conversion, reason) == ProdigyBPFMapChange::identical,
         "a_map_the_change_left_alone_stays_identical");

  expect(prodigyPlanBPFMapConversion(*v0, *v1, conversion, reason) == ProdigyBPFMapChange::convertible,
         "added_widened_removed_fields_and_more_entries_convert_generically");
  FlowV0 before = {41, -5, 3, 9, 77};
  FlowV1 after = {};
  std::memset(&after, 0xaa, sizeof(after));
  prodigyConvertBPFRecord(conversion.value, reinterpret_cast<const uint8_t *>(&before), reinterpret_cast<uint8_t *>(&after));
  expect(after.packets == 41 && after.delta == -5 && after.ring == 3 && after.generation == 9,
         "kept_fields_copy_and_integers_widen_with_their_sign");
  expect(after.weight == 7 && after.fresh == 0, "new_fields_take_their_declared_default_or_zero");

  expect(prodigyPlanBPFMapConversion(*v1, *v0, conversion, reason) == ProdigyBPFMapChange::refused &&
             reason.find("max_entries shrank") != std::string::npos,
         "fewer_entries_is_a_named_refusal");
  expect(prodigyPlanBPFMapConversion(*v0, *v2, conversion, reason) == ProdigyBPFMapChange::refused &&
             reason.find("packets") != std::string::npos,
         "a_shrunk_field_is_a_named_refusal");
  std::printf("  refusal: %s\n", reason.c_str());
  expect(prodigyPlanBPFMapConversion(*v0, *v3, conversion, reason) == ProdigyBPFMapChange::refused &&
             reason.find("map type") != std::string::npos,
         "a_changed_map_type_is_a_named_refusal");

  // Switchboard's flow_key uses several anonymous unions. Equal offsets
  // within one union are intentional, but each union is a separate field.
  struct btf *types = btf__new_empty();
  if (types && !libbpf_get_error(types))
  {
    const int word = btf__add_int(types, "u32", 4, 0);
    const int address = btf__add_union(types, nullptr, 4);
    const bool member = btf__add_field(types, "address", word, 0, 0) == 0;
    const int pair = btf__add_struct(types, "flow_pair", 8);
    ProdigyBPFRecordLayout record;
    const bool described = word > 0 && address > 0 && member && pair > 0 &&
        btf__add_field(types, nullptr, address, 0, 0) == 0 &&
        btf__add_field(types, nullptr, address, 32, 0) == 0 &&
        ProdigyBPFLayoutDetail::describe(types, {}, pair, 8, record, reason);
    ProdigyBPFRecordConversion same;
    expect(described && record.fields.size() == 2 && record.fields[0].name != record.fields[1].name &&
               prodigyPlanBPFRecordConversion(record, record, "key", same, reason) && same.identity,
           "anonymous_flow_key_unions_keep_distinct_offsets");
    btf__free(types);
  }
  else expect(false, "allocate_flow_key_btf");

  auto changed = *v0;
  changed.flags &= ~BPF_F_RDONLY_PROG;
  expect(prodigyRuntimeBPFCanStageConversion(*v0) && !prodigyRuntimeBPFCanStageConversion(changed),
         "only_program_read_only_state_can_be_refreshed_after_exec");
  changed = *v0;
  changed.value.described = false;
  expect(prodigyPlanBPFMapConversion(*v0, changed, conversion, reason) == ProdigyBPFMapChange::refused,
         "missing_live_btf_cannot_prove_same_size_layout");
  changed = *v0;
  changed.extra = v0->extra + 1;
  expect(prodigyPlanBPFMapConversion(*v0, changed, conversion, reason) == ProdigyBPFMapChange::refused &&
             reason.find("map_extra") != std::string::npos,
         "map_extra_is_part_of_map_identity");
  changed = *v0;
  changed.key.fields.pop_back();
  expect(prodigyPlanBPFMapConversion(*v0, changed, conversion, reason) == ProdigyBPFMapChange::refused &&
             reason.find("key layout") != std::string::npos,
         "dropping_key_bytes_cannot_merge_distinct_entries");
  changed = *v0;
  changed.value.fields.front().shape = "different";
  expect(prodigyPlanBPFMapConversion(*v0, changed, conversion, reason) == ProdigyBPFMapChange::refused,
         "a_same_size_type_change_is_not_reuse");
  auto padded = *v0;
  padded.key.fields.pop_back();
  changed = padded;
  ++changed.maxEntries;
  uint8_t key[] = {1, 2, 3, 4, 5, 6, 7, 8}, copied[sizeof(key)] = {};
  if (prodigyPlanBPFMapConversion(padded, changed, conversion, reason) == ProdigyBPFMapChange::convertible &&
      conversion.key.dstSize == sizeof(key))
    prodigyConvertBPFRecord(conversion.key, key, copied);
  expect(std::memcmp(key, copied, sizeof(key)) == 0, "identity_copy_preserves_implicit_key_padding");
  padded.type = changed.type = BPF_MAP_TYPE_ARRAY_OF_MAPS;
  expect(prodigyPlanBPFMapConversion(padded, changed, conversion, reason) == ProdigyBPFMapChange::refused,
         "map_ids_cannot_be_copied_as_inner_map_descriptors");

  // Object level: a private map converts; the same change to a shared map
  // is refused in phase 1.
  ProdigyRuntimeBPFObjectChange change;
  static constexpr const char *noneShared[] = {"unrelated"};
  static constexpr const char *flowsShared[] = {"fixture_flows"};
  expect(prodigyClassifyRuntimeBPFObjectChange(generations[0], generations[1], noneShared, change, reason) && change.convertsState,
         "an_object_whose_private_map_changes_converts_its_state");
  expect(!prodigyClassifyRuntimeBPFObjectChange(generations[0], generations[1], flowsShared, change, reason) &&
             reason.find("shared map fixture_flows") != std::string::npos,
         "a_shared_map_layout_change_is_refused_in_phase_one");
  expect(prodigyClassifyRuntimeBPFObjectChange(generations[0], generations[0], flowsShared, change, reason) && !change.convertsState,
         "an_unchanged_shared_map_is_reused");
  std::vector<ProdigyBPFMapLayout> withoutConfig;
  for (const auto& layout : generations[0])
    if (layout.name != "fixture_config") withoutConfig.push_back(layout);
  expect(prodigyClassifyRuntimeBPFObjectChange(withoutConfig, generations[0], noneShared, change, reason) &&
             std::any_of(change.maps.begin(), change.maps.end(), [](const auto& map) { return map.name == "fixture_config" && map.added; }),
         "a_new_map_starts_empty");
  std::printf("failures=%u\n", failures);
  return failures == 0 ? 0 : 1;
}
