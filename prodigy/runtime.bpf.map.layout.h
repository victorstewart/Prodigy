#pragma once

#include <bpf/bpf.h>
#include <bpf/btf.h>
#include <bpf/libbpf.h>

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <vector>

// A live runtime BPF upgrade must carry each retained map's contents into
// the successor's map. This file reads both objects' maps from their BTF,
// without loading them, and derives one generic conversion per map:
//
//   - fields are matched by name (nested structs flatten to "outer.inner");
//   - a field whose type and size agree is copied;
//   - an integer that grows is widened, sign-extended when it was signed;
//   - a new field is zero, or the default its declaration names with
//     __attribute__((btf_decl_tag("prodigy.default=N")));
//   - a removed field is dropped;
//   - a larger max_entries is accepted;
//   - anything else (a shrunk or retyped field, a different map type or
//     flags, a smaller max_entries, a map without BTF that changed size) is a
//     named refusal. A semantic change needs a hand-written converter.

struct ProdigyBPFField {
  enum class Kind : uint8_t { unsignedInteger, signedInteger, opaque };
  std::string name;
  uint32_t offset = 0, size = 0;
  Kind kind = Kind::opaque;
  bool hasDefault = false;
  uint64_t defaultValue = 0;
  std::string shape; // structural identity of fields copied as one unit
};

struct ProdigyBPFRecordLayout {
  uint32_t size = 0;
  bool described = false; // false: no BTF, only the size is known
  std::vector<ProdigyBPFField> fields;
};

struct ProdigyBPFMapLayout {
  std::string name;
  uint32_t type = 0, keySize = 0, valueSize = 0, maxEntries = 0, flags = 0;
  ProdigyBPFRecordLayout key, value;
  uint64_t extra = 0;
};

namespace ProdigyBPFLayoutDetail {

inline const char *fieldKindName(ProdigyBPFField::Kind kind)
{
  switch (kind)
  {
    case ProdigyBPFField::Kind::unsignedInteger: return "unsigned integer";
    case ProdigyBPFField::Kind::signedInteger: return "signed integer";
    case ProdigyBPFField::Kind::opaque: return "opaque";
  }
  return "?";
}

// Declared defaults: decl tags "prodigy.default=N" on struct members.
using Defaults = std::map<std::pair<uint32_t, int32_t>, uint64_t>;

inline Defaults collectDefaults(const struct btf *btf)
{
  Defaults defaults;
  const uint32_t count = btf__type_cnt(btf);
  for (uint32_t id = 1; id < count; ++id)
  {
    const struct btf_type *type = btf__type_by_id(btf, id);
    if (!type || !btf_is_decl_tag(type)) continue;
    const char *tag = btf__name_by_offset(btf, type->name_off);
    constexpr const char prefix[] = "prodigy.default=";
    if (!tag || std::strncmp(tag, prefix, sizeof(prefix) - 1) != 0) continue;
    defaults[{type->type, btf_decl_tag(type)->component_idx}] = std::strtoull(tag + sizeof(prefix) - 1, nullptr, 0);
  }
  return defaults;
}

inline bool flatten(const struct btf *btf, const Defaults& defaults, uint32_t typeID, const std::string& name,
                    uint32_t offset, ProdigyBPFRecordLayout& record, std::string& failure, int depth = 0)
{
  if (depth > 16)
  {
    failure = "BTF nesting is too deep at " + name;
    return false;
  }
  const int resolvedID = btf__resolve_type(btf, typeID);
  const __s64 size = btf__resolve_size(btf, typeID);
  const struct btf_type *type = resolvedID > 0 ? btf__type_by_id(btf, uint32_t(resolvedID)) : nullptr;
  if (!type || size <= 0 || offset > record.size || uint64_t(size) > record.size - offset)
  {
    failure = "BTF type of " + (name.empty() ? std::string("record") : name) + " cannot be resolved";
    return false;
  }
  ProdigyBPFField field;
  field.name = name;
  field.offset = offset;
  field.size = uint32_t(size);
  if (btf_is_int(type))
  {
    if (btf_int_offset(type) || btf_int_bits(type) != size * 8)
    {
      failure = "partial-width integer at " + name;
      return false;
    }
    field.shape = std::to_string(btf_int_encoding(type));
    field.kind = (btf_int_encoding(type) & BTF_INT_SIGNED) ? ProdigyBPFField::Kind::signedInteger
                                                            : ProdigyBPFField::Kind::unsignedInteger;
    record.fields.push_back(field);
    return true;
  }
  if (btf_is_enum(type) || btf_is_enum64(type))
  {
    field.shape = "enum";
    for (uint16_t i = 0; i < btf_vlen(type); ++i)
    {
      const uint32_t off = btf_is_enum(type) ? btf_enum(type)[i].name_off : btf_enum64(type)[i].name_off;
      const uint64_t value = btf_is_enum(type) ? uint64_t(btf_enum(type)[i].val) : btf_enum64_value(btf_enum64(type) + i);
      const char *label = btf__name_by_offset(btf, off);
      if (!label)
      {
        failure = "invalid enum label at " + name;
        return false;
      }
      field.shape += ":" + std::string(label) + "=" + std::to_string(value);
    }
    record.fields.push_back(field);
    return true;
  }
  if (btf_is_struct(type) || btf_is_union(type) || btf_is_array(type))
  {
    // A union has overlapping members. Compare its full shape but copy it
    // once. An array likewise needs its element type, not just byte count.
    ProdigyBPFRecordLayout nested;
    nested.size = record.size;
    auto& children = btf_is_struct(type) ? record : nested;
    if (btf_is_array(type))
    {
      field.shape = "array" + std::to_string(btf_array(type)->nelems);
      if (!flatten(btf, defaults, btf_array(type)->type, "", offset, nested, failure, depth + 1)) return false;
    }
    else field.shape = "union";
    const struct btf_member *member = btf_members(type);
    for (uint16_t index = 0; index < btf_vlen(type); ++index, ++member)
    {
      if (btf_member_bitfield_size(type, index) != 0 || btf_member_bit_offset(type, index) % 8 != 0)
      {
        failure = "bitfield members are not converted generically: " + name;
        return false;
      }
      const char *memberName = btf__name_by_offset(btf, member->name_off);
      std::string child = name;
      if (memberName && memberName[0])
      {
        if (!child.empty()) child += ".";
        child += memberName;
      }
      else child += "#" + std::to_string(index);
      const size_t before = children.fields.size();
      if (!flatten(btf, defaults, member->type, child, offset + btf_member_bit_offset(type, index) / 8, children, failure, depth + 1))
      {
        return false;
      }
      auto found = defaults.find({uint32_t(resolvedID), int32_t(index)});
      if (found != defaults.end() && children.fields.size() == before + 1)
      {
        children.fields.back().hasDefault = true;
        children.fields.back().defaultValue = found->second;
      }
    }
    if (btf_is_struct(type)) return true;
    for (const auto& part : nested.fields)
    {
      field.shape += ":" + part.name + "/" + std::to_string(part.offset - offset) + "/" + std::to_string(part.size) +
                     "/" + std::to_string(part.shape.size()) + "/" + part.shape;
    }
    record.fields.push_back(std::move(field));
    return true;
  }
  failure = "unsupported map field type at " + name;
  return false;
}

inline bool describe(const struct btf *btf, const Defaults& defaults, uint32_t typeID, uint32_t size,
                     ProdigyBPFRecordLayout& record, std::string& failure)
{
  record = {};
  record.size = size;
  if (!btf || typeID == 0) return true;
  record.described = true;
  return flatten(btf, defaults, typeID, "", 0, record, failure);
}

} // namespace ProdigyBPFLayoutDetail

inline bool prodigyDescribeBPFObjectMaps(struct bpf_object *object, std::vector<ProdigyBPFMapLayout>& layouts, std::string& failure)
{
  layouts.clear();
  const struct btf *btf = bpf_object__btf(object);
  const auto defaults = btf ? ProdigyBPFLayoutDetail::collectDefaults(btf) : ProdigyBPFLayoutDetail::Defaults {};
  struct bpf_map *map = nullptr;
  bpf_object__for_each_map(map, object)
  {
    if (bpf_map__is_internal(map)) continue; // global data belongs to the object generation
    ProdigyBPFMapLayout layout;
    layout.name = bpf_map__name(map);
    layout.type = uint32_t(bpf_map__type(map));
    layout.keySize = bpf_map__key_size(map);
    layout.valueSize = bpf_map__value_size(map);
    layout.maxEntries = bpf_map__max_entries(map);
    layout.flags = bpf_map__map_flags(map);
    layout.extra = bpf_map__map_extra(map);
    std::string reason;
    if (!ProdigyBPFLayoutDetail::describe(btf, defaults, bpf_map__btf_key_type_id(map), layout.keySize, layout.key, reason) ||
        !ProdigyBPFLayoutDetail::describe(btf, defaults, bpf_map__btf_value_type_id(map), layout.valueSize, layout.value, reason))
    {
      failure = "map " + layout.name + ": " + reason;
      return false;
    }
    layouts.push_back(std::move(layout));
  }
  return true;
}

// Reads every non-internal map an object declares, unloaded. No privilege is needed.
inline bool prodigyReadBPFObjectMapLayouts(const char *path, std::vector<ProdigyBPFMapLayout>& layouts, std::string& failure)
{
  layouts.clear();
  struct bpf_object *object = bpf_object__open_file(path, nullptr);
  if (!object || libbpf_get_error(object))
  {
    failure = std::string("cannot open BPF object ") + path;
    return false;
  }
  const bool ok = prodigyDescribeBPFObjectMaps(object, layouts, failure);
  bpf_object__close(object);
  return ok;
}

// One step of a record conversion. A copy moves srcSize bytes to a dstSize
// field (dstSize >= srcSize), sign-extending when signedWiden.
struct ProdigyBPFRecordConversion {
  struct Copy {
    uint32_t srcOffset = 0, dstOffset = 0, srcSize = 0, dstSize = 0;
    bool signedWiden = false;
  };
  struct Default {
    uint32_t offset = 0, size = 0;
    uint64_t value = 0;
  };
  uint32_t srcSize = 0, dstSize = 0;
  std::vector<Copy> copies;
  std::vector<Default> defaults;
  bool identity = false;
};

inline bool prodigyPlanBPFRecordConversion(const ProdigyBPFRecordLayout& from, const ProdigyBPFRecordLayout& to,
                                           const char *what, ProdigyBPFRecordConversion& conversion, std::string& reason)
{
  conversion = {};
  conversion.srcSize = from.size;
  conversion.dstSize = to.size;
  if (from.described != to.described)
  {
    reason = std::string(what) + " BTF is missing on one side";
    return false;
  }
  if (!from.described)
  {
    if (from.size != to.size)
    {
      reason = std::string(what) + " without BTF changed size from " + std::to_string(from.size) + " to " + std::to_string(to.size);
      return false;
    }
    conversion.identity = true;
    conversion.copies.push_back({0, 0, from.size, to.size, false});
    return true;
  }
  if (from.fields.empty() || to.fields.empty())
  {
    reason = std::string(what) + " has no described fields";
    return false;
  }
  bool identity = from.size == to.size && from.fields.size() == to.fields.size();
  for (size_t index = 0; index < to.fields.size(); ++index)
  {
    const ProdigyBPFField& field = to.fields[index];
    const auto source = std::find_if(from.fields.begin(), from.fields.end(),
                                     [&](const ProdigyBPFField& candidate) { return candidate.name == field.name; });
    if (source == from.fields.end())
    {
      identity = false;
      if (field.hasDefault)
      {
        if (field.kind == ProdigyBPFField::Kind::opaque || field.size > 8)
        {
          reason = std::string(what) + " field " + field.name + " declares a default but is not an integer";
          return false;
        }
        conversion.defaults.push_back({field.offset, field.size, field.defaultValue});
      }
      continue; // the destination record starts zeroed
    }
    if (source->shape != field.shape)
    {
      reason = std::string(what) + " field " + field.name + " changed type";
      return false;
    }
    identity = identity && source->offset == field.offset && source->size == field.size && source->kind == field.kind &&
               source->name == from.fields[index].name;
    const bool integers = source->kind != ProdigyBPFField::Kind::opaque && field.kind != ProdigyBPFField::Kind::opaque;
    if (source->kind == field.kind && source->size == field.size)
    {
      conversion.copies.push_back({source->offset, field.offset, source->size, field.size, false});
    }
    else if (integers && source->kind == field.kind && field.size > source->size && field.size <= 8)
    {
      conversion.copies.push_back({source->offset, field.offset, source->size, field.size,
                                   source->kind == ProdigyBPFField::Kind::signedInteger});
    }
    else
    {
      reason = std::string(what) + " field " + field.name + " changed from " + ProdigyBPFLayoutDetail::fieldKindName(source->kind) +
               " of " + std::to_string(source->size) + " bytes to " + ProdigyBPFLayoutDetail::fieldKindName(field.kind) + " of " +
               std::to_string(field.size) + " bytes";
      return false;
    }
  }
  conversion.identity = identity;
  return true;
}

enum class ProdigyBPFMapChange : uint8_t { identical, convertible, refused };

struct ProdigyBPFMapConversion {
  ProdigyBPFMapChange change = ProdigyBPFMapChange::refused;
  ProdigyBPFRecordConversion key, value;
};

inline ProdigyBPFMapChange prodigyPlanBPFMapConversion(const ProdigyBPFMapLayout& from, const ProdigyBPFMapLayout& to,
                                                       ProdigyBPFMapConversion& conversion, std::string& reason)
{
  conversion = {};
  auto refuse = [&](std::string why) {
    reason = "map " + to.name + ": " + why;
    return conversion.change = ProdigyBPFMapChange::refused;
  };
  if (from.extra != to.extra) return refuse("map_extra changed");
  if (from.key.size != from.keySize || to.key.size != to.keySize ||
      from.value.size != from.valueSize || to.value.size != to.valueSize) return refuse("inconsistent record sizes");
  if (from.type != to.type) return refuse("map type changed");
  if (from.flags != to.flags) return refuse("map flags changed");
  if (to.maxEntries < from.maxEntries)
  {
    return refuse("max_entries shrank from " + std::to_string(from.maxEntries) + " to " + std::to_string(to.maxEntries));
  }
  std::string why;
  if (!prodigyPlanBPFRecordConversion(from.key, to.key, "key", conversion.key, why) ||
      !prodigyPlanBPFRecordConversion(from.value, to.value, "value", conversion.value, why))
  {
    return refuse(why);
  }
  // Keys are byte identities, including implicit padding. A conversion
  // could otherwise collapse multiple live entries onto a single key.
  if (!conversion.key.identity) return refuse("key layout changed");
  const bool identical = conversion.value.identity && from.maxEntries == to.maxEntries;
  if (!identical && from.type != BPF_MAP_TYPE_HASH && from.type != BPF_MAP_TYPE_ARRAY &&
      from.type != BPF_MAP_TYPE_PERCPU_HASH && from.type != BPF_MAP_TYPE_PERCPU_ARRAY)
    return refuse("map type requires a dedicated converter");
  return conversion.change = identical ? ProdigyBPFMapChange::identical : ProdigyBPFMapChange::convertible;
}

// Converts one record. dst must hold conversion.dstSize bytes.
inline void prodigyConvertBPFRecord(const ProdigyBPFRecordConversion& conversion, const uint8_t *src, uint8_t *dst)
{
  if (conversion.identity)
  {
    std::memcpy(dst, src, conversion.dstSize);
    return;
  }
  std::memset(dst, 0, conversion.dstSize);
  for (const auto& value : conversion.defaults)
  {
    std::memcpy(dst + value.offset, &value.value, value.size); // little-endian hosts
  }
  for (const auto& copy : conversion.copies)
  {
    std::memcpy(dst + copy.dstOffset, src + copy.srcOffset, copy.srcSize);
    if (copy.signedWiden && copy.dstSize > copy.srcSize && (src[copy.srcOffset + copy.srcSize - 1] & 0x80))
    {
      std::memset(dst + copy.dstOffset + copy.srcSize, 0xff, copy.dstSize - copy.srcSize);
    }
  }
}

// Maps one machine's hooks share through bpffs pins. Every program that uses
// one must change in the same instant for a new layout to be safe, which no
// single compare-and-swap gives, so (phase 1) their layout must not change.
inline constexpr const char *prodigyRuntimeBPFSharedMaps[] = {
  "white_replies", "wh_targets", "wh_flows", "wh_pending", "ct_tcp_flows",
};

// A userspace-owned map can be re-snapshotted after the old process
// exits. Program-writable state needs a shared generation or writer fence.
inline bool prodigyRuntimeBPFCanStageConversion(const ProdigyBPFMapLayout& map)
{
  return (map.flags & BPF_F_RDONLY_PROG) && !(map.flags & (BPF_F_RDONLY | BPF_F_WRONLY));
}

struct ProdigyRuntimeBPFObjectChange {
  struct Map {
    std::string name;
    ProdigyBPFMapChange change = ProdigyBPFMapChange::identical;
    bool added = false; // a map the source object lacks starts empty
    ProdigyBPFMapConversion conversion;
  };
  std::vector<Map> maps;
  bool convertsState = false; // some retained map needs a conversion
};

// Classifies one object's change map by map. A map the target drops is
// released with its predecessor. New private maps start empty. False with a named reason when the change
// cannot be applied live.
template <size_t SharedCount>
inline bool prodigyClassifyRuntimeBPFObjectChange(const std::vector<ProdigyBPFMapLayout>& source,
                                                  const std::vector<ProdigyBPFMapLayout>& target,
                                                  const char *const (&shared)[SharedCount],
                                                  ProdigyRuntimeBPFObjectChange& change, std::string& reason)
{
  change = {};
  for (const ProdigyBPFMapLayout& to : target)
  {
    ProdigyRuntimeBPFObjectChange::Map map;
    map.name = to.name;
    const auto from = std::find_if(source.begin(), source.end(), [&](const ProdigyBPFMapLayout& candidate) { return candidate.name == to.name; });
    if (from == source.end())
    {
      map.added = true;
      map.change = ProdigyBPFMapChange::convertible;
      change.maps.push_back(std::move(map));
      continue;
    }
    std::string why;
    map.change = prodigyPlanBPFMapConversion(*from, to, map.conversion, why);
    if (map.change == ProdigyBPFMapChange::refused)
    {
      reason = why;
      return false;
    }
    const bool isShared = std::find_if(std::begin(shared), std::end(shared),
                                       [&](const char *name) { return to.name == name; }) != std::end(shared);
    if (isShared && map.change != ProdigyBPFMapChange::identical)
    {
      reason = "shared map " + to.name + " changed layout; every hook sharing it would need to change at once";
      return false;
    }
    // Read-only data (.rodata) and per-object sections are rebuilt with the
    // program; only a real map carries state across.
    if (map.change == ProdigyBPFMapChange::convertible && to.name.find('.') == std::string::npos) change.convertsState = true;
    change.maps.push_back(std::move(map));
  }
  return true;
}

// The layout of a live map, from the kernel's copy of its BTF. After an exec
// the predecessor's object file is gone; its maps still describe themselves.
inline bool prodigyReadKernelBPFMapLayout(int mapFD, ProdigyBPFMapLayout& layout, std::string& failure)
{
  layout = {};
  struct bpf_map_info info = {};
  __u32 length = sizeof(info);
  if (mapFD < 0 || bpf_map_get_info_by_fd(mapFD, &info, &length) != 0)
  {
    failure = "cannot read a live map's info";
    return false;
  }
  layout.name = info.name;
  layout.type = info.type;
  layout.keySize = info.key_size;
  layout.valueSize = info.value_size;
  layout.maxEntries = info.max_entries;
  layout.flags = info.map_flags;
  layout.extra = info.map_extra;
  if (layout.name.find('.') != std::string::npos) return true; // libbpf global data
  struct btf *btf = info.btf_id ? btf__load_from_kernel_by_id(info.btf_id) : nullptr;
  if (info.btf_id && (!btf || libbpf_get_error(btf)))
  {
    failure = "cannot load the BTF of live map " + layout.name;
    return false;
  }
  std::string reason;
  const ProdigyBPFLayoutDetail::Defaults none;
  const bool described = ProdigyBPFLayoutDetail::describe(btf, none, info.btf_key_type_id, layout.keySize, layout.key, reason) &&
                         ProdigyBPFLayoutDetail::describe(btf, none, info.btf_value_type_id, layout.valueSize, layout.value, reason);
  if (btf) btf__free(btf);
  if (!described) failure = "live map " + layout.name + ": " + reason;
  return described;
}
