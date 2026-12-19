// Map layouts for prodigy_runtime_bpf_map_layout_unit. LAYOUT_VARIANT picks
// one generation of the same maps:
//   0  the source;
//   1  an added field with a declared default, a widened signed and unsigned
//      counter, a removed field, a nested field kept, and a raised max_entries;
//   2  a shrunk field (refused);
//   3  a changed map type (refused).
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#ifndef LAYOUT_VARIANT
#define LAYOUT_VARIANT 0
#endif

struct fixture_key {
  __u32 address;
  __u16 port;
  __u16 pad;
};

struct fixture_inner {
  __u32 ring;
  __u32 generation;
};

struct fixture_flow {
#if LAYOUT_VARIANT == 1
  __u64 packets;
  __s64 delta;
  struct fixture_inner owner;
  __u32 weight __attribute__((btf_decl_tag("prodigy.default=7")));
  __u32 fresh;
#elif LAYOUT_VARIANT == 2
  __u16 packets;
  __s32 delta;
  struct fixture_inner owner;
  __u32 retired;
#else
  __u32 packets;
  __s32 delta;
  struct fixture_inner owner;
  __u32 retired;
#endif
};

struct {
#if LAYOUT_VARIANT == 3
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
#else
  __uint(type, BPF_MAP_TYPE_HASH);
#endif
  __uint(map_flags, BPF_F_RDONLY_PROG);
  __type(key, struct fixture_key);
  __type(value, struct fixture_flow);
#if LAYOUT_VARIANT == 1
  __uint(max_entries, 2048);
#else
  __uint(max_entries, 1024);
#endif
} fixture_flows SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __type(key, __u32);
  __type(value, __u64);
  __uint(max_entries, 1);
} fixture_config SEC(".maps");

SEC("tc")
int fixture_program(struct __sk_buff *skb)
{
  struct fixture_key key = {.address = skb->mark};
  struct fixture_flow *flow = bpf_map_lookup_elem(&fixture_flows, &key);
  __u32 zero = 0;
  __u64 *config = bpf_map_lookup_elem(&fixture_config, &zero);
  return (flow && config) ? 1 : 0;
}

char LICENSE[] SEC("license") = "GPL";
