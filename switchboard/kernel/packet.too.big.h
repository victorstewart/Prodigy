#pragma once

#include <linux/icmpv6.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>

#include <switchboard/common/constants.h>
#include <switchboard/kernel/csum.h>

// A routable path whose encapsulation leaves less room than the sender's route
// claimed refuses the packet. It answers with what a router on that path would:
// ICMPv6 Packet Too Big, or ICMP Fragmentation Needed for an IPv4 packet that
// forbids fragmentation. The reply comes from the address the sender named, so
// a client behind a stateful firewall relates it to its flow, and it quotes as
// much of the refused packet as the minimum MTU allows. TCP then lowers its MSS
// and a datagram sender learns the path MTU, instead of resending forever into
// a silent drop.
// linux/icmp.h drags in userspace socket headers a BPF target cannot build.
#define SWITCHBOARD_ICMP_DEST_UNREACH 3
#define SWITCHBOARD_ICMP_FRAG_NEEDED 4
#define SWITCHBOARD_TOO_BIG_IPV6_QUOTE_BYTES 1232u // 1280-byte IPv6 minimum MTU less IPv6 and ICMPv6 headers
#define SWITCHBOARD_TOO_BIG_IPV4_QUOTE_BYTES 548u  // 576-byte IPv4 minimum datagram less IPv4 and ICMP headers
#define SWITCHBOARD_TOO_BIG_IPV6_ADDED_BYTES 48u   // IPv6 and ICMPv6 headers
#define SWITCHBOARD_TOO_BIG_IPV4_ADDED_BYTES 28u   // IPv4 and ICMP headers
#define SWITCHBOARD_TOO_BIG_IPV6_FRAME_BYTES (ETH_HLEN + SWITCHBOARD_TOO_BIG_IPV6_ADDED_BYTES + SWITCHBOARD_TOO_BIG_IPV6_QUOTE_BYTES)
#define SWITCHBOARD_TOO_BIG_IPV4_FRAME_BYTES (ETH_HLEN + SWITCHBOARD_TOO_BIG_IPV4_ADDED_BYTES + SWITCHBOARD_TOO_BIG_IPV4_QUOTE_BYTES)

// Per program object, per CPU: packets a routable path refused for exceeding
// its packet budget, how many of them were answered with Packet Too Big or
// Fragmentation Needed, and how many the reply rate limit suppressed. The
// rest are refusals that could not be answered (IPv4 without DF, an unusable
// source, or a failed rewrite).
enum {
  SWITCHBOARD_MTU_REFUSED = 0,
  SWITCHBOARD_MTU_TOO_BIG_SENT = 1,
  SWITCHBOARD_MTU_TOO_BIG_SUPPRESSED = 2,
  SWITCHBOARD_MTU_COUNTER_COUNT = 3,
};

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, SWITCHBOARD_MTU_COUNTER_COUNT);
  __type(key, __u32);
  __type(value, __u64);
} sb_mtu_drop SEC(".maps");

__attribute__((__always_inline__)) static inline void switchboardCountMTU(__u32 counter)
{
  __u64 *value = bpf_map_lookup_elem(&sb_mtu_drop, &counter);
  if (value != NULL)
  {
    *value += 1;
  }
}

// Replies are rate limited per CPU, as a router limits the ICMP errors it
// originates (RFC 4443 2.4(f)): a token bucket of SWITCHBOARD_TOO_BIG_BURST
// replies refilled at one per SWITCHBOARD_TOO_BIG_REFILL_NS. A refusal
// without a token is dropped and counted as suppressed; its sender retries
// into the next token, so a flood cannot turn a machine into a reflector.
#define SWITCHBOARD_TOO_BIG_BURST 32u
#define SWITCHBOARD_TOO_BIG_REFILL_NS 1000000ull // 1000 replies per second per CPU

struct switchboard_too_big_bucket {
  __u64 refilledAtNs;
  __u32 tokens;
  __u32 padding;
};

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct switchboard_too_big_bucket);
} sb_ptb_bucket SEC(".maps");

__attribute__((__always_inline__)) static inline bool switchboardTooBigTakeToken(void)
{
  __u32 zero = 0;
  struct switchboard_too_big_bucket *bucket = bpf_map_lookup_elem(&sb_ptb_bucket, &zero);
  if (bucket == NULL)
  {
    return false;
  }
  __u64 now = bpf_ktime_get_ns();
  __u64 elapsed = now > bucket->refilledAtNs ? now - bucket->refilledAtNs : 0;
  __u64 refill = elapsed / SWITCHBOARD_TOO_BIG_REFILL_NS;
  if (refill > 0)
  {
    __u64 tokens = (__u64)bucket->tokens + refill;
    bucket->tokens = tokens > SWITCHBOARD_TOO_BIG_BURST ? SWITCHBOARD_TOO_BIG_BURST : (__u32)tokens;
    bucket->refilledAtNs = tokens > SWITCHBOARD_TOO_BIG_BURST ? now : bucket->refilledAtNs + refill * SWITCHBOARD_TOO_BIG_REFILL_NS;
  }
  if (bucket->tokens == 0)
  {
    switchboardCountMTU(SWITCHBOARD_MTU_TOO_BIG_SUPPRESSED);
    return false;
  }
  bucket->tokens -= 1;
  return true;
}

struct switchboard_too_big_ipv6_pseudo_header {
  __u8 saddr[16];
  __u8 daddr[16];
  __be32 length;
  __be32 nexthdr;
};

// Never answer a source that cannot be a unicast sender.
__attribute__((__always_inline__)) static inline bool switchboardTooBigSourceUsableIPv6(const __u8 saddr[16])
{
  if (saddr[0] == 0xff)
  {
    return false;
  }
  __u8 any = 0;
#pragma unroll
  for (int index = 0; index < 16; index += 1)
  {
    any |= saddr[index];
  }
  return any != 0;
}

__attribute__((__always_inline__)) static inline bool switchboardTooBigSourceUsableIPv4(__be32 saddr)
{
  __u32 host = bpf_ntohl(saddr);
  return host != 0 && (host >> 28) != 0xe && host != 0xffffffffu && (host >> 24) != 0x7f;
}

__attribute__((__always_inline__)) static inline __u32 switchboardTooBigFold(__u64 sum)
{
  sum = (sum & 0xffffffffu) + (sum >> 32);
  sum = (sum & 0xffffu) + (sum >> 16);
  sum = (sum & 0xffffu) + (sum >> 16);
  sum = (sum & 0xffffu) + (sum >> 16);
  return (__u32)sum;
}

// A CHECKSUM_PARTIAL skb still owes its transport checksum: whatever later
// transmits it fills the field by summing from the transport header to the end
// of the packet. After the rewrite that range is the quoted transport header
// and payload, so the late fill would change quoted bytes the ICMP checksum
// already covers. Give the quoted field the one value that fill reproduces:
// v = ~(a + v) in ones' complement, so v = ~a / 2 (mod 0xffff), where a is the
// folded sum of the range with the field zeroed. A packet with no pending
// checksum is unaffected, and no receiver validates a quoted transport
// checksum. 0x0000 and 0xffff are the same ones' complement value, so the
// kernel's substitution of 0xffff for a zero fill changes no checksum either.
__attribute__((__always_inline__)) static inline __u16 switchboardTooBigQuotedChecksumFixedPoint(__u32 foldedRangeSum)
{
  __u64 complement = 0xffffu - (__u64)(foldedRangeSum & 0xffffu);
  return (__u16)((complement * 0x8000u) % 0xffffu);
}

// The quoted transport header starts at quoteTransport; its checksum field is
// zeroed, the range summed, and the fixed point written. Returns the folded sum
// of the range with that field in place.
__attribute__((__always_inline__)) static inline bool switchboardTooBigSettleQuotedChecksum(__u16 *field, __u32 rangeSum, __u32 *settledSum)
{
  __u16 fixed = switchboardTooBigQuotedChecksumFixedPoint(switchboardTooBigFold(rangeSum));
  *field = fixed;
  *settledSum = switchboardTooBigFold((__u64)rangeSum + fixed);
  return true;
}

// Rewrites a refused IPv6 TCP or UDP frame (Ethernet at offset 0) in place into
// ICMPv6 Packet Too Big addressed to its sender, with the two Ethernet
// addresses exchanged. On false the skb may be partly rewritten and must be
// dropped.
__attribute__((__always_inline__)) static inline bool switchboardRewriteSKBAsTooBigIPv6(struct __sk_buff *skb, __u32 mtu)
{
  struct ethhdr originalEth = {};
  struct ipv6hdr original = {};
  if (skb->len < SWITCHBOARD_TOO_BIG_IPV6_FRAME_BYTES - SWITCHBOARD_TOO_BIG_IPV6_ADDED_BYTES ||
      bpf_skb_load_bytes(skb, 0, &originalEth, sizeof(originalEth)) != 0 ||
      bpf_skb_load_bytes(skb, ETH_HLEN, &original, sizeof(original)) != 0 ||
      (original.version != 6) ||
      (original.nexthdr != IPPROTO_TCP && original.nexthdr != IPPROTO_UDP) ||
      switchboardTooBigSourceUsableIPv6(original.saddr.s6_addr) == false)
  {
    return false;
  }

  // Trimming first resets GSO state and drops CHECKSUM_COMPLETE, so the grown
  // packet is one plain datagram whose checksums are computed below.
  if (bpf_skb_change_tail(skb, ETH_HLEN + SWITCHBOARD_TOO_BIG_IPV6_QUOTE_BYTES, 0) != 0 ||
      bpf_skb_adjust_room(skb, SWITCHBOARD_TOO_BIG_IPV6_ADDED_BYTES, BPF_ADJ_ROOM_MAC, 0) != 0 ||
      bpf_skb_pull_data(skb, SWITCHBOARD_TOO_BIG_IPV6_FRAME_BYTES) != 0)
  {
    return false;
  }
  bpf_csum_level(skb, BPF_CSUM_LEVEL_RESET);

  void *data = (void *)(long)skb->data;
  void *data_end = (void *)(long)skb->data_end;
  if (data + SWITCHBOARD_TOO_BIG_IPV6_FRAME_BYTES > data_end)
  {
    return false;
  }

  struct ethhdr *eth = data;
  bpf_memcpy(eth->h_dest, originalEth.h_source, ETH_ALEN);
  bpf_memcpy(eth->h_source, originalEth.h_dest, ETH_ALEN);
  eth->h_proto = BE_ETH_P_IPV6;

  struct ipv6hdr *ip6h = (struct ipv6hdr *)(eth + 1);
  *(__be32 *)ip6h = bpf_htonl(0x60000000u);
  ip6h->payload_len = bpf_htons(8u + SWITCHBOARD_TOO_BIG_IPV6_QUOTE_BYTES);
  ip6h->nexthdr = IPPROTO_ICMPV6;
  ip6h->hop_limit = 64;
  bpf_memcpy(ip6h->saddr.s6_addr, original.daddr.s6_addr, 16);
  bpf_memcpy(ip6h->daddr.s6_addr, original.saddr.s6_addr, 16);

  __u8 *icmp = (__u8 *)(ip6h + 1);
  icmp[0] = ICMPV6_PKT_TOOBIG;
  icmp[1] = 0;
  *(__u16 *)(icmp + 2) = 0;
  *(__be32 *)(icmp + 4) = bpf_htonl(mtu);

  // The quote begins with the refused packet's 40-byte IPv6 header.
  __u8 *quote = icmp + 8;
  __u8 *transport = quote + sizeof(struct ipv6hdr);
  __u16 *field = original.nexthdr == IPPROTO_TCP ? (__u16 *)(transport + 16) : (__u16 *)(transport + 6);
  *field = 0;
  // 1192 transport bytes: 512 + 512 + 168.
  __s64 range = bpf_csum_diff(NULL, 0, (__be32 *)transport, 512, 0);
  if (range < 0) return false;
  range = bpf_csum_diff(NULL, 0, (__be32 *)(transport + 512), 512, (__wsum)range);
  if (range < 0) return false;
  range = bpf_csum_diff(NULL, 0, (__be32 *)(transport + 1024), 168, (__wsum)range);
  if (range < 0) return false;
  __u32 settled = 0;
  switchboardTooBigSettleQuotedChecksum(field, (__u32)range, &settled);

  struct switchboard_too_big_ipv6_pseudo_header pseudo = {};
  bpf_memcpy(pseudo.saddr, ip6h->saddr.s6_addr, 16);
  bpf_memcpy(pseudo.daddr, ip6h->daddr.s6_addr, 16);
  pseudo.length = bpf_htonl(8u + SWITCHBOARD_TOO_BIG_IPV6_QUOTE_BYTES);
  pseudo.nexthdr = bpf_htonl(IPPROTO_ICMPV6);
  __s64 sum = bpf_csum_diff(NULL, 0, (__be32 *)&pseudo, sizeof(pseudo), 0);
  if (sum < 0) return false;
  // ICMPv6 header and the quoted IPv6 header: 48 bytes.
  sum = bpf_csum_diff(NULL, 0, (__be32 *)icmp, 48, (__wsum)sum);
  if (sum < 0) return false;
  __u16 checksum = (__u16)~switchboardTooBigFold((__u64)(__u32)sum + settled);
  *(__u16 *)(icmp + 2) = checksum;
  return true;
}

// The IPv4 form: ICMP Destination Unreachable, Fragmentation Needed. Only a
// packet that forbids fragmentation is answered; Switchboard cannot fragment
// one that allows it.
__attribute__((__always_inline__)) static inline bool switchboardRewriteSKBAsTooBigIPv4(struct __sk_buff *skb, __u32 mtu)
{
  struct ethhdr originalEth = {};
  struct iphdr original = {};
  if (skb->len < SWITCHBOARD_TOO_BIG_IPV4_FRAME_BYTES - SWITCHBOARD_TOO_BIG_IPV4_ADDED_BYTES ||
      bpf_skb_load_bytes(skb, 0, &originalEth, sizeof(originalEth)) != 0 ||
      bpf_skb_load_bytes(skb, ETH_HLEN, &original, sizeof(original)) != 0 ||
      original.version != 4 || original.ihl != 5 ||
      (original.frag_off & bpf_htons(0x4000)) == 0 || (original.frag_off & bpf_htons(0x3fff)) != 0 ||
      (original.protocol != IPPROTO_TCP && original.protocol != IPPROTO_UDP) ||
      switchboardTooBigSourceUsableIPv4(original.saddr) == false)
  {
    return false;
  }

  if (bpf_skb_change_tail(skb, ETH_HLEN + SWITCHBOARD_TOO_BIG_IPV4_QUOTE_BYTES, 0) != 0 ||
      bpf_skb_adjust_room(skb, SWITCHBOARD_TOO_BIG_IPV4_ADDED_BYTES, BPF_ADJ_ROOM_MAC, 0) != 0 ||
      bpf_skb_pull_data(skb, SWITCHBOARD_TOO_BIG_IPV4_FRAME_BYTES) != 0)
  {
    return false;
  }
  bpf_csum_level(skb, BPF_CSUM_LEVEL_RESET);

  void *data = (void *)(long)skb->data;
  void *data_end = (void *)(long)skb->data_end;
  if (data + SWITCHBOARD_TOO_BIG_IPV4_FRAME_BYTES > data_end)
  {
    return false;
  }

  struct ethhdr *eth = data;
  bpf_memcpy(eth->h_dest, originalEth.h_source, ETH_ALEN);
  bpf_memcpy(eth->h_source, originalEth.h_dest, ETH_ALEN);
  eth->h_proto = BE_ETH_P_IP;

  struct iphdr *iph = (struct iphdr *)(eth + 1);
  bpf_memset(iph, 0, sizeof(*iph));
  iph->version = 4;
  iph->ihl = 5;
  iph->tot_len = bpf_htons(SWITCHBOARD_TOO_BIG_IPV4_ADDED_BYTES + SWITCHBOARD_TOO_BIG_IPV4_QUOTE_BYTES);
  iph->ttl = 64;
  iph->protocol = IPPROTO_ICMP;
  iph->saddr = original.daddr;
  iph->daddr = original.saddr;
  __s64 header = bpf_csum_diff(NULL, 0, (__be32 *)iph, sizeof(*iph), 0);
  if (header < 0) return false;
  iph->check = (__u16)~switchboardTooBigFold((__u64)(__u32)header);

  __u8 *icmp = (__u8 *)(iph + 1);
  icmp[0] = SWITCHBOARD_ICMP_DEST_UNREACH;
  icmp[1] = SWITCHBOARD_ICMP_FRAG_NEEDED;
  *(__u16 *)(icmp + 2) = 0;
  *(__u16 *)(icmp + 4) = 0;
  *(__be16 *)(icmp + 6) = bpf_htons((__u16)mtu);

  __u8 *quote = icmp + 8;
  __u8 *transport = quote + sizeof(struct iphdr);
  __u16 *field = original.protocol == IPPROTO_TCP ? (__u16 *)(transport + 16) : (__u16 *)(transport + 6);
  *field = 0;
  // 528 transport bytes: 512 + 16.
  __s64 range = bpf_csum_diff(NULL, 0, (__be32 *)transport, 512, 0);
  if (range < 0) return false;
  range = bpf_csum_diff(NULL, 0, (__be32 *)(transport + 512), 16, (__wsum)range);
  if (range < 0) return false;
  __u32 settled = 0;
  switchboardTooBigSettleQuotedChecksum(field, (__u32)range, &settled);

  // ICMP header and the quoted IPv4 header: 28 bytes.
  __s64 sum = bpf_csum_diff(NULL, 0, (__be32 *)icmp, 28, 0);
  if (sum < 0) return false;
  __u16 checksum = (__u16)~switchboardTooBigFold((__u64)(__u32)sum + settled);
  *(__u16 *)(icmp + 2) = checksum;
  return true;
}

enum {
  // Hand the reply to this machine's own stack, which delivers it to a local
  // socket or forwards it back toward a remote sender.
  SWITCHBOARD_TOO_BIG_TO_LOCAL_STACK = 0,
  // Send the reply back out of the interface the refused packet arrived on.
  SWITCHBOARD_TOO_BIG_BACK_OUT = 1,
  // The caller's own budget already leaves room (container egress, whose
  // netkit MTU is sized for the underlay less the 40-byte overlay header).
  SWITCHBOARD_TOO_BIG_UNCHECKED = 2,
};

// Refuses an over-budget TC packet: counts it and, when the sender can be
// told, rewrites it into the reply and redirects it as delivery requests.
// Returns the TC verdict.
__attribute__((__always_inline__)) static inline int switchboardRefuseOversizedSKB(struct __sk_buff *skb, bool isIPv6, __u32 mtu, int delivery)
{
  switchboardCountMTU(SWITCHBOARD_MTU_REFUSED);
  if (switchboardTooBigTakeToken() == false)
  {
    return TC_ACT_SHOT;
  }
  bool rewritten = isIPv6 ? switchboardRewriteSKBAsTooBigIPv6(skb, mtu) : switchboardRewriteSKBAsTooBigIPv4(skb, mtu);
  if (rewritten == false)
  {
    return TC_ACT_SHOT;
  }
  switchboardCountMTU(SWITCHBOARD_MTU_TOO_BIG_SENT);
  skb->mark = 0;
  return bpf_redirect(skb->ifindex, delivery == SWITCHBOARD_TOO_BIG_TO_LOCAL_STACK ? BPF_F_INGRESS : 0);
}

// The XDP form for public ingress refused before it becomes an skb: the frame
// is rewritten in place and transmitted back out of the interface it arrived
// on. An XDP frame carries no checksum offload state, so the quote is left as
// received.
__attribute__((__always_inline__)) static inline int switchboardRefuseOversizedXDP(struct xdp_md *xdp, bool isIPv6, __u32 mtu)
{
  switchboardCountMTU(SWITCHBOARD_MTU_REFUSED);
  if (switchboardTooBigTakeToken() == false)
  {
    return XDP_DROP;
  }

  void *data = (void *)(long)xdp->data;
  void *data_end = (void *)(long)xdp->data_end;
  struct ethhdr *eth = data;
  if ((void *)(eth + 1) > data_end)
  {
    return XDP_DROP;
  }

  __u8 senderMAC[ETH_ALEN] = {};
  __u8 receiverMAC[ETH_ALEN] = {};
  bpf_memcpy(senderMAC, eth->h_source, ETH_ALEN);
  bpf_memcpy(receiverMAC, eth->h_dest, ETH_ALEN);
  __u32 frameBytes = (__u32)((long)data_end - (long)data);

  if (isIPv6)
  {
    struct ipv6hdr *original = (struct ipv6hdr *)(eth + 1);
    if ((void *)(original + 1) > data_end || original->version != 6 ||
        (original->nexthdr != IPPROTO_TCP && original->nexthdr != IPPROTO_UDP) ||
        switchboardTooBigSourceUsableIPv6(original->saddr.s6_addr) == false ||
        frameBytes < ETH_HLEN + SWITCHBOARD_TOO_BIG_IPV6_QUOTE_BYTES)
    {
      return XDP_DROP;
    }
    struct switchboard_too_big_ipv6_pseudo_header pseudo = {};
    bpf_memcpy(pseudo.saddr, original->daddr.s6_addr, 16);
    bpf_memcpy(pseudo.daddr, original->saddr.s6_addr, 16);
    pseudo.length = bpf_htonl(8u + SWITCHBOARD_TOO_BIG_IPV6_QUOTE_BYTES);
    pseudo.nexthdr = bpf_htonl(IPPROTO_ICMPV6);

    if (bpf_xdp_adjust_tail(xdp, (int)(ETH_HLEN + SWITCHBOARD_TOO_BIG_IPV6_QUOTE_BYTES) - (int)frameBytes) != 0 ||
        bpf_xdp_adjust_head(xdp, -(int)SWITCHBOARD_TOO_BIG_IPV6_ADDED_BYTES) != 0)
    {
      return XDP_DROP;
    }
    data = (void *)(long)xdp->data;
    data_end = (void *)(long)xdp->data_end;
    if (data + SWITCHBOARD_TOO_BIG_IPV6_FRAME_BYTES > data_end)
    {
      return XDP_DROP;
    }

    eth = data;
    bpf_memcpy(eth->h_dest, senderMAC, ETH_ALEN);
    bpf_memcpy(eth->h_source, receiverMAC, ETH_ALEN);
    eth->h_proto = BE_ETH_P_IPV6;
    struct ipv6hdr *ip6h = (struct ipv6hdr *)(eth + 1);
    *(__be32 *)ip6h = bpf_htonl(0x60000000u);
    ip6h->payload_len = bpf_htons(8u + SWITCHBOARD_TOO_BIG_IPV6_QUOTE_BYTES);
    ip6h->nexthdr = IPPROTO_ICMPV6;
    ip6h->hop_limit = 64;
    bpf_memcpy(ip6h->saddr.s6_addr, pseudo.saddr, 16);
    bpf_memcpy(ip6h->daddr.s6_addr, pseudo.daddr, 16);
    __u8 *icmp = (__u8 *)(ip6h + 1);
    icmp[0] = ICMPV6_PKT_TOOBIG;
    icmp[1] = 0;
    *(__u16 *)(icmp + 2) = 0;
    *(__be32 *)(icmp + 4) = bpf_htonl(mtu);

    // ICMPv6 header and quote: 1240 bytes, 512 + 512 + 216.
    __s64 sum = bpf_csum_diff(NULL, 0, (__be32 *)&pseudo, sizeof(pseudo), 0);
    if (sum < 0) return XDP_DROP;
    sum = bpf_csum_diff(NULL, 0, (__be32 *)icmp, 512, (__wsum)sum);
    if (sum < 0) return XDP_DROP;
    sum = bpf_csum_diff(NULL, 0, (__be32 *)(icmp + 512), 512, (__wsum)sum);
    if (sum < 0) return XDP_DROP;
    sum = bpf_csum_diff(NULL, 0, (__be32 *)(icmp + 1024), 216, (__wsum)sum);
    if (sum < 0) return XDP_DROP;
    *(__u16 *)(icmp + 2) = (__u16)~switchboardTooBigFold((__u64)(__u32)sum);
  }
  else
  {
    struct iphdr *original = (struct iphdr *)(eth + 1);
    if ((void *)(original + 1) > data_end || original->version != 4 || original->ihl != 5 ||
        (original->frag_off & bpf_htons(0x4000)) == 0 || (original->frag_off & bpf_htons(0x3fff)) != 0 ||
        (original->protocol != IPPROTO_TCP && original->protocol != IPPROTO_UDP) ||
        switchboardTooBigSourceUsableIPv4(original->saddr) == false ||
        frameBytes < ETH_HLEN + SWITCHBOARD_TOO_BIG_IPV4_QUOTE_BYTES)
    {
      return XDP_DROP;
    }
    __be32 sender = original->saddr;
    __be32 receiver = original->daddr;

    if (bpf_xdp_adjust_tail(xdp, (int)(ETH_HLEN + SWITCHBOARD_TOO_BIG_IPV4_QUOTE_BYTES) - (int)frameBytes) != 0 ||
        bpf_xdp_adjust_head(xdp, -(int)SWITCHBOARD_TOO_BIG_IPV4_ADDED_BYTES) != 0)
    {
      return XDP_DROP;
    }
    data = (void *)(long)xdp->data;
    data_end = (void *)(long)xdp->data_end;
    if (data + SWITCHBOARD_TOO_BIG_IPV4_FRAME_BYTES > data_end)
    {
      return XDP_DROP;
    }

    eth = data;
    bpf_memcpy(eth->h_dest, senderMAC, ETH_ALEN);
    bpf_memcpy(eth->h_source, receiverMAC, ETH_ALEN);
    eth->h_proto = BE_ETH_P_IP;
    struct iphdr *iph = (struct iphdr *)(eth + 1);
    bpf_memset(iph, 0, sizeof(*iph));
    iph->version = 4;
    iph->ihl = 5;
    iph->tot_len = bpf_htons(SWITCHBOARD_TOO_BIG_IPV4_ADDED_BYTES + SWITCHBOARD_TOO_BIG_IPV4_QUOTE_BYTES);
    iph->ttl = 64;
    iph->protocol = IPPROTO_ICMP;
    iph->saddr = receiver;
    iph->daddr = sender;
    __s64 header = bpf_csum_diff(NULL, 0, (__be32 *)iph, sizeof(*iph), 0);
    if (header < 0) return XDP_DROP;
    iph->check = (__u16)~switchboardTooBigFold((__u64)(__u32)header);
    __u8 *icmp = (__u8 *)(iph + 1);
    icmp[0] = SWITCHBOARD_ICMP_DEST_UNREACH;
    icmp[1] = SWITCHBOARD_ICMP_FRAG_NEEDED;
    *(__u16 *)(icmp + 2) = 0;
    *(__u16 *)(icmp + 4) = 0;
    *(__be16 *)(icmp + 6) = bpf_htons((__u16)mtu);

    // ICMP header and quote: 556 bytes, 512 + 44.
    __s64 sum = bpf_csum_diff(NULL, 0, (__be32 *)icmp, 512, 0);
    if (sum < 0) return XDP_DROP;
    sum = bpf_csum_diff(NULL, 0, (__be32 *)(icmp + 512), 44, (__wsum)sum);
    if (sum < 0) return XDP_DROP;
    *(__u16 *)(icmp + 2) = (__u16)~switchboardTooBigFold((__u64)(__u32)sum);
  }

  switchboardCountMTU(SWITCHBOARD_MTU_TOO_BIG_SENT);
  return XDP_TX;
}
