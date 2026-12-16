#include <limits.h>
#include <networking/includes.h>
#include <services/debug.h>

#include <ebpf/common/structs.h>
#include <ebpf/program.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <switchboard/common/checksum.h>
#include <switchboard/common/constants.h>
#include <switchboard/common/local_container_subnet.h>
#include <switchboard/common/structs.h>
#include <switchboard/kernel/structs.h>
#include <switchboard/overlay.route.h>
#include <switchboard/owned.routable.prefix.h>
#include <switchboard/whitehole.route.h>
#include <prodigy/quic.cid.generator.h>

#include <cstdio>
#include <cstdarg>
#include <fcntl.h>
#include <unistd.h>
#include <cstdlib>
#include <cstring>
#include <array>
#include <vector>
#include <arpa/inet.h>
#include <linux/bpf.h>
#include <linux/if_link.h>
#include <netinet/ip_icmp.h>
#include <netinet/icmp6.h>
#include <netinet/ip.h>
#include <linux/pkt_cls.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <chrono>
#include <ifaddrs.h>
#include <sys/ioctl.h>
#include <sys/socket.h>

#ifndef SOL_UDP
#define SOL_UDP 17
#endif
#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif

#ifndef PRODIGY_TEST_BINARY_DIR
#define PRODIGY_TEST_BINARY_DIR ""
#endif

class TestSuite {
public:

  int failed = 0;

  void expect(bool condition, const char *name)
  {
    if (condition)
    {
      std::fprintf(stderr, "PASS: %s\n", name);
    }
    else
    {
      std::fprintf(stderr, "FAIL: %s\n", name);
      failed += 1;
    }
  }

  bool require(bool condition, const char *name)
  {
    expect(condition, name);
    return condition;
  }
};

static int switchboardWhiteholeLibbpfDiagnostics(enum libbpf_print_level level, const char *format, va_list args)
{
  if (level == LIBBPF_DEBUG || format == nullptr)
  {
    return 0;
  }
  std::fputs("libbpf: ", stderr);
  return std::vfprintf(stderr, format, args);
}

// Basics retains verifier output internally.  Keep this narrowly scoped
// preflight so an authorized isolated-guest run records the actual host router
// verifier rejection without enabling global libbpf debugging.
static bool diagnoseHostIngressRawLoad(void)
{
  static bool attempted = false;
  if (attempted)
  {
    return true;
  }
  attempted = true;
  String objectPath = {};
  objectPath.assign(PRODIGY_TEST_BINARY_DIR);
  objectPath.append("/host.ingress.router.ebpf.o"_ctv);
  std::vector<char> verifierLog(8 * 1024 * 1024, 0);
  struct bpf_object_open_opts options = {};
  options.sz = sizeof(options);
  options.kernel_log_buf = verifierLog.data();
  options.kernel_log_size = verifierLog.size();
  options.kernel_log_level = 1;
  struct bpf_object *object = bpf_object__open_file(objectPath.c_str(), &options);
  long openError = object ? libbpf_get_error(object) : -errno;
  if (object == nullptr || openError != 0)
  {
    std::fprintf(stderr, "host_ingress_raw_preflight_open_failed path=%s error=%ld errno=%d\n", objectPath.c_str(), openError, errno);
    return false;
  }
  int result = bpf_object__load(object);
  if (result != 0)
  {
    const size_t logLength = strnlen(verifierLog.data(), verifierLog.size());
    const size_t tailOffset = logLength > 32768 ? logLength - 32768 : 0;
    std::fprintf(stderr, "host_ingress_raw_preflight_load_failed result=%d errno=%d verifier_log_bytes=%zu tail:\n%s\n",
                 result, errno, logLength, verifierLog.data() + tailOffset);
    bpf_object__close(object);
    return false;
  }
  bpf_object__close(object);
  return true;
}

// This isolates the first production host-router operation: loading egress
// with the same allocation seeder that Neuron uses before it attempts TCX
// attachment or any bpffs reuse.  It deliberately neither attaches nor pins.
static int runHostRouterEgressLoadOnly(void)
{
  libbpf_set_print(switchboardWhiteholeLibbpfDiagnostics);

  String egressObjectPath = {};
  egressObjectPath.assign(PRODIGY_TEST_BINARY_DIR);
  egressObjectPath.append("/host.egress.router.ebpf.o"_ctv);

  BPFProgram egressProgram = {};
  errno = 0;
  const bool loaded = egressProgram.load(egressObjectPath,
                                         "host_egress"_ctv,
                                         [](struct bpf_object *object, Vector<int>&) -> void {
                                           switchboardConfigureDevelopmentWhiteholeMapAllocation(object);
                                         });
  const int loadErrno = loaded ? 0 : errno;
  std::fprintf(stderr,
               "HOST_ROUTER_LOAD_ONLY egress path=%s result=%s errno=%d (%s)\n",
               egressObjectPath.c_str(),
               loaded ? "PASS" : "FAIL",
               loadErrno,
               std::strerror(loadErrno));
  egressProgram.close();
  return loaded ? 0 : 1;
}

static uint32_t programMapID(BPFProgram& program, StringType auto&& mapName)
{
  uint32_t id = 0;

  program.openMap(mapName, [&](int mapFD) -> void {
    if (mapFD < 0)
    {
      return;
    }

    struct bpf_map_info info = {};
    __u32 infoLen = sizeof(info);
    if (bpf_map_get_info_by_fd(mapFD, &info, &infoLen) == 0)
    {
      id = info.id;
    }
  });

  return id;
}

struct WormholeMapOverrideForTest
{
  BPFProgram& program;
  const char *mapName;
  int replacementFD;

  template <typename Callback>
  void openMap(StringType auto&& name, Callback&& callback)
  {
    String requested = {};
    requested.assign(name);
    if (std::strcmp(requested.c_str(), mapName) == 0) callback(replacementFD);
    else program.openMap(name, callback);
  }
};

static bool objectWhiteholeMapsUseAllocation(struct bpf_object *object, bool sparse, uint32_t maxEntries)
{
  static constexpr std::array<const char *, 3> mapNames = {"wh_targets", "wh_egress", "wh_egress4"};
  for (const char *mapName : mapNames)
  {
    struct bpf_map *map = object ? bpf_object__find_map_by_name(object, mapName) : nullptr;
    if (map == nullptr ||
        ((bpf_map__map_flags(map) & BPF_F_NO_PREALLOC) != 0) != sparse ||
        bpf_map__max_entries(map) != maxEntries)
    {
      return false;
    }
  }
  return true;
}

static bool objectBPFNamesFitKernelLimit(struct bpf_object *object, const char *objectLabel)
{
  bool fits = object != nullptr;
  if (object == nullptr)
  {
    std::fprintf(stderr, "unable to open BPF object for name validation: %s\n", objectLabel);
    return false;
  }

  struct bpf_map *map = nullptr;
  bpf_object__for_each_map(map, object)
  {
    const char *name = bpf_map__name(map);
    if (name == nullptr || std::strlen(name) > BPF_OBJ_NAME_LEN - 1)
    {
      std::fprintf(stderr,
                   "BPF map name exceeds %u bytes: object=%s name=%s\n",
                   unsigned(BPF_OBJ_NAME_LEN - 1),
                   objectLabel,
                   name ? name : "<null>");
      fits = false;
    }
  }

  struct bpf_program *program = nullptr;
  bpf_object__for_each_program(program, object)
  {
    const char *name = bpf_program__name(program);
    if (name == nullptr || std::strlen(name) > BPF_OBJ_NAME_LEN - 1)
    {
      std::fprintf(stderr,
                   "BPF program name exceeds %u bytes: object=%s name=%s\n",
                   unsigned(BPF_OBJ_NAME_LEN - 1),
                   objectLabel,
                   name ? name : "<null>");
      fits = false;
    }
  }

  return fits;
}

static void verifyDevelopmentWhiteholeMapAllocation(TestSuite& suite)
{
  String ingressObjectPath = {};
  ingressObjectPath.assign(PRODIGY_TEST_BINARY_DIR);
  ingressObjectPath.append("/host.ingress.router.ebpf.o"_ctv);

  auto validateObjectNames = [&](String& objectPath, const char *objectLabel, const char *expectation) -> void {
    struct bpf_object *object = bpf_object__open_file(objectPath.c_str(), nullptr);
    if (libbpf_get_error(object))
    {
      object = nullptr;
    }
    suite.expect(objectBPFNamesFitKernelLimit(object, objectLabel), expectation);
    if (object)
    {
      bpf_object__close(object);
    }
  };
  static constexpr std::array<const char *, 7> loadedObjects = {
      "host.ingress.router.ebpf.o",
      "host.ingress.router.dev.ebpf.o",
      "host.egress.router.ebpf.o",
      "container.ingress.router.ebpf.o",
      "container.ingress.router.wormhole-full.ebpf.o",
      "container.egress.router.ebpf.o",
      "balancer.ebpf.o",
  };
  for (const char *loadedObject : loadedObjects)
  {
    String objectPath = {};
    objectPath.assign(PRODIGY_TEST_BINARY_DIR);
    objectPath.append("/"_ctv);
    objectPath.append(loadedObject, std::strlen(loadedObject));
    validateObjectNames(objectPath,
                        loadedObject,
                        "switchboard_all_loaded_bpf_object_names_fit_basics_loader_limit");
  }

  const char *savedDevMode = std::getenv("PRODIGY_DEV_MODE");
  String savedDevModeText = {};
  if (savedDevMode)
  {
    savedDevModeText.assign(savedDevMode);
  }

  ::unsetenv("PRODIGY_DEV_MODE");
  struct bpf_object *productionObject = bpf_object__open_file(ingressObjectPath.c_str(), nullptr);
  if (libbpf_get_error(productionObject))
  {
    productionObject = nullptr;
  }
  switchboardConfigureDevelopmentWhiteholeMapAllocation(productionObject);
  suite.expect(objectWhiteholeMapsUseAllocation(productionObject, false, MAX_PORTALS * 256),
               "switchboard_production_whitehole_maps_retain_capacity_and_preallocation");
  if (productionObject)
  {
    bpf_object__close(productionObject);
  }

  ::setenv("PRODIGY_DEV_MODE", "1", 1);
  struct bpf_object *developmentObject = bpf_object__open_file(ingressObjectPath.c_str(), nullptr);
  if (libbpf_get_error(developmentObject))
  {
    developmentObject = nullptr;
  }
  switchboardConfigureDevelopmentWhiteholeMapAllocation(developmentObject);
  suite.expect(objectWhiteholeMapsUseAllocation(developmentObject, true, switchboardDevelopmentWhiteholeMapEntries),
               "switchboard_development_whitehole_maps_use_bounded_sparse_allocation");
  if (developmentObject)
  {
    bpf_object__close(developmentObject);
  }

  savedDevMode ? ::setenv("PRODIGY_DEV_MODE", savedDevModeText.c_str(), 1) : ::unsetenv("PRODIGY_DEV_MODE");
}

static IPPrefix makePrefix(const char *cidr)
{
  const char *slash = std::strrchr(cidr, '/');
  if (slash == nullptr)
  {
    std::fprintf(stderr, "unable to parse cidr: %s\n", cidr);
    std::abort();
  }

  String addressText = {};
  addressText.assign(cidr, uint64_t(slash - cidr));

  bool is6 = std::strchr(addressText.c_str(), ':') != nullptr;
  IPPrefix prefix(addressText.c_str(), is6, uint8_t(std::strtoul(slash + 1, nullptr, 10)));
  return prefix;
}

template <typename Key, typename Value>
static bool updateProgramMapElement(BPFProgram& program, StringType auto&& mapName, const Key& key, const Value& value)
{
  bool updated = false;
  program.openMap(mapName, [&](int mapFD) -> void {
    if (mapFD < 0)
    {
      return;
    }

    updated = (bpf_map_update_elem(mapFD, &key, &value, BPF_ANY) == 0);
  });

  return updated;
}

template <typename Key, typename Value>
static bool lookupProgramMapElement(BPFProgram& program, StringType auto&& mapName, const Key& key, Value& value)
{
  bool found = false;
  program.openMap(mapName, [&](int mapFD) -> void {
    found = mapFD >= 0 && bpf_map_lookup_elem(mapFD, &key, &value) == 0;
  });
  return found;
}

template <typename Key>
static bool deleteProgramMapElement(BPFProgram& program, StringType auto&& mapName, const Key& key)
{
  bool deleted = false;
  program.openMap(mapName, [&](int mapFD) -> void {
    deleted = mapFD >= 0 && bpf_map_delete_elem(mapFD, &key) == 0;
  });
  return deleted;
}

static bool installOverlayIngressPeerIPv4(BPFProgram& program, __be32 source, __be32 destination)
{
  switchboard_overlay_ingress_peer4_key key = {
      .source = source,
      .destination = destination,
  };
  __u8 present = 1;
  return updateProgramMapElement(program, "ovl_peer4"_ctv, key, present);
}

static bool installOverlayIngressPeerIPv6(BPFProgram& program, const uint8_t source[16], const uint8_t destination[16])
{
  switchboard_overlay_ingress_peer6_key key = {};
  std::memcpy(key.source, source, sizeof(key.source));
  std::memcpy(key.destination, destination, sizeof(key.destination));
  __u8 present = 1;
  return updateProgramMapElement(program, "ovl_peer6"_ctv, key, present);
}

static bool installOverlayEgressDevice(BPFProgram& program, const uint8_t source[16], uint32_t ifindex, const uint8_t macBytes[6])
{
  switchboard_overlay_egress_device6_key key = {}; switchboard_overlay_egress_device6_value value = {};
  std::memcpy(key.source, source, sizeof(key.source)); value.ifindex = ifindex; std::memcpy(value.source_mac, macBytes, sizeof(value.source_mac));
  return updateProgramMapElement(program, "ovl_egdev6"_ctv, key, value);
}

template <typename Key>
static void clearProgramMap(BPFProgram& program, StringType auto&& mapName)
{
  program.openMap(mapName, [&](int mapFD) -> void {
    Key key = {};
    while (mapFD >= 0 && bpf_map_get_next_key(mapFD, nullptr, &key) == 0)
    {
      (void)bpf_map_delete_elem(mapFD, &key);
    }
  });
}

static void parseIPv6Bytes(const char *text, uint8_t out[16])
{
  if (inet_pton(AF_INET6, text, out) != 1)
  {
    std::fprintf(stderr, "unable to parse IPv6 address: %s\n", text);
    std::abort();
  }
}

static in_addr parseIPv4Address(const char *text)
{
  in_addr address = {};
  if (inet_pton(AF_INET, text, &address) != 1)
  {
    std::fprintf(stderr, "unable to parse IPv4 address: %s\n", text);
    std::abort();
  }
  return address;
}

static void makeContainerIPv6(uint8_t address[16],
                              uint8_t datacenterPrefix,
                              uint8_t machinePrefix0,
                              uint8_t machinePrefix1,
                              uint8_t machinePrefix2,
                              uint8_t containerFragment)
{
  std::memcpy(address, container_network_subnet6.value, sizeof(container_network_subnet6.value));
  address[11] = datacenterPrefix;
  address[12] = machinePrefix0;
  address[13] = machinePrefix1;
  address[14] = machinePrefix2;
  address[15] = containerFragment;
}

static std::vector<uint8_t> makeIPv6InIPv6EthernetFrame(const uint8_t outerSrc[16],
                                                        const uint8_t outerDst[16],
                                                        const uint8_t innerSrc[16],
                                                        const uint8_t innerDst[16])
{
  std::vector<uint8_t> frame(sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + sizeof(struct ipv6hdr));
  std::memset(frame.data(), 0, frame.size());

  struct ethhdr *eth = reinterpret_cast<struct ethhdr *>(frame.data());
  eth->h_proto = htons(ETH_P_IPV6);

  struct ipv6hdr *outer6 = reinterpret_cast<struct ipv6hdr *>(frame.data() + sizeof(struct ethhdr));
  outer6->version = 6;
  outer6->nexthdr = IPPROTO_IPV6;
  outer6->hop_limit = 64;
  outer6->payload_len = htons(sizeof(struct ipv6hdr));
  std::memcpy(outer6->saddr.s6_addr, outerSrc, sizeof(outer6->saddr.s6_addr));
  std::memcpy(outer6->daddr.s6_addr, outerDst, sizeof(outer6->daddr.s6_addr));

  struct ipv6hdr *inner6 = outer6 + 1;
  inner6->version = 6;
  inner6->nexthdr = IPPROTO_NONE;
  inner6->hop_limit = 64;
  inner6->payload_len = 0;
  std::memcpy(inner6->saddr.s6_addr, innerSrc, sizeof(inner6->saddr.s6_addr));
  std::memcpy(inner6->daddr.s6_addr, innerDst, sizeof(inner6->daddr.s6_addr));
  return frame;
}

static std::vector<uint8_t> makeICMPv6InIPv6EthernetFrame(const uint8_t outerSrc[16],
                                                          const uint8_t outerDst[16],
                                                          const uint8_t innerSrc[16],
                                                          const uint8_t innerDst[16])
{
  std::vector<uint8_t> frame(sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + sizeof(struct ipv6hdr) + sizeof(struct icmp6_hdr));
  std::memset(frame.data(), 0, frame.size());

  struct ethhdr *eth = reinterpret_cast<struct ethhdr *>(frame.data());
  eth->h_proto = htons(ETH_P_IPV6);

  struct ipv6hdr *outer6 = reinterpret_cast<struct ipv6hdr *>(frame.data() + sizeof(struct ethhdr));
  outer6->version = 6;
  outer6->nexthdr = IPPROTO_IPV6;
  outer6->hop_limit = 64;
  outer6->payload_len = htons(sizeof(struct ipv6hdr) + sizeof(struct icmp6_hdr));
  std::memcpy(outer6->saddr.s6_addr, outerSrc, sizeof(outer6->saddr.s6_addr));
  std::memcpy(outer6->daddr.s6_addr, outerDst, sizeof(outer6->daddr.s6_addr));

  struct ipv6hdr *inner6 = outer6 + 1;
  inner6->version = 6;
  inner6->nexthdr = IPPROTO_ICMPV6;
  inner6->hop_limit = 64;
  inner6->payload_len = htons(sizeof(struct icmp6_hdr));
  std::memcpy(inner6->saddr.s6_addr, innerSrc, sizeof(inner6->saddr.s6_addr));
  std::memcpy(inner6->daddr.s6_addr, innerDst, sizeof(inner6->daddr.s6_addr));

  struct icmp6_hdr *icmp6 = reinterpret_cast<struct icmp6_hdr *>(inner6 + 1);
  icmp6->icmp6_type = ICMP6_ECHO_REQUEST;
  icmp6->icmp6_code = 0;
  icmp6->icmp6_id = htons(0x1203);
  icmp6->icmp6_seq = htons(0x0042);
  return frame;
}

static uint16_t checksumIPv6Transport(const uint8_t src[16],
                                      const uint8_t dst[16],
                                      uint8_t nextHeader,
                                      const void *transport,
                                      size_t transportSize);

static std::vector<uint8_t> makeUDPv6InIPv6EthernetFrame(const uint8_t outerSrc[16],
                                                         const uint8_t outerDst[16],
                                                         const uint8_t innerSrc[16],
                                                         const uint8_t innerDst[16],
                                                         uint16_t sourcePort,
                                                         uint16_t destPort,
                                                         const std::vector<uint8_t>& payload)
{
  std::vector<uint8_t> frame(sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + sizeof(struct ipv6hdr) + sizeof(struct udphdr) + payload.size());
  std::memset(frame.data(), 0, frame.size());

  struct ethhdr *eth = reinterpret_cast<struct ethhdr *>(frame.data());
  eth->h_proto = htons(ETH_P_IPV6);

  struct ipv6hdr *outer6 = reinterpret_cast<struct ipv6hdr *>(frame.data() + sizeof(struct ethhdr));
  outer6->version = 6;
  outer6->nexthdr = IPPROTO_IPV6;
  outer6->hop_limit = 64;
  outer6->payload_len = htons(sizeof(struct ipv6hdr) + sizeof(struct udphdr) + payload.size());
  std::memcpy(outer6->saddr.s6_addr, outerSrc, sizeof(outer6->saddr.s6_addr));
  std::memcpy(outer6->daddr.s6_addr, outerDst, sizeof(outer6->daddr.s6_addr));

  struct ipv6hdr *inner6 = outer6 + 1;
  inner6->version = 6;
  inner6->nexthdr = IPPROTO_UDP;
  inner6->hop_limit = 64;
  inner6->payload_len = htons(sizeof(struct udphdr) + payload.size());
  std::memcpy(inner6->saddr.s6_addr, innerSrc, sizeof(inner6->saddr.s6_addr));
  std::memcpy(inner6->daddr.s6_addr, innerDst, sizeof(inner6->daddr.s6_addr));

  struct udphdr *udp = reinterpret_cast<struct udphdr *>(inner6 + 1);
  udp->source = htons(sourcePort);
  udp->dest = htons(destPort);
  udp->len = htons(sizeof(struct udphdr) + payload.size());

  if (payload.empty() == false)
  {
    std::memcpy(reinterpret_cast<uint8_t *>(udp + 1), payload.data(), payload.size());
  }

  udp->check = checksumIPv6Transport(inner6->saddr.s6_addr,
                                     inner6->daddr.s6_addr,
                                     IPPROTO_UDP,
                                     udp,
                                     sizeof(struct udphdr) + payload.size());
  return frame;
}

static std::vector<uint8_t> makeUDPv4QuicEthernetFrame(const struct in_addr& source,
                                                       const struct in_addr& destination,
                                                       uint16_t sourcePort,
                                                       uint16_t destinationPort,
                                                       const ProdigyQuicCID& cid)
{
  std::vector<uint8_t> frame(sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr) + sizeof(struct quic_long_header) + 1);
  std::memset(frame.data(), 0, frame.size());

  struct ethhdr *eth = reinterpret_cast<struct ethhdr *>(frame.data());
  eth->h_proto = htons(ETH_P_IP);

  struct iphdr *ip4 = reinterpret_cast<struct iphdr *>(frame.data() + sizeof(struct ethhdr));
  ip4->version = 4;
  ip4->ihl = 5;
  ip4->ttl = 64;
  ip4->protocol = IPPROTO_UDP;
  ip4->tot_len = htons(uint16_t(frame.size() - sizeof(struct ethhdr)));
  ip4->saddr = source.s_addr;
  ip4->daddr = destination.s_addr;

  struct udphdr *udp = reinterpret_cast<struct udphdr *>(ip4 + 1);
  udp->source = htons(sourcePort);
  udp->dest = htons(destinationPort);
  udp->len = htons(uint16_t(sizeof(struct udphdr) + sizeof(struct quic_long_header) + 1));

  struct quic_long_header *quic = reinterpret_cast<struct quic_long_header *>(udp + 1);
  quic->flags = QUIC_V1_LONG_HEADER | QUIC_V1_CLIENT_INITIAL;
  quic->version = 1;
  quic->conn_id_lens = cid.id_len;
  std::memcpy(quic->dst_cid, cid.id, cid.id_len);
  *(reinterpret_cast<uint8_t *>(quic + 1)) = 0;

  return frame;
}

static std::vector<uint8_t> makeUDPv4QuicInIPv6EthernetFrame(const uint8_t outerSrc[16],
                                                             const uint8_t outerDst[16],
                                                             const struct in_addr& innerSource,
                                                             const struct in_addr& innerDestination,
                                                             uint16_t sourcePort,
                                                             uint16_t destinationPort,
                                                             const ProdigyQuicCID& cid)
{
  std::vector<uint8_t> inner = makeUDPv4QuicEthernetFrame(innerSource, innerDestination, sourcePort, destinationPort, cid);
  size_t innerSize = inner.size() - sizeof(struct ethhdr);
  std::vector<uint8_t> frame(sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + innerSize);
  std::memset(frame.data(), 0, frame.size());

  struct ethhdr *eth = reinterpret_cast<struct ethhdr *>(frame.data());
  eth->h_proto = htons(ETH_P_IPV6);

  struct ipv6hdr *outer6 = reinterpret_cast<struct ipv6hdr *>(frame.data() + sizeof(struct ethhdr));
  outer6->version = 6;
  outer6->nexthdr = IPPROTO_IPIP;
  outer6->hop_limit = 64;
  outer6->payload_len = htons(innerSize);
  std::memcpy(outer6->saddr.s6_addr, outerSrc, sizeof(outer6->saddr.s6_addr));
  std::memcpy(outer6->daddr.s6_addr, outerDst, sizeof(outer6->daddr.s6_addr));
  std::memcpy(outer6 + 1, inner.data() + sizeof(struct ethhdr), innerSize);
  return frame;
}

static uint16_t foldChecksum(uint32_t sum)
{
  while (sum >> 16)
  {
    sum = (sum & 0xffffu) + (sum >> 16);
  }

  uint16_t checksum = static_cast<uint16_t>(~sum & 0xffffu);
  return checksum == 0 ? 0xffffu : checksum;
}

static uint16_t checksumBytes(const void *data, size_t size)
{
  const uint8_t *bytes = static_cast<const uint8_t *>(data);
  uint32_t sum = 0;

  for (size_t index = 0; index + 1 < size; index += 2)
  {
    sum += static_cast<uint32_t>(bytes[index] << 8 | bytes[index + 1]);
  }

  if (size & 1U)
  {
    sum += static_cast<uint32_t>(bytes[size - 1] << 8);
  }

  return foldChecksum(sum);
}

static uint16_t checksumIPv6Transport(const uint8_t src[16],
                                      const uint8_t dst[16],
                                      uint8_t nextHeader,
                                      const void *transport,
                                      size_t transportSize)
{
  uint32_t sum = 0;

  auto accumulate = [&](const void *data, size_t size) -> void {
    const uint8_t *bytes = static_cast<const uint8_t *>(data);
    for (size_t index = 0; index + 1 < size; index += 2)
    {
      sum += static_cast<uint32_t>(bytes[index] << 8 | bytes[index + 1]);
    }

    if (size & 1U)
    {
      sum += static_cast<uint32_t>(bytes[size - 1] << 8);
    }
  };

  accumulate(src, 16);
  accumulate(dst, 16);

  uint8_t lengthBytes[4] = {
      static_cast<uint8_t>((transportSize >> 24) & 0xffU),
      static_cast<uint8_t>((transportSize >> 16) & 0xffU),
      static_cast<uint8_t>((transportSize >> 8) & 0xffU),
      static_cast<uint8_t>(transportSize & 0xffU)};
  accumulate(lengthBytes, sizeof(lengthBytes));

  uint8_t nextHeaderBytes[4] = {0, 0, 0, nextHeader};
  accumulate(nextHeaderBytes, sizeof(nextHeaderBytes));
  accumulate(transport, transportSize);

  return foldChecksum(sum);
}

static uint16_t replaceChecksumIPv6AddressIncremental(uint16_t checksum, const uint8_t oldValue[16], const uint8_t newValue[16])
{
  uint16_t updated = checksum;
  for (size_t offset = 0; offset < 16; offset += sizeof(uint32_t))
  {
    updated = replace_l4_checksum_portable(updated, oldValue + offset, newValue + offset, sizeof(uint32_t));
  }

  return updated;
}

static std::vector<uint8_t> makeIPv4L4EthernetFrame(const struct in_addr& source,
                                                    const struct in_addr& destination,
                                                    uint8_t proto,
                                                    uint16_t sourcePort,
                                                    uint16_t destinationPort,
                                                    size_t payloadBytes = 0)
{
  const size_t l4Size = (proto == IPPROTO_TCP) ? sizeof(struct tcphdr) : sizeof(struct udphdr);
  std::vector<uint8_t> frame(sizeof(struct ethhdr) + sizeof(struct iphdr) + l4Size + payloadBytes);
  std::memset(frame.data(), 0, frame.size());

  struct ethhdr *eth = reinterpret_cast<struct ethhdr *>(frame.data());
  eth->h_proto = htons(ETH_P_IP);

  struct iphdr *ip4 = reinterpret_cast<struct iphdr *>(frame.data() + sizeof(struct ethhdr));
  ip4->version = 4;
  ip4->ihl = 5;
  ip4->ttl = 64;
  ip4->protocol = proto;
  ip4->tot_len = htons(uint16_t(frame.size() - sizeof(struct ethhdr)));
  ip4->saddr = source.s_addr;
  ip4->daddr = destination.s_addr;

  if (proto == IPPROTO_TCP)
  {
    struct tcphdr *tcp = reinterpret_cast<struct tcphdr *>(ip4 + 1);
    tcp->source = htons(sourcePort);
    tcp->dest = htons(destinationPort);
    tcp->doff = 5;
    tcp->syn = 1;
  }
  else
  {
    struct udphdr *udp = reinterpret_cast<struct udphdr *>(ip4 + 1);
    udp->source = htons(sourcePort);
    udp->dest = htons(destinationPort);
    udp->len = htons(static_cast<uint16_t>(sizeof(struct udphdr) + payloadBytes));
  }

  return frame;
}

static std::vector<uint8_t> makeIPv4ICMPEthernetFrame(const struct in_addr& source, const struct in_addr& destination)
{
  std::vector<uint8_t> frame(sizeof(struct ethhdr) + sizeof(struct iphdr) + 8);
  std::memset(frame.data(), 0, frame.size());

  struct ethhdr *eth = reinterpret_cast<struct ethhdr *>(frame.data());
  eth->h_proto = htons(ETH_P_IP);

  struct iphdr *ip4 = reinterpret_cast<struct iphdr *>(frame.data() + sizeof(struct ethhdr));
  ip4->version = 4;
  ip4->ihl = 5;
  ip4->ttl = 64;
  ip4->protocol = IPPROTO_ICMP;
  ip4->tot_len = htons(uint16_t(frame.size() - sizeof(struct ethhdr)));
  ip4->saddr = source.s_addr;
  ip4->daddr = destination.s_addr;
  return frame;
}

static std::vector<uint8_t> makeIPv6L4EthernetFrame(const uint8_t source[16],
                                                    const uint8_t destination[16],
                                                    uint8_t proto,
                                                    uint16_t sourcePort,
                                                    uint16_t destinationPort,
                                                    size_t payloadBytes = 0)
{
  const size_t l4Size = (proto == IPPROTO_TCP) ? sizeof(struct tcphdr) : sizeof(struct udphdr);
  std::vector<uint8_t> frame(sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + l4Size + payloadBytes);
  std::memset(frame.data(), 0, frame.size());

  struct ethhdr *eth = reinterpret_cast<struct ethhdr *>(frame.data());
  eth->h_proto = htons(ETH_P_IPV6);

  struct ipv6hdr *ip6 = reinterpret_cast<struct ipv6hdr *>(frame.data() + sizeof(struct ethhdr));
  ip6->version = 6;
  ip6->nexthdr = proto;
  ip6->hop_limit = 64;
  ip6->payload_len = htons(l4Size + payloadBytes);
  std::memcpy(ip6->saddr.s6_addr, source, sizeof(ip6->saddr.s6_addr));
  std::memcpy(ip6->daddr.s6_addr, destination, sizeof(ip6->daddr.s6_addr));

  if (proto == IPPROTO_TCP)
  {
    struct tcphdr *tcp = reinterpret_cast<struct tcphdr *>(ip6 + 1);
    tcp->source = htons(sourcePort);
    tcp->dest = htons(destinationPort);
    tcp->doff = 5;
    tcp->syn = 1;
    tcp->check = checksumIPv6Transport(ip6->saddr.s6_addr, ip6->daddr.s6_addr, IPPROTO_TCP, tcp, sizeof(*tcp) + payloadBytes);
  }
  else
  {
    struct udphdr *udp = reinterpret_cast<struct udphdr *>(ip6 + 1);
    udp->source = htons(sourcePort);
    udp->dest = htons(destinationPort);
    udp->len = htons(sizeof(struct udphdr) + payloadBytes);
    udp->check = checksumIPv6Transport(ip6->saddr.s6_addr, ip6->daddr.s6_addr, IPPROTO_UDP, udp, sizeof(*udp) + payloadBytes);
  }

  return frame;
}

// This loads the actual host egress program but does not attach or pin it.
// A local low-8 alias must never route a remote full identity after its exact
// and datacenter route entries have been withdrawn.
static int runOverlayRemoteWithdrawalOnly(void)
{
  TestSuite suite = {};
  libbpf_set_print(switchboardWhiteholeLibbpfDiagnostics);

  String egressObjectPath = {};
  egressObjectPath.assign(PRODIGY_TEST_BINARY_DIR);
  egressObjectPath.append("/host.egress.router.ebpf.o"_ctv);
  BPFProgram egress = {};
  suite.expect(egress.load(egressObjectPath,
                           "host_egress"_ctv,
                           [](struct bpf_object *object, Vector<int>&) -> void {
                             switchboardConfigureDevelopmentWhiteholeMapAllocation(object);
                           }),
               "switchboard_overlay_remote_withdrawal_loads_host_egress_program");
  if (egress.prog_fd < 0)
  {
    return 1;
  }

  switchboard_overlay_config config = {};
  config.container_network_enabled = 1;
  egress.setArrayElement("ovl_config"_ctv, 0, config);
  mac sourceMAC = {{0x02, 0x42, 0xac, 0x11, 0x00, 0x0a}};
  mac gatewayMAC = {{0x02, 0x42, 0xac, 0x11, 0x00, 0x01}};
  egress.setArrayElement("mac_map"_ctv, 0, sourceMAC);
  egress.setArrayElement("gw_mac_map"_ctv, 0, gatewayMAC);

  constexpr uint32_t remoteMachine = 0x0001005au;
  constexpr uint32_t localLow8 = remoteMachine & 0xffu;
  const uint32_t remoteIdentity = switchboardMakeOverlayMachineIdentity(2, remoteMachine);
  const uint32_t remoteSite = switchboardMakeOverlayDatacenterRouteKey(2);

  switchboard_overlay_machine_route localAlias = {};
  localAlias.family = SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6;
  localAlias.use_gateway_mac = SWITCHBOARD_OVERLAY_ROUTE_ACTION_GATEWAY_MAC;
  parseIPv6Bytes("fd00:10::1", localAlias.source6);
  parseIPv6Bytes("fd00:10::2", localAlias.next_hop6);
  suite.expect(updateProgramMapElement(egress,
                                       "ovl_mach_low8"_ctv,
                                       switchboardMakeOverlayMachineRouteKey(localLow8),
                                       localAlias),
               "switchboard_overlay_remote_withdrawal_installs_local_same_low8_alias");

  uint8_t source[16] = {};
  uint8_t destination[16] = {};
  makeContainerIPv6(source, 1, 0, 0, 1, 1);
  makeContainerIPv6(destination, 2, 1, 0, uint8_t(localLow8), 1);
  std::vector<uint8_t> frame = makeIPv6L4EthernetFrame(source, destination, IPPROTO_UDP, 40'000, 40'001);
  auto run = [&](uint32_t& action, uint32_t& outputBytes) -> bool {
    std::vector<uint8_t> output(frame.size() + sizeof(struct ipv6hdr) + 64u);
    LIBBPF_OPTS(bpf_test_run_opts, opts,
                .data_in = frame.data(),
                .data_out = output.data(),
                .data_size_in = static_cast<__u32>(frame.size()),
                .data_size_out = static_cast<__u32>(output.size()),
                .repeat = 1, );
    const int result = bpf_prog_test_run_opts(egress.prog_fd, &opts);
    action = opts.retval;
    outputBytes = opts.data_size_out;
    return result == 0;
  };
  auto erase = [&](StringType auto&& mapName, const auto& key) -> bool {
    bool erased = false;
    egress.openMap(mapName, [&](int mapFD) -> void {
      erased = mapFD >= 0 && bpf_map_delete_elem(mapFD, &key) == 0;
    });
    return erased;
  };

  uint32_t action = 0;
  uint32_t outputBytes = 0;
  suite.expect(updateProgramMapElement(egress,
                                       "ovl_mach_full"_ctv,
                                       switchboardMakeOverlayMachineRouteKey(remoteIdentity),
                                       localAlias) &&
                   run(action, outputBytes) && action == TC_ACT_OK && outputBytes > frame.size(),
               "switchboard_overlay_remote_withdrawal_exact_remote_identity_forwards");
  suite.expect(erase("ovl_mach_full"_ctv, switchboardMakeOverlayMachineRouteKey(remoteIdentity)),
               "switchboard_overlay_remote_withdrawal_removes_remote_exact_identity");

  switchboard_overlay_site_route_set siteRoutes = {};
  siteRoutes.version = SWITCHBOARD_OVERLAY_SITE_ROUTE_SET_VERSION;
  siteRoutes.count = 1;
  siteRoutes.candidates[0] = localAlias;
  suite.expect(updateProgramMapElement(egress,
                                       "ovl_site_rts_v2"_ctv,
                                       switchboardMakeOverlayMachineRouteKey(remoteSite),
                                       siteRoutes) &&
                   run(action, outputBytes) && action == TC_ACT_OK && outputBytes > frame.size(),
               "switchboard_overlay_remote_withdrawal_remote_site_route_forwards");
  suite.expect(erase("ovl_site_rts_v2"_ctv, switchboardMakeOverlayMachineRouteKey(remoteSite)),
               "switchboard_overlay_remote_withdrawal_removes_remote_site_route");

  suite.expect(run(action, outputBytes) && action == TC_ACT_SHOT && outputBytes == frame.size(),
               "switchboard_overlay_remote_withdrawal_does_not_fallback_to_local_low8_alias");

  // A registered hosted address can also be the selected peer underlay.
  // Host control traffic and an existing envelope must not be re-encapsulated,
  // while a container-origin packet still uses the registered hosted route.
  switchboard_overlay_hosted_ingress_route6 hosted = {};
  hosted.machine_fragment = remoteIdentity;
  suite.expect(updateProgramMapElement(egress, "ovl_host6"_ctv,
                   switchboardMakeOverlayPrefix6Key(makePrefix("fd00:10::2/128")), hosted) &&
               updateProgramMapElement(egress, "ovl_mach_full"_ctv,
                   switchboardMakeOverlayMachineRouteKey(remoteIdentity), localAlias),
               "switchboard_host_egress_overlap_installs_explicit_hosted_route");
  uint8_t underlaySource[16] = {}, underlayDestination[16] = {};
  parseIPv6Bytes("fd00:10::1", underlaySource);
  parseIPv6Bytes("fd00:10::2", underlayDestination);
  auto checkPacket = [&](const std::vector<uint8_t>& input, bool expectEncap, const char *name) {
    std::vector<uint8_t> output(input.size() + sizeof(struct ipv6hdr) + 64u);
    LIBBPF_OPTS(bpf_test_run_opts, opts,
                .data_in = input.data(), .data_out = output.data(),
                .data_size_in = static_cast<__u32>(input.size()),
                .data_size_out = static_cast<__u32>(output.size()), .repeat = 1, );
    const bool ran = bpf_prog_test_run_opts(egress.prog_fd, &opts) == 0;
    suite.expect(ran && opts.retval == TC_ACT_OK &&
                     (expectEncap ? opts.data_size_out == input.size() + sizeof(struct ipv6hdr)
                                  : opts.data_size_out == input.size() && std::memcmp(output.data(), input.data(), input.size()) == 0), name);
  };
  auto control = makeIPv6L4EthernetFrame(underlaySource, underlayDestination, IPPROTO_TCP, 40000, 313);
  checkPacket(control, false, "switchboard_host_egress_overlap_host_control_passes_unchanged");
  auto tunnel = control;
  reinterpret_cast<struct ipv6hdr *>(tunnel.data() + sizeof(struct ethhdr))->nexthdr = IPPROTO_IPV6;
  checkPacket(tunnel, false, "switchboard_host_egress_overlap_tunnel_passes_unchanged");
  auto neighborAdvertisement = [&]() {
    std::vector<uint8_t> frame(sizeof(struct ethhdr) + sizeof(struct ipv6hdr) +
                               sizeof(struct icmp6_hdr) + sizeof(struct in6_addr));
    std::memset(frame.data(), 0, frame.size());
    auto *eth = reinterpret_cast<struct ethhdr *>(frame.data());
    eth->h_proto = htons(ETH_P_IPV6);
    auto *ipv6 = reinterpret_cast<struct ipv6hdr *>(eth + 1);
    ipv6->version = 6;
    ipv6->nexthdr = IPPROTO_ICMPV6;
    ipv6->hop_limit = 255;
    ipv6->payload_len = htons(sizeof(struct icmp6_hdr) + sizeof(struct in6_addr));
    parseIPv6Bytes("fd00:10::f", ipv6->saddr.s6_addr);
    std::memcpy(ipv6->daddr.s6_addr, underlayDestination, sizeof(ipv6->daddr.s6_addr));
    auto *icmp = reinterpret_cast<struct icmp6_hdr *>(ipv6 + 1);
    icmp->icmp6_type = 136; // RFC 4861 Neighbor Advertisement.
    auto *target = reinterpret_cast<struct in6_addr *>(icmp + 1);
    std::memcpy(target->s6_addr, ipv6->saddr.s6_addr, sizeof(target->s6_addr));
    return frame;
  };
  auto nativeNeighborAdvertisement = neighborAdvertisement();
  checkPacket(nativeNeighborAdvertisement, false,
              "switchboard_host_egress_overlap_native_neighbor_advertisement_passes_unchanged");
  auto malformedNeighborAdvertisement = nativeNeighborAdvertisement;
  reinterpret_cast<struct ipv6hdr *>(malformedNeighborAdvertisement.data() + sizeof(struct ethhdr))->hop_limit = 64;
  checkPacket(malformedNeighborAdvertisement, true,
              "switchboard_host_egress_overlap_non_native_neighbor_advertisement_uses_hosted_route");
  auto containerPacket = makeIPv6L4EthernetFrame(source, underlayDestination, IPPROTO_TCP, 40000, 443);
  checkPacket(containerPacket, true, "switchboard_host_egress_overlap_container_hosted_route_still_encapsulates");
  switchboard_overlay_hosted_ingress_route4 hosted4 = {};
  hosted4.machine_fragment = remoteIdentity;
  switchboard_overlay_machine_route underlay4 = {};
  underlay4.family = SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV4;
  underlay4.use_gateway_mac = SWITCHBOARD_OVERLAY_ROUTE_ACTION_GATEWAY_MAC;
  underlay4.source4 = parseIPv4Address("192.0.2.10").s_addr;
  underlay4.next_hop4 = parseIPv4Address("192.0.2.20").s_addr;
  suite.expect(updateProgramMapElement(egress, "ovl_host4"_ctv,
                   switchboardMakeOverlayPrefix4Key(makePrefix("192.0.2.20/32")), hosted4) &&
               updateProgramMapElement(egress, "ovl_mach_full"_ctv,
                   switchboardMakeOverlayMachineRouteKey(remoteIdentity), underlay4),
               "switchboard_host_egress_overlap_installs_ipv4_underlay");
  auto control4 = makeIPv4L4EthernetFrame(parseIPv4Address("192.0.2.10"),
                                           parseIPv4Address("192.0.2.20"), IPPROTO_TCP, 40000, 313);
  checkPacket(control4, false, "switchboard_host_egress_overlap_ipv4_control_passes_unchanged");
  auto tunnel4 = control4;
  reinterpret_cast<struct iphdr *>(tunnel4.data() + sizeof(struct ethhdr))->protocol = IPPROTO_IPV6;
  checkPacket(tunnel4, false, "switchboard_host_egress_overlap_ipv4_tunnel_passes_unchanged");
  egress.close();
  return suite.failed == 0 ? 0 : 1;
}

static std::vector<uint8_t> makeWormholeIPv6OverlayFrame(const std::vector<uint8_t>& inner,
                                                         const uint8_t container[5])
{
  const size_t added = sizeof(struct ipv6hdr) + sizeof(struct switchboard_wormhole_overlay_header);
  std::vector<uint8_t> frame(inner.size() + added);
  std::memset(frame.data(), 0, frame.size());
  std::memcpy(frame.data(), inner.data(), sizeof(struct ethhdr));
  std::memcpy(frame.data() + sizeof(struct ethhdr) + added,
              inner.data() + sizeof(struct ethhdr),
              inner.size() - sizeof(struct ethhdr));

  struct ethhdr *eth = reinterpret_cast<struct ethhdr *>(frame.data());
  eth->h_proto = htons(ETH_P_IPV6);
  struct ipv6hdr *outer = reinterpret_cast<struct ipv6hdr *>(eth + 1);
  outer->version = 6;
  outer->nexthdr = IPPROTO_GRE;
  outer->hop_limit = 64;
  outer->payload_len = htons(static_cast<uint16_t>(sizeof(struct switchboard_wormhole_overlay_header) + inner.size() - sizeof(struct ethhdr)));
  parseIPv6Bytes("fd00:10::a", outer->saddr.s6_addr);
  parseIPv6Bytes("fd00:10::b", outer->daddr.s6_addr);

  container_id selected = {};
  selected.hasID = true;
  std::memcpy(selected.value, container, sizeof(selected.value));
  switchboard_wormhole_overlay_header *provenance = reinterpret_cast<switchboard_wormhole_overlay_header *>(outer + 1);
  const struct ethhdr *innerEth = reinterpret_cast<const struct ethhdr *>(inner.data());
  switchboardBuildWormholeOverlayHeader(provenance, &selected, innerEth->h_proto == htons(ETH_P_IPV6));
  return frame;
}

static std::vector<uint8_t> makeIPv6TCPPortalFrameWithOptionsAndPayload(const uint8_t source[16],
                                                                        const uint8_t destination[16],
                                                                        uint16_t sourcePort,
                                                                        uint16_t destinationPort,
                                                                        size_t tcpOptionsBytes,
                                                                        size_t payloadBytes)
{
  if ((tcpOptionsBytes & 3u) != 0 || tcpOptionsBytes > 40)
  {
    std::fprintf(stderr, "invalid tcp option byte count: %zu\n", tcpOptionsBytes);
    std::abort();
  }

  const size_t tcpHeaderBytes = sizeof(struct tcphdr) + tcpOptionsBytes;
  std::vector<uint8_t> frame(sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + tcpHeaderBytes + payloadBytes);
  std::memset(frame.data(), 0, frame.size());

  struct ethhdr *eth = reinterpret_cast<struct ethhdr *>(frame.data());
  eth->h_proto = htons(ETH_P_IPV6);

  struct ipv6hdr *ip6 = reinterpret_cast<struct ipv6hdr *>(frame.data() + sizeof(struct ethhdr));
  ip6->version = 6;
  ip6->nexthdr = IPPROTO_TCP;
  ip6->hop_limit = 64;
  ip6->payload_len = htons(static_cast<uint16_t>(tcpHeaderBytes + payloadBytes));
  std::memcpy(ip6->saddr.s6_addr, source, sizeof(ip6->saddr.s6_addr));
  std::memcpy(ip6->daddr.s6_addr, destination, sizeof(ip6->daddr.s6_addr));

  struct tcphdr *tcp = reinterpret_cast<struct tcphdr *>(ip6 + 1);
  tcp->source = htons(sourcePort);
  tcp->dest = htons(destinationPort);
  tcp->seq = htonl(0x19283746);
  tcp->ack_seq = htonl(0x91827364);
  tcp->doff = static_cast<uint16_t>(tcpHeaderBytes / 4u);
  tcp->ack = 1;
  tcp->psh = 1;
  tcp->window = htons(4096);

  uint8_t *options = reinterpret_cast<uint8_t *>(tcp + 1);
  for (size_t index = 0; index < tcpOptionsBytes; index += 1)
  {
    options[index] = 1u;
  }

  uint8_t *payload = reinterpret_cast<uint8_t *>(tcp) + tcpHeaderBytes;
  for (size_t index = 0; index < payloadBytes; index += 1)
  {
    payload[index] = static_cast<uint8_t>((index * 43u + 29u) & 0xffu);
  }

  tcp->check = htons(checksumIPv6Transport(ip6->saddr.s6_addr,
                                           ip6->daddr.s6_addr,
                                           IPPROTO_TCP,
                                           tcp,
                                           tcpHeaderBytes + payloadBytes));
  return frame;
}

static bool installSingleContainerPortalRing(BPFProgram& program, uint32_t slot, const uint8_t container[5])
{
  int ringFD = bpf_map_create(BPF_MAP_TYPE_ARRAY, nullptr, sizeof(__u32), sizeof(container_id), RING_SIZE, nullptr);
  if (ringFD < 0)
  {
    return false;
  }

  container_id entry = {};
  entry.hasID = true;
  std::memcpy(entry.value, container, sizeof(entry.value));

  bool ringFilled = true;
  for (uint32_t index = 0; index < RING_SIZE; ++index)
  {
    if (bpf_map_update_elem(ringFD, &index, &entry, BPF_ANY) != 0)
    {
      ringFilled = false;
      break;
    }
  }

  bool outerUpdated = false;
  if (ringFilled)
  {
    program.openMap("cid_rings"_ctv, [&](int mapFD) -> void {
      outerUpdated = mapFD >= 0 && bpf_map_update_elem(mapFD, &slot, &ringFD, BPF_ANY) == 0;
    });
  }

  close(ringFD);
  return ringFilled && outerUpdated;
}

static bool installWormholeExposure(BPFProgram& program,
                                    const portal_definition& portal,
                                    bool ipv6,
                                    const uint8_t container[5],
                                    __be16 targetPort,
                                    __u64 ownerGeneration)
{
  switchboard_wormhole_egress_binding binding = {};
  binding.port = portal.port;
  binding.proto = portal.proto;
  binding.owner_generation = ownerGeneration;

  if (ipv6)
  {
    std::memcpy(binding.addr6, portal.addr6, sizeof(binding.addr6));
    binding.is_ipv6 = 1;

    switchboard_wormhole_egress_key key = {};
    std::memcpy(key.container, container, sizeof(key.container));
    key.port = targetPort;
    key.proto = portal.proto;
    return updateProgramMapElement(program, "wh_egress"_ctv, key, binding);
  }

  binding.addr4 = portal.addr4;
  switchboard_wormhole_egress4_key sharedKey = {};
  sharedKey.addr = portal.addr4;
  sharedKey.port = targetPort;
  sharedKey.proto = portal.proto;
  switchboard_wormhole_egress_key containerKey = {};
  std::memcpy(containerKey.container, container, sizeof(containerKey.container));
  containerKey.ipv4 = 1;
  containerKey.port = targetPort;
  containerKey.proto = portal.proto;
  return updateProgramMapElement(program, "wh_egress4"_ctv, sharedKey, binding) &&
         updateProgramMapElement(program, "wh_egress"_ctv, containerKey, binding);
}

static void exerciseHostIngressGenericPortal(TestSuite& suite, bool ipv6, uint8_t proto)
{
  String ingressObjectPath = {};
  ingressObjectPath.assign(PRODIGY_TEST_BINARY_DIR);
  ingressObjectPath.append("/host.ingress.router.dev.ebpf.o"_ctv);

  BPFProgram ingressProgram = {};
  suite.expect(ingressProgram.load(ingressObjectPath, "host_ingress"_ctv),
               ipv6
                   ? (proto == IPPROTO_TCP ? "switchboard_host_ingress_ipv6_tcp_portal_loads_program" : "switchboard_host_ingress_ipv6_udp_portal_loads_program")
                   : (proto == IPPROTO_TCP ? "switchboard_host_ingress_ipv4_tcp_portal_loads_program" : "switchboard_host_ingress_ipv4_udp_portal_loads_program"));

  if (ingressProgram.prog_fd < 0)
  {
    return;
  }

  local_container_subnet6 localSubnet = {};
  localSubnet.dpfx = 0x01;
  localSubnet.mpfx[0] = 0x52;
  localSubnet.mpfx[1] = 0xdf;
  localSubnet.mpfx[2] = 0x39;
  ingressProgram.setArrayElement("lc_subnet"_ctv, 0, localSubnet);

  constexpr uint8_t containerFragment = 0x4e;
  uint32_t redirectIfidx = 93;
  ingressProgram.setArrayElement("ct_dev_map"_ctv, containerFragment, redirectIfidx);

  uint8_t containerID[5] = {localSubnet.dpfx, localSubnet.mpfx[0], localSubnet.mpfx[1], localSubnet.mpfx[2], containerFragment};
  portal_meta meta = {};
  meta.flags = 0;
  meta.slot = ipv6 ? (proto == IPPROTO_TCP ? 13u : 12u) : (proto == IPPROTO_TCP ? 11u : 10u);

  suite.expect(installSingleContainerPortalRing(ingressProgram, meta.slot, containerID),
               ipv6
                   ? (proto == IPPROTO_TCP ? "switchboard_host_ingress_ipv6_tcp_portal_installs_ring" : "switchboard_host_ingress_ipv6_udp_portal_installs_ring")
                   : (proto == IPPROTO_TCP ? "switchboard_host_ingress_ipv4_tcp_portal_installs_ring" : "switchboard_host_ingress_ipv4_udp_portal_installs_ring"));

  const uint16_t externalPortHost = proto == IPPROTO_TCP ? 443 : 4443;
  const uint16_t containerPortHost = proto == IPPROTO_TCP ? 18'443 : 18'444;
  portal_definition portal = {};
  portal.port = htons(externalPortHost);
  portal.proto = proto;

  struct in_addr external4 = {};
  struct in_addr client4 = {};
  uint8_t external6[16] = {};
  uint8_t client6[16] = {};
  if (ipv6)
  {
    suite.expect(inet_pton(AF_INET6, "2001:db8:100::44", external6) == 1,
                 proto == IPPROTO_TCP ? "switchboard_host_ingress_ipv6_tcp_portal_external_parses" : "switchboard_host_ingress_ipv6_udp_portal_external_parses");
    suite.expect(inet_pton(AF_INET6, "2001:db8:200::99", client6) == 1,
                 proto == IPPROTO_TCP ? "switchboard_host_ingress_ipv6_tcp_portal_client_parses" : "switchboard_host_ingress_ipv6_udp_portal_client_parses");
    std::memcpy(portal.addr6, external6, sizeof(portal.addr6));
  }
  else
  {
    suite.expect(inet_pton(AF_INET, "198.18.0.1", &external4) == 1,
                 proto == IPPROTO_TCP ? "switchboard_host_ingress_ipv4_tcp_portal_external_parses" : "switchboard_host_ingress_ipv4_udp_portal_external_parses");
    suite.expect(inet_pton(AF_INET, "203.0.113.99", &client4) == 1,
                 proto == IPPROTO_TCP ? "switchboard_host_ingress_ipv4_tcp_portal_client_parses" : "switchboard_host_ingress_ipv4_udp_portal_client_parses");
    portal.addr4 = external4.s_addr;
  }

  bool portalUpdated = false;
  ingressProgram.openMap("ext_portals"_ctv, [&](int mapFD) -> void {
    portalUpdated = mapFD >= 0 && bpf_map_update_elem(mapFD, &portal, &meta, BPF_ANY) == 0;
  });
  suite.expect(portalUpdated,
               ipv6
                   ? (proto == IPPROTO_TCP ? "switchboard_host_ingress_ipv6_tcp_portal_installs_portal" : "switchboard_host_ingress_ipv6_udp_portal_installs_portal")
                   : (proto == IPPROTO_TCP ? "switchboard_host_ingress_ipv4_tcp_portal_installs_portal" : "switchboard_host_ingress_ipv4_udp_portal_installs_portal"));

  switchboard_wormhole_target_key targetKey = {};
  targetKey.slot = meta.slot;
  std::memcpy(targetKey.container, containerID, sizeof(targetKey.container));
  uint16_t targetPort = htons(containerPortHost);
  bool targetUpdated = false;
  ingressProgram.openMap("wh_targets"_ctv, [&](int mapFD) -> void {
    targetUpdated = mapFD >= 0 && bpf_map_update_elem(mapFD, &targetKey, &targetPort, BPF_ANY) == 0;
  });
  suite.expect(targetUpdated,
               ipv6
                   ? (proto == IPPROTO_TCP ? "switchboard_host_ingress_ipv6_tcp_portal_installs_target_port" : "switchboard_host_ingress_ipv6_udp_portal_installs_target_port")
                   : (proto == IPPROTO_TCP ? "switchboard_host_ingress_ipv4_tcp_portal_installs_target_port" : "switchboard_host_ingress_ipv4_udp_portal_installs_target_port"));
  suite.expect(installWormholeExposure(ingressProgram, portal, ipv6, containerID, targetPort, meta.slot + 1u),
               ipv6
                   ? (proto == IPPROTO_TCP ? "switchboard_host_ingress_ipv6_tcp_portal_installs_exposure" : "switchboard_host_ingress_ipv6_udp_portal_installs_exposure")
                   : (proto == IPPROTO_TCP ? "switchboard_host_ingress_ipv4_tcp_portal_installs_exposure" : "switchboard_host_ingress_ipv4_udp_portal_installs_exposure"));

  std::vector<uint8_t> frame = ipv6
                                   ? makeIPv6L4EthernetFrame(client6, external6, proto, 49'152, externalPortHost)
                                   : makeIPv4L4EthernetFrame(client4, external4, proto, 49'152, externalPortHost);
  std::vector<uint8_t> output(frame.size());
  LIBBPF_OPTS(bpf_test_run_opts, opts,
              .data_in = frame.data(),
              .data_out = output.data(),
              .data_size_in = static_cast<__u32>(frame.size()),
              .data_size_out = static_cast<__u32>(output.size()),
              .repeat = 1, );

  int runResult = bpf_prog_test_run_opts(ingressProgram.prog_fd, &opts);
  suite.expect(runResult == 0,
               ipv6
                   ? (proto == IPPROTO_TCP ? "switchboard_host_ingress_ipv6_tcp_portal_test_run_succeeds" : "switchboard_host_ingress_ipv6_udp_portal_test_run_succeeds")
                   : (proto == IPPROTO_TCP ? "switchboard_host_ingress_ipv4_tcp_portal_test_run_succeeds" : "switchboard_host_ingress_ipv4_udp_portal_test_run_succeeds"));
  suite.expect(opts.retval == TC_ACT_REDIRECT,
               ipv6
                   ? (proto == IPPROTO_TCP ? "switchboard_host_ingress_ipv6_tcp_portal_redirects_to_container" : "switchboard_host_ingress_ipv6_udp_portal_redirects_to_container")
                   : (proto == IPPROTO_TCP ? "switchboard_host_ingress_ipv4_tcp_portal_redirects_to_container" : "switchboard_host_ingress_ipv4_udp_portal_redirects_to_container"));

  if (runResult == 0)
  {
    const struct ethhdr *outEth = reinterpret_cast<const struct ethhdr *>(output.data());
    if (ipv6 && opts.data_size_out >= sizeof(struct ethhdr) + sizeof(struct ipv6hdr))
    {
      const struct ipv6hdr *outIP = reinterpret_cast<const struct ipv6hdr *>(output.data() + sizeof(struct ethhdr));
      makeContainerIPv6(external6, localSubnet.dpfx, localSubnet.mpfx[0], localSubnet.mpfx[1], localSubnet.mpfx[2], containerFragment);
      suite.expect(outEth->h_proto == htons(ETH_P_IPV6),
                   proto == IPPROTO_TCP ? "switchboard_host_ingress_ipv6_tcp_portal_preserves_ethertype" : "switchboard_host_ingress_ipv6_udp_portal_preserves_ethertype");
      suite.expect(std::memcmp(outIP->daddr.s6_addr, external6, sizeof(outIP->daddr.s6_addr)) == 0,
                   proto == IPPROTO_TCP ? "switchboard_host_ingress_ipv6_tcp_portal_rewrites_destination" : "switchboard_host_ingress_ipv6_udp_portal_rewrites_destination");
      if (proto == IPPROTO_TCP)
      {
        const struct tcphdr *outTCP = reinterpret_cast<const struct tcphdr *>(outIP + 1);
        suite.expect(outTCP->dest == targetPort, "switchboard_host_ingress_ipv6_tcp_portal_rewrites_container_port");
      }
      else
      {
        const struct udphdr *outUDP = reinterpret_cast<const struct udphdr *>(outIP + 1);
        suite.expect(outUDP->dest == targetPort, "switchboard_host_ingress_ipv6_udp_portal_rewrites_container_port");
      }
    }
    else if (!ipv6 && opts.data_size_out >= sizeof(struct ethhdr) + sizeof(struct iphdr))
    {
      const struct iphdr *outIP = reinterpret_cast<const struct iphdr *>(output.data() + sizeof(struct ethhdr));
      suite.expect(outEth->h_proto == htons(ETH_P_IP),
                   proto == IPPROTO_TCP ? "switchboard_host_ingress_ipv4_tcp_portal_preserves_ethertype" : "switchboard_host_ingress_ipv4_udp_portal_preserves_ethertype");
      suite.expect(outIP->daddr == external4.s_addr,
                   proto == IPPROTO_TCP ? "switchboard_host_ingress_ipv4_tcp_portal_preserves_external_destination" : "switchboard_host_ingress_ipv4_udp_portal_preserves_external_destination");
      if (proto == IPPROTO_TCP)
      {
        const struct tcphdr *outTCP = reinterpret_cast<const struct tcphdr *>(outIP + 1);
        suite.expect(outTCP->dest == targetPort, "switchboard_host_ingress_ipv4_tcp_portal_rewrites_container_port");
      }
      else
      {
        const struct udphdr *outUDP = reinterpret_cast<const struct udphdr *>(outIP + 1);
        suite.expect(outUDP->dest == targetPort, "switchboard_host_ingress_ipv4_udp_portal_rewrites_container_port");
      }
    }
  }

  ingressProgram.close();
}

static void exerciseHostIngressIPv6TCPPortalBrowserSizedPayload(TestSuite& suite)
{
  const char *label = "switchboard_host_ingress_ipv6_tcp_portal_browser_sized_payload";
  auto expectNamed = [&](bool condition, const char *suffix) -> void {
    char name[256] = {};
    std::snprintf(name, sizeof(name), "%s_%s", label, suffix);
    suite.expect(condition, name);
  };

  String ingressObjectPath = {};
  ingressObjectPath.assign(PRODIGY_TEST_BINARY_DIR);
  ingressObjectPath.append("/host.ingress.router.dev.ebpf.o"_ctv);

  BPFProgram ingressProgram = {};
  expectNamed(ingressProgram.load(ingressObjectPath, "host_ingress"_ctv), "loads_program");
  if (ingressProgram.prog_fd < 0)
  {
    return;
  }

  local_container_subnet6 localSubnet = {};
  localSubnet.dpfx = 0x01;
  localSubnet.mpfx[0] = 0x52;
  localSubnet.mpfx[1] = 0xdf;
  localSubnet.mpfx[2] = 0x39;
  ingressProgram.setArrayElement("lc_subnet"_ctv, 0, localSubnet);

  constexpr uint8_t containerFragment = 0x62;
  uint32_t redirectIfidx = 94;
  ingressProgram.setArrayElement("ct_dev_map"_ctv, containerFragment, redirectIfidx);

  uint8_t containerID[5] = {localSubnet.dpfx, localSubnet.mpfx[0], localSubnet.mpfx[1], localSubnet.mpfx[2], containerFragment};
  portal_meta meta = {};
  meta.flags = 0;
  meta.slot = 14u;
  expectNamed(installSingleContainerPortalRing(ingressProgram, meta.slot, containerID), "installs_ring");

  uint8_t external6[16] = {};
  uint8_t client6[16] = {};
  expectNamed(inet_pton(AF_INET6, "2602:fac0:0:12ab:34cd::1", external6) == 1, "external_address_parses");
  expectNamed(inet_pton(AF_INET6, "2001:db8:100::1", client6) == 1, "client_address_parses");

  portal_definition portal = {};
  std::memcpy(portal.addr6, external6, sizeof(portal.addr6));
  portal.port = htons(444);
  portal.proto = IPPROTO_TCP;
  expectNamed(updateProgramMapElement(ingressProgram, "ext_portals"_ctv, portal, meta), "installs_portal");

  switchboard_wormhole_target_key targetKey = {};
  targetKey.slot = meta.slot;
  std::memcpy(targetKey.container, containerID, sizeof(targetKey.container));
  uint16_t targetPort = htons(8444);
  expectNamed(updateProgramMapElement(ingressProgram, "wh_targets"_ctv, targetKey, targetPort), "installs_target_port");
  expectNamed(installWormholeExposure(ingressProgram, portal, true, containerID, targetPort, meta.slot + 1u),
              "installs_exposure");

  std::vector<uint8_t> frame = makeIPv6TCPPortalFrameWithOptionsAndPayload(
      client6,
      external6,
      42'186,
      444,
      12,
      2020);
  expectNamed(frame.size() == 2106u, "matches_failed_browser_frame_size");

  std::vector<uint8_t> output(frame.size());
  LIBBPF_OPTS(bpf_test_run_opts, opts,
              .data_in = frame.data(),
              .data_out = output.data(),
              .data_size_in = static_cast<__u32>(frame.size()),
              .data_size_out = static_cast<__u32>(output.size()),
              .repeat = 1, );

  int runResult = bpf_prog_test_run_opts(ingressProgram.prog_fd, &opts);
  expectNamed(runResult == 0, "test_run_succeeds");
  expectNamed(opts.retval == TC_ACT_REDIRECT, "redirects_to_container");

  if (runResult == 0 && opts.data_size_out >= sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + sizeof(struct tcphdr))
  {
    const struct ethhdr *outEth = reinterpret_cast<const struct ethhdr *>(output.data());
    const struct ipv6hdr *outIP = reinterpret_cast<const struct ipv6hdr *>(output.data() + sizeof(struct ethhdr));
    const struct tcphdr *outTCP = reinterpret_cast<const struct tcphdr *>(outIP + 1);
    uint8_t expectedDestination[16] = {};
    std::memcpy(expectedDestination, external6, sizeof(expectedDestination));
    makeContainerIPv6(expectedDestination, localSubnet.dpfx, localSubnet.mpfx[0], localSubnet.mpfx[1], localSubnet.mpfx[2], containerFragment);

    expectNamed(outEth->h_proto == htons(ETH_P_IPV6), "preserves_ethertype");
    expectNamed(std::memcmp(outIP->daddr.s6_addr, expectedDestination, sizeof(outIP->daddr.s6_addr)) == 0, "rewrites_destination");
    expectNamed(outTCP->dest == targetPort, "rewrites_container_port");
    expectNamed(ntohs(outIP->payload_len) == 2052u, "preserves_tcp_segment_size");

    std::vector<uint8_t> expectedSegment(reinterpret_cast<const uint8_t *>(outTCP),
                                         reinterpret_cast<const uint8_t *>(outTCP) + ntohs(outIP->payload_len));
    reinterpret_cast<struct tcphdr *>(expectedSegment.data())->check = 0;
    uint16_t expectedChecksum = htons(checksumIPv6Transport(outIP->saddr.s6_addr,
                                                            outIP->daddr.s6_addr,
                                                            IPPROTO_TCP,
                                                            expectedSegment.data(),
                                                            expectedSegment.size()));
    expectNamed(outTCP->check == expectedChecksum, "recomputes_transport_checksum");
  }

  ingressProgram.close();
}

static void exerciseHostIngressPlainLocalIPv6(TestSuite& suite, uint8_t proto)
{
  const char *label = proto == IPPROTO_TCP
                          ? "switchboard_host_ingress_plain_local_ipv6_tcp"
                          : "switchboard_host_ingress_plain_local_ipv6_udp";
  auto expectNamed = [&](bool condition, const char *suffix) -> void {
    char name[256] = {};
    std::snprintf(name, sizeof(name), "%s_%s", label, suffix);
    suite.expect(condition, name);
  };

  String ingressObjectPath = {};
  ingressObjectPath.assign(PRODIGY_TEST_BINARY_DIR);
  ingressObjectPath.append("/host.ingress.router.ebpf.o"_ctv);

  BPFProgram ingressProgram = {};
  expectNamed(ingressProgram.load(ingressObjectPath, "host_ingress"_ctv), "loads_program");
  if (ingressProgram.prog_fd < 0)
  {
    return;
  }

  local_container_subnet6 localSubnet = {};
  localSubnet.dpfx = 0x01;
  localSubnet.mpfx[0] = 0x52;
  localSubnet.mpfx[1] = 0xdf;
  localSubnet.mpfx[2] = 0x39;
  ingressProgram.setArrayElement("lc_subnet"_ctv, 0, localSubnet);

  constexpr uint8_t containerFragment = 0x4e;
  uint32_t redirectIfidx = 7;
  ingressProgram.setArrayElement("ct_dev_map"_ctv, containerFragment, redirectIfidx);

  uint8_t source6[16] = {0x26, 0x02, 0xfa, 0xc0, 0, 0, 0x12, 0xab, 0xff, 0xff, 0, 0, 0, 0, 0, 0x01};
  uint8_t destination6[16] = {};
  makeContainerIPv6(destination6, localSubnet.dpfx, localSubnet.mpfx[0], localSubnet.mpfx[1], localSubnet.mpfx[2], containerFragment);

  std::vector<uint8_t> frame = makeIPv6L4EthernetFrame(source6, destination6, proto, 49'152, 18'403);
  std::vector<uint8_t> output(frame.size());
  LIBBPF_OPTS(bpf_test_run_opts, opts,
              .data_in = frame.data(),
              .data_out = output.data(),
              .data_size_in = static_cast<__u32>(frame.size()),
              .data_size_out = static_cast<__u32>(output.size()),
              .repeat = 1, );

  int runResult = bpf_prog_test_run_opts(ingressProgram.prog_fd, &opts);
  expectNamed(runResult == 0, "test_run_succeeds");
  expectNamed(opts.retval == TC_ACT_REDIRECT, "redirects_to_container_before_overlay_pull");
  expectNamed(opts.data_size_out == frame.size(), "preserves_packet_size");

  if (runResult == 0 && opts.data_size_out >= sizeof(struct ethhdr) + sizeof(struct ipv6hdr))
  {
    const struct ethhdr *outEth = reinterpret_cast<const struct ethhdr *>(output.data());
    const struct ipv6hdr *outIPv6 = reinterpret_cast<const struct ipv6hdr *>(output.data() + sizeof(struct ethhdr));
    expectNamed(outEth->h_proto == htons(ETH_P_IPV6), "preserves_ethertype");
    expectNamed(std::memcmp(outIPv6->daddr.s6_addr, destination6, sizeof(destination6)) == 0, "preserves_destination");
    expectNamed(outIPv6->nexthdr == proto, "preserves_protocol");
  }

  ingressProgram.close();
}

static void exerciseHostIngressHostedIngressRoute(TestSuite& suite, bool ipv6, uint8_t proto)
{
  const char *label = ipv6
                          ? (proto == IPPROTO_TCP ? "switchboard_host_ingress_hosted_ingress_ipv6_tcp" : "switchboard_host_ingress_hosted_ingress_ipv6_udp")
                          : (proto == IPPROTO_TCP ? "switchboard_host_ingress_hosted_ingress_ipv4_tcp" : "switchboard_host_ingress_hosted_ingress_ipv4_udp");
  auto expectNamed = [&](bool condition, const char *suffix) -> void {
    char name[256] = {};
    std::snprintf(name, sizeof(name), "%s_%s", label, suffix);
    suite.expect(condition, name);
  };

  String ingressObjectPath = {};
  ingressObjectPath.assign(PRODIGY_TEST_BINARY_DIR);
  ingressObjectPath.append("/host.ingress.router.ebpf.o"_ctv);

  BPFProgram ingressProgram = {};
  expectNamed(ingressProgram.load(ingressObjectPath, "host_ingress"_ctv), "loads_program");
  if (ingressProgram.prog_fd < 0)
  {
    return;
  }

  mac localMAC = {};
  localMAC.mac[0] = 0x02;
  localMAC.mac[1] = 0x42;
  localMAC.mac[2] = 0xac;
  localMAC.mac[3] = 0x11;
  localMAC.mac[4] = 0x00;
  localMAC.mac[5] = 0x0a;
  ingressProgram.setArrayElement("mac_map"_ctv, 0, localMAC);

  mac gatewayMAC = {};
  gatewayMAC.mac[0] = 0x02;
  gatewayMAC.mac[1] = 0x42;
  gatewayMAC.mac[2] = 0xac;
  gatewayMAC.mac[3] = 0x11;
  gatewayMAC.mac[4] = 0x00;
  gatewayMAC.mac[5] = 0x01;
  ingressProgram.setArrayElement("gw_mac_map"_ctv, 0, gatewayMAC);

  const uint32_t machineFragment = switchboardMakeOverlayMachineIdentity(1, 0x000002u);
  if (ipv6)
  {
    switchboard_overlay_hosted_ingress_route6 hosted = {};
    hosted.machine_fragment = machineFragment;
    switchboard_overlay_prefix6_key hostedKey = switchboardMakeOverlayPrefix6Key(makePrefix("2001:db8::1/128"));
    expectNamed(updateProgramMapElement(ingressProgram, "ovl_host6"_ctv, hostedKey, hosted),
                "sets_hosted_route");
  }
  else
  {
    switchboard_overlay_hosted_ingress_route4 hosted = {};
    hosted.machine_fragment = machineFragment;
    switchboard_overlay_prefix4_key hostedKey = switchboardMakeOverlayPrefix4Key(makePrefix("198.18.0.1/32"));
    expectNamed(updateProgramMapElement(ingressProgram, "ovl_host4"_ctv, hostedKey, hosted),
                "sets_hosted_route");
  }

  switchboard_overlay_machine_route route = {};
  route.family = SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6;
  route.use_gateway_mac = 1;
  parseIPv6Bytes("fd00:10::a", route.source6);
  parseIPv6Bytes("fd00:10::b", route.next_hop6);
  switchboard_overlay_machine_route_key routeKey = switchboardMakeOverlayMachineRouteKey(machineFragment);
  expectNamed(updateProgramMapElement(ingressProgram, "ovl_mach_full"_ctv, routeKey, route),
              "sets_machine_route");

  struct in_addr source4 = {};
  struct in_addr destination4 = {};
  uint8_t source6[16] = {};
  uint8_t destination6[16] = {};
  std::vector<uint8_t> frame;
  if (ipv6)
  {
    parseIPv6Bytes("2001:db8::77", source6);
    parseIPv6Bytes("2001:db8::1", destination6);
    frame = makeIPv6L4EthernetFrame(source6, destination6, proto, 49'152, 443);
  }
  else
  {
    expectNamed(inet_pton(AF_INET, "198.18.0.77", &source4) == 1, "parses_source");
    expectNamed(inet_pton(AF_INET, "198.18.0.1", &destination4) == 1, "parses_destination");
    frame = makeIPv4L4EthernetFrame(source4, destination4, proto, 49'152, 443);
  }

  std::vector<uint8_t> output(frame.size() + sizeof(struct ipv6hdr) + 64u);
  LIBBPF_OPTS(bpf_test_run_opts, opts,
              .data_in = frame.data(),
              .data_out = output.data(),
              .data_size_in = static_cast<__u32>(frame.size()),
              .data_size_out = static_cast<__u32>(output.size()),
              .repeat = 1, );

  int runResult = bpf_prog_test_run_opts(ingressProgram.prog_fd, &opts);
  expectNamed(runResult == 0, "test_run_succeeds");
  expectNamed(opts.retval == TC_ACT_REDIRECT, "redirects_physical_next_hop_after_hosted_encap");
  expectNamed(opts.data_size_out == frame.size() + sizeof(struct ipv6hdr), "adds_outer_ipv6_header");

  if (runResult == 0 && opts.data_size_out >= frame.size() + sizeof(struct ipv6hdr))
  {
    const struct ethhdr *outEth = reinterpret_cast<const struct ethhdr *>(output.data());
    const struct ipv6hdr *outer6 = reinterpret_cast<const struct ipv6hdr *>(output.data() + sizeof(struct ethhdr));
    uint8_t expectedOuterSrc[16] = {};
    uint8_t expectedOuterDst[16] = {};
    parseIPv6Bytes("fd00:10::a", expectedOuterSrc);
    parseIPv6Bytes("fd00:10::b", expectedOuterDst);

    expectNamed(outEth->h_proto == htons(ETH_P_IPV6), "sets_outer_ipv6_ethertype");
    expectNamed(outer6->nexthdr == (ipv6 ? IPPROTO_IPV6 : IPPROTO_IPIP), "sets_outer_next_header");
    expectNamed(std::memcmp(outer6->saddr.s6_addr, expectedOuterSrc, sizeof(expectedOuterSrc)) == 0, "sets_outer_source");
    expectNamed(std::memcmp(outer6->daddr.s6_addr, expectedOuterDst, sizeof(expectedOuterDst)) == 0, "sets_outer_destination");

    if (ipv6)
    {
      const struct ipv6hdr *inner6 = outer6 + 1;
      expectNamed(std::memcmp(inner6->daddr.s6_addr, destination6, sizeof(destination6)) == 0,
                  "preserves_inner_destination");
      expectNamed(inner6->nexthdr == proto, "preserves_inner_protocol");
    }
    else
    {
      const struct iphdr *inner4 = reinterpret_cast<const struct iphdr *>(outer6 + 1);
      expectNamed(inner4->daddr == destination4.s_addr, "preserves_inner_destination");
      expectNamed(inner4->protocol == proto, "preserves_inner_protocol");
    }
  }

  ingressProgram.close();
}

// Gives a test frame distinct Ethernet addresses and a patterned payload, so a
// reply can be checked for exchanged addresses and an exact quote. IPv4 frames
// also forbid fragmentation, as TCP and QUIC senders do.
static std::vector<uint8_t> markRefusableFrame(std::vector<uint8_t> frame)
{
  struct ethhdr *eth = reinterpret_cast<struct ethhdr *>(frame.data());
  const uint8_t receiver[ETH_ALEN] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x0a};
  const uint8_t sender[ETH_ALEN] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x0b};
  std::memcpy(eth->h_dest, receiver, ETH_ALEN);
  std::memcpy(eth->h_source, sender, ETH_ALEN);
  size_t transport = sizeof(struct ethhdr);
  uint8_t protocol = 0;
  if (eth->h_proto == htons(ETH_P_IP))
  {
    struct iphdr *ip4 = reinterpret_cast<struct iphdr *>(frame.data() + sizeof(struct ethhdr));
    ip4->frag_off = htons(IP_DF);
    transport += sizeof(struct iphdr);
    protocol = ip4->protocol;
  }
  else
  {
    transport += sizeof(struct ipv6hdr);
    protocol = reinterpret_cast<struct ipv6hdr *>(frame.data() + sizeof(struct ethhdr))->nexthdr;
  }
  const size_t payload = transport + (protocol == IPPROTO_TCP ? sizeof(struct tcphdr) : sizeof(struct udphdr));
  for (size_t index = payload; index < frame.size(); index += 1)
  {
    frame[index] = uint8_t(index * 7u + 3u);
  }
  return frame;
}

static uint32_t onesComplementSum(const uint8_t *bytes, size_t size, uint32_t sum = 0)
{
  for (size_t index = 0; index + 1 < size; index += 2)
  {
    sum += uint32_t(bytes[index]) << 8 | bytes[index + 1];
  }
  if (size & 1u)
  {
    sum += uint32_t(bytes[size - 1]) << 8;
  }
  while (sum >> 16)
  {
    sum = (sum & 0xffffu) + (sum >> 16);
  }
  return sum;
}

// An ICMPv6 Packet Too Big or ICMP Fragmentation Needed reply to `refused`:
// addressed back to its sender from the address it named, carrying the MTU,
// with valid checksums and the refused packet quoted byte for byte. A TC reply
// may hold a different quoted transport checksum: the value a pending
// checksum fill would reproduce, so its own checksum stays valid either way.
static bool tooBigAnswers(const uint8_t *reply, size_t replySize, const std::vector<uint8_t>& refused, uint32_t mtu, bool settledTransportChecksum)
{
  const auto *refusedEth = reinterpret_cast<const struct ethhdr *>(refused.data());
  const auto *eth = reinterpret_cast<const struct ethhdr *>(reply);
  const bool ipv6 = refusedEth->h_proto == htons(ETH_P_IPV6);
  const size_t added = ipv6 ? 48u : 28u;
  const size_t quoteBytes = ipv6 ? 1232u : 548u;
  if (replySize != sizeof(struct ethhdr) + added + quoteBytes || refused.size() < sizeof(struct ethhdr) + quoteBytes ||
      eth->h_proto != refusedEth->h_proto ||
      std::memcmp(eth->h_dest, refusedEth->h_source, ETH_ALEN) != 0 ||
      std::memcmp(eth->h_source, refusedEth->h_dest, ETH_ALEN) != 0)
  {
    return false;
  }

  const uint8_t *icmp = reply + sizeof(struct ethhdr) + added - 8u;
  const uint8_t *quote = icmp + 8;
  const uint8_t *refusedL3 = refused.data() + sizeof(struct ethhdr);
  uint8_t protocol = 0;
  if (ipv6)
  {
    const auto *ip6 = reinterpret_cast<const struct ipv6hdr *>(reply + sizeof(struct ethhdr));
    const auto *original = reinterpret_cast<const struct ipv6hdr *>(refusedL3);
    protocol = original->nexthdr;
    uint8_t pseudo[40] = {};
    std::memcpy(pseudo, ip6->saddr.s6_addr, 16);
    std::memcpy(pseudo + 16, ip6->daddr.s6_addr, 16);
    pseudo[34] = uint8_t((8u + quoteBytes) >> 8);
    pseudo[35] = uint8_t(8u + quoteBytes);
    pseudo[39] = IPPROTO_ICMPV6;
    if (ip6->version != 6 || ntohs(ip6->payload_len) != 8u + quoteBytes || ip6->nexthdr != IPPROTO_ICMPV6 ||
        std::memcmp(ip6->saddr.s6_addr, original->daddr.s6_addr, 16) != 0 ||
        std::memcmp(ip6->daddr.s6_addr, original->saddr.s6_addr, 16) != 0 ||
        icmp[0] != ICMP6_PACKET_TOO_BIG || icmp[1] != 0 ||
        (uint32_t(icmp[4]) << 24 | uint32_t(icmp[5]) << 16 | uint32_t(icmp[6]) << 8 | icmp[7]) != mtu ||
        onesComplementSum(icmp, 8u + quoteBytes, onesComplementSum(pseudo, sizeof(pseudo))) != 0xffffu)
    {
      return false;
    }
  }
  else
  {
    const auto *ip4 = reinterpret_cast<const struct iphdr *>(reply + sizeof(struct ethhdr));
    const auto *original = reinterpret_cast<const struct iphdr *>(refusedL3);
    protocol = original->protocol;
    if (ip4->version != 4 || ip4->ihl != 5 || ntohs(ip4->tot_len) != added + quoteBytes || ip4->protocol != IPPROTO_ICMP ||
        ip4->saddr != original->daddr || ip4->daddr != original->saddr ||
        onesComplementSum(reinterpret_cast<const uint8_t *>(ip4), sizeof(*ip4)) != 0xffffu ||
        icmp[0] != ICMP_DEST_UNREACH || icmp[1] != ICMP_FRAG_NEEDED ||
        (uint32_t(icmp[6]) << 8 | icmp[7]) != mtu ||
        onesComplementSum(icmp, 8u + quoteBytes) != 0xffffu)
    {
      return false;
    }
  }

  const size_t transport = ipv6 ? sizeof(struct ipv6hdr) : sizeof(struct iphdr);
  const size_t field = transport + (protocol == IPPROTO_TCP ? 16u : 6u);
  for (size_t index = 0; index < quoteBytes; index += 1)
  {
    if ((index == field || index == field + 1) && settledTransportChecksum)
    {
      continue;
    }
    if (quote[index] != refusedL3[index])
    {
      return false;
    }
  }
  if (settledTransportChecksum)
  {
    // A late CHECKSUM_PARTIAL fill writes ~sum(quoted transport bytes) into the
    // field; the field already holds that value, up to 0x0000 == 0xffff.
    const uint16_t held = uint16_t(quote[field] << 8 | quote[field + 1]);
    std::vector<uint8_t> range(quote + transport, quote + quoteBytes);
    const uint16_t filled = uint16_t(~onesComplementSum(range.data(), range.size()) & 0xffffu);
    if (!(held == filled || (held == 0 && filled == 0xffffu) || (held == 0xffffu && filled == 0)))
    {
      return false;
    }
  }
  return true;
}

static uint64_t perCPUCounterAt(BPFProgram& program, StringType auto&& mapName, uint32_t key)
{
  const int cpus = libbpf_num_possible_cpus();
  if (cpus <= 0)
  {
    return UINT64_MAX;
  }
  std::vector<uint64_t> values(size_t(cpus), 0);
  bool found = false;
  program.openMap(mapName, [&](int mapFD) -> void {
    found = mapFD >= 0 && bpf_map_lookup_elem(mapFD, &key, values.data()) == 0;
  });
  if (!found)
  {
    return UINT64_MAX;
  }
  uint64_t total = 0;
  for (uint64_t value : values)
  {
    total += value;
  }
  return total;
}

// Hosted ingress adds a 40-byte IPv6 header toward the prefix owner out of
// the device the packet arrived on. A packet that fills that device's MTU cannot
// take it: the sender is told the MTU that leaves room, and the refusal is
// counted. A packet that leaves room is carried.
static void exerciseHostIngressHostedIngressBudget(TestSuite& suite, bool ipv6, uint8_t proto)
{
  char label[128] = {};
  std::snprintf(label, sizeof(label), "switchboard_host_ingress_hosted_ingress_budget_ipv%u_%s", ipv6 ? 6u : 4u,
                proto == IPPROTO_TCP ? "tcp" : "udp");
  auto expectNamed = [&](bool condition, const char *suffix) -> void {
    char name[256] = {};
    std::snprintf(name, sizeof(name), "%s_%s", label, suffix);
    suite.expect(condition, name);
  };

  // A 1500-byte arrival device, as Neuron records it for the program.
  const uint32_t deviceMTU = 1500;
  const uint32_t roomMTU = deviceMTU - uint32_t(sizeof(struct ipv6hdr));

  String ingressObjectPath = {};
  ingressObjectPath.assign(PRODIGY_TEST_BINARY_DIR);
  ingressObjectPath.append("/host.ingress.router.ebpf.o"_ctv);
  BPFProgram ingressProgram = {};
  expectNamed(ingressProgram.load(ingressObjectPath, "host_ingress"_ctv), "loads_program");
  if (ingressProgram.prog_fd < 0)
  {
    return;
  }
  mac localMAC = {.mac = {0x02, 0x42, 0xac, 0x11, 0x00, 0x0a}};
  mac gatewayMAC = {.mac = {0x02, 0x42, 0xac, 0x11, 0x00, 0x01}};
  ingressProgram.setArrayElement("mac_map"_ctv, 0, localMAC);
  ingressProgram.setArrayElement("gw_mac_map"_ctv, 0, gatewayMAC);
  expectNamed(updateProgramMapElement(ingressProgram, "sb_dev_mtu"_ctv, uint32_t(0), deviceMTU), "sets_device_mtu");

  const uint32_t machineFragment = switchboardMakeOverlayMachineIdentity(1, 0x000002u);
  if (ipv6)
  {
    switchboard_overlay_hosted_ingress_route6 hosted = {};
    hosted.machine_fragment = machineFragment;
    expectNamed(updateProgramMapElement(ingressProgram, "ovl_host6"_ctv,
                                        switchboardMakeOverlayPrefix6Key(makePrefix("2001:db8::1/128")), hosted),
                "sets_hosted_route");
  }
  else
  {
    switchboard_overlay_hosted_ingress_route4 hosted = {};
    hosted.machine_fragment = machineFragment;
    expectNamed(updateProgramMapElement(ingressProgram, "ovl_host4"_ctv,
                                        switchboardMakeOverlayPrefix4Key(makePrefix("198.18.0.1/32")), hosted),
                "sets_hosted_route");
  }
  switchboard_overlay_machine_route route = {};
  route.family = SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6;
  route.use_gateway_mac = 1;
  parseIPv6Bytes("fd00:10::a", route.source6);
  parseIPv6Bytes("fd00:10::b", route.next_hop6);
  expectNamed(updateProgramMapElement(ingressProgram, "ovl_mach_full"_ctv, switchboardMakeOverlayMachineRouteKey(machineFragment), route),
              "sets_machine_route");

  auto frameOfL3Bytes = [&](uint32_t l3Bytes) -> std::vector<uint8_t> {
    const size_t headers = (ipv6 ? sizeof(struct ipv6hdr) : sizeof(struct iphdr)) +
                           (proto == IPPROTO_TCP ? sizeof(struct tcphdr) : sizeof(struct udphdr));
    if (ipv6)
    {
      uint8_t source[16] = {};
      uint8_t destination[16] = {};
      parseIPv6Bytes("2001:db8::77", source);
      parseIPv6Bytes("2001:db8::1", destination);
      return markRefusableFrame(makeIPv6L4EthernetFrame(source, destination, proto, 49'152, 443, l3Bytes - headers));
    }
    return markRefusableFrame(makeIPv4L4EthernetFrame(parseIPv4Address("198.18.0.77"), parseIPv4Address("198.18.0.1"), proto,
                                                      49'152, 443, l3Bytes - headers));
  };
  auto run = [&](const std::vector<uint8_t>& frame, std::vector<uint8_t>& output) -> uint32_t {
    output.assign(frame.size() + 128u, 0);
    LIBBPF_OPTS(bpf_test_run_opts, opts,
                .data_in = frame.data(), .data_out = output.data(),
                .data_size_in = static_cast<__u32>(frame.size()),
                .data_size_out = static_cast<__u32>(output.size()),
                .repeat = 1, );
    if (bpf_prog_test_run_opts(ingressProgram.prog_fd, &opts) != 0)
    {
      return UINT32_MAX;
    }
    output.resize(opts.data_size_out);
    return opts.retval;
  };

  std::vector<uint8_t> output;
  const std::vector<uint8_t> fitting = frameOfL3Bytes(roomMTU);
  const uint64_t refusedBefore = perCPUCounterAt(ingressProgram, "sb_mtu_drop"_ctv, 0);
  expectNamed(run(fitting, output) == TC_ACT_REDIRECT && output.size() == fitting.size() + sizeof(struct ipv6hdr) &&
                  std::memcmp(output.data() + sizeof(struct ethhdr) + sizeof(struct ipv6hdr), fitting.data() + sizeof(struct ethhdr),
                              fitting.size() - sizeof(struct ethhdr)) == 0,
              "packet_leaving_room_is_encapsulated_once");
  expectNamed(perCPUCounterAt(ingressProgram, "sb_mtu_drop"_ctv, 0) == refusedBefore, "packet_leaving_room_is_not_counted");

  const std::vector<uint8_t> oversized = frameOfL3Bytes(roomMTU + 1u);
  const uint64_t answeredBefore = perCPUCounterAt(ingressProgram, "sb_mtu_drop"_ctv, 1);
  const uint32_t oversizedVerdict = run(oversized, output);
  expectNamed(oversizedVerdict == TC_ACT_REDIRECT && tooBigAnswers(output.data(), output.size(), oversized, roomMTU, true),
              "packet_filling_the_device_is_answered_with_room_mtu");
  expectNamed(perCPUCounterAt(ingressProgram, "sb_mtu_drop"_ctv, 0) == refusedBefore + 1u &&
                  perCPUCounterAt(ingressProgram, "sb_mtu_drop"_ctv, 1) == answeredBefore + 1u,
              "packet_filling_the_device_is_counted");

  ingressProgram.close();
}

static void exerciseHostIngressRemotePortalRoute(TestSuite& suite, bool ipv6, uint8_t proto, bool ipv6Underlay)
{
  char label[128] = {};
  std::snprintf(label,
                sizeof(label),
                "switchboard_host_ingress_remote_portal_ipv%u_%s_ipv%u_underlay",
                ipv6 ? 6u : 4u,
                proto == IPPROTO_TCP ? "tcp" : "udp",
                ipv6Underlay ? 6u : 4u);
  auto expectNamed = [&](bool condition, const char *suffix) -> void {
    char name[256] = {};
    std::snprintf(name, sizeof(name), "%s_%s", label, suffix);
    suite.expect(condition, name);
  };

  String ingressObjectPath = {};
  ingressObjectPath.assign(PRODIGY_TEST_BINARY_DIR);
  ingressObjectPath.append("/host.ingress.router.dev.ebpf.o"_ctv);

  BPFProgram ingressProgram = {};
  expectNamed(ingressProgram.load(ingressObjectPath, "host_ingress"_ctv), "loads_program");
  if (ingressProgram.prog_fd < 0)
  {
    return;
  }

  local_container_subnet6 localSubnet = {};
  localSubnet.dpfx = 0x01;
  localSubnet.mpfx[0] = 0x52;
  localSubnet.mpfx[1] = 0xdf;
  localSubnet.mpfx[2] = 0x39;
  ingressProgram.setArrayElement("lc_subnet"_ctv, 0, localSubnet);

  uint8_t remoteContainerID[5] = {0x01, 0x16, 0x25, 0x5b, 0x4e};
  const uint32_t remoteMachineFragment = switchboardMakeOverlayMachineIdentity(1, 0x0016255bu);
  portal_meta meta = {};
  meta.slot = ipv6 ? (proto == IPPROTO_TCP ? 23u : 22u) : (proto == IPPROTO_TCP ? 21u : 20u);
  expectNamed(installSingleContainerPortalRing(ingressProgram, meta.slot, remoteContainerID),
              "installs_remote_target_ring");

  const uint16_t externalPortHost = proto == IPPROTO_TCP ? 443 : 4443;
  portal_definition portal = {};
  portal.port = htons(externalPortHost);
  portal.proto = proto;

  struct in_addr external4 = {};
  struct in_addr client4 = {};
  uint8_t external6[16] = {};
  uint8_t client6[16] = {};
  if (ipv6)
  {
    expectNamed(inet_pton(AF_INET6, "2001:db8:100::44", external6) == 1, "parses_external");
    expectNamed(inet_pton(AF_INET6, "2001:db8:200::99", client6) == 1, "parses_client");
    std::memcpy(portal.addr6, external6, sizeof(portal.addr6));

    switchboard_overlay_hosted_ingress_route6 hosted = {};
    hosted.machine_fragment = remoteMachineFragment;
    switchboard_overlay_prefix6_key hostedKey = switchboardMakeOverlayPrefix6Key(makePrefix("2001:db8:100::44/128"));
    expectNamed(updateProgramMapElement(ingressProgram, "ovl_host6"_ctv, hostedKey, hosted),
                "sets_hosted_route");
  }
  else
  {
    expectNamed(inet_pton(AF_INET, "198.18.0.1", &external4) == 1, "parses_external");
    expectNamed(inet_pton(AF_INET, "203.0.113.99", &client4) == 1, "parses_client");
    portal.addr4 = external4.s_addr;

    switchboard_overlay_hosted_ingress_route4 hosted = {};
    hosted.machine_fragment = remoteMachineFragment;
    switchboard_overlay_prefix4_key hostedKey = switchboardMakeOverlayPrefix4Key(makePrefix("198.18.0.1/32"));
    expectNamed(updateProgramMapElement(ingressProgram, "ovl_host4"_ctv, hostedKey, hosted),
                "sets_hosted_route");
  }

  expectNamed(updateProgramMapElement(ingressProgram, "ext_portals"_ctv, portal, meta),
              "installs_portal");
  switchboard_wormhole_target_key targetKey = {};
  targetKey.slot = meta.slot;
  std::memcpy(targetKey.container, remoteContainerID, sizeof(targetKey.container));
  __be16 targetPort = htons(proto == IPPROTO_TCP ? 18'443 : 18'444);
  expectNamed(updateProgramMapElement(ingressProgram, "wh_targets"_ctv, targetKey, targetPort),
              "installs_selected_target_binding");

  switchboard_overlay_machine_route route = {};
  route.family = ipv6Underlay ? SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6 : SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV4;
  route.use_gateway_mac = 1;
  if (ipv6Underlay)
  {
    parseIPv6Bytes("fd00:10::a", route.source6);
    parseIPv6Bytes("fd00:10::b", route.next_hop6);
  }
  else
  {
    route.source4 = parseIPv4Address("192.0.2.10").s_addr;
    route.next_hop4 = parseIPv4Address("192.0.2.11").s_addr;
  }
  switchboard_overlay_machine_route_key routeKey = switchboardMakeOverlayMachineRouteKey(remoteMachineFragment);
  expectNamed(updateProgramMapElement(ingressProgram, "ovl_mach_full"_ctv, routeKey, route),
              "sets_machine_route");

  std::vector<uint8_t> frame = ipv6
                                   ? makeIPv6L4EthernetFrame(client6, external6, proto, 49'152, externalPortHost)
                                   : makeIPv4L4EthernetFrame(client4, external4, proto, 49'152, externalPortHost);
  size_t outerBytes = ipv6Underlay ? sizeof(struct ipv6hdr) : sizeof(struct iphdr);
  std::vector<uint8_t> output(frame.size() + outerBytes + sizeof(struct switchboard_wormhole_overlay_header) + 64u);
  LIBBPF_OPTS(bpf_test_run_opts, opts,
              .data_in = frame.data(),
              .data_out = output.data(),
              .data_size_in = static_cast<__u32>(frame.size()),
              .data_size_out = static_cast<__u32>(output.size()),
              .repeat = 1, );

  int runResult = bpf_prog_test_run_opts(ingressProgram.prog_fd, &opts);
  expectNamed(runResult == 0, "test_run_succeeds");
  expectNamed(opts.retval == TC_ACT_REDIRECT, "redirects_physical_next_hop_after_overlay_encap");
  expectNamed(opts.data_size_out == frame.size() + outerBytes + sizeof(struct switchboard_wormhole_overlay_header), "adds_exact_underlay_and_provenance_headers");

  if (runResult == 0 && opts.data_size_out >= frame.size() + outerBytes + sizeof(struct switchboard_wormhole_overlay_header))
  {
    const struct ethhdr *outEth = reinterpret_cast<const struct ethhdr *>(output.data());
    const struct switchboard_wormhole_overlay_header *provenance = nullptr;
    if (ipv6Underlay)
    {
      const struct ipv6hdr *outer6 = reinterpret_cast<const struct ipv6hdr *>(outEth + 1);
      uint8_t expectedOuterSrc[16] = {};
      uint8_t expectedOuterDst[16] = {};
      parseIPv6Bytes("fd00:10::a", expectedOuterSrc);
      parseIPv6Bytes("fd00:10::b", expectedOuterDst);
      expectNamed(outEth->h_proto == htons(ETH_P_IPV6), "sets_outer_ipv6_ethertype");
      expectNamed(outer6->nexthdr == IPPROTO_GRE, "sets_keyed_gre_outer_protocol");
      expectNamed(std::memcmp(outer6->saddr.s6_addr, expectedOuterSrc, sizeof(expectedOuterSrc)) == 0,
                  "sets_outer_source");
      expectNamed(std::memcmp(outer6->daddr.s6_addr, expectedOuterDst, sizeof(expectedOuterDst)) == 0,
                  "sets_outer_destination");
      provenance = reinterpret_cast<const struct switchboard_wormhole_overlay_header *>(outer6 + 1);
    }
    else
    {
      const struct iphdr *outer4 = reinterpret_cast<const struct iphdr *>(outEth + 1);
      expectNamed(outEth->h_proto == htons(ETH_P_IP), "sets_outer_ipv4_ethertype");
      expectNamed(outer4->protocol == IPPROTO_GRE, "sets_keyed_gre_outer_protocol");
      expectNamed(outer4->saddr == route.source4, "sets_outer_source");
      expectNamed(outer4->daddr == route.next_hop4, "sets_outer_destination");
      provenance = reinterpret_cast<const struct switchboard_wormhole_overlay_header *>(outer4 + 1);
    }
    expectNamed(switchboardWormholeOverlayHeaderValid(provenance), "writes_valid_provenance_header");
    expectNamed(provenance->reserved == 0, "omits_host_local_portal_slot");
    expectNamed(std::memcmp(provenance->container, remoteContainerID, sizeof(remoteContainerID)) == 0,
                "preserves_selected_container");

    if (ipv6)
    {
      const struct ipv6hdr *inner6 = reinterpret_cast<const struct ipv6hdr *>(provenance + 1);
      expectNamed(std::memcmp(inner6->daddr.s6_addr, external6, sizeof(external6)) == 0,
                  "preserves_inner_destination");
      expectNamed(inner6->nexthdr == proto, "preserves_inner_protocol");
    }
    else
    {
      const struct iphdr *inner4 = reinterpret_cast<const struct iphdr *>(provenance + 1);
      expectNamed(inner4->daddr == external4.s_addr, "preserves_inner_destination");
      expectNamed(inner4->protocol == proto, "preserves_inner_protocol");
    }
  }

  auto runRemoteBoundary = [&](size_t l3Bytes, uint32_t expectedAction, const char *suffix, bool fragmentable = false) -> void {
    const size_t ipBytes = ipv6 ? sizeof(struct ipv6hdr) : sizeof(struct iphdr);
    const size_t transportBytes = proto == IPPROTO_TCP ? sizeof(struct tcphdr) : sizeof(struct udphdr);
    const size_t payloadBytes = l3Bytes - ipBytes - transportBytes;
    std::vector<uint8_t> boundaryFrame = markRefusableFrame(ipv6
                                             ? makeIPv6L4EthernetFrame(client6, external6, proto, 49'153, externalPortHost, payloadBytes)
                                             : makeIPv4L4EthernetFrame(client4, external4, proto, 49'153, externalPortHost, payloadBytes));
    if (fragmentable)
    {
      reinterpret_cast<struct iphdr *>(boundaryFrame.data() + sizeof(struct ethhdr))->frag_off = 0;
    }
    std::vector<uint8_t> boundaryOutput(boundaryFrame.size() + outerBytes + sizeof(struct switchboard_wormhole_overlay_header) + 64u);
    const uint64_t refusedBefore = perCPUCounterAt(ingressProgram, "sb_mtu_drop"_ctv, 0);
    const uint64_t answeredBefore = perCPUCounterAt(ingressProgram, "sb_mtu_drop"_ctv, 1);
    LIBBPF_OPTS(bpf_test_run_opts, boundaryOpts,
                .data_in = boundaryFrame.data(),
                .data_out = boundaryOutput.data(),
                .data_size_in = static_cast<__u32>(boundaryFrame.size()),
                .data_size_out = static_cast<__u32>(boundaryOutput.size()),
                .repeat = 1, );
    int boundaryResult = bpf_prog_test_run_opts(ingressProgram.prog_fd, &boundaryOpts);
    char resultName[256] = {};
    std::snprintf(resultName, sizeof(resultName), "%s_test_run_succeeds", suffix);
    expectNamed(boundaryResult == 0, resultName);
    char actionName[256] = {};
    std::snprintf(actionName, sizeof(actionName), "%s_action_matches", suffix);
    expectNamed(boundaryOpts.retval == expectedAction, actionName);
    if (boundaryResult == 0 && expectedAction != TC_ACT_SHOT)
    {
      char budgetName[256] = {};
      std::snprintf(budgetName, sizeof(budgetName), "%s_outer_l3_fits_standard_underlay", suffix);
      expectNamed(boundaryOpts.data_size_out <= sizeof(struct ethhdr) + 1500u, budgetName);
    }
    const bool aboveBudget = l3Bytes > WORMHOLE_PUBLIC_INGRESS_L3_MTU;
    char replyName[256] = {};
    std::snprintf(replyName, sizeof(replyName), "%s_%s", suffix,
                  aboveBudget ? "answers_sender_with_packet_too_big_and_counts" : "counts_no_refusal");
    expectNamed(boundaryResult == 0 &&
                    perCPUCounterAt(ingressProgram, "sb_mtu_drop"_ctv, 0) == refusedBefore + (aboveBudget ? 1u : 0u) &&
                    perCPUCounterAt(ingressProgram, "sb_mtu_drop"_ctv, 1) == answeredBefore + (aboveBudget && !fragmentable ? 1u : 0u) &&
                    (!aboveBudget || fragmentable || tooBigAnswers(boundaryOutput.data(), boundaryOpts.data_size_out, boundaryFrame,
                                                   WORMHOLE_PUBLIC_INGRESS_L3_MTU, true)),
                replyName);
  };
  runRemoteBoundary(WORMHOLE_PUBLIC_INGRESS_L3_MTU,
                    TC_ACT_REDIRECT,
                    "accepts_exact_1448_byte_host_remote_encap_boundary");
  // Above the budget the sender learns the path MTU back out of the link it
  // used, instead of losing the packet silently.
  runRemoteBoundary(WORMHOLE_PUBLIC_INGRESS_L3_MTU + 1u,
                    TC_ACT_REDIRECT,
                    "answers_host_remote_encap_above_supported_boundary");
  runRemoteBoundary(1500u,
                    TC_ACT_REDIRECT,
                    "answers_full_size_public_packet");
  if (!ipv6)
  {
    // Switchboard cannot fragment: an IPv4 packet that allows it is refused
    // and counted without a reply.
    runRemoteBoundary(1500u, TC_ACT_SHOT, "refuses_and_counts_fragmentable_ipv4_without_reply", true);
  }

  String targetObjectPath = {};
  targetObjectPath.assign(PRODIGY_TEST_BINARY_DIR);
  targetObjectPath.append("/host.ingress.router.dev.ebpf.o"_ctv);
  BPFProgram targetProgram = {};
  expectNamed(targetProgram.load(targetObjectPath, "host_ingress"_ctv), "target_loads_program");
  if (runResult == 0 && targetProgram.prog_fd >= 0)
  {
    local_container_subnet6 targetSubnet = {};
    targetSubnet.dpfx = remoteContainerID[0];
    std::memcpy(targetSubnet.mpfx, remoteContainerID + 1, sizeof(targetSubnet.mpfx));
    targetProgram.setArrayElement("lc_subnet"_ctv, 0, targetSubnet);
    uint32_t targetIfidx = 97;
    targetProgram.setArrayElement("ct_dev_map"_ctv, remoteContainerID[4], targetIfidx);
    expectNamed(ipv6Underlay
                    ? installOverlayIngressPeerIPv6(targetProgram, route.source6, route.next_hop6)
                    : installOverlayIngressPeerIPv4(targetProgram, route.source4, route.next_hop4),
                "target_authorizes_exact_overlay_peer");
    expectNamed(updateProgramMapElement(targetProgram, "ext_portals"_ctv, portal, meta), "target_installs_portal");
    expectNamed(updateProgramMapElement(targetProgram, "wh_targets"_ctv, targetKey, targetPort), "target_installs_selected_binding");
    expectNamed(installWormholeExposure(targetProgram, portal, ipv6, remoteContainerID, targetPort, meta.slot + 1u),
                "target_installs_exposure");

    std::vector<uint8_t> targetOutput(output.size());
    LIBBPF_OPTS(bpf_test_run_opts, targetOpts,
                .data_in = output.data(),
                .data_out = targetOutput.data(),
                .data_size_in = opts.data_size_out,
                .data_size_out = static_cast<__u32>(targetOutput.size()),
                .repeat = 1, );
    int targetRunResult = bpf_prog_test_run_opts(targetProgram.prog_fd, &targetOpts);
    expectNamed(targetRunResult == 0, "target_test_run_succeeds");
    expectNamed(targetOpts.retval == TC_ACT_REDIRECT, "target_redirects_exact_selected_container_without_ring");
    expectNamed(targetOpts.data_size_out == frame.size(), "target_strips_underlay_and_provenance");
    if (targetRunResult == 0 && targetOpts.data_size_out >= sizeof(struct ethhdr) + (ipv6 ? sizeof(struct ipv6hdr) : sizeof(struct iphdr)))
    {
      const struct ethhdr *targetEth = reinterpret_cast<const struct ethhdr *>(targetOutput.data());
      if (ipv6)
      {
        uint8_t canonical[16] = {};
        makeContainerIPv6(canonical,
                          remoteContainerID[0],
                          remoteContainerID[1],
                          remoteContainerID[2],
                          remoteContainerID[3],
                          remoteContainerID[4]);
        const struct ipv6hdr *target6 = reinterpret_cast<const struct ipv6hdr *>(targetEth + 1);
        const __be16 deliveredPort = proto == IPPROTO_TCP
                                         ? reinterpret_cast<const struct tcphdr *>(target6 + 1)->dest
                                         : reinterpret_cast<const struct udphdr *>(target6 + 1)->dest;
        expectNamed(targetEth->h_proto == htons(ETH_P_IPV6), "target_restores_ipv6_ethertype");
        expectNamed(std::memcmp(target6->daddr.s6_addr, canonical, sizeof(canonical)) == 0, "target_delivers_canonical_private6_destination");
        expectNamed(deliveredPort == targetPort, "target_delivers_selected_container_port");
      }
      else
      {
        const struct iphdr *target4 = reinterpret_cast<const struct iphdr *>(targetEth + 1);
        const __be16 deliveredPort = proto == IPPROTO_TCP
                                         ? reinterpret_cast<const struct tcphdr *>(target4 + 1)->dest
                                         : reinterpret_cast<const struct udphdr *>(target4 + 1)->dest;
        expectNamed(targetEth->h_proto == htons(ETH_P_IP), "target_restores_ipv4_ethertype");
        expectNamed(target4->daddr == external4.s_addr, "target_preserves_ipv4_external_destination");
        expectNamed(deliveredPort == targetPort, "target_delivers_selected_container_port");
      }
    }
  }
  targetProgram.close();

  ingressProgram.close();
}

// The legacy virtio-net header PACKET_VNET_HDR prepends (little-endian on
// this guest). <linux/virtio_net.h> does not compile as C++.
struct WhiteholeVirtioNetHeader
{
  uint8_t flags;
  uint8_t gso_type;
  uint16_t hdr_len;
  uint16_t gso_size;
  uint16_t csum_start;
  uint16_t csum_offset;
};
static_assert(sizeof(WhiteholeVirtioNetHeader) == 10);
static constexpr uint8_t whiteholeVirtioNetNeedsChecksum = 1;
static constexpr uint8_t whiteholeVirtioNetGSOTCPv4 = 1;

// GRO hands host ingress one skb for a whole burst of public TCP segments.
// Remote public ingress must budget each wire segment, mark the provenance
// header as GRE, and keep the segment size, so the kernel can cut the
// encapsulated super-packet into valid tunnel packets that fit the underlay.
// This runs the real kernel path: a virtio-net GSO frame crosses a veth into
// the attached program, and the redirected output is software-segmented
// (gso_max_segs 1) back onto the sender's side, where every segment is read.
static void exerciseHostIngressRemotePortalGROSegments(TestSuite& suite)
{
  const char *isolated = std::getenv("PRODIGY_SWITCHBOARD_WHITEHOLE_UNIT_ISOLATED");
  if (isolated == nullptr || std::strcmp(isolated, "1") != 0)
  {
    std::printf("SKIP: remote public ingress GRO segmentation needs the isolated whitehole wrapper\n");
    return;
  }

  const unsigned senderIfindex = if_nametoindex("pwhgso0");
  const unsigned hostIfindex = if_nametoindex("pwhgso1");
  if (!suite.require(senderIfindex != 0 && hostIfindex != 0, "switchboard_host_ingress_gro_links_exist"))
  {
    return;
  }

  // The capture below counts every frame that arrives on pwhgso0. IPv6
  // link-local autoconfiguration (DAD, router solicitation, MLD reports)
  // would cross the pair on its own timers and land in whichever send's
  // window it overlaps, so the wrapper must create both links without one.
  auto linkGeneratesNoIPv6Address = [](const char *ifname) -> bool {
    char path[128] = {};
    std::snprintf(path, sizeof(path), "/proc/sys/net/ipv6/conf/%s/addr_gen_mode", ifname);
    FILE *file = std::fopen(path, "r");
    if (file == nullptr)
    {
      return false;
    }
    int mode = -1;
    const bool parsed = std::fscanf(file, "%d", &mode) == 1;
    std::fclose(file);
    return parsed && mode == 1; // IN6_ADDR_GEN_MODE_NONE
  };
  if (!suite.require(linkGeneratesNoIPv6Address("pwhgso0") && linkGeneratesNoIPv6Address("pwhgso1"),
                     "switchboard_host_ingress_gro_links_carry_no_autoconfiguration"))
  {
    return;
  }

  String ingressObjectPath = {};
  ingressObjectPath.assign(PRODIGY_TEST_BINARY_DIR);
  ingressObjectPath.append("/host.ingress.router.dev.ebpf.o"_ctv);
  BPFProgram ingressProgram = {};
  if (!suite.require(ingressProgram.load(ingressObjectPath, "host_ingress"_ctv) && ingressProgram.prog_fd >= 0,
                     "switchboard_host_ingress_gro_loads_program"))
  {
    return;
  }

  local_container_subnet6 localSubnet = {};
  localSubnet.dpfx = 0x01;
  localSubnet.mpfx[0] = 0x52;
  localSubnet.mpfx[1] = 0xdf;
  localSubnet.mpfx[2] = 0x39;
  ingressProgram.setArrayElement("lc_subnet"_ctv, 0, localSubnet);

  uint8_t remoteContainerID[5] = {0x01, 0x16, 0x25, 0x5b, 0x4e};
  const uint32_t remoteMachineFragment = switchboardMakeOverlayMachineIdentity(1, 0x0016255bu);
  portal_meta meta = {};
  meta.slot = 21u;
  bool installed = installSingleContainerPortalRing(ingressProgram, meta.slot, remoteContainerID);
  const uint16_t externalPort = 443;
  struct in_addr external4 = parseIPv4Address("198.18.7.1");
  struct in_addr client4 = parseIPv4Address("203.0.113.99");
  portal_definition portal = {};
  portal.port = htons(externalPort);
  portal.proto = IPPROTO_TCP;
  portal.addr4 = external4.s_addr;
  switchboard_overlay_hosted_ingress_route4 hosted = {};
  hosted.machine_fragment = remoteMachineFragment;
  switchboard_overlay_prefix4_key hostedKey = switchboardMakeOverlayPrefix4Key(makePrefix("198.18.7.1/32"));
  installed = updateProgramMapElement(ingressProgram, "ovl_host4"_ctv, hostedKey, hosted) && installed;
  installed = updateProgramMapElement(ingressProgram, "ext_portals"_ctv, portal, meta) && installed;
  switchboard_wormhole_target_key targetKey = {};
  targetKey.slot = meta.slot;
  std::memcpy(targetKey.container, remoteContainerID, sizeof(targetKey.container));
  __be16 targetPort = htons(18'443);
  installed = updateProgramMapElement(ingressProgram, "wh_targets"_ctv, targetKey, targetPort) && installed;
  switchboard_overlay_machine_route route = {};
  route.family = SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6;
  route.use_gateway_mac = 1;
  parseIPv6Bytes("fd00:10::a", route.source6);
  parseIPv6Bytes("fd00:10::b", route.next_hop6);
  switchboard_overlay_machine_route_key routeKey = switchboardMakeOverlayMachineRouteKey(remoteMachineFragment);
  installed = updateProgramMapElement(ingressProgram, "ovl_mach_full"_ctv, routeKey, route) && installed;
  if (!suite.require(installed, "switchboard_host_ingress_gro_installs_remote_portal"))
  {
    return;
  }

  if (!suite.require(bpf_prog_attach_opts(ingressProgram.prog_fd, int(hostIfindex), BPF_TCX_INGRESS, nullptr) == 0,
                     "switchboard_host_ingress_gro_attaches_tcx_ingress"))
  {
    return;
  }

  int sender = socket(AF_PACKET, SOCK_RAW, 0);
  int capture = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
  int vnet = 1;
  struct sockaddr_ll senderAddress = {};
  senderAddress.sll_family = AF_PACKET;
  senderAddress.sll_ifindex = int(senderIfindex);
  senderAddress.sll_protocol = htons(ETH_P_ALL);
  bool sockets = sender >= 0 && capture >= 0 &&
                 setsockopt(sender, SOL_PACKET, PACKET_VNET_HDR, &vnet, sizeof(vnet)) == 0 &&
                 bind(capture, reinterpret_cast<struct sockaddr *>(&senderAddress), sizeof(senderAddress)) == 0;

  uint8_t hostMAC[ETH_ALEN] = {};
  struct ifreq request = {};
  std::snprintf(request.ifr_name, sizeof(request.ifr_name), "%s", "pwhgso1");
  sockets = sockets && ioctl(capture, SIOCGIFHWADDR, &request) == 0;
  std::memcpy(hostMAC, request.ifr_hwaddr.sa_data, sizeof(hostMAC));

  struct Capture
  {
    uint32_t segments = 0;
    uint64_t payloadBytes = 0;
    bool allFit = true;
    bool allTunnels = true;
    bool contiguous = true;
    std::vector<uint8_t> sent = {};
    std::vector<std::vector<uint8_t>> replies = {};
  };

  // Sends one virtio-net TCP GSO super-packet and reads back every segment,
  // and any ICMP reply to its sender, separately.
  auto sendSuperPacket = [&](uint16_t gsoSize, uint32_t segmentCount, bool forbidFragmentation = false) -> Capture {
    Capture captured = {};
    const size_t headerBytes = sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct tcphdr);
    const size_t payloadBytes = size_t(gsoSize) * segmentCount;
    std::vector<uint8_t> packet(sizeof(WhiteholeVirtioNetHeader) + headerBytes + payloadBytes, 0);
    WhiteholeVirtioNetHeader *gso = reinterpret_cast<WhiteholeVirtioNetHeader *>(packet.data());
    gso->flags = whiteholeVirtioNetNeedsChecksum;
    gso->gso_type = whiteholeVirtioNetGSOTCPv4;
    gso->hdr_len = uint16_t(headerBytes);
    gso->gso_size = gsoSize;
    gso->csum_start = uint16_t(sizeof(struct ethhdr) + sizeof(struct iphdr));
    gso->csum_offset = uint16_t(offsetof(struct tcphdr, check));
    uint8_t *frame = packet.data() + sizeof(WhiteholeVirtioNetHeader);
    struct ethhdr *eth = reinterpret_cast<struct ethhdr *>(frame);
    std::memcpy(eth->h_dest, hostMAC, sizeof(hostMAC));
    eth->h_source[0] = 0x02;
    eth->h_source[5] = 0x99;
    eth->h_proto = htons(ETH_P_IP);
    struct iphdr *ip4 = reinterpret_cast<struct iphdr *>(eth + 1);
    ip4->version = 4;
    ip4->ihl = 5;
    ip4->ttl = 64;
    ip4->protocol = IPPROTO_TCP;
    ip4->tot_len = htons(uint16_t(headerBytes - sizeof(struct ethhdr) + payloadBytes));
    ip4->saddr = client4.s_addr;
    ip4->daddr = external4.s_addr;
    if (forbidFragmentation)
    {
      ip4->frag_off = htons(IP_DF);
    }
    struct tcphdr *tcp = reinterpret_cast<struct tcphdr *>(ip4 + 1);
    tcp->source = htons(49'300);
    tcp->dest = htons(externalPort);
    tcp->seq = htonl(1'000);
    tcp->ack_seq = htonl(1);
    tcp->doff = 5;
    tcp->ack = 1;
    tcp->window = htons(512);
    for (size_t index = 0; index < payloadBytes; ++index)
    {
      frame[headerBytes + index] = uint8_t(index);
    }
    captured.sent.assign(frame, frame + headerBytes + payloadBytes);

    if (sendto(sender, packet.data(), packet.size(), 0, reinterpret_cast<struct sockaddr *>(&senderAddress),
               sizeof(senderAddress)) != ssize_t(packet.size()))
    {
      captured.allTunnels = false;
      return captured;
    }

    const size_t underlayFrameLimit = sizeof(struct ethhdr) + WORMHOLE_PUBLIC_INGRESS_L3_MTU +
                                      switchboardPacketBudgetExternalIngressRemoteDeliveryAddedBytes();
    uint32_t expectedSeq = 1'000;
    std::vector<uint8_t> buffer(65'536);
    for (;;)
    {
      struct pollfd ready = {.fd = capture, .events = POLLIN, .revents = 0};
      if (poll(&ready, 1, 300) <= 0)
      {
        break;
      }
      struct sockaddr_ll from = {};
      socklen_t fromLength = sizeof(from);
      ssize_t received = recvfrom(capture, buffer.data(), buffer.size(), 0, reinterpret_cast<struct sockaddr *>(&from), &fromLength);
      if (received <= 0 || from.sll_pkttype == PACKET_OUTGOING)
      {
        continue;
      }
      const struct ethhdr *outEth = reinterpret_cast<const struct ethhdr *>(buffer.data());
      if (size_t(received) >= sizeof(*outEth) + sizeof(struct iphdr) && outEth->h_proto == htons(ETH_P_IP) &&
          reinterpret_cast<const struct iphdr *>(outEth + 1)->protocol == IPPROTO_ICMP)
      {
        captured.replies.emplace_back(buffer.data(), buffer.data() + received);
        continue;
      }
      captured.segments += 1;
      captured.allFit = captured.allFit && size_t(received) <= underlayFrameLimit;
      const struct ipv6hdr *outer = reinterpret_cast<const struct ipv6hdr *>(outEth + 1);
      const auto *provenance = reinterpret_cast<const struct switchboard_wormhole_overlay_header *>(outer + 1);
      const struct iphdr *inner = reinterpret_cast<const struct iphdr *>(provenance + 1);
      const size_t minimum = sizeof(*outEth) + sizeof(*outer) + sizeof(*provenance) + sizeof(*inner) + sizeof(struct tcphdr);
      if (size_t(received) < minimum || outEth->h_proto != htons(ETH_P_IPV6) || outer->nexthdr != IPPROTO_GRE ||
          switchboardWormholeOverlayHeaderValid(provenance) == false || inner->protocol != IPPROTO_TCP ||
          inner->daddr != external4.s_addr)
      {
        captured.allTunnels = false;
        continue;
      }
      const struct tcphdr *innerTCP = reinterpret_cast<const struct tcphdr *>(inner + 1);
      const uint32_t innerPayload = uint32_t(ntohs(inner->tot_len)) - uint32_t(inner->ihl) * 4u - uint32_t(innerTCP->doff) * 4u;
      captured.payloadBytes += innerPayload;
      captured.allFit = captured.allFit && ntohs(inner->tot_len) <= WORMHOLE_PUBLIC_INGRESS_L3_MTU;
      captured.contiguous = captured.contiguous && ntohl(innerTCP->seq) == expectedSeq;
      expectedSeq += innerPayload;
    }
    return captured;
  };

  if (suite.require(sockets, "switchboard_host_ingress_gro_opens_packet_sockets"))
  {
    // 20 + 20 + 1408 = 1448: every segment exactly fills the public budget.
    const uint32_t segmentCount = 8;
    Capture fits = sendSuperPacket(1'408, segmentCount);
    suite.expect(fits.segments == segmentCount, "switchboard_host_ingress_gro_super_packet_reaches_remote_as_every_segment");
    suite.expect(fits.payloadBytes == uint64_t(1'408) * segmentCount, "switchboard_host_ingress_gro_super_packet_delivers_all_payload");
    suite.expect(fits.allTunnels, "switchboard_host_ingress_gro_segments_are_valid_wormhole_tunnels");
    suite.expect(fits.allFit, "switchboard_host_ingress_gro_segments_fit_public_budget_and_underlay");
    suite.expect(fits.contiguous, "switchboard_host_ingress_gro_segments_keep_tcp_sequence");

    // One byte over the per-segment budget is still refused. A sender that
    // allows fragmentation gets no reply: Switchboard cannot fragment.
    Capture oversized = sendSuperPacket(1'409, segmentCount);
    suite.expect(oversized.segments == 0 && oversized.replies.empty(), "switchboard_host_ingress_gro_rejects_segments_above_public_budget");

    // One that forbids it learns the path MTU: the whole super-packet becomes
    // one Fragmentation Needed back out of the link it arrived on. Its pending
    // TCP checksum (CHECKSUM_PARTIAL) leaves the reply's checksum valid.
    Capture answered = sendSuperPacket(1'409, segmentCount, true);
    suite.expect(answered.segments == 0 && answered.replies.size() == 1 &&
                     tooBigAnswers(answered.replies[0].data(), answered.replies[0].size(), answered.sent,
                                   WORMHOLE_PUBLIC_INGRESS_L3_MTU, true),
                 "switchboard_host_ingress_gro_answers_segments_above_public_budget_with_fragmentation_needed");
  }

  if (sender >= 0) close(sender);
  if (capture >= 0) close(capture);
  (void)bpf_prog_detach_opts(ingressProgram.prog_fd, int(hostIfindex), BPF_TCX_INGRESS, nullptr);
}

static constexpr uint8_t whiteholeVirtioNetGSOUDPL4 = 5;

// A UDP GRO super-packet of public QUIC reaches host ingress with only its
// headers in the linear head: the QUIC connection ID sits in page fragments.
// Host ingress must still read the CID, select the remote server, and send
// every datagram on as a wormhole tunnel. The packet socket's virtio-net
// header asks for exactly the Ethernet, IPv4 and UDP headers to be linear,
// and the train is larger than a page, so the kernel builds a paged skb.
static void exerciseHostIngressRemoteQuicPortalPagedDatagrams(TestSuite& suite)
{
  const char *isolated = std::getenv("PRODIGY_SWITCHBOARD_WHITEHOLE_UNIT_ISOLATED");
  if (isolated == nullptr || std::strcmp(isolated, "1") != 0)
  {
    std::printf("SKIP: remote QUIC portal paged-datagram coverage needs the isolated whitehole wrapper\n");
    return;
  }

  const unsigned senderIfindex = if_nametoindex("pwhgso0");
  const unsigned hostIfindex = if_nametoindex("pwhgso1");
  if (!suite.require(senderIfindex != 0 && hostIfindex != 0, "switchboard_host_ingress_paged_quic_links_exist"))
  {
    return;
  }

  String ingressObjectPath = {};
  ingressObjectPath.assign(PRODIGY_TEST_BINARY_DIR);
  ingressObjectPath.append("/host.ingress.router.dev.ebpf.o"_ctv);
  BPFProgram ingressProgram = {};
  if (!suite.require(ingressProgram.load(ingressObjectPath, "host_ingress"_ctv) && ingressProgram.prog_fd >= 0,
                     "switchboard_host_ingress_paged_quic_loads_program"))
  {
    return;
  }

  local_container_subnet6 localSubnet = {};
  localSubnet.dpfx = 0x01;
  localSubnet.mpfx[0] = 0x52;
  localSubnet.mpfx[1] = 0xdf;
  localSubnet.mpfx[2] = 0x39;
  ingressProgram.setArrayElement("lc_subnet"_ctv, 0, localSubnet);

  uint8_t remoteContainerID[5] = {0x01, 0x16, 0x25, 0x5b, 0x4e};
  const uint32_t remoteMachineFragment = switchboardMakeOverlayMachineIdentity(1, 0x0016255bu);
  portal_meta meta = {};
  meta.slot = 23u;
  meta.flags = F_QUIC_PORTAL;
  bool installed = installSingleContainerPortalRing(ingressProgram, meta.slot, remoteContainerID);
  const uint16_t externalPort = 443;
  struct in_addr external4 = parseIPv4Address("198.18.7.1");
  struct in_addr client4 = parseIPv4Address("203.0.113.99");
  portal_definition portal = {};
  portal.port = htons(externalPort);
  portal.proto = IPPROTO_UDP;
  portal.addr4 = external4.s_addr;
  switchboard_overlay_hosted_ingress_route4 hosted = {};
  hosted.machine_fragment = remoteMachineFragment;
  switchboard_overlay_prefix4_key hostedKey = switchboardMakeOverlayPrefix4Key(makePrefix("198.18.7.1/32"));
  installed = updateProgramMapElement(ingressProgram, "ovl_host4"_ctv, hostedKey, hosted) && installed;
  installed = updateProgramMapElement(ingressProgram, "ext_portals"_ctv, portal, meta) && installed;
  switchboard_wormhole_target_key targetKey = {};
  targetKey.slot = meta.slot;
  std::memcpy(targetKey.container, remoteContainerID, sizeof(targetKey.container));
  __be16 targetPort = htons(18'443);
  installed = updateProgramMapElement(ingressProgram, "wh_targets"_ctv, targetKey, targetPort) && installed;
  switchboard_overlay_machine_route route = {};
  route.family = SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6;
  route.use_gateway_mac = 1;
  parseIPv6Bytes("fd00:10::a", route.source6);
  parseIPv6Bytes("fd00:10::b", route.next_hop6);
  switchboard_overlay_machine_route_key routeKey = switchboardMakeOverlayMachineRouteKey(remoteMachineFragment);
  installed = updateProgramMapElement(ingressProgram, "ovl_mach_full"_ctv, routeKey, route) && installed;

  // The server's connection ID, encrypted under this portal's key.
  const uint8_t key[16] = {
      0x5a, 0x6b, 0x7c, 0x8d, 0x9e, 0xaf, 0xb0, 0xc1,
      0xd2, 0xe3, 0xf4, 0x05, 0x16, 0x27, 0x38, 0x49};
  ProdigyQuicCidEncryptor encryptor = {};
  struct sockaddr_in cidDestination = {};
  cidDestination.sin_family = AF_INET;
  cidDestination.sin_addr = external4;
  cidDestination.sin_port = htons(externalPort);
  uint32_t nonceCursor = 3;
  ProdigyQuicCID cid = {};
  if (encryptor.setKey(key))
  {
    cid = prodigyGenerateQuicCID(encryptor, remoteContainerID, &nonceCursor,
                                 reinterpret_cast<const struct sockaddr *>(&cidDestination), 0);
  }
  struct
  {
    uint32_t rk[44];
  } aesState = {};
  const uint32_t decryptIndex = quicCidPortalDecryptMapIndex(meta.slot, 0);
  installed = cid.id_len == QUIC_CID_LEN && prodigyBuildQuicCidDecryptRoundKeys(key, aesState.rk) &&
              updateProgramMapElement(ingressProgram, "quic_cid_dec"_ctv, decryptIndex, aesState) && installed;
  if (!suite.require(installed, "switchboard_host_ingress_paged_quic_installs_remote_quic_portal"))
  {
    return;
  }

  if (!suite.require(bpf_prog_attach_opts(ingressProgram.prog_fd, int(hostIfindex), BPF_TCX_INGRESS, nullptr) == 0,
                     "switchboard_host_ingress_paged_quic_attaches_tcx_ingress"))
  {
    return;
  }

  int sender = socket(AF_PACKET, SOCK_RAW, 0);
  int capture = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
  int vnet = 1;
  struct sockaddr_ll senderAddress = {};
  senderAddress.sll_family = AF_PACKET;
  senderAddress.sll_ifindex = int(senderIfindex);
  senderAddress.sll_protocol = htons(ETH_P_ALL);
  bool sockets = sender >= 0 && capture >= 0 &&
                 setsockopt(sender, SOL_PACKET, PACKET_VNET_HDR, &vnet, sizeof(vnet)) == 0 &&
                 bind(capture, reinterpret_cast<struct sockaddr *>(&senderAddress), sizeof(senderAddress)) == 0;
  uint8_t hostMAC[ETH_ALEN] = {};
  struct ifreq request = {};
  std::snprintf(request.ifr_name, sizeof(request.ifr_name), "%s", "pwhgso1");
  sockets = sockets && ioctl(capture, SIOCGIFHWADDR, &request) == 0;
  std::memcpy(hostMAC, request.ifr_hwaddr.sa_data, sizeof(hostMAC));

  // Fifteen 1268-byte datagrams (18600 payload bytes): larger than a 4 or 16 KiB
  // page, so everything past the virtio-net hdr_len is paged.
  const uint16_t datagramPayload = 1'240;
  const uint32_t datagramCount = 15;
  const size_t headerBytes = sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr);
  const size_t payloadBytes = size_t(datagramPayload) * datagramCount;
  std::vector<uint8_t> packet(sizeof(WhiteholeVirtioNetHeader) + headerBytes + payloadBytes, 0);
  WhiteholeVirtioNetHeader *gso = reinterpret_cast<WhiteholeVirtioNetHeader *>(packet.data());
  gso->flags = whiteholeVirtioNetNeedsChecksum;
  gso->gso_type = whiteholeVirtioNetGSOUDPL4;
  gso->hdr_len = uint16_t(headerBytes);
  gso->gso_size = datagramPayload;
  gso->csum_start = uint16_t(sizeof(struct ethhdr) + sizeof(struct iphdr));
  gso->csum_offset = uint16_t(offsetof(struct udphdr, check));
  uint8_t *frame = packet.data() + sizeof(WhiteholeVirtioNetHeader);
  struct ethhdr *eth = reinterpret_cast<struct ethhdr *>(frame);
  std::memcpy(eth->h_dest, hostMAC, sizeof(hostMAC));
  eth->h_source[0] = 0x02;
  eth->h_source[5] = 0x98;
  eth->h_proto = htons(ETH_P_IP);
  struct iphdr *ip4 = reinterpret_cast<struct iphdr *>(eth + 1);
  ip4->version = 4;
  ip4->ihl = 5;
  ip4->ttl = 64;
  ip4->protocol = IPPROTO_UDP;
  ip4->tot_len = htons(uint16_t(headerBytes - sizeof(struct ethhdr) + payloadBytes));
  ip4->saddr = client4.s_addr;
  ip4->daddr = external4.s_addr;
  struct udphdr *udp = reinterpret_cast<struct udphdr *>(ip4 + 1);
  udp->source = htons(49'400);
  udp->dest = htons(externalPort);
  udp->len = htons(uint16_t(sizeof(struct udphdr) + payloadBytes));
  for (size_t index = 0; index < payloadBytes; ++index)
  {
    frame[headerBytes + index] = uint8_t(index * 3u);
  }
  for (uint32_t datagram = 0; datagram < datagramCount; ++datagram)
  {
    uint8_t *quic = frame + headerBytes + size_t(datagram) * datagramPayload;
    quic[0] = 0x40; // QUIC v1 short header, fixed bit set
    std::memcpy(quic + 1, cid.id, QUIC_CID_LEN);
  }

  uint32_t tunnels = 0;
  uint32_t others = 0;
  if (suite.require(sockets, "switchboard_host_ingress_paged_quic_opens_packet_sockets") &&
      suite.require(sendto(sender, packet.data(), packet.size(), 0, reinterpret_cast<struct sockaddr *>(&senderAddress),
                           sizeof(senderAddress)) == ssize_t(packet.size()),
                    "switchboard_host_ingress_paged_quic_sends_gro_super_packet"))
  {
    std::vector<uint8_t> buffer(65'536);
    for (;;)
    {
      struct pollfd ready = {.fd = capture, .events = POLLIN, .revents = 0};
      if (poll(&ready, 1, 300) <= 0)
      {
        break;
      }
      struct sockaddr_ll from = {};
      socklen_t fromLength = sizeof(from);
      ssize_t received = recvfrom(capture, buffer.data(), buffer.size(), 0, reinterpret_cast<struct sockaddr *>(&from), &fromLength);
      if (received <= 0 || from.sll_pkttype == PACKET_OUTGOING)
      {
        continue;
      }
      const struct ethhdr *outEth = reinterpret_cast<const struct ethhdr *>(buffer.data());
      const struct ipv6hdr *outer = reinterpret_cast<const struct ipv6hdr *>(outEth + 1);
      const auto *provenance = reinterpret_cast<const struct switchboard_wormhole_overlay_header *>(outer + 1);
      const struct iphdr *inner = reinterpret_cast<const struct iphdr *>(provenance + 1);
      const struct udphdr *innerUDP = reinterpret_cast<const struct udphdr *>(inner + 1);
      const size_t minimum = sizeof(*outEth) + sizeof(*outer) + sizeof(*provenance) + sizeof(*inner) + sizeof(*innerUDP) + 1u + QUIC_CID_LEN;
      if (size_t(received) >= minimum && outEth->h_proto == htons(ETH_P_IPV6) && outer->nexthdr == IPPROTO_GRE &&
          switchboardWormholeOverlayHeaderValid(provenance) && inner->protocol == IPPROTO_UDP &&
          inner->daddr == external4.s_addr &&
          ntohs(inner->tot_len) == sizeof(struct iphdr) + sizeof(struct udphdr) + datagramPayload &&
          std::memcmp(reinterpret_cast<const uint8_t *>(innerUDP + 1) + 1, cid.id, QUIC_CID_LEN) == 0)
      {
        tunnels += 1;
      }
      else
      {
        others += 1;
      }
    }
  }
  suite.expect(tunnels == datagramCount && others == 0,
               "switchboard_host_ingress_paged_quic_routes_every_datagram_to_remote_server");

  if (sender >= 0) close(sender);
  if (capture >= 0) close(capture);
  (void)bpf_prog_detach_opts(ingressProgram.prog_fd, int(hostIfindex), BPF_TCX_INGRESS, nullptr);
}

static void exerciseBalancerRemotePortalRoutesWithOverlay(TestSuite& suite)
{
  const char *label = "switchboard_balancer_remote_ipv4_tcp_portal_overlay";
  auto expectNamed = [&](bool condition, const char *suffix) -> void {
    char name[256] = {};
    std::snprintf(name, sizeof(name), "%s_%s", label, suffix);
    suite.expect(condition, name);
  };

  String balancerObjectPath = {};
  balancerObjectPath.assign(PRODIGY_TEST_BINARY_DIR);
  balancerObjectPath.append("/balancer.ebpf.o"_ctv);

  BPFProgram balancerProgram = {};
  expectNamed(balancerProgram.load(balancerObjectPath, "bal_ingress"_ctv), "loads_program");
  if (balancerProgram.prog_fd < 0)
  {
    return;
  }

  local_container_subnet6 localSubnet = {};
  localSubnet.dpfx = 0x01;
  localSubnet.mpfx[0] = 0x52;
  localSubnet.mpfx[1] = 0xdf;
  localSubnet.mpfx[2] = 0x39;
  balancerProgram.setArrayElement("lc_subnet"_ctv, 0, localSubnet);

  mac localMAC = {};
  localMAC.mac[0] = 0x02;
  localMAC.mac[1] = 0x42;
  localMAC.mac[2] = 0xac;
  localMAC.mac[3] = 0x11;
  localMAC.mac[4] = 0x00;
  localMAC.mac[5] = 0x0a;
  balancerProgram.setArrayElement("mac_map"_ctv, 0, localMAC);

  mac gatewayMAC = {};
  gatewayMAC.mac[0] = 0x02;
  gatewayMAC.mac[1] = 0x42;
  gatewayMAC.mac[2] = 0xac;
  gatewayMAC.mac[3] = 0x11;
  gatewayMAC.mac[4] = 0x00;
  gatewayMAC.mac[5] = 0x01;
  balancerProgram.setArrayElement("gw_mac_map"_ctv, 0, gatewayMAC);

  struct in_addr external4 = {};
  struct in_addr client4 = {};
  expectNamed(inet_pton(AF_INET, "198.18.0.1", &external4) == 1, "parses_external");
  expectNamed(inet_pton(AF_INET, "203.0.113.99", &client4) == 1, "parses_client");

  switchboard_owned_routable_prefix4_key ownedKey = {};
  ownedKey.prefixlen = 32;
  ownedKey.addr = external4.s_addr;
  __u8 present = 1;
  expectNamed(updateProgramMapElement(balancerProgram, "owned_pfx4"_ctv, ownedKey, present),
              "sets_owned_external_prefix");

  portal_definition portal = {};
  portal.addr4 = external4.s_addr;
  portal.port = htons(443);
  portal.proto = IPPROTO_TCP;

  portal_meta meta = {};
  meta.slot = 31;
  expectNamed(updateProgramMapElement(balancerProgram, "ext_portals"_ctv, portal, meta),
              "installs_external_portal");

  uint8_t remoteContainerID[5] = {0x01, 0x16, 0x25, 0x5b, 0x4e};
  expectNamed(installSingleContainerPortalRing(balancerProgram, meta.slot, remoteContainerID),
              "installs_remote_target_ring");
  switchboard_wormhole_target_key targetKey = {};
  targetKey.slot = meta.slot;
  std::memcpy(targetKey.container, remoteContainerID, sizeof(targetKey.container));
  __be16 targetPort = htons(8443);
  expectNamed(updateProgramMapElement(balancerProgram, "wh_targets"_ctv, targetKey, targetPort),
              "installs_selected_target_binding");

  switchboard_overlay_machine_route route = {};
  route.family = SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6;
  route.use_gateway_mac = 1;
  parseIPv6Bytes("fd00:10::a", route.source6);
  parseIPv6Bytes("fd00:10::b", route.next_hop6);
  std::vector<uint8_t> frame = makeIPv4L4EthernetFrame(client4, external4, IPPROTO_TCP, 49'152, 443);
  auto runOverlayAction = [&](uint32_t& action) -> bool {
    std::vector<uint8_t> scratch(frame.size() + sizeof(struct ipv6hdr) + sizeof(struct switchboard_wormhole_overlay_header) + 64u);
    LIBBPF_OPTS(bpf_test_run_opts, scratchOpts,
                .data_in = frame.data(),
                .data_out = scratch.data(),
                .data_size_in = static_cast<__u32>(frame.size()),
                .data_size_out = static_cast<__u32>(scratch.size()),
                .repeat = 1, );
    const int result = bpf_prog_test_run_opts(balancerProgram.prog_fd, &scratchOpts);
    action = scratchOpts.retval;
    return result == 0;
  };
  auto eraseOverlayKey = [&](StringType auto&& mapName, const switchboard_overlay_machine_route_key& key) -> bool {
    bool erased = false;
    balancerProgram.openMap(mapName, [&](int mapFD) -> void {
      erased = mapFD >= 0 && bpf_map_delete_elem(mapFD, &key) == 0;
    });
    return erased;
  };

  // Userspace never writes a 24-bit key without the datacenter byte. A
  // balancer that still looked one up would pass only this fixture.
  uint32_t legacyAction = 0;
  switchboard_overlay_machine_route_key legacyKey = switchboardMakeOverlayMachineRouteKey(0x0016255bu);
  expectNamed(updateProgramMapElement(balancerProgram, "ovl_mach_full"_ctv, legacyKey, route) &&
                  runOverlayAction(legacyAction) && legacyAction == XDP_DROP &&
                  eraseOverlayKey("ovl_mach_full"_ctv, legacyKey),
              "ignores_machine_key_without_datacenter");

  const uint32_t remoteIdentity = switchboardMakeOverlayMachineIdentity(remoteContainerID[0], 0x0016255bu);
  expectNamed(remoteIdentity == 0x0116255bu, "derives_full_remote_identity");
  switchboard_overlay_machine_route_key routeKey = switchboardMakeOverlayMachineRouteKey(remoteIdentity);
  expectNamed(updateProgramMapElement(balancerProgram, "ovl_mach_full"_ctv, routeKey, route),
              "sets_machine_route");

  std::vector<uint8_t> output(frame.size() + sizeof(struct ipv6hdr) + sizeof(struct switchboard_wormhole_overlay_header) + 64u);
  LIBBPF_OPTS(bpf_test_run_opts, opts,
              .data_in = frame.data(),
              .data_out = output.data(),
              .data_size_in = static_cast<__u32>(frame.size()),
              .data_size_out = static_cast<__u32>(output.size()),
              .repeat = 1, );

  int runResult = bpf_prog_test_run_opts(balancerProgram.prog_fd, &opts);
  expectNamed(runResult == 0, "test_run_succeeds");
  expectNamed(opts.retval == XDP_TX, "routes_remote_portal_to_overlay");
  expectNamed(opts.data_size_out == frame.size() + sizeof(struct ipv6hdr) + sizeof(struct switchboard_wormhole_overlay_header), "adds_outer_ipv6_and_provenance_headers");

  if (runResult == 0 && opts.data_size_out >= frame.size() + sizeof(struct ipv6hdr) + sizeof(struct switchboard_wormhole_overlay_header))
  {
    const struct ethhdr *outEth = reinterpret_cast<const struct ethhdr *>(output.data());
    const struct ipv6hdr *outer6 = reinterpret_cast<const struct ipv6hdr *>(output.data() + sizeof(struct ethhdr));
    const struct switchboard_wormhole_overlay_header *provenance = reinterpret_cast<const struct switchboard_wormhole_overlay_header *>(outer6 + 1);
    const struct iphdr *inner4 = reinterpret_cast<const struct iphdr *>(provenance + 1);
    uint8_t expectedOuterSrc[16] = {};
    uint8_t expectedOuterDst[16] = {};
    parseIPv6Bytes("fd00:10::a", expectedOuterSrc);
    parseIPv6Bytes("fd00:10::b", expectedOuterDst);

    expectNamed(outEth->h_proto == htons(ETH_P_IPV6), "sets_outer_ipv6_ethertype");
    expectNamed(outer6->nexthdr == IPPROTO_GRE, "sets_keyed_gre_outer_protocol");
    expectNamed(std::memcmp(outer6->saddr.s6_addr, expectedOuterSrc, sizeof(expectedOuterSrc)) == 0,
                "sets_outer_source");
    expectNamed(std::memcmp(outer6->daddr.s6_addr, expectedOuterDst, sizeof(expectedOuterDst)) == 0,
                "sets_outer_destination");
    expectNamed(switchboardWormholeOverlayHeaderValid(provenance), "writes_valid_provenance_header");
    expectNamed(provenance->protocol == htons(ETH_P_IP), "preserves_ipv4_inner_protocol_identity");
    expectNamed(provenance->reserved == 0, "omits_host_local_portal_slot");
    expectNamed(std::memcmp(provenance->container, remoteContainerID, sizeof(remoteContainerID)) == 0,
                "preserves_selected_container");
    expectNamed(inner4->daddr == external4.s_addr, "preserves_external_destination");
    expectNamed(inner4->protocol == IPPROTO_TCP, "preserves_protocol");
  }

  auto runBoundary = [&](size_t l3Bytes, uint32_t expectedAction, const char *suffix) -> void {
    size_t payloadBytes = l3Bytes - sizeof(struct iphdr) - sizeof(struct tcphdr);
    std::vector<uint8_t> boundaryFrame = markRefusableFrame(makeIPv4L4EthernetFrame(client4, external4, IPPROTO_TCP, 49'153, 443, payloadBytes));
    const uint64_t refusedBefore = perCPUCounterAt(balancerProgram, "sb_mtu_drop"_ctv, 0);
    const uint64_t answeredBefore = perCPUCounterAt(balancerProgram, "sb_mtu_drop"_ctv, 1);
    std::vector<uint8_t> boundaryOutput(boundaryFrame.size() + switchboardPacketBudgetExternalIngressRemoteDeliveryAddedBytes() + 64u);
    LIBBPF_OPTS(bpf_test_run_opts, boundaryOpts,
                .data_in = boundaryFrame.data(),
                .data_out = boundaryOutput.data(),
                .data_size_in = static_cast<__u32>(boundaryFrame.size()),
                .data_size_out = static_cast<__u32>(boundaryOutput.size()),
                .repeat = 1, );
    int boundaryResult = bpf_prog_test_run_opts(balancerProgram.prog_fd, &boundaryOpts);
    char resultName[256] = {};
    std::snprintf(resultName, sizeof(resultName), "%s_test_run_succeeds", suffix);
    expectNamed(boundaryResult == 0, resultName);
    char actionName[256] = {};
    std::snprintf(actionName, sizeof(actionName), "%s_action_matches", suffix);
    expectNamed(boundaryOpts.retval == expectedAction, actionName);
    const bool aboveBudget = l3Bytes > WORMHOLE_PUBLIC_INGRESS_L3_MTU;
    if (boundaryResult == 0 && expectedAction == XDP_TX && !aboveBudget)
    {
      char budgetName[256] = {};
      std::snprintf(budgetName, sizeof(budgetName), "%s_outer_l3_fits_standard_underlay", suffix);
      expectNamed(boundaryOpts.data_size_out == sizeof(struct ethhdr) + 1500u, budgetName);
    }
    char replyName[256] = {};
    std::snprintf(replyName, sizeof(replyName), "%s_%s", suffix,
                  aboveBudget ? "answers_sender_with_fragmentation_needed_and_counts" : "counts_no_refusal");
    expectNamed(boundaryResult == 0 &&
                    perCPUCounterAt(balancerProgram, "sb_mtu_drop"_ctv, 0) == refusedBefore + (aboveBudget ? 1u : 0u) &&
                    perCPUCounterAt(balancerProgram, "sb_mtu_drop"_ctv, 1) == answeredBefore + (aboveBudget ? 1u : 0u) &&
                    (!aboveBudget || tooBigAnswers(boundaryOutput.data(), boundaryOpts.data_size_out, boundaryFrame,
                                                   WORMHOLE_PUBLIC_INGRESS_L3_MTU, false)),
                replyName);
  };
  runBoundary(WORMHOLE_PUBLIC_INGRESS_L3_MTU, XDP_TX, "accepts_exact_1448_byte_public_l3_boundary");
  // Above the budget the public sender learns the path MTU from this link.
  runBoundary(WORMHOLE_PUBLIC_INGRESS_L3_MTU + 1u, XDP_TX, "answers_public_l3_above_supported_boundary");
  runBoundary(1500u, XDP_TX, "answers_full_size_public_packet");

  // Without an exact route, the low-8 alias may serve only this machine's own
  // datacenter: it cannot prove which datacenter owns the target.
  expectNamed(eraseOverlayKey("ovl_mach_full"_ctv, routeKey), "removes_exact_machine_route");
  switchboard_overlay_machine_route_key aliasKey = switchboardMakeOverlayMachineRouteKey(remoteIdentity & 0xffu);
  uint32_t aliasAction = 0;
  expectNamed(updateProgramMapElement(balancerProgram, "ovl_mach_low8"_ctv, aliasKey, route) &&
                  runOverlayAction(aliasAction) && aliasAction == XDP_TX,
              "low8_alias_routes_same_datacenter_target");
  local_container_subnet6 foreignSubnet = localSubnet;
  foreignSubnet.dpfx = 0x02;
  balancerProgram.setArrayElement("lc_subnet"_ctv, 0, foreignSubnet);
  expectNamed(runOverlayAction(aliasAction) && aliasAction == XDP_DROP,
              "low8_alias_rejects_other_datacenter_target");

  balancerProgram.close();
}

// Only remove a target pin that still names this fixture's own map.
struct FixtureTargetPin
{
  String path = {};
  uint32_t id = 0;

  FixtureTargetPin(BPFProgram& program, uint32_t ifindex) : id(programMapID(program, "wh_targets"_ctv))
  {
    switchboardWormholeTargetPinPath(path, ifindex);
  }

  ~FixtureTargetPin()
  {
    const int fd = bpf_obj_get(path.c_str());
    if (fd < 0) return;
    if (id && switchboardKernelMapID(fd) == id) (void)unlink(path.c_str());
    ::close(fd);
  }
};

// The caller owns empty, isolated fixture pins and releases them immediately
// afterwards. Keep insertion and refill outside each production collector tick.
static bool measureFullWormholeFlowGC(BPFProgram& host, uint32_t ifindex,
                                      switchboard_wormhole_flow_key key, switchboard_wormhole_flow owner)
{
  SwitchboardWormholeFlowGCPinnedMaps maps(ifindex);
  SwitchboardWormholeFlowGCCursor cursor = {};
  bool complete = false;
  host.openMap("wh_flows"_ctv, [&](int fd) {
    if (!switchboardWormholeEstablishedFlowMapCompatibleFD(fd)) return;
    owner.expiresAtNs = WORMHOLE_FLOW_RECLAIM_GRACE_NS + 1;
    key.owner_generation = 0;
    uint32_t refill = WORMHOLE_FLOW_MAX_ENTRIES;
    for (bool expired : {false, true})
    {
      const uint64_t now = expired ? owner.expiresAtNs + WORMHOLE_FLOW_RECLAIM_GRACE_NS : owner.expiresAtNs - 1;
      cursor = {};
      for (unsigned sample = 1; sample <= 10; ++sample)
      {
        for (uint32_t index = 0; index < refill; ++index)
        {
          owner.binding.owner_generation = ++key.owner_generation;
          if (bpf_map_update_elem(fd, &key, &owner, BPF_NOEXIST) != 0) return;
        }
        uint32_t deleted = 0;
        const auto start = std::chrono::steady_clock::now();
        if (!switchboardCleanupExpiredWormholeFlows(&maps, now, cursor, &deleted)) return;
        const auto elapsed = std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now() - start).count();
        std::fprintf(stderr, "wh_flows capacity=%u batch=%u interval_ms=%u rows=%s sample=%u deleted=%u tick_ns=%lld\n",
                     WORMHOLE_FLOW_MAX_ENTRIES, WORMHOLE_FLOW_GC_BATCH_SIZE, WORMHOLE_FLOW_GC_INTERVAL_MS,
                     expired ? "expired" : "live", sample, deleted, static_cast<long long>(elapsed));
        if (!cursor.established.active || (expired ? deleted == 0 : deleted != 0)) return;
        refill = deleted;
      }
    }
    complete = true;
  });
  return complete;
}

static void exerciseWormholeSharedFlowOwnership(TestSuite& suite)
{
  const char *label = "switchboard_wormhole_shared_flow_ownership";
  auto expectNamed = [&](bool condition, const char *suffix) -> void {
    char name[256] = {};
    std::snprintf(name, sizeof(name), "%s_%s", label, suffix);
    suite.expect(condition, name);
  };

  String hostPath = {};
  hostPath.assign(PRODIGY_TEST_BINARY_DIR);
  hostPath.append("/host.ingress.router.ebpf.o"_ctv);
  String ingressPath = {};
  ingressPath.assign(PRODIGY_TEST_BINARY_DIR);
  ingressPath.append("/container.ingress.router.ebpf.o"_ctv);
  String egressPath = {};
  egressPath.assign(PRODIGY_TEST_BINARY_DIR);
  egressPath.append("/container.egress.router.ebpf.o"_ctv);

  BPFProgram host = {};
  expectNamed(host.load(hostPath, "host_ingress"_ctv), "loads_host_ingress");
  if (host.prog_fd < 0)
  {
    return;
  }

  uint32_t testIfindex = uint32_t(::getpid()) ^ 0x57484f4cu;
  String establishedPinPath = {};
  String pendingPinPath = {};
  FixtureTargetPin targetPin(host, testIfindex);
  switchboardWormholeFlowPinPath(establishedPinPath, testIfindex);
  switchboardWormholePendingFlowPinPath(pendingPinPath, testIfindex);
  (void)unlink(establishedPinPath.c_str());
  (void)unlink(pendingPinPath.c_str());
  expectNamed(switchboardPinWormholeFlowMaps(&host, testIfindex), "pins_host_flow_maps");

  bool ingressReused = false;
  BPFProgram ingress = {};
  bool ingressLoaded = ingress.load(ingressPath,
                                    "ct_ingress"_ctv,
                                    [&](struct bpf_object *obj, Vector<int>& innerMapFDs) -> void {
                                      ingressReused = switchboardReusePinnedWormholeFlowMaps(obj, testIfindex, innerMapFDs);
                                    });
  expectNamed(ingressLoaded && ingressReused, "loads_container_ingress_with_shared_flow_map");

  bool egressReused = false;
  BPFProgram egress = {};
  bool egressLoaded = egress.load(egressPath,
                                  "ct_egress"_ctv,
                                  [&](struct bpf_object *obj, Vector<int>& innerMapFDs) -> void {
                                    egressReused = switchboardReusePinnedWormholeFlowMaps(obj, testIfindex, innerMapFDs);
                                  });
  expectNamed(egressLoaded && egressReused, "loads_container_egress_with_shared_flow_map");
  if (ingress.prog_fd < 0 || egress.prog_fd < 0)
  {
    (void)unlink(establishedPinPath.c_str());
    (void)unlink(pendingPinPath.c_str());
    host.close();
    ingress.close();
    egress.close();
    return;
  }

  expectNamed(targetPin.id && programMapID(egress, "wh_targets"_ctv) == targetPin.id,
              "host_and_hairpin_share_target_authority");
  uint32_t hostMapID = programMapID(host, "wh_flows"_ctv);
  uint32_t hostPendingMapID = programMapID(host, "wh_pending"_ctv);
  expectNamed(hostMapID != 0 && programMapID(ingress, "wh_flows"_ctv) == hostMapID && programMapID(egress, "wh_flows"_ctv) == hostMapID &&
                  hostPendingMapID != 0 && programMapID(ingress, "wh_pending"_ctv) == hostPendingMapID && programMapID(egress, "wh_pending"_ctv) == hostPendingMapID,
              "shares_pending_and_established_maps_across_all_three_programs");
  // Reopening a kernel program exposes only maps referenced by that program,
  // unlike the fresh libbpf object above. No interface is attached by this test.
  auto reopen = [](BPFProgram& original, BPFProgram& retained, bpf_attach_type direction, String& path) {
    bpf_prog_info info = {};
    __u32 bytes = sizeof(info);
    return bpf_prog_get_info_by_fd(original.prog_fd, &info, &bytes) == 0 && info.id != 0 &&
        retained.loadPreattached(direction, -1, info.id, path);
  };
  BPFProgram retainedIngress = {}, retainedEgress = {};
  expectNamed(reopen(ingress, retainedIngress, BPF_NETKIT_PRIMARY, ingressPath), "reopens_retained_ingress_program");
  expectNamed(reopen(egress, retainedEgress, BPF_NETKIT_PEER, egressPath), "reopens_retained_egress_program");
  expectNamed(programMapID(retainedIngress, "wh_pair_grants"_ctv) == 0 &&
                  programMapID(retainedEgress, "wh_pair_grants"_ctv) == 0 &&
                  programMapID(retainedIngress, "wh_pair_routes"_ctv) == 0 &&
                  programMapID(retainedEgress, "wh_pair_routes"_ctv) == 0,
              "retained_programs_carry_no_retired_pair_admission_maps");
  expectNamed(switchboardProgramUsesPinnedWormholeFlowMaps(&retainedIngress, testIfindex),
              "retained_ingress_preserves_consumed_authoritative_maps");
  expectNamed(switchboardProgramUsesPinnedWormholeFlowMaps(&retainedEgress, testIfindex),
              "retained_egress_preserves_consumed_authoritative_maps");
  for (const char *name : {"wh_flows", "wh_pending", "wh_targets"})
  {
    WormholeMapOverrideForTest missing {retainedEgress, name, -1};
    expectNamed(!switchboardProgramUsesPinnedWormholeFlowMaps(&missing, testIfindex), name);
  }
  int foreignPendingFD = bpf_map_create(BPF_MAP_TYPE_LRU_HASH, nullptr, sizeof(switchboard_wormhole_flow_key),
                                        sizeof(switchboard_wormhole_flow), WORMHOLE_PENDING_FLOW_MAX_ENTRIES, nullptr);
  expectNamed(foreignPendingFD >= 0, "creates_independent_compatible_pending_map");
  if (foreignPendingFD >= 0)
  {
    WormholeMapOverrideForTest foreign {retainedEgress, "wh_pending", foreignPendingFD};
    expectNamed(switchboardProgramHasCompatibleWormholeFlowMaps(&foreign) &&
                    !switchboardProgramUsesPinnedWormholeFlowMaps(&foreign, testIfindex),
                "retained_program_rejects_compatible_foreign_map_identity");
    ::close(foreignPendingFD);
  }
  bpf_map_create_opts targetOptions = {};
  targetOptions.sz = sizeof(targetOptions);
  targetOptions.map_flags = BPF_F_NO_PREALLOC;
  int foreignTarget = bpf_map_create(BPF_MAP_TYPE_HASH, nullptr, sizeof(switchboard_wormhole_target_key),
                                     sizeof(__u16), switchboardDevelopmentWhiteholeMapEntries, &targetOptions);
  expectNamed(foreignTarget >= 0, "creates_independent_compatible_target_map");
  if (foreignTarget >= 0)
  {
    WormholeMapOverrideForTest foreign {retainedEgress, "wh_targets", foreignTarget};
    expectNamed(switchboardWormholeTargetMapCompatibleFD(foreignTarget) &&
                    !switchboardProgramUsesPinnedWormholeFlowMaps(&foreign, testIfindex) &&
                    !switchboardPinWormholeFlowMaps(&foreign, testIfindex) &&
                    switchboardProgramUsesPinnedWormholeFlowMaps(&retainedEgress, testIfindex),
                "foreign_target_cannot_displace_shared_pin");
    ::close(foreignTarget);
  }
  bool establishedMapContract = false;
  bool pendingMapContract = false;
  host.openMap("wh_flows"_ctv, [&](int mapFD) -> void {
    establishedMapContract = switchboardWormholeEstablishedFlowMapCompatibleFD(mapFD);
  });
  host.openMap("wh_pending"_ctv, [&](int mapFD) -> void {
    pendingMapContract = switchboardWormholePendingFlowMapCompatibleFD(mapFD);
  });
  expectNamed(programMapID(host, "wh_pair_grants"_ctv) == 0 && programMapID(host, "wh_pair_routes"_ctv) == 0 &&
                  programMapID(host, "wh_adm_scratch"_ctv) == 0,
              "host_program_carries_no_retired_pair_admission_maps");
  expectNamed(establishedMapContract && pendingMapContract,
              "uses_bounded_lru_pending_and_non_evicting_established_map_contracts");

  const uint8_t selected[5] = {0x01, 0x16, 0x25, 0x5b, 0x4e};
  local_container_subnet6 subnet = {};
  subnet.dpfx = selected[0];
  std::memcpy(subnet.mpfx, selected + 1, sizeof(subnet.mpfx));
  host.setArrayElement("lc_subnet"_ctv, 0, subnet);
  ingress.setArrayElement("lc_subnet"_ctv, 0, subnet);
  egress.setArrayElement("lc_subnet"_ctv, 0, subnet);
  uint32_t containerIfindex = 97;
  host.setArrayElement("ct_dev_map"_ctv, selected[4], containerIfindex);

  container_network_policy policy = {};
  policy.mode = CONTAINER_NETWORK_UNRESTRICTED;
  policy.containerFragment = selected[4];
  policy.interContainerMTU = 9000;
  policy.requiresPublic4 = 1;
  ingress.setArrayElement("ct_net_policy"_ctv, 0, policy);
  egress.setArrayElement("ct_net_policy"_ctv, 0, policy);
  uint32_t nicIfindex = 77;
  egress.setArrayElement("ct_dev_map"_ctv, 0, nicIfindex);
  mac sourceMAC = {{0x02, 0x42, 0xac, 0x11, 0x00, 0x0a}};
  mac gatewayMAC = {{0x02, 0x42, 0xac, 0x11, 0x00, 0x01}};
  egress.setArrayElement("mac_map"_ctv, 0, sourceMAC);
  egress.setArrayElement("gw_mac_map"_ctv, 0, gatewayMAC);

  uint8_t client[16] = {};
  uint8_t external[16] = {};
  uint8_t external2[16] = {};
  uint8_t peer[16] = {};
  uint8_t server[16] = {};
  parseIPv6Bytes("2001:db8:200::99", client);
  parseIPv6Bytes("2001:db8:100::44", external);
  parseIPv6Bytes("2001:db8:100::45", external2);
  makeContainerIPv6(peer, selected[0], selected[1], selected[2], selected[3], uint8_t(selected[4] + 1));
  makeContainerIPv6(server, selected[0], selected[1], selected[2], selected[3], selected[4]);

  auto installPortal = [&](const uint8_t address[16], uint16_t externalPort, uint16_t targetPort, uint32_t slot, uint8_t protocol = IPPROTO_UDP) -> switchboard_wormhole_egress_binding {
    portal_definition portal = {};
    std::memcpy(portal.addr6, address, sizeof(portal.addr6));
    portal.port = htons(externalPort);
    portal.proto = protocol;
    portal_meta meta = {};
    meta.slot = slot;
    expectNamed(updateProgramMapElement(host, "ext_portals"_ctv, portal, meta), "installs_portal");
    switchboard_wormhole_target_key target = {};
    target.slot = slot;
    std::memcpy(target.container, selected, sizeof(target.container));
    __be16 translatedPort = htons(targetPort);
    expectNamed(updateProgramMapElement(host, "wh_targets"_ctv, target, translatedPort), "installs_exact_portal_target");

    switchboard_wormhole_egress_key exposure = {};
    std::memcpy(exposure.container, selected, sizeof(exposure.container));
    exposure.port = translatedPort;
    exposure.proto = protocol;
    switchboard_wormhole_egress_binding binding = {};
    std::memcpy(binding.addr6, address, sizeof(binding.addr6));
    binding.port = portal.port;
    binding.proto = portal.proto;
    binding.is_ipv6 = 1;
    binding.owner_generation = slot + 1u;
    expectNamed(updateProgramMapElement(host, "wh_egress"_ctv, exposure, binding), "installs_host_exposure");
    expectNamed(updateProgramMapElement(ingress, "wh_egress"_ctv, exposure, binding), "installs_ingress_exposure");
    expectNamed(updateProgramMapElement(egress, "wh_egress"_ctv, exposure, binding), "installs_egress_exposure");
    return binding;
  };

  switchboard_wormhole_egress_binding binding = installPortal(external, 443, 8443, 41);
  switchboard_wormhole_egress_binding binding2 = installPortal(external2, 4443, 9443, 42);
  // TCP is deliberately a separate exposure: the production failure is a
  // SYN-ACK on a public TCP listener, while the historical 9443 fixture is
  // UDP-only.
  switchboard_wormhole_egress_binding tcp9443Binding = installPortal(external2, 4443, 9443, 43, IPPROTO_TCP);
  std::vector<uint8_t> publicInner = makeIPv6L4EthernetFrame(client, external, IPPROTO_UDP, 49'152, 443);
  std::vector<uint8_t> publicOverlay = makeWormholeIPv6OverlayFrame(publicInner, selected);
  std::vector<uint8_t> privateIngress = makeIPv6L4EthernetFrame(client, server, IPPROTO_UDP, 49'152, 8443);
  std::vector<uint8_t> reply = makeIPv6L4EthernetFrame(server, client, IPPROTO_UDP, 8443, 49'152);

  auto makeReplyKey = [&](uint16_t sourcePort) -> flow_key {
    flow_key key = {};
    std::memcpy(key.srcv6, server, sizeof(key.srcv6));
    std::memcpy(key.dstv6, client, sizeof(key.dstv6));
    key.port16[0] = htons(sourcePort);
    key.port16[1] = htons(49'152);
    key.proto = IPPROTO_UDP;
    return key;
  };
  flow_key replyKey = makeReplyKey(8443);
  flow_key replyKey2 = makeReplyKey(9443);

  auto runHost = [&](const std::vector<uint8_t>& frame, std::vector<uint8_t>& output) -> uint32_t {
    output.resize(frame.size());
    LIBBPF_OPTS(bpf_test_run_opts, opts,
                .data_in = frame.data(),
                .data_out = output.data(),
                .data_size_in = static_cast<__u32>(frame.size()),
                .data_size_out = static_cast<__u32>(output.size()),
                .repeat = 1, );
    if (bpf_prog_test_run_opts(host.prog_fd, &opts) != 0)
    {
      return UINT32_MAX;
    }
    output.resize(opts.data_size_out);
    return opts.retval;
  };
  auto runNetkit = [&](BPFProgram& program, const std::vector<uint8_t>& frame, uint32_t mark, std::vector<uint8_t>& output) -> uint32_t {
    output.resize(frame.size() + 64u);
    struct __sk_buff context = {};
    context.mark = mark;
    LIBBPF_OPTS(bpf_test_run_opts, opts,
                .data_in = frame.data(),
                .data_out = output.data(),
                .data_size_in = static_cast<__u32>(frame.size()),
                .data_size_out = static_cast<__u32>(output.size()),
                .ctx_in = &context,
                .ctx_size_in = sizeof(context),
                .repeat = 1, );
    if (bpf_prog_test_run_opts(program.prog_fd, &opts) != 0)
    {
      return UINT32_MAX;
    }
    output.resize(opts.data_size_out);
    return opts.retval;
  };
  auto clearWormholeFlows = [&]() -> void {
    clearProgramMap<switchboard_wormhole_flow_key>(host, "wh_pending"_ctv);
    clearProgramMap<switchboard_wormhole_flow_key>(host, "wh_flows"_ctv);
  };
  switchboard_wormhole_flow_key ownerKey = switchboardWormholeFlowMapKey(&replyKey, binding.owner_generation);
  switchboard_wormhole_flow_key ownerKey2 = switchboardWormholeFlowMapKey(&replyKey2, binding2.owner_generation);

  std::vector<uint8_t> hostOutput = {};
  std::vector<uint8_t> packetOutput = {};

  // A public TCP listener can simultaneously serve a private mesh peer. The
  // private three-way handshake must retain a private owner.
  clearWormholeFlows();
  auto tcp = [](std::vector<uint8_t>& frame) -> tcphdr * {
    return reinterpret_cast<tcphdr *>(frame.data() + sizeof(ethhdr) + sizeof(ipv6hdr));
  };
  auto checksumTCP = [&](std::vector<uint8_t>& frame) -> void {
    ipv6hdr *ip6h = reinterpret_cast<ipv6hdr *>(frame.data() + sizeof(ethhdr));
    tcphdr *header = tcp(frame);
    header->check = 0;
    header->check = checksumIPv6Transport(ip6h->saddr.s6_addr, ip6h->daddr.s6_addr, IPPROTO_TCP, header, sizeof(*header));
  };
  std::vector<uint8_t> privateSyn = makeIPv6L4EthernetFrame(peer, server, IPPROTO_TCP, 49'157, 9443);
  tcp(privateSyn)->syn = 1;
  tcp(privateSyn)->seq = htonl(17);
  checksumTCP(privateSyn);
  flow_key privateReplyKey = {};
  std::memcpy(privateReplyKey.srcv6, server, sizeof(privateReplyKey.srcv6));
  std::memcpy(privateReplyKey.dstv6, peer, sizeof(privateReplyKey.dstv6));
  privateReplyKey.port16[0] = htons(9443);
  privateReplyKey.port16[1] = htons(49'157);
  privateReplyKey.proto = IPPROTO_TCP;
  switchboard_wormhole_flow_key privateOwnerKey =
      switchboardWormholeFlowMapKey(&privateReplyKey, tcp9443Binding.owner_generation);
  expectNamed(runNetkit(ingress, privateSyn, 0, packetOutput) == NETKIT_PASS,
              "private_tcp_syn_on_public_listener_claims_owner");
  switchboard_wormhole_flow privatePending = {};
  expectNamed(lookupProgramMapElement(host, "wh_pending"_ctv, privateOwnerKey, privatePending) &&
                  privatePending.disposition == SWITCHBOARD_WORMHOLE_FLOW_PRIVATE &&
                  privatePending.reserved_admission_profile == 0,
              "private_tcp_pending_owner_keeps_reserved_admission_clear");
  std::vector<uint8_t> privateSynAck = makeIPv6L4EthernetFrame(server, peer, IPPROTO_TCP, 9443, 49'157);
  tcp(privateSynAck)->syn = 1;
  tcp(privateSynAck)->ack = 1;
  tcp(privateSynAck)->seq = htonl(29);
  tcp(privateSynAck)->ack_seq = htonl(18);
  checksumTCP(privateSynAck);
  expectNamed(runNetkit(egress, privateSynAck, 0, packetOutput) == NETKIT_PASS && packetOutput == privateSynAck,
              "private_tcp_syn_ack_on_public_listener_keeps_owner");
  std::vector<uint8_t> privateAck = privateSyn;
  tcp(privateAck)->syn = 0;
  tcp(privateAck)->ack = 1;
  tcp(privateAck)->seq = htonl(18);
  tcp(privateAck)->ack_seq = htonl(30);
  checksumTCP(privateAck);
  expectNamed(runNetkit(ingress, privateAck, 0, packetOutput) == NETKIT_PASS,
              "private_tcp_final_ack_on_public_listener_promotes_owner");
  switchboard_wormhole_flow privateEstablished = {};
  expectNamed(lookupProgramMapElement(host, "wh_flows"_ctv, privateOwnerKey, privateEstablished) &&
                  privateEstablished.phase == SWITCHBOARD_WORMHOLE_FLOW_ESTABLISHED &&
                  privateEstablished.reserved_admission_profile == 0,
              "private_tcp_public_listener_establishes_private_owner");

  clearWormholeFlows();
  expectNamed(runHost(publicOverlay, hostOutput) == TC_ACT_SHOT,
              "rejects_forged_provenance_from_unauthorized_overlay_peer");
  switchboard_wormhole_flow unauthorized = {};
  expectNamed(lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey, unauthorized) == false,
              "unauthorized_provenance_cannot_claim_reverse_tuple");
  uint8_t overlaySource[16] = {};
  uint8_t overlayDestination[16] = {};
  parseIPv6Bytes("fd00:10::a", overlaySource);
  parseIPv6Bytes("fd00:10::b", overlayDestination);
  expectNamed(installOverlayIngressPeerIPv6(host, overlaySource, overlayDestination),
              "authorizes_exact_overlay_peer_pair");
  expectNamed(runHost(publicOverlay, hostOutput) == TC_ACT_REDIRECT, "public_first_is_admitted");
  switchboard_wormhole_flow firstPublic = {};
  expectNamed(lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey, firstPublic) &&
                  firstPublic.disposition == SWITCHBOARD_WORMHOLE_FLOW_PUBLIC &&
                  firstPublic.phase == SWITCHBOARD_WORMHOLE_FLOW_PENDING,
              "public_first_claims_pending_reverse_tuple");
  expectNamed(runNetkit(ingress, hostOutput, SWITCHBOARD_WORMHOLE_SKB_MARK, packetOutput) == NETKIT_PASS,
              "same_public_binding_refreshes_through_container_ingress");
  switchboard_wormhole_flow refreshed = {};
  expectNamed(lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey, refreshed) &&
                  refreshed.phase == SWITCHBOARD_WORMHOLE_FLOW_PENDING &&
                  refreshed.expiresAtNs == firstPublic.expiresAtNs,
              "inbound_only_traffic_cannot_extend_pending_owner");

  // The peer's NAT-selected port is part of the learned reverse tuple, not
  // the public listener port. A reply to another port must not borrow it.
  std::vector<uint8_t> wrongClientPortReply = makeIPv6L4EthernetFrame(server, client, IPPROTO_UDP, 8443, 49'153);
  expectNamed(runNetkit(egress, wrongClientPortReply, 0, packetOutput) == NETKIT_DROP,
              "ipv6_public_reply_rejects_unlearned_nat_port");

  std::vector<uint8_t> alreadyPublicReply = makeIPv6L4EthernetFrame(external, client, IPPROTO_UDP, 8443, 49'152);
  expectNamed(runNetkit(egress, alreadyPublicReply, 0, packetOutput) == NETKIT_PASS,
              "public_address_reply_resolves_canonical_flow_owner");
  if (packetOutput.size() >= sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + sizeof(struct udphdr))
  {
    const struct ipv6hdr *rewritten6 = reinterpret_cast<const struct ipv6hdr *>(packetOutput.data() + sizeof(struct ethhdr));
    const struct udphdr *rewrittenUDP = reinterpret_cast<const struct udphdr *>(rewritten6 + 1);
    expectNamed(std::memcmp(rewritten6->saddr.s6_addr, external, sizeof(external)) == 0 && rewrittenUDP->source == htons(443),
                "public_address_reply_restores_advertised_source_port");
  }
  expectNamed(runNetkit(ingress, privateIngress, 0, packetOutput) == NETKIT_DROP,
              "public_first_rejects_aliasing_private_flow");

  clearWormholeFlows();
  expectNamed(runNetkit(ingress, privateIngress, 0, packetOutput) == NETKIT_PASS,
              "private_first_is_admitted");
  switchboard_wormhole_flow firstPrivate = {};
  expectNamed(lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey, firstPrivate) && firstPrivate.disposition == SWITCHBOARD_WORMHOLE_FLOW_PRIVATE,
              "private_first_claims_exact_reverse_tuple");
  expectNamed(runHost(publicOverlay, hostOutput) == TC_ACT_SHOT,
              "private_first_rejects_aliasing_public_flow");

  switchboard_wormhole_egress_key mixedFamilyExposure = {};
  std::memcpy(mixedFamilyExposure.container, selected, sizeof(mixedFamilyExposure.container));
  mixedFamilyExposure.port = htons(8444);
  mixedFamilyExposure.proto = IPPROTO_TCP;
  switchboard_wormhole_egress_binding mixedFamilyBinding = {};
  mixedFamilyBinding.addr4 = parseIPv4Address("198.18.0.1").s_addr;
  mixedFamilyBinding.owner_generation = 46;
  mixedFamilyBinding.port = htons(444);
  mixedFamilyBinding.proto = IPPROTO_TCP;
  expectNamed(updateProgramMapElement(host, "wh_egress"_ctv, mixedFamilyExposure, mixedFamilyBinding) &&
                  updateProgramMapElement(ingress, "wh_egress"_ctv, mixedFamilyExposure, mixedFamilyBinding) &&
                  updateProgramMapElement(egress, "wh_egress"_ctv, mixedFamilyExposure, mixedFamilyBinding),
              "installs_ipv4_public_binding_for_ipv6_private_service");

  std::vector<uint8_t> mixedFamilyIngress = makeIPv6L4EthernetFrame(peer, server, IPPROTO_TCP, 49'156, 8444);
  std::vector<uint8_t> mixedFamilyReply = makeIPv6L4EthernetFrame(server, peer, IPPROTO_TCP, 8444, 49'156);
  struct tcphdr *mixedFamilyReplyTCP = reinterpret_cast<struct tcphdr *>(mixedFamilyReply.data() + sizeof(struct ethhdr) + sizeof(struct ipv6hdr));
  mixedFamilyReplyTCP->ack = 1;
  mixedFamilyReplyTCP->ack_seq = htonl(1);
  mixedFamilyReplyTCP->check = 0;
  mixedFamilyReplyTCP->check = checksumIPv6Transport(server,
                                                     peer,
                                                     IPPROTO_TCP,
                                                     mixedFamilyReplyTCP,
                                                     sizeof(*mixedFamilyReplyTCP));
  flow_key mixedFamilyReplyKey = {};
  std::memcpy(mixedFamilyReplyKey.srcv6, server, sizeof(mixedFamilyReplyKey.srcv6));
  std::memcpy(mixedFamilyReplyKey.dstv6, peer, sizeof(mixedFamilyReplyKey.dstv6));
  mixedFamilyReplyKey.port16[0] = htons(8444);
  mixedFamilyReplyKey.port16[1] = htons(49'156);
  mixedFamilyReplyKey.proto = IPPROTO_TCP;
  switchboard_wormhole_flow_key mixedFamilyOwnerKey =
      switchboardWormholeFlowMapKey(&mixedFamilyReplyKey, mixedFamilyBinding.owner_generation);

  clearWormholeFlows();
  expectNamed(runNetkit(ingress, mixedFamilyIngress, 0, packetOutput) == NETKIT_PASS,
              "ipv4_public_binding_admits_private_ipv6_syn");
  switchboard_wormhole_flow mixedFamilyPrivate = {};
  expectNamed(lookupProgramMapElement(host, "wh_pending"_ctv, mixedFamilyOwnerKey, mixedFamilyPrivate) &&
                  mixedFamilyPrivate.disposition == SWITCHBOARD_WORMHOLE_FLOW_PRIVATE &&
                  mixedFamilyPrivate.phase == SWITCHBOARD_WORMHOLE_FLOW_PENDING,
              "ipv4_public_binding_records_private_ipv6_owner");
  expectNamed(runNetkit(egress, mixedFamilyReply, 0, packetOutput) == NETKIT_PASS &&
                  packetOutput.size() == mixedFamilyReply.size() &&
                  std::memcmp(packetOutput.data(), mixedFamilyReply.data(), mixedFamilyReply.size()) == 0,
              "ipv4_public_binding_preserves_private_ipv6_syn_ack");
  switchboard_wormhole_flow mixedFamilyReverse = {};
  expectNamed(lookupProgramMapElement(host, "wh_pending"_ctv, mixedFamilyOwnerKey, mixedFamilyReverse) &&
                  mixedFamilyReverse.disposition == SWITCHBOARD_WORMHOLE_FLOW_PRIVATE &&
                  mixedFamilyReverse.phase == SWITCHBOARD_WORMHOLE_FLOW_REVERSE_SEEN,
              "private_ipv6_syn_ack_advances_exact_owner");

  std::vector<uint8_t> mixedFamilyAck = makeIPv6L4EthernetFrame(peer, server, IPPROTO_TCP, 49'156, 8444);
  struct ipv6hdr *mixedFamilyAckIPv6 = reinterpret_cast<struct ipv6hdr *>(mixedFamilyAck.data() + sizeof(struct ethhdr));
  struct tcphdr *mixedFamilyAckTCP = reinterpret_cast<struct tcphdr *>(mixedFamilyAckIPv6 + 1);
  mixedFamilyAckTCP->syn = 0;
  mixedFamilyAckTCP->ack = 1;
  mixedFamilyAckTCP->ack_seq = htonl(2);
  mixedFamilyAckTCP->check = 0;
  mixedFamilyAckTCP->check = checksumIPv6Transport(mixedFamilyAckIPv6->saddr.s6_addr,
                                                  mixedFamilyAckIPv6->daddr.s6_addr,
                                                  IPPROTO_TCP,
                                                  mixedFamilyAckTCP,
                                                  sizeof(*mixedFamilyAckTCP));
  expectNamed(runNetkit(ingress, mixedFamilyAck, 0, packetOutput) == NETKIT_DROP &&
                  lookupProgramMapElement(host, "wh_flows"_ctv, mixedFamilyOwnerKey, mixedFamilyReverse) == false,
              "private_ipv6_wrong_ack_cannot_promote_owner");

  mixedFamilyAckTCP->ack_seq = htonl(1);
  mixedFamilyAckTCP->check = 0;
  mixedFamilyAckTCP->check = checksumIPv6Transport(mixedFamilyAckIPv6->saddr.s6_addr,
                                                  mixedFamilyAckIPv6->daddr.s6_addr,
                                                  IPPROTO_TCP,
                                                  mixedFamilyAckTCP,
                                                  sizeof(*mixedFamilyAckTCP));
  expectNamed(runNetkit(ingress, mixedFamilyAck, 0, packetOutput) == NETKIT_PASS,
              "private_ipv6_correct_ack_promotes_owner");
  switchboard_wormhole_flow mixedFamilyEstablished = {};
  expectNamed(lookupProgramMapElement(host, "wh_flows"_ctv, mixedFamilyOwnerKey, mixedFamilyEstablished) &&
                  mixedFamilyEstablished.phase == SWITCHBOARD_WORMHOLE_FLOW_ESTABLISHED &&
                  lookupProgramMapElement(host, "wh_pending"_ctv, mixedFamilyOwnerKey, mixedFamilyReverse) == false,
              "private_ipv6_ack_moves_owner_to_established_map");

  std::vector<uint8_t> mixedFamilyPayload = makeIPv6L4EthernetFrame(peer, server, IPPROTO_TCP, 49'156, 8444, 1551);
  struct ipv6hdr *mixedFamilyPayloadIPv6 = reinterpret_cast<struct ipv6hdr *>(mixedFamilyPayload.data() + sizeof(struct ethhdr));
  struct tcphdr *mixedFamilyPayloadTCP = reinterpret_cast<struct tcphdr *>(mixedFamilyPayloadIPv6 + 1);
  mixedFamilyPayloadTCP->syn = 0;
  mixedFamilyPayloadTCP->ack = 1;
  mixedFamilyPayloadTCP->ack_seq = htonl(1);
  mixedFamilyPayloadTCP->check = 0;
  mixedFamilyPayloadTCP->check = checksumIPv6Transport(mixedFamilyPayloadIPv6->saddr.s6_addr,
                                                      mixedFamilyPayloadIPv6->daddr.s6_addr,
                                                      IPPROTO_TCP,
                                                      mixedFamilyPayloadTCP,
                                                      sizeof(*mixedFamilyPayloadTCP) + 1551);
  expectNamed(runNetkit(ingress, mixedFamilyPayload, 0, packetOutput) == NETKIT_PASS,
              "private_ipv6_established_ack_payload_is_admitted");

  clearWormholeFlows();
  switchboard_wormhole_flow invalidMixedFamilyPublic = {};
  invalidMixedFamilyPublic.binding = mixedFamilyBinding;
  std::memcpy(invalidMixedFamilyPublic.container, selected, sizeof(invalidMixedFamilyPublic.container));
  invalidMixedFamilyPublic.disposition = SWITCHBOARD_WORMHOLE_FLOW_PUBLIC;
  invalidMixedFamilyPublic.phase = SWITCHBOARD_WORMHOLE_FLOW_PENDING;
  invalidMixedFamilyPublic.expiresAtNs = UINT64_MAX;
  expectNamed(updateProgramMapElement(host, "wh_pending"_ctv, mixedFamilyOwnerKey, invalidMixedFamilyPublic),
              "seeds_ipv4_backed_public_ipv6_owner");
  expectNamed(runNetkit(egress, mixedFamilyReply, 0, packetOutput) == NETKIT_DROP,
              "ipv4_binding_cannot_rewrite_public_ipv6_reply");
  switchboard_wormhole_flow unchangedMixedFamilyPublic = {};
  expectNamed(lookupProgramMapElement(host, "wh_pending"_ctv, mixedFamilyOwnerKey, unchangedMixedFamilyPublic) &&
                  unchangedMixedFamilyPublic.transition == invalidMixedFamilyPublic.transition &&
                  unchangedMixedFamilyPublic.expiresAtNs == invalidMixedFamilyPublic.expiresAtNs,
              "rejected_public_family_mismatch_preserves_owner_state");

  clearWormholeFlows();
  std::vector<uint8_t> publicInner2 = makeIPv6L4EthernetFrame(client, external2, IPPROTO_UDP, 49'152, 4443);
  std::vector<uint8_t> publicOverlay2 = makeWormholeIPv6OverlayFrame(publicInner2, selected);
  expectNamed(runHost(publicOverlay, hostOutput) == TC_ACT_REDIRECT && runHost(publicOverlay2, packetOutput) == TC_ACT_REDIRECT,
              "distinct_portals_with_distinct_targets_are_admitted");
  switchboard_wormhole_flow distinct1 = {};
  switchboard_wormhole_flow distinct2 = {};
  expectNamed(lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey, distinct1) &&
                  lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey2, distinct2) &&
                  std::memcmp(&distinct1.binding, &binding, sizeof(binding)) == 0 &&
                  std::memcmp(&distinct2.binding, &binding2, sizeof(binding2)) == 0,
              "distinct_portals_preserve_exact_reverse_bindings");

  uint8_t externalTCP[16] = {};
  parseIPv6Bytes("2001:db8:100::46", externalTCP);
  switchboard_wormhole_egress_binding tcpBinding = installPortal(externalTCP, 443, 10'443, 44, IPPROTO_TCP);
  std::vector<uint8_t> publicTCPInner = makeIPv6L4EthernetFrame(client, externalTCP, IPPROTO_TCP, 49'155, 443);
  std::vector<uint8_t> publicTCPOverlay = makeWormholeIPv6OverlayFrame(publicTCPInner, selected);
  std::vector<uint8_t> tcpReply = makeIPv6L4EthernetFrame(server, client, IPPROTO_TCP, 10'443, 49'155);
  struct tcphdr *tcpReplyHeader = reinterpret_cast<struct tcphdr *>(tcpReply.data() + sizeof(struct ethhdr) + sizeof(struct ipv6hdr));
  tcpReplyHeader->ack = 1;
  flow_key tcpReplyKey = {};
  std::memcpy(tcpReplyKey.srcv6, server, sizeof(tcpReplyKey.srcv6));
  std::memcpy(tcpReplyKey.dstv6, client, sizeof(tcpReplyKey.dstv6));
  tcpReplyKey.port16[0] = htons(10'443);
  tcpReplyKey.port16[1] = htons(49'155);
  tcpReplyKey.proto = IPPROTO_TCP;
  switchboard_wormhole_flow_key tcpOwnerKey = switchboardWormholeFlowMapKey(&tcpReplyKey, tcpBinding.owner_generation);

  // Cross-cluster admission is retired. A wh_egress binding carrying a
  // nonzero reserved admission byte must never learn a public owner.
  switchboard_wormhole_egress_key retiredProfileExposure = {};
  std::memcpy(retiredProfileExposure.container, selected, sizeof(retiredProfileExposure.container));
  retiredProfileExposure.port = htons(10'443);
  retiredProfileExposure.proto = IPPROTO_TCP;
  switchboard_wormhole_egress_binding retiredProfileBinding = tcpBinding;
  retiredProfileBinding.reserved_admission_profile = 1;
  expectNamed(updateProgramMapElement(host, "wh_egress"_ctv, retiredProfileExposure, retiredProfileBinding) &&
                  updateProgramMapElement(ingress, "wh_egress"_ctv, retiredProfileExposure, retiredProfileBinding) &&
                  updateProgramMapElement(egress, "wh_egress"_ctv, retiredProfileExposure, retiredProfileBinding),
              "installs_binding_with_retired_admission_profile");
  clearWormholeFlows();
  switchboard_wormhole_flow retiredProfileOwner = {};
  expectNamed(runHost(publicTCPOverlay, hostOutput) == TC_ACT_SHOT &&
                  lookupProgramMapElement(host, "wh_pending"_ctv, tcpOwnerKey, retiredProfileOwner) == false,
              "retired_admission_profile_binding_drops_before_flow_learning");
  expectNamed(updateProgramMapElement(host, "wh_egress"_ctv, retiredProfileExposure, tcpBinding) &&
                  updateProgramMapElement(ingress, "wh_egress"_ctv, retiredProfileExposure, tcpBinding) &&
                  updateProgramMapElement(egress, "wh_egress"_ctv, retiredProfileExposure, tcpBinding),
              "restores_ordinary_tcp_portal_binding");

  clearWormholeFlows();
  expectNamed(runHost(publicTCPOverlay, hostOutput) == TC_ACT_REDIRECT &&
                  runNetkit(ingress, hostOutput, SWITCHBOARD_WORMHOLE_SKB_MARK, packetOutput) == NETKIT_PASS,
              "tcp_first_direction_is_admitted");
  switchboard_wormhole_flow pendingTCP = {};
  expectNamed(lookupProgramMapElement(host, "wh_pending"_ctv, tcpOwnerKey, pendingTCP) &&
                  pendingTCP.phase == SWITCHBOARD_WORMHOLE_FLOW_PENDING &&
                  std::memcmp(&pendingTCP.binding, &tcpBinding, sizeof(tcpBinding)) == 0,
              "tcp_first_direction_uses_pending_owner");
  expectNamed(runHost(publicTCPOverlay, hostOutput) == TC_ACT_REDIRECT,
              "tcp_retransmit_is_admitted");
  switchboard_wormhole_flow retransmittedTCP = {};
  expectNamed(lookupProgramMapElement(host, "wh_pending"_ctv, tcpOwnerKey, retransmittedTCP) &&
                  retransmittedTCP.expiresAtNs == pendingTCP.expiresAtNs,
              "tcp_retransmit_cannot_extend_pending_deadline");
  expectNamed(runNetkit(egress, tcpReply, 0, packetOutput) == NETKIT_PASS,
              "tcp_syn_ack_is_admitted");
  switchboard_wormhole_flow reverseSeenTCP = {};
  expectNamed(lookupProgramMapElement(host, "wh_pending"_ctv, tcpOwnerKey, reverseSeenTCP) &&
                  reverseSeenTCP.phase == SWITCHBOARD_WORMHOLE_FLOW_REVERSE_SEEN &&
                  lookupProgramMapElement(host, "wh_flows"_ctv, tcpOwnerKey, reverseSeenTCP) == false,
              "tcp_syn_ack_remains_pending_until_client_ack");
  std::vector<uint8_t> wrongTCPInner = publicTCPInner;
  struct ipv6hdr *wrongTCPIPv6 = reinterpret_cast<struct ipv6hdr *>(wrongTCPInner.data() + sizeof(struct ethhdr));
  struct tcphdr *wrongTCPHeader = reinterpret_cast<struct tcphdr *>(wrongTCPIPv6 + 1);
  wrongTCPHeader->syn = 0;
  wrongTCPHeader->ack = 1;
  wrongTCPHeader->ack_seq = htonl(2);
  wrongTCPHeader->check = 0;
  wrongTCPHeader->check = checksumIPv6Transport(wrongTCPIPv6->saddr.s6_addr,
                                                wrongTCPIPv6->daddr.s6_addr,
                                                IPPROTO_TCP,
                                                wrongTCPHeader,
                                                sizeof(*wrongTCPHeader));
  std::vector<uint8_t> wrongTCPOverlay = makeWormholeIPv6OverlayFrame(wrongTCPInner, selected);
  expectNamed(runHost(wrongTCPOverlay, hostOutput) == TC_ACT_REDIRECT &&
                  runNetkit(ingress, hostOutput, SWITCHBOARD_WORMHOLE_SKB_MARK, packetOutput) == NETKIT_DROP &&
                  lookupProgramMapElement(host, "wh_flows"_ctv, tcpOwnerKey, reverseSeenTCP) == false,
              "tcp_wrong_client_ack_cannot_promote_or_pass_pending_owner");
  struct tcphdr *tcpClientHeader = reinterpret_cast<struct tcphdr *>(publicTCPInner.data() + sizeof(struct ethhdr) + sizeof(struct ipv6hdr));
  tcpClientHeader->syn = 0;
  tcpClientHeader->ack = 1;
  tcpClientHeader->ack_seq = htonl(1);
  tcpClientHeader->check = 0;
  tcpClientHeader->check = checksumIPv6Transport(reinterpret_cast<struct ipv6hdr *>(publicTCPInner.data() + sizeof(struct ethhdr))->saddr.s6_addr,
                                                 reinterpret_cast<struct ipv6hdr *>(publicTCPInner.data() + sizeof(struct ethhdr))->daddr.s6_addr,
                                                 IPPROTO_TCP,
                                                 tcpClientHeader,
                                                 sizeof(*tcpClientHeader));
  publicTCPOverlay = makeWormholeIPv6OverlayFrame(publicTCPInner, selected);
  expectNamed(runHost(publicTCPOverlay, hostOutput) == TC_ACT_REDIRECT &&
                  runNetkit(ingress, hostOutput, SWITCHBOARD_WORMHOLE_SKB_MARK, packetOutput) == NETKIT_PASS,
              "tcp_client_ack_promotes_owner");
  switchboard_wormhole_flow establishedTCP = {};
  expectNamed(lookupProgramMapElement(host, "wh_flows"_ctv, tcpOwnerKey, establishedTCP) &&
                  establishedTCP.phase == SWITCHBOARD_WORMHOLE_FLOW_ESTABLISHED &&
                  establishedTCP.expiresAtNs > pendingTCP.expiresAtNs &&
                  lookupProgramMapElement(host, "wh_pending"_ctv, tcpOwnerKey, reverseSeenTCP) == false,
              "tcp_client_ack_moves_owner_to_established_map");
  // A pinned established row from an older release that still carries a
  // retired admission profile is never current: the reply drops and the row
  // is retired for the sweeper instead of being refreshed.
  switchboard_wormhole_flow retiredProfileFlow = establishedTCP;
  retiredProfileFlow.reserved_admission_profile = 1;
  switchboard_wormhole_flow retiredProfileObserved = {};
  expectNamed(updateProgramMapElement(host, "wh_flows"_ctv, tcpOwnerKey, retiredProfileFlow) &&
                  runNetkit(egress, tcpReply, 0, packetOutput) == NETKIT_DROP &&
                  lookupProgramMapElement(host, "wh_flows"_ctv, tcpOwnerKey, retiredProfileObserved) &&
                  retiredProfileObserved.expiresAtNs < establishedTCP.expiresAtNs,
              "retired_admission_profile_flow_drops_reply_and_retires_owner");
  expectNamed(updateProgramMapElement(host, "wh_flows"_ctv, tcpOwnerKey, establishedTCP),
              "restores_current_established_tcp_owner");

  tcpClientHeader->fin = 1;
  tcpClientHeader->check = 0;
  tcpClientHeader->check = checksumIPv6Transport(reinterpret_cast<struct ipv6hdr *>(publicTCPInner.data() + sizeof(struct ethhdr))->saddr.s6_addr,
                                                 reinterpret_cast<struct ipv6hdr *>(publicTCPInner.data() + sizeof(struct ethhdr))->daddr.s6_addr,
                                                 IPPROTO_TCP,
                                                 tcpClientHeader,
                                                 sizeof(*tcpClientHeader));
  publicTCPOverlay = makeWormholeIPv6OverlayFrame(publicTCPInner, selected);
  expectNamed(runHost(publicTCPOverlay, hostOutput) == TC_ACT_REDIRECT &&
                  runNetkit(ingress, hostOutput, SWITCHBOARD_WORMHOLE_SKB_MARK, packetOutput) == NETKIT_PASS,
              "tcp_fin_is_admitted_for_established_owner");
  switchboard_wormhole_flow closingTCP = {};
  expectNamed(lookupProgramMapElement(host, "wh_flows"_ctv, tcpOwnerKey, closingTCP) &&
                  closingTCP.phase == SWITCHBOARD_WORMHOLE_FLOW_ESTABLISHED_CLOSING &&
                  closingTCP.expiresAtNs < establishedTCP.expiresAtNs,
              "tcp_fin_latches_short_owner_retirement");

  tcpClientHeader->fin = 0;
  tcpClientHeader->check = 0;
  tcpClientHeader->check = checksumIPv6Transport(reinterpret_cast<struct ipv6hdr *>(publicTCPInner.data() + sizeof(struct ethhdr))->saddr.s6_addr,
                                                 reinterpret_cast<struct ipv6hdr *>(publicTCPInner.data() + sizeof(struct ethhdr))->daddr.s6_addr,
                                                 IPPROTO_TCP,
                                                 tcpClientHeader,
                                                 sizeof(*tcpClientHeader));
  publicTCPOverlay = makeWormholeIPv6OverlayFrame(publicTCPInner, selected);
  expectNamed(runHost(publicTCPOverlay, hostOutput) == TC_ACT_REDIRECT &&
                  runNetkit(ingress, hostOutput, SWITCHBOARD_WORMHOLE_SKB_MARK, packetOutput) == NETKIT_PASS,
              "tcp_post_fin_packet_remains_admitted_during_retirement");
  switchboard_wormhole_flow retiringTCP = {};
  expectNamed(lookupProgramMapElement(host, "wh_flows"_ctv, tcpOwnerKey, retiringTCP) &&
                  retiringTCP.phase == SWITCHBOARD_WORMHOLE_FLOW_ESTABLISHED_CLOSING &&
                  retiringTCP.expiresAtNs == closingTCP.expiresAtNs,
              "tcp_post_fin_packet_cannot_reextend_latched_retirement");

  clearWormholeFlows();
  expectNamed(runNetkit(egress, reply, 0, packetOutput) == NETKIT_DROP,
              "missing_reply_owner_fails_closed");
  switchboard_wormhole_flow expired = {};
  expired.binding = binding;
  expired.disposition = SWITCHBOARD_WORMHOLE_FLOW_PUBLIC;
  expired.phase = SWITCHBOARD_WORMHOLE_FLOW_ESTABLISHED;
  expired.expiresAtNs = 1;
  expectNamed(updateProgramMapElement(host, "wh_flows"_ctv, ownerKey, expired), "seeds_expired_reply_owner");
  expectNamed(runNetkit(egress, reply, 0, packetOutput) == NETKIT_DROP,
              "expired_reply_owner_fails_closed");
  expectNamed(runHost(publicOverlay, hostOutput) == TC_ACT_SHOT,
              "expired_owner_blocks_packet_side_resurrection");
  switchboard_wormhole_flow stillExpired = {};
  expectNamed(lookupProgramMapElement(host, "wh_flows"_ctv, ownerKey, stillExpired) &&
                  std::memcmp(&stillExpired, &expired, sizeof(expired)) == 0,
              "expired_owner_remains_unchanged_until_gc");
  SwitchboardWormholeFlowGCCursor expiryCursor = {};
  uint32_t expiryDeleted = 0;
  expectNamed(switchboardCleanupExpiredWormholeFlows(&host, 2, expiryCursor, &expiryDeleted) && expiryDeleted == 0 &&
                  lookupProgramMapElement(host, "wh_flows"_ctv, ownerKey, stillExpired),
              "gc_retains_logically_expired_owner_during_execution_grace");
  expiryCursor = {};
  expectNamed(switchboardCleanupExpiredWormholeFlows(&host,
                                                     WORMHOLE_FLOW_RECLAIM_GRACE_NS + 2,
                                                     expiryCursor,
                                                     &expiryDeleted) &&
                  expiryDeleted == 1,
              "gc_releases_expired_owner_after_execution_grace");
  expectNamed(runHost(publicOverlay, hostOutput) == TC_ACT_REDIRECT,
              "identical_public_ingress_claims_tuple_only_after_gc");
  expectNamed(runNetkit(ingress, hostOutput, SWITCHBOARD_WORMHOLE_SKB_MARK, packetOutput) == NETKIT_PASS,
              "validates_relearned_public_owner_at_socket_boundary");
  expectNamed(runNetkit(egress, reply, 0, packetOutput) == NETKIT_PASS,
              "public_reply_passes_to_host_after_exact_owner_lookup");
  if (packetOutput.size() >= sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + sizeof(struct udphdr))
  {
    const struct ipv6hdr *rewritten6 = reinterpret_cast<const struct ipv6hdr *>(packetOutput.data() + sizeof(struct ethhdr));
    const struct udphdr *rewrittenUDP = reinterpret_cast<const struct udphdr *>(rewritten6 + 1);
    expectNamed(std::memcmp(rewritten6->saddr.s6_addr, external, sizeof(external)) == 0 && rewrittenUDP->source == htons(443),
                "public_reply_restores_exact_external_source_tuple");
  }
  switchboard_wormhole_flow refreshedOwner = {};
  expectNamed(lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey, refreshedOwner) &&
                  refreshedOwner.phase == SWITCHBOARD_WORMHOLE_FLOW_REVERSE_SEEN &&
                  refreshedOwner.expiresAtNs > firstPublic.expiresAtNs,
              "udp_reverse_reply_refreshes_pending_owner");

  clearWormholeFlows();
  switchboard_wormhole_flow expiredPending = {};
  expiredPending.binding = binding;
  std::memcpy(expiredPending.container, selected, sizeof(selected));
  expiredPending.disposition = SWITCHBOARD_WORMHOLE_FLOW_PUBLIC;
  expiredPending.phase = SWITCHBOARD_WORMHOLE_FLOW_PENDING;
  expiredPending.expiresAtNs = 1;
  expectNamed(updateProgramMapElement(host, "wh_pending"_ctv, ownerKey, expiredPending),
              "seeds_expired_pending_owner");
  expectNamed(runHost(publicOverlay, hostOutput) == TC_ACT_SHOT,
              "expired_pending_owner_blocks_packet_side_replacement");
  switchboard_wormhole_flow retainedPending = {};
  expectNamed(lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey, retainedPending) &&
                  std::memcmp(&retainedPending, &expiredPending, sizeof(expiredPending)) == 0,
              "expired_pending_owner_remains_unchanged_until_gc");
  SwitchboardWormholeFlowGCCursor pendingExpiryCursor = {};
  uint32_t pendingExpiryDeleted = 0;
  expectNamed(switchboardCleanupExpiredWormholeFlows(&host, 2, pendingExpiryCursor, &pendingExpiryDeleted) &&
                  pendingExpiryDeleted == 0 &&
                  lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey, retainedPending),
              "gc_retains_logically_expired_pending_owner_during_execution_grace");
  pendingExpiryCursor = {};
  expectNamed(switchboardCleanupExpiredWormholeFlows(&host,
                                                     WORMHOLE_FLOW_RECLAIM_GRACE_NS + 2,
                                                     pendingExpiryCursor,
                                                     &pendingExpiryDeleted) &&
                  pendingExpiryDeleted == 1 &&
                  lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey, retainedPending) == false,
              "gc_releases_expired_pending_owner_after_execution_grace");
  expectNamed(runHost(publicOverlay, hostOutput) == TC_ACT_REDIRECT &&
                  lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey, retainedPending) &&
                  retainedPending.expiresAtNs > expiredPending.expiresAtNs,
              "identical_public_ingress_reclaims_pending_tuple_only_after_gc");

  clearWormholeFlows();
  switchboard_wormhole_flow staleOwner = {};
  staleOwner.binding = binding;
  std::memcpy(staleOwner.container, selected, sizeof(selected));
  staleOwner.disposition = SWITCHBOARD_WORMHOLE_FLOW_PUBLIC;
  staleOwner.phase = SWITCHBOARD_WORMHOLE_FLOW_ESTABLISHED;
  staleOwner.expiresAtNs = UINT64_MAX;
  expectNamed(updateProgramMapElement(host, "wh_flows"_ctv, ownerKey, staleOwner),
              "seeds_previous_generation_owner");
  switchboard_wormhole_egress_key exposure = {};
  std::memcpy(exposure.container, selected, sizeof(exposure.container));
  exposure.port = htons(8443);
  exposure.proto = IPPROTO_UDP;
  switchboard_wormhole_egress_binding replacementBinding = binding;
  ++replacementBinding.owner_generation;
  expectNamed(updateProgramMapElement(host, "wh_egress"_ctv, exposure, replacementBinding) &&
                  updateProgramMapElement(ingress, "wh_egress"_ctv, exposure, replacementBinding) &&
                  updateProgramMapElement(egress, "wh_egress"_ctv, exposure, replacementBinding),
              "reopens_same_tuple_with_new_owner_generation");
  switchboard_wormhole_flow_key replacementOwnerKey =
      switchboardWormholeFlowMapKey(&replyKey, replacementBinding.owner_generation);
  switchboard_wormhole_flow replacementOwner = {};
  expectNamed(runHost(publicOverlay, hostOutput) == TC_ACT_REDIRECT &&
                  lookupProgramMapElement(host, "wh_pending"_ctv, replacementOwnerKey, replacementOwner) &&
                  lookupProgramMapElement(host, "wh_flows"_ctv, ownerKey, staleOwner),
              "new_generation_claims_same_tuple_without_deleting_old_owner");
  expectNamed(updateProgramMapElement(host, "wh_egress"_ctv, exposure, binding) &&
                  updateProgramMapElement(ingress, "wh_egress"_ctv, exposure, binding) &&
                  updateProgramMapElement(egress, "wh_egress"_ctv, exposure, binding),
              "restores_original_test_binding");
  clearWormholeFlows();

  struct in_addr client4 = parseIPv4Address("203.0.113.99");
  struct in_addr external4 = parseIPv4Address("198.18.0.1");
  portal_definition portal4 = {};
  portal4.addr4 = external4.s_addr;
  portal4.port = htons(443);
  portal4.proto = IPPROTO_UDP;
  portal_meta meta4 = {};
  meta4.slot = 43;
  expectNamed(updateProgramMapElement(host, "ext_portals"_ctv, portal4, meta4),
              "installs_ipv4_portal");
  switchboard_wormhole_target_key target4 = {};
  target4.slot = meta4.slot;
  std::memcpy(target4.container, selected, sizeof(target4.container));
  expectNamed(updateProgramMapElement(host, "wh_targets"_ctv, target4, htons(8443)),
              "installs_ipv4_exact_portal_target");
  uint8_t replica2[5] = {selected[0], selected[1], selected[2], selected[3], uint8_t(selected[4] + 1)};
  switchboard_wormhole_target_key target4Replica2 = {};
  target4Replica2.slot = meta4.slot;
  std::memcpy(target4Replica2.container, replica2, sizeof(target4Replica2.container));
  uint32_t replica2Ifindex = containerIfindex + 1;
  host.setArrayElement("ct_dev_map"_ctv, replica2[4], replica2Ifindex);
  expectNamed(updateProgramMapElement(host, "wh_targets"_ctv, target4Replica2, htons(8443)),
              "installs_ipv4_second_replica_target");
  switchboard_wormhole_egress4_key exposure4 = {};
  exposure4.addr = external4.s_addr;
  exposure4.port = htons(8443);
  exposure4.proto = IPPROTO_UDP;
  switchboard_wormhole_egress_binding binding4 = {};
  binding4.addr4 = external4.s_addr;
  binding4.port = portal4.port;
  binding4.proto = portal4.proto;
  binding4.owner_generation = 44;
  switchboard_wormhole_egress_key exposure4Selected = {};
  std::memcpy(exposure4Selected.container, selected, sizeof(exposure4Selected.container));
  exposure4Selected.ipv4 = 1;
  exposure4Selected.port = htons(8443);
  exposure4Selected.proto = IPPROTO_UDP;
  switchboard_wormhole_egress_key exposure4Replica2 = exposure4Selected;
  std::memcpy(exposure4Replica2.container, replica2, sizeof(exposure4Replica2.container));
  expectNamed(updateProgramMapElement(host, "wh_egress4"_ctv, exposure4, binding4) &&
                  updateProgramMapElement(ingress, "wh_egress4"_ctv, exposure4, binding4) &&
                  updateProgramMapElement(egress, "wh_egress4"_ctv, exposure4, binding4) &&
                  updateProgramMapElement(host, "wh_egress"_ctv, exposure4Selected, binding4) &&
                  updateProgramMapElement(ingress, "wh_egress"_ctv, exposure4Selected, binding4) &&
                  updateProgramMapElement(egress, "wh_egress"_ctv, exposure4Selected, binding4) &&
                  updateProgramMapElement(host, "wh_egress"_ctv, exposure4Replica2, binding4) &&
                  updateProgramMapElement(ingress, "wh_egress"_ctv, exposure4Replica2, binding4) &&
                  updateProgramMapElement(egress, "wh_egress"_ctv, exposure4Replica2, binding4),
              "installs_ipv4_container_authenticated_shared_owner_bindings");

  // A local client must use the same selected public portal as a remote
  // client. Exercise both directions through the two container egress roles:
  // client request first, then the selected container's public reply.
  expectNamed(updateProgramMapElement(egress, "ext_portals"_ctv, portal4, meta4) &&
                  installSingleContainerPortalRing(egress, meta4.slot, selected),
              "same_worker_ipv4_public_portal_installs_client_egress_route");
  egress.setArrayElement("ct_dev_map"_ctv, selected[4], containerIfindex);
  egress.setArrayElement("ct_dev_map"_ctv, replica2[4], replica2Ifindex);
  portal_definition clientWhitehole4 = {};
  clientWhitehole4.addr4 = client4.s_addr;
  clientWhitehole4.port = htons(49'154);
  clientWhitehole4.proto = IPPROTO_UDP;
  switchboard_whitehole_binding clientWhiteholeBinding = {};
  clientWhiteholeBinding.container.hasID = true;
  std::memcpy(clientWhiteholeBinding.container.value, replica2, sizeof(replica2));
  clientWhiteholeBinding.nonce = 1;
  expectNamed(updateProgramMapElement(egress, "whiteholes"_ctv, clientWhitehole4, clientWhiteholeBinding),
              "same_worker_ipv4_installs_client_whitehole_binding");
  container_network_policy localClientPolicy = policy;
  localClientPolicy.containerFragment = replica2[4];
  egress.setArrayElement("ct_net_policy"_ctv, 0, localClientPolicy);
  std::vector<uint8_t> sameWorkerRequest4 = makeIPv4L4EthernetFrame(client4, external4, IPPROTO_UDP, 49'154, 443);
  clearWormholeFlows();
  expectNamed(runNetkit(egress, sameWorkerRequest4, 0, packetOutput) == NETKIT_REDIRECT,
              "same_worker_ipv4_public_request_redirects_to_selected_container");
  if (packetOutput.size() >= sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr))
  {
    const struct iphdr *rewritten4 = reinterpret_cast<const struct iphdr *>(packetOutput.data() + sizeof(struct ethhdr));
    const struct udphdr *rewrittenUDP = reinterpret_cast<const struct udphdr *>(rewritten4 + 1);
    expectNamed(rewritten4->daddr == external4.s_addr && rewrittenUDP->dest == htons(8443),
                "same_worker_ipv4_public_request_preserves_address_and_rewrites_target_port");
  }
  flow_key sameWorkerReplyKey4 = {};
  sameWorkerReplyKey4.src = external4.s_addr;
  sameWorkerReplyKey4.dst = client4.s_addr;
  sameWorkerReplyKey4.port16[0] = htons(8443);
  sameWorkerReplyKey4.port16[1] = htons(49'154);
  sameWorkerReplyKey4.proto = IPPROTO_UDP;
  switchboard_wormhole_flow_key sameWorkerOwnerKey4 =
      switchboardWormholeFlowMapKey(&sameWorkerReplyKey4, binding4.owner_generation);
  switchboard_wormhole_flow sameWorkerOwner4 = {};
  expectNamed(lookupProgramMapElement(host, "wh_pending"_ctv, sameWorkerOwnerKey4, sameWorkerOwner4) &&
                  sameWorkerOwner4.disposition == SWITCHBOARD_WORMHOLE_FLOW_PUBLIC,
              "same_worker_ipv4_public_request_claims_shared_reply_owner");
  {
    switchboard_wormhole_flow observed = {};
    auto request = [&] { return runNetkit(egress, sameWorkerRequest4, 0, packetOutput); };
    auto owner = [&] { return lookupProgramMapElement(host, "wh_pending"_ctv, sameWorkerOwnerKey4, observed); };
    expectNamed(installSingleContainerPortalRing(egress, meta4.slot, replica2) &&
                    request() == NETKIT_REDIRECT && owner() &&
                    std::memcmp(&observed, &sameWorkerOwner4, sizeof(observed)) == 0,
                "hairpin_ring_move_keeps_live_owner");
    expectNamed(deleteProgramMapElement(host, "wh_targets"_ctv, target4) &&
                    request() == NETKIT_REDIRECT && owner() &&
                    std::memcmp(observed.container, replica2, sizeof(replica2)) == 0,
                "hairpin_host_retirement_moves_pending_flow");
    auto established = sameWorkerOwner4;
    established.phase = SWITCHBOARD_WORMHOLE_FLOW_ESTABLISHED;
    established.expiresAtNs = UINT64_MAX;
    expectNamed(deleteProgramMapElement(host, "wh_pending"_ctv, sameWorkerOwnerKey4) &&
                    updateProgramMapElement(host, "wh_flows"_ctv, sameWorkerOwnerKey4, established) &&
                    request() == NETKIT_REDIRECT &&
                    !lookupProgramMapElement(host, "wh_flows"_ctv, sameWorkerOwnerKey4, observed) &&
                    owner() && std::memcmp(observed.container, replica2, sizeof(replica2)) == 0,
                "hairpin_host_retirement_moves_established_flow");
    expectNamed(deleteProgramMapElement(host, "wh_targets"_ctv, target4Replica2) &&
                    request() == NETKIT_DROP, "hairpin_missing_selected_target_drops");
    auto aged = sameWorkerOwner4;
    aged.expiresAtNs = 1;
    expectNamed(updateProgramMapElement(host, "wh_targets"_ctv, target4Replica2, htons(8443)) &&
                    updateProgramMapElement(host, "wh_pending"_ctv, sameWorkerOwnerKey4, aged) &&
                    request() == NETKIT_DROP && owner() && observed.expiresAtNs == 1,
                "hairpin_expired_owner_waits_for_collection");
    expectNamed(updateProgramMapElement(host, "wh_targets"_ctv, target4, htons(8443)) &&
                    installSingleContainerPortalRing(egress, meta4.slot, selected) &&
                    updateProgramMapElement(host, "wh_pending"_ctv, sameWorkerOwnerKey4, sameWorkerOwner4),
                "hairpin_restores_original_reply_owner");
  }
  egress.setArrayElement("ct_net_policy"_ctv, 0, policy);
  std::vector<uint8_t> sameWorkerReply4 = makeIPv4L4EthernetFrame(external4, client4, IPPROTO_UDP, 8443, 49'154);
  expectNamed(runNetkit(egress, sameWorkerReply4, 0, packetOutput) == NETKIT_REDIRECT,
              "same_worker_ipv4_public_reply_is_authenticated_and_redirected_to_client");
  if (packetOutput.size() >= sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr))
  {
    const struct iphdr *rewritten4 = reinterpret_cast<const struct iphdr *>(packetOutput.data() + sizeof(struct ethhdr));
    const struct udphdr *rewrittenUDP = reinterpret_cast<const struct udphdr *>(rewritten4 + 1);
    expectNamed(rewritten4->saddr == external4.s_addr && rewrittenUDP->source == htons(443) &&
                    rewritten4->daddr == client4.s_addr && rewrittenUDP->dest == htons(49'154),
                "same_worker_ipv4_public_reply_restores_advertised_source_and_client_destination");
  }

  portal_definition clientWhitehole6 = {};
  std::memcpy(clientWhitehole6.addr6, client, sizeof(clientWhitehole6.addr6));
  clientWhitehole6.port = htons(49'154);
  clientWhitehole6.proto = IPPROTO_UDP;
  portal_definition portal6 = {};
  std::memcpy(portal6.addr6, external, sizeof(portal6.addr6));
  portal6.port = htons(443);
  portal6.proto = IPPROTO_UDP;
  portal_meta meta6 = {};
  meta6.slot = 41;
  switchboard_wormhole_target_key target6 = {};
  target6.slot = meta6.slot;
  std::memcpy(target6.container, selected, sizeof(target6.container));
  expectNamed(updateProgramMapElement(egress, "whiteholes"_ctv, clientWhitehole6, clientWhiteholeBinding) &&
                  updateProgramMapElement(egress, "ext_portals"_ctv, portal6, meta6) &&
                  installSingleContainerPortalRing(egress, meta6.slot, selected) &&
                  updateProgramMapElement(host, "wh_targets"_ctv, target6, htons(8443)),
              "same_worker_ipv6_installs_client_whitehole_binding");
  egress.setArrayElement("ct_net_policy"_ctv, 0, localClientPolicy);
  std::vector<uint8_t> sameWorkerRequest6 = makeIPv6L4EthernetFrame(client, external, IPPROTO_UDP, 49'154, 443);
  clearWormholeFlows();
  expectNamed(runNetkit(egress, sameWorkerRequest6, 0, packetOutput) == NETKIT_REDIRECT,
              "same_worker_ipv6_public_request_redirects_to_selected_container");
  egress.setArrayElement("ct_net_policy"_ctv, 0, policy);
  std::vector<uint8_t> sameWorkerReply6 = makeIPv6L4EthernetFrame(external, client, IPPROTO_UDP, 8443, 49'154);
  expectNamed(runNetkit(egress, sameWorkerReply6, 0, packetOutput) == NETKIT_REDIRECT,
              "same_worker_ipv6_public_reply_is_authenticated_and_redirected_to_client");
  if (packetOutput.size() >= sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + sizeof(struct udphdr))
  {
    const struct ipv6hdr *rewritten6 = reinterpret_cast<const struct ipv6hdr *>(packetOutput.data() + sizeof(struct ethhdr));
    const struct udphdr *rewrittenUDP = reinterpret_cast<const struct udphdr *>(rewritten6 + 1);
    expectNamed(std::memcmp(rewritten6->saddr.s6_addr, external, sizeof(external)) == 0 && rewrittenUDP->source == htons(443) &&
                    std::memcmp(rewritten6->daddr.s6_addr, client, sizeof(client)) == 0 && rewrittenUDP->dest == htons(49'154),
                "same_worker_ipv6_public_reply_restores_advertised_source_and_client_destination");
  }

  // A remote portal bypasses normal routing, but its whitehole reply must still
  // be authorized in the shared reverse-flow map before encapsulation.
  local_container_subnet6 remoteClientSubnet = subnet;
  remoteClientSubnet.mpfx[2] ^= 1;
  egress.setArrayElement("lc_subnet"_ctv, 0, remoteClientSubnet);
  egress.setArrayElement("ct_net_policy"_ctv, 0, localClientPolicy);
  uint32_t remoteIdentity = switchboardMakeOverlayMachineIdentity(selected[0],
      (uint32_t(selected[1]) << 16) | (uint32_t(selected[2]) << 8) | uint32_t(selected[3]));
  switchboard_overlay_machine_route remoteRoute = {};
  remoteRoute.family = SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6;
  remoteRoute.use_gateway_mac = SWITCHBOARD_OVERLAY_ROUTE_ACTION_GATEWAY_MAC;
  parseIPv6Bytes("fd00:10::a", remoteRoute.source6);
  parseIPv6Bytes("fd00:10::b", remoteRoute.next_hop6);
  expectNamed(updateProgramMapElement(egress, "ovl_mach_full"_ctv,
                                      switchboardMakeOverlayMachineRouteKey(remoteIdentity), remoteRoute),
              "remote_portal_installs_machine_route");
  clearProgramMap<flow_key>(egress, "white_replies"_ctv);
  expectNamed(runNetkit(egress, sameWorkerRequest6, 0, packetOutput) == NETKIT_PASS,
              "remote_portal_encapsulates_whitehole_request");
  flow_key remoteWhiteholeReply = {};
  std::memcpy(remoteWhiteholeReply.srcv6, external, sizeof(remoteWhiteholeReply.srcv6));
  std::memcpy(remoteWhiteholeReply.dstv6, client, sizeof(remoteWhiteholeReply.dstv6));
  remoteWhiteholeReply.port16[0] = htons(443);
  remoteWhiteholeReply.port16[1] = htons(49'154);
  remoteWhiteholeReply.proto = IPPROTO_UDP;
  switchboard_whitehole_reply learnedReply = {};
  expectNamed(lookupProgramMapElement(egress, "white_replies"_ctv, remoteWhiteholeReply, learnedReply) &&
                  learnedReply.binding.nonce == clientWhiteholeBinding.nonce &&
                  std::memcmp(&learnedReply.binding.container, &clientWhiteholeBinding.container,
                              sizeof(clientWhiteholeBinding.container)) == 0 && learnedReply.expiresAtNs != 0,
              "remote_portal_learns_exact_whitehole_reply");
  egress.setArrayElement("lc_subnet"_ctv, 0, subnet);
  egress.setArrayElement("ct_net_policy"_ctv, 0, policy);

  // A container owns no IPv4 address, so it may source IPv4 only from an exact
  // whitehole tuple. An unbound socket that picked the whitehole address (the
  // machine's own public address for hostPublicAddress) with an ephemeral port
  // has no eligible mapping and must not leave, nor may a 0.0.0.0 source or a
  // non-transport packet from the whitehole address.
  clearProgramMap<portal_definition>(egress, "whiteholes"_ctv);
  {
    const in_addr whiteholeAddress4 = parseIPv4Address("203.0.113.10");
    const in_addr publicDestination4 = parseIPv4Address("198.51.100.53");
    const in_addr unspecified4 = {};
    switchboard_whitehole_binding sourceBinding = {};
    sourceBinding.container.hasID = true;
    std::memcpy(sourceBinding.container.value, selected, sizeof(selected));
    sourceBinding.nonce = 0x4e4e;
    bool installed = true;
    for (uint8_t protocol : {uint8_t(IPPROTO_UDP), uint8_t(IPPROTO_TCP)})
    {
      portal_definition bound = {};
      bound.addr4 = whiteholeAddress4.s_addr;
      bound.port = htons(49'160);
      bound.proto = protocol;
      installed = updateProgramMapElement(egress, "whiteholes"_ctv, bound, sourceBinding) && installed;
    }
    egress.setArrayElement("ct_net_policy"_ctv, 0, policy);
    expectNamed(installed, "ipv4_source_installs_whitehole_bindings");
    for (uint8_t protocol : {uint8_t(IPPROTO_UDP), uint8_t(IPPROTO_TCP)})
    {
      const char *label = protocol == IPPROTO_TCP ? "tcp" : "udp";
      char name[128] = {};
      std::snprintf(name, sizeof(name), "ipv4_source_bound_whitehole_tuple_%s_leaves", label);
      expectNamed(runNetkit(egress, makeIPv4L4EthernetFrame(whiteholeAddress4, publicDestination4, protocol, 49'160, 443), 0,
                            packetOutput) == NETKIT_PASS,
                  name);
      std::snprintf(name, sizeof(name), "ipv4_source_unbound_whitehole_port_%s_drops", label);
      expectNamed(runNetkit(egress, makeIPv4L4EthernetFrame(whiteholeAddress4, publicDestination4, protocol, 57'601, 443), 0,
                            packetOutput) == NETKIT_DROP,
                  name);
      std::snprintf(name, sizeof(name), "ipv4_source_unspecified_address_%s_drops", label);
      expectNamed(runNetkit(egress, makeIPv4L4EthernetFrame(unspecified4, publicDestination4, protocol, 49'160, 443), 0,
                            packetOutput) == NETKIT_DROP,
                  name);
    }
    expectNamed(runNetkit(egress, makeIPv4ICMPEthernetFrame(whiteholeAddress4, publicDestination4), 0, packetOutput) == NETKIT_DROP,
                "ipv4_source_non_transport_from_whitehole_address_drops");
    clearProgramMap<flow_key>(egress, "white_replies"_ctv);
  }

  // The following cases exercise a remote client. Do not retain the local
  // client bindings from the preceding same-worker hairpin fixtures.
  clearProgramMap<portal_definition>(egress, "whiteholes"_ctv);
  std::vector<uint8_t> publicInner4 = makeIPv4L4EthernetFrame(client4, external4, IPPROTO_UDP, 49'154, 443);
  std::vector<uint8_t> publicOverlay4 = makeWormholeIPv6OverlayFrame(publicInner4, selected);
  std::vector<uint8_t> publicOverlay4Replica2 = makeWormholeIPv6OverlayFrame(publicInner4, replica2);
  std::vector<uint8_t> privateIngress4 = makeIPv4L4EthernetFrame(client4, external4, IPPROTO_UDP, 49'154, 8443);
  std::vector<uint8_t> reply4 = makeIPv4L4EthernetFrame(external4, client4, IPPROTO_UDP, 8443, 49'154);
  std::vector<uint8_t> firstFragment4 = privateIngress4;
  reinterpret_cast<struct iphdr *>(firstFragment4.data() + sizeof(struct ethhdr))->frag_off = htons(IP_MF);
  std::vector<uint8_t> laterFragment4 = privateIngress4;
  reinterpret_cast<struct iphdr *>(laterFragment4.data() + sizeof(struct ethhdr))->frag_off = htons(1);
  expectNamed(runNetkit(ingress, firstFragment4, 0, packetOutput) == NETKIT_DROP &&
                  runNetkit(ingress, firstFragment4, SWITCHBOARD_WORMHOLE_SKB_MARK, packetOutput) == NETKIT_DROP,
              "ipv4_mf_fragment_drops_at_private_and_public_ingress_boundaries");
  expectNamed(runNetkit(ingress, laterFragment4, 0, packetOutput) == NETKIT_DROP &&
                  runNetkit(ingress, laterFragment4, SWITCHBOARD_WORMHOLE_SKB_MARK, packetOutput) == NETKIT_DROP,
              "ipv4_nonzero_offset_fragment_drops_at_private_and_public_ingress_boundaries");
  expectNamed(runNetkit(egress, firstFragment4, 0, packetOutput) == NETKIT_DROP &&
                  runNetkit(egress, laterFragment4, 0, packetOutput) == NETKIT_DROP,
              "ipv4_fragments_drop_before_wormhole_reply_fallthrough");
  std::vector<uint8_t> icmp4 = makeIPv4ICMPEthernetFrame(client4, external4);
  expectNamed(runNetkit(ingress, icmp4, 0, packetOutput) == NETKIT_PASS &&
                  runNetkit(ingress, icmp4, SWITCHBOARD_WORMHOLE_SKB_MARK, packetOutput) == NETKIT_DROP,
              "ipv4_non_l4_traffic_preserves_ordinary_path_but_rejects_public_wormhole_mark");
  std::vector<uint8_t> icmp6 = makeIPv6L4EthernetFrame(client, server, IPPROTO_UDP, 49'154, 8443);
  reinterpret_cast<struct ipv6hdr *>(icmp6.data() + sizeof(struct ethhdr))->nexthdr = IPPROTO_ICMPV6;
  expectNamed(runNetkit(ingress, icmp6, 0, packetOutput) == NETKIT_PASS &&
                  runNetkit(ingress, icmp6, SWITCHBOARD_WORMHOLE_SKB_MARK, packetOutput) == NETKIT_DROP,
              "ipv6_non_l4_traffic_preserves_ordinary_path_but_rejects_public_wormhole_mark");
  flow_key replyKey4 = {};
  replyKey4.src = external4.s_addr;
  replyKey4.dst = client4.s_addr;
  replyKey4.port16[0] = htons(8443);
  replyKey4.port16[1] = htons(49'154);
  replyKey4.proto = IPPROTO_UDP;
  switchboard_wormhole_flow_key ownerKey4 = switchboardWormholeFlowMapKey(&replyKey4, binding4.owner_generation);

  clearWormholeFlows();
  expectNamed(runHost(publicOverlay4, hostOutput) == TC_ACT_REDIRECT &&
                  runNetkit(ingress, hostOutput, SWITCHBOARD_WORMHOLE_SKB_MARK, packetOutput) == NETKIT_PASS,
              "ipv4_public_first_is_admitted_across_shared_map");
  switchboard_wormhole_flow public4 = {};
  expectNamed(lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey4, public4) &&
                  public4.disposition == SWITCHBOARD_WORMHOLE_FLOW_PUBLIC &&
                  runNetkit(ingress, privateIngress4, 0, packetOutput) == NETKIT_DROP,
              "ipv4_public_first_rejects_aliasing_private_flow");
  // A live owner keeps its flow. Every target of an IPv4 portal shares one
  // row per external tuple, so when the ring names another live target (a
  // member joined) the packet goes to the recorded owner, the row stays
  // byte-identical, and the other target never gains the flow. This holds on
  // the overlay path (the router named the other target) and on the local
  // public path (this machine's own ring did).
  {
    switchboard_wormhole_flow before = {};
    switchboard_wormhole_flow after = {};
    const uint64_t refusedBefore = perCPUCounterAt(host, "wh_ingress_drop"_ctv, 1);
    expectNamed(lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey4, before) &&
                    runHost(publicOverlay4Replica2, hostOutput) == TC_ACT_REDIRECT &&
                    lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey4, after) &&
                    std::memcmp(&before, &after, sizeof(before)) == 0 &&
                    std::memcmp(after.container, selected, sizeof(selected)) == 0,
                "ipv4_overlay_live_owner_keeps_flow_against_another_target");
    expectNamed(installSingleContainerPortalRing(host, meta4.slot, replica2) &&
                    runHost(publicInner4, hostOutput) == TC_ACT_REDIRECT &&
                    lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey4, after) &&
                    std::memcmp(&before, &after, sizeof(before)) == 0,
                "ipv4_local_ring_live_owner_keeps_flow_against_another_target");
    if (hostOutput.size() >= sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr))
    {
      const struct iphdr *delivered4 = reinterpret_cast<const struct iphdr *>(hostOutput.data() + sizeof(struct ethhdr));
      const struct udphdr *deliveredUDP = reinterpret_cast<const struct udphdr *>(delivered4 + 1);
      expectNamed(delivered4->daddr == external4.s_addr && deliveredUDP->dest == htons(8443),
                  "ipv4_live_owner_delivery_rewrites_to_owner_target_port");
    }
    expectNamed(refusedBefore != UINT64_MAX && perCPUCounterAt(host, "wh_ingress_drop"_ctv, 1) == refusedBefore,
                "ipv4_live_owner_delivery_is_not_counted_as_a_drop");
    // The owner still answers through the unchanged row.
    expectNamed(runNetkit(egress, reply4, 0, packetOutput) == NETKIT_PASS,
                "ipv4_live_owner_still_answers_its_flow");
  }

  // A flow's owner holds it only while the owner is still a target of the
  // portal slot (its wh_targets row). Once Brain's closing removes the row,
  // public ingress passes the flow to the target selection chose now.
  {
    switchboard_wormhole_flow pendingOwner = {};
    expectNamed(lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey4, pendingOwner) &&
                    std::memcmp(pendingOwner.container, selected, sizeof(selected)) == 0,
                "ipv4_live_owner_keeps_flow_against_another_target");
    expectNamed(deleteProgramMapElement(host, "wh_targets"_ctv, target4) &&
                    runHost(publicOverlay4Replica2, hostOutput) == TC_ACT_REDIRECT &&
                    lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey4, pendingOwner) &&
                    std::memcmp(pendingOwner.container, replica2, sizeof(replica2)) == 0,
                "ipv4_retired_owner_passes_pending_flow_to_live_target");
    // Reply rule (iv), reversing the former drop: datagram N went to the
    // first replica, its target was withdrawn and N+1 passed the flow to
    // replica2. The first replica's late UDP reply to N egresses from its own
    // binding without touching the row (owner, expiry and generation are
    // byte-identical), and it can never reclaim the flow.
    {
      switchboard_wormhole_flow beforeReply = {};
      switchboard_wormhole_flow afterReply = {};
      const bool held = lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey4, beforeReply);
      expectNamed(held && runNetkit(egress, reply4, 0, packetOutput) == NETKIT_PASS &&
                      lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey4, afterReply) &&
                      std::memcmp(&beforeReply, &afterReply, sizeof(beforeReply)) == 0 &&
                      std::memcmp(afterReply.container, replica2, sizeof(replica2)) == 0,
                  "ipv4_late_udp_reply_from_retired_owner_passes_and_leaves_row_byte_identical");
      if (packetOutput.size() >= sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr))
      {
        const struct iphdr *late4 = reinterpret_cast<const struct iphdr *>(packetOutput.data() + sizeof(struct ethhdr));
        const struct udphdr *lateUDP = reinterpret_cast<const struct udphdr *>(late4 + 1);
        expectNamed(late4->saddr == external4.s_addr && lateUDP->source == portal4.port,
                    "ipv4_late_udp_reply_carries_only_the_portals_own_address_and_port");
      }
      // The phase-2 window: a remote router that has not yet applied the
      // ring change still names the retired source and forwards a datagram
      // of an existing flow to this machine after the local target was
      // deleted. It is not delivered to the retired source and does not move
      // the row; it drops, counted in wh_ingress_drop[0] (selected container
      // is not a target), never silently. Phase 2 starts only after every
      // live router acknowledged the ring change or the 120 s hard end, so
      // only a router past the hard end can still do this.
      const uint64_t notTargetBefore = perCPUCounterAt(host, "wh_ingress_drop"_ctv, 0);
      const uint64_t refusedBefore = perCPUCounterAt(host, "wh_ingress_drop"_ctv, 1);
      expectNamed(runHost(publicOverlay4, packetOutput) == TC_ACT_SHOT &&
                      lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey4, afterReply) &&
                      std::memcmp(&beforeReply, &afterReply, sizeof(beforeReply)) == 0,
                  "ipv4_late_udp_reply_from_retired_owner_cannot_reclaim");
      expectNamed(notTargetBefore != UINT64_MAX &&
                      perCPUCounterAt(host, "wh_ingress_drop"_ctv, 0) == notTargetBefore + 1 &&
                      perCPUCounterAt(host, "wh_ingress_drop"_ctv, 1) == refusedBefore,
                  "ipv4_stale_router_forward_to_retired_source_counts_wh_ingress_drop_not_target");
      // Without any row the reply is unsolicited and still drops.
      clearWormholeFlows();
      expectNamed(runNetkit(egress, reply4, 0, packetOutput) == NETKIT_DROP,
                  "ipv4_udp_reply_without_a_flow_row_still_drops");
      expectNamed(updateProgramMapElement(host, "wh_pending"_ctv, ownerKey4, afterReply),
                  "ipv4_restores_successor_row_after_rule_iv_checks");
    }

    // An established owner that left the targets is retired the same way.
    clearWormholeFlows();
    switchboard_wormhole_flow established = public4;
    established.phase = SWITCHBOARD_WORMHOLE_FLOW_ESTABLISHED;
    established.expectedAck = 0;
    established.expiresAtNs = UINT64_MAX;
    expectNamed(updateProgramMapElement(host, "wh_flows"_ctv, ownerKey4, established) &&
                    runHost(publicOverlay4Replica2, hostOutput) == TC_ACT_REDIRECT &&
                    lookupProgramMapElement(host, "wh_flows"_ctv, ownerKey4, pendingOwner) == false &&
                    lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey4, pendingOwner) &&
                    std::memcmp(pendingOwner.container, replica2, sizeof(replica2)) == 0,
                "ipv4_retired_established_owner_passes_flow_to_live_target");

    // A container that reuses the owner's identity on the same slot is that
    // slot's target, so it keeps the flow; another portal's owner generation
    // keys a different row that this flow never touches.
    expectNamed(updateProgramMapElement(host, "wh_targets"_ctv, target4, htons(8443)),
                "ipv4_restores_first_replica_target");
    clearWormholeFlows();
    switchboard_wormhole_flow reused = public4;
    reused.expiresAtNs = UINT64_MAX;
    switchboard_wormhole_flow_key otherPortalKey = switchboardWormholeFlowMapKey(&replyKey4, binding4.owner_generation + 7u);
    switchboard_wormhole_flow otherPortal = public4;
    otherPortal.binding.owner_generation = binding4.owner_generation + 7u;
    otherPortal.expiresAtNs = UINT64_MAX;
    expectNamed(updateProgramMapElement(host, "wh_pending"_ctv, ownerKey4, reused) &&
                    updateProgramMapElement(host, "wh_pending"_ctv, otherPortalKey, otherPortal) &&
                    runHost(publicOverlay4, hostOutput) == TC_ACT_REDIRECT &&
                    lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey4, pendingOwner) &&
                    std::memcmp(pendingOwner.container, selected, sizeof(selected)) == 0,
                "ipv4_identity_reused_on_same_slot_keeps_flow");
    expectNamed(deleteProgramMapElement(host, "wh_targets"_ctv, target4) &&
                    runHost(publicOverlay4Replica2, hostOutput) == TC_ACT_REDIRECT &&
                    lookupProgramMapElement(host, "wh_pending"_ctv, otherPortalKey, pendingOwner) &&
                    std::memcmp(pendingOwner.container, selected, sizeof(selected)) == 0 &&
                    pendingOwner.binding.owner_generation == binding4.owner_generation + 7u,
                "ipv4_other_portal_owner_row_is_never_matched");
    expectNamed(updateProgramMapElement(host, "wh_targets"_ctv, target4, htons(8443)),
                "ipv4_restores_first_replica_target_after_portal_check");

    // An expired row is the expiry collector's to delete, even when its owner
    // is retired: the packet path refuses rather than replace it.
    clearWormholeFlows();
    switchboard_wormhole_flow expiredRetired = public4;
    expiredRetired.expiresAtNs = 1;
    switchboard_wormhole_flow expiredEstablished = public4;
    expiredEstablished.phase = SWITCHBOARD_WORMHOLE_FLOW_ESTABLISHED;
    expiredEstablished.expectedAck = 0;
    expiredEstablished.expiresAtNs = 1;
    expectNamed(deleteProgramMapElement(host, "wh_targets"_ctv, target4) &&
                    updateProgramMapElement(host, "wh_pending"_ctv, ownerKey4, expiredRetired) &&
                    runHost(publicOverlay4Replica2, hostOutput) == TC_ACT_SHOT &&
                    lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey4, pendingOwner) &&
                    pendingOwner.expiresAtNs == 1 && std::memcmp(pendingOwner.container, selected, sizeof(selected)) == 0,
                "ipv4_expired_pending_row_of_retired_owner_is_left_to_the_collector");
    clearWormholeFlows();
    expectNamed(updateProgramMapElement(host, "wh_flows"_ctv, ownerKey4, expiredEstablished) &&
                    runHost(publicOverlay4Replica2, hostOutput) == TC_ACT_SHOT &&
                    lookupProgramMapElement(host, "wh_flows"_ctv, ownerKey4, pendingOwner) && pendingOwner.expiresAtNs == 1,
                "ipv4_expired_established_row_of_retired_owner_is_left_to_the_collector");
    clearWormholeFlows();
    expectNamed(updateProgramMapElement(host, "wh_targets"_ctv, target4, htons(8443)),
                "ipv4_restores_first_replica_target_after_expiry_check");

    // An in-place restart keeps the container's identity and target row but
    // publishes its exposure under a new owner generation, while the portal
    // keeps its own. A row recorded by the dead incarnation (A) therefore
    // carries a binding the live incarnation (B) never installs: the next
    // datagram passes the flow to B instead of being refused until expiry.
    switchboard_wormhole_flow incarnationA = public4;
    incarnationA.binding.flow4.endpoint_generation = public4.binding.flow4.endpoint_generation ^ 0x5a5a5a5aULL;
    incarnationA.expiresAtNs = UINT64_MAX;
    switchboard_wormhole_flow incarnationAEstablished = incarnationA;
    incarnationAEstablished.phase = SWITCHBOARD_WORMHOLE_FLOW_ESTABLISHED;
    incarnationAEstablished.expectedAck = 0;
    clearWormholeFlows();
    expectNamed(updateProgramMapElement(host, "wh_pending"_ctv, ownerKey4, incarnationA) &&
                    runHost(publicOverlay4, hostOutput) == TC_ACT_REDIRECT &&
                    lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey4, pendingOwner) &&
                    std::memcmp(pendingOwner.container, selected, sizeof(selected)) == 0 &&
                    std::memcmp(&pendingOwner.binding, &public4.binding, sizeof(public4.binding)) == 0,
                "ipv4_restarted_incarnation_takes_pending_flow_of_its_earlier_incarnation");
    clearWormholeFlows();
    expectNamed(updateProgramMapElement(host, "wh_flows"_ctv, ownerKey4, incarnationAEstablished) &&
                    runHost(publicOverlay4, hostOutput) == TC_ACT_REDIRECT &&
                    lookupProgramMapElement(host, "wh_flows"_ctv, ownerKey4, pendingOwner) == false &&
                    lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey4, pendingOwner) &&
                    std::memcmp(pendingOwner.container, selected, sizeof(selected)) == 0 &&
                    std::memcmp(&pendingOwner.binding, &public4.binding, sizeof(public4.binding)) == 0,
                "ipv4_restarted_incarnation_takes_established_flow_of_its_earlier_incarnation");

    // Another container never takes a live target's row, even one an earlier
    // incarnation recorded: the live owner keeps the flow, and its current
    // incarnation takes the row (the same supersession as above). Another
    // portal's row is never touched.
    clearWormholeFlows();
    switchboard_wormhole_flow observed = {};
    expectNamed(updateProgramMapElement(host, "wh_pending"_ctv, ownerKey4, incarnationA) &&
                    runHost(publicOverlay4Replica2, hostOutput) == TC_ACT_REDIRECT &&
                    lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey4, observed) &&
                    std::memcmp(observed.container, selected, sizeof(selected)) == 0 &&
                    std::memcmp(&observed.binding, &public4.binding, sizeof(public4.binding)) == 0,
                "ipv4_live_target_row_of_another_incarnation_passes_to_that_targets_live_incarnation");
    clearWormholeFlows();
    expectNamed(updateProgramMapElement(host, "wh_flows"_ctv, ownerKey4, incarnationAEstablished) &&
                    runHost(publicOverlay4Replica2, hostOutput) == TC_ACT_REDIRECT &&
                    lookupProgramMapElement(host, "wh_flows"_ctv, ownerKey4, observed) == false &&
                    lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey4, observed) &&
                    std::memcmp(observed.container, selected, sizeof(selected)) == 0 &&
                    std::memcmp(&observed.binding, &public4.binding, sizeof(public4.binding)) == 0,
                "ipv4_live_target_established_row_of_another_incarnation_passes_to_that_targets_live_incarnation");
    clearWormholeFlows();
    switchboard_wormhole_flow otherPortalIncarnation = incarnationA;
    otherPortalIncarnation.binding.owner_generation = binding4.owner_generation + 7u;
    expectNamed(updateProgramMapElement(host, "wh_pending"_ctv, otherPortalKey, otherPortalIncarnation) &&
                    runHost(publicOverlay4, hostOutput) == TC_ACT_REDIRECT &&
                    lookupProgramMapElement(host, "wh_pending"_ctv, otherPortalKey, observed) &&
                    std::memcmp(&observed, &otherPortalIncarnation, sizeof(observed)) == 0,
                "ipv4_other_portal_row_of_another_incarnation_is_never_touched");
    clearWormholeFlows();
  }

  clearWormholeFlows();
  {
    switchboard_wormhole_flow before = {};
    switchboard_wormhole_flow after = {};
    expectNamed(runHost(publicOverlay4Replica2, hostOutput) == TC_ACT_REDIRECT &&
                    lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey4, before) &&
                    std::memcmp(before.container, replica2, sizeof(replica2)) == 0 &&
                    runHost(publicOverlay4, packetOutput) == TC_ACT_REDIRECT &&
                    lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey4, after) &&
                    std::memcmp(&before, &after, sizeof(before)) == 0,
                "ipv4_second_replica_owner_keeps_flow_against_first_replica");
  }

  clearWormholeFlows();
  {
    // A refusal that no live owner can take is still dropped, and counted.
    const uint64_t refusedBefore = perCPUCounterAt(host, "wh_ingress_drop"_ctv, 1);
    expectNamed(runNetkit(ingress, privateIngress4, 0, packetOutput) == NETKIT_PASS &&
                    runHost(publicOverlay4, hostOutput) == TC_ACT_SHOT,
                "ipv4_private_first_rejects_aliasing_public_flow");
    expectNamed(refusedBefore != UINT64_MAX && perCPUCounterAt(host, "wh_ingress_drop"_ctv, 1) == refusedBefore + 1u,
                "ipv4_refused_public_flow_counts_wh_ingress_drop");
  }

  switchboard_wormhole_egress4_key tcpExposure4 = exposure4;
  tcpExposure4.port = htons(8444);
  tcpExposure4.proto = IPPROTO_TCP;
  switchboard_wormhole_egress_binding tcpBinding4 = binding4;
  tcpBinding4.port = htons(444);
  tcpBinding4.proto = IPPROTO_TCP;
  tcpBinding4.owner_generation = 45;
  switchboard_wormhole_egress_key tcpExposure4Selected = exposure4Selected;
  tcpExposure4Selected.port = htons(8444);
  tcpExposure4Selected.proto = IPPROTO_TCP;
  expectNamed(updateProgramMapElement(host, "wh_egress4"_ctv, tcpExposure4, tcpBinding4) &&
                  updateProgramMapElement(ingress, "wh_egress4"_ctv, tcpExposure4, tcpBinding4) &&
                  updateProgramMapElement(egress, "wh_egress4"_ctv, tcpExposure4, tcpBinding4) &&
                  updateProgramMapElement(host, "wh_egress"_ctv, tcpExposure4Selected, tcpBinding4) &&
                  updateProgramMapElement(ingress, "wh_egress"_ctv, tcpExposure4Selected, tcpBinding4) &&
                  updateProgramMapElement(egress, "wh_egress"_ctv, tcpExposure4Selected, tcpBinding4),
              "installs_ipv4_tcp_container_authenticated_shared_owner_binding");

  std::vector<uint8_t> privateTCP4 = makeIPv4L4EthernetFrame(client4, external4, IPPROTO_TCP, 49'157, 8444);
  std::vector<uint8_t> privateTCPReply4 = makeIPv4L4EthernetFrame(external4, client4, IPPROTO_TCP, 8444, 49'157);
  struct tcphdr *privateTCPReplyHeader4 = reinterpret_cast<struct tcphdr *>(privateTCPReply4.data() + sizeof(struct ethhdr) + sizeof(struct iphdr));
  privateTCPReplyHeader4->ack = 1;
  privateTCPReplyHeader4->ack_seq = htonl(1);
  flow_key privateTCPReplyKey4 = {};
  privateTCPReplyKey4.src = external4.s_addr;
  privateTCPReplyKey4.dst = client4.s_addr;
  privateTCPReplyKey4.port16[0] = htons(8444);
  privateTCPReplyKey4.port16[1] = htons(49'157);
  privateTCPReplyKey4.proto = IPPROTO_TCP;
  switchboard_wormhole_flow_key privateTCPOwnerKey4 =
      switchboardWormholeFlowMapKey(&privateTCPReplyKey4, tcpBinding4.owner_generation);

  clearWormholeFlows();
  expectNamed(runNetkit(ingress, privateTCP4, 0, packetOutput) == NETKIT_PASS,
              "private_ipv4_syn_is_admitted");
  switchboard_wormhole_flow privateTCPPending4 = {};
  expectNamed(lookupProgramMapElement(host, "wh_pending"_ctv, privateTCPOwnerKey4, privateTCPPending4) &&
                  privateTCPPending4.phase == SWITCHBOARD_WORMHOLE_FLOW_PENDING &&
                  runNetkit(egress, privateTCPReply4, 0, packetOutput) == NETKIT_PASS,
              "private_ipv4_syn_ack_advances_owner");

  std::vector<uint8_t> privateTCPAck4 = makeIPv4L4EthernetFrame(client4, external4, IPPROTO_TCP, 49'157, 8444);
  struct tcphdr *privateTCPAckHeader4 = reinterpret_cast<struct tcphdr *>(privateTCPAck4.data() + sizeof(struct ethhdr) + sizeof(struct iphdr));
  privateTCPAckHeader4->syn = 0;
  privateTCPAckHeader4->ack = 1;
  privateTCPAckHeader4->ack_seq = htonl(2);
  expectNamed(runNetkit(ingress, privateTCPAck4, 0, packetOutput) == NETKIT_DROP,
              "private_ipv4_wrong_ack_cannot_promote_owner");
  privateTCPAckHeader4->ack_seq = htonl(1);
  expectNamed(runNetkit(ingress, privateTCPAck4, 0, packetOutput) == NETKIT_PASS,
              "private_ipv4_correct_ack_promotes_owner");
  switchboard_wormhole_flow privateTCPEstablished4 = {};
  expectNamed(lookupProgramMapElement(host, "wh_flows"_ctv, privateTCPOwnerKey4, privateTCPEstablished4) &&
                  privateTCPEstablished4.phase == SWITCHBOARD_WORMHOLE_FLOW_ESTABLISHED &&
                  lookupProgramMapElement(host, "wh_pending"_ctv, privateTCPOwnerKey4, privateTCPPending4) == false,
              "private_ipv4_ack_moves_owner_to_established_map");

  std::vector<uint8_t> privateTCPPayload4 = makeIPv4L4EthernetFrame(client4, external4, IPPROTO_TCP, 49'157, 8444, 1551);
  struct tcphdr *privateTCPPayloadHeader4 = reinterpret_cast<struct tcphdr *>(privateTCPPayload4.data() + sizeof(struct ethhdr) + sizeof(struct iphdr));
  privateTCPPayloadHeader4->syn = 0;
  privateTCPPayloadHeader4->ack = 1;
  privateTCPPayloadHeader4->ack_seq = htonl(1);
  expectNamed(runNetkit(ingress, privateTCPPayload4, 0, packetOutput) == NETKIT_PASS,
              "private_ipv4_established_ack_payload_is_admitted");

  // The portal retains owner_generation 45, but a reused container fragment
  // presents a new endpoint incarnation. It must not inherit this established
  // TCP row; restoring the exact old endpoint binding must admit it again.
  switchboard_wormhole_egress_binding reusedFragmentBinding = tcpBinding4;
  ++reusedFragmentBinding.owner_generation;
  expectNamed(updateProgramMapElement(host, "wh_egress"_ctv, tcpExposure4Selected, reusedFragmentBinding) &&
                  updateProgramMapElement(ingress, "wh_egress"_ctv, tcpExposure4Selected, reusedFragmentBinding) &&
                  updateProgramMapElement(egress, "wh_egress"_ctv, tcpExposure4Selected, reusedFragmentBinding) &&
                  runNetkit(ingress, privateTCPPayload4, 0, packetOutput) == NETKIT_DROP,
              "private_ipv4_reused_fragment_generation_rejects_established_owner");
  expectNamed(updateProgramMapElement(host, "wh_egress"_ctv, tcpExposure4Selected, tcpBinding4) &&
                  updateProgramMapElement(ingress, "wh_egress"_ctv, tcpExposure4Selected, tcpBinding4) &&
                  updateProgramMapElement(egress, "wh_egress"_ctv, tcpExposure4Selected, tcpBinding4) &&
                  runNetkit(ingress, privateTCPPayload4, 0, packetOutput) == NETKIT_PASS,
              "private_ipv4_restored_fragment_generation_admits_established_owner");
  {
    // Reply rule (iv) is UDP only: a TCP reply from another member holding a
    // current binding on the same portal never passes on the owner's row.
    switchboard_wormhole_egress_key tcpExposure4Replica2 = tcpExposure4Selected;
    std::memcpy(tcpExposure4Replica2.container, replica2, sizeof(tcpExposure4Replica2.container));
    switchboard_wormhole_flow publicTCP = privateTCPEstablished4;
    publicTCP.disposition = SWITCHBOARD_WORMHOLE_FLOW_PUBLIC;
    publicTCP.expiresAtNs = UINT64_MAX;
    switchboard_wormhole_flow publicTCPAfter = {};
    clearWormholeFlows();
    policy.containerFragment = replica2[4];
    egress.setArrayElement("ct_net_policy"_ctv, 0, policy);
    expectNamed(updateProgramMapElement(egress, "wh_egress"_ctv, tcpExposure4Replica2, tcpBinding4) &&
                    updateProgramMapElement(host, "wh_flows"_ctv, privateTCPOwnerKey4, publicTCP) &&
                    runNetkit(egress, privateTCPReply4, 0, packetOutput) == NETKIT_DROP &&
                    lookupProgramMapElement(host, "wh_flows"_ctv, privateTCPOwnerKey4, publicTCPAfter) &&
                    std::memcmp(&publicTCP, &publicTCPAfter, sizeof(publicTCP)) == 0,
                "ipv4_tcp_reply_from_another_member_stays_strict_under_rule_iv");
    policy.containerFragment = selected[4];
    egress.setArrayElement("ct_net_policy"_ctv, 0, policy);
    expectNamed(deleteProgramMapElement(egress, "wh_egress"_ctv, tcpExposure4Replica2),
                "ipv4_tcp_rule_iv_check_removes_second_replica_binding");
    clearWormholeFlows();
  }

  clearWormholeFlows();
  expectNamed(runHost(publicOverlay4, hostOutput) == TC_ACT_REDIRECT &&
                  runNetkit(ingress, hostOutput, SWITCHBOARD_WORMHOLE_SKB_MARK, packetOutput) == NETKIT_PASS,
              "ipv4_public_reply_establishes_first_replica_owner");
  policy.containerFragment = replica2[4];
  egress.setArrayElement("ct_net_policy"_ctv, 0, policy);
  {
    // Reply rule (iv): another member holding a current binding on the same
    // portal may answer over UDP, but it never consumes the owner's row.
    switchboard_wormhole_flow ownerRow = {};
    switchboard_wormhole_flow ownerRowAfter = {};
    expectNamed(lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey4, ownerRow) &&
                    runNetkit(egress, reply4, 0, packetOutput) == NETKIT_PASS &&
                    lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey4, ownerRowAfter) &&
                    std::memcmp(&ownerRow, &ownerRowAfter, sizeof(ownerRow)) == 0 &&
                    std::memcmp(ownerRowAfter.container, selected, sizeof(selected)) == 0,
                "ipv4_second_replica_udp_reply_passes_without_consuming_first_replica_owner");
  }
  policy.containerFragment = selected[4];
  egress.setArrayElement("ct_net_policy"_ctv, 0, policy);
  std::vector<uint8_t> wrongClientPortReply4 = makeIPv4L4EthernetFrame(external4, client4, IPPROTO_UDP, 8443, 49'155);
  expectNamed(runNetkit(egress, wrongClientPortReply4, 0, packetOutput) == NETKIT_DROP,
              "ipv4_public_reply_rejects_unlearned_nat_port");
  expectNamed(runNetkit(egress, reply4, 0, packetOutput) == NETKIT_PASS,
              "ipv4_public_reply_uses_exact_reverse_owner");
  if (packetOutput.size() >= sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr))
  {
    const struct iphdr *rewritten4 = reinterpret_cast<const struct iphdr *>(packetOutput.data() + sizeof(struct ethhdr));
    const struct udphdr *rewrittenUDP4 = reinterpret_cast<const struct udphdr *>(rewritten4 + 1);
    expectNamed(rewritten4->saddr == external4.s_addr && rewrittenUDP4->source == htons(443),
                "ipv4_public_reply_restores_exact_external_source_tuple");
  }

  clearWormholeFlows();
  switchboard_wormhole_flow live = expired;
  live.expiresAtNs = UINT64_MAX;
  expectNamed(updateProgramMapElement(host, "wh_flows"_ctv, ownerKey, expired) &&
                  updateProgramMapElement(host, "wh_flows"_ctv, ownerKey2, live),
              "seeds_gc_expired_and_live_owners");
  SwitchboardWormholeFlowGCCursor gcCursor = {};
  uint32_t deleted = 0;
  expectNamed(switchboardCleanupExpiredWormholeFlows(&host,
                                                     WORMHOLE_FLOW_RECLAIM_GRACE_NS + 2,
                                                     gcCursor,
                                                     &deleted) &&
                  deleted == 1,
              "gc_deletes_only_expired_owner");
  switchboard_wormhole_flow remaining = {};
  expectNamed(lookupProgramMapElement(host, "wh_flows"_ctv, ownerKey, remaining) == false &&
                  lookupProgramMapElement(host, "wh_flows"_ctv, ownerKey2, remaining),
              "gc_preserves_live_owner");

  // IPv6 forms of the owner cases. Each IPv6 target has its own address, and
  // the flow key is built from the translated destination, so two targets of
  // one slot never share a flow row: a successor's flow is its own row and no
  // owner is ever replaced. The retirement test therefore never runs for
  // IPv6; these cases pin that down.
  {
    uint8_t other6[5] = {selected[0], selected[1], selected[2], selected[3], uint8_t(selected[4] + 3)};
    uint8_t otherServer6[16] = {};
    makeContainerIPv6(otherServer6, other6[0], other6[1], other6[2], other6[3], other6[4]);
    switchboard_wormhole_target_key targetSelected6 = {};
    targetSelected6.slot = 41;
    std::memcpy(targetSelected6.container, selected, sizeof(targetSelected6.container));
    switchboard_wormhole_target_key targetOther6 = targetSelected6;
    std::memcpy(targetOther6.container, other6, sizeof(targetOther6.container));
    switchboard_wormhole_egress_key exposureOther6 = {};
    std::memcpy(exposureOther6.container, other6, sizeof(exposureOther6.container));
    exposureOther6.port = htons(8443);
    exposureOther6.proto = IPPROTO_UDP;
    uint32_t other6Ifindex = containerIfindex + 3;
    host.setArrayElement("ct_dev_map"_ctv, other6[4], other6Ifindex);
    expectNamed(updateProgramMapElement(host, "wh_targets"_ctv, targetSelected6, htons(8443)) &&
                    updateProgramMapElement(host, "wh_targets"_ctv, targetOther6, htons(8443)) &&
                    updateProgramMapElement(host, "wh_egress"_ctv, exposureOther6, binding),
                "ipv6_installs_second_target_on_slot");
    flow_key otherReplyKey6 = replyKey;
    std::memcpy(otherReplyKey6.srcv6, otherServer6, sizeof(otherReplyKey6.srcv6));
    switchboard_wormhole_flow_key otherOwnerKey6 = switchboardWormholeFlowMapKey(&otherReplyKey6, binding.owner_generation);
    std::vector<uint8_t> overlaySelected6 = makeWormholeIPv6OverlayFrame(publicInner, selected);
    std::vector<uint8_t> overlayOther6 = makeWormholeIPv6OverlayFrame(publicInner, other6);
    switchboard_wormhole_flow owner6 = {};
    switchboard_wormhole_flow other6Owner = {};
    clearWormholeFlows();
    expectNamed(runHost(overlaySelected6, hostOutput) == TC_ACT_REDIRECT &&
                    runHost(overlayOther6, hostOutput) == TC_ACT_REDIRECT &&
                    lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey, owner6) &&
                    std::memcmp(owner6.container, selected, sizeof(selected)) == 0 &&
                    lookupProgramMapElement(host, "wh_pending"_ctv, otherOwnerKey6, other6Owner) &&
                    std::memcmp(other6Owner.container, other6, sizeof(other6)) == 0,
                "ipv6_live_owner_keeps_its_row_while_another_target_has_its_own");
    switchboard_wormhole_flow claimed6 = owner6;
    expectNamed(deleteProgramMapElement(host, "wh_targets"_ctv, targetSelected6) &&
                    runHost(overlayOther6, hostOutput) == TC_ACT_REDIRECT &&
                    lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey, owner6) &&
                    std::memcmp(owner6.container, selected, sizeof(selected)) == 0 &&
                    lookupProgramMapElement(host, "wh_pending"_ctv, otherOwnerKey6, other6Owner) &&
                    std::memcmp(other6Owner.container, other6, sizeof(other6)) == 0,
                "ipv6_retired_owner_row_is_untouched_by_the_successor_flow");
    clearWormholeFlows();
    switchboard_wormhole_flow established6 = claimed6;
    established6.phase = SWITCHBOARD_WORMHOLE_FLOW_ESTABLISHED;
    established6.expectedAck = 0;
    established6.expiresAtNs = UINT64_MAX;
    expectNamed(updateProgramMapElement(host, "wh_flows"_ctv, ownerKey, established6) &&
                    runHost(overlayOther6, hostOutput) == TC_ACT_REDIRECT &&
                    lookupProgramMapElement(host, "wh_flows"_ctv, ownerKey, owner6) &&
                    std::memcmp(owner6.container, selected, sizeof(selected)) == 0,
                "ipv6_retired_established_owner_row_is_untouched_by_the_successor_flow");
    expectNamed(updateProgramMapElement(host, "wh_targets"_ctv, targetSelected6, htons(8443)),
                "ipv6_restores_selected_target");

    // An in-place restart publishes the container's exposure under a new
    // owner generation. IPv6 rows are keyed by that generation, so the
    // restarted incarnation's flow is a new row; the dead incarnation's row
    // is never consulted and is left to the expiry collector.
    {
      clearWormholeFlows();
      switchboard_wormhole_flow incarnationA6 = claimed6;
      incarnationA6.expiresAtNs = UINT64_MAX;
      switchboard_wormhole_egress_binding restarted6 = binding;
      restarted6.owner_generation = binding.owner_generation + 11u;
      switchboard_wormhole_flow_key restartedKey6 = switchboardWormholeFlowMapKey(&replyKey, restarted6.owner_generation);
      switchboard_wormhole_flow observed6 = {};
      expectNamed(updateProgramMapElement(host, "wh_pending"_ctv, ownerKey, incarnationA6) &&
                      updateProgramMapElement(host, "wh_egress"_ctv, exposure, restarted6) &&
                      runHost(overlaySelected6, hostOutput) == TC_ACT_REDIRECT &&
                      lookupProgramMapElement(host, "wh_pending"_ctv, restartedKey6, observed6) &&
                      std::memcmp(observed6.container, selected, sizeof(selected)) == 0 &&
                      std::memcmp(&observed6.binding, &restarted6, sizeof(restarted6)) == 0 &&
                      lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey, observed6) &&
                      std::memcmp(&observed6, &incarnationA6, sizeof(observed6)) == 0,
                  "ipv6_restarted_incarnation_flow_is_its_own_row");
      expectNamed(updateProgramMapElement(host, "wh_egress"_ctv, exposure, binding),
                  "ipv6_restores_selected_incarnation");
      clearWormholeFlows();
    }
    clearWormholeFlows();
    switchboard_wormhole_flow_key otherPortalKey6 = switchboardWormholeFlowMapKey(&replyKey, binding.owner_generation + 7u);
    switchboard_wormhole_flow otherPortal6 = claimed6;
    otherPortal6.binding.owner_generation = binding.owner_generation + 7u;
    otherPortal6.expiresAtNs = UINT64_MAX;
    expectNamed(updateProgramMapElement(host, "wh_pending"_ctv, otherPortalKey6, otherPortal6) &&
                    runHost(overlaySelected6, hostOutput) == TC_ACT_REDIRECT &&
                    lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey, owner6) &&
                    std::memcmp(owner6.container, selected, sizeof(selected)) == 0 &&
                    lookupProgramMapElement(host, "wh_pending"_ctv, otherPortalKey6, owner6) &&
                    owner6.binding.owner_generation == binding.owner_generation + 7u &&
                    owner6.expiresAtNs == UINT64_MAX,
                "ipv6_other_portal_owner_row_is_never_matched");
    clearWormholeFlows();
    switchboard_wormhole_flow expired6 = claimed6;
    expired6.expiresAtNs = 1;
    expectNamed(deleteProgramMapElement(host, "wh_targets"_ctv, targetSelected6) &&
                    updateProgramMapElement(host, "wh_pending"_ctv, ownerKey, expired6) &&
                    runHost(overlayOther6, hostOutput) == TC_ACT_REDIRECT &&
                    lookupProgramMapElement(host, "wh_pending"_ctv, ownerKey, owner6) && owner6.expiresAtNs == 1,
                "ipv6_expired_row_of_retired_owner_is_left_to_the_collector");
    clearWormholeFlows();
    expectNamed(updateProgramMapElement(host, "wh_targets"_ctv, targetSelected6, htons(8443)) &&
                    deleteProgramMapElement(host, "wh_targets"_ctv, targetOther6) &&
                    deleteProgramMapElement(host, "wh_egress"_ctv, exposureOther6),
                "ipv6_removes_second_target");
  }

  clearWormholeFlows();
  expectNamed(measureFullWormholeFlowGC(host, testIfindex, ownerKey, expired), "gc_full_established_map_ticks");
  (void)unlink(establishedPinPath.c_str());
  (void)unlink(pendingPinPath.c_str());
  host.close();
  ingress.close();
  egress.close();
}

// A cluster task container dials an application's routable wormhole address.
// The portal's selected server lives on another machine. Drive every
// Switchboard hook the request and its reply cross, each machine with its own
// programs and maps: client egress and host ingress on the client machine (m4),
// host ingress plus server ingress and egress on the server machine (m1).
//
// Without whiteholeClient the client has no whitehole and no declared network
// access and dials from its private ULA; the reply returns over the private
// overlay. With whiteholeClient the client dials from its whitehole tuple,
// whose address is also the client machine's own public bond0 address (the
// hostPublicAddress whitehole). The server's reply then leaves m1 as plain
// IPv6 to that public address, and m4's host ingress must steer it into the
// client container by its exact whitehole binding and learned reply flow.
// What one UDP_SEGMENT send through the real container netkit produced on the
// host side of the pair.
static uint64_t linkTxDropped(const char *name);

struct NetkitSegmentCapture
{
  bool captureComplete = false;
  bool sent = false;
  uint32_t frames = 0;
  uint32_t matched = 0;
};

static bool runIpCommand(const char *format, const char *first, const char *second)
{
  char command[256] = {};
  std::snprintf(command, sizeof(command), format, first, second);
  return std::system(command) == 0;
}

// Sends one UDP_SEGMENT datagram train from a socket on the container side of
// the isolated wrapper's netkit pair (pwhnk0 primary, pwhnk1 peer), with the
// program attached as BPF_NETKIT_PEER exactly as Neuron attaches ct_egress.
// The peer carries the production single-segment GSO budget, so the kernel
// software-segments the train before netkit_xmit() runs the program. Those
// segments keep the UDP payload in page fragments. Every frame the program
// passes to the host side is handed to matches(), which receives its L3 bytes.
template <typename Matches>
static NetkitSegmentCapture sendUDPSegmentsThroughContainerNetkit(BPFProgram& program,
                                                                  const uint8_t source[16],
                                                                  uint16_t sourcePort,
                                                                  const uint8_t destination[16],
                                                                  uint16_t destinationPort,
                                                                  uint16_t segmentBytes,
                                                                  const std::vector<uint8_t>& payload,
                                                                  Matches&& matches,
                                                                  bool segmentOffload = true)
{
  NetkitSegmentCapture captured = {};
  const unsigned primaryIfindex = if_nametoindex("pwhnk0");
  if (primaryIfindex == 0 || if_nametoindex("pwhnk1") == 0)
  {
    return captured;
  }

  char sourceText[INET6_ADDRSTRLEN] = {};
  char destinationText[INET6_ADDRSTRLEN] = {};
  inet_ntop(AF_INET6, source, sourceText, sizeof(sourceText));
  inet_ntop(AF_INET6, destination, destinationText, sizeof(destinationText));
  bool ready = runIpCommand("ip -6 addr add %s/128 dev pwhnk1 nodad%s", sourceText, "") &&
               runIpCommand("ip -6 route replace %s/128 dev pwhnk1 src %s", destinationText, sourceText);
  ready = ready && bpf_prog_attach_opts(program.prog_fd, int(primaryIfindex), BPF_NETKIT_PEER, nullptr) == 0;

  int capture = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
  int sender = socket(AF_INET6, SOCK_DGRAM, 0);
  struct sockaddr_ll captureAddress = {};
  captureAddress.sll_family = AF_PACKET;
  captureAddress.sll_ifindex = int(primaryIfindex);
  captureAddress.sll_protocol = htons(ETH_P_ALL);
  struct sockaddr_in6 local = {};
  local.sin6_family = AF_INET6;
  std::memcpy(local.sin6_addr.s6_addr, source, 16);
  local.sin6_port = htons(sourcePort);
  struct sockaddr_in6 remote = {};
  remote.sin6_family = AF_INET6;
  std::memcpy(remote.sin6_addr.s6_addr, destination, 16);
  remote.sin6_port = htons(destinationPort);
  int segment = segmentBytes;
  ready = ready && capture >= 0 && sender >= 0 &&
          bind(capture, reinterpret_cast<struct sockaddr *>(&captureAddress), sizeof(captureAddress)) == 0 &&
          bind(sender, reinterpret_cast<struct sockaddr *>(&local), sizeof(local)) == 0 &&
          (segmentOffload == false || setsockopt(sender, SOL_UDP, UDP_SEGMENT, &segment, sizeof(segment)) == 0);

  if (segmentOffload)
  {
    captured.sent = ready &&
                    sendto(sender, payload.data(), payload.size(), 0, reinterpret_cast<struct sockaddr *>(&remote),
                           sizeof(remote)) == ssize_t(payload.size());
  }
  else
  {
    // One datagram per send, as a stack without UDP_SEGMENT emits a flight.
    captured.sent = ready && segmentBytes > 0;
    for (size_t offset = 0; captured.sent && offset < payload.size(); offset += segmentBytes)
    {
      const size_t bytes = std::min<size_t>(segmentBytes, payload.size() - offset);
      captured.sent = sendto(sender, payload.data() + offset, bytes, 0, reinterpret_cast<struct sockaddr *>(&remote),
                             sizeof(remote)) == ssize_t(bytes);
    }
  }
  std::vector<uint8_t> buffer(65'536);
  while (captured.sent)
  {
    struct pollfd readable = {.fd = capture, .events = POLLIN, .revents = 0};
    const int result = poll(&readable, 1, 300);
    if (result <= 0 || (readable.revents & POLLIN) == 0)
    {
      captured.captureComplete = result == 0;
      break;
    }
    struct sockaddr_ll from = {};
    socklen_t fromLength = sizeof(from);
    ssize_t received = recvfrom(capture, buffer.data(), buffer.size(), 0, reinterpret_cast<struct sockaddr *>(&from), &fromLength);
    if (received <= 0) break;
    if (from.sll_pkttype == PACKET_OUTGOING)
    {
      continue;
    }
    // An L3 netkit hands the host stack the bare L3 packet; tolerate the
    // synthetic Ethernet placeholder in case the capture still carries it.
    size_t l3Offset = 0;
    if ((buffer[0] >> 4) != 6 && size_t(received) > sizeof(struct ethhdr) &&
        reinterpret_cast<const struct ethhdr *>(buffer.data())->h_proto == htons(ETH_P_IPV6))
    {
      l3Offset = sizeof(struct ethhdr);
    }
    captured.frames += 1;
    if (matches(buffer.data() + l3Offset, size_t(received) - l3Offset))
    {
      captured.matched += 1;
    }
  }

  if (sender >= 0) close(sender);
  if (capture >= 0) close(capture);
  (void)bpf_prog_detach_opts(program.prog_fd, int(primaryIfindex), BPF_NETKIT_PEER, nullptr);
  (void)runIpCommand("ip -6 route del %s/128 dev pwhnk1%s", destinationText, "");
  (void)runIpCommand("ip -6 addr del %s/128 dev pwhnk1%s", sourceText, "");
  return captured;
}

// The live probe and the server both send QUIC with a UDP_SEGMENT cmsg. The
// container netkit's single-segment GSO budget makes the kernel cut each train
// into datagrams before ct_egress runs, and each datagram keeps its QUIC bytes
// in page fragments rather than the linear head. Both legs must leave as one
// encapsulated packet per datagram: the request routes by its QUIC connection
// ID to the remote wormhole, and the reply returns over the established flow.
static void exerciseRemoteWormholeUDPSegmentTrains(TestSuite& suite,
                                                   const char *label,
                                                   BPFProgram& clientEgress,
                                                   BPFProgram& serverEgress,
                                                   const portal_meta& meta,
                                                   const uint8_t server[5],
                                                   const uint8_t clientAddress[16],
                                                   const uint8_t serverAddress[16],
                                                   const uint8_t routable[16],
                                                   const uint8_t clientUnderlay[16],
                                                   const uint8_t serverUnderlay[16],
                                                   uint16_t clientPort,
                                                   const switchboard_overlay_machine_route_key& serverRoute)
{
  auto expectNamed = [&](bool condition, const char *suffix) -> void {
    char name[256] = {};
    std::snprintf(name, sizeof(name), "%s_%s", label, suffix);
    suite.expect(condition, name);
  };
  if (if_nametoindex("pwhnk0") == 0 || if_nametoindex("pwhnk1") == 0)
  {
    expectNamed(false, "segment_train_netkit_pair_exists");
    return;
  }

  // The server's UDP portal becomes a QUIC portal: client egress now selects the
  // server by decrypting the connection ID each datagram carries.
  const uint8_t key[16] = {
      0x31, 0x42, 0x53, 0x64, 0x75, 0x86, 0x97, 0xa8,
      0xb9, 0xca, 0xdb, 0xec, 0xfd, 0x0e, 0x1f, 0x20};
  ProdigyQuicCidEncryptor encryptor = {};
  struct sockaddr_in6 cidDestination = {};
  cidDestination.sin6_family = AF_INET6;
  std::memcpy(cidDestination.sin6_addr.s6_addr, routable, 16);
  cidDestination.sin6_port = htons(443);
  uint32_t nonceCursor = 1;
  ProdigyQuicCID cid = {};
  if (encryptor.setKey(key))
  {
    cid = prodigyGenerateQuicCID(encryptor, server, &nonceCursor,
                                 reinterpret_cast<const struct sockaddr *>(&cidDestination), 0);
  }
  struct
  {
    uint32_t rk[44];
  } aesState = {};
  portal_definition portal = {};
  std::memcpy(portal.addr6, routable, sizeof(portal.addr6));
  portal.port = htons(443);
  portal.proto = IPPROTO_UDP;
  portal_meta quicMeta = meta;
  quicMeta.flags = F_QUIC_PORTAL;
  const uint32_t decryptIndex = quicCidPortalDecryptMapIndex(meta.slot, 0);
  expectNamed(cid.id_len == QUIC_CID_LEN && prodigyBuildQuicCidDecryptRoundKeys(key, aesState.rk) &&
                  updateProgramMapElement(clientEgress, "ext_portals"_ctv, portal, quicMeta) &&
                  updateProgramMapElement(clientEgress, "quic_cid_dec"_ctv, decryptIndex, aesState),
              "segment_train_installs_quic_portal");

  // Seven 1280-byte datagrams in one 8960-byte train, as the live probe sent.
  const uint16_t segmentBytes = 1280u - sizeof(struct ipv6hdr) - sizeof(struct udphdr);
  const uint32_t segmentCount = 7;
  auto train = [&](bool quic) -> std::vector<uint8_t> {
    std::vector<uint8_t> payload(size_t(segmentBytes) * segmentCount);
    for (size_t index = 0; index < payload.size(); ++index)
    {
      payload[index] = uint8_t(index * 7u);
    }
    for (uint32_t segment = 0; quic && segment < segmentCount; ++segment)
    {
      uint8_t *datagram = payload.data() + size_t(segment) * segmentBytes;
      datagram[0] = 0x40; // QUIC v1 short header, fixed bit set
      std::memcpy(datagram + 1, cid.id, QUIC_CID_LEN);
    }
    return payload;
  };
  auto innerUDP = [&](const struct ipv6hdr *inner, const uint8_t *end, const uint8_t source[16], uint16_t sourcePort,
                      const uint8_t destination[16], uint16_t destinationPort) -> bool {
    const struct udphdr *udp = reinterpret_cast<const struct udphdr *>(inner + 1);
    return reinterpret_cast<const uint8_t *>(udp + 1) <= end && inner->nexthdr == IPPROTO_UDP &&
           std::memcmp(inner->saddr.s6_addr, source, 16) == 0 &&
           std::memcmp(inner->daddr.s6_addr, destination, 16) == 0 &&
           ntohs(udp->source) == sourcePort && ntohs(udp->dest) == destinationPort &&
           ntohs(inner->payload_len) == sizeof(struct udphdr) + segmentBytes &&
           reinterpret_cast<const uint8_t *>(udp + 1) + segmentBytes <= end;
  };

  // Request leg: the probe's train to the server's routable address.
  NetkitSegmentCapture request = sendUDPSegmentsThroughContainerNetkit(
      clientEgress, clientAddress, clientPort, routable, 443, segmentBytes, train(true),
      [&](const uint8_t *l3, size_t bytes) -> bool {
        const uint8_t *end = l3 + bytes;
        const struct ipv6hdr *outer = reinterpret_cast<const struct ipv6hdr *>(l3);
        const auto *provenance = reinterpret_cast<const struct switchboard_wormhole_overlay_header *>(outer + 1);
        const struct ipv6hdr *inner = reinterpret_cast<const struct ipv6hdr *>(provenance + 1);
        return reinterpret_cast<const uint8_t *>(inner + 1) <= end && (l3[0] >> 4) == 6 &&
               outer->nexthdr == IPPROTO_GRE &&
               std::memcmp(outer->saddr.s6_addr, clientUnderlay, 16) == 0 &&
               std::memcmp(outer->daddr.s6_addr, serverUnderlay, 16) == 0 &&
               switchboardWormholeOverlayHeaderValid(provenance) &&
               innerUDP(inner, end, clientAddress, clientPort, routable, 443);
      });
  expectNamed(request.sent, "segment_train_request_sends_udp_segment_train");
  expectNamed(request.matched == segmentCount && request.frames == segmentCount,
              "segment_train_request_leaves_every_datagram_encapsulated_to_server");

  // Reply leg: the server's train back over the flow the exchanges established.
  NetkitSegmentCapture reply = sendUDPSegmentsThroughContainerNetkit(
      serverEgress, serverAddress, 8443, clientAddress, clientPort, segmentBytes, train(false),
      [&](const uint8_t *l3, size_t bytes) -> bool {
        const uint8_t *end = l3 + bytes;
        const struct ipv6hdr *outer = reinterpret_cast<const struct ipv6hdr *>(l3);
        const struct ipv6hdr *inner = outer + 1;
        return reinterpret_cast<const uint8_t *>(inner + 1) <= end && (l3[0] >> 4) == 6 &&
               outer->nexthdr == IPPROTO_IPV6 &&
               std::memcmp(outer->saddr.s6_addr, serverUnderlay, 16) == 0 &&
               std::memcmp(outer->daddr.s6_addr, clientUnderlay, 16) == 0 &&
               innerUDP(inner, end, routable, 443, clientAddress, clientPort);
      });
  expectNamed(reply.sent, "segment_train_reply_sends_udp_segment_train");
  expectNamed(reply.matched == segmentCount && reply.frames == segmentCount,
              "segment_train_reply_leaves_every_datagram_encapsulated_to_client");

  // A large QUIC upload: flights at datagram sizes around and above the
  // 1448-byte public budget, with and without UDP_SEGMENT, repeated. The
  // client's QUIC connection ID routes every datagram straight to the serving
  // machine in one GRE tunnel; nothing may be lost or altered on the way, and
  // the netkit pair must not drop any of it. A private client's packets ride
  // the jumbo private overlay, so a datagram above 1448 bytes is still
  // carried rather than silently dropped.
  const uint16_t l3Sizes[] = {1200, 1280, 1350, 1447, 1448, 1449, 1500};
  const uint32_t flightDatagrams = 8;
  uint32_t flights = 0, deliveredFlights = 0, flightFrames = 0, flightMatched = 0;
  const uint64_t droppedBefore = linkTxDropped("pwhnk0") + linkTxDropped("pwhnk1");
  for (uint32_t iteration = 0; iteration < 8; ++iteration)
  {
    for (uint16_t l3 : l3Sizes)
    {
      const bool offload = (iteration % 2) == 0;
      const uint16_t datagramBytes = uint16_t(l3 - sizeof(struct ipv6hdr) - sizeof(struct udphdr));
      std::vector<uint8_t> flight(size_t(datagramBytes) * flightDatagrams);
      for (size_t index = 0; index < flight.size(); ++index)
      {
        flight[index] = uint8_t((index * 131u + iteration * 17u + l3) ^ (index >> 8));
      }
      for (uint32_t datagram = 0; datagram < flightDatagrams; ++datagram)
      {
        uint8_t *bytes = flight.data() + size_t(datagram) * datagramBytes;
        bytes[0] = 0x40;
        std::memcpy(bytes + 1, cid.id, QUIC_CID_LEN);
      }
      uint32_t ordinal = 0;
      NetkitSegmentCapture sent = sendUDPSegmentsThroughContainerNetkit(
          clientEgress, clientAddress, uint16_t(clientPort + 1 + iteration), routable, 443, datagramBytes, flight,
          [&](const uint8_t *l3Bytes, size_t bytes) -> bool {
            const uint8_t *end = l3Bytes + bytes;
            const struct ipv6hdr *outer = reinterpret_cast<const struct ipv6hdr *>(l3Bytes);
            const auto *provenance = reinterpret_cast<const struct switchboard_wormhole_overlay_header *>(outer + 1);
            const struct ipv6hdr *inner = reinterpret_cast<const struct ipv6hdr *>(provenance + 1);
            const struct udphdr *udp = reinterpret_cast<const struct udphdr *>(inner + 1);
            const uint8_t *datagram = reinterpret_cast<const uint8_t *>(udp + 1);
            const uint32_t index = ordinal++;
            return datagram + datagramBytes == end && index < flightDatagrams && (l3Bytes[0] >> 4) == 6 &&
                   outer->nexthdr == IPPROTO_GRE &&
                   std::memcmp(outer->saddr.s6_addr, clientUnderlay, 16) == 0 &&
                   std::memcmp(outer->daddr.s6_addr, serverUnderlay, 16) == 0 &&
                   switchboardWormholeOverlayHeaderValid(provenance) && inner->nexthdr == IPPROTO_UDP &&
                   std::memcmp(inner->daddr.s6_addr, routable, 16) == 0 && ntohs(udp->dest) == 443 &&
                   ntohs(udp->len) == sizeof(struct udphdr) + datagramBytes &&
                   std::memcmp(datagram, flight.data() + size_t(index) * datagramBytes, datagramBytes) == 0;
          },
          offload);
      flights += 1;
      flightFrames += sent.frames;
      flightMatched += sent.matched;
      if (sent.sent && sent.frames == flightDatagrams && sent.matched == flightDatagrams)
      {
        deliveredFlights += 1;
      }
      else
      {
        std::fprintf(stderr, "%s: upload flight iteration=%u l3=%u offload=%d sent=%d frames=%u matched=%u\n",
                     label, iteration, unsigned(l3), int(offload), int(sent.sent), sent.frames, sent.matched);
      }
    }
  }
  const uint64_t droppedAfter = linkTxDropped("pwhnk0") + linkTxDropped("pwhnk1");
  std::fprintf(stderr, "%s: upload flights=%u delivered=%u frames=%u matched=%u txDropped=%llu\n", label, flights,
               deliveredFlights, flightFrames, flightMatched, (unsigned long long)(droppedAfter - droppedBefore));
  expectNamed(deliveredFlights == flights, "quic_upload_every_flight_reaches_server_byte_exact_in_one_gre");
  expectNamed(droppedAfter == droppedBefore, "quic_upload_netkit_tx_dropped_zero");

  // The netkit MTU (9000) is sized for the private overlay's 40-byte envelope
  // on a 9040-byte underlay. The wormhole envelope is 52 bytes, so a request
  // fills the underlay at 8988 bytes; Neuron's default-route MTU stops the
  // stack there. A larger one (a sender that overrides path MTU) is refused
  // and counted at the netkit rather than handed to a link that would drop it
  // uncounted.
  auto jumboRequest = [&](uint16_t l3, uint16_t port) -> NetkitSegmentCapture {
    const uint16_t datagramBytes = uint16_t(l3 - sizeof(struct ipv6hdr) - sizeof(struct udphdr));
    std::vector<uint8_t> datagram(datagramBytes);
    for (size_t index = 0; index < datagram.size(); ++index)
    {
      datagram[index] = uint8_t((index * 29u) ^ (index >> 8));
    }
    datagram[0] = 0x40;
    std::memcpy(datagram.data() + 1, cid.id, QUIC_CID_LEN);
    return sendUDPSegmentsThroughContainerNetkit(
        clientEgress, clientAddress, port, routable, 443, datagramBytes, datagram,
        [&](const uint8_t *l3Bytes, size_t bytes) -> bool {
          const struct ipv6hdr *outer = reinterpret_cast<const struct ipv6hdr *>(l3Bytes);
          const auto *provenance = reinterpret_cast<const struct switchboard_wormhole_overlay_header *>(outer + 1);
          const uint8_t *inner = reinterpret_cast<const uint8_t *>(provenance + 1);
          return bytes == sizeof(*outer) + sizeof(*provenance) + l3 && outer->nexthdr == IPPROTO_GRE &&
                 std::memcmp(outer->daddr.s6_addr, serverUnderlay, 16) == 0 &&
                 std::memcmp(inner + sizeof(struct ipv6hdr) + sizeof(struct udphdr), datagram.data(), datagramBytes) == 0;
        },
        false);
  };
  const uint64_t refusedBefore = perCPUCounterAt(clientEgress, "sb_mtu_drop"_ctv, 0);
  const NetkitSegmentCapture fills = jumboRequest(9000u - 12u, uint16_t(clientPort + 20));
  expectNamed(fills.sent && fills.frames == 1 && fills.matched == 1 &&
                  perCPUCounterAt(clientEgress, "sb_mtu_drop"_ctv, 0) == refusedBefore,
              "jumbo_request_filling_the_underlay_reaches_server_in_one_gre");
  const NetkitSegmentCapture over = jumboRequest(9000u - 11u, uint16_t(clientPort + 21));
  expectNamed(over.sent && over.frames == 0 && perCPUCounterAt(clientEgress, "sb_mtu_drop"_ctv, 0) == refusedBefore + 1,
              "jumbo_request_beyond_the_underlay_is_refused_and_counted");

  // Replay the successful request with its portal and endpoints intact. The
  // host side must see neither the plain request nor an alternate envelope.
  expectNamed(deleteProgramMapElement(clientEgress, "ovl_mach_full"_ctv, serverRoute),
              "withdraws_serving_machine_route");
  const NetkitSegmentCapture unmapped = jumboRequest(9000u - 12u, uint16_t(clientPort + 20));
  expectNamed(unmapped.sent && unmapped.captureComplete && unmapped.frames == 0 &&
                  perCPUCounterAt(clientEgress, "sb_mtu_drop"_ctv, 0) == refusedBefore + 1,
              "missing_machine_route_emits_no_host_side_frame");
}

// declaredBehindPrefixOwner reproduces the live victor16h shape: a
// declaredOnly client on machine b dials a registeredRoutablePrefix wormhole
// address whose single-machine host prefix a third machine c owns, while the
// serving container runs on machine a. Same-site delivery must encapsulate
// straight to a; c's hosted-ingress route must never carry the request.
// hostedWhitehole places the client's whitehole address in a single-machine
// host prefix its own machine owns, so the server machine's hosted-ingress
// route carries the reply in plain IPv6-in-IPv6 to the client machine, which
// must decapsulate it for the bound whitehole whatever its transport.
static void exerciseRemoteWormholeClientRoundTrip(TestSuite& suite, uint8_t proto, bool whiteholeClient,
                                                  bool declaredBehindPrefixOwner = false,
                                                  bool hostedWhitehole = false)
{
  char label[160] = {};
  std::snprintf(label, sizeof(label), "switchboard_remote_wormhole_%s_client_%s",
                declaredBehindPrefixOwner ? "declared_whitehole_behind_prefix_owner"
                                          : (hostedWhitehole ? "hosted_whitehole"
                                                             : (whiteholeClient ? "whitehole" : "private")),
                proto == IPPROTO_TCP ? "tcp" : "udp");
  auto expectNamed = [&](bool condition, const char *suffix) -> void {
    char name[256] = {};
    std::snprintf(name, sizeof(name), "%s_%s", label, suffix);
    suite.expect(condition, name);
  };

  auto objectPath = [](String& path, const char *name) -> void {
    path.assign(PRODIGY_TEST_BINARY_DIR);
    path.append("/"_ctv);
    path.append(name);
  };
  String hostPath = {}, ingressPath = {}, egressPath = {};
  objectPath(hostPath, "host.ingress.router.ebpf.o");
  objectPath(ingressPath, "container.ingress.router.ebpf.o");
  objectPath(egressPath, "container.egress.router.ebpf.o");

  // The server machine shares one pinned flow-map pair across its host
  // ingress and the server container's hooks, as Neuron installs them.
  BPFProgram serverHost = {};
  expectNamed(serverHost.load(hostPath, "host_ingress"_ctv), "loads_server_host_ingress");
  if (serverHost.prog_fd < 0)
  {
    return;
  }
  uint32_t testIfindex = uint32_t(::getpid()) ^ (proto == IPPROTO_TCP ? 0x50525654u : 0x50525655u) ^
                         (declaredBehindPrefixOwner ? 0x00000100u : 0u) ^
                         (hostedWhitehole ? 0x00001000u : 0u);
  String establishedPinPath = {};
  String pendingPinPath = {};
  FixtureTargetPin targetPin(serverHost, testIfindex);
  switchboardWormholeFlowPinPath(establishedPinPath, testIfindex);
  switchboardWormholePendingFlowPinPath(pendingPinPath, testIfindex);
  (void)unlink(establishedPinPath.c_str());
  (void)unlink(pendingPinPath.c_str());
  expectNamed(switchboardPinWormholeFlowMaps(&serverHost, testIfindex), "pins_server_flow_maps");
  bool serverIngressReused = false;
  bool serverEgressReused = false;
  BPFProgram serverIngress = {};
  BPFProgram serverEgress = {};
  bool serverIngressLoaded = serverIngress.load(ingressPath, "ct_ingress"_ctv,
      [&](struct bpf_object *obj, Vector<int>& innerMapFDs) -> void {
        serverIngressReused = switchboardReusePinnedWormholeFlowMaps(obj, testIfindex, innerMapFDs);
      });
  bool serverEgressLoaded = serverEgress.load(egressPath, "ct_egress"_ctv,
      [&](struct bpf_object *obj, Vector<int>& innerMapFDs) -> void {
        serverEgressReused = switchboardReusePinnedWormholeFlowMaps(obj, testIfindex, innerMapFDs);
      });
  expectNamed(serverIngressLoaded && serverIngressReused && serverEgressLoaded && serverEgressReused,
              "loads_server_container_hooks_with_shared_flow_maps");

  // The client machine shares its whitehole reply-flow map between host
  // ingress and the client container's egress, as Neuron pins it.
  BPFProgram clientHost = {};
  BPFProgram clientIngress = {};
  BPFProgram clientEgress = {};
  uint32_t clientIfindexPin = testIfindex ^ 0x00ff0000u;
  String clientReplyPinPath = {};
  switchboardWhiteholeReplyFlowPinPath(clientReplyPinPath, clientIfindexPin);
  (void)unlink(clientReplyPinPath.c_str());
  bool clientHostLoaded = clientHost.load(hostPath, "host_ingress"_ctv);
  bool clientReplyPinned = clientHostLoaded && switchboardPinWhiteholeReplyFlowMap(&clientHost, clientIfindexPin);
  bool clientReplyReused = false;
  bool clientEgressLoaded = clientEgress.load(egressPath, "ct_egress"_ctv,
      [&](struct bpf_object *obj, Vector<int>& innerMapFDs) -> void {
        clientReplyReused = switchboardReusePinnedWhiteholeReplyFlowMap(obj, clientIfindexPin, innerMapFDs);
      });
  expectNamed(clientHostLoaded && clientReplyPinned &&
                  clientIngress.load(ingressPath, "ct_ingress"_ctv) &&
                  clientEgressLoaded && clientReplyReused,
              "loads_client_machine_hooks");
  auto closeAll = [&]() -> void {
    (void)unlink(establishedPinPath.c_str());
    (void)unlink(pendingPinPath.c_str());
    (void)unlink(clientReplyPinPath.c_str());
    serverHost.close();
    serverIngress.close();
    serverEgress.close();
    clientHost.close();
    clientIngress.close();
    clientEgress.close();
  };
  if (serverIngress.prog_fd < 0 || serverEgress.prog_fd < 0 ||
      clientHost.prog_fd < 0 || clientIngress.prog_fd < 0 || clientEgress.prog_fd < 0)
  {
    closeAll();
    return;
  }

  // Two machines in datacenter 0x01. The server is container 0x4e on m1; the probe
  // is container 0x22 on m4, which also owns the server's routable prefix.
  const uint8_t server[5] = {0x01, 0x16, 0x25, 0x5b, 0x4e};
  const uint8_t client[5] = {0x01, 0x52, 0xdf, 0x39, 0x22};
  local_container_subnet6 serverSubnet = {};
  serverSubnet.dpfx = server[0];
  std::memcpy(serverSubnet.mpfx, server + 1, sizeof(serverSubnet.mpfx));
  local_container_subnet6 clientSubnet = {};
  clientSubnet.dpfx = client[0];
  std::memcpy(clientSubnet.mpfx, client + 1, sizeof(clientSubnet.mpfx));
  for (BPFProgram *program : {&serverHost, &serverIngress, &serverEgress})
  {
    program->setArrayElement("lc_subnet"_ctv, 0, serverSubnet);
  }
  for (BPFProgram *program : {&clientHost, &clientIngress, &clientEgress})
  {
    program->setArrayElement("lc_subnet"_ctv, 0, clientSubnet);
  }

  uint8_t serverAddress[16] = {};
  uint8_t clientAddress[16] = {};
  uint8_t routable[16] = {};
  uint8_t serverUnderlay[16] = {};
  uint8_t clientUnderlay[16] = {};
  makeContainerIPv6(serverAddress, server[0], server[1], server[2], server[3], server[4]);
  makeContainerIPv6(clientAddress, client[0], client[1], client[2], client[3], client[4]);
  parseIPv6Bytes(declaredBehindPrefixOwner ? "2602:fac0:0:12ab:34cd::3" : "2602:fac0:0:12ab:34cd::1", routable);
  parseIPv6Bytes("fd00:10::1", serverUnderlay);
  parseIPv6Bytes("fd00:10::4", clientUnderlay);

  // Neither container has declared network access. Only the whitehole
  // client variant holds a whitehole: m4's public address and one bound port.
  uint8_t clientSource[16] = {};
  std::memcpy(clientSource, clientAddress, sizeof(clientSource));
  if (whiteholeClient)
  {
    parseIPv6Bytes(declaredBehindPrefixOwner ? "2602:fac0:0:12ab:34cd::b" : "2602:fac0:0:12ab:34cd::a", clientSource);
  }
  container_network_policy serverPolicy = {};
  serverPolicy.mode = CONTAINER_NETWORK_UNRESTRICTED;
  serverPolicy.containerFragment = server[4];
  serverPolicy.interContainerMTU = 9000;
  container_network_policy clientPolicy = serverPolicy;
  clientPolicy.containerFragment = client[4];
  if (declaredBehindPrefixOwner)
  {
    clientPolicy.mode = CONTAINER_NETWORK_DECLARED_ONLY;
  }
  serverIngress.setArrayElement("ct_net_policy"_ctv, 0, serverPolicy);
  serverEgress.setArrayElement("ct_net_policy"_ctv, 0, serverPolicy);
  clientIngress.setArrayElement("ct_net_policy"_ctv, 0, clientPolicy);
  clientEgress.setArrayElement("ct_net_policy"_ctv, 0, clientPolicy);

  switchboard_overlay_config overlayConfig = {};
  overlayConfig.container_network_enabled = 1;
  mac sourceMAC = {{0x02, 0x42, 0xac, 0x11, 0x00, 0x0a}};
  mac gatewayMAC = {{0x02, 0x42, 0xac, 0x11, 0x00, 0x01}};
  uint32_t nicIfindex = 77;
  uint32_t serverIfindex = 97;
  uint32_t clientIfindex = 98;
  for (BPFProgram *program : {&serverEgress, &clientEgress})
  {
    program->setArrayElement("ovl_config"_ctv, 0, overlayConfig);
    program->setArrayElement("mac_map"_ctv, 0, sourceMAC);
    program->setArrayElement("gw_mac_map"_ctv, 0, gatewayMAC);
    program->setArrayElement("ct_dev_map"_ctv, 0, nicIfindex);
  }
  serverHost.setArrayElement("ct_dev_map"_ctv, server[4], serverIfindex);
  clientHost.setArrayElement("ct_dev_map"_ctv, client[4], clientIfindex);

  // Same-site routed underlay: each machine encapsulates to the other's
  // underlay address, and each accepts only that exact peer pair.
  auto machineIdentity = [](const uint8_t container[5]) -> uint32_t {
    return switchboardMakeOverlayMachineIdentity(container[0],
        (uint32_t(container[1]) << 16) | (uint32_t(container[2]) << 8) | uint32_t(container[3]));
  };
  switchboard_overlay_machine_route toServer = {};
  toServer.family = SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6;
  toServer.use_gateway_mac = SWITCHBOARD_OVERLAY_ROUTE_ACTION_GATEWAY_MAC;
  std::memcpy(toServer.source6, clientUnderlay, sizeof(toServer.source6));
  std::memcpy(toServer.next_hop6, serverUnderlay, sizeof(toServer.next_hop6));
  switchboard_overlay_machine_route toClient = toServer;
  std::memcpy(toClient.source6, serverUnderlay, sizeof(toClient.source6));
  std::memcpy(toClient.next_hop6, clientUnderlay, sizeof(toClient.next_hop6));
  expectNamed(updateProgramMapElement(clientEgress, "ovl_mach_full"_ctv,
                                      switchboardMakeOverlayMachineRouteKey(machineIdentity(server)), toServer) &&
                  updateProgramMapElement(serverEgress, "ovl_mach_full"_ctv,
                                          switchboardMakeOverlayMachineRouteKey(machineIdentity(client)), toClient) &&
                  installOverlayIngressPeerIPv6(serverHost, clientUnderlay, serverUnderlay) &&
                  installOverlayIngressPeerIPv6(clientHost, serverUnderlay, clientUnderlay),
              "installs_same_site_machine_routes_and_peers");

  if (declaredBehindPrefixOwner)
  {
    // Machine c owns the wormhole address's single-machine host prefix, so
    // every other machine carries a hosted-ingress route for it toward c.
    const uint8_t prefixOwner[4] = {0x01, 0x07, 0x7c, 0x1d};
    const uint32_t prefixOwnerIdentity = switchboardMakeOverlayMachineIdentity(prefixOwner[0],
        (uint32_t(prefixOwner[1]) << 16) | (uint32_t(prefixOwner[2]) << 8) | uint32_t(prefixOwner[3]));
    switchboard_overlay_hosted_ingress_route6 hosted = {};
    hosted.machine_fragment = prefixOwnerIdentity;
    switchboard_overlay_prefix6_key hostedKey = switchboardMakeOverlayPrefix6Key(makePrefix("2602:fac0:0:12ab:34cd::3/128"));
    uint8_t ownerUnderlay[16] = {};
    parseIPv6Bytes("fd00:10::c", ownerUnderlay);
    switchboard_overlay_machine_route toOwner = toServer;
    std::memcpy(toOwner.next_hop6, ownerUnderlay, sizeof(toOwner.next_hop6));
    switchboard_overlay_machine_route fromServerToOwner = toClient;
    std::memcpy(fromServerToOwner.next_hop6, ownerUnderlay, sizeof(fromServerToOwner.next_hop6));
    expectNamed(updateProgramMapElement(clientEgress, "ovl_host6"_ctv, hostedKey, hosted) &&
                    updateProgramMapElement(clientEgress, "ovl_mach_full"_ctv,
                                            switchboardMakeOverlayMachineRouteKey(prefixOwnerIdentity), toOwner) &&
                    updateProgramMapElement(serverEgress, "ovl_host6"_ctv, hostedKey, hosted) &&
                    updateProgramMapElement(serverEgress, "ovl_mach_full"_ctv,
                                            switchboardMakeOverlayMachineRouteKey(prefixOwnerIdentity), fromServerToOwner),
                "installs_prefix_owner_hosted_ingress_routes");
  }

  if (hostedWhitehole)
  {
    // The client machine owns the single-machine host prefix of its own
    // whitehole address, so the server machine routes replies to it there.
    switchboard_overlay_hosted_ingress_route6 hosted = {};
    hosted.machine_fragment = machineIdentity(client);
    expectNamed(updateProgramMapElement(serverEgress, "ovl_host6"_ctv,
                                        switchboardMakeOverlayPrefix6Key(makePrefix("2602:fac0:0:12ab:34cd::a/128")), hosted),
                "installs_client_owned_hosted_ingress_route");
  }

  // The server's portal: routable [2602:...::1]:443 selects the server's 8443.
  portal_definition portal = {};
  std::memcpy(portal.addr6, routable, sizeof(portal.addr6));
  portal.port = htons(443);
  portal.proto = proto;
  portal_meta meta = {};
  meta.slot = proto == IPPROTO_TCP ? 61u : 60u;
  switchboard_wormhole_target_key target = {};
  target.slot = meta.slot;
  std::memcpy(target.container, server, sizeof(target.container));
  __be16 targetPort = htons(8443);
  for (BPFProgram *program : {&clientEgress, &serverHost})
  {
    expectNamed(updateProgramMapElement(*program, "ext_portals"_ctv, portal, meta) &&
                    installSingleContainerPortalRing(*program, meta.slot, server) &&
                    updateProgramMapElement(*program, "wh_targets"_ctv, target, targetPort),
                "installs_portal_selection");
  }
  for (BPFProgram *program : {&serverHost, &serverIngress, &serverEgress})
  {
    expectNamed(installWormholeExposure(*program, portal, true, server, targetPort, meta.slot + 1u),
                "installs_server_exposure");
  }

  auto run = [](BPFProgram& program, const std::vector<uint8_t>& frame, uint32_t markIn,
                std::vector<uint8_t>& output, uint32_t *markOut) -> uint32_t {
    output.resize(frame.size() + 128u);
    struct __sk_buff contextIn = {};
    struct __sk_buff contextOut = {};
    contextIn.mark = markIn;
    LIBBPF_OPTS(bpf_test_run_opts, opts,
                .data_in = frame.data(),
                .data_out = output.data(),
                .data_size_in = static_cast<__u32>(frame.size()),
                .data_size_out = static_cast<__u32>(output.size()),
                .ctx_in = &contextIn,
                .ctx_size_in = sizeof(contextIn),
                .ctx_out = &contextOut,
                .ctx_size_out = sizeof(contextOut),
                .repeat = 1, );
    if (bpf_prog_test_run_opts(program.prog_fd, &opts) != 0)
    {
      return UINT32_MAX;
    }
    output.resize(opts.data_size_out);
    if (markOut != nullptr)
    {
      *markOut = contextOut.mark;
    }
    return opts.retval;
  };
  auto innerAt = [](const std::vector<uint8_t>& frame, size_t offset) -> const struct ipv6hdr * {
    return frame.size() >= offset + sizeof(struct ipv6hdr) + sizeof(struct udphdr)
               ? reinterpret_cast<const struct ipv6hdr *>(frame.data() + offset)
               : nullptr;
  };
  auto ports = [](const struct ipv6hdr *ip6h, uint16_t& source, uint16_t& destination) -> void {
    const __be16 *l4 = reinterpret_cast<const __be16 *>(ip6h + 1);
    source = ntohs(l4[0]);
    destination = ntohs(l4[1]);
  };
  auto setTCP = [](std::vector<uint8_t>& frame, bool syn, bool ack, uint32_t seq, uint32_t ackSeq) -> void {
    struct ipv6hdr *ip6h = reinterpret_cast<struct ipv6hdr *>(frame.data() + sizeof(struct ethhdr));
    struct tcphdr *tcp = reinterpret_cast<struct tcphdr *>(ip6h + 1);
    tcp->syn = syn;
    tcp->ack = ack;
    tcp->seq = htonl(seq);
    tcp->ack_seq = htonl(ackSeq);
    tcp->check = 0;
    tcp->check = checksumIPv6Transport(ip6h->saddr.s6_addr, ip6h->daddr.s6_addr, IPPROTO_TCP, tcp, sizeof(*tcp));
  };

  const uint16_t clientPort = whiteholeClient ? 49'152 : 50'000;
  portal_definition clientWhitehole = {};
  std::memcpy(clientWhitehole.addr6, clientSource, sizeof(clientWhitehole.addr6));
  clientWhitehole.port = htons(clientPort);
  clientWhitehole.proto = proto;
  switchboard_whitehole_binding clientWhiteholeBinding = {};
  clientWhiteholeBinding.container.hasID = true;
  std::memcpy(clientWhiteholeBinding.container.value, client, sizeof(client));
  clientWhiteholeBinding.nonce = 0x5157;
  if (whiteholeClient)
  {
    expectNamed(updateProgramMapElement(clientEgress, "whiteholes"_ctv, clientWhitehole, clientWhiteholeBinding) &&
                    updateProgramMapElement(clientHost, "whiteholes"_ctv, clientWhitehole, clientWhiteholeBinding),
                "installs_client_whitehole_binding");
  }
  std::vector<uint8_t> clientOutput = {}, serverHostOutput = {}, serverOutput = {}, clientHostOutput = {}, delivered = {};
  uint32_t mark = 0;

  // One client -> server -> client exchange. TCP carries SYN, SYN-ACK, then
  // the client's ACK and a second server segment over the established owner.
  auto exchange = [&](const char *phase, bool syn, bool ack, uint32_t seq, uint32_t ackSeq,
                      bool replySyn, uint32_t replySeq, uint32_t replyAck, size_t replyPayload) -> void {
    char name[160] = {};
    auto step = [&](const char *suffix) -> const char * {
      std::snprintf(name, sizeof(name), "%s_%s", phase, suffix);
      return name;
    };

    // m4: the probe sends to the server's routable address.
    std::vector<uint8_t> request = makeIPv6L4EthernetFrame(clientSource, routable, proto, clientPort, 443);
    if (proto == IPPROTO_TCP)
    {
      setTCP(request, syn, ack, seq, ackSeq);
    }
    expectNamed(run(clientEgress, request, 0, clientOutput, nullptr) == NETKIT_PASS,
                step("client_egress_encapsulates_request_to_selected_machine"));
    const struct ipv6hdr *requestOuter = innerAt(clientOutput, sizeof(struct ethhdr));
    expectNamed(requestOuter != nullptr && requestOuter->nexthdr == IPPROTO_GRE &&
                    std::memcmp(requestOuter->daddr.s6_addr, serverUnderlay, 16) == 0,
                step("request_targets_server_underlay"));
    if (declaredBehindPrefixOwner)
    {
      uint8_t ownerUnderlay[16] = {};
      parseIPv6Bytes("fd00:10::c", ownerUnderlay);
      expectNamed(requestOuter != nullptr && requestOuter->nexthdr != IPPROTO_IPV6 &&
                      std::memcmp(requestOuter->daddr.s6_addr, ownerUnderlay, 16) != 0,
                  step("request_bypasses_prefix_owner_hosted_ingress"));
    }

    // m1: host ingress selects the server and rewrites the destination.
    expectNamed(run(serverHost, clientOutput, 0, serverHostOutput, &mark) == TC_ACT_REDIRECT &&
                    mark == SWITCHBOARD_WORMHOLE_SKB_MARK,
                step("server_host_redirects_request_to_server"));
    const struct ipv6hdr *atServer = innerAt(serverHostOutput, sizeof(struct ethhdr));
    uint16_t sourcePort = 0, destinationPort = 0;
    if (atServer != nullptr)
    {
      ports(atServer, sourcePort, destinationPort);
    }
    expectNamed(atServer != nullptr && std::memcmp(atServer->saddr.s6_addr, clientSource, 16) == 0 &&
                    std::memcmp(atServer->daddr.s6_addr, serverAddress, 16) == 0 &&
                    sourcePort == clientPort && destinationPort == 8443,
                step("request_reaches_server_tuple"));
    expectNamed(run(serverIngress, serverHostOutput, SWITCHBOARD_WORMHOLE_SKB_MARK, delivered, nullptr) == NETKIT_PASS,
                step("server_ingress_admits_request"));

    // m1: the server replies from its container address and listening port.
    std::vector<uint8_t> reply = makeIPv6L4EthernetFrame(serverAddress, clientSource, proto, 8443, clientPort, replyPayload);
    if (proto == IPPROTO_TCP)
    {
      setTCP(reply, replySyn, true, replySeq, replyAck);
    }
    expectNamed(reply.size() - sizeof(struct ethhdr) ==
                    sizeof(struct ipv6hdr) + (proto == IPPROTO_TCP ? sizeof(struct tcphdr) : sizeof(struct udphdr)) + replyPayload,
                step("reply_has_requested_l3_size"));
    expectNamed(run(serverEgress, reply, 0, serverOutput, nullptr) == NETKIT_PASS,
                step("server_egress_forwards_reply"));
    const struct ipv6hdr *replyOuter = innerAt(serverOutput, sizeof(struct ethhdr));
    const struct ipv6hdr *replyInner = whiteholeClient && !hostedWhitehole
                                           ? replyOuter
                                           : innerAt(serverOutput, sizeof(struct ethhdr) + sizeof(struct ipv6hdr));
    if (hostedWhitehole)
    {
      // The whitehole address belongs to the client machine's hosted prefix,
      // so the reply rides that machine's hosted-ingress route.
      expectNamed(replyOuter != nullptr && replyOuter->nexthdr == IPPROTO_IPV6 &&
                      std::memcmp(replyOuter->saddr.s6_addr, serverUnderlay, 16) == 0 &&
                      std::memcmp(replyOuter->daddr.s6_addr, clientUnderlay, 16) == 0,
                  step("reply_rides_client_hosted_ingress_route"));
    }
    else if (whiteholeClient)
    {
      // The reply's destination is the client's public whitehole tuple, not a
      // container or registered overlay address, so it leaves unencapsulated
      // on the public path, as the live capture shows.
      expectNamed(replyOuter != nullptr && replyOuter->nexthdr == proto,
                  step("reply_leaves_server_machine_as_plain_ipv6"));
    }
    else
    {
      expectNamed(replyOuter != nullptr && replyOuter->nexthdr == IPPROTO_IPV6 &&
                      std::memcmp(replyOuter->saddr.s6_addr, serverUnderlay, 16) == 0 &&
                      std::memcmp(replyOuter->daddr.s6_addr, clientUnderlay, 16) == 0,
                  step("reply_is_encapsulated_to_client_machine"));
    }
    if (replyInner != nullptr)
    {
      ports(replyInner, sourcePort, destinationPort);
    }
    expectNamed(replyInner != nullptr && std::memcmp(replyInner->saddr.s6_addr, routable, 16) == 0 &&
                    std::memcmp(replyInner->daddr.s6_addr, clientSource, 16) == 0 &&
                    sourcePort == 443 && destinationPort == clientPort,
                step("reply_restores_routable_source_tuple"));

    // m4: host ingress decapsulates (private client) or matches the exact
    // whitehole reply flow (whitehole client) and delivers to the probe.
    expectNamed(run(clientHost, serverOutput, 0, clientHostOutput, nullptr) == TC_ACT_REDIRECT,
                step("client_host_redirects_reply_to_client"));
    const struct ipv6hdr *atClient = innerAt(clientHostOutput, sizeof(struct ethhdr));
    expectNamed(atClient != nullptr && std::memcmp(atClient->saddr.s6_addr, routable, 16) == 0 &&
                    std::memcmp(atClient->daddr.s6_addr, clientSource, 16) == 0,
                step("reply_reaches_client_tuple"));
    expectNamed(run(clientIngress, clientHostOutput, 0, delivered, nullptr) == NETKIT_PASS,
                step("client_ingress_admits_reply"));
  };

  // The server's container-mesh route carries the 9000-byte private MTU, so
  // its kernel sizes replies to this private client by that budget rather than
  // the 1448-byte public default-route metric. A 1500-byte L3 reply exceeds the
  // public contract but fits the private overlay that actually carries it.
  // A whitehole client's reply leaves on the public path, so its largest
  // reply is the 1448-byte public contract instead.
  const size_t largeReplyPayload =
      (whiteholeClient ? size_t(WORMHOLE_PUBLIC_INGRESS_L3_MTU) : size_t(1500u)) -
      sizeof(struct ipv6hdr) - (proto == IPPROTO_TCP ? sizeof(struct tcphdr) : sizeof(struct udphdr));
  if (proto == IPPROTO_TCP)
  {
    exchange("handshake", true, false, 100, 0, true, 700, 101, 0);
    exchange("established", false, true, 101, 701, false, 701, 101, 0);
    exchange("established_large", false, true, 101, 701, false, 701, 101, largeReplyPayload);
  }
  else
  {
    exchange("first", false, false, 0, 0, false, 0, 0, 0);
    exchange("second", false, false, 0, 0, false, 0, 0, 0);
    exchange("large", false, false, 0, 0, false, 0, 0, largeReplyPayload);
  }

  if (whiteholeClient)
  {
    // The live probe dialed from its whitehole address with a kernel-chosen
    // ephemeral port that has no whitehole binding. That source tuple has no
    // eligible mapping: m4's host owns every unbound port of its own address,
    // so the reply would reach m4's host stack, never the probe. Client
    // egress must refuse the request instead of forwarding it.
    const uint16_t unboundPort = 57'601;
    std::vector<uint8_t> unboundRequest = makeIPv6L4EthernetFrame(clientSource, routable, proto, unboundPort, 443);
    if (proto == IPPROTO_TCP)
    {
      setTCP(unboundRequest, true, false, 500, 0);
    }
    expectNamed(run(clientEgress, unboundRequest, 0, clientOutput, nullptr) == NETKIT_DROP,
                "client_egress_drops_unbound_whitehole_address_source");
    std::vector<uint8_t> unboundICMP = makeIPv6L4EthernetFrame(clientSource, routable, IPPROTO_UDP, unboundPort, 443);
    reinterpret_cast<struct ipv6hdr *>(unboundICMP.data() + sizeof(struct ethhdr))->nexthdr = IPPROTO_ICMPV6;
    expectNamed(run(clientEgress, unboundICMP, 0, clientOutput, nullptr) == NETKIT_DROP,
                "client_egress_drops_non_transport_from_whitehole_address");
    // The same packet from the client's own container address still leaves.
    std::vector<uint8_t> meshRequest = makeIPv6L4EthernetFrame(clientAddress, routable, proto, unboundPort, 443);
    if (proto == IPPROTO_TCP)
    {
      setTCP(meshRequest, true, false, 500, 0);
    }
    if (declaredBehindPrefixOwner)
    {
      // A declaredOnly container address may reach only declared container
      // services, never a public wormhole address.
      expectNamed(run(clientEgress, meshRequest, 0, clientOutput, nullptr) == NETKIT_DROP,
                  "client_egress_drops_undeclared_container_address_source");
    }
    else
    {
      expectNamed(run(clientEgress, meshRequest, 0, clientOutput, nullptr) == NETKIT_PASS,
                  "client_egress_still_forwards_container_address_source");
    }

    // A plain reply to the unbound port is host traffic for m4's own address.
    std::vector<uint8_t> unboundReply = makeIPv6L4EthernetFrame(routable, clientSource, proto, 443, unboundPort);
    expectNamed(run(clientHost, unboundReply, 0, clientHostOutput, nullptr) == TC_ACT_OK,
                "client_host_leaves_unbound_port_of_own_address_to_host_stack");
    closeAll();
    return;
  }

  // A public client's reply leaves on the public path and keeps the exact
  // 1448-byte public contract even though the server's netkit allows 9000.
  uint8_t publicClient[16] = {};
  parseIPv6Bytes("2001:db8:200::99", publicClient);
  const uint16_t publicClientPort = 50'001;
  std::vector<uint8_t> publicRequest = makeIPv6L4EthernetFrame(publicClient, routable, proto, publicClientPort, 443);
  if (proto == IPPROTO_TCP)
  {
    setTCP(publicRequest, true, false, 300, 0);
  }
  expectNamed(run(serverHost, publicRequest, 0, serverHostOutput, &mark) == TC_ACT_REDIRECT &&
                  mark == SWITCHBOARD_WORMHOLE_SKB_MARK &&
                  run(serverIngress, serverHostOutput, SWITCHBOARD_WORMHOLE_SKB_MARK, delivered, nullptr) == NETKIT_PASS,
              "public_client_request_reaches_server");
  const size_t l4Bytes = proto == IPPROTO_TCP ? sizeof(struct tcphdr) : sizeof(struct udphdr);
  auto publicReply = [&](size_t l3Bytes) -> std::vector<uint8_t> {
    std::vector<uint8_t> frame = makeIPv6L4EthernetFrame(serverAddress, publicClient, proto, 8443, publicClientPort,
                                                         l3Bytes - sizeof(struct ipv6hdr) - l4Bytes);
    if (proto == IPPROTO_TCP)
    {
      setTCP(frame, false, true, 900, 301);
    }
    return frame;
  };
  expectNamed(run(serverEgress, publicReply(WORMHOLE_PUBLIC_INGRESS_L3_MTU + 1u), 0, serverOutput, nullptr) == NETKIT_DROP,
              "public_client_reply_above_public_contract_drops");
  expectNamed(run(serverEgress, publicReply(WORMHOLE_PUBLIC_INGRESS_L3_MTU), 0, serverOutput, nullptr) == NETKIT_PASS,
              "public_client_reply_at_public_contract_passes");

  const char *isolated = std::getenv("PRODIGY_SWITCHBOARD_WHITEHOLE_UNIT_ISOLATED");
  if (proto == IPPROTO_UDP && isolated != nullptr && std::strcmp(isolated, "1") == 0)
  {
    exerciseRemoteWormholeUDPSegmentTrains(suite, label, clientEgress, serverEgress, meta, server,
                                           clientAddress, serverAddress, routable, clientUnderlay, serverUnderlay,
                                           clientPort, switchboardMakeOverlayMachineRouteKey(machineIdentity(server)));
  }

  closeAll();
}

// A container on one machine dials a routable IPv4 wormhole that a container
// on another machine of the same site serves. IPv4 has no container address,
// so the client sends from an exact IPv4 whitehole tuple. Same-site delivery
// must encapsulate the request, with the wormhole provenance header, in IPv6
// straight to the serving machine, exactly as IPv6 does; host routing would
// hand it to the public path or a prefix owner instead.
static void exerciseRemoteWormholeIPv4ClientRoundTrip(TestSuite& suite, uint8_t proto, uint8_t clientMode)
{
  char label[160] = {};
  std::snprintf(label, sizeof(label), "switchboard_remote_wormhole_ipv4_%s_whitehole_client_%s",
                clientMode == CONTAINER_NETWORK_DECLARED_ONLY ? "declared" : "unrestricted",
                proto == IPPROTO_TCP ? "tcp" : "udp");
  auto expectNamed = [&](bool condition, const char *suffix) -> void {
    char name[256] = {};
    std::snprintf(name, sizeof(name), "%s_%s", label, suffix);
    suite.expect(condition, name);
  };

  auto objectPath = [](String& path, const char *name) -> void {
    path.assign(PRODIGY_TEST_BINARY_DIR);
    path.append("/"_ctv);
    path.append(name);
  };
  String hostPath = {}, ingressPath = {}, egressPath = {};
  objectPath(hostPath, "host.ingress.router.ebpf.o");
  objectPath(ingressPath, "container.ingress.router.ebpf.o");
  objectPath(egressPath, "container.egress.router.ebpf.o");

  BPFProgram serverHost = {};
  expectNamed(serverHost.load(hostPath, "host_ingress"_ctv), "loads_server_host_ingress");
  if (serverHost.prog_fd < 0)
  {
    return;
  }
  uint32_t testIfindex = uint32_t(::getpid()) ^ (proto == IPPROTO_TCP ? 0x50525644u : 0x50525645u) ^
                         (clientMode == CONTAINER_NETWORK_DECLARED_ONLY ? 0x00000200u : 0u);
  String establishedPinPath = {};
  String pendingPinPath = {};
  FixtureTargetPin targetPin(serverHost, testIfindex);
  switchboardWormholeFlowPinPath(establishedPinPath, testIfindex);
  switchboardWormholePendingFlowPinPath(pendingPinPath, testIfindex);
  (void)unlink(establishedPinPath.c_str());
  (void)unlink(pendingPinPath.c_str());
  expectNamed(switchboardPinWormholeFlowMaps(&serverHost, testIfindex), "pins_server_flow_maps");
  bool serverIngressReused = false;
  bool serverEgressReused = false;
  BPFProgram serverIngress = {};
  BPFProgram serverEgress = {};
  bool serverIngressLoaded = serverIngress.load(ingressPath, "ct_ingress"_ctv,
      [&](struct bpf_object *obj, Vector<int>& innerMapFDs) -> void {
        serverIngressReused = switchboardReusePinnedWormholeFlowMaps(obj, testIfindex, innerMapFDs);
      });
  bool serverEgressLoaded = serverEgress.load(egressPath, "ct_egress"_ctv,
      [&](struct bpf_object *obj, Vector<int>& innerMapFDs) -> void {
        serverEgressReused = switchboardReusePinnedWormholeFlowMaps(obj, testIfindex, innerMapFDs);
      });
  expectNamed(serverIngressLoaded && serverIngressReused && serverEgressLoaded && serverEgressReused,
              "loads_server_container_hooks_with_shared_flow_maps");

  BPFProgram clientHost = {};
  BPFProgram clientIngress = {};
  BPFProgram clientEgress = {};
  uint32_t clientIfindexPin = testIfindex ^ 0x00ff0000u;
  String clientReplyPinPath = {};
  switchboardWhiteholeReplyFlowPinPath(clientReplyPinPath, clientIfindexPin);
  (void)unlink(clientReplyPinPath.c_str());
  bool clientHostLoaded = clientHost.load(hostPath, "host_ingress"_ctv);
  bool clientReplyPinned = clientHostLoaded && switchboardPinWhiteholeReplyFlowMap(&clientHost, clientIfindexPin);
  bool clientReplyReused = false;
  bool clientEgressLoaded = clientEgress.load(egressPath, "ct_egress"_ctv,
      [&](struct bpf_object *obj, Vector<int>& innerMapFDs) -> void {
        clientReplyReused = switchboardReusePinnedWhiteholeReplyFlowMap(obj, clientIfindexPin, innerMapFDs);
      });
  expectNamed(clientHostLoaded && clientReplyPinned &&
                  clientIngress.load(ingressPath, "ct_ingress"_ctv) &&
                  clientEgressLoaded && clientReplyReused,
              "loads_client_machine_hooks");
  auto closeAll = [&]() -> void {
    (void)unlink(establishedPinPath.c_str());
    (void)unlink(pendingPinPath.c_str());
    (void)unlink(clientReplyPinPath.c_str());
    serverHost.close();
    serverIngress.close();
    serverEgress.close();
    clientHost.close();
    clientIngress.close();
    clientEgress.close();
  };
  if (serverIngress.prog_fd < 0 || serverEgress.prog_fd < 0 ||
      clientHost.prog_fd < 0 || clientIngress.prog_fd < 0 || clientEgress.prog_fd < 0)
  {
    closeAll();
    return;
  }

  const uint8_t server[5] = {0x01, 0x16, 0x25, 0x5b, 0x4e};
  const uint8_t client[5] = {0x01, 0x52, 0xdf, 0x39, 0x22};
  local_container_subnet6 serverSubnet = {};
  serverSubnet.dpfx = server[0];
  std::memcpy(serverSubnet.mpfx, server + 1, sizeof(serverSubnet.mpfx));
  local_container_subnet6 clientSubnet = {};
  clientSubnet.dpfx = client[0];
  std::memcpy(clientSubnet.mpfx, client + 1, sizeof(clientSubnet.mpfx));
  for (BPFProgram *program : {&serverHost, &serverIngress, &serverEgress})
  {
    program->setArrayElement("lc_subnet"_ctv, 0, serverSubnet);
  }
  for (BPFProgram *program : {&clientHost, &clientIngress, &clientEgress})
  {
    program->setArrayElement("lc_subnet"_ctv, 0, clientSubnet);
  }

  // Public addresses: a whitehole tuple may dial only a public destination.
  const struct in_addr routable = parseIPv4Address("23.144.200.49");
  const struct in_addr clientSource = parseIPv4Address("45.32.7.20");
  const struct in_addr otherPublic = parseIPv4Address("93.184.216.34");
  uint8_t serverUnderlay[16] = {};
  uint8_t clientUnderlay[16] = {};
  parseIPv6Bytes("fd00:10::1", serverUnderlay);
  parseIPv6Bytes("fd00:10::4", clientUnderlay);

  container_network_policy serverPolicy = {};
  serverPolicy.mode = CONTAINER_NETWORK_UNRESTRICTED;
  serverPolicy.containerFragment = server[4];
  serverPolicy.interContainerMTU = 9000;
  serverPolicy.requiresPublic4 = 1;
  container_network_policy clientPolicy = serverPolicy;
  clientPolicy.containerFragment = client[4];
  clientPolicy.mode = clientMode;
  serverIngress.setArrayElement("ct_net_policy"_ctv, 0, serverPolicy);
  serverEgress.setArrayElement("ct_net_policy"_ctv, 0, serverPolicy);
  clientIngress.setArrayElement("ct_net_policy"_ctv, 0, clientPolicy);
  clientEgress.setArrayElement("ct_net_policy"_ctv, 0, clientPolicy);

  switchboard_overlay_config overlayConfig = {};
  overlayConfig.container_network_enabled = 1;
  mac sourceMAC = {{0x02, 0x42, 0xac, 0x11, 0x00, 0x0a}};
  mac gatewayMAC = {{0x02, 0x42, 0xac, 0x11, 0x00, 0x01}};
  uint32_t nicIfindex = 77;
  uint32_t serverIfindex = 97;
  uint32_t clientIfindex = 98;
  for (BPFProgram *program : {&serverEgress, &clientEgress})
  {
    program->setArrayElement("ovl_config"_ctv, 0, overlayConfig);
    program->setArrayElement("mac_map"_ctv, 0, sourceMAC);
    program->setArrayElement("gw_mac_map"_ctv, 0, gatewayMAC);
    program->setArrayElement("ct_dev_map"_ctv, 0, nicIfindex);
  }
  serverHost.setArrayElement("ct_dev_map"_ctv, server[4], serverIfindex);
  clientHost.setArrayElement("ct_dev_map"_ctv, client[4], clientIfindex);

  auto machineIdentity = [](const uint8_t container[5]) -> uint32_t {
    return switchboardMakeOverlayMachineIdentity(container[0],
        (uint32_t(container[1]) << 16) | (uint32_t(container[2]) << 8) | uint32_t(container[3]));
  };
  switchboard_overlay_machine_route toServer = {};
  toServer.family = SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6;
  toServer.use_gateway_mac = SWITCHBOARD_OVERLAY_ROUTE_ACTION_GATEWAY_MAC;
  std::memcpy(toServer.source6, clientUnderlay, sizeof(toServer.source6));
  std::memcpy(toServer.next_hop6, serverUnderlay, sizeof(toServer.next_hop6));
  expectNamed(updateProgramMapElement(clientEgress, "ovl_mach_full"_ctv,
                                      switchboardMakeOverlayMachineRouteKey(machineIdentity(server)), toServer) &&
                  installOverlayIngressPeerIPv6(serverHost, clientUnderlay, serverUnderlay),
              "installs_same_site_machine_route_and_peer");

  // The wormhole's portal: routable 23.144.200.49:443 selects the server's 8443.
  portal_definition portal = {};
  portal.addr4 = routable.s_addr;
  portal.port = htons(443);
  portal.proto = proto;
  portal_meta meta = {};
  meta.slot = proto == IPPROTO_TCP ? 63u : 62u;
  switchboard_wormhole_target_key target = {};
  target.slot = meta.slot;
  std::memcpy(target.container, server, sizeof(target.container));
  __be16 targetPort = htons(8443);
  for (BPFProgram *program : {&clientEgress, &serverHost})
  {
    expectNamed(updateProgramMapElement(*program, "ext_portals"_ctv, portal, meta) &&
                    installSingleContainerPortalRing(*program, meta.slot, server) &&
                    updateProgramMapElement(*program, "wh_targets"_ctv, target, targetPort),
                "installs_portal_selection");
  }
  for (BPFProgram *program : {&serverHost, &serverIngress, &serverEgress})
  {
    expectNamed(installWormholeExposure(*program, portal, false, server, targetPort, meta.slot + 1u),
                "installs_server_exposure");
  }

  const uint16_t clientPort = 49'152;
  portal_definition clientWhitehole = {};
  clientWhitehole.addr4 = clientSource.s_addr;
  clientWhitehole.port = htons(clientPort);
  clientWhitehole.proto = proto;
  switchboard_whitehole_binding clientWhiteholeBinding = {};
  clientWhiteholeBinding.container.hasID = true;
  std::memcpy(clientWhiteholeBinding.container.value, client, sizeof(client));
  clientWhiteholeBinding.nonce = 0x5158;
  expectNamed(updateProgramMapElement(clientEgress, "whiteholes"_ctv, clientWhitehole, clientWhiteholeBinding) &&
                  updateProgramMapElement(clientHost, "whiteholes"_ctv, clientWhitehole, clientWhiteholeBinding),
              "installs_client_whitehole_binding");

  auto run = [](BPFProgram& program, const std::vector<uint8_t>& frame, uint32_t markIn,
                std::vector<uint8_t>& output, uint32_t *markOut) -> uint32_t {
    output.resize(frame.size() + 128u);
    struct __sk_buff contextIn = {};
    struct __sk_buff contextOut = {};
    contextIn.mark = markIn;
    LIBBPF_OPTS(bpf_test_run_opts, opts,
                .data_in = frame.data(),
                .data_out = output.data(),
                .data_size_in = static_cast<__u32>(frame.size()),
                .data_size_out = static_cast<__u32>(output.size()),
                .ctx_in = &contextIn,
                .ctx_size_in = sizeof(contextIn),
                .ctx_out = &contextOut,
                .ctx_size_out = sizeof(contextOut),
                .repeat = 1, );
    if (bpf_prog_test_run_opts(program.prog_fd, &opts) != 0)
    {
      return UINT32_MAX;
    }
    output.resize(opts.data_size_out);
    if (markOut != nullptr)
    {
      *markOut = contextOut.mark;
    }
    return opts.retval;
  };
  auto inner4At = [](const std::vector<uint8_t>& frame, size_t offset) -> const struct iphdr * {
    return frame.size() >= offset + sizeof(struct iphdr) + sizeof(struct udphdr)
               ? reinterpret_cast<const struct iphdr *>(frame.data() + offset)
               : nullptr;
  };
  auto ports = [](const struct iphdr *iph, uint16_t& source, uint16_t& destination) -> void {
    const __be16 *l4 = reinterpret_cast<const __be16 *>(iph + 1);
    source = ntohs(l4[0]);
    destination = ntohs(l4[1]);
  };
  auto setTCP = [](std::vector<uint8_t>& frame, bool syn, bool ack, uint32_t seq, uint32_t ackSeq) -> void {
    struct iphdr *iph = reinterpret_cast<struct iphdr *>(frame.data() + sizeof(struct ethhdr));
    struct tcphdr *tcp = reinterpret_cast<struct tcphdr *>(iph + 1);
    tcp->syn = syn;
    tcp->ack = ack;
    tcp->seq = htonl(seq);
    tcp->ack_seq = htonl(ackSeq);
  };

  std::vector<uint8_t> clientOutput = {}, serverHostOutput = {}, serverOutput = {}, clientHostOutput = {}, delivered = {};
  uint32_t mark = 0;
  const size_t provenanceOffset = sizeof(struct ethhdr) + sizeof(struct ipv6hdr);
  const size_t innerOffset = provenanceOffset + sizeof(struct switchboard_wormhole_overlay_header);

  auto exchange = [&](const char *phase, bool syn, bool ack, uint32_t seq, uint32_t ackSeq,
                      bool replySyn, uint32_t replySeq, uint32_t replyAck) -> void {
    char name[160] = {};
    auto step = [&](const char *suffix) -> const char * {
      std::snprintf(name, sizeof(name), "%s_%s", phase, suffix);
      return name;
    };

    std::vector<uint8_t> request = makeIPv4L4EthernetFrame(clientSource, routable, proto, clientPort, 443);
    if (proto == IPPROTO_TCP)
    {
      setTCP(request, syn, ack, seq, ackSeq);
    }
    expectNamed(run(clientEgress, request, 0, clientOutput, nullptr) == NETKIT_PASS,
                step("client_egress_forwards_request"));
    const struct ethhdr *requestEth = clientOutput.size() >= sizeof(struct ethhdr)
                                          ? reinterpret_cast<const struct ethhdr *>(clientOutput.data())
                                          : nullptr;
    const struct ipv6hdr *requestOuter = clientOutput.size() >= provenanceOffset
                                             ? reinterpret_cast<const struct ipv6hdr *>(clientOutput.data() + sizeof(struct ethhdr))
                                             : nullptr;
    expectNamed(requestEth != nullptr && requestEth->h_proto == htons(ETH_P_IPV6) &&
                    requestOuter != nullptr && requestOuter->nexthdr == IPPROTO_GRE &&
                    std::memcmp(requestOuter->saddr.s6_addr, clientUnderlay, 16) == 0 &&
                    std::memcmp(requestOuter->daddr.s6_addr, serverUnderlay, 16) == 0,
                step("request_is_ipv6_gre_to_server_underlay"));
    const struct switchboard_wormhole_overlay_header *provenance =
        clientOutput.size() >= innerOffset
            ? reinterpret_cast<const struct switchboard_wormhole_overlay_header *>(clientOutput.data() + provenanceOffset)
            : nullptr;
    expectNamed(provenance != nullptr && switchboardWormholeOverlayHeaderValid(provenance) &&
                    provenance->protocol == htons(ETH_P_IP) &&
                    std::memcmp(provenance->container, server, sizeof(server)) == 0,
                step("request_carries_ipv4_provenance_for_selected_server"));
    const struct iphdr *requestInner = inner4At(clientOutput, innerOffset);
    expectNamed(requestInner != nullptr && requestInner->saddr == clientSource.s_addr &&
                    requestInner->daddr == routable.s_addr && requestInner->protocol == proto,
                step("request_preserves_inner_ipv4_tuple"));

    expectNamed(run(serverHost, clientOutput, 0, serverHostOutput, &mark) == TC_ACT_REDIRECT &&
                    mark == SWITCHBOARD_WORMHOLE_SKB_MARK,
                step("server_host_redirects_request_to_server"));
    const struct iphdr *atServer = inner4At(serverHostOutput, sizeof(struct ethhdr));
    uint16_t sourcePort = 0, destinationPort = 0;
    if (atServer != nullptr)
    {
      ports(atServer, sourcePort, destinationPort);
    }
    expectNamed(atServer != nullptr && atServer->saddr == clientSource.s_addr && atServer->daddr == routable.s_addr &&
                    sourcePort == clientPort && destinationPort == 8443,
                step("request_reaches_server_tuple"));
    expectNamed(run(serverIngress, serverHostOutput, SWITCHBOARD_WORMHOLE_SKB_MARK, delivered, nullptr) == NETKIT_PASS,
                step("server_ingress_admits_request"));

    std::vector<uint8_t> reply = makeIPv4L4EthernetFrame(routable, clientSource, proto, 8443, clientPort);
    if (proto == IPPROTO_TCP)
    {
      setTCP(reply, replySyn, true, replySeq, replyAck);
    }
    expectNamed(run(serverEgress, reply, 0, serverOutput, nullptr) == NETKIT_PASS,
                step("server_egress_forwards_reply"));
    const struct iphdr *replyOut = inner4At(serverOutput, sizeof(struct ethhdr));
    if (replyOut != nullptr)
    {
      ports(replyOut, sourcePort, destinationPort);
    }
    expectNamed(replyOut != nullptr && replyOut->saddr == routable.s_addr && replyOut->daddr == clientSource.s_addr &&
                    sourcePort == 443 && destinationPort == clientPort,
                step("reply_restores_routable_source_tuple"));

    expectNamed(run(clientHost, serverOutput, 0, clientHostOutput, nullptr) == TC_ACT_REDIRECT,
                step("client_host_redirects_reply_to_client"));
    expectNamed(run(clientIngress, clientHostOutput, 0, delivered, nullptr) == NETKIT_PASS,
                step("client_ingress_admits_reply"));
  };

  if (proto == IPPROTO_TCP)
  {
    exchange("handshake", true, false, 100, 0, true, 700, 101);
    exchange("established", false, true, 101, 701, false, 701, 101);
  }
  else
  {
    exchange("first", false, false, 0, 0, false, 0, 0);
    exchange("second", false, false, 0, 0, false, 0, 0);
  }

  // The same whitehole tuple dialing a public destination that is no cluster
  // wormhole still leaves unencapsulated through host routing.
  std::vector<uint8_t> publicRequest = makeIPv4L4EthernetFrame(clientSource, otherPublic, proto, clientPort, 443);
  const uint32_t publicAction = run(clientEgress, publicRequest, 0, clientOutput, nullptr);
  const struct iphdr *publicOut = inner4At(clientOutput, sizeof(struct ethhdr));
  expectNamed(publicAction == NETKIT_PASS && publicOut != nullptr && publicOut->daddr == otherPublic.s_addr,
              "non_wormhole_destination_leaves_through_host_routing");
  // An unbound source port has no eligible mapping, wormhole or not.
  std::vector<uint8_t> unboundRequest = makeIPv4L4EthernetFrame(clientSource, routable, proto, 57'601, 443);
  expectNamed(run(clientEgress, unboundRequest, 0, clientOutput, nullptr) == NETKIT_DROP,
              "client_egress_drops_unbound_whitehole_source");
  closeAll();
}

// Below Linux 7.3 a decapsulated skb keeps its sender's tunnel state, so the
// kernel refuses to add a second tunnel to it. The fixture chains a sibling's
// hosted-ingress encapsulation, the owner's decapsulation and a would-be
// portal relay in one run; the relay must fail at the kernel, which is why the
// owner drops such a packet and senders encapsulate straight to the server.
static void exerciseKernelRefusesReencapsulatingDecapsulatedTunnel(TestSuite& suite, uint8_t proto)
{
  char label[128] = {};
  std::snprintf(label, sizeof(label), "switchboard_kernel_refuses_reencapsulating_decapsulated_tunnel_%s",
                proto == IPPROTO_TCP ? "tcp" : "udp");
  auto expectNamed = [&](bool condition, const char *suffix) -> void {
    char name[256] = {};
    std::snprintf(name, sizeof(name), "%s_%s", label, suffix);
    suite.expect(condition, name);
  };

  String fixturePath = {};
  fixturePath.assign(PRODIGY_TEST_BINARY_DIR);
  fixturePath.append("/test-fixtures/overlay_relay_reencap_fixture.ebpf.o"_ctv);
  BPFProgram relay = {};
  expectNamed(relay.load(fixturePath, "relay_reencap"_ctv), "loads_fixture");
  if (relay.prog_fd < 0)
  {
    return;
  }

  const uint8_t senderPublic[16] = {0x26, 0x02, 0xfa, 0xc0, 0, 0, 0, 0x12, 0xab, 0x34, 0xcd, 0, 0, 0, 0, 0x0a};
  const uint8_t routable[16] = {0x26, 0x02, 0xfa, 0xc0, 0, 0, 0, 0x12, 0xab, 0x34, 0xcd, 0, 0, 0, 0, 0x03};
  std::vector<uint8_t> frame = makeIPv6L4EthernetFrame(senderPublic, routable, proto, 49'152, 19'090, 64);
  std::vector<uint8_t> output(frame.size() + 256);
  LIBBPF_OPTS(bpf_test_run_opts, opts,
              .data_in = frame.data(), .data_out = output.data(),
              .data_size_in = static_cast<__u32>(frame.size()),
              .data_size_out = static_cast<__u32>(output.size()), .repeat = 1, );
  expectNamed(bpf_prog_test_run_opts(relay.prog_fd, &opts) == 0, "test_run_succeeds");
  // 1 relayed; 10 sibling encapsulation, 11 owner decapsulation, 12 owner relay refused.
  expectNamed(opts.retval == 12, "refuses_the_relay_after_decapsulation");
  if (opts.retval != 12)
  {
    std::fprintf(stderr, "%s stage=%u\n", label, opts.retval);
  }
}

static uint64_t sumPerCPUCounter(BPFProgram& program, StringType auto&& mapName, bool& found)
{
  uint64_t total = 0;
  found = false;
  const int cpus = libbpf_num_possible_cpus();
  if (cpus <= 0)
  {
    return 0;
  }
  std::vector<uint64_t> values(size_t(cpus), 0);
  uint32_t zero = 0;
  program.openMap(mapName, [&](int mapFD) -> void {
    found = mapFD >= 0 && bpf_map_lookup_elem(mapFD, &zero, values.data()) == 0;
  });
  for (uint64_t value : values)
  {
    total += value;
  }
  return total;
}

// A sibling's host routing carries a packet for a single-machine host prefix
// in plain IPv6-in-IPv6 to the prefix owner. The owner decapsulates it only
// for a declared endpoint. A wormhole served by another machine is never
// relayed from there: the decapsulated skb keeps the sibling's tunnel state,
// so the owner drops it and counts it. Senders resolve the portal themselves.
// The same flow reaching the owner plain, as public ingress does, still goes
// on once, as GRE with the provenance header, straight to the serving machine.
static void exerciseHostedIngressOwnerRefusesTunnelledWormholeRelay(TestSuite& suite, uint8_t proto)
{
  char label[128] = {};
  std::snprintf(label, sizeof(label), "switchboard_hosted_ingress_owner_refuses_tunnelled_relay_%s",
                proto == IPPROTO_TCP ? "tcp" : "udp");
  auto expectNamed = [&](bool condition, const char *suffix) -> void {
    char name[256] = {};
    std::snprintf(name, sizeof(name), "%s_%s", label, suffix);
    suite.expect(condition, name);
  };

  String hostPath = {};
  hostPath.assign(PRODIGY_TEST_BINARY_DIR);
  hostPath.append("/host.ingress.router.ebpf.o"_ctv);
  BPFProgram owner = {};
  expectNamed(owner.load(hostPath, "host_ingress"_ctv), "loads_owner_host_ingress");
  if (owner.prog_fd < 0)
  {
    return;
  }

  const uint8_t ownerMachine[4] = {0x01, 0x07, 0x7c, 0x1d};
  const uint8_t server[5] = {0x01, 0x16, 0x25, 0x5b, 0x4e};
  local_container_subnet6 ownerSubnet = {};
  ownerSubnet.dpfx = ownerMachine[0];
  std::memcpy(ownerSubnet.mpfx, ownerMachine + 1, sizeof(ownerSubnet.mpfx));
  owner.setArrayElement("lc_subnet"_ctv, 0, ownerSubnet);

  uint8_t senderUnderlay[16] = {};
  uint8_t ownerUnderlay[16] = {};
  uint8_t serverUnderlay[16] = {};
  uint8_t routable[16] = {};
  uint8_t senderPublic[16] = {};
  parseIPv6Bytes("fd00:10::4", senderUnderlay);
  parseIPv6Bytes("fd00:10::c", ownerUnderlay);
  parseIPv6Bytes("fd00:10::1", serverUnderlay);
  parseIPv6Bytes("2602:fac0:0:12ab:34cd::3", routable);
  parseIPv6Bytes("2602:fac0:0:12ab:34cd::b", senderPublic);

  switchboard_overlay_machine_route toServer = {};
  toServer.family = SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6;
  toServer.use_gateway_mac = SWITCHBOARD_OVERLAY_ROUTE_ACTION_GATEWAY_MAC;
  std::memcpy(toServer.source6, ownerUnderlay, sizeof(toServer.source6));
  std::memcpy(toServer.next_hop6, serverUnderlay, sizeof(toServer.next_hop6));
  const uint32_t serverIdentity = switchboardMakeOverlayMachineIdentity(server[0],
      (uint32_t(server[1]) << 16) | (uint32_t(server[2]) << 8) | uint32_t(server[3]));
  expectNamed(updateProgramMapElement(owner, "ovl_mach_full"_ctv, switchboardMakeOverlayMachineRouteKey(serverIdentity), toServer) &&
                  installOverlayIngressPeerIPv6(owner, senderUnderlay, ownerUnderlay),
              "installs_sibling_peer_and_server_route");

  portal_definition portal = {};
  std::memcpy(portal.addr6, routable, sizeof(portal.addr6));
  portal.port = htons(443);
  portal.proto = proto;
  portal_meta meta = {};
  meta.slot = proto == IPPROTO_TCP ? 65u : 64u;
  switchboard_wormhole_target_key target = {};
  target.slot = meta.slot;
  std::memcpy(target.container, server, sizeof(target.container));
  __be16 targetPort = htons(8443);
  expectNamed(updateProgramMapElement(owner, "ext_portals"_ctv, portal, meta) &&
                  installSingleContainerPortalRing(owner, meta.slot, server) &&
                  updateProgramMapElement(owner, "wh_targets"_ctv, target, targetPort),
              "installs_owner_portal_selection");

  auto overlay = [&](const std::vector<uint8_t>& inner) -> std::vector<uint8_t> {
    std::vector<uint8_t> frame(inner.size() + sizeof(struct ipv6hdr));
    std::memcpy(frame.data(), inner.data(), sizeof(struct ethhdr));
    std::memcpy(frame.data() + sizeof(struct ethhdr) + sizeof(struct ipv6hdr),
                inner.data() + sizeof(struct ethhdr), inner.size() - sizeof(struct ethhdr));
    struct ipv6hdr *outer = reinterpret_cast<struct ipv6hdr *>(frame.data() + sizeof(struct ethhdr));
    std::memset(outer, 0, sizeof(*outer));
    outer->version = 6;
    outer->nexthdr = IPPROTO_IPV6;
    outer->hop_limit = 64;
    outer->payload_len = htons(uint16_t(inner.size() - sizeof(struct ethhdr)));
    std::memcpy(outer->saddr.s6_addr, senderUnderlay, 16);
    std::memcpy(outer->daddr.s6_addr, ownerUnderlay, 16);
    return frame;
  };
  auto run = [&](const std::vector<uint8_t>& frame, std::vector<uint8_t>& output) -> uint32_t {
    output.resize(frame.size() + 128u);
    struct __sk_buff context = {};
    context.ifindex = 1;
    context.ingress_ifindex = 1;
    LIBBPF_OPTS(bpf_test_run_opts, opts,
                .data_in = frame.data(), .data_out = output.data(),
                .data_size_in = static_cast<__u32>(frame.size()),
                .data_size_out = static_cast<__u32>(output.size()),
                .ctx_in = &context, .ctx_size_in = sizeof(context), .repeat = 1, );
    if (bpf_prog_test_run_opts(owner.prog_fd, &opts) != 0)
    {
      return UINT32_MAX;
    }
    output.resize(opts.data_size_out);
    return opts.retval;
  };

  std::vector<uint8_t> output = {};
  bool counted = false;
  const uint64_t droppedBefore = sumPerCPUCounter(owner, "ovl_relay_drop"_ctv, counted);
  const std::vector<uint8_t> publicPacket = makeIPv6L4EthernetFrame(senderPublic, routable, proto, 49'152, 443);
  expectNamed(run(overlay(publicPacket), output) == TC_ACT_SHOT, "owner_drops_decapsulated_packet_for_remote_wormhole");
  const uint64_t droppedAfter = sumPerCPUCounter(owner, "ovl_relay_drop"_ctv, counted);
  expectNamed(counted && droppedAfter == droppedBefore + 1, "owner_counts_the_refused_relay");

  // Public ingress that reaches the owner plain keeps exactly one
  // encapsulation, from the owner straight to the serving machine.
  expectNamed(run(publicPacket, output) == TC_ACT_REDIRECT, "owner_forwards_plain_portal_flow");
  const size_t provenanceOffset = sizeof(struct ethhdr) + sizeof(struct ipv6hdr);
  const size_t innerOffset = provenanceOffset + sizeof(struct switchboard_wormhole_overlay_header);
  const struct ipv6hdr *outer = output.size() >= innerOffset + sizeof(struct ipv6hdr)
                                    ? reinterpret_cast<const struct ipv6hdr *>(output.data() + sizeof(struct ethhdr))
                                    : nullptr;
  const struct switchboard_wormhole_overlay_header *provenance =
      outer != nullptr ? reinterpret_cast<const struct switchboard_wormhole_overlay_header *>(output.data() + provenanceOffset)
                       : nullptr;
  expectNamed(outer != nullptr && output.size() == publicPacket.size() + sizeof(struct ipv6hdr) +
                                                       sizeof(struct switchboard_wormhole_overlay_header) &&
                  outer->nexthdr == IPPROTO_GRE &&
                  std::memcmp(outer->saddr.s6_addr, ownerUnderlay, 16) == 0 &&
                  std::memcmp(outer->daddr.s6_addr, serverUnderlay, 16) == 0,
              "plain_portal_flow_leaves_once_as_gre_to_serving_machine");
  expectNamed(provenance != nullptr && switchboardWormholeOverlayHeaderValid(provenance) &&
                  std::memcmp(provenance->container, server, sizeof(server)) == 0 &&
                  std::memcmp(output.data() + innerOffset, publicPacket.data() + sizeof(struct ethhdr),
                              publicPacket.size() - sizeof(struct ethhdr)) == 0,
              "plain_portal_flow_carries_server_provenance_and_unchanged_packet");
  expectNamed(sumPerCPUCounter(owner, "ovl_relay_drop"_ctv, counted) == droppedAfter, "plain_portal_flow_is_not_counted");

  // Public-to-public transit to no declared endpoint stays refused for both
  // transports: the owner never hands it to its host stack.
  std::vector<uint8_t> undeclared = overlay(makeIPv6L4EthernetFrame(senderPublic, routable, proto, 49'152, 179));
  expectNamed(run(undeclared, output) == TC_ACT_SHOT, "owner_refuses_undeclared_public_transit");

  // A machine that is not the prefix owner, such as the one a delegated public
  // relay's site router hands the slice to, receives public traffic plain. It
  // resolves the portal itself and sends the packet once, straight to the
  // serving machine; only a destination without a portal takes the hosted-
  // ingress route to the owner.
  const uint8_t otherOwner[4] = {0x01, 0x07, 0x7c, 0x2e};
  uint8_t otherOwnerUnderlay[16] = {};
  parseIPv6Bytes("fd00:10::e", otherOwnerUnderlay);
  switchboard_overlay_machine_route toOtherOwner = toServer;
  std::memcpy(toOtherOwner.next_hop6, otherOwnerUnderlay, sizeof(toOtherOwner.next_hop6));
  const uint32_t otherOwnerIdentity = switchboardMakeOverlayMachineIdentity(otherOwner[0],
      (uint32_t(otherOwner[1]) << 16) | (uint32_t(otherOwner[2]) << 8) | uint32_t(otherOwner[3]));
  switchboard_overlay_prefix6_key hostedKey = {};
  hostedKey.prefixlen = 128;
  std::memcpy(hostedKey.addr, routable, sizeof(hostedKey.addr));
  switchboard_overlay_hosted_ingress_route6 hosted = {};
  hosted.machine_fragment = otherOwnerIdentity;
  expectNamed(updateProgramMapElement(owner, "ovl_mach_full"_ctv, switchboardMakeOverlayMachineRouteKey(otherOwnerIdentity), toOtherOwner) &&
                  updateProgramMapElement(owner, "ovl_host6"_ctv, hostedKey, hosted),
              "installs_hosted_ingress_route_to_another_owner");
  outer = nullptr;
  if (run(publicPacket, output) == TC_ACT_REDIRECT && output.size() >= innerOffset + sizeof(struct ipv6hdr))
  {
    outer = reinterpret_cast<const struct ipv6hdr *>(output.data() + sizeof(struct ethhdr));
  }
  expectNamed(outer != nullptr && outer->nexthdr == IPPROTO_GRE && std::memcmp(outer->daddr.s6_addr, serverUnderlay, 16) == 0,
              "non_owner_sends_plain_public_wormhole_flow_straight_to_server");
  outer = nullptr;
  const std::vector<uint8_t> noPortal = makeIPv6L4EthernetFrame(senderPublic, routable, proto, 49'152, 80);
  if (run(noPortal, output) == TC_ACT_REDIRECT && output.size() == noPortal.size() + sizeof(struct ipv6hdr))
  {
    outer = reinterpret_cast<const struct ipv6hdr *>(output.data() + sizeof(struct ethhdr));
  }
  expectNamed(outer != nullptr && outer->nexthdr == IPPROTO_IPV6 && std::memcmp(outer->daddr.s6_addr, otherOwnerUnderlay, 16) == 0,
              "non_owner_routes_non_portal_destination_to_prefix_owner");

  owner.close();
}

// A machine's own sockets reach a wormhole the way container clients do. Its
// host egress resolves the portal and sends the unchanged packet once, as GRE
// with the serving container's provenance, straight to the serving machine,
// never through the address's prefix owner. A wormhole this machine serves
// is handed to host ingress for local delivery, a portal that cannot be
// resolved drops, and a hosted-ingress destination with no portal keeps its
// route to the prefix owner.
static void exerciseHostEgressEncapsulatesWormholeOnce(TestSuite& suite, uint8_t proto)
{
  char label[128] = {};
  std::snprintf(label, sizeof(label), "switchboard_host_egress_encapsulates_wormhole_once_%s",
                proto == IPPROTO_TCP ? "tcp" : "udp");
  auto expectNamed = [&](bool condition, const char *suffix) -> void {
    char name[256] = {};
    std::snprintf(name, sizeof(name), "%s_%s", label, suffix);
    suite.expect(condition, name);
  };

  String hostPath = {};
  hostPath.assign(PRODIGY_TEST_BINARY_DIR);
  hostPath.append("/host.egress.router.ebpf.o"_ctv);
  BPFProgram sender = {};
  expectNamed(sender.load(hostPath, "host_egress"_ctv), "loads_sender_host_egress");
  if (sender.prog_fd < 0)
  {
    return;
  }

  const uint8_t senderMachine[4] = {0x01, 0x07, 0x7c, 0x04};
  const uint8_t ownerMachine[4] = {0x01, 0x07, 0x7c, 0x1d};
  const uint8_t server[5] = {0x01, 0x16, 0x25, 0x5b, 0x4e};
  const uint8_t localServer[5] = {0x01, 0x07, 0x7c, 0x04, 0x09};
  local_container_subnet6 senderSubnet = {};
  senderSubnet.dpfx = senderMachine[0];
  std::memcpy(senderSubnet.mpfx, senderMachine + 1, sizeof(senderSubnet.mpfx));
  sender.setArrayElement("lc_subnet"_ctv, 0, senderSubnet);

  uint8_t senderUnderlay[16] = {};
  uint8_t ownerUnderlay[16] = {};
  uint8_t serverUnderlay[16] = {};
  uint8_t routable[16] = {};
  uint8_t senderPublic[16] = {};
  parseIPv6Bytes("fd00:10::4", senderUnderlay);
  parseIPv6Bytes("fd00:10::c", ownerUnderlay);
  parseIPv6Bytes("fd00:10::1", serverUnderlay);
  parseIPv6Bytes("2602:fac0:0:12ab:34cd::3", routable);
  parseIPv6Bytes("2602:fac0:0:12ab:34cd::b", senderPublic);

  auto machineRoute = [&](const uint8_t nextHop[16]) -> switchboard_overlay_machine_route {
    switchboard_overlay_machine_route route = {};
    route.family = SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6;
    route.use_gateway_mac = SWITCHBOARD_OVERLAY_ROUTE_ACTION_GATEWAY_MAC;
    std::memcpy(route.source6, senderUnderlay, sizeof(route.source6));
    std::memcpy(route.next_hop6, nextHop, sizeof(route.next_hop6));
    return route;
  };
  const uint32_t serverIdentity = switchboardMakeOverlayMachineIdentity(server[0],
      (uint32_t(server[1]) << 16) | (uint32_t(server[2]) << 8) | uint32_t(server[3]));
  const uint32_t ownerIdentity = switchboardMakeOverlayMachineIdentity(ownerMachine[0],
      (uint32_t(ownerMachine[1]) << 16) | (uint32_t(ownerMachine[2]) << 8) | uint32_t(ownerMachine[3]));
  // The routable's prefix owner is a third machine; hosted ingress names it.
  switchboard_overlay_prefix6_key hostedKey = {};
  hostedKey.prefixlen = 128;
  std::memcpy(hostedKey.addr, routable, sizeof(hostedKey.addr));
  switchboard_overlay_hosted_ingress_route6 hosted = {};
  hosted.machine_fragment = ownerIdentity;
  expectNamed(updateProgramMapElement(sender, "ovl_mach_full"_ctv, switchboardMakeOverlayMachineRouteKey(serverIdentity), machineRoute(serverUnderlay)) &&
                  updateProgramMapElement(sender, "ovl_mach_full"_ctv, switchboardMakeOverlayMachineRouteKey(ownerIdentity), machineRoute(ownerUnderlay)) &&
                  updateProgramMapElement(sender, "ovl_host6"_ctv, hostedKey, hosted),
              "installs_machine_routes_and_hosted_ingress_owner");

  auto installPortal = [&](uint16_t port, uint32_t slot, const uint8_t container[5]) -> bool {
    portal_definition portal = {};
    std::memcpy(portal.addr6, routable, sizeof(portal.addr6));
    portal.port = htons(port);
    portal.proto = proto;
    portal_meta meta = {};
    meta.slot = slot;
    switchboard_wormhole_target_key target = {};
    target.slot = slot;
    std::memcpy(target.container, container, sizeof(target.container));
    __be16 targetPort = htons(8443);
    return updateProgramMapElement(sender, "ext_portals"_ctv, portal, meta) &&
           (container == nullptr || (installSingleContainerPortalRing(sender, slot, container) &&
                                     updateProgramMapElement(sender, "wh_targets"_ctv, target, targetPort)));
  };
  expectNamed(installPortal(443, 70u, server) && installPortal(444, 71u, localServer),
              "installs_remote_and_local_portals");
  {
    // A portal whose ring has no member: nothing can be selected.
    portal_definition empty = {};
    std::memcpy(empty.addr6, routable, sizeof(empty.addr6));
    empty.port = htons(445);
    empty.proto = proto;
    portal_meta emptyMeta = {};
    emptyMeta.slot = 72u;
    expectNamed(updateProgramMapElement(sender, "ext_portals"_ctv, empty, emptyMeta), "installs_unresolvable_portal");
  }

  auto run = [&](const std::vector<uint8_t>& frame, std::vector<uint8_t>& output) -> uint32_t {
    output.resize(frame.size() + 128u);
    struct __sk_buff context = {};
    context.ifindex = 1;
    LIBBPF_OPTS(bpf_test_run_opts, opts,
                .data_in = frame.data(), .data_out = output.data(),
                .data_size_in = static_cast<__u32>(frame.size()),
                .data_size_out = static_cast<__u32>(output.size()),
                .ctx_in = &context, .ctx_size_in = sizeof(context), .repeat = 1, );
    if (bpf_prog_test_run_opts(sender.prog_fd, &opts) != 0)
    {
      return UINT32_MAX;
    }
    output.resize(opts.data_size_out);
    return opts.retval;
  };

  std::vector<uint8_t> output = {};
  const std::vector<uint8_t> request = makeIPv6L4EthernetFrame(senderPublic, routable, proto, 49'152, 443, 32);
  expectNamed(run(request, output) == TC_ACT_OK, "remote_wormhole_leaves_from_host_egress");
  const size_t provenanceOffset = sizeof(struct ethhdr) + sizeof(struct ipv6hdr);
  const size_t innerOffset = provenanceOffset + sizeof(struct switchboard_wormhole_overlay_header);
  const struct ipv6hdr *outer = output.size() >= innerOffset + sizeof(struct ipv6hdr)
                                    ? reinterpret_cast<const struct ipv6hdr *>(output.data() + sizeof(struct ethhdr))
                                    : nullptr;
  const auto *provenance = outer != nullptr
                               ? reinterpret_cast<const struct switchboard_wormhole_overlay_header *>(output.data() + provenanceOffset)
                               : nullptr;
  expectNamed(outer != nullptr &&
                  output.size() == request.size() + sizeof(struct ipv6hdr) + sizeof(struct switchboard_wormhole_overlay_header) &&
                  outer->nexthdr == IPPROTO_GRE && std::memcmp(outer->saddr.s6_addr, senderUnderlay, 16) == 0 &&
                  std::memcmp(outer->daddr.s6_addr, serverUnderlay, 16) == 0,
              "remote_wormhole_is_encapsulated_once_straight_to_serving_machine");
  expectNamed(provenance != nullptr && switchboardWormholeOverlayHeaderValid(provenance) &&
                  std::memcmp(provenance->container, server, sizeof(server)) == 0,
              "remote_wormhole_carries_serving_container_provenance");
  expectNamed(outer != nullptr && std::memcmp(output.data() + innerOffset, request.data() + sizeof(struct ethhdr),
                                              request.size() - sizeof(struct ethhdr)) == 0,
              "remote_wormhole_keeps_original_packet_unchanged");

  // The host stack sized this packet for its device, not for the envelope. Its
  // sender learns the path MTU from a reply handed to this machine's own stack.
  {
    const size_t transportBytes = proto == IPPROTO_TCP ? sizeof(struct tcphdr) : sizeof(struct udphdr);
    const std::vector<uint8_t> oversized = markRefusableFrame(makeIPv6L4EthernetFrame(
        senderPublic, routable, proto, 49'152, 443, 1500u - sizeof(struct ipv6hdr) - transportBytes));
    const uint64_t refusedBefore = perCPUCounterAt(sender, "sb_mtu_drop"_ctv, 0);
    const uint64_t answeredBefore = perCPUCounterAt(sender, "sb_mtu_drop"_ctv, 1);
    const uint32_t action = run(oversized, output);
    expectNamed(action == TC_ACT_REDIRECT && tooBigAnswers(output.data(), output.size(), oversized, WORMHOLE_PUBLIC_INGRESS_L3_MTU, true),
                "oversized_host_packet_is_answered_with_packet_too_big");
    expectNamed(perCPUCounterAt(sender, "sb_mtu_drop"_ctv, 0) == refusedBefore + 1u &&
                    perCPUCounterAt(sender, "sb_mtu_drop"_ctv, 1) == answeredBefore + 1u,
                "oversized_host_packet_is_counted");

    // A flood of refusals from one CPU is answered at the reply rate limit:
    // at most the burst plus what the bucket refilled while the flood ran,
    // and every other refusal is dropped and counted as suppressed.
    cpu_set_t previousAffinity = {};
    cpu_set_t pinned = {};
    CPU_ZERO(&pinned);
    const bool hadAffinity = sched_getaffinity(0, sizeof(previousAffinity), &previousAffinity) == 0;
    int pinnedCPU = -1;
    for (int cpu = 0; hadAffinity && cpu < CPU_SETSIZE && pinnedCPU < 0; ++cpu)
    {
      if (CPU_ISSET(cpu, &previousAffinity)) pinnedCPU = cpu;
    }
    if (pinnedCPU >= 0) CPU_SET(pinnedCPU, &pinned);
    const bool isPinned = pinnedCPU >= 0 && sched_setaffinity(0, sizeof(pinned), &pinned) == 0;
    const uint64_t floodAnsweredBefore = perCPUCounterAt(sender, "sb_mtu_drop"_ctv, 1);
    const uint64_t floodSuppressedBefore = perCPUCounterAt(sender, "sb_mtu_drop"_ctv, 2);
    constexpr uint32_t flood = 400;
    uint32_t redirected = 0, shot = 0;
    const auto floodStart = std::chrono::steady_clock::now();
    for (uint32_t index = 0; index < flood; ++index)
    {
      const uint32_t verdict = run(oversized, output);
      redirected += verdict == TC_ACT_REDIRECT ? 1u : 0u;
      shot += verdict == TC_ACT_SHOT ? 1u : 0u;
    }
    const uint64_t floodMilliseconds = uint64_t(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - floodStart).count());
    if (hadAffinity) (void)sched_setaffinity(0, sizeof(previousAffinity), &previousAffinity);
    const uint64_t floodAnswered = perCPUCounterAt(sender, "sb_mtu_drop"_ctv, 1) - floodAnsweredBefore;
    const uint64_t floodSuppressed = perCPUCounterAt(sender, "sb_mtu_drop"_ctv, 2) - floodSuppressedBefore;
    std::fprintf(stderr, "%s: flood=%u answered=%llu suppressed=%llu elapsedMs=%llu\n", label, flood,
                 (unsigned long long)floodAnswered, (unsigned long long)floodSuppressed, (unsigned long long)floodMilliseconds);
    expectNamed(isPinned && floodAnswered == redirected && floodSuppressed == shot && redirected + shot == flood &&
                    floodSuppressed > 0 && floodAnswered <= 32u + floodMilliseconds + 1u,
                "oversized_host_packet_flood_is_answered_at_the_reply_rate_limit");
  }

  expectNamed(run(makeIPv6L4EthernetFrame(senderPublic, routable, proto, 49'152, 444, 32), output) == TC_ACT_REDIRECT,
              "local_wormhole_is_handed_to_host_ingress");
  expectNamed(run(makeIPv6L4EthernetFrame(senderPublic, routable, proto, 49'152, 445, 32), output) == TC_ACT_SHOT,
              "unresolvable_portal_drops");

  // No portal: the hosted-ingress route still carries it to the prefix owner.
  const std::vector<uint8_t> plain = makeIPv6L4EthernetFrame(senderPublic, routable, proto, 49'152, 80, 32);
  const struct ipv6hdr *hostedOuter = nullptr;
  if (run(plain, output) == TC_ACT_OK && output.size() == plain.size() + sizeof(struct ipv6hdr))
  {
    hostedOuter = reinterpret_cast<const struct ipv6hdr *>(output.data() + sizeof(struct ethhdr));
  }
  expectNamed(hostedOuter != nullptr && hostedOuter->nexthdr == IPPROTO_IPV6 &&
                  std::memcmp(hostedOuter->daddr.s6_addr, ownerUnderlay, 16) == 0,
              "non_portal_destination_keeps_hosted_ingress_route_to_owner");

  sender.close();
}

// The kernel's tunnel state for one skb, as overlay_relay_reencap_fixture's
// relay_gso_obs reads it (struct relay_gso_observation there).
struct RelayTunnelState
{
  uint32_t encapsulation;
  uint32_t gsoType;
  int32_t macToNetwork;
  int32_t networkToTransport;
  int32_t transportToInnerMac;
  int32_t innerMacToInnerNetwork;
};
struct RelayGSOObservation
{
  uint32_t superPackets;
  uint32_t gsoSize;
  uint32_t len;
  RelayTunnelState state;
};
// include/linux/skbuff.h
static constexpr uint32_t relaySKBGSOTCPv6 = 1u << 4;
static constexpr uint32_t relaySKBGSOGRE = 1u << 6;
static constexpr uint32_t relaySKBGSOTunnelMask = (1u << 6) | (1u << 7) | (1u << 8) | (1u << 9) | (1u << 10) | (1u << 11);

// Packets the kernel refuses to segment are counted as transmit drops.
static uint64_t linkTxDropped(const char *name)
{
  uint64_t dropped = UINT64_MAX;
  struct ifaddrs *links = nullptr;
  if (getifaddrs(&links) != 0)
  {
    return UINT64_MAX;
  }
  for (struct ifaddrs *link = links; link != nullptr; link = link->ifa_next)
  {
    if (link->ifa_addr != nullptr && link->ifa_addr->sa_family == AF_PACKET && link->ifa_data != nullptr &&
        std::strcmp(link->ifa_name, name) == 0)
    {
      dropped = static_cast<const struct rtnl_link_stats *>(link->ifa_data)->tx_dropped;
    }
  }
  freeifaddrs(links);
  return dropped;
}

// What arrived as wormhole GRE segments on a capture link.
struct WormholeSegmentCapture
{
  uint32_t dataSegments = 0;
  uint32_t foreignFrames = 0;
  bool allTunnels = true;
  bool allChecksums = true;
  bool allFit = true;
  bool everyByte = false;
};

static WormholeSegmentCapture captureWormholeSegments(int capture,
                                                      const uint8_t outerSource[16],
                                                      const uint8_t outerDestination[16],
                                                      const uint8_t server[5],
                                                      const uint8_t innerSource[16],
                                                      const uint8_t innerDestination[16],
                                                      uint32_t firstSeq,
                                                      uint32_t segmentCount,
                                                      uint16_t segmentPayload,
                                                      uint8_t (*payloadByte)(uint32_t))
{
  WormholeSegmentCapture result = {};
  std::vector<uint8_t> received(uint64_t(segmentCount) * segmentPayload, 0);
  // Byte coverage, not segment slots: a stack may cut the stream at a size
  // other than segmentPayload (its own MSS, TCP options).
  std::vector<bool> filled(received.size(), false);
  std::vector<uint8_t> buffer(65'536);
  for (;;)
  {
    struct pollfd ready = {.fd = capture, .events = POLLIN, .revents = 0};
    if (poll(&ready, 1, 500) <= 0)
    {
      break;
    }
    struct sockaddr_ll from = {};
    socklen_t fromLength = sizeof(from);
    ssize_t bytes = recvfrom(capture, buffer.data(), buffer.size(), 0, reinterpret_cast<struct sockaddr *>(&from), &fromLength);
    if (bytes <= 0 || from.sll_pkttype == PACKET_OUTGOING)
    {
      continue;
    }
    const struct ethhdr *eth = reinterpret_cast<const struct ethhdr *>(buffer.data());
    const struct ipv6hdr *outer = reinterpret_cast<const struct ipv6hdr *>(eth + 1);
    const auto *provenance = reinterpret_cast<const struct switchboard_wormhole_overlay_header *>(outer + 1);
    const struct ipv6hdr *inner = reinterpret_cast<const struct ipv6hdr *>(provenance + 1);
    const struct tcphdr *tcp = reinterpret_cast<const struct tcphdr *>(inner + 1);
    const size_t headerBytes = sizeof(*eth) + sizeof(*outer) + sizeof(*provenance) + sizeof(*inner) + sizeof(*tcp);
    if (size_t(bytes) < headerBytes || eth->h_proto != htons(ETH_P_IPV6) || outer->nexthdr != IPPROTO_GRE)
    {
      result.foreignFrames += 1;
      continue;
    }
    if (std::memcmp(outer->saddr.s6_addr, outerSource, 16) != 0 || std::memcmp(outer->daddr.s6_addr, outerDestination, 16) != 0 ||
        switchboardWormholeOverlayHeaderValid(provenance) == false ||
        std::memcmp(provenance->container, server, 5) != 0 || inner->nexthdr != IPPROTO_TCP ||
        std::memcmp(inner->saddr.s6_addr, innerSource, 16) != 0 || std::memcmp(inner->daddr.s6_addr, innerDestination, 16) != 0 ||
        ntohs(outer->payload_len) != size_t(bytes) - sizeof(*eth) - sizeof(*outer) ||
        ntohs(inner->payload_len) != size_t(bytes) - sizeof(*eth) - sizeof(*outer) - sizeof(*provenance) - sizeof(*inner))
    {
      result.allTunnels = false;
      continue;
    }
    const size_t l4Bytes = ntohs(inner->payload_len);
    const size_t payloadBytes = l4Bytes - size_t(tcp->doff) * 4u;
    if (payloadBytes == 0)
    {
      continue;
    }
    result.dataSegments += 1;
    result.allFit = result.allFit && sizeof(*inner) + l4Bytes <= WORMHOLE_PUBLIC_INGRESS_L3_MTU;
    std::vector<uint8_t> l4(reinterpret_cast<const uint8_t *>(tcp), reinterpret_cast<const uint8_t *>(tcp) + l4Bytes);
    const uint16_t carried = reinterpret_cast<struct tcphdr *>(l4.data())->check;
    reinterpret_cast<struct tcphdr *>(l4.data())->check = 0;
    result.allChecksums = result.allChecksums &&
                          carried == htons(checksumIPv6Transport(inner->saddr.s6_addr, inner->daddr.s6_addr, IPPROTO_TCP, l4.data(), l4Bytes));
    const uint32_t offset = ntohl(tcp->seq) - firstSeq;
    if (uint64_t(offset) + payloadBytes > received.size())
    {
      result.allTunnels = false;
      continue;
    }
    std::memcpy(received.data() + offset, reinterpret_cast<const uint8_t *>(tcp) + size_t(tcp->doff) * 4u, payloadBytes);
    std::fill(filled.begin() + offset, filled.begin() + offset + payloadBytes, true);
  }

  result.everyByte = true;
  for (uint32_t offset = 0; offset < received.size(); ++offset)
  {
    result.everyByte = result.everyByte && received[offset] == payloadByte(offset);
  }
  for (bool segment : filled)
  {
    result.everyByte = result.everyByte && segment;
  }
  if (result.everyByte == false)
  {
    size_t firstMissing = 0, missing = 0, firstWrong = received.size();
    for (size_t offset = 0; offset < received.size(); ++offset)
    {
      if (filled[offset] == false && missing++ == 0) firstMissing = offset;
      if (filled[offset] && received[offset] != payloadByte(uint32_t(offset)) && firstWrong == received.size()) firstWrong = offset;
    }
    std::fprintf(stderr, "wormhole capture: expected=%zu missing=%zu firstMissing=%zu firstWrong=%zu\n", received.size(), missing,
                 firstMissing, firstWrong);
  }
  return result;
}

static uint8_t relayPayloadByte(uint32_t offset)
{
  return uint8_t((offset * 131u) ^ (offset >> 8));
}

// Public TCP reaches a prefix owner as a run of wire packets that GRO on the
// owner's link merges into one super-packet before host ingress sees it. When
// they arrive plain (public ingress), the owner resolves the portal and sends
// the whole super-packet once, as a GRE wormhole tunnel, to the serving
// machine; the kernel's software segmenter then cuts it from the GSO type and
// inner offsets that single encapsulation recorded, and every segment arrives
// byte-exact. When they arrive tunnelled from a sibling (IPv6-in-IPv6 hosted
// ingress), the owner decapsulates the super-packet and must not relay it: the
// skb keeps the sibling's tunnel state below Linux 7.3, so a relay would hand
// the segmenter TCPv6 over IPXIP6 with GRE inner offsets. It is dropped and
// counted instead, and nothing reaches segmentation. The production host
// ingress program runs on pwhrly1, whose GRO merges the burst; the relayed
// output leaves pwhrly1 through a single-segment GSO budget with transmit
// checksumming off, so the kernel segments and checksums it in software.
static void exerciseOwnerRelayGROSuperPacket(TestSuite& suite, bool tunnelled)
{
  const char *isolated = std::getenv("PRODIGY_SWITCHBOARD_WHITEHOLE_UNIT_ISOLATED");
  if (isolated == nullptr || std::strcmp(isolated, "1") != 0)
  {
    std::printf("SKIP: owner relay GRO segmentation needs the isolated whitehole wrapper\n");
    return;
  }
  char label[128] = {};
  std::snprintf(label, sizeof(label), "switchboard_owner_relay_gro_%s", tunnelled ? "tunnelled_refused" : "plain_once");
  auto expectNamed = [&](bool condition, const char *suffix) -> void {
    char name[256] = {};
    std::snprintf(name, sizeof(name), "%s_%s", label, suffix);
    suite.expect(condition, name);
  };

  const unsigned senderIfindex = if_nametoindex("pwhrly0");
  const unsigned ownerIfindex = if_nametoindex("pwhrly1");
  if (!suite.require(senderIfindex != 0 && ownerIfindex != 0, "switchboard_owner_relay_gro_links_exist"))
  {
    return;
  }

  String hostPath = {};
  hostPath.assign(PRODIGY_TEST_BINARY_DIR);
  hostPath.append("/host.ingress.router.ebpf.o"_ctv);
  BPFProgram owner = {};
  String fixturePath = {};
  fixturePath.assign(PRODIGY_TEST_BINARY_DIR);
  fixturePath.append("/test-fixtures/overlay_relay_reencap_fixture.ebpf.o"_ctv);
  BPFProgram observer = {};
  BPFProgram arrival = {};
  if (!suite.require(owner.load(hostPath, "host_ingress"_ctv) && owner.prog_fd >= 0 &&
                         observer.load(fixturePath, "relay_gso_obs"_ctv) && observer.prog_fd >= 0 &&
                         arrival.load(fixturePath, "relay_gso_obs"_ctv) && arrival.prog_fd >= 0,
                     "switchboard_owner_relay_gro_loads_programs"))
  {
    return;
  }

  const uint8_t ownerMachine[4] = {0x01, 0x07, 0x7c, 0x1d};
  const uint8_t server[5] = {0x01, 0x16, 0x25, 0x5b, 0x4e};
  local_container_subnet6 ownerSubnet = {};
  ownerSubnet.dpfx = ownerMachine[0];
  std::memcpy(ownerSubnet.mpfx, ownerMachine + 1, sizeof(ownerSubnet.mpfx));
  owner.setArrayElement("lc_subnet"_ctv, 0, ownerSubnet);

  uint8_t senderUnderlay[16] = {};
  uint8_t ownerUnderlay[16] = {};
  uint8_t serverUnderlay[16] = {};
  uint8_t routable[16] = {};
  uint8_t senderPublic[16] = {};
  parseIPv6Bytes("fd00:10::4", senderUnderlay);
  parseIPv6Bytes("fd00:10::c", ownerUnderlay);
  parseIPv6Bytes("fd00:10::1", serverUnderlay);
  parseIPv6Bytes("2602:fac0:0:12ab:34cd::3", routable);
  parseIPv6Bytes("2602:fac0:0:12ab:34cd::b", senderPublic);

  switchboard_overlay_machine_route toServer = {};
  toServer.family = SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6;
  toServer.use_gateway_mac = SWITCHBOARD_OVERLAY_ROUTE_ACTION_GATEWAY_MAC;
  std::memcpy(toServer.source6, ownerUnderlay, sizeof(toServer.source6));
  std::memcpy(toServer.next_hop6, serverUnderlay, sizeof(toServer.next_hop6));
  const uint32_t serverIdentity = switchboardMakeOverlayMachineIdentity(server[0],
      (uint32_t(server[1]) << 16) | (uint32_t(server[2]) << 8) | uint32_t(server[3]));
  portal_definition portal = {};
  std::memcpy(portal.addr6, routable, sizeof(portal.addr6));
  portal.port = htons(443);
  portal.proto = IPPROTO_TCP;
  portal_meta meta = {};
  meta.slot = 66u;
  switchboard_wormhole_target_key target = {};
  target.slot = meta.slot;
  std::memcpy(target.container, server, sizeof(target.container));
  __be16 targetPort = htons(8443);
  if (!suite.require(updateProgramMapElement(owner, "ovl_mach_full"_ctv, switchboardMakeOverlayMachineRouteKey(serverIdentity), toServer) &&
                         installOverlayIngressPeerIPv6(owner, senderUnderlay, ownerUnderlay) &&
                         updateProgramMapElement(owner, "ext_portals"_ctv, portal, meta) &&
                         installSingleContainerPortalRing(owner, meta.slot, server) &&
                         updateProgramMapElement(owner, "wh_targets"_ctv, target, targetPort),
                     "switchboard_owner_relay_gro_installs_owner_portal"))
  {
    return;
  }

  // A second observer ahead of host_ingress records what GRO handed the owner.
  LIBBPF_OPTS(bpf_prog_attach_opts, beforeOwner, .flags = BPF_F_BEFORE);
  if (!suite.require(bpf_prog_attach_opts(owner.prog_fd, int(ownerIfindex), BPF_TCX_INGRESS, nullptr) == 0 &&
                         bpf_prog_attach_opts(arrival.prog_fd, int(ownerIfindex), BPF_TCX_INGRESS, &beforeOwner) == 0 &&
                         bpf_prog_attach_opts(observer.prog_fd, int(ownerIfindex), BPF_TCX_EGRESS, nullptr) == 0,
                     "switchboard_owner_relay_gro_attaches_tcx"))
  {
    (void)bpf_prog_detach_opts(owner.prog_fd, int(ownerIfindex), BPF_TCX_INGRESS, nullptr);
    (void)bpf_prog_detach_opts(arrival.prog_fd, int(ownerIfindex), BPF_TCX_INGRESS, nullptr);
    return;
  }

  const uint64_t txDroppedBefore = linkTxDropped("pwhrly1");
  bool counted = false;
  const uint64_t refusedBefore = sumPerCPUCounter(owner, "ovl_relay_drop"_ctv, counted);

  int sender = socket(AF_PACKET, SOCK_RAW, 0);
  int capture = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
  struct sockaddr_ll senderAddress = {};
  senderAddress.sll_family = AF_PACKET;
  senderAddress.sll_ifindex = int(senderIfindex);
  senderAddress.sll_protocol = htons(ETH_P_ALL);
  bool sockets = sender >= 0 && capture >= 0 &&
                 bind(capture, reinterpret_cast<struct sockaddr *>(&senderAddress), sizeof(senderAddress)) == 0;
  uint8_t ownerMAC[ETH_ALEN] = {};
  struct ifreq request = {};
  std::snprintf(request.ifr_name, sizeof(request.ifr_name), "%s", "pwhrly1");
  sockets = sockets && ioctl(capture, SIOCGIFHWADDR, &request) == 0;
  std::memcpy(ownerMAC, request.ifr_hwaddr.sa_data, sizeof(ownerMAC));

  // 40 + 20 + 1388 = 1448: every inner packet exactly fills the public budget.
  const uint32_t segmentCount = 16;
  const uint16_t segmentPayload = 1'388;
  const uint32_t firstSeq = tunnelled ? 7'000 : 9'000;

  if (suite.require(sockets, "switchboard_owner_relay_gro_opens_packet_sockets"))
  {
    // Send the burst back to back so GRO holds and merges it; pwhrly1's flush
    // timeout keeps the merge open across NAPI polls.
    const size_t outerBytes = tunnelled ? sizeof(struct ipv6hdr) : 0;
    for (uint32_t index = 0; index < segmentCount; ++index)
    {
      const size_t innerBytes = sizeof(struct ipv6hdr) + sizeof(struct tcphdr) + segmentPayload;
      std::vector<uint8_t> frame(sizeof(struct ethhdr) + outerBytes + innerBytes, 0);
      struct ethhdr *eth = reinterpret_cast<struct ethhdr *>(frame.data());
      std::memcpy(eth->h_dest, ownerMAC, sizeof(ownerMAC));
      eth->h_source[0] = 0x02;
      eth->h_source[5] = 0x04;
      eth->h_proto = htons(ETH_P_IPV6);
      if (tunnelled)
      {
        struct ipv6hdr *outer = reinterpret_cast<struct ipv6hdr *>(eth + 1);
        outer->version = 6;
        outer->nexthdr = IPPROTO_IPV6;
        outer->hop_limit = 64;
        outer->payload_len = htons(uint16_t(innerBytes));
        std::memcpy(outer->saddr.s6_addr, senderUnderlay, 16);
        std::memcpy(outer->daddr.s6_addr, ownerUnderlay, 16);
      }
      struct ipv6hdr *inner = reinterpret_cast<struct ipv6hdr *>(frame.data() + sizeof(struct ethhdr) + outerBytes);
      inner->version = 6;
      inner->nexthdr = IPPROTO_TCP;
      inner->hop_limit = 64;
      inner->payload_len = htons(uint16_t(sizeof(struct tcphdr) + segmentPayload));
      std::memcpy(inner->saddr.s6_addr, senderPublic, 16);
      std::memcpy(inner->daddr.s6_addr, routable, 16);
      struct tcphdr *tcp = reinterpret_cast<struct tcphdr *>(inner + 1);
      tcp->source = htons(tunnelled ? 49'400 : 49'401);
      tcp->dest = htons(443);
      tcp->seq = htonl(firstSeq + index * segmentPayload);
      tcp->ack_seq = htonl(1);
      tcp->doff = 5;
      tcp->ack = 1;
      tcp->window = htons(1'024);
      uint8_t *payload = reinterpret_cast<uint8_t *>(tcp + 1);
      for (uint32_t byte = 0; byte < segmentPayload; ++byte)
      {
        payload[byte] = relayPayloadByte(index * segmentPayload + byte);
      }
      tcp->check = htons(checksumIPv6Transport(inner->saddr.s6_addr, inner->daddr.s6_addr, IPPROTO_TCP, tcp, sizeof(*tcp) + segmentPayload));
      if (sendto(sender, frame.data(), frame.size(), 0, reinterpret_cast<struct sockaddr *>(&senderAddress),
                 sizeof(senderAddress)) != ssize_t(frame.size()))
      {
        sockets = false;
      }
    }
    expectNamed(sockets, "sends_burst");

    const WormholeSegmentCapture seenOnWire = captureWormholeSegments(capture, ownerUnderlay, serverUnderlay, server, senderPublic,
                                                                      routable, firstSeq, segmentCount, segmentPayload,
                                                                      relayPayloadByte);
    RelayGSOObservation seen = {};
    const bool observed = lookupProgramMapElement(observer, "relay_gso_seen"_ctv, uint32_t(0), seen);
    RelayGSOObservation arrived = {};
    (void)lookupProgramMapElement(arrival, "relay_gso_seen"_ctv, uint32_t(0), arrived);
    const uint64_t txDropped = linkTxDropped("pwhrly1") - txDroppedBefore;
    const uint64_t refused = sumPerCPUCounter(owner, "ovl_relay_drop"_ctv, counted) - refusedBefore;
    std::fprintf(stderr,
                 "%s: arrivedSuperPackets=%u arrivedGsoSize=%u dataSegments=%u/%u foreign=%u everyByte=%d txDropped=%llu refused=%llu relayedSuperPackets=%u gsoSize=%u "
                 "len=%u gsoType=%#x encapsulation=%u mac->net=%d net->transport=%d transport->innerMac=%d innerMac->innerNet=%d\n",
                 label, arrived.superPackets, arrived.gsoSize, seenOnWire.dataSegments, segmentCount, seenOnWire.foreignFrames,
                 int(seenOnWire.everyByte), (unsigned long long)txDropped, (unsigned long long)refused, seen.superPackets, seen.gsoSize, seen.len,
                 seen.state.gsoType, seen.state.encapsulation, seen.state.macToNetwork, seen.state.networkToTransport,
                 seen.state.transportToInnerMac, seen.state.innerMacToInnerNetwork);

    expectNamed(txDropped == 0, "drops_nothing_at_segmentation");
    // GRO really merged the burst before host ingress ran.
    expectNamed(arrived.superPackets >= 1 && arrived.gsoSize == segmentPayload, "gro_merges_burst_before_host_ingress");
    if (tunnelled)
    {
      // GRO merged the tunnelled burst; the owner refused it rather than
      // relaying, so nothing left pwhrly1 and nothing was cut.
      expectNamed(counted && refused >= 1, "owner_counts_refused_super_packet");
      expectNamed(observed && seen.superPackets == 0, "owner_relays_no_super_packet");
      expectNamed(seenOnWire.dataSegments == 0 && seenOnWire.foreignFrames == 0, "nothing_leaves_for_the_server");
    }
    else
    {
      // GRO really merged the burst, so the relay handled a super-packet.
      expectNamed(observed && seen.superPackets >= 1 && seen.gsoSize == segmentPayload &&
                      seen.len > sizeof(struct ethhdr) + WORMHOLE_PUBLIC_INGRESS_L3_MTU + sizeof(struct ipv6hdr) +
                                     sizeof(struct switchboard_wormhole_overlay_header),
                  "relays_merged_super_packet");
      // What a TSO NIC and the software segmenter read: a TCPv6-in-GRE tunnel.
      expectNamed((seen.state.gsoType & relaySKBGSOTCPv6) != 0 && (seen.state.gsoType & relaySKBGSOTunnelMask) == relaySKBGSOGRE,
                  "super_packet_gso_type_is_gre_only");
      expectNamed(seen.state.encapsulation == 1 && seen.state.macToNetwork == int32_t(sizeof(struct ethhdr)) &&
                      seen.state.networkToTransport == int32_t(sizeof(struct ipv6hdr)) &&
                      seen.state.transportToInnerMac == int32_t(sizeof(struct switchboard_wormhole_overlay_header)) &&
                      seen.state.innerMacToInnerNetwork == 0,
                  "super_packet_offsets_describe_gre_tunnel");
      expectNamed(counted && refused == 0, "plain_relay_is_not_refused");
      expectNamed(seenOnWire.dataSegments == segmentCount, "delivers_every_segment");
      expectNamed(seenOnWire.allTunnels && seenOnWire.foreignFrames == 0, "segments_are_valid_wormhole_tunnels");
      expectNamed(seenOnWire.allFit, "segments_fit_public_budget");
      expectNamed(seenOnWire.allChecksums, "segments_carry_valid_tcp_checksums");
      expectNamed(seenOnWire.everyByte, "delivers_payload_byte_exact");
    }
  }

  if (sender >= 0) close(sender);
  if (capture >= 0) close(capture);
  (void)bpf_prog_detach_opts(observer.prog_fd, int(ownerIfindex), BPF_TCX_EGRESS, nullptr);
  (void)bpf_prog_detach_opts(arrival.prog_fd, int(ownerIfindex), BPF_TCX_INGRESS, nullptr);
  (void)bpf_prog_detach_opts(owner.prog_fd, int(ownerIfindex), BPF_TCX_INGRESS, nullptr);
}

// A machine's own TCP socket sends to a routable wormhole served by a
// container on another machine. The stack hands host egress TSO super-packets;
// host egress resolves the portal and encapsulates each one once, as GRE, to
// the serving machine. pwhhst1 has transmit checksumming and with it every
// segmentation offload off, so the kernel segments the GRE super-packet in
// software (gre_gso_segment) from the state that one encapsulation recorded,
// and every segment arrives on pwhhst0 byte-exact with a valid TCP checksum.
// TCP_REPAIR puts the socket straight into ESTABLISHED with a known sequence
// and window, so no handshake with the absent server is needed.
//
// learnsPathMTU: the route carries no MTU, as a machine's routes to routable
// addresses do in production, so the stack sizes segments for the 1500-byte
// device. Host egress cannot fit those in the envelope; it answers with
// Packet Too Big through the stack, the socket lowers its MSS and resends, and
// the stream still arrives byte-exact in single tunnels.
static void exerciseHostStackTCPReachesRemoteWormholeOnce(TestSuite& suite, bool learnsPathMTU)
{
  const char *isolated = std::getenv("PRODIGY_SWITCHBOARD_WHITEHOLE_UNIT_ISOLATED");
  if (isolated == nullptr || std::strcmp(isolated, "1") != 0)
  {
    std::printf("SKIP: host-stack wormhole segmentation needs the isolated whitehole wrapper\n");
    return;
  }
  const char *label = learnsPathMTU ? "switchboard_host_stack_tcp_wormhole_learns_path_mtu" : "switchboard_host_stack_tcp_wormhole_once";
  auto expectNamed = [&](bool condition, const char *suffix) -> void {
    char name[256] = {};
    std::snprintf(name, sizeof(name), "%s_%s", label, suffix);
    suite.expect(condition, name);
  };

  const unsigned captureIfindex = if_nametoindex("pwhhst0");
  const unsigned senderIfindex = if_nametoindex("pwhhst1");
  if (!suite.require(captureIfindex != 0 && senderIfindex != 0, "switchboard_host_stack_wormhole_links_exist"))
  {
    return;
  }

  String hostPath = {};
  hostPath.assign(PRODIGY_TEST_BINARY_DIR);
  hostPath.append("/host.egress.router.ebpf.o"_ctv);
  BPFProgram egress = {};
  String fixturePath = {};
  fixturePath.assign(PRODIGY_TEST_BINARY_DIR);
  fixturePath.append("/test-fixtures/overlay_relay_reencap_fixture.ebpf.o"_ctv);
  BPFProgram observer = {};
  if (!suite.require(egress.load(hostPath, "host_egress"_ctv) && egress.prog_fd >= 0 &&
                         observer.load(fixturePath, "relay_gso_obs"_ctv) && observer.prog_fd >= 0,
                     "switchboard_host_stack_wormhole_loads_programs"))
  {
    return;
  }

  const uint8_t senderMachine[4] = {0x01, 0x07, 0x7c, 0x04};
  const uint8_t server[5] = {0x01, 0x16, 0x25, 0x5b, 0x4e};
  local_container_subnet6 senderSubnet = {};
  senderSubnet.dpfx = senderMachine[0];
  std::memcpy(senderSubnet.mpfx, senderMachine + 1, sizeof(senderSubnet.mpfx));
  egress.setArrayElement("lc_subnet"_ctv, 0, senderSubnet);

  uint8_t senderUnderlay[16] = {};
  uint8_t serverUnderlay[16] = {};
  uint8_t routable[16] = {};
  uint8_t senderPublic[16] = {};
  parseIPv6Bytes("fd00:10::4", senderUnderlay);
  parseIPv6Bytes("fd00:10::1", serverUnderlay);
  parseIPv6Bytes(learnsPathMTU ? "2602:fac0:0:12ab:34cd::4" : "2602:fac0:0:12ab:34cd::3", routable);
  parseIPv6Bytes("2602:fac0:0:12ab:34cd::b", senderPublic);

  int capture = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
  struct sockaddr_ll captureAddress = {};
  captureAddress.sll_family = AF_PACKET;
  captureAddress.sll_ifindex = int(captureIfindex);
  captureAddress.sll_protocol = htons(ETH_P_ALL);
  uint8_t captureMAC[ETH_ALEN] = {};
  struct ifreq request = {};
  std::snprintf(request.ifr_name, sizeof(request.ifr_name), "%s", "pwhhst0");
  bool ready = capture >= 0 && bind(capture, reinterpret_cast<struct sockaddr *>(&captureAddress), sizeof(captureAddress)) == 0 &&
               ioctl(capture, SIOCGIFHWADDR, &request) == 0;
  std::memcpy(captureMAC, request.ifr_hwaddr.sa_data, sizeof(captureMAC));

  switchboard_overlay_machine_route toServer = {};
  toServer.family = SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6;
  toServer.use_gateway_mac = SWITCHBOARD_OVERLAY_ROUTE_ACTION_DIRECT_MAC;
  std::memcpy(toServer.next_hop_mac, captureMAC, sizeof(toServer.next_hop_mac));
  std::memcpy(toServer.source6, senderUnderlay, sizeof(toServer.source6));
  std::memcpy(toServer.next_hop6, serverUnderlay, sizeof(toServer.next_hop6));
  const uint32_t serverIdentity = switchboardMakeOverlayMachineIdentity(server[0],
      (uint32_t(server[1]) << 16) | (uint32_t(server[2]) << 8) | uint32_t(server[3]));
  portal_definition portal = {};
  std::memcpy(portal.addr6, routable, sizeof(portal.addr6));
  portal.port = htons(443);
  portal.proto = IPPROTO_TCP;
  portal_meta meta = {};
  meta.slot = 67u;
  switchboard_wormhole_target_key target = {};
  target.slot = meta.slot;
  std::memcpy(target.container, server, sizeof(target.container));
  __be16 targetPort = htons(8443);
  ready = ready && updateProgramMapElement(egress, "ovl_mach_full"_ctv, switchboardMakeOverlayMachineRouteKey(serverIdentity), toServer) &&
          updateProgramMapElement(egress, "ext_portals"_ctv, portal, meta) &&
          installSingleContainerPortalRing(egress, meta.slot, server) &&
          updateProgramMapElement(egress, "wh_targets"_ctv, target, targetPort);
  if (!suite.require(ready, "switchboard_host_stack_wormhole_installs_sender_portal"))
  {
    if (capture >= 0) close(capture);
    return;
  }

  // The observer runs first and records the stack's super-packet as host
  // egress receives it.
  if (!suite.require(bpf_prog_attach_opts(observer.prog_fd, int(senderIfindex), BPF_TCX_EGRESS, nullptr) == 0 &&
                         bpf_prog_attach_opts(egress.prog_fd, int(senderIfindex), BPF_TCX_EGRESS, nullptr) == 0,
                     "switchboard_host_stack_wormhole_attaches_tcx"))
  {
    (void)bpf_prog_detach_opts(observer.prog_fd, int(senderIfindex), BPF_TCX_EGRESS, nullptr);
    close(capture);
    return;
  }

  const uint64_t txDroppedBefore = linkTxDropped("pwhhst1");
  const uint64_t refusedBefore = perCPUCounterAt(egress, "sb_mtu_drop"_ctv, 0);
  const uint64_t answeredBefore = perCPUCounterAt(egress, "sb_mtu_drop"_ctv, 1);
  // pwhhst1's 1448-byte route MTU to ::3 bounds every segment by the public
  // budget; ::4's route has none, so its MSS fills the 1500-byte device. The
  // socket's own MSS is read back once it is established. Ten segments fit
  // the initial congestion window; six full-size ones still do once they are
  // cut again at the learned path MTU (no peer ever opens the window).
  const uint32_t segmentCount = learnsPathMTU ? 6 : 10;
  const uint16_t repairedMSS = learnsPathMTU ? 1'440 : 1'388;
  uint16_t segmentPayload = repairedMSS;
  const uint32_t firstSeq = 11'000;
  const uint16_t sourcePort = 49'402;

  int stream = socket(AF_INET6, SOCK_STREAM, 0);
  auto option = [&](int name, const void *value, socklen_t length) -> bool {
    return setsockopt(stream, IPPROTO_TCP, name, value, length) == 0;
  };
  const int repairOn = TCP_REPAIR_ON;
  const int repairOffNoProbe = TCP_REPAIR_OFF_NO_WP;
  const int sendQueue = TCP_SEND_QUEUE;
  const int receiveQueue = TCP_RECV_QUEUE;
  const uint32_t sendSeq = firstSeq;
  const uint32_t receiveSeq = 1;
  struct sockaddr_in6 local = {};
  local.sin6_family = AF_INET6;
  local.sin6_port = htons(sourcePort);
  std::memcpy(local.sin6_addr.s6_addr, senderPublic, 16);
  struct sockaddr_in6 remote = {};
  remote.sin6_family = AF_INET6;
  remote.sin6_port = htons(443);
  std::memcpy(remote.sin6_addr.s6_addr, routable, 16);
  struct tcp_repair_opt mss = {.opt_code = TCPOPT_MAXSEG, .opt_val = repairedMSS};
  struct tcp_repair_window window = {.snd_wl1 = receiveSeq, .snd_wnd = 65'535, .max_window = 65'535,
                                     .rcv_wnd = 65'535, .rcv_wup = receiveSeq};
  bool established = stream >= 0 && option(TCP_REPAIR, &repairOn, sizeof(repairOn)) &&
                     bind(stream, reinterpret_cast<struct sockaddr *>(&local), sizeof(local)) == 0 &&
                     option(TCP_REPAIR_QUEUE, &sendQueue, sizeof(sendQueue)) &&
                     option(TCP_QUEUE_SEQ, &sendSeq, sizeof(sendSeq)) &&
                     option(TCP_REPAIR_QUEUE, &receiveQueue, sizeof(receiveQueue)) &&
                     option(TCP_QUEUE_SEQ, &receiveSeq, sizeof(receiveSeq)) &&
                     connect(stream, reinterpret_cast<struct sockaddr *>(&remote), sizeof(remote)) == 0 &&
                     option(TCP_REPAIR_OPTIONS, &mss, sizeof(mss)) &&
                     option(TCP_REPAIR_WINDOW, &window, sizeof(window)) &&
                     option(TCP_REPAIR, &repairOffNoProbe, sizeof(repairOffNoProbe));
  int socketMSS = 0;
  socklen_t socketMSSLength = sizeof(socketMSS);
  established = established && getsockopt(stream, IPPROTO_TCP, TCP_MAXSEG, &socketMSS, &socketMSSLength) == 0 &&
                socketMSS > 0 && socketMSS <= repairedMSS;
  if (established && learnsPathMTU)
  {
    // A socket connected under TCP_REPAIR keeps the IPv6 minimum MSS clamp it
    // connected with until its path MTU changes. ::4's route was installed at
    // the IPv6 minimum; lifting it to the bare device MTU, as production
    // routes have, makes the socket resynchronise to its repaired 1440-byte
    // MSS once it has re-routed, and so emit full 1500-byte segments.
    established = runIpCommand("ip -6 route replace %s/128 dev %s", "2602:fac0:0:12ab:34cd::4", "pwhhst1");
    socketMSS = int(repairedMSS);
  }
  if (established)
  {
    segmentPayload = uint16_t(socketMSS);
  }
  else
  {
    std::fprintf(stderr, "%s: repair setup failed errno=%d mss=%d\n", label, errno, socketMSS);
  }
  expectNamed(established, "establishes_repaired_socket");

  if (established)
  {
    std::vector<uint8_t> payload(size_t(segmentCount) * segmentPayload);
    for (uint32_t offset = 0; offset < payload.size(); ++offset)
    {
      payload[offset] = relayPayloadByte(offset);
    }
    if (learnsPathMTU)
    {
      // The first byte's transmission re-routes the socket over the lifted
      // route; the rest is then cut at the full device MSS.
      const int noDelay = 1;
      const bool sentFirst = option(TCP_NODELAY, &noDelay, sizeof(noDelay)) && send(stream, payload.data(), 1, 0) == 1;
      expectNamed(sentFirst && send(stream, payload.data() + 1, payload.size() - 1, 0) == ssize_t(payload.size() - 1),
                  "sends_payload");
    }
    else
    {
      expectNamed(send(stream, payload.data(), payload.size(), 0) == ssize_t(payload.size()), "sends_payload");
    }

    const WormholeSegmentCapture seenOnWire = captureWormholeSegments(capture, senderUnderlay, serverUnderlay, server, senderPublic,
                                                                      routable, firstSeq, segmentCount, segmentPayload,
                                                                      relayPayloadByte);
    RelayGSOObservation seen = {};
    const bool observed = lookupProgramMapElement(observer, "relay_gso_seen"_ctv, uint32_t(0), seen);
    const uint64_t txDropped = linkTxDropped("pwhhst1") - txDroppedBefore;
    std::fprintf(stderr,
                 "%s: mss=%u dataSegments=%u/%u foreign=%u tunnels=%d everyByte=%d checksums=%d txDropped=%llu "
                 "stackSuperPackets=%u gsoSize=%u len=%u gsoType=%#x encapsulation=%u\n",
                 label, unsigned(segmentPayload), seenOnWire.dataSegments, segmentCount, seenOnWire.foreignFrames, int(seenOnWire.allTunnels),
                 int(seenOnWire.everyByte), int(seenOnWire.allChecksums), (unsigned long long)txDropped, seen.superPackets, seen.gsoSize, seen.len,
                 seen.state.gsoType, seen.state.encapsulation);

    if (learnsPathMTU)
    {
      int learnedMSS = 0;
      socklen_t learnedMSSLength = sizeof(learnedMSS);
      const uint64_t refused = perCPUCounterAt(egress, "sb_mtu_drop"_ctv, 0) - refusedBefore;
      const uint64_t answered = perCPUCounterAt(egress, "sb_mtu_drop"_ctv, 1) - answeredBefore;
      std::fprintf(stderr, "%s: refused=%llu answered=%llu\n", label, (unsigned long long)refused, (unsigned long long)answered);
      // The first full-size segments were refused and answered, not lost.
      expectNamed(refused >= 1 && answered == refused, "answers_every_refused_segment_with_packet_too_big");
      expectNamed(getsockopt(stream, IPPROTO_TCP, TCP_MAXSEG, &learnedMSS, &learnedMSSLength) == 0 &&
                      learnedMSS > 0 && learnedMSS <= int(WORMHOLE_PUBLIC_INGRESS_L3_MTU - sizeof(struct ipv6hdr) - sizeof(struct tcphdr)),
                  "socket_learns_the_wormhole_path_mtu");
    }
    // The stack really handed host egress a plain TCPv6 super-packet.
    // Its gso_size is the stack's own segment size (MSS less TCP options),
    // bounded by the route's public budget.
    expectNamed(learnsPathMTU || (observed && seen.superPackets >= 1 && seen.gsoSize > 0 &&
                    seen.gsoSize <= WORMHOLE_PUBLIC_INGRESS_L3_MTU - sizeof(struct ipv6hdr) - sizeof(struct tcphdr) &&
                    seen.state.encapsulation == 0 && (seen.state.gsoType & relaySKBGSOTCPv6) != 0 &&
                    (seen.state.gsoType & relaySKBGSOTunnelMask) == 0),
                "host_egress_receives_plain_tcp_super_packet");
    expectNamed(txDropped == 0, "drops_nothing_at_segmentation");
    expectNamed(seenOnWire.dataSegments >= segmentCount, "delivers_every_segment");
    expectNamed(seenOnWire.allTunnels && seenOnWire.foreignFrames == 0, "segments_are_single_gre_tunnels_to_the_server");
    expectNamed(seenOnWire.allFit, "segments_fit_public_budget");
    expectNamed(seenOnWire.allChecksums, "segments_carry_valid_tcp_checksums");
    expectNamed(seenOnWire.everyByte, "delivers_payload_byte_exact");
  }

  if (stream >= 0)
  {
    // Back into repair so closing sends neither FIN nor RST.
    (void)option(TCP_REPAIR, &repairOn, sizeof(repairOn));
    close(stream);
  }
  close(capture);
  (void)bpf_prog_detach_opts(egress.prog_fd, int(senderIfindex), BPF_TCX_EGRESS, nullptr);
  (void)bpf_prog_detach_opts(observer.prog_fd, int(senderIfindex), BPF_TCX_EGRESS, nullptr);
}

static void exerciseWormholeTCPPromotionMapFull(TestSuite& suite)
{
  String objectPath = {};
  objectPath.assign(PRODIGY_TEST_BINARY_DIR);
  objectPath.append("/container.ingress.router.wormhole-full.ebpf.o"_ctv);
  BPFProgram ingress = {};
  suite.expect(ingress.load(objectPath, "ct_ingress"_ctv),
               "switchboard_wormhole_tcp_map_full_loads_bounded_program");
  if (ingress.prog_fd < 0)
  {
    return;
  }

  const uint8_t container[5] = {0x01, 0x16, 0x25, 0x5b, 0x4e};
  local_container_subnet6 subnet = {};
  subnet.dpfx = container[0];
  std::memcpy(subnet.mpfx, container + 1, sizeof(subnet.mpfx));
  ingress.setArrayElement("lc_subnet"_ctv, 0, subnet);
  container_network_policy policy = {};
  policy.mode = CONTAINER_NETWORK_UNRESTRICTED;
  policy.containerFragment = container[4];
  ingress.setArrayElement("ct_net_policy"_ctv, 0, policy);

  uint8_t client[16] = {};
  uint8_t server[16] = {};
  parseIPv6Bytes("2001:db8:200::99", client);
  makeContainerIPv6(server, container[0], container[1], container[2], container[3], container[4]);
  switchboard_wormhole_egress_key exposure = {};
  std::memcpy(exposure.container, container, sizeof(exposure.container));
  exposure.port = htons(10'443);
  exposure.proto = IPPROTO_TCP;
  switchboard_wormhole_egress_binding binding = {};
  parseIPv6Bytes("2001:db8:100::46", reinterpret_cast<uint8_t *>(binding.addr6));
  binding.port = htons(443);
  binding.proto = IPPROTO_TCP;
  binding.is_ipv6 = 1;
  binding.owner_generation = 77;
  suite.expect(updateProgramMapElement(ingress, "wh_egress"_ctv, exposure, binding),
               "switchboard_wormhole_tcp_map_full_installs_binding");

  flow_key reply = {};
  std::memcpy(reply.srcv6, server, sizeof(reply.srcv6));
  std::memcpy(reply.dstv6, client, sizeof(reply.dstv6));
  reply.port16[0] = htons(10'443);
  reply.port16[1] = htons(49'155);
  reply.proto = IPPROTO_TCP;
  switchboard_wormhole_flow_key ownerKey = switchboardWormholeFlowMapKey(&reply, binding.owner_generation);
  switchboard_wormhole_flow pending = {};
  pending.binding = binding;
  std::memcpy(pending.container, container, sizeof(pending.container));
  pending.disposition = SWITCHBOARD_WORMHOLE_FLOW_PUBLIC;
  pending.phase = SWITCHBOARD_WORMHOLE_FLOW_REVERSE_SEEN;
  pending.expectedAck = htonl(1);
  pending.expiresAtNs = UINT64_MAX;
  suite.expect(updateProgramMapElement(ingress, "wh_pending"_ctv, ownerKey, pending),
               "switchboard_wormhole_tcp_map_full_seeds_pending_handshake");

  switchboard_wormhole_flow_key fillerKey = ownerKey;
  fillerKey.owner_generation = 78;
  switchboard_wormhole_flow filler = pending;
  filler.phase = SWITCHBOARD_WORMHOLE_FLOW_ESTABLISHED;
  suite.expect(updateProgramMapElement(ingress, "wh_flows"_ctv, fillerKey, filler),
               "switchboard_wormhole_tcp_map_full_fills_established_map");

  std::vector<uint8_t> frame = makeIPv6L4EthernetFrame(client, server, IPPROTO_TCP, 49'155, 10'443);
  struct ipv6hdr *ip6 = reinterpret_cast<struct ipv6hdr *>(frame.data() + sizeof(struct ethhdr));
  struct tcphdr *tcp = reinterpret_cast<struct tcphdr *>(ip6 + 1);
  tcp->syn = 0;
  tcp->ack = 1;
  tcp->ack_seq = htonl(1);
  tcp->check = 0;
  tcp->check = checksumIPv6Transport(ip6->saddr.s6_addr, ip6->daddr.s6_addr, IPPROTO_TCP, tcp, sizeof(*tcp));

  std::vector<uint8_t> output(frame.size() + 64u);
  struct __sk_buff context = {};
  context.mark = SWITCHBOARD_WORMHOLE_SKB_MARK;
  LIBBPF_OPTS(bpf_test_run_opts, opts,
              .data_in = frame.data(),
              .data_out = output.data(),
              .data_size_in = static_cast<__u32>(frame.size()),
              .data_size_out = static_cast<__u32>(output.size()),
              .ctx_in = &context,
              .ctx_size_in = sizeof(context),
              .repeat = 1, );
  switchboard_wormhole_flow retained = {};
  suite.expect(bpf_prog_test_run_opts(ingress.prog_fd, &opts) == 0 && opts.retval == NETKIT_DROP,
               "switchboard_wormhole_tcp_map_full_drops_ack_when_promotion_cannot_commit");
  suite.expect(lookupProgramMapElement(ingress, "wh_pending"_ctv, ownerKey, retained) &&
                   lookupProgramMapElement(ingress, "wh_flows"_ctv, ownerKey, retained) == false,
               "switchboard_wormhole_tcp_map_full_preserves_pending_without_false_establishment");
  ingress.close();
}

static void exerciseBalancerOwnedRoutableMissPassesToKernel(TestSuite& suite)
{
  const char *label = "switchboard_balancer_owned_routable_miss_passes_to_kernel";
  auto expectNamed = [&](bool condition, const char *suffix) -> void {
    char name[256] = {};
    std::snprintf(name, sizeof(name), "%s_%s", label, suffix);
    suite.expect(condition, name);
  };

  String balancerObjectPath = {};
  balancerObjectPath.assign(PRODIGY_TEST_BINARY_DIR);
  balancerObjectPath.append("/balancer.ebpf.o"_ctv);

  BPFProgram balancerProgram = {};
  expectNamed(balancerProgram.load(balancerObjectPath, "bal_ingress"_ctv), "loads_program");
  if (balancerProgram.prog_fd < 0)
  {
    return;
  }

  struct in_addr external4 = {};
  struct in_addr client4 = {};
  expectNamed(inet_pton(AF_INET, "198.18.0.1", &external4) == 1, "parses_external");
  expectNamed(inet_pton(AF_INET, "203.0.113.99", &client4) == 1, "parses_client");

  switchboard_owned_routable_prefix4_key ownedKey = {};
  ownedKey.prefixlen = 32;
  ownedKey.addr = external4.s_addr;
  __u8 present = 1;
  expectNamed(updateProgramMapElement(balancerProgram, "owned_pfx4"_ctv, ownedKey, present),
              "sets_owned_external_prefix");

  auto runCase = [&](const char *suffix, const std::vector<uint8_t>& frame, uint32_t expected = XDP_PASS) -> void {
    std::vector<uint8_t> output(frame.size() + 64u);
    LIBBPF_OPTS(bpf_test_run_opts, opts,
                .data_in = frame.data(),
                .data_out = output.data(),
                .data_size_in = static_cast<__u32>(frame.size()),
                .data_size_out = static_cast<__u32>(output.size()),
                .repeat = 1, );

    int runResult = bpf_prog_test_run_opts(balancerProgram.prog_fd, &opts);
    expectNamed(runResult == 0, suffix);
    char passName[128] = {};
    std::snprintf(passName, sizeof(passName), "%s_returns_%s", suffix, expected == XDP_PASS ? "xdp_pass" : "xdp_drop");
    expectNamed(opts.retval == expected, passName);
  };

  runCase("tcp_no_portal", makeIPv4L4EthernetFrame(client4, external4, IPPROTO_TCP, 49'152, 22));
  runCase("icmp", makeIPv4ICMPEthernetFrame(client4, external4));

  const auto udp = makeIPv4L4EthernetFrame(client4, external4, IPPROTO_UDP, 49'152, 42401);
  const auto tcp = makeIPv4L4EthernetFrame(client4, external4, IPPROTO_TCP, 49'152, 42401);
  runCase("shared_udp_no_portal", udp);
  const auto address = makePrefix("198.18.0.1/32");
  Vector<IPPrefix> hosted = {address};
  Vector<IPPrefix> dedicated = {address};
  const auto policy = switchboardOwnedRoutablePrefixPolicy(address, {}, hosted, dedicated);
  expectNamed(policy == SWITCHBOARD_OWNED_WORMHOLE_ONLY &&
              switchboardOwnedRoutablePrefixPolicy(address, {}, hosted, {}) == SWITCHBOARD_OWNED_SHARED,
              "only_explicit_wormhole_ownership_enables_drop");
  hosted.push_back(makePrefix("198.18.0.0/24"));
  expectNamed(switchboardOwnedRoutablePrefixPolicy(address, {}, hosted, dedicated) == SWITCHBOARD_OWNED_SHARED,
              "shared_range_blocks_dedicated_classification");
  expectNamed(updateProgramMapElement(balancerProgram, "owned_pfx4"_ctv, ownedKey, policy),
              "dedicates_exact_address");
  runCase("dedicated_UDP_42401_before_portal", udp, XDP_DROP);
  runCase("dedicated_TCP_42401_before_portal", tcp, XDP_DROP);
  runCase("dedicated_icmp", makeIPv4ICMPEthernetFrame(client4, external4));
  expectNamed(perCPUCounterAt(balancerProgram, "sb_nomap_drop"_ctv, 0) == 2,
              "counts_only_dedicated_unmatched_transport");
  expectNamed(updateProgramMapElement(balancerProgram, "owned_pfx4"_ctv, ownedKey, present),
              "restores_shared_address");
  runCase("reclassified_udp_no_portal", udp);
  expectNamed(perCPUCounterAt(balancerProgram, "sb_nomap_drop"_ctv, 0) == 2,
              "shared_traffic_does_not_count_as_missing_portal");

  balancerProgram.close();
}

static void exerciseBalancerLocalIPv6PortalPassesUnchangedToHostIngress(TestSuite& suite)
{
  const char *label = "switchboard_balancer_local_ipv6_tcp_portal_passes_unchanged";
  auto expectNamed = [&](bool condition, const char *suffix) -> void {
    char name[256] = {};
    std::snprintf(name, sizeof(name), "%s_%s", label, suffix);
    suite.expect(condition, name);
  };

  String balancerObjectPath = {};
  balancerObjectPath.assign(PRODIGY_TEST_BINARY_DIR);
  balancerObjectPath.append("/balancer.ebpf.o"_ctv);

  BPFProgram balancerProgram = {};
  expectNamed(balancerProgram.load(balancerObjectPath, "bal_ingress"_ctv), "loads_program");
  if (balancerProgram.prog_fd < 0)
  {
    return;
  }

  local_container_subnet6 localSubnet = {};
  localSubnet.dpfx = 0x01;
  localSubnet.mpfx[0] = 0xf0;
  localSubnet.mpfx[1] = 0xc8;
  localSubnet.mpfx[2] = 0x18;
  balancerProgram.setArrayElement("lc_subnet"_ctv, 0, localSubnet);

  uint8_t external6[16] = {};
  uint8_t client6[16] = {};
  expectNamed(inet_pton(AF_INET6, "2602:fac0::1", external6) == 1, "parses_external");
  expectNamed(inet_pton(AF_INET6, "2001:db8:200::99", client6) == 1, "parses_client");

  switchboard_owned_routable_prefix6_key ownedKey = {};
  ownedKey.prefixlen = 40;
  std::memcpy(ownedKey.addr, external6, sizeof(ownedKey.addr));
  __u8 present = 1;
  expectNamed(updateProgramMapElement(balancerProgram, "owned_pfx6"_ctv, ownedKey, present),
              "sets_owned_external_prefix");

  ownedKey.prefixlen = 128;
  present = SWITCHBOARD_OWNED_WORMHOLE_ONLY;
  expectNamed(updateProgramMapElement(balancerProgram, "owned_pfx6"_ctv, ownedKey, present),
              "dedicated_exact_address");
  auto missing = makeIPv6L4EthernetFrame(client6, external6, IPPROTO_TCP, 49'152, 443);
  LIBBPF_OPTS(bpf_test_run_opts, before,
              .data_in = missing.data(), .data_size_in = static_cast<__u32>(missing.size()), .repeat = 1, );
  expectNamed(bpf_prog_test_run_opts(balancerProgram.prog_fd, &before) == 0 && before.retval == XDP_DROP &&
              perCPUCounterAt(balancerProgram, "sb_nomap_drop"_ctv, 0) == 1, "counts_dedicated_miss_before_install");

  portal_definition portal = {};
  std::memcpy(portal.addr6, external6, sizeof(portal.addr6));
  portal.port = htons(443);
  portal.proto = IPPROTO_TCP;
  portal_meta meta = {};
  meta.slot = 31;
  expectNamed(updateProgramMapElement(balancerProgram, "ext_portals"_ctv, portal, meta),
              "installs_external_portal");

  uint8_t localContainerID[5] = {localSubnet.dpfx,
                                 localSubnet.mpfx[0],
                                 localSubnet.mpfx[1],
                                 localSubnet.mpfx[2],
                                 0x20};
  expectNamed(installSingleContainerPortalRing(balancerProgram, meta.slot, localContainerID),
              "installs_local_target_ring");
  switchboard_wormhole_target_key targetKey = {};
  targetKey.slot = meta.slot;
  std::memcpy(targetKey.container, localContainerID, sizeof(targetKey.container));
  __be16 targetPort = htons(2888);
  expectNamed(updateProgramMapElement(balancerProgram, "wh_targets"_ctv, targetKey, targetPort),
              "installs_selected_target_binding");

  std::vector<uint8_t> frame = makeIPv6L4EthernetFrame(client6, external6, IPPROTO_TCP, 49'152, 443);
  std::vector<uint8_t> output(frame.size() + 128u);
  LIBBPF_OPTS(bpf_test_run_opts, opts,
              .data_in = frame.data(),
              .data_out = output.data(),
              .data_size_in = static_cast<__u32>(frame.size()),
              .data_size_out = static_cast<__u32>(output.size()),
              .repeat = 1, );

  int runResult = bpf_prog_test_run_opts(balancerProgram.prog_fd, &opts);
  expectNamed(runResult == 0, "test_run_succeeds");
  expectNamed(opts.retval == XDP_PASS, "returns_xdp_pass");
  expectNamed(opts.data_size_out == frame.size(), "preserves_frame_size");
  expectNamed(opts.data_size_out == frame.size() && std::memcmp(output.data(), frame.data(), frame.size()) == 0,
              "preserves_frame_bytes_for_host_ingress");

  expectNamed(perCPUCounterAt(balancerProgram, "sb_nomap_drop"_ctv, 0) == 1, "installed_portal_does_not_count_as_miss");
  balancerProgram.close();
}

static void verifyWhiteholeBindingValue(TestSuite& suite)
{
  Whitehole whitehole = {};
  whitehole.transport = ExternalAddressTransport::quic;
  whitehole.family = ExternalAddressFamily::ipv6;
  whitehole.source = ExternalAddressSource::registeredRoutablePrefix;
  whitehole.hasAddress = true;
  whitehole.address = IPAddress("2001:db8::44", true);
  whitehole.sourcePort = 5353;
  whitehole.bindingNonce = 0x12345678u;

  local_container_subnet6 subnet = {};
  subnet.dpfx = 0x7A;
  subnet.mpfx[0] = 0x01;
  subnet.mpfx[1] = 0x02;
  subnet.mpfx[2] = 0x03;

  uint32_t containerID = 0x01020304u;
  portal_definition key = {};
  switchboard_whitehole_binding value = {};
  suite.expect(switchboardBuildWhiteholeBinding(whitehole, containerID, subnet, key, value), "switchboard_whitehole_binding_builds");
  suite.expect(key.port == htons(whitehole.sourcePort), "switchboard_whitehole_binding_stores_network_order_port");
  suite.expect(ntohs(key.port) == whitehole.sourcePort, "switchboard_whitehole_binding_roundtrips_port");
  suite.expect(key.proto == IPPROTO_UDP, "switchboard_whitehole_binding_maps_quic_to_udp");
  suite.expect(std::memcmp(key.addr6, whitehole.address.v6, sizeof(key.addr6)) == 0, "switchboard_whitehole_binding_preserves_address");
  suite.expect(value.nonce == whitehole.bindingNonce, "switchboard_whitehole_binding_preserves_nonce");
  suite.expect(value.container.hasID, "switchboard_whitehole_binding_sets_container_has_id");
  suite.expect(value.container.value[0] == subnet.dpfx, "switchboard_whitehole_binding_sets_datacenter_prefix");
  suite.expect(value.container.value[1] == 0x02 && value.container.value[2] == 0x03 && value.container.value[3] == 0x04 && value.container.value[4] == 0x01, "switchboard_whitehole_binding_sets_container_suffix");
}

static bool socketIPv4Address(int fd, sockaddr_in& address)
{
  socklen_t length = sizeof(address);
  std::memset(&address, 0, sizeof(address));
  return getsockname(fd, reinterpret_cast<sockaddr *>(&address), &length) == 0 && length == sizeof(address);
}

static bool setNonblocking(int fd)
{
  int flags = fcntl(fd, F_GETFL, 0);
  return flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

static bool configureHostedIPv4Route(BPFProgram& program, uint32_t address)
{
  mac localMAC = {};
  localMAC.mac[0] = 0x02;
  localMAC.mac[1] = 0x42;
  localMAC.mac[2] = 0xac;
  localMAC.mac[3] = 0x11;
  localMAC.mac[4] = 0x00;
  localMAC.mac[5] = 0x0a;
  mac gatewayMAC = localMAC;
  gatewayMAC.mac[5] = 0x01;
  program.setArrayElement("mac_map"_ctv, 0, localMAC);
  program.setArrayElement("gw_mac_map"_ctv, 0, gatewayMAC);

  const uint32_t machineFragment = switchboardMakeOverlayMachineIdentity(1, 0x000002u);
  switchboard_overlay_hosted_ingress_route4 hosted = {};
  hosted.machine_fragment = machineFragment;
  switchboard_overlay_prefix4_key hostedKey = {};
  hostedKey.prefixlen = 32;
  hostedKey.addr = address;
  switchboard_overlay_machine_route route = {};
  route.family = SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6;
  route.use_gateway_mac = 1;
  parseIPv6Bytes("fd00:10::a", route.source6);
  parseIPv6Bytes("fd00:10::b", route.next_hop6);
  switchboard_overlay_machine_route_key routeKey = switchboardMakeOverlayMachineRouteKey(machineFragment);
  return updateProgramMapElement(program, "ovl_host4"_ctv, hostedKey, hosted) &&
         updateProgramMapElement(program, "ovl_mach_full"_ctv, routeKey, route);
}

static bool runHostedSocketFrame(BPFProgram& program, const std::vector<uint8_t>& frame, bool expectLocalPass)
{
  std::vector<uint8_t> output(frame.size() + sizeof(struct ipv6hdr) + 64u);
  LIBBPF_OPTS(bpf_test_run_opts, opts,
              .data_in = frame.data(),
              .data_out = output.data(),
              .data_size_in = static_cast<__u32>(frame.size()),
              .data_size_out = static_cast<__u32>(output.size()),
              .repeat = 1, );
  if (bpf_prog_test_run_opts(program.prog_fd, &opts) != 0)
  {
    return false;
  }
  if (expectLocalPass)
  {
    return opts.retval == TC_ACT_OK && opts.data_size_out == frame.size();
  }
  // Hosted ingress transmits the encapsulated frame to its physical next hop.
  return opts.retval == TC_ACT_REDIRECT && opts.data_size_out == frame.size() + sizeof(struct ipv6hdr);
}

static void exerciseHostIngressHostedSocketException(TestSuite& suite)
{
  const char *label = "switchboard_host_ingress_hosted_socket_exception";
  auto expectNamed = [&](bool condition, const char *suffix) -> void {
    char name[160] = {};
    std::snprintf(name, sizeof(name), "%s_%s", label, suffix);
    suite.expect(condition, name);
  };

  String ingressObjectPath = {};
  ingressObjectPath.assign(PRODIGY_TEST_BINARY_DIR);
  ingressObjectPath.append("/host.ingress.router.ebpf.o"_ctv);
  BPFProgram ingress = {};
  expectNamed(ingress.load(ingressObjectPath, "host_ingress"_ctv), "loads_program");
  if (ingress.prog_fd < 0)
  {
    return;
  }

  int listener = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  int client = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  expectNamed(listener >= 0 && client >= 0, "opens_tcp_pair");
  sockaddr_in loopback = {};
  loopback.sin_family = AF_INET;
  loopback.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (listener < 0 || client < 0 || bind(listener, reinterpret_cast<sockaddr *>(&loopback), sizeof(loopback)) != 0 ||
      listen(listener, 1) != 0 || socketIPv4Address(listener, loopback) == false ||
      connect(client, reinterpret_cast<sockaddr *>(&loopback), sizeof(loopback)) != 0)
  {
    expectNamed(false, "establishes_tcp_pair");
    if (listener >= 0) close(listener);
    if (client >= 0) close(client);
    ingress.close();
    return;
  }
  int accepted = accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
  sockaddr_in clientAddress = {};
  expectNamed(accepted >= 0 && socketIPv4Address(client, clientAddress), "establishes_tcp_pair");
  if (accepted >= 0)
  {
    expectNamed(configureHostedIPv4Route(ingress, clientAddress.sin_addr.s_addr), "sets_tcp_hosted_route");
    std::vector<uint8_t> reply = makeIPv4L4EthernetFrame(loopback.sin_addr, clientAddress.sin_addr,
                                                           IPPROTO_TCP, ntohs(loopback.sin_port), ntohs(clientAddress.sin_port));
    expectNamed(runHostedSocketFrame(ingress, reply, true), "passes_established_tcp_reply");
    struct tcp_info closingInfo = {};
    socklen_t closingInfoLength = sizeof(closingInfo);
    bool closing = shutdown(client, SHUT_WR) == 0 &&
                   getsockopt(client, IPPROTO_TCP, TCP_INFO, &closingInfo, &closingInfoLength) == 0 &&
                   (closingInfo.tcpi_state == BPF_TCP_FIN_WAIT1 || closingInfo.tcpi_state == BPF_TCP_FIN_WAIT2);
    expectNamed(closing, "enters_tcp_fin_wait");
    if (closing)
    {
      expectNamed(runHostedSocketFrame(ingress, reply, true), "passes_tcp_fin_wait_reply");
    }
    sockaddr_in unrelated = {};
    inet_pton(AF_INET, "198.18.0.77", &unrelated.sin_addr);
    unrelated.sin_port = htons(443);
    std::vector<uint8_t> listenerPacket = makeIPv4L4EthernetFrame(unrelated.sin_addr, loopback.sin_addr,
                                                                    IPPROTO_TCP, ntohs(unrelated.sin_port), ntohs(loopback.sin_port));
    expectNamed(runHostedSocketFrame(ingress, listenerPacket, false), "does_not_pass_tcp_listener");

    local_container_subnet6 subnet = {};
    subnet.dpfx = 0x01;
    subnet.mpfx[0] = 0x52;
    subnet.mpfx[1] = 0xdf;
    subnet.mpfx[2] = 0x39;
    constexpr uint8_t fragment = 0x4e;
    uint32_t redirectIfindex = 93;
    ingress.setArrayElement("lc_subnet"_ctv, 0, subnet);
    ingress.setArrayElement("ct_dev_map"_ctv, fragment, redirectIfindex);
    uint8_t containerID[5] = {subnet.dpfx, subnet.mpfx[0], subnet.mpfx[1], subnet.mpfx[2], fragment};
    portal_meta portalMeta = {};
    portalMeta.slot = 29;
    portal_definition portal = {};
    portal.addr4 = clientAddress.sin_addr.s_addr;
    portal.port = clientAddress.sin_port;
    portal.proto = IPPROTO_TCP;
    switchboard_wormhole_target_key targetKey = {};
    targetKey.slot = portalMeta.slot;
    std::memcpy(targetKey.container, containerID, sizeof(containerID));
    uint16_t targetPort = htons(8443);
    expectNamed(installSingleContainerPortalRing(ingress, portalMeta.slot, containerID) &&
                    updateProgramMapElement(ingress, "ext_portals"_ctv, portal, portalMeta) &&
                    updateProgramMapElement(ingress, "wh_targets"_ctv, targetKey, targetPort) &&
                    installWormholeExposure(ingress, portal, false, containerID, targetPort, portalMeta.slot + 1u),
                "installs_portal_before_socket_exception");
    std::vector<uint8_t> portalOutput(reply.size());
    LIBBPF_OPTS(bpf_test_run_opts, portalOpts,
                .data_in = reply.data(),
                .data_out = portalOutput.data(),
                .data_size_in = static_cast<__u32>(reply.size()),
                .data_size_out = static_cast<__u32>(portalOutput.size()),
                .repeat = 1, );
    expectNamed(bpf_prog_test_run_opts(ingress.prog_fd, &portalOpts) == 0 && portalOpts.retval == TC_ACT_REDIRECT,
                "portal_precedes_socket_exception");
    close(accepted);
  }
  close(client);
  close(listener);

  int udp = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  sockaddr_in remote = {};
  remote.sin_family = AF_INET;
  inet_pton(AF_INET, "198.18.0.77", &remote.sin_addr);
  remote.sin_port = htons(443);
  sockaddr_in udpAddress = {};
  sockaddr_in udpLocal = {};
  udpLocal.sin_family = AF_INET;
  inet_pton(AF_INET, "198.18.0.1", &udpLocal.sin_addr);
  bool connectedUDP = udp >= 0 && bind(udp, reinterpret_cast<sockaddr *>(&udpLocal), sizeof(udpLocal)) == 0 &&
                      connect(udp, reinterpret_cast<sockaddr *>(&remote), sizeof(remote)) == 0 &&
                      socketIPv4Address(udp, udpAddress);
  expectNamed(connectedUDP, "opens_connected_udp_socket");
  if (connectedUDP)
  {
    expectNamed(configureHostedIPv4Route(ingress, udpAddress.sin_addr.s_addr), "sets_udp_hosted_route");
    std::vector<uint8_t> reply = makeIPv4L4EthernetFrame(remote.sin_addr, udpAddress.sin_addr,
                                                           IPPROTO_UDP, ntohs(remote.sin_port), ntohs(udpAddress.sin_port));
    expectNamed(runHostedSocketFrame(ingress, reply, true), "passes_connected_udp_reply");
  }
  if (udp >= 0) close(udp);

  int udpListener = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  std::memset(&loopback, 0, sizeof(loopback));
  loopback.sin_family = AF_INET;
  loopback.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  sockaddr_in udpListenerAddress = {};
  bool unconnectedUDP = udpListener >= 0 && bind(udpListener, reinterpret_cast<sockaddr *>(&loopback), sizeof(loopback)) == 0 &&
                        socketIPv4Address(udpListener, udpListenerAddress);
  expectNamed(unconnectedUDP, "opens_unconnected_udp_listener");
  if (unconnectedUDP)
  {
    expectNamed(configureHostedIPv4Route(ingress, udpListenerAddress.sin_addr.s_addr), "sets_listener_hosted_route");
    std::vector<uint8_t> reply = makeIPv4L4EthernetFrame(remote.sin_addr, udpListenerAddress.sin_addr,
                                                           IPPROTO_UDP, ntohs(remote.sin_port), ntohs(udpListenerAddress.sin_port));
    expectNamed(runHostedSocketFrame(ingress, reply, false), "does_not_pass_unconnected_udp_listener");
  }
  if (udpListener >= 0) close(udpListener);

  int pending = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  sockaddr_in pendingLocal = {};
  pendingLocal.sin_family = AF_INET;
  inet_pton(AF_INET, "198.18.0.1", &pendingLocal.sin_addr);
  sockaddr_in pendingRemote = remote;
  pendingRemote.sin_port = htons(444);
  struct tcp_info pendingInfo = {};
  socklen_t pendingInfoLength = sizeof(pendingInfo);
  bool pendingStarted = pending >= 0 && bind(pending, reinterpret_cast<sockaddr *>(&pendingLocal), sizeof(pendingLocal)) == 0 &&
                        setNonblocking(pending) && connect(pending, reinterpret_cast<sockaddr *>(&pendingRemote), sizeof(pendingRemote)) < 0 &&
                        errno == EINPROGRESS && socketIPv4Address(pending, pendingLocal) &&
                        getsockopt(pending, IPPROTO_TCP, TCP_INFO, &pendingInfo, &pendingInfoLength) == 0 &&
                        pendingInfo.tcpi_state == BPF_TCP_SYN_SENT;
  expectNamed(pendingStarted, "opens_syn_sent_tcp_socket");
  if (pendingStarted)
  {
    expectNamed(configureHostedIPv4Route(ingress, pendingLocal.sin_addr.s_addr), "sets_syn_sent_hosted_route");
    std::vector<uint8_t> reply = makeIPv4L4EthernetFrame(pendingRemote.sin_addr, pendingLocal.sin_addr,
                                                           IPPROTO_TCP, ntohs(pendingRemote.sin_port), ntohs(pendingLocal.sin_port));
    expectNamed(runHostedSocketFrame(ingress, reply, true), "passes_syn_sent_tcp_reply");
  }
  if (pending >= 0) close(pending);

  ingress.close();
}

static void exerciseWhiteholeReplyMapReuse(TestSuite& suite)
{
  {
    String egressObjectPath = {};
    egressObjectPath.assign(PRODIGY_TEST_BINARY_DIR);
    egressObjectPath.append("/host.egress.router.ebpf.o"_ctv);

    String ingressObjectPath = {};
    ingressObjectPath.assign(PRODIGY_TEST_BINARY_DIR);
    ingressObjectPath.append("/host.ingress.router.ebpf.o"_ctv);

    uint32_t testIfindex = uint32_t(::getpid());
    String sharedWhiteholePinPath = {};
    switchboardWhiteholeReplyFlowPinPath(sharedWhiteholePinPath, testIfindex);
    (void)unlink(sharedWhiteholePinPath.c_str());

    BPFProgram egressProgram = {};
    suite.expect(egressProgram.load(egressObjectPath, "host_egress"_ctv), "switchboard_whitehole_reply_flow_reuse_loads_host_egress_program");

    bool pinnedReplyMap = switchboardPinWhiteholeReplyFlowMap(&egressProgram, testIfindex);
    suite.expect(pinnedReplyMap, "switchboard_whitehole_reply_flow_reuse_pins_egress_reply_map_before_ingress_load");

    bool reusedPinnedReplyMap = false;
    BPFProgram ingressProgram = {};
    bool ingressLoaded = ingressProgram.load(ingressObjectPath,
                                             "host_ingress"_ctv,
                                             [&](struct bpf_object *obj, Vector<int>& inner_map_fds) -> void {
                                               reusedPinnedReplyMap = switchboardReusePinnedWhiteholeReplyFlowMap(obj, testIfindex, inner_map_fds);
                                             });
    suite.expect(ingressLoaded, "switchboard_whitehole_reply_flow_reuse_loads_host_ingress_program");
    suite.expect(reusedPinnedReplyMap, "switchboard_whitehole_reply_flow_reuse_reuses_pinned_map_for_ingress_program");

    uint32_t egressReplyMapID = programMapID(egressProgram, "white_replies"_ctv);
    uint32_t ingressReplyMapID = programMapID(ingressProgram, "white_replies"_ctv);
    suite.expect(egressReplyMapID != 0, "switchboard_whitehole_reply_flow_reuse_resolves_egress_map_id");
    suite.expect(ingressReplyMapID == egressReplyMapID, "switchboard_whitehole_reply_flow_reuse_shares_reply_flow_map_between_egress_and_ingress");

    BPFProgram unrelatedEgress = {};
    const bool unrelatedLoaded = unrelatedEgress.load(egressObjectPath, "host_egress"_ctv);
    suite.expect(unrelatedLoaded && !switchboardProgramUsesPinnedWhiteholeReplyFlowMap(&unrelatedEgress, testIfindex),
                 "switchboard_whitehole_rejects_unrelated_egress_map");
    suite.expect(unrelatedLoaded && !switchboardPinWhiteholeReplyFlowMap(&unrelatedEgress, testIfindex) &&
                     switchboardProgramUsesPinnedWhiteholeReplyFlowMap(&ingressProgram, testIfindex),
                 "switchboard_whitehole_mismatched_egress_cannot_replace_pin");
    bool replacementReused = false;
    BPFProgram replacementEgress = {};
    const bool replacementLoaded = replacementEgress.load(egressObjectPath, "host_egress"_ctv,
        [&](struct bpf_object *obj, Vector<int>& inner_map_fds) -> void {
          replacementReused = switchboardReusePinnedWhiteholeReplyFlowMap(obj, testIfindex, inner_map_fds);
        });
    suite.expect(replacementLoaded && replacementReused &&
                     switchboardProgramUsesPinnedWhiteholeReplyFlowMap(&replacementEgress, testIfindex) &&
                     switchboardPinWhiteholeReplyFlowMap(&replacementEgress, testIfindex) &&
                     switchboardProgramUsesPinnedWhiteholeReplyFlowMap(&ingressProgram, testIfindex),
                 "switchboard_whitehole_reattached_egress_preserves_shared_pin");

    if (ingressLoaded)
    {
      suite.expect(programMapID(ingressProgram, "ext_portals"_ctv) != 0,
                   "switchboard_host_ingress_production_has_portal_map");
      suite.expect(programMapID(ingressProgram, "wh_targets"_ctv) != 0,
                   "switchboard_host_ingress_production_has_wormhole_target_port_map");
      suite.expect(programMapID(ingressProgram, "quic_cid_dec"_ctv) != 0,
                   "switchboard_host_ingress_production_has_quic_decrypt_map");
    }

    (void)unlink(sharedWhiteholePinPath.c_str());
  }

}

static void exerciseContainerIngressHasNoGatewayBypass(TestSuite& suite)
{
  String objectPath = {};
  objectPath.assign(PRODIGY_TEST_BINARY_DIR);
  objectPath.append("/container.ingress.router.ebpf.o"_ctv);

  BPFProgram ingress = {};
  suite.expect(ingress.load(objectPath, "ct_ingress"_ctv),
               "switchboard_container_ingress_gateway_bypass_loads_container_ingress");
  if (ingress.prog_fd < 0)
  {
    return;
  }

  local_container_subnet6 localSubnet = {};
  localSubnet.dpfx = 0x01;
  localSubnet.mpfx[0] = 0x52;
  localSubnet.mpfx[1] = 0xdf;
  localSubnet.mpfx[2] = 0x39;
  ingress.setArrayElement("lc_subnet"_ctv, 0, localSubnet);

  container_network_policy policy = {};
  policy.mode = CONTAINER_NETWORK_DECLARED_ONLY;
  policy.containerFragment = 0x4e;
  ingress.setArrayElement("ct_net_policy"_ctv, 0, policy);

  uint8_t outerSource[16] = {};
  uint8_t outerDestination[16] = {};
  uint8_t localSource[16] = {};
  uint8_t remoteDestination[16] = {};
  uint8_t remoteSource[16] = {};
  uint8_t localDestination[16] = {};
  makeContainerIPv6(outerSource, localSubnet.dpfx, localSubnet.mpfx[0], localSubnet.mpfx[1], localSubnet.mpfx[2], 0);
  makeContainerIPv6(outerDestination, localSubnet.dpfx, localSubnet.mpfx[0], localSubnet.mpfx[1], localSubnet.mpfx[2], 0x4e);
  makeContainerIPv6(localSource, localSubnet.dpfx, localSubnet.mpfx[0], localSubnet.mpfx[1], localSubnet.mpfx[2], 0x4f);
  makeContainerIPv6(remoteDestination, 0x02, 0x16, 0x25, 0x5b, 0x09);
  makeContainerIPv6(remoteSource, 0x02, 0x16, 0x25, 0x5b, 0x0a);
  makeContainerIPv6(localDestination, localSubnet.dpfx, localSubnet.mpfx[0], localSubnet.mpfx[1], localSubnet.mpfx[2], 0x4e);

  auto runIngress = [&](const std::vector<uint8_t>& frame, uint32_t mark, std::vector<uint8_t>& output) -> uint32_t {
    output.resize(frame.size() + 64u);
    struct __sk_buff context = {};
    context.mark = mark;
    LIBBPF_OPTS(bpf_test_run_opts, opts,
                .data_in = frame.data(),
                .data_out = output.data(),
                .data_size_in = static_cast<__u32>(frame.size()),
                .data_size_out = static_cast<__u32>(output.size()),
                .ctx_in = &context,
                .ctx_size_in = sizeof(context),
                .repeat = 1, );
    if (bpf_prog_test_run_opts(ingress.prog_fd, &opts) != 0)
    {
      return UINT32_MAX;
    }
    output.resize(opts.data_size_out);
    return opts.retval;
  };

  // The retired cross-cluster gateway bypass is gone: after decapsulation an
  // overlay TCP frame toward another site gets no policy exemption.
  std::vector<uint8_t> inner = makeIPv6L4EthernetFrame(localSource, remoteDestination, IPPROTO_TCP, 49'152, 60379);
  std::vector<uint8_t> transit(sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + inner.size() - sizeof(struct ethhdr));
  std::memcpy(transit.data(), inner.data(), sizeof(struct ethhdr));
  struct ipv6hdr *outer = reinterpret_cast<struct ipv6hdr *>(transit.data() + sizeof(struct ethhdr));
  outer->version = 6;
  outer->nexthdr = IPPROTO_IPV6;
  outer->hop_limit = 64;
  outer->payload_len = htons(static_cast<uint16_t>(inner.size() - sizeof(struct ethhdr)));
  std::memcpy(outer->saddr.s6_addr, outerSource, sizeof(outer->saddr.s6_addr));
  std::memcpy(outer->daddr.s6_addr, outerDestination, sizeof(outer->daddr.s6_addr));
  std::memcpy(outer + 1, inner.data() + sizeof(struct ethhdr), inner.size() - sizeof(struct ethhdr));

  std::vector<uint8_t> output = {};
  suite.expect(runIngress(transit, 0, output) == NETKIT_DROP,
               "switchboard_container_ingress_denies_decapsulated_tcp_transit");

  // Mode 2 was the retired destination allowlist. A policy still carrying it
  // fails closed even for traffic an unrestricted container would accept.
  std::vector<uint8_t> udpReply = makeIPv6L4EthernetFrame(localSource, localDestination, IPPROTO_UDP, 443, 49'152);
  policy.mode = CONTAINER_NETWORK_UNRESTRICTED;
  ingress.setArrayElement("ct_net_policy"_ctv, 0, policy);
  suite.expect(runIngress(udpReply, 0, output) == NETKIT_PASS,
               "switchboard_container_ingress_unrestricted_admits_udp_reply");
  policy.mode = CONTAINER_NETWORK_RESERVED_2;
  ingress.setArrayElement("ct_net_policy"_ctv, 0, policy);
  suite.expect(runIngress(udpReply, 0, output) == NETKIT_DROP,
               "switchboard_container_ingress_retired_mode_drops_udp_reply");

  policy.mode = CONTAINER_NETWORK_DECLARED_ONLY;
  ingress.setArrayElement("ct_net_policy"_ctv, 0, policy);
  std::vector<uint8_t> direct = makeIPv6L4EthernetFrame(remoteSource, localDestination, IPPROTO_TCP, 49'152, 60379);
  suite.expect(runIngress(direct, 0, output) == NETKIT_DROP,
               "switchboard_container_ingress_direct_cross_site_tcp_without_grant_remains_denied");
  ingress.close();
}

static bool whiteholeUnitRunsInsideIsolatedRunner(void)
{
  const char *isolated = std::getenv("PRODIGY_SWITCHBOARD_WHITEHOLE_UNIT_ISOLATED");
  const char *parentNetns = std::getenv("PRODIGY_SWITCHBOARD_WHITEHOLE_UNIT_PARENT_NETNS");
  if (isolated == nullptr || std::strcmp(isolated, "1") != 0 || parentNetns == nullptr || parentNetns[0] == '\0')
  {
    return false;
  }
  char currentNetns[128] = {};
  const ssize_t length = ::readlink("/proc/self/ns/net", currentNetns, sizeof(currentNetns) - 1);
  return length > 0 && std::strcmp(currentNetns, parentNetns) != 0;
}

int main(int argc, char **argv)
{
  if (argc == 2 && std::strcmp(argv[1], "--development-map-allocation-only") == 0)
  {
    TestSuite suite = {};
    verifyDevelopmentWhiteholeMapAllocation(suite);
    return suite.failed == 0 ? 0 : 1;
  }

  if (argc == 2 && std::strcmp(argv[1], "--binding-value-only") == 0)
  {
    TestSuite suite = {};
    verifyWhiteholeBindingValue(suite);
    return suite.failed == 0 ? 0 : 1;
  }

  if (const char *allow = std::getenv("PRODIGY_DEV_ALLOW_BPF_ATTACH"); allow == nullptr || std::strcmp(allow, "1") != 0)
  {
    std::fprintf(stderr, "SKIP: switchboard whitehole unit loads BPF programs; set PRODIGY_DEV_ALLOW_BPF_ATTACH=1 only inside an authorized isolated VM\n");
    return 77;
  }

  if (argc == 2 && std::strcmp(argv[1], "--whitehole-reply-map-only") == 0)
  {
    TestSuite suite = {};
    libbpf_set_print(switchboardWhiteholeLibbpfDiagnostics);
    exerciseWhiteholeReplyMapReuse(suite);
    return suite.failed == 0 ? 0 : 1;
  }

  if (argc == 2 && std::strcmp(argv[1], "--wormhole-gro-only") == 0)
  {
    TestSuite suite = {};
    libbpf_set_print(switchboardWhiteholeLibbpfDiagnostics);
    exerciseOwnerRelayGROSuperPacket(suite, false);
    exerciseOwnerRelayGROSuperPacket(suite, true);
    exerciseHostStackTCPReachesRemoteWormholeOnce(suite, false);
    exerciseHostStackTCPReachesRemoteWormholeOnce(suite, true);
    return suite.failed == 0 ? 0 : 1;
  }

  if (argc == 2 && std::strcmp(argv[1], "--owner-relay-reencap-only") == 0)
  {
    TestSuite suite = {};
    libbpf_set_print(switchboardWhiteholeLibbpfDiagnostics);
    exerciseKernelRefusesReencapsulatingDecapsulatedTunnel(suite, IPPROTO_UDP);
    exerciseKernelRefusesReencapsulatingDecapsulatedTunnel(suite, IPPROTO_TCP);
    exerciseHostedIngressOwnerRefusesTunnelledWormholeRelay(suite, IPPROTO_UDP);
    exerciseHostedIngressOwnerRefusesTunnelledWormholeRelay(suite, IPPROTO_TCP);
    exerciseHostEgressEncapsulatesWormholeOnce(suite, IPPROTO_UDP);
    exerciseHostEgressEncapsulatesWormholeOnce(suite, IPPROTO_TCP);
    exerciseOwnerRelayGROSuperPacket(suite, false);
    exerciseOwnerRelayGROSuperPacket(suite, true);
    exerciseHostStackTCPReachesRemoteWormholeOnce(suite, false);
    exerciseHostStackTCPReachesRemoteWormholeOnce(suite, true);
    return suite.failed == 0 ? 0 : 1;
  }

  if (argc == 2 && std::strcmp(argv[1], "--wormhole-shared-flow-only") == 0)
  {
    TestSuite suite = {};
    libbpf_set_print(switchboardWhiteholeLibbpfDiagnostics);
    exerciseWormholeSharedFlowOwnership(suite);
    return suite.failed == 0 ? 0 : 1;
  }

  if (argc == 2 && std::strcmp(argv[1], "--remote-wormhole-whitehole-client-only") == 0)
  {
    TestSuite suite = {};
    libbpf_set_print(switchboardWhiteholeLibbpfDiagnostics);
    exerciseRemoteWormholeClientRoundTrip(suite, IPPROTO_UDP, true);
    exerciseRemoteWormholeClientRoundTrip(suite, IPPROTO_TCP, true);
    exerciseRemoteWormholeClientRoundTrip(suite, IPPROTO_UDP, true, true);
    exerciseRemoteWormholeClientRoundTrip(suite, IPPROTO_TCP, true, true);
    exerciseRemoteWormholeIPv4ClientRoundTrip(suite, IPPROTO_UDP, CONTAINER_NETWORK_UNRESTRICTED);
    exerciseRemoteWormholeIPv4ClientRoundTrip(suite, IPPROTO_TCP, CONTAINER_NETWORK_UNRESTRICTED);
    exerciseRemoteWormholeIPv4ClientRoundTrip(suite, IPPROTO_UDP, CONTAINER_NETWORK_DECLARED_ONLY);
    exerciseRemoteWormholeIPv4ClientRoundTrip(suite, IPPROTO_TCP, CONTAINER_NETWORK_DECLARED_ONLY);
    exerciseRemoteWormholeClientRoundTrip(suite, IPPROTO_UDP, true, false, true);
    exerciseRemoteWormholeClientRoundTrip(suite, IPPROTO_TCP, true, false, true);
    exerciseHostedIngressOwnerRefusesTunnelledWormholeRelay(suite, IPPROTO_UDP);
    exerciseHostedIngressOwnerRefusesTunnelledWormholeRelay(suite, IPPROTO_TCP);
    exerciseHostEgressEncapsulatesWormholeOnce(suite, IPPROTO_UDP);
    exerciseHostEgressEncapsulatesWormholeOnce(suite, IPPROTO_TCP);
    exerciseKernelRefusesReencapsulatingDecapsulatedTunnel(suite, IPPROTO_UDP);
    exerciseKernelRefusesReencapsulatingDecapsulatedTunnel(suite, IPPROTO_TCP);
    return suite.failed == 0 ? 0 : 1;
  }

  if (argc == 2 && std::strcmp(argv[1], "--remote-wormhole-private-client-only") == 0)
  {
    TestSuite suite = {};
    libbpf_set_print(switchboardWhiteholeLibbpfDiagnostics);
    exerciseRemoteWormholeClientRoundTrip(suite, IPPROTO_UDP, false);
    exerciseRemoteWormholeClientRoundTrip(suite, IPPROTO_TCP, false);
    exerciseRemoteWormholeClientRoundTrip(suite, IPPROTO_UDP, true);
    exerciseRemoteWormholeClientRoundTrip(suite, IPPROTO_TCP, true);
    return suite.failed == 0 ? 0 : 1;
  }

  if (argc == 2 && std::strcmp(argv[1], "--host-ingress-paged-quic-only") == 0)
  {
    TestSuite suite = {};
    libbpf_set_print(switchboardWhiteholeLibbpfDiagnostics);
    exerciseHostIngressRemotePortalGROSegments(suite);
    exerciseHostIngressRemoteQuicPortalPagedDatagrams(suite);
    return suite.failed == 0 ? 0 : 1;
  }

  if (argc == 2 && std::strcmp(argv[1], "--host-router-load-only") == 0)
  {
    return runHostRouterEgressLoadOnly();
  }

  if (argc == 2 && std::strcmp(argv[1], "--overlay-remote-withdrawal-only") == 0)
  {
    return runOverlayRemoteWithdrawalOnly();
  }

  // The full suite opens real sockets on 198.18.0.1 and keeps a TCP SYN
  // unanswered through the unresolved veth that the isolated runner creates in
  // its private network namespace.  Never borrow whatever the caller's
  // namespace happens to provide: refuse unless that runner launched us.
  if (whiteholeUnitRunsInsideIsolatedRunner() == false)
  {
    std::fprintf(stderr,
                 "FAIL: switchboard_whitehole_unit_requires_isolated_runner "
                 "(run prodigy_switchboard_whitehole_isolated_unit.sh, which owns the private netns, bpffs and links)\n");
    return 1;
  }

  if (diagnoseHostIngressRawLoad() == false)
  {
    return 1;
  }

  TestSuite suite = {};
  // Keep verifier and map-create failures visible in isolated guest evidence.
  libbpf_set_print(switchboardWhiteholeLibbpfDiagnostics);
  verifyDevelopmentWhiteholeMapAllocation(suite);

  verifyWhiteholeBindingValue(suite);

  suite.expect(runOverlayRemoteWithdrawalOnly() == 0,
               "switchboard_overlay_remote_withdrawal_full_suite");

  String pinPath = {};
  switchboardWhiteholeReplyFlowPinPath(pinPath, 17);
  suite.expect(pinPath == "/sys/fs/bpf/prodigy_whitehole_reply_flows_17"_ctv, "switchboard_whitehole_pin_path_uses_interface_index");

  exerciseWhiteholeReplyMapReuse(suite);

  {
    String ingressObjectPath = {};
    ingressObjectPath.assign(PRODIGY_TEST_BINARY_DIR);
    ingressObjectPath.append("/host.ingress.router.dev.ebpf.o"_ctv);

    BPFProgram ingressProgram = {};
    suite.expect(ingressProgram.load(ingressObjectPath, "host_ingress"_ctv),
                 "switchboard_host_ingress_ipv4_quic_portal_loads_host_ingress_program");

    if (ingressProgram.prog_fd >= 0)
    {
      local_container_subnet6 localSubnet = {};
      localSubnet.dpfx = 0x01;
      localSubnet.mpfx[0] = 0x52;
      localSubnet.mpfx[1] = 0xdf;
      localSubnet.mpfx[2] = 0x39;
      ingressProgram.setArrayElement("lc_subnet"_ctv, 0, localSubnet);

      uint32_t redirectIfidx = 91;
      ingressProgram.setArrayElement("ct_dev_map"_ctv, 0x4e, redirectIfidx);

      struct in_addr externalAddress = {};
      struct in_addr clientAddress = {};
      suite.expect(inet_pton(AF_INET, "198.18.0.1", &externalAddress) == 1,
                   "switchboard_host_ingress_ipv4_quic_portal_external_address_parses");
      suite.expect(inet_pton(AF_INET, "203.0.113.99", &clientAddress) == 1,
                   "switchboard_host_ingress_ipv4_quic_portal_client_address_parses");

      uint8_t key[16] = {
          0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
          0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01};
      ProdigyQuicCidEncryptor encryptor = {};
      suite.expect(encryptor.setKey(key),
                   "switchboard_host_ingress_ipv4_quic_portal_encryptor_accepts_key");

      uint8_t cidContainer[5] = {localSubnet.dpfx, localSubnet.mpfx[0], localSubnet.mpfx[1], localSubnet.mpfx[2], 0x4e};
      struct sockaddr_in cidDestination = {};
      cidDestination.sin_family = AF_INET;
      cidDestination.sin_addr = externalAddress;
      cidDestination.sin_port = htons(18'443);

      uint32_t nonceCursor = 1;
      ProdigyQuicCID cid = prodigyGenerateQuicCID(encryptor,
                                                  cidContainer,
                                                  &nonceCursor,
                                                  reinterpret_cast<const struct sockaddr *>(&cidDestination),
                                                  0);
      suite.expect(cid.id_len == 16,
                   "switchboard_host_ingress_ipv4_quic_portal_generates_cid");

      portal_definition portal = {};
      portal.addr4 = externalAddress.s_addr;
      portal.port = htons(18'443);
      portal.proto = IPPROTO_UDP;

      portal_meta meta = {};
      meta.flags = F_QUIC_PORTAL;
      meta.slot = 7;

      bool portalUpdated = false;
      ingressProgram.openMap("ext_portals"_ctv, [&](int mapFD) -> void {
        portalUpdated = mapFD >= 0 && bpf_map_update_elem(mapFD, &portal, &meta, BPF_ANY) == 0;
      });
      suite.expect(portalUpdated,
                   "switchboard_host_ingress_ipv4_quic_portal_installs_portal");

      switchboard_wormhole_target_key targetKey = {};
      targetKey.slot = meta.slot;
      std::memcpy(targetKey.container, cidContainer, sizeof(targetKey.container));
      uint16_t targetPort = htons(19'443);

      bool targetUpdated = false;
      ingressProgram.openMap("wh_targets"_ctv, [&](int mapFD) -> void {
        targetUpdated = mapFD >= 0 && bpf_map_update_elem(mapFD, &targetKey, &targetPort, BPF_ANY) == 0;
      });
      suite.expect(targetUpdated,
                   "switchboard_host_ingress_ipv4_quic_portal_installs_target_port");
      suite.expect(installWormholeExposure(ingressProgram, portal, false, cidContainer, targetPort, meta.slot + 1u),
                   "switchboard_host_ingress_ipv4_quic_portal_installs_exposure");

      struct
      {
        uint32_t rk[44];
      } aesState = {};
      suite.expect(prodigyBuildQuicCidDecryptRoundKeys(key, aesState.rk),
                   "switchboard_host_ingress_ipv4_quic_portal_builds_decrypt_state");

      uint32_t decryptIndex = quicCidPortalDecryptMapIndex(meta.slot, 0);
      bool decryptUpdated = false;
      ingressProgram.openMap("quic_cid_dec"_ctv, [&](int mapFD) -> void {
        decryptUpdated = mapFD >= 0 && bpf_map_update_elem(mapFD, &decryptIndex, &aesState, BPF_ANY) == 0;
      });
      suite.expect(decryptUpdated,
                   "switchboard_host_ingress_ipv4_quic_portal_installs_decrypt_state");

      std::vector<uint8_t> frame = makeUDPv4QuicEthernetFrame(clientAddress, externalAddress, 49'152, 18'443, cid);
      std::vector<uint8_t> output(frame.size());
      LIBBPF_OPTS(bpf_test_run_opts, opts,
                  .data_in = frame.data(),
                  .data_out = output.data(),
                  .data_size_in = static_cast<__u32>(frame.size()),
                  .data_size_out = static_cast<__u32>(output.size()),
                  .repeat = 1, );

      int runResult = bpf_prog_test_run_opts(ingressProgram.prog_fd, &opts);
      suite.expect(runResult == 0,
                   "switchboard_host_ingress_ipv4_quic_portal_test_run_succeeds");
      suite.expect(opts.retval == TC_ACT_REDIRECT,
                   "switchboard_host_ingress_ipv4_quic_portal_redirects_to_container");

      if (runResult == 0 && opts.data_size_out >= sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr))
      {
        const struct ethhdr *outEth = reinterpret_cast<const struct ethhdr *>(output.data());
        const struct iphdr *outIP = reinterpret_cast<const struct iphdr *>(output.data() + sizeof(struct ethhdr));
        const struct udphdr *outUDP = reinterpret_cast<const struct udphdr *>(outIP + 1);
        suite.expect(outEth->h_proto == htons(ETH_P_IP),
                     "switchboard_host_ingress_ipv4_quic_portal_preserves_ipv4_ethertype");
        suite.expect(outIP->daddr == externalAddress.s_addr,
                     "switchboard_host_ingress_ipv4_quic_portal_preserves_external_destination");
        suite.expect(outUDP->dest == targetPort,
                     "switchboard_host_ingress_ipv4_quic_portal_rewrites_container_port");
      }

      ingressProgram.close();
    }
  }

  {
    String ingressObjectPath = {};
    ingressObjectPath.assign(PRODIGY_TEST_BINARY_DIR);
    ingressObjectPath.append("/host.ingress.router.dev.ebpf.o"_ctv);

    BPFProgram ingressProgram = {};
    suite.expect(ingressProgram.load(ingressObjectPath, "host_ingress"_ctv),
                 "switchboard_host_ingress_decapped_ipv4_quic_portal_loads_host_ingress_program");

    if (ingressProgram.prog_fd >= 0)
    {
      local_container_subnet6 localSubnet = {};
      localSubnet.dpfx = 0x01;
      localSubnet.mpfx[0] = 0x52;
      localSubnet.mpfx[1] = 0xdf;
      localSubnet.mpfx[2] = 0x39;
      ingressProgram.setArrayElement("lc_subnet"_ctv, 0, localSubnet);

      uint32_t redirectIfidx = 92;
      ingressProgram.setArrayElement("ct_dev_map"_ctv, 0x4e, redirectIfidx);

      struct in_addr externalAddress = {};
      struct in_addr clientAddress = {};
      suite.expect(inet_pton(AF_INET, "198.18.0.1", &externalAddress) == 1,
                   "switchboard_host_ingress_decapped_ipv4_quic_portal_external_address_parses");
      suite.expect(inet_pton(AF_INET, "203.0.113.99", &clientAddress) == 1,
                   "switchboard_host_ingress_decapped_ipv4_quic_portal_client_address_parses");

      uint8_t key[16] = {
          0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
          0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01};
      ProdigyQuicCidEncryptor encryptor = {};
      suite.expect(encryptor.setKey(key),
                   "switchboard_host_ingress_decapped_ipv4_quic_portal_encryptor_accepts_key");

      uint8_t cidContainer[5] = {localSubnet.dpfx, localSubnet.mpfx[0], localSubnet.mpfx[1], localSubnet.mpfx[2], 0x4e};
      struct sockaddr_in cidDestination = {};
      cidDestination.sin_family = AF_INET;
      cidDestination.sin_addr = externalAddress;
      cidDestination.sin_port = htons(443);

      uint32_t nonceCursor = 2;
      ProdigyQuicCID cid = prodigyGenerateQuicCID(encryptor,
                                                  cidContainer,
                                                  &nonceCursor,
                                                  reinterpret_cast<const struct sockaddr *>(&cidDestination),
                                                  0);
      suite.expect(cid.id_len == 16,
                   "switchboard_host_ingress_decapped_ipv4_quic_portal_generates_cid");

      portal_definition portal = {};
      portal.addr4 = externalAddress.s_addr;
      portal.port = htons(443);
      portal.proto = IPPROTO_UDP;

      portal_meta meta = {};
      meta.flags = F_QUIC_PORTAL;
      meta.slot = 9;

      bool portalUpdated = false;
      ingressProgram.openMap("ext_portals"_ctv, [&](int mapFD) -> void {
        portalUpdated = mapFD >= 0 && bpf_map_update_elem(mapFD, &portal, &meta, BPF_ANY) == 0;
      });
      suite.expect(portalUpdated,
                   "switchboard_host_ingress_decapped_ipv4_quic_portal_installs_portal");

      switchboard_wormhole_target_key targetKey = {};
      targetKey.slot = meta.slot;
      std::memcpy(targetKey.container, cidContainer, sizeof(targetKey.container));
      uint16_t targetPort = htons(19'443);

      bool targetUpdated = false;
      ingressProgram.openMap("wh_targets"_ctv, [&](int mapFD) -> void {
        targetUpdated = mapFD >= 0 && bpf_map_update_elem(mapFD, &targetKey, &targetPort, BPF_ANY) == 0;
      });
      suite.expect(targetUpdated,
                   "switchboard_host_ingress_decapped_ipv4_quic_portal_installs_target_port");
      suite.expect(installWormholeExposure(ingressProgram, portal, false, cidContainer, targetPort, meta.slot + 1u),
                   "switchboard_host_ingress_decapped_ipv4_quic_portal_installs_exposure");

      struct
      {
        uint32_t rk[44];
      } aesState = {};
      suite.expect(prodigyBuildQuicCidDecryptRoundKeys(key, aesState.rk),
                   "switchboard_host_ingress_decapped_ipv4_quic_portal_builds_decrypt_state");

      uint32_t decryptIndex = quicCidPortalDecryptMapIndex(meta.slot, 0);
      bool decryptUpdated = false;
      ingressProgram.openMap("quic_cid_dec"_ctv, [&](int mapFD) -> void {
        decryptUpdated = mapFD >= 0 && bpf_map_update_elem(mapFD, &decryptIndex, &aesState, BPF_ANY) == 0;
      });
      suite.expect(decryptUpdated,
                   "switchboard_host_ingress_decapped_ipv4_quic_portal_installs_decrypt_state");

      uint8_t outerSrc[16] = {0xfd, 0x00, 0x00, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0a};
      uint8_t outerDst[16] = {0xfd, 0x00, 0x00, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0b};
      suite.expect(installOverlayIngressPeerIPv6(ingressProgram, outerSrc, outerDst),
                   "switchboard_host_ingress_decapped_ipv4_quic_portal_authorizes_exact_overlay_peer");
      std::vector<uint8_t> frame = makeUDPv4QuicInIPv6EthernetFrame(outerSrc,
                                                                    outerDst,
                                                                    clientAddress,
                                                                    externalAddress,
                                                                    49'152,
                                                                    443,
                                                                    cid);
      std::vector<uint8_t> output(frame.size());
      LIBBPF_OPTS(bpf_test_run_opts, opts,
                  .data_in = frame.data(),
                  .data_out = output.data(),
                  .data_size_in = static_cast<__u32>(frame.size()),
                  .data_size_out = static_cast<__u32>(output.size()),
                  .repeat = 1, );

      int runResult = bpf_prog_test_run_opts(ingressProgram.prog_fd, &opts);
      suite.expect(runResult == 0,
                   "switchboard_host_ingress_decapped_ipv4_quic_portal_test_run_succeeds");
      suite.expect(opts.retval == TC_ACT_REDIRECT,
                   "switchboard_host_ingress_decapped_ipv4_quic_portal_redirects_to_container");
      suite.expect(opts.data_size_out == (frame.size() - sizeof(struct ipv6hdr)),
                   "switchboard_host_ingress_decapped_ipv4_quic_portal_decaps_outer_ipv6_before_redirect");

      if (runResult == 0 && opts.data_size_out >= sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr))
      {
        const struct ethhdr *outEth = reinterpret_cast<const struct ethhdr *>(output.data());
        const struct iphdr *outIP = reinterpret_cast<const struct iphdr *>(output.data() + sizeof(struct ethhdr));
        const struct udphdr *outUDP = reinterpret_cast<const struct udphdr *>(outIP + 1);
        suite.expect(outEth->h_proto == htons(ETH_P_IP),
                     "switchboard_host_ingress_decapped_ipv4_quic_portal_preserves_ipv4_ethertype");
        suite.expect(outIP->daddr == externalAddress.s_addr,
                     "switchboard_host_ingress_decapped_ipv4_quic_portal_preserves_external_destination");
        suite.expect(outUDP->dest == targetPort,
                     "switchboard_host_ingress_decapped_ipv4_quic_portal_rewrites_container_port");
      }

      ingressProgram.close();
    }
  }

  {
    String ingressObjectPath = {};
    ingressObjectPath.assign(PRODIGY_TEST_BINARY_DIR);
    ingressObjectPath.append("/host.ingress.router.ebpf.o"_ctv);

    BPFProgram ingressProgram = {};
    suite.expect(ingressProgram.load(ingressObjectPath, "host_ingress"_ctv),
                 "switchboard_host_ingress_overlay_local_delivery_loads_host_ingress_program");

    if (ingressProgram.prog_fd >= 0)
    {
      local_container_subnet6 localSubnet = {};
      localSubnet.dpfx = 0x01;
      localSubnet.mpfx[0] = 0x6e;
      localSubnet.mpfx[1] = 0xa2;
      localSubnet.mpfx[2] = 0x7b;
      ingressProgram.setArrayElement("lc_subnet"_ctv, 0, localSubnet);

      uint32_t redirectIfidx = 77;
      ingressProgram.setArrayElement("ct_dev_map"_ctv, 0x7e, redirectIfidx);

      uint8_t outerSrc[16] = {0x20, 0x01, 0x0d, 0xb8, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0b};
      uint8_t outerDst[16] = {0x20, 0x01, 0x0d, 0xb8, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0c};
      uint8_t innerSrc[16] = {};
      uint8_t innerDst[16] = {};
      makeContainerIPv6(innerSrc, 0x01, 0x16, 0x25, 0x5b, 0x09);
      makeContainerIPv6(innerDst, 0x01, localSubnet.mpfx[0], localSubnet.mpfx[1], localSubnet.mpfx[2], 0x7e);

      auto runTunnelFrame = [&](const std::vector<uint8_t>& candidate) -> int {
        std::vector<uint8_t> candidateOutput(candidate.size());
        struct __sk_buff context = {};
        context.ifindex = 1;
        context.ingress_ifindex = 1;
        LIBBPF_OPTS(bpf_test_run_opts, candidateOpts,
                    .data_in = candidate.data(), .data_out = candidateOutput.data(),
                    .data_size_in = static_cast<__u32>(candidate.size()), .data_size_out = static_cast<__u32>(candidateOutput.size()),
                    .ctx_in = &context, .ctx_size_in = sizeof(context), .repeat = 1, );
        if (bpf_prog_test_run_opts(ingressProgram.prog_fd, &candidateOpts) != 0) return -1;
        return candidateOpts.retval;
      };
      // Ordinary exact machine routes may use a public underlay. They are
      // admitted only through the exact ovl_peer6 tuple.
      suite.expect(runTunnelFrame(makeIPv6InIPv6EthernetFrame(outerSrc, outerDst, innerSrc, innerDst)) == TC_ACT_SHOT,
                   "switchboard_host_ingress_gua_underlay_requires_exact_ordinary_peer");
      suite.expect(installOverlayIngressPeerIPv6(ingressProgram, outerSrc, outerDst),
                   "switchboard_host_ingress_gua_underlay_authorizes_exact_ordinary_peer");

      std::vector<uint8_t> frame = makeIPv6InIPv6EthernetFrame(outerSrc, outerDst, innerSrc, innerDst);
      std::vector<uint8_t> output(frame.size());
      LIBBPF_OPTS(bpf_test_run_opts, opts,
                  .data_in = frame.data(),
                  .data_out = output.data(),
                  .data_size_in = static_cast<__u32>(frame.size()),
                  .data_size_out = static_cast<__u32>(output.size()),
                  .repeat = 1, );

      int runResult = bpf_prog_test_run_opts(ingressProgram.prog_fd, &opts);
      suite.expect(runResult == 0, "switchboard_host_ingress_overlay_local_delivery_test_run_succeeds");
      suite.expect(opts.retval == TC_ACT_REDIRECT,
                   "switchboard_host_ingress_overlay_local_delivery_redirects_to_container");
      suite.expect(opts.data_size_out == (frame.size() - sizeof(struct ipv6hdr)),
                   "switchboard_host_ingress_overlay_local_delivery_decaps_outer_ipv6_before_redirect");

      uint8_t untrustedOuterSource[16] = {};
      std::memcpy(untrustedOuterSource, outerSrc, sizeof(untrustedOuterSource));
      untrustedOuterSource[15] ^= 0x01;
      suite.expect(runTunnelFrame(makeIPv6InIPv6EthernetFrame(untrustedOuterSource, outerDst, innerSrc, innerDst)) == TC_ACT_SHOT,
                   "switchboard_host_ingress_rejects_unmapped_ordinary_gua_peer");
      // Decapsulation never relays toward another machine in the local site.
      uint8_t otherLocalMachine[16] = {};
      std::memcpy(otherLocalMachine, innerDst, sizeof(otherLocalMachine));
      otherLocalMachine[12] = 0x44;
      otherLocalMachine[13] = 0x55;
      otherLocalMachine[14] = 0x66;
      suite.expect(runTunnelFrame(makeIPv6InIPv6EthernetFrame(outerSrc, outerDst, innerSrc, otherLocalMachine)) == TC_ACT_SHOT,
                   "switchboard_host_ingress_overlay_decap_never_relays_to_other_local_machine");
      // GUA-to-GUA TCP to an undeclared endpoint (here BGP) inside an
      // ordinary overlay tuple never decapsulates or reaches the host stack.
      uint8_t publicPeer[16] = {0x26, 0x02, 0xfa, 0xc0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 2, 1};
      uint8_t publicLocal[16] = {0x26, 0x02, 0xfa, 0xc0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 1};
      std::vector<uint8_t> control = makeIPv6L4EthernetFrame(publicPeer, publicLocal, IPPROTO_TCP, 49'152, 179);
      std::vector<uint8_t> controlInOverlay(sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + control.size() - sizeof(struct ethhdr));
      std::memset(controlInOverlay.data(), 0, controlInOverlay.size());
      std::memcpy(controlInOverlay.data() + sizeof(struct ethhdr) + sizeof(struct ipv6hdr),
                  control.data() + sizeof(struct ethhdr), control.size() - sizeof(struct ethhdr));
      auto *controlEth = reinterpret_cast<struct ethhdr *>(controlInOverlay.data());
      controlEth->h_proto = htons(ETH_P_IPV6);
      auto *controlOuter = reinterpret_cast<struct ipv6hdr *>(controlEth + 1);
      controlOuter->version = 6;
      controlOuter->nexthdr = IPPROTO_IPV6;
      controlOuter->hop_limit = 64;
      controlOuter->payload_len = htons(static_cast<uint16_t>(control.size() - sizeof(struct ethhdr)));
      std::memcpy(controlOuter->saddr.s6_addr, outerSrc, sizeof(controlOuter->saddr.s6_addr));
      std::memcpy(controlOuter->daddr.s6_addr, outerDst, sizeof(controlOuter->daddr.s6_addr));
      suite.expect(runTunnelFrame(controlInOverlay) == TC_ACT_SHOT,
                   "switchboard_host_ingress_overlay_drops_inner_public_tcp_transit");

      if (runResult == 0 && opts.data_size_out >= (sizeof(struct ethhdr) + sizeof(struct ipv6hdr)))
      {
        const struct ethhdr *outEth = reinterpret_cast<const struct ethhdr *>(output.data());
        suite.expect(outEth->h_proto == htons(ETH_P_IPV6),
                     "switchboard_host_ingress_overlay_local_delivery_preserves_inner_ethertype");

        const struct ipv6hdr *outIPv6 = reinterpret_cast<const struct ipv6hdr *>(output.data() + sizeof(struct ethhdr));
        suite.expect(std::memcmp(outIPv6->daddr.s6_addr, innerDst, sizeof(outIPv6->daddr.s6_addr)) == 0,
                     "switchboard_host_ingress_overlay_local_delivery_preserves_inner_ipv6_destination");
        suite.expect(outIPv6->nexthdr == IPPROTO_NONE,
                     "switchboard_host_ingress_overlay_local_delivery_preserves_inner_next_header");
      }

      ingressProgram.close();
    }
  }

  exerciseHostIngressGenericPortal(suite, false, IPPROTO_UDP);
  exerciseHostIngressGenericPortal(suite, false, IPPROTO_TCP);
  exerciseHostIngressGenericPortal(suite, true, IPPROTO_UDP);
  exerciseHostIngressGenericPortal(suite, true, IPPROTO_TCP);
  exerciseHostIngressIPv6TCPPortalBrowserSizedPayload(suite);
  exerciseHostIngressHostedIngressRoute(suite, false, IPPROTO_UDP);
  exerciseHostIngressHostedIngressRoute(suite, false, IPPROTO_TCP);
  exerciseHostIngressHostedIngressRoute(suite, true, IPPROTO_UDP);
  exerciseHostIngressHostedIngressRoute(suite, true, IPPROTO_TCP);
  exerciseHostIngressHostedIngressBudget(suite, false, IPPROTO_UDP);
  exerciseHostIngressHostedIngressBudget(suite, false, IPPROTO_TCP);
  exerciseHostIngressHostedIngressBudget(suite, true, IPPROTO_UDP);
  exerciseHostIngressHostedIngressBudget(suite, true, IPPROTO_TCP);
  exerciseHostIngressHostedSocketException(suite);
  exerciseHostIngressRemotePortalRoute(suite, false, IPPROTO_UDP, false);
  exerciseHostIngressRemotePortalRoute(suite, false, IPPROTO_TCP, true);
  exerciseHostIngressRemotePortalRoute(suite, true, IPPROTO_UDP, false);
  exerciseHostIngressRemotePortalRoute(suite, true, IPPROTO_TCP, true);
  exerciseHostIngressRemotePortalGROSegments(suite);
  exerciseHostIngressRemoteQuicPortalPagedDatagrams(suite);
  exerciseBalancerOwnedRoutableMissPassesToKernel(suite);
  exerciseBalancerLocalIPv6PortalPassesUnchangedToHostIngress(suite);
  exerciseBalancerRemotePortalRoutesWithOverlay(suite);
  exerciseWormholeSharedFlowOwnership(suite);
  exerciseRemoteWormholeClientRoundTrip(suite, IPPROTO_UDP, false);
  exerciseRemoteWormholeClientRoundTrip(suite, IPPROTO_TCP, false);
  exerciseRemoteWormholeClientRoundTrip(suite, IPPROTO_UDP, true);
  exerciseRemoteWormholeClientRoundTrip(suite, IPPROTO_TCP, true);
  exerciseRemoteWormholeClientRoundTrip(suite, IPPROTO_UDP, true, true);
  exerciseRemoteWormholeClientRoundTrip(suite, IPPROTO_TCP, true, true);
  exerciseRemoteWormholeIPv4ClientRoundTrip(suite, IPPROTO_UDP, CONTAINER_NETWORK_UNRESTRICTED);
  exerciseRemoteWormholeIPv4ClientRoundTrip(suite, IPPROTO_TCP, CONTAINER_NETWORK_UNRESTRICTED);
  exerciseRemoteWormholeIPv4ClientRoundTrip(suite, IPPROTO_UDP, CONTAINER_NETWORK_DECLARED_ONLY);
  exerciseRemoteWormholeIPv4ClientRoundTrip(suite, IPPROTO_TCP, CONTAINER_NETWORK_DECLARED_ONLY);
  exerciseRemoteWormholeClientRoundTrip(suite, IPPROTO_UDP, true, false, true);
  exerciseRemoteWormholeClientRoundTrip(suite, IPPROTO_TCP, true, false, true);
  exerciseHostedIngressOwnerRefusesTunnelledWormholeRelay(suite, IPPROTO_UDP);
  exerciseHostedIngressOwnerRefusesTunnelledWormholeRelay(suite, IPPROTO_TCP);
  exerciseHostEgressEncapsulatesWormholeOnce(suite, IPPROTO_UDP);
  exerciseHostEgressEncapsulatesWormholeOnce(suite, IPPROTO_TCP);
  exerciseKernelRefusesReencapsulatingDecapsulatedTunnel(suite, IPPROTO_UDP);
  exerciseKernelRefusesReencapsulatingDecapsulatedTunnel(suite, IPPROTO_TCP);
  exerciseOwnerRelayGROSuperPacket(suite, false);
  exerciseOwnerRelayGROSuperPacket(suite, true);
  exerciseHostStackTCPReachesRemoteWormholeOnce(suite, false);
  exerciseHostStackTCPReachesRemoteWormholeOnce(suite, true);
  exerciseContainerIngressHasNoGatewayBypass(suite);
  exerciseWormholeTCPPromotionMapFull(suite);
  exerciseHostIngressPlainLocalIPv6(suite, IPPROTO_UDP);
  exerciseHostIngressPlainLocalIPv6(suite, IPPROTO_TCP);
  {
    String ingressObjectPath = {};
    ingressObjectPath.assign(PRODIGY_TEST_BINARY_DIR);
    ingressObjectPath.append("/host.ingress.router.ebpf.o"_ctv);

    BPFProgram ingressProgram = {};
    suite.expect(ingressProgram.load(ingressObjectPath, "host_ingress"_ctv),
                 "switchboard_host_ingress_overlay_local_delivery_live_packet_loads_host_ingress_program");

    if (ingressProgram.prog_fd >= 0)
    {
      local_container_subnet6 localSubnet = {};
      localSubnet.dpfx = 0x01;
      localSubnet.mpfx[0] = 0x52;
      localSubnet.mpfx[1] = 0xdf;
      localSubnet.mpfx[2] = 0x39;
      ingressProgram.setArrayElement("lc_subnet"_ctv, 0, localSubnet);

      uint32_t redirectIfidx = 7;
      ingressProgram.setArrayElement("ct_dev_map"_ctv, 0x4e, redirectIfidx);

      uint8_t outerSrc[16] = {0xfd, 0x00, 0x00, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0a};
      uint8_t outerDst[16] = {0xfd, 0x00, 0x00, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0b};
      uint8_t innerSrc[16] = {0xfd, 0xf8, 0xd9, 0x4c, 0x7c, 0x33, 0xe2, 0x6e, 0xca, 0x4b, 0xf5, 0x01, 0xac, 0xbe, 0xa0, 0xd2};
      uint8_t innerDst[16] = {0xfd, 0xf8, 0xd9, 0x4c, 0x7c, 0x33, 0xe2, 0x6e, 0xca, 0x4b, 0xf5, 0x01, 0x52, 0xdf, 0x39, 0x4e};
      suite.expect(installOverlayIngressPeerIPv6(ingressProgram, outerSrc, outerDst),
                   "switchboard_host_ingress_overlay_local_delivery_live_packet_authorizes_exact_overlay_peer");

      std::vector<uint8_t> frame = makeICMPv6InIPv6EthernetFrame(outerSrc, outerDst, innerSrc, innerDst);
      std::vector<uint8_t> output(frame.size());
      LIBBPF_OPTS(bpf_test_run_opts, opts,
                  .data_in = frame.data(),
                  .data_out = output.data(),
                  .data_size_in = static_cast<__u32>(frame.size()),
                  .data_size_out = static_cast<__u32>(output.size()),
                  .repeat = 1, );

      int runResult = bpf_prog_test_run_opts(ingressProgram.prog_fd, &opts);
      suite.expect(runResult == 0, "switchboard_host_ingress_overlay_local_delivery_live_packet_test_run_succeeds");
      suite.expect(opts.retval == TC_ACT_REDIRECT,
                   "switchboard_host_ingress_overlay_local_delivery_live_packet_redirects_to_container");
      suite.expect(opts.data_size_out == (frame.size() - sizeof(struct ipv6hdr)),
                   "switchboard_host_ingress_overlay_local_delivery_live_packet_decaps_outer_ipv6_before_redirect");

      if (runResult == 0 && opts.data_size_out >= (sizeof(struct ethhdr) + sizeof(struct ipv6hdr)))
      {
        const struct ethhdr *outEth = reinterpret_cast<const struct ethhdr *>(output.data());
        suite.expect(outEth->h_proto == htons(ETH_P_IPV6),
                     "switchboard_host_ingress_overlay_local_delivery_live_packet_preserves_inner_ethertype");

        const struct ipv6hdr *outIPv6 = reinterpret_cast<const struct ipv6hdr *>(output.data() + sizeof(struct ethhdr));
        suite.expect(std::memcmp(outIPv6->daddr.s6_addr, innerDst, sizeof(outIPv6->daddr.s6_addr)) == 0,
                     "switchboard_host_ingress_overlay_local_delivery_live_packet_preserves_inner_ipv6_destination");
        suite.expect(outIPv6->nexthdr == IPPROTO_ICMPV6,
                     "switchboard_host_ingress_overlay_local_delivery_live_packet_preserves_inner_next_header");
      }

      const uint8_t remoteLink[16] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10};
      const uint8_t localLink[16] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 11};
      const uint8_t localMAC[ETH_ALEN] = {2, 0, 0, 0, 0, 11};
      switchboard_overlay_machine_route reverse = {};
      reverse.family = SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6;
      reverse.use_gateway_mac = SWITCHBOARD_OVERLAY_ROUTE_ACTION_DIRECT_MAC;
      reverse.next_hop_mac[0] = 2;
      reverse.next_hop_mac[5] = 10;
      std::memcpy(reverse.source6, localLink, 16);
      std::memcpy(reverse.next_hop6, remoteLink, 16);
      switchboard_overlay_machine_route_key key = {};
      switchboardExtractOverlayMachineIdentityFromIPv6(innerSrc, &key.fragment);
      __sk_buff ingressContext = {};
      ingressContext.ifindex = 1;
      frame = makeICMPv6InIPv6EthernetFrame(remoteLink, localLink, innerSrc, innerDst);
      auto *ethernet = reinterpret_cast<ethhdr *>(frame.data());
      std::memcpy(ethernet->h_source, reverse.next_hop_mac, ETH_ALEN);
      std::memcpy(ethernet->h_dest, localMAC, ETH_ALEN);
      opts.data_in = frame.data();
      opts.data_size_in = frame.size();
      opts.data_size_out = output.size();
      opts.ctx_in = &ingressContext;
      opts.ctx_size_in = sizeof(ingressContext);
      suite.expect(installOverlayIngressPeerIPv6(ingressProgram, remoteLink, localLink) &&
                   updateProgramMapElement(ingressProgram, "ovl_mach_full"_ctv, key, reverse) &&
                   installOverlayEgressDevice(ingressProgram, localLink, ingressContext.ifindex, localMAC) &&
                   !bpf_prog_test_run_opts(ingressProgram.prog_fd, &opts) && opts.retval == TC_ACT_REDIRECT,
                   "private_link_local_delivery_uses_registered_interface_and_machine");
      opts.data_size_out = output.size();
      suite.expect(installOverlayEgressDevice(ingressProgram, localLink, ingressContext.ifindex + 1, localMAC) &&
                   !bpf_prog_test_run_opts(ingressProgram.prog_fd, &opts) && opts.retval == TC_ACT_SHOT,
                   "private_link_local_tuple_on_a_different_interface_is_not_admitted");

      ingressProgram.close();
    }
  }

  {
    String ingressObjectPath = {};
    ingressObjectPath.assign(PRODIGY_TEST_BINARY_DIR);
    ingressObjectPath.append("/container.ingress.router.ebpf.o"_ctv);

    BPFProgram ingressProgram = {};
    suite.expect(ingressProgram.load(ingressObjectPath, "ct_ingress"_ctv),
                 "switchboard_container_ingress_overlay_delivery_loads_program");

    if (ingressProgram.prog_fd >= 0)
    {
      container_network_policy networkPolicy = {};
      networkPolicy.mode = CONTAINER_NETWORK_UNRESTRICTED;
      ingressProgram.setArrayElement("ct_net_policy"_ctv, 0, networkPolicy);

      uint8_t outerSrc[16] = {0xfd, 0x00, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0b};
      uint8_t outerDst[16] = {0xfd, 0x00, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0c};
      uint8_t innerSrc[16] = {};
      uint8_t innerDst[16] = {};
      makeContainerIPv6(innerSrc, 0x01, 0x16, 0x25, 0x5b, 0x09);
      makeContainerIPv6(innerDst, 0x01, 0x6e, 0xa2, 0x7b, 0x7e);

      std::vector<uint8_t> frame = makeIPv6InIPv6EthernetFrame(outerSrc, outerDst, innerSrc, innerDst);
      std::vector<uint8_t> output(frame.size());
      LIBBPF_OPTS(bpf_test_run_opts, opts,
                  .data_in = frame.data(),
                  .data_out = output.data(),
                  .data_size_in = static_cast<__u32>(frame.size()),
                  .data_size_out = static_cast<__u32>(output.size()),
                  .repeat = 1, );

      int runResult = bpf_prog_test_run_opts(ingressProgram.prog_fd, &opts);
      suite.expect(runResult == 0, "switchboard_container_ingress_overlay_delivery_test_run_succeeds");
      suite.expect(opts.retval == 0, "switchboard_container_ingress_overlay_delivery_passes_inner_packet");
      suite.expect(opts.data_size_out == (frame.size() - sizeof(struct ipv6hdr)),
                   "switchboard_container_ingress_overlay_delivery_decaps_outer_ipv6");

      if (runResult == 0 && opts.data_size_out >= (sizeof(struct ethhdr) + sizeof(struct ipv6hdr)))
      {
        const struct ethhdr *outEth = reinterpret_cast<const struct ethhdr *>(output.data());
        const struct ipv6hdr *outIPv6 = reinterpret_cast<const struct ipv6hdr *>(output.data() + sizeof(struct ethhdr));
        suite.expect(outEth->h_proto == htons(ETH_P_IPV6),
                     "switchboard_container_ingress_overlay_delivery_preserves_inner_ethertype");
        suite.expect(std::memcmp(outIPv6->daddr.s6_addr, innerDst, sizeof(outIPv6->daddr.s6_addr)) == 0,
                     "switchboard_container_ingress_overlay_delivery_preserves_inner_ipv6_destination");
        suite.expect(outIPv6->nexthdr == IPPROTO_NONE,
                     "switchboard_container_ingress_overlay_delivery_preserves_inner_next_header");
      }

      ingressProgram.close();
    }
  }

  suite.expect((switchboardPacketRewriteStoreFlags() & BPF_F_RECOMPUTE_CSUM) != 0, "switchboard_packet_rewrite_store_flags_recompute_checksum");
  suite.expect((switchboardPacketRewriteStoreFlags() & BPF_F_INVALIDATE_HASH) != 0, "switchboard_packet_rewrite_store_flags_invalidate_hash");
  suite.expect((switchboardAdjustRoomPreserveOffloadFlags() & BPF_F_ADJ_ROOM_NO_CSUM_RESET) != 0, "switchboard_adjust_room_preserves_checksum_offload");
  suite.expect((switchboardAdjustRoomPreserveOffloadFlags() & BPF_F_ADJ_ROOM_FIXED_GSO) != 0, "switchboard_adjust_room_preserves_gso");
  suite.expect((switchboardOverlayEncapAdjustRoomFlagsIPv6() & BPF_F_ADJ_ROOM_ENCAP_L3_IPV6) != 0, "switchboard_overlay_encap_ipv6_sets_l3_flag");
  suite.expect((switchboardOverlayEncapAdjustRoomFlagsIPv6() & BPF_F_ADJ_ROOM_NO_CSUM_RESET) != 0, "switchboard_overlay_encap_ipv6_preserves_checksum_offload");
  suite.expect((switchboardOverlayEncapAdjustRoomFlagsIPv6() & BPF_F_ADJ_ROOM_FIXED_GSO) == 0, "switchboard_overlay_encap_ipv6_clears_gso");
  suite.expect((switchboardOverlayEncapAdjustRoomFlagsIPv4() & BPF_F_ADJ_ROOM_ENCAP_L3_IPV4) != 0, "switchboard_overlay_encap_ipv4_sets_l3_flag");
  suite.expect((switchboardOverlayEncapAdjustRoomFlagsIPv4() & BPF_F_ADJ_ROOM_NO_CSUM_RESET) != 0, "switchboard_overlay_encap_ipv4_preserves_checksum_offload");
  suite.expect((switchboardOverlayEncapAdjustRoomFlagsIPv4() & BPF_F_ADJ_ROOM_FIXED_GSO) == 0, "switchboard_overlay_encap_ipv4_clears_gso");
  suite.expect(switchboardOverlayEncapOffloadFlags(true, true, IPPROTO_TCP) == (BPF_F_ADJ_ROOM_ENCAP_L4_GRE | BPF_F_ADJ_ROOM_FIXED_GSO),
               "switchboard_overlay_wormhole_gso_encap_marks_gre_and_keeps_segment_size");
  suite.expect(switchboardOverlayEncapOffloadFlags(false, true, IPPROTO_TCP) == BPF_F_ADJ_ROOM_ENCAP_L4_GRE,
               "switchboard_overlay_wormhole_encap_marks_gre_header");
  suite.expect(switchboardOverlayEncapOffloadFlags(true, false, IPPROTO_UDP) == BPF_F_ADJ_ROOM_FIXED_GSO,
               "switchboard_overlay_udp_gso_encap_keeps_datagram_size");
  suite.expect(switchboardOverlayEncapOffloadFlags(true, false, IPPROTO_TCP) == 0,
               "switchboard_overlay_private_tcp_gso_encap_lets_kernel_lower_mss");
  suite.expect(switchboardPacketBudgetLargestL3Packet(64'000u, 20u, 32u, 1'396u) == 1'448u,
               "switchboard_packet_budget_measures_gso_super_packet_per_segment");
  suite.expect(switchboardPacketBudgetLargestL3Packet(1'200u, 20u, 20u, 0u) == 1'200u,
               "switchboard_packet_budget_measures_plain_packet_whole");
  suite.expect(switchboardPacketBudgetLargestL3Packet(900u, 20u, 20u, 1'400u) == 900u,
               "switchboard_packet_budget_caps_single_short_gso_segment_at_packet_length");

  {
    uint8_t wormholeSource[16] = {};
    std::memcpy(wormholeSource, container_network_subnet6.value, sizeof(container_network_subnet6.value));
    wormholeSource[11] = 0x7a;
    wormholeSource[12] = 0x01;
    wormholeSource[13] = 0x02;
    wormholeSource[14] = 0x03;
    wormholeSource[15] = 0x11;

    uint8_t internalDestination[16] = {};
    std::memcpy(internalDestination, container_network_subnet6.value, sizeof(container_network_subnet6.value));
    internalDestination[11] = 0x7a;
    internalDestination[12] = 0x01;
    internalDestination[13] = 0x02;
    internalDestination[14] = 0x03;
    internalDestination[15] = 0x22;

    uint8_t remoteMachineDestination[16] = {};
    std::memcpy(remoteMachineDestination, container_network_subnet6.value, sizeof(container_network_subnet6.value));
    remoteMachineDestination[11] = 0x7a;
    remoteMachineDestination[12] = 0x09;
    remoteMachineDestination[13] = 0x08;
    remoteMachineDestination[14] = 0x07;
    remoteMachineDestination[15] = 0x33;

    local_container_subnet6 localSubnet = {};
    localSubnet.dpfx = 0x7a;
    localSubnet.mpfx[0] = 0x01;
    localSubnet.mpfx[1] = 0x02;
    localSubnet.mpfx[2] = 0x03;

    uint8_t externalDestination[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x77};
    uint8_t externalSource[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x44};

    suite.expect(switchboardWormholeSourceRewriteEligibleIPv6(wormholeSource, internalDestination), "switchboard_wormhole_rewrite_allows_internal_destination");
    suite.expect(switchboardContainerIPv6TargetsLocalMachine(internalDestination, &localSubnet), "switchboard_wormhole_rewrite_internal_destination_is_same_machine");
    suite.expect(switchboardContainerIPv6TargetsRemoteMachine(remoteMachineDestination, &localSubnet), "switchboard_wormhole_rewrite_remote_destination_is_other_machine");
    suite.expect(switchboardWormholeSourceRewriteEligibleIPv6(wormholeSource, remoteMachineDestination), "switchboard_wormhole_rewrite_allows_remote_machine_container_destination");
    suite.expect(switchboardWormholeSourceRewriteEligibleIPv6(wormholeSource, externalDestination), "switchboard_wormhole_rewrite_allows_external_destination");
    suite.expect(switchboardWormholeSourceRewriteEligibleIPv6(externalSource, internalDestination) == false, "switchboard_wormhole_rewrite_rejects_non_container_source");
  }

  {
    uint8_t src[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0x01, 0x00, 0, 0, 0, 0x0b};
    uint8_t dst[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x84, 0x43};
    uint8_t rewrittenSrc[16] = {0xfd, 0xf8, 0xd9, 0x4c, 0x7c, 0x33, 0xe2, 0x6e, 0xca, 0x4b, 0xf5, 0x01, 0xb1, 0x31, 0xc7, 0xcb};
    uint8_t payload[8] = {'w', 'o', 'r', 'm', 'h', 'o', 'l', 'e'};

    struct udphdr udp = {};
    udp.source = htons(8443);
    udp.dest = htons(35'076);
    udp.len = htons(sizeof(udp) + sizeof(payload));

    uint8_t udpSegment[sizeof(udp) + sizeof(payload)] = {};
    memcpy(udpSegment, &udp, sizeof(udp));
    memcpy(udpSegment + sizeof(udp), payload, sizeof(payload));
    reinterpret_cast<struct udphdr *>(udpSegment)->check = htons(checksumIPv6Transport(src, dst, IPPROTO_UDP, udpSegment, sizeof(udpSegment)));

    struct udphdr updatedUDP = *reinterpret_cast<struct udphdr *>(udpSegment);
    uint16_t originalUDPChecksum = updatedUDP.check;
    uint16_t rewrittenUDPPort = htons(443);
    updatedUDP.check = replace_l4_checksum_word16(updatedUDP.check, updatedUDP.source, rewrittenUDPPort);
    updatedUDP.check = replaceChecksumIPv6AddressIncremental(updatedUDP.check, src, rewrittenSrc);
    updatedUDP.source = rewrittenUDPPort;

    uint8_t expectedUDPSegment[sizeof(updatedUDP) + sizeof(payload)] = {};
    memcpy(expectedUDPSegment, &updatedUDP, sizeof(updatedUDP));
    memcpy(expectedUDPSegment + sizeof(updatedUDP), payload, sizeof(payload));
    reinterpret_cast<struct udphdr *>(expectedUDPSegment)->check = 0;
    uint16_t expectedUDPChecksum = htons(checksumIPv6Transport(rewrittenSrc, dst, IPPROTO_UDP, expectedUDPSegment, sizeof(expectedUDPSegment)));

    suite.expect(originalUDPChecksum != expectedUDPChecksum, "switchboard_wormhole_udp_source_rewrite_changes_checksum");
    suite.expect(updatedUDP.check == expectedUDPChecksum, "switchboard_wormhole_udp_source_rewrite_matches_full_checksum");
  }

  {
    uint8_t src[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0x01, 0x00, 0, 0, 0, 0x0b};
    uint8_t dst[16] = {0xfd, 0xf8, 0xd9, 0x4c, 0x7c, 0x33, 0xe2, 0x6e, 0xca, 0x4b, 0xf5, 0x01, 0x6e, 0x1f, 0xdd, 0x55};
    uint8_t rewrittenSrc[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xc};

    constexpr size_t payloadSize = 2037;
    std::vector<uint8_t> payload(payloadSize);
    for (size_t index = 0; index < payload.size(); index += 1)
    {
      payload[index] = static_cast<uint8_t>((index * 37u + 11u) & 0xffu);
    }

    struct udphdr udp = {};
    udp.source = htons(8443);
    udp.dest = htons(34'267);
    udp.len = htons(sizeof(udp) + payload.size());

    std::vector<uint8_t> udpSegment(sizeof(udp) + payload.size());
    std::memcpy(udpSegment.data(), &udp, sizeof(udp));
    std::memcpy(udpSegment.data() + sizeof(udp), payload.data(), payload.size());
    reinterpret_cast<struct udphdr *>(udpSegment.data())->check = htons(checksumIPv6Transport(src, dst, IPPROTO_UDP, udpSegment.data(), udpSegment.size()));

    struct udphdr updatedUDP = *reinterpret_cast<struct udphdr *>(udpSegment.data());
    uint16_t originalUDPChecksum = updatedUDP.check;
    uint16_t rewrittenUDPPort = htons(443);
    updatedUDP.check = replace_l4_checksum_word16(updatedUDP.check, updatedUDP.source, rewrittenUDPPort);
    updatedUDP.check = replaceChecksumIPv6AddressIncremental(updatedUDP.check, src, rewrittenSrc);
    updatedUDP.source = rewrittenUDPPort;

    std::vector<uint8_t> expectedUDPSegment(sizeof(updatedUDP) + payload.size());
    std::memcpy(expectedUDPSegment.data(), &updatedUDP, sizeof(updatedUDP));
    std::memcpy(expectedUDPSegment.data() + sizeof(updatedUDP), payload.data(), payload.size());
    reinterpret_cast<struct udphdr *>(expectedUDPSegment.data())->check = 0;
    uint16_t expectedUDPChecksum = htons(checksumIPv6Transport(rewrittenSrc, dst, IPPROTO_UDP, expectedUDPSegment.data(), expectedUDPSegment.size()));

    suite.expect(originalUDPChecksum != expectedUDPChecksum, "switchboard_wormhole_udp_large_source_rewrite_changes_checksum");
    suite.expect(updatedUDP.check == expectedUDPChecksum, "switchboard_wormhole_udp_large_source_rewrite_matches_full_checksum");
  }

  {
    uint8_t src[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x44};
    uint8_t dst[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0x01, 0x00, 0, 0, 0, 0x0b};
    uint8_t rewrittenDst[16] = {0xfd, 0xf8, 0xd9, 0x4c, 0x7c, 0x33, 0xe2, 0x6e, 0xca, 0x4b, 0xf5, 0x01, 0x01, 0x1f, 0x63, 0x5b};
    uint8_t payload[8] = {'i', 'n', 'g', 'r', 'e', 's', 's', '!'};

    struct udphdr udp = {};
    udp.source = htons(51'515);
    udp.dest = htons(443);
    udp.len = htons(sizeof(udp) + sizeof(payload));

    uint8_t udpSegment[sizeof(udp) + sizeof(payload)] = {};
    memcpy(udpSegment, &udp, sizeof(udp));
    memcpy(udpSegment + sizeof(udp), payload, sizeof(payload));
    reinterpret_cast<struct udphdr *>(udpSegment)->check = htons(checksumIPv6Transport(src, dst, IPPROTO_UDP, udpSegment, sizeof(udpSegment)));

    struct udphdr updatedUDP = *reinterpret_cast<struct udphdr *>(udpSegment);
    uint16_t originalUDPChecksum = updatedUDP.check;
    updatedUDP.check = replaceChecksumIPv6AddressIncremental(updatedUDP.check, dst, rewrittenDst);
    updatedUDP.check = replace_l4_checksum_word16(updatedUDP.check, updatedUDP.dest, htons(8443));
    updatedUDP.dest = htons(8443);

    uint8_t expectedUDPSegment[sizeof(updatedUDP) + sizeof(payload)] = {};
    memcpy(expectedUDPSegment, &updatedUDP, sizeof(updatedUDP));
    memcpy(expectedUDPSegment + sizeof(updatedUDP), payload, sizeof(payload));
    reinterpret_cast<struct udphdr *>(expectedUDPSegment)->check = 0;
    uint16_t expectedUDPChecksum = htons(checksumIPv6Transport(src, rewrittenDst, IPPROTO_UDP, expectedUDPSegment, sizeof(expectedUDPSegment)));

    suite.expect(originalUDPChecksum != expectedUDPChecksum, "switchboard_wormhole_udp_ipv6_target_rewrite_changes_checksum");
    suite.expect(updatedUDP.check == expectedUDPChecksum, "switchboard_wormhole_udp_ipv6_target_rewrite_matches_full_checksum");
  }

  {
    uint8_t src[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x77};
    uint8_t dst[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x19, 0x84};

    struct tcphdr tcp = {};
    tcp.source = htons(8443);
    tcp.dest = htons(50'000);
    tcp.seq = htonl(0x11223344);
    tcp.ack_seq = htonl(0x55667788);
    tcp.doff = sizeof(tcp) / 4;
    tcp.syn = 1;
    tcp.ack = 1;
    tcp.window = htons(4096);

    uint8_t tcpSegment[sizeof(tcp)] = {};
    memcpy(tcpSegment, &tcp, sizeof(tcp));
    reinterpret_cast<struct tcphdr *>(tcpSegment)->check = htons(checksumIPv6Transport(src, dst, IPPROTO_TCP, tcpSegment, sizeof(tcpSegment)));

    struct tcphdr updatedTCP = *reinterpret_cast<struct tcphdr *>(tcpSegment);
    uint16_t originalTCPChecksum = updatedTCP.check;
    uint16_t rewrittenTCPPort = htons(443);
    updatedTCP.check = replace_l4_checksum_word16(updatedTCP.check, updatedTCP.source, rewrittenTCPPort);
    updatedTCP.source = rewrittenTCPPort;

    uint8_t expectedTCPSegment[sizeof(updatedTCP)] = {};
    memcpy(expectedTCPSegment, &updatedTCP, sizeof(updatedTCP));
    reinterpret_cast<struct tcphdr *>(expectedTCPSegment)->check = 0;
    uint16_t expectedTCPChecksum = htons(checksumIPv6Transport(src, dst, IPPROTO_TCP, expectedTCPSegment, sizeof(expectedTCPSegment)));

    suite.expect(originalTCPChecksum != expectedTCPChecksum, "switchboard_wormhole_tcp_port_rewrite_changes_checksum");
    suite.expect(updatedTCP.check == expectedTCPChecksum, "switchboard_wormhole_tcp_port_rewrite_matches_full_checksum");
  }

  {
    uint8_t src[16] = {0xfd, 0xf8, 0xd9, 0x4c, 0x7c, 0x33, 0xe2, 0x6e, 0xca, 0x4b, 0xf5, 0x01, 0x01, 0x1f, 0x63, 0x5b};
    uint8_t rewrittenSrc[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0x01, 0x00, 0, 0, 0, 0x0b};
    uint8_t dst[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x77};

    struct tcphdr tcp = {};
    tcp.source = htons(8443);
    tcp.dest = htons(50'000);
    tcp.seq = htonl(0x11223344);
    tcp.ack_seq = htonl(0x55667788);
    tcp.doff = sizeof(tcp) / 4;
    tcp.syn = 1;
    tcp.ack = 1;
    tcp.window = htons(4096);

    uint8_t tcpSegment[sizeof(tcp)] = {};
    memcpy(tcpSegment, &tcp, sizeof(tcp));
    reinterpret_cast<struct tcphdr *>(tcpSegment)->check = htons(checksumIPv6Transport(src, dst, IPPROTO_TCP, tcpSegment, sizeof(tcpSegment)));

    struct tcphdr updatedTCP = *reinterpret_cast<struct tcphdr *>(tcpSegment);
    uint16_t originalTCPChecksum = updatedTCP.check;
    updatedTCP.check = replace_l4_checksum_portable(updatedTCP.check, src, rewrittenSrc, sizeof(rewrittenSrc));
    updatedTCP.check = replace_l4_checksum_word16(updatedTCP.check, updatedTCP.source, htons(443));
    updatedTCP.source = htons(443);

    uint8_t expectedTCPSegment[sizeof(updatedTCP)] = {};
    memcpy(expectedTCPSegment, &updatedTCP, sizeof(updatedTCP));
    reinterpret_cast<struct tcphdr *>(expectedTCPSegment)->check = 0;
    uint16_t expectedTCPChecksum = htons(checksumIPv6Transport(rewrittenSrc, dst, IPPROTO_TCP, expectedTCPSegment, sizeof(expectedTCPSegment)));

    suite.expect(originalTCPChecksum != expectedTCPChecksum, "switchboard_wormhole_tcp_ipv6_source_rewrite_changes_checksum");
    suite.expect(updatedTCP.check == expectedTCPChecksum, "switchboard_wormhole_tcp_ipv6_source_rewrite_matches_full_checksum");
  }

  {
    uint8_t src[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x44};
    uint8_t dst[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0x01, 0x00, 0, 0, 0, 0x0b};
    uint8_t rewrittenDst[16] = {0xfd, 0xf8, 0xd9, 0x4c, 0x7c, 0x33, 0xe2, 0x6e, 0xca, 0x4b, 0xf5, 0x01, 0x01, 0x1f, 0x63, 0x5b};
    uint8_t payload[12] = {'p', 'a', 'r', 't', 'i', 'a', 'l', '-', 'u', 'd', 'p', '!'};

    struct udphdr udp = {};
    udp.source = htons(51'515);
    udp.dest = htons(443);
    udp.len = htons(sizeof(udp) + sizeof(payload));
    udp.check = 0;

    uint8_t rewrittenSegment[sizeof(udp) + sizeof(payload)] = {};
    memcpy(rewrittenSegment, &udp, sizeof(udp));
    memcpy(rewrittenSegment + sizeof(udp), payload, sizeof(payload));
    reinterpret_cast<struct udphdr *>(rewrittenSegment)->check =
        htons(checksumIPv6Transport(src, dst, IPPROTO_UDP, rewrittenSegment, sizeof(rewrittenSegment)));
    reinterpret_cast<struct udphdr *>(rewrittenSegment)->dest = htons(8443);

    uint8_t expectedSegment[sizeof(rewrittenSegment)] = {};
    memcpy(expectedSegment, rewrittenSegment, sizeof(expectedSegment));
    reinterpret_cast<struct udphdr *>(expectedSegment)->check = 0;
    uint16_t expectedChecksum = htons(checksumIPv6Transport(src, rewrittenDst, IPPROTO_UDP, expectedSegment, sizeof(expectedSegment)));

    struct udphdr incremental = *reinterpret_cast<struct udphdr *>(rewrittenSegment);
    incremental.check = replace_l4_checksum_portable(incremental.check, dst, rewrittenDst, sizeof(rewrittenDst));
    incremental.check = replace_l4_checksum_word16(incremental.check, htons(443), htons(8443));

    suite.expect(incremental.check == expectedChecksum, "switchboard_wormhole_udp_incremental_rewrite_matches_expected_checksum");
  }

  {
    uint8_t rewrittenSrc[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0x01, 0x00, 0, 0, 0, 0x0b};
    uint8_t dst[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x77};
    uint8_t src[16] = {0xfd, 0xf8, 0xd9, 0x4c, 0x7c, 0x33, 0xe2, 0x6e, 0xca, 0x4b, 0xf5, 0x01, 0x01, 0x1f, 0x63, 0x5b};

    struct tcphdr tcp = {};
    tcp.source = htons(8443);
    tcp.dest = htons(50'000);
    tcp.seq = htonl(0xCAFEBABEu);
    tcp.ack_seq = htonl(0x10203040u);
    tcp.doff = sizeof(tcp) / 4;
    tcp.syn = 1;
    tcp.window = htons(8192);
    tcp.check = 0;

    uint8_t rewrittenSegment[sizeof(tcp)] = {};
    memcpy(rewrittenSegment, &tcp, sizeof(tcp));
    reinterpret_cast<struct tcphdr *>(rewrittenSegment)->check =
        htons(checksumIPv6Transport(src, dst, IPPROTO_TCP, rewrittenSegment, sizeof(rewrittenSegment)));
    reinterpret_cast<struct tcphdr *>(rewrittenSegment)->source = htons(443);

    uint8_t expectedSegment[sizeof(rewrittenSegment)] = {};
    memcpy(expectedSegment, rewrittenSegment, sizeof(expectedSegment));
    reinterpret_cast<struct tcphdr *>(expectedSegment)->check = 0;
    uint16_t expectedChecksum = htons(checksumIPv6Transport(rewrittenSrc, dst, IPPROTO_TCP, expectedSegment, sizeof(expectedSegment)));

    struct tcphdr incremental = *reinterpret_cast<struct tcphdr *>(rewrittenSegment);
    incremental.check = replace_l4_checksum_portable(incremental.check, src, rewrittenSrc, sizeof(rewrittenSrc));
    incremental.check = replace_l4_checksum_word16(incremental.check, htons(8443), htons(443));

    suite.expect(incremental.check == expectedChecksum, "switchboard_wormhole_tcp_incremental_rewrite_matches_expected_checksum");
  }

  {
    uint8_t src[16] = {0x20, 0x01, 0x0d, 0xb8, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
    uint8_t dst[16] = {0x20, 0x01, 0x0d, 0xb8, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0b};
    uint8_t rewrittenDst[16] = {0xfd, 0xf8, 0xd9, 0x4c, 0x7c, 0x33, 0xe2, 0x6e, 0xca, 0x4b, 0xf5, 0x01, 0x12, 0xc3, 0x87, 0x62};
    std::array<uint8_t, 1232> payload = {};

    for (size_t index = 0; index < payload.size(); ++index)
    {
      payload[index] = static_cast<uint8_t>((index * 17u + 3u) & 0xffu);
    }

    struct udphdr udp = {};
    udp.source = htons(47'957);
    udp.dest = htons(443);
    udp.len = htons(sizeof(udp) + payload.size());

    std::array<uint8_t, sizeof(udp) + payload.size()> originalSegment = {};
    memcpy(originalSegment.data(), &udp, sizeof(udp));
    memcpy(originalSegment.data() + sizeof(udp), payload.data(), payload.size());
    reinterpret_cast<struct udphdr *>(originalSegment.data())->check = htons(checksumIPv6Transport(
        src,
        dst,
        IPPROTO_UDP,
        originalSegment.data(),
        originalSegment.size()));

    std::array<uint8_t, originalSegment.size()> rewrittenSegment = originalSegment;
    reinterpret_cast<struct udphdr *>(rewrittenSegment.data())->dest = htons(8443);

    std::array<uint8_t, originalSegment.size()> expectedSegment = rewrittenSegment;
    reinterpret_cast<struct udphdr *>(expectedSegment.data())->check = 0;
    uint16_t expectedChecksum = htons(checksumIPv6Transport(
        src,
        rewrittenDst,
        IPPROTO_UDP,
        expectedSegment.data(),
        expectedSegment.size()));

    struct udphdr incremental = *reinterpret_cast<const struct udphdr *>(originalSegment.data());
    incremental.check = replace_l4_checksum_portable(incremental.check, dst, rewrittenDst, sizeof(rewrittenDst));
    incremental.check = replace_l4_checksum_word16(incremental.check, htons(443), htons(8443));
    suite.expect(incremental.check == expectedChecksum, "switchboard_wormhole_udp_quic_portal_incremental_rewrite_matches_expected_checksum");
  }

  {
    uint8_t rewrittenSrc[16] = {0x20, 0x01, 0x0d, 0xb8, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0b};
    uint8_t dst[16] = {0xfd, 0xf8, 0xd9, 0x4c, 0x7c, 0x33, 0xe2, 0x6e, 0xca, 0x4b, 0xf5, 0x01, 0x9e, 0x98, 0xca, 0xc3};
    uint8_t src[16] = {0xfd, 0xf8, 0xd9, 0x4c, 0x7c, 0x33, 0xe2, 0x6e, 0xca, 0x4b, 0xf5, 0x01, 0xcc, 0x5a, 0xb2, 0x89};
    std::array<uint8_t, 2037> payload = {};

    for (size_t index = 0; index < payload.size(); ++index)
    {
      payload[index] = static_cast<uint8_t>((index * 13u + 7u) & 0xffu);
    }

    struct udphdr udp = {};
    udp.source = htons(8443);
    udp.dest = htons(42'264);
    udp.len = htons(sizeof(udp) + payload.size());
    udp.check = 0;

    std::array<uint8_t, sizeof(udp) + payload.size()> rewrittenSegment = {};
    memcpy(rewrittenSegment.data(), &udp, sizeof(udp));
    memcpy(rewrittenSegment.data() + sizeof(udp), payload.data(), payload.size());
    reinterpret_cast<struct udphdr *>(rewrittenSegment.data())->check = htons(checksumIPv6Transport(
        src, dst, IPPROTO_UDP, rewrittenSegment.data(), rewrittenSegment.size()));
    reinterpret_cast<struct udphdr *>(rewrittenSegment.data())->source = htons(443);

    std::array<uint8_t, rewrittenSegment.size()> expectedSegment = rewrittenSegment;
    reinterpret_cast<struct udphdr *>(expectedSegment.data())->check = 0;
    uint16_t expectedChecksum = htons(checksumIPv6Transport(
        rewrittenSrc,
        dst,
        IPPROTO_UDP,
        expectedSegment.data(),
        expectedSegment.size()));

    struct udphdr incremental = *reinterpret_cast<const struct udphdr *>(rewrittenSegment.data());
    incremental.check = replace_l4_checksum_portable(incremental.check, src, rewrittenSrc, sizeof(rewrittenSrc));
    incremental.check = replace_l4_checksum_word16(incremental.check, htons(8443), htons(443));

    suite.expect(rewrittenSegment.size() == 2045u, "switchboard_wormhole_udp_quic_source_rewrite_segment_size_matches_live_path");
    suite.expect(incremental.check == expectedChecksum, "switchboard_wormhole_udp_quic_source_incremental_rewrite_matches_expected_checksum");
  }

  {
    uint8_t rewrittenSrc[16] = {0x20, 0x01, 0x0d, 0xb8, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0a};
    uint8_t dst[16] = {0xfd, 0xf8, 0xd9, 0x4c, 0x7c, 0x33, 0xe2, 0x6e, 0xca, 0x4b, 0xf5, 0x01, 0xda, 0x7b, 0xae, 0x2c};
    uint8_t src[16] = {0xfd, 0xf8, 0xd9, 0x4c, 0x7c, 0x33, 0xe2, 0x6e, 0xca, 0x4b, 0xf5, 0x01, 0x8e, 0xdc, 0x41, 0x3a};
    std::array<uint8_t, 2035> payload = {};

    for (size_t index = 0; index < payload.size(); ++index)
    {
      payload[index] = static_cast<uint8_t>((index * 13u + 31u) & 0xffu);
    }

    struct udphdr udp = {};
    udp.source = htons(8443);
    udp.dest = htons(35'644);
    udp.len = htons(sizeof(udp) + payload.size());
    udp.check = 0;

    std::array<uint8_t, sizeof(udp) + payload.size()> rewrittenSegment = {};
    memcpy(rewrittenSegment.data(), &udp, sizeof(udp));
    memcpy(rewrittenSegment.data() + sizeof(udp), payload.data(), payload.size());
    reinterpret_cast<struct udphdr *>(rewrittenSegment.data())->check = htons(checksumIPv6Transport(
        src, dst, IPPROTO_UDP, rewrittenSegment.data(), rewrittenSegment.size()));
    reinterpret_cast<struct udphdr *>(rewrittenSegment.data())->source = htons(443);

    std::array<uint8_t, rewrittenSegment.size()> expectedSegment = rewrittenSegment;
    reinterpret_cast<struct udphdr *>(expectedSegment.data())->check = 0;
    uint16_t expectedChecksum = htons(checksumIPv6Transport(
        rewrittenSrc,
        dst,
        IPPROTO_UDP,
        expectedSegment.data(),
        expectedSegment.size()));

    struct udphdr incremental = *reinterpret_cast<const struct udphdr *>(rewrittenSegment.data());
    incremental.check = replace_l4_checksum_portable(incremental.check, src, rewrittenSrc, sizeof(rewrittenSrc));
    incremental.check = replace_l4_checksum_word16(incremental.check, htons(8443), htons(443));

    suite.expect(rewrittenSegment.size() == 2043u, "switchboard_wormhole_udp_quic_source_rewrite_application_reply_segment_size_matches_capture");
    suite.expect(incremental.check == expectedChecksum, "switchboard_wormhole_udp_quic_source_incremental_rewrite_matches_application_reply_capture");
  }

  {
    uint8_t rewrittenSrc[16] = {0x20, 0x01, 0x0d, 0xb8, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0b};
    uint8_t dst[16] = {0xfd, 0xf8, 0xd9, 0x4c, 0x7c, 0x33, 0xe2, 0x6e, 0xca, 0x4b, 0xf5, 0x01, 0xa8, 0xe8, 0x59, 0x6f};
    uint8_t src[16] = {0xfd, 0xf8, 0xd9, 0x4c, 0x7c, 0x33, 0xe2, 0x6e, 0xca, 0x4b, 0xf5, 0x01, 0x71, 0x1f, 0x40, 0x89};
    std::array<uint8_t, 2042> payload = {};

    for (size_t index = 0; index < payload.size(); ++index)
    {
      payload[index] = static_cast<uint8_t>((index * 17u + 19u) & 0xffu);
    }

    struct udphdr udp = {};
    udp.source = htons(8443);
    udp.dest = htons(52'262);
    udp.len = htons(sizeof(udp) + payload.size());
    udp.check = 0;

    std::array<uint8_t, sizeof(udp) + payload.size()> rewrittenSegment = {};
    memcpy(rewrittenSegment.data(), &udp, sizeof(udp));
    memcpy(rewrittenSegment.data() + sizeof(udp), payload.data(), payload.size());
    reinterpret_cast<struct udphdr *>(rewrittenSegment.data())->check = htons(checksumIPv6Transport(
        src, dst, IPPROTO_UDP, rewrittenSegment.data(), rewrittenSegment.size()));
    reinterpret_cast<struct udphdr *>(rewrittenSegment.data())->source = htons(443);

    std::array<uint8_t, rewrittenSegment.size()> expectedSegment = rewrittenSegment;
    reinterpret_cast<struct udphdr *>(expectedSegment.data())->check = 0;
    uint16_t expectedChecksum = htons(checksumIPv6Transport(
        rewrittenSrc,
        dst,
        IPPROTO_UDP,
        expectedSegment.data(),
        expectedSegment.size()));

    struct udphdr incremental = *reinterpret_cast<const struct udphdr *>(rewrittenSegment.data());
    incremental.check = replace_l4_checksum_portable(incremental.check, src, rewrittenSrc, sizeof(rewrittenSrc));
    incremental.check = replace_l4_checksum_word16(incremental.check, htons(8443), htons(443));

    suite.expect(rewrittenSegment.size() == 2050u, "switchboard_wormhole_udp_quic_source_rewrite_current_live_segment_size_matches_capture");
    suite.expect(incremental.check == expectedChecksum, "switchboard_wormhole_udp_quic_source_incremental_rewrite_matches_expected_checksum_at_current_live_size");
  }

  {
    uint8_t rewrittenSrc[16] = {0x20, 0x01, 0x0d, 0xb8, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0c};
    uint8_t dst[16] = {0xfd, 0xf8, 0xd9, 0x4c, 0x7c, 0x33, 0xe2, 0x6e, 0xca, 0x4b, 0xf5, 0x01, 0x69, 0x06, 0x98, 0x73};
    uint8_t src[16] = {0xfd, 0xf8, 0xd9, 0x4c, 0x7c, 0x33, 0xe2, 0x6e, 0xca, 0x4b, 0xf5, 0x01, 0x69, 0x06, 0x98, 0xb8};
    std::array<uint8_t, 2041> payload = {};

    for (size_t index = 0; index < payload.size(); ++index)
    {
      payload[index] = static_cast<uint8_t>((index * 19u + 5u) & 0xffu);
    }

    struct udphdr udp = {};
    udp.source = htons(8443);
    udp.dest = htons(33'543);
    udp.len = htons(sizeof(udp) + payload.size());
    udp.check = 0;

    std::array<uint8_t, sizeof(udp) + payload.size()> rewrittenSegment = {};
    memcpy(rewrittenSegment.data(), &udp, sizeof(udp));
    memcpy(rewrittenSegment.data() + sizeof(udp), payload.data(), payload.size());
    reinterpret_cast<struct udphdr *>(rewrittenSegment.data())->check = htons(checksumIPv6Transport(
        src, dst, IPPROTO_UDP, rewrittenSegment.data(), rewrittenSegment.size()));
    reinterpret_cast<struct udphdr *>(rewrittenSegment.data())->source = htons(443);

    std::array<uint8_t, rewrittenSegment.size()> expectedSegment = rewrittenSegment;
    reinterpret_cast<struct udphdr *>(expectedSegment.data())->check = 0;
    uint16_t expectedChecksum = htons(checksumIPv6Transport(
        rewrittenSrc,
        dst,
        IPPROTO_UDP,
        expectedSegment.data(),
        expectedSegment.size()));

    struct udphdr incremental = *reinterpret_cast<const struct udphdr *>(rewrittenSegment.data());
    incremental.check = replace_l4_checksum_portable(incremental.check, src, rewrittenSrc, sizeof(rewrittenSrc));
    incremental.check = replace_l4_checksum_word16(incremental.check, htons(8443), htons(443));

    suite.expect(rewrittenSegment.size() == 2049u, "switchboard_wormhole_udp_quic_source_rewrite_same_machine_public_reply_segment_size_matches_capture");
    suite.expect(incremental.check == expectedChecksum, "switchboard_wormhole_udp_quic_source_incremental_rewrite_matches_same_machine_public_reply_capture");
  }

  {
    uint8_t src[16] = {0x20, 0x01, 0x0d, 0xb8, 0x02, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x21};
    uint8_t dst[16] = {0x20, 0x01, 0x0d, 0xb8, 0x02, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x45};
    uint8_t rewrittenDst[16] = {0xfd, 0xf8, 0xd9, 0x4c, 0x7c, 0x33, 0xe2, 0x6e, 0xca, 0x4b, 0xf5, 0x01, 0x01, 0xa5, 0x77, 0x62};
    std::array<uint8_t, 8192> payload = {};

    for (size_t index = 0; index < payload.size(); ++index)
    {
      payload[index] = static_cast<uint8_t>((index * 29u + 11u) & 0xffu);
    }

    struct udphdr udp = {};
    udp.source = htons(53'001);
    udp.dest = htons(443);
    udp.len = htons(sizeof(udp) + payload.size());

    std::array<uint8_t, sizeof(udp) + payload.size()> rewrittenSegment = {};
    memcpy(rewrittenSegment.data(), &udp, sizeof(udp));
    memcpy(rewrittenSegment.data() + sizeof(udp), payload.data(), payload.size());
    reinterpret_cast<struct udphdr *>(rewrittenSegment.data())->check = htons(checksumIPv6Transport(
        src, dst, IPPROTO_UDP, rewrittenSegment.data(), rewrittenSegment.size()));
    reinterpret_cast<struct udphdr *>(rewrittenSegment.data())->dest = htons(8443);

    std::array<uint8_t, rewrittenSegment.size()> expectedSegment = rewrittenSegment;
    reinterpret_cast<struct udphdr *>(expectedSegment.data())->check = 0;
    uint16_t expectedChecksum = htons(checksumIPv6Transport(
        src,
        rewrittenDst,
        IPPROTO_UDP,
        expectedSegment.data(),
        expectedSegment.size()));

    struct udphdr incremental = *reinterpret_cast<const struct udphdr *>(rewrittenSegment.data());
    incremental.check = replace_l4_checksum_portable(incremental.check, dst, rewrittenDst, sizeof(rewrittenDst));
    incremental.check = replace_l4_checksum_word16(incremental.check, htons(443), htons(8443));
    suite.expect(rewrittenSegment.size() > 4096u, "switchboard_wormhole_udp_incremental_rewrite_covers_jumbo_segment");
    suite.expect(incremental.check == expectedChecksum, "switchboard_wormhole_udp_jumbo_incremental_rewrite_matches_expected_checksum");
  }

  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
