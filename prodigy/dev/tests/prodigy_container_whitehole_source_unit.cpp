#include <networking/includes.h>
#include <services/debug.h>

#include <prodigy/types.h>
#include <networking/netlink.h>
#include <prodigy/neuron/container.default.route.mtu.h>
#include <prodigy/neuron/container.whitehole.addresses.h>

#include <arpa/inet.h>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <linux/if_addr.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

// Runs only inside the private network namespace that
// prodigy_container_whitehole_source_isolated_unit.sh creates. The interface
// named by argv[1] is the peer of a private netkit pair in that namespace.

class TestSuite {
public:

  int failed = 0;

  void expect(bool condition, const char *name)
  {
    if (condition)
    {
      std::printf("PASS: %s\n", name);
    }
    else
    {
      std::printf("FAIL: %s\n", name);
      failed += 1;
    }
  }
};

static IPAddress parseAddress(const char *text)
{
  IPAddress address = {};
  if (std::strchr(text, ':'))
  {
    address.is6 = true;
    (void)::inet_pton(AF_INET6, text, address.v6);
  }
  else
  {
    address.is6 = false;
    (void)::inet_pton(AF_INET, text, address.v6);
  }
  return address;
}

static Whitehole makeWhitehole(const IPAddress& address, ExternalAddressSource source, uint16_t port)
{
  Whitehole whitehole = {};
  whitehole.transport = ExternalAddressTransport::quic;
  whitehole.family = address.is6 ? ExternalAddressFamily::ipv6 : ExternalAddressFamily::ipv4;
  whitehole.source = source;
  whitehole.hasAddress = true;
  whitehole.address = address;
  whitehole.sourcePort = port;
  whitehole.bindingNonce = 0x5eed0000u + port;
  return whitehole;
}

struct KernelAddressState {
  bool present = false;
  uint32_t flags = 0;
  uint32_t preferred = 0;
  uint32_t valid = 0;
};

// Read-only RTM_GETADDR dump of this namespace's IPv6 address on ifidx.
static KernelAddressState readIPv6AddressState(int ifidx, const IPAddress& address)
{
  KernelAddressState state = {};
  int fd = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  if (fd < 0)
  {
    return state;
  }

  struct {
    nlmsghdr header;
    ifaddrmsg message;
  } request = {};
  request.header.nlmsg_len = NLMSG_LENGTH(sizeof(ifaddrmsg));
  request.header.nlmsg_type = RTM_GETADDR;
  request.header.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
  request.header.nlmsg_seq = 1;
  request.message.ifa_family = AF_INET6;
  if (::send(fd, &request, request.header.nlmsg_len, 0) < 0)
  {
    ::close(fd);
    return state;
  }

  alignas(nlmsghdr) char buffer[32768];
  bool done = false;
  while (done == false)
  {
    ssize_t received = ::recv(fd, buffer, sizeof(buffer), 0);
    if (received <= 0)
    {
      break;
    }

    int remaining = int(received);
    for (nlmsghdr *header = reinterpret_cast<nlmsghdr *>(buffer); NLMSG_OK(header, remaining); header = NLMSG_NEXT(header, remaining))
    {
      if (header->nlmsg_type == NLMSG_DONE || header->nlmsg_type == NLMSG_ERROR)
      {
        done = true;
        break;
      }
      if (header->nlmsg_type != RTM_NEWADDR)
      {
        continue;
      }

      auto *message = reinterpret_cast<ifaddrmsg *>(NLMSG_DATA(header));
      if (int(message->ifa_index) != ifidx || message->ifa_family != AF_INET6)
      {
        continue;
      }

      bool matches = false;
      uint32_t flags = message->ifa_flags;
      ifa_cacheinfo lifetimes = {};
      int attributeLength = int(IFA_PAYLOAD(header));
      for (rtattr *attribute = IFA_RTA(message); RTA_OK(attribute, attributeLength); attribute = RTA_NEXT(attribute, attributeLength))
      {
        if ((attribute->rta_type == IFA_ADDRESS || attribute->rta_type == IFA_LOCAL) &&
            RTA_PAYLOAD(attribute) == 16 && std::memcmp(RTA_DATA(attribute), address.v6, 16) == 0)
        {
          matches = true;
        }
        else if (attribute->rta_type == IFA_FLAGS && RTA_PAYLOAD(attribute) >= sizeof(uint32_t))
        {
          std::memcpy(&flags, RTA_DATA(attribute), sizeof(uint32_t));
        }
        else if (attribute->rta_type == IFA_CACHEINFO && RTA_PAYLOAD(attribute) >= sizeof(ifa_cacheinfo))
        {
          std::memcpy(&lifetimes, RTA_DATA(attribute), sizeof(lifetimes));
        }
      }

      if (matches)
      {
        state.present = true;
        state.flags = flags;
        state.preferred = lifetimes.ifa_prefered;
        state.valid = lifetimes.ifa_valid;
      }
    }
  }

  ::close(fd);
  return state;
}

static bool ipv6AddressDeprecatedForever(const KernelAddressState& state)
{
  return state.present && (state.flags & IFA_F_DEPRECATED) && (state.flags & IFA_F_NODAD) &&
         (state.flags & IFA_F_PERMANENT) && (state.flags & IFA_F_TENTATIVE) == 0 &&
         state.preferred == 0 && state.valid == containerWhiteholeIPv6ValidLifetime;
}

// UDP connect() selects a source and sends nothing; this namespace has no
// path out regardless.
static bool connectedUDPSource(const IPAddress *bindAddress, uint16_t bindPort, const IPAddress& destination,
                               uint16_t destinationPort, IPAddress& source, uint16_t& sourcePort)
{
  const int family = destination.is6 ? AF_INET6 : AF_INET;
  int fd = ::socket(family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (fd < 0)
  {
    return false;
  }

  bool ok = true;
  if (destination.is6)
  {
    if (bindAddress)
    {
      sockaddr_in6 local = {};
      local.sin6_family = AF_INET6;
      local.sin6_port = htons(bindPort);
      std::memcpy(&local.sin6_addr, bindAddress->v6, 16);
      ok = ::bind(fd, reinterpret_cast<sockaddr *>(&local), sizeof(local)) == 0;
    }
    sockaddr_in6 remote = {};
    remote.sin6_family = AF_INET6;
    remote.sin6_port = htons(destinationPort);
    std::memcpy(&remote.sin6_addr, destination.v6, 16);
    ok = ok && ::connect(fd, reinterpret_cast<sockaddr *>(&remote), sizeof(remote)) == 0;
    sockaddr_in6 selected = {};
    socklen_t length = sizeof(selected);
    ok = ok && ::getsockname(fd, reinterpret_cast<sockaddr *>(&selected), &length) == 0;
    source = {};
    source.is6 = true;
    std::memcpy(source.v6, &selected.sin6_addr, 16);
    sourcePort = ntohs(selected.sin6_port);
  }
  else
  {
    if (bindAddress)
    {
      sockaddr_in local = {};
      local.sin_family = AF_INET;
      local.sin_port = htons(bindPort);
      std::memcpy(&local.sin_addr, bindAddress->v6, 4);
      ok = ::bind(fd, reinterpret_cast<sockaddr *>(&local), sizeof(local)) == 0;
    }
    sockaddr_in remote = {};
    remote.sin_family = AF_INET;
    remote.sin_port = htons(destinationPort);
    std::memcpy(&remote.sin_addr, destination.v6, 4);
    ok = ok && ::connect(fd, reinterpret_cast<sockaddr *>(&remote), sizeof(remote)) == 0;
    sockaddr_in selected = {};
    socklen_t length = sizeof(selected);
    ok = ok && ::getsockname(fd, reinterpret_cast<sockaddr *>(&selected), &length) == 0;
    source = {};
    source.is6 = false;
    std::memcpy(source.v6, &selected.sin_addr, 4);
    sourcePort = ntohs(selected.sin_port);
  }

  ::close(fd);
  return ok;
}

struct KernelRouteAnswer {
  bool answered = false;
  int error = 0;
  uint8_t type = RTN_UNSPEC;
  int oif = 0;
  bool hasPreferredSource = false;
  IPAddress preferredSource = {};
  uint32_t mtu = 0;
};

// The kernel's own RTM_GETROUTE answer for one destination, as `ip route get`
// prints it. With iif set the lookup models a packet arriving on that device.
static KernelRouteAnswer kernelRouteGet(const IPAddress& destination, int iif = 0, const IPAddress *source = nullptr)
{
  KernelRouteAnswer answer = {};
  int fd = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  if (fd < 0)
  {
    return answer;
  }

  const uint32_t addressBytes = destination.is6 ? 16 : 4;
  alignas(nlmsghdr) uint8_t request[256] = {};
  auto *header = reinterpret_cast<nlmsghdr *>(request);
  header->nlmsg_len = NLMSG_LENGTH(sizeof(rtmsg));
  header->nlmsg_type = RTM_GETROUTE;
  header->nlmsg_flags = NLM_F_REQUEST;
  header->nlmsg_seq = 7;
  auto *message = reinterpret_cast<rtmsg *>(NLMSG_DATA(header));
  message->rtm_family = destination.is6 ? AF_INET6 : AF_INET;
  auto append = [&](uint16_t type, const void *data, uint32_t length) -> void {
    auto *attribute = reinterpret_cast<rtattr *>(request + NLMSG_ALIGN(header->nlmsg_len));
    attribute->rta_type = type;
    attribute->rta_len = RTA_LENGTH(length);
    std::memcpy(RTA_DATA(attribute), data, length);
    header->nlmsg_len = NLMSG_ALIGN(header->nlmsg_len) + RTA_ALIGN(attribute->rta_len);
  };
  append(RTA_DST, destination.v6, addressBytes);
  message->rtm_dst_len = uint8_t(addressBytes * 8);
  if (source)
  {
    append(RTA_SRC, source->v6, addressBytes);
    message->rtm_src_len = uint8_t(addressBytes * 8);
  }
  if (iif > 0)
  {
    append(RTA_IIF, &iif, sizeof(iif));
  }

  if (::send(fd, request, header->nlmsg_len, 0) == ssize_t(header->nlmsg_len))
  {
    alignas(nlmsghdr) uint8_t buffer[8192];
    ssize_t received = ::recv(fd, buffer, sizeof(buffer), 0);
    int remaining = int(received);
    for (nlmsghdr *reply = reinterpret_cast<nlmsghdr *>(buffer); received > 0 && NLMSG_OK(reply, remaining); reply = NLMSG_NEXT(reply, remaining))
    {
      if (reply->nlmsg_type == NLMSG_ERROR)
      {
        answer.error = reinterpret_cast<nlmsgerr *>(NLMSG_DATA(reply))->error;
        break;
      }
      if (reply->nlmsg_type != RTM_NEWROUTE)
      {
        continue;
      }
      auto *route = reinterpret_cast<rtmsg *>(NLMSG_DATA(reply));
      answer.answered = true;
      answer.type = route->rtm_type;
      int attributeLength = int(RTM_PAYLOAD(reply));
      for (rtattr *attribute = RTM_RTA(route); RTA_OK(attribute, attributeLength); attribute = RTA_NEXT(attribute, attributeLength))
      {
        if (attribute->rta_type == RTA_OIF && RTA_PAYLOAD(attribute) >= sizeof(int))
        {
          std::memcpy(&answer.oif, RTA_DATA(attribute), sizeof(int));
        }
        else if (attribute->rta_type == RTA_PREFSRC && RTA_PAYLOAD(attribute) == addressBytes)
        {
          answer.hasPreferredSource = true;
          answer.preferredSource.is6 = destination.is6;
          std::memcpy(answer.preferredSource.v6, RTA_DATA(attribute), addressBytes);
        }
        else if (attribute->rta_type == RTA_METRICS)
        {
          int metricsLength = int(RTA_PAYLOAD(attribute));
          for (rtattr *metric = reinterpret_cast<rtattr *>(RTA_DATA(attribute)); RTA_OK(metric, metricsLength); metric = RTA_NEXT(metric, metricsLength))
          {
            if (metric->rta_type == RTAX_MTU && RTA_PAYLOAD(metric) >= sizeof(uint32_t))
            {
              std::memcpy(&answer.mtu, RTA_DATA(metric), sizeof(uint32_t));
            }
          }
        }
      }
      break;
    }
  }

  ::close(fd);
  return answer;
}

// A control is meaningful only when the kernel routes the destination out the
// private netkit peer as ordinary unicast, never through lo or a local route.
static bool routesOffBoxThroughPeer(const IPAddress& destination, int peerIfidx)
{
  KernelRouteAnswer answer = kernelRouteGet(destination);
  char text[INET6_ADDRSTRLEN] = {0};
  (void)::inet_ntop(destination.is6 ? AF_INET6 : AF_INET, destination.v6, text, sizeof(text));
  std::printf("INFO: route get %s -> answered=%d error=%d type=%u oif=%d (peer %d)\n",
              text, int(answer.answered), answer.error, unsigned(answer.type), answer.oif, peerIfidx);
  return answer.answered && answer.type == RTN_UNICAST && answer.oif == peerIfidx;
}

struct KernelIPv4AddressState {
  bool present = false;
  uint8_t scope = 0;
};

// Read-only RTM_GETADDR dump of this namespace's IPv4 address on ifidx.
static KernelIPv4AddressState readIPv4AddressState(int ifidx, const IPAddress& address)
{
  KernelIPv4AddressState state = {};
  int fd = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  if (fd < 0)
  {
    return state;
  }

  struct {
    nlmsghdr header;
    ifaddrmsg message;
  } request = {};
  request.header.nlmsg_len = NLMSG_LENGTH(sizeof(ifaddrmsg));
  request.header.nlmsg_type = RTM_GETADDR;
  request.header.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
  request.header.nlmsg_seq = 3;
  request.message.ifa_family = AF_INET;
  if (::send(fd, &request, request.header.nlmsg_len, 0) < 0)
  {
    ::close(fd);
    return state;
  }

  alignas(nlmsghdr) char buffer[32768];
  bool done = false;
  while (done == false)
  {
    ssize_t received = ::recv(fd, buffer, sizeof(buffer), 0);
    if (received <= 0)
    {
      break;
    }

    int remaining = int(received);
    for (nlmsghdr *header = reinterpret_cast<nlmsghdr *>(buffer); NLMSG_OK(header, remaining); header = NLMSG_NEXT(header, remaining))
    {
      if (header->nlmsg_type == NLMSG_DONE || header->nlmsg_type == NLMSG_ERROR)
      {
        done = true;
        break;
      }
      if (header->nlmsg_type != RTM_NEWADDR)
      {
        continue;
      }

      auto *message = reinterpret_cast<ifaddrmsg *>(NLMSG_DATA(header));
      if (int(message->ifa_index) != ifidx || message->ifa_family != AF_INET)
      {
        continue;
      }

      int attributeLength = int(IFA_PAYLOAD(header));
      for (rtattr *attribute = IFA_RTA(message); RTA_OK(attribute, attributeLength); attribute = RTA_NEXT(attribute, attributeLength))
      {
        if (attribute->rta_type == IFA_LOCAL && RTA_PAYLOAD(attribute) == 4 &&
            std::memcmp(RTA_DATA(attribute), address.v6, 4) == 0)
        {
          state.present = true;
          state.scope = message->ifa_scope;
        }
      }
    }
  }

  ::close(fd);
  return state;
}

// A nonblocking TCP connect selects its source when it queues the SYN; this
// namespace has no path out, so the handshake never completes.
static bool connectingTCPSource(const IPAddress *bindAddress, uint16_t bindPort, const IPAddress& destination,
                                uint16_t destinationPort, IPAddress& source)
{
  int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  if (fd < 0)
  {
    return false;
  }

  bool ok = true;
  if (bindAddress)
  {
    sockaddr_in local = {};
    local.sin_family = AF_INET;
    local.sin_port = htons(bindPort);
    std::memcpy(&local.sin_addr, bindAddress->v6, 4);
    ok = ::bind(fd, reinterpret_cast<sockaddr *>(&local), sizeof(local)) == 0;
  }
  sockaddr_in remote = {};
  remote.sin_family = AF_INET;
  remote.sin_port = htons(destinationPort);
  std::memcpy(&remote.sin_addr, destination.v6, 4);
  ok = ok && (::connect(fd, reinterpret_cast<sockaddr *>(&remote), sizeof(remote)) == 0 || errno == EINPROGRESS);
  sockaddr_in selected = {};
  socklen_t length = sizeof(selected);
  ok = ok && ::getsockname(fd, reinterpret_cast<sockaddr *>(&selected), &length) == 0;
  source = {};
  source.is6 = false;
  std::memcpy(source.v6, &selected.sin_addr, 4);
  ::close(fd);
  return ok;
}

static bool sameAddress(const IPAddress& lhs, const IPAddress& rhs)
{
  return lhs.is6 == rhs.is6 && std::memcmp(lhs.v6, rhs.v6, lhs.is6 ? 16 : 4) == 0;
}

static void logAddress(const char *label, const IPAddress& address, uint16_t port)
{
  char text[INET6_ADDRSTRLEN] = {0};
  (void)::inet_ntop(address.is6 ? AF_INET6 : AF_INET, address.v6, text, sizeof(text));
  std::printf("INFO: %s %s port %u\n", label, text, unsigned(port));
}

int main(int argc, char **argv)
{
  if (argc != 2)
  {
    std::fprintf(stderr, "usage: %s <private-netns-interface>\n", argv[0]);
    return 2;
  }

  TestSuite suite = {};
  struct stat ownNet = {}, initNet = {};
  suite.expect(std::getenv("PRODIGY_CONTAINER_WHITEHOLE_SOURCE_UNIT_ISOLATED") != nullptr &&
                   ::stat("/proc/self/ns/net", &ownNet) == 0 && ::stat("/proc/1/ns/net", &initNet) == 0 &&
                   (ownNet.st_dev != initNet.st_dev || ownNet.st_ino != initNet.st_ino),
               "whitehole_source_requires_private_netns");
  if (suite.failed != 0)
  {
    return 1;
  }

  NetDevice peer = {};
  peer.name.assign(argv[1]);
  peer.getInfo();
  suite.expect(peer.ifidx > 0, "whitehole_source_resolves_private_peer");
  if (suite.failed != 0)
  {
    return 1;
  }
  peer.bringUp();

  // The container's own mesh address, a hostPublicAddress whitehole shared
  // by two ports, and a registered-prefix whitehole. Public, non-Teredo
  // prefixes keep the RFC 6724 label equal to a public destination's. The
  // destinations are public unicast addresses that no route in this private
  // namespace treats as local; the route checks below prove that on the
  // running kernel before any source-selection control is trusted.
  const IPAddress containerAddress = parseAddress("fd8a:1c00:0:1::42");
  const IPAddress hostPublicAddress = parseAddress("2a01:4f8:c0c:1234::10");
  const IPAddress registeredAddress = parseAddress("2a01:4f8:c0c:5678::20");
  const IPAddress hostPublicAddress4 = parseAddress("203.0.113.10");
  const IPAddress registeredAddress4 = parseAddress("203.0.113.11");
  const IPAddress wormholeAddress4 = parseAddress("192.0.2.7");
  const IPAddress unspecifiedAddress4 = parseAddress("0.0.0.0");
  const IPAddress publicDestination = parseAddress("2606:4700:4700::1111");
  const IPAddress publicDestination4 = parseAddress("198.51.100.53");

  IPPrefix containerPrefix = {};
  containerPrefix.network = containerAddress;
  containerPrefix.cidr = 128;
  peer.addIP(containerPrefix);

  // A retained namespace from before these changes holds each whitehole as
  // an ordinary address: a preferred IPv6 /128 and a universe-scope IPv4 /32.
  // That state reproduces the defect: the kernel default source for a public
  // destination is the whitehole.
  IPPrefix legacyWhitehole = {};
  legacyWhitehole.network = hostPublicAddress;
  legacyWhitehole.cidr = 128;
  peer.addIP(legacyWhitehole);
  IPPrefix legacyWhitehole4 = {};
  legacyWhitehole4.network = hostPublicAddress4;
  legacyWhitehole4.cidr = 32;
  peer.addIP(legacyWhitehole4);

  // The same device default routes Neuron installs, acknowledged.
  bool routesQueued = true;
  for (const bool is6 : {true, false})
  {
    IPPrefix defaultRoute = {};
    defaultRoute.network.is6 = is6;
    routesQueued = peer.generateRequest([&](NetlinkMessage *request) {
      IPAddress none = {};
      peer.socket.addRoute(request, 0, peer.ifidx, defaultRoute, none, none);
    }) && routesQueued;
  }
  suite.expect(peer.flushDiscardChecked() && routesQueued, "whitehole_source_installs_device_default_routes");
  suite.expect(routesOffBoxThroughPeer(publicDestination, peer.ifidx),
               "whitehole_source_ipv6_destination_routes_off_box_through_peer");
  suite.expect(routesOffBoxThroughPeer(publicDestination4, peer.ifidx),
               "whitehole_source_ipv4_destination_routes_off_box_through_peer");
  if (suite.failed != 0)
  {
    // Every control below depends on the off-box route; without it a
    // lookup through lo would make the controls prove nothing.
    std::printf("SUMMARY: failed=%d\n", suite.failed);
    return 1;
  }

  IPAddress source = {};
  uint16_t sourcePort = 0;
  // A plain add starts tentative wherever the netns runs duplicate address
  // detection, and a tentative address is never a source; an established
  // legacy container has long since finished DAD, so wait it out here.
  KernelAddressState legacyState = readIPv6AddressState(peer.ifidx, hostPublicAddress);
  for (int waitedMs = 0; legacyState.present && (legacyState.flags & IFA_F_TENTATIVE) != 0 && waitedMs < 10'000; waitedMs += 50)
  {
    usleep(50'000);
    legacyState = readIPv6AddressState(peer.ifidx, hostPublicAddress);
  }
  suite.expect(legacyState.present && (legacyState.flags & (IFA_F_TENTATIVE | IFA_F_DADFAILED)) == 0,
               "whitehole_source_legacy_address_finished_dad");
  suite.expect(legacyState.present && (legacyState.flags & IFA_F_DEPRECATED) == 0,
               "whitehole_source_legacy_address_is_preferred");
  suite.expect(connectedUDPSource(nullptr, 0, publicDestination, 443, source, sourcePort) &&
                   sameAddress(source, hostPublicAddress),
               "whitehole_source_legacy_preferred_whitehole_is_default_source");
  logAddress("legacy unbound IPv6 source", source, sourcePort);

  KernelIPv4AddressState legacyState4 = readIPv4AddressState(peer.ifidx, hostPublicAddress4);
  suite.expect(legacyState4.present && legacyState4.scope == RT_SCOPE_UNIVERSE,
               "whitehole_source_legacy_ipv4_address_is_universe_scope");
  suite.expect(connectedUDPSource(nullptr, 0, publicDestination4, 443, source, sourcePort) &&
                   sameAddress(source, hostPublicAddress4),
               "whitehole_source_legacy_ipv4_whitehole_is_default_source");
  logAddress("legacy unbound IPv4 source", source, sourcePort);

  Vector<Whitehole> whiteholes = {};
  whiteholes.push_back(makeWhitehole(hostPublicAddress, ExternalAddressSource::hostPublicAddress, 49152));
  whiteholes.push_back(makeWhitehole(hostPublicAddress, ExternalAddressSource::hostPublicAddress, 49153));
  whiteholes.push_back(makeWhitehole(registeredAddress, ExternalAddressSource::registeredRoutablePrefix, 443));
  whiteholes.push_back(makeWhitehole(hostPublicAddress4, ExternalAddressSource::hostPublicAddress, 49152));
  whiteholes.push_back(makeWhitehole(hostPublicAddress4, ExternalAddressSource::hostPublicAddress, 49153));
  whiteholes.push_back(makeWhitehole(registeredAddress4, ExternalAddressSource::registeredRoutablePrefix, 443));

  // Restore path: retained addresses converge, new ones are created.
  bool convertedIPv4 = false;
  suite.expect(installContainerWhiteholeIPv4Addresses(peer, whiteholes, convertedIPv4) && convertedIPv4,
               "whitehole_source_ipv4_install_converts_retained_and_creates_new");
  suite.expect(installContainerWhiteholeIPv6Addresses(peer, whiteholes),
               "whitehole_source_install_replaces_retained_and_creates_new");
  suite.expect(ipv6AddressDeprecatedForever(readIPv6AddressState(peer.ifidx, hostPublicAddress)),
               "whitehole_source_retained_host_public_address_is_deprecated_nodad_permanent");
  suite.expect(ipv6AddressDeprecatedForever(readIPv6AddressState(peer.ifidx, registeredAddress)),
               "whitehole_source_new_registered_address_is_deprecated_nodad_permanent");
  KernelIPv4AddressState retainedState4 = readIPv4AddressState(peer.ifidx, hostPublicAddress4);
  KernelIPv4AddressState newState4 = readIPv4AddressState(peer.ifidx, registeredAddress4);
  suite.expect(retainedState4.present && retainedState4.scope == RT_SCOPE_HOST,
               "whitehole_source_retained_ipv4_host_public_address_is_host_scope");
  suite.expect(newState4.present && newState4.scope == RT_SCOPE_HOST,
               "whitehole_source_new_ipv4_registered_address_is_host_scope");
  // Deleting the last IPv4 address flushed the device's IPv4 routes; the
  // conversion must leave the default route in place.
  suite.expect(routesOffBoxThroughPeer(publicDestination4, peer.ifidx),
               "whitehole_source_ipv4_conversion_keeps_default_route");

  suite.expect(connectedUDPSource(nullptr, 0, publicDestination, 443, source, sourcePort) &&
                   sameAddress(source, containerAddress),
               "whitehole_source_unbound_udp_to_public_selects_container_address");
  logAddress("unbound IPv6 source", source, sourcePort);

  // With no other IPv4 address the kernel finds no default source and the
  // socket keeps 0.0.0.0; container egress drops that source.
  suite.expect(connectedUDPSource(nullptr, 0, publicDestination4, 443, source, sourcePort) &&
                   sameAddress(source, unspecifiedAddress4),
               "whitehole_source_unbound_ipv4_udp_selects_no_whitehole");
  logAddress("unbound IPv4 source", source, sourcePort);
  suite.expect(connectingTCPSource(nullptr, 0, publicDestination4, 443, source) &&
                   sameAddress(source, unspecifiedAddress4),
               "whitehole_source_unbound_ipv4_tcp_selects_no_whitehole");
  KernelRouteAnswer route4 = kernelRouteGet(publicDestination4);
  suite.expect(route4.answered && route4.hasPreferredSource == false,
               "whitehole_source_ipv4_route_offers_no_whitehole_source");

  IPAddress bound = {};
  uint16_t boundPort = 0;
  suite.expect(connectedUDPSource(&hostPublicAddress, 49152, publicDestination, 443, bound, boundPort) &&
                   sameAddress(bound, hostPublicAddress) && boundPort == 49152,
               "whitehole_source_explicit_bind_to_host_public_whitehole_works");
  suite.expect(connectedUDPSource(&registeredAddress, 443, publicDestination, 443, bound, boundPort) &&
                   sameAddress(bound, registeredAddress) && boundPort == 443,
               "whitehole_source_explicit_bind_to_registered_whitehole_works");
  suite.expect(connectedUDPSource(&hostPublicAddress4, 49152, publicDestination4, 443, bound, boundPort) &&
                   sameAddress(bound, hostPublicAddress4) && boundPort == 49152,
               "whitehole_source_explicit_udp_bind_to_ipv4_whitehole_works");
  suite.expect(connectingTCPSource(&hostPublicAddress4, 49153, publicDestination4, 443, bound) &&
                   sameAddress(bound, hostPublicAddress4),
               "whitehole_source_explicit_tcp_bind_to_ipv4_whitehole_works");
  suite.expect(connectedUDPSource(&registeredAddress4, 443, publicDestination4, 443, bound, boundPort) &&
                   sameAddress(bound, registeredAddress4) && boundPort == 443,
               "whitehole_source_explicit_bind_to_registered_ipv4_whitehole_works");
  // Inbound delivery: a packet from a public client arriving on the peer
  // for a host-scope whitehole is local.
  KernelRouteAnswer inbound4 = kernelRouteGet(hostPublicAddress4, peer.ifidx, &publicDestination4);
  suite.expect(inbound4.answered && inbound4.type == RTN_LOCAL,
               "whitehole_source_ipv4_whitehole_still_accepts_inbound");

  // Setup adds IPv4 wormhole delivery addresses as ordinary /32s after the
  // whiteholes; the unbound default source is then the wormhole address.
  IPPrefix wormhole4 = {};
  wormhole4.network = wormholeAddress4;
  wormhole4.cidr = 32;
  peer.addIP(wormhole4);
  suite.expect(connectedUDPSource(nullptr, 0, publicDestination4, 443, source, sourcePort) &&
                   sameAddress(source, wormholeAddress4),
               "whitehole_source_unbound_ipv4_with_wormhole_selects_wormhole_address");
  logAddress("unbound IPv4 source with wormhole", source, sourcePort);

  // A repeated install (another restore) keeps the converged state and does
  // not delete anything.
  suite.expect(installContainerWhiteholeIPv4Addresses(peer, whiteholes, convertedIPv4) && convertedIPv4 == false,
               "whitehole_source_ipv4_reinstall_converts_nothing");
  retainedState4 = readIPv4AddressState(peer.ifidx, hostPublicAddress4);
  suite.expect(retainedState4.present && retainedState4.scope == RT_SCOPE_HOST,
               "whitehole_source_ipv4_reinstall_keeps_host_scope");
  suite.expect(installContainerWhiteholeIPv6Addresses(peer, whiteholes) &&
                   ipv6AddressDeprecatedForever(readIPv6AddressState(peer.ifidx, hostPublicAddress)),
               "whitehole_source_reinstall_keeps_deprecated_state");
  suite.expect(connectedUDPSource(nullptr, 0, publicDestination, 443, source, sourcePort) &&
                   sameAddress(source, containerAddress),
               "whitehole_source_unbound_after_reinstall_selects_container_address");
  suite.expect(connectedUDPSource(nullptr, 0, publicDestination4, 443, source, sourcePort) &&
                   sameAddress(source, wormholeAddress4),
               "whitehole_source_unbound_ipv4_after_reinstall_selects_wormhole_address");

  // The default-route MTU helper must fail closed when a request cannot carry
  // its RTAX_MTU metric (here: a zero MTU), and must leave the routes as they
  // were. The kernel acknowledges a neutralized control message as success,
  // so only the helper's own bookkeeping can report the failure.
  suite.expect(installContainerDefaultRouteMTU(peer, 0) == false,
               "default_route_mtu_unappendable_metric_fails_closed");
  // Nothing may stay queued for a later flush to send.
  suite.expect(peer.pendingRequests.empty() && peer.nPendingResponses == 0,
               "default_route_mtu_failed_install_drains_its_requests");
  KernelRouteAnswer untouched6 = kernelRouteGet(publicDestination);
  KernelRouteAnswer untouched4 = kernelRouteGet(publicDestination4);
  suite.expect(untouched6.answered && untouched6.oif == peer.ifidx && untouched6.mtu == 0 &&
                   untouched4.answered && untouched4.oif == peer.ifidx && untouched4.mtu == 0,
               "default_route_mtu_failed_install_leaves_routes_unchanged");
  suite.expect(installContainerDefaultRouteMTU(peer, 1448), "default_route_mtu_install_succeeds");
  KernelRouteAnswer metric6 = kernelRouteGet(publicDestination);
  KernelRouteAnswer metric4 = kernelRouteGet(publicDestination4);
  suite.expect(metric6.answered && metric6.oif == peer.ifidx && metric6.mtu == 1448 &&
                   metric4.answered && metric4.oif == peer.ifidx && metric4.mtu == 1448,
               "default_route_mtu_install_sets_both_default_routes");

  // Every container's default route leaves room for the wormhole envelope,
  // wormholes or not: a client reaches a routable address served on another
  // machine through it, and the 52-byte envelope must fit the underlay that
  // the netkit MTU was sized for (netkit + 40). Before, a client container's
  // default route had no MTU, so its 9000-byte segments became 9052-byte
  // envelopes on a 9040-byte underlay. A wormhole server's own public replies
  // keep the 1448-byte public contract.
  suite.expect(containerPublicDefaultRouteMTU(9000, false) == 9000u - 12u,
               "default_route_mtu_jumbo_client_leaves_envelope_room");
  suite.expect(containerPublicDefaultRouteMTU(9000, false) + 52u <= 9040u,
               "default_route_mtu_jumbo_client_envelope_fits_underlay");
  suite.expect(containerPublicDefaultRouteMTU(9000, true) == WORMHOLE_PUBLIC_INGRESS_L3_MTU,
               "default_route_mtu_jumbo_wormhole_server_keeps_public_contract");
  suite.expect(containerPublicDefaultRouteMTU(1460, false) == 1448u && containerPublicDefaultRouteMTU(1460, true) == 1448u,
               "default_route_mtu_standard_underlay_leaves_envelope_room");
  suite.expect(containerPublicDefaultRouteMTU(1360, true) == 1348u,
               "default_route_mtu_small_underlay_leaves_envelope_room");

  std::printf("SUMMARY: failed=%d\n", suite.failed);
  return suite.failed == 0 ? 0 : 1;
}
