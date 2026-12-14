#include <networking/includes.h>
#include <services/debug.h>
#include <services/bitsery.h>
#include <services/crypto.h>
#include <services/filesystem.h>
#include <networking/time.h>
#include <networking/ip.h>
#include <networking/socket.h>
#include <networking/stream.h>
#include <networking/pool.h>
#include <networking/ring.h>
#include <prodigy/neuron.hub.h>

#include <algorithm>
#include <atomic>
#include <arpa/inet.h>
#include <cstdio>
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <limits>
#include <memory>
#include <poll.h>
#include <sys/prctl.h>
#include <sstream>
#include <string>
#include <sys/time.h>
#include <thread>
#include <vector>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/random.h>
#include <unistd.h>

#ifndef PRODIGY_PINGPONG_DEFAULT_PORT
#define PRODIGY_PINGPONG_DEFAULT_PORT 19'090
#endif

#ifndef PRODIGY_PINGPONG_DISABLE_SERVER
#define PRODIGY_PINGPONG_DISABLE_SERVER 0
#endif

#ifndef PRODIGY_PINGPONG_REQUIRE_GOOGLE_EGRESS
#define PRODIGY_PINGPONG_REQUIRE_GOOGLE_EGRESS 0
#endif

#ifndef PRODIGY_PINGPONG_REQUIRE_GOOGLE_EGRESS_DUALSTACK
#define PRODIGY_PINGPONG_REQUIRE_GOOGLE_EGRESS_DUALSTACK 1
#endif

#ifndef PRODIGY_PINGPONG_CRASH_ON_START
#define PRODIGY_PINGPONG_CRASH_ON_START 0
#endif

#ifndef PRODIGY_PINGPONG_REQUIRE_RUNTIME_ISOLATION
#define PRODIGY_PINGPONG_REQUIRE_RUNTIME_ISOLATION 0
#endif

#ifndef PRODIGY_PINGPONG_SUPPRESS_READY
#define PRODIGY_PINGPONG_SUPPRESS_READY 0
#endif

#ifndef PRODIGY_PINGPONG_IGNORE_SHUTDOWN
#define PRODIGY_PINGPONG_IGNORE_SHUTDOWN 0
#endif

#if PRODIGY_PINGPONG_REQUIRE_RUNTIME_ISOLATION == 1
static bool pingPongRuntimeIsolationReady(void)
{
  if (getuid() != 65'534 || geteuid() != 65'534 || getgid() != 65'534 || getegid() != 65'534 || getgroups(0, nullptr) != 0)
  {
    return false;
  }

  if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1)
  {
    return false;
  }

  std::ifstream status("/proc/self/status");
  std::string line;
  uint8_t emptyCapabilitySets = 0;
  while (std::getline(status, line))
  {
    for (const char *name : {"CapInh:\t", "CapPrm:\t", "CapEff:\t", "CapAmb:\t"})
    {
      if (line.starts_with(name))
      {
        if (line.substr(std::strlen(name)).find_first_not_of('0') != std::string::npos)
        {
          return false;
        }
        ++emptyCapabilitySets;
      }
    }
  }
  if (emptyCapabilitySets != 4)
  {
    return false;
  }

  errno = 0;
  int rootWrite = open("/prodigy-runtime-isolation-write-probe", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, S_IRUSR | S_IWUSR);
  if (rootWrite >= 0)
  {
    close(rootWrite);
    unlink("/prodigy-runtime-isolation-write-probe");
    return false;
  }
  if (errno != EROFS)
  {
    return false;
  }

  std::ifstream mountInfo("/proc/self/mountinfo");
  bool readOnlyRoot = false;
  while (std::getline(mountInfo, line))
  {
    std::istringstream fields(line);
    std::string field;
    std::string mountPoint;
    std::string mountOptions;
    for (uint8_t index = 0; index != 6 && fields >> field; ++index)
    {
      if (index == 4)
      {
        mountPoint = field;
      }
      else if (index == 5)
      {
        mountOptions = field;
      }
    }
    if (mountPoint == "/storage" || mountPoint.starts_with("/storage/"))
    {
      return false;
    }
    if (mountPoint == "/" && (mountOptions == "ro" || mountOptions.starts_with("ro,")))
    {
      readOnlyRoot = true;
    }
  }
  return readOnlyRoot;
}
#endif

static uint64_t pingPongQueueWaitFineBucketMetricKey(void)
{
  static const uint64_t key = ProdigyMetrics::metricKeyForName("runtime.ingress.queue_wait_us.fine.bucket.10"_ctv);
  return key;
}

static uint64_t pingPongHandlerFineBucketMetricKey(void)
{
  static const uint64_t key = ProdigyMetrics::metricKeyForName("runtime.ingress.handler_us.fine.bucket.9"_ctv);
  return key;
}

// One paired advertiser of the service a relay subscribes to.
struct PingPongRelayTarget {
  uint128_t secret = 0;
  uint128_t address = 0;
  uint16_t port = 0;
};

static void pingPongAppendDecimal128(String& out, uint128_t value)
{
  char digits[40];
  uint32_t length = 0;
  do
  {
    digits[length++] = char('0' + uint32_t(value % 10));
    value /= 10;
  } while (value != 0 && length < sizeof(digits));
  while (length > 0)
  {
    out.append(uint8_t(digits[--length]));
  }
}

// Asks every paired member "member" in parallel, bounded by one deadline, and
// builds one line naming each member that answered:
//   relay paired=N answered=M reach>=1 .. reach>=M member=U@D; ...
// A pairing the Brain withdrew is already gone from the target list, so a
// member counts as unreachable only while it is still advertised.
static void pingPongRelayOnce(const std::vector<PingPongRelayTarget>& targets, String& reply, String& members, uint32_t& answered)
{
  struct Pending {
    int fd = -1;
    bool sent = false;
    std::string line;
  };
  std::vector<Pending> pending(targets.size());
  for (size_t index = 0; index < targets.size(); ++index)
  {
    int fd = ::socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_TCP);
    if (fd < 0) continue;
    struct sockaddr_in6 remote = {};
    remote.sin6_family = AF_INET6;
    remote.sin6_port = htons(targets[index].port);
    memcpy(&remote.sin6_addr, &targets[index].address, 16);
    if (::connect(fd, reinterpret_cast<struct sockaddr *>(&remote), sizeof(remote)) != 0 && errno != EINPROGRESS)
    {
      ::close(fd);
      continue;
    }
    pending[index].fd = fd;
  }

  struct timespec start = {};
  clock_gettime(CLOCK_MONOTONIC, &start);
  constexpr int64_t deadlineMs = 900;
  for (;;)
  {
    std::vector<struct pollfd> fds;
    std::vector<size_t> owners;
    for (size_t index = 0; index < pending.size(); ++index)
    {
      Pending& entry = pending[index];
      if (entry.fd < 0) continue;
      fds.push_back({entry.fd, short(entry.sent ? POLLIN : POLLOUT), 0});
      owners.push_back(index);
    }
    if (fds.empty()) break;
    struct timespec now = {};
    clock_gettime(CLOCK_MONOTONIC, &now);
    const int64_t elapsedMs = (now.tv_sec - start.tv_sec) * 1000 + (now.tv_nsec - start.tv_nsec) / 1'000'000;
    if (elapsedMs >= deadlineMs) break;
    if (::poll(fds.data(), fds.size(), int(deadlineMs - elapsedMs)) <= 0) break;
    for (size_t slot = 0; slot < fds.size(); ++slot)
    {
      if (fds[slot].revents == 0) continue;
      Pending& entry = pending[owners[slot]];
      if (entry.sent == false)
      {
        int error = 0;
        socklen_t errorLength = sizeof(error);
        if ((fds[slot].revents & (POLLERR | POLLHUP)) ||
            getsockopt(entry.fd, SOL_SOCKET, SO_ERROR, &error, &errorLength) != 0 || error != 0 ||
            ::send(entry.fd, "member\n", 7, MSG_NOSIGNAL) != 7)
        {
          ::close(entry.fd);
          entry.fd = -1;
          continue;
        }
        entry.sent = true;
        continue;
      }
      char buffer[256];
      const ssize_t got = ::recv(entry.fd, buffer, sizeof(buffer), 0);
      if (got <= 0)
      {
        ::close(entry.fd);
        entry.fd = -1;
        continue;
      }
      entry.line.append(buffer, size_t(got));
      if (entry.line.find('\n') != std::string::npos || entry.line.size() > 200)
      {
        ::close(entry.fd);
        entry.fd = -1;
      }
    }
  }

  std::vector<std::string> answers;
  for (Pending& entry : pending)
  {
    if (entry.fd >= 0) ::close(entry.fd);
    const size_t newline = entry.line.find('\n');
    if (newline == std::string::npos || entry.line.compare(0, 7, "member ") != 0) continue;
    answers.push_back(entry.line.substr(7, newline - 7));
  }
  std::sort(answers.begin(), answers.end());
  answered = uint32_t(answers.size());
  members.clear();
  for (const std::string& answer : answers)
  {
    members.append("member="_ctv);
    members.append(answer.data(), answer.size());
    members.append(";"_ctv);
  }
  reply.clear();
  reply.snprintf<"relay paired={itoa} answered={itoa}"_ctv>(uint64_t(targets.size()), uint64_t(answered));
  for (uint32_t reach = 1; reach <= answered; ++reach)
  {
    reply.snprintf_add<" reach>={itoa}"_ctv>(uint64_t(reach));
  }
  reply.append(" "_ctv);
  reply.append(members);
  reply.append("\n"_ctv);
}

class PingPongServer : public RingMultiplexer {
private:

  std::atomic<bool>& running;
  TCPSocket listener;
  std::vector<TCPStream *> clients;
  uint16_t port = PRODIGY_PINGPONG_DEFAULT_PORT;
  bool listenerActive = false;
  constexpr static uint32_t maxLineBytes = 4096;
  constexpr static uint32_t initialClientBufferBytes = 4096;
  NeuronHub *metricsSink = nullptr;
  uint64_t requestMetricKey = 0;
  bool readyReassertedOnTraffic = false;
  bool ipv6Listener = false;
  const std::vector<PingPongRelayTarget> *relayTargets = nullptr;
  String lastRelayMembers;
  bool relayLogged = false;
  uint64_t relayPasses = 0;

#if PRODIGY_PINGPONG_REQUIRE_GOOGLE_EGRESS == 1
  bool googleProbeComplete = false;
  bool googleProbeSuccess = false;
  String googleProbeDetail;
#endif

#if PRODIGY_PINGPONG_REQUIRE_GOOGLE_EGRESS == 1
  static void resetGoogleProbeTrace()
  {
    int fd = open("/google_probe_trace.log", O_WRONLY | O_CREAT | O_TRUNC, S_IRUSR | S_IWUSR);
    if (fd >= 0)
    {
      close(fd);
    }
  }

  static void appendGoogleProbeTrace(const char *stage, const char *detail = nullptr)
  {
    int fd = open("/google_probe_trace.log", O_WRONLY | O_CREAT | O_APPEND, S_IRUSR | S_IWUSR);
    if (fd < 0)
    {
      return;
    }

    if (stage && *stage)
    {
      (void)write(fd, stage, std::strlen(stage));
    }

    if (detail && *detail)
    {
      constexpr static const char *separator = " ";
      (void)write(fd, separator, 1);
      (void)write(fd, detail, std::strlen(detail));
    }

    constexpr static const char *newline = "\n";
    (void)write(fd, newline, 1);
    close(fd);
  }

  static void describeLocalSocket(TCPSocket& socket, char *buffer, size_t bufferSize)
  {
    if (bufferSize == 0)
    {
      return;
    }

    buffer[0] = '\0';

    struct sockaddr_storage localAddress = {};
    socklen_t localAddressLength = sizeof(localAddress);
    if (getsockname(socket.fd, reinterpret_cast<struct sockaddr *>(&localAddress), &localAddressLength) != 0)
    {
      std::snprintf(buffer, bufferSize, "local=getsockname_errno_%d", errno);
      return;
    }

    if (localAddress.ss_family == AF_INET)
    {
      const struct sockaddr_in *ipv4 = reinterpret_cast<const struct sockaddr_in *>(&localAddress);
      char localIP[INET_ADDRSTRLEN] = {};
      if (inet_ntop(AF_INET, &ipv4->sin_addr, localIP, sizeof(localIP)) == nullptr)
      {
        std::snprintf(buffer, bufferSize, "local=inet_ntop_errno_%d", errno);
        return;
      }

      std::snprintf(buffer, bufferSize, "local=%s:%u", localIP, unsigned(ntohs(ipv4->sin_port)));
      return;
    }

    if (localAddress.ss_family == AF_INET6)
    {
      const struct sockaddr_in6 *ipv6 = reinterpret_cast<const struct sockaddr_in6 *>(&localAddress);
      char localIP[INET6_ADDRSTRLEN] = {};
      if (inet_ntop(AF_INET6, &ipv6->sin6_addr, localIP, sizeof(localIP)) == nullptr)
      {
        std::snprintf(buffer, bufferSize, "local=inet_ntop6_errno_%d", errno);
        return;
      }

      std::snprintf(buffer, bufferSize, "local=[%s]:%u", localIP, unsigned(ntohs(ipv6->sin6_port)));
      return;
    }

    std::snprintf(buffer, bufferSize, "local=af_%d", int(localAddress.ss_family));
  }

  bool resolveGoogleIPv4FromHosts(struct in_addr& outAddress)
  {
    std::ifstream hostsFile("/etc/hosts");
    if (!hostsFile.is_open())
    {
      return false;
    }

    std::string line;
    while (std::getline(hostsFile, line))
    {
      if (line.empty() || line[0] == '#')
      {
        continue;
      }

      std::istringstream stream(line);
      std::string ipText;
      if (!(stream >> ipText))
      {
        continue;
      }

      std::string hostname;
      while (stream >> hostname)
      {
        if (!hostname.empty() && hostname[0] == '#')
        {
          break;
        }

        if (hostname == "www.google.com")
        {
          if (inet_pton(AF_INET, ipText.c_str(), &outAddress) == 1)
          {
            return true;
          }
        }
      }
    }

    return false;
  }

  bool resolveGoogleIPv4(struct in_addr& outAddress)
  {
    return resolveGoogleIPv4FromHosts(outAddress);
  }

  bool resolveGoogleIPv6FromHosts(struct in6_addr& outAddress)
  {
    std::ifstream hostsFile("/etc/hosts");
    if (!hostsFile.is_open())
    {
      return false;
    }

    std::string line;
    while (std::getline(hostsFile, line))
    {
      if (line.empty() || line[0] == '#')
      {
        continue;
      }

      std::istringstream stream(line);
      std::string ipText;
      if (!(stream >> ipText))
      {
        continue;
      }

      std::string hostname;
      while (stream >> hostname)
      {
        if (!hostname.empty() && hostname[0] == '#')
        {
          break;
        }

        if (hostname == "www.google.com")
        {
          if (inet_pton(AF_INET6, ipText.c_str(), &outAddress) == 1)
          {
            return true;
          }
        }
      }
    }

    return false;
  }

  bool resolveGoogleIPv6(struct in6_addr& outAddress)
  {
    return resolveGoogleIPv6FromHosts(outAddress);
  }

  bool probeGoogleAddress(const struct in_addr& googleAddress, String& detail)
  {
    char candidateIP[INET_ADDRSTRLEN] = {};
    if (inet_ntop(AF_INET, &googleAddress, candidateIP, sizeof(candidateIP)) == nullptr)
    {
      std::strncpy(candidateIP, "unknown", sizeof(candidateIP));
      candidateIP[sizeof(candidateIP) - 1] = '\0';
    }

    appendGoogleProbeTrace("probe4.candidate", candidateIP);

    TCPSocket socket;
    socket.setIPVersion(AF_INET);
    socket.setDaddr(&googleAddress, 80);
    socket.setNonBlocking();

    appendGoogleProbeTrace("probe4.connect.begin", candidateIP);
    int connectResult = socket.connect();
    appendGoogleProbeTrace("probe4.connect.end", candidateIP);
    if (connectResult != 0)
    {
      if (errno != EINPROGRESS)
      {
        char reason[224] = {};
        std::snprintf(reason, sizeof(reason), "connect_errno_%d_ip_%s", errno, candidateIP);
        detail.assign(reason);
        appendGoogleProbeTrace("probe4.connect.fail", reason);
        socket.close();
        return false;
      }

      struct pollfd pollDescriptor = {};
      pollDescriptor.fd = socket.fd;
      pollDescriptor.events = POLLOUT;

      int pollResult = poll(&pollDescriptor, 1, 5000);
      if (pollResult <= 0)
      {
        char localDescription[96] = {};
        describeLocalSocket(socket, localDescription, sizeof(localDescription));

        if (pollResult == 0)
        {
          char reason[224] = {};
          std::snprintf(reason, sizeof(reason), "connect_timeout_ip_%s_%s_revents_0x%x", candidateIP, localDescription, unsigned(pollDescriptor.revents));
          detail.assign(reason);
          appendGoogleProbeTrace("probe4.poll.fail", reason);
        }
        else
        {
          char reason[224] = {};
          std::snprintf(reason, sizeof(reason), "connect_poll_errno_%d_ip_%s_%s_revents_0x%x", errno, candidateIP, localDescription, unsigned(pollDescriptor.revents));
          detail.assign(reason);
          appendGoogleProbeTrace("probe4.poll.fail", reason);
        }

        socket.close();
        return false;
      }

      int soError = 0;
      socklen_t soErrorLen = sizeof(soError);
      if (getsockopt(socket.fd, SOL_SOCKET, SO_ERROR, &soError, &soErrorLen) != 0 || soError != 0)
      {
        char localDescription[96] = {};
        describeLocalSocket(socket, localDescription, sizeof(localDescription));
        char reason[224] = {};
        std::snprintf(reason, sizeof(reason), "connect_soerror_%d_ip_%s_%s", soError, candidateIP, localDescription);
        detail.assign(reason);
        appendGoogleProbeTrace("probe4.soerror.fail", reason);
        socket.close();
        return false;
      }
    }

    int socketFlags = fcntl(socket.fd, F_GETFL, 0);
    if (socketFlags >= 0)
    {
      (void)fcntl(socket.fd, F_SETFL, socketFlags & ~O_NONBLOCK);
    }

    struct timeval timeout = {};
    timeout.tv_sec = 5;
    timeout.tv_usec = 0;
    setsockopt(socket.fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(socket.fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

    constexpr static const char *request =
        "GET / HTTP/1.1\r\n"
        "Host: www.google.com\r\n"
        "Connection: close\r\n"
        "User-Agent: prodigy-dev-egress-probe\r\n"
        "Accept: text/html\r\n"
        "\r\n";

    ssize_t sent = socket.send(request, std::strlen(request), MSG_NOSIGNAL);
    if (sent <= 0)
    {
      char localDescription[96] = {};
      describeLocalSocket(socket, localDescription, sizeof(localDescription));
      char reason[224] = {};
      std::snprintf(reason, sizeof(reason), "send_errno_%d_ip_%s_%s", errno, candidateIP, localDescription);
      detail.assign(reason);
      appendGoogleProbeTrace("probe4.send.fail", reason);
      socket.close();
      return false;
    }

    char response[512] = {};
    ssize_t received = socket.recv(response, sizeof(response), 0);
    if (received <= 0)
    {
      char localDescription[96] = {};
      describeLocalSocket(socket, localDescription, sizeof(localDescription));
      char reason[224] = {};
      std::snprintf(reason, sizeof(reason), "recv_errno_%d_ip_%s_%s", errno, candidateIP, localDescription);
      detail.assign(reason);
      appendGoogleProbeTrace("probe4.recv.fail", reason);
      socket.close();
      return false;
    }

    if (received < 5 || std::memcmp(response, "HTTP/", 5) != 0)
    {
      detail.assign("invalid_http_response"_ctv);
      appendGoogleProbeTrace("probe4.http.fail", "invalid_http_response");
      socket.close();
      return false;
    }

    detail.assign("ok"_ctv);
    appendGoogleProbeTrace("probe4.success", candidateIP);
    socket.close();
    return true;
  }

  bool probeGoogleAddress(const struct in6_addr& googleAddress, String& detail)
  {
    char candidateIP[INET6_ADDRSTRLEN] = {};
    if (inet_ntop(AF_INET6, &googleAddress, candidateIP, sizeof(candidateIP)) == nullptr)
    {
      std::strncpy(candidateIP, "unknown", sizeof(candidateIP));
      candidateIP[sizeof(candidateIP) - 1] = '\0';
    }

    appendGoogleProbeTrace("probe6.candidate", candidateIP);

    TCPSocket socket;
    socket.setIPVersion(AF_INET6);
    socket.setDaddr(&googleAddress, 80);
    socket.setNonBlocking();

    appendGoogleProbeTrace("probe6.connect.begin", candidateIP);
    int connectResult = socket.connect();
    appendGoogleProbeTrace("probe6.connect.end", candidateIP);
    if (connectResult != 0)
    {
      if (errno != EINPROGRESS)
      {
        char reason[256] = {};
        std::snprintf(reason, sizeof(reason), "connect6_errno_%d_ip_%s", errno, candidateIP);
        detail.assign(reason);
        appendGoogleProbeTrace("probe6.connect.fail", reason);
        socket.close();
        return false;
      }

      struct pollfd pollDescriptor = {};
      pollDescriptor.fd = socket.fd;
      pollDescriptor.events = POLLOUT;

      int pollResult = poll(&pollDescriptor, 1, 5000);
      if (pollResult <= 0)
      {
        char localDescription[128] = {};
        describeLocalSocket(socket, localDescription, sizeof(localDescription));

        if (pollResult == 0)
        {
          char reason[320] = {};
          std::snprintf(reason, sizeof(reason), "connect6_timeout_ip_%s_%s_revents_0x%x", candidateIP, localDescription, unsigned(pollDescriptor.revents));
          detail.assign(reason);
          appendGoogleProbeTrace("probe6.poll.fail", reason);
        }
        else
        {
          char reason[320] = {};
          std::snprintf(reason, sizeof(reason), "connect6_poll_errno_%d_ip_%s_%s_revents_0x%x", errno, candidateIP, localDescription, unsigned(pollDescriptor.revents));
          detail.assign(reason);
          appendGoogleProbeTrace("probe6.poll.fail", reason);
        }

        socket.close();
        return false;
      }

      int soError = 0;
      socklen_t soErrorLen = sizeof(soError);
      if (getsockopt(socket.fd, SOL_SOCKET, SO_ERROR, &soError, &soErrorLen) != 0 || soError != 0)
      {
        char localDescription[128] = {};
        describeLocalSocket(socket, localDescription, sizeof(localDescription));
        char reason[320] = {};
        std::snprintf(reason, sizeof(reason), "connect6_soerror_%d_ip_%s_%s", soError, candidateIP, localDescription);
        detail.assign(reason);
        appendGoogleProbeTrace("probe6.soerror.fail", reason);
        socket.close();
        return false;
      }
    }

    int socketFlags = fcntl(socket.fd, F_GETFL, 0);
    if (socketFlags >= 0)
    {
      (void)fcntl(socket.fd, F_SETFL, socketFlags & ~O_NONBLOCK);
    }

    struct timeval timeout = {};
    timeout.tv_sec = 5;
    timeout.tv_usec = 0;
    setsockopt(socket.fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(socket.fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

    constexpr static const char *request =
        "GET / HTTP/1.1\r\n"
        "Host: www.google.com\r\n"
        "Connection: close\r\n"
        "User-Agent: prodigy-dev-egress-probe\r\n"
        "Accept: text/html\r\n"
        "\r\n";

    ssize_t sent = socket.send(request, std::strlen(request), MSG_NOSIGNAL);
    if (sent <= 0)
    {
      char localDescription[128] = {};
      describeLocalSocket(socket, localDescription, sizeof(localDescription));
      char reason[320] = {};
      std::snprintf(reason, sizeof(reason), "send6_errno_%d_ip_%s_%s", errno, candidateIP, localDescription);
      detail.assign(reason);
      appendGoogleProbeTrace("probe6.send.fail", reason);
      socket.close();
      return false;
    }

    char response[512] = {};
    ssize_t received = socket.recv(response, sizeof(response), 0);
    if (received <= 0)
    {
      char localDescription[128] = {};
      describeLocalSocket(socket, localDescription, sizeof(localDescription));
      char reason[320] = {};
      std::snprintf(reason, sizeof(reason), "recv6_errno_%d_ip_%s_%s", errno, candidateIP, localDescription);
      detail.assign(reason);
      appendGoogleProbeTrace("probe6.recv.fail", reason);
      socket.close();
      return false;
    }

    if (received < 5 || std::memcmp(response, "HTTP/", 5) != 0)
    {
      detail.assign("invalid_http_response6"_ctv);
      appendGoogleProbeTrace("probe6.http.fail", "invalid_http_response6");
      socket.close();
      return false;
    }

    detail.assign("ok"_ctv);
    appendGoogleProbeTrace("probe6.success", candidateIP);
    socket.close();
    return true;
  }

  bool performGoogleHttpProbeV4(String& detail)
  {
    std::vector<struct in_addr> candidates;
    candidates.reserve(3);

    struct in_addr resolvedAddress = {};
    if (resolveGoogleIPv4(resolvedAddress))
    {
      candidates.push_back(resolvedAddress);
    }

    constexpr static const char *fallbackIPs[] = {
        "142.250.191.4",
        "142.251.32.4"};

    for (const char *fallbackIP : fallbackIPs)
    {
      struct in_addr fallbackAddress = {};
      if (inet_pton(AF_INET, fallbackIP, &fallbackAddress) != 1)
      {
        continue;
      }

      bool duplicate = false;
      for (const struct in_addr& existing : candidates)
      {
        if (existing.s_addr == fallbackAddress.s_addr)
        {
          duplicate = true;
          break;
        }
      }

      if (!duplicate)
      {
        candidates.push_back(fallbackAddress);
      }
    }

    if (candidates.empty())
    {
      detail.assign("dns_resolution_failed"_ctv);
      return false;
    }

    String lastFailure;
    String allFailures;

    for (const struct in_addr& candidate : candidates)
    {
      String candidateDetail;
      if (probeGoogleAddress(candidate, candidateDetail))
      {
        detail.assign(candidateDetail);
        return true;
      }

      if (allFailures.size() > 0)
      {
        allFailures.append(";"_ctv);
      }

      allFailures.append(candidateDetail);
      lastFailure.assign(candidateDetail);
    }

    if (allFailures.size() > 0)
    {
      detail.assign(allFailures);
    }
    else if (lastFailure.size() == 0)
    {
      detail.assign("probe_failed"_ctv);
    }
    else
    {
      detail.assign(lastFailure);
    }

    return false;
  }

  bool performGoogleHttpProbeV6(String& detail)
  {
    std::vector<struct in6_addr> candidates;
    candidates.reserve(3);

    struct in6_addr resolvedAddress = {};
    if (resolveGoogleIPv6(resolvedAddress))
    {
      candidates.push_back(resolvedAddress);
    }

    constexpr static const char *fallbackIPs[] = {
        "2607:f8b0:400a:801::2004",
        "2607:f8b0:400a:806::2004"};

    for (const char *fallbackIP : fallbackIPs)
    {
      struct in6_addr fallbackAddress = {};
      if (inet_pton(AF_INET6, fallbackIP, &fallbackAddress) != 1)
      {
        continue;
      }

      bool duplicate = false;
      for (const struct in6_addr& existing : candidates)
      {
        if (memcmp(&existing, &fallbackAddress, sizeof(existing)) == 0)
        {
          duplicate = true;
          break;
        }
      }

      if (!duplicate)
      {
        candidates.push_back(fallbackAddress);
      }
    }

    if (candidates.empty())
    {
      detail.assign("dns6_resolution_failed"_ctv);
      return false;
    }

    String lastFailure;
    String allFailures;

    for (const struct in6_addr& candidate : candidates)
    {
      String candidateDetail;
      if (probeGoogleAddress(candidate, candidateDetail))
      {
        detail.assign(candidateDetail);
        return true;
      }

      if (allFailures.size() > 0)
      {
        allFailures.append(";"_ctv);
      }

      allFailures.append(candidateDetail);
      lastFailure.assign(candidateDetail);
    }

    if (allFailures.size() > 0)
    {
      detail.assign(allFailures);
    }
    else if (lastFailure.size() == 0)
    {
      detail.assign("probe6_failed"_ctv);
    }
    else
    {
      detail.assign(lastFailure);
    }

    return false;
  }

  bool performGoogleHttpProbe(String& detail)
  {
    appendGoogleProbeTrace("probe.start");
    String detailV4;
    bool v4Okay = performGoogleHttpProbeV4(detailV4);
    appendGoogleProbeTrace(v4Okay ? "probe.v4.ok" : "probe.v4.fail", detailV4.c_str());

#if PRODIGY_PINGPONG_REQUIRE_GOOGLE_EGRESS_DUALSTACK == 1
    String detailV6;
    bool v6Okay = performGoogleHttpProbeV6(detailV6);
    appendGoogleProbeTrace(v6Okay ? "probe.v6.ok" : "probe.v6.fail", detailV6.c_str());

    detail.assign("v4="_ctv);
    detail.append(detailV4);
    detail.append(";v6="_ctv);
    detail.append(detailV6);

    return v4Okay && v6Okay;
#else
    detail.assign(detailV4);
    return v4Okay;
#endif
  }

  bool ensureGoogleHttpProbe(String& detail)
  {
    if (!googleProbeComplete)
    {
      googleProbeSuccess = performGoogleHttpProbe(googleProbeDetail);
      googleProbeComplete = true;
    }

    detail.assign(googleProbeDetail);
    return googleProbeSuccess;
  }
#endif

  TCPStream *findClient(void *socket)
  {
    for (TCPStream *client : clients)
    {
      if (client == socket)
      {
        return client;
      }
    }

    return nullptr;
  }

  void closeClient(TCPStream *client)
  {
    if (client == nullptr)
    {
      return;
    }
    if (Ring::socketIsClosing(client))
    {
      return;
    }
    if (client->fslot < 0)
    {
      return;
    }

    Ring::queueCancelAll(client);
    Ring::queueClose(client);
  }

  void eraseClient(TCPStream *client)
  {
    RingDispatcher::eraseMultiplexee(client);

    for (auto it = clients.begin(); it != clients.end(); ++it)
    {
      if (*it == client)
      {
        clients.erase(it);
        break;
      }
    }

    delete client;
  }

  void queueClientSendIfNeeded(TCPStream *client)
  {
    if (client->wBuffer.outstandingBytes() > 0)
    {
      Ring::queueSend(client);
    }
  }

  void publishRequestMetric(void)
  {
    if (metricsSink == nullptr)
    {
      return;
    }

    if (readyReassertedOnTraffic == false)
    {
      readyReassertedOnTraffic = true;
      metricsSink->signalReady();
    }

    if (requestMetricKey == 0)
    {
      return;
    }

    metricsSink->publishStatistic(requestMetricKey, uint64_t(1));

    // Emit deterministic ingress fine-bucket samples so autoscale composite
    // dimensions can be exercised in battery tests with this probe container.
    metricsSink->publishStatistic(pingPongQueueWaitFineBucketMetricKey(), uint64_t(1));
    metricsSink->publishStatistic(pingPongHandlerFineBucketMetricKey(), uint64_t(1));
  }

  void handleClientData(TCPStream *client)
  {
    while (client->rBuffer.outstandingBytes() > 0)
    {
      uint8_t *head = client->rBuffer.pHead();
      uint32_t available = client->rBuffer.outstandingBytes();

      uint8_t *newline = static_cast<uint8_t *>(memchr(head, '\n', available));
      if (newline == nullptr)
      {
        if (available >= maxLineBytes)
        {
          closeClient(client);
        }

        break;
      }

      uint32_t lineLength = static_cast<uint32_t>(newline - head);
      if (lineLength > 0 && head[lineLength - 1] == '\r')
      {
        lineLength -= 1;
      }

      if (lineLength >= 9 && memcmp(head, "identity:", 9) == 0 && metricsSink != nullptr)
      {
        // Return the identity supplied by the Neuron, rather than echoing a
        // client-selected label as evidence of which deployment served it.
        String identity = {};
        identity.snprintf<"deploymentID={itoa} containerUUID={itoh} request="_ctv>(
            metricsSink->parameters.deploymentID, metricsSink->parameters.uuid);
        client->wBuffer.append(identity);
        client->wBuffer.append(head + 9, lineLength - 9);
        client->wBuffer.append('\n');
      }
      else if (lineLength == 6 && memcmp(head, "member", 6) == 0 && metricsSink != nullptr)
      {
        // A relay's question to a paired member: which container and
        // deployment answered, as the Neuron identified this process.
        String member = {};
        member.append("member "_ctv);
        pingPongAppendDecimal128(member, metricsSink->parameters.uuid);
        member.snprintf_add<"@{itoa}\n"_ctv>(metricsSink->parameters.deploymentID);
        client->wBuffer.append(member);
      }
      else if (lineLength == 5 && memcmp(head, "relay", 5) == 0 && relayTargets != nullptr)
      {
        String reply = {};
        String members = {};
        uint32_t answered = 0;
        pingPongRelayOnce(*relayTargets, reply, members, answered);
        relayPasses += 1;
        if (relayLogged == false || members.equal(lastRelayMembers) == false)
        {
          // Each change of the answering set, read back through Mothership's
          // containerLogs.
          std::fprintf(stderr, "pingpong-relay pass=%llu paired=%zu answered=%u %s\n",
                       (unsigned long long)relayPasses, relayTargets->size(), answered, members.c_str());
          std::fflush(stderr);
          lastRelayMembers.assign(members);
          relayLogged = true;
        }
        client->wBuffer.append(reply);
      }
      else if (lineLength == 4 && memcmp(head, "ping", 4) == 0)
      {
#if PRODIGY_PINGPONG_REQUIRE_GOOGLE_EGRESS == 1
        String googleProbeReason;
        if (ensureGoogleHttpProbe(googleProbeReason))
        {
          client->wBuffer.append("pong\n"_ctv);
        }
        else
        {
          client->wBuffer.append("egress_fail:"_ctv);
          if (googleProbeReason.size() > 0)
          {
            client->wBuffer.append(googleProbeReason);
          }
          client->wBuffer.append('\n');
        }
#else
        client->wBuffer.append("pong\n"_ctv);
#endif
      }
      else
      {
        client->wBuffer.append("pong:"_ctv);
        if (lineLength > 0)
        {
          client->wBuffer.append(head, lineLength);
        }

        client->wBuffer.append('\n');
      }

      publishRequestMetric();

      uint32_t consumeBytes = static_cast<uint32_t>((newline - head) + 1);
      client->rBuffer.consume(consumeBytes, true);
    }

    queueClientSendIfNeeded(client);
  }

public:

  explicit PingPongServer(std::atomic<bool>& runningFlag)
      : running(runningFlag)
  {
  }

#if PRODIGY_PINGPONG_REQUIRE_GOOGLE_EGRESS == 1
  bool runGoogleProbeNow(String& detail)
  {
    resetGoogleProbeTrace();
    appendGoogleProbeTrace("probe.run.begin");
    googleProbeSuccess = performGoogleHttpProbe(googleProbeDetail);
    googleProbeComplete = true;
    detail.assign(googleProbeDetail);
    appendGoogleProbeTrace(googleProbeSuccess ? "probe.run.success" : "probe.run.fail", googleProbeDetail.c_str());
    return googleProbeSuccess;
  }
#endif

  void setPort(uint16_t value)
  {
    port = value;
  }

  void setMetricsSink(NeuronHub *sink, uint64_t metricKey)
  {
    metricsSink = sink;
    requestMetricKey = metricKey;
  }

  void useIPv6Listener(void)
  {
    ipv6Listener = true;
  }

  void relayTo(const std::vector<PingPongRelayTarget> *targets)
  {
    relayTargets = targets;
  }

  void start()
  {
    listener.setIPVersion(ipv6Listener ? AF_INET6 : AF_INET);
#ifdef SO_REUSEPORT
    // Blue/green runtime tests can keep source and target probes in the same
    // brain namespace while Prodigy service advertisements gate real traffic.
    int reusePort = 1;
    (void)setsockopt(listener.fd, SOL_SOCKET, SO_REUSEPORT, &reusePort, sizeof(reusePort));
#endif
    if (ipv6Listener)
    {
      listener.setSaddr("::"_ctv, port);
    }
    else
    {
      listener.setSaddr("0.0.0.0"_ctv, port);
    }
    listener.bindThenListen();

    Ring::installFDIntoFixedFileSlot(&listener);
    RingDispatcher::installMultiplexee(&listener, this);

    listenerActive = true;
    Ring::queueAccept(&listener);
  }

  void stop()
  {
    running.store(false);

    for (TCPStream *client : clients)
    {
      closeClient(client);
    }

    if (listenerActive && listener.fslot >= 0 && Ring::socketIsClosing(&listener) == false)
    {
      Ring::queueCancelAll(&listener);
      Ring::queueClose(&listener);
    }
  }

  void acceptHandler(void *socket, int fslot) override
  {
    if (socket != static_cast<void *>(&listener))
    {
      return;
    }

    if (running.load() && fslot >= 0)
    {
      TCPStream *client = new TCPStream();
      client->fslot = fslot;
      client->isFixedFile = true;
      client->rBuffer.reserve(initialClientBufferBytes);
      client->wBuffer.reserve(initialClientBufferBytes);

      clients.push_back(client);
      RingDispatcher::installMultiplexee(client, this);
      Ring::queueRecv(client);
    }
    else if (fslot >= 0)
    {
      Ring::queueCloseRaw(fslot);
    }

    if (running.load() && listenerActive)
    {
      Ring::queueAccept(&listener);
    }
  }

  void recvHandler(void *socket, int result) override
  {
    TCPStream *client = findClient(socket);
    if (client == nullptr)
    {
      return;
    }

    client->pendingRecv = false;

    if (result <= 0)
    {
      closeClient(client);
      return;
    }

    client->rBuffer.advance(result);
    handleClientData(client);

    if (running.load() && Ring::socketIsClosing(client) == false)
    {
      Ring::queueRecv(client);
    }
  }

  void sendHandler(void *socket, int result) override
  {
    TCPStream *client = findClient(socket);
    if (client == nullptr)
    {
      return;
    }

    client->pendingSend = false;

    if (result <= 0)
    {
      client->wBuffer.noteSendCompleted();
      closeClient(client);
      return;
    }

    client->wBuffer.consume(result, false);
    client->wBuffer.noteSendCompleted();
    queueClientSendIfNeeded(client);
  }

  void closeHandler(void *socket) override
  {
    if (socket == static_cast<void *>(&listener))
    {
      listenerActive = false;
      RingDispatcher::eraseMultiplexee(&listener);
      return;
    }

    TCPStream *client = findClient(socket);
    if (client == nullptr)
    {
      return;
    }

    eraseClient(client);
  }
};

class PingPongContainer final : public NeuronHubDispatch, public ResizeAdopter, public TimeoutDispatcher {
private:

  std::atomic<bool> running {true};
  // PINGPONG_IGNORE_STOP=1: ignore Prodigy's stop and SIGTERM.
  bool ignoreStop = false;
  PingPongServer server;
  std::unique_ptr<NeuronHub> neuronHub;
  uint64_t requestMetricKey = 0;
  TimeoutPacket periodicMetricTick = {};
  uint32_t periodicMetricIntervalMs = 0;
  bool periodicMetricTickQueued = false;
  bool readySignaled = false;
  bool runtimeReadySignaled = false;
  bool storageHandoffSeedReadyWithheld = false;
  bool topologyCutoverBarrierPublished = false;
  uint16_t currentLogicalCores = 1;
  uint32_t currentMemoryMB = 0;
  uint32_t currentStorageMB = 0;
  std::vector<uint8_t> memoryReservation;
  std::vector<PingPongRelayTarget> relayTargets;

  void applyRelayPairing(uint128_t secret, uint128_t address, uint16_t port, bool activate)
  {
    for (auto it = relayTargets.begin(); it != relayTargets.end(); ++it)
    {
      if (it->secret != secret) continue;
      if (activate)
      {
        it->address = address;
        it->port = port;
      }
      else
      {
        relayTargets.erase(it);
      }
      return;
    }
    if (activate) relayTargets.push_back({secret, address, port});
  }

  bool probeCpuCapacity(uint16_t nLogicalCores)
  {
    std::atomic<uint32_t> completed {0};
    std::vector<std::thread> workers;
    workers.reserve(nLogicalCores);

    for (uint16_t index = 0; index < nLogicalCores; index++)
    {
      workers.emplace_back([&completed]() -> void {
        completed.fetch_add(1, std::memory_order_relaxed);
      });
    }

    for (std::thread& worker : workers)
    {
      worker.join();
    }

    return (completed.load(std::memory_order_relaxed) == nLogicalCores);
  }

  bool applyMemoryTarget(uint32_t memoryMB)
  {
    const uint64_t bytes = uint64_t(memoryMB) * 1024ULL * 1024ULL;

    std::vector<uint8_t> next;
    try
    {
      next.resize(bytes);
    } catch (...)
    {
      return false;
    }

    for (uint64_t offset = 0; offset < bytes; offset += 4096)
    {
      next[offset] = uint8_t(offset & 0xFF);
    }

    memoryReservation.swap(next);
    return true;
  }

  // One line a harness reads back through Mothership's containerLogs: the
  // cgroup this process runs in, the identity of its /storage (a token the
  // first process to see that storage wrote there, and the token file's
  // inode) and when this process started.  A same-container update keeps the
  // cgroup and storage and changes only the start time.
  static void emitContainerIdentity(void)
  {
    struct stat storageRoot = {};
    if (stat("/storage", &storageRoot) != 0)
    {
      return;
    }
    char token[33] = {};
    int fd = open("/storage/.pingpong-identity", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
    {
      uint8_t random[16] = {};
      if (getrandom(random, sizeof(random), 0) != ssize_t(sizeof(random))) return;
      for (uint32_t index = 0; index < sizeof(random); ++index) std::snprintf(token + 2 * index, 3, "%02x", random[index]);
      fd = open("/storage/.pingpong-identity", O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC | O_NOFOLLOW, S_IRUSR | S_IWUSR);
      if (fd < 0 || write(fd, token, 32) != 32 || fsync(fd) != 0)
      {
        if (fd >= 0) close(fd);
        return;
      }
      (void)lseek(fd, 0, SEEK_SET);
    }
    ssize_t got = read(fd, token, 32);
    struct stat tokenFile = {};
    const bool statted = fstat(fd, &tokenFile) == 0;
    close(fd);
    if (got != 32 || statted == false) return;
    token[32] = '\0';

    char cgroup[512] = {};
    if (FILE *file = std::fopen("/proc/self/cgroup", "re"))
    {
      if (std::fgets(cgroup, sizeof(cgroup), file) == nullptr) cgroup[0] = '\0';
      std::fclose(file);
    }
    for (char *cursor = cgroup; *cursor; ++cursor)
      if (*cursor == '\n' || *cursor == ' ') *cursor = '\0';

    struct timespec boot = {};
    clock_gettime(CLOCK_BOOTTIME, &boot);
    std::fprintf(stderr, "pingpong-identity cgroup=%s storageDev=%llu storageToken=%s storageInode=%llu bootNs=%llu\n",
                 cgroup[0] ? cgroup : "unknown", (unsigned long long)storageRoot.st_dev, token,
                 (unsigned long long)tokenFile.st_ino,
                 (unsigned long long)(uint64_t(boot.tv_sec) * 1'000'000'000ULL + uint64_t(boot.tv_nsec)));
    std::fflush(stderr);
  }

  // A grant below the loop minimum sits on a larger loop device, so only the
  // data subvolume's simple quota can stop a write at the grant. Write until
  // the filesystem refuses, require that refusal at the grant on a larger
  // device, then free the space. One line reports the result.
  static bool proveSmallStorageQuota(uint32_t grantMB)
  {
    if (grantMB == 0 || grantMB >= prodigyContainerStorageLoopMinimumDeviceMB) return true;
    constexpr uint64_t MiB = 1024ULL * 1024ULL;
    struct statvfs storage = {};
    if (statvfs("/storage", &storage) != 0) return false;
    const uint64_t deviceMB = uint64_t(storage.f_blocks) * storage.f_frsize / MiB;
    const char *path = "/storage/.pingpong-quota-probe";
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, S_IRUSR | S_IWUSR);
    if (fd < 0) return false;
    static char chunk[1 << 20];
    std::memset(chunk, 0xA5, sizeof(chunk));
    uint64_t written = 0;
    int refused = 0;
    while (written < uint64_t(grantMB + 16) * MiB)
    {
      const ssize_t wrote = pwrite(fd, chunk, sizeof(chunk), off_t(written));
      if (wrote <= 0)
      {
        refused = wrote < 0 ? errno : ENOSPC;
        break;
      }
      written += uint64_t(wrote);
    }
    if (!refused && fsync(fd) != 0) refused = errno;
    close(fd);
    unlink(path);
    const bool held = (refused == EDQUOT || refused == ENOSPC) && written <= uint64_t(grantMB) * MiB &&
                      written + 4 * MiB >= uint64_t(grantMB) * MiB && deviceMB > grantMB;
    std::fprintf(stderr, "pingpong-storage-quota grantMB=%u deviceMB=%llu wroteBytes=%llu errno=%d result=%s\n",
                 grantMB, (unsigned long long)deviceMB, (unsigned long long)written, refused, held ? "held" : "violated");
    std::fflush(stderr);
    return held;
  }

  bool applyStorageTarget(uint32_t storageMB)
  {
    const uint64_t bytes = uint64_t(storageMB) * 1024ULL * 1024ULL;
    if (bytes > uint64_t(std::numeric_limits<off_t>::max()))
    {
      return false;
    }

    int fd = open("/storage/.vertical_scale_probe.bin", O_CREAT | O_RDWR | O_CLOEXEC, S_IRUSR | S_IWUSR);
    if (fd < 0)
    {
      return false;
    }

    const off_t targetSize = off_t(bytes);
    bool success = (ftruncate(fd, targetSize) == 0);
    if (success && bytes > 0)
    {
      const char probeByte = 0;
      if (pwrite(fd, &probeByte, 1, targetSize - 1) != 1)
      {
        success = false;
      }
    }

    close(fd);
    return success;
  }

  void publishMetricSample(void)
  {
    if (neuronHub == nullptr)
    {
      return;
    }

    if (requestMetricKey != 0)
    {
      neuronHub->publishStatistic(requestMetricKey, uint64_t(1));
    }

    neuronHub->publishStatistic(pingPongQueueWaitFineBucketMetricKey(), uint64_t(1));
    neuronHub->publishStatistic(pingPongHandlerFineBucketMetricKey(), uint64_t(1));
  }

  void armPeriodicMetricTick(void)
  {
    if (periodicMetricIntervalMs == 0 || periodicMetricTickQueued || running.load(std::memory_order_relaxed) == false)
    {
      return;
    }

    periodicMetricTick.clear();
    periodicMetricTick.dispatcher = this;
    periodicMetricTick.setTimeoutMs(periodicMetricIntervalMs);
    periodicMetricTickQueued = true;
    Ring::queueTimeout(&periodicMetricTick);
  }

  void signalReadyAndSeedMetricOnce(void)
  {
#if PRODIGY_PINGPONG_SUPPRESS_READY == 1
    return;
#endif
    if (neuronHub == nullptr)
    {
      return;
    }
    if (runtimeReadySignaled == false)
    {
      runtimeReadySignaled = true;
      neuronHub->signalRuntimeReady();
    }
    if (storageHandoffSeedReadyWithheld || readySignaled)
    {
      return;
    }

    readySignaled = true;
    neuronHub->signalReady();

    publishMetricSample();

    const StatefulTopology& topology = neuronHub->parameters.statefulTopology;
    if (topologyCutoverBarrierPublished == false && topology.servingMode == StatefulTopologyServingMode::catchupOnly && topology.sourceEpoch != 0 && topology.targetEpoch != 0)
    {
      topologyCutoverBarrierPublished = true;
      neuronHub->publishStatistic(ProdigyMetrics::runtimeStatefulTopologyCutoverSourceEpochKey(), topology.sourceEpoch);
      neuronHub->publishStatistic(ProdigyMetrics::runtimeStatefulTopologyCutoverTargetEpochKey(), topology.targetEpoch);
      neuronHub->publishStatistic(ProdigyMetrics::runtimeStatefulTopologyCutoverReadyKey(), uint64_t(1));
    }
  }

public:

  PingPongContainer()
      : server(running)
  {
  }

  ~PingPongContainer()
  {
    server.stop();
  }

  void endOfDynamicArgs(void) override
  {
    // Emit startup readiness/metric once; keep a fallback in prepare()
    // in case the dynamic-args completion callback is delayed or missed.
    signalReadyAndSeedMetricOnce();
    armPeriodicMetricTick();
  }

  void subscriptionPairing(const ProdigyPairingFrame& pairing) override
  {
    applyRelayPairing(pairing.secret, pairing.address, pairing.port, pairing.activate);
  }

  void singleHolder(uint8_t role, uint32_t shardGroup, uint64_t generation, bool isHolder) override
  {
    basics_log("pingpong single-holder role=%u shardGroup=%u generation=%llu holder=%d\n",
               unsigned(role), unsigned(shardGroup), (unsigned long long)generation, int(isHolder));
    // Fault workload for the deployments matrix: the first holder of the
    // first generation exits once, after the configured delay, so Prodigy
    // must move the role.  The marker on its storage keeps the restarted
    // process from exiting again.
    const char *crashAfter = getenv("PINGPONG_SINGLE_HOLDER_CRASH_AFTER_MS");
    if (isHolder && generation == 1 && crashAfter != nullptr && *crashAfter != '\0' &&
        access("/storage/.pingpong-single-holder-crashed", F_OK) != 0)
    {
      const int marker = open("/storage/.pingpong-single-holder-crashed", O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, S_IRUSR | S_IWUSR);
      if (marker >= 0)
      {
        (void)fsync(marker);
        close(marker);
        const uint64_t delayMs = std::strtoull(crashAfter, nullptr, 10);
        std::thread([delayMs] {
          std::this_thread::sleep_for(std::chrono::milliseconds(delayMs));
          std::fprintf(stderr, "pingpong single-holder crash generation=1\n");
          std::fflush(stderr);
          _exit(86);
        }).detach();
      }
    }
  }

  void beginShutdown(void) override
  {
#if PRODIGY_PINGPONG_IGNORE_SHUTDOWN == 1
    return;
#endif
    if (ignoreStop)
    {
      // A rogue: log when stop arrived (CLOCK_MONOTONIC, read back through
      // containerLogs), then keep serving every open connection and never
      // exit. Only Neuron's stop deadline ends it.
      struct timespec now = {};
      clock_gettime(CLOCK_MONOTONIC, &now);
      std::fprintf(stderr, "pingpong-stop-ignored monotonicNs=%llu\n",
                   (unsigned long long)(uint64_t(now.tv_sec) * 1'000'000'000ULL + uint64_t(now.tv_nsec)));
      std::fflush(stderr);
      return;
    }
    running.store(false);
    server.stop();
  }

  void dispatchTimeout(TimeoutPacket *packet) override
  {
    if (packet != &periodicMetricTick)
    {
      return;
    }

    periodicMetricTickQueued = false;
    if (running.load(std::memory_order_relaxed) == false)
    {
      return;
    }

    publishMetricSample();
    armPeriodicMetricTick();
  }

  void resourceDelta(const ProdigyWire::ResourceDelta& request) override
  {
    const uint16_t nLogicalCores = request.nLogicalCores;
    const uint32_t memoryMB = request.memoryMB;
    const uint32_t storageMB = request.storageMB;

    bool success = true;
    if (nLogicalCores == 0 || memoryMB == 0 || storageMB == 0)
    {
      success = false;
    }

    if (success && !probeCpuCapacity(nLogicalCores))
    {
      success = false;
    }

    if (success && memoryMB != currentMemoryMB && !applyMemoryTarget(memoryMB))
    {
      success = false;
    }

    if (success && !applyStorageTarget(storageMB))
    {
      success = false;
    }

    if (success)
    {
      currentLogicalCores = nLogicalCores;
      currentMemoryMB = memoryMB;
      currentStorageMB = storageMB;
    }

    if (neuronHub)
    {
      if (success) (void)neuronHub->adoptResourceDelta(request.deltaID, nLogicalCores, request.cpuMillis, memoryMB, storageMB);
      else (void)neuronHub->rejectResourceDelta(request.deltaID, "pingpong could not apply the grant"_ctv);
    }
  }

  bool prepareStorageHandoffFixture()
  {
    auto fail = [](const char *reason, int error = 0) {
      std::fprintf(stderr, "storage-handoff-fixture invariant=%s errno=%d(%s) uid=%u\n",
                   reason, error, strerror(error), unsigned(getuid()));
      std::fflush(stderr);
      return false;
    };
    const char *mode = getenv("PINGPONG_STORAGE_HANDOFF_MODE");
    if (mode == nullptr) return true;
    const char *identity = getenv("PINGPONG_STORAGE_HANDOFF_ID");
    if (identity == nullptr || strlen(identity) != 32 || strspn(identity, "0123456789abcdef") != 32)
      return fail("identity");
    const bool seed = strcmp(mode, "seed") == 0;
    if (!seed && strcmp(mode, "verify") != 0) return fail("mode");
    constexpr off_t size = off_t(2) * 1024 * 1024 * 1024 * 1024;
    if (seed && mkdir("/storage/kvdb", 0700) != 0) return fail("mkdir", errno);
    int fd = open("/storage/kvdb/handoff-sparse", O_RDWR | O_CLOEXEC | O_NOFOLLOW |
                                                    (seed ? O_CREAT | O_EXCL : 0), 0600);
    if (fd < 0)
    {
      const int openError = errno;
      for (const char *path : {"/", "/storage", "/storage/kvdb", "/storage/kvdb/handoff-sparse"})
      {
        struct stat metadata = {};
        const int result = lstat(path, &metadata);
        const int pathError = result == 0 ? 0 : errno;
        std::fprintf(stderr, "storage-handoff-fixture path=%s result=%d errno=%d uid=%u gid=%u mode=%o dev=%llu inode=%llu\n",
                     path, result, pathError, unsigned(metadata.st_uid), unsigned(metadata.st_gid),
                     unsigned(metadata.st_mode), (unsigned long long)metadata.st_dev,
                     (unsigned long long)metadata.st_ino);
      }
      for (const char *path : {"/proc/self/uid_map", "/proc/self/gid_map"})
      {
        char mapping[1024] = {};
        const int mappingFD = open(path, O_RDONLY | O_CLOEXEC);
        const ssize_t bytes = mappingFD >= 0 ? read(mappingFD, mapping, sizeof(mapping) - 1) : -1;
        const int mappingError = bytes >= 0 ? 0 : errno;
        if (mappingFD >= 0) close(mappingFD);
        std::fprintf(stderr, "storage-handoff-fixture mapping=%s bytes=%lld errno=%d value=%s\n",
                     path, (long long)bytes, mappingError, mapping);
      }
      return fail("open", openError);
    }
    auto failFile = [&](const char *reason, int error = 0) {
      close(fd);
      return fail(reason, error);
    };
    if (seed)
    {
      if (ftruncate(fd, size) != 0) return failFile("seed-size", errno);
      if (pwrite(fd, identity, 32, 0) != 32) return failFile("seed-identity-write", errno);
      if (pwrite(fd, "M", 1, size / 2) != 1) return failFile("seed-middle-write", errno);
      if (pwrite(fd, "Z", 1, size - 1) != 1) return failFile("seed-last-write", errno);
    }
    else
    {
      char observed[32] = {}, middle = 0, last = 0;
      struct stat metadata = {};
      if (fstat(fd, &metadata) != 0) return failFile("stat", errno);
      std::fprintf(stderr, "storage-handoff-fixture observed dev=%llu inode=%llu uid=%u expectedUID=%u size=%llu blocks=%llu\n",
                   (unsigned long long)metadata.st_dev, (unsigned long long)metadata.st_ino,
                   unsigned(metadata.st_uid), unsigned(getuid()),
                   (unsigned long long)metadata.st_size, (unsigned long long)metadata.st_blocks);
      std::fflush(stderr);
      if (metadata.st_size != size) return failFile("size");
      if (metadata.st_uid != getuid()) return failFile("owner");
      if (metadata.st_blocks * 512 >= 1024 * 1024) return failFile("sparse-allocation");
      if (pread(fd, observed, 32, 0) != 32) return failFile("identity-read", errno);
      if (memcmp(observed, identity, 32) != 0) return failFile("identity-marker");
      if (pread(fd, &middle, 1, size / 2) != 1) return failFile("middle-read", errno);
      if (middle != 'M') return failFile("middle-marker");
      if (pread(fd, &last, 1, size - 1) != 1) return failFile("last-read", errno);
      if (last != 'Z') return failFile("last-marker");
      if (pwrite(fd, "A", 1, size / 2) != 1) return failFile("replacement-write", errno);
    }
    if (fsync(fd) != 0) return failFile("file-sync", errno);
    close(fd);
    int directory = open("/storage/kvdb", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (directory < 0) return fail("directory-open", errno);
    int syncResult = fsync(directory);
    int syncError = errno;
    close(directory);
    if (syncResult != 0) return fail("directory-sync", syncError);

    if (const char *waitForTraffic = getenv("PINGPONG_STORAGE_HANDOFF_WAIT_FOR_TRAFFIC"))
    {
      if (strcmp(waitForTraffic, "1") != 0) return fail("wait-for-traffic-format");
      // Only a real served request releases seed readiness through the server's
      // existing traffic readiness owner. Verify still requires full readback.
      storageHandoffSeedReadyWithheld = seed;
      server.useIPv6Listener();
    }

    std::fprintf(stderr, "storage-handoff-fixture mode=%s uid=%u logicalBytes=%llu passed=1\n",
                 mode, unsigned(getuid()), (unsigned long long)size);
    std::fflush(stderr);
    return true;
  }

  void prepare(int argc, char *argv[])
  {
#if PRODIGY_PINGPONG_REQUIRE_RUNTIME_ISOLATION == 1
    if (!pingPongRuntimeIsolationReady())
    {
      basics_log("PingPongContainer::prepare runtime isolation verification failed\n");
      std::exit(EXIT_FAILURE);
    }
#endif

    if (const char *ipv6 = getenv("PINGPONG_IPV6_LISTENER"))
    {
      if (strcmp(ipv6, "1") != 0) std::exit(EXIT_FAILURE);
      server.useIPv6Listener();
    }

    if (const char *portEnv = getenv("PINGPONG_PORT"); portEnv && *portEnv)
    {
      long value = strtol(portEnv, nullptr, 10);
      if (value > 0 && value <= UINT16_MAX)
      {
        server.setPort(uint16_t(value));
      }
    }

    if (const char *intervalEnv = getenv("PINGPONG_PERIODIC_METRIC_INTERVAL_MS"); intervalEnv && *intervalEnv)
    {
      long value = strtol(intervalEnv, nullptr, 10);
      if (value > 0 && value <= 60'000)
      {
        periodicMetricIntervalMs = uint32_t(value);
      }
    }

    // A stateful member serves its clients on the port Prodigy assigned to
    // its client advertisement; a relay forwards each "relay" probe to every
    // member its subscription pairs it with.
    const bool serveStatefulClients = getenv("PINGPONG_SERVE_STATEFUL_CLIENTS") != nullptr;
    const bool relay = getenv("PINGPONG_RELAY") != nullptr;
    if (const char *ignore = getenv("PINGPONG_IGNORE_STOP"); ignore && strcmp(ignore, "1") == 0)
    {
      ignoreStop = true;
      std::signal(SIGTERM, SIG_IGN);
    }

    if (!prepareStorageHandoffFixture())
    {
      basics_log("storage-handoff-fixture failed before readiness\n");
      std::exit(EXIT_FAILURE);
    }
    emitContainerIdentity();

    uint32_t sqeCount = 64;
    uint32_t cqeCount = 128;
    uint32_t nFixedFiles = 512;
    uint32_t nReservedFixedFiles = 128;
    uint32_t nMsgHdrPackages = 0;
    Ring::createRing(sqeCount, cqeCount, nFixedFiles, nReservedFixedFiles, -1, -1, nMsgHdrPackages);

    // NeuronHub installs sockets into ring fixed-file slots during construction,
    // so it must be initialized only after Ring::createRing is live.
    neuronHub = std::make_unique<NeuronHub>(this);
    (void)neuronHub->registerResizeAdopter(this);
    neuronHub->fillFromMainArgs(argc, argv);
    neuronHub->afterRing();
    if (serveStatefulClients)
    {
      // Its own group's clients service.
      const ContainerParameters& parameters = neuronHub->parameters;
      uint16_t port = 0;
      for (const ContainerOwnService& own : parameters.ownServices)
      {
        if (own.role == uint8_t(ProdigySDK::ServiceRole::clients) && own.shardGroup == parameters.shardGroup) port = own.port;
      }
      if ((parameters.ownRoles & prodigyOwnRoleBit(uint8_t(ProdigySDK::ServiceRole::clients))) == 0 || port == 0)
      {
        basics_log("PingPongContainer::prepare stateful client advertisement has no port\n");
        std::exit(EXIT_FAILURE);
      }
      server.useIPv6Listener();
      server.setPort(port);
    }
    if (relay)
    {
      for (const ProdigyPairingFrame& pairing : neuronHub->parameters.subscriptionPairings)
      {
        applyRelayPairing(pairing.secret, pairing.address, pairing.port, true);
      }
      server.relayTo(&relayTargets);
    }
    currentLogicalCores = neuronHub->parameters.nLogicalCores;
    currentMemoryMB = neuronHub->parameters.memoryMB;
    currentStorageMB = neuronHub->parameters.storageMB;
    if (!proveSmallStorageQuota(currentStorageMB))
    {
      basics_log("pingpong storage quota did not hold at the grant\n");
      std::exit(EXIT_FAILURE);
    }
    {
      String metricName;
      metricName.assign("pingpong.requests"_ctv);

      if (const char *metricNameEnv = getenv("PINGPONG_METRIC_NAME"); metricNameEnv && metricNameEnv[0] != '\0')
      {
        metricName.assign(metricNameEnv);
      }

      requestMetricKey = ProdigyMetrics::metricKeyForName(metricName);
      server.setMetricsSink(neuronHub.get(), requestMetricKey);
    }

#if PRODIGY_PINGPONG_REQUIRE_GOOGLE_EGRESS == 1
    {
      String googleProbeResult;
      if (!server.runGoogleProbeNow(googleProbeResult))
      {
        basics_log("PingPongContainer::prepare google egress probe failed detail=%s\n", googleProbeResult.c_str());
        fflush(stdout);
        fflush(stderr);
        std::exit(EXIT_FAILURE);
      }

      basics_log("PingPongContainer::prepare google egress probe succeeded detail=%s\n", googleProbeResult.c_str());
      fflush(stdout);
      fflush(stderr);
    }
#endif

#if PRODIGY_PINGPONG_CRASH_ON_START == 1
    std::raise(SIGSEGV);
#endif

#if PRODIGY_PINGPONG_DISABLE_SERVER == 0
    server.start();
#endif
    signalReadyAndSeedMetricOnce();
    armPeriodicMetricTick();
  }

  void start(void)
  {
    Ring::start();
  }
};

int main(int argc, char *argv[])
{
  PingPongContainer app;
  app.prepare(argc, argv);
  app.start();
  return EXIT_SUCCESS;
}
