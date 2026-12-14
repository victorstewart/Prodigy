#include <limits.h>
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

#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <poll.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {
constexpr static const char *kOpenPayload = "wormhole-open";
// A continuous probe: every datagram starting with this is answered with
// itself plus this container's UUID, for as long as the container serves.
constexpr static std::string_view kEchoPrefix = "wormhole-echo:";
// Answered the same way but never counted in the request rate, so a client
// can keep a flow busy without moving the plan's horizontal scalers.
constexpr static std::string_view kPingPrefix = "wormhole-ping:";
constexpr static int kPollTimeoutMs = 1000;
// Every second the probe publishes how many echo requests it answered in
// that second, so a plan's horizontal scalers can act on the request rate a
// client drives. PROBE_METRIC_NAME renames the metric.
constexpr static uint32_t kRequestRateIntervalMs = 1000;
constexpr static const char *kRequestRateMetricName = "wormhole-probe.requests";

void appendTrace(const char *stage, const char *detail = nullptr)
{
  std::string line;
  if (stage && *stage)
  {
    line.append(stage);
  }
  if (detail && *detail)
  {
    line.push_back(' ');
    line.append(detail);
  }
  line.push_back('\n');

  // The harness reads these lines through Mothership's containerLogs,
  // which returns the container's stdout; the file keeps a local copy.
  (void)write(STDOUT_FILENO, line.data(), line.size());

  int fd = open("/wormhole_matrix_probe_trace.log", O_WRONLY | O_CREAT | O_APPEND, S_IRUSR | S_IWUSR);
  if (fd < 0)
  {
    return;
  }

  (void)write(fd, line.data(), line.size());
  close(fd);
}

std::string wormholeLabel(const Wormhole& wormhole)
{
  std::string label = wormhole.externalAddress.is6 ? "ipv6" : "ipv4";
  label += (wormhole.layer4 == IPPROTO_TCP) ? "-tcp" : "-udp";
  return label;
}
} // namespace

class WormholeMatrixProbeContainer final : public NeuronHubDispatch, public TimeoutDispatcher {
private:

  class Listener {
  public:

    Wormhole wormhole;
    int fd = -1;
    bool done = false;
    std::string label;
  };

  std::string instanceID;

  // Counted on the serving thread, published from the ring thread: the hub's
  // stream belongs to the ring.
  std::atomic<uint64_t> answeredRequests {0};
  uint64_t requestRateMetricKey = 0;
  TimeoutPacket requestRateTick = {};

  void armRequestRateTick(void)
  {
    requestRateTick.clear();
    requestRateTick.dispatcher = this;
    requestRateTick.setTimeoutMs(kRequestRateIntervalMs);
    Ring::queueTimeout(&requestRateTick);
  }

  void dispatchTimeout(TimeoutPacket *packet) override
  {
    if (packet != &requestRateTick) return;
    neuronHub->publishStatistic(requestRateMetricKey, answeredRequests.exchange(0, std::memory_order_relaxed));
    armRequestRateTick();
  }

  // A TCP connection that opened with an echo line stays open: every
  // "wormhole-echo:<n>" line is answered with "<line>:<instance>" so a client
  // can hold a connection across a hand-over and see who answered it.
  class EchoSession {
  public:

    int fd = -1;
    std::string pending;
  };
  std::vector<EchoSession> echoSessions;

  bool answerEchoLines(EchoSession& session)
  {
    size_t newline = 0;
    while ((newline = session.pending.find('\n')) != std::string::npos)
    {
      std::string reply = session.pending.substr(0, newline);
      session.pending.erase(0, newline + 1);
      if (std::string_view(reply).starts_with(kEchoPrefix) == false)
      {
        return false;
      }
      reply.push_back(':');
      reply.append(instanceID);
      reply.push_back('\n');
      answeredRequests.fetch_add(1, std::memory_order_relaxed);
      if (send(session.fd, reply.data(), reply.size(), MSG_NOSIGNAL) != static_cast<ssize_t>(reply.size()))
      {
        return false;
      }
    }
    return session.pending.size() < 4096;
  }

  bool readEchoSession(EchoSession& session)
  {
    char buffer[2048] = {};
    ssize_t received = recv(session.fd, buffer, sizeof(buffer), 0);
    if (received <= 0)
    {
      return false;
    }
    session.pending.append(buffer, size_t(received));
    return answerEchoLines(session);
  }

  std::unique_ptr<NeuronHub> neuronHub;
  std::vector<Listener> listeners;
  std::atomic<bool> stopRequested {false};

  static bool configureReuse(int fd, std::string& failure)
  {
    int enabled = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &enabled, sizeof(enabled)) != 0)
    {
      failure = "setsockopt_reuseaddr_failed";
      return false;
    }

    return true;
  }

  static bool bindListener(Listener& listener, std::string& failure)
  {
    const bool isIPv6 = listener.wormhole.externalAddress.is6;
    const int family = isIPv6 ? AF_INET6 : AF_INET;
    const int type = listener.wormhole.layer4 == IPPROTO_TCP ? SOCK_STREAM : SOCK_DGRAM;
    int fd = socket(family, type | SOCK_CLOEXEC, 0);
    if (fd < 0)
    {
      failure = "socket_failed";
      return false;
    }

    if (configureReuse(fd, failure) == false)
    {
      close(fd);
      return false;
    }

    if (isIPv6)
    {
      int only = 1;
      (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &only, sizeof(only));

      struct sockaddr_in6 bindAddress = {};
      bindAddress.sin6_family = AF_INET6;
      bindAddress.sin6_addr = in6addr_any;
      bindAddress.sin6_port = htons(listener.wormhole.containerPort);
      if (bind(fd, reinterpret_cast<const struct sockaddr *>(&bindAddress), sizeof(bindAddress)) != 0)
      {
        failure = "bind_ipv6_failed";
        close(fd);
        return false;
      }
    }
    else
    {
      struct sockaddr_in bindAddress = {};
      bindAddress.sin_family = AF_INET;
      bindAddress.sin_addr.s_addr = htonl(INADDR_ANY);
      bindAddress.sin_port = htons(listener.wormhole.containerPort);
      if (bind(fd, reinterpret_cast<const struct sockaddr *>(&bindAddress), sizeof(bindAddress)) != 0)
      {
        failure = "bind_ipv4_failed";
        close(fd);
        return false;
      }
    }

    if (listener.wormhole.layer4 == IPPROTO_TCP && listen(fd, 16) != 0)
    {
      failure = "listen_failed";
      close(fd);
      return false;
    }

    listener.fd = fd;
    return true;
  }

  bool prepareListeners(std::string& failure)
  {
    if (!neuronHub)
    {
      failure = "missing_neuron_hub";
      return false;
    }

    if (neuronHub->parameters.wormholes.empty())
    {
      failure = "missing_wormholes";
      return false;
    }

    listeners.clear();
    listeners.reserve(neuronHub->parameters.wormholes.size());

    for (const Wormhole& wormhole : neuronHub->parameters.wormholes)
    {
      if (wormhole.externalAddress.isNull() || wormhole.externalPort == 0 || wormhole.containerPort == 0 || (wormhole.layer4 != IPPROTO_UDP && wormhole.layer4 != IPPROTO_TCP))
      {
        failure = "invalid_wormhole";
        return false;
      }

      Listener listener = {};
      listener.wormhole = wormhole;
      listener.label = wormholeLabel(wormhole);
      if (bindListener(listener, failure) == false)
      {
        return false;
      }

      char detail[160] = {};
      std::snprintf(detail,
                    sizeof(detail),
                    "%s external=%u container=%u",
                    listener.label.c_str(),
                    unsigned(wormhole.externalPort),
                    unsigned(wormhole.containerPort));
      appendTrace("probe.listen", detail);
      listeners.push_back(listener);
    }

    return true;
  }

  bool handleUDP(Listener& listener)
  {
    char buffer[512] = {};
    sockaddr_storage source = {};
    socklen_t sourceLen = sizeof(source);
    ssize_t received = recvfrom(listener.fd, buffer, sizeof(buffer), 0, reinterpret_cast<struct sockaddr *>(&source), &sourceLen);
    if (received <= 0)
    {
      appendTrace("probe.udp.recv_failed", listener.label.c_str());
      return false;
    }

    const std::string_view payload(buffer, size_t(received));
    const bool ping = payload.starts_with(kPingPrefix);
    if (ping || payload.starts_with(kEchoPrefix))
    {
      std::string echo(payload);
      echo.push_back(':');
      echo.append(instanceID);
      if (!ping) answeredRequests.fetch_add(1, std::memory_order_relaxed);
      (void)sendto(listener.fd, echo.data(), echo.size(), MSG_NOSIGNAL, reinterpret_cast<const struct sockaddr *>(&source), sourceLen);
      return true;
    }

    if (payload != kOpenPayload)
    {
      appendTrace("probe.udp.bad_payload", listener.label.c_str());
      return false;
    }

    std::string reply = "wormhole-ok:";
    reply += listener.label;
    ssize_t sent = sendto(listener.fd, reply.data(), reply.size(), MSG_NOSIGNAL, reinterpret_cast<const struct sockaddr *>(&source), sourceLen);
    if (sent != static_cast<ssize_t>(reply.size()))
    {
      appendTrace("probe.udp.send_failed", listener.label.c_str());
      return false;
    }

    appendTrace("probe.udp.ok", listener.label.c_str());
    listener.done = true;
    return true;
  }

  bool handleTCP(Listener& listener)
  {
    sockaddr_storage source = {};
    socklen_t sourceLen = sizeof(source);
    int accepted = accept4(listener.fd, reinterpret_cast<struct sockaddr *>(&source), &sourceLen, SOCK_CLOEXEC);
    if (accepted < 0)
    {
      appendTrace("probe.tcp.accept_failed", listener.label.c_str());
      return false;
    }

    char buffer[512] = {};
    ssize_t received = recv(accepted, buffer, sizeof(buffer), 0);
    if (received > 0 && std::string_view(buffer, size_t(received)).starts_with(kEchoPrefix))
    {
      EchoSession session = {};
      session.fd = accepted;
      session.pending.assign(buffer, size_t(received));
      if (answerEchoLines(session))
      {
        echoSessions.push_back(std::move(session));
      }
      else
      {
        close(accepted);
      }
      return true;
    }
    if (received <= 0 || std::string_view(buffer, size_t(received)) != kOpenPayload)
    {
      appendTrace("probe.tcp.bad_payload", listener.label.c_str());
      close(accepted);
      return false;
    }

    std::string reply = "wormhole-ok:";
    reply += listener.label;
    ssize_t sent = send(accepted, reply.data(), reply.size(), MSG_NOSIGNAL);
    close(accepted);
    if (sent != static_cast<ssize_t>(reply.size()))
    {
      appendTrace("probe.tcp.send_failed", listener.label.c_str());
      return false;
    }

    appendTrace("probe.tcp.ok", listener.label.c_str());
    listener.done = true;
    return true;
  }

  void serveProbes(void)
  {
    appendTrace("probe.serve.begin");
    bool reportedAllOK = false;

    // A shutdown stops accepting but drains: held echo sessions are served
    // until their clients close them or the kill deadline ends the process.
    while (stopRequested.load(std::memory_order_relaxed) == false || echoSessions.empty() == false)
    {
      const bool accepting = stopRequested.load(std::memory_order_relaxed) == false;
      size_t remaining = 0;
      std::vector<pollfd> pollfds;
      pollfds.reserve(listeners.size());

      // Listeners keep serving echo probes after their open check.
      for (Listener& listener : listeners)
      {
        remaining += listener.done ? 0 : 1;
        pollfd descriptor = {};
        descriptor.fd = accepting ? listener.fd : -1;
        descriptor.events = POLLIN;
        pollfds.push_back(descriptor);
      }

      if (remaining == 0 && reportedAllOK == false)
      {
        appendTrace("probe.all_ok");
        reportedAllOK = true;
      }
      const size_t polledSessions = echoSessions.size();
      for (const EchoSession& session : echoSessions)
      {
        pollfd descriptor = {};
        descriptor.fd = session.fd;
        descriptor.events = POLLIN;
        pollfds.push_back(descriptor);
      }
      if (pollfds.empty())
      {
        return;
      }

      int rc = poll(pollfds.data(), pollfds.size(), kPollTimeoutMs);
      if (rc < 0)
      {
        appendTrace("probe.poll_failed", strerror(errno));
        return;
      }

      if (rc == 0)
      {
        continue;
      }

      size_t descriptorIndex = 0;
      for (Listener& listener : listeners)
      {
        if (descriptorIndex >= pollfds.size())
        {
          appendTrace("probe.poll_index_failed");
          return;
        }

        const short revents = pollfds[descriptorIndex].revents;
        descriptorIndex += 1;
        if ((revents & POLLIN) == 0)
        {
          continue;
        }

        if (listener.wormhole.layer4 == IPPROTO_UDP)
        {
          (void)handleUDP(listener);
        }
        else
        {
          (void)handleTCP(listener);
        }
      }

      // Sessions polled this round follow the listeners; a session accepted
      // above is polled from the next round.
      for (size_t index = 0; index < polledSessions && descriptorIndex < pollfds.size(); ++index, ++descriptorIndex)
      {
        if ((pollfds[descriptorIndex].revents & (POLLIN | POLLERR | POLLHUP)) == 0)
        {
          continue;
        }
        if (readEchoSession(echoSessions[index]) == false)
        {
          close(echoSessions[index].fd);
          echoSessions[index].fd = -1;
        }
      }
      std::erase_if(echoSessions, [](const EchoSession& session) { return session.fd < 0; });
    }
  }

public:

  void beginShutdown(void) override
  {
    stopRequested.store(true, std::memory_order_relaxed);
  }

  void endOfDynamicArgs(void) override
  {
  }

  void prepare(int argc, char *argv[])
  {
    int truncateFD = open("/wormhole_matrix_probe_trace.log", O_WRONLY | O_CREAT | O_TRUNC, S_IRUSR | S_IWUSR);
    if (truncateFD >= 0)
    {
      close(truncateFD);
    }

    Ring::createRing(64, 128, 512, 128, -1, -1, 0);

    neuronHub = std::make_unique<NeuronHub>(this);
    neuronHub->fillFromMainArgs(argc, argv);
    neuronHub->afterRing();

    std::string failure;
    if (prepareListeners(failure) == false)
    {
      appendTrace("probe.fail", failure.c_str());
      basics_log("WormholeMatrixProbeContainer::prepare failed detail=%s\n", failure.c_str());
      std::fflush(stdout);
      std::fflush(stderr);
      std::exit(EXIT_FAILURE);
    }

    const String uuidHex = String::toHex(neuronHub->parameters.uuid);
    instanceID.assign(reinterpret_cast<const char *>(uuidHex.data()), uuidHex.size());

    {
      String metricName = {};
      metricName.assign(kRequestRateMetricName);
      if (const char *configured = getenv("PROBE_METRIC_NAME"); configured && configured[0] != '\0')
        metricName.assign(configured);
      requestRateMetricKey = ProdigyMetrics::metricKeyForName(metricName);
    }

    neuronHub->signalReady();
    neuronHub->signalRuntimeReady();
    armRequestRateTick();

    std::thread([this] {
      serveProbes();
      // Once a requested stop has drained every held session, the process
      // leaves on its own, as a draining application does.
      if (stopRequested.load(std::memory_order_relaxed))
      {
        appendTrace("probe.drained_exit");
        std::fflush(stdout);
        std::fflush(stderr);
        _exit(EXIT_SUCCESS);
      }
    }).detach();
  }

  void start(void)
  {
    Ring::start();
  }
};

int main(int argc, char *argv[])
{
  WormholeMatrixProbeContainer container;
  container.prepare(argc, argv);
  container.start();
  return 0;
}
