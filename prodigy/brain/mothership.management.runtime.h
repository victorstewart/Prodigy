#pragma once

// Brain side of the Mothership management endpoint.
//
// Every Brain of a cluster with a registered endpoint runs one listener on
// the endpoint port. Switchboard steers the endpoint address to the current
// master's machine; there the listener authenticates Mothership (see
// prodigy/mothership.management.h) and splices the decrypted stream into the
// master's own Mothership unix control socket, so the Brain's ordinary
// Mothership handler serves it unchanged.
//
// During a master change a connection can still land on a Brain that is no
// longer (or not yet) master. That Brain relays the still-encrypted stream to
// the master it knows over the Brain underlay, prefixed with "PMMR". The
// master accepts a relayed stream only from a registered Brain peer address
// and never relays one again. A relaying Brain holds no session key: the
// AEGIS session stays end to end between Mothership and the master.
//
// The listener closes any connection that has not authenticated within the
// handshake timeout, bounds concurrent connections and rate-limits the
// handshakes it starts.

#include <atomic>
#include <condition_variable>
#include <mutex>
#include <set>
#include <thread>
#include <vector>
#include <arpa/inet.h>
#include <sys/un.h>
#include <prodigy/mothership.management.io.h>

class ProdigyManagementEndpointRuntime {
public:
  struct Config {
    uint16_t port = 0;
    // Listen on this address only when set; otherwise [::] dual-stack.
    String bindAddress;
    ProdigyManagementBinding binding;
    String controlSocketPath;
    int64_t handshakeTimeoutMs = prodigyManagementHandshakeTimeoutMs;
    uint32_t maximumConnections = 64;
    uint32_t handshakeBurst = 32;
    uint32_t handshakesPerSecond = 16;
  };

  struct Counters {
    std::atomic<uint64_t> accepted {0};
    std::atomic<uint64_t> authenticated {0};
    std::atomic<uint64_t> rejectedMalformed {0};
    std::atomic<uint64_t> rejectedStale {0};
    std::atomic<uint64_t> rejectedAuthentication {0};
    std::atomic<uint64_t> rejectedTimeout {0};
    std::atomic<uint64_t> rejectedRate {0};
    std::atomic<uint64_t> relayed {0};
    std::atomic<uint64_t> relayRefused {0};
  };

  Counters counters;

  ProdigyManagementEndpointRuntime() = default;
  ProdigyManagementEndpointRuntime(const ProdigyManagementEndpointRuntime&) = delete;
  ProdigyManagementEndpointRuntime& operator=(const ProdigyManagementEndpointRuntime&) = delete;
  ~ProdigyManagementEndpointRuntime() { stop(); }

  bool running(void) const { return listenFD >= 0; }
  uint16_t boundPort(void) const { return port; }

  bool start(const Config& incoming, String *failure = nullptr)
  {
    stop();
    auto fail = [&](const char *text) -> bool {
      if (failure)
      {
        failure->assign(text);
        if (errno != 0) { failure->append(": "_ctv); failure->append(std::strerror(errno)); }
      }
      if (listenFD >= 0) { ::close(listenFD); listenFD = -1; }
      return false;
    };
    errno = 0;
    if (!incoming.binding.configured() || incoming.controlSocketPath.size() == 0 ||
        incoming.controlSocketPath.size() >= sizeof(sockaddr_un::sun_path) || incoming.handshakeTimeoutMs <= 0)
      return fail("management endpoint configuration incomplete");
    {
      std::lock_guard<std::mutex> guard(stateLock);
      config.port = incoming.port;
      config.bindAddress.assign(incoming.bindAddress);
      config.binding = incoming.binding;
      config.controlSocketPath.assign(incoming.controlSocketPath);
      config.handshakeTimeoutMs = incoming.handshakeTimeoutMs;
      config.maximumConnections = incoming.maximumConnections;
      limiter = {};
      limiter.burst = incoming.handshakeBurst;
      limiter.perSecond = incoming.handshakesPerSecond;
    }
    sockaddr_in6 address = {};
    address.sin6_family = AF_INET6;
    address.sin6_port = htons(incoming.port);
    address.sin6_addr = in6addr_any;
    if (incoming.bindAddress.size() > 0)
    {
      String host = {};
      host.assign(incoming.bindAddress);
      if (inet_pton(AF_INET6, host.c_str(), &address.sin6_addr) != 1) return fail("management endpoint bind address invalid");
    }
    listenFD = ::socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (listenFD < 0) return fail("management endpoint socket failed");
    int one = 1, zero = 0;
    (void)::setsockopt(listenFD, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    (void)::setsockopt(listenFD, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero));
    // The master installs the endpoint address after it elects; bind before.
    (void)::setsockopt(listenFD, IPPROTO_IPV6, IPV6_FREEBIND, &one, sizeof(one));
    if (::bind(listenFD, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0) return fail("management endpoint bind failed");
    if (::listen(listenFD, 64) != 0) return fail("management endpoint listen failed");
    socklen_t length = sizeof(address);
    if (::getsockname(listenFD, reinterpret_cast<sockaddr *>(&address), &length) != 0) return fail("management endpoint getsockname failed");
    port = ntohs(address.sin6_port);
    if (::pipe2(wakePipe, O_CLOEXEC | O_NONBLOCK) != 0) return fail("management endpoint wake pipe failed");
    stopping.store(false);
    acceptThread = std::thread([this] { acceptLoop(); });
    return true;
  }

  // Called on the Brain's Ring. A connection thread can be blocked writing to
  // or connecting to the control socket that only this Ring drains, so every
  // fd a connection thread can block on is registered in liveFDs (or refused
  // once stopping is set) and shut down here; the wait below then only covers
  // threads that are already unwinding.
  void stop(void)
  {
    if (acceptThread.joinable())
    {
      stopping.store(true);
      const uint8_t byte = 1;
      (void)!::write(wakePipe[1], &byte, 1);
      acceptThread.join();
    }
    {
      std::unique_lock<std::mutex> guard(stateLock);
      for (int fd : liveFDs) (void)::shutdown(fd, SHUT_RDWR);
      drained.wait(guard, [&] { return activeConnections == 0; });
    }
    if (listenFD >= 0) { ::close(listenFD); listenFD = -1; }
    for (int& fd : wakePipe) if (fd >= 0) { ::close(fd); fd = -1; }
    port = 0;
  }

  // Master state. A master serves; a non-master relays to relayTarget.
  void setMaster(bool master) { isMaster.store(master); }
  bool master(void) const { return isMaster.load(); }

  void setRelayTarget(const sockaddr_storage& address, socklen_t length)
  {
    std::lock_guard<std::mutex> guard(stateLock);
    relayTarget = address;
    relayTargetLength = length;
  }

  void clearRelayTarget(void)
  {
    std::lock_guard<std::mutex> guard(stateLock);
    relayTargetLength = 0;
  }

  // Brain peer addresses (IPv6 or IPv4-mapped IPv6) allowed to relay.
  void setRelayPeers(const std::vector<in6_addr>& peers)
  {
    std::lock_guard<std::mutex> guard(stateLock);
    relayPeers.clear();
    for (const in6_addr& peer : peers)
    {
      std::array<uint8_t, 16> key = {};
      std::memcpy(key.data(), peer.s6_addr, 16);
      relayPeers.insert(key);
    }
  }

private:
  Config config;
  std::mutex stateLock;
  std::condition_variable drained;
  ProdigyManagementHandshakeLimiter limiter;
  std::set<std::array<uint8_t, 16>> relayPeers;
  std::set<int> liveFDs;
  sockaddr_storage relayTarget = {};
  socklen_t relayTargetLength = 0;
  uint32_t activeConnections = 0;
  std::atomic<bool> isMaster {false};
  std::atomic<bool> stopping {false};
  std::thread acceptThread;
  int listenFD = -1;
  int wakePipe[2] = {-1, -1};
  uint16_t port = 0;

  void acceptLoop(void)
  {
    while (!stopping.load())
    {
      pollfd entries[2] = {{.fd = listenFD, .events = POLLIN, .revents = 0}, {.fd = wakePipe[0], .events = POLLIN, .revents = 0}};
      if (::poll(entries, 2, -1) < 0 && errno != EINTR) break;
      if (stopping.load() || (entries[1].revents & POLLIN)) break;
      if ((entries[0].revents & POLLIN) == 0) continue;
      sockaddr_in6 peer = {};
      socklen_t peerLength = sizeof(peer);
      const int fd = ::accept4(listenFD, reinterpret_cast<sockaddr *>(&peer), &peerLength, SOCK_CLOEXEC);
      if (fd < 0) continue;
      counters.accepted.fetch_add(1);
      bool admitted = false;
      {
        std::lock_guard<std::mutex> guard(stateLock);
        if (activeConnections < config.maximumConnections && limiter.admit(prodigyManagementSteadyMs()))
        {
          ++activeConnections;
          liveFDs.insert(fd);
          admitted = true;
        }
      }
      if (!admitted)
      {
        counters.rejectedRate.fetch_add(1);
        ::close(fd);
        continue;
      }
      std::thread([this, fd, peer] { serveConnection(fd, peer); }).detach();
    }
  }

  void finishConnection(int fd)
  {
    std::lock_guard<std::mutex> guard(stateLock);
    liveFDs.erase(fd);
    ::close(fd);
    --activeConnections;
    drained.notify_all();
  }

  // Register an fd stop() must be able to wake. Refused once stop() has
  // begun, so no fd can be added after its shutdown pass.
  bool trackLiveFD(int fd)
  {
    std::lock_guard<std::mutex> guard(stateLock);
    if (stopping.load()) return false;
    liveFDs.insert(fd);
    return true;
  }

  void untrackLiveFD(int fd)
  {
    std::lock_guard<std::mutex> guard(stateLock);
    liveFDs.erase(fd);
  }

  bool relayPeerAllowed(const sockaddr_in6& peer)
  {
    std::array<uint8_t, 16> key = {};
    std::memcpy(key.data(), peer.sin6_addr.s6_addr, 16);
    std::lock_guard<std::mutex> guard(stateLock);
    return relayPeers.contains(key);
  }

  void noteTimeoutOrClose(void)
  {
    if (errno == ETIMEDOUT) counters.rejectedTimeout.fetch_add(1);
  }

  void serveConnection(int fd, sockaddr_in6 peer)
  {
    const int64_t deadlineMs = prodigyManagementSteadyMs() + config.handshakeTimeoutMs;
    std::array<uint8_t, 4 + prodigyManagementHelloBytes> preface = {};
    uint8_t *hello = preface.data() + 4;
    if (!prodigyManagementReadExact(fd, preface.data(), 4, deadlineMs)) { noteTimeoutOrClose(); finishConnection(fd); return; }
    bool relayed = false;
    if (std::memcmp(preface.data(), prodigyManagementRelayMagic, 4) == 0)
    {
      // Never relay twice, and accept a relay only from a cluster Brain.
      if (!isMaster.load() || !relayPeerAllowed(peer))
      {
        counters.relayRefused.fetch_add(1);
        finishConnection(fd);
        return;
      }
      relayed = true;
      if (!prodigyManagementReadExact(fd, hello, prodigyManagementHelloBytes, deadlineMs)) { noteTimeoutOrClose(); finishConnection(fd); return; }
    }
    else if (std::memcmp(preface.data(), prodigyManagementHelloMagic, 4) == 0)
    {
      std::memcpy(hello, preface.data(), 4);
      if (!prodigyManagementReadExact(fd, hello + 4, prodigyManagementHelloBytes - 4, deadlineMs)) { noteTimeoutOrClose(); finishConnection(fd); return; }
    }
    else
    {
      counters.rejectedMalformed.fetch_add(1);
      finishConnection(fd);
      return;
    }

    if (!relayed && !isMaster.load())
    {
      relayToMaster(fd, hello, deadlineMs);
      finishConnection(fd);
      return;
    }
    serveAuthenticated(fd, hello, deadlineMs);
    finishConnection(fd);
  }

  void relayToMaster(int fd, const uint8_t *hello, int64_t deadlineMs)
  {
    sockaddr_storage target = {};
    socklen_t targetLength = 0;
    {
      std::lock_guard<std::mutex> guard(stateLock);
      target = relayTarget;
      targetLength = relayTargetLength;
    }
    if (targetLength == 0) { counters.relayRefused.fetch_add(1); return; }
    const int upstream = prodigyManagementConnectTCP(reinterpret_cast<sockaddr *>(&target), targetLength, deadlineMs);
    if (upstream < 0) { counters.relayRefused.fetch_add(1); return; }
    if (!trackLiveFD(upstream)) { ::close(upstream); return; }
    std::array<uint8_t, 4 + prodigyManagementHelloBytes> forwarded = {};
    std::memcpy(forwarded.data(), prodigyManagementRelayMagic, 4);
    std::memcpy(forwarded.data() + 4, hello, prodigyManagementHelloBytes);
    if (prodigyManagementWriteAll(upstream, forwarded.data(), forwarded.size(), deadlineMs))
    {
      counters.relayed.fetch_add(1);
      splice(fd, upstream);
    }
    untrackLiveFD(upstream);
    ::close(upstream);
  }

  // Opaque byte pump between two sockets until either side closes.
  void splice(int left, int right)
  {
    uint8_t buffer[16 * 1024];
    while (!stopping.load())
    {
      pollfd entries[2] = {{.fd = left, .events = POLLIN, .revents = 0}, {.fd = right, .events = POLLIN, .revents = 0}};
      if (::poll(entries, 2, 1000) < 0 && errno != EINTR) return;
      for (unsigned i = 0; i < 2; ++i)
      {
        if ((entries[i].revents & (POLLIN | POLLHUP | POLLERR)) == 0) continue;
        const int from = i == 0 ? left : right;
        const int to = i == 0 ? right : left;
        const ssize_t got = ::recv(from, buffer, sizeof(buffer), MSG_DONTWAIT);
        if (got == 0) return;
        if (got < 0) { if (errno == EAGAIN || errno == EINTR) continue; return; }
        if (!prodigyManagementWriteAll(to, buffer, uint64_t(got), 0)) return;
      }
    }
  }

  int connectControlSocket(void)
  {
    sockaddr_un address = {};
    address.sun_family = AF_UNIX;
    {
      std::lock_guard<std::mutex> guard(stateLock);
      std::memcpy(address.sun_path, config.controlSocketPath.data(), config.controlSocketPath.size());
    }
    // Non-blocking: a full listen backlog on the Brain's control socket
    // (its Ring is busy or stopping this runtime) fails with EAGAIN at once
    // instead of parking this thread where stop() cannot wake it.
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return -1;
    if (::connect(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0) { ::close(fd); return -1; }
    if (!trackLiveFD(fd)) { ::close(fd); return -1; }
    return fd;
  }

  void serveAuthenticated(int fd, const uint8_t *hello, int64_t deadlineMs)
  {
    ProdigyAegisSession session;
    std::array<uint8_t, prodigyManagementReplyBytes> reply = {};
    ProdigyManagementBinding binding = {};
    {
      std::lock_guard<std::mutex> guard(stateLock);
      binding = config.binding;
    }
    const ProdigyManagementReject reject =
        prodigyManagementServerAccept(session, binding, hello, prodigyManagementHelloBytes, prodigyManagementWallMs(), reply);
    binding.clear();
    switch (reject)
    {
      case ProdigyManagementReject::none: break;
      case ProdigyManagementReject::stale: counters.rejectedStale.fetch_add(1); return;
      case ProdigyManagementReject::authentication: counters.rejectedAuthentication.fetch_add(1); return;
      case ProdigyManagementReject::malformed:
      case ProdigyManagementReject::internal: counters.rejectedMalformed.fetch_add(1); return;
    }
    if (!prodigyManagementWriteAll(fd, reply.data(), reply.size(), deadlineMs)) { noteTimeoutOrClose(); return; }
    std::array<uint8_t, prodigyManagementConfirmationBytes> confirmation = {};
    if (!prodigyManagementReadExact(fd, confirmation.data(), confirmation.size(), deadlineMs)) { noteTimeoutOrClose(); return; }
    if (!prodigyManagementVerifyConfirmation(session, confirmation.data(), confirmation.size()))
    {
      counters.rejectedAuthentication.fetch_add(1);
      return;
    }
    String ownConfirmation = {};
    if (!session.encrypt(ProdigyAegisSession::Record::confirmation, nullptr, 0, ownConfirmation) || !session.authenticated() ||
        !prodigyManagementWriteAll(fd, ownConfirmation.data(), ownConfirmation.size(), deadlineMs))
      return;
    counters.authenticated.fetch_add(1);

    const int control = connectControlSocket();
    if (control < 0)
    {
      String closeRecord = {};
      if (session.encrypt(ProdigyAegisSession::Record::close, nullptr, 0, closeRecord))
        (void)prodigyManagementWriteAll(fd, closeRecord.data(), closeRecord.size(), prodigyManagementSteadyMs() + 1000);
      return;
    }
    pumpAuthenticated(fd, control, session);
    untrackLiveFD(control);
    ::close(control);
  }

  void pumpAuthenticated(int fd, int control, ProdigyAegisSession& session)
  {
    ProdigyManagementRecordReader reader;
    uint8_t buffer[ProdigyAegisSession::maximumPayloadBytes];
    String plaintext = {};
    String record = {};
    while (!stopping.load())
    {
      pollfd entries[2] = {{.fd = fd, .events = POLLIN, .revents = 0}, {.fd = control, .events = POLLIN, .revents = 0}};
      if (::poll(entries, 2, 1000) < 0 && errno != EINTR) return;
      if (entries[0].revents & (POLLIN | POLLHUP | POLLERR))
      {
        const ssize_t got = ::recv(fd, buffer, sizeof(buffer), MSG_DONTWAIT);
        if (got == 0) return;
        if (got < 0 && errno != EAGAIN && errno != EINTR) return;
        if (got > 0)
        {
          reader.inbound.append(buffer, uint64_t(got));
          if (reader.inbound.size() > 2 * ProdigyAegisSession::maximumRecordBytes) return;
          for (;;)
          {
            const auto result = reader.next(session, plaintext);
            if (result == ProdigyManagementRecordReader::Result::needMore) break;
            if (result != ProdigyManagementRecordReader::Result::application) return;
            if (plaintext.size() > 0 && !prodigyManagementWriteAll(control, plaintext.data(), plaintext.size(), 0)) return;
          }
        }
      }
      if (entries[1].revents & (POLLIN | POLLHUP | POLLERR))
      {
        const ssize_t got = ::recv(control, buffer, sizeof(buffer), MSG_DONTWAIT);
        if (got == 0 || (got < 0 && errno != EAGAIN && errno != EINTR))
        {
          if (session.encrypt(ProdigyAegisSession::Record::close, nullptr, 0, record))
            (void)prodigyManagementWriteAll(fd, record.data(), record.size(), prodigyManagementSteadyMs() + 1000);
          return;
        }
        if (got > 0)
        {
          if (!session.encrypt(ProdigyAegisSession::Record::application, buffer, uint32_t(got), record) ||
              !prodigyManagementWriteAll(fd, record.data(), record.size(), 0)) return;
        }
      }
    }
  }
};
