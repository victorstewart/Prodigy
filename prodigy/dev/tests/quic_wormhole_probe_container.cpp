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
#include <memory>
#include <string>
#include <thread>
#include <vector>
#include <netinet/tcp.h>
#include <unistd.h>

#include <prodigy/quic.cid.generator.h>

namespace {
constexpr static const char *kReplyPayload = "wormhole-ok";

void appendTrace(const char *stage, const char *detail = nullptr)
{
  int fd = open("/quic_wormhole_probe_trace.log", O_WRONLY | O_CREAT | O_APPEND, S_IRUSR | S_IWUSR);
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
    constexpr static char separator = ' ';
    (void)write(fd, &separator, 1);
    (void)write(fd, detail, std::strlen(detail));
  }

  constexpr static char newline = '\n';
  (void)write(fd, &newline, 1);
  close(fd);
}

std::string renderAddress(const sockaddr_storage& address)
{
  char buffer[INET6_ADDRSTRLEN] = {};
  const void *bytes = address.ss_family == AF_INET6
      ? static_cast<const void *>(&reinterpret_cast<const sockaddr_in6&>(address).sin6_addr)
      : static_cast<const void *>(&reinterpret_cast<const sockaddr_in&>(address).sin_addr);
  if (inet_ntop(address.ss_family, bytes, buffer, sizeof(buffer)) == nullptr)
  {
    return "invalid";
  }
  return buffer;
}

uint8_t clientPatternByte(uint32_t round, uint64_t offset)
{
  return uint8_t((offset * 131u + round * 17u) ^ (offset >> 8) ^ (offset >> 16));
}

bool writeExactly(int fd, const uint8_t *bytes, size_t size)
{
  while (size > 0)
  {
    const ssize_t written = send(fd, bytes, size, MSG_NOSIGNAL);
    if (written <= 0)
    {
      if (written < 0 && errno == EINTR) continue;
      return false;
    }
    bytes += written;
    size -= size_t(written);
  }
  return true;
}

bool readExactly(int fd, uint8_t *bytes, size_t size)
{
  while (size > 0)
  {
    const ssize_t received = recv(fd, bytes, size, 0);
    if (received <= 0)
    {
      if (received < 0 && errno == EINTR) continue;
      return false;
    }
    bytes += received;
    size -= size_t(received);
  }
  return true;
}

// A client container's target, baked into its Discombobulator artifact: the
// routable address, the QUIC wormhole's UDP port and CID, the TCP wormhole's
// port, the bytes per burst and the number of bursts.
struct ClientTarget
{
  std::string address;
  uint16_t udpPort = 0;
  uint16_t tcpPort = 0;
  uint8_t cid[16] = {};
  uint32_t burstBytes = 0;
  uint32_t rounds = 0;
};

bool readClientTarget(ClientTarget& target)
{
  FILE *file = std::fopen("/root/client.target", "r");
  if (file == nullptr)
  {
    if (errno != ENOENT)
    {
      std::fprintf(stdout, "client.fail target-unreadable errno=%d\n", errno);
      std::fflush(stdout);
    }
    return false;
  }
  char address[INET6_ADDRSTRLEN] = {};
  char cidHex[33] = {};
  unsigned udpPort = 0, tcpPort = 0, burstBytes = 0, rounds = 0;
  const bool parsed = std::fscanf(file, "%45s %u %u %32s %u %u", address, &udpPort, &tcpPort, cidHex, &burstBytes, &rounds) == 6;
  std::fclose(file);
  if (parsed == false || std::strlen(cidHex) != 32 || udpPort == 0 || udpPort > 65535 || tcpPort == 0 || tcpPort > 65535 ||
      burstBytes == 0 || rounds == 0)
  {
    std::fprintf(stdout, "client.fail target-unparsable address=%s cid=%s udp=%u tcp=%u bytes=%u rounds=%u\n", address, cidHex,
                 udpPort, tcpPort, burstBytes, rounds);
    std::fflush(stdout);
    return false;
  }
  for (size_t index = 0; index < 16; ++index)
  {
    unsigned byte = 0;
    if (std::sscanf(cidHex + index * 2, "%2x", &byte) != 1) return false;
    target.cid[index] = uint8_t(byte);
  }
  target.address = address;
  target.udpPort = uint16_t(udpPort);
  target.tcpPort = uint16_t(tcpPort);
  target.burstBytes = burstBytes;
  target.rounds = rounds;
  return true;
}

void renderCIDHex(const ProdigyQuicCID& cid, std::string& output)
{
  constexpr static char digits[] = "0123456789abcdef";

  output.clear();
  output.reserve(size_t(cid.id_len) * 2);
  for (uint8_t index = 0; index < cid.id_len; ++index)
  {
    output.push_back(digits[(cid.id[index] >> 4) & 0x0f]);
    output.push_back(digits[cid.id[index] & 0x0f]);
  }
}
} // namespace

class QuicWormholeProbeContainer final : public NeuronHubDispatch {
private:

  std::unique_ptr<NeuronHub> neuronHub;
  std::thread receiverThread;
  std::thread tcpThread;
  std::thread clientThread;
  std::atomic<bool> stopRequested = false;
  int udpFD = -1;
  int tcpListenFD = -1;
  ClientTarget clientTarget = {};
  bool clientMode = false;

  // The server's optional second wormhole is TCP: echo every byte of every
  // connection back, as an HTTPS upload's peer acknowledges it.
  bool prepareTCPEchoSocket(std::string& failure)
  {
    if (neuronHub->parameters.wormholes.size() < 2)
    {
      return true;
    }
    const Wormhole& wormhole = neuronHub->parameters.wormholes[1];
    if (wormhole.layer4 != IPPROTO_TCP || wormhole.containerPort == 0 || wormhole.externalAddress.is6 == false)
    {
      failure = "second_wormhole_must_be_ipv6_tcp";
      return false;
    }
    tcpListenFD = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
    sockaddr_in6 local = {};
    local.sin6_family = AF_INET6;
    local.sin6_port = htons(wormhole.containerPort);
    int enableReuse = 1;
    if (tcpListenFD < 0 || setsockopt(tcpListenFD, SOL_SOCKET, SO_REUSEADDR, &enableReuse, sizeof(enableReuse)) != 0 ||
        bind(tcpListenFD, reinterpret_cast<const sockaddr *>(&local), sizeof(local)) != 0 || listen(tcpListenFD, 64) != 0)
    {
      failure = "tcp_listen_failed";
      return false;
    }
    tcpThread = std::thread([this]() {
      while (stopRequested.load() == false)
      {
        const int connection = accept4(tcpListenFD, nullptr, nullptr, SOCK_CLOEXEC);
        if (connection < 0)
        {
          if (stopRequested.load()) return;
          continue;
        }
        std::thread([connection]() {
          uint8_t buffer[65536];
          for (;;)
          {
            const ssize_t received = recv(connection, buffer, sizeof(buffer), 0);
            if (received <= 0 || writeExactly(connection, buffer, size_t(received)) == false) break;
          }
          close(connection);
        }).detach();
      }
    });
    std::fprintf(stdout, "probe.tcp containerPort=%u\n", unsigned(wormhole.containerPort));
    std::fflush(stdout);
    return true;
  }

  // One UDP burst: QUIC-like flights of datagrams sized to the socket's path
  // MTU with fragmentation forbidden, each flight echoed in full before the
  // next, until burstBytes have gone up and come back byte-exact.
  bool runUDPBurst(uint32_t round, uint32_t& datagramBytes, std::string& failure)
  {
    sockaddr_in6 remote = {};
    remote.sin6_family = AF_INET6;
    remote.sin6_port = htons(clientTarget.udpPort);
    if (inet_pton(AF_INET6, clientTarget.address.c_str(), &remote.sin6_addr) != 1)
    {
      failure = "udp_address";
      return false;
    }
    const int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    int receiveBuffer = 4 << 20;
    if (fd >= 0) (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &receiveBuffer, sizeof(receiveBuffer));
    const int dontFragment = 1;
    const int discover = IPV6_PMTUDISC_DO;
    timeval timeout = {.tv_sec = 3, .tv_usec = 0};
    int pathMTU = 0;
    socklen_t pathMTULength = sizeof(pathMTU);
    if (fd < 0 || setsockopt(fd, IPPROTO_IPV6, IPV6_DONTFRAG, &dontFragment, sizeof(dontFragment)) != 0 ||
        setsockopt(fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &discover, sizeof(discover)) != 0 ||
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0 ||
        connect(fd, reinterpret_cast<const sockaddr *>(&remote), sizeof(remote)) != 0 ||
        getsockopt(fd, IPPROTO_IPV6, IPV6_MTU, &pathMTU, &pathMTULength) != 0 || pathMTU < 1280)
    {
      failure = "udp_socket";
      if (fd >= 0) close(fd);
      return false;
    }
    datagramBytes = uint32_t(pathMTU) - 40u - 8u;
    constexpr uint32_t flightDatagrams = 10;
    std::vector<uint8_t> datagram(datagramBytes);
    std::vector<uint8_t> echoed(datagramBytes + 1);
    uint64_t offset = 0;
    uint32_t sequence = 0;
    bool ok = true;
    while (ok && offset < clientTarget.burstBytes)
    {
      std::vector<std::vector<uint8_t>> flight;
      for (uint32_t index = 0; index < flightDatagrams && offset < clientTarget.burstBytes; ++index, ++sequence)
      {
        datagram[0] = 0x40;
        std::memcpy(datagram.data() + 1, clientTarget.cid, sizeof(clientTarget.cid));
        std::memcpy(datagram.data() + 17, &round, sizeof(round));
        std::memcpy(datagram.data() + 21, &sequence, sizeof(sequence));
        for (uint32_t byte = 25; byte < datagramBytes; ++byte)
        {
          datagram[byte] = clientPatternByte(round, offset + byte);
        }
        offset += datagramBytes;
        if (send(fd, datagram.data(), datagram.size(), 0) != ssize_t(datagram.size()))
        {
          failure = "udp_send errno=" + std::to_string(errno);
          ok = false;
          break;
        }
        flight.push_back(datagram);
      }
      for (size_t index = 0; ok && index < flight.size(); ++index)
      {
        const ssize_t received = recv(fd, echoed.data(), echoed.size(), 0);
        if (received != ssize_t(datagramBytes))
        {
          failure = "udp_echo_missing errno=" + std::to_string(errno) + " sequence=" + std::to_string(sequence);
          ok = false;
          break;
        }
        uint32_t echoedSequence = 0;
        std::memcpy(&echoedSequence, echoed.data() + 21, sizeof(echoedSequence));
        const uint32_t first = sequence - uint32_t(flight.size());
        if (echoedSequence < first || echoedSequence >= sequence ||
            std::memcmp(echoed.data(), flight[echoedSequence - first].data(), datagramBytes) != 0)
        {
          failure = "udp_echo_mismatch";
          ok = false;
        }
      }
    }
    close(fd);
    return ok;
  }

  // One TCP burst: connect to the routable TCP wormhole, upload burstBytes
  // and read every byte back.
  bool runTCPBurst(uint32_t round, int& mss, std::string& failure)
  {
    sockaddr_in6 remote = {};
    remote.sin6_family = AF_INET6;
    remote.sin6_port = htons(clientTarget.tcpPort);
    inet_pton(AF_INET6, clientTarget.address.c_str(), &remote.sin6_addr);
    const int fd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
    timeval timeout = {.tv_sec = 10, .tv_usec = 0};
    if (fd < 0 || setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0 ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0 ||
        connect(fd, reinterpret_cast<const sockaddr *>(&remote), sizeof(remote)) != 0)
    {
      failure = "tcp_connect errno=" + std::to_string(errno);
      if (fd >= 0) close(fd);
      return false;
    }
    socklen_t mssLength = sizeof(mss);
    (void)getsockopt(fd, IPPROTO_TCP, TCP_MAXSEG, &mss, &mssLength);
    std::vector<uint8_t> upload(clientTarget.burstBytes);
    for (uint64_t offset = 0; offset < upload.size(); ++offset)
    {
      upload[offset] = clientPatternByte(round + 1000u, offset);
    }
    std::vector<uint8_t> echoed(upload.size());
    bool uploaded = true;
    std::thread writer([&]() { uploaded = writeExactly(fd, upload.data(), upload.size()); });
    const bool downloaded = readExactly(fd, echoed.data(), echoed.size());
    const int readErrno = errno;
    writer.join();
    close(fd);
    if (uploaded == false || downloaded == false)
    {
      failure = "tcp_transfer uploaded=" + std::to_string(int(uploaded)) + " errno=" + std::to_string(readErrno);
      return false;
    }
    if (echoed != upload)
    {
      failure = "tcp_echo_mismatch";
      return false;
    }
    return true;
  }

  void runClient(void)
  {
    for (uint32_t round = 1; round <= clientTarget.rounds && stopRequested.load() == false; ++round)
    {
      // Both transports run every round, so a UDP loss does not hide
      // whether a TCP upload of the same size gets through.
      std::string udpFailure, tcpFailure;
      uint32_t datagramBytes = 0;
      int mss = 0;
      const bool udp = runUDPBurst(round, datagramBytes, udpFailure);
      const bool tcp = runTCPBurst(round, mss, tcpFailure);
      std::fprintf(stdout, "client.round=%u udp=%d datagram=%u tcp=%d mss=%d bytes=%u%s%s%s%s\n", round, int(udp), datagramBytes,
                   int(tcp), mss, clientTarget.burstBytes, udpFailure.empty() ? "" : " udp_failure=", udpFailure.c_str(),
                   tcpFailure.empty() ? "" : " tcp_failure=", tcpFailure.c_str());
      std::fflush(stdout);
      if (udp == false || tcp == false)
      {
        std::fprintf(stdout, "client.fail round=%u\n", round);
        std::fflush(stdout);
        return;
      }
    }
    std::fprintf(stdout, "client.success rounds=%u bytes=%u\n", clientTarget.rounds, clientTarget.burstBytes);
    std::fflush(stdout);
  }

  bool prepareWormholeSocket(std::string& failure)
  {
    if (!neuronHub)
    {
      failure = "missing_neuron_hub";
      return false;
    }

    if (neuronHub->parameters.wormholes.size() == 0)
    {
      failure = "missing_wormhole";
      return false;
    }

    const Wormhole& wormhole = neuronHub->parameters.wormholes[0];
    if (wormhole.isQuic == false || wormhole.layer4 != IPPROTO_UDP)
    {
      failure = "wormhole_must_be_quic_udp";
      return false;
    }

    if (wormhole.containerPort == 0 || wormhole.externalPort == 0)
    {
      failure = "wormhole_requires_ports";
      return false;
    }

    if (wormhole.hasQuicCidKeyState == false)
    {
      failure = "wormhole_missing_cid_key_state";
      return false;
    }

    if (neuronHub->parameters.private6.network.is6 == false)
    {
      failure = "missing_container_private6";
      return false;
    }

    uint8_t containerID[5] = {};
    memcpy(containerID, neuronHub->parameters.private6.network.v6 + 11, sizeof(containerID));

    sockaddr_storage destination = {};
    sockaddr_storage bindAddress = {};
    socklen_t bindLength = 0;
    if (wormhole.externalAddress.is6)
    {
      auto& remote = reinterpret_cast<sockaddr_in6&>(destination);
      remote.sin6_family = AF_INET6;
      remote.sin6_port = htons(wormhole.externalPort);
      memcpy(&remote.sin6_addr, wormhole.externalAddress.v6, sizeof(remote.sin6_addr));
      auto& local = reinterpret_cast<sockaddr_in6&>(bindAddress);
      local.sin6_family = AF_INET6;
      local.sin6_port = htons(wormhole.containerPort);
      bindLength = sizeof(local);
    }
    else
    {
      auto& remote = reinterpret_cast<sockaddr_in&>(destination);
      remote.sin_family = AF_INET;
      remote.sin_port = htons(wormhole.externalPort);
      remote.sin_addr.s_addr = wormhole.externalAddress.v4;
      auto& local = reinterpret_cast<sockaddr_in&>(bindAddress);
      local.sin_family = AF_INET;
      local.sin_port = htons(wormhole.containerPort);
      bindLength = sizeof(local);
    }

    const uint8_t activeKeyIndex = wormhole.quicCidKeyState.activeKeyIndex & 0x01;
    uint8_t key[16] = {};
    memcpy(key, &wormhole.quicCidKeyState.keyMaterialByIndex[activeKeyIndex], sizeof(key));

    ProdigyQuicCidEncryptor cidEncryptor;
    if (cidEncryptor.setKey(key) == false)
    {
      failure = "cid_cipher_init_failed";
      return false;
    }

    uint32_t nonceCursor = 1;
    ProdigyQuicCID cid = prodigyGenerateQuicCID(
        cidEncryptor,
        containerID,
        &nonceCursor,
        reinterpret_cast<const struct sockaddr *>(&destination));
    if (cid.id_len == 0)
    {
      failure = "cid_generation_failed";
      return false;
    }

    udpFD = socket(destination.ss_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (udpFD < 0)
    {
      failure = "socket_failed";
      return false;
    }

    int enableReuse = 1;
    (void)setsockopt(udpFD, SOL_SOCKET, SO_REUSEADDR, &enableReuse, sizeof(enableReuse));
    // Client containers send whole flights of jumbo datagrams at once.
    int receiveBuffer = 4 << 20;
    (void)setsockopt(udpFD, SOL_SOCKET, SO_RCVBUF, &receiveBuffer, sizeof(receiveBuffer));

    if (bind(udpFD, reinterpret_cast<const sockaddr *>(&bindAddress), bindLength) != 0)
    {
      failure = "bind_failed";
      close(udpFD);
      udpFD = -1;
      return false;
    }

    std::string cidHex;
    renderCIDHex(cid, cidHex);
    std::string externalAddress = renderAddress(destination);

    appendTrace("probe.cid", cidHex.c_str());
    std::fprintf(stdout, "probe.cid %s\n", cidHex.c_str());
    std::fflush(stdout);
    basics_log("probe.external %s:%u containerPort=%u keyIndex=%u\n",
               externalAddress.c_str(),
               unsigned(wormhole.externalPort),
               unsigned(wormhole.containerPort),
               unsigned(activeKeyIndex));

    const bool echoUpload = wormhole.externalAddress.is6;
    receiverThread = std::thread([this, echoUpload]() {
      // Large enough for a jumbo datagram from a client container.
      static char buffer[65536] = {};
      bool receivedAny = false;
      while (stopRequested.load() == false)
      {
        sockaddr_storage source = {};
        socklen_t sourceLen = sizeof(source);
        ssize_t received = recvfrom(udpFD, buffer, sizeof(buffer), 0, reinterpret_cast<sockaddr *>(&source), &sourceLen);
        if (received < 0)
        {
          if (stopRequested.load() || errno == EINTR)
          {
            continue;
          }

          appendTrace("probe.recv.fail", strerror(errno));
          basics_log("probe.fail recvfrom errno=%d(%s)\n", errno, strerror(errno));
          return;
        }

        if (!echoUpload)
        {
          appendTrace("probe.recv", renderAddress(source).c_str());
        }
        const char *reply = echoUpload ? buffer : kReplyPayload;
        const size_t replySize = echoUpload ? size_t(received) : std::strlen(kReplyPayload);
        ssize_t sent = sendto(udpFD,
                              reply,
                              replySize,
                              MSG_NOSIGNAL,
                              reinterpret_cast<const struct sockaddr *>(&source),
                              sizeof(source));
        if (sent != static_cast<ssize_t>(replySize))
        {
          appendTrace("probe.send.fail");
          basics_log("probe.fail sendto bytes=%lld errno=%d(%s)\n",
                     static_cast<long long>(sent), errno, strerror(errno));
          return;
        }

        if (!receivedAny || !echoUpload)
        {
          std::string sourceText = renderAddress(source);
          appendTrace("probe.success", sourceText.c_str());
          const uint16_t sourcePort = source.ss_family == AF_INET6
              ? reinterpret_cast<const sockaddr_in6&>(source).sin6_port
              : reinterpret_cast<const sockaddr_in&>(source).sin_port;
          std::fprintf(stdout, "probe.success source=%s:%u\n", sourceText.c_str(), unsigned(ntohs(sourcePort)));
          std::fflush(stdout);
          receivedAny = true;
        }
      }
    });

    return true;
  }

public:

  ~QuicWormholeProbeContainer()
  {
    beginShutdown();
  }

  void beginShutdown(void) override
  {
    stopRequested.store(true);

    if (udpFD >= 0)
    {
      shutdown(udpFD, SHUT_RDWR);
      close(udpFD);
      udpFD = -1;
    }
    if (tcpListenFD >= 0)
    {
      shutdown(tcpListenFD, SHUT_RDWR);
      close(tcpListenFD);
      tcpListenFD = -1;
    }

    if (receiverThread.joinable())
    {
      receiverThread.join();
    }
    if (tcpThread.joinable())
    {
      tcpThread.join();
    }
    if (clientThread.joinable())
    {
      clientThread.join();
    }
  }

  void endOfDynamicArgs(void) override
  {
  }

  void prepare(int argc, char *argv[])
  {
    int truncateFD = open("/quic_wormhole_probe_trace.log", O_WRONLY | O_CREAT | O_TRUNC, S_IRUSR | S_IWUSR);
    if (truncateFD >= 0)
    {
      close(truncateFD);
    }

    Ring::createRing(64, 128, 512, 128, -1, -1, 0);

    neuronHub = std::make_unique<NeuronHub>(this);
    neuronHub->fillFromMainArgs(argc, argv);
    neuronHub->afterRing();

    std::string failure;
    clientMode = readClientTarget(clientTarget);
    if (clientMode)
    {
      neuronHub->signalReady();
      std::fprintf(stdout, "client.ready target=%s udp=%u tcp=%u\n", clientTarget.address.c_str(), unsigned(clientTarget.udpPort),
                   unsigned(clientTarget.tcpPort));
      std::fflush(stdout);
      clientThread = std::thread([this]() { runClient(); });
      return;
    }
    if (neuronHub->parameters.wormholes.size() == 0)
    {
      // A placeholder first version: its constructive successor carries the
      // wormholes and is pinned to the serving machine.
      neuronHub->signalReady();
      std::fprintf(stdout, "probe.idle\n");
      std::fflush(stdout);
      return;
    }
    if (prepareWormholeSocket(failure) == false || prepareTCPEchoSocket(failure) == false)
    {
      appendTrace("probe.fail", failure.c_str());
      basics_log("QuicWormholeProbeContainer::prepare failed detail=%s\n", failure.c_str());
      std::fflush(stdout);
      std::fflush(stderr);
      std::exit(EXIT_FAILURE);
    }

    neuronHub->signalReady();
  }

  void start(void)
  {
    Ring::start();
  }
};

int main(int argc, char *argv[])
{
  QuicWormholeProbeContainer container;
  container.prepare(argc, argv);
  container.start();
  return 0;
}
