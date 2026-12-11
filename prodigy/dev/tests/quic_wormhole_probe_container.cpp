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
  std::atomic<bool> stopRequested = false;
  int udpFD = -1;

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
      char buffer[2048] = {};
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
      close(udpFD);
      udpFD = -1;
    }

    if (receiverThread.joinable())
    {
      receiverThread.join();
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
    if (prepareWormholeSocket(failure) == false)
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
