#pragma once

#include <libssh2/libssh2.h>
#include <libssh2/libssh2_sftp.h>

#include <arpa/inet.h>
#include <chrono>
#include <cerrno>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fcntl.h>
#include <limits.h>
#include <memory>
#include <poll.h>
#include <openssl/rand.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#include <networking/includes.h>
#include <services/bitsery.h>
#include <services/filesystem.h>
#include <services/crypto.h>
#include <services/time.h>
#include <networking/time.h>
#include <networking/ip.h>
#include <prodigy/container.store.root.h>
#include <prodigy/neuron/container.btrfs.grow.h>
#include <networking/socket.h>
#include <networking/pool.h>
#include <macros/bytes.h>
#include <networking/stream.h>
#include <networking/ring.h>
#include <networking/ssh.h>
#include <networking/reconnector.h>

#include <prodigy/brain/timing.knobs.h>
#include <prodigy/bootstrap.peers.h>
#include <prodigy/bundle.artifact.h>
#include <prodigy/iaas/bootstrap.ssh.h>
#include <prodigy/peer.address.helpers.h>
#include <prodigy/persistent.state.h>
#include <services/vault.h>

static inline bool prodigyEnsureLibssh2(void)
{
  static bool initialized = []() -> bool {
    return libssh2_init(0) == 0;
  }();

  return initialized;
}

using ProdigySSHDeadline = std::chrono::steady_clock::time_point;

static inline ProdigySSHDeadline prodigySSHDeadlineAfter(int timeoutMs)
{
  return std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs < 0 ? 0 : timeoutMs);
}

static inline bool prodigySSHDeadlineRemaining(ProdigySSHDeadline deadline, int& remainingMs)
{
  const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
  if (remaining <= 0)
  {
    remainingMs = 0;
    return false;
  }
  remainingMs = remaining > INT_MAX ? INT_MAX : int(remaining);
  return true;
}

static inline void prodigyCloseBlockingSSHSession(LIBSSH2_SESSION *& session, int& fd);
static inline bool prodigyCloseBlockingSSHSessionUntil(LIBSSH2_SESSION *& session, int& fd, ProdigySSHDeadline deadline, String *failure = nullptr);

static inline bool prodigyOpenNumericConnectedSocket(const String& address, uint16_t port, int& fdOut)
{
  fdOut = -1;

  String addressText = {};
  addressText.assign(address);

  struct sockaddr_storage destination = {};
  socklen_t destinationLength = 0;
  struct sockaddr_in *destination4 = reinterpret_cast<struct sockaddr_in *>(&destination);
  struct sockaddr_in6 *destination6 = reinterpret_cast<struct sockaddr_in6 *>(&destination);
  if (inet_pton(AF_INET, addressText.c_str(), &destination4->sin_addr) == 1)
  {
    destination4->sin_family = AF_INET;
    destination4->sin_port = htons(port);
    destinationLength = sizeof(*destination4);
  }
  else if (inet_pton(AF_INET6, addressText.c_str(), &destination6->sin6_addr) == 1)
  {
    destination6->sin6_family = AF_INET6;
    destination6->sin6_port = htons(port);
    destinationLength = sizeof(*destination6);
  }
  else
  {
    errno = EINVAL;
    return false;
  }

  auto connectWithTimeout = [](int fd, const struct sockaddr *sockaddrPtr, socklen_t sockaddrLen) -> bool {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0)
    {
      return false;
    }

    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0)
    {
      return false;
    }

    if (::connect(fd, sockaddrPtr, sockaddrLen) == 0)
    {
      (void)fcntl(fd, F_SETFL, flags);
      return true;
    }

    if (errno != EINPROGRESS && errno != EWOULDBLOCK)
    {
      (void)fcntl(fd, F_SETFL, flags);
      return false;
    }

    struct pollfd descriptor = {};
    descriptor.fd = fd;
    descriptor.events = POLLOUT;
    if (::poll(&descriptor, 1, 10'000) <= 0)
    {
      errno = ETIMEDOUT;
      (void)fcntl(fd, F_SETFL, flags);
      return false;
    }

    int socketError = 0;
    socklen_t socketErrorSize = sizeof(socketError);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &socketError, &socketErrorSize) != 0)
    {
      (void)fcntl(fd, F_SETFL, flags);
      return false;
    }

    if (socketError != 0)
    {
      errno = socketError;
      (void)fcntl(fd, F_SETFL, flags);
      return false;
    }

    (void)fcntl(fd, F_SETFL, flags);
    return true;
  };

  int fd = ::socket(destination.ss_family, SOCK_STREAM, IPPROTO_TCP);
  if (fd < 0)
  {
    return false;
  }

  if (connectWithTimeout(fd, reinterpret_cast<const struct sockaddr *>(&destination), destinationLength))
  {
    fdOut = fd;
    return true;
  }

  ::close(fd);
  return false;
}

static inline bool prodigyConnectBlockingSSHSession(
    const String& sshAddress,
    uint16_t sshPort,
    const String& sshHostPublicKeyOpenSSH,
    const String& sshUser,
    const String& sshPrivateKeyPath,
    const Vault::SSHKeyPackage *sshKeyPackage,
    LIBSSH2_SESSION *& session,
    int& fd,
    String *failure = nullptr,
    int setupTimeoutMs = 10'000)
{
  session = nullptr;
  fd = -1;
  if (failure)
  {
    failure->clear();
  }

  if (prodigyEnsureLibssh2() == false)
  {
    if (failure && failure->size() == 0)
    {
      failure->assign("failed to initialize libssh2"_ctv);
    }
    return false;
  }

  if (prodigyOpenNumericConnectedSocket(sshAddress, sshPort, fd) == false)
  {
    if (failure)
    {
      failure->snprintf<"failed to connect to ssh address {}:{itoa}"_ctv>(sshAddress, unsigned(sshPort));
    }
    return false;
  }

  session = libssh2_session_init();
  if (session == nullptr)
  {
    if (failure)
    {
      failure->assign("failed to initialize ssh session"_ctv);
    }
    ::close(fd);
    fd = -1;
    return false;
  }

  libssh2_session_set_blocking(session, 1);
  const ProdigySSHDeadline setupDeadline = prodigySSHDeadlineAfter(setupTimeoutMs);
  auto applySetupTimeout = [&]() -> bool {
    int remainingMs = 0;
    if (prodigySSHDeadlineRemaining(setupDeadline, remainingMs) == false)
    {
      if (failure && failure->size() == 0)
      {
        failure->assign("ssh setup timed out"_ctv);
      }
      return false;
    }
    libssh2_session_set_timeout(session, long(remainingMs));
    return true;
  };
  if (libssh2_session_method_pref(session, LIBSSH2_METHOD_HOSTKEY, "ssh-ed25519") != 0)
  {
    if (failure)
    {
      failure->assign("failed to prefer ed25519 ssh host key"_ctv);
    }
    prodigyCloseBlockingSSHSession(session, fd);
    return false;
  }

  const bool setupReadyForHandshake = applySetupTimeout();
  const int handshakeResult = setupReadyForHandshake ? libssh2_session_handshake(session, fd) : LIBSSH2_ERROR_TIMEOUT;
  if (handshakeResult != 0)
  {
    if (failure && failure->size() == 0)
    {
      if (handshakeResult == LIBSSH2_ERROR_TIMEOUT)
      {
        failure->assign("ssh setup timed out"_ctv);
      }
      else
      {
        failure->assign("ssh handshake failed"_ctv);
      }
    }
    (void)prodigyCloseBlockingSSHSessionUntil(session, fd, setupDeadline, nullptr);
    return false;
  }

  if (verifySSHSessionHostKey(sshAddress, sshPort, sshHostPublicKeyOpenSSH, session, failure) == false)
  {
    prodigyCloseBlockingSSHSession(session, fd);
    return false;
  }

  String sshUserText = {};
  sshUserText.assign(sshUser);

  bool useKeyPackage = sshKeyPackage != nullptr && prodigyBootstrapSSHKeyPackageConfigured(*sshKeyPackage);
  if (useKeyPackage)
  {
    Vault::SSHKeyPackage keyPackage = *sshKeyPackage;
    if (Vault::validateSSHKeyPackageEd25519(keyPackage, failure) == false)
    {
      keyPackage.clear();
      (void)prodigyCloseBlockingSSHSessionUntil(session, fd, setupDeadline, nullptr);
      return false;
    }

    if (applySetupTimeout() == false || libssh2_userauth_publickey_frommemory(
            session,
            sshUserText.c_str(),
            sshUserText.size(),
            reinterpret_cast<const char *>(keyPackage.publicKeyOpenSSH.data()),
            keyPackage.publicKeyOpenSSH.size(),
            reinterpret_cast<const char *>(keyPackage.privateKeyOpenSSH.data()),
            keyPackage.privateKeyOpenSSH.size(),
            nullptr) != 0)
    {
      if (failure && failure->size() == 0)
      {
        failure->assign("ssh public key auth failed"_ctv);
      }
      keyPackage.clear();
      (void)prodigyCloseBlockingSSHSessionUntil(session, fd, setupDeadline, nullptr);
      return false;
    }

    keyPackage.clear();
  }
  else
  {
    String sshPrivateKeyPathText = {};
    sshPrivateKeyPathText.assign(sshPrivateKeyPath);
    if (applySetupTimeout() == false || libssh2_userauth_publickey_fromfile(session, sshUserText.c_str(), nullptr, sshPrivateKeyPathText.c_str(), nullptr) != 0)
    {
      if (failure && failure->size() == 0)
      {
        failure->assign("ssh public key auth failed"_ctv);
      }
      (void)prodigyCloseBlockingSSHSessionUntil(session, fd, setupDeadline, nullptr);
      return false;
    }
  }

  libssh2_session_set_timeout(session, 0);
  if (failure)
  {
    failure->clear();
  }
  return true;
}

static inline bool prodigyConnectBlockingSSHSession(
    const String& sshAddress,
    uint16_t sshPort,
    const String& sshHostPublicKeyOpenSSH,
    const String& sshUser,
    const String& sshPrivateKeyPath,
    LIBSSH2_SESSION *& session,
    int& fd,
    String *failure = nullptr,
    int setupTimeoutMs = 10'000)
{
  return prodigyConnectBlockingSSHSession(sshAddress, sshPort, sshHostPublicKeyOpenSSH, sshUser, sshPrivateKeyPath, nullptr, session, fd, failure, setupTimeoutMs);
}

static inline bool prodigyRunBlockingSSHCommand(LIBSSH2_SESSION *& session, int& fd, const String& command, String *output, String *failure, int timeoutMs = 120'000);

static inline bool prodigyRunBlockingSSHCommand(LIBSSH2_SESSION *& session, int& fd, const String& command, String *failure = nullptr, int timeoutMs = 120'000)
{
  return prodigyRunBlockingSSHCommand(session, fd, command, nullptr, failure, timeoutMs);
}

static inline bool prodigyWaitForBlockingSSHSessionIO(LIBSSH2_SESSION *session, int fd, int timeoutMs)
{
  if (session == nullptr || fd < 0)
  {
    return false;
  }

  struct pollfd descriptor = {};
  descriptor.fd = fd;

  int directions = libssh2_session_block_directions(session);
  if (directions & LIBSSH2_SESSION_BLOCK_INBOUND)
  {
    descriptor.events |= POLLIN;
  }

  if (directions & LIBSSH2_SESSION_BLOCK_OUTBOUND)
  {
    descriptor.events |= POLLOUT;
  }

  if (descriptor.events == 0)
  {
    descriptor.events = POLLIN | POLLOUT;
  }

  return (::poll(&descriptor, 1, timeoutMs) > 0);
}

static inline bool prodigyCloseBlockingSSHSessionUntil(LIBSSH2_SESSION *& session, int& fd, ProdigySSHDeadline deadline, String *failure)
{
  if (session == nullptr)
  {
    if (fd >= 0)
    {
      ::close(fd);
      fd = -1;
    }
    return true;
  }

  libssh2_session_set_blocking(session, 0);
  bool closedCleanly = true;
  while (true)
  {
    int rc = libssh2_session_disconnect(session, "Normal Shutdown");
    if (rc == 0)
    {
      break;
    }
    if (rc != LIBSSH2_ERROR_EAGAIN)
    {
      closedCleanly = false;
      break;
    }
    int remainingMs = 0;
    if (prodigySSHDeadlineRemaining(deadline, remainingMs) == false || prodigyWaitForBlockingSSHSessionIO(session, fd, remainingMs) == false)
    {
      closedCleanly = false;
      break;
    }
  }

  // Do not restore blocking mode here: session_free may also need network I/O.
  // Closing the descriptor first makes the bounded-failure path terminal instead
  // of allowing libssh2 teardown to wait for a peer indefinitely.
  if (fd >= 0)
  {
    ::close(fd);
    fd = -1;
  }
  (void)libssh2_session_free(session);
  session = nullptr;

  if (!closedCleanly && failure)
  {
    failure->assign("timed out while closing ssh session"_ctv);
  }
  return closedCleanly;
}

static inline void prodigyCloseBlockingSSHSession(LIBSSH2_SESSION *& session, int& fd)
{
  // Call sites without an operation deadline still must not let best-effort
  // SSH shutdown hold a worker forever.
  (void)prodigyCloseBlockingSSHSessionUntil(session, fd, prodigySSHDeadlineAfter(1'000), nullptr);
}

static inline bool prodigyCloseBlockingSSHChannelUntil(LIBSSH2_SESSION *session, int fd, LIBSSH2_CHANNEL *channel, const String& command, ProdigySSHDeadline deadline, String *failure = nullptr)
{
  if (channel == nullptr)
  {
    if (failure)
    {
      failure->clear();
    }
    return true;
  }

  libssh2_session_set_blocking(session, 0);

  auto awaitChannelOp = [&](auto&& operation, const char *phase) -> bool {
    String phaseText = {};
    if (phase != nullptr)
    {
      phaseText.assign(phase);
    }

    while (true)
    {
      int rc = operation(channel);
      if (rc == 0)
      {
        return true;
      }

      if (rc != LIBSSH2_ERROR_EAGAIN)
      {
        if (failure)
        {
          failure->snprintf<"failed to {} remote command {}"_ctv>(phaseText, command);
        }
        return false;
      }

      int remainingMs = 0;
      if (prodigySSHDeadlineRemaining(deadline, remainingMs) == false)
      {
        if (failure)
        {
          failure->snprintf<"timed out while trying to {} remote command {}"_ctv>(phaseText, command);
        }
        return false;
      }

      if (prodigyWaitForBlockingSSHSessionIO(session, fd, remainingMs) == false)
      {
        if (failure)
        {
          failure->snprintf<"timed out while waiting for ssh io to {} remote command {}"_ctv>(phaseText, command);
        }
        return false;
      }
    }
  };

  bool ok = awaitChannelOp([](LIBSSH2_CHANNEL *activeChannel) -> int {
              return libssh2_channel_send_eof(activeChannel);
            },
                           "send eof for") &&
            awaitChannelOp([](LIBSSH2_CHANNEL *activeChannel) -> int {
              return libssh2_channel_wait_eof(activeChannel);
            },
                           "wait for eof from") &&
            awaitChannelOp([](LIBSSH2_CHANNEL *activeChannel) -> int {
              return libssh2_channel_close(activeChannel);
            },
                           "close ssh channel for");

  libssh2_session_set_blocking(session, 1);
  if (ok && failure)
  {
    failure->clear();
  }

  return ok;
}

static inline bool prodigyCloseBlockingSSHChannel(LIBSSH2_SESSION *session, int fd, LIBSSH2_CHANNEL *channel, const String& command, int timeoutMs, String *failure = nullptr)
{
  return prodigyCloseBlockingSSHChannelUntil(session, fd, channel, command, prodigySSHDeadlineAfter(timeoutMs), failure);
}

static inline bool prodigyFreeBlockingSSHChannelUntil(LIBSSH2_SESSION *session, int fd, LIBSSH2_CHANNEL *& channel, ProdigySSHDeadline deadline)
{
  if (channel == nullptr)
  {
    return true;
  }

  libssh2_session_set_blocking(session, 0);
  while (true)
  {
    int rc = libssh2_channel_free(channel);
    if (rc == 0)
    {
      channel = nullptr;
      libssh2_session_set_blocking(session, 1);
      return true;
    }
    if (rc != LIBSSH2_ERROR_EAGAIN)
    {
      break;
    }
    int remainingMs = 0;
    if (prodigySSHDeadlineRemaining(deadline, remainingMs) == false || prodigyWaitForBlockingSSHSessionIO(session, fd, remainingMs) == false)
    {
      break;
    }
  }

  // Restore blocking mode without another blocking libssh2 operation.
  // Session teardown remains bounded separately, so a peer that fails to
  // acknowledge its channel close cannot hold this worker here.
  libssh2_session_set_blocking(session, 1);
  return false;
}

static inline bool prodigyRunBlockingSSHCommandUntil(LIBSSH2_SESSION *& session, int& fd, const String& command, String *output, String *failure, ProdigySSHDeadline deadline)
{
  String commandText = {};
  commandText.assign(command);
  if (output)
  {
    output->clear();
  }
  if (session == nullptr || fd < 0)
  {
    if (failure)
    {
      failure->assign("ssh session is unavailable"_ctv);
    }
    return false;
  }

  libssh2_session_set_blocking(session, 0);
  LIBSSH2_CHANNEL *channel = nullptr;
  while ((channel = libssh2_channel_open_session(session)) == nullptr)
  {
    if (libssh2_session_last_errno(session) != LIBSSH2_ERROR_EAGAIN)
    {
      if (failure)
      {
        failure->assign("failed to open ssh exec channel"_ctv);
      }
      libssh2_session_set_blocking(session, 1);
      return false;
    }
    int remainingMs = 0;
    if (prodigySSHDeadlineRemaining(deadline, remainingMs) == false || prodigyWaitForBlockingSSHSessionIO(session, fd, remainingMs) == false)
    {
      if (failure)
      {
        failure->assign("timed out while opening ssh exec channel"_ctv);
      }
      // libssh2 may retain an unfinished channel-open operation after EAGAIN.
      // It is not safe to offer this session for reuse once its open budget is
      // exhausted.
      (void)prodigyCloseBlockingSSHSessionUntil(session, fd, deadline, nullptr);
      return false;
    }
  }

  while (true)
  {
    const int rc = libssh2_channel_exec(channel, commandText.c_str());
    if (rc == 0)
    {
      break;
    }
    if (rc != LIBSSH2_ERROR_EAGAIN)
    {
      if (failure)
      {
        failure->snprintf<"failed to execute remote command {}"_ctv>(command);
      }
      if (prodigyFreeBlockingSSHChannelUntil(session, fd, channel, deadline) == false)
      {
        (void)prodigyCloseBlockingSSHSessionUntil(session, fd, deadline, nullptr);
      }
      return false;
    }
    int remainingMs = 0;
    if (prodigySSHDeadlineRemaining(deadline, remainingMs) == false || prodigyWaitForBlockingSSHSessionIO(session, fd, remainingMs) == false)
    {
      if (failure)
      {
        failure->snprintf<"timed out while executing remote command {}"_ctv>(command);
      }
      if (prodigyFreeBlockingSSHChannelUntil(session, fd, channel, deadline) == false)
      {
        (void)prodigyCloseBlockingSSHSessionUntil(session, fd, deadline, nullptr);
      }
      return false;
    }
  }

  char scratch[1024];
  String stderrOutput = {};
  auto discardIncompleteChannel = [&]() {
    const bool closeOk = prodigyCloseBlockingSSHChannelUntil(session, fd, channel, command, deadline, nullptr);
    const bool freeOk = prodigyFreeBlockingSSHChannelUntil(session, fd, channel, deadline);
    if (closeOk == false || freeOk == false)
    {
      (void)prodigyCloseBlockingSSHSessionUntil(session, fd, deadline, nullptr);
    }
  };
  while (true)
  {
    bool progressed = false;

    while (true)
    {
      ssize_t readBytes = libssh2_channel_read(channel, scratch, sizeof(scratch));
      if (readBytes > 0)
      {
        if (output)
        {
          output->append(reinterpret_cast<const uint8_t *>(scratch), uint64_t(readBytes));
        }

        progressed = true;
        int remainingMs = 0;
        if (prodigySSHDeadlineRemaining(deadline, remainingMs) == false)
        {
          if (failure)
          {
            failure->snprintf<"remote command timed out while reading stdout: {}"_ctv>(command);
          }
          discardIncompleteChannel();
          return false;
        }
        continue;
      }

      if (readBytes == LIBSSH2_ERROR_EAGAIN)
      {
        break;
      }

      if (readBytes < 0)
      {
        if (failure)
        {
          failure->snprintf<"failed to read remote command stdout: {}"_ctv>(command);
        }
        discardIncompleteChannel();
        return false;
      }

      break;
    }

    while (true)
    {
      ssize_t readBytes = libssh2_channel_read_stderr(channel, scratch, sizeof(scratch));
      if (readBytes > 0)
      {
        stderrOutput.append(reinterpret_cast<const uint8_t *>(scratch), uint64_t(readBytes));
        progressed = true;
        int remainingMs = 0;
        if (prodigySSHDeadlineRemaining(deadline, remainingMs) == false)
        {
          if (failure)
          {
            failure->snprintf<"remote command timed out while reading stderr: {}"_ctv>(command);
          }
          discardIncompleteChannel();
          return false;
        }
        continue;
      }

      if (readBytes == LIBSSH2_ERROR_EAGAIN)
      {
        break;
      }

      if (readBytes < 0)
      {
        if (failure)
        {
          failure->snprintf<"failed to read remote command stderr: {}"_ctv>(command);
        }
        discardIncompleteChannel();
        return false;
      }

      break;
    }

    // Reading stderr may consume socket packets that queue stdout. Drain
    // those channel buffers before considering EOF or polling the socket;
    // buffered bytes need no new socket activity to become readable.
    // extended=1 checks both stdout and stderr in the pinned libssh2 owner.
    if (progressed || libssh2_poll_channel_read(channel, 1) > 0)
    {
      continue;
    }

    if (libssh2_channel_eof(channel))
    {
      break;
    }

    int remainingMs = 0;
    if (prodigySSHDeadlineRemaining(deadline, remainingMs) == false)
    {
      if (failure)
      {
        failure->snprintf<"remote command timed out: {}"_ctv>(command);
      }
      discardIncompleteChannel();
      return false;
    }

    if (prodigyWaitForBlockingSSHSessionIO(session, fd, remainingMs) == false)
    {
      if (failure)
      {
        failure->snprintf<"remote command timed out waiting for ssh io: {}"_ctv>(command);
      }
      discardIncompleteChannel();
      return false;
    }
  }

  bool closeOk = prodigyCloseBlockingSSHChannelUntil(session, fd, channel, command, deadline, failure);
  int exitStatus = libssh2_channel_get_exit_status(channel);
  bool freeOk = prodigyFreeBlockingSSHChannelUntil(session, fd, channel, deadline);
  if (closeOk == false || freeOk == false)
  {
    (void)prodigyCloseBlockingSSHSessionUntil(session, fd, deadline, nullptr);
    if (freeOk == false && failure)
    {
      failure->assign("timed out while freeing ssh channel"_ctv);
    }
    return false;
  }

  if (exitStatus != 0)
  {
    if (failure)
    {
      if (stderrOutput.size() > 0)
      {
        failure->snprintf<"remote command failed: {} stderr: {}"_ctv>(command, stderrOutput);
      }
      else if (output && output->size() > 0)
      {
        failure->snprintf<"remote command failed: {} stdout: {}"_ctv>(command, *output);
      }
      else
      {
        failure->snprintf<"remote command failed: {}"_ctv>(command);
      }
    }

    return false;
  }

  if (failure)
  {
    failure->clear();
  }
  return true;
}

static inline bool prodigyRunBlockingSSHCommand(LIBSSH2_SESSION *& session, int& fd, const String& command, String *output, String *failure, int timeoutMs)
{
  return prodigyRunBlockingSSHCommandUntil(session, fd, command, output, failure, prodigySSHDeadlineAfter(timeoutMs));
}

class ProdigyRemoteMachineResources {
public:

  uint32_t totalLogicalCores = 0;
  uint32_t totalMemoryMB = 0;
  uint32_t totalStorageMB = 0;
  Vector<ClusterMachinePeerAddress> peerAddresses;

  bool operator==(const ProdigyRemoteMachineResources& other) const
  {
    if (totalLogicalCores != other.totalLogicalCores || totalMemoryMB != other.totalMemoryMB || totalStorageMB != other.totalStorageMB || peerAddresses.size() != other.peerAddresses.size())
    {
      return false;
    }

    for (uint32_t index = 0; index < peerAddresses.size(); ++index)
    {
      if (peerAddresses[index] != other.peerAddresses[index])
      {
        return false;
      }
    }

    return true;
  }

  bool operator!=(const ProdigyRemoteMachineResources& other) const
  {
    return (*this == other) == false;
  }
};

static inline bool prodigyResolveClusterMachineSSHAddress(const ClusterMachine& clusterMachine, String& sshAddress);

static inline void prodigyRenderRemoteMachineResourceProbeCommand(String& command)
{
  command.assign(
      "set -eu; "
      "cores=$(getconf _NPROCESSORS_ONLN); "
      "mem_kb=0; "
      "while IFS=' ' read -r key value unit; do "
      "if [ \"$key\" = \"MemTotal:\" ]; then mem_kb=$value; break; fi; "
      "done < /proc/meminfo; "
      "storage_mb=$(df -Pm /var/lib/prodigy 2>/dev/null | sed -n '2p' | tr -s ' ' | cut -d ' ' -f 2); "
      "if [ -z \"$storage_mb\" ]; then storage_mb=$(df -Pm / 2>/dev/null | sed -n '2p' | tr -s ' ' | cut -d ' ' -f 2); fi; "
      "printf '%s\\n%s\\n%s\\n' \"$cores\" \"$((mem_kb / 1024))\" \"$storage_mb\"; "
      "{ "
      "ip -o -4 addr show scope global 2>/dev/null | while read -r idx dev fam local rest; do "
      "addr=${local%/*}; cidr=${local#*/}; "
      "gw=$(ip -o -4 route show default dev \"$dev\" 2>/dev/null | awk 'NR==1{for(i=1;i<=NF;i++) if($i==\"via\"){print $(i+1); exit}}'); "
      "printf '%s|%s|%s\\n' \"$addr\" \"$cidr\" \"$gw\"; "
      "done; "
      "ip -o -6 addr show scope global 2>/dev/null | while read -r idx dev fam local rest; do "
      "addr=${local%/*}; case \"$addr\" in fe80:*) continue ;; esac; cidr=${local#*/}; "
      "gw=$(ip -o -6 route show default dev \"$dev\" 2>/dev/null | awk 'NR==1{for(i=1;i<=NF;i++) if($i==\"via\"){print $(i+1); exit}}'); "
      "printf '%s|%s|%s\\n' \"$addr\" \"$cidr\" \"$gw\"; "
      "done; "
      "} | awk '!seen[$0]++'"_ctv);
}

// Strict CLI form: only ASCII digits, no sign, whitespace or wraparound.
// strtoul accepts "-1" and silently truncates values above UINT32_MAX, so a
// slot of 4294967296 would otherwise become slot 0.
static inline bool prodigyParseStrictDecimalU32(const char *text, uint32_t& value)
{
  if (text == nullptr || text[0] == '\0')
  {
    return false;
  }

  uint64_t parsed = 0;
  for (const char *cursor = text; *cursor != '\0'; ++cursor)
  {
    if (*cursor < '0' || *cursor > '9')
    {
      return false;
    }
    parsed = parsed * 10u + uint64_t(*cursor - '0');
    if (parsed > UINT32_MAX)
    {
      return false;
    }
  }

  value = uint32_t(parsed);
  return true;
}

static inline bool prodigyParseUnsignedDecimalString(const String& value, uint32_t& parsed)
{
  uint64_t start = 0;
  while (start < value.size() && std::isspace(unsigned(value[start])))
  {
    start += 1;
  }

  uint64_t end = value.size();
  while (end > start && std::isspace(unsigned(value[end - 1])))
  {
    end -= 1;
  }

  if (start >= end)
  {
    return false;
  }

  String owned = {};
  owned.assign(value.substr(start, end - start, Copy::yes));
  char *tail = nullptr;
  errno = 0;
  unsigned long long parsedValue = std::strtoull(owned.c_str(), &tail, 10);
  if (errno != 0 || tail == owned.c_str())
  {
    return false;
  }

  while (tail && *tail != '\0' && std::isspace(unsigned(*tail)))
  {
    tail += 1;
  }

  if (tail == nullptr || *tail != '\0' || parsedValue > uint64_t(UINT32_MAX))
  {
    return false;
  }

  parsed = uint32_t(parsedValue);
  return true;
}

static inline bool prodigyParseRemoteMachineResourceAddressLine(const String& line, ClusterMachinePeerAddress& candidate)
{
  candidate = {};

  uint64_t firstDelimiter = line.size();
  uint64_t secondDelimiter = line.size();
  for (uint64_t index = 0; index < line.size(); ++index)
  {
    if (line[index] != '|')
    {
      continue;
    }

    if (firstDelimiter == line.size())
    {
      firstDelimiter = index;
    }
    else
    {
      secondDelimiter = index;
      break;
    }
  }

  if (firstDelimiter == line.size() || secondDelimiter == line.size() || secondDelimiter <= firstDelimiter)
  {
    return false;
  }

  String addressText = {};
  String cidrText = {};
  String gatewayText = {};
  addressText.assign(line.substr(0, firstDelimiter, Copy::yes));
  cidrText.assign(line.substr(firstDelimiter + 1, secondDelimiter - firstDelimiter - 1, Copy::yes));
  gatewayText.assign(line.substr(secondDelimiter + 1, line.size() - secondDelimiter - 1, Copy::yes));

  int64_t cidr = 0;
  char *tail = nullptr;
  errno = 0;
  unsigned long long parsedCidr = std::strtoull(cidrText.c_str(), &tail, 10);
  if (errno != 0 || tail == cidrText.c_str() || (tail && *tail != '\0') || parsedCidr > 255ull)
  {
    return false;
  }
  cidr = int64_t(parsedCidr);

  candidate.address = addressText;
  candidate.cidr = uint8_t(cidr);
  candidate.gateway = gatewayText;
  ClusterMachinePeerAddress normalized = {};
  if (prodigyNormalizeClusterMachinePeerAddress(candidate, normalized) == false)
  {
    return false;
  }

  candidate = normalized;
  return true;
}

static inline bool prodigyParseRemoteMachineResources(const String& output, ProdigyRemoteMachineResources& resources, String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }
  resources = {};

  uint64_t offset = 0;
  Vector<String> lines;
  uint32_t index = 0;
  while (offset < output.size())
  {
    uint64_t lineStart = offset;
    while (offset < output.size() && output[offset] != '\n')
    {
      offset += 1;
    }

    uint64_t lineEnd = offset;
    if (offset < output.size() && output[offset] == '\n')
    {
      offset += 1;
    }

    while (lineStart < lineEnd && std::isspace(unsigned(output[lineStart])))
    {
      lineStart += 1;
    }

    while (lineEnd > lineStart && std::isspace(unsigned(output[lineEnd - 1])))
    {
      lineEnd -= 1;
    }

    if (lineStart == lineEnd)
    {
      continue;
    }

    String line = {};
    line.assign(output.substr(lineStart, lineEnd - lineStart, Copy::yes));
    lines.push_back(line);
    index += 1;
  }

  if (index < 3)
  {
    if (failure)
    {
      failure->assign("remote resource probe returned fewer than 3 numeric lines"_ctv);
    }
    return false;
  }

  if (prodigyParseUnsignedDecimalString(lines[0], resources.totalLogicalCores) == false || prodigyParseUnsignedDecimalString(lines[1], resources.totalMemoryMB) == false || prodigyParseUnsignedDecimalString(lines[2], resources.totalStorageMB) == false)
  {
    if (failure)
    {
      failure->assign("remote resource probe returned invalid numeric output"_ctv);
    }
    return false;
  }

  if (resources.totalLogicalCores == 0 || resources.totalMemoryMB == 0 || resources.totalStorageMB == 0)
  {
    if (failure)
    {
      failure->assign("remote resource probe returned zero resources"_ctv);
    }
    return false;
  }

  for (uint32_t lineIndex = 3; lineIndex < lines.size(); ++lineIndex)
  {
    ClusterMachinePeerAddress candidate = {};
    if (prodigyParseRemoteMachineResourceAddressLine(lines[lineIndex], candidate))
    {
      prodigyAppendUniqueClusterMachinePeerAddress(resources.peerAddresses, candidate);
    }
  }

  return true;
}

static inline bool prodigyUploadLocalFileToSSHSession(LIBSSH2_SESSION *session, int fd, const String& localPath, const String& remotePath, long permissions, String *failure = nullptr, int timeoutMs = 120'000)
{
  String localPathText = {};
  localPathText.assign(localPath);
  FILE *localFile = std::fopen(localPathText.c_str(), "rb");
  if (localFile == nullptr)
  {
    if (failure)
    {
      failure->snprintf<"failed to open local file {}"_ctv>(localPath);
    }
    return false;
  }

  LIBSSH2_SFTP *sftp = libssh2_sftp_init(session);
  if (sftp == nullptr)
  {
    std::fclose(localFile);
    if (failure)
    {
      failure->assign("failed to initialize ssh sftp session"_ctv);
    }
    return false;
  }

  String remotePathText = {};
  remotePathText.assign(remotePath);
  LIBSSH2_SFTP_HANDLE *handle = libssh2_sftp_open(sftp, remotePathText.c_str(), LIBSSH2_FXF_WRITE | LIBSSH2_FXF_CREAT | LIBSSH2_FXF_TRUNC, permissions);
  if (handle == nullptr)
  {
    libssh2_sftp_shutdown(sftp);
    std::fclose(localFile);
    if (failure)
    {
      failure->snprintf<"failed to open remote file {}"_ctv>(remotePath);
    }
    return false;
  }

  bool success = true;
  ssize_t lastWriteResult = 0;
  // Bundle upload dominates the per-machine post-SSH path, so keep each
  // libssh2 SFTP write large to reduce round trips on the hot path.
  char buffer[1_MB];
  int64_t deadlineMs = Time::now<TimeResolution::ms>() + int64_t(timeoutMs);
  while (success)
  {
    size_t readBytes = std::fread(buffer, 1, sizeof(buffer), localFile);
    if (readBytes == 0)
    {
      break;
    }

    size_t written = 0;
    while (written < readBytes)
    {
      ssize_t result = libssh2_sftp_write(handle, buffer + written, readBytes - written);
      if (result == LIBSSH2_ERROR_EAGAIN)
      {
        int64_t nowMs = Time::now<TimeResolution::ms>();
        if (nowMs >= deadlineMs || prodigyWaitForBlockingSSHSessionIO(session, fd, int(deadlineMs - nowMs)) == false)
        {
          lastWriteResult = result;
          success = false;
          break;
        }

        continue;
      }

      if (result <= 0)
      {
        lastWriteResult = result;
        success = false;
        break;
      }

      written += size_t(result);
      deadlineMs = Time::now<TimeResolution::ms>() + int64_t(timeoutMs);
    }

    if (readBytes < sizeof(buffer) && std::feof(localFile))
    {
      break;
    }
  }

  bool localReadError = (std::ferror(localFile) != 0);
  uint64_t sftpError = libssh2_sftp_last_error(sftp);
  int sessionError = libssh2_session_last_errno(session);
  libssh2_sftp_close(handle);
  libssh2_sftp_shutdown(sftp);
  std::fclose(localFile);

  if (success == false && failure)
  {
    failure->snprintf<"failed to upload local file {} writeResult={itoa} sessionErr={itoa} sftpErr={itoa} localReadErr={itoa}"_ctv>(localPath, int64_t(lastWriteResult), sessionError, sftpError, localReadError ? 1 : 0);
  }

  return success;
}

// expectedByteCount is optional; maximumByteCount is deliberately mandatory so
// callers must bound data accepted from a remote machine.
static inline bool prodigyDownloadRemoteFileFromSSHSession(
    LIBSSH2_SESSION *session,
    int fd,
    const String& remotePath,
    const String& localPath,
    uint64_t maximumByteCount,
    const uint64_t *expectedByteCount = nullptr,
    String *failure = nullptr,
    int timeoutMs = 120'000)
{
  if (failure)
  {
    failure->clear();
  }

  if (session == nullptr || fd < 0)
  {
    if (failure)
    {
      failure->assign("cannot download with an invalid ssh session"_ctv);
    }
    return false;
  }

  const ProdigySSHDeadline deadline = prodigySSHDeadlineAfter(timeoutMs);
  String remotePathText = {};
  remotePathText.assign(remotePath);
  String localPathText = {};
  localPathText.assign(localPath);

  auto waitForRetry = [&](const char *phase) -> bool {
    int remainingMs = 0;
    if (prodigySSHDeadlineRemaining(deadline, remainingMs) == false ||
        prodigyWaitForBlockingSSHSessionIO(session, fd, remainingMs) == false)
    {
      if (failure && failure->size() == 0)
      {
        String phaseText = {};
        phaseText.assign(phase);
        failure->snprintf<"timed out while {} remote file {}"_ctv>(phaseText, remotePath);
      }
      return false;
    }
    return true;
  };

  LIBSSH2_SFTP *sftp = nullptr;
  while (sftp == nullptr)
  {
    sftp = libssh2_sftp_init(session);
    if (sftp != nullptr)
    {
      break;
    }
    if (libssh2_session_last_errno(session) != LIBSSH2_ERROR_EAGAIN || waitForRetry("initializing sftp for") == false)
    {
      if (failure && failure->size() == 0)
      {
        failure->snprintf<"failed to initialize sftp for remote file {} sessionErr={itoa}"_ctv>(remotePath, int64_t(libssh2_session_last_errno(session)));
      }
      return false;
    }
  }

  LIBSSH2_SFTP_ATTRIBUTES attributes = {};
  int lstatResult = 0;
  while (true)
  {
    lstatResult = libssh2_sftp_stat_ex(sftp, remotePathText.c_str(), static_cast<unsigned int>(remotePathText.size()), LIBSSH2_SFTP_LSTAT, &attributes);
    if (lstatResult != LIBSSH2_ERROR_EAGAIN)
    {
      break;
    }
    if (waitForRetry("lstat'ing") == false)
    {
      (void)libssh2_sftp_shutdown(sftp);
      return false;
    }
  }

  if (lstatResult != 0 ||
      (attributes.flags & (LIBSSH2_SFTP_ATTR_SIZE | LIBSSH2_SFTP_ATTR_PERMISSIONS)) != (LIBSSH2_SFTP_ATTR_SIZE | LIBSSH2_SFTP_ATTR_PERMISSIONS) ||
      (attributes.permissions & LIBSSH2_SFTP_S_IFMT) != LIBSSH2_SFTP_S_IFREG ||
      (attributes.permissions & 0077) != 0 ||
      attributes.filesize > maximumByteCount ||
      (expectedByteCount != nullptr && attributes.filesize != *expectedByteCount))
  {
    if (failure)
    {
      if (lstatResult != 0)
      {
        failure->snprintf<"failed to lstat remote file {} result={itoa} sftpErr={itoa}"_ctv>(remotePath, int64_t(lstatResult), uint64_t(libssh2_sftp_last_error(sftp)));
      }
      else if ((attributes.permissions & LIBSSH2_SFTP_S_IFMT) != LIBSSH2_SFTP_S_IFREG)
      {
        failure->snprintf<"remote file {} is not a regular file"_ctv>(remotePath);
      }
      else if ((attributes.permissions & 0077) != 0)
      {
        failure->snprintf<"remote file {} is not private"_ctv>(remotePath);
      }
      else if (attributes.filesize > maximumByteCount)
      {
        failure->snprintf<"remote file {} exceeds maximum byte count {itoa}"_ctv>(remotePath, maximumByteCount);
      }
      else if (expectedByteCount != nullptr && attributes.filesize != *expectedByteCount)
      {
        failure->snprintf<"remote file {} has unexpected byte count expected={itoa} actual={itoa}"_ctv>(remotePath, *expectedByteCount, attributes.filesize);
      }
      else
      {
        failure->snprintf<"remote file {} has incomplete lstat attributes"_ctv>(remotePath);
      }
    }
    (void)libssh2_sftp_shutdown(sftp);
    return false;
  }

  LIBSSH2_SFTP_HANDLE *handle = nullptr;
  while (handle == nullptr)
  {
    handle = libssh2_sftp_open(sftp, remotePathText.c_str(), LIBSSH2_FXF_READ, 0);
    if (handle != nullptr)
    {
      break;
    }
    if (libssh2_session_last_errno(session) != LIBSSH2_ERROR_EAGAIN || waitForRetry("opening") == false)
    {
      if (failure && failure->size() == 0)
      {
        failure->snprintf<"failed to open remote file {} sessionErr={itoa} sftpErr={itoa}"_ctv>(remotePath, int64_t(libssh2_session_last_errno(session)), uint64_t(libssh2_sftp_last_error(sftp)));
      }
      (void)libssh2_sftp_shutdown(sftp);
      return false;
    }
  }

  LIBSSH2_SFTP_ATTRIBUTES openedAttributes = {};
  int fstatResult = 0;
  while (true)
  {
    fstatResult = libssh2_sftp_fstat(handle, &openedAttributes);
    if (fstatResult != LIBSSH2_ERROR_EAGAIN)
    {
      break;
    }
    if (waitForRetry("fstat'ing") == false)
    {
      (void)libssh2_sftp_close(handle);
      (void)libssh2_sftp_shutdown(sftp);
      return false;
    }
  }

  if (fstatResult != 0 ||
      (openedAttributes.flags & (LIBSSH2_SFTP_ATTR_SIZE | LIBSSH2_SFTP_ATTR_PERMISSIONS)) != (LIBSSH2_SFTP_ATTR_SIZE | LIBSSH2_SFTP_ATTR_PERMISSIONS) ||
      (openedAttributes.permissions & LIBSSH2_SFTP_S_IFMT) != LIBSSH2_SFTP_S_IFREG ||
      (openedAttributes.permissions & 0077) != 0 ||
      openedAttributes.filesize != attributes.filesize)
  {
    if (failure)
    {
      if (fstatResult != 0)
      {
        failure->snprintf<"failed to fstat opened remote file {} result={itoa} sftpErr={itoa}"_ctv>(remotePath, int64_t(fstatResult), uint64_t(libssh2_sftp_last_error(sftp)));
      }
      else
      {
        failure->snprintf<"opened remote file {} changed type, permissions, or size after lstat"_ctv>(remotePath);
      }
    }
    (void)libssh2_sftp_close(handle);
    (void)libssh2_sftp_shutdown(sftp);
    return false;
  }

  int localFd = ::open(localPathText.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (localFd < 0)
  {
    if (failure)
    {
      failure->snprintf<"failed to securely create local file {} errno={itoa}"_ctv>(localPath, int64_t(errno));
    }
    (void)libssh2_sftp_close(handle);
    (void)libssh2_sftp_shutdown(sftp);
    return false;
  }

  bool success = true;
  uint64_t downloadedBytes = 0;
  ssize_t lastReadResult = 0;
  int localWriteError = 0;
  char buffer[64_KB];
  while (success)
  {
    ssize_t readResult = libssh2_sftp_read(handle, buffer, sizeof(buffer));
    if (readResult == LIBSSH2_ERROR_EAGAIN)
    {
      if (waitForRetry("reading") == false)
      {
        lastReadResult = readResult;
        success = false;
      }
      continue;
    }
    if (readResult < 0)
    {
      lastReadResult = readResult;
      success = false;
      break;
    }
    if (readResult == 0)
    {
      break;
    }

    const size_t readBytes = size_t(readResult);
    if (readBytes > maximumByteCount - downloadedBytes)
    {
      lastReadResult = readResult;
      success = false;
      if (failure)
      {
        failure->snprintf<"remote file {} exceeded maximum byte count {itoa} while reading"_ctv>(remotePath, maximumByteCount);
      }
      break;
    }

    size_t written = 0;
    while (written < readBytes)
    {
      ssize_t writeResult = ::write(localFd, buffer + written, readBytes - written);
      if (writeResult > 0)
      {
        written += size_t(writeResult);
        continue;
      }
      if (writeResult < 0 && errno == EINTR)
      {
        continue;
      }
      localWriteError = writeResult < 0 ? errno : EIO;
      success = false;
      break;
    }
    downloadedBytes += readBytes;
  }

  if (success && expectedByteCount != nullptr && downloadedBytes != *expectedByteCount)
  {
    success = false;
    if (failure)
    {
      failure->snprintf<"remote file {} changed size while downloading expected={itoa} actual={itoa}"_ctv>(remotePath, *expectedByteCount, downloadedBytes);
    }
  }
  if (success && downloadedBytes != attributes.filesize)
  {
    success = false;
    if (failure)
    {
      failure->snprintf<"remote file {} changed size while downloading expected={itoa} actual={itoa}"_ctv>(remotePath, attributes.filesize, downloadedBytes);
    }
  }
  if (success && ::fsync(localFd) != 0)
  {
    localWriteError = errno;
    success = false;
  }

  const int closeResult = ::close(localFd);
  if (success && closeResult != 0)
  {
    localWriteError = errno;
    success = false;
  }
  (void)libssh2_sftp_close(handle);
  (void)libssh2_sftp_shutdown(sftp);

  if (success == false)
  {
    (void)::unlink(localPathText.c_str());
    if (failure && failure->size() == 0)
    {
      failure->snprintf<"failed to download remote file {} readResult={itoa} localWriteErr={itoa} sessionErr={itoa}"_ctv>(remotePath, int64_t(lastReadResult), int64_t(localWriteError), int64_t(libssh2_session_last_errno(session)));
    }
  }
  return success;
}

class ProdigyRemoteBootstrapPlan {
public:

  MachineCpuArchitecture architecture = MachineCpuArchitecture::unknown;
  ClusterMachineSSH ssh;
  Vault::SSHKeyPackage bootstrapSshKeyPackage;
  ProdigyACMEConfig acme;
  String remoteBootstrapSSHPrivateKeyPath;
  String remoteBootstrapSSHPublicKeyPath;
  String localBundlePath;
  ProdigyInstallRootPaths installPaths;
  String remoteStagePayloadPath;
  String remoteUnitPath;
  String remoteUnitTempPath;
  String controlSocketDirectory;
  String bootstrapSSHDirectory;
  String bootJSON;
  String remoteBootJSONPath;
  String mkdirCommand;
  String installCommand;
  String recoveryFreshGuestCommand;
  String stopCommand;
  String systemdUnit;
  String remoteTransportTLSJSONPath;
  String transportTLSJSON;
  uint64_t connectRetryBudgetMs = 0;
};

// The SSH settings a resource probe of clusterMachine uses; false (with the
// reason) when the machine lacks one.
static inline bool prodigyRemoteMachineResourceProbePlan(const ClusterMachine& clusterMachine, ProdigyRemoteBootstrapPlan& plan, String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }
  plan = {};

  String label = {};
  clusterMachine.renderIdentityLabel(label);

  String sshAddress;
  if (prodigyResolveClusterMachineSSHAddress(clusterMachine, sshAddress) == false)
  {
    if (failure)
    {
      failure->snprintf<"machine '{}' has no ssh address"_ctv>(label);
    }
    return false;
  }

  if (clusterMachine.ssh.user.size() == 0)
  {
    if (failure)
    {
      failure->snprintf<"machine '{}' has no ssh user"_ctv>(label);
    }
    return false;
  }

  if (clusterMachine.ssh.hostPublicKeyOpenSSH.size() == 0)
  {
    if (failure)
    {
      failure->snprintf<"machine '{}' has no ssh.hostPublicKeyOpenSSH"_ctv>(label);
    }
    return false;
  }

  if (clusterMachine.ssh.privateKeyPath.size() == 0)
  {
    if (failure)
    {
      failure->snprintf<"machine '{}' has no sshPrivateKeyPath"_ctv>(label);
    }
    return false;
  }

  plan.ssh.address = sshAddress;
  plan.ssh.port = clusterMachine.ssh.port > 0 ? clusterMachine.ssh.port : 22;
  plan.ssh.user = clusterMachine.ssh.user;
  plan.ssh.privateKeyPath = clusterMachine.ssh.privateKeyPath;
  plan.ssh.hostPublicKeyOpenSSH = clusterMachine.ssh.hostPublicKeyOpenSSH;
  return true;
}

// Blocks the calling thread for up to the 10 s SSH setup plus the 120 s
// command timeout. A Brain's Ring uses ProdigyRemoteSSHCommand instead.
static inline bool prodigyProbeRemoteMachineResources(const ClusterMachine& clusterMachine, ProdigyRemoteMachineResources& resources, String *failure = nullptr)
{
  resources = {};
  ProdigyRemoteBootstrapPlan plan = {};
  if (prodigyRemoteMachineResourceProbePlan(clusterMachine, plan, failure) == false)
  {
    return false;
  }

  LIBSSH2_SESSION *session = nullptr;
  int fd = -1;
  if (prodigyConnectBlockingSSHSession(
          plan.ssh.address,
          plan.ssh.port,
          plan.ssh.hostPublicKeyOpenSSH,
          plan.ssh.user,
          plan.ssh.privateKeyPath,
          session,
          fd,
          failure) == false)
  {
    return false;
  }

  String command;
  prodigyRenderRemoteMachineResourceProbeCommand(command);

  String output;
  bool success = prodigyRunBlockingSSHCommand(session, fd, command, &output, failure) && prodigyParseRemoteMachineResources(output, resources, failure);
  prodigyCloseBlockingSSHSession(session, fd);
  return success;
}


class ProdigyRemoteBootstrapClusterTransportTLSState {
public:

  String rootCertPem;
  String rootKeyPem;
  bytell_hash_map<String, uint128_t> uuidsByMachineKey;
};

static inline bytell_hash_map<uint64_t, ProdigyRemoteBootstrapClusterTransportTLSState> prodigyRemoteBootstrapClusterTransportTLSStateByKey;

static inline uint64_t prodigyMeasureLocalFileSize(const String& path)
{
  String pathText = {};
  pathText.assign(path);

  struct stat status = {};
  if (::stat(pathText.c_str(), &status) != 0 || status.st_size < 0)
  {
    return 0;
  }

  return uint64_t(status.st_size);
}

static inline void prodigyLogRemoteBootstrapStep(const char *stage, const char *step, const ProdigyRemoteBootstrapPlan& plan, const String *detail = nullptr)
{
  std::fprintf(stderr,
               "prodigy remote-bootstrap %s step=%s ssh=%.*s:%u user=%.*s installRoot=%.*s remoteBundle=%.*s remoteUnit=%.*s detail=%.*s\n",
               stage,
               step,
               int(plan.ssh.address.size()),
               reinterpret_cast<const char *>(plan.ssh.address.data()),
               unsigned(plan.ssh.port),
               int(plan.ssh.user.size()),
               reinterpret_cast<const char *>(plan.ssh.user.data()),
               int(plan.installPaths.installRoot.size()),
               reinterpret_cast<const char *>(plan.installPaths.installRoot.data()),
               int(plan.installPaths.bundleTempPath.size()),
               reinterpret_cast<const char *>(plan.installPaths.bundleTempPath.data()),
               int(plan.remoteUnitPath.size()),
               reinterpret_cast<const char *>(plan.remoteUnitPath.data()),
               (detail ? int(detail->size()) : 0),
               (detail ? reinterpret_cast<const char *>(detail->data()) : ""));
  std::fflush(stderr);
}

// DNS/ACME can be enabled after a remote Brain has been bootstrapped.  Keep the
// managed Certbot and hook installation in this bootstrap owner so that the
// later Mothership enablement path cannot accidentally select a host Certbot or
// a second installation layout.
static inline bool prodigyAppendManagedACMEToolsInstallCommand(
    const String& toolsDirectory,
    const ProdigyACMEConfig& acme,
    String& command,
    String *failure = nullptr)
{
  if (failure != nullptr)
  {
    failure->clear();
  }
  if (acme.configured() == false)
  {
    if (failure != nullptr)
    {
      failure->assign("managed ACME tools require configured ACME"_ctv);
    }
    return false;
  }
  if (toolsDirectory.size() == 0 || toolsDirectory[0] != '/')
  {
    if (failure != nullptr)
    {
      failure->assign("managed ACME tools require an absolute tools directory"_ctv);
    }
    return false;
  }

  String certbotWheelhousePath = {};
  certbotWheelhousePath.assign(toolsDirectory);
  if (certbotWheelhousePath[certbotWheelhousePath.size() - 1] != '/')
  {
    certbotWheelhousePath.append("/"_ctv);
  }
  certbotWheelhousePath.append(prodigyCertbotManagedWheelhouse);

  command.append("managedCertbotHealthy=0; if [ -x /opt/prodigy/certbot/bin/certbot ] && /opt/prodigy/certbot/bin/certbot --version | grep -Fx 'certbot 5.6.0' >/dev/null 2>&1; then managedCertbotHealthy=1; fi; if [ \"$managedCertbotHealthy\" != 1 ]; then venvProbe=/tmp/prodigy-certbot-venv-probe.$$; rm -rf \"$venvProbe\"; if ! command -v python3 >/dev/null 2>&1 || ! python3 -m venv \"$venvProbe\" >/dev/null 2>&1; then rm -rf \"$venvProbe\"; if command -v apt-get >/dev/null 2>&1; then export DEBIAN_FRONTEND=noninteractive; apt-get update && apt-get install -y --no-install-recommends python3 python3-venv ca-certificates; else echo 'missing python3 venv support on remote host' >&2; exit 1; fi; fi; rm -rf \"$venvProbe\"; test -r "_ctv);
  prodigyAppendShellSingleQuoted(command, certbotWheelhousePath);
  command.append("; rm -rf /opt/prodigy/certbot.5.6.0 /opt/prodigy/certbot.wheels /opt/prodigy/certbot.link.new; mkdir -p /opt/prodigy /opt/prodigy/certbot.wheels; python3 -m venv /opt/prodigy/certbot.5.6.0; tar --zstd -xf "_ctv);
  prodigyAppendShellSingleQuoted(command, certbotWheelhousePath);
  command.append(" -C /opt/prodigy/certbot.wheels; /opt/prodigy/certbot.5.6.0/bin/pip install --no-index --no-cache-dir --disable-pip-version-check --find-links /opt/prodigy/certbot.wheels 'certbot==5.6.0' >/dev/null; /opt/prodigy/certbot.5.6.0/bin/certbot --version | grep -Fx 'certbot 5.6.0' >/dev/null; rm -rf /opt/prodigy/certbot.wheels /opt/prodigy/certbot.prev; ln -s /opt/prodigy/certbot.5.6.0 /opt/prodigy/certbot.link.new; if [ -e /opt/prodigy/certbot ] || [ -L /opt/prodigy/certbot ]; then mv -T /opt/prodigy/certbot /opt/prodigy/certbot.prev; fi; if ! mv -T /opt/prodigy/certbot.link.new /opt/prodigy/certbot || ! /opt/prodigy/certbot/bin/certbot --version | grep -Fx 'certbot 5.6.0' >/dev/null; then rm -f /opt/prodigy/certbot; if [ -e /opt/prodigy/certbot.prev ] || [ -L /opt/prodigy/certbot.prev ]; then mv -T /opt/prodigy/certbot.prev /opt/prodigy/certbot; fi; exit 1; fi; rm -rf /opt/prodigy/certbot.prev; fi; mkdir -p /usr/lib/prodigy; for hook in acme-present-dns-01 acme-cleanup-dns-01 acme-import-lineage; do ln -sf "_ctv);
  prodigyAppendShellSingleQuoted(command, toolsDirectory);
  command.append("/$hook /usr/lib/prodigy/$hook; done"_ctv);
  return true;
}

static inline uint64_t prodigyRemoteBootstrapHashBytes(const uint8_t *bytes, uint64_t size)
{
  uint64_t hash = 1'469'598'103'934'665'603ULL;
  for (uint64_t index = 0; index < size; ++index)
  {
    hash ^= uint64_t(bytes[index]);
    hash *= 1'099'511'628'211ULL;
  }

  return hash;
}

static inline uint64_t prodigyRemoteBootstrapClusterKey(const ClusterTopology& topology)
{
  ClusterTopology normalized = topology;
  prodigyNormalizeClusterTopologyPeerAddresses(normalized);
  String serialized = {};
  BitseryEngine::serialize(serialized, normalized);
  return prodigyRemoteBootstrapHashBytes(serialized.data(), serialized.size());
}

static inline void prodigyRenderRemoteBootstrapMachineKey(const ClusterMachine& clusterMachine, String& key)
{
  key.clear();
  if (clusterMachine.uuid != 0)
  {
    key.assignItoh(clusterMachine.uuid);
    return;
  }

  if (clusterMachine.cloud.cloudID.size() > 0)
  {
    key.append("cloud:"_ctv);
    key.append(clusterMachine.cloud.cloudID);
    return;
  }

  key.append(clusterMachine.cloud.cloudID);
  key.append("|"_ctv);
  key.append(clusterMachine.ssh.address);
  key.append("|"_ctv);
  key.append(clusterMachine.cloud.schema);

  for (const ClusterMachineAddress& address : clusterMachine.addresses.privateAddresses)
  {
    key.append("|"_ctv);
    key.append(address.address);
  }

  for (const ClusterMachineAddress& address : clusterMachine.addresses.publicAddresses)
  {
    key.append("|"_ctv);
    key.append(address.address);
  }
}

static inline uint128_t prodigyResolveRemoteBootstrapMachineUUID(
    ProdigyRemoteBootstrapClusterTransportTLSState& clusterTLS,
    const ClusterMachine& clusterMachine)
{
  if (clusterMachine.uuid != 0)
  {
    return clusterMachine.uuid;
  }

  String key = {};
  prodigyRenderRemoteBootstrapMachineKey(clusterMachine, key);
  if (auto it = clusterTLS.uuidsByMachineKey.find(key); it != clusterTLS.uuidsByMachineKey.end())
  {
    return it->second;
  }

  uint128_t uuid = Random::generateNumberWithNBits<128, uint128_t>();
  clusterTLS.uuidsByMachineKey.insert_or_assign(key, uuid);
  return uuid;
}

static inline ProdigyRemoteBootstrapClusterTransportTLSState *prodigyResolveRemoteBootstrapClusterTLSState(uint128_t clusterUUID, const ClusterTopology& topology, String *failure = nullptr)
{
  if (ProdigyTransportTLSRuntime::configured() && ProdigyTransportTLSRuntime::canMintForCluster())
  {
    static ProdigyRemoteBootstrapClusterTransportTLSState runtimeState = {};
    const ProdigyTransportTLSBootstrap& bootstrap = ProdigyTransportTLSRuntime::state();
    runtimeState.rootCertPem = bootstrap.transport.clusterRootCertPem;
    runtimeState.rootKeyPem = bootstrap.transport.clusterRootKeyPem;
    return &runtimeState;
  }

  uint64_t clusterKey = (clusterUUID != 0)
                            ? uint64_t(clusterUUID ^ (clusterUUID >> 64))
                            : prodigyRemoteBootstrapClusterKey(topology);
  auto it = prodigyRemoteBootstrapClusterTransportTLSStateByKey.find(clusterKey);
  if (it == prodigyRemoteBootstrapClusterTransportTLSStateByKey.end())
  {
    ProdigyRemoteBootstrapClusterTransportTLSState state = {};
    it = prodigyRemoteBootstrapClusterTransportTLSStateByKey.insert_or_assign(clusterKey, state).first;
  }

  if (it->second.rootCertPem.size() == 0 || it->second.rootKeyPem.size() == 0)
  {
    if (prodigyGenerateTransportRootCertificateEd25519(it->second.rootCertPem, it->second.rootKeyPem, failure) == false)
    {
      return nullptr;
    }
  }

  if (failure)
  {
    failure->clear();
  }
  return &it->second;
}

static inline void prodigyCollectRemoteBootstrapNodeIPAddresses(const ClusterMachine& clusterMachine, Vector<String>& addresses)
{
  addresses.clear();

  Vector<ClusterMachinePeerAddress> candidates = {};
  prodigyCollectClusterMachinePeerAddresses(clusterMachine, candidates);
  for (const ClusterMachinePeerAddress& candidate : candidates)
  {
    Vault::appendUniqueIPLiteral(addresses, candidate.address);
  }

  Vault::appendUniqueIPLiteral(addresses, clusterMachine.ssh.address);
}

static inline bool prodigyBuildRemoteBootstrapTransportTLSState(
    const ClusterMachine& clusterMachine,
    const ClusterTopology& topology,
    ProdigyPersistentLocalBrainState& localState,
    ClusterTopology& bootTopology,
    String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }

  uint128_t ownerClusterUUID = localState.ownerClusterUUID;

  ProdigyRemoteBootstrapClusterTransportTLSState *clusterTLS = prodigyResolveRemoteBootstrapClusterTLSState(ownerClusterUUID, topology, failure);
  if (clusterTLS == nullptr)
  {
    return false;
  }

  bootTopology = topology;
  bool foundLocalMachine = false;
  for (const ClusterMachine& machine : bootTopology.machines)
  {
    if (machine.sameIdentityAs(clusterMachine))
    {
      foundLocalMachine = true;
      break;
    }
  }
  if (foundLocalMachine == false)
  {
    bootTopology.machines.push_back(clusterMachine);
  }

  for (ClusterMachine& machine : bootTopology.machines)
  {
    machine.uuid = prodigyResolveRemoteBootstrapMachineUUID(*clusterTLS, machine);
  }

  uint128_t localUUID = 0;
  for (const ClusterMachine& machine : bootTopology.machines)
  {
    if (machine.sameIdentityAs(clusterMachine))
    {
      localUUID = machine.uuid;
      break;
    }
  }

  if (localUUID == 0)
  {
    if (failure)
    {
      failure->assign("failed to resolve bootstrap uuid for machine"_ctv);
    }
    return false;
  }

  localState = {};
  localState.uuid = localUUID;
  localState.ownerClusterUUID = ownerClusterUUID;

  if (clusterTLS->rootCertPem.size() == 0 || clusterTLS->rootKeyPem.size() == 0)
  {
    if (clusterMachine.isBrain && clusterTopologyBrainCount(bootTopology) <= 1)
    {
      if (failure)
      {
        failure->clear();
      }
      return true;
    }

    if (failure)
    {
      failure->assign("transport tls issuer unavailable for multi-node bootstrap"_ctv);
    }
    return false;
  }

  Vector<String> ipAddresses;
  prodigyCollectRemoteBootstrapNodeIPAddresses(clusterMachine, ipAddresses);

  localState.transportTLS.generation = 1;
  localState.transportTLS.clusterRootCertPem = clusterTLS->rootCertPem;
  if (clusterMachine.isBrain)
  {
    localState.transportTLS.clusterRootKeyPem = clusterTLS->rootKeyPem;
  }

  if (prodigyGenerateTransportNodeCertificateEd25519(
          clusterTLS->rootCertPem,
          clusterTLS->rootKeyPem,
          localUUID,
          ipAddresses,
          localState.transportTLS.localCertPem,
          localState.transportTLS.localKeyPem,
          failure) == false)
  {
    return false;
  }

  return true;
}

// /containers must be on Btrfs. A host whose root is not Btrfs mounts one
// there itself; Prodigy never creates a loop image for it. An image an
// earlier release created is still mounted so its containers survive.
static inline void prodigyAppendRemoteContainerMountCommand(String& command, bool systemdUnit)
{
  // /var/lib/prodigy holds boot state, TLS keys, and credentials. install -d
  // also tightens a directory that an older release created world-readable.
  command.append("install -d -m 0700 /var/lib/prodigy; mkdir -p /containers; fs=$(stat -f -c "_ctv);
  command.append(systemdUnit ? "%%T" : "%T");
  command.append(" /containers 2>/dev/null || true); if [ \"$fs\" != btrfs ]; then img=/var/lib/prodigy/containers.btrfs.loop; if mountpoint -q /containers || [ ! -f \"$img\" ]; then echo '/containers must be on Btrfs' >&2; exit 1; fi; mount -o loop,nosuid,nodev \"$img\" /containers; fi"_ctv);
}

// Pin the selected executable across the protocol check and exec. Unknown
// older binaries must not receive a flag they might ignore and start serving.
static inline void prodigyAppendRemoteContainerRootCommand(String& command, const String& binary, const String& libraries)
{
  command.append("set -eu; "_ctv);
  prodigyAppendRemoteContainerMountCommand(command, false);
  command.append("; binary="_ctv);
  prodigyAppendShellSingleQuoted(command, binary);
  command.append("; libraries="_ctv);
  prodigyAppendShellSingleQuoted(command, libraries);
  command.append("; exec 9<\"$binary\"; LC_ALL=C grep -aFq '"_ctv);
  command.append(prodigyContainerStorageProtocol);
  command.append("' /proc/self/fd/9 || { echo 'installed Prodigy lacks container storage preparation' >&2; exit 1; }; receipt=$(LD_LIBRARY_PATH=\"$libraries\" /proc/self/fd/9 --container-storage prepare) || exit 1; [ \"$receipt\" = '"_ctv);
  command.append(prodigyContainerStorageProtocol);
  command.append("' ] || { echo 'container storage receipt missing' >&2; exit 1; }; exec 9<&-; mkdir -p "_ctv);
  command.append(ContainerStoreRoot::productionApp);
}

static inline void renderProdigySystemdUnit(const String& remoteBinaryPath, const String& remoteLibraryDirectory, const String& controlSocketDirectory, String& unit)
{
  String containerRootCommand = {};
  String installRoot = {};
  prodigyAppendRemoteContainerMountCommand(containerRootCommand, true);
  prodigyDirname(remoteBinaryPath, installRoot);
  unit.clear();
  unit.append("[Unit]\n"_ctv);
  unit.append("Description=Prodigy\n"_ctv);
  unit.append("After=network-online.target\n"_ctv);
  unit.append("Wants=network-online.target\n\n"_ctv);
  unit.append("[Service]\n"_ctv);
  unit.append("Type=simple\n"_ctv);
  unit.append("UMask=0077\n"_ctv);
  unit.append("Environment=LD_LIBRARY_PATH="_ctv);
  unit.append(remoteLibraryDirectory);
  unit.append("\n"_ctv);
  unit.append("Environment=PRODIGY_HOST_INGRESS_EBPF="_ctv);
  unit.append(installRoot);
#if NAMETAG_PRODIGY_DEV_FAKE_IPV4_ROUTE
  unit.append("/host.ingress.router.dev.ebpf.o\n"_ctv);
#else
  unit.append("/host.ingress.router.ebpf.o\n"_ctv);
#endif
  unit.append("Environment=PRODIGY_HOST_EGRESS_EBPF="_ctv);
  unit.append(installRoot);
  unit.append("/host.egress.router.ebpf.o\n"_ctv);
  String installRootRecoveryCommand = {};
  prodigyAppendInstallRootRecoveryCommand(installRoot, installRootRecoveryCommand);
  unit.append("ExecStartPre=/bin/sh -c "_ctv);
  prodigyAppendShellSingleQuoted(unit, installRootRecoveryCommand);
  unit.append("\n"_ctv);
  unit.append("ExecStartPre=/bin/sh -lc "_ctv);
  prodigyAppendShellSingleQuoted(unit, containerRootCommand);
  unit.append("\n"_ctv);
  unit.append("ExecStartPre=/usr/bin/install -d -m 0700 /var/lib/prodigy\n"_ctv);
  unit.append("ExecStartPre=/usr/bin/mkdir -p "_ctv);
  unit.append(controlSocketDirectory);
  unit.append(" "_ctv);
  unit.append(remoteLibraryDirectory);
  unit.append("\n"_ctv);
  unit.append("ExecStart="_ctv);
  unit.append(remoteBinaryPath);
  unit.append("\n"_ctv);
  unit.append("Restart=always\n"_ctv);
  unit.append("RestartSec=1\n\n"_ctv);
  unit.append("[Install]\n"_ctv);
  unit.append("WantedBy=multi-user.target\n"_ctv);
}

static inline void prodigyAppendRemoteControlSocketWaitCommand(String& command, const String& controlSocketPath, uint32_t timeoutSeconds = prodigyRemoteBootstrapControlSocketWaitSeconds)
{
  String pythonScript = {};
  String probeTimeoutMs = {};
  probeTimeoutMs.assignItoa(prodigyRemoteBootstrapControlSocketProbeTimeoutMs);
  String probeSleepMs = {};
  probeSleepMs.assignItoa(prodigyRemoteBootstrapControlSocketProbeSleepMs);
  pythonScript.append(
      "import socket,sys,time\n"
      "path=sys.argv[1]\n"
      "deadline=time.monotonic()+float(sys.argv[2])\n"
      "last='socket unavailable'\n"
      "probe_timeout_ms="_ctv);
  pythonScript.append(probeTimeoutMs);
  pythonScript.append(
      "\n"
      "probe_sleep_ms="_ctv);
  pythonScript.append(probeSleepMs);
  pythonScript.append(
      "\n"
      "while time.monotonic()<deadline:\n"
      "    sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)\n"
      "    sock.settimeout(probe_timeout_ms / 1000.0)\n"
      "    try:\n"
      "        sock.connect(path)\n"
      "    except OSError as exc:\n"
      "        last=str(exc)\n"
      "        sock.close()\n"
      "        time.sleep(probe_sleep_ms / 1000.0)\n"
      "        continue\n"
      "    sock.close()\n"
      "    raise SystemExit(0)\n"
      "sys.stderr.write('timed out waiting for prodigy control socket ' + path + ': ' + last + '\\n')\n"
      "raise SystemExit(1)\n"_ctv);

  command.append("python3 -c "_ctv);
  prodigyAppendShellSingleQuoted(command, pythonScript);
  command.append(" "_ctv);
  prodigyAppendShellSingleQuoted(command, controlSocketPath);
  command.append(" "_ctv);
  String timeoutText = {};
  timeoutText.assignItoa(timeoutSeconds);
  command.append(timeoutText);
}

static inline void prodigyAppendRemoteBootstrapSocketFailureDiagnostics(String& command)
{
  String diagnosticCommand = {};
  diagnosticCommand.append(
      "exec 1>&2; "
      "printf \"\\n%s\\n\" \"=== systemctl ===\"; systemctl status prodigy --no-pager -l || true; "
      "printf \"\\n%s\\n\" \"=== journalctl ===\"; journalctl -u prodigy -n 120 --no-pager || true; "
      "printf \"\\n%s\\n\" \"=== socket ===\"; ls -ld /run/prodigy /run/prodigy/control.sock || true; "
      "printf \"\\n%s\\n\" \"=== unix listeners ===\"; ss -xlpn | grep prodigy || true; "
      "printf \"\\n%s\\n\" \"=== tcp listeners ===\"; ss -ltnp | grep prodigy || true; "
      "printf \"\\n%s\\n\" \"=== ps ===\"; ps -ef | grep \"[p]rodigy\" || true"_ctv);

  command.append("timeout "_ctv);
  String timeoutSeconds = {};
  timeoutSeconds.assignItoa(prodigyRemoteBootstrapSocketDiagnosticsTimeoutSeconds);
  command.append(timeoutSeconds);
  command.append("s sh -lc "_ctv);
  prodigyAppendShellSingleQuoted(command, diagnosticCommand);
}

static inline bool prodigyResolveClusterMachineSSHAddress(const ClusterMachine& clusterMachine, String& sshAddress)
{
  sshAddress.assign(clusterMachine.ssh.address);
  if (sshAddress.size() == 0)
  {
    if (const ClusterMachineAddress *privateAddress = prodigyFirstClusterMachineAddress(clusterMachine.addresses.privateAddresses); privateAddress != nullptr)
    {
      sshAddress.assign(privateAddress->address);
    }
    else if (const ClusterMachineAddress *publicAddress = prodigyFirstClusterMachineAddress(clusterMachine.addresses.publicAddresses); publicAddress != nullptr)
    {
      sshAddress.assign(publicAddress->address);
    }
  }

  return sshAddress.size() > 0;
}

static inline bool prodigyResolveClusterMachineInternalSSHAddress(const ClusterMachine& clusterMachine, String& sshAddress)
{
  sshAddress.clear();

  // Once bootstrap is running from an already-live cluster machine, prefer the
  // target's private route so seed-to-peer bundle transfer stays on the
  // provider network instead of hairpinning over the public SSH endpoint.
  if (const ClusterMachineAddress *privateAddress = prodigyFirstClusterMachineAddress(clusterMachine.addresses.privateAddresses); privateAddress != nullptr)
  {
    sshAddress.assign(privateAddress->address);
    return true;
  }

  return prodigyResolveClusterMachineSSHAddress(clusterMachine, sshAddress);
}

static inline bool prodigyRemoteBootstrapShouldAwaitControlSocket(const ClusterMachine& clusterMachine, const ProdigyPersistentBootState& bootState)
{
  if (clusterMachine.isBrain == false)
  {
    return false;
  }

  // Only the bootstrap controller that starts without any peer brains
  // self-elects immediately and exposes the mothership Unix socket during the
  // install step. Followers and workers can be healthy without that socket.
  return bootState.bootstrapConfig.bootstrapPeers.empty();
}

// The identity, topology, and transport credentials are the portable part of
// remote bootstrap.  Keep them in one builder so a typed provider can install
// the exact same first-boot state without impersonating the SSH executor.
class ProdigyInitialTransportCredentialProjection {
public:
  ProdigyTransportCredentialAuthorityRoot authority;
  Vector<ProdigyTransportCredentialEnrollment> ledger;
  uint64_t committedAuthorityGeneration = 0;
};

// Fresh cluster creation owns one initial AEGIS cohort. Every machine hosts a
// Neuron identity, while Brain machines additionally receive a Brain identity.
// Keep that role expansion identical for test and remote provisioning paths.
static inline bool prodigyBuildInitialTransportCredentialProjection(
    uint128_t clusterUUID, const ClusterTopology& topology,
    ProdigyInitialTransportCredentialProjection& output, String *failure = nullptr)
{
  output = {};
  ProdigyInitialTransportCredentialProjection candidate;
  if (clusterUUID == 0 || topology.machines.empty() || topology.machines.size() > 2048)
  {
    if (failure) failure->assign("invalid initial transport cohort"_ctv);
    return false;
  }
  candidate.authority.authorityEpoch = 1;
  candidate.authority.keyEpoch = 1;
  candidate.authority.authorityGeneration = 1;
  candidate.committedAuthorityGeneration = 1;
  if (RAND_priv_bytes(candidate.authority.root, sizeof(candidate.authority.root)) != 1 ||
      !candidate.authority.valid())
  {
    if (failure) failure->assign("initial transport root randomness unavailable"_ctv);
    return false;
  }
  for (const auto& machine : topology.machines)
  {
    if (machine.uuid == 0 || std::any_of(candidate.ledger.begin(), candidate.ledger.end(),
        [&](const auto& prior) { return prior.nodeUUID == machine.uuid; }))
    {
      if (failure) failure->assign("initial transport cohort has ambiguous machine identity"_ctv);
      return false;
    }
    for (auto role : {ProdigyTransportCredentialNodeRole::brain, ProdigyTransportCredentialNodeRole::neuron})
    {
      if (role == ProdigyTransportCredentialNodeRole::brain && !machine.isBrain) continue;
      ProdigyTransportCredentialEnrollment enrollment;
      if (RAND_priv_bytes(reinterpret_cast<unsigned char *>(&enrollment.operationUUID), sizeof(enrollment.operationUUID)) != 1 ||
          enrollment.operationUUID == 0 || std::any_of(candidate.ledger.begin(), candidate.ledger.end(),
              [&](const auto& prior) { return prior.operationUUID == enrollment.operationUUID; }))
      {
        if (failure) failure->assign("initial transport enrollment randomness unavailable"_ctv);
        return false;
      }
      enrollment.nodeUUID = machine.uuid;
      enrollment.clusterUUID = clusterUUID;
      enrollment.authorityEpoch = 1;
      enrollment.keyEpoch = 1;
      enrollment.authorityGeneration = 1;
      enrollment.role = role;
      enrollment.state = ProdigyTransportCredentialEnrollmentState::active;
      candidate.ledger.push_back(enrollment);
    }
  }
  if (std::none_of(candidate.ledger.begin(), candidate.ledger.end(),
      [](const auto& member) { return member.role == ProdigyTransportCredentialNodeRole::brain; }))
  {
    if (failure) failure->assign("initial transport cohort requires a Brain"_ctv);
    return false;
  }
  output = std::move(candidate);
  if (failure) failure->clear();
  return true;
}

static inline bool prodigyBuildRemoteBootstrapBootMaterial(
    const ClusterMachine& clusterMachine,
    const AddMachines& request,
    const ClusterTopology& topology,
    const ProdigyRuntimeEnvironmentConfig& runtimeEnvironment,
    String& bootJSON,
    String& transportTLSJSON,
    String *failure = nullptr,
    const ProdigyInitialTransportCredentialProjection *transportProjection = nullptr)
{
  bootJSON.clear();
  transportTLSJSON.clear();
  if (request.controlSocketPath.empty() || request.clusterUUID == 0)
  {
    if (failure) failure->assign("addMachines controlSocketPath and clusterUUID required for bootstrap material"_ctv);
    return false;
  }

  ProdigyPersistentLocalBrainState localState = {};
  localState.ownerClusterUUID = request.clusterUUID;
  ClusterTopology bootTopology = {};
  if (prodigyBuildRemoteBootstrapTransportTLSState(clusterMachine, topology, localState, bootTopology, failure) == false)
  {
    return false;
  }
  if (transportProjection != nullptr &&
      !prodigyBuildLocalTransportCredentialState(transportProjection->authority, transportProjection->ledger,
          localState.uuid, clusterMachine.isBrain ? ProdigyTransportCredentialNodeRole::brain :
              ProdigyTransportCredentialNodeRole::neuron, localState, transportProjection->committedAuthorityGeneration))
  {
    if (failure) failure->assign("invalid initial transport credential projection"_ctv);
    return false;
  }

  ProdigyPersistentBootState bootState = {};
  prodigyRenderClusterTopologyBootstrapPeers(clusterMachine, bootTopology, bootState.bootstrapConfig.bootstrapPeers);
  bootState.bootstrapConfig.nodeRole = clusterMachine.isBrain ? ProdigyBootstrapNodeRole::brain : ProdigyBootstrapNodeRole::neuron;
  bootState.bootstrapConfig.controlSocketPath = request.controlSocketPath;
  bootState.bootstrapSshUser = request.bootstrapSshUser;
  bootState.bootstrapSshKeyPackage = request.bootstrapSshKeyPackage;
  bootState.bootstrapSshHostKeyPackage = request.bootstrapSshHostKeyPackage;
  bootState.bootstrapSshPrivateKeyPath = request.bootstrapSshPrivateKeyPath;
  ProdigyRuntimeEnvironmentConfig effectiveRuntimeEnvironment = runtimeEnvironment;
  // Bootstrap files can reach a machine before its configured control path is
  // live. Keep provider credentials and refresh commands out of this durable,
  // provider-delivered material; configure supplies them after authentication.
  effectiveRuntimeEnvironment.providerCredentialMaterial.reset();
  effectiveRuntimeEnvironment.aws.bootstrapCredentialRefreshCommand.reset();
  effectiveRuntimeEnvironment.aws.bootstrapCredentialRefreshFailureHint.reset();
  effectiveRuntimeEnvironment.gcp.bootstrapAccessTokenRefreshCommand.reset();
  effectiveRuntimeEnvironment.gcp.bootstrapAccessTokenRefreshFailureHint.reset();
  effectiveRuntimeEnvironment.azure.bootstrapAccessTokenRefreshCommand.reset();
  effectiveRuntimeEnvironment.azure.bootstrapAccessTokenRefreshFailureHint.reset();
  prodigyApplyInternalRuntimeEnvironmentDefaults(effectiveRuntimeEnvironment);
  prodigyOwnRuntimeEnvironmentConfig(effectiveRuntimeEnvironment, bootState.runtimeEnvironment);
  bootState.initialTopology = std::move(bootTopology);
  renderProdigyPersistentBootStateJSON(bootState, bootJSON);
  renderProdigyPersistentLocalBrainStateJSON(localState, transportTLSJSON);
  if (failure) failure->clear();
  return true;
}

// Remote install paths become shell arguments and staged archive members that
// are extracted onto the remote root. Operators may choose them, but each
// must be absolute and canonical: no empty, "." or ".." components, no
// trailing slash, and no NUL byte.
static inline bool prodigyRemoteBootstrapAbsolutePathCanonical(const String& path)
{
  if (path.size() < 2 || path[0] != '/' || path[path.size() - 1] == '/')
  {
    return false;
  }

  uint64_t componentStart = 1;
  for (uint64_t index = 1; index <= path.size(); ++index)
  {
    if (index < path.size() && path[index] != '/')
    {
      if (path[index] == '\0')
      {
        return false;
      }
      continue;
    }

    const uint64_t componentSize = index - componentStart;
    if (componentSize == 0 ||
        (componentSize == 1 && path[componentStart] == '.') ||
        (componentSize == 2 && path[componentStart] == '.' && path[componentStart + 1] == '.'))
    {
      return false;
    }
    componentStart = index + 1;
  }

  return true;
}

// The running Prodigy on a machine is identified by its systemd unit's
// InvocationID, which changes on every start of the unit.
static constexpr auto prodigyRemoteBootstrapInstanceQuery = "systemctl show -p InvocationID --value prodigy"_ctv;

// Reads the last "prodigy-instance=<id>" line an install printed. An id is
// 1..64 characters of [0-9A-Za-z-].
static inline bool prodigyParseRemoteBootstrapInstance(const String& output, String& instance)
{
  instance.clear();
  static constexpr auto marker = "prodigy-instance="_ctv;
  uint64_t found = UINT64_MAX;
  for (uint64_t index = 0; index + marker.size() <= output.size(); ++index)
  {
    if ((index == 0 || output[index - 1] == '\n') && memcmp(output.data() + index, marker.data(), marker.size()) == 0) found = index;
  }
  if (found == UINT64_MAX) return false;
  uint64_t end = found + marker.size();
  while (end < output.size() && output[end] != '\n' && output[end] != '\r') end += 1;
  const uint64_t length = end - found - marker.size();
  if (length == 0 || length > 64) return false;
  for (uint64_t index = found + marker.size(); index < end; ++index)
  {
    const char c = output[index];
    if (!std::isalnum(static_cast<unsigned char>(c)) && c != '-') return false;
  }
  instance.assign(output.data() + found + marker.size(), length);
  return true;
}

// Runs stop only while query still prints instance, so a stop decided for
// one Prodigy is a no-op on a Prodigy started after the decision.
static inline void prodigyBuildInstanceConditionalStopCommand(const String& query, const String& instance,
                                                              const String& stop, String& command)
{
  command.assign("if [ \"$("_ctv);
  command.append(query);
  command.append(")\" = "_ctv);
  prodigyAppendShellSingleQuoted(command, instance);
  command.append(" ]; then "_ctv);
  command.append(stop);
  command.append("; else echo 'prodigy instance changed; stop skipped'; fi"_ctv);
}

// The Prodigy instance each machine's last successful bootstrap from this
// process started, by machine key. A stop takes it to limit itself to that
// instance.
class ProdigyRemoteBootstrapInstances {
  static bytell_hash_map<String, String>& started(void)
  {
    static bytell_hash_map<String, String> instances;
    return instances;
  }

public:

  static void record(const String& machineKey, const String& instance)
  {
    if (machineKey.size() == 0) return;
    started().insert_or_assign(machineKey, instance);
  }

  static bool take(const String& machineKey, String& instance)
  {
    auto it = started().find(machineKey);
    if (it == started().end()) return false;
    instance = it->second;
    started().erase(it);
    return true;
  }
};

static inline bool prodigyBuildRemoteBootstrapPlan(const ClusterMachine& clusterMachine, const AddMachines& request, const ClusterTopology& topology, const ProdigyRuntimeEnvironmentConfig& runtimeEnvironment, ProdigyRemoteBootstrapPlan& plan, String *failure = nullptr,
    const ProdigyInitialTransportCredentialProjection *transportProjection = nullptr)
{
  plan = {};
  if (failure)
  {
    failure->clear();
  }
  String label = {};
  clusterMachine.renderIdentityLabel(label);

  if (request.controlSocketPath.size() == 0)
  {
    if (failure)
    {
      failure->assign("addMachines controlSocketPath required"_ctv);
    }
    return false;
  }

  if (request.clusterUUID == 0)
  {
    if (failure)
    {
      failure->assign("addMachines clusterUUID required"_ctv);
    }
    return false;
  }

  if (prodigyMachineCpuArchitectureSupportedTarget(request.architecture) == false)
  {
    if (failure)
    {
      failure->assign("addMachines architecture required"_ctv);
    }
    return false;
  }

  if (request.remoteProdigyPath.size() == 0)
  {
    if (failure)
    {
      failure->assign("addMachines remoteProdigyPath required"_ctv);
    }
    return false;
  }

  if (prodigyRemoteBootstrapAbsolutePathCanonical(request.remoteProdigyPath) == false)
  {
    if (failure)
    {
      failure->snprintf<"addMachines remoteProdigyPath must be a canonical absolute path: {}"_ctv>(request.remoteProdigyPath);
    }
    return false;
  }

  if ((request.bootstrapSshPrivateKeyPath.size() > 0 || prodigyBootstrapSSHKeyPackageConfigured(request.bootstrapSshKeyPackage)) &&
      prodigyRemoteBootstrapAbsolutePathCanonical(request.bootstrapSshPrivateKeyPath) == false)
  {
    if (failure)
    {
      failure->snprintf<"addMachines bootstrapSshPrivateKeyPath must be a canonical absolute path: {}"_ctv>(request.bootstrapSshPrivateKeyPath);
    }
    return false;
  }

  if (prodigyResolveClusterMachineSSHAddress(clusterMachine, plan.ssh.address) == false)
  {
    if (failure)
    {
      failure->snprintf<"machine '{}' has no ssh address"_ctv>(label);
    }
    return false;
  }

  if (clusterMachine.ssh.user.size() == 0)
  {
    if (failure)
    {
      failure->snprintf<"machine '{}' has no ssh user"_ctv>(label);
    }
    return false;
  }

  if (clusterMachine.ssh.hostPublicKeyOpenSSH.size() == 0)
  {
    if (failure)
    {
      failure->snprintf<"machine '{}' has no ssh.hostPublicKeyOpenSSH"_ctv>(label);
    }
    return false;
  }

  if (clusterMachine.ssh.privateKeyPath.size() == 0 && prodigyBootstrapSSHKeyPackageConfigured(request.bootstrapSshKeyPackage) == false)
  {
    if (failure)
    {
      failure->snprintf<"machine '{}' has no sshPrivateKeyPath"_ctv>(label);
    }
    return false;
  }

  plan.architecture = request.architecture;
  plan.ssh.port = clusterMachine.ssh.port > 0 ? clusterMachine.ssh.port : 22;
  plan.ssh.user = clusterMachine.ssh.user;
  plan.ssh.privateKeyPath = clusterMachine.ssh.privateKeyPath;
  plan.ssh.hostPublicKeyOpenSSH = clusterMachine.ssh.hostPublicKeyOpenSSH;
  plan.bootstrapSshKeyPackage = request.bootstrapSshKeyPackage;
  plan.acme = request.acme;
  String localExecutablePath = {};
  (void)prodigyResolveCurrentExecutablePath(localExecutablePath);
  if (prodigyResolvePreferredBootstrapBundleArtifact(localExecutablePath, plan.architecture, request.remoteProdigyPath, plan.localBundlePath, failure) == false)
  {
    return false;
  }

  if (failure != nullptr)
  {
    failure->clear();
  }
  plan.remoteUnitPath.assign("/etc/systemd/system/prodigy.service"_ctv);
  plan.connectRetryBudgetMs = uint64_t(clusterMachine.source == ClusterMachineSource::created ? Time::minsToMs(10) : Time::minsToMs(2));

  if (prodigyBuildRemoteBootstrapBootMaterial(clusterMachine, request, topology, runtimeEnvironment,
                                               plan.bootJSON, plan.transportTLSJSON, failure, transportProjection) == false)
  {
    return false;
  }

  ProdigyPersistentBootState bootState = {};
  if (parseProdigyPersistentBootStateJSON(plan.bootJSON, bootState, failure) == false)
  {
    return false;
  }

  prodigyBuildInstallRootPaths(request.remoteProdigyPath, plan.installPaths);

  String remoteRootParent = {};
  prodigyDirname(request.remoteProdigyPath, remoteRootParent);

  plan.remoteUnitTempPath.assign(remoteRootParent);
  if (plan.remoteUnitTempPath.size() > 0 && plan.remoteUnitTempPath[plan.remoteUnitTempPath.size() - 1] != '/')
  {
    plan.remoteUnitTempPath.append("/"_ctv);
  }
  plan.remoteUnitTempPath.append("prodigy.service.tmp"_ctv);
  plan.remoteStagePayloadPath.assign("/tmp/prodigy.remote-bootstrap.payload.tar"_ctv);
  plan.remoteBootJSONPath.assign("/var/lib/prodigy/boot.json"_ctv);
  plan.remoteTransportTLSJSONPath.assign("/var/lib/prodigy/transport.tls.json"_ctv);

  plan.installPaths.bundleTempPath.assign(remoteRootParent);
  if (plan.installPaths.bundleTempPath.size() > 0 && plan.installPaths.bundleTempPath[plan.installPaths.bundleTempPath.size() - 1] != '/')
  {
    plan.installPaths.bundleTempPath.append("/"_ctv);
  }
  plan.installPaths.bundleTempPath.append("prodigy.bundle.tar.zst"_ctv);
  plan.installPaths.bundleTempPath.append(".tmp"_ctv);

  if (prodigyBootstrapSSHKeyPackageConfigured(request.bootstrapSshKeyPackage))
  {
    plan.remoteBootstrapSSHPrivateKeyPath.assign(request.bootstrapSshPrivateKeyPath);
    plan.remoteBootstrapSSHPublicKeyPath.snprintf<"{}.pub"_ctv>(request.bootstrapSshPrivateKeyPath);
    prodigyDirname(plan.remoteBootstrapSSHPrivateKeyPath, plan.bootstrapSSHDirectory);
    if (plan.bootstrapSSHDirectory.size() == 0)
    {
      if (failure)
      {
        failure->assign("bootstrapSshPrivateKeyPath must include a directory"_ctv);
      }
      return false;
    }
  }

  prodigyDirname(request.controlSocketPath, plan.controlSocketDirectory);
  renderProdigySystemdUnit(plan.installPaths.binaryPath, plan.installPaths.libraryDirectory, plan.controlSocketDirectory, plan.systemdUnit);

  plan.mkdirCommand.assign("mkdir -p "_ctv);
  prodigyAppendShellSingleQuoted(plan.mkdirCommand, remoteRootParent);
  plan.mkdirCommand.append(" /containers"_ctv);
  if (plan.controlSocketDirectory.size() > 0)
  {
    plan.mkdirCommand.append(" "_ctv);
    prodigyAppendShellSingleQuoted(plan.mkdirCommand, plan.controlSocketDirectory);
  }
  if (plan.bootstrapSSHDirectory.size() > 0)
  {
    plan.mkdirCommand.append(" "_ctv);
    prodigyAppendShellSingleQuoted(plan.mkdirCommand, plan.bootstrapSSHDirectory);
    plan.mkdirCommand.append(" && chmod 700 "_ctv);
    prodigyAppendShellSingleQuoted(plan.mkdirCommand, plan.bootstrapSSHDirectory);
  }
  plan.mkdirCommand.append(" && install -d -m 0700 /var/lib/prodigy"_ctv);
  plan.mkdirCommand.append(
      " || { rc=$?; (id || true) >&2; (pwd || true) >&2; (ls -ld / /root /var/lib /run || true) >&2; exit $rc; }"_ctv);

  String tempBundlePath = {};
  prodigyResolveInstalledBundlePathForRoot(plan.installPaths.installRootTemp, tempBundlePath);
  String tempBundleSHA256Path = {};
  prodigyResolveBundleSHA256Path(tempBundlePath, tempBundleSHA256Path);

  plan.installCommand.assign("set -eu; systemctl stop prodigy || true; if ! command -v zstd >/dev/null 2>&1 || ! command -v btrfs >/dev/null 2>&1 || ! command -v mkfs.btrfs >/dev/null 2>&1 || ! command -v modprobe >/dev/null 2>&1; then if command -v apt-get >/dev/null 2>&1; then export DEBIAN_FRONTEND=noninteractive; apt-get update && apt-get install -y --no-install-recommends zstd btrfs-progs kmod; elif command -v pacman >/dev/null 2>&1; then pacman -Syu --noconfirm --needed zstd btrfs-progs kmod; else echo 'missing zstd, btrfs-progs, or kmod on remote host' >&2; exit 1; fi; fi; "_ctv);
  plan.installCommand.append(plan.mkdirCommand);
  // Staged parents such as /root, /var, and /var/lib already exist remotely;
  // their archived modes must never rewrite the host's directory modes.
  plan.installCommand.append("; tar --no-same-owner --same-permissions --no-overwrite-dir -xf "_ctv);
  prodigyAppendShellSingleQuoted(plan.installCommand, plan.remoteStagePayloadPath);
  plan.installCommand.append(" -C /; sync -f "_ctv);
  prodigyAppendShellSingleQuoted(plan.installCommand, remoteRootParent);
  plan.installCommand.append("; sync -f /var/lib/prodigy"_ctv);
  if (plan.bootstrapSSHDirectory.size() > 0)
  {
    plan.installCommand.append("; sync -f "_ctv);
    prodigyAppendShellSingleQuoted(plan.installCommand, plan.bootstrapSSHDirectory);
  }
  plan.installCommand.append("; rm -f "_ctv);
  prodigyAppendShellSingleQuoted(plan.installCommand, plan.remoteStagePayloadPath);
  plan.installCommand.append("; rm -rf "_ctv);
  prodigyAppendShellSingleQuoted(plan.installCommand, plan.installPaths.installRootTemp);
  plan.installCommand.append(" "_ctv);
  prodigyAppendShellSingleQuoted(plan.installCommand, plan.installPaths.installRootPrevious);
  plan.installCommand.append("; mkdir -p "_ctv);
  prodigyAppendShellSingleQuoted(plan.installCommand, plan.installPaths.installRootTemp);
  plan.installCommand.append("; tar --zstd -xf "_ctv);
  prodigyAppendShellSingleQuoted(plan.installCommand, plan.installPaths.bundleTempPath);
  plan.installCommand.append(" -C "_ctv);
  prodigyAppendShellSingleQuoted(plan.installCommand, plan.installPaths.installRootTemp);
  plan.installCommand.append("; install -m 0644 "_ctv);
  prodigyAppendShellSingleQuoted(plan.installCommand, plan.installPaths.bundleTempPath);
  plan.installCommand.append(" "_ctv);
  prodigyAppendShellSingleQuoted(plan.installCommand, tempBundlePath);
  plan.installCommand.append("; install -m 0644 "_ctv);
  prodigyAppendShellSingleQuoted(plan.installCommand, plan.installPaths.bundleSHA256TempPath);
  plan.installCommand.append(" "_ctv);
  prodigyAppendShellSingleQuoted(plan.installCommand, tempBundleSHA256Path);
  // Tar extraction can leave zero-length files after a crash unless the staged
  // filesystem is flushed before its directory is published.
  plan.installCommand.append("; sync -f "_ctv);
  prodigyAppendShellSingleQuoted(plan.installCommand, plan.installPaths.installRootTemp);
  // Verify the candidate and the backing before publishing either the new
  // unit or the install root. The live binary may predate this preflight.
  ProdigyInstallRootPaths candidate = {};
  prodigyBuildInstallRootPaths(plan.installPaths.installRootTemp, candidate);
  plan.installCommand.append("; "_ctv);
  prodigyAppendRemoteContainerRootCommand(plan.installCommand, candidate.binaryPath, candidate.libraryDirectory);
  plan.installCommand.append("; mv "_ctv);
  prodigyAppendShellSingleQuoted(plan.installCommand, plan.remoteUnitTempPath);
  plan.installCommand.append(" "_ctv);
  prodigyAppendShellSingleQuoted(plan.installCommand, plan.remoteUnitPath);
  plan.installCommand.append("; if [ -e "_ctv);
  prodigyAppendShellSingleQuoted(plan.installCommand, plan.installPaths.installRoot);
  plan.installCommand.append(" ]; then mv "_ctv);
  prodigyAppendShellSingleQuoted(plan.installCommand, plan.installPaths.installRoot);
  plan.installCommand.append(" "_ctv);
  prodigyAppendShellSingleQuoted(plan.installCommand, plan.installPaths.installRootPrevious);
  plan.installCommand.append("; fi; mv "_ctv);
  prodigyAppendShellSingleQuoted(plan.installCommand, plan.installPaths.installRootTemp);
  plan.installCommand.append(" "_ctv);
  prodigyAppendShellSingleQuoted(plan.installCommand, plan.installPaths.installRoot);
  plan.installCommand.append("; sync -f "_ctv);
  prodigyAppendShellSingleQuoted(plan.installCommand, remoteRootParent);
  if (plan.acme.configured())
  {
    plan.installCommand.append("; "_ctv);
    if (prodigyAppendManagedACMEToolsInstallCommand(plan.installPaths.toolsDirectory, plan.acme, plan.installCommand, failure) == false)
    {
      return false;
    }
  }
  else
  {
    plan.installCommand.append("; mkdir -p /usr/lib/prodigy; for hook in acme-present-dns-01 acme-cleanup-dns-01 acme-import-lineage; do ln -sf "_ctv);
    prodigyAppendShellSingleQuoted(plan.installCommand, plan.installPaths.toolsDirectory);
    plan.installCommand.append("/$hook /usr/lib/prodigy/$hook; done"_ctv);
  }
  plan.installCommand.append("; "_ctv);
  plan.installCommand.append("LD_LIBRARY_PATH="_ctv);
  prodigyAppendShellSingleQuoted(plan.installCommand, plan.installPaths.libraryDirectory);
  plan.installCommand.append(" "_ctv);
  prodigyAppendShellSingleQuoted(plan.installCommand, plan.installPaths.binaryPath);
  plan.installCommand.append(" --persist-only --reset-brain-snapshot --boot-json-path="_ctv);
  prodigyAppendShellSingleQuoted(plan.installCommand, plan.remoteBootJSONPath);
  plan.installCommand.append(" --transport-tls-json-path="_ctv);
  prodigyAppendShellSingleQuoted(plan.installCommand, plan.remoteTransportTLSJSONPath);
  plan.installCommand.append(" && rm -f "_ctv);
  prodigyAppendShellSingleQuoted(plan.installCommand, plan.remoteBootJSONPath);
  plan.installCommand.append(" "_ctv);
  prodigyAppendShellSingleQuoted(plan.installCommand, plan.remoteTransportTLSJSONPath);
  plan.installCommand.append(" && if command -v ufw >/dev/null 2>&1 && ufw status | grep -F 'Status: active' >/dev/null 2>&1; then ufw allow 312/tcp >/dev/null 2>&1 || true; ufw allow 313/tcp >/dev/null 2>&1 || true; ufw default allow routed >/dev/null; fi && systemctl daemon-reload && systemctl enable prodigy"_ctv);
  // Credentials, boot state, hook links, and the enabled unit can reside on
  // different filesystems. A failed durability barrier must prevent launch.
  plan.installCommand.append(" && sync -f /var/lib/prodigy && sync -f /etc/systemd/system && sync -f /usr/lib/prodigy"_ctv);
  if (plan.bootstrapSSHDirectory.size() > 0)
  {
    plan.installCommand.append(" && sync -f "_ctv);
    prodigyAppendShellSingleQuoted(plan.installCommand, plan.bootstrapSSHDirectory);
  }
  if (plan.acme.configured())
  {
    plan.installCommand.append(" && sync -f /opt/prodigy"_ctv);
  }
  plan.installCommand.append(" && systemctl restart prodigy"_ctv);
  if (prodigyRemoteBootstrapShouldAwaitControlSocket(clusterMachine, bootState))
  {
    plan.installCommand.append(" && "_ctv);
    prodigyAppendRemoteControlSocketWaitCommand(plan.installCommand, request.controlSocketPath);
    plan.installCommand.append(" || { "_ctv);
    prodigyAppendRemoteBootstrapSocketFailureDiagnostics(plan.installCommand);
    plan.installCommand.append("; exit 1; }"_ctv);
  }
  plan.installCommand.append(" && rm -rf "_ctv);
  prodigyAppendShellSingleQuoted(plan.installCommand, plan.installPaths.installRootPrevious);

  // Report which Prodigy this install started, so a later stop can be
  // limited to it (prodigyBuildInstanceConditionalStopCommand).
  plan.installCommand.append(" && printf 'prodigy-instance=%s\\n' \"$("_ctv);
  plan.installCommand.append(prodigyRemoteBootstrapInstanceQuery);
  plan.installCommand.append(")\""_ctv);

  plan.stopCommand.assign("systemctl stop prodigy || true"_ctv);
  return true;
}

class ProdigyPreparedRemoteBootstrapPlan {
public:

  ClusterMachine clusterMachine = {};
  ProdigyRemoteBootstrapPlan plan = {};
  // Where a successful install records the instance it started
  // (ProdigyRemoteBootstrapInstances); empty records nothing.
  String instanceKey = {};
  String bundleSHA256 = {};
  String bundleSHA256Content = {};
  uint64_t bundleBytes = 0;
  String localStagePayloadDirectoryPath = {};
  String localStagePayloadPath = {};
  uint64_t stagePayloadBytes = 0;
};

class ProdigyRemoteBootstrapBundleApprovalCache {
public:

  String localBundlePath = {};
  String bundleSHA256 = {};
  String bundleSHA256Content = {};
  uint64_t bundleBytes = 0;
};

static inline bool prodigyEnsureLocalDirectoryPath(const String& path, mode_t permissions, String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }

  if (path.size() == 0 || path.equal("."_ctv))
  {
    return true;
  }

  String pathText = {};
  pathText.assign(path);

  // Staged trees are archived with their modes, so missing parents get an
  // explicit public 0755 rather than whatever the process umask produces.
  for (uint64_t index = 1; index < path.size(); ++index)
  {
    if (path[index] != '/')
    {
      continue;
    }

    String component = {};
    component.assign(path.substr(0, index, Copy::yes));
    if (::mkdir(component.c_str(), 0755) == 0)
    {
      if (::chmod(component.c_str(), 0755) != 0)
      {
        if (failure)
        {
          failure->snprintf<"failed to chmod local directory {} errno={itoa}"_ctv>(component, uint64_t(errno));
        }
        return false;
      }
    }
    else if (errno != EEXIST)
    {
      if (failure)
      {
        failure->snprintf<"failed to create local directory {} errno={itoa}"_ctv>(component, uint64_t(errno));
      }
      return false;
    }
  }

  if (::mkdir(pathText.c_str(), permissions) != 0 && errno != EEXIST)
  {
    if (failure)
    {
      failure->snprintf<"failed to create local directory {} errno={itoa}"_ctv>(path, uint64_t(errno));
    }
    return false;
  }

  struct stat directoryStatus = {};
  if (::stat(pathText.c_str(), &directoryStatus) != 0 || S_ISDIR(directoryStatus.st_mode) == false)
  {
    if (failure)
    {
      failure->snprintf<"local directory path is not a directory {}"_ctv>(path);
    }
    return false;
  }

  if (::chmod(pathText.c_str(), permissions) != 0)
  {
    if (failure)
    {
      failure->snprintf<"failed to chmod local directory {} errno={itoa}"_ctv>(path, uint64_t(errno));
    }
    return false;
  }

  return true;
}

// Writes staged secrets and unit files. The content lands in an owner-only
// temporary file that is never reached through a symlink, is synced, and then
// atomically replaces the destination, so a pre-planted symlink at the
// destination is replaced rather than followed and readers never observe a
// partial file.
static inline bool prodigyWriteLocalFile(const String& path, const uint8_t *bytes, uint64_t size, mode_t permissions, String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }

  String parent = {};
  prodigyDirname(path, parent);
  String parentText = {};
  if (parent.size() > 0)
  {
    parentText.assign(parent);
  }
  else
  {
    parentText.assign("."_ctv);
  }
  struct stat parentStatus = {};
  if (::stat(parentText.c_str(), &parentStatus) != 0)
  {
    // Only create a missing parent; an existing directory keeps the mode its
    // owner chose (for example a 0700 SSH directory).
    if (prodigyEnsureLocalDirectoryPath(parent, 0755, failure) == false)
    {
      return false;
    }
  }
  else if (S_ISDIR(parentStatus.st_mode) == false)
  {
    if (failure)
    {
      failure->snprintf<"local file parent is not a directory {}"_ctv>(parent);
    }
    return false;
  }

  std::string temporary(reinterpret_cast<const char *>(path.data()), size_t(path.size()));
  temporary.append(".tmp.XXXXXX");
  int fd = ::mkostemp(temporary.data(), O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0)
  {
    if (failure)
    {
      failure->snprintf<"failed to open local file {} errno={itoa}"_ctv>(path, uint64_t(errno));
    }
    return false;
  }

  auto reject = [&](const char *operation, int error) -> bool {
    if (fd >= 0)
    {
      ::close(fd);
    }
    ::unlink(temporary.c_str());
    if (failure)
    {
      failure->snprintf<"failed to {} local file {} errno={itoa}"_ctv>(String(operation), path, uint64_t(error));
    }
    return false;
  };

  uint64_t offset = 0;
  while (offset < size)
  {
    ssize_t result = ::write(fd, bytes + offset, size_t(size - offset));
    if (result < 0 && errno == EINTR)
    {
      continue;
    }
    if (result <= 0)
    {
      return reject("write", result < 0 ? errno : EIO);
    }

    offset += uint64_t(result);
  }

  if (::fchmod(fd, permissions) != 0)
  {
    return reject("chmod", errno);
  }

  if (::fsync(fd) != 0)
  {
    return reject("sync", errno);
  }

  if (::close(fd) != 0)
  {
    const int error = errno;
    fd = -1;
    return reject("close", error);
  }
  fd = -1;

  String pathText = {};
  pathText.assign(path);
  if (::rename(temporary.c_str(), pathText.c_str()) != 0)
  {
    return reject("replace", errno);
  }

  int parentFD = ::open(parentText.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (parentFD < 0 || ::fsync(parentFD) != 0)
  {
    const int error = errno;
    if (parentFD >= 0)
    {
      ::close(parentFD);
    }
    if (failure)
    {
      failure->snprintf<"failed to sync local file directory {} errno={itoa}"_ctv>(parent, uint64_t(error));
    }
    return false;
  }
  ::close(parentFD);

  return true;
}

static inline bool prodigyWriteLocalFile(const String& path, const String& content, mode_t permissions, String *failure = nullptr)
{
  return prodigyWriteLocalFile(path, content.data(), content.size(), permissions, failure);
}

static inline bool prodigyBuildRemoteBootstrapStagePath(const String& stagingRoot, const String& remoteAbsolutePath, String& stagedPath, String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }

  stagedPath.clear();
  if (prodigyRemoteBootstrapAbsolutePathCanonical(remoteAbsolutePath) == false)
  {
    if (failure)
    {
      failure->snprintf<"remote bootstrap stage path must be a canonical absolute path: {}"_ctv>(remoteAbsolutePath);
    }
    return false;
  }

  stagedPath.assign(stagingRoot);
  if (stagedPath.size() > 0 && stagedPath[stagedPath.size() - 1] != '/')
  {
    stagedPath.append("/"_ctv);
  }
  stagedPath.append(remoteAbsolutePath.substr(1, remoteAbsolutePath.size() - 1, Copy::yes));
  return true;
}

static inline bool prodigyStageRemoteBootstrapLinkedFile(const String& stagingRoot, const String& remoteAbsolutePath, const String& localSourcePath, String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }

  String stagedPath = {};
  if (prodigyBuildRemoteBootstrapStagePath(stagingRoot, remoteAbsolutePath, stagedPath, failure) == false)
  {
    return false;
  }

  String parent = {};
  prodigyDirname(stagedPath, parent);
  if (prodigyEnsureLocalDirectoryPath(parent, 0755, failure) == false)
  {
    return false;
  }

  String stagedPathText = {};
  stagedPathText.assign(stagedPath);
  (void)::unlink(stagedPathText.c_str());

  String localSourcePathText = {};
  localSourcePathText.assign(localSourcePath);
  if (::symlink(localSourcePathText.c_str(), stagedPathText.c_str()) != 0)
  {
    if (failure)
    {
      failure->snprintf<"failed to stage remote bootstrap file local={} remote={} errno={itoa}"_ctv>(
          localSourcePath,
          remoteAbsolutePath,
          uint64_t(errno));
    }
    return false;
  }

  return true;
}

static inline void prodigyCleanupPreparedRemoteBootstrapPayload(ProdigyPreparedRemoteBootstrapPlan& prepared)
{
  if (prepared.localStagePayloadDirectoryPath.size() > 0)
  {
    std::error_code error = {};
    std::filesystem::remove_all(std::filesystem::path(prepared.localStagePayloadDirectoryPath.c_str()), error);
  }

  prepared.localStagePayloadDirectoryPath.clear();
  prepared.localStagePayloadPath.clear();
  prepared.stagePayloadBytes = 0;
}

static inline bool prodigyBuildPreparedRemoteBootstrapPayload(ProdigyPreparedRemoteBootstrapPlan& prepared, String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }

  prodigyCleanupPreparedRemoteBootstrapPayload(prepared);

  char payloadScratch[] = "/tmp/prodigy-remote-bootstrap-XXXXXX";
  char *payloadDirectory = ::mkdtemp(payloadScratch);
  if (payloadDirectory == nullptr)
  {
    if (failure)
    {
      failure->snprintf<"failed to create local remote-bootstrap staging directory errno={itoa}"_ctv>(uint64_t(errno));
    }
    return false;
  }

  prepared.localStagePayloadDirectoryPath.assign(payloadDirectory);

  auto failBuild = [&]() -> bool {
    prodigyCleanupPreparedRemoteBootstrapPayload(prepared);
    return false;
  };

  String stagingRoot = {};
  stagingRoot.snprintf<"{}/root"_ctv>(prepared.localStagePayloadDirectoryPath);
  if (prodigyEnsureLocalDirectoryPath(stagingRoot, 0755, failure) == false)
  {
    return failBuild();
  }

  if (prepared.plan.bootstrapSSHDirectory.size() > 0)
  {
    String stagedBootstrapSSHDirectory = {};
    if (prodigyBuildRemoteBootstrapStagePath(stagingRoot, prepared.plan.bootstrapSSHDirectory, stagedBootstrapSSHDirectory, failure) == false)
    {
      return failBuild();
    }
    if (prodigyEnsureLocalDirectoryPath(stagedBootstrapSSHDirectory, 0700, failure) == false)
    {
      return failBuild();
    }
  }

  if (prodigyBootstrapSSHKeyPackageConfigured(prepared.plan.bootstrapSshKeyPackage))
  {
    String stagedPath = {};
    if (prodigyBuildRemoteBootstrapStagePath(stagingRoot, prepared.plan.remoteBootstrapSSHPrivateKeyPath, stagedPath, failure) == false || prodigyWriteLocalFile(stagedPath, prepared.plan.bootstrapSshKeyPackage.privateKeyOpenSSH, 0600, failure) == false)
    {
      return failBuild();
    }

    if (prodigyBuildRemoteBootstrapStagePath(stagingRoot, prepared.plan.remoteBootstrapSSHPublicKeyPath, stagedPath, failure) == false || prodigyWriteLocalFile(stagedPath, prepared.plan.bootstrapSshKeyPackage.publicKeyOpenSSH, 0644, failure) == false)
    {
      return failBuild();
    }
  }

  if (prodigyStageRemoteBootstrapLinkedFile(stagingRoot, prepared.plan.installPaths.bundleTempPath, prepared.plan.localBundlePath, failure) == false)
  {
    return failBuild();
  }

  String stagedPath = {};
  if (prodigyBuildRemoteBootstrapStagePath(stagingRoot, prepared.plan.installPaths.bundleSHA256TempPath, stagedPath, failure) == false || prodigyWriteLocalFile(stagedPath, prepared.bundleSHA256Content, 0644, failure) == false)
  {
    return failBuild();
  }

  if (prodigyBuildRemoteBootstrapStagePath(stagingRoot, prepared.plan.remoteBootJSONPath, stagedPath, failure) == false || prodigyWriteLocalFile(stagedPath, prepared.plan.bootJSON, 0600, failure) == false)
  {
    return failBuild();
  }

  if (prodigyBuildRemoteBootstrapStagePath(stagingRoot, prepared.plan.remoteTransportTLSJSONPath, stagedPath, failure) == false || prodigyWriteLocalFile(stagedPath, prepared.plan.transportTLSJSON, 0600, failure) == false)
  {
    return failBuild();
  }

  if (prodigyBuildRemoteBootstrapStagePath(stagingRoot, prepared.plan.remoteUnitTempPath, stagedPath, failure) == false || prodigyWriteLocalFile(stagedPath, prepared.plan.systemdUnit, 0644, failure) == false)
  {
    return failBuild();
  }

  prepared.localStagePayloadPath.snprintf<"{}/remote-bootstrap-payload.tar"_ctv>(prepared.localStagePayloadDirectoryPath);

  String archiveCommand = {};
  archiveCommand.assign("tar --dereference -cf "_ctv);
  prodigyAppendShellSingleQuoted(archiveCommand, prepared.localStagePayloadPath);
  archiveCommand.append(" -C "_ctv);
  prodigyAppendShellSingleQuoted(archiveCommand, stagingRoot);
  archiveCommand.append(" ."_ctv);
  if (prodigyRunLocalShellCommand(archiveCommand, failure) == false)
  {
    return failBuild();
  }

  std::error_code cleanupError = {};
  std::filesystem::remove_all(std::filesystem::path(stagingRoot.c_str()), cleanupError);

  prepared.stagePayloadBytes = prodigyMeasureLocalFileSize(prepared.localStagePayloadPath);
  if (prepared.stagePayloadBytes == 0)
  {
    if (failure)
    {
      failure->snprintf<"remote bootstrap payload archive is empty: {}"_ctv>(prepared.localStagePayloadPath);
    }
    return failBuild();
  }

  return true;
}

static inline bool prodigyPrepareRemoteBootstrapPlan(
    const ClusterMachine& clusterMachine,
    const ProdigyRemoteBootstrapPlan& plan,
    ProdigyPreparedRemoteBootstrapPlan& prepared,
    ProdigyRemoteBootstrapBundleApprovalCache *bundleApprovalCache,
    String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }

  prepared = {};
  prepared.clusterMachine = clusterMachine;
  prepared.plan = plan;
  if (bundleApprovalCache != nullptr && bundleApprovalCache->localBundlePath.size() > 0 && bundleApprovalCache->localBundlePath.equals(plan.localBundlePath) && bundleApprovalCache->bundleSHA256.size() > 0)
  {
    prepared.bundleBytes = bundleApprovalCache->bundleBytes;
    prepared.bundleSHA256 = bundleApprovalCache->bundleSHA256;
    prepared.bundleSHA256Content = bundleApprovalCache->bundleSHA256Content;
    return prodigyBuildPreparedRemoteBootstrapPayload(prepared, failure);
  }

  prepared.bundleBytes = prodigyMeasureLocalFileSize(plan.localBundlePath);
  if (prodigyApproveBundleArtifact(plan.localBundlePath, prepared.bundleSHA256, failure) == false)
  {
    return false;
  }

  prepared.bundleSHA256Content.assign(prepared.bundleSHA256);
  prepared.bundleSHA256Content.append('\n');
  if (bundleApprovalCache != nullptr)
  {
    bundleApprovalCache->localBundlePath = plan.localBundlePath;
    bundleApprovalCache->bundleBytes = prepared.bundleBytes;
    bundleApprovalCache->bundleSHA256 = prepared.bundleSHA256;
    bundleApprovalCache->bundleSHA256Content = prepared.bundleSHA256Content;
  }
  return prodigyBuildPreparedRemoteBootstrapPayload(prepared, failure);
}

static inline bool prodigyPrepareRemoteBootstrapPlan(const ClusterMachine& clusterMachine, const ProdigyRemoteBootstrapPlan& plan, ProdigyPreparedRemoteBootstrapPlan& prepared, String *failure = nullptr)
{
  return prodigyPrepareRemoteBootstrapPlan(clusterMachine, plan, prepared, nullptr, failure);
}

class ProdigyRemoteBootstrapCoordinator : public RingInterface, public CoroutineStack {
public:

  static void resumeCoordinatorOnce(ProdigyRemoteBootstrapCoordinator *coordinator)
  {
    if (coordinator == nullptr || coordinator->hasSuspendedCoroutines() == false)
    {
      return;
    }

    coordinator->runNextSuspended();
  }

  class Task final : public SSHClient, public Reconnector {
  public:

    using IPSocket::setDaddr;
    using Reconnector::attemptConnect;
    using Reconnector::attemptForMs;
    using Reconnector::connectAttemptFailed;
    using Reconnector::connectAttemptSucceded;
    using Reconnector::connectTimeoutMs;
    using Reconnector::nDefaultAttemptsBudget;
    using Reconnector::shouldReconnect;
    using SSHClient::executeCommand;
    using SSHClient::nextSuspendIndex;
    using SSHClient::suspendAtIndex;
    using SSHClient::uploadFile;
    using TCPSocket::setDatacenterCongestion;
    using TCPSocket::setIPVersion;

    enum class Phase : uint8_t {
      connecting,
      authenticating,
      running,
      done
    };

    ProdigyRemoteBootstrapCoordinator *coordinator = nullptr;
    ProdigyPreparedRemoteBootstrapPlan prepared = {};
    uint32_t index = 0;
    Phase phase = Phase::connecting;
    bool done = false;
    bool success = false;
    bool socketInstalled = false;
    bool closeCounted = false;
    // Connect, authenticate and run only onlyCommand, unless
    // commandWanted says no once connected; its stdout lands in commandOutput.
    bool commandOnly = false;
    String onlyCommand = {};
    std::function<bool()> commandWanted = {};
    int commandTimeoutMs = 120'000;
    String commandOutput = {};
    String failure = {};
    String activeStep = {};

    void reset(void) override
    {
      SSHClient::reset();
      Reconnector::reset();
      phase = Phase::connecting;
      done = false;
      success = false;
      socketInstalled = false;
      closeCounted = false;
      failure.clear();
      activeStep.clear();
    }

    void complete(bool ok, const String& finalFailure, bool queueCloseIfNeeded)
    {
      if (done)
      {
        return;
      }

      done = true;
      success = ok;
      phase = Phase::done;
      failure = finalFailure;
      prodigyCleanupPreparedRemoteBootstrapPayload(prepared);
      if (coordinator != nullptr)
      {
        coordinator->pendingTasks = (coordinator->pendingTasks > 0 ? coordinator->pendingTasks - 1 : 0);
      }

      if (socketInstalled && closeCounted == false && queueCloseIfNeeded && Ring::socketIsClosing(this) == false)
      {
        Ring::queueClose(this);
      }

      if (coordinator != nullptr)
      {
        coordinator->maybeStopRingLoop();
        resumeCoordinatorOnce(coordinator);
      }
    }

    void recordConnectFailure(const String& connectFailure, bool queueCloseIfNeeded)
    {
      prodigyLogRemoteBootstrapStep("failed", "connect", prepared.plan, &connectFailure);
      String finalFailure = {};
      finalFailure.snprintf<"failed to connect over ssh: {}"_ctv>(connectFailure);
      complete(false, finalFailure, queueCloseIfNeeded);
    }

    bool retryConnectFailure(const String& connectFailure)
    {
      if (connectAttemptFailed())
      {
        recordConnectFailure(connectFailure, true);
        return false;
      }

      phase = Phase::connecting;
      activeStep.assign("connect"_ctv);
      if (socketInstalled && Ring::socketIsClosing(this) == false)
      {
        Ring::queueClose(this);
      }
      return true;
    }

    void recordStepFailure(const char *step)
    {
      String stepFailure = {};
      stepFailure.assign(lastFailure);
      prodigyLogRemoteBootstrapStep("failed", step, prepared.plan, &stepFailure);
      String finalFailure = {};
      finalFailure.assign("remote bootstrap "_ctv);
      finalFailure.append(step);
      finalFailure.append(" failed: "_ctv);
      finalFailure.append(stepFailure);
      complete(false, finalFailure, true);
    }

    void start(void)
    {
      activeStep.assign("connect"_ctv);
      prodigyLogRemoteBootstrapStep("start", "connect", prepared.plan, nullptr);

      IPAddress sshAddress = {};
      if (ClusterMachine::parseIPAddressLiteral(prepared.plan.ssh.address, sshAddress) == false)
      {
        String connectFailure = {};
        connectFailure.snprintf<"invalid ssh address {}"_ctv>(prepared.plan.ssh.address);
        recordConnectFailure(connectFailure, false);
        return;
      }

      setIPVersion(sshAddress.is6 ? AF_INET6 : AF_INET);
      setDatacenterCongestion();
      setDaddr(sshAddress, prepared.plan.ssh.port);
      RingDispatcher::installMultiplexee(this, coordinator);
      socketInstalled = true;
      closeCounted = false;
      if (coordinator != nullptr)
      {
        coordinator->openSockets += 1;
      }

      connectTimeoutMs = prodigyRemoteBootstrapSSHRetrySleepMs;
      nDefaultAttemptsBudget = 1;
      attemptForMs(int64_t(prepared.plan.connectRetryBudgetMs));
      String detail = {};
      detail.snprintf<"fd={itoa} fslot={itoa} fixed={itoa} timeoutMs={itoa} retryBudgetMs={itoa}"_ctv>(
          int64_t(fd),
          int64_t(fslot),
          int64_t(isFixedFile),
          int64_t(connectTimeoutMs),
          int64_t(prepared.plan.connectRetryBudgetMs));
      prodigyLogRemoteBootstrapStep("queue", "connect", prepared.plan, &detail);
      attemptConnect();
    }

    void runCommandStep(const char *step, const String& command, int timeoutMs = 120'000, String *output = nullptr)
    {
      activeStep.assign(step);
      prodigyLogRemoteBootstrapStep("start", step, prepared.plan, nullptr);
      SSHCommandResult commandResult = {};
      uint32_t suspendIndex = nextSuspendIndex();
      executeCommand(command, commandResult, timeoutMs);
      if (suspendIndex < nextSuspendIndex())
      {
        co_await suspendAtIndex(suspendIndex);
      }

      if (failed)
      {
        recordStepFailure(step);
        co_return;
      }

      if (output) output->assign(commandResult.stdoutOutput);
      prodigyLogRemoteBootstrapStep("ok", step, prepared.plan, nullptr);
    }

    void uploadFileStep(const char *step, const String& localPath, const String& remotePath, long permissions)
    {
      activeStep.assign(step);
      String detail = {};
      detail.snprintf<"local={} remote={} bytes={itoa} mode={itoa}"_ctv>(
          localPath,
          remotePath,
          prodigyMeasureLocalFileSize(localPath),
          uint64_t(permissions));
      prodigyLogRemoteBootstrapStep("start", step, prepared.plan, &detail);
      uint32_t suspendIndex = nextSuspendIndex();
      uploadFile(localPath, remotePath, permissions);
      if (suspendIndex < nextSuspendIndex())
      {
        co_await suspendAtIndex(suspendIndex);
      }

      if (failed)
      {
        recordStepFailure(step);
        co_return;
      }

      prodigyLogRemoteBootstrapStep("ok", step, prepared.plan, &detail);
    }

    void runPlan(void)
    {
      phase = Phase::authenticating;
      activeStep.assign("connect"_ctv);
      configureExpectedHostKey(prepared.plan.ssh.address, prepared.plan.ssh.port, prepared.plan.ssh.hostPublicKeyOpenSSH);
      uint32_t suspendIndex = nextSuspendIndex();
      if (prepared.plan.ssh.privateKeyPath.size() > 0)
      {
        authenticate(prepared.plan.ssh.user, prepared.plan.ssh.privateKeyPath);
      }
      else if (prodigyBootstrapSSHKeyPackageConfigured(prepared.plan.bootstrapSshKeyPackage))
      {
        authenticate(prepared.plan.ssh.user, prepared.plan.bootstrapSshKeyPackage);
      }
      else
      {
        failed = true;
        lastFailure.assign("remote bootstrap ssh credential unavailable"_ctv);
      }
      if (suspendIndex < nextSuspendIndex())
      {
        co_await suspendAtIndex(suspendIndex);
      }

      if (failed)
      {
        if (retryConnectFailure(lastFailure))
        {
          co_return;
        }
        co_return;
      }

      connectAttemptSucceded();
      prodigyLogRemoteBootstrapStep("ok", "connect", prepared.plan, nullptr);
      if (commandOnly)
      {
        if (commandWanted && commandWanted() == false)
        {
          complete(false, "command no longer wanted when it was due to be sent"_ctv, true);
          co_return;
        }
        phase = Phase::running;
        suspendIndex = nextSuspendIndex();
        runCommandStep("command", onlyCommand, commandTimeoutMs, &commandOutput);
        if (suspendIndex < nextSuspendIndex()) co_await suspendAtIndex(suspendIndex);
        if (done) co_return;
        complete(true, String(), true);
        co_return;
      }

      String bundleDetail = {};
      bundleDetail.snprintf<"localBundle={} bytes={itoa} sha256={}"_ctv>(prepared.plan.localBundlePath, prepared.bundleBytes, prepared.bundleSHA256);
      prodigyLogRemoteBootstrapStep("ok", "resolve-bundle", prepared.plan, &bundleDetail);
      phase = Phase::running;

      if (!prepared.plan.recoveryFreshGuestCommand.empty())
      {
        suspendIndex = nextSuspendIndex();
        runCommandStep("recovery-fresh-guest", prepared.plan.recoveryFreshGuestCommand);
        if (suspendIndex < nextSuspendIndex()) co_await suspendAtIndex(suspendIndex);
        if (done) co_return;
      }
      suspendIndex = nextSuspendIndex();
      uploadFileStep("upload-stage-payload", prepared.localStagePayloadPath, prepared.plan.remoteStagePayloadPath, 0600);
      if (suspendIndex < nextSuspendIndex())
      {
        co_await suspendAtIndex(suspendIndex);
      }
      if (done)
      {
        co_return;
      }

      suspendIndex = nextSuspendIndex();
      String installOutput = {};
      runCommandStep("install", prepared.plan.installCommand, 600'000, &installOutput);
      if (suspendIndex < nextSuspendIndex())
      {
        co_await suspendAtIndex(suspendIndex);
      }
      if (done)
      {
        co_return;
      }

      String instance = {};
      if (prodigyParseRemoteBootstrapInstance(installOutput, instance))
      {
        ProdigyRemoteBootstrapInstances::record(prepared.instanceKey, instance);
      }

      prodigyLogRemoteBootstrapStep("ok", "complete", prepared.plan, nullptr);
      complete(true, String(), true);
    }
  };

  Vector<Task *> tasks = {};
  uint32_t pendingTasks = 0;
  uint32_t openSockets = 0;
  bool stopRingLoopOnCompletion = false;
  // Expires with the coordinator, for callbacks that outlive a step of it.
  std::shared_ptr<uint8_t> lifetime = std::make_shared<uint8_t>(0);

  // Keeps the coordinator's waiters waiting for work that is not a Task yet
  // (a bootstrap still being prepared, or waiting for a stop to settle).
  void holdPending(void)
  {
    pendingTasks += 1;
  }

  // Ends a hold. Start any Task the held work became first, so the waiters
  // never see the coordinator idle in between.
  void releasePending(void)
  {
    pendingTasks = (pendingTasks > 0 ? pendingTasks - 1 : 0);
    maybeStopRingLoop();
    resumeCoordinatorOnce(this);
  }

  // Held work that failed before it became a Task: finalize() reports it
  // like a failed Task.
  void recordFailedBeforeStart(const ClusterMachine& clusterMachine, const String& failure)
  {
    Task *task = new Task();
    task->coordinator = this;
    task->prepared.clusterMachine = clusterMachine;
    task->done = true;
    task->success = false;
    task->failure = failure;
    task->index = uint32_t(tasks.size());
    tasks.push_back(task);
  }

  ~ProdigyRemoteBootstrapCoordinator()
  {
    for (Task *task : tasks)
    {
      if (task == nullptr)
      {
        continue;
      }

      if (RingDispatcher::dispatcher != nullptr)
      {
        RingDispatcher::eraseMultiplexee(task);
      }

      delete task;
    }

    tasks.clear();
  }

  void maybeStopRingLoop(void)
  {
    if (stopRingLoopOnCompletion && pendingTasks == 0 && openSockets == 0)
    {
      Ring::exit = true;
    }
  }

  void execute(const Vector<ProdigyPreparedRemoteBootstrapPlan>& preparedPlans)
  {
    for (uint32_t index = 0; index < preparedPlans.size(); ++index)
    {
      startPreparedPlan(preparedPlans[index]);
    }

    awaitCompletion();
  }

  void startPreparedPlan(const ProdigyPreparedRemoteBootstrapPlan& preparedPlan)
  {
    startTask(preparedPlan, false, String(), {}, 0);
  }

  // Connects with preparedPlan's SSH settings and runs only command.
  void startCommandOnly(const ProdigyPreparedRemoteBootstrapPlan& preparedPlan, const String& command,
                        std::function<bool()> wanted = {}, int commandTimeoutMs = 120'000)
  {
    startTask(preparedPlan, true, command, std::move(wanted), commandTimeoutMs);
  }

  void startTask(const ProdigyPreparedRemoteBootstrapPlan& preparedPlan, bool commandOnly, const String& command,
                 std::function<bool()> wanted, int commandTimeoutMs)
  {
    Task *task = new Task();
    task->coordinator = this;
    task->prepared = preparedPlan;
    task->commandOnly = commandOnly;
    task->onlyCommand = command;
    task->commandWanted = std::move(wanted);
    if (commandTimeoutMs > 0) task->commandTimeoutMs = commandTimeoutMs;
    task->index = uint32_t(tasks.size());
    tasks.push_back(task);
    pendingTasks += 1;
    task->start();
  }

  void awaitCompletion(void)
  {
    while (pendingTasks > 0 || openSockets > 0)
    {
      co_await suspend();
    }
  }

  template <typename RollbackFn>
  bool finalize(Vector<ClusterMachine> *bootstrappedMachines, RollbackFn&& rollbackFn, String& failure)
  {
    failure.clear();
    if (bootstrappedMachines != nullptr)
    {
      bootstrappedMachines->clear();
    }

    bool failed = false;
    for (Task *task : tasks)
    {
      if (task == nullptr)
      {
        continue;
      }

      if (task->success)
      {
        if (bootstrappedMachines != nullptr)
        {
          bootstrappedMachines->push_back(task->prepared.clusterMachine);
        }

        continue;
      }

      if (failed == false)
      {
        failure.assign(task->failure);
        failed = true;
      }
    }

    if (failed == false)
    {
      return true;
    }

    if (bootstrappedMachines != nullptr)
    {
      for (const ClusterMachine& clusterMachine : *bootstrappedMachines)
      {
        rollbackFn(clusterMachine);
      }
    }

    return false;
  }

  void connectHandler(void *socket, int result) override
  {
    Task *task = static_cast<Task *>(socket);
    if (task == nullptr || task->done)
    {
      return;
    }

    String detail = {};
    detail.snprintf<"result={itoa} fd={itoa} fslot={itoa} fixed={itoa} phase={itoa}"_ctv>(
        int64_t(result),
        int64_t(task->fd),
        int64_t(task->fslot),
        int64_t(task->isFixedFile),
        int64_t(task->phase));
    prodigyLogRemoteBootstrapStep("cqe", "connect", task->prepared.plan, &detail);

    if (result == 0)
    {
      task->setConnected();
      task->runPlan();
      return;
    }

    String connectFailure = {};
    connectFailure.snprintf<"ssh tcp connect failed result={itoa}"_ctv>(int64_t(result));
    if (task->connectAttemptFailed())
    {
      task->recordConnectFailure(connectFailure, true);
      return;
    }

    if (Ring::socketIsClosing(task) == false)
    {
      Ring::queueClose(task);
    }
  }

  void pollHandler(void *socket, int result) override
  {
    Task *task = static_cast<Task *>(socket);
    if (task == nullptr || task->done)
    {
      return;
    }

    String detail = {};
    detail.snprintf<"result={itoa} phase={itoa} activeStep={}"_ctv>(
        int64_t(result),
        int64_t(task->phase),
        task->activeStep);
    prodigyLogRemoteBootstrapStep("cqe", "poll", task->prepared.plan, &detail);

    if (result < 0)
    {
      task->failed = true;
      task->lastFailure.snprintf<"ssh io wait failed result={itoa}"_ctv>(int64_t(result));
    }

    task->co_consume();
  }

  void closeHandler(void *socket) override
  {
    Task *task = static_cast<Task *>(socket);
    if (task == nullptr)
    {
      return;
    }

    String detail = {};
    detail.snprintf<"phase={itoa} activeStep={} reconnectAfterClose={itoa} openSockets={itoa}"_ctv>(
        int64_t(task->phase),
        task->activeStep,
        int64_t(task->reconnectAfterClose),
        int64_t(openSockets));
    prodigyLogRemoteBootstrapStep("cqe", "close", task->prepared.plan, &detail);

    if (task->socketInstalled && task->closeCounted == false)
    {
      task->closeCounted = true;
      task->socketInstalled = false;
      openSockets = (openSockets > 0 ? openSockets - 1 : 0);
    }

    maybeStopRingLoop();

    if (task->done)
    {
      resumeCoordinatorOnce(this);
      return;
    }

    if (task->phase == Task::Phase::connecting || task->phase == Task::Phase::authenticating)
    {
      String connectFailure = {};
      connectFailure.assign("ssh transport closed during "_ctv);
      if (task->activeStep.size() > 0)
      {
        connectFailure.append(task->activeStep);
      }
      else
      {
        connectFailure.append("connect"_ctv);
      }
      if (task->connectAttemptFailed())
      {
        task->recordConnectFailure(connectFailure, false);
        return;
      }

      if (task->shouldReconnect() == false)
      {
        task->complete(false, connectFailure, false);
        return;
      }

      prodigyLogRemoteBootstrapStep("retry", "connect", task->prepared.plan, nullptr);
      task->recreateSocket();
      task->socketInstalled = true;
      task->closeCounted = false;
      openSockets += 1;
      task->attemptConnect();
      return;
    }

    String failure = {};
    if (task->activeStep.size() > 0)
    {
      failure.snprintf<"remote bootstrap transport closed during {}"_ctv>(task->activeStep);
    }
    else
    {
      failure.assign("remote bootstrap transport closed"_ctv);
    }

    task->complete(false, failure, false);
  }
};

// A command's result, for co_await ProdigyHostCompletion<...>.
struct ProdigyCommandOutcome {
  bool ok = false;
  String output = {};
  String failure = {};
};

// Runs one command on a machine over SSH from the calling thread's Ring
// without waiting on it: the TCP connect, the SSH handshake and
// authentication, and the command are Ring events, bounded by the plan's
// connect budget, the 120 s authentication deadline and the 120 s command
// timeout. The runner frees itself one Ring timer after its last socket
// closed, so no Ring handler still runs on its task, and then reports.
class ProdigyRemoteSSHCommand final : public TimeoutDispatcher {
public:

  using Completion = std::function<void(bool ok, const String& output, const String& failure)>;

private:

  ProdigyRemoteBootstrapCoordinator coordinator = {};
  TimeoutPacket retire = {};
  Completion done = {};
  bool ok = false;
  String output = {};
  String failure = {};

  ProdigyRemoteSSHCommand()
  {
    live() += 1;
  }

  ~ProdigyRemoteSSHCommand()
  {
    live() -= 1;
  }

  void run(const ProdigyPreparedRemoteBootstrapPlan& prepared, const String& command, std::function<bool()> wanted,
           int commandTimeoutMs)
  {
    coordinator.startCommandOnly(prepared, command, std::move(wanted), commandTimeoutMs);
    while (coordinator.pendingTasks > 0 || coordinator.openSockets > 0)
    {
      co_await coordinator.suspend();
    }

    for (ProdigyRemoteBootstrapCoordinator::Task *task : coordinator.tasks)
    {
      if (task == nullptr) continue;
      ok = task->success;
      output.assign(task->commandOutput);
      failure.assign(task->failure);
    }

    retire.dispatcher = this;
    retire.setTimeoutMs(1);
    Ring::queueTimeout(&retire);
  }

  void dispatchTimeout(TimeoutPacket *packet) override
  {
    if (packet != &retire) return;
    Completion notify = std::move(done);
    const bool succeeded = ok;
    String commandOutput = std::move(output);
    String commandFailure = std::move(failure);
    delete this;
    if (notify) notify(succeeded, commandOutput, commandFailure);
  }

public:

  static uint32_t& live(void)
  {
    static uint32_t count = 0;
    return count;
  }

  // wanted is asked once the session is authenticated, right before the
  // command is sent; false makes it a failure that never reaches the machine.
  static void start(const ProdigyRemoteBootstrapPlan& plan, const String& command, Completion done,
                    std::function<bool()> wanted = {}, int commandTimeoutMs = 120'000)
  {
    ProdigyRemoteSSHCommand *runner = new ProdigyRemoteSSHCommand();
    runner->done = std::move(done);
    ProdigyPreparedRemoteBootstrapPlan prepared = {};
    prepared.plan = plan;
    runner->run(prepared, command, std::move(wanted), commandTimeoutMs);
  }
};

// Stops Prodigy on one machine with ProdigyRemoteSSHCommand.
//
// A stop is issued for one bootstrap attempt. Its command should be limited
// to the Prodigy instance it was decided for (see
// prodigyBuildInstanceConditionalStopCommand). This process also keeps its
// own later bootstrap of the machine (by machine key) from racing it. Any
// bootstrap of a machine first calls beforeBootstrap: a stop that has not
// yet sent its command is cancelled, and the bootstrap starts only after
// the stop settled, so a stop command already sent finishes before the new
// install runs. At most one stop per machine is in flight.
class ProdigyRemoteBootstrapStopper {
  struct InFlight {
    std::shared_ptr<bool> cancelled = std::make_shared<bool>(false);
    std::vector<std::function<void()>> settledWaiters = {};
  };

  static bytell_hash_map<String, InFlight>& inFlight(void)
  {
    static bytell_hash_map<String, InFlight> stoppers;
    return stoppers;
  }

public:

  // Stops in flight.
  static uint32_t live(void)
  {
    return uint32_t(inFlight().size());
  }

  // False if a stop of this machine is already in flight (it is not repeated).
  // A stop whose command cannot name the instance it was decided for passes
  // stillWanted: it is asked right before the command is sent.
  static bool start(const String& machineKey, const ProdigyRemoteBootstrapPlan& plan,
                    std::function<void(bool, const String&)> done = {}, std::function<bool()> stillWanted = {})
  {
    if (inFlight().contains(machineKey)) return false;
    std::shared_ptr<bool> cancelled = inFlight()[machineKey].cancelled;
    std::function<bool()> wanted = [cancelled, stillWanted = std::move(stillWanted)]() {
      return *cancelled == false && (!stillWanted || stillWanted());
    };
    ProdigyRemoteSSHCommand::start(plan, plan.stopCommand,
        [machineKey, done = std::move(done)](bool ok, const String&, const String& failure) {
          std::vector<std::function<void()>> waiters = {};
          if (auto it = inFlight().find(machineKey); it != inFlight().end())
          {
            waiters = std::move(it->second.settledWaiters);
            inFlight().erase(it);
          }
          if (done) done(ok, failure);
          for (auto& ready : waiters) ready();
        },
        std::move(wanted));
    return true;
  }

  // Before bootstrapping machineKey: cancels a stop not yet sent and calls
  // ready once no stop of the machine is in flight (inline if none is).
  static void beforeBootstrap(const String& machineKey, std::function<void()> ready)
  {
    auto it = inFlight().find(machineKey);
    if (it == inFlight().end())
    {
      ready();
      return;
    }
    *it->second.cancelled = true;
    it->second.settledWaiters.push_back(std::move(ready));
  }

  // For a bootstrap that cannot wait: cancels a stop not yet sent and says
  // whether one is still in flight.
  static bool cancelBeforeBlockingBootstrap(const String& machineKey)
  {
    auto it = inFlight().find(machineKey);
    if (it == inFlight().end()) return false;
    *it->second.cancelled = true;
    return true;
  }
};

static inline bool prodigyExecutePreparedRemoteBootstrapPlans(
    const Vector<ProdigyPreparedRemoteBootstrapPlan>& preparedPlans,
    Vector<ClusterMachine> *bootstrappedMachines,
    String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }

  if (bootstrappedMachines != nullptr)
  {
    bootstrappedMachines->clear();
  }

  RingDispatcher temporaryDispatcher;
  RingDispatcher *previousDispatcher = RingDispatcher::dispatcher;
  RingDispatcher *activeDispatcher = previousDispatcher;
  bool installedTemporaryDispatcher = false;
  if (activeDispatcher == nullptr)
  {
    activeDispatcher = &temporaryDispatcher;
    RingDispatcher::dispatcher = activeDispatcher;
    installedTemporaryDispatcher = true;
  }

  Ring::interfacer = activeDispatcher;
  Ring::lifecycler = activeDispatcher;

  if (Ring::getRingFD() <= 0)
  {
    Ring::createRing(128, 128, 8192, 2048, -1, -1, 0);
  }

  ProdigyRemoteBootstrapCoordinator coordinator = {};
  coordinator.stopRingLoopOnCompletion = true;
  coordinator.execute(preparedPlans);
  if (coordinator.pendingTasks > 0 || coordinator.openSockets > 0)
  {
    Ring::exit = false;
    Ring::start();
    Ring::exit = false;
  }

  auto rollback = [](const ClusterMachine&) -> void {
  };
  String localFailure = {};
  bool ok = coordinator.finalize(bootstrappedMachines, rollback, localFailure);

  if (installedTemporaryDispatcher)
  {
    RingDispatcher::dispatcher = previousDispatcher;
    Ring::interfacer = previousDispatcher;
    Ring::lifecycler = previousDispatcher;
  }

  if (ok == false)
  {
    if (failure)
    {
      failure->assign(localFailure);
    }
    return false;
  }

  if (failure)
  {
    failure->clear();
  }
  return true;
}

static inline bool prodigyExecutePreparedRemoteBootstrapPlanBlocking(ProdigyPreparedRemoteBootstrapPlan& prepared, String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }

  auto cleanup = [&]() -> void {
    prodigyCleanupPreparedRemoteBootstrapPayload(prepared);
  };

  auto fail = [&](const char *step, LIBSSH2_SESSION *& session, int& fd) -> bool {
    String detail = {};
    if (failure != nullptr)
    {
      detail.assign(*failure);
    }
    prodigyLogRemoteBootstrapStep("failed", step, prepared.plan, &detail);
    prodigyCloseBlockingSSHSession(session, fd);
    cleanup();
    return false;
  };

  LIBSSH2_SESSION *session = nullptr;
  int fd = -1;
  prodigyLogRemoteBootstrapStep("start", "connect", prepared.plan, nullptr);
  const Vault::SSHKeyPackage *package = prepared.plan.ssh.privateKeyPath.size() == 0 && prodigyBootstrapSSHKeyPackageConfigured(prepared.plan.bootstrapSshKeyPackage)
                                            ? &prepared.plan.bootstrapSshKeyPackage
                                            : nullptr;
  String connectFailure = {};
  int64_t connectDeadlineMs = Time::now<TimeResolution::ms>() + int64_t(prepared.plan.connectRetryBudgetMs);
  while (prodigyConnectBlockingSSHSession(
             prepared.plan.ssh.address,
             prepared.plan.ssh.port,
             prepared.plan.ssh.hostPublicKeyOpenSSH,
             prepared.plan.ssh.user,
             prepared.plan.ssh.privateKeyPath,
             package,
             session,
             fd,
             &connectFailure) == false)
  {
    if (prepared.plan.connectRetryBudgetMs == 0 || Time::now<TimeResolution::ms>() >= connectDeadlineMs)
    {
      if (failure)
      {
        failure->assign(connectFailure);
      }
      return fail("connect", session, fd);
    }

    usleep(useconds_t(prodigyRemoteBootstrapSSHRetrySleepMs) * 1000u);
  }

  prodigyLogRemoteBootstrapStep("ok", "connect", prepared.plan, nullptr);
  String bundleDetail = {};
  bundleDetail.snprintf<"localBundle={} bytes={itoa} sha256={}"_ctv>(prepared.plan.localBundlePath, prepared.bundleBytes, prepared.bundleSHA256);
  prodigyLogRemoteBootstrapStep("ok", "resolve-bundle", prepared.plan, &bundleDetail);

  if (!prepared.plan.recoveryFreshGuestCommand.empty() &&
      !prodigyRunBlockingSSHCommand(session, fd, prepared.plan.recoveryFreshGuestCommand, failure, 120'000))
  {
    return fail("recovery-fresh-guest", session, fd);
  }

  String uploadDetail = {};
  uploadDetail.snprintf<"local={} remote={} bytes={itoa} mode={itoa}"_ctv>(
      prepared.localStagePayloadPath,
      prepared.plan.remoteStagePayloadPath,
      prodigyMeasureLocalFileSize(prepared.localStagePayloadPath),
      uint64_t(0600));
  prodigyLogRemoteBootstrapStep("start", "upload-stage-payload", prepared.plan, &uploadDetail);
  if (prodigyUploadLocalFileToSSHSession(session, fd, prepared.localStagePayloadPath, prepared.plan.remoteStagePayloadPath, 0600, failure) == false)
  {
    return fail("upload-stage-payload", session, fd);
  }
  prodigyLogRemoteBootstrapStep("ok", "upload-stage-payload", prepared.plan, &uploadDetail);

  prodigyLogRemoteBootstrapStep("start", "install", prepared.plan, nullptr);
  if (prodigyRunBlockingSSHCommand(session, fd, prepared.plan.installCommand, failure, 600'000) == false)
  {
    return fail("install", session, fd);
  }

  prodigyLogRemoteBootstrapStep("ok", "install", prepared.plan, nullptr);
  prodigyLogRemoteBootstrapStep("ok", "complete", prepared.plan, nullptr);
  prodigyCloseBlockingSSHSession(session, fd);
  cleanup();
  return true;
}

// Recovery is permitted only before any Prodigy installation or persistent state exists.
static inline void prodigyRequireFreshRemoteBootstrapGuest(ProdigyRemoteBootstrapPlan& plan)
{
  String& command = plan.recoveryFreshGuestCommand;
  command.assign("set -eu; test \"$(systemctl show prodigy.service --property=LoadState --value)\" = not-found; "_ctv);
  for (const String *path : {&plan.installPaths.installRoot, &plan.installPaths.installRootTemp,
                             &plan.installPaths.installRootPrevious, &plan.remoteUnitPath,
                             &plan.remoteStagePayloadPath})
  {
    command.append("test ! -e "_ctv); prodigyAppendShellSingleQuoted(command, *path);
    command.append("; test ! -L "_ctv); prodigyAppendShellSingleQuoted(command, *path);
    command.append("; "_ctv);
  }
  for (const char *suffix : {"/var/lib/prodigy", "/containers", "/etc/systemd/system/prodigy.service.d"})
  {
    String path = {}; path.assign(suffix);
    command.append("test ! -e "_ctv); prodigyAppendShellSingleQuoted(command, path);
    command.append("; test ! -L "_ctv); prodigyAppendShellSingleQuoted(command, path);
    command.append("; "_ctv);
  }
  command.append("if pgrep -x prodigy >/dev/null 2>&1; then exit 1; else test $? -eq 1; fi"_ctv);
}

static inline bool prodigyExecuteRemoteBootstrapPlan(const ProdigyRemoteBootstrapPlan& plan, String *failure = nullptr)
{
  if (failure)
  {
    failure->clear();
  }

  ProdigyPreparedRemoteBootstrapPlan prepared = {};
  if (prodigyPrepareRemoteBootstrapPlan(ClusterMachine(), plan, prepared, failure) == false)
  {
    return false;
  }

  return prodigyExecutePreparedRemoteBootstrapPlanBlocking(prepared, failure);
}
