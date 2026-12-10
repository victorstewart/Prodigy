#pragma once

// Blocking, deadline-bounded socket helpers for the Mothership management
// endpoint. Mothership's control client and the Brain's endpoint runtime
// both use them; neither owns any cryptography (see mothership.management.h).

#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <prodigy/mothership.management.h>

static inline int64_t prodigyManagementSteadyMs(void)
{
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

static inline uint64_t prodigyManagementWallMs(void)
{
  return uint64_t(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
}

// Wait until `fd` is ready for `events` or the steady-clock deadline passes.
// deadlineMs <= 0 waits without a bound.
static inline bool prodigyManagementWait(int fd, short events, int64_t deadlineMs)
{
  for (;;)
  {
    int timeout = -1;
    if (deadlineMs > 0)
    {
      const int64_t remaining = deadlineMs - prodigyManagementSteadyMs();
      if (remaining <= 0) { errno = ETIMEDOUT; return false; }
      timeout = int(std::min<int64_t>(remaining, INT32_MAX));
    }
    pollfd entry = {.fd = fd, .events = events, .revents = 0};
    const int rc = ::poll(&entry, 1, timeout);
    if (rc > 0) return true;
    if (rc == 0) { errno = ETIMEDOUT; return false; }
    if (errno != EINTR) return false;
  }
}

static inline bool prodigyManagementReadExact(int fd, uint8_t *out, uint32_t size, int64_t deadlineMs)
{
  uint32_t done = 0;
  while (done < size)
  {
    if (!prodigyManagementWait(fd, POLLIN, deadlineMs)) return false;
    const ssize_t got = ::recv(fd, out + done, size - done, MSG_DONTWAIT);
    if (got > 0) { done += uint32_t(got); continue; }
    if (got == 0) { errno = ECONNRESET; return false; }
    if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) return false;
  }
  return true;
}

static inline bool prodigyManagementWriteAll(int fd, const uint8_t *data, uint64_t size, int64_t deadlineMs)
{
  uint64_t done = 0;
  while (done < size)
  {
    if (!prodigyManagementWait(fd, POLLOUT, deadlineMs)) return false;
    const ssize_t sent = ::send(fd, data + done, size - done, MSG_DONTWAIT | MSG_NOSIGNAL);
    if (sent > 0) { done += uint64_t(sent); continue; }
    if (sent < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) return false;
  }
  return true;
}

// Connect a TCP socket to a numeric address within the deadline. Returns a
// blocking-mode fd (all I/O above uses MSG_DONTWAIT plus poll) or -1.
static inline int prodigyManagementConnectTCP(const sockaddr *address, socklen_t length, int64_t deadlineMs)
{
  const int fd = ::socket(address->sa_family, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  if (fd < 0) return -1;
  int one = 1;
  (void)::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
  if (::connect(fd, address, length) != 0)
  {
    if (errno != EINPROGRESS || !prodigyManagementWait(fd, POLLOUT, deadlineMs))
    {
      const int saved = errno;
      ::close(fd);
      errno = saved;
      return -1;
    }
    int error = 0;
    socklen_t errorLength = sizeof(error);
    if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &errorLength) != 0 || error != 0)
    {
      ::close(fd);
      errno = error != 0 ? error : ECONNREFUSED;
      return -1;
    }
  }
  const int flags = ::fcntl(fd, F_GETFL, 0);
  if (flags >= 0) (void)::fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
  return fd;
}

// Parse a numeric "[v6]:port", "v6" (with defaultPort) or "v4:port" endpoint.
static inline bool prodigyManagementParseEndpoint(const String& text, sockaddr_storage& address, socklen_t& length)
{
  address = {};
  length = 0;
  String host = {};
  String port = {};
  if (text.size() > 2 && text[0] == '[')
  {
    int64_t close = -1;
    for (uint64_t i = 1; i < text.size(); ++i) if (text[i] == ']') { close = int64_t(i); break; }
    if (close < 0 || uint64_t(close) + 2 >= text.size() || text[close + 1] != ':') return false;
    host.assign(text.data() + 1, uint64_t(close) - 1);
    port.assign(text.data() + close + 2, text.size() - uint64_t(close) - 2);
  }
  else
  {
    int64_t colon = -1;
    uint32_t colons = 0;
    for (uint64_t i = 0; i < text.size(); ++i) if (text[i] == ':') { colon = int64_t(i); ++colons; }
    if (colons != 1) return false;
    host.assign(text.data(), uint64_t(colon));
    port.assign(text.data() + colon + 1, text.size() - uint64_t(colon) - 1);
  }
  if (host.size() == 0 || port.size() == 0 || port.size() > 5) return false;
  uint32_t portNumber = 0;
  for (uint64_t i = 0; i < port.size(); ++i)
  {
    if (port[i] < '0' || port[i] > '9') return false;
    portNumber = portNumber * 10 + uint32_t(port[i] - '0');
  }
  if (portNumber == 0 || portNumber > 65535) return false;
  // Numeric literals only: Mothership never resolves names synchronously.
  sockaddr_in6 v6 = {};
  sockaddr_in v4 = {};
  if (::inet_pton(AF_INET6, host.c_str(), &v6.sin6_addr) == 1)
  {
    v6.sin6_family = AF_INET6;
    v6.sin6_port = htons(uint16_t(portNumber));
    std::memcpy(&address, &v6, sizeof(v6));
    length = sizeof(v6);
    return true;
  }
  if (::inet_pton(AF_INET, host.c_str(), &v4.sin_addr) == 1)
  {
    v4.sin_family = AF_INET;
    v4.sin_port = htons(uint16_t(portNumber));
    std::memcpy(&address, &v4, sizeof(v4));
    length = sizeof(v4);
    return true;
  }
  return false;
}

// Mothership side of the handshake over a connected socket. On success the
// session is authenticated and the socket carries AEGIS records only.
static inline bool prodigyManagementClientHandshake(int fd, ProdigyAegisSession& session, const ProdigyManagementBinding& binding,
                                                    int64_t deadlineMs, String *failure)
{
  auto fail = [&](const char *text) -> bool {
    if (failure) failure->assign(text);
    session.reset();
    return false;
  };
  std::array<uint8_t, prodigyManagementHelloBytes> hello = {};
  if (!prodigyManagementClientHello(session, binding, prodigyManagementWallMs(), hello)) return fail("management hello failed");
  if (!prodigyManagementWriteAll(fd, hello.data(), hello.size(), deadlineMs)) return fail("management hello write failed");
  std::array<uint8_t, prodigyManagementReplyBytes> reply = {};
  if (!prodigyManagementReadExact(fd, reply.data(), reply.size(), deadlineMs)) return fail("management endpoint closed or timed out before its reply");
  String confirmation = {};
  if (!prodigyManagementClientFinish(session, reply.data(), reply.size(), confirmation)) return fail("management endpoint reply failed authentication");
  if (!prodigyManagementWriteAll(fd, confirmation.data(), confirmation.size(), deadlineMs)) return fail("management confirmation write failed");
  std::array<uint8_t, prodigyManagementConfirmationBytes> serverConfirmation = {};
  if (!prodigyManagementReadExact(fd, serverConfirmation.data(), serverConfirmation.size(), deadlineMs))
    return fail("management endpoint rejected the handshake");
  if (!prodigyManagementVerifyConfirmation(session, serverConfirmation.data(), serverConfirmation.size()) || !session.authenticated())
    return fail("management endpoint confirmation failed authentication");
  return true;
}

// Inbound AEGIS record reassembly. feed() appends ciphertext; next() yields
// one decrypted record at a time. Any malformed or unauthenticated record
// fails the session closed.
class ProdigyManagementRecordReader {
public:
  String inbound;

  enum class Result : uint8_t { needMore, application, close, failed };

  Result next(ProdigyAegisSession& session, String& plaintext)
  {
    plaintext.clear();
    if (inbound.size() - head < ProdigyAegisSession::headerBytes) { compact(); return Result::needMore; }
    uint32_t bytes = 0;
    if (!ProdigyAegisSession::recordSize(inbound.data() + head, uint32_t(inbound.size() - head), bytes)) return Result::failed;
    if (inbound.size() - head < bytes) { compact(); return Result::needMore; }
    ProdigyAegisSession::Record kind = ProdigyAegisSession::Record::close;
    if (!session.decrypt(inbound.data() + head, bytes, kind, plaintext)) return Result::failed;
    head += bytes;
    if (kind == ProdigyAegisSession::Record::application) return Result::application;
    if (kind == ProdigyAegisSession::Record::close) return Result::close;
    return Result::failed;
  }

  void clear(void)
  {
    inbound.clear();
    head = 0;
  }

private:
  uint64_t head = 0;

  void compact(void)
  {
    if (head == 0) return;
    String rest = {};
    if (inbound.size() > head) rest.append(inbound.data() + head, inbound.size() - head);
    inbound = std::move(rest);
    head = 0;
  }
};
