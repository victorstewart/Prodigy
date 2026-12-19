#include <atomic>
#include <prodigy/dev/tests/test_signal.h>
#include <services/debug.h>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <string>
#include <thread>
#include <prodigy/dev/tests/test_selector.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef PRODIGY_TEST_BINARY_DIR
#define PRODIGY_TEST_BINARY_DIR ""
#endif

#define PRODIGY_MOTHERSHIP_TEST_ACCESS 1
#define main mothership_main_disabled
#include <prodigy/mothership/mothership.cpp>
#undef main
#include <prodigy/dev/tests/prodigy_test_ssh_keys.h>
#include <prodigy/brain/mothership.management.runtime.h>
#include <prodigy/dev/tests/container_store_test_root.h>

class TestSuite {
public:

  int failed = 0;

  void expect(bool condition, const char *name)
  {
    if (condition)
    {
      basics_log("PASS: %s\n", name);
    }
    else
    {
      basics_log("FAIL: %s\n", name);
      failed += 1;
    }
  }
};

struct MothershipWireHeader {
  uint32_t size = 0;
  uint16_t topic = 0;
  uint8_t padding = 0;
  uint8_t headerSize = 0;
};

static_assert(sizeof(MothershipWireHeader) == 8);

struct ControlServerState {
  std::atomic<bool> stopRequested = false;
  uint32_t acceptCount = 0;
  String failure;
};

class ScopedUnixListener {
public:

  String path;
  int fd = -1;

  ~ScopedUnixListener()
  {
    if (fd >= 0)
    {
      ::close(fd);
    }

    if (path.size() > 0)
    {
      (void)::unlink(path.c_str());
    }
  }
};

static uint16_t reserveLoopbackPort(void)
{
  int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0)
  {
    return 0;
  }

  sockaddr_in address = {};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (::bind(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0)
  {
    ::close(fd);
    return 0;
  }

  sockaddr_in bound = {};
  socklen_t boundSize = sizeof(bound);
  bool okay = ::getsockname(fd, reinterpret_cast<sockaddr *>(&bound), &boundSize) == 0;
  ::close(fd);
  return okay ? ntohs(bound.sin_port) : 0;
}

// These cases test fallback order, not latency. Each SSH attempt opens a PAM
// session on the host (pam_systemd registers it with logind), which took
// longer than 2 s on a loaded shared host and timed the channel open out
// (libssh2 error -9). The bound only guards against a hang.
static constexpr int remoteSSHSessionGuardMs = 15'000;

class ScopedControlSSHD {
public:

  String root = {};
  String hostPublicKeyOpenSSH = {};
  String failure = {};
  uint16_t port = 0;
  pid_t pid = -1;
  String logPath = {};

  // A remote-unix case that fails prints sshd's own account of the session.
  void printLogIf(bool failed, const char *caseName) const
  {
    if (failed == false || logPath.size() == 0) return;
    String log = {};
    Filesystem::openReadAtClose(-1, logPath, log);
    std::fprintf(stderr, "sshd log after %s failed:\n%.*s\n", caseName, int(log.size()), reinterpret_cast<const char *>(log.data()));
    std::fflush(stderr);
  }

  ScopedControlSSHD()
  {
    char scratch[] = "/tmp/prodigy-mothership-unix-sshd-XXXXXX";
    char *created = ::mkdtemp(scratch);
    if (created == nullptr)
    {
      failure.assign("failed to create sshd fixture directory"_ctv);
      return;
    }
    root.assign(created);

    String sshdPath = {};
    for (const char *candidate : {"/usr/sbin/sshd", "/usr/bin/sshd"})
    {
      if (::access(candidate, X_OK) == 0)
      {
        sshdPath.assign(candidate);
        break;
      }
    }
    if (sshdPath.size() == 0 || prodigyReadBootstrapSSHPublicKey(prodigyTestSSHDHostPrivateKeyPath(), hostPublicKeyOpenSSH, &failure) == false)
    {
      if (failure.size() == 0)
      {
        failure.assign("sshd fixture executable unavailable"_ctv);
      }
      return;
    }

    port = reserveLoopbackPort();
    if (port == 0)
    {
      failure.assign("failed to reserve sshd fixture port"_ctv);
      return;
    }

    String hostKeyPath = {};
    String authorizedKeysPath = {};
    String pidPath = {};
    String configPath = {};
    hostKeyPath.snprintf<"{}/host_ed25519_key"_ctv>(root);
    authorizedKeysPath.snprintf<"{}/authorized_keys"_ctv>(root);
    pidPath.snprintf<"{}/sshd.pid"_ctv>(root);
    logPath.snprintf<"{}/sshd.log"_ctv>(root);
    configPath.snprintf<"{}/sshd_config"_ctv>(root);
    std::error_code copyError = {};
    std::filesystem::copy_file(
        std::filesystem::path(prodigyTestSSHDHostPrivateKeyPath().c_str()),
        std::filesystem::path(hostKeyPath.c_str()),
        std::filesystem::copy_options::overwrite_existing,
        copyError);
    if (copyError || ::chmod(hostKeyPath.c_str(), 0600) != 0)
    {
      failure.assign("failed to prepare sshd fixture host key"_ctv);
      return;
    }
    copyError.clear();
    std::filesystem::copy_file(
        std::filesystem::path(prodigyTestClientSSHPublicKeyPath().c_str()),
        std::filesystem::path(authorizedKeysPath.c_str()),
        std::filesystem::copy_options::overwrite_existing,
        copyError);
    if (copyError || ::chmod(authorizedKeysPath.c_str(), 0600) != 0)
    {
      failure.assign("failed to prepare sshd fixture authorized keys"_ctv);
      return;
    }
    String config = {};
    // With UsePAM no, OpenSSH rejects any account whose shadow password starts
    // with "!" ("User root not allowed because account is locked"), even for
    // public-key auth. Hosts that lock root's password would then fail every
    // fixture login, so leave account checks to PAM, as the remote bootstrap
    // unit's sshd fixture already does.
    config.snprintf<"Port {itoa}\nListenAddress 127.0.0.1\nHostKey {}\nPidFile {}\nPermitRootLogin yes\nPubkeyAuthentication yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nChallengeResponseAuthentication no\nUsePAM yes\nStrictModes no\nAuthorizedKeysFile {}\nAllowStreamLocalForwarding yes\nLogLevel VERBOSE\n"_ctv>(
        uint64_t(port),
        hostKeyPath,
        pidPath,
        authorizedKeysPath);
    if (Filesystem::openWriteAtClose(-1, configPath, config) < 0)
    {
      failure.assign("failed to write sshd fixture config"_ctv);
      return;
    }

    pid = ::fork();
    if (pid == 0)
    {
      execl(sshdPath.c_str(), sshdPath.c_str(), "-D", "-e", "-f", configPath.c_str(), "-E", logPath.c_str(), nullptr);
      _exit(127);
    }
    if (pid < 0)
    {
      failure.assign("failed to fork sshd fixture"_ctv);
      return;
    }

    for (uint32_t attempt = 0; attempt < 60; ++attempt)
    {
      int fd = ::socket(AF_INET, SOCK_STREAM, 0);
      sockaddr_in address = {};
      address.sin_family = AF_INET;
      address.sin_port = htons(port);
      address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      bool ready = fd >= 0 && ::connect(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) == 0;
      if (fd >= 0)
      {
        ::close(fd);
      }
      if (ready)
      {
        return;
      }
      ::usleep(50 * 1000);
    }
    // Say why: whether sshd exited, and what it logged.
    int status = 0;
    const pid_t reaped = ::waitpid(pid, &status, WNOHANG);
    if (reaped == pid)
    {
      pid = -1;
    }
    String log = {};
    Filesystem::openReadAtClose(-1, logPath, log);
    failure.snprintf<"sshd fixture did not become ready on 127.0.0.1:{itoa} exited={itoa} status={itoa} log={}"_ctv>(
        uint64_t(port), uint64_t(reaped > 0), uint64_t(status), log);
  }

  ~ScopedControlSSHD()
  {
    if (pid > 0)
    {
      (void)prodigyTestKill(pid, SIGTERM);
      (void)::waitpid(pid, nullptr, 0);
    }
    if (root.size() > 0)
    {
      std::error_code ignored = {};
      std::filesystem::remove_all(std::filesystem::path(root.c_str()), ignored);
    }
  }

  bool ready(void) const
  {
    return pid > 0 && failure.size() == 0;
  }
};

static bool parseConnectivityFixture(String json, MothershipConnectivity& connectivity)
{
  json.need(simdjson::SIMDJSON_PADDING);
  simdjson::dom::parser parser;
  simdjson::dom::element doc;
  return parser.parse(json.data(), json.size()).get(doc) == simdjson::SUCCESS && parseMothershipConnectivityJSON(doc, connectivity, "connectivity");
}

static MachineConfig makeMachineConfig(const String& slug, MachineConfig::MachineKind kind, uint32_t nLogicalCores, uint32_t nMemoryMB, uint32_t nStorageMB)
{
  MachineConfig config = {};
  config.kind = kind;
  config.slug = slug;
  config.nLogicalCores = nLogicalCores;
  config.nMemoryMB = nMemoryMB;
  config.nStorageMB = nStorageMB;
  if (kind == MachineConfig::MachineKind::vm)
  {
    config.vmImageURI = "image://unit-test"_ctv;
  }
  return config;
}

static MothershipProdigyClusterControl makeUnixControl(const String& path)
{
  return MothershipProdigyClusterControl {
      .kind = MothershipClusterControlKind::unixSocket,
      .path = path};
}

static ClusterMachine makeTopologyMachine(const String& privateAddress, bool isBrain)
{
  ClusterMachine machine = {};
  machine.source = ClusterMachineSource::adopted;
  machine.backing = ClusterMachineBacking::owned;
  machine.lifetime = MachineLifetime::owned;
  machine.kind = MachineConfig::MachineKind::vm;
  machine.isBrain = isBrain;
  prodigyAppendUniqueClusterMachineAddress(machine.addresses.privateAddresses, privateAddress);
  // assign, not =: these may be literal views, and callers rewrite them.
  machine.ssh.address.assign(privateAddress);
  machine.ssh.user.assign("root"_ctv);
  machine.ssh.privateKeyPath.assign("/tmp/unit-test-key"_ctv);
  machine.ownership.mode = ClusterMachineOwnershipMode::wholeMachine;
  machine.totalLogicalCores = 4;
  machine.totalMemoryMB = 8192;
  machine.totalStorageMB = 65'536;
  machine.ownedLogicalCores = 4;
  machine.ownedMemoryMB = 8192;
  machine.ownedStorageMB = 65'536;
  return machine;
}

static ClusterMachine makeAdoptedMachine(const String& privateAddress, bool isBrain)
{
  ClusterMachine machine = {};
  machine.source = ClusterMachineSource::adopted;
  machine.backing = ClusterMachineBacking::owned;
  machine.lifetime = MachineLifetime::owned;
  machine.kind = MachineConfig::MachineKind::vm;
  machine.isBrain = isBrain;
  prodigyAppendUniqueClusterMachineAddress(machine.addresses.privateAddresses, privateAddress);
  // assign, not =: these may be literal views, and callers rewrite them.
  machine.ssh.address.assign(privateAddress);
  machine.ssh.user.assign("root"_ctv);
  machine.ssh.privateKeyPath.assign("/tmp/unit-test-key"_ctv);
  machine.ownership.mode = ClusterMachineOwnershipMode::hardCaps;
  machine.ownership.nLogicalCoresCap = 4;
  machine.ownership.nMemoryMBCap = 8192;
  machine.ownership.nStorageMBCap = 65'536;
  machine.ownedLogicalCores = 4;
  machine.ownedMemoryMB = 8192;
  machine.ownedStorageMB = 65'536;
  return machine;
}

static BrainConfig makeBrainConfig(uint128_t clusterUUID, uint32_t datacenterFragment, const String& slug)
{
  BrainConfig config = {};
  config.clusterUUID = clusterUUID;
  config.datacenterFragment = datacenterFragment;
  config.autoscaleIntervalSeconds = 30;
  MachineConfig machineConfig = makeMachineConfig(slug, MachineConfig::MachineKind::vm, 4, 8192, 65'536);
  config.configBySlug.insert_or_assign(machineConfig.slug, machineConfig);
  return config;
}

static bool readExact(int fd, uint8_t *buffer, size_t length, String& failure)
{
  while (length > 0)
  {
    ssize_t rc = ::recv(fd, buffer, length, 0);
    if (rc > 0)
    {
      buffer += size_t(rc);
      length -= size_t(rc);
      continue;
    }

    if (rc < 0 && errno == EINTR)
    {
      continue;
    }

    if (rc == 0)
    {
      failure.assign("unexpected eof while reading unix control frame"_ctv);
    }
    else
    {
      failure.snprintf<"recv failed: {}"_ctv>(String(std::strerror(errno)));
    }
    return false;
  }

  failure.clear();
  return true;
}

static bool sendAll(int fd, const String& frame, String& failure)
{
  const uint8_t *buffer = frame.data();
  size_t remaining = size_t(frame.size());

  while (remaining > 0)
  {
    ssize_t rc = ::send(fd, buffer, remaining, 0);
    if (rc > 0)
    {
      buffer += size_t(rc);
      remaining -= size_t(rc);
      continue;
    }

    if (rc < 0 && errno == EINTR)
    {
      continue;
    }

    failure.snprintf<"send failed: {}"_ctv>(String(std::strerror(errno)));
    return false;
  }

  failure.clear();
  return true;
}

static bool recvOneMessageFrame(int fd, String& frame, String& failure)
{
  MothershipWireHeader header = {};
  if (readExact(fd, reinterpret_cast<uint8_t *>(&header), sizeof(header), failure) == false)
  {
    return false;
  }

  if (header.size < sizeof(Message))
  {
    failure.assign("received framed message smaller than Message header"_ctv);
    return false;
  }

  frame.clear();
  frame.append(reinterpret_cast<uint8_t *>(&header), sizeof(header));

  uint32_t remaining = header.size - uint32_t(sizeof(header));
  if (remaining == 0)
  {
    failure.clear();
    return true;
  }

  uint8_t scratch[4096];
  while (remaining > 0)
  {
    uint32_t chunk = (remaining < sizeof(scratch)) ? remaining : uint32_t(sizeof(scratch));
    if (readExact(fd, scratch, chunk, failure) == false)
    {
      return false;
    }

    frame.append(scratch, chunk);
    remaining -= chunk;
  }

  failure.clear();
  return true;
}

static bool extractSerializedPayload(const String& frame, String& serialized, String& failure)
{
  if (frame.size() < sizeof(Message))
  {
    failure.assign("frame too small for Message"_ctv);
    return false;
  }

  Message *message = reinterpret_cast<Message *>(const_cast<uint8_t *>(frame.data()));
  uint8_t *cursor = message->args;
  Message::extractToStringView(cursor, serialized);
  if (cursor > message->terminal())
  {
    failure.assign("message payload overflow"_ctv);
    return false;
  }

  failure.clear();
  return true;
}

static bool decodeConfigureRequest(const String& frame, BrainConfig& config, String& failure)
{
  config = {};

  Message *message = reinterpret_cast<Message *>(const_cast<uint8_t *>(frame.data()));
  if (MothershipTopic(message->topic) != MothershipTopic::configure)
  {
    failure.assign("unexpected topic for configure request"_ctv);
    return false;
  }

  String serialized = {};
  if (extractSerializedPayload(frame, serialized, failure) == false)
  {
    return false;
  }

  if (BitseryEngine::deserializeSafe(serialized, config) == false)
  {
    failure.assign("configure request decode failed"_ctv);
    return false;
  }

  failure.clear();
  return true;
}

static bool decodeAddMachinesRequest(const String& frame, AddMachines& request, String& failure)
{
  request = {};

  Message *message = reinterpret_cast<Message *>(const_cast<uint8_t *>(frame.data()));
  if (MothershipTopic(message->topic) != MothershipTopic::addMachines)
  {
    failure.assign("unexpected topic for addMachines request"_ctv);
    return false;
  }

  String serialized = {};
  if (extractSerializedPayload(frame, serialized, failure) == false)
  {
    return false;
  }

  if (BitseryEngine::deserializeSafe(serialized, request) == false)
  {
    failure.assign("addMachines request decode failed"_ctv);
    return false;
  }

  failure.clear();
  return true;
}

static bool sendConfigureResponse(int fd, const BrainConfig& config, String& failure)
{
  String serialized = {};
  BrainConfig responseConfig = config;
  BitseryEngine::serialize(serialized, responseConfig);

  String response = {};
  Message::construct(response, MothershipTopic::configure, serialized);
  return sendAll(fd, response, failure);
}

static bool sendAddMachinesResponse(int fd, const AddMachines& responsePayload, String& failure)
{
  String serialized = {};
  AddMachines payloadCopy = responsePayload;
  BitseryEngine::serialize(serialized, payloadCopy);

  String response = {};
  Message::construct(response, MothershipTopic::addMachines, serialized);
  return sendAll(fd, response, failure);
}

static bool acceptNextClient(int listenerFD, ControlServerState& state, int& clientFD)
{
  clientFD = -1;

  while (state.stopRequested.load() == false)
  {
    struct pollfd pollFD = {};
    pollFD.fd = listenerFD;
    pollFD.events = POLLIN;

    int rc = ::poll(&pollFD, 1, 100);
    if (rc > 0 && (pollFD.revents & POLLIN))
    {
      clientFD = ::accept(listenerFD, nullptr, nullptr);
      if (clientFD >= 0)
      {
        state.acceptCount += 1;
        return true;
      }

      if (errno == EINTR)
      {
        continue;
      }

      state.failure.snprintf<"accept failed: {}"_ctv>(String(std::strerror(errno)));
      return false;
    }

    if (rc == 0)
    {
      continue;
    }

    if (rc < 0 && errno == EINTR)
    {
      continue;
    }

    state.failure.snprintf<"poll failed: {}"_ctv>(String(std::strerror(errno)));
    return false;
  }

  return false;
}

static bool handleConfigureStep(int clientFD, uint128_t expectedClusterUUID, uint32_t expectedDatacenterFragment, const String& expectedSlug, String& failure)
{
  String frame = {};
  if (recvOneMessageFrame(clientFD, frame, failure) == false)
  {
    return false;
  }

  BrainConfig config = {};
  if (decodeConfigureRequest(frame, config, failure) == false)
  {
    return false;
  }

  if (config.clusterUUID != expectedClusterUUID)
  {
    failure.assign("configure clusterUUID mismatch"_ctv);
    return false;
  }

  if (config.datacenterFragment != expectedDatacenterFragment)
  {
    failure.assign("configure datacenterFragment mismatch"_ctv);
    return false;
  }

  auto it = config.configBySlug.find(expectedSlug);
  if (it == config.configBySlug.end())
  {
    failure.assign("configure machine config slug missing"_ctv);
    return false;
  }

  return sendConfigureResponse(clientFD, config, failure);
}

static bool handleFetchTopologyStep(int clientFD, uint64_t expectedVersion, uint32_t expectedMachines, String& failure)
{
  String frame = {};
  if (recvOneMessageFrame(clientFD, frame, failure) == false)
  {
    return false;
  }

  AddMachines request = {};
  if (decodeAddMachinesRequest(frame, request, failure) == false)
  {
    return false;
  }

  if (request.adoptedMachines.empty() == false || request.readyMachines.empty() == false || request.removedMachines.empty() == false)
  {
    failure.assign("fetchTopology request unexpectedly carried machine mutations"_ctv);
    return false;
  }

  AddMachines response = {};
  response.success = true;
  response.hasTopology = true;
  response.topology.version = expectedVersion;
  for (uint32_t index = 0; index < expectedMachines; index += 1)
  {
    response.topology.machines.push_back(makeTopologyMachine("fd00::1"_ctv, true));
  }

  return sendAddMachinesResponse(clientFD, response, failure);
}

static bool handleApplyAddMachinesStep(int clientFD, uint64_t expectedFinalVersion, String& failure)
{
  String frame = {};
  if (recvOneMessageFrame(clientFD, frame, failure) == false)
  {
    return false;
  }

  AddMachines request = {};
  if (decodeAddMachinesRequest(frame, request, failure) == false)
  {
    return false;
  }

  if (request.adoptedMachines.size() != 1 || request.readyMachines.empty() == false || request.removedMachines.empty() == false)
  {
    failure.assign("applyAddMachines request shape mismatch"_ctv);
    return false;
  }

  const ClusterMachine& adopted = request.adoptedMachines[0];
  if (adopted.backing != ClusterMachineBacking::owned || adopted.cloud.schema.size() != 0 || adopted.ssh.address != "fd00::20"_ctv)
  {
    failure.assign("applyAddMachines adopted machine payload mismatch"_ctv);
    return false;
  }

  AddMachines progress = {};
  progress.isProgress = true;
  MachineProvisioningProgress provisioning = {};
  provisioning.cloud.schema = "aws-brain-vm"_ctv;
  provisioning.cloud.providerMachineType = "c7i-flex.large"_ctv;
  provisioning.cloud.cloudID = "i-progress"_ctv;
  provisioning.ssh.address = "fd00::20"_ctv;
  provisioning.ssh.port = 22;
  provisioning.ssh.user = "root"_ctv;
  provisioning.ssh.privateKeyPath = "/tmp/unit-test-key"_ctv;
  prodigyAppendUniqueClusterMachineAddress(provisioning.addresses.privateAddresses, "fd00::20"_ctv);
  provisioning.providerName = "brain-1"_ctv;
  provisioning.status = "bootstrap-started"_ctv;
  progress.provisioningProgress.push_back(provisioning);

  if (sendAddMachinesResponse(clientFD, progress, failure) == false)
  {
    return false;
  }

  std::this_thread::sleep_for(std::chrono::milliseconds(100));

  AddMachines finalResponse = {};
  finalResponse.success = true;
  finalResponse.hasTopology = true;
  finalResponse.topology.version = expectedFinalVersion;
  finalResponse.topology.machines.push_back(makeTopologyMachine("fd00::1"_ctv, true));
  finalResponse.topology.machines.push_back(makeTopologyMachine("fd00::20"_ctv, true));
  return sendAddMachinesResponse(clientFD, finalResponse, failure);
}

static bool createUnixListener(ScopedUnixListener& listener, String& failure)
{
  failure.clear();

  static std::atomic<uint64_t> unixListenerCounter = 0;
  char pathBuffer[sizeof(sockaddr_un::sun_path)] = {};
  std::snprintf(
      pathBuffer,
      sizeof(pathBuffer),
      "/tmp/prodigy-mship-%d-%llu.sock",
      int(::getpid()),
      (unsigned long long)unixListenerCounter.fetch_add(1, std::memory_order_relaxed));
  listener.path.assign(pathBuffer);

  (void)::unlink(listener.path.c_str());

  listener.fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
  if (listener.fd < 0)
  {
    failure.snprintf<"socket failed: {}"_ctv>(String(std::strerror(errno)));
    return false;
  }

  struct sockaddr_un address = {};
  address.sun_family = AF_UNIX;
  std::snprintf(address.sun_path, sizeof(address.sun_path), "%s", listener.path.c_str());
  socklen_t addressLen = socklen_t(sizeof(address.sun_family) + std::strlen(address.sun_path));

  if (::bind(listener.fd, reinterpret_cast<struct sockaddr *>(&address), addressLen) != 0)
  {
    failure.snprintf<"bind failed: {}"_ctv>(String(std::strerror(errno)));
    return false;
  }

  if (::listen(listener.fd, 16) != 0)
  {
    failure.snprintf<"listen failed: {}"_ctv>(String(std::strerror(errno)));
    return false;
  }

  return true;
}

static bool fileContainsLine(const String& path, const String& line)
{
  String contents = {};
  Filesystem::openReadAtClose(-1, path, contents);
  std::string text(reinterpret_cast<const char *>(contents.data()), contents.size());
  std::string needle(reinterpret_cast<const char *>(line.data()), line.size());
  while (needle.size() > 0 && (needle.back() == '\n' || needle.back() == '\r')) needle.pop_back();
  size_t start = 0;
  while (start <= text.size())
  {
    size_t end = text.find('\n', start);
    if (end == std::string::npos) end = text.size();
    if (text.compare(start, end - start, needle) == 0) return true;
    start = end + 1;
  }
  return false;
}

static void testPerClusterBootstrapSSHKey(TestSuite& suite)
{
  // Provider clusters: each createCluster generates its own key and accepts
  // no caller-supplied client key.
  MothershipProdigyCluster remoteA = {};
  remoteA.name.assign("bootstrap-key-a"_ctv);
  remoteA.deploymentMode = MothershipClusterDeploymentMode::remote;
  MothershipProdigyCluster remoteB = remoteA;
  remoteB.name.assign("bootstrap-key-b"_ctv);
  Vector<MothershipFirstContactKey> contacts = {};
  String failure = {};
  const bool preparedA = mothershipPrepareClusterBootstrapSSHKey(remoteA, contacts, &failure);
  const bool preparedB = mothershipPrepareClusterBootstrapSSHKey(remoteB, contacts, &failure);
  suite.expect(preparedA && preparedB && prodigyBootstrapSSHKeyPackageConfigured(remoteA.bootstrapSshKeyPackage) &&
                   Vault::validateSSHKeyPackageEd25519(remoteA.bootstrapSshKeyPackage, &failure),
               "bootstrap_key_create_generates_an_ed25519_cluster_key");
  suite.expect(remoteA.bootstrapSshKeyPackage.publicKeyOpenSSH.equals(remoteB.bootstrapSshKeyPackage.publicKeyOpenSSH) == false &&
                   remoteA.bootstrapSshKeyPackage.privateKeyOpenSSH.equals(remoteB.bootstrapSshKeyPackage.privateKeyOpenSSH) == false,
               "bootstrap_key_each_cluster_gets_a_distinct_key");
  suite.expect(remoteA.bootstrapSshPrivateKeyPath.equals(prodigyDefaultBootstrapSSHPrivateKeyPath()),
               "bootstrap_key_install_path_is_the_cluster_default");

  MothershipProdigyCluster supplied = {};
  supplied.name.assign("bootstrap-key-supplied"_ctv);
  supplied.deploymentMode = MothershipClusterDeploymentMode::remote;
  supplied.bootstrapSshKeyPackage = remoteA.bootstrapSshKeyPackage;
  suite.expect(mothershipPrepareClusterBootstrapSSHKey(supplied, contacts, &failure) == false &&
                   std::string(failure.c_str()).find("bootstrapSshKeyPackage is not accepted") != std::string::npos,
               "bootstrap_key_create_rejects_a_supplied_key_package");
  MothershipProdigyCluster suppliedPath = {};
  suppliedPath.name.assign("bootstrap-key-supplied-path"_ctv);
  suppliedPath.deploymentMode = MothershipClusterDeploymentMode::remote;
  suppliedPath.bootstrapSshPrivateKeyPath = prodigyTestClientSSHPrivateKeyPath();
  suite.expect(mothershipPrepareClusterBootstrapSSHKey(suppliedPath, contacts, &failure) == false &&
                   prodigyBootstrapSSHKeyPackageConfigured(suppliedPath.bootstrapSshKeyPackage) == false,
               "bootstrap_key_create_rejects_an_operator_key_for_a_provider_cluster");

  MothershipProdigyCluster testNoSSH = {};
  testNoSSH.name.assign("bootstrap-key-test"_ctv);
  testNoSSH.deploymentMode = MothershipClusterDeploymentMode::test;
  suite.expect(mothershipPrepareClusterBootstrapSSHKey(testNoSSH, contacts, &failure) &&
                   prodigyBootstrapSSHKeyPackageConfigured(testNoSSH.bootstrapSshKeyPackage) == false &&
                   testNoSSH.bootstrapSshPrivateKeyPath.size() == 0,
               "bootstrap_key_test_cluster_without_ssh_is_unaffected");
  MothershipProdigyCluster testSpare = testNoSSH;
  testSpare.test.spareMachineCount = 1;
  suite.expect(mothershipPrepareClusterBootstrapSSHKey(testSpare, contacts, &failure) &&
                   prodigyBootstrapSSHKeyPackageConfigured(testSpare.bootstrapSshKeyPackage),
               "bootstrap_key_test_cluster_with_ssh_spares_gets_its_own_key");

  // Local clusters: the operator key leaves the record and is kept only as
  // the first-contact key for each adopted machine.
  ScopedControlSSHD sshd = {};
  suite.expect(sshd.ready(), "bootstrap_key_sshd_fixture_ready");
  if (sshd.ready() == false) basics_log("sshd fixture failure: %s\n", sshd.failure.c_str());
  if (sshd.ready() == false) return;
  String authorizedKeysPath = {};
  authorizedKeysPath.snprintf<"{}/authorized_keys"_ctv>(sshd.root);

  MothershipProdigyCluster local = {};
  local.name.assign("bootstrap-key-local"_ctv);
  local.deploymentMode = MothershipClusterDeploymentMode::local;
  local.bootstrapSshUser.assign("root"_ctv);
  local.bootstrapSshPrivateKeyPath = prodigyTestClientSSHPrivateKeyPath();
  MothershipProdigyClusterMachine adopted = {};
  adopted.ssh.address.assign("127.0.0.1"_ctv);
  adopted.ssh.port = sshd.port;
  adopted.ssh.hostPublicKeyOpenSSH = sshd.hostPublicKeyOpenSSH;
  local.machines.push_back(adopted);
  suite.expect(mothershipPrepareClusterBootstrapSSHKey(local, contacts, &failure) && contacts.size() == 1 &&
                   contacts[0].operatorKeyPath.equals(prodigyTestClientSSHPrivateKeyPath()) &&
                   local.bootstrapSshPrivateKeyPath.equals(prodigyDefaultBootstrapSSHPrivateKeyPath()) &&
                   local.machines[0].ssh.privateKeyPath.equals(prodigyDefaultBootstrapSSHPrivateKeyPath()) &&
                   prodigyBootstrapSSHKeyPackageConfigured(local.bootstrapSshKeyPackage),
               "bootstrap_key_local_operator_key_is_first_contact_only");
  if (contacts.size() != 1) return;

  // Real sshd: the operator key is used once to install the cluster key; the
  // cluster key then logs in on its own.
  bool usedOperatorKey = false;
  suite.expect(mothershipInstallClusterBootstrapKey(contacts[0], local.bootstrapSshKeyPackage, authorizedKeysPath, &usedOperatorKey, &failure) &&
                   usedOperatorKey,
               "bootstrap_key_first_contact_installs_the_cluster_key");
  if (failure.size() > 0) std::fprintf(stderr, "DETAIL: bootstrap_key_install_failure='%s'\n", failure.c_str());
  suite.expect(fileContainsLine(authorizedKeysPath, local.bootstrapSshKeyPackage.publicKeyOpenSSH),
               "bootstrap_key_cluster_public_key_is_authorized");
  usedOperatorKey = true;
  suite.expect(mothershipInstallClusterBootstrapKey(contacts[0], local.bootstrapSshKeyPackage, authorizedKeysPath, &usedOperatorKey, &failure) &&
                   usedOperatorKey == false,
               "bootstrap_key_installed_cluster_key_needs_no_operator_key");

  // Withdraw the operator key: the cluster key alone still reaches the
  // machine through the cluster's normal connect path.
  (void)Filesystem::openWriteAtClose(-1, authorizedKeysPath, local.bootstrapSshKeyPackage.publicKeyOpenSSH);
  MothershipProdigyClusterMachine stored = local.machines[0];
  stored.ssh.user.assign("root"_ctv);
  LIBSSH2_SESSION *session = nullptr;
  int fd = -1;
  suite.expect(mothershipConnectSSHSession(stored, session, fd, &failure, &local.bootstrapSshKeyPackage, &local.bootstrapSshPrivateKeyPath),
               "bootstrap_key_cluster_connect_uses_only_the_cluster_key");
  mothershipCloseSSHSession(session, fd);
  MothershipProdigyClusterMachine operatorOnly = stored;
  operatorOnly.ssh.privateKeyPath = prodigyTestClientSSHPrivateKeyPath();
  suite.expect(mothershipConnectSSHSession(operatorOnly, session, fd, &failure) == false,
               "bootstrap_key_operator_key_no_longer_authorized");
  mothershipCloseSSHSession(session, fd);

  // Another cluster's key cannot reach this cluster's machine.
  MothershipFirstContactKey foreign = contacts[0];
  foreign.operatorKeyPath = prodigyTestClientSSHPrivateKeyPath();
  suite.expect(mothershipInstallClusterBootstrapKey(foreign, remoteB.bootstrapSshKeyPackage, authorizedKeysPath, &usedOperatorKey, &failure) == false,
               "bootstrap_key_foreign_cluster_key_and_revoked_operator_key_are_refused");

  // setLocalClusterMembership: declared machines keep their stored path; a
  // new machine is installed with the operator key named in the request.
  MothershipProdigyCluster current = local;
  MothershipProdigyCluster desired = local;
  MothershipProdigyClusterMachine added = adopted;
  added.ssh.address.assign("127.0.0.2"_ctv);
  desired.machines.push_back(added);
  desired.bootstrapSshKeyPackage.clear();
  suite.expect(mothershipPrepareLocalMembershipBootstrapSSHKey(current, desired, prodigyTestClientSSHPrivateKeyPath(), contacts, &failure) &&
                   contacts.size() == 1 && contacts[0].ssh.address.equals("127.0.0.2"_ctv) &&
                   desired.bootstrapSshKeyPackage.publicKeyOpenSSH.equals(local.bootstrapSshKeyPackage.publicKeyOpenSSH) &&
                   desired.machines[1].ssh.privateKeyPath.equals(prodigyDefaultBootstrapSSHPrivateKeyPath()),
               "bootstrap_key_membership_installs_only_new_machines_with_the_cluster_key");
  MothershipProdigyCluster seedOnly = local;
  seedOnly.machines.clear();
  seedOnly.bootstrapSshKeyPackage.clear();
  seedOnly.bootstrapSshPrivateKeyPath.clear();
  MothershipProdigyCluster grown = seedOnly;
  grown.machines.push_back(added);
  suite.expect(mothershipPrepareLocalMembershipBootstrapSSHKey(seedOnly, grown, prodigyTestClientSSHPrivateKeyPath(), contacts, &failure) &&
                   prodigyBootstrapSSHKeyPackageConfigured(grown.bootstrapSshKeyPackage) &&
                   grown.bootstrapSshKeyPackage.publicKeyOpenSSH.equals(local.bootstrapSshKeyPackage.publicKeyOpenSSH) == false,
               "bootstrap_key_membership_generates_a_key_for_a_cluster_without_one");
}

int main(void)
{
  if (prodigyTestSelectorsKnown("PRODIGY_TEST_ONLY", {
        "deploy-wait",
        "empty-local-upgrade",
        "lan-receipt-validation"}) == false) return 2;
  if (ContainerStoreTestRoot::install() == false) return EXIT_FAILURE;
  TestSuite suite;
  testPerClusterBootstrapSSHKey(suite);
  Mothership mothership = {};

  // Management endpoint (local/test cluster): reachable endpoint carries the
  // control stream; a closed port or wrong pins fall back to the local unix
  // control socket automatically.
  {
    String failure = {};
    ScopedUnixListener control = {};
    suite.expect(createUnixListener(control, failure), "management_endpoint_control_listener");
    MothershipProdigyCluster cluster = {};
    cluster.name.assign("management-endpoint-local"_ctv);
    cluster.clusterUUID = 0x5151;
    cluster.deploymentMode = MothershipClusterDeploymentMode::test;
    cluster.controls.push_back(makeUnixControl(control.path));
    (void)mothershipManagementEndpointParseAddress("2602:fac0::9"_ctv, cluster.managementEndpoint.address);
    cluster.managementEndpoint.port = 4440;
    suite.expect(mothershipPinManagementEndpoint(cluster.managementEndpoint, &failure), "management_endpoint_pinned");
    MothershipManagementEndpointConfig half = {};
    suite.expect(mothershipManagementEndpointClusterHalf(cluster.managementEndpoint, half), "management_endpoint_cluster_half");
    OPENSSL_cleanse(cluster.managementEndpoint.pendingClusterStaticPrivateKey.data(), 32);

    auto runtimeConfig = [&](const std::array<uint8_t, 32>& psk) {
      ProdigyManagementEndpointRuntime::Config config = {};
      config.binding.clusterUUID = cluster.clusterUUID;
      config.binding.localPrivateKey = half.clusterStaticPrivateKey;
      config.binding.peerPublicKey = half.mothershipStaticPublicKey;
      config.binding.psk = psk;
      config.controlSocketPath.assign(control.path);
      config.handshakeTimeoutMs = 2'000;
      return config;
    };
    auto echoOnce = [&](ControlServerState& state, String& echoFailure) {
      int peer = -1;
      if (acceptNextClient(control.fd, state, peer))
      {
        String frame = {};
        if (recvOneMessageFrame(peer, frame, echoFailure)) (void)sendAll(peer, frame, echoFailure);
        ::close(peer);
      }
    };
    auto roundTrip = [&](MothershipSocket& socket) -> bool {
      ControlServerState state = {};
      String echoFailure = {};
      std::thread echo([&]() { echoOnce(state, echoFailure); });
      Message::construct(socket.wBuffer, MothershipTopic::pullClusterReport);
      const bool echoed = socket.send() && socket.recvExpectedTopic(MothershipTopic::pullClusterReport) != nullptr;
      socket.close();
      state.stopRequested = true;
      echo.join();
      return echoed && echoFailure.size() == 0;
    };

    ProdigyManagementEndpointRuntime runtime;
    suite.expect(runtime.start(runtimeConfig(half.psk), &failure), "management_endpoint_runtime_starts");
    runtime.setMaster(true);
    {
      MothershipSocket socket = {};
      suite.expect(socket.configureCluster(cluster, &failure), "management_endpoint_cluster_configures");
      // The echo fixture answers one frame; skip the expiry subscription.
      socket.unitTestSetExpectedClusterUUID(0);
      socket.unitTestOverrideManagementEndpointLoopbackPort(runtime.boundPort());
      socket.setRemoteIOTimeoutMs(3'000);
      const bool connected = socket.connect() == 0;
      suite.expect(connected && std::strcmp(socket.unitTestTransportModeName(), "managementEndpoint") == 0 &&
                       socket.unitTestManagementEndpointFallbackCount() == 0,
                   "management_endpoint_connects_through_endpoint");
      suite.expect(connected && roundTrip(socket) && runtime.counters.authenticated.load() == 1,
                   "management_endpoint_request_round_trips");
    }
    {
      MothershipSocket socket = {};
      (void)socket.configureCluster(cluster, &failure);
      // The echo fixture answers one frame; skip the expiry subscription.
      socket.unitTestSetExpectedClusterUUID(0);
      socket.unitTestOverrideManagementEndpointLoopbackPort(reserveLoopbackPort());
      socket.setRemoteIOTimeoutMs(3'000);
      const bool connected = socket.connect() == 0;
      suite.expect(connected && std::strcmp(socket.unitTestTransportModeName(), "localUnix") == 0 &&
                       socket.unitTestManagementEndpointFallbackCount() == 1,
                   "management_endpoint_blocked_falls_back_to_local_unix");
      suite.expect(connected && roundTrip(socket), "management_endpoint_fallback_round_trips");
      // A reconnect tries the endpoint first again.
      const uint32_t attempts = socket.unitTestManagementEndpointConnectAttempts();
      ControlServerState state = {};
      std::thread accept([&]() { int peer = -1; if (acceptNextClient(control.fd, state, peer)) ::close(peer); });
      const bool reconnected = socket.connect() == 0;
      for (int spin = 0; spin < 200 && reconnected && state.acceptCount == 0; ++spin)
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
      socket.close();
      state.stopRequested = true;
      accept.join();
      suite.expect(reconnected && socket.unitTestManagementEndpointConnectAttempts() == attempts + 1,
                   "management_endpoint_reconnect_retries_endpoint_first");
    }
    {
      std::array<uint8_t, 32> wrongPSK = half.psk;
      wrongPSK[0] ^= 0x55;
      ProdigyManagementEndpointRuntime wrong;
      suite.expect(wrong.start(runtimeConfig(wrongPSK), &failure), "management_endpoint_wrong_pin_runtime_starts");
      wrong.setMaster(true);
      MothershipSocket socket = {};
      (void)socket.configureCluster(cluster, &failure);
      // The echo fixture answers one frame; skip the expiry subscription.
      socket.unitTestSetExpectedClusterUUID(0);
      socket.unitTestOverrideManagementEndpointLoopbackPort(wrong.boundPort());
      socket.setRemoteIOTimeoutMs(3'000);
      const bool connected = socket.connect() == 0;
      for (int spin = 0; spin < 200 && wrong.counters.rejectedAuthentication.load() == 0; ++spin)
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
      suite.expect(connected && std::strcmp(socket.unitTestTransportModeName(), "localUnix") == 0 &&
                       wrong.counters.rejectedAuthentication.load() == 1,
                   "management_endpoint_wrong_pins_fall_back_to_local_unix");
      suite.expect(connected && roundTrip(socket), "management_endpoint_wrong_pins_fallback_round_trips");
      wrong.stop();
    }
    {
      // The bootstrap control path never uses the endpoint.
      MothershipSocket socket = {};
      suite.expect(socket.configureClusterBootstrapControl(cluster, &failure) && socket.connect() == 0 &&
                       socket.unitTestManagementEndpointConnectAttempts() == 0 &&
                       std::strcmp(socket.unitTestTransportModeName(), "localUnix") == 0,
                   "management_endpoint_not_used_for_bootstrap_control");
      socket.close();
    }
    runtime.stop();
    half.clear();
  }

  {
    constexpr std::string_view dropIn =
        "/etc/systemd/network/10-cloud-init-lan0.network.d/50-prodigy-cluster-lan-ipv6.conf";
    const uint32_t exactReceiptFailures =
        Mothership::unitTestLocalVMClusterLANIPv6ReceiptFailureMask(
            "lan0", "02:67:00:00:00:13", "fd91:6ddb:71b::/64",
            "fd91:6ddb:71b:0:cef7:c0ba:3de3:eeea/64", dropIn);
    if (exactReceiptFailures != 0)
      std::fprintf(stderr, "exact LAN receipt failure mask=%u\n", exactReceiptFailures);
    suite.expect(exactReceiptFailures == 0,
                 "local_vm_cluster_lan_ipv6_exact_owner_receipt_accepted");
    const uint32_t publicReceiptFailures =
        Mothership::unitTestLocalVMClusterLANIPv6ReceiptFailureMask(
            "lan0", "02:67:00:00:00:13", "2001:db8::/64",
            "2001:db8::13/64", dropIn);
    if (publicReceiptFailures != (1u << 8))
      std::fprintf(stderr, "public LAN receipt failure mask=%u\n", publicReceiptFailures);
    suite.expect(publicReceiptFailures == (1u << 8),
                 "local_vm_cluster_lan_ipv6_public_subnet_rejected_exactly");
  }
  {
    // `deploy --wait` waits for the terminal spinApplication frame even on
    // a test cluster, so a deployment the Brain fails after accepting it
    // fails the command; the target default and --submit-only are unchanged.
    // The wait is always bounded: 1800 s by default, or --wait=<seconds>.
    char target[] = "harness";
    char plan[] = "@plan.json";
    char blob[] = "app.zst";
    char waitFlag[] = "--wait";
    char waitBounded[] = "--wait=300";
    char waitZero[] = "--wait=0";
    char waitEmpty[] = "--wait=";
    char waitText[] = "--wait=5m";
    char waitHuge[] = "--wait=86401";
    char submitOnlyFlag[] = "--submit-only";
    char unknownFlag[] = "--follow";
    char *plain[] = {target, plan, blob, nullptr};
    char *waiting[] = {target, plan, blob, waitFlag, nullptr};
    char *bounded[] = {target, plan, blob, waitBounded, nullptr};
    char *zero[] = {target, plan, blob, waitZero, nullptr};
    char *empty[] = {target, plan, blob, waitEmpty, nullptr};
    char *text[] = {target, plan, blob, waitText, nullptr};
    char *huge[] = {target, plan, blob, waitHuge, nullptr};
    char *submitOnly[] = {target, plan, blob, submitOnlyFlag, nullptr};
    char *unknown[] = {target, plan, blob, unknownFlag, nullptr};
    char *both[] = {target, plan, blob, submitOnlyFlag, waitFlag, nullptr};
    MothershipDeployWait wait = MothershipDeployWait::submitOnly;
    uint32_t waitSeconds = 7;
    suite.expect(mothershipParseDeployWait(3, plain, wait, waitSeconds) && wait == MothershipDeployWait::targetDefault &&
                     waitSeconds == 1800 && mothershipDeployReturnsAfterInitialSpinOkay(true, wait) &&
                     mothershipDeployReturnsAfterInitialSpinOkay(false, wait) == false,
                 "deploy_default_bounds_outcome_wait_and_preserves_test_cluster_acceptance");
    suite.expect(mothershipParseDeployWait(4, waiting, wait, waitSeconds) && wait == MothershipDeployWait::outcome &&
                     mothershipDeployReturnsAfterInitialSpinOkay(true, wait) == false &&
                     mothershipDeployReturnsAfterInitialSpinOkay(false, wait) == false,
                 "deploy_wait_waits_for_the_outcome_on_a_test_cluster");
    suite.expect(mothershipParseDeployWait(4, waiting, wait, waitSeconds) && waitSeconds == mothershipDeployWaitDefaultSeconds &&
                     mothershipParseDeployWait(4, bounded, wait, waitSeconds) && wait == MothershipDeployWait::outcome &&
                     waitSeconds == 300,
                 "deploy_wait_always_has_a_bound");
    suite.expect(mothershipParseDeployWait(4, zero, wait, waitSeconds) == false &&
                     mothershipParseDeployWait(4, empty, wait, waitSeconds) == false &&
                     mothershipParseDeployWait(4, text, wait, waitSeconds) == false &&
                     mothershipParseDeployWait(4, huge, wait, waitSeconds) == false,
                 "deploy_wait_rejects_an_unbounded_or_malformed_bound");
    suite.expect(mothershipParseDeployWait(4, submitOnly, wait, waitSeconds) && wait == MothershipDeployWait::submitOnly &&
                     waitSeconds == 0 && mothershipDeployReturnsAfterInitialSpinOkay(false, wait),
                 "deploy_submit_only_returns_on_acceptance");
    suite.expect(mothershipParseDeployWait(4, unknown, wait, waitSeconds) == false &&
                     mothershipParseDeployWait(5, both, wait, waitSeconds) == false,
                 "deploy_rejects_an_unknown_or_second_wait_flag");

    // The outcome wait itself, against a Brain stream that sends one
    // progress frame and then (a) nothing, (b) the halt, (c) closes.  The
    // silent Brain closes its end after 5 s, so an unbounded wait ends as a
    // stream failure rather than hanging this test.
    constexpr uint64_t deploymentID = 11540474045136898ULL;
    auto spinFrame = [](SpinApplicationResponseCode code, const String& message) -> String {
      String frame = {};
      Message::construct(frame, MothershipTopic::spinApplication, uint8_t(code), message);
      return frame;
    };
    const String progressText = "architected instances onto machines. now beginning to schedule."_ctv;
    const String haltText =
        "stateful in-place update halted: member of shard group 0 (container 1): did not report healthy"_ctv;
    enum class BrainEnd : uint8_t { silent, halt, close };
    auto runOutcome = [&](BrainEnd end, int64_t waitMs, String& failure, int64_t& elapsedMs) -> MothershipDeployOutcome {
      int pair[2] = {-1, -1};
      if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) != 0)
      {
        failure.assign("socketpair failed"_ctv);
        return MothershipDeployOutcome::streamEnded;
      }
      std::thread brain([&, brainFD = pair[1]]() {
        String ignored = {};
        (void)sendAll(brainFD, spinFrame(SpinApplicationResponseCode::progress, progressText), ignored);
        if (end == BrainEnd::halt)
        {
          (void)sendAll(brainFD, spinFrame(SpinApplicationResponseCode::failed, haltText), ignored);
        }
        if (end == BrainEnd::silent)
        {
          pollfd descriptor = {brainFD, POLLIN, 0};
          (void)::poll(&descriptor, 1, 5000);
        }
        ::close(brainFD);
      });
      MothershipDeployOutcome outcome = MothershipDeployOutcome::finished;
      {
        MothershipSocket socket = {};
        socket.unitTestAdoptLocalTransportFD(pair[0]);
        const int64_t startMs = Time::now<TimeResolution::ms>();
        outcome = mothershipAwaitDeploymentOutcome(socket, deploymentID, waitMs, false, failure);
        elapsedMs = Time::now<TimeResolution::ms>() - startMs;
      }
      brain.join();
      return outcome;
    };
    String failure = {};
    int64_t elapsedMs = 0;
    MothershipDeployOutcome outcome = runOutcome(BrainEnd::silent, 1000, failure, elapsedMs);
    suite.expect(outcome == MothershipDeployOutcome::timedOut && elapsedMs >= 900 && elapsedMs < 4000 &&
                     failure.equal("deploy --wait: deployment 11540474045136898 reached no outcome within 1 s of its acceptance; "
                                   "last progress: architected instances onto machines. now beginning to schedule."_ctv),
                 "deploy_wait_is_bounded_and_fails_by_name");
    outcome = runOutcome(BrainEnd::halt, 30'000, failure, elapsedMs);
    suite.expect(outcome == MothershipDeployOutcome::rejected && failure.equal(haltText) && elapsedMs < 4000,
                 "deploy_wait_reports_the_brains_halt_reason");
    outcome = runOutcome(BrainEnd::close, 30'000, failure, elapsedMs);
    suite.expect(outcome == MothershipDeployOutcome::streamEnded && elapsedMs < 4000 &&
                     failure.size() > 0 &&
                     std::string(reinterpret_cast<const char *>(failure.data()), size_t(failure.size()))
                             .rfind("the Brain's deployment stream ended before deployment 11540474045136898 reached an outcome: ", 0) == 0,
                 "deploy_wait_names_a_stream_that_ends_first");
  }
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY");
      only != nullptr && std::strcmp(only, "deploy-wait") == 0)
  {
    std::fprintf(stderr, "deploy-wait failed=%d\n", suite.failed);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY");
      only != nullptr && std::strcmp(only, "lan-receipt-validation") == 0)
  {
    std::fprintf(stderr, "lan-receipt-validation failed=%d\n", suite.failed);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }

  {
    MothershipProdigyCluster cluster = {};
    cluster.clusterUUID = 123;
    cluster.deploymentMode = MothershipClusterDeploymentMode::local;
    MothershipUpgradeAdmissionReport report = {};
    report.clusterUUID = cluster.clusterUUID;
    suite.expect(Mothership::unitTestNoManagedPublicWorkloads(&cluster, report),
                 "upgrade_local_empty_exact_registered_cluster");
    report.clusterUUID = 124;
    suite.expect(!Mothership::unitTestNoManagedPublicWorkloads(&cluster, report),
                 "upgrade_local_empty_wrong_cluster_rejected");
    report.clusterUUID = cluster.clusterUUID;
    report.activeDeploymentCount = 1;
    suite.expect(!Mothership::unitTestNoManagedPublicWorkloads(&cluster, report),
                 "upgrade_local_nonempty_rejected");
    suite.expect(!Mothership::unitTestActiveWorkloadInterruptionAccepted(&cluster, report, false),
                 "upgrade_local_nonempty_requires_explicit_interruption_acceptance");
    suite.expect(Mothership::unitTestActiveWorkloadInterruptionAccepted(&cluster, report, true),
                 "upgrade_local_nonempty_explicit_interruption_acceptance");
    report.activeDeploymentCount = 0;
    suite.expect(!Mothership::unitTestActiveWorkloadInterruptionAccepted(&cluster, report, true),
                 "upgrade_local_empty_cannot_claim_active_workload_interruption");
    suite.expect(!Mothership::unitTestNoManagedPublicWorkloads(nullptr, report),
                 "upgrade_unregistered_cluster_rejected");
    report.activeDeploymentCount = 1;
    suite.expect(!Mothership::unitTestActiveWorkloadInterruptionAccepted(nullptr, report, true),
                 "upgrade_unregistered_cluster_cannot_accept_active_workload_interruption");
    cluster.deploymentMode = MothershipClusterDeploymentMode::test;
    suite.expect(!Mothership::unitTestActiveWorkloadInterruptionAccepted(&cluster,report,true),
                 "upgrade_test_requires_registered_test_configuration");
    cluster.test.specified = true;
    suite.expect(!Mothership::unitTestActiveWorkloadInterruptionAccepted(&cluster,report,false),
                 "upgrade_test_requires_explicit_interruption_acceptance");
    suite.expect(Mothership::unitTestActiveWorkloadInterruptionAccepted(&cluster,report,true),
                 "upgrade_test_registered_active_workload_interruption_accepted");
    report.clusterUUID += 1;
    suite.expect(!Mothership::unitTestActiveWorkloadInterruptionAccepted(&cluster,report,true),
                 "upgrade_test_foreign_cluster_interruption_rejected");
    report.clusterUUID = cluster.clusterUUID;
    report.activeDeploymentCount = 0;
    cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    suite.expect(Mothership::unitTestNoManagedPublicWorkloads(&cluster, report),
                 "upgrade_remote_empty_receipt_preserved");
  }
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY");
      only != nullptr && std::strcmp(only, "empty-local-upgrade") == 0)
  {
    std::fprintf(stderr, "empty-local-upgrade failed=%d\n", suite.failed);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }

#if PRODIGY_DEBUG
  {
    MothershipConnectivity connectivity = {};
    suite.expect(parseConnectivityFixture("{\"kind\":\"ssh\"}"_ctv, connectivity) && connectivity.kind == MothershipConnectivityKind::ssh, "mothership_connectivity_parse_ssh_without_artifact");
    suite.expect(parseConnectivityFixture("{\"kind\":\"ssh\",\"providerContainerBlobPath\":\"x\"}"_ctv, connectivity) == false, "mothership_connectivity_parse_ssh_rejects_retired_tunnel_fields");
    // The tunnel-provider connectivity was removed; its kind is rejected.
    suite.expect(parseConnectivityFixture("{\"kind\":\"tunnelProvider\"}"_ctv, connectivity) == false, "mothership_connectivity_parse_rejects_retired_tunnel_provider_kind");
    suite.expect(parseConnectivityFixture("{\"kind\":\"tunnelProvider\",\"providerContainerBlobPath\":\"x\",\"dialEndpoint\":\"control.example.net:443\",\"egressHost\":\"1.1.1.1\",\"egressPort\":443}"_ctv, connectivity) == false, "mothership_connectivity_parse_rejects_retired_tunnel_provider_spec");

  }

#endif

  ScopedUnixListener listener = {};
  String setupFailure = {};
  bool listenerReady = createUnixListener(listener, setupFailure);
  suite.expect(listenerReady, "unix_listener_created");
  if (listenerReady == false)
  {
    if (setupFailure.size() > 0)
    {
      basics_log("listener setup failure: %s\n", setupFailure.c_str());
    }
    return EXIT_FAILURE;
  }

  {
    int pair[2] = {-1, -1};
    bool pairReady = ::socketpair(
        AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0;
    suite.expect(pairReady, "unix_control_broken_peer_fixture_created");
    if (pairReady)
    {
      ::close(pair[1]);
      pair[1] = -1;
      pid_t child = ::fork();
      if (child == 0)
      {
        struct sigaction action = {};
        action.sa_handler = SIG_DFL;
        ::sigemptyset(&action.sa_mask);
        (void)::sigaction(SIGPIPE, &action, nullptr);
        sigset_t signals = {};
        ::sigemptyset(&signals);
        ::sigaddset(&signals, SIGPIPE);
        (void)::sigprocmask(SIG_UNBLOCK, &signals, nullptr);
        MothershipSocket socket = {};
        socket.unitTestAdoptLocalTransportFD(pair[0]);
        Message::construct(
            socket.wBuffer, MothershipTopic::pullClusterReport);
        errno = 0;
        bool sent = socket.send();
        _exit(sent == false && errno == EPIPE ? EXIT_SUCCESS : EXIT_FAILURE);
      }
      ::close(pair[0]);
      pair[0] = -1;
      int status = 0;
      bool waited = child > 0 && ::waitpid(child, &status, 0) == child;
      suite.expect(
          waited && WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS,
          "unix_control_broken_peer_send_returns_epipe_without_sigpipe");
    }
  }

  {
    int pair[2] = {-1, -1};
    bool pairReady = ::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0;
    suite.expect(pairReady, "credential_expiry_interleaved_fixture_created");
    if (pairReady)
    {
      constexpr uint128_t clusterUUID = 0x8a12;
      std::atomic<bool> sawSnapshotRequest = false;
      std::atomic<bool> sawOrdinaryRequest = false;
      std::atomic<bool> sawAcknowledgement = false;
      String serverFailure = {};
      std::thread server([&]() {
        String frame = {};
        if (recvOneMessageFrame(pair[1], frame, serverFailure) == false)
        {
          return;
        }
        Message *request = reinterpret_cast<Message *>(frame.data());
        if (MothershipTopic(request->topic) != MothershipTopic::credentialExpiryNotices)
        {
          serverFailure.assign("credential expiry subscription topic missing"_ctv);
          return;
        }
        uint8_t *args = request->args;
        String serialized = {};
        Message::extractToStringView(args, serialized);
        ApiCredentialExpiryNoticePayload subscription = {};
        if (args != request->terminal() ||
            BitseryEngine::deserializeSafe(serialized, subscription) == false ||
            subscription.clusterUUID != clusterUUID || subscription.requestSnapshot == false ||
            subscription.includeAcknowledged)
        {
          serverFailure.assign("credential expiry subscription payload invalid"_ctv);
          return;
        }
        sawSnapshotRequest.store(true);

        if (recvOneMessageFrame(pair[1], frame, serverFailure) == false)
        {
          return;
        }
        request = reinterpret_cast<Message *>(frame.data());
        if (MothershipTopic(request->topic) != MothershipTopic::addMachines)
        {
          serverFailure.assign("ordinary request missing after subscription"_ctv);
          return;
        }
        sawOrdinaryRequest.store(true);

        ApiCredentialExpiryNoticePayload notification = {};
        notification.clusterUUID = clusterUUID;
        notification.notice.stableID = 7;
        notification.notice.applicationID = 11;
        notification.notice.name.assign("maps"_ctv);
        notification.notice.provider.assign("turnstile"_ctv);
        notification.notice.generation = 3;
        notification.notice.deadlineMs = 1'700'000'000'000LL;
        notification.notice.createdAtMs = 1'699'000'000'000LL;
        notification.notice.severity = ApiCredentialExpirySeverity::warning;
        String serializedNotification = {};
        BitseryEngine::serialize(serializedNotification, notification);
        String notificationFrame = {};
        Message::construct(notificationFrame, MothershipTopic::credentialExpiryNotices, serializedNotification);
        if (sendAll(pair[1], notificationFrame, serverFailure) == false ||
            recvOneMessageFrame(pair[1], frame, serverFailure) == false)
        {
          return;
        }
        Message *acknowledgementMessage = reinterpret_cast<Message *>(frame.data());
        args = acknowledgementMessage->args;
        serialized.clear();
        Message::extractToStringView(args, serialized);
        ApiCredentialExpiryNoticePayload acknowledgement = {};
        if (MothershipTopic(acknowledgementMessage->topic) != MothershipTopic::credentialExpiryNotices ||
            args != acknowledgementMessage->terminal() ||
            BitseryEngine::deserializeSafe(serialized, acknowledgement) == false ||
            acknowledgement.clusterUUID != clusterUUID || acknowledgement.notice.stableID != notification.notice.stableID ||
            acknowledgement.notice.createdAtMs != notification.notice.createdAtMs || acknowledgement.requestSnapshot ||
            acknowledgement.acknowledge == false)
        {
          serverFailure.assign("credential expiry acknowledgement invalid"_ctv);
          return;
        }
        sawAcknowledgement.store(true);

        String response = {};
        Message::construct(response, MothershipTopic::addMachines);
        (void)sendAll(pair[1], response, serverFailure);
      });

      MothershipSocket socket = {};
      socket.unitTestSetExpectedClusterUUID(clusterUUID);
      socket.unitTestAdoptLocalTransportFD(pair[0]);
      pair[0] = -1;
      Message::construct(socket.wBuffer, MothershipTopic::addMachines);
      bool receivedOrdinaryResponse = socket.send() && socket.recvExpectedTopic(MothershipTopic::addMachines) != nullptr;
      socket.close();
      server.join();
      ::close(pair[1]);
      pair[1] = -1;
      suite.expect(receivedOrdinaryResponse, "credential_expiry_interleaved_notice_preserves_ordinary_response");
      suite.expect(sawSnapshotRequest.load() && sawOrdinaryRequest.load(), "credential_expiry_subscribes_before_first_ordinary_request");
      suite.expect(sawAcknowledgement.load(), "credential_expiry_notice_acknowledged_after_display");
      suite.expect(serverFailure.size() == 0, "credential_expiry_interleaved_wire_contract_valid");
    }
  }

  {
    int pair[2] = {-1, -1};
    bool pairReady = ::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0;
    suite.expect(pairReady, "credential_expiry_catalog_fixture_created");
    if (pairReady)
    {
      constexpr uint128_t clusterUUID = 0x8a13;
      std::atomic<bool> sawCatalogRequest = false;
      std::atomic<bool> sawCatalogAcknowledgement = false;
      String serverFailure = {};
      std::thread server([&]() {
        String frame = {};
        if (recvOneMessageFrame(pair[1], frame, serverFailure) == false)
        {
          return;
        }
        Message *request = reinterpret_cast<Message *>(frame.data());
        uint8_t *args = request->args;
        String serialized = {};
        Message::extractToStringView(args, serialized);
        ApiCredentialExpiryNoticePayload catalogRequest = {};
        if (MothershipTopic(request->topic) != MothershipTopic::credentialExpiryNotices ||
            args != request->terminal() || BitseryEngine::deserializeSafe(serialized, catalogRequest) == false ||
            catalogRequest.clusterUUID != clusterUUID || catalogRequest.requestSnapshot == false ||
            catalogRequest.includeAcknowledged == false)
        {
          serverFailure.assign("credential expiry catalog request invalid"_ctv);
          return;
        }
        sawCatalogRequest.store(true);

        ApiCredentialExpiryNoticePayload notification = {};
        notification.clusterUUID = clusterUUID;
        notification.notice.stableID = 8;
        notification.notice.applicationID = 12;
        notification.notice.name.assign("web"_ctv);
        notification.notice.provider.assign("sms"_ctv);
        notification.notice.generation = 4;
        notification.notice.deadlineMs = 1'700'000'000'001LL;
        notification.notice.createdAtMs = 1'699'000'000'001LL;
        notification.notice.severity = ApiCredentialExpirySeverity::expired;
        String serializedNotification = {};
        BitseryEngine::serialize(serializedNotification, notification);
        String notificationFrame = {};
        Message::construct(notificationFrame, MothershipTopic::credentialExpiryNotices, serializedNotification);
        if (sendAll(pair[1], notificationFrame, serverFailure) == false ||
            recvOneMessageFrame(pair[1], frame, serverFailure) == false)
        {
          return;
        }
        Message *acknowledgementMessage = reinterpret_cast<Message *>(frame.data());
        args = acknowledgementMessage->args;
        serialized.clear();
        Message::extractToStringView(args, serialized);
        ApiCredentialExpiryNoticePayload acknowledgement = {};
        if (MothershipTopic(acknowledgementMessage->topic) != MothershipTopic::credentialExpiryNotices ||
            args != acknowledgementMessage->terminal() || BitseryEngine::deserializeSafe(serialized, acknowledgement) == false ||
            acknowledgement.clusterUUID != clusterUUID || acknowledgement.notice.stableID != notification.notice.stableID ||
            acknowledgement.notice.createdAtMs != notification.notice.createdAtMs || acknowledgement.requestSnapshot ||
            acknowledgement.includeAcknowledged || acknowledgement.snapshotComplete || acknowledgement.acknowledge == false)
        {
          serverFailure.assign("credential expiry catalog acknowledgement invalid"_ctv);
          return;
        }
        sawCatalogAcknowledgement.store(true);

        ApiCredentialExpiryNoticePayload completion = {};
        completion.clusterUUID = clusterUUID;
        completion.snapshotComplete = true;
        String serializedCompletion = {};
        BitseryEngine::serialize(serializedCompletion, completion);
        String completionFrame = {};
        Message::construct(completionFrame, MothershipTopic::credentialExpiryNotices, serializedCompletion);
        (void)sendAll(pair[1], completionFrame, serverFailure);
      });

      MothershipSocket socket = {};
      socket.unitTestSetExpectedClusterUUID(clusterUUID);
      socket.unitTestAdoptLocalTransportFD(pair[0]);
      pair[0] = -1;
      bool catalogReceived = socket.requestCredentialExpiryCatalog();
      socket.close();
      server.join();
      ::close(pair[1]);
      pair[1] = -1;
      suite.expect(catalogReceived, "credential_expiry_catalog_receives_snapshot_complete");
      suite.expect(sawCatalogRequest.load() && sawCatalogAcknowledgement.load(), "credential_expiry_catalog_requests_history_and_acknowledges_unacknowledged");
      suite.expect(serverFailure.size() == 0, "credential_expiry_catalog_wire_contract_valid");
    }
  }

  {
    // A local Brain that accepts a budgeted request and never answers must
    // not hold Mothership past the caller's deadline. The peer closes after
    // two seconds so an unbounded read fails this check instead of hanging.
    int pair[2] = {-1, -1};
    bool pairReady = ::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0;
    suite.expect(pairReady, "local_unix_timeout_fixture_created");
    if (pairReady)
    {
      MothershipSocket socket = {};
      socket.unitTestAdoptLocalTransportFD(pair[0]);
      pair[0] = -1;
      socket.setRemoteIOTimeoutMs(25);
      std::thread silentPeer([fd = pair[1]]() {
        std::this_thread::sleep_for(std::chrono::seconds(2));
        (void)::shutdown(fd, SHUT_RDWR);
      });
      auto started = std::chrono::steady_clock::now();
      errno = 0;
      Message *response = socket.recvExpectedTopic(MothershipTopic::configure);
      const int recvErrno = errno;
      int elapsedMs = int(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count());
      silentPeer.join();
      socket.close();
      ::close(pair[1]);
      suite.expect(response == nullptr && recvErrno == ETIMEDOUT, "local_unix_budgeted_request_timeout_returns_etimedout");
      suite.expect(elapsedMs >= 15 && elapsedMs < 1000, "local_unix_budgeted_request_timeout_honors_deadline");
    }
  }

  {
    // A local Brain that stops reading must not hold a budgeted send. The
    // request is far larger than the socket buffer. The peer shuts down after
    // two seconds so an unbounded send fails this check instead of hanging.
    int pair[2] = {-1, -1};
    bool pairReady = ::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0;
    suite.expect(pairReady, "local_unix_send_timeout_fixture_created");
    if (pairReady)
    {
      MothershipSocket socket = {};
      socket.unitTestAdoptLocalTransportFD(pair[0]);
      pair[0] = -1;
      socket.setRemoteIOTimeoutMs(25);
      std::string bulk(8u << 20, 'x');
      String payload = {};
      payload.append(reinterpret_cast<const uint8_t *>(bulk.data()), bulk.size());
      Message::construct(socket.wBuffer, MothershipTopic::configure, payload);
      std::thread stalledPeer([fd = pair[1]]() {
        std::this_thread::sleep_for(std::chrono::seconds(2));
        (void)::shutdown(fd, SHUT_RDWR);
      });
      auto started = std::chrono::steady_clock::now();
      errno = 0;
      const bool sent = socket.send();
      const int sendErrno = errno;
      int elapsedMs = int(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count());
      stalledPeer.join();
      socket.close();
      ::close(pair[1]);
      suite.expect(sent == false && sendErrno == ETIMEDOUT, "local_unix_budgeted_send_timeout_returns_etimedout");
      suite.expect(elapsedMs >= 15 && elapsedMs < 1000, "local_unix_budgeted_send_timeout_honors_deadline");
    }
  }

  {
    // The createCluster incident: a new Brain accepts the `configure` request
    // and never replies. The whole request, retries included, must fail
    // within its budget. The fake Brain closes everything after eight seconds
    // so a regression fails this check instead of hanging the suite.
    ScopedUnixListener silentBrain = {};
    String silentFailure = {};
    bool silentReady = createUnixListener(silentBrain, silentFailure);
    suite.expect(silentReady, "silent_brain_listener_created");
    if (silentReady)
    {
      std::atomic<bool> stop = false;
      std::atomic<uint32_t> accepted = 0;
      std::thread fakeBrain([&]() {
        Vector<int> held;
        auto guard = std::chrono::steady_clock::now() + std::chrono::seconds(8);
        while (stop.load() == false && std::chrono::steady_clock::now() < guard)
        {
          pollfd descriptor = {silentBrain.fd, POLLIN, 0};
          if (::poll(&descriptor, 1, 20) > 0)
          {
            int fd = ::accept(silentBrain.fd, nullptr, nullptr);
            if (fd >= 0)
            {
              held.push_back(fd);
              accepted.fetch_add(1);
            }
          }
        }
        for (int fd : held)
        {
          (void)::shutdown(fd, SHUT_RDWR);
          ::close(fd);
        }
      });

      MothershipProdigyCluster silentCluster = {};
      silentCluster.name = "silent-brain-test"_ctv;
      silentCluster.deploymentMode = MothershipClusterDeploymentMode::local;
      silentCluster.controls.push_back(makeUnixControl(silentBrain.path));
      Mothership::unitTestOverrideClusterControlRetryBudgetMs(400);
      String failure = {};
      auto started = std::chrono::steady_clock::now();
      bool configured = mothership.unitTestConfigureSeedCluster(
          silentCluster, makeBrainConfig(uint128_t(0x5150), 21, "seed-brain"_ctv), &failure);
      int elapsedMs = int(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count());
      Mothership::unitTestOverrideClusterControlRetryBudgetMs(0);
      stop.store(true);
      fakeBrain.join();
      basics_log("silent brain configure elapsedMs=%d accepted=%u failure=%s\n",
                 elapsedMs, unsigned(accepted.load()), failure.c_str());
      suite.expect(configured == false && failure.size() > 0, "silent_brain_configure_fails");
      suite.expect(accepted.load() >= 1, "silent_brain_configure_reached_brain");
      suite.expect(elapsedMs >= 300 && elapsedMs < 3000, "silent_brain_configure_fails_within_budget");
    }
  }

  {
    // A wedged Brain that stops accepting fills its backlog. Connecting to it
    // must fail within the request budget instead of waiting for room. The
    // listener closes after eight seconds so a regression fails this check
    // instead of hanging the suite.
    ScopedUnixListener wedgedBrain = {};
    String wedgedFailure = {};
    bool wedgedReady = createUnixListener(wedgedBrain, wedgedFailure) && ::listen(wedgedBrain.fd, 0) == 0;
    suite.expect(wedgedReady, "wedged_brain_listener_created");
    Vector<int> backlog;
    bool backlogFull = false;
    for (uint32_t index = 0; wedgedReady && index < 64 && backlogFull == false; ++index)
    {
      int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
      if (fd < 0)
      {
        break;
      }
      struct sockaddr_un address = {};
      address.sun_family = AF_UNIX;
      std::snprintf(address.sun_path, sizeof(address.sun_path), "%s", wedgedBrain.path.c_str());
      if (::connect(fd, reinterpret_cast<struct sockaddr *>(&address), sizeof(address)) == 0)
      {
        backlog.push_back(fd);
        continue;
      }
      backlogFull = (errno == EAGAIN || errno == EWOULDBLOCK);
      ::close(fd);
    }
    suite.expect(backlogFull, "wedged_brain_backlog_full");
    if (backlogFull)
    {
      std::atomic<bool> stop = false;
      std::thread closer([&]() {
        auto guard = std::chrono::steady_clock::now() + std::chrono::seconds(8);
        while (stop.load() == false && std::chrono::steady_clock::now() < guard)
        {
          std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        if (stop.load() == false)
        {
          (void)::shutdown(wedgedBrain.fd, SHUT_RDWR);
          ::close(wedgedBrain.fd);
          wedgedBrain.fd = -1;
        }
      });

      MothershipProdigyCluster wedgedCluster = {};
      wedgedCluster.name = "wedged-brain-test"_ctv;
      wedgedCluster.deploymentMode = MothershipClusterDeploymentMode::local;
      wedgedCluster.controls.push_back(makeUnixControl(wedgedBrain.path));
      Mothership::unitTestOverrideClusterControlRetryBudgetMs(400);
      String failure = {};
      auto started = std::chrono::steady_clock::now();
      bool configured = mothership.unitTestConfigureSeedCluster(
          wedgedCluster, makeBrainConfig(uint128_t(0x5151), 22, "seed-brain"_ctv), &failure);
      int elapsedMs = int(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count());
      Mothership::unitTestOverrideClusterControlRetryBudgetMs(0);
      stop.store(true);
      closer.join();
      basics_log("wedged brain configure elapsedMs=%d failure=%s\n", elapsedMs, failure.c_str());
      suite.expect(configured == false && failure.size() > 0, "wedged_brain_configure_fails");
      suite.expect(elapsedMs >= 300 && elapsedMs < 3000, "wedged_brain_configure_fails_within_budget");
    }
    for (int fd : backlog)
    {
      ::close(fd);
    }
  }

  {
    int pair[2] = {-1, -1};
    bool pairReady = ::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0;
    suite.expect(pairReady, "remote_ssh_unix_timeout_fixture_created");
    if (pairReady)
    {
      MothershipSocket socket = {};
      socket.setRemoteIOTimeoutMs(25);
      bool adopted = socket.unitTestAdoptRemoteSshUnixTransportFD(pair[0]);
      pair[0] = -1;
      suite.expect(adopted, "remote_ssh_unix_timeout_transport_nonblocking");
      if (adopted)
      {
        auto started = std::chrono::steady_clock::now();
        errno = 0;
        Message *response = socket.recvExpectedTopic(MothershipTopic::addMachines);
        int elapsedMs = int(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count());
        suite.expect(response == nullptr && errno == ETIMEDOUT, "remote_ssh_unix_timeout_returns_etimedout");
        suite.expect(elapsedMs >= 15 && elapsedMs < 1000, "remote_ssh_unix_timeout_honors_deadline");
      }
      ::close(pair[1]);
    }
  }

  {
    const int failedBeforeRemoteUnix = suite.failed;
    ScopedControlSSHD sshd = {};
    suite.expect(sshd.ready(), "remote_ssh_unix_streamlocal_fixture_ready");
    if (sshd.ready() == false) basics_log("sshd fixture failure: %s\n", sshd.failure.c_str());
    ScopedUnixListener remoteListener = {};
    String remoteListenerFailure = {};
    bool remoteReady = createUnixListener(remoteListener, remoteListenerFailure);
    suite.expect(remoteReady, "remote_ssh_unix_listener_created");
    if (sshd.ready() && remoteReady)
    {
      uint16_t unavailablePort = reserveLoopbackPort();
      suite.expect(unavailablePort != 0, "remote_ssh_unix_streamlocal_unavailable_port_reserved");
      if (unavailablePort != 0)
      {
        auto makeRemoteBrain = [&](uint16_t port) {
          ClusterMachine machine = makeAdoptedMachine("127.0.0.1"_ctv, true);
          machine.ssh.address.assign("127.0.0.1"_ctv);
          machine.ssh.port = port;
          machine.ssh.user.assign("root"_ctv);
          suite.expect(machine.ssh.address.equals("127.0.0.1"_ctv) && machine.ssh.user.equals("root"_ctv),
                       "remote_ssh_unix_streamlocal_remote_brain_setup_holds");
          machine.ssh.privateKeyPath = prodigyTestClientSSHPrivateKeyPath();
          machine.ssh.hostPublicKeyOpenSSH = sshd.hostPublicKeyOpenSSH;
          return machine;
        };

        MothershipProdigyCluster fallbackCluster = {};
        fallbackCluster.name.assign("remote-ssh-unix-fallback"_ctv);
        fallbackCluster.deploymentMode = MothershipClusterDeploymentMode::remote;
        fallbackCluster.bootstrapSshUser.assign("root"_ctv);
        fallbackCluster.bootstrapSshPrivateKeyPath = prodigyTestClientSSHPrivateKeyPath();
        String missingSocketPath = remoteListener.path;
        missingSocketPath.append(".missing"_ctv);
        fallbackCluster.controls.push_back(makeUnixControl(missingSocketPath));
        fallbackCluster.controls.push_back(makeUnixControl(remoteListener.path));
        fallbackCluster.topology.machines.push_back(makeRemoteBrain(unavailablePort));
        fallbackCluster.topology.machines.push_back(makeRemoteBrain(sshd.port));
        String failure = {};
        Vector<MothershipProdigyClusterMachine> candidates = {};
        MothershipSocket fallbackSocket = {};
        suite.expect(fallbackSocket.configureCluster(fallbackCluster, &failure), "remote_ssh_unix_streamlocal_fallback_configures");
        fallbackSocket.setRemoteIOTimeoutMs(remoteSSHSessionGuardMs);
        bool connected = fallbackSocket.connect() == 0;
        suite.expect(connected, "remote_ssh_unix_streamlocal_fallback_skips_absent_remote_socket");
        if (connected)
        {
          ControlServerState state = {};
          String echoFailure = {};
          std::thread echo([&]() {
            int peer = -1;
            if (acceptNextClient(remoteListener.fd, state, peer))
            {
              String frame = {};
              if (recvOneMessageFrame(peer, frame, echoFailure))
                (void)sendAll(peer, frame, echoFailure);
              ::close(peer);
            }
          });
          Message::construct(fallbackSocket.wBuffer, MothershipTopic::pullClusterReport);
          bool echoed = fallbackSocket.send() && fallbackSocket.recvExpectedTopic(MothershipTopic::pullClusterReport) != nullptr;
          fallbackSocket.close();
          state.stopRequested = true;
          echo.join();
          suite.expect(echoed && echoFailure.size() == 0, "remote_ssh_unix_streamlocal_round_trip_after_fallback");
          suite.expect(fallbackSocket.unitTestPreferredRemoteMachineIndex() == 1,
                       "remote_ssh_unix_streamlocal_remembers_authenticated_fallback_candidate");
          ControlServerState reconnectState = {};
          std::thread reconnectAccept([&]() {
            int peer = -1;
            if (acceptNextClient(remoteListener.fd, reconnectState, peer))
            {
              ::close(peer);
            }
          });
          bool reconnected = fallbackSocket.connect() == 0;
          suite.expect(reconnected && fallbackSocket.unitTestPreferredRemoteMachineIndex() == 1,
                       "remote_ssh_unix_streamlocal_reconnect_prefers_authenticated_candidate");
          fallbackSocket.close();
          reconnectState.stopRequested = true;
          reconnectAccept.join();
        }

        // A remote cluster whose management endpoint is blocked falls back to
        // SSH into a cluster machine and the master's unix control socket.
        {
          MothershipProdigyCluster endpointCluster = fallbackCluster;
          endpointCluster.name.assign("remote-ssh-unix-management-endpoint-fallback"_ctv);
          endpointCluster.clusterUUID = 0x5252;
          (void)mothershipManagementEndpointParseAddress("2602:fac0::9"_ctv, endpointCluster.managementEndpoint.address);
          endpointCluster.managementEndpoint.port = 4440;
          const bool pinned = mothershipPinManagementEndpoint(endpointCluster.managementEndpoint, &failure);
          MothershipSocket endpointSocket = {};
          const bool configured = pinned && endpointSocket.configureCluster(endpointCluster, &failure);
          endpointSocket.unitTestSetExpectedClusterUUID(0);
          endpointSocket.unitTestOverrideManagementEndpointLoopbackPort(reserveLoopbackPort());
          endpointSocket.setRemoteIOTimeoutMs(remoteSSHSessionGuardMs);
          const bool connected = configured && endpointSocket.connect() == 0;
          suite.expect(connected && std::strcmp(endpointSocket.unitTestTransportModeName(), "remoteSshUnix") == 0 &&
                           endpointSocket.unitTestManagementEndpointFallbackCount() == 1,
                       "management_endpoint_blocked_falls_back_to_remote_ssh");
          if (connected)
          {
            ControlServerState state = {};
            String echoFailure = {};
            std::thread echo([&]() {
              int peer = -1;
              if (acceptNextClient(remoteListener.fd, state, peer))
              {
                String frame = {};
                if (recvOneMessageFrame(peer, frame, echoFailure)) (void)sendAll(peer, frame, echoFailure);
                ::close(peer);
              }
            });
            Message::construct(endpointSocket.wBuffer, MothershipTopic::pullClusterReport);
            const bool echoed = endpointSocket.send() && endpointSocket.recvExpectedTopic(MothershipTopic::pullClusterReport) != nullptr;
            endpointSocket.close();
            state.stopRequested = true;
            echo.join();
            suite.expect(echoed && echoFailure.size() == 0, "management_endpoint_remote_ssh_fallback_round_trips");
          }
          endpointCluster.managementEndpoint.clear();
        }

        // Local clusters keep the local Unix socket as their preferred control
        // path, but must reach an adopted remote Brain after local mastership
        // moves. The fixture shares one filesystem with sshd, so use the
        // test-only local-connect failure hook to model that remote boundary.
        MothershipProdigyCluster localMasterMovedCluster = {};
        localMasterMovedCluster.name.assign("local-unix-then-remote-ssh-fallback"_ctv);
        localMasterMovedCluster.deploymentMode = MothershipClusterDeploymentMode::local;
        localMasterMovedCluster.includeLocalMachine = true;
        localMasterMovedCluster.bootstrapSshUser.assign("root"_ctv);
        localMasterMovedCluster.bootstrapSshPrivateKeyPath = prodigyTestClientSSHPrivateKeyPath();
        localMasterMovedCluster.controls.push_back(makeUnixControl(remoteListener.path));
        localMasterMovedCluster.topology.machines.push_back(makeRemoteBrain(sshd.port));

        MothershipSocket localMasterMovedSocket = {};
        suite.expect(localMasterMovedSocket.configureCluster(localMasterMovedCluster, &failure), "local_unix_then_remote_ssh_fallback_configures");
        suite.expect(localMasterMovedSocket.unitTestRemoteMachines().size() == 1, "local_unix_then_remote_ssh_fallback_retains_remote_brain");
        localMasterMovedSocket.unitTestForceLocalUnixConnectionFailure(true);
        localMasterMovedSocket.setRemoteIOTimeoutMs(remoteSSHSessionGuardMs);

        auto roundTripAfterLocalMasterMoved = [&](const char *name) {
          bool connectedAfterFallback = localMasterMovedSocket.connect() == 0;
          suite.expect(connectedAfterFallback, name);
          if (connectedAfterFallback == false)
          {
            return;
          }

          ControlServerState state = {};
          String echoFailure = {};
          std::thread echo([&]() {
            int peer = -1;
            if (acceptNextClient(remoteListener.fd, state, peer))
            {
              String frame = {};
              if (recvOneMessageFrame(peer, frame, echoFailure))
                (void)sendAll(peer, frame, echoFailure);
              ::close(peer);
            }
          });
          Message::construct(localMasterMovedSocket.wBuffer, MothershipTopic::pullClusterReport);
          bool echoed = localMasterMovedSocket.send() && localMasterMovedSocket.recvExpectedTopic(MothershipTopic::pullClusterReport) != nullptr;
          localMasterMovedSocket.close();
          state.stopRequested = true;
          echo.join();
          suite.expect(echoed && echoFailure.size() == 0, "local_unix_then_remote_ssh_fallback_round_trip");
        };

        roundTripAfterLocalMasterMoved("local_unix_then_remote_ssh_fallback_connects_remote_master");
        uint32_t firstLocalAttemptCount = localMasterMovedSocket.unitTestLocalUnixConnectionAttempts();
        suite.expect(firstLocalAttemptCount == 1, "local_unix_then_remote_ssh_fallback_attempts_local_first");
        roundTripAfterLocalMasterMoved("local_unix_then_remote_ssh_fallback_reconnects_remote_master");
        suite.expect(localMasterMovedSocket.unitTestLocalUnixConnectionAttempts() == firstLocalAttemptCount + 1,
                     "local_unix_then_remote_ssh_fallback_retries_local_before_reconnect");

        MothershipProdigyCluster missingSocketCluster = fallbackCluster;
        missingSocketCluster.name.assign("remote-ssh-unix-missing-socket"_ctv);
        missingSocketCluster.topology.machines.clear();
        missingSocketCluster.topology.machines.push_back(makeRemoteBrain(sshd.port));
        missingSocketCluster.controls.clear();
        missingSocketCluster.controls.push_back(makeUnixControl(missingSocketPath));
        Mothership missingSocketMothership = {};
        suite.expect(missingSocketMothership.unitTestConfigureClusterSocket(missingSocketCluster, candidates, &failure), "remote_ssh_unix_streamlocal_missing_socket_configures");
        suite.expect(missingSocketMothership.unitTestConnectConfiguredSocket(failure) == false, "remote_ssh_unix_streamlocal_missing_socket_rejected_before_request");

        MothershipProdigyCluster unavailableCluster = fallbackCluster;
        unavailableCluster.name.assign("remote-ssh-unix-all-unavailable"_ctv);
        unavailableCluster.topology.machines.clear();
        unavailableCluster.topology.machines.push_back(makeRemoteBrain(unavailablePort));
        unavailableCluster.topology.machines.push_back(makeRemoteBrain(unavailablePort));
        Mothership unavailableMothership = {};
        suite.expect(unavailableMothership.unitTestConfigureClusterSocket(unavailableCluster, candidates, &failure), "remote_ssh_unix_all_unavailable_configures");
        suite.expect(unavailableMothership.unitTestConnectConfiguredSocket(failure) == false, "remote_ssh_unix_all_unavailable_fails_without_request");
      }
    }
    sshd.printLogIf(suite.failed > failedBeforeRemoteUnix, "a remote unix case");
  }

  {
    MothershipProdigyCluster remoteCluster = {};
    remoteCluster.name = "remote-candidate-test"_ctv;
    remoteCluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    remoteCluster.controls.push_back(makeUnixControl(listener.path));
    remoteCluster.bootstrapSshUser = "root"_ctv;
    remoteCluster.bootstrapSshPrivateKeyPath = "/tmp/unit-test-key"_ctv;

    ClusterMachine topologyBrain = {};
    topologyBrain.source = ClusterMachineSource::created;
    topologyBrain.backing = ClusterMachineBacking::cloud;
    topologyBrain.lifetime = MachineLifetime::ondemand;
    topologyBrain.kind = MachineConfig::MachineKind::vm;
    topologyBrain.isBrain = true;
    prodigyAppendUniqueClusterMachineAddress(topologyBrain.addresses.privateAddresses, "10.0.0.5"_ctv);
    prodigyAppendUniqueClusterMachineAddress(topologyBrain.addresses.publicAddresses, "203.0.113.10"_ctv);
    remoteCluster.topology.machines.push_back(topologyBrain);

    Vector<MothershipProdigyClusterMachine> remoteCandidates = {};
    String failure = {};
    bool remoteConfigureOK = mothership.unitTestConfigureClusterSocket(remoteCluster, remoteCandidates, &failure);
    suite.expect(remoteConfigureOK, "remote_topology_candidate_configure_ok");
    suite.expect(failure.size() == 0, "remote_topology_candidate_configure_no_failure");
    suite.expect(remoteCandidates.size() == 1, "remote_topology_candidate_count");
    if (remoteCandidates.size() == 1)
    {
      suite.expect(remoteCandidates[0].ssh.address == "203.0.113.10"_ctv, "remote_topology_candidate_prefers_public_address");
      suite.expect(remoteCandidates[0].ssh.port == 22, "remote_topology_candidate_ssh_port");
      suite.expect(remoteCandidates[0].ssh.user == "root"_ctv, "remote_topology_candidate_ssh_user");
      suite.expect(remoteCandidates[0].ssh.privateKeyPath == "/tmp/unit-test-key"_ctv, "remote_topology_candidate_ssh_key");
      suite.expect(remoteCandidates[0].isBrain, "remote_topology_candidate_is_brain");
    }

    // A cluster that still names the removed tunnel-provider connectivity
    // fails closed: no SSH fallback and no other control path.
    MothershipProdigyCluster tunnelCluster = remoteCluster;
    tunnelCluster.clusterUUID = 0x7101;
    tunnelCluster.name = "remote-tunnel-provider-test"_ctv;
    tunnelCluster.mothershipConnectivity.kind = MothershipConnectivityKind::reserved1;
    bool tunnelConfigureOK = mothership.unitTestConfigureClusterSocket(tunnelCluster, remoteCandidates, &failure);
    suite.expect(tunnelConfigureOK == false && remoteCandidates.empty(), "retired_tunnel_provider_configure_fails_closed");
    suite.expect(failure.equals("cluster remote-tunnel-provider-test uses the removed tunnelProvider Mothership connectivity; "
                                "this Mothership no longer supports it. Remove the cluster and recreate it with ssh connectivity"_ctv),
                 "retired_tunnel_provider_configure_failure_reason");
  }

  ControlServerState server = {};
  std::thread serverThread([&]() {
    String stepFailure = {};

    auto closeClient = [](int clientFD) -> void {
      if (clientFD >= 0)
      {
        (void)::shutdown(clientFD, SHUT_RDWR);
        ::close(clientFD);
      }
    };

    int clientFD = -1;
    if (acceptNextClient(listener.fd, server, clientFD) == false)
    {
      return;
    }
    if (handleConfigureStep(clientFD, uint128_t(0x1001), 11, "seed-brain"_ctv, stepFailure) == false)
    {
      server.failure = stepFailure;
      server.stopRequested.store(true);
      closeClient(clientFD);
      return;
    }
    closeClient(clientFD);

    clientFD = -1;
    if (acceptNextClient(listener.fd, server, clientFD) == false)
    {
      return;
    }
    if (handleFetchTopologyStep(clientFD, 0x11, 1, stepFailure) == false)
    {
      server.failure = stepFailure;
      server.stopRequested.store(true);
      closeClient(clientFD);
      return;
    }
    closeClient(clientFD);

    clientFD = -1;
    if (acceptNextClient(listener.fd, server, clientFD) == false)
    {
      return;
    }
    if (handleConfigureStep(clientFD, uint128_t(0x1001), 12, "seed-brain"_ctv, stepFailure) == false)
    {
      server.failure = stepFailure;
      server.stopRequested.store(true);
      closeClient(clientFD);
      return;
    }
    closeClient(clientFD);

    clientFD = -1;
    if (acceptNextClient(listener.fd, server, clientFD) == false)
    {
      return;
    }
    if (handleApplyAddMachinesStep(clientFD, 0x22, stepFailure) == false)
    {
      server.failure = stepFailure;
      server.stopRequested.store(true);
      closeClient(clientFD);
      return;
    }
    closeClient(clientFD);

    clientFD = -1;
    if (acceptNextClient(listener.fd, server, clientFD) == false)
    {
      return;
    }
    if (handleConfigureStep(clientFD, uint128_t(0x1001), 13, "seed-brain"_ctv, stepFailure) == false)
    {
      server.failure = stepFailure;
      server.stopRequested.store(true);
      closeClient(clientFD);
      return;
    }
    closeClient(clientFD);
  });

  MothershipProdigyCluster cluster = {};
  cluster.name = "unix-control-test"_ctv;
  cluster.deploymentMode = MothershipClusterDeploymentMode::local;
  cluster.controls.push_back(makeUnixControl(listener.path));

  String failure = {};

  BrainConfig configureA = makeBrainConfig(uint128_t(0x1001), 11, "seed-brain"_ctv);
  bool configureAOK = mothership.unitTestConfigureSeedCluster(cluster, configureA, &failure);
  suite.expect(configureAOK, "unix_control_configure_first_ok");
  suite.expect(failure.size() == 0, "unix_control_configure_first_no_failure");
  if (configureAOK == false && failure.size() > 0)
  {
    basics_log("configureA failure: %s\n", failure.c_str());
    server.stopRequested.store(true);
  }

  ClusterTopology fetchedTopology = {};
  if (configureAOK)
  {
    bool fetchTopologyOK = mothership.unitTestFetchSeedTopology(cluster, fetchedTopology, &failure);
    suite.expect(fetchTopologyOK, "unix_control_fetch_topology_uses_bootstrap");
    suite.expect(failure.size() == 0, "unix_control_fetch_topology_no_failure");
    suite.expect(fetchedTopology.version == 0x11, "unix_control_fetch_topology_version");
    suite.expect(fetchedTopology.machines.size() == 1, "unix_control_fetch_topology_machine_count");
    if (fetchTopologyOK == false && failure.size() > 0)
    {
      basics_log("fetchTopology failure: %s\n", failure.c_str());
      server.stopRequested.store(true);
    }
  }

  BrainConfig configureB = makeBrainConfig(uint128_t(0x1001), 12, "seed-brain"_ctv);
  if (server.stopRequested.load() == false)
  {
    bool configureBOK = mothership.unitTestConfigureSeedCluster(cluster, configureB, &failure);
    suite.expect(configureBOK, "unix_control_configure_second_ok");
    suite.expect(failure.size() == 0, "unix_control_configure_second_no_failure");
    if (configureBOK == false && failure.size() > 0)
    {
      basics_log("configureB failure: %s\n", failure.c_str());
      server.stopRequested.store(true);
    }
  }

  AddMachines addMachinesRequest = {};
  addMachinesRequest.adoptedMachines.push_back(makeAdoptedMachine("fd00::20"_ctv, true));

  ClusterTopology finalTopology = {};
  if (server.stopRequested.load() == false)
  {
    bool addMachinesOK = mothership.unitTestApplyAddMachines(cluster, addMachinesRequest, finalTopology, &failure);
    suite.expect(addMachinesOK, "unix_control_addmachines_ok");
    suite.expect(failure.size() == 0, "unix_control_addmachines_no_failure");
    suite.expect(finalTopology.version == 0x22, "unix_control_addmachines_topology_version");
    suite.expect(finalTopology.machines.size() == 2, "unix_control_addmachines_machine_count");
    if (addMachinesOK == false && failure.size() > 0)
    {
      basics_log("addMachines failure: %s\n", failure.c_str());
      server.stopRequested.store(true);
    }
  }

  BrainConfig configureC = makeBrainConfig(uint128_t(0x1001), 13, "seed-brain"_ctv);
  if (server.stopRequested.load() == false)
  {
    bool configureCOK = mothership.unitTestConfigureSeedCluster(cluster, configureC, &failure);
    suite.expect(configureCOK, "unix_control_configure_after_addmachines_ok");
    suite.expect(failure.size() == 0, "unix_control_configure_after_addmachines_no_failure");
    if (configureCOK == false && failure.size() > 0)
    {
      basics_log("configureC failure: %s\n", failure.c_str());
      server.stopRequested.store(true);
    }
  }

  server.stopRequested.store(true);
  serverThread.join();

  suite.expect(server.failure.size() == 0, "unix_control_server_sequence_no_failure");
  suite.expect(server.acceptCount == 5, "unix_control_server_accept_count");
  if (server.failure.size() > 0)
  {
    basics_log("server failure: %s\n", server.failure.c_str());
  }

  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
