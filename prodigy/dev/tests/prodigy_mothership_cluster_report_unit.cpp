#include <prodigy/dev/tests/test_scratch.h>
#include <networking/includes.h>
#include <services/debug.h>
#include <macros/bytes.h>
#include <services/bitsery.h>
#include <services/filesystem.h>
#include <services/time.h>
#include <networking/message.h>
#include <services/prodigy.h>

#include <prodigy/build.identity.h>
#include <prodigy/mothership/mothership.cluster.registry.h>
#include <prodigy/mothership/mothership.daemon.h>
#include <prodigy/wire.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

#ifndef PRODIGY_TEST_BINARY_DIR
#define PRODIGY_TEST_BINARY_DIR ""
#endif

#ifndef PRODIGY_ROOT_DIR
#define PRODIGY_ROOT_DIR ""
#endif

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
      if (name != nullptr)
      {
        (void)::write(STDERR_FILENO, "FAIL: ", 6);
        (void)::write(STDERR_FILENO, name, std::strlen(name));
        (void)::write(STDERR_FILENO, "\n", 1);
      }
      failed += 1;
    }
  }
};

class ScopedEnvVar {
private:

  String name = {};
  String previousValue = {};
  bool hadPreviousValue = false;

public:

  ScopedEnvVar(const char *envName, const String& value)
  {
    name.assign(envName);
    if (const char *previous = getenv(envName); previous && previous[0] != '\0')
    {
      previousValue.assign(previous);
      hadPreviousValue = true;
    }

    String valueText = {};
    valueText.assign(value);
    setenv(envName, valueText.c_str(), 1);
  }

  ~ScopedEnvVar()
  {
    if (hadPreviousValue)
    {
      setenv(name.c_str(), previousValue.c_str(), 1);
    }
    else
    {
      unsetenv(name.c_str());
    }
  }
};

static bool stringContains(const String& haystack, const char *needle)
{
  String text = {};
  text.assign(haystack);
  return std::strstr(text.c_str(), needle) != nullptr;
}

static bool stringMissing(const String& haystack, const char *needle)
{
  return stringContains(haystack, needle) == false;
}

// True when `command` appears as a whole command token, so a longer command
// that merely shares its prefix does not count.
static bool helpListsCommand(const String& help, const char *command)
{
  std::string text(reinterpret_cast<const char *>(help.data()), help.size());
  const std::string needle(command);
  auto isTokenByte = [](char c) -> bool {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
  };
  for (size_t at = text.find(needle); at != std::string::npos; at = text.find(needle, at + 1))
  {
    const bool startsToken = at == 0 || !isTokenByte(text[at - 1]);
    const size_t end = at + needle.size();
    const bool endsToken = end == text.size() || !isTokenByte(text[end]);
    if (startsToken && endsToken) return true;
  }
  return false;
}

static void writeFailureDetail(const char *label, const String& text)
{
  if (label != nullptr)
  {
    (void)::write(STDERR_FILENO, label, std::strlen(label));
  }

  if (text.size() > 0)
  {
    (void)::write(STDERR_FILENO, text.data(), size_t(text.size()));
  }

  (void)::write(STDERR_FILENO, "\n", 1);
}

struct MothershipWireHeader {
  uint32_t size = 0;
  uint16_t topic = 0;
  uint8_t padding = 0;
  uint8_t headerSize = 0;
};

static_assert(sizeof(MothershipWireHeader) == 8);

static void appendClusterMachineConfig(MothershipProdigyCluster& cluster, const MachineConfig& config)
{
  MothershipProdigyClusterMachineSchema schema = {};
  schema.schema = config.slug;
  schema.kind = config.kind;
  schema.ipxeScriptURL = config.ipxeScriptURL;
  schema.vmImageURI = config.vmImageURI;
  schema.gcpInstanceTemplate = config.gcpInstanceTemplate;
  schema.gcpInstanceTemplateSpot = config.gcpInstanceTemplateSpot;
  cluster.machineSchemas.push_back(schema);
}

struct ControlServerState {
  std::atomic<bool> stopRequested = false;
  uint32_t acceptCount = 0;
  bool sawPullClusterReport = false;
  bool sawMeasureApplication = false;
  bool sawSpinApplication = false;
  bool deployBlobMatched = false;
  uint16_t deployApplicationID = 0;
  String deployProgressMessage = {};
  String failure = {};
};

// The Mothership state this test creates, removed on every return.  The
// mothership commands below leave a daemon serving it, and the test itself is
// that daemon's client; deleting the state directory is what ends the daemon,
// which exits as soon as this process's connection has closed.
class ScopedMothershipStateRoot {
public:

  std::string path = {};

  ~ScopedMothershipStateRoot()
  {
    if (path.empty() == false)
    {
      std::error_code ignored = {};
      std::filesystem::remove_all(path, ignored);
    }
  }
};

class ScopedUnixListener {
public:

  String path = {};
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

static ClusterMachine makeTopologyMachine(
    const String& schema,
    const String& privateAddress,
    bool isBrain,
    ClusterMachineSource source,
    ClusterMachineBacking backing,
    MachineLifetime lifetime)
{
  ClusterMachine machine = {};
  machine.source = source;
  machine.backing = backing;
  machine.lifetime = lifetime;
  machine.kind = MachineConfig::MachineKind::vm;
  machine.isBrain = isBrain;
  if (backing == ClusterMachineBacking::cloud)
  {
    machine.hasCloud = true;
    machine.cloud.schema = schema;
    machine.cloud.providerMachineType = schema;
    machine.cloud.cloudID = privateAddress;
  }
  machine.ssh.address = privateAddress;
  machine.ssh.port = 22;
  machine.ssh.user = "root"_ctv;
  machine.ssh.privateKeyPath = "/tmp/unit-test-key"_ctv;
  prodigyAppendUniqueClusterMachineAddress(machine.addresses.privateAddresses, privateAddress);
  prodigyAppendUniqueClusterMachineAddress(machine.addresses.publicAddresses, privateAddress);
  machine.ownership.mode = ClusterMachineOwnershipMode::wholeMachine;
  machine.totalLogicalCores = 8;
  machine.totalMemoryMB = 16'384;
  machine.totalStorageMB = 262'144;
  machine.ownedLogicalCores = 8;
  machine.ownedMemoryMB = 16'384;
  machine.ownedStorageMB = 262'144;
  return machine;
}

static MachineStatusReport makeMachineStatusReport(
    const String& schema,
    const String& state,
    bool isBrain,
    bool controlPlaneReachable,
    bool currentMaster,
    bool decommissioning,
    bool rebooting,
    bool updatingOS,
    bool hardwareFailure,
    int64_t bootTimeMs,
    int64_t uptimeMs,
    const String& publicAddress,
    const String& privateAddress,
    const String& cloudID,
    uint32_t totalLogicalCores,
    uint32_t totalMemoryMB,
    uint32_t totalStorageMB,
    uint32_t ownedLogicalCores,
    uint32_t ownedMemoryMB,
    uint32_t ownedStorageMB)
{
  MachineStatusReport report = {};
  report.state = state;
  report.isBrain = isBrain;
  report.controlPlaneReachable = controlPlaneReachable;
  report.runtimeReady = controlPlaneReachable;
  report.currentMaster = currentMaster;
  report.decommissioning = decommissioning;
  report.rebooting = rebooting;
  report.updatingOS = updatingOS;
  report.hardwareFailure = hardwareFailure;
  report.bootTimeMs = bootTimeMs;
  report.uptimeMs = uptimeMs;
  if (cloudID.size() > 0)
  {
    report.hasCloud = true;
    report.cloud.schema = schema;
    report.cloud.providerMachineType = schema;
    report.cloud.cloudID = cloudID;
  }
  report.ssh.address = publicAddress.size() > 0 ? publicAddress : privateAddress;
  prodigyAppendUniqueClusterMachineAddress(report.addresses.publicAddresses, publicAddress);
  prodigyAppendUniqueClusterMachineAddress(report.addresses.privateAddresses, privateAddress);
  report.totalLogicalCores = totalLogicalCores;
  report.totalMemoryMB = totalMemoryMB;
  report.totalStorageMB = totalStorageMB;
  report.ownedLogicalCores = ownedLogicalCores;
  report.ownedMemoryMB = ownedMemoryMB;
  report.ownedStorageMB = ownedStorageMB;
  return report;
}

static void populateMachineIdentityReport(
    MachineStatusReport& report,
    const String& machineUUID,
    const String& source,
    const String& backing,
    const String& lifetime,
    const String& provider,
    const String& region,
    const String& zone,
    const String& sshAddress,
    uint16_t sshPort)
{
  report.machineUUID = machineUUID;
  report.source = source;
  report.backing = backing;
  report.lifetime = lifetime;
  report.provider = provider;
  report.region = region;
  report.zone = zone;
  report.ssh.address = sshAddress;
  report.ssh.port = sshPort;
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
    ssize_t rc = ::send(fd, buffer, remaining, MSG_NOSIGNAL);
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

static bool sendAllFragmented(int fd, const String& frame, size_t chunkSize, useconds_t pauseUs, String& failure)
{
  const uint8_t *buffer = frame.data();
  size_t remaining = size_t(frame.size());

  while (remaining > 0)
  {
    size_t chunk = remaining < chunkSize ? remaining : chunkSize;
    ssize_t rc = ::send(fd, buffer, chunk, MSG_NOSIGNAL);
    if (rc > 0)
    {
      buffer += size_t(rc);
      remaining -= size_t(rc);
      if (remaining > 0 && pauseUs > 0)
      {
        ::usleep(pauseUs);
      }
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

static bool createUnixListener(ScopedUnixListener& listener, String& failure)
{
  failure.clear();

  char pathBuffer[sizeof(sockaddr_un::sun_path)] = {};
  std::snprintf(
      pathBuffer,
      sizeof(pathBuffer),
      "/tmp/prodigy-mship-cluster-report-%d-%u.sock",
      int(::getpid()),
      unsigned(Time::now<TimeResolution::ms>() & 0xffffffffu));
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

// Mothership subscribes to credential-expiry notices before its first ordinary
// request on a configured cluster connection.  Complete that snapshot here so
// each CLI mock exercises the same control framing as a real Brain.
static bool handleCredentialExpirySnapshotRequest(int clientFD, uint128_t clusterUUID, String& failure)
{
  String frame = {};
  if (recvOneMessageFrame(clientFD, frame, failure) == false)
  {
    return false;
  }

  Message *message = reinterpret_cast<Message *>(const_cast<uint8_t *>(frame.data()));
  uint8_t *args = message->args;
  String serialized = {};
  Message::extractToStringView(args, serialized);
  ApiCredentialExpiryNoticePayload request = {};
  if (MothershipTopic(message->topic) != MothershipTopic::credentialExpiryNotices ||
      args != message->terminal() || BitseryEngine::deserializeSafe(serialized, request) == false ||
      request.clusterUUID != clusterUUID || request.requestSnapshot == false ||
      request.includeAcknowledged || request.snapshotComplete || request.acknowledge)
  {
    failure.assign("credential expiry snapshot request invalid"_ctv);
    return false;
  }

  ApiCredentialExpiryNoticePayload completion = {};
  completion.clusterUUID = clusterUUID;
  completion.snapshotComplete = true;
  String serializedCompletion = {};
  BitseryEngine::serialize(serializedCompletion, completion);
  String completionFrame = {};
  Message::construct(completionFrame, MothershipTopic::credentialExpiryNotices, serializedCompletion);
  return sendAll(clientFD, completionFrame, failure);
}

static bool handleClusterReportStep(int clientFD, ControlServerState& state, uint128_t clusterUUID, String& failure)
{
  if (handleCredentialExpirySnapshotRequest(clientFD, clusterUUID, failure) == false)
  {
    return false;
  }

  String frame = {};
  if (recvOneMessageFrame(clientFD, frame, failure) == false)
  {
    return false;
  }

  Message *message = reinterpret_cast<Message *>(const_cast<uint8_t *>(frame.data()));
  if (MothershipTopic(message->topic) != MothershipTopic::pullClusterReport)
  {
    failure.assign("unexpected topic for clusterReport request"_ctv);
    return false;
  }

  state.sawPullClusterReport = true;

  ClusterStatusReport report = {};
  report.hasTopology = true;
  report.topology.version = 99;
  report.topology.machines.push_back(makeTopologyMachine(
      "report-brain"_ctv,
      "fd00::10"_ctv,
      true,
      ClusterMachineSource::adopted,
      ClusterMachineBacking::owned,
      MachineLifetime::owned));
  report.topology.machines.push_back(makeTopologyMachine(
      "report-worker-spot"_ctv,
      "fd00::20"_ctv,
      false,
      ClusterMachineSource::created,
      ClusterMachineBacking::cloud,
      MachineLifetime::spot));
  report.nMachines = 2;
  report.nSpotMachines = 1;
  report.nApplications = 0;
  report.machineReports.push_back(makeMachineStatusReport(
      "report-brain"_ctv,
      "healthy"_ctv,
      true,
      true,
      true,
      false,
      false,
      false,
      false,
      1'700'000'000'000ll,
      86'400'000ll,
      "2001:db8::10"_ctv,
      "fd00::10"_ctv,
      ""_ctv,
      8,
      16'384,
      262'144,
      8,
      16'384,
      262'144));
  populateMachineIdentityReport(
      report.machineReports.back(),
      "abc123"_ctv,
      "local"_ctv,
      "owned"_ctv,
      "owned"_ctv,
      ""_ctv,
      ""_ctv,
      ""_ctv,
      "fd00::10"_ctv,
      22);
  report.machineReports.back().deployedContainers.push_back("c-brain-1"_ctv);
  report.machineReports.back().deployedContainers.push_back("c-brain-2"_ctv);
  report.machineReports.back().applicationNames.push_back("radar"_ctv);
  report.machineReports.back().applicationNames.push_back("probe"_ctv);
  report.machineReports.back().deploymentIDs.push_back("101"_ctv);
  report.machineReports.back().deploymentIDs.push_back("202"_ctv);
  report.machineReports.back().shardGroups.push_back("7"_ctv);
  report.machineReports.back().shardGroups.push_back("9"_ctv);
  report.machineReports.back().activeContainers = 2;
  report.machineReports.back().reservedContainers = 1;
  report.machineReports.back().activeIsolatedLogicalCores = 4;
  report.machineReports.back().reservedIsolatedLogicalCores = 2;
  report.machineReports.back().activeSharedCPUMillis = 0;
  report.machineReports.back().reservedSharedCPUMillis = 500;
  report.machineReports.back().activeMemoryMB = 4096;
  report.machineReports.back().reservedMemoryMB = 2048;
  report.machineReports.back().activeStorageMB = 16'384;
  report.machineReports.back().reservedStorageMB = 4096;
  report.machineReports.back().runningProdigyVersion = "123"_ctv;
  report.machineReports.back().approvedBundleSHA256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv;
  report.machineReports.back().updateStage = "waitingForBundleEchos"_ctv;
  // assign, not =: a copied literal is a read-only view, and the large suffix
  // appended below would be dropped.
  report.machineReports.back().stagedBundleSHA256.assign("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"_ctv);
  {
    String largeSuffix = {};
    // Force recvExpectedTopic(...) to grow and preserve a partial frame. The
    // reply arrives in 257-byte fragments and the client allows 1024 receives
    // per frame, so the suffix must stay well under 1024 * 257 bytes.
    largeSuffix.reserve(64_KB);
    for (uint32_t i = 0; i < 64_KB; ++i)
    {
      largeSuffix.append(uint8_t('x'));
    }
    report.machineReports.back().stagedBundleSHA256.append(largeSuffix);
  }
  report.machineReports.push_back(makeMachineStatusReport(
      "report-worker-spot"_ctv,
      "hardwareFailure"_ctv,
      false,
      false,
      false,
      false,
      false,
      false,
      true,
      1'699'999'500'000ll,
      43'210ll,
      "2001:db8::20"_ctv,
      "fd00::20"_ctv,
      "i-worker-spot"_ctv,
      16,
      32'768,
      524'288,
      16,
      32'768,
      524'288));
  populateMachineIdentityReport(
      report.machineReports.back(),
      "def456"_ctv,
      "created"_ctv,
      "cloud"_ctv,
      "spot"_ctv,
      "aws"_ctv,
      "us-east-1"_ctv,
      "us-east-1c"_ctv,
      "fd00::20"_ctv,
      2202);
  report.machineReports.back().deployedContainers.push_back("c-worker-1"_ctv);
  report.machineReports.back().applicationNames.push_back("radar"_ctv);
  report.machineReports.back().deploymentIDs.push_back("101"_ctv);
  report.machineReports.back().shardGroups.push_back("7"_ctv);
  report.machineReports.back().activeContainers = 1;
  report.machineReports.back().reservedContainers = 0;
  report.machineReports.back().activeIsolatedLogicalCores = 2;
  report.machineReports.back().reservedIsolatedLogicalCores = 0;
  report.machineReports.back().activeSharedCPUMillis = 1000;
  report.machineReports.back().reservedSharedCPUMillis = 0;
  report.machineReports.back().activeMemoryMB = 2048;
  report.machineReports.back().reservedMemoryMB = 0;
  report.machineReports.back().activeStorageMB = 8192;
  report.machineReports.back().reservedStorageMB = 0;
  report.machineReports.back().updateStage = "idle"_ctv;

  String serialized = {};
  BitseryEngine::serialize(serialized, report);

  String response = {};
  Message::construct(response, MothershipTopic::pullClusterReport, serialized);
  return sendAllFragmented(clientFD, response, 257, 20'000, failure);
}

static bool handleOversizedClusterReportStep(int clientFD, ControlServerState& state, uint128_t clusterUUID, String& failure)
{
  if (handleCredentialExpirySnapshotRequest(clientFD, clusterUUID, failure) == false)
  {
    return false;
  }

  String frame = {};
  if (recvOneMessageFrame(clientFD, frame, failure) == false)
  {
    return false;
  }

  Message *message = reinterpret_cast<Message *>(const_cast<uint8_t *>(frame.data()));
  if (MothershipTopic(message->topic) != MothershipTopic::pullClusterReport)
  {
    failure.assign("unexpected topic for oversized clusterReport request"_ctv);
    return false;
  }

  state.sawPullClusterReport = true;

  MothershipWireHeader oversized = {};
  oversized.size = ProdigyWire::maxControlFrameBytes + 16;
  oversized.topic = uint16_t(MothershipTopic::pullClusterReport);
  oversized.headerSize = uint8_t(sizeof(MothershipWireHeader));

  String response = {};
  response.append(reinterpret_cast<const uint8_t *>(&oversized), sizeof(oversized));
  return sendAll(clientFD, response, failure);
}

static bool writeFileText(const String& path, const String& contents, String& failure)
{
  String pathText = {};
  pathText.assign(path);
  FILE *file = std::fopen(pathText.c_str(), "wb");
  if (file == nullptr)
  {
    failure.snprintf<"fopen failed: {}"_ctv>(String(std::strerror(errno)));
    return false;
  }

  size_t written = std::fwrite(contents.data(), 1, size_t(contents.size()), file);
  int closeRC = std::fclose(file);
  if (written != size_t(contents.size()) || closeRC != 0)
  {
    failure.snprintf<"write failed: {}"_ctv>(String(std::strerror(errno)));
    return false;
  }

  failure.clear();
  return true;
}

static bool readFileBytes(const String& path, String& contents, String& failure)
{
  contents.clear();
  String pathText = {};
  pathText.assign(path);

  if (::access(pathText.c_str(), R_OK) != 0)
  {
    failure.snprintf<"file is not readable: {}"_ctv>(path);
    return false;
  }

  Filesystem::openReadAtClose(-1, pathText, contents);
  failure.clear();
  return true;
}

static bool copyFile(const String& sourcePath, const String& destinationPath, String& failure)
{
  String sourceText = {};
  sourceText.assign(sourcePath);
  String destinationText = {};
  destinationText.assign(destinationPath);

  std::error_code error;
  std::filesystem::copy_file(
      std::filesystem::path(sourceText.c_str()),
      std::filesystem::path(destinationText.c_str()),
      std::filesystem::copy_options::overwrite_existing,
      error);
  if (error)
  {
    failure.snprintf<"copy_file failed: {}"_ctv>(String(error.message().c_str()));
    return false;
  }

  failure.clear();
  return true;
}

static bool fileExists(const String& path)
{
  String pathText = {};
  pathText.assign(path);
  return std::filesystem::exists(std::filesystem::path(pathText.c_str()));
}

static bool executableOnPath(const char *name)
{
  if (name == nullptr || name[0] == '\0')
  {
    return false;
  }

  const char *pathEnv = std::getenv("PATH");
  if (pathEnv == nullptr || pathEnv[0] == '\0')
  {
    return false;
  }

  std::string pathList(pathEnv);
  size_t start = 0;
  while (start <= pathList.size())
  {
    size_t separator = pathList.find(':', start);
    std::string pathEntry = separator == std::string::npos
                                ? pathList.substr(start)
                                : pathList.substr(start, separator - start);
    if (pathEntry.empty())
    {
      pathEntry = ".";
    }

    std::filesystem::path candidate = std::filesystem::path(pathEntry) / name;
    if (::access(candidate.c_str(), X_OK) == 0)
    {
      return true;
    }

    if (separator == std::string::npos)
    {
      break;
    }

    start = separator + 1;
  }

  return false;
}

// The deployed application's name; the fake Brain reserves it under the
// test's expected application ID.
static constexpr const char *deployApplicationName = "ClusterReportDeploy";

static String buildDeployPlanJSON(MachineCpuArchitecture architecture, uint32_t nBase = 1)
{
  char buffer[2048] = {};
  int written = std::snprintf(
      buffer,
      sizeof(buffer),
      "{\"name\":\"%s\",\"config\":{\"type\":\"ApplicationType::stateless\",\"architecture\":\"%s\",\"filesystemMB\":64,\"storageMB\":64,\"memoryMB\":128,\"nLogicalCores\":1,\"msTilHealthy\":10000,\"sTilHealthcheck\":15,\"sTilKillable\":30},\"apiCredentials\":{\"requiredCredentialNames\":[]},\"minimumSubscriberCapacity\":1024,\"isStateful\":false,\"stateless\":{\"nBase\":%u,\"maxPerRackRatio\":1.0,\"maxPerMachineRatio\":1.0,\"moveableDuringCompaction\":true},\"useHostNetworkNamespace\":false,\"subscriptions\":[],\"advertisements\":[],\"moveConstructively\":true,\"requiresDatacenterUniqueTag\":false}",
      deployApplicationName,
      machineCpuArchitectureName(architecture),
      unsigned(nBase));

  String json = {};
  if (written > 0)
  {
    json.assign(reinterpret_cast<const uint8_t *>(buffer), size_t(written));
  }
  return json;
}

static bool runCommand(
    const String& binary,
    const String *workingDirectory,
    const std::vector<std::pair<std::string, std::string>>& environment,
    const std::vector<std::string>& arguments,
    String& output,
    int& exitCode)
{
  output.clear();
  exitCode = -1;

  int pipeFDs[2] = {-1, -1};
  if (::pipe(pipeFDs) != 0)
  {
    return false;
  }

  pid_t pid = ::fork();
  if (pid < 0)
  {
    ::close(pipeFDs[0]);
    ::close(pipeFDs[1]);
    return false;
  }

  if (pid == 0)
  {
    String binaryText = {};
    binaryText.assign(binary);

    ::dup2(pipeFDs[1], STDOUT_FILENO);
    ::dup2(pipeFDs[1], STDERR_FILENO);
    ::close(pipeFDs[0]);
    ::close(pipeFDs[1]);

    if (workingDirectory && workingDirectory->size() > 0)
    {
      String cwd = {};
      cwd.assign(*workingDirectory);
      if (::chdir(cwd.c_str()) != 0)
      {
        std::perror("chdir");
        _exit(126);
      }
    }

    for (const auto& [name, value] : environment)
    {
      ::setenv(name.c_str(), value.c_str(), 1);
    }

    std::vector<char *> argv;
    argv.reserve(arguments.size() + 2);
    argv.push_back(const_cast<char *>(binaryText.c_str()));
    for (const std::string& argument : arguments)
    {
      argv.push_back(const_cast<char *>(argument.c_str()));
    }
    argv.push_back(nullptr);

    ::execv(binaryText.c_str(), argv.data());
    std::perror("execv");
    _exit(127);
  }

  ::close(pipeFDs[1]);

  char buffer[4096];
  while (true)
  {
    ssize_t readBytes = ::read(pipeFDs[0], buffer, sizeof(buffer));
    if (readBytes == 0)
    {
      break;
    }

    if (readBytes < 0)
    {
      ::close(pipeFDs[0]);
      (void)::waitpid(pid, nullptr, 0);
      return false;
    }

    output.append(reinterpret_cast<const uint8_t *>(buffer), size_t(readBytes));
  }

  ::close(pipeFDs[0]);

  int status = 0;
  if (::waitpid(pid, &status, 0) < 0)
  {
    return false;
  }

  if (WIFEXITED(status))
  {
    exitCode = WEXITSTATUS(status);
  }
  else if (WIFSIGNALED(status))
  {
    exitCode = 128 + WTERMSIG(status);
  }

  return true;
}

static bool runMothershipCommand(
    const String& mothershipBinary,
    const String& dbRoot,
    const std::vector<std::string>& arguments,
    String& output,
    int& exitCode)
{
  String dbRootText = {};
  dbRootText.assign(dbRoot);
  return runCommand(
      mothershipBinary,
      nullptr,
      {
          {"PRODIGY_MOTHERSHIP_TIDESDB_PATH", std::string(dbRootText.c_str())}
  },
      arguments,
      output,
      exitCode);
}

// Discombobulator resolves an app's ELF interpreter and shared-library
// closure inside the build workspace and never falls back to the builder
// host's `/`.  A FROM scratch fixture that ships a host binary must stage that
// closure itself: ldd reports each library (and, on some hosts, the loader)
// by an alias, so stage both the reported path and its canonical path.
static bool stageHostRuntimeClosure(const String& binaryPath, const String& contextRoot, String& copyLines, String& failure)
{
  copyLines.clear();
  String lddOutput = {};
  int lddExitCode = -1;
  String binaryText = {};
  binaryText.assign(binaryPath);
  if (runCommand("/usr/bin/env"_ctv, nullptr, {}, {"ldd", std::string(binaryText.c_str())}, lddOutput, lddExitCode) == false)
  {
    failure.assign("failed to run ldd"_ctv);
    return false;
  }

  std::vector<std::string> paths = {};
  std::string text(reinterpret_cast<const char *>(lddOutput.data()), lddOutput.size());
  size_t lineStart = 0;
  while (lineStart < text.size())
  {
    size_t lineEnd = text.find('\n', lineStart);
    if (lineEnd == std::string::npos) lineEnd = text.size();
    std::string line = text.substr(lineStart, lineEnd - lineStart);
    lineStart = lineEnd + 1;

    size_t cursor = 0;
    while (cursor < line.size())
    {
      size_t tokenStart = line.find_first_not_of(" \t", cursor);
      if (tokenStart == std::string::npos) break;
      size_t tokenEnd = line.find_first_of(" \t", tokenStart);
      if (tokenEnd == std::string::npos) tokenEnd = line.size();
      std::string token = line.substr(tokenStart, tokenEnd - tokenStart);
      if (token.size() > 1 && token[0] == '/') paths.push_back(token);
      cursor = tokenEnd;
    }
  }

  String stagedRootText = {};
  stagedRootText.assign(contextRoot);
  stagedRootText.append("/runtime-closure"_ctv);
  const std::filesystem::path stagedRoot(stagedRootText.c_str());
  std::error_code error;
  std::filesystem::create_directories(stagedRoot, error);
  for (const std::string& path : paths)
  {
    std::vector<std::filesystem::path> aliases = {std::filesystem::path(path)};
    std::filesystem::path canonical = std::filesystem::canonical(path, error);
    if (!error && canonical != aliases[0]) aliases.push_back(canonical);
    error.clear();
    for (const std::filesystem::path& alias : aliases)
    {
      const std::filesystem::path destination = stagedRoot / alias.relative_path();
      std::filesystem::create_directories(destination.parent_path(), error);
      if (!error) std::filesystem::copy_file(alias, destination, std::filesystem::copy_options::overwrite_existing, error);
      if (error)
      {
        failure.snprintf<"failed to stage runtime path {}: {}"_ctv>(String(alias.c_str()), String(error.message().c_str()));
        return false;
      }
    }
  }

  std::vector<std::string> entries = {};
  for (const std::filesystem::directory_entry& entry : std::filesystem::directory_iterator(stagedRoot, error))
  {
    entries.push_back(entry.path().filename().string());
  }
  std::sort(entries.begin(), entries.end());
  for (const std::string& entry : entries)
  {
    copyLines.append("COPY {src} ./runtime-closure/"_ctv);
    copyLines.append(entry.c_str());
    copyLines.append(" /"_ctv);
    copyLines.append(entry.c_str());
    copyLines.append("\n"_ctv);
  }

  failure.clear();
  return true;
}

static bool buildDiscombobulatorArtifact(
    const String& repoRoot,
    const String& projectRoot,
    const String& filePath,
    const String& contextRoot,
    const String& outputBlob,
    String& output,
    int& exitCode)
{
  String manifestPath = {};
  manifestPath.assign(repoRoot);
  manifestPath.append("/prodigy/discombobulator/Cargo.toml"_ctv);

  String projectRootText = {};
  projectRootText.assign(projectRoot);
  String filePathText = {};
  filePathText.assign(filePath);
  String contextRootText = {};
  contextRootText.assign(contextRoot);
  String outputBlobText = {};
  outputBlobText.assign(outputBlob);

  return runCommand(
      "/usr/bin/env"_ctv,
      &projectRoot,
      {},
      {"cargo",
       "run",
       "--quiet",
       "--manifest-path",
       std::string(manifestPath.c_str()),
       "--",
       "build",
       "--file",
       std::string(filePathText.c_str()),
       "--context",
       std::string("src=") + contextRootText.c_str(),
       "--output",
       std::string(outputBlobText.c_str()),
       "--kind",
       "app"},
      output,
      exitCode);
}

static bool handleDeployStep(
    int clientFD,
    ControlServerState& state,
    uint128_t clusterUUID,
    const String& expectedBlobPath,
    uint16_t expectedApplicationID,
    MachineCpuArchitecture expectedArchitecture,
    uint32_t measuredNBase,
    uint32_t measuredNSurge,
    uint32_t measuredNFit,
    bool closeAfterInitialOkay,
    String& failure)
{
  if (handleCredentialExpirySnapshotRequest(clientFD, clusterUUID, failure) == false)
  {
    return false;
  }

  // Mothership resolves the plan's name (reserve-if-missing)
  // and reserves the release's version from the master Brain.
  String frame = {};
  if (recvOneMessageFrame(clientFD, frame, failure) == false)
  {
    return false;
  }
  Message *message = reinterpret_cast<Message *>(const_cast<uint8_t *>(frame.data()));
  if (MothershipTopic(message->topic) != MothershipTopic::reserveApplicationID)
  {
    failure.assign("unexpected topic for deploy application reservation"_ctv);
    return false;
  }
  {
    uint8_t *args = message->args;
    String serializedRequest = {};
    Message::extractToStringView(args, serializedRequest);
    ApplicationIDReserveRequest request = {};
    if (BitseryEngine::deserializeSafe(serializedRequest, request) == false || request.createIfMissing == false ||
        request.applicationName.equals(String(deployApplicationName)) == false)
    {
      failure.assign("deploy reserved an unexpected application"_ctv);
      return false;
    }
    ApplicationIDReserveResponse reserved = {};
    reserved.success = true;
    reserved.applicationID = expectedApplicationID;
    reserved.applicationName = request.applicationName;
    String serializedResponse = {}, response = {};
    BitseryEngine::serialize(serializedResponse, reserved);
    Message::construct(response, MothershipTopic::reserveApplicationID, serializedResponse);
    if (sendAll(clientFD, response, failure) == false)
    {
      return false;
    }
  }
  frame.clear();
  if (recvOneMessageFrame(clientFD, frame, failure) == false)
  {
    return false;
  }
  message = reinterpret_cast<Message *>(const_cast<uint8_t *>(frame.data()));
  if (MothershipTopic(message->topic) != MothershipTopic::reserveDeploymentVersionID)
  {
    failure.assign("unexpected topic for deploy version reservation"_ctv);
    return false;
  }
  {
    uint8_t *args = message->args;
    String serializedRequest = {};
    Message::extractToStringView(args, serializedRequest);
    DeploymentVersionReserveRequest request = {};
    if (BitseryEngine::deserializeSafe(serializedRequest, request) == false ||
        request.applicationID != expectedApplicationID ||
        !prodigyIsSHA256HexDigest(request.artifactSHA256) || !prodigyIsSHA256HexDigest(request.planSHA256))
    {
      failure.assign("deploy reserved a version for an unexpected release"_ctv);
      return false;
    }
    DeploymentVersionReserveResponse reserved = {};
    reserved.success = true;
    reserved.applicationID = expectedApplicationID;
    reserved.versionID = 1;
    reserved.created = true;
    String serializedResponse = {}, response = {};
    BitseryEngine::serialize(serializedResponse, reserved);
    Message::construct(response, MothershipTopic::reserveDeploymentVersionID, serializedResponse);
    if (sendAll(clientFD, response, failure) == false)
    {
      return false;
    }
  }

  frame.clear();
  if (recvOneMessageFrame(clientFD, frame, failure) == false)
  {
    return false;
  }

  message = reinterpret_cast<Message *>(const_cast<uint8_t *>(frame.data()));
  if (MothershipTopic(message->topic) != MothershipTopic::measureApplication)
  {
    failure.assign("unexpected topic for deploy measure request"_ctv);
    return false;
  }

  state.sawMeasureApplication = true;
  uint8_t *args = message->args;
  uint8_t *serializedPlanBytes = nullptr;
  uint32_t serializedPlanSize = Message::extractArg<ArgumentNature::variable, uint32_t>(args, serializedPlanBytes);
  String serializedPlan = {};
  serializedPlan.assign(serializedPlanBytes, serializedPlanSize);
  DeploymentPlan measurePlan = {};
  if (BitseryEngine::deserializeSafe(serializedPlan, measurePlan) == false)
  {
    failure.assign("failed to deserialize measureApplication plan"_ctv);
    return false;
  }

  if (measurePlan.config.applicationID != expectedApplicationID)
  {
    failure.assign("measureApplication plan carried unexpected applicationID"_ctv);
    return false;
  }

  if (measurePlan.config.architecture != expectedArchitecture)
  {
    failure.assign("measureApplication plan carried unexpected architecture"_ctv);
    return false;
  }

  String response = {};
  Message::construct(response, MothershipTopic::measureApplication, measuredNBase, measuredNSurge, measuredNFit);
  if (sendAll(clientFD, response, failure) == false)
  {
    return false;
  }

  if (measuredNFit < measuredNBase + measuredNSurge)
  {
    return true;
  }

  frame.clear();
  if (recvOneMessageFrame(clientFD, frame, failure) == false)
  {
    return false;
  }

  message = reinterpret_cast<Message *>(const_cast<uint8_t *>(frame.data()));
  if (MothershipTopic(message->topic) != MothershipTopic::spinApplication)
  {
    failure.assign("unexpected topic for deploy spin request"_ctv);
    return false;
  }

  state.sawSpinApplication = true;
  args = message->args;
  uint16_t applicationID = 0;
  Message::extractArg<ArgumentNature::fixed>(args, applicationID);
  state.deployApplicationID = applicationID;
  if (applicationID != expectedApplicationID)
  {
    failure.assign("spinApplication carried unexpected applicationID"_ctv);
    return false;
  }

  serializedPlanBytes = nullptr;
  serializedPlanSize = Message::extractArg<ArgumentNature::variable, uint32_t>(args, serializedPlanBytes);
  serializedPlan.clear();
  serializedPlan.assign(serializedPlanBytes, serializedPlanSize);
  DeploymentPlan spinPlan = {};
  if (BitseryEngine::deserializeSafe(serializedPlan, spinPlan) == false)
  {
    failure.assign("failed to deserialize spinApplication plan"_ctv);
    return false;
  }

  if (spinPlan.config.applicationID != expectedApplicationID)
  {
    failure.assign("spinApplication plan carried unexpected applicationID"_ctv);
    return false;
  }

  uint8_t *blobBytes = nullptr;
  uint32_t blobSize = Message::extractArg<ArgumentNature::variable, uint32_t>(args, blobBytes);

  String expectedBlob = {};
  if (readFileBytes(expectedBlobPath, expectedBlob, failure) == false)
  {
    return false;
  }

  state.deployBlobMatched = (blobSize == expectedBlob.size() && (blobSize == 0 || std::memcmp(blobBytes, expectedBlob.data(), blobSize) == 0));
  if (state.deployBlobMatched == false)
  {
    failure.assign("spinApplication blob did not match builder output"_ctv);
    return false;
  }

  response.clear();
  Message::construct(response, MothershipTopic::spinApplication, uint8_t(SpinApplicationResponseCode::okay));
  if (sendAll(clientFD, response, failure) == false)
  {
    return false;
  }

  if (closeAfterInitialOkay)
  {
    return true;
  }

  ::usleep(20'000);

  state.deployProgressMessage.assign("deploy smoke progress"_ctv);
  response.clear();
  Message::construct(
      response,
      MothershipTopic::spinApplication,
      uint8_t(SpinApplicationResponseCode::progress),
      state.deployProgressMessage);
  String finished = {};
  Message::construct(finished, MothershipTopic::spinApplication, uint8_t(SpinApplicationResponseCode::finished));
  response.append(finished);
  return sendAll(clientFD, response, failure);
}

// A stand-in master Brain for the deployment selectors: it answers the name
// lookup, the application report and the identity read on every connection
// the command opens, and records what the command asked for.
struct DeploymentSelectorServerState {
  std::atomic<bool> stopRequested = false;
  uint32_t acceptCount = 0;
  Vector<String> lookedUpNames;
  bool lookupCreatedIfMissing = false;
  Vector<uint16_t> reportedApplicationIDs;
  Vector<uint64_t> identityDeploymentIDs;
  Vector<uint64_t> sourceCutDeploymentIDs;
  String failure = {};
};

static constexpr uint16_t selectorApplicationID = 0x0123;
static constexpr uint64_t selectorCurrentDeploymentID = (uint64_t(selectorApplicationID) << 48) | 6;
static constexpr uint64_t selectorOlderDeploymentID = (uint64_t(selectorApplicationID) << 48) | 5;

static bool serveDeploymentSelectorConnection(int clientFD, DeploymentSelectorServerState& state, uint128_t clusterUUID)
{
  String frame = {};
  String failure = {};
  while (recvOneMessageFrame(clientFD, frame, failure))
  {
    Message *message = reinterpret_cast<Message *>(const_cast<uint8_t *>(frame.data()));
    uint8_t *args = message->args;
    String response = {};
    switch (MothershipTopic(message->topic))
    {
      case MothershipTopic::credentialExpiryNotices:
      {
        ApiCredentialExpiryNoticePayload completion = {};
        completion.clusterUUID = clusterUUID;
        completion.snapshotComplete = true;
        String serialized = {};
        BitseryEngine::serialize(serialized, completion);
        Message::construct(response, MothershipTopic::credentialExpiryNotices, serialized);
        break;
      }
      case MothershipTopic::reserveApplicationID:
      {
        String serialized = {};
        Message::extractToStringView(args, serialized);
        ApplicationIDReserveRequest request = {};
        if (BitseryEngine::deserializeSafe(serialized, request) == false)
        {
          state.failure.assign("application lookup did not decode"_ctv);
          return false;
        }
        state.lookedUpNames.push_back(request.applicationName);
        state.lookupCreatedIfMissing = state.lookupCreatedIfMissing || request.createIfMissing;
        ApplicationIDReserveResponse answer = {};
        answer.applicationName = request.applicationName;
        if (request.applicationName.equal("Catalog"_ctv))
        {
          answer.success = true;
          answer.applicationID = selectorApplicationID;
        }
        else
        {
          answer.failure.assign("application not reserved"_ctv);
        }
        String encoded = {};
        BitseryEngine::serialize(encoded, answer);
        Message::construct(response, MothershipTopic::reserveApplicationID, encoded);
        break;
      }
      case MothershipTopic::pullApplicationReport:
      {
        uint16_t applicationID = 0;
        Message::extractArg<ArgumentNature::fixed>(args, applicationID);
        state.reportedApplicationIDs.push_back(applicationID);
        ApplicationStatusReport report = {};
        report.applicationID = applicationID;
        report.applicationName = "Catalog"_ctv;
        DeploymentStatusReport current = {};
        current.versionID = 6;
        current.deploymentID = selectorCurrentDeploymentID;
        current.state = DeploymentState::running;
        DeploymentStatusReport older = {};
        older.versionID = 5;
        older.deploymentID = selectorOlderDeploymentID;
        older.state = DeploymentState::decommissioning;
        report.deploymentReports.push_back(current);
        report.deploymentReports.push_back(older);
        String encoded = {};
        BitseryEngine::serialize(encoded, report);
        Message::construct(response, MothershipTopic::pullApplicationReport, encoded);
        break;
      }
      case MothershipTopic::pullDeploymentIdentity:
      {
        uint64_t deploymentID = 0;
        Message::extractArg<ArgumentNature::fixed>(args, deploymentID);
        state.identityDeploymentIDs.push_back(deploymentID);
        DeploymentIdentityReport report = {};
        report.version = ProdigyDeploymentIdentityReportCurrentVersion;
        report.found = true;
        report.live = true;
        report.applicationID = selectorApplicationID;
        report.deploymentID = deploymentID;
        report.versionID = deploymentID & ((uint64_t(1) << 48) - 1);
        report.clusterUUID = clusterUUID;
        report.canonicalPlanSHA256 = "1111111111111111111111111111111111111111111111111111111111111111"_ctv;
        report.containerBlobSHA256 = "2222222222222222222222222222222222222222222222222222222222222222"_ctv;
        report.containerBlobBytes = 4096;
        report.state = DeploymentState::running;
        String encoded = {};
        BitseryEngine::serialize(encoded, report);
        Message::construct(response, MothershipTopic::pullDeploymentIdentity, encoded);
        break;
      }
      case MothershipTopic::statefulStoreSourceCut:
      {
        // Records the deployment the command resolved, then refuses, so the
        // command stops before any cut exists.
        String serialized = {};
        Message::extractToStringView(args, serialized);
        ProdigyStatefulStoreSourceCut request = {};
        if (BitseryEngine::deserializeSafe(serialized, request) == false)
        {
          state.failure.assign("source cut request did not decode"_ctv);
          return false;
        }
        state.sourceCutDeploymentIDs.push_back(request.sourceDeploymentID);
        ProdigyStatefulStoreSourceCut answer = request;
        answer.response = true;
        answer.failure.assign("refused by the selector stand-in"_ctv);
        String encoded = {};
        BitseryEngine::serialize(encoded, answer);
        Message::construct(response, MothershipTopic::statefulStoreSourceCut, encoded);
        break;
      }
      default:
      {
        state.failure.snprintf<"unexpected topic {itoa} for a deployment selector"_ctv>(uint32_t(message->topic));
        return false;
      }
    }
    if (sendAll(clientFD, response, failure) == false)
    {
      state.failure = failure;
      return false;
    }
  }
  return true; // the command closed the connection
}

// deploymentIdentity names its deployment as NAME or NAME@VERSION; the real
// Mothership binary resolves either over the control socket through the
// selector helper, and an unreserved name fails without being reserved.
static void testDeploymentSelectorsOverControlSocket(TestSuite& suite, int listenerFD, uint128_t clusterUUID,
                                                     const String& binaryPath, const String& dbRoot)
{
  DeploymentSelectorServerState server = {};
  std::thread serverThread([&]() {
    while (server.stopRequested.load() == false)
    {
      struct pollfd pollFD = {};
      pollFD.fd = listenerFD;
      pollFD.events = POLLIN;
      if (::poll(&pollFD, 1, 100) <= 0 || (pollFD.revents & POLLIN) == 0) continue;
      int clientFD = ::accept(listenerFD, nullptr, nullptr);
      if (clientFD < 0) continue;
      server.acceptCount += 1;
      const bool served = serveDeploymentSelectorConnection(clientFD, server, clusterUUID);
      (void)::shutdown(clientFD, SHUT_RDWR);
      ::close(clientFD);
      if (served == false) return;
    }
  });

  auto run = [&](const char *selector, String& output) -> int {
    int exitCode = -1;
    if (runMothershipCommand(binaryPath, dbRoot, {"deploymentIdentity", "cluster-report-test", selector}, output, exitCode) == false)
    {
      return -1;
    }
    return exitCode;
  };

  String currentOutput = {};
  const int currentExit = run("Catalog", currentOutput);
  String versionOutput = {};
  const int versionExit = run("Catalog@5", versionOutput);
  String unreservedOutput = {};
  const int unreservedExit = run("Unreserved", unreservedOutput);

  server.stopRequested.store(true);
  serverThread.join();

  suite.expect(server.failure.size() == 0, "deployment_selector_server_no_failure");
  // The command's own report line is debug-log output, so the server's
  // record of what was asked is the proof here.
  suite.expect(currentExit == EXIT_SUCCESS, "deployment_selector_name_resolves_the_current_deployment_over_the_socket");
  suite.expect(versionExit == EXIT_SUCCESS, "deployment_selector_name_at_version_resolves_that_version_over_the_socket");
  suite.expect(unreservedExit == EXIT_FAILURE, "deployment_selector_unreserved_name_fails");
  suite.expect(server.lookedUpNames.size() == 3 && server.lookedUpNames[0].equal("Catalog"_ctv) &&
                   server.lookedUpNames[1].equal("Catalog"_ctv) && server.lookedUpNames[2].equal("Unreserved"_ctv),
               "deployment_selector_looks_up_each_name_by_name");
  suite.expect(server.lookupCreatedIfMissing == false, "deployment_selector_never_reserves_a_name");
  suite.expect(server.reportedApplicationIDs.size() == 2 && server.reportedApplicationIDs[0] == selectorApplicationID &&
                   server.reportedApplicationIDs[1] == selectorApplicationID,
               "deployment_selector_reads_the_reserved_application_report");
  suite.expect(server.identityDeploymentIDs.size() == 2 && server.identityDeploymentIDs[0] == selectorCurrentDeploymentID &&
                   server.identityDeploymentIDs[1] == selectorOlderDeploymentID,
               "deployment_selector_reads_the_selected_deployment_identity");
  if (suite.failed != 0)
  {
    writeFailureDetail("detail deployment_selector_current_output:\n", currentOutput);
    writeFailureDetail("detail deployment_selector_version_output:\n", versionOutput);
    writeFailureDetail("detail deployment_selector_unreserved_output:\n", unreservedOutput);
    writeFailureDetail("detail deployment_selector_server_failure:\n", server.failure);
  }
}

// Every other command that names a deployment resolves NAME and NAME@VERSION
// through the same selector over its own control-socket connection, then
// uses the deployment the master reported. faultTestClusterMemberStorage and
// faultTestCluster kill need a test-mode cluster, so the record is switched
// to test mode for them and restored afterwards; a test cluster's control
// socket path is derived, so it is aliased to the stand-in's listener. Each command stops right
// after its first use of the resolved deployment: the stand-in refuses the
// source cut, and its identity is neither stateful nor placed.
static void testEveryDeploymentSelectorCommandOverControlSocket(TestSuite& suite, int listenerFD, String listenerPath,
                                                                const MothershipProdigyCluster& storedCluster,
                                                                const String& binaryPath, const String& dbRoot)
{
  DeploymentSelectorServerState server = {};
  std::thread serverThread([&]() {
    while (server.stopRequested.load() == false)
    {
      struct pollfd pollFD = {};
      pollFD.fd = listenerFD;
      pollFD.events = POLLIN;
      if (::poll(&pollFD, 1, 100) <= 0 || (pollFD.revents & POLLIN) == 0) continue;
      int clientFD = ::accept(listenerFD, nullptr, nullptr);
      if (clientFD < 0) continue;
      server.acceptCount += 1;
      const bool served = serveDeploymentSelectorConnection(clientFD, server, storedCluster.clusterUUID);
      (void)::shutdown(clientFD, SHUT_RDWR);
      ::close(clientFD);
      if (served == false) return;
    }
  });
  auto run = [&](std::initializer_list<const char *> arguments, String& output) -> int {
    int exitCode = -1;
    if (runMothershipCommand(binaryPath, dbRoot, std::vector<std::string>(arguments.begin(), arguments.end()), output,
                             exitCode) == false) return -1;
    return exitCode;
  };

  String cutOutput = {};
  const int cutExit = run({"observeStatefulStoreSourceCut", "cluster-report-test", "Catalog@5", "0x51", "0x52", "0", "3"},
                          cutOutput);
  const uint32_t namesAfterCut = uint32_t(server.lookedUpNames.size());

  MothershipProdigyCluster testMode = storedCluster;
  testMode.deploymentMode = MothershipClusterDeploymentMode::test;
  testMode.test.specified = true;
  testMode.test.machineCount = 1;
  testMode.test.storageDeviceCount = 0;
  testMode.test.brainBootstrapFamily = MothershipClusterTestBootstrapFamily::private6;
  testMode.test.enableFakeIpv4Boundary = false;
  if (testMode.topology.machines.empty() == false)
  {
    testMode.topology.machines[0].rackUUID = 1;
    testMode.topology.machines[0].uuid = uint128_t(0x5E1EC7);
  }
  String switchFailure = {};
  bool switched = false;
  {
    MothershipClusterRegistry registry;
    switched = registry.upsertCluster(testMode, nullptr, &switchFailure);
  }
  String testControlPath = {};
  mothershipResolveTestClusterControlSocketPath(testMode, testControlPath);
  std::filesystem::create_directories(std::filesystem::path(testControlPath.c_str()).parent_path());
  (void)::unlink(testControlPath.c_str());
  const bool aliased = ::symlink(listenerPath.c_str(), testControlPath.c_str()) == 0;
  switched = switched && aliased;
  String storageOutput = {}, killOutput = {};
  int storageExit = -1, killExit = -1;
  if (switched)
  {
    storageExit = run({"faultTestClusterMemberStorage", "cluster-report-test", "capture", "1", "Catalog", "0x61", "0x62"},
                      storageOutput);
    killExit = run({"faultTestCluster", "cluster-report-test", "kill", "1", "Catalog@5/0"}, killOutput);
  }
  (void)::unlink(testControlPath.c_str());
  (void)::rmdir(std::filesystem::path(testControlPath.c_str()).parent_path().c_str());
  String restoreFailure = {};
  bool restored = false;
  {
    MothershipClusterRegistry registry;
    restored = registry.upsertCluster(storedCluster, nullptr, &restoreFailure);
  }

  server.stopRequested.store(true);
  serverThread.join();

  suite.expect(server.failure.size() == 0, "every_selector_server_no_failure");
  suite.expect(cutExit == EXIT_FAILURE && namesAfterCut == 1 && server.lookedUpNames[0].equal("Catalog"_ctv) &&
                   server.sourceCutDeploymentIDs.size() == 1 && server.sourceCutDeploymentIDs[0] == selectorOlderDeploymentID &&
                   stringContains(cutOutput, "refused by the selector stand-in"),
               "source_cut_resolves_name_at_version_over_the_socket");
  suite.expect(switched && restored, "every_selector_switches_the_record_to_test_mode_and_back");
  suite.expect(storageExit == EXIT_FAILURE && server.lookedUpNames.size() == 3 &&
                   server.lookedUpNames[1].equal("Catalog"_ctv) && server.identityDeploymentIDs.size() == 2 &&
                   server.identityDeploymentIDs[0] == selectorCurrentDeploymentID &&
                   stringContains(storageOutput, "faultTestClusterMemberStorage success=0"),
               "member_storage_fault_resolves_name_to_the_serving_deployment_over_the_socket");
  suite.expect(killExit == EXIT_FAILURE && server.lookedUpNames.size() == 3 && server.lookedUpNames[2].equal("Catalog"_ctv) &&
                   server.identityDeploymentIDs.size() == 2 && server.identityDeploymentIDs[1] == selectorOlderDeploymentID &&
                   stringContains(killOutput, "faultTestCluster success=0"),
               "container_kill_fault_resolves_name_at_version_over_the_socket");
  suite.expect(server.lookupCreatedIfMissing == false, "every_selector_never_reserves_a_name");
  if (suite.failed != 0)
  {
    writeFailureDetail("detail every_selector_cut_output:\n", cutOutput);
    writeFailureDetail("detail every_selector_storage_output:\n", storageOutput);
    writeFailureDetail("detail every_selector_kill_output:\n", killOutput);
    writeFailureDetail("detail every_selector_switch_failure:\n", switchFailure);
    writeFailureDetail("detail every_selector_restore_failure:\n", restoreFailure);
    writeFailureDetail("detail every_selector_server_failure:\n", server.failure);
  }
}

static int runClusterReportUnit(const char *created)
{
  TestSuite suite = {};
  ScopedMothershipStateRoot stateRoot = {};
  stateRoot.path = created;

  String dbRoot = {};
  dbRoot.assign(created);
  ScopedEnvVar dbOverride("PRODIGY_MOTHERSHIP_TIDESDB_PATH", dbRoot);
  // The mothership commands below leave their daemon serving these stores, so
  // this test reaches them through that daemon too.
  MothershipDaemon::installClient(PRODIGY_TEST_BINARY_DIR "/mothership");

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

  MothershipProdigyCluster storedCluster = {};
  storedCluster.name = "cluster-report-test"_ctv;
  storedCluster.deploymentMode = MothershipClusterDeploymentMode::local;
  storedCluster.includeLocalMachine = true;
  storedCluster.controls.push_back(MothershipProdigyClusterControl {
      .kind = MothershipClusterControlKind::unixSocket,
      .path = listener.path});
  appendClusterMachineConfig(storedCluster, MachineConfig {
                                                .kind = MachineConfig::MachineKind::bareMetal,
                                                .slug = "report-brain"_ctv,
                                                .nLogicalCores = 8,
                                                .nMemoryMB = 16'384,
                                                .nStorageMB = 262'144});
  appendClusterMachineConfig(storedCluster, MachineConfig {
                                                .kind = MachineConfig::MachineKind::vm,
                                                .slug = "report-worker-spot"_ctv,
                                                .vmImageURI = "image://worker-spot"_ctv,
                                                .nLogicalCores = 16,
                                                .nMemoryMB = 32'768,
                                                .nStorageMB = 524'288});
  storedCluster.desiredEnvironment = ProdigyEnvironmentKind::dev;
  storedCluster.topology.version = 7;
  storedCluster.topology.machines.push_back(makeTopologyMachine(
      "stale-brain"_ctv,
      "fd00::7"_ctv,
      true,
      ClusterMachineSource::adopted,
      ClusterMachineBacking::owned,
      MachineLifetime::owned));
  storedCluster.lastRefreshMs = 7;
  storedCluster.lastRefreshFailure = "stale-cache"_ctv;

  {
    String failure = {};
    MothershipClusterRegistry registry;
    MothershipProdigyCluster createdCluster = {};
    bool createdOK = registry.createCluster(storedCluster, &createdCluster, &failure);
    if (createdOK == false)
    {
      basics_log("create_cluster failure: %s\n", failure.c_str());
    }
    suite.expect(createdOK, "create_cluster_record");
    if (createdOK == false)
    {
      return EXIT_FAILURE;
    }

    storedCluster = createdCluster;
  }

  ControlServerState server = {};
  std::thread serverThread([&]() {
    auto closeClient = [](int clientFD) -> void {
      if (clientFD >= 0)
      {
        (void)::shutdown(clientFD, SHUT_RDWR);
        ::close(clientFD);
      }
    };

    String stepFailure = {};
    int clientFD = -1;
    if (acceptNextClient(listener.fd, server, clientFD) == false)
    {
      return;
    }

    if (handleClusterReportStep(clientFD, server, storedCluster.clusterUUID, stepFailure) == false)
    {
      server.failure = stepFailure;
      server.stopRequested.store(true);
      closeClient(clientFD);
      return;
    }

    closeClient(clientFD);
  });

  String binaryPath = {};
  binaryPath.assign(PRODIGY_TEST_BINARY_DIR);
  if (binaryPath.size() > 0)
  {
    binaryPath.append("/mothership"_ctv);
  }

  suite.expect(binaryPath.size() > 0, "mothership_binary_path_present");
  if (binaryPath.size() == 0)
  {
    server.stopRequested.store(true);
    serverThread.join();
    return EXIT_FAILURE;
  }

  String clusterReportOutput = {};
  int clusterReportExitCode = -1;
  bool ranClusterReport = runMothershipCommand(
      binaryPath,
      dbRoot,
      {"clusterReport", "cluster-report-test"},
      clusterReportOutput,
      clusterReportExitCode);
  suite.expect(ranClusterReport, "run_cluster_report_command");
  suite.expect(clusterReportExitCode == EXIT_SUCCESS, "cluster_report_exit_success");

  server.stopRequested.store(true);
  serverThread.join();

  suite.expect(server.failure.size() == 0, "cluster_report_server_no_failure");
  suite.expect(server.acceptCount == 1, "cluster_report_server_accept_count");
  suite.expect(server.sawPullClusterReport, "cluster_report_server_saw_pull_topic");
  if (server.failure.size() > 0)
  {
    basics_log("cluster_report_server failure: %s\n", server.failure.c_str());
  }

  suite.expect(stringContains(clusterReportOutput, "hasTopology: 1"), "cluster_report_output_has_topology");
  suite.expect(stringContains(clusterReportOutput, "topologyVersion: 99"), "cluster_report_output_topology_version");
  suite.expect(stringContains(clusterReportOutput, "topologyMachines: 2"), "cluster_report_output_topology_machines");
  suite.expect(stringContains(clusterReportOutput, "nMachines: 2"), "cluster_report_output_machine_count");
  suite.expect(stringContains(clusterReportOutput, "nSpotMachines: 1"), "cluster_report_output_spot_count");
  suite.expect(stringContains(clusterReportOutput, "Machine: state=healthy role=brain publicAddresses=2001:db8::10 privateAddresses=fd00::10"), "cluster_report_output_machine_status");
  suite.expect(stringContains(clusterReportOutput, "Machine: state=healthy role=brain publicAddresses=2001:db8::10 privateAddresses=fd00::10"), "cluster_report_output_brain_role");
  suite.expect(stringContains(clusterReportOutput, "identity uuid=abc123 source=local backing=owned lifetime=owned provider= region= zone= rackUUID=0 sshAddress=fd00::10 sshPort=22"), "cluster_report_output_brain_identity");
  suite.expect(stringContains(clusterReportOutput, "lifecycle controlPlaneReachable=1 runtimeReady=1 currentMaster=1 decommissioning=0 rebooting=0 updatingOS=0 hardwareFailure=0 bootTimeMs=1700000000000 uptimeMs=86400000"), "cluster_report_output_brain_lifecycle");
  suite.expect(stringContains(clusterReportOutput, "placement containers=c-brain-1,c-brain-2 applications=radar,probe deploymentIDs=101,202 shardGroups=7,9"), "cluster_report_output_brain_placement");
  suite.expect(stringContains(clusterReportOutput, "capacity active containers=2 isolatedLogicalCores=4 sharedCPUMillis=0 memoryMB=4096 storageMB=16384 reserved containers=1 isolatedLogicalCores=2 sharedCPUMillis=500 memoryMB=2048 storageMB=4096"), "cluster_report_output_brain_capacity");
  suite.expect(stringContains(clusterReportOutput, "maintenance runningProdigyVersion=123 approvedBundleSHA256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa updateStage=waitingForBundleEchos stagedBundleSHA256=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"), "cluster_report_output_brain_maintenance");
  // The 64 KB suffix makes recvExpectedTopic grow its buffer and keep a
  // partial frame; the report must still carry the suffix.
  suite.expect(stringContains(clusterReportOutput, "stagedBundleSHA256=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"), "cluster_report_output_carries_large_partial_frame");
  suite.expect(stringContains(clusterReportOutput, "Machine: state=hardwareFailure role=worker cloudSchema=report-worker-spot"), "cluster_report_output_worker_state");
  suite.expect(stringContains(clusterReportOutput, "Machine: state=hardwareFailure role=worker cloudSchema=report-worker-spot"), "cluster_report_output_worker_role");
  suite.expect(stringContains(clusterReportOutput, "identity uuid=def456 source=created backing=cloud lifetime=spot provider=aws region=us-east-1 zone=us-east-1c rackUUID=0 sshAddress=fd00::20 sshPort=2202"), "cluster_report_output_worker_identity");
  suite.expect(stringContains(clusterReportOutput, "lifecycle controlPlaneReachable=0 runtimeReady=0 currentMaster=0 decommissioning=0 rebooting=0 updatingOS=0 hardwareFailure=1 bootTimeMs=1699999500000 uptimeMs=43210"), "cluster_report_output_worker_lifecycle");
  suite.expect(stringContains(clusterReportOutput, "placement containers=c-worker-1 applications=radar deploymentIDs=101 shardGroups=7"), "cluster_report_output_worker_placement");
  suite.expect(stringContains(clusterReportOutput, "capacity active containers=1 isolatedLogicalCores=2 sharedCPUMillis=1000 memoryMB=2048 storageMB=8192 reserved containers=0 isolatedLogicalCores=0 sharedCPUMillis=0 memoryMB=0 storageMB=0"), "cluster_report_output_worker_capacity");
  suite.expect(stringContains(clusterReportOutput, "maintenance runningProdigyVersion= approvedBundleSHA256= updateStage=idle stagedBundleSHA256="), "cluster_report_output_worker_maintenance");

  String oversizedClusterReportFailureOutput = {};
  String oversizedClusterReportServerFailure = {};

  {
    String failure = {};
    MothershipClusterRegistry registry;
    MothershipProdigyCluster refreshedCluster = {};
    bool loadedOK = registry.getCluster("cluster-report-test"_ctv, refreshedCluster, &failure);
    if (loadedOK == false)
    {
      basics_log("load_cluster failure: %s\n", failure.c_str());
    }
    suite.expect(loadedOK, "load_refreshed_cluster_record");
    if (loadedOK)
    {
      suite.expect(refreshedCluster.topology.version == 99, "refreshed_cluster_topology_version");
      suite.expect(refreshedCluster.topology.machines.size() == 2, "refreshed_cluster_topology_machine_count");
      suite.expect(refreshedCluster.topology.machines[0].addresses.privateAddresses[0].address == "fd00::10"_ctv, "refreshed_cluster_topology_first_machine");
      suite.expect(refreshedCluster.topology.machines[1].cloud.schema == "report-worker-spot"_ctv, "refreshed_cluster_topology_second_machine");
      suite.expect(refreshedCluster.lastRefreshMs > 7, "refreshed_cluster_last_refresh_ms_updated");
      suite.expect(refreshedCluster.lastRefreshFailure.size() == 0, "refreshed_cluster_last_refresh_failure_cleared");
    }
  }

  {
    ControlServerState oversizedServer = {};
    std::thread oversizedServerThread([&]() {
      auto closeClient = [](int clientFD) -> void {
        if (clientFD >= 0)
        {
          (void)::shutdown(clientFD, SHUT_RDWR);
          ::close(clientFD);
        }
      };

      String stepFailure = {};
      int clientFD = -1;
      if (acceptNextClient(listener.fd, oversizedServer, clientFD) == false)
      {
        return;
      }

      if (handleOversizedClusterReportStep(clientFD, oversizedServer, storedCluster.clusterUUID, stepFailure) == false)
      {
        oversizedServer.failure = stepFailure;
        oversizedServer.stopRequested.store(true);
        closeClient(clientFD);
        return;
      }

      closeClient(clientFD);
    });

    String oversizedClusterReportOutput = {};
    int oversizedClusterReportExitCode = -1;
    bool ranOversizedClusterReport = runMothershipCommand(
        binaryPath,
        dbRoot,
        {"clusterReport", "cluster-report-test"},
        oversizedClusterReportOutput,
        oversizedClusterReportExitCode);
    oversizedClusterReportFailureOutput = oversizedClusterReportOutput;
    suite.expect(ranOversizedClusterReport, "run_oversized_cluster_report_command");
    suite.expect(oversizedClusterReportExitCode == EXIT_FAILURE, "oversized_cluster_report_exit_failure");
    suite.expect(
        stringContains(oversizedClusterReportOutput, "framed message exceeds control-frame limit"),
        "oversized_cluster_report_reason");

    oversizedServer.stopRequested.store(true);
    oversizedServerThread.join();

    suite.expect(oversizedServer.failure.size() == 0, "oversized_cluster_report_server_no_failure");
    suite.expect(oversizedServer.acceptCount == 1, "oversized_cluster_report_server_accept_count");
    suite.expect(oversizedServer.sawPullClusterReport, "oversized_cluster_report_server_saw_pull_topic");
    oversizedClusterReportServerFailure = oversizedServer.failure;
    if (ranOversizedClusterReport == false || oversizedClusterReportExitCode != EXIT_FAILURE || stringContains(oversizedClusterReportOutput, "framed message exceeds control-frame limit") == false || oversizedServer.acceptCount != 1 || oversizedServer.sawPullClusterReport == false || oversizedServer.failure.size() > 0)
    {
      basics_log("oversized cluster report output:\n%s\n", oversizedClusterReportOutput.c_str());
      if (oversizedServer.failure.size() > 0)
      {
        basics_log("oversized cluster report server failure:\n%s\n", oversizedServer.failure.c_str());
      }
    }
  }

  if (executableOnPath("mkfs.btrfs"))
  {
    MachineCpuArchitecture currentArchitecture = prodigyCurrentBuildMachineArchitecture();
    suite.expect(
        prodigyMachineCpuArchitectureSupportedTarget(currentArchitecture),
        "deploy_smoke_current_architecture_supported");

    ScopedUnixListener deployListener = {};
    setupFailure.clear();
    bool deployListenerReady = createUnixListener(deployListener, setupFailure);
    suite.expect(deployListenerReady, "deploy_smoke_unix_listener_created");
    if (deployListenerReady == false)
    {
      if (setupFailure.size() > 0)
      {
        basics_log("deploy listener setup failure: %s\n", setupFailure.c_str());
      }

      return EXIT_FAILURE;
    }

    String repoRoot = {};
    repoRoot.assign(PRODIGY_ROOT_DIR);
    suite.expect(repoRoot.size() > 0, "deploy_smoke_repo_root_present");
    if (repoRoot.size() == 0)
    {
      return EXIT_FAILURE;
    }

    String deployProjectRoot = {};
    deployProjectRoot.assign(dbRoot);
    deployProjectRoot.append("/deploy-smoke-project"_ctv);
    std::filesystem::create_directories(std::filesystem::path(deployProjectRoot.c_str()));

    String deployContextRoot = {};
    deployContextRoot.assign(deployProjectRoot);
    deployContextRoot.append("/src"_ctv);
    std::filesystem::create_directories(std::filesystem::path(deployContextRoot.c_str()));

    String deployContextBinary = {};
    deployContextBinary.assign(deployContextRoot);
    deployContextBinary.append("/true"_ctv);
    String binaryFixtureFailure = {};
    String hostTruePath = {};
    if (::access("/bin/true", R_OK) == 0)
    {
      hostTruePath.assign("/bin/true"_ctv);
    }
    else
    {
      hostTruePath.assign("/usr/bin/true"_ctv);
    }
    bool copiedHostTrue = copyFile(hostTruePath, deployContextBinary, binaryFixtureFailure);
    suite.expect(copiedHostTrue, "deploy_smoke_host_binary_copied_into_context");
    if (copiedHostTrue == false)
    {
      basics_log("deploy smoke context binary failure: %s\n", binaryFixtureFailure.c_str());
      return EXIT_FAILURE;
    }

    const uint16_t deployApplicationID = 62'011;
    String discombobulatorFile = {};
    discombobulatorFile.assign(deployProjectRoot);
    discombobulatorFile.append("/DeploySmoke.DiscombobuFile"_ctv);
    String runtimeClosureCopies = {};
    String runtimeClosureFailure = {};
    bool stagedRuntimeClosure = stageHostRuntimeClosure(hostTruePath, deployContextRoot, runtimeClosureCopies, runtimeClosureFailure);
    suite.expect(stagedRuntimeClosure, "deploy_smoke_host_runtime_closure_staged_into_context");
    if (stagedRuntimeClosure == false)
    {
      basics_log("deploy smoke runtime closure failure: %s\n", runtimeClosureFailure.c_str());
      return EXIT_FAILURE;
    }
    String discombobulatorFileContents = {};
    discombobulatorFileContents.append("FROM scratch for "_ctv);
    discombobulatorFileContents.append(machineCpuArchitectureName(currentArchitecture));
    discombobulatorFileContents.append("\n"_ctv);
    discombobulatorFileContents.append(runtimeClosureCopies);
    discombobulatorFileContents.append("COPY {src} ./true /bin/true\nSURVIVE /bin/true\nEXECUTE [\"/bin/true\"]\n"_ctv);
    String discombobulatorFileFailure = {};
    bool wroteDiscombobuFile = writeFileText(discombobulatorFile, discombobulatorFileContents, discombobulatorFileFailure);
    suite.expect(wroteDiscombobuFile, "deploy_smoke_discombobulator_file_written");
    if (wroteDiscombobuFile == false)
    {
      basics_log("deploy smoke file write failure: %s\n", discombobulatorFileFailure.c_str());
      return EXIT_FAILURE;
    }

    String deployBlobPath = {};
    deployBlobPath.assign(deployProjectRoot);
    deployBlobPath.append("/deploy-smoke-container.zst"_ctv);

    String buildOutput = {};
    int buildExitCode = -1;
    bool builtArtifact = buildDiscombobulatorArtifact(
        repoRoot,
        deployProjectRoot,
        discombobulatorFile,
        deployContextRoot,
        deployBlobPath,
        buildOutput,
        buildExitCode);
    suite.expect(builtArtifact, "deploy_smoke_runs_discombobulator_build");
    suite.expect(buildExitCode == EXIT_SUCCESS, "deploy_smoke_discombobulator_build_exit_success");
    suite.expect(fileExists(deployBlobPath), "deploy_smoke_discombobulator_blob_exists");
    if (builtArtifact == false || buildExitCode != EXIT_SUCCESS)
    {
      basics_log("deploy smoke discombobulator output:\n%s\n", buildOutput.c_str());
      return EXIT_FAILURE;
    }

    MothershipProdigyCluster deployCluster = {};
    deployCluster.name = "cluster-deploy-smoke"_ctv;
    deployCluster.deploymentMode = MothershipClusterDeploymentMode::local;
    deployCluster.includeLocalMachine = true;
    deployCluster.architecture = currentArchitecture;
    deployCluster.controls.push_back(MothershipProdigyClusterControl {
        .kind = MothershipClusterControlKind::unixSocket,
        .path = deployListener.path});
    appendClusterMachineConfig(deployCluster, MachineConfig {
                                                  .kind = MachineConfig::MachineKind::bareMetal,
                                                  .slug = "deploy-brain"_ctv,
                                                  .nLogicalCores = 8,
                                                  .nMemoryMB = 16'384,
                                                  .nStorageMB = 262'144});

    {
      String failure = {};
      MothershipClusterRegistry registry;
      MothershipProdigyCluster createdCluster = {};
      bool createdOK = registry.createCluster(deployCluster, &createdCluster, &failure);
      suite.expect(createdOK, "deploy_smoke_cluster_record_created");
      if (createdOK == false)
      {
        basics_log("deploy smoke create_cluster failure: %s\n", failure.c_str());
        return EXIT_FAILURE;
      }

      deployCluster = createdCluster;
    }

    ControlServerState deployServer = {};
    std::thread deployServerThread([&]() {
      auto closeClient = [](int clientFD) -> void {
        if (clientFD >= 0)
        {
          (void)::shutdown(clientFD, SHUT_RDWR);
          ::close(clientFD);
        }
      };

      String stepFailure = {};
      int clientFD = -1;
      if (acceptNextClient(deployListener.fd, deployServer, clientFD) == false)
      {
        return;
      }

      if (handleDeployStep(clientFD,
                           deployServer,
                           deployCluster.clusterUUID,
                           deployBlobPath,
                           deployApplicationID,
                           currentArchitecture,
                           1,
                           0,
                           1,
                           false,
                           stepFailure) == false)
      {
        deployServer.failure = stepFailure;
        deployServer.stopRequested.store(true);
        closeClient(clientFD);
        return;
      }

      closeClient(clientFD);
    });

    String deployOutput = {};
    int deployExitCode = -1;
    String deployPlanJSON = buildDeployPlanJSON(currentArchitecture);
    bool ranDeploy = runMothershipCommand(
        binaryPath,
        dbRoot,
        {"deploy", "cluster-deploy-smoke", std::string(deployPlanJSON.c_str()), std::string(deployBlobPath.c_str())},
        deployOutput,
        deployExitCode);
    suite.expect(ranDeploy, "deploy_smoke_runs_mothership_deploy");
    suite.expect(deployExitCode == EXIT_SUCCESS, "deploy_smoke_mothership_deploy_exit_success");
    deployServer.stopRequested.store(true);
    deployServerThread.join();

    if (ranDeploy == false || deployExitCode != EXIT_SUCCESS || deployServer.failure.size() > 0 ||
        deployServer.acceptCount != 1 || deployServer.sawMeasureApplication == false ||
        deployServer.sawSpinApplication == false || deployServer.deployBlobMatched == false)
    {
      writeFailureDetail("detail deploy_smoke_output:", deployOutput);
      writeFailureDetail("detail deploy_smoke_server_failure:", deployServer.failure);
    }

    suite.expect(deployServer.failure.size() == 0, "deploy_smoke_server_no_failure");
    suite.expect(deployServer.acceptCount == 1, "deploy_smoke_server_accept_count");
    suite.expect(deployServer.sawMeasureApplication, "deploy_smoke_server_saw_measure_topic");
    suite.expect(deployServer.sawSpinApplication, "deploy_smoke_server_saw_spin_topic");
    suite.expect(deployServer.deployApplicationID == deployApplicationID, "deploy_smoke_spin_application_id_matches");
    suite.expect(deployServer.deployBlobMatched, "deploy_smoke_spin_blob_matches_builder_output");
    suite.expect(
        stringContains(deployOutput, "we will schedule 1 base instances and 0 surge instances"),
        "deploy_smoke_output_reports_measure_result");
    suite.expect(
        stringContains(deployOutput, "SpinApplicationResponseCode::okay"),
        "deploy_smoke_output_reports_initial_okay");
    {
      // The harness reports the version Mothership assigned from this line.
      const std::string assigned = "deploy assigned applicationID=" + std::to_string(unsigned(deployApplicationID)) + " versionID=1 ";
      suite.expect(stringContains(deployOutput, assigned.c_str()), "deploy_smoke_output_reports_the_assigned_version");
    }
    suite.expect(
        deployExitCode == EXIT_SUCCESS,
        "deploy_smoke_handles_progress_and_finished_when_they_share_one_read");

    ScopedUnixListener testClusterListener = {};
    setupFailure.clear();
    bool testClusterListenerReady = createUnixListener(testClusterListener, setupFailure);
    suite.expect(testClusterListenerReady, "deploy_test_cluster_unix_listener_created");
    if (testClusterListenerReady == false)
    {
      if (setupFailure.size() > 0)
      {
        basics_log("deploy test cluster listener setup failure: %s\n", setupFailure.c_str());
      }

      return EXIT_FAILURE;
    }

    MothershipProdigyCluster testDeployCluster = {};
    testDeployCluster.name = "cluster-deploy-test"_ctv;
    testDeployCluster.deploymentMode = MothershipClusterDeploymentMode::test;
    testDeployCluster.architecture = currentArchitecture;
    testDeployCluster.nBrains = 1;
    testDeployCluster.test.specified = true;
    testDeployCluster.test.machineCount = 1;
    MothershipProdigyCluster createdTestDeployCluster = {};
    {
      String failure = {};
      MothershipClusterRegistry registry;
      bool createdOK = registry.createCluster(testDeployCluster, &createdTestDeployCluster, &failure);
      suite.expect(createdOK, "deploy_test_cluster_record_created");
      if (createdOK == false)
      {
        basics_log("deploy test cluster create failure: %s\n", failure.c_str());
        return EXIT_FAILURE;
      }
    }
    String testControlPath = {};
    mothershipResolveTestClusterControlSocketPath(createdTestDeployCluster, testControlPath);
    std::filesystem::create_directories(std::filesystem::path(testControlPath.c_str()).parent_path());
    (void)::unlink(testControlPath.c_str());
    suite.expect(::symlink(testClusterListener.path.c_str(), testControlPath.c_str()) == 0, "deploy_test_cluster_control_alias_created");

    ControlServerState testClusterServer = {};
    std::thread testClusterServerThread([&]() {
      auto closeClient = [](int clientFD) -> void {
        if (clientFD >= 0)
        {
          (void)::shutdown(clientFD, SHUT_RDWR);
          ::close(clientFD);
        }
      };

      String stepFailure = {};
      int clientFD = -1;
      if (acceptNextClient(testClusterListener.fd, testClusterServer, clientFD) == false)
      {
        return;
      }

      if (handleDeployStep(clientFD,
                           testClusterServer,
                           createdTestDeployCluster.clusterUUID,
                           deployBlobPath,
                           deployApplicationID,
                           currentArchitecture,
                           1,
                           0,
                           1,
                           true,
                           stepFailure) == false)
      {
        testClusterServer.failure = stepFailure;
        testClusterServer.stopRequested.store(true);
        closeClient(clientFD);
        return;
      }

      closeClient(clientFD);

      clientFD = -1;
      if (acceptNextClient(testClusterListener.fd, testClusterServer, clientFD) == false)
      {
        return;
      }

      if (handleDeployStep(clientFD,
                           testClusterServer,
                           createdTestDeployCluster.clusterUUID,
                           deployBlobPath,
                           deployApplicationID,
                           currentArchitecture,
                           3,
                           0,
                           2,
                           true,
                           stepFailure) == false)
      {
        testClusterServer.failure = stepFailure;
        testClusterServer.stopRequested.store(true);
        closeClient(clientFD);
        return;
      }

      closeClient(clientFD);
    });

    String testClusterDeployOutput = {};
    int testClusterDeployExitCode = -1;
    bool ranTestClusterDeploy = runMothershipCommand(
        binaryPath,
        dbRoot,
        {"deploy", "cluster-deploy-test", std::string(deployPlanJSON.c_str()), std::string(deployBlobPath.c_str())},
        testClusterDeployOutput,
        testClusterDeployExitCode);
    suite.expect(ranTestClusterDeploy, "deploy_test_cluster_runs_mothership_deploy");
    suite.expect(testClusterDeployExitCode == EXIT_SUCCESS, "deploy_test_cluster_returns_after_initial_okay");

    String insufficientCapacityDeployOutput = {};
    int insufficientCapacityDeployExitCode = -1;
    String insufficientCapacityDeployPlanJSON = buildDeployPlanJSON(currentArchitecture, 3);
    bool ranInsufficientCapacityDeploy = runMothershipCommand(
        binaryPath,
        dbRoot,
        {"deploy", "cluster-deploy-test", std::string(insufficientCapacityDeployPlanJSON.c_str()), std::string(deployBlobPath.c_str())},
        insufficientCapacityDeployOutput,
        insufficientCapacityDeployExitCode);
    suite.expect(ranInsufficientCapacityDeploy, "deploy_insufficient_capacity_runs_mothership_deploy");
    suite.expect(insufficientCapacityDeployExitCode == EXIT_FAILURE, "deploy_insufficient_capacity_exit_failure");
    suite.expect(
        stringContains(insufficientCapacityDeployOutput, "we would need to schedule 3 base instances and 0 surge instances, but the cluster can only fit 2 total instances"),
        "deploy_insufficient_capacity_output_is_readable");
    testClusterServer.stopRequested.store(true);
    testClusterServerThread.join();

    if (ranTestClusterDeploy == false || testClusterDeployExitCode != EXIT_SUCCESS ||
        ranInsufficientCapacityDeploy == false || insufficientCapacityDeployExitCode != EXIT_FAILURE ||
        testClusterServer.failure.size() > 0 || testClusterServer.acceptCount != 2 ||
        testClusterServer.sawMeasureApplication == false || testClusterServer.sawSpinApplication == false ||
        testClusterServer.deployBlobMatched == false)
    {
      writeFailureDetail("detail deploy_test_cluster_output:", testClusterDeployOutput);
      writeFailureDetail("detail deploy_insufficient_capacity_output:", insufficientCapacityDeployOutput);
      writeFailureDetail("detail deploy_test_cluster_server_failure:", testClusterServer.failure);
    }

    suite.expect(testClusterServer.failure.size() == 0, "deploy_test_cluster_server_no_failure");
    suite.expect(testClusterServer.acceptCount == 2, "deploy_test_cluster_server_accept_count");
    suite.expect(testClusterServer.sawMeasureApplication, "deploy_test_cluster_server_saw_measure_topic");
    suite.expect(testClusterServer.sawSpinApplication, "deploy_test_cluster_server_saw_spin_topic");
    suite.expect(testClusterServer.deployApplicationID == deployApplicationID, "deploy_test_cluster_application_id_matches");
    suite.expect(testClusterServer.deployBlobMatched, "deploy_test_cluster_blob_matches_builder_output");
    suite.expect(
        stringContains(testClusterDeployOutput, "SpinApplicationResponseCode::okay"),
        "deploy_test_cluster_output_reports_initial_okay");

    (void)::unlink(testControlPath.c_str());
    (void)::rmdir(std::filesystem::path(testControlPath.c_str()).parent_path().c_str());
  }
  else
  {
    basics_log("SKIP: deploy smoke requires mkfs.btrfs on PATH\n");
  }

  String aliasOutput = {};
  int aliasExitCode = -1;
  bool ranAlias = runMothershipCommand(
      binaryPath,
      dbRoot,
      {"allApplicationsReport", "cluster-report-test"},
      aliasOutput,
      aliasExitCode);
  suite.expect(ranAlias, "run_legacy_alias_command");
  suite.expect(aliasExitCode == EXIT_FAILURE, "legacy_alias_exit_failure");
  suite.expect(stringContains(aliasOutput, "operation invalid"), "legacy_alias_reports_invalid_operation");

  // Reject an invalid rollout limit before resolving an artifact or opening a
  // control connection. Only the exact supported choices are accepted.
  for (const char *limit : {"0", "3", "-1", "1x", "01", "4294967297"})
  {
    String output = {};
    int exitCode = -1;
    suite.expect(runMothershipCommand(binaryPath, dbRoot,
        {"updateProdigy", "cluster-report-test", "/nonexistent-upgrade-artifact", "0x1234", "--brain-concurrency", limit},
        output, exitCode), "run_invalid_brain_upgrade_concurrency");
    suite.expect(exitCode == EXIT_FAILURE && stringContains(output, "requires --brain-concurrency 1 or 2"),
                 "invalid_brain_upgrade_concurrency_rejected_before_artifact");
  }
  for (const char *limit : {"1", "2"})
  {
    String output = {};
    int exitCode = -1;
    suite.expect(runMothershipCommand(binaryPath, dbRoot,
        {"updateProdigy", "cluster-report-test", "/nonexistent-upgrade-artifact", "0x1234", "--brain-concurrency", limit},
        output, exitCode), "run_valid_brain_upgrade_concurrency");
    suite.expect(exitCode == EXIT_FAILURE && stringContains(output, "path is inaccessible"),
                 "valid_brain_upgrade_concurrency_reaches_artifact_validation");
  }

  String upgradeBundle = PRODIGY_TEST_BINARY_DIR;
  upgradeBundle.append('/');
  upgradeBundle.append(prodigyBundleFilename(prodigyCurrentBuildMachineArchitecture()));
  // Concurrency selection cannot bypass P6's durable operation admission.
  // The real built bundle is structurally approved, but no operation record was
  // authorized for this cluster. No update frame may be dispatched.
  for (unsigned scenario = 0; scenario < 3; ++scenario)
  {
    std::vector<std::string> arguments = {
        "updateProdigy", "cluster-report-test", std::string(upgradeBundle.c_str()), "0x1234"};
    if (scenario != 0)
    {
      arguments.push_back("--brain-concurrency");
      arguments.push_back(scenario == 1 ? "1" : "2");
    }
    String output = {};
    int exitCode = -1;
    const bool ran = runMothershipCommand(binaryPath, dbRoot, arguments, output, exitCode);
    if (!ran || exitCode != EXIT_FAILURE || !stringContains(output, "rejected by upgrade admission"))
      writeFailureDetail("detail upgrade_without_admission_output:", output);
    suite.expect(ran && exitCode == EXIT_FAILURE && stringContains(output, "rejected by upgrade admission"),
                 "upgrade_concurrency_requires_durable_admission");
  }

  String legacyUpdateOutput = {};
  int legacyUpdateExitCode = -1;
  bool ranLegacyUpdate = runMothershipCommand(
      binaryPath,
      dbRoot,
      {"updateCluster", "cluster-report-test", "{}"},
      legacyUpdateOutput,
      legacyUpdateExitCode);
  suite.expect(ranLegacyUpdate, "run_legacy_update_cluster_command");
  suite.expect(legacyUpdateExitCode == EXIT_FAILURE, "legacy_update_cluster_exit_failure");
  suite.expect(stringContains(legacyUpdateOutput, "operation invalid"), "legacy_update_cluster_reports_invalid_operation");

  String legacyConfigureOutput = {};
  int legacyConfigureExitCode = -1;
  bool ranLegacyConfigure = runMothershipCommand(
      binaryPath,
      dbRoot,
      {"configure", "local", "1", "dev-baremetal", "8", "16384", "262144", "180"},
      legacyConfigureOutput,
      legacyConfigureExitCode);
  suite.expect(ranLegacyConfigure, "run_legacy_configure_command");
  suite.expect(legacyConfigureExitCode == EXIT_FAILURE, "legacy_configure_exit_failure");
  suite.expect(stringContains(legacyConfigureOutput, "operation invalid"), "legacy_configure_reports_invalid_operation");

  testDeploymentSelectorsOverControlSocket(suite, listener.fd, storedCluster.clusterUUID, binaryPath, dbRoot);
  testEveryDeploymentSelectorCommandOverControlSocket(suite, listener.fd, listener.path, storedCluster, binaryPath, dbRoot);

  String removedHostKeyFieldRequest = {};
  removedHostKeyFieldRequest.append("{\"name\":\"removed-host-key-field\",\"deploymentMode\":\"test\",\"nBrains\":1,\"bootstrapSshHostKeyPackage\":{},\"machineSchemas\":[{\"schema\":\"test-brain\",\"kind\":\"vm\",\"vmImageURI\":\"test://removed-host-key-field\"}],\"test\":{"_ctv);
  removedHostKeyFieldRequest.append("\"machineCount\":1,\"brainBootstrapFamily\":\"ipv4\",\"enableFakeIpv4Boundary\":false,\"host\":{\"mode\":\"local\"}}}"_ctv);

  String removedHostKeyFieldOutput = {};
  int removedHostKeyFieldExitCode = -1;
  bool ranRemovedHostKeyField = runMothershipCommand(
      binaryPath,
      dbRoot,
      {"createCluster", std::string(removedHostKeyFieldRequest.c_str())},
      removedHostKeyFieldOutput,
      removedHostKeyFieldExitCode);
  suite.expect(ranRemovedHostKeyField, "run_create_cluster_removed_host_key_field_command");
  suite.expect(removedHostKeyFieldExitCode == EXIT_FAILURE, "create_cluster_removed_host_key_field_exit_failure");
  suite.expect(
      stringContains(removedHostKeyFieldOutput, "createCluster.bootstrapSshHostKeyPackage has been removed"),
      "create_cluster_removed_host_key_field_reason");

  String helpOutput = {};
  int helpExitCode = -1;
  bool ranHelp = runMothershipCommand(
      binaryPath,
      dbRoot,
      {"help"},
      helpOutput,
      helpExitCode);
  suite.expect(ranHelp, "run_help_command");
  suite.expect(helpExitCode == EXIT_SUCCESS, "help_exit_success");
  suite.expect(stringContains(helpOutput, "clusterReport [target: local|clusterName|clusterUUID]"), "help_includes_cluster_report");
  suite.expect(stringContains(helpOutput, "[--brain-concurrency 1|2]"), "help_includes_brain_upgrade_concurrency");
  suite.expect(helpListsCommand(helpOutput, "configureTestCluster") == false, "help_omits_configure_test_cluster_backdoor");
  suite.expect(helpListsCommand(helpOutput, "configureTestClusterPublicIngressSource"), "help_lists_typed_test_cluster_public_ingress_command");
  suite.expect(stringContains(helpOutput, "setLocalClusterMembership [name|clusterUUID] [json]"), "help_includes_set_local_cluster_membership");
  suite.expect(stringContains(helpOutput, "setTestClusterMachineCount [name|clusterUUID] [json]"), "help_includes_set_test_cluster_machine_count");
  suite.expect(stringMissing(helpOutput, "allApplicationsReport"), "help_omits_legacy_alias");
  suite.expect(stringMissing(helpOutput, "updateCluster [name|clusterUUID] [json]"), "help_omits_update_cluster");

  if (suite.failed != 0)
  {
    writeFailureDetail("detail cluster_report_output:\n", clusterReportOutput);
    writeFailureDetail("detail cluster_report_server_failure:\n", server.failure);
    writeFailureDetail("detail oversized_cluster_report_output:\n", oversizedClusterReportFailureOutput);
    writeFailureDetail("detail oversized_cluster_report_server_failure:\n", oversizedClusterReportServerFailure);
    writeFailureDetail("detail removed_host_key_field_output:\n", removedHostKeyFieldOutput);
    return EXIT_FAILURE;
  }

  return EXIT_SUCCESS;
}

// Whether any process still names a path under root in its argv: a Mothership
// daemon's argv names its daemon directory, which lives in its state root.
static bool processNamesPathUnder(const std::string& root)
{
  std::error_code error = {};
  for (const std::filesystem::directory_entry& entry : std::filesystem::directory_iterator("/proc", error))
  {
    const std::string name = entry.path().filename().string();
    if (name.empty() || name.find_first_not_of("0123456789") != std::string::npos)
    {
      continue;
    }

    std::ifstream cmdline(entry.path() / "cmdline", std::ios::binary);
    const std::string arguments((std::istreambuf_iterator<char>(cmdline)), std::istreambuf_iterator<char>());
    if (arguments.find(root + "/") != std::string::npos)
    {
      return true;
    }
  }

  return false;
}

int main(void)
{
  std::string scratchPath = prodigyTestScratchTemplate("prodigy-mothership-cluster-report-XXXXXX"); char *scratch = scratchPath.data();
  char *created = ::mkdtemp(scratch);
  if (created == nullptr)
  {
    std::fprintf(stderr, "FAIL: mkdtemp_created\n");
    return EXIT_FAILURE;
  }
  std::fprintf(stdout, "PASS: mkdtemp_created\n");
  const std::string root = created;

  // The test runs in a child.  Once the child has exited, and with it its
  // connection to the Mothership daemon its commands started, this process
  // checks that the test left neither its state nor that daemon behind.
  std::fflush(nullptr);
  const pid_t child = ::fork();
  if (child < 0)
  {
    std::fprintf(stderr, "FAIL: fork_test_process\n");
    std::error_code ignored = {};
    std::filesystem::remove_all(root, ignored);
    return EXIT_FAILURE;
  }
  if (child == 0)
  {
    const int result = runClusterReportUnit(created);
    std::fflush(nullptr);
    ::_exit(result);
  }

  int status = 0;
  while (::waitpid(child, &status, 0) < 0 && errno == EINTR)
  {
  }
  const bool testPassed = WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS;

  bool daemonGone = false;
  for (int attempt = 0; attempt < 500 && daemonGone == false; ++attempt)
  {
    daemonGone = processNamesPathUnder(root) == false;
    if (daemonGone == false)
    {
      ::usleep(20'000);
    }
  }
  std::error_code ignored = {};
  const bool stateGone = std::filesystem::exists(root, ignored) == false;
  std::fprintf(stateGone ? stdout : stderr, "%s: test_removes_its_mothership_state\n", stateGone ? "PASS" : "FAIL");
  std::fprintf(daemonGone ? stdout : stderr, "%s: test_leaves_no_mothership_daemon\n", daemonGone ? "PASS" : "FAIL");
  if (stateGone == false)
  {
    // Ends a daemon that the failed check left behind.
    std::filesystem::remove_all(root, ignored);
  }

  return testPassed && stateGone && daemonGone ? EXIT_SUCCESS : EXIT_FAILURE;
}
