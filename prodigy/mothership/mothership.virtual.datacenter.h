#pragma once

#include <fcntl.h>
#include <arpa/inet.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <services/time.h>

#include <prodigy/bootstrap.peers.h>
#include <prodigy/bundle.artifact.h>
#include <prodigy/mothership/mothership.cluster.test.h>
#include <prodigy/child.process.signal.h>
#include <prodigy/mothership/mothership.cluster.types.h>
#include <prodigy/persistent.state.h>
#include <prodigy/remote.bootstrap.h>

constexpr static const char *mothershipVirtualDatacenterPIDFilename = "virtual-datacenter.pid";
constexpr static const char *mothershipVirtualDatacenterReadyFilename = "virtual-datacenter.ready";
constexpr static const char *mothershipVirtualDatacenterProvisionedFilename = "virtual-datacenter.provisioned";
constexpr static const char *mothershipVirtualDatacenterMembersProvisionedFilename = "virtual-datacenter.members-provisioned";
constexpr static const char *mothershipVirtualDatacenterSeedRuntimeFilename = "virtual-datacenter.seed-runtime";
constexpr static const char *mothershipVirtualDatacenterRuntimeFilename = "virtual-datacenter.runtime";
constexpr static const char *mothershipVirtualDatacenterFailureFilename = "virtual-datacenter.failure";
constexpr static const char *mothershipVirtualDatacenterCleanupFilename = "virtual-datacenter.cleanup";
constexpr static const char *mothershipVirtualDatacenterLogFilename = "virtual-datacenter.log";

// Appends at most maxBytes from the end of path. Used to return a failed
// provider's evidence to the caller before Mothership removes the workspace.
static inline bool mothershipVirtualDatacenterAppendFileTail(const String& path, uint64_t maxBytes, String& out)
{
  String ownedPath = path;
  int fd = ::open(ownedPath.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) return false;
  struct stat status = {};
  if (::fstat(fd, &status) != 0 || !S_ISREG(status.st_mode))
  {
    ::close(fd);
    return false;
  }
  const uint64_t size = uint64_t(status.st_size);
  const uint64_t length = size < maxBytes ? size : maxBytes;
  uint64_t offset = size - length;
  char buffer[4096];
  uint64_t remaining = length;
  while (remaining > 0)
  {
    const size_t chunk = remaining < sizeof(buffer) ? size_t(remaining) : sizeof(buffer);
    const ssize_t got = ::pread(fd, buffer, chunk, off_t(offset));
    if (got < 0 && errno == EINTR) continue;
    if (got <= 0) break;
    out.append(reinterpret_cast<const uint8_t *>(buffer), uint64_t(got));
    offset += uint64_t(got);
    remaining -= uint64_t(got);
  }
  ::close(fd);
  return true;
}

// Runtime identities are the decimal PID of a live VDC supervisor.
static inline bool mothershipVirtualDatacenterRuntimeIdentityValid(const String& value)
{
  if (value.empty() || value[0] == '0')
  {
    return false;
  }
  uint64_t parsed = 0;
  for (char byte : value)
  {
    if (byte < '0' || byte > '9' || parsed > (UINT64_MAX - uint64_t(byte - '0')) / 10)
    {
      return false;
    }
    parsed = parsed * 10 + uint64_t(byte - '0');
  }
  return parsed > 1;
}

// The provider reads a test cluster's fake-machine OS update configuration
// only from this variable, and only Mothership's typed cluster record sets it:
// "osID versionID cadenceMs commandRebootDeadlineMs", empty when unconfigured.
static constexpr const char *mothershipVirtualDatacenterOSUpdateEnvironmentName = "PRODIGY_VDC_MACHINE_OS_UPDATE";

static inline void mothershipVirtualDatacenterOSUpdateEnvironmentValue(const MothershipProdigyCluster& cluster, String& value)
{
  value.clear();
  if (cluster.test.osUpdate.configured() == false) return;
  value.snprintf<"{} {} {itoa} {itoa}"_ctv>(cluster.test.osUpdate.osID, cluster.test.osUpdate.osVersionID,
                                             uint64_t(cluster.test.osUpdate.cadenceMs),
                                             uint64_t(cluster.test.osUpdate.commandRebootDeadlineMs));
}

static inline void mothershipVirtualDatacenterPath(const String& workspaceRoot, const char *name, String& path)
{
  path.assign(workspaceRoot);
  if (path.size() > 0 && path[path.size() - 1] != '/')
  {
    path.append('/');
  }
  path.append(name);
}

constexpr static const char *mothershipVirtualDatacenterMachineExitsFilename = "machine-exits.log";

// A failed start returns the provider's evidence to the caller, whose harness
// keeps it under its own .run/ evidence. Mothership never preserves a copy of
// the workspace under /var/lib/prodigy-test-clusters: it removes the workspace.
// The provider's failure record and log come first, then its machine-exit
// journal and each fake machine's log, whose Prodigy may have died before it
// could publish anything else.
static inline void mothershipAppendVirtualDatacenterFailureEvidence(const MothershipProdigyCluster& cluster, String& failure)
{
  if (cluster.test.workspaceRoot.size() == 0) return;
  auto appendTail = [&](String name, uint64_t maxBytes) {
    String path = {};
    mothershipVirtualDatacenterPath(cluster.test.workspaceRoot, name.c_str(), path);
    String tail = {};
    if (mothershipVirtualDatacenterAppendFileTail(path, maxBytes, tail) && tail.size() > 0)
    {
      failure.snprintf_add<"\n--- {} (last {itoa} bytes) ---\n"_ctv>(name, tail.size());
      failure.append(tail);
    }
  };
  for (const char *name : {mothershipVirtualDatacenterFailureFilename, mothershipVirtualDatacenterLogFilename,
                           mothershipVirtualDatacenterMachineExitsFilename})
  {
    appendTail(String(name), 16 * 1024);
  }
  for (uint32_t index = 1; index <= cluster.test.machineCount; ++index)
  {
    String name = {};
    name.snprintf<"machine{itoa}.log"_ctv>(index);
    appendTail(name, 8 * 1024);
  }
}

// Waits for a provider runtime receipt and the cluster control socket. A
// provider that exits first, or a wait that expires, returns the provider's
// evidence with the failure, as a failure before ready does.
static inline bool mothershipWaitForVirtualDatacenterRuntimeReceipt(
    const MothershipProdigyCluster& cluster,
    const char *receiptFilename,
    String *failure = nullptr,
    int timeoutMs = 180'000)
{
  String receiptPath = {};
  String controlSocketPath = {};
  String pidPath = {};
  mothershipVirtualDatacenterPath(cluster.test.workspaceRoot, receiptFilename, receiptPath);
  mothershipResolveTestClusterControlSocketPath(cluster, controlSocketPath);
  mothershipVirtualDatacenterPath(cluster.test.workspaceRoot, mothershipVirtualDatacenterPIDFilename, pidPath);
  int64_t deadline = Time::now<TimeResolution::ms>() + timeoutMs;
  while (Time::now<TimeResolution::ms>() < deadline)
  {
    if (::access(receiptPath.c_str(), R_OK) == 0 && ::access(controlSocketPath.c_str(), F_OK) == 0)
    {
      if (failure) failure->clear();
      return true;
    }
    String pidText = {};
    if (::access(pidPath.c_str(), R_OK) == 0) Filesystem::openReadAtClose(-1, pidPath, pidText);
    if (pidText.size() > 0)
    {
      pidText.addNullTerminator();
      pid_t providerPID = pid_t(std::strtol(pidText.c_str(), nullptr, 10));
      // An exited provider left unreaped by whatever adopted it is a zombie,
      // which kill(pid, 0) still finds; it has exited all the same.
      if (providerPID > 1 && prodigyProcessFinished(providerPID))
      {
        if (failure)
        {
          failure->snprintf<"virtual datacenter provider exited before runtime receipt={} workspaceRoot={}"_ctv>(
              String(receiptFilename), cluster.test.workspaceRoot);
          mothershipAppendVirtualDatacenterFailureEvidence(cluster, *failure);
        }
        return false;
      }
    }
    ::usleep(100'000);
  }
  if (failure)
  {
    failure->snprintf<"timed out waiting for virtual datacenter runtime receipt={} workspaceRoot={} controlSocket={}"_ctv>(
        String(receiptFilename), cluster.test.workspaceRoot, controlSocketPath);
    mothershipAppendVirtualDatacenterFailureEvidence(cluster, *failure);
  }
  return false;
}


static inline bool mothershipVirtualDatacenterWriteFile(String& path, const String& contents, mode_t mode, String *failure = nullptr)
{
  String temporary = {};
  temporary.snprintf<"{}.{itoa}.tmp"_ctv>(path, uint64_t(::getpid()));
  int fd = ::open(temporary.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
  if (fd < 0)
  {
    if (failure)
    {
      failure->snprintf<"failed to open {}: {}"_ctv>(temporary, String(std::strerror(errno)));
    }
    return false;
  }

  uint64_t offset = 0;
  while (offset < contents.size())
  {
    ssize_t written = ::write(fd, contents.data() + offset, size_t(contents.size() - offset));
    if (written < 0 && errno == EINTR)
    {
      continue;
    }
    if (written <= 0)
    {
      int saved = errno;
      ::close(fd);
      ::unlink(temporary.c_str());
      if (failure)
      {
        failure->snprintf<"failed to write {}: {}"_ctv>(path, String(std::strerror(saved)));
      }
      return false;
    }
    offset += uint64_t(written);
  }

  if (::fsync(fd) != 0)
  {
    int saved = errno;
    ::close(fd);
    ::unlink(temporary.c_str());
    if (failure)
    {
      failure->snprintf<"failed to sync {}: {}"_ctv>(path, String(std::strerror(saved)));
    }
    return false;
  }
  ::close(fd);

  if (::rename(temporary.c_str(), path.c_str()) != 0)
  {
    int saved = errno;
    ::unlink(temporary.c_str());
    if (failure)
    {
      failure->snprintf<"failed to publish {}: {}"_ctv>(path, String(std::strerror(saved)));
    }
    return false;
  }
  if (failure)
  {
    failure->clear();
  }
  return true;
}

static inline void mothershipVirtualDatacenterMachineAddresses(
    uint32_t index, uint8_t datacenterFragment, bool fakeIpv4Boundary,
    String& private4, String& private6, String& public6)
{
  const uint32_t domain = uint32_t(datacenterFragment) - 1;
  char host[9] = {};
  char private6Domain[9] = {};
  std::snprintf(host, sizeof(host), "%x", 9 + index);
  std::snprintf(private6Domain, sizeof(private6Domain), "%x", domain);
  private4.snprintf<"10.0.{itoa}.{itoa}"_ctv>(uint64_t(domain), uint64_t(9 + index));
  if (domain == 0)
  {
    private6.snprintf<"fd00:10::{}"_ctv>(String(host));
  }
  else
  {
    private6.snprintf<"fd00:10:{}::{}"_ctv>(String(private6Domain), String(host));
  }
  if (fakeIpv4Boundary)
  {
    public6.snprintf<"2602:fac0:0:12ab:34cd::{}"_ctv>(String(host));
  }
  else
  {
    public6.snprintf<"2001:db8:100::{}"_ctv>(String(host));
  }
}

static inline bool mothershipResolveTestPublicIngressBindings(
    const MothershipProdigyCluster& cluster, const Vector<String>& addresses,
    const RoutableSubnetRegistryReport& registered, const ClusterStatusReport& status,
    Vector<MothershipTestPublicIngressBinding>& bindings, String& failure)
{
  bindings.clear();
  if (!registered.success || !status.hasTopology || status.topology.version == 0 ||
      status.topology.version < cluster.topology.version)
  {
    failure.assign("public ingress requires a live registry and current cluster topology"_ctv);
    return false;
  }
  Vector<MothershipTestPublicIngressBinding> resolved = {};
  for (const String& address : addresses)
  {
    IPPrefix prefix = {};
    if (!ClusterMachine::parseIPAddressLiteral(address, prefix.network) || prefix.network.is6)
      return false;
    prefix.cidr = 32;
    const DistributableExternalSubnet* owner = nullptr;
    for (const auto& subnet : registered.subnets)
    {
      if (!ipPrefixesOverlap(subnet.subnet, prefix)) continue;
      if (owner != nullptr)
      {
        failure.assign("public ingress registration ownership is ambiguous"_ctv);
        return false;
      }
      owner = &subnet;
    }
    if (!owner || !owner->subnet.equals(prefix) || owner->uuid == 0 || owner->machineUUID == 0 ||
        owner->kind != RoutablePrefixKind::BGP || owner->routing != ExternalSubnetRouting::switchboardBGP ||
        owner->ingressScope != RoutableIngressScope::singleMachine ||
        (owner->usage != ExternalSubnetUsage::wormholes && owner->usage != ExternalSubnetUsage::both) ||
        !distributableExternalSubnetSwitchboardSubnet(*owner).equals(prefix))
    {
      failure.assign("public ingress requires an exact single-machine wormhole registration"_ctv);
      return false;
    }

    const ClusterMachine* machine = nullptr;
    unsigned topologyMatches = 0, statusMatches = 0, registrationMatches = 0;
    for (const auto& candidate : status.topology.machines)
      if (candidate.uuid == owner->machineUUID) { machine = &candidate; ++topologyMatches; }
    for (const auto& candidate : registered.subnets)
      if (candidate.uuid == owner->uuid) ++registrationMatches;
    const MachineStatusReport* live = nullptr;
    String identity = {}; identity.assignItoh(owner->machineUUID);
    for (const auto& candidate : status.machineReports)
      if (candidate.machineUUID.equals(identity)) { live = &candidate; ++statusMatches; }
    if (registrationMatches != 1 || topologyMatches != 1 || statusMatches != 1 ||
        live->state != "healthy"_ctv || live->isBrain != machine->isBrain || !live->controlPlaneReachable ||
        !live->runtimeReady || live->bootTimeMs <= 0 || live->decommissioning || live->rebooting ||
        live->updatingOS || live->hardwareFailure)
    {
      failure.assign("public ingress registration does not identify one live cluster machine"_ctv);
      return false;
    }

    MothershipTestPublicIngressBinding binding = {address, {}, owner->uuid, owner->machineUUID};
    unsigned nextHopMatches = 0;
    for (const auto& candidate : machine->addresses.privateAddresses)
    {
      if (candidate.cidr != 24) continue;
      for (const auto& active : live->addresses.privateAddresses)
      {
        if (active.address.equals(candidate.address))
        {
          binding.nextHopIPv4 = candidate.address;
          ++nextHopMatches;
          break;
        }
      }
    }
    if (nextHopMatches != 1)
    {
      failure.assign("public ingress machine lacks one current VDC IPv4 next hop"_ctv);
      return false;
    }
    for (const auto& other : status.topology.machines)
    {
      if (other.uuid == machine->uuid) continue;
      for (const auto& candidate : other.addresses.privateAddresses)
        if (candidate.address.equals(binding.nextHopIPv4))
        {
          failure.assign("public ingress VDC next hop is shared by multiple machines"_ctv);
          return false;
        }
    }
    resolved.push_back(std::move(binding));
  }
  if (!mothershipTestPublicIngressBindingsValid(cluster, resolved))
  {
    failure.assign("public ingress binding is outside the selected VDC"_ctv);
    return false;
  }
  bindings = std::move(resolved);
  return true;
}

static inline bool mothershipTestPublicIngressAllowsSubnetMutation(
    const MothershipProdigyClusterTestConfig& config, const RoutableSubnetRegistryReport& registered,
    const String& name, const DistributableExternalSubnet* replacement)
{
  for (const auto& binding : config.fakePublicIngressBindings)
  {
    bool exactRegistration = false;
    for (const auto& subnet : registered.subnets)
    {
      if (subnet.uuid != binding.subnetUUID || !subnet.name.equals(name)) continue;
      if (!replacement || (replacement->uuid != 0 && replacement->uuid != subnet.uuid) ||
          replacement->kind != subnet.kind || !replacement->subnet.equals(subnet.subnet) ||
          replacement->routing != subnet.routing || replacement->usage != subnet.usage ||
          replacement->ingressScope != subnet.ingressScope || replacement->machineUUID != subnet.machineUUID)
        return false;
      exactRegistration = true;
    }
    if (exactRegistration) continue;
    // Keep the durable prefix reserved even if a stale live view loses its row.
    IPPrefix prefix = {};
    if (replacement && ClusterMachine::parseIPAddressLiteral(binding.publicIPv4, prefix.network))
    {
      prefix.cidr = 32;
      if (ipPrefixesOverlap(replacement->subnet, prefix) || replacement->uuid == binding.subnetUUID) return false;
    }
  }
  return true;
}

static inline bool mothershipTestPublicIngressReceiptMatchesRegistry(const MothershipProdigyClusterTestConfig& config)
{
  String path = {};
  path.snprintf<"{}/virtual-datacenter.public-ingress-source"_ctv>(config.workspaceRoot);
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
  if (fd < 0)
    return errno == ENOENT && config.fakePublicIngressSourcePreservingIPv4.empty() && config.fakePublicIngressBindings.empty();
  struct stat receipt = {};
  char bytes[256] = {};
  size_t count = 0;
  bool okay = ::fstat(fd, &receipt) == 0 && S_ISREG(receipt.st_mode) && receipt.st_nlink == 1 &&
              (receipt.st_uid == 0 || receipt.st_uid == ::geteuid());
  while (okay && count < sizeof(bytes))
  {
    const ssize_t read = ::read(fd, bytes + count, sizeof(bytes) - count);
    if (read < 0 && errno == EINTR) continue;
    if (read <= 0) { okay = read == 0; break; }
    count += size_t(read);
  }
  ::close(fd);
  if (!okay || count == sizeof(bytes)) return false;
  String expected = config.fakePublicIngressSourcePreservingIPv4;
  expected.append('\n');
  if (!config.fakePublicIngressBindings.empty())
  {
    String routes = {};
    mothershipFormatTestPublicIngressBindings(config.fakePublicIngressBindings, routes);
    expected.append(routes);
    expected.append('\n');
  }
  // A pending receipt or an applied receipt ahead of the registry holds the
  // relevant subnet mutations until exact retry commits, or teardown clears it.
  return expected.size() == count && std::memcmp(expected.data(), bytes, count) == 0;
}

template <typename Apply, typename Persist>
static bool mothershipApplyTestPublicIngressPolicy(
    const MothershipProdigyClusterTestConfig& previous, const MothershipProdigyClusterTestConfig& selected,
    Apply&& apply, Persist&& persist, String& receipt, String& failure)
{
  if (!apply(previous, selected, receipt, failure, false)) return false;
  if (persist(failure)) return true;
  String reverted = {}, rollbackFailure = {};
  if (apply(selected, previous, reverted, rollbackFailure, true))
    failure.append("; previous routes and source policy restored"_ctv);
  else
    failure.snprintf_add<"; prior ingress rollback failed: {}"_ctv>(rollbackFailure);
  return false;
}

static inline void mothershipAppendVirtualDatacenterPeerAddresses(
    const MothershipProdigyCluster& cluster, ClusterMachine& machine,
    const String& private4, const String& private6, const String& public6)
{
  switch (cluster.test.brainBootstrapFamily)
  {
    case MothershipClusterTestBootstrapFamily::ipv4: prodigyAppendUniqueClusterMachinePeerAddress(machine.peerAddresses, {private4, 24}); break;
    case MothershipClusterTestBootstrapFamily::private6: prodigyAppendUniqueClusterMachinePeerAddress(machine.peerAddresses, {private6, 64}); break;
    case MothershipClusterTestBootstrapFamily::public6: prodigyAppendUniqueClusterMachinePeerAddress(machine.peerAddresses, {public6, 64}); break;
    case MothershipClusterTestBootstrapFamily::multihome6:
      prodigyAppendUniqueClusterMachinePeerAddress(machine.peerAddresses, {private6, 64});
      prodigyAppendUniqueClusterMachinePeerAddress(machine.peerAddresses, {public6, 64});
      break;
  }
}

static inline bool mothershipBuildVirtualDatacenterSpareMachine(
    const MothershipProdigyCluster& cluster, ClusterMachine& machine, String *failure = nullptr)
{
  machine = {};
  const uint32_t initialMachineCount = cluster.test.initialMachineCount();
  if ((cluster.deploymentMode != MothershipClusterDeploymentMode::test || initialMachineCount == 0) ||
      cluster.datacenterFragment == 0 || cluster.test.spareMachineCount != 1 || cluster.nBrains == 0 || cluster.nBrains > initialMachineCount ||
      cluster.bootstrapSshUser.equals(defaultMothershipClusterSSHUser()) == false ||
      cluster.bootstrapSshPrivateKeyPath.size() == 0 ||
      cluster.bootstrapSshHostKeyPackage.publicKeyOpenSSH.size() == 0)
  {
    if (failure && failure->empty()) failure->assign("invalid test cluster spare bootstrap descriptor"_ctv);
    return false;
  }
  String private4 = {}, private6 = {}, public6 = {};
  mothershipVirtualDatacenterMachineAddresses(cluster.test.machineCount, cluster.datacenterFragment,
                                              cluster.test.enableFakeIpv4Boundary, private4, private6, public6);
  machine.source = ClusterMachineSource::adopted;
  machine.backing = ClusterMachineBacking::owned;
  machine.kind = MachineConfig::MachineKind::vm;
  machine.lifetime = MachineLifetime::reserved;
  machine.rackUUID = cluster.test.machineCount;
  machine.creationTimeMs = Time::now<TimeResolution::ms>();
  machine.ssh.address = private4;
  machine.ssh.port = 22;
  machine.ssh.user = cluster.bootstrapSshUser;
  machine.ssh.privateKeyPath = cluster.bootstrapSshPrivateKeyPath;
  machine.ssh.hostPublicKeyOpenSSH = cluster.bootstrapSshHostKeyPackage.publicKeyOpenSSH;
  prodigyAppendUniqueClusterMachineAddress(machine.addresses.privateAddresses, private4, 24);
  prodigyAppendUniqueClusterMachineAddress(machine.addresses.privateAddresses, private6, 64);
  prodigyAppendUniqueClusterMachineAddress(machine.addresses.publicAddresses, public6, 64);
  mothershipAppendVirtualDatacenterPeerAddresses(cluster, machine, private4, private6, public6);
  if (failure) failure->clear();
  return true;
}

static inline bool mothershipBuildVirtualDatacenterTopology(const MothershipProdigyCluster& cluster, ClusterTopology& topology, String *failure = nullptr)
{
  topology = {};
  topology.version = 1;
  const uint32_t initialMachineCount = cluster.test.initialMachineCount();
  if (cluster.datacenterFragment == 0 ||
      (cluster.deploymentMode != MothershipClusterDeploymentMode::test || initialMachineCount == 0) ||
      cluster.nBrains == 0 || cluster.nBrains > initialMachineCount)
  {
    if (failure)
    {
      failure->assign("invalid test cluster shape for virtual datacenter"_ctv);
    }
    return false;
  }

  String schema = {};
  if (cluster.machineSchemas.empty() == false)
  {
    schema = cluster.machineSchemas[0].schema;
  }

  for (uint32_t index = 1; index <= initialMachineCount; ++index)
  {
    String private4 = {};
    String private6 = {};
    String public6 = {};
    mothershipVirtualDatacenterMachineAddresses(index, cluster.datacenterFragment, cluster.test.enableFakeIpv4Boundary, private4, private6, public6);

    ClusterMachine machine = {};
    machine.source = ClusterMachineSource::created;
    machine.backing = ClusterMachineBacking::owned;
    machine.kind = MachineConfig::MachineKind::vm;
    machine.lifetime = MachineLifetime::reserved;
    machine.isBrain = index <= cluster.nBrains;
    machine.rackUUID = index;
    machine.creationTimeMs = Time::now<TimeResolution::ms>();
    machine.hasCloud = schema.size() > 0;
    machine.cloud.schema = schema;
    prodigyAppendUniqueClusterMachineAddress(machine.addresses.privateAddresses, private4, 24);
    prodigyAppendUniqueClusterMachineAddress(machine.addresses.privateAddresses, private6, 64);
    prodigyAppendUniqueClusterMachineAddress(machine.addresses.publicAddresses, public6, 64);

    mothershipAppendVirtualDatacenterPeerAddresses(cluster, machine, private4, private6, public6);
    topology.machines.push_back(std::move(machine));
  }

  prodigyNormalizeClusterTopologyPeerAddresses(topology);
  if (failure)
  {
    failure->clear();
  }
  return true;
}

// Member boot material contains the local TLS identity.  Allocate and retain
// every member identity before any boot material is written, so the same
// topology is later admitted through readyMachines.  The seed has already
// published its durable identity and must be preserved exactly.
static inline bool mothershipAssignVirtualDatacenterMachineUUIDs(
    const ClusterTopology& seedTopology,
    ClusterTopology& topology,
    String *failure = nullptr)
{
  if (seedTopology.machines.size() != 1 || seedTopology.machines[0].uuid == 0 || topology.machines.empty())
  {
    if (failure) failure->assign("virtual datacenter identity assignment requires one identified seed"_ctv);
    return false;
  }

  for (uint32_t index = 0; index < topology.machines.size(); ++index)
  {
    if (topology.machines[index].uuid == 0)
    {
      continue;
    }
    for (uint32_t prior = 0; prior < index; ++prior)
    {
      if (topology.machines[prior].uuid == topology.machines[index].uuid)
      {
        if (failure) failure->assign("virtual datacenter topology contains duplicate machine UUIDs"_ctv);
        return false;
      }
    }
  }

  uint32_t seedIndex = uint32_t(topology.machines.size());
  for (uint32_t index = 0; index < topology.machines.size(); ++index)
  {
    if (topology.machines[index].sameIdentityAs(seedTopology.machines[0]) == false)
    {
      continue;
    }
    if (seedIndex != topology.machines.size() ||
        (topology.machines[index].uuid != 0 && topology.machines[index].uuid != seedTopology.machines[0].uuid))
    {
      if (failure)
      {
        if (seedIndex != topology.machines.size() && topology.machines[seedIndex].uuid == 0 &&
            topology.machines[index].uuid == seedTopology.machines[0].uuid)
        {
          failure->assign("virtual datacenter member UUID conflicts with configured seed"_ctv);
        }
        else
        {
          failure->assign("virtual datacenter seed identity is ambiguous"_ctv);
        }
      }
      return false;
    }
    seedIndex = index;
  }
  if (seedIndex == topology.machines.size())
  {
    if (failure) failure->assign("virtual datacenter topology does not contain the configured seed"_ctv);
    return false;
  }
  topology.machines[seedIndex].uuid = seedTopology.machines[0].uuid;

  for (ClusterMachine& machine : topology.machines)
  {
    if (machine.uuid != 0)
    {
      continue;
    }
    for (;;)
    {
      uint128_t candidate = Random::generateNumberWithNBits<128, uint128_t>();
      if (candidate == 0)
      {
        continue;
      }
      bool duplicate = false;
      for (const ClusterMachine& other : topology.machines)
      {
        if (&machine != &other && other.uuid == candidate)
        {
          duplicate = true;
          break;
        }
      }
      if (duplicate == false)
      {
        machine.uuid = candidate;
        break;
      }
    }
  }

  if (failure) failure->clear();
  return true;
}

static inline bool mothershipWriteVirtualDatacenterBootstrapMaterial(
    const MothershipProdigyCluster& cluster,
    uint32_t machineIndex,
    const String& bootJSON,
    const String& transportTLSJSON,
    String *failure = nullptr)
{
  String bootPath = {};
  bootPath.snprintf<"{}/boot/{itoa}.json"_ctv>(cluster.test.workspaceRoot, uint64_t(machineIndex));
  if (mothershipVirtualDatacenterWriteFile(bootPath, bootJSON, 0600, failure) == false)
  {
    return false;
  }
  String transportTLSPath = {};
  transportTLSPath.snprintf<"{}/transport-tls/{itoa}.json"_ctv>(cluster.test.workspaceRoot, uint64_t(machineIndex));
  return mothershipVirtualDatacenterWriteFile(transportTLSPath, transportTLSJSON, 0600, failure);
}

// Creation owns this one-time cohort. The root stays in the command-scoped
// provisioning owner; only Brain private boot state receives it.
static inline bool mothershipBuildInitialTransportCredentialProjection(
    uint128_t clusterUUID, const ClusterTopology& topology,
    ProdigyInitialTransportCredentialProjection& output, String *failure = nullptr)
{
  return prodigyBuildInitialTransportCredentialProjection(clusterUUID, topology, output, failure);
}

static inline bool mothershipProvisionVirtualDatacenterSeed(
    const MothershipProdigyCluster& cluster,
    const ClusterTopology& seedTopology,
    const AddMachines& request,
    const ProdigyRuntimeEnvironmentConfig& runtimeEnvironment,
    const String& bundlePath,
    String *failure = nullptr,
    const ProdigyInitialTransportCredentialProjection *transportProjection = nullptr)
{
  String approvedDigest = {};
  if (prodigyApproveBundleArtifact(bundlePath, approvedDigest, failure) == false)
  {
    return false;
  }

  const uint32_t initialMachineCount = cluster.test.initialMachineCount();
  if ((cluster.deploymentMode != MothershipClusterDeploymentMode::test || initialMachineCount == 0))
  {
    return false;
  }

  // The provider has already created every disposable root, but only this
  // phase authorizes the initial topology. The spare remains SSH-only until
  // ordinary Brain adoption.
  for (uint32_t index = 0; index < initialMachineCount; ++index)
  {
    String installRoot = {};
    installRoot.snprintf<"{}/machines/{itoa}/root/prodigy"_ctv>(cluster.test.workspaceRoot, uint64_t(index + 1));
    if (prodigyInstallBundleToRoot(bundlePath, installRoot, failure) == false)
    {
      return false;
    }

  }

  if (seedTopology.machines.size() != 1)
  {
    if (failure) failure->assign("virtual datacenter seed bootstrap requires one-machine topology"_ctv);
    return false;
  }
  String bootJSON = {}, transportTLSJSON = {};
  if (prodigyBuildRemoteBootstrapBootMaterial(seedTopology.machines[0], request, seedTopology,
                                              runtimeEnvironment, bootJSON, transportTLSJSON, failure, transportProjection) == false ||
      mothershipWriteVirtualDatacenterBootstrapMaterial(cluster, 1, bootJSON, transportTLSJSON, failure) == false)
  {
    return false;
  }

  String provisionedPath = {};
  mothershipVirtualDatacenterPath(cluster.test.workspaceRoot, mothershipVirtualDatacenterProvisionedFilename, provisionedPath);
  return mothershipVirtualDatacenterWriteFile(provisionedPath, approvedDigest, 0600, failure);
}

static inline bool mothershipProvisionVirtualDatacenterMembers(
    const MothershipProdigyCluster& cluster,
    const ClusterTopology& topology,
    const AddMachines& request,
    const ProdigyRuntimeEnvironmentConfig& runtimeEnvironment,
    String *failure = nullptr,
    const ProdigyInitialTransportCredentialProjection *transportProjection = nullptr)
{
  const uint32_t initialMachineCount = cluster.test.initialMachineCount();
  if ((cluster.deploymentMode != MothershipClusterDeploymentMode::test || initialMachineCount == 0) ||
      topology.machines.size() != initialMachineCount || topology.machines.empty())
  {
    if (failure) failure->assign("virtual datacenter member bootstrap topology is invalid"_ctv);
    return false;
  }
  for (uint32_t index = 1; index < topology.machines.size(); ++index)
  {
    String bootJSON = {}, transportTLSJSON = {};
    if (prodigyBuildRemoteBootstrapBootMaterial(topology.machines[index], request, topology, runtimeEnvironment,
                                                bootJSON, transportTLSJSON, failure, transportProjection) == false ||
        mothershipWriteVirtualDatacenterBootstrapMaterial(cluster, index + 1, bootJSON, transportTLSJSON, failure) == false)
    {
      return false;
    }
  }
  String membersProvisionedPath = {};
  mothershipVirtualDatacenterPath(cluster.test.workspaceRoot, mothershipVirtualDatacenterMembersProvisionedFilename,
                                  membersProvisionedPath);
  return mothershipVirtualDatacenterWriteFile(membersProvisionedPath, "members\n"_ctv, 0600, failure);
}
