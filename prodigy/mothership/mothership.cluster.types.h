#pragma once

#include <cstdint>
#include <cstdlib>
#include <array>
#include <arpa/inet.h>
#include <openssl/crypto.h>
#include <prodigy/mothership.management.h>

#include <prodigy/bundle.artifact.h>
#include <prodigy/enums/datacenter.h>
#include <prodigy/container.contract.h>
#include <prodigy/runtime.environment.h>
#include <services/prodigy.h>
#include <prodigy/types.h>

enum class MothershipClusterDeploymentMode : uint8_t {
  local = 0,
  remote = 1,
  test = 2
};

enum class MothershipClusterProvider : uint8_t {
  unknown = 0,
  gcp = 1,
  aws = 2,
  azure = 3,
  vultr = 4,
  cloudflare = 5,
  route53 = 6,
  gcpCloudDNS = 7,
  azureDNS = 8,
  vultrDNS = 9
};

enum class MothershipClusterControlKind : uint8_t {
  unixSocket = 0
};

enum class MothershipClusterMachineSource : uint8_t {
  adopted = 0,
  created = 1
};

enum class MothershipClusterTestBootstrapFamily : uint8_t {
  ipv4 = 0,
  private6 = 1,
  public6 = 2,
  multihome6 = 3
};

class MothershipProdigyClusterControl {
public:

  MothershipClusterControlKind kind = MothershipClusterControlKind::unixSocket;
  String path;
};

template <typename S>
static void serialize(S&& serializer, MothershipProdigyClusterControl& control)
{
  serializer.value1b(control.kind);
  serializer.text1b(control.path, UINT32_MAX);
}

class MothershipProdigyClusterGcpConfig {
public:

  String serviceAccountEmail;
  String network;
  String subnetwork;

  bool configured(void) const
  {
    return serviceAccountEmail.size() > 0 || network.size() > 0 || subnetwork.size() > 0;
  }
};

template <typename S>
static void serialize(S&& serializer, MothershipProdigyClusterGcpConfig& config)
{
  serializer.text1b(config.serviceAccountEmail, UINT32_MAX);
  serializer.text1b(config.network, UINT32_MAX);
  serializer.text1b(config.subnetwork, UINT32_MAX);
}

class MothershipProdigyClusterAwsConfig {
public:

  String instanceProfileName;
  String instanceProfileArn;

  bool configured(void) const
  {
    return instanceProfileName.size() > 0 || instanceProfileArn.size() > 0;
  }
};

template <typename S>
static void serialize(S&& serializer, MothershipProdigyClusterAwsConfig& config)
{
  serializer.text1b(config.instanceProfileName, UINT32_MAX);
  serializer.text1b(config.instanceProfileArn, UINT32_MAX);
}

class MothershipProdigyClusterAzureConfig {
public:

  String managedIdentityName;
  String managedIdentityResourceID;

  bool configured(void) const
  {
    return managedIdentityName.size() > 0 || managedIdentityResourceID.size() > 0;
  }
};

template <typename S>
static void serialize(S&& serializer, MothershipProdigyClusterAzureConfig& config)
{
  serializer.text1b(config.managedIdentityName, UINT32_MAX);
  serializer.text1b(config.managedIdentityResourceID, UINT32_MAX);
}

struct MothershipTestPublicIngressBinding {
  String publicIPv4;
  String nextHopIPv4;
  uint128_t subnetUUID = 0;
  uint128_t machineUUID = 0;

  bool operator==(const MothershipTestPublicIngressBinding& other) const
  {
    return publicIPv4.equals(other.publicIPv4) && nextHopIPv4.equals(other.nextHopIPv4) &&
           subnetUUID == other.subnetUUID && machineUUID == other.machineUUID;
  }
};

template <typename S>
static void serialize(S&& serializer, MothershipTestPublicIngressBinding& binding)
{
  serializer.text1b(binding.publicIPv4, 15);
  serializer.text1b(binding.nextHopIPv4, 15);
  serializer.value16b(binding.subnetUUID);
  serializer.value16b(binding.machineUUID);
}

// A test cluster's fake machines report this OS identity until a configured
// OS update command rewrites it, and the update cadence and command reboot
// deadline apply to every Brain.  Mothership gives each fake machine its own
// writable os-release file and reboot request path; nothing reads the host's.
struct MothershipTestOSUpdateConfig {
  String osID;
  String osVersionID;
  uint32_t cadenceMs = 0;
  uint32_t commandRebootDeadlineMs = 0;

  bool configured(void) const
  {
    return osID.size() > 0;
  }

  bool operator==(const MothershipTestOSUpdateConfig& other) const
  {
    return osID.equals(other.osID) && osVersionID.equals(other.osVersionID) && cadenceMs == other.cadenceMs &&
           commandRebootDeadlineMs == other.commandRebootDeadlineMs;
  }
};

// os-release identifiers: ID is lowercase, VERSION_ID may carry upper case.
// Both are bounded so the provider can carry them in one validated token.
static inline bool mothershipTestOSReleaseTokenValid(const String& value, bool allowUpper)
{
  if (value.size() == 0 || value.size() > 64) return false;
  for (uint64_t index = 0; index < value.size(); ++index)
  {
    const char c = char(value[index]);
    const bool alnum = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || (allowUpper && c >= 'A' && c <= 'Z');
    if (!alnum && (index == 0 || (c != '.' && c != '_' && c != '-'))) return false;
  }
  return true;
}

static inline bool mothershipTestOSUpdateConfigValid(const MothershipTestOSUpdateConfig& config)
{
  constexpr uint32_t maximumMs = 3'600'000;
  if (!config.configured())
    return config.osVersionID.size() == 0 && config.cadenceMs == 0 && config.commandRebootDeadlineMs == 0;
  return mothershipTestOSReleaseTokenValid(config.osID, false) &&
         mothershipTestOSReleaseTokenValid(config.osVersionID, true) &&
         config.cadenceMs <= maximumMs && config.commandRebootDeadlineMs <= maximumMs;
}

template <typename S>
static void serialize(S&& serializer, MothershipTestOSUpdateConfig& config)
{
  serializer.text1b(config.osID, 64);
  serializer.text1b(config.osVersionID, 64);
  serializer.value4b(config.cadenceMs);
  serializer.value4b(config.commandRebootDeadlineMs);
}

class MothershipProdigyClusterTestConfig {
public:

  bool specified = false;
  String workspaceRoot;
  uint32_t machineCount = 0;
  // Included in machineCount but withheld from the initial VDC topology.  This
  // deliberately stays out of the nested config serializer: V6 records carry
  // the nonzero extension in their versioned tail.
  uint32_t spareMachineCount = 0;
  uint32_t machineLogicalCores = 8;
  uint32_t machineMemoryMB = 16'384;
  uint32_t machineStorageMB = 262'144;
  uint32_t storageDeviceCount = 0;
  uint32_t storageDeviceMB = 1'024;
  MothershipClusterTestBootstrapFamily brainBootstrapFamily = MothershipClusterTestBootstrapFamily::ipv4;
  bool enableFakeIpv4Boundary = false;
  // Kept out of this nested codec: V9 owns its versioned tail.
  String fakePublicIngressSourcePreservingIPv4;
  // Mothership registry V11 records the applied routes with their source policy.
  Vector<MothershipTestPublicIngressBinding> fakePublicIngressBindings;
  uint32_t interContainerMTU = 0;
  // Kept out of this nested codec: V14 owns its versioned tail.
  MothershipTestOSUpdateConfig osUpdate;

  uint32_t initialMachineCount() const
  {
    return spareMachineCount <= 1 && machineCount > spareMachineCount ? machineCount - spareMachineCount : 0;
  }
};

template <typename S>
static void serialize(S&& serializer, MothershipProdigyClusterTestConfig& config)
{
  serializer.value1b(config.specified);
  serializer.text1b(config.workspaceRoot, UINT32_MAX);
  serializer.value4b(config.machineCount);
  serializer.value4b(config.machineLogicalCores);
  serializer.value4b(config.machineMemoryMB);
  serializer.value4b(config.machineStorageMB);
  serializer.value4b(config.storageDeviceCount);
  serializer.value4b(config.storageDeviceMB);
  serializer.value1b(config.brainBootstrapFamily);
  serializer.value1b(config.enableFakeIpv4Boundary);
  serializer.value4b(config.interContainerMTU);
}

class MothershipProdigyClusterMachineSchema {
public:

  String schema;
  MachineConfig::MachineKind kind = MachineConfig::MachineKind::vm;
  MachineLifetime lifetime = MachineLifetime::reserved;
  String ipxeScriptURL;
  String vmImageURI;
  String gcpInstanceTemplate;
  String gcpInstanceTemplateSpot;
  String providerMachineType;
  String providerReservationID;
  String region;
  String zone;
  MachineSchemaCpuCapability cpu;
  uint32_t budget = 0;

  bool operator==(const MothershipProdigyClusterMachineSchema& other) const
  {
    return schema.equals(other.schema) && kind == other.kind && lifetime == other.lifetime && ipxeScriptURL.equals(other.ipxeScriptURL) && vmImageURI.equals(other.vmImageURI) && gcpInstanceTemplate.equals(other.gcpInstanceTemplate) && gcpInstanceTemplateSpot.equals(other.gcpInstanceTemplateSpot) && providerMachineType.equals(other.providerMachineType) && providerReservationID.equals(other.providerReservationID) && region.equals(other.region) && zone.equals(other.zone) && cpu == other.cpu && budget == other.budget;
  }

  bool operator!=(const MothershipProdigyClusterMachineSchema& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, MothershipProdigyClusterMachineSchema& schema)
{
  serializer.text1b(schema.schema, UINT32_MAX);
  serializer.value1b(schema.kind);
  serializer.value1b(schema.lifetime);
  serializer.text1b(schema.ipxeScriptURL, UINT32_MAX);
  serializer.text1b(schema.vmImageURI, UINT32_MAX);
  serializer.text1b(schema.gcpInstanceTemplate, UINT32_MAX);
  serializer.text1b(schema.gcpInstanceTemplateSpot, UINT32_MAX);
  serializer.text1b(schema.providerMachineType, UINT32_MAX);
  serializer.text1b(schema.providerReservationID, UINT32_MAX);
  serializer.text1b(schema.region, UINT32_MAX);
  serializer.text1b(schema.zone, UINT32_MAX);
  serializer.object(schema.cpu);
  serializer.value4b(schema.budget);
}

class MothershipProdigyClusterMachine {
public:

  MothershipClusterMachineSource source = MothershipClusterMachineSource::adopted;
  ClusterMachineBacking backing = ClusterMachineBacking::cloud;
  MachineConfig::MachineKind kind = MachineConfig::MachineKind::vm;
  MachineLifetime lifetime = MachineLifetime::reserved;
  bool isBrain = true;

  bool hasCloud = false;
  ClusterMachineCloud cloud;
  ClusterMachineSSH ssh;
  ClusterMachineAddresses addresses;
  ClusterMachineOwnership ownership;
  // A nonzero value re-adopts the retained local Prodigy identity instead of
  // allocating a new bootstrap UUID.
  uint128_t uuid = 0;
  // Zero preserves the legacy runtime default rack. Nonzero values identify an
  // adopted machine's physical failure domain when first added to a topology.
  uint32_t rackUUID = 0;

  bool cloudPresent(void) const
  {
    return hasCloud || cloud.schema.size() > 0 || cloud.providerMachineType.size() > 0 || cloud.cloudID.size() > 0;
  }
};

template <typename S>
static void serialize(S&& serializer, MothershipProdigyClusterMachine& machine)
{
  serializer.value1b(machine.source);
  serializer.value1b(machine.backing);
  serializer.value1b(machine.kind);
  serializer.value1b(machine.lifetime);
  serializer.value1b(machine.isBrain);
  bool hasCloud = machine.cloudPresent();
  serializer.value1b(hasCloud);
  machine.hasCloud = hasCloud;
  if (hasCloud)
  {
    serializer.object(machine.cloud);
  }
  else
  {
    machine.cloud = {};
  }
  serializer.object(machine.ssh);
  serializer.object(machine.addresses);
  serializer.object(machine.ownership);
}

enum class MothershipInternalTransportProfile : uint8_t {
  tls = 0,
  aegisX25519V1 = 1,
};

static inline bool parseMothershipInternalTransportProfile(
    const String& value, MothershipInternalTransportProfile& profile)
{
  if (value == "tls"_ctv) { profile = MothershipInternalTransportProfile::tls; return true; }
  if (value == "aegis-x25519-v1"_ctv) { profile = MothershipInternalTransportProfile::aegisX25519V1; return true; }
  return false;
}

// Mothership's pinned half of a cluster's management endpoint (see
// prodigy/mothership.management.h). Generated at createCluster; the cluster
// half travels to the Brain with MothershipTopic::configureManagementEndpoint.
// Persisted only by the versioned registry wrapper (V15), outside the base
// cluster codec. All-zero means no endpoint; a partial endpoint is invalid.
struct MothershipManagementEndpoint {
  std::array<uint8_t, 16> address = {};
  uint16_t port = 0;
  std::array<uint8_t, 32> mothershipStaticPrivateKey = {};
  std::array<uint8_t, 32> clusterStaticPublicKey = {};
  std::array<uint8_t, 32> psk = {};
  // The cluster's static private key, held only from pinning until the
  // cluster's Brain acknowledges configureManagementEndpoint, then wiped.
  std::array<uint8_t, 32> pendingClusterStaticPrivateKey = {};

  static bool nonZero(const uint8_t *bytes, uint32_t size)
  {
    uint8_t bits = 0;
    for (uint32_t i = 0; i < size; ++i) bits |= bytes[i];
    return bits != 0;
  }

  bool empty(void) const
  {
    return port == 0 && !nonZero(address.data(), 16) && !nonZero(mothershipStaticPrivateKey.data(), 32) &&
           !nonZero(clusterStaticPublicKey.data(), 32) && !nonZero(psk.data(), 32) &&
           !nonZero(pendingClusterStaticPrivateKey.data(), 32);
  }

  bool clusterHalfPending(void) const { return nonZero(pendingClusterStaticPrivateKey.data(), 32); }

  bool configured(void) const
  {
    return port != 0 && nonZero(address.data(), 16) && nonZero(mothershipStaticPrivateKey.data(), 32) &&
           nonZero(clusterStaticPublicKey.data(), 32) && nonZero(psk.data(), 32);
  }

  void clear(void)
  {
    address.fill(0);
    port = 0;
    OPENSSL_cleanse(mothershipStaticPrivateKey.data(), mothershipStaticPrivateKey.size());
    clusterStaticPublicKey.fill(0);
    OPENSSL_cleanse(psk.data(), psk.size());
    OPENSSL_cleanse(pendingClusterStaticPrivateKey.data(), pendingClusterStaticPrivateKey.size());
  }

  bool operator==(const MothershipManagementEndpoint& other) const
  {
    return address == other.address && port == other.port &&
           CRYPTO_memcmp(mothershipStaticPrivateKey.data(), other.mothershipStaticPrivateKey.data(), 32) == 0 &&
           clusterStaticPublicKey == other.clusterStaticPublicKey &&
           CRYPTO_memcmp(psk.data(), other.psk.data(), 32) == 0 &&
           CRYPTO_memcmp(pendingClusterStaticPrivateKey.data(), other.pendingClusterStaticPrivateKey.data(), 32) == 0;
  }
};

template <typename S>
static void serialize(S&& serializer, MothershipManagementEndpoint& endpoint)
{
  for (uint8_t& byte : endpoint.address) serializer.value1b(byte);
  serializer.value2b(endpoint.port);
  for (uint8_t& byte : endpoint.mothershipStaticPrivateKey) serializer.value1b(byte);
  for (uint8_t& byte : endpoint.clusterStaticPublicKey) serializer.value1b(byte);
  for (uint8_t& byte : endpoint.psk) serializer.value1b(byte);
  for (uint8_t& byte : endpoint.pendingClusterStaticPrivateKey) serializer.value1b(byte);
  using Serializer = std::remove_cv_t<std::remove_reference_t<S>>;
  if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
    if constexpr (requires { serializer.adapter().error(bitsery::ReaderError::InvalidData); })
      if (!endpoint.empty() && !endpoint.configured())
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
}

// A stored endpoint is empty, or complete with a global unicast address and
// a pending cluster key (if any) that matches the pinned cluster public key.
static inline bool mothershipManagementEndpointValid(const MothershipManagementEndpoint& endpoint)
{
  if (endpoint.empty()) return true;
  if (!endpoint.configured() || (endpoint.address[0] & 0xE0) != 0x20) return false;
  if (!endpoint.clusterHalfPending()) return true;
  std::array<uint8_t, 32> derived = {};
  return prodigyManagementPublicFromPrivate(endpoint.pendingClusterStaticPrivateKey.data(), derived.data()) &&
         derived == endpoint.clusterStaticPublicKey;
}

// Pin a requested endpoint (address and port already set): generate
// Mothership's static key, the cluster's static key and the PSK.
static inline bool mothershipPinManagementEndpoint(MothershipManagementEndpoint& endpoint, String *failure = nullptr)
{
  const std::array<uint8_t, 16> address = endpoint.address;
  const uint16_t port = endpoint.port;
  endpoint.clear();
  endpoint.address = address;
  endpoint.port = port;
  ProdigyManagementStaticKey mothership = {}, cluster = {};
  const bool ok = port != 0 && (address[0] & 0xE0) == 0x20 &&
                  prodigyManagementGenerateStaticKey(mothership) && prodigyManagementGenerateStaticKey(cluster) &&
                  prodigyManagementGeneratePSK(endpoint.psk);
  if (ok)
  {
    endpoint.mothershipStaticPrivateKey = mothership.privateKey;
    endpoint.clusterStaticPublicKey = cluster.publicKey;
    endpoint.pendingClusterStaticPrivateKey = cluster.privateKey;
  }
  mothership.clear();
  cluster.clear();
  if (!ok || !mothershipManagementEndpointValid(endpoint))
  {
    endpoint.clear();
    if (failure) failure->assign("managementEndpoint requires a global unicast IPv6 address and a nonzero port, and key generation must succeed"_ctv);
    return false;
  }
  return true;
}

// The cluster half sent with MothershipTopic::configureManagementEndpoint.
static inline bool mothershipManagementEndpointClusterHalf(const MothershipManagementEndpoint& endpoint,
                                                           MothershipManagementEndpointConfig& config)
{
  config.clear();
  if (!endpoint.configured() || !endpoint.clusterHalfPending()) return false;
  config.address = endpoint.address;
  config.port = endpoint.port;
  config.clusterStaticPrivateKey = endpoint.pendingClusterStaticPrivateKey;
  if (!prodigyManagementPublicFromPrivate(endpoint.mothershipStaticPrivateKey.data(), config.mothershipStaticPublicKey.data()))
  {
    config.clear();
    return false;
  }
  config.psk = endpoint.psk;
  return config.configured();
}

// Mothership's binding for the handshake.
static inline bool mothershipManagementEndpointBinding(const MothershipManagementEndpoint& endpoint, uint128_t clusterUUID,
                                                       ProdigyManagementBinding& binding)
{
  binding.clear();
  if (!endpoint.configured() || clusterUUID == 0) return false;
  binding.clusterUUID = clusterUUID;
  binding.localPrivateKey = endpoint.mothershipStaticPrivateKey;
  binding.peerPublicKey = endpoint.clusterStaticPublicKey;
  binding.psk = endpoint.psk;
  return binding.configured();
}

// Numeric "[v6]:port" text of a configured endpoint (no secrets).
static inline void mothershipManagementEndpointText(const MothershipManagementEndpoint& endpoint, String& text)
{
  char buffer[INET6_ADDRSTRLEN] = {};
  in6_addr address = {};
  std::memcpy(address.s6_addr, endpoint.address.data(), 16);
  if (inet_ntop(AF_INET6, &address, buffer, sizeof(buffer)) == nullptr) buffer[0] = '\0';
  text.snprintf<"[{}]:{itoa}"_ctv>(String(buffer), uint64_t(endpoint.port));
}

// A global unicast IPv6 address (2000::/3) parsed from a literal.
static inline bool mothershipManagementEndpointParseAddress(const String& literal, std::array<uint8_t, 16>& address)
{
  address.fill(0);
  String owned = {};
  owned.assign(literal);
  in6_addr parsed = {};
  if (owned.size() == 0 || inet_pton(AF_INET6, owned.c_str(), &parsed) != 1) return false;
  if ((parsed.s6_addr[0] & 0xE0) != 0x20) return false;
  std::memcpy(address.data(), parsed.s6_addr, 16);
  return true;
}

class MothershipProdigyCluster {
public:

  String name;
  uint128_t clusterUUID = 0;
  MothershipClusterDeploymentMode deploymentMode = MothershipClusterDeploymentMode::local;
  MothershipInternalTransportProfile internalTransportProfile = MothershipInternalTransportProfile::tls;
  bool includeLocalMachine = true;
  MothershipClusterProvider provider = MothershipClusterProvider::unknown;
  MachineCpuArchitecture architecture = MachineCpuArchitecture::unknown;
  String providerScope;
  String providerCredentialName;
  bool propagateProviderCredentialToProdigy = false;
  MothershipClusterProvider dnsProvider = MothershipClusterProvider::unknown;
  String dnsProviderCredentialName;
  ProdigyACMEConfig acme;
  // Name of the Mothership-owned ACME account `acme` was resolved from.  Empty
  // for clusters configured with a legacy inline contact.  Persisted only by
  // the versioned registry wrapper, outside the base cluster codec below.
  String acmeAccountName;
  MothershipProdigyClusterAwsConfig aws;
  MothershipProdigyClusterGcpConfig gcp;
  MothershipProdigyClusterAzureConfig azure;

  Vector<MothershipProdigyClusterControl> controls;
  MothershipConnectivity mothershipConnectivity;
  uint8_t datacenterFragment = 1;
  uint32_t autoscaleIntervalSeconds = 180;

  uint32_t nBrains = 1;
  Vector<MothershipProdigyClusterMachineSchema> machineSchemas;
  Vector<MothershipProdigyClusterMachine> machines;
  ClusterTopology topology;

  String bootstrapSshUser;
  Vault::SSHKeyPackage bootstrapSshKeyPackage;
  Vault::SSHKeyPackage bootstrapSshHostKeyPackage;
  String bootstrapSshPrivateKeyPath;
  String remoteProdigyPath;
  uint16_t sharedCPUOvercommitPermille = 1000;
  ProdigyMachineReservedResources machineReservedResources;
  bool osUpdatesEnabled = false;
  Vector<OperatingSystemUpdatePolicy> osUpdatePolicies;
  uint32_t maxOSDrains = 1;
  uint32_t machineUpdateCadenceMins = 15;
  ProdigyEnvironmentBGPConfig bgp;
  // The provider derives each machine's BGP session after provisioning.  This
  // intent is persisted only by the versioned Mothership registry wrapper; it
  // is deliberately excluded from the base cluster/runtime codec below.
  bool providerManagedBGP = false;
  // Mothership-only origin authority; deliberately outside the base cluster
  // codec so BrainConfig and runtime-environment bytes stay unchanged.
  Vector<IPPrefix> bgpAuthorizedOriginPrefixes;
  MothershipProdigyClusterTestConfig test;
  // Registry-wrapper only (V15); never part of the base cluster codec.
  MothershipManagementEndpoint managementEndpoint;

  ProdigyEnvironmentKind desiredEnvironment = ProdigyEnvironmentKind::unknown;
  bool environmentConfigured = false;

  int64_t lastRefreshMs = 0;
  String lastRefreshFailure;
};

// The cluster name a reader decoded before it met the retired tunnel-provider
// connectivity kind; the registry names it in the fail-closed message.
inline thread_local String mothershipClusterRecordDecodingName = {};

static inline void mothershipRetiredTunnelProviderClusterFailure(const String& name, String& failure)
{
  failure.snprintf<"cluster {} uses the removed tunnelProvider Mothership connectivity; "
                   "this Mothership no longer supports it. Remove the cluster and recreate it with ssh connectivity"_ctv>(name);
}

template <typename S>
static void serialize(S&& serializer, MothershipProdigyCluster& cluster)
{
  serializer.text1b(cluster.name, UINT32_MAX);
  mothershipClusterRecordDecodingName.assign(cluster.name);
  serializer.value16b(cluster.clusterUUID);
  serializer.value1b(cluster.deploymentMode);
  serializer.value1b(cluster.includeLocalMachine);
  serializer.value1b(cluster.provider);
  serializer.value1b(cluster.architecture);
  serializer.text1b(cluster.providerScope, UINT32_MAX);
  serializer.text1b(cluster.providerCredentialName, UINT32_MAX);
  serializer.value1b(cluster.propagateProviderCredentialToProdigy);
  serializer.value1b(cluster.dnsProvider);
  serializer.text1b(cluster.dnsProviderCredentialName, UINT32_MAX);
  serializer.object(cluster.acme);
  serializer.object(cluster.aws);
  serializer.object(cluster.gcp);
  serializer.object(cluster.azure);
  serializer.container(cluster.controls, UINT32_MAX);
  serializer.object(cluster.mothershipConnectivity);
  serializer.value1b(cluster.datacenterFragment);
  serializer.value4b(cluster.autoscaleIntervalSeconds);
  serializer.value4b(cluster.nBrains);
  serializer.container(cluster.machineSchemas, UINT32_MAX);
  serializer.container(cluster.machines, UINT32_MAX);
  serializer.object(cluster.topology);
  serializer.text1b(cluster.bootstrapSshUser, UINT32_MAX);
  serializer.object(cluster.bootstrapSshKeyPackage);
  serializer.object(cluster.bootstrapSshHostKeyPackage);
  serializer.text1b(cluster.bootstrapSshPrivateKeyPath, UINT32_MAX);
  serializer.text1b(cluster.remoteProdigyPath, UINT32_MAX);
  serializer.value2b(cluster.sharedCPUOvercommitPermille);
  serializer.object(cluster.machineReservedResources);
  serializer.value1b(cluster.osUpdatesEnabled);
  serializer.container(cluster.osUpdatePolicies, UINT32_MAX);
  serializer.value4b(cluster.maxOSDrains);
  serializer.value4b(cluster.machineUpdateCadenceMins);
  serializer.object(cluster.bgp);
  serializer.object(cluster.test);
  serializer.value1b(cluster.desiredEnvironment);
  serializer.value1b(cluster.environmentConfigured);
  serializer.value8b(cluster.lastRefreshMs);
  serializer.text1b(cluster.lastRefreshFailure, UINT32_MAX);
}

static inline const char *mothershipClusterDeploymentModeName(MothershipClusterDeploymentMode mode)
{
  switch (mode)
  {
    case MothershipClusterDeploymentMode::local:
      {
        return "local";
      }
    case MothershipClusterDeploymentMode::remote:
      {
        return "remote";
      }
    case MothershipClusterDeploymentMode::test:
      {
        return "test";
      }
  }

  return "unknown";
}

static inline bool mothershipClusterIncludesLocalMachine(const MothershipProdigyCluster& cluster)
{
  return cluster.deploymentMode == MothershipClusterDeploymentMode::local && cluster.includeLocalMachine;
}

static inline MothershipProdigyClusterMachineSchema *mothershipFindClusterMachineSchema(Vector<MothershipProdigyClusterMachineSchema>& machineSchemas, const String& schema)
{
  for (MothershipProdigyClusterMachineSchema& candidate : machineSchemas)
  {
    if (candidate.schema.equals(schema))
    {
      return &candidate;
    }
  }

  return nullptr;
}

static inline bool mothershipEqualClusterMachineSchemas(
    const Vector<MothershipProdigyClusterMachineSchema>& lhs,
    const Vector<MothershipProdigyClusterMachineSchema>& rhs)
{
  if (lhs.size() != rhs.size())
  {
    return false;
  }

  for (uint32_t index = 0; index < lhs.size(); ++index)
  {
    if (lhs[index] != rhs[index])
    {
      return false;
    }
  }

  return true;
}

static inline const MothershipProdigyClusterMachineSchema *mothershipFindClusterMachineSchema(const Vector<MothershipProdigyClusterMachineSchema>& machineSchemas, const String& schema)
{
  for (const MothershipProdigyClusterMachineSchema& candidate : machineSchemas)
  {
    if (candidate.schema.equals(schema))
    {
      return &candidate;
    }
  }

  return nullptr;
}

class MothershipProdigyClusterMachineSchemaPatch {
public:

  String schema;
  bool hasKind = false;
  MachineConfig::MachineKind kind = MachineConfig::MachineKind::vm;
  bool hasLifetime = false;
  MachineLifetime lifetime = MachineLifetime::reserved;
  bool hasIpxeScriptURL = false;
  String ipxeScriptURL;
  bool hasVmImageURI = false;
  String vmImageURI;
  bool hasGcpInstanceTemplate = false;
  String gcpInstanceTemplate;
  bool hasGcpInstanceTemplateSpot = false;
  String gcpInstanceTemplateSpot;
  bool hasProviderMachineType = false;
  String providerMachineType;
  bool hasProviderReservationID = false;
  String providerReservationID;
  bool hasRegion = false;
  String region;
  bool hasZone = false;
  String zone;
  bool hasCpu = false;
  MachineSchemaCpuCapability cpu;
  bool hasBudget = false;
  uint32_t budget = 0;
};

static inline bool mothershipUpsertClusterMachineSchema(
    Vector<MothershipProdigyClusterMachineSchema>& machineSchemas,
    const MothershipProdigyClusterMachineSchemaPatch& patch,
    bool *created = nullptr,
    String *failure = nullptr)
{
  if (created)
  {
    *created = false;
  }
  if (failure)
  {
    failure->clear();
  }

  if (patch.schema.size() == 0)
  {
    if (failure)
    {
      failure->assign("schema required"_ctv);
    }
    return false;
  }

  MothershipProdigyClusterMachineSchema *existing = mothershipFindClusterMachineSchema(machineSchemas, patch.schema);
  if (existing == nullptr)
  {
    machineSchemas.push_back(MothershipProdigyClusterMachineSchema {});
    existing = &machineSchemas.back();
    existing->schema = patch.schema;
    if (created)
    {
      *created = true;
    }
  }

  if (patch.hasKind)
  {
    existing->kind = patch.kind;
  }
  if (patch.hasLifetime)
  {
    existing->lifetime = patch.lifetime;
  }
  if (patch.hasIpxeScriptURL)
  {
    existing->ipxeScriptURL = patch.ipxeScriptURL;
  }
  if (patch.hasVmImageURI)
  {
    existing->vmImageURI = patch.vmImageURI;
  }
  if (patch.hasGcpInstanceTemplate)
  {
    existing->gcpInstanceTemplate = patch.gcpInstanceTemplate;
  }
  if (patch.hasGcpInstanceTemplateSpot)
  {
    existing->gcpInstanceTemplateSpot = patch.gcpInstanceTemplateSpot;
  }
  if (patch.hasProviderMachineType)
  {
    existing->providerMachineType = patch.providerMachineType;
  }
  if (patch.hasProviderReservationID)
  {
    existing->providerReservationID = patch.providerReservationID;
  }
  if (patch.hasRegion)
  {
    existing->region = patch.region;
  }
  if (patch.hasZone)
  {
    existing->zone = patch.zone;
  }
  if (patch.hasCpu)
  {
    existing->cpu = patch.cpu;
  }
  if (patch.hasBudget)
  {
    existing->budget = patch.budget;
  }
  return true;
}

static inline void mothershipBuildMachineConfigFromSchema(const MothershipProdigyClusterMachineSchema& schema, MachineConfig& config)
{
  config = {};
  config.kind = schema.kind;
  config.slug.assign(schema.schema);
  config.ipxeScriptURL.assign(schema.ipxeScriptURL);
  config.vmImageURI.assign(schema.vmImageURI);
  config.gcpInstanceTemplate.assign(schema.gcpInstanceTemplate);
  config.gcpInstanceTemplateSpot.assign(schema.gcpInstanceTemplateSpot);
  config.providerMachineType.assign(schema.providerMachineType);
  config.cpu = schema.cpu;
}

static inline bool mothershipDeltaClusterMachineBudget(
    Vector<MothershipProdigyClusterMachineSchema>& machineSchemas,
    const String& schema,
    int64_t delta,
    uint32_t *finalBudget = nullptr,
    String *failure = nullptr)
{
  if (finalBudget)
  {
    *finalBudget = 0;
  }
  if (failure)
  {
    failure->clear();
  }

  MothershipProdigyClusterMachineSchema *existing = mothershipFindClusterMachineSchema(machineSchemas, schema);
  if (existing == nullptr)
  {
    if (failure)
    {
      failure->snprintf<"machine schema '{}' not found"_ctv>(schema);
    }
    return false;
  }

  int64_t nextBudget = int64_t(existing->budget) + delta;
  if (nextBudget < 0)
  {
    nextBudget = 0;
  }
  else if (nextBudget > INT32_MAX)
  {
    nextBudget = INT32_MAX;
  }

  existing->budget = uint32_t(nextBudget);
  if (finalBudget)
  {
    *finalBudget = existing->budget;
  }
  return true;
}

static inline bool mothershipDeleteClusterMachineSchema(
    Vector<MothershipProdigyClusterMachineSchema>& machineSchemas,
    const String& schema,
    bool *removed = nullptr,
    String *failure = nullptr)
{
  if (removed)
  {
    *removed = false;
  }
  if (failure)
  {
    failure->clear();
  }

  if (schema.size() == 0)
  {
    if (failure)
    {
      failure->assign("schema required"_ctv);
    }
    return false;
  }

  for (auto it = machineSchemas.begin(); it != machineSchemas.end(); ++it)
  {
    if (it->schema.equals(schema))
    {
      machineSchemas.erase(it);
      if (removed)
      {
        *removed = true;
      }
      return true;
    }
  }

  if (failure)
  {
    failure->snprintf<"machine schema '{}' not found"_ctv>(schema);
  }
  return false;
}

static inline bool mothershipClusterProviderSupportsManagedBGP(MothershipClusterProvider provider)
{
  return provider == MothershipClusterProvider::vultr;
}

// A managed provider must derive per-machine BGP peers after provisioning:
// the source address and router ID are different on every machine, while the
// session password comes from the provider credential at runtime.  The
// versioned providerManagedBGP bit carries that explicit operator intent; a
// static BGP object is mutually exclusive with it.
static inline bool mothershipClusterUsesProviderManagedBGP(
    const MothershipProdigyCluster& cluster)
{
  return cluster.providerManagedBGP &&
      cluster.bgp.configured() == false &&
      cluster.deploymentMode == MothershipClusterDeploymentMode::remote &&
      mothershipClusterProviderSupportsManagedBGP(cluster.provider) &&
      (cluster.desiredEnvironment == ProdigyEnvironmentKind::unknown ||
       cluster.desiredEnvironment == ProdigyEnvironmentKind::vultr) &&
      cluster.providerCredentialName.size() > 0 &&
      cluster.propagateProviderCredentialToProdigy;
}

static inline bool mothershipClusterBGPEnabled(const MothershipProdigyCluster& cluster)
{
  if (cluster.providerManagedBGP)
  {
    return mothershipClusterUsesProviderManagedBGP(cluster);
  }
  return cluster.bgp.config.enabled;
}

static inline bool mothershipClusterAuthorizesBGPOriginPrefix(
    const MothershipProdigyCluster& cluster, const IPPrefix& requested)
{
  if (mothershipClusterBGPEnabled(cluster) == false ||
      !requested.equals(requested.canonicalized()))
  {
    return false;
  }
  for (const IPPrefix& authorized : cluster.bgpAuthorizedOriginPrefixes)
  {
    if (authorized.equals(requested))
    {
      return true;
    }
  }
  return false;
}

static inline bool mothershipClusterProviderIsIaaS(MothershipClusterProvider provider)
{
  return provider == MothershipClusterProvider::gcp || provider == MothershipClusterProvider::aws || provider == MothershipClusterProvider::azure || provider == MothershipClusterProvider::vultr;
}

static inline bool mothershipClusterProviderIsDNS(MothershipClusterProvider provider)
{
  return provider == MothershipClusterProvider::cloudflare || provider == MothershipClusterProvider::route53 || provider == MothershipClusterProvider::gcpCloudDNS || provider == MothershipClusterProvider::azureDNS || provider == MothershipClusterProvider::vultrDNS;
}

static inline const char *mothershipClusterProviderName(MothershipClusterProvider provider)
{
  switch (provider)
  {
    case MothershipClusterProvider::unknown:
      {
        return "unknown";
      }
    case MothershipClusterProvider::gcp:
      {
        return "gcp";
      }
    case MothershipClusterProvider::aws:
      {
        return "aws";
      }
    case MothershipClusterProvider::azure:
      {
        return "azure";
      }
    case MothershipClusterProvider::vultr:
      {
        return "vultr";
      }
    case MothershipClusterProvider::cloudflare:
      {
        return "cloudflare";
      }
    case MothershipClusterProvider::route53:
      {
        return "route53";
      }
    case MothershipClusterProvider::gcpCloudDNS:
      {
        return "gcp-cloud-dns";
      }
    case MothershipClusterProvider::azureDNS:
      {
        return "azure-dns";
      }
    case MothershipClusterProvider::vultrDNS:
      {
        return "vultr-dns";
      }
  }

  return "unknown";
}

static inline bool parseMothershipClusterProvider(const String& value, MothershipClusterProvider& provider)
{
  if (value.equal("gcp"_ctv))
  {
    provider = MothershipClusterProvider::gcp;
    return true;
  }

  if (value.equal("aws"_ctv))
  {
    provider = MothershipClusterProvider::aws;
    return true;
  }

  if (value.equal("azure"_ctv))
  {
    provider = MothershipClusterProvider::azure;
    return true;
  }

  if (value.equal("vultr"_ctv))
  {
    provider = MothershipClusterProvider::vultr;
    return true;
  }

  if (value.equal("cloudflare"_ctv))
  {
    provider = MothershipClusterProvider::cloudflare;
    return true;
  }

  if (value.equal("route53"_ctv) || value.equal("aws-route53"_ctv))
  {
    provider = MothershipClusterProvider::route53;
    return true;
  }

  if (value.equal("gcp-cloud-dns"_ctv) || value.equal("google-cloud-dns"_ctv))
  {
    provider = MothershipClusterProvider::gcpCloudDNS;
    return true;
  }

  if (value.equal("azure-dns"_ctv))
  {
    provider = MothershipClusterProvider::azureDNS;
    return true;
  }

  if (value.equal("vultr-dns"_ctv))
  {
    provider = MothershipClusterProvider::vultrDNS;
    return true;
  }

  if (value.equal("unknown"_ctv))
  {
    provider = MothershipClusterProvider::unknown;
    return true;
  }

  return false;
}

static inline const char *mothershipClusterControlKindName(MothershipClusterControlKind kind)
{
  switch (kind)
  {
    case MothershipClusterControlKind::unixSocket:
      {
        return "unixSocket";
      }
  }

  return "unknown";
}

static inline const char *mothershipConnectivityKindName(MothershipConnectivityKind kind)
{
  switch (kind)
  {
    case MothershipConnectivityKind::ssh:
      {
        return "ssh";
      }
    case MothershipConnectivityKind::reserved1:
      break;
  }

  return "unknown";
}

static inline const char *mothershipClusterMachineSourceName(MothershipClusterMachineSource source)
{
  switch (source)
  {
    case MothershipClusterMachineSource::adopted:
      {
        return "adopted";
      }
    case MothershipClusterMachineSource::created:
      {
        return "created";
      }
  }

  return "unknown";
}

static inline const char *mothershipClusterTestBootstrapFamilyName(MothershipClusterTestBootstrapFamily family)
{
  switch (family)
  {
    case MothershipClusterTestBootstrapFamily::ipv4:
      {
        return "ipv4";
      }
    case MothershipClusterTestBootstrapFamily::private6:
      {
        return "private6";
      }
    case MothershipClusterTestBootstrapFamily::public6:
      {
        return "public6";
      }
    case MothershipClusterTestBootstrapFamily::multihome6:
      {
        return "multihome6";
      }
  }

  return "unknown";
}

static inline const char *machineKindName(MachineConfig::MachineKind kind)
{
  switch (kind)
  {
    case MachineConfig::MachineKind::bareMetal:
      {
        return "bareMetal";
      }
    case MachineConfig::MachineKind::vm:
      {
        return "vm";
      }
  }

  return "unknown";
}

static inline const char *defaultMothershipClusterSSHUser(void)
{
  return "root";
}

static inline const char *defaultMothershipRemoteProdigyPath(void)
{
  return "/root/prodigy";
}

// Paths that become shell deletion targets must already be lexically
// canonical.  Never normalize them: validating one spelling and deleting
// another after it is joined with a suffix is exactly the failure mode.
static inline bool mothershipCanonicalAbsolutePathValid(const String& path)
{
  if (path.size() < 2 || path.size() > 4095 || path[0] != '/' || path[path.size() - 1] == '/')
  {
    return false;
  }

  uint64_t componentStart = 1;
  for (uint64_t index = 1; index <= path.size(); ++index)
  {
    if (index < path.size())
    {
      const uint8_t byte = uint8_t(path[index]);
      if (byte < 0x20 || byte == 0x7f)
      {
        return false;
      }
      if (byte != '/')
      {
        continue;
      }
    }

    const uint64_t size = index - componentStart;
    if (size == 0 ||
        (size == 1 && path[componentStart] == '.') ||
        (size == 2 && path[componentStart] == '.' && path[componentStart + 1] == '.'))
    {
      return false;
    }
    componentStart = index + 1;
  }
  return true;
}

// Registry strings and environment overrides are configuration, not proof
// that a directory belongs to Prodigy.  A tree that cluster removal deletes
// recursively must be canonical, at least two levels deep, outside kernel and
// system-configuration trees, not a home directory itself, and inside a path
// component named for Prodigy (for example /root/prodigy or /srv/prodigy/x).
static inline bool mothershipProdigyRemovalRootValid(const String& path)
{
  if (mothershipCanonicalAbsolutePathValid(path) == false)
  {
    return false;
  }

  uint32_t components = 0;
  bool prodigyNamed = false;
  String first = {};
  uint64_t componentStart = 1;
  for (uint64_t index = 1; index <= path.size(); ++index)
  {
    if (index < path.size() && path[index] != '/')
    {
      continue;
    }
    const uint64_t size = index - componentStart;
    if (components == 0)
    {
      first.assign(path.data() + componentStart, size);
    }
    for (uint64_t offset = componentStart; offset + 7 <= index; ++offset)
    {
      if (std::memcmp(path.data() + offset, "prodigy", 7) == 0)
      {
        prodigyNamed = true;
        break;
      }
    }
    components += 1;
    componentStart = index + 1;
  }

  if (components < 2 || prodigyNamed == false)
  {
    return false;
  }
  for (const char *protectedRoot : {"proc", "sys", "dev", "boot", "etc"})
  {
    if (first.equal(String(protectedRoot)))
    {
      return false;
    }
  }
  return (components == 2 && first.equal("home"_ctv)) == false;
}
