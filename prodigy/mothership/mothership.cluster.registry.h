#pragma once

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <networking/includes.h>
#include <types/types.containers.h>
#include <databases/embedded/tidesdb.h>
#include <prodigy/mothership/mothership.tidesdb.inline.store.h>
#include <prodigy/iaas/bootstrap.ssh.h>
#include <prodigy/cluster.machine.helpers.h>
#include <prodigy/mothership/mothership.cluster.reconcile.h>
#include <prodigy/mothership/mothership.cluster.test.h>
#include <prodigy/mothership/mothership.cluster.types.h>
#include <prodigy/mothership/mothership.acme.account.types.h>
#include <prodigy/mothership/mothership.upgrade.contract.h>
#include <prodigy/mothership/mothership.virtual.datacenter.h>
#include <prodigy/mothership/mothership.nametag.all.masters.h>
#include <prodigy/mothership/mothership.stateful.reseed.h>
#include <prodigy/mothership/mothership.physical.fault.h>
#include <prodigy/mothership/mothership.nametag.qualification.h>
#include <prodigy/retained.container.recovery.h>

// Provider BGP is a public-origin plane.  ULA prefixes are private and must
// never be persisted or admitted as provider origins.
static inline bool mothershipProviderBGPOriginPrefixAllowed(const IPPrefix& prefix)
{
  return prefix.network.is6 == false || (prefix.network.v6[0] & 0xfeu) != 0xfcu;
}

// The fleet aggregate allocates one /48 from each durable datacenter tag.
// Normal onboarding materializes only that slice in a BGP-enabled site's
// origin policy; provider registration and advertisement remain separate.
class MothershipPublicIPv6FleetPool {
public:
  static constexpr uint32_t version = 1;
  uint32_t protocolVersion = version;
  IPPrefix aggregate = {};
};
template <typename S> static void serialize(S&& s, MothershipPublicIPv6FleetPool& pool)
{ s.value4b(pool.protocolVersion); s.object(pool.aggregate); }

// A delegated origin is distinct from a site's provider-BGP policy. The site
// never originates the prefix itself; its separately enrolled relay advertises
// the exact derived /48 and forwards to the site's authenticated link-local
// router. Keeping this out of the cluster record avoids turning an operator
// input into an on-machine provider grant.
class MothershipDelegatedPublicIPv6Origin {
public:
  static constexpr uint32_t version = 1;
  uint32_t protocolVersion = version;
  uint128_t siteClusterUUID = 0;
  uint8_t leasedDatacenterFragment = 0;
  IPPrefix leasedPrefix = {};
  uint128_t relayMachineUUID = 0;
  IPAddress siteRouterLinkLocalIPv6 = {};
};
template <typename S> static void serialize(S&& s, MothershipDelegatedPublicIPv6Origin& origin)
{
  s.value4b(origin.protocolVersion); s.value16b(origin.siteClusterUUID);
  s.value1b(origin.leasedDatacenterFragment); s.object(origin.leasedPrefix);
  s.value16b(origin.relayMachineUUID); s.object(origin.siteRouterLinkLocalIPv6);
}

static inline bool mothershipLinkLocalIPv6(const IPAddress& address)
{
  return address.is6 && address.v6[0] == 0xfeu && (address.v6[1] & 0xc0u) == 0x80u;
}

static inline bool mothershipPublicIPv6FleetAggregateValid(const IPPrefix& aggregate)
{
  // `mothershipProviderBGPOriginPrefixAllowed` deliberately permits IPv4 and
  // non-ULA policy inputs.  A public IPv6 fleet aggregate is narrower: only
  // canonical GUA /40 may allocate inter-cluster underlay space.
  return aggregate.network.is6 && aggregate.cidr == 40 &&
      (aggregate.network.v6[0] & 0xe0u) == 0x20u &&
      aggregate.equals(aggregate.canonicalized());
}

static inline bool mothershipPublicIPv6DatacenterPrefix(
    const IPPrefix& aggregate, uint8_t datacenterFragment, IPPrefix& prefix)
{
  if (datacenterFragment == 0 || !mothershipPublicIPv6FleetAggregateValid(aggregate)) return false;
  prefix = aggregate;
  prefix.network.v6[5] = datacenterFragment;
  prefix.cidr = 48;
  return prefix.equals(prefix.canonicalized());
}

static inline bool mothershipIPPrefixesOverlap(const IPPrefix& left, const IPPrefix& right)
{
  return left.network.is6 == right.network.is6 &&
      (left.containsAddress(right.network) || right.containsAddress(left.network));
}

// Keep the V2 wire shape explicit instead of attempting to decode it through
// the evolving runtime cluster codec. V2 carried a tunnel-provider payload
// (artifact digest and bytes, dial endpoint, a two-field IPv4 egress policy
// and three client certificate/key texts) after the connectivity kind. The
// tunnel provider is retired: only an ssh record with an empty payload
// decodes; a tunnel-provider record fails closed.
class MothershipProdigyClusterRecordV2Connectivity {
public:
  MothershipConnectivityKind kind = MothershipConnectivityKind::ssh;
};

template <typename S>
static void serialize(S&& serializer, MothershipProdigyClusterRecordV2Connectivity& connectivity)
{
  serializer.value1b(connectivity.kind);
  if constexpr (requires { serializer.adapter().error(bitsery::ReaderError::InvalidData); })
    if (connectivity.kind != MothershipConnectivityKind::ssh)
    {
      prodigyRetiredTunnelProviderConnectivityDecoded =
          connectivity.kind == MothershipConnectivityKind::reserved1;
      serializer.adapter().error(bitsery::ReaderError::InvalidData);
      return;
    }
  bool present = false;
  String text = {};
  serializer.text1b(text, 64);
  present |= !text.empty();
  uint64_t artifactBytes = 0;
  serializer.value8b(artifactBytes);
  present |= artifactBytes != 0;
  text.clear();
  serializer.text1b(text, UINT32_MAX);
  present |= !text.empty();
  uint32_t address4 = 0;
  serializer.value4b(address4);
  present |= address4 != 0;
  uint16_t port = 0;
  serializer.value2b(port);
  present |= port != 0;
  for (uint32_t index = 0; index < 3; ++index)
  {
    text.clear();
    serializer.text1b(text, UINT32_MAX);
    present |= !text.empty();
  }
  if constexpr (requires { serializer.adapter().error(bitsery::ReaderError::InvalidData); })
    if (present) serializer.adapter().error(bitsery::ReaderError::InvalidData);
}

class MothershipProdigyClusterRecordV2 {
public:
  MothershipProdigyCluster cluster;
  MothershipProdigyClusterRecordV2Connectivity connectivity;
};

template <typename S>
static void serialize(S&& serializer, MothershipProdigyClusterRecordV2& record)
{
  MothershipProdigyCluster& cluster = record.cluster;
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
  serializer.object(record.connectivity);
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

class MothershipProdigyClusterRecordV3 {
public:

  MothershipProdigyCluster cluster;
  Vector<uint32_t> adoptedMachineRackUUIDs;
};

class MothershipProdigyClusterRecordV4 {
public:

  MothershipProdigyCluster cluster;
  Vector<uint32_t> adoptedMachineRackUUIDs;
  Vector<uint128_t> adoptedMachineUUIDs;
};

class MothershipProdigyClusterRecordV5 {
public:
  MothershipProdigyCluster cluster;
  Vector<uint32_t> adoptedMachineRackUUIDs;
  Vector<uint128_t> adoptedMachineUUIDs;
  MothershipInternalTransportProfile internalTransportProfile = MothershipInternalTransportProfile::tls;
};

class MothershipProdigyClusterRecordV6 {
public:
  MothershipProdigyCluster cluster;
  Vector<uint32_t> adoptedMachineRackUUIDs;
  Vector<uint128_t> adoptedMachineUUIDs;
  MothershipInternalTransportProfile internalTransportProfile = MothershipInternalTransportProfile::tls;
  uint32_t spareMachineCount = 0;
};

class MothershipProdigyClusterRecordV7 {
public:
  MothershipProdigyCluster cluster;
  Vector<uint32_t> adoptedMachineRackUUIDs;
  Vector<uint128_t> adoptedMachineUUIDs;
  MothershipInternalTransportProfile internalTransportProfile = MothershipInternalTransportProfile::tls;
  uint32_t spareMachineCount = 0;
  Vector<IPPrefix> bgpAuthorizedOriginPrefixes;
};

class MothershipProdigyClusterRecordV8 {
public:
  MothershipProdigyCluster cluster;
  Vector<uint32_t> adoptedMachineRackUUIDs;
  Vector<uint128_t> adoptedMachineUUIDs;
  MothershipInternalTransportProfile internalTransportProfile = MothershipInternalTransportProfile::tls;
  uint32_t spareMachineCount = 0;
  Vector<IPPrefix> bgpAuthorizedOriginPrefixes;
  bool providerManagedBGP = false;
};

class MothershipProdigyClusterRecordV9 {
public:
  MothershipProdigyCluster cluster;
  Vector<uint32_t> adoptedMachineRackUUIDs;
  Vector<uint128_t> adoptedMachineUUIDs;
  MothershipInternalTransportProfile internalTransportProfile = MothershipInternalTransportProfile::tls;
  uint32_t spareMachineCount = 0;
  Vector<IPPrefix> bgpAuthorizedOriginPrefixes;
  bool providerManagedBGP = false;
  String fakePublicIngressSourcePreservingIPv4;
};

// V10 through V12 carried the retired Mothership cross-cluster mode toggle.
// They still decode, but only with the mode disabled; an enabled record fails
// closed.  The raw mode byte and generation exist only to decode those bytes.
class MothershipProdigyClusterRecordV10 {
public:
  MothershipProdigyCluster cluster;
  Vector<uint32_t> adoptedMachineRackUUIDs;
  Vector<uint128_t> adoptedMachineUUIDs;
  MothershipInternalTransportProfile internalTransportProfile = MothershipInternalTransportProfile::tls;
  uint32_t spareMachineCount = 0;
  Vector<IPPrefix> bgpAuthorizedOriginPrefixes;
  bool providerManagedBGP = false;
  String fakePublicIngressSourcePreservingIPv4;
  uint8_t retiredCrossClusterMode = 0;
  uint64_t retiredCrossClusterModeGeneration = 0;
};

template <typename S>
static void serialize(S&& serializer, MothershipProdigyClusterRecordV10& record)
{
  serializer.object(record.cluster);
  serializer.container4b(record.adoptedMachineRackUUIDs, UINT32_MAX);
  serializer.object(record.adoptedMachineUUIDs);
  serializer.value1b(record.internalTransportProfile);
  serializer.value4b(record.spareMachineCount);
  serializer.container(record.bgpAuthorizedOriginPrefixes, 256);
  serializer.value1b(record.providerManagedBGP);
  serializer.text1b(record.fakePublicIngressSourcePreservingIPv4, 31);
  serializer.value1b(record.retiredCrossClusterMode);
  serializer.value8b(record.retiredCrossClusterModeGeneration);
}

// V11 records the Mothership-owned ACME account a cluster's contact was
// resolved from.  V10 and older records decode with no account reference and
// keep their stored inline contact unchanged.
class MothershipProdigyClusterRecordV11 {
public:
  MothershipProdigyCluster cluster;
  Vector<uint32_t> adoptedMachineRackUUIDs;
  Vector<uint128_t> adoptedMachineUUIDs;
  MothershipInternalTransportProfile internalTransportProfile = MothershipInternalTransportProfile::tls;
  uint32_t spareMachineCount = 0;
  Vector<IPPrefix> bgpAuthorizedOriginPrefixes;
  bool providerManagedBGP = false;
  String fakePublicIngressSourcePreservingIPv4;
  uint8_t retiredCrossClusterMode = 0;
  uint64_t retiredCrossClusterModeGeneration = 0;
  String acmeAccountName;
};

template <typename S>
static void serialize(S&& serializer, MothershipProdigyClusterRecordV11& record)
{
  serializer.object(record.cluster);
  serializer.container4b(record.adoptedMachineRackUUIDs, UINT32_MAX);
  serializer.object(record.adoptedMachineUUIDs);
  serializer.value1b(record.internalTransportProfile);
  serializer.value4b(record.spareMachineCount);
  serializer.container(record.bgpAuthorizedOriginPrefixes, 256);
  serializer.value1b(record.providerManagedBGP);
  serializer.text1b(record.fakePublicIngressSourcePreservingIPv4, 31);
  serializer.value1b(record.retiredCrossClusterMode);
  serializer.value8b(record.retiredCrossClusterModeGeneration);
  serializer.text1b(record.acmeAccountName, 64);
}

// V12 added explicit test-cluster public ingress bindings to the V11 record.
struct MothershipProdigyClusterRecordV12 {
  MothershipProdigyClusterRecordV11 prior;
  Vector<MothershipTestPublicIngressBinding> publicIngressBindings;
};

template <typename S>
static void serialize(S&& serializer, MothershipProdigyClusterRecordV12& record)
{
  serializer.object(record.prior);
  serializer.container(record.publicIngressBindings, 2);
}

// V13 is V12 without the retired cross-cluster mode byte and generation.  It
// always carries the (possibly empty) public ingress bindings vector.  Every
// write emits V13.
class MothershipProdigyClusterRecordV13 {
public:
  MothershipProdigyCluster cluster;
  Vector<uint32_t> adoptedMachineRackUUIDs;
  Vector<uint128_t> adoptedMachineUUIDs;
  MothershipInternalTransportProfile internalTransportProfile = MothershipInternalTransportProfile::tls;
  uint32_t spareMachineCount = 0;
  Vector<IPPrefix> bgpAuthorizedOriginPrefixes;
  bool providerManagedBGP = false;
  String fakePublicIngressSourcePreservingIPv4;
  String acmeAccountName;
  Vector<MothershipTestPublicIngressBinding> publicIngressBindings;
};

template <typename S>
static void serialize(S&& serializer, MothershipProdigyClusterRecordV13& record)
{
  serializer.object(record.cluster);
  serializer.container4b(record.adoptedMachineRackUUIDs, UINT32_MAX);
  serializer.object(record.adoptedMachineUUIDs);
  serializer.value1b(record.internalTransportProfile);
  serializer.value4b(record.spareMachineCount);
  serializer.container(record.bgpAuthorizedOriginPrefixes, 256);
  serializer.value1b(record.providerManagedBGP);
  serializer.text1b(record.fakePublicIngressSourcePreservingIPv4, 31);
  serializer.text1b(record.acmeAccountName, 64);
  serializer.container(record.publicIngressBindings, 2);
}

// V14 is V13 plus the test cluster's fake-machine OS update configuration.
// Every write emits V14; V13 and older records decode with it unconfigured.
struct MothershipProdigyClusterRecordV14 {
  MothershipProdigyClusterRecordV13 prior;
  MothershipTestOSUpdateConfig osUpdate;
};

template <typename S>
static void serialize(S&& serializer, MothershipProdigyClusterRecordV14& record)
{
  serializer.object(record.prior);
  serializer.object(record.osUpdate);
}

// V15 is V14 plus Mothership's pinned management endpoint. Every write emits
// V15; V14 and older records decode with no endpoint. A partial endpoint
// fails to decode.
struct MothershipProdigyClusterRecordV15 {
  MothershipProdigyClusterRecordV14 prior;
  MothershipManagementEndpoint managementEndpoint;
};

template <typename S>
static void serialize(S&& serializer, MothershipProdigyClusterRecordV15& record)
{
  serializer.object(record.prior);
  serializer.object(record.managementEndpoint);
}

template <typename S>
static void serialize(S&& serializer, MothershipProdigyClusterRecordV9& record)
{
  serializer.object(record.cluster);
  serializer.container4b(record.adoptedMachineRackUUIDs, UINT32_MAX);
  serializer.object(record.adoptedMachineUUIDs);
  serializer.value1b(record.internalTransportProfile);
  serializer.value4b(record.spareMachineCount);
  serializer.container(record.bgpAuthorizedOriginPrefixes, 256);
  serializer.value1b(record.providerManagedBGP);
  serializer.text1b(record.fakePublicIngressSourcePreservingIPv4, 31);
}

template <typename S>
static void serialize(S&& serializer, MothershipProdigyClusterRecordV8& record)
{
  serializer.object(record.cluster);
  serializer.container4b(record.adoptedMachineRackUUIDs, UINT32_MAX);
  serializer.object(record.adoptedMachineUUIDs);
  serializer.value1b(record.internalTransportProfile);
  serializer.value4b(record.spareMachineCount);
  serializer.container(record.bgpAuthorizedOriginPrefixes, 256);
  serializer.value1b(record.providerManagedBGP);
}

template <typename S>
static void serialize(S&& serializer, MothershipProdigyClusterRecordV7& record)
{
  serializer.object(record.cluster);
  serializer.container4b(record.adoptedMachineRackUUIDs, UINT32_MAX);
  serializer.object(record.adoptedMachineUUIDs);
  serializer.value1b(record.internalTransportProfile);
  serializer.value4b(record.spareMachineCount);
  serializer.container(record.bgpAuthorizedOriginPrefixes, 256);
}

template <typename S>
static void serialize(S&& serializer, MothershipProdigyClusterRecordV6& record)
{
  serializer.object(record.cluster);
  serializer.container4b(record.adoptedMachineRackUUIDs, UINT32_MAX);
  serializer.object(record.adoptedMachineUUIDs);
  serializer.value1b(record.internalTransportProfile);
  serializer.value4b(record.spareMachineCount);
}

template <typename S>
static void serialize(S&& serializer, MothershipProdigyClusterRecordV5& record)
{
  serializer.object(record.cluster);
  serializer.container4b(record.adoptedMachineRackUUIDs, UINT32_MAX);
  serializer.object(record.adoptedMachineUUIDs);
  serializer.value1b(record.internalTransportProfile);
}

template <typename S>
static void serialize(S&& serializer, MothershipProdigyClusterRecordV4& record)
{
  serializer.object(record.cluster);
  serializer.container4b(record.adoptedMachineRackUUIDs, UINT32_MAX);
  serializer.object(record.adoptedMachineUUIDs);
}

template <typename S>
static void serialize(S&& serializer, MothershipProdigyClusterRecordV3& record)
{
  serializer.object(record.cluster);
  serializer.container4b(record.adoptedMachineRackUUIDs, UINT32_MAX);
}

class MothershipUpgradeRejectedObservation {
public:
  uint64_t receiptVersion = 0;
  String reportSHA256 = {};
  String plannerInputSHA256 = {};
  String firstStopGate = {};
};

template <typename S>
static void serialize(S&& serializer, MothershipUpgradeRejectedObservation& observation)
{
  serializer.value8b(observation.receiptVersion);
  serializer.text1b(observation.reportSHA256, UINT32_MAX);
  serializer.text1b(observation.plannerInputSHA256, UINT32_MAX);
  serializer.text1b(observation.firstStopGate, UINT32_MAX);
}

// Version three adds a semantic, generation-fenced observation binding.  The
// report receipt itself changes on each request, so it remains audit data rather
// than the authorization identity consumed by updateProdigy.
class MothershipUpgradeAdmissionRecord {
public:
  uint32_t version = 4;
  uint128_t clusterUUID = 0;
  uint128_t operationID = 0;
  // These approved identities never change for a cluster/operation key.
  String sourceBundleSHA256 = {};
  String sourceContractSHA256 = {};
  String sourceReleaseID = {};
  String sourceProdigySHA256 = {};
  String sourceMothershipSHA256 = {};
  String targetBundleSHA256 = {};
  String targetContractSHA256 = {};
  // Semantic binding is stable across a fresh report only while authority and
  // all authenticated peer observations remain equivalent.
  uint64_t authorityGeneration = 0;
  uint128_t masterUUID = 0;
  int64_t masterBootNs = 0;
  String semanticObservationSHA256 = {};
  uint8_t approvedPath = 0;
  // Observation receipt data is deliberately separate from the immutable
  // request identity, so a fresh retry can replace a rejected observation.
  uint64_t observationReceiptVersion = 0;
  String observationReportSHA256 = {};
  String plannerInputSHA256 = {};
  // Version 4 binds the exact retained source/target runtime BPF inventories
  // before warm dispatch may re-adopt live TCX programs.
  bool runtimeBPFInventoryIdentical = false;
  // A v5 admission binds the one object the installed receiver can replace.
  ProdigyRuntimeBPFDelta runtimeBPFDelta = {};

  bool primaryBalancerHandoff() const
  {
    return version == 5 && !runtimeBPFInventoryIdentical &&
        runtimeBPFDelta.kind == ProdigyRuntimeBPFDeltaClass::primaryBalancer &&
        prodigyIsSHA256HexDigest(runtimeBPFDelta.sourceSHA256) &&
        prodigyIsSHA256HexDigest(runtimeBPFDelta.targetSHA256) &&
        runtimeBPFDelta.sourceSHA256 != runtimeBPFDelta.targetSHA256;
  }
  bool eligible = false;
  String firstStopGate = {};
  Vector<MothershipUpgradeRejectedObservation> rejectedObservations = {};
};

// A release receipt is deliberately cluster-scoped: a controller-global
// bundle is not an authority for any one cluster.
class MothershipClusterApprovedBundleReceipt {
public:
  uint32_t version = 1;
  uint128_t clusterUUID = 0;
  String bundleSHA256 = {};
  uint64_t bundleBytes = 0;
};
template <typename S>
static void serialize(S&& s, MothershipClusterApprovedBundleReceipt& v)
{ s.value4b(v.version); s.value16b(v.clusterUUID); s.text1b(v.bundleSHA256, 64); s.value8b(v.bundleBytes); }

// The unready-VM repair uses the cluster report to prove which registered peer
// needs its sealed reboot and the admission report to bind current authority,
// artifact, topology, inventory, and capacity.  The reboot necessarily
// advances that peer's transport generation, so the completed report is checked
// against those immutable fields instead of the pre-reboot semantic digest.  A
// normal fresh admission is still required before any deployment can consume
// the completed report.
static inline bool mothershipLocalVMUnreadyUpgradeReportValid(
    const MothershipUpgradeAdmissionReport& report,
    const MothershipUpgradeAdmissionRecord& admission,
    const MothershipProdigyCluster& cluster, uint128_t machineUUID,
    bool completed, uint64_t minimumReceiptVersion, String *failure = nullptr)
{
  auto fail = [&](const char *message) {
    if (failure != nullptr) failure->assign(message);
    return false;
  };
  auto failPeer = [&](const char *field, uint128_t peerUUID) {
    if (failure != nullptr)
    {
      String fieldName(field), peer = {};
      peer.assignItoh(peerUUID);
      failure->snprintf<"unready local VM recovery peer proof field={} peer={}"_ctv>(fieldName, peer);
    }
    return false;
  };
  auto failAuthority = [&](const char *field) {
    if (failure != nullptr)
    {
      String fieldName(field);
      failure->snprintf<"unready local VM recovery authority proof field={}"_ctv>(fieldName);
    }
    return false;
  };
  String operationID = {};
  operationID.assignItoh(admission.operationID);
  if (report.version != 4) return failAuthority("version");
  if (report.clusterUUID != cluster.clusterUUID) return failAuthority("cluster");
  if (report.operationID != operationID) return failAuthority("operation");
  if (report.targetBundleSHA256 != admission.targetBundleSHA256) return failAuthority("target-bundle");
  if (report.targetContractSHA256 != admission.targetContractSHA256) return failAuthority("target-contract");
  if (report.authorityGeneration != admission.authorityGeneration) return failAuthority("generation");
  if (report.masterUUID != admission.masterUUID) return failAuthority("master-uuid");
  if (report.masterBootNs != admission.masterBootNs) return failAuthority("master-boot");
  if (!report.master) return failAuthority("master-role");
  if (!report.authorityQuorumHealthy) return failAuthority("quorum");
  if (!report.authorityAcknowledged) return failAuthority("authority-acknowledgement");
  if (!report.recoveryWitnessAcknowledged) return failAuthority("recovery-witness");
  if (!report.currentUpdaterSupportsSerialFollowers) return failAuthority("serial-followers");
  if (!report.commissionedPeerTransportVerified) return failAuthority("peer-transport");
  if (report.masterApprovedBundleSHA256 != admission.sourceBundleSHA256)
    return failAuthority("approved-source-bundle");
  if (!report.stagingCapacityResponsesComplete) return failAuthority("staging-responses");
  if (!report.stagingCapacityComplete) return failAuthority("staging-capacity");
  if (report.commissionedBrainCount != 3) return failAuthority("brain-count");
  if (report.peers.size() != 3) return failAuthority("peer-count");
  if (report.observationComplete != completed) return failAuthority("observation-complete");
  if (completed)
  {
    if (report.observationReceiptVersion <= minimumReceiptVersion)
      return failAuthority("receipt-version");
    if (report.healthyCommissionedBrainCount != 3) return failAuthority("healthy-count");
    if (!report.fleetInventoriesFresh) return failAuthority("fleet-inventories");
    if (!report.fleetBundleDigestsFresh) return failAuthority("fleet-bundle-digests");
  }
  else if (report.healthyCommissionedBrainCount != 2)
    return failAuthority("healthy-count");
  uint32_t targetMatches = 0;
  for (uint32_t index = 0; index < report.peers.size(); ++index)
  {
    const auto& peer = report.peers[index];
    const bool masterSelf = peer.machineUUID == report.masterUUID;
    const char *invalidField = nullptr;
    if (peer.brainUUID != peer.machineUUID) invalidField = "brain-machine";
    else if (peer.authorityGeneration != admission.authorityGeneration) invalidField = "authority-generation";
    else if (masterSelf &&
             (peer.masterUUID != 0 || peer.masterBootNs != 0 || peer.requesterTransportGeneration != 0))
      invalidField = "master-self-echo";
    else if (!masterSelf &&
             (peer.masterUUID != admission.masterUUID || peer.masterBootNs != admission.masterBootNs))
      invalidField = "follower-master-echo";
    else if (!peer.codeSupportsSerialFollowers) invalidField = "serial-followers";
    else if (!peer.localInstalledBundleVerified) invalidField = "installed-bundle-attestation";
    else if (!peer.authorityAcknowledged) invalidField = "authority-acknowledgement";
    else if (!peer.recoveryWitnessAcknowledged) invalidField = "recovery-witness";
    else if (peer.operationID != report.operationID) invalidField = "operation";
    else if (peer.targetBundleSHA256 != report.targetBundleSHA256) invalidField = "target-bundle";
    else if (peer.targetContractSHA256 != report.targetContractSHA256) invalidField = "target-contract";
    else if (peer.requiredStagingBytes != report.requiredStagingBytes) invalidField = "staging-bytes";
    else if (!peer.stagingCapacityProbeComplete) invalidField = "staging-probe";
    else if (!peer.stagingCapacityVerified) invalidField = "staging-capacity";
    else if (peer.installedBundleSHA256 != admission.sourceBundleSHA256) invalidField = "source-bundle";
    if (invalidField != nullptr) return failPeer(invalidField, peer.machineUUID);
    uint32_t topologyMatches = 0;
    for (const auto& machine : cluster.topology.machines)
      if (machine.uuid == peer.machineUUID && machine.isBrain) ++topologyMatches;
    for (uint32_t prior = 0; prior < index; ++prior)
      if (report.peers[prior].machineUUID == peer.machineUUID) ++topologyMatches;
    if (topologyMatches != 1)
      return failPeer("topology", peer.machineUUID);
    if (peer.machineUUID == machineUUID)
    {
      ++targetMatches;
      if (peer.stateUploadFresh != completed)
        return fail("unready local VM recovery target upload state is not the required transition");
    }
    else if (!peer.stateUploadFresh)
      return fail("unready local VM recovery has another stale peer upload");
  }
  if (targetMatches != 1)
    return fail("unready local VM recovery target is absent from the authenticated peer proof");
  return true;
}

// The cluster report separately proves that the exact target Brain is
// currently missing readiness.  Its authenticated state upload can briefly
// complete while the failing control carrier reconnects, so the adjacent
// admission snapshot may be either phase.  Accept only a wholly valid phase:
// two healthy peers with the target upload absent, or all three healthy with
// every inventory and bundle digest fresh.  A partial hybrid remains closed.
static inline bool mothershipLocalVMUnreadyUpgradePreRecoveryReportValid(
    const MothershipUpgradeAdmissionReport& report,
    const MothershipUpgradeAdmissionRecord& admission,
    const MothershipProdigyCluster& cluster, uint128_t machineUUID,
    String *failure = nullptr)
{
  return mothershipLocalVMUnreadyUpgradeReportValid(
      report, admission, cluster, machineUUID, report.observationComplete, 0, failure);
}

template <typename S>
static void serialize(S&& serializer, MothershipUpgradeAdmissionRecord& record)
{
  serializer.value4b(record.version);
  serializer.value16b(record.clusterUUID);
  serializer.value16b(record.operationID);
  serializer.text1b(record.sourceBundleSHA256, UINT32_MAX);
  serializer.text1b(record.sourceContractSHA256, UINT32_MAX);
  serializer.text1b(record.sourceReleaseID, UINT32_MAX);
  serializer.text1b(record.sourceProdigySHA256, UINT32_MAX);
  serializer.text1b(record.sourceMothershipSHA256, UINT32_MAX);
  serializer.text1b(record.targetBundleSHA256, UINT32_MAX);
  serializer.text1b(record.targetContractSHA256, UINT32_MAX);
  serializer.value8b(record.authorityGeneration);
  serializer.value16b(record.masterUUID);
  serializer.value8b(record.masterBootNs);
  serializer.text1b(record.semanticObservationSHA256, UINT32_MAX);
  serializer.value1b(record.approvedPath);
  serializer.value8b(record.observationReceiptVersion);
  serializer.text1b(record.observationReportSHA256, UINT32_MAX);
  serializer.text1b(record.plannerInputSHA256, UINT32_MAX);
  if (record.version >= 4) serializer.value1b(record.runtimeBPFInventoryIdentical);
  if (record.version >= 5) serializer.object(record.runtimeBPFDelta);
  serializer.value1b(record.eligible);
  serializer.text1b(record.firstStopGate, UINT32_MAX);
  serializer.object(record.rejectedObservations);
}

// This is Mothership-only recovery authority for a same-format live runtime
// replacement.  It intentionally records neither a VM lifecycle action nor a
// database transformation.  Each member's frozen-runtime evidence is sealed
// once so a resumed controller cannot silently substitute a different process,
// store, or container inventory.
enum class MothershipRemoteRuntimeRecoveryPhase : uint8_t {
  admitted = 0,
  staged = 1,
  fenced = 2,
  frozen = 3,
  quiesced = 4,
  installed = 5,
  activationStarted = 6,
  completed = 7,
  // A controller may withdraw only an admitted or staged cohort after proving
  // no remote fence or effect was issued.  It retains the original immutable
  // admission and any staged receipt so the abandoned operation remains
  // auditable, but no longer interlocks a fresh operation.
  withdrawnBeforeFence = 8,
  // A frozen cohort may terminate only after the original source runtime has
  // been restored and independently revalidated.  Its stopped-store proofs
  // and the first three phase receipts remain immutable; this receipt records
  // that the recovery stopped before any target runtime was installed.
  abortedBeforeInstallation = 9,
};

class MothershipRemoteRuntimeRecoveryMember {
public:
  uint128_t machineUUID = 0;
  String linuxMachineID;
  String bootID;
  uint64_t sourceProcessPID = 0;
  uint64_t sourceProcessStartTicks = 0;
  String stateSHA256;
  String secretsSHA256;
  String containerInventorySHA256;
  String privateLoaderSHA256;
  String retainedNetworkSHA256;
  bool targetRuntimeInstalled = false;
  // Index zero is the staged receipt; each later entry corresponds to the
  // next monotonic cohort phase. The marker is derived from the operation,
  // member, and phase so a stale SSH response cannot be credited elsewhere.
  class PhaseReceipt {
  public:
    String operationMarker;
    String receiptSHA256;
  };
  Vector<PhaseReceipt> phaseReceipts;
};

template <typename S>
static void serialize(S&& serializer, MothershipRemoteRuntimeRecoveryMember::PhaseReceipt& receipt)
{
  serializer.text1b(receipt.operationMarker, 192);
  serializer.text1b(receipt.receiptSHA256, 64);
}

template <typename S>
static void serialize(S&& serializer, MothershipRemoteRuntimeRecoveryMember& member)
{
  serializer.value16b(member.machineUUID);
  serializer.text1b(member.linuxMachineID, 64);
  serializer.text1b(member.bootID, 64);
  serializer.value8b(member.sourceProcessPID);
  serializer.value8b(member.sourceProcessStartTicks);
  serializer.text1b(member.stateSHA256, 64);
  serializer.text1b(member.secretsSHA256, 64);
  serializer.text1b(member.containerInventorySHA256, 64);
  serializer.text1b(member.privateLoaderSHA256, 64);
  serializer.text1b(member.retainedNetworkSHA256, 64);
  serializer.value1b(member.targetRuntimeInstalled);
  serializer.container(member.phaseReceipts, 7);
}

class MothershipRemoteRuntimeRecoveryCohortRecord {
public:
  uint32_t version = 3;
  uint128_t clusterUUID = 0;
  uint128_t operationID = 0;
  String runtimeRoot;
  uint64_t authorityGeneration = 0;
  bool cohortInterruptionAccepted = false;
  String topologySHA256;
  String admissionRecordSHA256;
  String sourceBundleSHA256;
  String sourceContractSHA256;
  String sourceProdigySHA256;
  String sourceMothershipSHA256;
  String targetBundleSHA256;
  String targetContractSHA256;
  String targetProdigySHA256;
  String targetMothershipSHA256;
  MothershipRemoteRuntimeRecoveryPhase phase = MothershipRemoteRuntimeRecoveryPhase::admitted;
  Vector<MothershipRemoteRuntimeRecoveryMember> members;
};

template <typename S>
static void serialize(S&& serializer, MothershipRemoteRuntimeRecoveryCohortRecord& record)
{
  serializer.value4b(record.version);
  serializer.value16b(record.clusterUUID);
  serializer.value16b(record.operationID);
  serializer.text1b(record.runtimeRoot, 4096);
  serializer.value8b(record.authorityGeneration);
  serializer.value1b(record.cohortInterruptionAccepted);
  serializer.text1b(record.topologySHA256, 64);
  serializer.text1b(record.admissionRecordSHA256, 64);
  serializer.text1b(record.sourceBundleSHA256, 64);
  serializer.text1b(record.sourceContractSHA256, 64);
  serializer.text1b(record.sourceProdigySHA256, 64);
  serializer.text1b(record.sourceMothershipSHA256, 64);
  serializer.text1b(record.targetBundleSHA256, 64);
  serializer.text1b(record.targetContractSHA256, 64);
  serializer.text1b(record.targetProdigySHA256, 64);
  serializer.text1b(record.targetMothershipSHA256, 64);
  serializer.value1b(record.phase);
  serializer.container(record.members, 3);
}

// Links one recovery cohort to exactly one fresh successor.  The original
// frozen path remains deliberately narrow.  Version three adds a separately
// named post-activation form: it is not a source restoration and therefore
// must bind the parent's immutable request/startup evidence before a child can
// capture a new, reboot-aware source cohort.  The parent is never rewritten.
class MothershipRemoteRuntimeRecoveryHandoffRecord {
public:
  enum class Kind : uint8_t { frozenBeforeInstallation = 0, activationStarted = 1 };
  // Preserve the existing frozen handoff wire form; activation recovery opts
  // into version three explicitly.
  uint32_t version = 2;
  uint128_t clusterUUID = 0;
  uint128_t parentOperationID = 0;
  uint128_t childOperationID = 0;
  String parentCohortSHA256;
  String childAdmissionSHA256;
  String childCohortSHA256;
  ClusterTopology parentTopology;
  ClusterTopology declaredTopology;
  ClusterTopology observedTopology;
  Vector<String> restorationReceiptSHA256;
  Kind kind = Kind::frozenBeforeInstallation;
  String parentRequestSHA256;
  String parentStartupRequestSHA256;
  String parentStartupWitnessesSHA256;
};

template <typename S>
static void serialize(S&& serializer, MothershipRemoteRuntimeRecoveryHandoffRecord& record)
{
  serializer.value4b(record.version);
  serializer.value16b(record.clusterUUID);
  serializer.value16b(record.parentOperationID);
  serializer.value16b(record.childOperationID);
  serializer.text1b(record.parentCohortSHA256, 64);
  serializer.text1b(record.childAdmissionSHA256, 64);
  serializer.text1b(record.childCohortSHA256, 64);
  if (record.version >= 2) serializer.object(record.parentTopology);
  serializer.object(record.declaredTopology);
  serializer.object(record.observedTopology);
  serializer.container(record.restorationReceiptSHA256, 3);
  if (record.version >= 3) {
    serializer.value1b(record.kind);
    serializer.text1b(record.parentRequestSHA256, 64);
    serializer.text1b(record.parentStartupRequestSHA256, 64);
    serializer.text1b(record.parentStartupWitnessesSHA256, 64);
  }
}

class MothershipLocalMembershipCleanupMachine {
public:
  MothershipProdigyClusterMachine machine = {};
  bool cleaned = false;
};

template <typename S>
static void serialize(S&& serializer, MothershipLocalMembershipCleanupMachine& entry)
{
  // MothershipProdigyClusterMachine deliberately omits the adopted UUID and
  // rack from its ordinary wire shape.  A cleanup journal must retain both:
  // they are part of the exact machine identity that crossed the Brain
  // membership boundary.
  serializer.object(entry.machine);
  serializer.value16b(entry.machine.uuid);
  serializer.value4b(entry.machine.rackUUID);
  serializer.value1b(entry.cleaned);
}

class MothershipLocalMembershipCleanupRecord {
public:
  static constexpr uint32_t version = 1;
  uint32_t protocolVersion = version;
  uint128_t clusterUUID = 0;
  String desiredSpecSHA256 = {};
  bool membershipCommitted = false;
  Vector<MothershipLocalMembershipCleanupMachine> machines = {};
};
template <typename S>
static void serialize(S&& serializer, MothershipLocalMembershipCleanupRecord& record)
{
  serializer.value4b(record.protocolVersion); serializer.value16b(record.clusterUUID);
  serializer.text1b(record.desiredSpecSHA256, 64); serializer.value1b(record.membershipCommitted);
  serializer.object(record.machines);
}

static inline bool mothershipLocalMembershipCleanupRecordValid(
    const MothershipLocalMembershipCleanupRecord& record)
{
  if (record.protocolVersion != MothershipLocalMembershipCleanupRecord::version ||
      record.clusterUUID == 0 || !prodigyIsSHA256HexDigest(record.desiredSpecSHA256) ||
      record.machines.empty()) return false;
  for (uint32_t index = 0; index < record.machines.size(); ++index)
  {
    const auto& entry = record.machines[index];
    if (entry.machine.source != MothershipClusterMachineSource::adopted ||
        entry.machine.backing != ClusterMachineBacking::owned || entry.machine.uuid == 0 ||
        entry.machine.ssh.address.empty() || entry.machine.ssh.user.empty()) return false;
    for (uint32_t other = index + 1; other < record.machines.size(); ++other)
      if (entry.machine.uuid == record.machines[other].machine.uuid) return false;
  }
  return true;
}

static inline bool mothershipLocalMembershipCleanupIntentEqual(
    MothershipLocalMembershipCleanupRecord left,
    MothershipLocalMembershipCleanupRecord right)
{
  if (!mothershipLocalMembershipCleanupRecordValid(left) ||
      !mothershipLocalMembershipCleanupRecordValid(right) ||
      left.clusterUUID != right.clusterUUID || left.desiredSpecSHA256 != right.desiredSpecSHA256 ||
      left.machines.size() != right.machines.size()) return false;
  left.membershipCommitted = right.membershipCommitted = false;
  for (auto& entry : left.machines) entry.cleaned = false;
  for (auto& entry : right.machines) entry.cleaned = false;
  String leftBytes = {}, rightBytes = {};
  BitseryEngine::serialize(leftBytes, left); BitseryEngine::serialize(rightBytes, right);
  return leftBytes == rightBytes;
}

class MothershipClusterRegistry {
private:

  // Every family keeps values inline: see mothership.tidesdb.inline.store.h.
  MothershipInlineTidesDB db;

  constexpr static auto clustersColumnFamily = "clusters"_ctv;
  constexpr static auto clustersByUUIDColumnFamily = "clusters_by_uuid"_ctv;
  constexpr static auto upgradeAdmissionsColumnFamily = "upgrade_admissions"_ctv;
  constexpr static auto approvedClusterBundlesColumnFamily = "approved_cluster_bundles"_ctv;
  constexpr static auto remoteRuntimeRecoveryCohortsColumnFamily = "remote_runtime_recovery_cohorts"_ctv;
  constexpr static auto remoteRuntimeRecoveryHandoffsColumnFamily = "remote_runtime_recovery_handoffs"_ctv;
  // "test_pair_boundaries" belonged to the retired cross-cluster test pair.
  // It is no longer declared, read or written. An existing registry keeps it
  // as an inert orphan family (the inline-store preparation tolerates and
  // carries undeclared families).
  // "cousin_routes", "cousin_route_receipts", "cluster_pair_enrollments",
  // "cross_cluster_masque_gateways", "cross_cluster_path_fault_lifecycles",
  // "cross_cluster_path_fault_lifecycle_history" and "application_placements"
  // belonged to the retired cross-cluster COUSIN routes, cluster pairs (with
  // their private BGP Vault references), MASQUE gateways, path faults, Truth /
  // graph-replica application placements and global single-writer groups.
  // They are no longer declared, read or written. An existing registry keeps
  // them as inert orphan families.
  constexpr static auto publicIPv6FleetPoolColumnFamily = "public_ipv6_fleet_pool"_ctv;
  constexpr static auto delegatedPublicIPv6OriginsColumnFamily = "delegated_public_ipv6_origins"_ctv;
  // "production_pairs", "nametag_stateful_preparations",
  // "physical_transit_boundaries" and "physical_network_faults" belonged to the
  // retired cross-cluster production pair, Nametag stateful pair and its
  // cluster-to-cluster network fault, and "hot_retained_preparations" to the
  // retired Hot retained handoff. They are no longer declared, read or
  // written. An existing registry keeps them as inert orphan families.
  // Holds the same-cluster stateful reseed records. Retired remote reseed
  // stage, initial-seed journal and all-masters keys inside it are inert.
  constexpr static auto nametagAllMastersColumnFamily = "nametag_all_masters"_ctv;
  constexpr static auto localVMBoundariesColumnFamily = "local_vm_boundaries"_ctv;
  constexpr static auto localVMFaultsColumnFamily = "local_vm_faults"_ctv;
  constexpr static auto localAuthorityRecoveryCohortsColumnFamily = "local_authority_recovery_cohorts"_ctv;
  constexpr static auto localMembershipCleanupColumnFamily = "local_membership_cleanup"_ctv;
  // "nametag_qualification_receipts", "nametag_qualification_intents" and
  // "nametag_qualification_executions" belonged to the retired three-site Nametag
  // qualification. They are no longer declared, read or written. An existing
  // registry keeps them as inert orphan families.
  constexpr static auto nametagSourceBaselineRecordsColumnFamily = "nametag_source_baseline_records"_ctv;
  constexpr static auto nametagSourceBaselineIntentsColumnFamily = "nametag_source_baseline_intents"_ctv;
  constexpr static auto clusterRecordV2Header = "PRODIGY-MOTHERSHIP-CLUSTER\nversion=2\n\n"_ctv;
  constexpr static auto clusterRecordV3Header = "PRODIGY-MOTHERSHIP-CLUSTER\nversion=3\n\n"_ctv;
  constexpr static auto clusterRecordV4Header = "PRODIGY-MOTHERSHIP-CLUSTER\nversion=4\n\n"_ctv;
  constexpr static auto clusterRecordV5Header = "PRODIGY-MOTHERSHIP-CLUSTER\nversion=5\n\n"_ctv;
  constexpr static auto clusterRecordV6Header = "PRODIGY-MOTHERSHIP-CLUSTER\nversion=6\n\n"_ctv;
  constexpr static auto clusterRecordV7Header = "PRODIGY-MOTHERSHIP-CLUSTER\nversion=7\n\n"_ctv;
  constexpr static auto clusterRecordV8Header = "PRODIGY-MOTHERSHIP-CLUSTER\nversion=8\n\n"_ctv;
  constexpr static auto clusterRecordV9Header = "PRODIGY-MOTHERSHIP-CLUSTER\nversion=9\n\n"_ctv;
  constexpr static auto clusterRecordV10Header = "PRODIGY-MOTHERSHIP-CLUSTER\nversion=10\n\n"_ctv;
  constexpr static auto clusterRecordV11Header = "PRODIGY-MOTHERSHIP-CLUSTER\nversion=11\n\n"_ctv;
  constexpr static auto clusterRecordV12Header = "PRODIGY-MOTHERSHIP-CLUSTER\nversion=12\n\n"_ctv;
  constexpr static auto clusterRecordV13Header = "PRODIGY-MOTHERSHIP-CLUSTER\nversion=13\n\n"_ctv;
  constexpr static auto clusterRecordV14Header = "PRODIGY-MOTHERSHIP-CLUSTER\nversion=14\n\n"_ctv;
  constexpr static auto clusterRecordV15Header = "PRODIGY-MOTHERSHIP-CLUSTER\nversion=15\n\n"_ctv;

  static void resolveDefaultDBPath(String& path)
  {
    if (const char *overridePath = getenv("PRODIGY_MOTHERSHIP_TIDESDB_PATH"); overridePath && overridePath[0] != '\0')
    {
      path.snprintf<"{}/clusters"_ctv>(String(overridePath));
      return;
    }

    if (const char *home = getenv("HOME"); home && home[0] != '\0')
    {
      path.snprintf<"{}/.prodigy/mothership/clusters"_ctv>(String(home));
      return;
    }

    path.assign("/tmp/prodigy-mothership/clusters"_ctv);
  }

  static bool localVMBoundaryPublicKeySafeForInspection(
      const MothershipLocalVMBoundaryDescriptor& descriptor)
  {
    for (char byte : descriptor.hostPublicKeyOpenSSH)
      if (static_cast<unsigned char>(byte) < 0x20 || static_cast<unsigned char>(byte) == 0x7f) return false;
    return true;
  }

  // The operation lock is a file lock so that it spans every Mothership
  // command process.  Once held, it also opens the store section that makes
  // the locked registry method atomic; the section ends before the lock is
  // released.
  struct G6OperationLock {
    int fd = -1;
    std::unique_ptr<MothershipStoreSection> section;
    ~G6OperationLock() { section.reset(); if (fd >= 0) ::close(fd); }
  };

  // Registry file locks live beside the store.  The daemon creates the store
  // directory when it first opens the store, which can be after a command
  // takes its first lock, so the lock creates the directory it needs.
  int openRegistryLockFile(const char *suffix) const
  {
    String path = db.path();
    path.append(suffix);
    const std::string lockPath(path.c_str(), path.size());
    if (!MothershipInlineTidesDBStore::ensureDirectoryHierarchy(MothershipInlineTidesDBStore::parentOf(lockPath))) return -1;
    return ::open(path.c_str(), O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
  }

  // Waiting for a file lock while holding a store section could deadlock
  // against a command that holds the file lock and waits for the section, so
  // registry methods always take their file lock first.
  static bool fileLockOutsideSection(const char *name, String *failure)
  {
    if (!MothershipInlineTidesDBStore::insideSection()) return true;
    if (failure) failure->snprintf<"{} requested inside a registry store section"_ctv>(String(name));
    return false;
  }

  bool lockG6Operations(G6OperationLock& lock, String *failure) const
  {
    if (!fileLockOutsideSection("G6 operation registry lock", failure)) return false;
    lock.fd = openRegistryLockFile(".g6-operation.lock");
    if (lock.fd < 0 || ::flock(lock.fd, LOCK_EX) != 0)
    {
      if (failure) failure->assign("G6 operation registry lock unavailable"_ctv);
      return false;
    }
    lock.section = std::make_unique<MothershipStoreSection>();
    return true;
  }

  static bool nametagSourceBaselineKey(uint128_t operationUUID, String& key)
  { if (operationUUID == 0) return false; key.assignItoh(operationUUID); return true; }

  static bool requireRootBootstrapSSHUser(const MothershipProdigyCluster& cluster, String *failure = nullptr)
  {
    if (cluster.bootstrapSshUser.equals(defaultMothershipClusterSSHUser()))
    {
      if (failure)
      {
        failure->clear();
      }
      return true;
    }

    if (failure)
    {
      failure->assign("automatic bootstrap requires bootstrapSshUser=root"_ctv);
    }
    return false;
  }

  static bool resolveBootstrapSSHKeyPackage(MothershipProdigyCluster& cluster, bool generateIfMissing, String *failure = nullptr)
  {
    if (failure)
    {
      failure->clear();
    }

    String generatedComment = {};
    if (cluster.clusterUUID != 0)
    {
      generatedComment.snprintf<"prodigy-bootstrap-{itoh}"_ctv>(cluster.clusterUUID);
    }
    else if (cluster.name.size() > 0)
    {
      generatedComment.snprintf<"prodigy-bootstrap-{}"_ctv>(cluster.name);
    }
    else
    {
      generatedComment.assign("prodigy-bootstrap"_ctv);
    }

    Vault::SSHKeyPackage package = {};
    if (prodigyResolveBootstrapSSHKeyPackage(
            cluster.bootstrapSshKeyPackage,
            cluster.bootstrapSshPrivateKeyPath,
            generatedComment,
            generateIfMissing,
            package,
            failure) == false)
    {
      return false;
    }

    cluster.bootstrapSshKeyPackage = std::move(package);
    if (prodigyBootstrapSSHKeyPackageConfigured(cluster.bootstrapSshKeyPackage) && cluster.bootstrapSshPrivateKeyPath.size() == 0)
    {
      cluster.bootstrapSshPrivateKeyPath.assign(prodigyDefaultBootstrapSSHPrivateKeyPath());
    }

    return true;
  }

  static bool resolveBootstrapSSHHostKeyPackage(MothershipProdigyCluster& cluster, bool generateIfMissing, String *failure = nullptr)
  {
    if (failure)
    {
      failure->clear();
    }

    String generatedComment = {};
    if (cluster.clusterUUID != 0)
    {
      generatedComment.snprintf<"prodigy-host-{itoh}"_ctv>(cluster.clusterUUID);
    }
    else if (cluster.name.size() > 0)
    {
      generatedComment.snprintf<"prodigy-host-{}"_ctv>(cluster.name);
    }
    else
    {
      generatedComment.assign("prodigy-host"_ctv);
    }

    Vault::SSHKeyPackage package = {};
    if (prodigyResolveBootstrapSSHKeyPackage(
            cluster.bootstrapSshHostKeyPackage,
            {} /* privateKeyPath */,
            generatedComment,
            generateIfMissing,
            package,
            failure) == false)
    {
      return false;
    }

    cluster.bootstrapSshHostKeyPackage = std::move(package);
    return true;
  }

  static bool recordHasHeader(const String& serialized, const auto& header)
  {
    if (serialized.size() < header.size())
    {
      return false;
    }

    for (uint64_t index = 0; index < header.size(); ++index)
    {
      if (serialized[index] != header[index])
      {
        return false;
      }
    }

    return true;
  }

  // Decode one stored cluster record. A record that names the removed
  // tunnel-provider connectivity fails closed with a message naming it.
  static bool deserializeClusterValue(const uint8_t *value, size_t valueSize, MothershipProdigyCluster& cluster, String *failure = nullptr)
  {
    prodigyRetiredTunnelProviderConnectivityDecoded = false;
    mothershipClusterRecordDecodingName.clear();
    if (deserializeClusterValueRecord(value, valueSize, cluster)) return true;
    if (failure)
    {
      if (prodigyRetiredTunnelProviderConnectivityDecoded)
      {
        mothershipRetiredTunnelProviderClusterFailure(mothershipClusterRecordDecodingName, *failure);
      }
      else
      {
        failure->assign("cluster record decode failed"_ctv);
      }
    }
    cluster = {};
    return false;
  }

  static bool deserializeClusterValueRecord(const uint8_t *value, size_t valueSize, MothershipProdigyCluster& cluster)
  {
    cluster = {};
    String serialized;
    serialized.append(value, valueSize);

    const bool isV15 = recordHasHeader(serialized, clusterRecordV15Header);
    const bool isV14 = isV15 || recordHasHeader(serialized, clusterRecordV14Header);
    const bool isV13 = isV14 || recordHasHeader(serialized, clusterRecordV13Header);
    const bool hasIngressBindings = recordHasHeader(serialized, clusterRecordV12Header);
    if (isV13 || hasIngressBindings || recordHasHeader(serialized, clusterRecordV11Header))
    {
      String payload = {};
      const size_t headerSize = isV15 ? clusterRecordV15Header.size() : isV14 ? clusterRecordV14Header.size() : isV13 ? clusterRecordV13Header.size() :
          (hasIngressBindings ? clusterRecordV12Header.size() : clusterRecordV11Header.size());
      payload.assign(serialized.substr(headerSize, serialized.size() - headerSize, Copy::yes));
      MothershipProdigyClusterRecordV12 decoded = {};
      auto& record = decoded.prior;
      MothershipTestOSUpdateConfig osUpdate = {};
      MothershipManagementEndpoint managementEndpoint = {};
      bool valid = false;
      if (isV13)
      {
        MothershipProdigyClusterRecordV15 latest = {};
        MothershipProdigyClusterRecordV14& versioned = latest.prior;
        auto& current = versioned.prior;
        valid = isV15 ? BitseryEngine::deserializeSafe(payload, latest) :
                isV14 ? BitseryEngine::deserializeSafe(payload, versioned) : BitseryEngine::deserializeSafe(payload, current);
        osUpdate = std::move(versioned.osUpdate);
        managementEndpoint = latest.managementEndpoint;
        latest.managementEndpoint.clear();
        record.cluster = std::move(current.cluster);
        record.adoptedMachineRackUUIDs = std::move(current.adoptedMachineRackUUIDs);
        record.adoptedMachineUUIDs = std::move(current.adoptedMachineUUIDs);
        record.internalTransportProfile = current.internalTransportProfile;
        record.spareMachineCount = current.spareMachineCount;
        record.bgpAuthorizedOriginPrefixes = std::move(current.bgpAuthorizedOriginPrefixes);
        record.providerManagedBGP = current.providerManagedBGP;
        record.fakePublicIngressSourcePreservingIPv4 = std::move(current.fakePublicIngressSourcePreservingIPv4);
        record.acmeAccountName = std::move(current.acmeAccountName);
        decoded.publicIngressBindings = std::move(current.publicIngressBindings);
      }
      else valid = hasIngressBindings ? BitseryEngine::deserializeSafe(payload, decoded) :
                                        BitseryEngine::deserializeSafe(payload, record);
      // An enabled (or unknown) retired cross-cluster mode fails closed. A
      // disabled mode may carry a non-zero generation from an earlier toggle.
      if (!valid || record.retiredCrossClusterMode != 0 ||
          !mothershipManagementEndpointValid(managementEndpoint) ||
          !mothershipTestOSUpdateConfigValid(osUpdate) ||
          (osUpdate.configured() && record.cluster.deploymentMode != MothershipClusterDeploymentMode::test) ||
          !mothershipTestPublicIngressBindingsValid(record.cluster, decoded.publicIngressBindings) ||
          record.adoptedMachineRackUUIDs.size() != record.cluster.machines.size() ||
          record.adoptedMachineUUIDs.size() != record.cluster.machines.size() ||
          (!record.fakePublicIngressSourcePreservingIPv4.empty() &&
           (!mothershipTestClusterPublicIngressSourcePreservingIPv4Valid(record.fakePublicIngressSourcePreservingIPv4) ||
            record.cluster.deploymentMode != MothershipClusterDeploymentMode::test || !record.cluster.test.enableFakeIpv4Boundary)) ||
          (!record.acmeAccountName.empty() &&
           (!mothershipACMEAccountNameValid(record.acmeAccountName) || !record.cluster.acme.configured()))) return false;
      for (uint32_t index = 0; index < record.cluster.machines.size(); ++index)
      {
        record.cluster.machines[index].rackUUID = record.adoptedMachineRackUUIDs[index];
        record.cluster.machines[index].uuid = record.adoptedMachineUUIDs[index];
      }
      record.cluster.internalTransportProfile = record.internalTransportProfile;
      record.cluster.test.spareMachineCount = record.spareMachineCount;
      record.cluster.test.fakePublicIngressSourcePreservingIPv4 = std::move(record.fakePublicIngressSourcePreservingIPv4);
      record.cluster.test.fakePublicIngressBindings = std::move(decoded.publicIngressBindings);
      record.cluster.test.osUpdate = std::move(osUpdate);
      record.cluster.managementEndpoint = managementEndpoint;
      managementEndpoint.clear();
      record.cluster.providerManagedBGP = record.providerManagedBGP;
      record.cluster.bgpAuthorizedOriginPrefixes = std::move(record.bgpAuthorizedOriginPrefixes);
      record.cluster.acmeAccountName = std::move(record.acmeAccountName);
      cluster = std::move(record.cluster);
      return validateClusterEnvironmentBGP(cluster, nullptr);
    }

    if (recordHasHeader(serialized, clusterRecordV10Header))
    {
      String payload = {};
      payload.assign(serialized.substr(clusterRecordV10Header.size(), serialized.size() - clusterRecordV10Header.size(), Copy::yes));
      MothershipProdigyClusterRecordV10 record = {};
      if (!BitseryEngine::deserializeSafe(payload, record) ||
          record.retiredCrossClusterMode != 0 ||
          record.adoptedMachineRackUUIDs.size() != record.cluster.machines.size() ||
          record.adoptedMachineUUIDs.size() != record.cluster.machines.size() ||
          (!record.fakePublicIngressSourcePreservingIPv4.empty() &&
           (!mothershipTestClusterPublicIngressSourcePreservingIPv4Valid(record.fakePublicIngressSourcePreservingIPv4) ||
            record.cluster.deploymentMode != MothershipClusterDeploymentMode::test || !record.cluster.test.enableFakeIpv4Boundary))) return false;
      for (uint32_t index = 0; index < record.cluster.machines.size(); ++index)
      {
        record.cluster.machines[index].rackUUID = record.adoptedMachineRackUUIDs[index];
        record.cluster.machines[index].uuid = record.adoptedMachineUUIDs[index];
      }
      record.cluster.internalTransportProfile = record.internalTransportProfile;
      record.cluster.test.spareMachineCount = record.spareMachineCount;
      record.cluster.test.fakePublicIngressSourcePreservingIPv4 = std::move(record.fakePublicIngressSourcePreservingIPv4);
      record.cluster.providerManagedBGP = record.providerManagedBGP;
      record.cluster.bgpAuthorizedOriginPrefixes = std::move(record.bgpAuthorizedOriginPrefixes);
      cluster = std::move(record.cluster);
      return validateClusterEnvironmentBGP(cluster, nullptr);
    }

    if (recordHasHeader(serialized, clusterRecordV9Header))
    {
      String payload = {};
      payload.assign(serialized.substr(clusterRecordV9Header.size(), serialized.size() - clusterRecordV9Header.size(), Copy::yes));
      MothershipProdigyClusterRecordV9 record = {};
      if (!BitseryEngine::deserializeSafe(payload, record) ||
          record.adoptedMachineRackUUIDs.size() != record.cluster.machines.size() || record.adoptedMachineUUIDs.size() != record.cluster.machines.size() ||
          !mothershipTestClusterPublicIngressSourcePreservingIPv4Valid(record.fakePublicIngressSourcePreservingIPv4) ||
          (record.cluster.deploymentMode != MothershipClusterDeploymentMode::test || !record.cluster.test.enableFakeIpv4Boundary)) return false;
      for (uint32_t index = 0; index < record.cluster.machines.size(); ++index)
      {
        record.cluster.machines[index].rackUUID = record.adoptedMachineRackUUIDs[index];
        record.cluster.machines[index].uuid = record.adoptedMachineUUIDs[index];
      }
      record.cluster.internalTransportProfile = record.internalTransportProfile;
      record.cluster.test.spareMachineCount = record.spareMachineCount;
      record.cluster.test.fakePublicIngressSourcePreservingIPv4 = std::move(record.fakePublicIngressSourcePreservingIPv4);
      record.cluster.providerManagedBGP = record.providerManagedBGP;
      record.cluster.bgpAuthorizedOriginPrefixes = std::move(record.bgpAuthorizedOriginPrefixes);
      cluster = std::move(record.cluster);
      return validateClusterEnvironmentBGP(cluster, nullptr);
    }

    if (recordHasHeader(serialized, clusterRecordV8Header))
    {
      String payload = {};
      payload.assign(serialized.substr(clusterRecordV8Header.size(), serialized.size() - clusterRecordV8Header.size(), Copy::yes));
      MothershipProdigyClusterRecordV8 record = {};
      if (BitseryEngine::deserializeSafe(payload, record) == false ||
          record.providerManagedBGP == false ||
          record.adoptedMachineRackUUIDs.size() != record.cluster.machines.size() ||
          record.adoptedMachineUUIDs.size() != record.cluster.machines.size() ||
          record.bgpAuthorizedOriginPrefixes.size() > 256 ||
          (record.spareMachineCount > 0 &&
           (record.cluster.deploymentMode != MothershipClusterDeploymentMode::test ||
            record.cluster.test.specified == false || record.spareMachineCount != 1 ||
            record.cluster.test.storageDeviceCount != 0 || record.cluster.test.enableFakeIpv4Boundary ||
            record.cluster.test.machineCount <= record.spareMachineCount || record.cluster.nBrains == 0 ||
           record.cluster.nBrains > record.cluster.test.machineCount - record.spareMachineCount)) ||
          (record.internalTransportProfile != MothershipInternalTransportProfile::tls &&
           record.internalTransportProfile != MothershipInternalTransportProfile::aegisX25519V1)) return false;
      record.cluster.providerManagedBGP = record.providerManagedBGP;
      if (record.bgpAuthorizedOriginPrefixes.empty() == false && !mothershipClusterBGPEnabled(record.cluster)) return false;
      for (uint32_t index = 0; index < record.cluster.machines.size(); ++index)
      {
        record.cluster.machines[index].rackUUID = record.adoptedMachineRackUUIDs[index];
        record.cluster.machines[index].uuid = record.adoptedMachineUUIDs[index];
      }
      for (uint32_t index = 0; index < record.bgpAuthorizedOriginPrefixes.size(); ++index)
      {
        const IPPrefix& prefix = record.bgpAuthorizedOriginPrefixes[index];
        if (prefix.cidr > (prefix.network.is6 ? 128 : 32) || !prefix.equals(prefix.canonicalized()) ||
            !mothershipProviderBGPOriginPrefixAllowed(prefix)) return false;
        for (uint32_t other = 0; other < index; ++other)
          if (prefix.equals(record.bgpAuthorizedOriginPrefixes[other])) return false;
      }
      if (validateClusterEnvironmentBGP(record.cluster, nullptr) == false) return false;
      record.cluster.internalTransportProfile = record.internalTransportProfile;
      record.cluster.test.spareMachineCount = record.spareMachineCount;
      record.cluster.bgpAuthorizedOriginPrefixes = std::move(record.bgpAuthorizedOriginPrefixes);
      cluster = std::move(record.cluster);
      return true;
    }

    if (recordHasHeader(serialized, clusterRecordV7Header))
    {
      String payload = {};
      payload.assign(serialized.substr(clusterRecordV7Header.size(), serialized.size() - clusterRecordV7Header.size(), Copy::yes));
      MothershipProdigyClusterRecordV7 record = {};
      if (BitseryEngine::deserializeSafe(payload, record) == false ||
          record.adoptedMachineRackUUIDs.size() != record.cluster.machines.size() ||
          record.adoptedMachineUUIDs.size() != record.cluster.machines.size() ||
          record.bgpAuthorizedOriginPrefixes.size() > 256 ||
          (record.bgpAuthorizedOriginPrefixes.empty() == false && !mothershipClusterBGPEnabled(record.cluster)) ||
          (record.spareMachineCount > 0 &&
           (record.cluster.deploymentMode != MothershipClusterDeploymentMode::test ||
            record.cluster.test.specified == false || record.spareMachineCount != 1 ||
            record.cluster.test.storageDeviceCount != 0 || record.cluster.test.enableFakeIpv4Boundary ||
            record.cluster.test.machineCount <= record.spareMachineCount || record.cluster.nBrains == 0 ||
            record.cluster.nBrains > record.cluster.test.machineCount - record.spareMachineCount)) ||
          (record.internalTransportProfile != MothershipInternalTransportProfile::tls &&
           record.internalTransportProfile != MothershipInternalTransportProfile::aegisX25519V1)) return false;
      for (uint32_t index = 0; index < record.cluster.machines.size(); ++index)
      {
        record.cluster.machines[index].rackUUID = record.adoptedMachineRackUUIDs[index];
        record.cluster.machines[index].uuid = record.adoptedMachineUUIDs[index];
      }
      for (uint32_t index = 0; index < record.bgpAuthorizedOriginPrefixes.size(); ++index)
      {
        const IPPrefix& prefix = record.bgpAuthorizedOriginPrefixes[index];
        if (prefix.cidr > (prefix.network.is6 ? 128 : 32) || !prefix.equals(prefix.canonicalized()) ||
            !mothershipProviderBGPOriginPrefixAllowed(prefix)) return false;
        for (uint32_t other = 0; other < index; ++other)
          if (prefix.equals(record.bgpAuthorizedOriginPrefixes[other])) return false;
      }
      record.cluster.internalTransportProfile = record.internalTransportProfile;
      record.cluster.test.spareMachineCount = record.spareMachineCount;
      record.cluster.providerManagedBGP = false;
      record.cluster.bgpAuthorizedOriginPrefixes = std::move(record.bgpAuthorizedOriginPrefixes);
      cluster = std::move(record.cluster);
      return true;
    }

    if (recordHasHeader(serialized, clusterRecordV6Header))
    {
      String payload = {};
      payload.assign(serialized.substr(clusterRecordV6Header.size(), serialized.size() - clusterRecordV6Header.size(), Copy::yes));
      MothershipProdigyClusterRecordV6 record = {};
      if (BitseryEngine::deserializeSafe(payload, record) == false ||
          record.cluster.deploymentMode != MothershipClusterDeploymentMode::test ||
          record.cluster.test.specified == false ||
          record.spareMachineCount != 1 ||
          record.cluster.test.storageDeviceCount != 0 || record.cluster.test.enableFakeIpv4Boundary ||
          record.cluster.test.machineCount <= record.spareMachineCount ||
          record.cluster.nBrains == 0 ||
          record.cluster.nBrains > record.cluster.test.machineCount - record.spareMachineCount ||
          record.adoptedMachineRackUUIDs.size() != record.cluster.machines.size() ||
          record.adoptedMachineUUIDs.size() != record.cluster.machines.size() ||
          (record.internalTransportProfile != MothershipInternalTransportProfile::tls &&
           record.internalTransportProfile != MothershipInternalTransportProfile::aegisX25519V1)) return false;
      for (uint32_t index = 0; index < record.cluster.machines.size(); ++index)
      {
        record.cluster.machines[index].rackUUID = record.adoptedMachineRackUUIDs[index];
        record.cluster.machines[index].uuid = record.adoptedMachineUUIDs[index];
      }
      record.cluster.internalTransportProfile = record.internalTransportProfile;
      record.cluster.test.spareMachineCount = record.spareMachineCount;
      record.cluster.providerManagedBGP = false;
      cluster = std::move(record.cluster);
      return true;
    }

    if (recordHasHeader(serialized, clusterRecordV5Header))
    {
      String payload = {};
      payload.assign(serialized.substr(clusterRecordV5Header.size(), serialized.size() - clusterRecordV5Header.size(), Copy::yes));
      MothershipProdigyClusterRecordV5 record = {};
      if (BitseryEngine::deserializeSafe(payload, record) == false ||
          record.adoptedMachineRackUUIDs.size() != record.cluster.machines.size() ||
          record.adoptedMachineUUIDs.size() != record.cluster.machines.size() ||
          (record.internalTransportProfile != MothershipInternalTransportProfile::tls &&
           record.internalTransportProfile != MothershipInternalTransportProfile::aegisX25519V1)) return false;
      for (uint32_t index = 0; index < record.cluster.machines.size(); ++index)
      {
        record.cluster.machines[index].rackUUID = record.adoptedMachineRackUUIDs[index];
        record.cluster.machines[index].uuid = record.adoptedMachineUUIDs[index];
      }
      record.cluster.internalTransportProfile = record.internalTransportProfile;
      record.cluster.providerManagedBGP = false;
      cluster = std::move(record.cluster);
      return true;
    }

    if (recordHasHeader(serialized, clusterRecordV4Header))
    {
      String payload = {};
      payload.assign(serialized.substr(clusterRecordV4Header.size(), serialized.size() - clusterRecordV4Header.size(), Copy::yes));
      MothershipProdigyClusterRecordV4 record = {};
      if (BitseryEngine::deserializeSafe(payload, record) == false ||
          record.adoptedMachineRackUUIDs.size() != record.cluster.machines.size() ||
          record.adoptedMachineUUIDs.size() != record.cluster.machines.size())
      {
        return false;
      }

      for (uint32_t index = 0; index < record.cluster.machines.size(); ++index)
      {
        record.cluster.machines[index].rackUUID = record.adoptedMachineRackUUIDs[index];
        record.cluster.machines[index].uuid = record.adoptedMachineUUIDs[index];
      }
      cluster = std::move(record.cluster);
      cluster.internalTransportProfile = MothershipInternalTransportProfile::tls;
      cluster.providerManagedBGP = false;
      return true;
    }

    if (recordHasHeader(serialized, clusterRecordV3Header))
    {
      String payload = {};
      payload.assign(serialized.substr(clusterRecordV3Header.size(), serialized.size() - clusterRecordV3Header.size(), Copy::yes));
      MothershipProdigyClusterRecordV3 record = {};
      if (BitseryEngine::deserializeSafe(payload, record) == false ||
          record.adoptedMachineRackUUIDs.size() != record.cluster.machines.size())
      {
        return false;
      }

      for (uint32_t index = 0; index < record.cluster.machines.size(); ++index)
      {
        record.cluster.machines[index].rackUUID = record.adoptedMachineRackUUIDs[index];
      }
      cluster = std::move(record.cluster);
      cluster.providerManagedBGP = false;
      return true;
    }

    if (recordHasHeader(serialized, clusterRecordV2Header))
    {
      String payload = {};
      payload.assign(serialized.substr(clusterRecordV2Header.size(), serialized.size() - clusterRecordV2Header.size(), Copy::yes));
      MothershipProdigyClusterRecordV2 record = {};
      if (BitseryEngine::deserializeSafe(payload, record) == false) return false;
      // V2 predates adopted machine identity tails. A successful historic
      // decode therefore retains the default zero rack/UUID semantics.
      cluster = std::move(record.cluster);
      cluster.mothershipConnectivity.kind = record.connectivity.kind;
      cluster.providerManagedBGP = false;
      return true;
    }

    return false;
  }

  static void serializeClusterValue(const MothershipProdigyCluster& cluster, String& serialized)
  {
    // Every write upgrades to V15. Older decoders remain supported above, but
    // only for records whose retired cross-cluster mode was disabled.
    MothershipProdigyClusterRecordV15 latest = {};
    latest.managementEndpoint = cluster.managementEndpoint;
    MothershipProdigyClusterRecordV14& versioned = latest.prior;
    versioned.osUpdate = cluster.test.osUpdate;
    MothershipProdigyClusterRecordV13& record = versioned.prior;
    record.cluster = cluster;
    record.internalTransportProfile = cluster.internalTransportProfile;
    record.adoptedMachineRackUUIDs.reserve(cluster.machines.size());
    record.adoptedMachineUUIDs.reserve(cluster.machines.size());
    for (const MothershipProdigyClusterMachine& machine : cluster.machines)
    {
      record.adoptedMachineRackUUIDs.push_back(machine.rackUUID);
      record.adoptedMachineUUIDs.push_back(machine.uuid);
    }
    record.spareMachineCount = cluster.test.spareMachineCount;
    record.bgpAuthorizedOriginPrefixes = cluster.bgpAuthorizedOriginPrefixes;
    record.providerManagedBGP = cluster.providerManagedBGP;
    record.fakePublicIngressSourcePreservingIPv4 = cluster.test.fakePublicIngressSourcePreservingIPv4;
    record.acmeAccountName = cluster.acmeAccountName;
    record.publicIngressBindings = cluster.test.fakePublicIngressBindings;
    String payload = {};
    BitseryEngine::serialize(payload, latest);
    latest.managementEndpoint.clear();
    serialized.assign(clusterRecordV15Header);
    serialized.append(payload);
  }

  static void ensureClusterUUID(MothershipProdigyCluster& cluster)
  {
    if (cluster.clusterUUID != 0)
    {
      return;
    }

    do
    {
      cluster.clusterUUID = Random::generateNumberWithNBits<128, uint128_t>();
    } while (cluster.clusterUUID == 0);
  }

  static void renderClusterUUIDKey(uint128_t clusterUUID, String& key)
  {
    key.assignItoh(clusterUUID);
  }

  // The datacenter fragment is part of every container-network IPv6 address.
  // Keep its lease in the cluster record rather than introducing a second
  // registry: one TidesDB record set is the authority for test, local, and
  // remote clusters alike.
  bool allocateDatacenterFragment(MothershipProdigyCluster& cluster, bool preserveExisting, String *failure = nullptr)
  {
    bool used[256] = {};
    Vector<String> serializedClusters = {};
    if (db.listValues(clustersColumnFamily, serializedClusters, failure) == false)
    {
      return false;
    }

    for (const String& serialized : serializedClusters)
    {
      MothershipProdigyCluster existing = {};
      String decodeFailure = {};
      if (deserializeClusterValue(reinterpret_cast<const uint8_t *>(serialized.data()), serialized.size(), existing, &decodeFailure) == false)
      {
        if (failure) failure->snprintf<"{} while allocating datacenter fragment"_ctv>(decodeFailure);
        return false;
      }
      if (existing.clusterUUID == cluster.clusterUUID) continue;
      used[existing.datacenterFragment] = true;
      if (mothershipClusterUsesVirtualDatacenter(cluster) &&
          mothershipClusterUsesVirtualDatacenter(existing))
      {
        const String& existingRoot = existing.test.workspaceRoot;
        const String& requestedRoot = cluster.test.workspaceRoot;
        const auto containsWorkspace = [](const String& parent, const String& child) {
          return child.size() > parent.size() && child[parent.size()] == '/' &&
                 std::memcmp(parent.data(), child.data(), parent.size()) == 0;
        };
        // An omitted root is derived later from this record's own UUID, so it
        // cannot overlap; only compare two concrete roots.
        if (existingRoot.empty() == false && requestedRoot.empty() == false &&
            (existingRoot == requestedRoot || containsWorkspace(existingRoot, requestedRoot) ||
             containsWorkspace(requestedRoot, existingRoot)))
        {
          if (failure) failure->assign("test workspace overlaps another cluster"_ctv);
          return false;
        }
        if (cluster.test.enableFakeIpv4Boundary || existing.test.enableFakeIpv4Boundary)
        {
          if (failure) failure->assign("test fake IPv4 boundary is single-tenant until its public boundary domain is virtualized"_ctv);
          return false;
        }
      }
    }

    if (preserveExisting)
    {
      if (cluster.datacenterFragment == 0 || used[cluster.datacenterFragment])
      {
        if (failure) failure->assign("existing cluster datacenter fragment is invalid or conflicts"_ctv);
        return false;
      }
      if (failure) failure->clear();
      return true;
    }

    // The serialized field predates an explicit "unset" marker and defaults
    // to one. Treat a colliding one as that legacy/default request so new
    // callers remain source- and wire-compatible; any other colliding value
    // is an explicit lease request and must fail closed.
    if (cluster.datacenterFragment != 0 &&
        !(cluster.datacenterFragment == 1 && used[cluster.datacenterFragment]))
    {
      if (used[cluster.datacenterFragment])
      {
        if (failure) failure->assign("cluster datacenter fragment already leased"_ctv);
        return false;
      }
      if (failure) failure->clear();
      return true;
    }

    for (uint16_t candidate = 1; candidate <= UINT8_MAX; ++candidate)
    {
      if (used[candidate] == false)
      {
        cluster.datacenterFragment = uint8_t(candidate);
        if (failure) failure->clear();
        return true;
      }
    }

    if (failure) failure->assign("datacenter fragment capacity exhausted"_ctv);
    return false;
  }

  static uint32_t implicitBrainMachineCapacity(const MothershipProdigyCluster& cluster)
  {
    if (mothershipClusterIncludesLocalMachine(cluster))
    {
      return 1;
    }

    if (cluster.deploymentMode == MothershipClusterDeploymentMode::test)
    {
      return cluster.test.initialMachineCount();
    }

    return 0;
  }

  static uint32_t effectiveBrainMachineCapacity(const MothershipProdigyCluster& cluster)
  {
    uint64_t capacity = implicitBrainMachineCapacity(cluster);

    for (const MothershipProdigyClusterMachine& machine : cluster.machines)
    {
      if (machine.isBrain)
      {
        capacity += 1;
      }
    }

    for (const MothershipProdigyClusterMachineSchema& managedSchema : cluster.machineSchemas)
    {
      capacity += managedSchema.budget;
    }

    if (capacity > UINT32_MAX)
    {
      return UINT32_MAX;
    }

    return uint32_t(capacity);
  }

  static bool clusterRequiresProdigyProviderCredential(const MothershipProdigyCluster& cluster)
  {
    if (cluster.deploymentMode != MothershipClusterDeploymentMode::remote)
    {
      return false;
    }

    if (cluster.provider == MothershipClusterProvider::gcp)
    {
      return false;
    }

    if (cluster.provider == MothershipClusterProvider::aws && cluster.aws.configured())
    {
      return false;
    }

    if (cluster.provider == MothershipClusterProvider::azure && cluster.azure.managedIdentityResourceID.size() > 0)
    {
      return false;
    }

    for (const MothershipProdigyClusterMachineSchema& managedSchema : cluster.machineSchemas)
    {
      if (managedSchema.budget > 0)
      {
        return true;
      }
    }

    return false;
  }

  static bool normalizeClusterACME(MothershipProdigyCluster& cluster, String *failure)
  {
    if (cluster.acmeAccountName.size() > 0)
    {
      if (mothershipACMEAccountNameValid(cluster.acmeAccountName) == false)
      {
        if (failure) failure->assign("cluster acmeAccountName is invalid");
        return false;
      }
      // A referenced account always resolves to a complete, validated contact.
      if (cluster.acme.configured() == false || prodigyACMEAccountEmailValid(cluster.acme.accountEmail) == false)
      {
        if (failure) failure->assign("cluster acmeAccountName requires a resolved ACME account contact");
        return false;
      }
    }
    if (cluster.acme.configured() == false)
    {
      return true;
    }
    if (cluster.acme.accountEmail.size() == 0)
    {
      if (failure)
      {
        failure->assign("cluster ACME requires acme.accountEmail");
      }
      return false;
    }
    if (cluster.acme.termsAgreed == false)
    {
      if (failure)
      {
        failure->assign("cluster ACME requires acme.termsAgreed=true");
      }
      return false;
    }
    if (cluster.dnsProvider == MothershipClusterProvider::unknown)
    {
      if (failure)
      {
        failure->assign("cluster ACME requires cluster DNS");
      }
      return false;
    }

    if (cluster.acme.certbotInstall.size() == 0)
    {
      cluster.acme.certbotInstall.assign(prodigyCertbotManagedInstall);
    }
    if (cluster.acme.certbotPath.size() == 0)
    {
      cluster.acme.certbotPath.assign(prodigyCertbotManagedPath);
    }
    if (cluster.acme.certbotVersion.size() == 0)
    {
      cluster.acme.certbotVersion.assign(prodigyCertbotManagedVersion);
    }
    if (cluster.acme.certbotInstall.equals("bundle"_ctv) == false)
    {
      if (failure)
      {
        failure->assign("cluster ACME certbotInstall must be bundle");
      }
      return false;
    }
    if (cluster.acme.certbotPath.equals("/opt/prodigy/certbot/bin/certbot"_ctv) == false)
    {
      if (failure)
      {
        failure->assign("cluster ACME certbotPath must be /opt/prodigy/certbot/bin/certbot");
      }
      return false;
    }
    if (cluster.acme.certbotVersion.equals("5.6.0"_ctv) == false)
    {
      if (failure)
      {
        failure->assign("cluster ACME certbotVersion must be 5.6.0");
      }
      return false;
    }
    return true;
  }

  static bool parseAzureScopeTriplet(const String& scope, String& subscriptionID, String& resourceGroup, String& location)
  {
    subscriptionID.clear();
    resourceGroup.clear();
    location.clear();
    if (scope.size() == 0)
    {
      return false;
    }

    auto assignSegment = [&](const char *key, String& out) -> bool {
      String needle = {};
      needle.snprintf<"{}/"_ctv>(String(key));
      int64_t offset = -1;
      for (uint64_t index = 0; index + needle.size() <= scope.size(); ++index)
      {
        if (memcmp(scope.data() + index, needle.data(), needle.size()) == 0)
        {
          offset = int64_t(index + needle.size());
          break;
        }
      }

      if (offset < 0)
      {
        return false;
      }

      uint64_t end = scope.size();
      int64_t slash = -1;
      for (uint64_t index = uint64_t(offset); index < scope.size(); ++index)
      {
        if (scope[index] == '/')
        {
          slash = int64_t(index);
          break;
        }
      }
      if (slash >= 0)
      {
        end = uint64_t(slash);
      }

      if (end <= uint64_t(offset))
      {
        return false;
      }

      out.assign(scope.substr(uint64_t(offset), end - uint64_t(offset), Copy::yes));
      return out.size() > 0;
    };

    if (assignSegment("subscriptions", subscriptionID) && assignSegment("resourceGroups", resourceGroup))
    {
      if (assignSegment("locations", location) == false)
      {
        int64_t slash = scope.rfindChar('/');
        if (slash >= 0 && uint64_t(slash + 1) < scope.size())
        {
          location.assign(scope.substr(uint64_t(slash + 1), scope.size() - uint64_t(slash + 1), Copy::yes));
        }
      }
    }

    if (subscriptionID.size() == 0 || resourceGroup.size() == 0 || location.size() == 0)
    {
      Vector<String> parts;
      uint64_t start = 0;
      for (uint64_t index = 0; index <= scope.size(); ++index)
      {
        if (index == scope.size() || scope[index] == '/')
        {
          if (index > start)
          {
            parts.push_back(scope.substr(start, index - start, Copy::yes));
          }
          start = index + 1;
        }
      }

      if (parts.size() >= 3)
      {
        subscriptionID = parts[0];
        resourceGroup = parts[1];
        location = parts[2];
      }
    }

    return subscriptionID.size() > 0 && resourceGroup.size() > 0 && location.size() > 0;
  }

  static bool clusterHasManagedMachineSchemas(const MothershipProdigyCluster& cluster)
  {
    for (const MothershipProdigyClusterMachineSchema& managedSchema : cluster.machineSchemas)
    {
      if (managedSchema.budget > 0)
      {
        return true;
      }
    }

    return false;
  }

  static void renderManagedGcpTemplateBase(const MothershipProdigyCluster& cluster, String& templateBase)
  {
    templateBase.snprintf<"prodigy-{itoa}-gcp-template"_ctv>(uint64_t(cluster.clusterUUID));
  }

  static void renderManagedAzureIdentityBase(const MothershipProdigyCluster& cluster, String& identityBase)
  {
    identityBase.snprintf<"prodigy-{itoa}-azure-mi"_ctv>(uint64_t(cluster.clusterUUID));
  }

  static bool deriveAwsInstanceProfileNameFromArn(const String& arn, String& profileName)
  {
    profileName.clear();
    int64_t slash = arn.rfindChar('/');
    if (slash < 0 || uint64_t(slash + 1) >= arn.size())
    {
      return false;
    }

    profileName.assign(arn.substr(uint64_t(slash + 1), arn.size() - uint64_t(slash + 1), Copy::yes));
    return profileName.size() > 0;
  }

  static bool deriveAzureManagedIdentityNameFromResourceID(const String& resourceID, String& identityName)
  {
    identityName.clear();
    int64_t slash = resourceID.rfindChar('/');
    if (slash < 0 || uint64_t(slash + 1) >= resourceID.size())
    {
      return false;
    }

    identityName.assign(resourceID.substr(uint64_t(slash + 1), resourceID.size() - uint64_t(slash + 1), Copy::yes));
    return identityName.size() > 0;
  }

  static bool normalizeRemoteAzureManagedIdentityContract(MothershipProdigyCluster& cluster, String *failure)
  {
    if (cluster.provider != MothershipClusterProvider::azure)
    {
      if (cluster.azure.configured())
      {
        if (failure)
        {
          failure->assign("non-azure clusters must not include azure config"_ctv);
        }
        return false;
      }

      return true;
    }

    bool hasManagedSchemas = clusterHasManagedMachineSchemas(cluster);
    if (hasManagedSchemas == false)
    {
      return true;
    }

    if (cluster.propagateProviderCredentialToProdigy)
    {
      if (failure)
      {
        failure->assign("azure remote clusters must not propagate provider credentials to Prodigy"_ctv);
      }
      return false;
    }

    String subscriptionID = {};
    String resourceGroup = {};
    String location = {};
    if (parseAzureScopeTriplet(cluster.providerScope, subscriptionID, resourceGroup, location) == false)
    {
      if (failure)
      {
        failure->assign("azure providerScope requires subscription/resourceGroup/location"_ctv);
      }
      return false;
    }

    if (cluster.azure.managedIdentityName.size() == 0 && cluster.azure.managedIdentityResourceID.size() > 0)
    {
      if (deriveAzureManagedIdentityNameFromResourceID(cluster.azure.managedIdentityResourceID, cluster.azure.managedIdentityName) == false)
      {
        if (failure)
        {
          failure->assign("azure.managedIdentityResourceID must end with an identity name"_ctv);
        }
        return false;
      }
    }

    if (cluster.azure.managedIdentityName.size() == 0)
    {
      renderManagedAzureIdentityBase(cluster, cluster.azure.managedIdentityName);
    }

    if (cluster.azure.managedIdentityResourceID.size() == 0)
    {
      cluster.azure.managedIdentityResourceID.snprintf<
          "/subscriptions/{}/resourceGroups/{}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{}"_ctv>(
          subscriptionID,
          resourceGroup,
          cluster.azure.managedIdentityName);
    }

    return true;
  }

  static bool normalizeRemoteAwsInstanceProfileContract(MothershipProdigyCluster& cluster, String *failure)
  {
    if (cluster.provider != MothershipClusterProvider::aws)
    {
      if (cluster.aws.configured())
      {
        if (failure)
        {
          failure->assign("non-aws clusters must not include aws config"_ctv);
        }
        return false;
      }

      return true;
    }

    if (clusterHasManagedMachineSchemas(cluster) == false)
    {
      return true;
    }

    if (cluster.propagateProviderCredentialToProdigy)
    {
      if (failure)
      {
        failure->assign("aws remote clusters must not propagate provider credentials to Prodigy"_ctv);
      }
      return false;
    }

    if (cluster.aws.instanceProfileName.size() == 0 && cluster.aws.instanceProfileArn.size() == 0)
    {
      if (failure)
      {
        failure->assign("aws remote machineSchemas require aws.instanceProfileName or aws.instanceProfileArn"_ctv);
      }
      return false;
    }

    if (cluster.aws.instanceProfileName.size() == 0 && cluster.aws.instanceProfileArn.size() > 0)
    {
      if (deriveAwsInstanceProfileNameFromArn(cluster.aws.instanceProfileArn, cluster.aws.instanceProfileName) == false)
      {
        if (failure)
        {
          failure->assign("aws.instanceProfileArn must end with an instance profile name"_ctv);
        }
        return false;
      }
    }

    return true;
  }

  static bool normalizeRemoteGcpManagedTemplateContract(MothershipProdigyCluster& cluster, String *failure)
  {
    if (cluster.provider != MothershipClusterProvider::gcp)
    {
      if (cluster.gcp.configured())
      {
        if (failure)
        {
          failure->assign("non-gcp clusters must not include gcp config"_ctv);
        }
        return false;
      }

      return true;
    }

    bool hasManagedSchemas = clusterHasManagedMachineSchemas(cluster);
    if (hasManagedSchemas == false)
    {
      if (cluster.propagateProviderCredentialToProdigy)
      {
        if (failure)
        {
          failure->assign("gcp remote clusters must not propagate provider credentials to Prodigy"_ctv);
        }
        return false;
      }

      return true;
    }

    if (cluster.gcp.serviceAccountEmail.size() == 0)
    {
      if (failure)
      {
        failure->assign("gcp remote machineSchemas require gcp.serviceAccountEmail"_ctv);
      }
      return false;
    }

    if (cluster.propagateProviderCredentialToProdigy)
    {
      if (failure)
      {
        failure->assign("gcp remote clusters must not propagate provider credentials to Prodigy"_ctv);
      }
      return false;
    }

    if (cluster.gcp.network.size() == 0)
    {
      cluster.gcp.network.assign("global/networks/default"_ctv);
    }

    String templateBase = {};
    renderManagedGcpTemplateBase(cluster, templateBase);
    String sharedTemplate = {};
    sharedTemplate.snprintf<"{}-standard"_ctv>(templateBase);
    String sharedSpotTemplate = {};
    sharedSpotTemplate.snprintf<"{}-spot"_ctv>(templateBase);

    String expectedTemplate = {};
    String expectedSpotTemplate = {};

    for (MothershipProdigyClusterMachineSchema& schema : cluster.machineSchemas)
    {
      if (schema.budget == 0)
      {
        continue;
      }

      if (schema.kind != MachineConfig::MachineKind::vm)
      {
        if (failure)
        {
          failure->assign("gcp remote machineSchemas currently require kind=vm"_ctv);
        }
        return false;
      }

      if (schema.vmImageURI.size() == 0)
      {
        if (failure)
        {
          failure->assign("gcp remote machineSchemas require vmImageURI"_ctv);
        }
        return false;
      }

      if (schema.providerMachineType.size() == 0)
      {
        if (failure)
        {
          failure->assign("gcp remote machineSchemas require providerMachineType"_ctv);
        }
        return false;
      }

      if (schema.lifetime == MachineLifetime::spot)
      {
        if (schema.gcpInstanceTemplateSpot.size() == 0)
        {
          schema.gcpInstanceTemplateSpot = sharedSpotTemplate;
        }

        if (expectedSpotTemplate.size() == 0)
        {
          expectedSpotTemplate = schema.gcpInstanceTemplateSpot;
        }
        else if (schema.gcpInstanceTemplateSpot.equals(expectedSpotTemplate) == false)
        {
          if (failure)
          {
            failure->assign("gcp remote machineSchemas must share one gcpInstanceTemplateSpot"_ctv);
          }
          return false;
        }
      }
      else
      {
        if (schema.gcpInstanceTemplate.size() == 0)
        {
          schema.gcpInstanceTemplate = sharedTemplate;
        }

        if (expectedTemplate.size() == 0)
        {
          expectedTemplate = schema.gcpInstanceTemplate;
        }
        else if (schema.gcpInstanceTemplate.equals(expectedTemplate) == false)
        {
          if (failure)
          {
            failure->assign("gcp remote machineSchemas must share one gcpInstanceTemplate"_ctv);
          }
          return false;
        }
      }
    }

    if (expectedTemplate.size() > 0 && expectedSpotTemplate.size() > 0 &&
        expectedTemplate.equals(expectedSpotTemplate))
    {
      if (failure)
      {
        failure->assign("gcp standard and spot machineSchemas require distinct template names"_ctv);
      }
      return false;
    }

    return true;
  }

  static bool findClusterMachineSchema(
      const Vector<MothershipProdigyClusterMachineSchema>& machineSchemas,
      const String& schemaKey,
      MothershipProdigyClusterMachineSchema *schemaOut = nullptr)
  {
    for (const MothershipProdigyClusterMachineSchema& schema : machineSchemas)
    {
      if (schema.schema.equals(schemaKey))
      {
        if (schemaOut != nullptr)
        {
          *schemaOut = schema;
        }

        return true;
      }
    }

    return false;
  }

  static bool validateUniqueClusterMachineIdentities(const MothershipProdigyCluster& cluster, String *failure = nullptr)
  {
    for (uint32_t index = 0; index < cluster.machines.size(); ++index)
    {
      ClusterMachine machine = {};
      mothershipFillAdoptedClusterMachine(cluster.machines[index], machine);

      for (uint32_t other = index + 1; other < cluster.machines.size(); ++other)
      {
        ClusterMachine otherMachine = {};
        mothershipFillAdoptedClusterMachine(cluster.machines[other], otherMachine);
        if (machine.sameIdentityAs(otherMachine) == false)
        {
          continue;
        }

        String label = {};
        machine.renderIdentityLabel(label);
        if (failure)
        {
          failure->snprintf<"cluster machines contain duplicate identity '{}'"_ctv>(label);
        }
        return false;
      }
    }

    return true;
  }

  static void collectClaimedClusterMachines(const MothershipProdigyCluster& cluster, Vector<ClusterMachine>& claimedMachines)
  {
    claimedMachines.clear();

    auto appendUnique = [&](const ClusterMachine& claimedMachine) -> void {
      for (const ClusterMachine& existingMachine : claimedMachines)
      {
        if (existingMachine.sameIdentityAs(claimedMachine))
        {
          return;
        }
      }

      claimedMachines.push_back(claimedMachine);
    };

    for (const MothershipProdigyClusterMachine& machine : cluster.machines)
    {
      ClusterMachine claimedMachine = {};
      mothershipFillAdoptedClusterMachine(machine, claimedMachine);
      appendUnique(claimedMachine);
    }

    for (const ClusterMachine& machine : cluster.topology.machines)
    {
      appendUnique(machine);
    }
  }

  static bool validateClusterMachineSchemaCoverage(const MothershipProdigyCluster& cluster, String *failure = nullptr)
  {
    for (uint32_t index = 0; index < cluster.machineSchemas.size(); ++index)
    {
      const MothershipProdigyClusterMachineSchema& schema = cluster.machineSchemas[index];
      if (schema.schema.size() == 0)
      {
        if (failure)
        {
          failure->assign("cluster machineSchemas require schema"_ctv);
        }
        return false;
      }

      for (uint32_t other = index + 1; other < cluster.machineSchemas.size(); ++other)
      {
        if (cluster.machineSchemas[other].schema.equals(schema.schema))
        {
          if (failure)
          {
            failure->snprintf<"cluster machineSchemas contain duplicate schema '{}'"_ctv>(schema.schema);
          }
          return false;
        }
      }
    }

    auto requireSchema = [&](const String& schemaKey, MachineConfig::MachineKind kind, const char *what) -> bool {
      if (schemaKey.size() == 0)
      {
        if (failure)
        {
          failure->snprintf<"cluster {} requires cloud.schema"_ctv>(String(what));
        }
        return false;
      }

      MothershipProdigyClusterMachineSchema schema = {};
      if (findClusterMachineSchema(cluster.machineSchemas, schemaKey, &schema) == false)
      {
        if (failure)
        {
          failure->snprintf<"cluster {} references unknown machineSchema '{}'"_ctv>(String(what), schemaKey);
        }
        return false;
      }

      if (schema.kind != kind)
      {
        if (failure)
        {
          failure->snprintf<"cluster {} kind mismatch for machineSchema '{}'"_ctv>(String(what), schemaKey);
        }
        return false;
      }

      return true;
    };

    for (const MothershipProdigyClusterMachine& machine : cluster.machines)
    {
      if (machine.backing == ClusterMachineBacking::cloud && requireSchema(machine.cloud.schema, machine.kind, "machine") == false)
      {
        return false;
      }
    }

    for (const MothershipProdigyClusterMachineSchema& managedSchema : cluster.machineSchemas)
    {
      if (requireSchema(managedSchema.schema, managedSchema.kind, "schema") == false)
      {
        return false;
      }
    }

    return true;
  }

  static bool normalizeMachineForStorage(MothershipProdigyClusterMachine& machine, const MothershipProdigyCluster& cluster, String *failure)
  {
    Vector<ClusterMachineAddress> normalizedPrivateAddresses = {};
    Vector<ClusterMachineAddress> normalizedPublicAddresses = {};
    for (const ClusterMachineAddress& address : machine.addresses.privateAddresses)
    {
      prodigyAppendUniqueClusterMachineAddress(normalizedPrivateAddresses, address);
    }
    for (const ClusterMachineAddress& address : machine.addresses.publicAddresses)
    {
      prodigyAppendUniqueClusterMachineAddress(normalizedPublicAddresses, address);
    }
    machine.addresses.privateAddresses = std::move(normalizedPrivateAddresses);
    machine.addresses.publicAddresses = std::move(normalizedPublicAddresses);

    if (machine.source != MothershipClusterMachineSource::adopted)
    {
      if (failure)
      {
        failure->assign("cluster machines must be adopted");
      }
      return false;
    }

    if (machine.ssh.address.size() == 0)
    {
      if (const ClusterMachineAddress *privateAddress = prodigyFirstClusterMachineAddress(machine.addresses.privateAddresses); privateAddress != nullptr)
      {
        machine.ssh.address = privateAddress->address;
      }
      else if (const ClusterMachineAddress *publicAddress = prodigyFirstClusterMachineAddress(machine.addresses.publicAddresses); publicAddress != nullptr)
      {
        machine.ssh.address = publicAddress->address;
      }
    }

    if (machine.ssh.address.size() == 0)
    {
      if (failure)
      {
        failure->assign("cluster machines require sshAddress");
      }
      return false;
    }

    if (machine.ssh.port == 0)
    {
      machine.ssh.port = 22;
    }

    if (machine.ssh.user.size() == 0)
    {
      if (cluster.bootstrapSshUser.size() > 0)
      {
        machine.ssh.user = cluster.bootstrapSshUser;
      }
      else
      {
        machine.ssh.user.assign(defaultMothershipClusterSSHUser());
      }
    }

    if (machine.ssh.privateKeyPath.size() == 0)
    {
      machine.ssh.privateKeyPath = cluster.bootstrapSshPrivateKeyPath;
    }

    if (machine.ssh.privateKeyPath.size() == 0)
    {
      if (failure)
      {
        failure->assign("cluster machines require sshPrivateKeyPath");
      }
      return false;
    }

    if (machine.ssh.hostPublicKeyOpenSSH.size() == 0)
    {
      if (failure)
      {
        failure->assign("cluster machines require ssh.hostPublicKeyOpenSSH");
      }
      return false;
    }

    if (machine.backing == ClusterMachineBacking::cloud)
    {
      if (machine.cloudPresent() == false)
      {
        if (failure)
        {
          failure->assign("cloud cluster machines require cloud");
        }
        return false;
      }

      if (machine.lifetime == MachineLifetime::owned)
      {
        if (failure)
        {
          failure->assign("cloud cluster machines must not use lifetime=owned");
        }
        return false;
      }

      if (machine.cloud.schema.size() == 0)
      {
        if (failure)
        {
          failure->assign("cloud cluster machines require cloud.schema");
        }
        return false;
      }

      if (machine.cloud.providerMachineType.size() == 0)
      {
        if (failure)
        {
          failure->assign("cloud cluster machines require cloud.providerMachineType");
        }
        return false;
      }

      if (machine.cloud.cloudID.size() == 0)
      {
        if (failure)
        {
          failure->assign("cloud cluster machines require cloud.cloudID");
        }
        return false;
      }
    }
    else
    {
      if (machine.cloudPresent())
      {
        if (failure)
        {
          failure->assign("owned cluster machines must not include cloud fields");
        }
        return false;
      }
    }

    return true;
  }

  static bool validateClusterEnvironmentBGP(const MothershipProdigyCluster& cluster, String *failure)
  {
    const ProdigyEnvironmentBGPConfig& bgp = cluster.bgp;
    if (cluster.providerManagedBGP)
    {
      if (mothershipClusterUsesProviderManagedBGP(cluster)) return true;
      if (failure) failure->assign("invalid provider-managed bgp intent"_ctv);
      return false;
    }
    if (bgp.configured() == false)
    {
      return true;
    }

    const NeuronBGPConfig& config = bgp.config;
    if (config.enabled == false)
    {
      if (config.ourBGPID != 0 || config.community != 0 || config.nextHop4.isNull() == false || config.nextHop6.isNull() == false || config.peers.empty() == false)
      {
        if (failure)
        {
          failure->assign("disabled bgp must not include peer or nextHop settings");
        }
        return false;
      }

      return true;
    }

    if (config.nextHop4.isNull() == false && config.nextHop4.is6)
    {
      if (failure)
      {
        failure->assign("bgp.nextHop4 must be ipv4");
      }
      return false;
    }

    if (config.nextHop6.isNull() == false && config.nextHop6.is6 == false)
    {
      if (failure)
      {
        failure->assign("bgp.nextHop6 must be ipv6");
      }
      return false;
    }

    if (config.peers.empty())
    {
      if (failure)
      {
        failure->assign("bgp.enabled requires peers");
      }
      return false;
    }

    if (config.nextHop4.isNull() && config.nextHop6.isNull())
    {
      if (failure)
      {
        failure->assign("bgp.enabled requires nextHop4 or nextHop6");
      }
      return false;
    }

    IPAddress internalSource4 = {};
    IPAddress internalSource6 = {};
    for (const NeuronBGPPeerConfig& peer : config.peers)
    {
      if (!neuronBGPPeerScopeValid(peer.scope))
      {
        if (failure)
        {
          failure->assign("bgp.peers require a valid scope");
        }
        return false;
      }

      if (peer.peerASN == 0)
      {
        if (failure)
        {
          failure->assign("bgp.peers require peerASN");
        }
        return false;
      }

      if (peer.peerAddress.isNull())
      {
        if (failure)
        {
          failure->assign("bgp.peers require peerAddress");
        }
        return false;
      }

      if (peer.sourceAddress.isNull())
      {
        if (failure)
        {
          failure->assign("bgp.peers require sourceAddress");
        }
        return false;
      }

      if (peer.peerAddress.is6 != peer.sourceAddress.is6)
      {
        if (failure)
        {
          failure->assign("bgp.peers require matching peer and source address families");
        }
        return false;
      }

      if (peer.scope == NeuronBGPPeerScope::internalMachine)
      {
        IPAddress& internalSource = peer.sourceAddress.is6 ? internalSource6 : internalSource4;
        if (internalSource.isNull())
        {
          internalSource = peer.sourceAddress;
        }
        else if (internalSource.equals(peer.sourceAddress) == false)
        {
          if (failure)
          {
            failure->assign("internal bgp peers require one source address per family");
          }
          return false;
        }
      }
    }

    return true;
  }

  static bool validateOSUpdatePoliciesForStorage(const Vector<OperatingSystemUpdatePolicy>& policies, String *failure)
  {
    for (uint32_t index = 0; index < policies.size(); ++index)
    {
      const OperatingSystemUpdatePolicy& policy = policies[index];
      if (policy.osID.size() == 0)
      {
        if (failure)
        {
          failure->assign("osUpdatePolicies require osID");
        }
        return false;
      }

      if (policy.targetVersionID.size() == 0)
      {
        if (failure)
        {
          failure->assign("osUpdatePolicies require targetVersionID");
        }
        return false;
      }

      if (policy.command.size() == 0)
      {
        if (failure)
        {
          failure->assign("osUpdatePolicies require command");
        }
        return false;
      }

      for (uint32_t other = index + 1; other < policies.size(); ++other)
      {
        if (policies[other].osID.equals(policy.osID))
        {
          if (failure)
          {
            failure->assign("osUpdatePolicies contain duplicate osID");
          }
          return false;
        }
      }
    }

    return true;
  }

  static bool normalizeMothershipConnectivityForStorage(MothershipProdigyCluster& cluster, String *failure)
  {
    if (cluster.mothershipConnectivity.kind == MothershipConnectivityKind::ssh)
    {
      return true;
    }
    if (failure)
    {
      if (cluster.mothershipConnectivity.kind == MothershipConnectivityKind::reserved1)
      {
        mothershipRetiredTunnelProviderClusterFailure(cluster.name, *failure);
      }
      else
      {
        failure->assign("mothershipConnectivity.kind invalid");
      }
    }
    return false;
  }

  static bool normalizeClusterForStorage(MothershipProdigyCluster& cluster, String *failure)
  {
    if (cluster.name.size() == 0)
    {
      if (failure)
      {
        failure->assign("cluster name required");
      }
      return false;
    }

    ensureClusterUUID(cluster);

    if (cluster.nBrains == 0)
    {
      cluster.nBrains = 1;
    }

    if (cluster.deploymentMode == MothershipClusterDeploymentMode::local || mothershipClusterUsesVirtualDatacenter(cluster))
    {
      MachineCpuArchitecture localArchitecture = nametagCurrentBuildMachineArchitecture();
      if (cluster.architecture == MachineCpuArchitecture::unknown)
      {
        cluster.architecture = localArchitecture;
      }
      else if (cluster.architecture != localArchitecture)
      {
        if (failure)
        {
          failure->assign("local and test cluster architecture must match Mothership"_ctv);
        }
        return false;
      }
    }

    if (cluster.sharedCPUOvercommitPermille < prodigySharedCPUOvercommitMinPermille || cluster.sharedCPUOvercommitPermille > prodigySharedCPUOvercommitMaxPermille)
    {
      if (failure)
      {
        failure->assign("sharedCpuOvercommit must be in 1.0..2.0");
      }
      return false;
    }

    if (mothershipClusterUsesVirtualDatacenter(cluster))
    {
      if (cluster.test.specified == false)
      {
        if (failure)
        {
          failure->assign("test clusters require test config");
        }
        return false;
      }

      if (cluster.provider != MothershipClusterProvider::unknown)
      {
        if (failure)
        {
          failure->assign("test clusters must not include provider");
        }
        return false;
      }

      if (cluster.providerCredentialName.size() > 0)
      {
        if (failure)
        {
          failure->assign("test clusters must not include providerCredentialName");
        }
        return false;
      }

      if (cluster.providerScope.size() > 0)
      {
        if (failure)
        {
          failure->assign("test clusters must not include providerScope");
        }
        return false;
      }

      if (cluster.propagateProviderCredentialToProdigy)
      {
        if (failure)
        {
          failure->assign("test clusters must not include propagateProviderCredentialToProdigy");
        }
        return false;
      }

      if (cluster.gcp.configured())
      {
        if (failure)
        {
          failure->assign("test clusters must not include gcp config"_ctv);
        }
        return false;
      }

      if (cluster.azure.configured())
      {
        if (failure)
        {
          failure->assign("test clusters must not include azure config"_ctv);
        }
        return false;
      }

      // Test infrastructure is Mothership-owned: never accept a request path
      // as a root-owned provisioning or recursive-cleanup root.
      if (mothershipNormalizeTestClusterWorkspaceRoot(cluster, failure) == false)
      {
        return false;
      }

      if (cluster.test.machineCount == 0)
      {
        if (failure)
        {
          failure->assign("test clusters require test.machineCount");
        }
        return false;
      }

      if (cluster.test.machineLogicalCores == 0 || cluster.test.machineLogicalCores > mothershipTestClusterMachineLogicalCoresMax ||
          cluster.test.machineMemoryMB == 0 || cluster.test.machineMemoryMB > mothershipTestClusterMachineMemoryMBMax ||
          cluster.test.machineStorageMB == 0 || cluster.test.machineStorageMB > mothershipTestClusterMachineStorageMBMax ||
          cluster.test.storageDeviceCount > mothershipTestClusterStorageDeviceCountMax ||
          (cluster.test.storageDeviceCount > 0 && (cluster.test.storageDeviceMB == 0 || cluster.test.storageDeviceMB > mothershipTestClusterMachineStorageMBMax)))
      {
        if (failure)
        {
          failure->assign("test machine resources are outside supported bounds"_ctv);
        }
        return false;
      }

      if (cluster.test.interContainerMTU != 0 && (cluster.test.interContainerMTU < prodigyRuntimeTestInterContainerMTUMin || cluster.test.interContainerMTU > prodigyRuntimeTestInterContainerMTUMax))
      {
        if (failure)
        {
          failure->assign("test.interContainerMTU must be 0 or between 1280 and 65535");
        }
        return false;
      }

      if (!mothershipTestOSUpdateConfigValid(cluster.test.osUpdate))
      {
        if (failure)
        {
          failure->assign("test.osUpdate requires an os-release ID and VERSION_ID of 1-64 [a-z0-9._-] characters (VERSION_ID may also use A-Z) and cadence and reboot deadline of at most 3600000 ms"_ctv);
        }
        return false;
      }

      if (!mothershipTestClusterPublicIngressSourcePreservingIPv4Valid(cluster.test.fakePublicIngressSourcePreservingIPv4) ||
          !mothershipTestPublicIngressBindingsValid(cluster, cluster.test.fakePublicIngressBindings) ||
          (!cluster.test.fakePublicIngressSourcePreservingIPv4.empty() && !cluster.test.enableFakeIpv4Boundary))
      {
        if (failure) failure->assign("test fake public ingress source requires fake IPv4 boundary and one or two canonical 198.18/16 host IPv4 addresses"_ctv);
        return false;
      }

      if (cluster.test.spareMachineCount > 1)
      {
        if (failure)
        {
          failure->assign("test.spareMachineCount must be 0 or 1");
        }
        return false;
      }

      if (cluster.test.spareMachineCount != 0 &&
          (cluster.test.storageDeviceCount != 0 || cluster.test.enableFakeIpv4Boundary))
      {
        if (failure) failure->assign("test SSH spare requires no additional storage devices and no fake IPv4 boundary"_ctv);
        return false;
      }

      const uint32_t initialMachineCount = cluster.test.initialMachineCount();
      if (initialMachineCount == 0 || cluster.nBrains > initialMachineCount)
      {
        if (failure)
        {
          failure->assign("test.machineCount minus spareMachineCount is below nBrains");
        }
        return false;
      }

      if (cluster.test.spareMachineCount == 0)
      {
        cluster.remoteProdigyPath.clear();
      }
      else
      {
        if (cluster.bootstrapSshUser.size() == 0)
        {
          cluster.bootstrapSshUser.assign(defaultMothershipClusterSSHUser());
        }
        if (requireRootBootstrapSSHUser(cluster, failure) == false ||
            resolveBootstrapSSHKeyPackage(cluster, true, failure) == false ||
            resolveBootstrapSSHHostKeyPackage(cluster, true, failure) == false)
        {
          return false;
        }
        if (cluster.remoteProdigyPath.size() == 0)
        {
          cluster.remoteProdigyPath.assign(defaultMothershipRemoteProdigyPath());
        }
        if (mothershipProdigyRemovalRootValid(cluster.remoteProdigyPath) == false)
        {
          if (failure)
          {
            failure->assign("remoteProdigyPath must be a canonical absolute Prodigy-named directory (not /, a home directory, or a system tree)"_ctv);
          }
          return false;
        }
      }

      if (cluster.controls.empty() == false)
      {
        if (failure)
        {
          failure->assign("test clusters manage controls automatically");
        }
        return false;
      }

      if (cluster.machines.empty() == false)
      {
        if (failure)
        {
          failure->assign("test clusters must not include machines");
        }
        return false;
      }

      if (cluster.test.spareMachineCount == 0)
      {
        cluster.bootstrapSshUser.clear();
        cluster.bootstrapSshKeyPackage.clear();
        cluster.bootstrapSshHostKeyPackage.clear();
        cluster.bootstrapSshPrivateKeyPath.clear();
      }
      mothershipResolveTestClusterControlRecord(cluster.controls, cluster);
    }
    else if (!cluster.test.fakePublicIngressSourcePreservingIPv4.empty() || !cluster.test.fakePublicIngressBindings.empty())
    {
      if (failure)
      {
        failure->assign("non-test clusters must not include test fake public ingress source"_ctv);
      }
      return false;
    }
    else if (cluster.test.osUpdate != MothershipTestOSUpdateConfig{})
    {
      if (failure) failure->assign("non-test clusters must not include test.osUpdate"_ctv);
      return false;
    }
    else if (cluster.test.specified)
    {
      if (failure)
      {
        failure->assign("non-test clusters must not include test config");
      }
      return false;
    }

    if (cluster.controls.size() == 0)
    {
      if (failure)
      {
        failure->assign("cluster controls required");
      }
      return false;
    }

    for (MothershipProdigyClusterControl& control : cluster.controls)
    {
      if (control.kind == MothershipClusterControlKind::unixSocket)
      {
        if (control.path.size() == 0)
        {
          if (failure)
          {
            failure->assign("unixSocket control requires path");
          }
          return false;
        }
      }
      else
      {
        if (failure)
        {
          failure->assign("unsupported cluster control kind");
        }
        return false;
      }
    }

    if (validateClusterEnvironmentBGP(cluster, failure) == false)
    {
      return false;
    }

    if (normalizeMothershipConnectivityForStorage(cluster, failure) == false)
    {
      return false;
    }

    if (cluster.datacenterFragment == 0)
    {
      if (failure)
      {
        failure->assign("cluster datacenterFragment must be in 1..255");
      }
      return false;
    }

    if (cluster.autoscaleIntervalSeconds == 0 || cluster.autoscaleIntervalSeconds > 86'400)
    {
      if (failure)
      {
        failure->assign("cluster autoscaleIntervalSeconds must be in 1..86400");
      }
      return false;
    }

    if ((cluster.dnsProvider == MothershipClusterProvider::unknown) != (cluster.dnsProviderCredentialName.size() == 0))
    {
      if (failure)
      {
        failure->assign("cluster DNS requires both dnsProvider and dnsProviderCredentialName");
      }
      return false;
    }

    if (cluster.dnsProvider != MothershipClusterProvider::unknown && mothershipClusterProviderIsDNS(cluster.dnsProvider) == false)
    {
      if (failure)
      {
        failure->assign("cluster dnsProvider must be cloudflare, route53, gcp-cloud-dns, azure-dns, or vultr-dns");
      }
      return false;
    }

    if (normalizeClusterACME(cluster, failure) == false)
    {
      return false;
    }

    if (validateOSUpdatePoliciesForStorage(cluster.osUpdatePolicies, failure) == false)
    {
      return false;
    }

    if (cluster.osUpdatesEnabled && cluster.osUpdatePolicies.empty())
    {
      if (failure)
      {
        failure->assign("osUpdatesEnabled requires osUpdatePolicies");
      }
      return false;
    }

    if (cluster.deploymentMode != MothershipClusterDeploymentMode::local)
    {
      cluster.includeLocalMachine = false;
    }

    if (cluster.deploymentMode == MothershipClusterDeploymentMode::local)
    {
      if (cluster.provider != MothershipClusterProvider::unknown)
      {
        if (failure)
        {
          failure->assign("local clusters must not include provider");
        }
        return false;
      }

      if (cluster.providerCredentialName.size() > 0)
      {
        if (failure)
        {
          failure->assign("local clusters must not include providerCredentialName");
        }
        return false;
      }

      if (cluster.providerScope.size() > 0)
      {
        if (failure)
        {
          failure->assign("local clusters must not include providerScope");
        }
        return false;
      }

      if (cluster.propagateProviderCredentialToProdigy)
      {
        if (failure)
        {
          failure->assign("local clusters must not include propagateProviderCredentialToProdigy");
        }
        return false;
      }

      if (cluster.gcp.configured())
      {
        if (failure)
        {
          failure->assign("local clusters must not include gcp config"_ctv);
        }
        return false;
      }

      if (cluster.azure.configured())
      {
        if (failure)
        {
          failure->assign("local clusters must not include azure config"_ctv);
        }
        return false;
      }

      uint32_t adoptedMachines = 0;
      for (MothershipProdigyClusterMachine& machine : cluster.machines)
      {
        if (normalizeMachineForStorage(machine, cluster, failure) == false)
        {
          return false;
        }

        adoptedMachines += 1;
      }

      if (cluster.includeLocalMachine == false && adoptedMachines == 0)
      {
        if (failure)
        {
          failure->assign("local clusters without includeLocalMachine require adopted machines");
        }
        return false;
      }

      if (adoptedMachines == 0)
      {
        cluster.bootstrapSshUser.clear();
        cluster.bootstrapSshKeyPackage.clear();
        cluster.bootstrapSshHostKeyPackage.clear();
        cluster.bootstrapSshPrivateKeyPath.clear();
        cluster.remoteProdigyPath.clear();
      }
      else
      {
        if (cluster.bootstrapSshUser.size() == 0)
        {
          cluster.bootstrapSshUser.assign(defaultMothershipClusterSSHUser());
        }

        if (requireRootBootstrapSSHUser(cluster, failure) == false)
        {
          return false;
        }

        if (cluster.bootstrapSshPrivateKeyPath.size() == 0)
        {
          if (failure)
          {
            failure->assign("local clusters with adopted machines require bootstrapSshPrivateKeyPath");
          }
          return false;
        }

        // Seed-only local clusters intentionally scrub unused bootstrap
        // credentials.  When adopted machines are added later, restore the
        // typed package from the explicitly supplied path before reconciliation
        // so SSH never falls back to an unvalidated path-only identity.
        if (resolveBootstrapSSHKeyPackage(cluster, false, failure) == false)
        {
          return false;
        }

        if (cluster.remoteProdigyPath.size() == 0)
        {
          cluster.remoteProdigyPath.assign(defaultMothershipRemoteProdigyPath());
        }
        if (mothershipProdigyRemovalRootValid(cluster.remoteProdigyPath) == false)
        {
          if (failure)
          {
            failure->assign("remoteProdigyPath must be a canonical absolute Prodigy-named directory (not /, a home directory, or a system tree)"_ctv);
          }
          return false;
        }
      }

      if (effectiveBrainMachineCapacity(cluster) < cluster.nBrains)
      {
        if (failure)
        {
          failure->assign("brain capacity is below nBrains");
        }
        return false;
      }
    }
    else if (cluster.deploymentMode == MothershipClusterDeploymentMode::test)
    {
      if (effectiveBrainMachineCapacity(cluster) < cluster.nBrains)
      {
        if (failure)
        {
          failure->assign("brain capacity is below nBrains");
        }
        return false;
      }
    }
    else
    {
      if (cluster.bgp.configured())
      {
        if (mothershipClusterProviderSupportsManagedBGP(cluster.provider) == false)
        {
          if (failure)
          {
            failure->assign("remote cluster provider does not support bgp");
          }
          return false;
        }
      }

      if (cluster.provider == MothershipClusterProvider::unknown)
      {
        if (failure)
        {
          failure->assign("remote clusters require provider");
        }
        return false;
      }

      if (mothershipClusterProviderIsIaaS(cluster.provider) == false)
      {
        if (failure)
        {
          failure->assign("remote cluster provider must be gcp, aws, azure, or vultr");
        }
        return false;
      }

      if (prodigyMachineCpuArchitectureSupportedTarget(cluster.architecture) == false)
      {
        if (failure)
        {
          failure->assign("remote clusters require architecture=x86_64|aarch64");
        }
        return false;
      }

      if (cluster.providerCredentialName.size() == 0)
      {
        if (failure)
        {
          failure->assign("remote clusters require providerCredentialName");
        }
        return false;
      }

      if (cluster.bootstrapSshUser.size() == 0)
      {
        cluster.bootstrapSshUser.assign(defaultMothershipClusterSSHUser());
      }

      if (requireRootBootstrapSSHUser(cluster, failure) == false)
      {
        return false;
      }

      if (resolveBootstrapSSHKeyPackage(cluster, true, failure) == false)
      {
        return false;
      }

      if (resolveBootstrapSSHHostKeyPackage(cluster, true, failure) == false)
      {
        return false;
      }

      if (cluster.bootstrapSshPrivateKeyPath.size() == 0)
      {
        if (failure)
        {
          failure->assign("remote clusters require bootstrap ssh private key install path");
        }
        return false;
      }

      if (cluster.remoteProdigyPath.size() == 0)
      {
        cluster.remoteProdigyPath.assign(defaultMothershipRemoteProdigyPath());
      }
      if (mothershipProdigyRemovalRootValid(cluster.remoteProdigyPath) == false)
      {
        if (failure)
        {
          failure->assign("remoteProdigyPath must be a canonical absolute Prodigy-named directory (not /, a home directory, or a system tree)"_ctv);
        }
        return false;
      }

      if (normalizeRemoteAwsInstanceProfileContract(cluster, failure) == false)
      {
        return false;
      }

      if (normalizeRemoteGcpManagedTemplateContract(cluster, failure) == false)
      {
        return false;
      }

      if (normalizeRemoteAzureManagedIdentityContract(cluster, failure) == false)
      {
        return false;
      }

      for (uint32_t index = 0; index < cluster.machineSchemas.size(); ++index)
      {
        MothershipProdigyClusterMachineSchema& schema = cluster.machineSchemas[index];

        if (schema.schema.size() == 0)
        {
          if (failure)
          {
            failure->assign("cluster machineSchemas require schema");
          }
          return false;
        }

        if (schema.lifetime == MachineLifetime::owned)
        {
          if (failure)
          {
            failure->assign("cluster machineSchemas must not use lifetime=owned");
          }
          return false;
        }

        if (schema.providerMachineType.size() == 0)
        {
          if (failure)
          {
            failure->assign("cluster machineSchemas require providerMachineType");
          }
          return false;
        }

        if (schema.cpu.architecture == MachineCpuArchitecture::unknown)
        {
          if (failure)
          {
            failure->snprintf<"cluster machineSchema '{}' is missing inferred cpu architecture"_ctv>(schema.schema);
          }
          return false;
        }

        if (schema.cpu.architecture != cluster.architecture)
        {
          if (failure)
          {
            failure->snprintf<"cluster machineSchema '{}' architecture '{}' does not match cluster architecture '{}'"_ctv>(
                schema.schema,
                String(machineCpuArchitectureName(schema.cpu.architecture)),
                String(machineCpuArchitectureName(cluster.architecture)));
          }
          return false;
        }

        for (uint32_t other = index + 1; other < cluster.machineSchemas.size(); ++other)
        {
          if (cluster.machineSchemas[other].schema.equals(schema.schema))
          {
            if (failure)
            {
              failure->snprintf<"cluster machineSchemas contain duplicate schema '{}'"_ctv>(schema.schema);
            }
            return false;
          }
        }
      }

      if (clusterRequiresProdigyProviderCredential(cluster) && cluster.propagateProviderCredentialToProdigy == false)
      {
        if (failure)
        {
          failure->assign("clusters with machineSchemas require propagateProviderCredentialToProdigy");
        }
        return false;
      }

      uint32_t adoptedMachines = 0;
      for (MothershipProdigyClusterMachine& machine : cluster.machines)
      {
        if (normalizeMachineForStorage(machine, cluster, failure) == false)
        {
          return false;
        }

        if (machine.source == MothershipClusterMachineSource::adopted)
        {
          adoptedMachines += 1;
        }
      }

      if (adoptedMachines == 0 && cluster.machineSchemas.size() == 0)
      {
        if (failure)
        {
          failure->assign("remote clusters require adopted machines or machineSchemas");
        }
        return false;
      }

      if (effectiveBrainMachineCapacity(cluster) < cluster.nBrains)
      {
        if (failure)
        {
          failure->assign("brain capacity is below nBrains");
        }
        return false;
      }
    }

    if (validateUniqueClusterMachineIdentities(cluster, failure) == false)
    {
      return false;
    }

    if (validateClusterMachineSchemaCoverage(cluster, failure) == false)
    {
      return false;
    }

    if (cluster.desiredEnvironment == ProdigyEnvironmentKind::unknown && (cluster.deploymentMode == MothershipClusterDeploymentMode::local || cluster.deploymentMode == MothershipClusterDeploymentMode::test))
    {
      cluster.desiredEnvironment = ProdigyEnvironmentKind::dev;
    }

    if (cluster.environmentConfigured && cluster.desiredEnvironment == ProdigyEnvironmentKind::unknown)
    {
      if (failure)
      {
        failure->assign("environmentConfigured requires desiredEnvironment");
      }
      return false;
    }

    return true;
  }

public:
  // Serializes the registry authorization decision with the corresponding
  // Brain registration RPC.  This is intentionally a process-shared lock:
  // Mothership commands are separate processes, so a process-local mutex
  // would allow a revoke to race an already-authorized registration.
  struct BGPOriginPolicyLock {
    int fd = -1;
    BGPOriginPolicyLock() = default;
    BGPOriginPolicyLock(const BGPOriginPolicyLock&) = delete;
    BGPOriginPolicyLock& operator=(const BGPOriginPolicyLock&) = delete;
    ~BGPOriginPolicyLock() { if (fd >= 0) ::close(fd); }
  };

  bool lockBGPOriginPolicy(BGPOriginPolicyLock& lock, String *failure = nullptr) const
  {
    if (!fileLockOutsideSection("BGP origin policy registry lock", failure)) return false;
    lock.fd = openRegistryLockFile(".bgp-origin-policy.lock");
    if (lock.fd < 0 || ::flock(lock.fd, LOCK_EX) != 0)
    {
      if (failure) failure->assign("BGP origin policy registry lock unavailable"_ctv);
      return false;
    }
    if (failure) failure->clear();
    return true;
  }

  // The fleet aggregate has one authority: the durable datacenter fragment.
  // Existing IPv4 and unrelated public-origin grants remain untouched, but a
  // BGP-enabled cluster cannot independently claim the aggregate, another
  // site's slice, or any overlapping fleet prefix.
  bool reconcilePublicIPv6FleetCluster(const MothershipPublicIPv6FleetPool& pool,
                                       MothershipProdigyCluster& cluster,
                                       String *failure = nullptr) const
  {
    if (!mothershipClusterBGPEnabled(cluster)) return true;
    IPPrefix slice = {};
    if (!mothershipPublicIPv6DatacenterPrefix(pool.aggregate, cluster.datacenterFragment, slice))
    {
      if (failure) failure->assign("public IPv6 fleet pool cannot derive registered datacenter slice"_ctv);
      return false;
    }
    for (const IPPrefix& prefix : cluster.bgpAuthorizedOriginPrefixes)
      if (mothershipIPPrefixesOverlap(prefix, pool.aggregate) && !prefix.equals(slice))
      {
        if (failure) failure->assign("public IPv6 fleet origin policy may contain only this cluster's derived /48"_ctv);
        return false;
      }
    if (mothershipClusterAuthorizesBGPOriginPrefix(cluster, slice)) return true;
    if (cluster.bgpAuthorizedOriginPrefixes.size() >= 256)
    {
      if (failure) failure->assign("public IPv6 fleet origin policy is full"_ctv);
      return false;
    }
    cluster.bgpAuthorizedOriginPrefixes.push_back(slice);
    return true;
  }

  // Recovery command processes are independently restartable. Serialize their
  // check/read/write sequence so an overlapping operation cannot pass the
  // unresolved-cohort check between another process's read and write.
  // Like G6OperationLock, a held lock also holds the method's store section.
  struct RemoteRuntimeRecoveryLock {
    int fd = -1;
    std::unique_ptr<MothershipStoreSection> section;
    RemoteRuntimeRecoveryLock() = default;
    RemoteRuntimeRecoveryLock(const RemoteRuntimeRecoveryLock&) = delete;
    RemoteRuntimeRecoveryLock& operator=(const RemoteRuntimeRecoveryLock&) = delete;
    ~RemoteRuntimeRecoveryLock() { section.reset(); if (fd >= 0) ::close(fd); }
  };

  bool lockRemoteRuntimeRecovery(RemoteRuntimeRecoveryLock& lock, String *failure = nullptr) const
  {
    lock.fd = openRegistryLockFile(".remote-runtime-recovery.lock");
    struct stat st = {};
    if (lock.fd < 0 || ::fstat(lock.fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_uid != ::geteuid() || st.st_nlink != 1 || (st.st_mode & 0077) != 0 ||
        ::flock(lock.fd, LOCK_EX | LOCK_NB) != 0)
    {
      if (lock.fd >= 0) { ::close(lock.fd); lock.fd = -1; }
      if (failure) failure->assign("remote runtime recovery registry lock unavailable"_ctv);
      return false;
    }
    lock.section = std::make_unique<MothershipStoreSection>();
    if (failure) failure->clear();
    return true;
  }

  static bool validateClusterForStorage(const MothershipProdigyCluster& cluster, MothershipProdigyCluster& normalizedCluster, String *failure = nullptr)
  {
    MothershipProdigyCluster candidate = cluster;
    if (normalizeClusterForStorage(candidate, failure) == false)
    {
      return false;
    }

    normalizedCluster = std::move(candidate);
    return true;
  }

  explicit MothershipClusterRegistry(const String& path = ""_ctv)
      : db(path.size() > 0 ? path : []() -> String {
          String resolved;
          resolveDefaultDBPath(resolved);
          return resolved;
        }(), TidesDB::Durability::full, registryColumnFamilies())
  {
  }

  // Every column family this registry may touch.  The store creates them all
  // with inline values before first use and refuses any family not listed.
  static std::vector<std::string> registryColumnFamilies(void)
  {
    const String families[] = {
        clustersColumnFamily,
        clustersByUUIDColumnFamily,
        upgradeAdmissionsColumnFamily,
        approvedClusterBundlesColumnFamily,
        remoteRuntimeRecoveryCohortsColumnFamily,
        remoteRuntimeRecoveryHandoffsColumnFamily,
        publicIPv6FleetPoolColumnFamily,
        delegatedPublicIPv6OriginsColumnFamily,
        nametagAllMastersColumnFamily,
        localVMBoundariesColumnFamily,
        localVMFaultsColumnFamily,
        localAuthorityRecoveryCohortsColumnFamily,
        localMembershipCleanupColumnFamily,
        nametagSourceBaselineRecordsColumnFamily,
        nametagSourceBaselineIntentsColumnFamily};
    std::vector<std::string> names;
    for (const String& family : families) names.push_back(MothershipInlineTidesDBStore::text(family));
    return names;
  }

  bool prepareStore(MothershipInlineTidesDBReport& report, bool forceRewrite, String *failure = nullptr)
  {
    return db.prepare(failure, forceRewrite, &report);
  }

  bool openStore(String *failure = nullptr)
  {
    return db.prepare(failure);
  }

  const String& path(void)
  {
    return db.path();
  }

  bool registerPublicIPv6FleetPool(const MothershipPublicIPv6FleetPool& requested,
                                   MothershipPublicIPv6FleetPool& recorded,
                                   String *failure = nullptr)
  {
    recorded = {};
    if (requested.protocolVersion != MothershipPublicIPv6FleetPool::version ||
        !mothershipPublicIPv6FleetAggregateValid(requested.aggregate)) {
      if (failure) failure->assign("public IPv6 fleet pool must be a canonical provider-routable /40"_ctv);
      return false;
    }
    // The fleet pool changes effective BGP-origin authorization.  Use the
    // same process-shared lock as normal cluster upserts and origin-policy
    // replacement, rather than the unrelated G6 operation lock.
    BGPOriginPolicyLock policyLock;
    if (!lockBGPOriginPolicy(policyLock, failure)) return false;
    auto section = db.section();
    String encoded = {}, priorBytes = {}, readFailure = {};
    MothershipPublicIPv6FleetPool effective = requested;
    bool createPool = false;
    if (db.read(publicIPv6FleetPoolColumnFamily, "company"_ctv, priorBytes, &readFailure)) {
      MothershipPublicIPv6FleetPool prior = {};
      if (!BitseryEngine::deserializeSafe(priorBytes, prior) ||
          prior.protocolVersion != MothershipPublicIPv6FleetPool::version ||
          !prior.aggregate.equals(requested.aggregate)) {
        if (failure) failure->assign("public IPv6 fleet pool is corrupt or conflicts"_ctv);
        return false;
      }
      effective = prior;
    } else if (readFailure.equal("record not found"_ctv)) {
      createPool = true;
    } else {
      if (failure) *failure = readFailure;
      return false;
    }

    // Preflight every durable cluster before publishing either the pool or a
    // derived grant.  A repeated identical registration is deliberately a
    // convergence operation: it repairs an interrupted older backfill.
    Vector<MothershipProdigyCluster> clusters = {};
    if (!listClusters(clusters, failure)) return false;
    Vector<MothershipProdigyCluster> changed = {};
    for (auto& cluster : clusters)
    {
      const uint32_t originsBefore = cluster.bgpAuthorizedOriginPrefixes.size();
      if (!reconcilePublicIPv6FleetCluster(effective, cluster, failure)) return false;
      if (cluster.bgpAuthorizedOriginPrefixes.size() != originsBefore) changed.push_back(cluster);
    }

    if (createPool) {
      MothershipPublicIPv6FleetPool copy = effective;
      if (!BitseryEngine::serialize(encoded, copy) ||
          !db.write(publicIPv6FleetPoolColumnFamily, "company"_ctv, encoded, failure)) return false;
    }
    for (uint32_t written = 0; written < changed.size(); ++written)
    {
      String clusterBytes = {};
      serializeClusterValue(changed[written], clusterBytes);
      if (db.write(clustersColumnFamily, changed[written].name, clusterBytes, failure)) continue;
      // The immutable pool remains durable after a storage failure.  Repeating
      // the same command is a serialized, idempotent convergence pass, never
      // an unsafe deletion of already-derived origin policy.
      return false;
    }
    recorded = effective;
    return true;
  }

  bool loadPublicIPv6FleetPool(MothershipPublicIPv6FleetPool& pool, String *failure = nullptr)
  {
    pool = {}; String encoded = {};
    return db.read(publicIPv6FleetPoolColumnFamily, "company"_ctv, encoded, failure) &&
        BitseryEngine::deserializeSafe(encoded, pool) &&
        pool.protocolVersion == MothershipPublicIPv6FleetPool::version &&
        mothershipPublicIPv6FleetAggregateValid(pool.aggregate);
  }

  // This is a read-only ownership question for administrative paths.  A site
  // may have no BGP configuration yet and still has an assigned slice; only a
  // BGP-enabled site's exact derived /48 is an automatically maintained grant.
  bool publicIPv6FleetOwnsOrigin(const MothershipProdigyCluster& cluster,
                                 const IPPrefix& prefix, bool& owns,
                                 String *failure = nullptr)
  {
    owns = false;
    MothershipPublicIPv6FleetPool pool = {}; String poolFailure = {};
    if (!loadPublicIPv6FleetPool(pool, &poolFailure))
    {
      if (poolFailure.equal("record not found"_ctv)) return true;
      if (failure) *failure = poolFailure;
      return false;
    }
    IPPrefix slice = {};
    if (!mothershipPublicIPv6DatacenterPrefix(pool.aggregate, cluster.datacenterFragment, slice))
    {
      if (failure) failure->assign("public IPv6 fleet pool cannot derive registered datacenter slice"_ctv);
      return false;
    }
    owns = mothershipClusterBGPEnabled(cluster) && prefix.equals(slice);
    return true;
  }

  // Delegation is admitted only for the current derived slice of a
  // non-originating site. Pair configuration reloads this record and rejects
  // it after a pool, tag, or cluster-identity change.
  bool registerDelegatedPublicIPv6Origin(const MothershipDelegatedPublicIPv6Origin& requested,
                                         MothershipDelegatedPublicIPv6Origin& recorded,
                                         String *failure = nullptr)
  {
    recorded = {};
    BGPOriginPolicyLock policyLock = {};
    if (!lockBGPOriginPolicy(policyLock, failure)) return false;
    auto section = db.section();
    MothershipPublicIPv6FleetPool pool = {}; MothershipProdigyCluster cluster = {};
    String identity = {}; identity.assignItoh(requested.siteClusterUUID);
    if (!loadPublicIPv6FleetPool(pool, failure) || !getClusterByIdentity(identity, cluster, failure)) return false;
    IPPrefix expected = {};
    if (requested.protocolVersion != MothershipDelegatedPublicIPv6Origin::version ||
        requested.siteClusterUUID == 0 || requested.relayMachineUUID == 0 ||
        requested.relayMachineUUID == requested.siteClusterUUID || mothershipClusterBGPEnabled(cluster) ||
        requested.siteClusterUUID != cluster.clusterUUID ||
        requested.leasedDatacenterFragment != cluster.datacenterFragment ||
        !mothershipPublicIPv6DatacenterPrefix(pool.aggregate, cluster.datacenterFragment, expected) ||
        !requested.leasedPrefix.equals(expected) || !mothershipLinkLocalIPv6(requested.siteRouterLinkLocalIPv6))
    {
      if (failure) failure->assign("delegated public IPv6 origin does not match the non-BGP site's current leased slice or link-local router"_ctv);
      return false;
    }
    String key = {}; key.assignItoh(cluster.clusterUUID);
    String encoded = {}, prior = {}, readFailure = {};
    if (db.read(delegatedPublicIPv6OriginsColumnFamily, key, prior, &readFailure))
    {
      MothershipDelegatedPublicIPv6Origin existing = {};
      if (!BitseryEngine::deserializeSafe(prior, existing) ||
          existing.protocolVersion != MothershipDelegatedPublicIPv6Origin::version || existing.siteClusterUUID != cluster.clusterUUID)
      { if (failure) failure->assign("delegated public IPv6 origin record is corrupt"_ctv); return false; }
      auto copy = requested;
      if (!BitseryEngine::serialize(encoded, copy) || !encoded.equals(prior))
      { if (failure) failure->assign("delegated public IPv6 origin already belongs to another relay or router"_ctv); return false; }
      recorded = existing;
      return true;
    }
    auto copy = requested;
    if (!readFailure.equal("record not found"_ctv) || !BitseryEngine::serialize(encoded, copy) ||
        !db.write(delegatedPublicIPv6OriginsColumnFamily, key, encoded, failure)) return false;
    recorded = requested;
    return true;
  }

  bool loadDelegatedPublicIPv6Origin(uint128_t siteClusterUUID, MothershipDelegatedPublicIPv6Origin& origin,
                                     String *failure = nullptr)
  {
    origin = {}; String key = {}, encoded = {}; key.assignItoh(siteClusterUUID);
    if (!db.read(delegatedPublicIPv6OriginsColumnFamily, key, encoded, failure) ||
        !BitseryEngine::deserializeSafe(encoded, origin) ||
        origin.protocolVersion != MothershipDelegatedPublicIPv6Origin::version || origin.siteClusterUUID != siteClusterUUID)
    {
      if (failure && failure->empty()) failure->assign("delegated public IPv6 origin record is corrupt or unsupported"_ctv);
      origin = {};
      return false;
    }
    return true;
  }

  bool revokeDelegatedPublicIPv6Origin(uint128_t siteClusterUUID, bool& removed, String *failure = nullptr)
  {
    removed = false;
    BGPOriginPolicyLock policyLock = {};
    if (!lockBGPOriginPolicy(policyLock, failure)) return false;
    auto section = db.section();
    String key = {}, encoded = {}, readFailure = {}; key.assignItoh(siteClusterUUID);
    if (!db.read(delegatedPublicIPv6OriginsColumnFamily, key, encoded, &readFailure)) {
      if (readFailure.equal("record not found"_ctv)) return true;
      if (failure) *failure = readFailure;
      return false;
    }
    MothershipDelegatedPublicIPv6Origin origin = {};
    if (!BitseryEngine::deserializeSafe(encoded, origin) || origin.siteClusterUUID != siteClusterUUID)
    { if (failure) failure->assign("delegated public IPv6 origin record is corrupt"_ctv); return false; }
    if (!db.remove(delegatedPublicIPv6OriginsColumnFamily, key, failure)) return false;
    removed = true;
    return true;
  }

  bool authorizesNativeGatewayPrefix(const MothershipProdigyCluster& cluster, const IPPrefix& prefix,
                                     MothershipDelegatedPublicIPv6Origin *delegationOut = nullptr,
                                     String *failure = nullptr)
  {
    if (delegationOut) *delegationOut = {};
    MothershipPublicIPv6FleetPool pool = {};
    if (!loadPublicIPv6FleetPool(pool, failure)) return false;
    IPPrefix expected = {};
    if (!mothershipPublicIPv6DatacenterPrefix(pool.aggregate, cluster.datacenterFragment, expected) || !prefix.equals(expected)) return false;
    if (mothershipClusterBGPEnabled(cluster) && mothershipClusterAuthorizesBGPOriginPrefix(cluster, prefix)) return true;
    MothershipDelegatedPublicIPv6Origin delegation = {}; String readFailure = {};
    if (!loadDelegatedPublicIPv6Origin(cluster.clusterUUID, delegation, &readFailure)) {
      if (!readFailure.equal("record not found"_ctv) && failure) *failure = readFailure;
      return false;
    }
    if (mothershipClusterBGPEnabled(cluster) || delegation.siteClusterUUID != cluster.clusterUUID ||
        delegation.leasedDatacenterFragment != cluster.datacenterFragment || !delegation.leasedPrefix.equals(expected) ||
        delegation.relayMachineUUID == 0 || !mothershipLinkLocalIPv6(delegation.siteRouterLinkLocalIPv6)) return false;
    if (delegationOut) *delegationOut = delegation;
    return true;
  }

  bool loadLocalMembershipCleanup(uint128_t clusterUUID, MothershipLocalMembershipCleanupRecord& record, String *failure = nullptr)
  {
    record = {}; String key = {}, encoded = {}; key.assignItoh(clusterUUID);
    if (!db.read(localMembershipCleanupColumnFamily, key, encoded, failure)) return false;
    if (!BitseryEngine::deserializeSafe(encoded, record) ||
        !mothershipLocalMembershipCleanupRecordValid(record) || record.clusterUUID != clusterUUID)
    {
      record = {};
      if (failure) failure->assign("local membership cleanup record is corrupt or unsupported"_ctv);
      return false;
    }
    if (failure) failure->clear();
    return true;
  }

  bool admitLocalMembershipCleanup(const MothershipLocalMembershipCleanupRecord& requested,
                                   MothershipLocalMembershipCleanupRecord& recorded,
                                   bool& resumed, String *failure = nullptr)
  {
    recorded = {}; resumed = false;
    if (!mothershipLocalMembershipCleanupRecordValid(requested) || requested.membershipCommitted)
    {
      if (failure) failure->assign("local membership cleanup admission is invalid"_ctv);
      return false;
    }
    for (const auto& entry : requested.machines) if (entry.cleaned)
    {
      if (failure) failure->assign("local membership cleanup admission cannot start completed"_ctv);
      return false;
    }
    G6OperationLock lock;
    if (!lockG6Operations(lock, failure)) return false;
    String key = {}, encoded = {}, readFailure = {}; key.assignItoh(requested.clusterUUID);
    if (db.read(localMembershipCleanupColumnFamily, key, encoded, &readFailure))
    {
      if (!BitseryEngine::deserializeSafe(encoded, recorded) ||
          !mothershipLocalMembershipCleanupRecordValid(recorded) ||
          !mothershipLocalMembershipCleanupIntentEqual(recorded, requested))
      {
        recorded = {};
        if (failure) failure->assign("local membership cleanup conflicts with the open operation"_ctv);
        return false;
      }
      resumed = true;
      if (failure) failure->clear();
      return true;
    }
    if (!readFailure.equal("record not found"_ctv))
    { if (failure) *failure = readFailure; return false; }
    recorded = requested;
    auto copy = recorded; BitseryEngine::serialize(encoded, copy);
    if (!db.write(localMembershipCleanupColumnFamily, key, encoded, failure))
    { recorded = {}; return false; }
    if (failure) failure->clear();
    return true;
  }

  bool commitLocalMembershipCleanup(uint128_t clusterUUID, const String& desiredSpecSHA256,
                                    MothershipLocalMembershipCleanupRecord& recorded,
                                    bool& resumed, String *failure = nullptr)
  {
    recorded = {}; resumed = false;
    G6OperationLock lock;
    if (!lockG6Operations(lock, failure) ||
        !loadLocalMembershipCleanup(clusterUUID, recorded, failure)) return false;
    if (recorded.desiredSpecSHA256 != desiredSpecSHA256)
    { if (failure) failure->assign("local membership cleanup desired specification conflicts"_ctv); return false; }
    if (recorded.membershipCommitted)
    { resumed = true; if (failure) failure->clear(); return true; }
    recorded.membershipCommitted = true;
    String key = {}, encoded = {}; key.assignItoh(clusterUUID);
    auto copy = recorded; BitseryEngine::serialize(encoded, copy);
    if (!db.write(localMembershipCleanupColumnFamily, key, encoded, failure)) return false;
    if (failure) failure->clear();
    return true;
  }

  bool completeLocalMembershipCleanupMachine(uint128_t clusterUUID, const String& desiredSpecSHA256,
                                             uint32_t machineIndex,
                                             MothershipLocalMembershipCleanupRecord& recorded,
                                             bool& resumed, String *failure = nullptr)
  {
    recorded = {}; resumed = false;
    G6OperationLock lock;
    if (!lockG6Operations(lock, failure) ||
        !loadLocalMembershipCleanup(clusterUUID, recorded, failure)) return false;
    if (recorded.desiredSpecSHA256 != desiredSpecSHA256 || !recorded.membershipCommitted ||
        machineIndex >= recorded.machines.size())
    { if (failure) failure->assign("local membership cleanup progress conflicts"_ctv); return false; }
    if (recorded.machines[machineIndex].cleaned)
    { resumed = true; if (failure) failure->clear(); return true; }
    recorded.machines[machineIndex].cleaned = true;
    String key = {}, encoded = {}; key.assignItoh(clusterUUID);
    auto copy = recorded; BitseryEngine::serialize(encoded, copy);
    if (!db.write(localMembershipCleanupColumnFamily, key, encoded, failure)) return false;
    if (failure) failure->clear();
    return true;
  }

  bool clearCompletedLocalMembershipCleanup(uint128_t clusterUUID,
                                            const String& desiredSpecSHA256,
                                            String *failure = nullptr)
  {
    G6OperationLock lock;
    MothershipLocalMembershipCleanupRecord record = {};
    if (!lockG6Operations(lock, failure) ||
        !loadLocalMembershipCleanup(clusterUUID, record, failure)) return false;
    if (record.desiredSpecSHA256 != desiredSpecSHA256 || !record.membershipCommitted)
    { if (failure) failure->assign("local membership cleanup completion conflicts"_ctv); return false; }
    for (const auto& entry : record.machines) if (!entry.cleaned)
    { if (failure) failure->assign("local membership cleanup is incomplete"_ctv); return false; }
    String key = {}; key.assignItoh(clusterUUID);
    return db.remove(localMembershipCleanupColumnFamily, key, failure);
  }

  static bool upgradeAdmissionRequestIdentityMatches(const MothershipUpgradeAdmissionRecord& lhs,
                                                     const MothershipUpgradeAdmissionRecord& rhs)
  {
    return ((lhs.version >= 3 && lhs.version <= 4 && rhs.version == 4) ||
            (lhs.primaryBalancerHandoff() && rhs.primaryBalancerHandoff() &&
             lhs.runtimeBPFDelta.sourceSHA256 == rhs.runtimeBPFDelta.sourceSHA256 &&
             lhs.runtimeBPFDelta.targetSHA256 == rhs.runtimeBPFDelta.targetSHA256)) &&
           lhs.clusterUUID == rhs.clusterUUID &&
           lhs.operationID == rhs.operationID && lhs.sourceBundleSHA256 == rhs.sourceBundleSHA256 &&
           lhs.sourceContractSHA256 == rhs.sourceContractSHA256 && lhs.sourceReleaseID == rhs.sourceReleaseID &&
           lhs.sourceProdigySHA256 == rhs.sourceProdigySHA256 && lhs.sourceMothershipSHA256 == rhs.sourceMothershipSHA256 &&
           lhs.targetBundleSHA256 == rhs.targetBundleSHA256 && lhs.targetContractSHA256 == rhs.targetContractSHA256;
  }

  bool recordUpgradeAdmission(const MothershipUpgradeAdmissionRecord& requested,
                              MothershipUpgradeAdmissionRecord& recorded,
                              bool& resumed,
                              String *failure = nullptr)
  {
    auto section = db.section();
    resumed = false;
    recorded = {};
    if ((requested.version != 4 && !requested.primaryBalancerHandoff()) ||
        (requested.version == 4 && (!requested.runtimeBPFDelta.empty() ||
          !requested.runtimeBPFDelta.sourceSHA256.empty() || !requested.runtimeBPFDelta.targetSHA256.empty())) ||
        requested.clusterUUID == 0 || requested.operationID == 0 ||
        (requested.eligible && requested.approvedPath == uint8_t(MothershipUpgradePath::sameLogicalRollout) &&
         !requested.runtimeBPFInventoryIdentical && !requested.primaryBalancerHandoff()) ||
        requested.authorityGeneration == 0 || requested.masterUUID == 0 || requested.masterBootNs <= 0 ||
        requested.observationReceiptVersion == 0 || requested.sourceReleaseID.empty() ||
        !prodigyIsSHA256HexDigest(requested.sourceBundleSHA256) ||
        !prodigyIsSHA256HexDigest(requested.sourceContractSHA256) ||
        !prodigyIsSHA256HexDigest(requested.sourceProdigySHA256) ||
        !prodigyIsSHA256HexDigest(requested.sourceMothershipSHA256) ||
        !prodigyIsSHA256HexDigest(requested.targetBundleSHA256) ||
        !prodigyIsSHA256HexDigest(requested.targetContractSHA256) ||
        !prodigyIsSHA256HexDigest(requested.semanticObservationSHA256) ||
        !prodigyIsSHA256HexDigest(requested.observationReportSHA256) ||
        !prodigyIsSHA256HexDigest(requested.plannerInputSHA256) ||
        requested.approvedPath > uint8_t(MothershipUpgradePath::sameLogicalCohortRecovery) || (requested.eligible && requested.approvedPath == 0) ||
        (requested.eligible && requested.approvedPath == uint8_t(MothershipUpgradePath::retiredSeparateClusterMigration)))
    {
      if (failure) failure->assign("upgrade admission record is invalid"_ctv);
      return false;
    }
    String clusterKey = {}; clusterKey.assignItoh(requested.clusterUUID);
    String operationKey = {}; operationKey.assignItoh(requested.operationID);
    String key = {}; key.append(clusterKey); key.append('/'); key.append(operationKey);
    String encoded = {}, readFailure = {};
    if (db.read(upgradeAdmissionsColumnFamily, key, encoded, &readFailure))
    {
      if (!BitseryEngine::deserializeSafe(encoded, recorded) ||
          !upgradeAdmissionRequestIdentityMatches(recorded, requested))
      {
        if (failure) failure->assign("upgrade admission operation identity conflicts with existing immutable record"_ctv);
        return false;
      }
      if (recorded.version == requested.version &&
          recorded.runtimeBPFInventoryIdentical == requested.runtimeBPFInventoryIdentical &&
          recorded.observationReceiptVersion == requested.observationReceiptVersion &&
          recorded.observationReportSHA256 == requested.observationReportSHA256 &&
          recorded.plannerInputSHA256 == requested.plannerInputSHA256)
      {
        resumed = true;
        if (failure) failure->clear();
        return true;
      }
      MothershipUpgradeAdmissionRecord replacement = requested;
      replacement.rejectedObservations = recorded.rejectedObservations;
      if (!recorded.eligible)
      {
        MothershipUpgradeRejectedObservation prior = {};
        prior.receiptVersion = recorded.observationReceiptVersion;
        prior.reportSHA256 = recorded.observationReportSHA256;
        prior.plannerInputSHA256 = recorded.plannerInputSHA256;
        prior.firstStopGate = recorded.firstStopGate;
        replacement.rejectedObservations.push_back(std::move(prior));
        constexpr size_t maximumRejectedObservations = 16;
        if (replacement.rejectedObservations.size() > maximumRejectedObservations)
          replacement.rejectedObservations.erase(replacement.rejectedObservations.begin());
      }
      BitseryEngine::serialize(encoded, replacement);
      if (!db.write(upgradeAdmissionsColumnFamily, key, encoded, failure)) return false;
      recorded = std::move(replacement);
      if (failure) failure->clear();
      return true;
    }
    if (!readFailure.equal("record not found"_ctv))
    {
      if (failure) *failure = readFailure;
      return false;
    }
    BitseryEngine::serialize(encoded, requested);
    if (!db.write(upgradeAdmissionsColumnFamily, key, encoded, failure)) return false;
    recorded = requested;
    if (failure) failure->clear();
    return true;
  }

  bool loadUpgradeAdmission(uint128_t clusterUUID,
                            uint128_t operationID,
                            MothershipUpgradeAdmissionRecord& record,
                            String *failure = nullptr)
  {
    record = {};
    if (clusterUUID == 0 || operationID == 0)
    {
      if (failure) failure->assign("upgrade admission cluster and operation IDs are required"_ctv);
      return false;
    }
    String clusterKey = {}, operationKey = {}, key = {}, encoded = {};
    clusterKey.assignItoh(clusterUUID); operationKey.assignItoh(operationID);
    key.append(clusterKey); key.append('/'); key.append(operationKey);
    if (!db.read(upgradeAdmissionsColumnFamily, key, encoded, failure)) return false;
    if (!BitseryEngine::deserializeSafe(encoded, record) || (record.version != 3 && record.version != 4 && !record.primaryBalancerHandoff()) ||
        record.clusterUUID != clusterUUID || record.operationID != operationID)
    {
      record = {};
      if (failure) failure->assign("upgrade admission record is stale or predates semantic binding; re-plan with a new operation ID"_ctv);
      return false;
    }
    if (failure) failure->clear();
    return true;
  }

  bool recordApprovedClusterBundle(uint128_t clusterUUID, const String& digest, uint64_t bytes,
                                   String *failure = nullptr)
  {
    auto section = db.section();
    if (clusterUUID == 0 || !prodigyIsSHA256HexDigest(digest) || bytes == 0) {
      if (failure) failure->assign("approved cluster bundle receipt is invalid"_ctv); return false;
    }
    String clusterKey = {}, key = {}, encoded = {}, readFailure = {};
    clusterKey.assignItoh(clusterUUID); key.append(clusterKey); key.append('/'); key.append(digest);
    MothershipClusterApprovedBundleReceipt receipt;
    if (db.read(approvedClusterBundlesColumnFamily, key, encoded, &readFailure)) {
      if (!BitseryEngine::deserializeSafe(encoded, receipt) || receipt.version != 1 ||
          receipt.clusterUUID != clusterUUID || receipt.bundleSHA256 != digest || receipt.bundleBytes != bytes) {
        if (failure) failure->assign("approved cluster bundle receipt conflicts with immutable digest"_ctv);
        return false;
      }
      if (failure) failure->clear(); return true;
    }
    if (!readFailure.equal("record not found"_ctv)) { if (failure) *failure = readFailure; return false; }
    receipt.clusterUUID = clusterUUID; receipt.bundleSHA256 = digest; receipt.bundleBytes = bytes;
    BitseryEngine::serialize(encoded, receipt);
    return db.write(approvedClusterBundlesColumnFamily, key, encoded, failure);
  }

  bool loadApprovedClusterBundle(uint128_t clusterUUID, const String& digest,
                                 MothershipClusterApprovedBundleReceipt& receipt,
                                 String *failure = nullptr)
  {
    receipt = {}; if (clusterUUID == 0 || !prodigyIsSHA256HexDigest(digest)) {
      if (failure) failure->assign("approved cluster bundle receipt key is invalid"_ctv); return false;
    }
    String clusterKey = {}, key = {}, encoded = {}; clusterKey.assignItoh(clusterUUID);
    key.append(clusterKey); key.append('/'); key.append(digest);
    if (!db.read(approvedClusterBundlesColumnFamily, key, encoded, failure)) return false;
    if (!BitseryEngine::deserializeSafe(encoded, receipt) || receipt.version != 1 ||
        receipt.clusterUUID != clusterUUID || receipt.bundleSHA256 != digest || receipt.bundleBytes == 0) {
      receipt = {}; if (failure) failure->assign("approved cluster bundle receipt is corrupt"_ctv); return false;
    }
    if (failure) failure->clear(); return true;
  }

  static bool remoteRuntimeRecoveryMemberIdentityValid(const MothershipRemoteRuntimeRecoveryMember& member)
  {
    if (member.machineUUID == 0 || member.linuxMachineID.size() != 32 || !remoteRuntimeRecoveryBootIDValid(member.bootID) ||
        member.sourceProcessPID <= 1 || member.sourceProcessStartTicks == 0) return false;
    for (uint64_t index = 0; index < member.linuxMachineID.size(); ++index)
      if (!((member.linuxMachineID[index] >= '0' && member.linuxMachineID[index] <= '9') ||
            (member.linuxMachineID[index] >= 'a' && member.linuxMachineID[index] <= 'f'))) return false;
    return true;
  }

  static bool remoteRuntimeRecoveryBootIDValid(const String& bootID)
  {
    if (bootID.size() != 36) return false;
    for (uint64_t index = 0; index < bootID.size(); ++index)
    {
      if (index == 8 || index == 13 || index == 18 || index == 23)
      { if (bootID[index] != '-') return false; continue; }
      if (!((bootID[index] >= '0' && bootID[index] <= '9') ||
            (bootID[index] >= 'a' && bootID[index] <= 'f'))) return false;
    }
    return true;
  }

  static bool remoteRuntimeRecoveryMemberProofSealed(const MothershipRemoteRuntimeRecoveryMember& member)
  {
    return prodigyIsSHA256HexDigest(member.stateSHA256) &&
           prodigyIsSHA256HexDigest(member.secretsSHA256) &&
           prodigyIsSHA256HexDigest(member.containerInventorySHA256) &&
           prodigyIsSHA256HexDigest(member.privateLoaderSHA256) &&
           prodigyIsSHA256HexDigest(member.retainedNetworkSHA256);
  }

  static uint32_t remoteRuntimeRecoveryPhaseReceiptCount(MothershipRemoteRuntimeRecoveryPhase phase)
  {
    if (phase == MothershipRemoteRuntimeRecoveryPhase::abortedBeforeInstallation) return 4;
    return uint32_t(phase);
  }

  static bool remoteRuntimeRecoveryTerminal(MothershipRemoteRuntimeRecoveryPhase phase)
  {
    return phase == MothershipRemoteRuntimeRecoveryPhase::completed ||
           phase == MothershipRemoteRuntimeRecoveryPhase::withdrawnBeforeFence ||
           phase == MothershipRemoteRuntimeRecoveryPhase::abortedBeforeInstallation;
  }

  static void remoteRuntimeRecoveryOperationMarker(uint128_t operationID, uint128_t machineUUID,
                                                    MothershipRemoteRuntimeRecoveryPhase phase, String& marker)
  {
    String operation = {}, machine = {}, phaseNumber = {};
    operation.assignItoh(operationID); machine.assignItoh(machineUUID); phaseNumber.assignItoh(uint64_t(phase));
    marker.assign("remote-runtime-recovery/"_ctv); marker.append(operation); marker.append('/');
    marker.append(machine); marker.append('/'); marker.append(phaseNumber);
  }

  static bool remoteRuntimeRecoveryMemberReceiptsValid(const MothershipRemoteRuntimeRecoveryCohortRecord& record,
                                                        const MothershipRemoteRuntimeRecoveryMember& member)
  {
    const uint32_t expectedReceiptCount = record.phase == MothershipRemoteRuntimeRecoveryPhase::withdrawnBeforeFence ?
        uint32_t(member.phaseReceipts.size()) : remoteRuntimeRecoveryPhaseReceiptCount(record.phase);
    if (member.phaseReceipts.size() != expectedReceiptCount ||
        (record.phase == MothershipRemoteRuntimeRecoveryPhase::withdrawnBeforeFence && expectedReceiptCount > 1)) return false;
    for (uint32_t index = 0; index < member.phaseReceipts.size(); ++index)
    {
      const auto& receipt = member.phaseReceipts[index];
      String expected = {};
      const auto receiptPhase = record.phase == MothershipRemoteRuntimeRecoveryPhase::abortedBeforeInstallation && index == 3 ?
          MothershipRemoteRuntimeRecoveryPhase::abortedBeforeInstallation : MothershipRemoteRuntimeRecoveryPhase(index + 1);
      remoteRuntimeRecoveryOperationMarker(record.operationID, member.machineUUID,
                                            receiptPhase, expected);
      if (receipt.operationMarker != expected || !prodigyIsSHA256HexDigest(receipt.receiptSHA256)) return false;
    }
    return true;
  }

  static bool remoteRuntimeRecoveryIdentityMatches(const MothershipRemoteRuntimeRecoveryCohortRecord& lhs,
                                                   const MothershipRemoteRuntimeRecoveryCohortRecord& rhs)
  {
    if (lhs.version != 3 || rhs.version != 3 || lhs.clusterUUID != rhs.clusterUUID ||
        lhs.operationID != rhs.operationID || lhs.runtimeRoot != rhs.runtimeRoot ||
        lhs.authorityGeneration != rhs.authorityGeneration ||
        lhs.cohortInterruptionAccepted != rhs.cohortInterruptionAccepted || lhs.topologySHA256 != rhs.topologySHA256 ||
        lhs.admissionRecordSHA256 != rhs.admissionRecordSHA256 ||
        lhs.sourceBundleSHA256 != rhs.sourceBundleSHA256 || lhs.sourceContractSHA256 != rhs.sourceContractSHA256 ||
        lhs.sourceProdigySHA256 != rhs.sourceProdigySHA256 || lhs.sourceMothershipSHA256 != rhs.sourceMothershipSHA256 ||
        lhs.targetBundleSHA256 != rhs.targetBundleSHA256 || lhs.targetContractSHA256 != rhs.targetContractSHA256 ||
        lhs.targetProdigySHA256 != rhs.targetProdigySHA256 || lhs.targetMothershipSHA256 != rhs.targetMothershipSHA256 ||
        lhs.members.size() != rhs.members.size()) return false;
    for (uint32_t index = 0; index < lhs.members.size(); ++index)
    {
      const auto& left = lhs.members[index]; const auto& right = rhs.members[index];
      if (left.machineUUID != right.machineUUID || left.linuxMachineID != right.linuxMachineID ||
          left.bootID != right.bootID || left.sourceProcessPID != right.sourceProcessPID ||
          left.sourceProcessStartTicks != right.sourceProcessStartTicks) return false;
    }
    return true;
  }

  static bool remoteRuntimeRecoveryCohortValid(const MothershipRemoteRuntimeRecoveryCohortRecord& record)
  {
    if (record.version != 3 || record.runtimeRoot.empty() || record.runtimeRoot[0] != '/' ||
        record.authorityGeneration == 0 || !record.cohortInterruptionAccepted || record.clusterUUID == 0 || record.operationID == 0 || record.members.size() != 3 ||
        (uint8_t(record.phase) > uint8_t(MothershipRemoteRuntimeRecoveryPhase::withdrawnBeforeFence) &&
         record.phase != MothershipRemoteRuntimeRecoveryPhase::abortedBeforeInstallation) ||
        !prodigyIsSHA256HexDigest(record.topologySHA256) || !prodigyIsSHA256HexDigest(record.admissionRecordSHA256) ||
        !prodigyIsSHA256HexDigest(record.sourceBundleSHA256) ||
        !prodigyIsSHA256HexDigest(record.sourceContractSHA256) || !prodigyIsSHA256HexDigest(record.sourceProdigySHA256) ||
        !prodigyIsSHA256HexDigest(record.sourceMothershipSHA256) || !prodigyIsSHA256HexDigest(record.targetBundleSHA256) ||
        !prodigyIsSHA256HexDigest(record.targetContractSHA256) || !prodigyIsSHA256HexDigest(record.targetProdigySHA256) ||
        !prodigyIsSHA256HexDigest(record.targetMothershipSHA256)) return false;
    bool allProofs = true;
    for (uint32_t index = 0; index < record.members.size(); ++index)
    {
      if (!remoteRuntimeRecoveryMemberIdentityValid(record.members[index])) return false;
      for (uint32_t prior = 0; prior < index; ++prior)
        if (record.members[prior].machineUUID == record.members[index].machineUUID ||
            record.members[prior].linuxMachineID == record.members[index].linuxMachineID) return false;
      const auto& member = record.members[index];
      const bool anyProof = !member.stateSHA256.empty() || !member.secretsSHA256.empty() ||
                            !member.containerInventorySHA256.empty() || !member.privateLoaderSHA256.empty() ||
                            !member.retainedNetworkSHA256.empty();
      if (anyProof && !remoteRuntimeRecoveryMemberProofSealed(member)) return false;
      allProofs = allProofs && remoteRuntimeRecoveryMemberProofSealed(member);
      const bool withdrawn = record.phase == MothershipRemoteRuntimeRecoveryPhase::withdrawnBeforeFence;
      const bool aborted = record.phase == MothershipRemoteRuntimeRecoveryPhase::abortedBeforeInstallation;
      if (!remoteRuntimeRecoveryMemberReceiptsValid(record, member) ||
          (withdrawn && (anyProof || member.targetRuntimeInstalled)) ||
          (!withdrawn && !aborted && uint8_t(record.phase) < uint8_t(MothershipRemoteRuntimeRecoveryPhase::frozen) && anyProof) ||
          (aborted && member.targetRuntimeInstalled) ||
          (!withdrawn && !aborted && uint8_t(record.phase) < uint8_t(MothershipRemoteRuntimeRecoveryPhase::installed) && member.targetRuntimeInstalled) ||
          (!withdrawn && !aborted && uint8_t(record.phase) >= uint8_t(MothershipRemoteRuntimeRecoveryPhase::installed) && !member.targetRuntimeInstalled)) return false;
    }
    if (record.phase != MothershipRemoteRuntimeRecoveryPhase::withdrawnBeforeFence &&
        (record.phase == MothershipRemoteRuntimeRecoveryPhase::abortedBeforeInstallation ||
         uint8_t(record.phase) >= uint8_t(MothershipRemoteRuntimeRecoveryPhase::frozen)) &&
        !allProofs) return false;
    return true;
  }

  static bool remoteRuntimeRecoveryAllProofsSealed(const MothershipRemoteRuntimeRecoveryCohortRecord& record)
  {
    return record.members.size() == 3 && std::all_of(record.members.begin(), record.members.end(),
        [](const auto& member) { return remoteRuntimeRecoveryMemberProofSealed(member); });
  }

  static bool remoteRuntimeRecoveryAllMembersInstalled(const MothershipRemoteRuntimeRecoveryCohortRecord& record)
  {
    return record.members.size() == 3 && std::all_of(record.members.begin(), record.members.end(),
        [](const auto& member) { return member.targetRuntimeInstalled; });
  }

  static void remoteRuntimeRecoveryKey(uint128_t clusterUUID, uint128_t operationID, String& key)
  {
    String cluster = {}, operation = {}; cluster.assignItoh(clusterUUID); operation.assignItoh(operationID);
    key.clear(); key.append(cluster); key.append('/'); key.append(operation);
  }

  static void remoteRuntimeRecoveryHandoffKey(uint128_t clusterUUID, uint128_t parentOperationID, String& key)
  {
    String cluster = {}, parent = {}; cluster.assignItoh(clusterUUID); parent.assignItoh(parentOperationID);
    key.clear(); key.append(cluster); key.append('/'); key.append(parent);
  }

  static bool remoteRuntimeRecoveryRackOnlyTopologyDriftValid(
      const ClusterTopology& declared, const ClusterTopology& observed)
  {
    if (declared.version == 0 || observed.version < declared.version || declared.machines.size() != 3 ||
        observed.machines.size() != declared.machines.size()) return false;
    ClusterTopology normalized = observed;
    normalized.version = declared.version;
    for (uint32_t index = 0; index < declared.machines.size(); ++index)
    {
      const ClusterMachine& expected = declared.machines[index];
      const ClusterMachine& actual = normalized.machines[index];
      if (expected.uuid == 0 || expected.uuid != actual.uuid || !expected.isBrain || !actual.isBrain) return false;
      normalized.machines[index].rackUUID = expected.rackUUID;
    }
    return normalized == declared;
  }

  static const ClusterTopology& remoteRuntimeRecoveryParentTopology(
      const MothershipRemoteRuntimeRecoveryHandoffRecord& handoff)
  {
    // Schema one predates a separately stored parent topology. Its historical
    // declared topology was the parent witness, so preserve that exact wire
    // meaning instead of treating the absent field as a permissive default.
    return handoff.version == 1 ? handoff.declaredTopology : handoff.parentTopology;
  }

  static bool remoteRuntimeRecoveryParentToDeclaredTopologyValid(
      const ClusterTopology& parent, const ClusterTopology& declared)
  {
    if (parent.version == 0 || declared.version < parent.version || parent.machines.size() != 3 ||
        declared.machines.size() != parent.machines.size()) return false;
    // Brain persists hardware observations in the authoritative topology after
    // startup. They can advance without changing the admitted machine's
    // configuration or resource totals; both topology hashes remain sealed.
    bool refreshedHardware = false;
    for (uint32_t index = 0; index < parent.machines.size(); ++index)
    {
      const ClusterMachine& before = parent.machines[index];
      const ClusterMachine& after = declared.machines[index];
      ClusterMachine normalized = after;
      normalized.hardware = before.hardware;
      if (normalized != before) return false;
      if (after.hardware != before.hardware)
      {
        if (after.hardware.collectedAtMs <= 0 || after.hardware.collectedAtMs <= before.hardware.collectedAtMs ||
            !prodigyMachineHardwareInventoryReady(after.hardware)) return false;
        refreshedHardware = true;
      }
    }
    return !refreshedHardware || declared.version > parent.version;
  }

  static bool remoteRuntimeRecoveryHandoffValid(const MothershipRemoteRuntimeRecoveryHandoffRecord& handoff)
  {
    if ((handoff.version != 1 && handoff.version != 2 && handoff.version != 3) || handoff.clusterUUID == 0 || handoff.parentOperationID == 0 ||
        handoff.childOperationID == 0 || handoff.parentOperationID == handoff.childOperationID ||
        !prodigyIsSHA256HexDigest(handoff.parentCohortSHA256) ||
        !prodigyIsSHA256HexDigest(handoff.childAdmissionSHA256) ||
        !prodigyIsSHA256HexDigest(handoff.childCohortSHA256) ||
        handoff.restorationReceiptSHA256.size() != 3 ||
        !remoteRuntimeRecoveryParentToDeclaredTopologyValid(remoteRuntimeRecoveryParentTopology(handoff), handoff.declaredTopology) ||
        !remoteRuntimeRecoveryRackOnlyTopologyDriftValid(handoff.declaredTopology, handoff.observedTopology)) return false;
    for (uint32_t index = 0; index < handoff.restorationReceiptSHA256.size(); ++index)
    {
      if (!prodigyIsSHA256HexDigest(handoff.restorationReceiptSHA256[index])) return false;
    }
    if (handoff.version < 3) return true;
    if (handoff.kind != MothershipRemoteRuntimeRecoveryHandoffRecord::Kind::frozenBeforeInstallation &&
        handoff.kind != MothershipRemoteRuntimeRecoveryHandoffRecord::Kind::activationStarted) return false;
    if (handoff.kind == MothershipRemoteRuntimeRecoveryHandoffRecord::Kind::frozenBeforeInstallation)
      return handoff.parentRequestSHA256.empty() && handoff.parentStartupRequestSHA256.empty() && handoff.parentStartupWitnessesSHA256.empty();
    return prodigyIsSHA256HexDigest(handoff.parentRequestSHA256) &&
           prodigyIsSHA256HexDigest(handoff.parentStartupRequestSHA256) &&
           prodigyIsSHA256HexDigest(handoff.parentStartupWitnessesSHA256);
  }

  static bool remoteRuntimeRecoveryInitialCohortDigest(
      const MothershipRemoteRuntimeRecoveryCohortRecord& cohort, String& digest, String *failure = nullptr)
  {
    auto initial = cohort;
    initial.phase = MothershipRemoteRuntimeRecoveryPhase::admitted;
    for (auto& member : initial.members)
    {
      member.stateSHA256.clear(); member.secretsSHA256.clear(); member.containerInventorySHA256.clear();
      member.privateLoaderSHA256.clear(); member.retainedNetworkSHA256.clear();
      member.targetRuntimeInstalled = false; member.phaseReceipts.clear();
    }
    String bytes = {};
    return BitseryEngine::serialize(bytes, initial) && prodigyComputeSHA256Hex(bytes, digest, failure);
  }

  // This digest authorizes only the stopped-cohort successor. It cannot be
  // mistaken for a serialized ordinary upgrade admission. Bind the immutable
  // parent and the child's initial identities, including its fresh boots.
  static bool remoteRuntimeRecoveryActivationBindingDigest(
      const MothershipRemoteRuntimeRecoveryCohortRecord& parent,
      const MothershipRemoteRuntimeRecoveryCohortRecord& child,
      String& digest, String *failure = nullptr)
  {
    auto parentCopy = parent, childCopy = child;
    childCopy.admissionRecordSHA256.clear();
    String parentBytes = {}, childDigest = {};
    if (!BitseryEngine::serialize(parentBytes, parentCopy) ||
        !remoteRuntimeRecoveryInitialCohortDigest(childCopy, childDigest, failure)) return false;
    String binding = {};
    binding.assign("prodigy-remote-runtime-activation-successor-v1"_ctv);
    binding.append('\0'); binding.append(parentBytes); binding.append('\0'); binding.append(childDigest);
    return prodigyComputeSHA256Hex(binding, digest, failure);
  }

  bool admitRemoteRuntimeRecoveryCohort(const MothershipRemoteRuntimeRecoveryCohortRecord& requested,
                                        const MothershipProdigyCluster& cluster,
                                        MothershipRemoteRuntimeRecoveryCohortRecord& recorded,
                                        bool& resumed, String *failure = nullptr)
  {
    recorded = {}; resumed = false;
    RemoteRuntimeRecoveryLock lock = {};
    if (!lockRemoteRuntimeRecovery(lock, failure)) return false;
    if (!remoteRuntimeRecoveryCohortValid(requested) ||
        requested.phase != MothershipRemoteRuntimeRecoveryPhase::admitted ||
        cluster.clusterUUID != requested.clusterUUID || cluster.deploymentMode != MothershipClusterDeploymentMode::remote ||
        cluster.provider != MothershipClusterProvider::vultr || cluster.nBrains != 3 || cluster.topology.machines.size() != 3 ||
        cluster.remoteProdigyPath != requested.runtimeRoot)
    {
      if (failure) failure->assign("remote runtime recovery cohort is invalid"_ctv);
      return false;
    }
    ClusterTopology topology = cluster.topology;
    String topologyBytes = {}, topologySHA256 = {};
    if (!BitseryEngine::serialize(topologyBytes, topology) ||
        !prodigyComputeSHA256Hex(topologyBytes, topologySHA256, failure) || topologySHA256 != requested.topologySHA256)
    {
      if (failure && failure->empty()) failure->assign("remote runtime recovery topology binding differs"_ctv);
      return false;
    }
    for (uint32_t index = 0; index < requested.members.size(); ++index)
    {
      const ClusterMachine& machine = cluster.topology.machines[index];
      if (machine.uuid != requested.members[index].machineUUID || !machine.isBrain)
      {
        if (failure) failure->assign("remote runtime recovery member order is not the registered Brain topology"_ctv);
        return false;
      }
    }
    MothershipUpgradeAdmissionRecord admission = {};
    String admissionBytes = {}, admissionSHA256 = {};
    if (!loadUpgradeAdmission(requested.clusterUUID, requested.operationID, admission, failure) || !admission.eligible ||
        (admission.approvedPath != uint8_t(MothershipUpgradePath::sameLogicalRollout) &&
         admission.approvedPath != uint8_t(MothershipUpgradePath::sameLogicalCohortRecovery)) ||
        admission.authorityGeneration != requested.authorityGeneration ||
        admission.sourceBundleSHA256 != requested.sourceBundleSHA256 ||
        admission.sourceContractSHA256 != requested.sourceContractSHA256 || admission.sourceProdigySHA256 != requested.sourceProdigySHA256 ||
        admission.sourceMothershipSHA256 != requested.sourceMothershipSHA256 ||
        admission.targetBundleSHA256 != requested.targetBundleSHA256 || admission.targetContractSHA256 != requested.targetContractSHA256 ||
        !BitseryEngine::serialize(admissionBytes, admission) ||
        !prodigyComputeSHA256Hex(admissionBytes, admissionSHA256, failure) || admissionSHA256 != requested.admissionRecordSHA256)
    {
      if (failure && failure->empty()) failure->assign("remote runtime recovery admission does not bind the requested artifacts"_ctv);
      return false;
    }
    String key = {}, encoded = {}, readFailure = {}; remoteRuntimeRecoveryKey(requested.clusterUUID, requested.operationID, key);
    if (db.read(remoteRuntimeRecoveryCohortsColumnFamily, key, encoded, &readFailure))
    {
      if (!BitseryEngine::deserializeSafe(encoded, recorded) || !remoteRuntimeRecoveryCohortValid(recorded) ||
          !remoteRuntimeRecoveryIdentityMatches(recorded, requested))
      {
        if (failure) failure->assign("remote runtime recovery operation identity conflicts with existing record"_ctv);
        return false;
      }
      resumed = true; if (failure) failure->clear(); return true;
    }
    if (!readFailure.equal("record not found"_ctv)) { if (failure) *failure = readFailure; return false; }
    Vector<String> existingCohorts = {};
    if (!db.listValues(remoteRuntimeRecoveryCohortsColumnFamily, existingCohorts, failure)) return false;
    for (const auto& bytes : existingCohorts)
    {
      MothershipRemoteRuntimeRecoveryCohortRecord other = {};
      if (!BitseryEngine::deserializeSafe(bytes, other) || !remoteRuntimeRecoveryCohortValid(other))
      { if (failure) failure->assign("remote runtime recovery encountered an invalid prior cohort"_ctv); return false; }
      if (other.clusterUUID == requested.clusterUUID && other.operationID != requested.operationID &&
          !remoteRuntimeRecoveryTerminal(other.phase))
      {
        bool superseded = false;
        if ((other.phase == MothershipRemoteRuntimeRecoveryPhase::frozen ||
             other.phase == MothershipRemoteRuntimeRecoveryPhase::activationStarted) &&
            !remoteRuntimeRecoveryParentSuperseded(other, superseded, failure)) return false;
        if (!superseded)
        { if (failure) failure->assign("remote runtime recovery has an unresolved overlapping cohort"_ctv); return false; }
      }
    }
    BitseryEngine::serialize(encoded, requested);
    if (!db.write(remoteRuntimeRecoveryCohortsColumnFamily, key, encoded, failure)) return false;
    recorded = requested; if (failure) failure->clear(); return true;
  }

  bool loadRemoteRuntimeRecoveryCohort(uint128_t clusterUUID, uint128_t operationID,
                                       MothershipRemoteRuntimeRecoveryCohortRecord& record,
                                       String *failure = nullptr)
  {
    record = {}; if (clusterUUID == 0 || operationID == 0) { if (failure) failure->assign("remote runtime recovery cluster and operation IDs are required"_ctv); return false; }
    String key = {}, encoded = {}; remoteRuntimeRecoveryKey(clusterUUID, operationID, key);
    if (!db.read(remoteRuntimeRecoveryCohortsColumnFamily, key, encoded, failure)) return false;
    if (!BitseryEngine::deserializeSafe(encoded, record) || !remoteRuntimeRecoveryCohortValid(record) ||
        record.clusterUUID != clusterUUID || record.operationID != operationID)
    {
      record = {}; if (failure) failure->assign("remote runtime recovery record is invalid"_ctv); return false;
    }
    if (failure) failure->clear(); return true;
  }

  bool loadRemoteRuntimeRecoveryHandoffForChild(
      uint128_t clusterUUID, uint128_t childOperationID,
      MothershipRemoteRuntimeRecoveryHandoffRecord& handoff, String *failure = nullptr)
  {
    handoff = {};
    if (clusterUUID == 0 || childOperationID == 0)
    { if (failure) failure->assign("remote runtime recovery handoff identity is required"_ctv); return false; }
    RemoteRuntimeRecoveryLock lock = {};
    if (!lockRemoteRuntimeRecovery(lock, failure)) return false;
    Vector<String> values = {};
    if (!db.listValues(remoteRuntimeRecoveryHandoffsColumnFamily, values, failure)) return false;
    uint32_t matches = 0;
    for (const String& bytes : values)
    {
      MothershipRemoteRuntimeRecoveryHandoffRecord candidate = {};
      if (!BitseryEngine::deserializeSafe(bytes, candidate) || !remoteRuntimeRecoveryHandoffValid(candidate))
      { if (failure) failure->assign("remote runtime recovery handoff is corrupt or unsupported"_ctv); return false; }
      if (candidate.clusterUUID == clusterUUID && candidate.childOperationID == childOperationID)
      { handoff = std::move(candidate); ++matches; }
    }
    if (matches != 1)
    {
      handoff = {};
      if (failure)
      {
        if (matches) failure->assign("remote runtime recovery child handoff is ambiguous"_ctv);
        else failure->assign("record not found"_ctv);
      }
      return false;
    }
    if (failure) failure->clear();
    return true;
  }

  bool remoteRuntimeRecoveryParentSuperseded(
      const MothershipRemoteRuntimeRecoveryCohortRecord& parent, bool& superseded, String *failure = nullptr)
  {
    auto section = db.section();
    superseded = false;
    if (!remoteRuntimeRecoveryCohortValid(parent) ||
        (parent.phase != MothershipRemoteRuntimeRecoveryPhase::frozen &&
         parent.phase != MothershipRemoteRuntimeRecoveryPhase::activationStarted))
    { if (failure) failure->assign("remote runtime recovery parent is not handoff-eligible"_ctv); return false; }
    String parentBytes = {}, parentSHA256 = {};
    auto parentCopy = parent;
    if (!BitseryEngine::serialize(parentBytes, parentCopy) || !prodigyComputeSHA256Hex(parentBytes, parentSHA256, failure)) return false;
    String handoffKey = {}; remoteRuntimeRecoveryHandoffKey(parent.clusterUUID, parent.operationID, handoffKey);
    String handoffBytes = {}, readFailure = {};
    if (!db.read(remoteRuntimeRecoveryHandoffsColumnFamily, handoffKey, handoffBytes, &readFailure))
    {
      if (readFailure.equal("record not found"_ctv)) { if (failure) failure->clear(); return true; }
      if (failure) *failure = readFailure;
      return false;
    }
    MothershipRemoteRuntimeRecoveryHandoffRecord handoff = {};
    const auto expectedKind = parent.phase == MothershipRemoteRuntimeRecoveryPhase::frozen ?
        MothershipRemoteRuntimeRecoveryHandoffRecord::Kind::frozenBeforeInstallation :
        MothershipRemoteRuntimeRecoveryHandoffRecord::Kind::activationStarted;
    if (!BitseryEngine::deserializeSafe(handoffBytes, handoff) || !remoteRuntimeRecoveryHandoffValid(handoff) ||
        (handoff.version >= 3 && handoff.kind != expectedKind) ||
        handoff.clusterUUID != parent.clusterUUID || handoff.parentOperationID != parent.operationID ||
        handoff.parentCohortSHA256 != parentSHA256)
    { if (failure) failure->assign("remote runtime recovery parent handoff is invalid"_ctv); return false; }
    MothershipRemoteRuntimeRecoveryCohortRecord child = {};
    if (!loadRemoteRuntimeRecoveryCohort(parent.clusterUUID, handoff.childOperationID, child, failure)) return false;
    String childSHA256 = {};
    String parentTopologyBytes = {}, parentTopologySHA256 = {};
    String observedBytes = {}, observedSHA256 = {};
    auto parentTopology = remoteRuntimeRecoveryParentTopology(handoff);
    auto declaredTopology = handoff.declaredTopology;
    auto observedTopology = handoff.observedTopology;
    MothershipUpgradeAdmissionRecord childAdmission = {};
    String childAdmissionBytes = {}, childAdmissionSHA256 = {};
    const bool activatedParent = parent.phase == MothershipRemoteRuntimeRecoveryPhase::activationStarted;
    if (!BitseryEngine::serialize(parentTopologyBytes, parentTopology) || !prodigyComputeSHA256Hex(parentTopologyBytes, parentTopologySHA256, failure) ||
        !BitseryEngine::serialize(observedBytes, observedTopology) || !prodigyComputeSHA256Hex(observedBytes, observedSHA256, failure) ||
        parent.topologySHA256 != parentTopologySHA256 ||
        !remoteRuntimeRecoveryParentToDeclaredTopologyValid(parentTopology, declaredTopology) ||
        !remoteRuntimeRecoveryRackOnlyTopologyDriftValid(declaredTopology, observedTopology) ||
        (!activatedParent && (!loadUpgradeAdmission(parent.clusterUUID, handoff.childOperationID, childAdmission, failure) ||
        !childAdmission.eligible || (childAdmission.approvedPath != uint8_t(MothershipUpgradePath::sameLogicalRollout) &&
         childAdmission.approvedPath != uint8_t(MothershipUpgradePath::sameLogicalCohortRecovery)) ||
        !BitseryEngine::serialize(childAdmissionBytes, childAdmission) ||
        !prodigyComputeSHA256Hex(childAdmissionBytes, childAdmissionSHA256, failure) ||
        childAdmissionSHA256 != handoff.childAdmissionSHA256 || child.admissionRecordSHA256 != childAdmissionSHA256)) ||
        (activatedParent && (!remoteRuntimeRecoveryActivationBindingDigest(parent, child, childAdmissionSHA256, failure) ||
                             childAdmissionSHA256 != handoff.childAdmissionSHA256 ||
                             child.admissionRecordSHA256 != childAdmissionSHA256)) ||
        child.sourceBundleSHA256 != (parent.phase == MothershipRemoteRuntimeRecoveryPhase::frozen ? parent.sourceBundleSHA256 : parent.targetBundleSHA256) ||
        child.sourceContractSHA256 != (parent.phase == MothershipRemoteRuntimeRecoveryPhase::frozen ? parent.sourceContractSHA256 : parent.targetContractSHA256) ||
        child.sourceProdigySHA256 != (parent.phase == MothershipRemoteRuntimeRecoveryPhase::frozen ? parent.sourceProdigySHA256 : parent.targetProdigySHA256) ||
        child.sourceMothershipSHA256 != (parent.phase == MothershipRemoteRuntimeRecoveryPhase::frozen ? parent.sourceMothershipSHA256 : parent.targetMothershipSHA256) ||
        (!activatedParent && (childAdmission.sourceBundleSHA256 != child.sourceBundleSHA256 || childAdmission.sourceContractSHA256 != child.sourceContractSHA256 ||
        childAdmission.sourceProdigySHA256 != child.sourceProdigySHA256 || childAdmission.sourceMothershipSHA256 != child.sourceMothershipSHA256)) ||
        child.topologySHA256 != observedSHA256 ||
        !remoteRuntimeRecoveryInitialCohortDigest(child, childSHA256, failure) || childSHA256 != handoff.childCohortSHA256 ||
        child.phase == MothershipRemoteRuntimeRecoveryPhase::withdrawnBeforeFence ||
        child.phase == MothershipRemoteRuntimeRecoveryPhase::abortedBeforeInstallation)
    { if (failure && failure->empty()) failure->assign("remote runtime recovery child handoff differs"_ctv); return false; }
    for (uint32_t index = 0; index < parent.members.size(); ++index)
      if (parent.members[index].machineUUID != child.members[index].machineUUID ||
          parent.members[index].linuxMachineID != child.members[index].linuxMachineID ||
          (parent.phase == MothershipRemoteRuntimeRecoveryPhase::frozen &&
           (
            parent.members[index].bootID != child.members[index].bootID)))
      { if (failure) failure->assign("remote runtime recovery child handoff source identity differs"_ctv); return false; }
    superseded = true;
    if (failure) failure->clear();
    return true;
  }

  bool validateRemoteRuntimeRecoveryHandoffLocked(
      const MothershipRemoteRuntimeRecoveryHandoffRecord& requested,
      const MothershipProdigyCluster& cluster,
      const MothershipRemoteRuntimeRecoveryCohortRecord& childRequested,
      String *failure = nullptr)
  {
    if (!remoteRuntimeRecoveryParentToDeclaredTopologyValid(remoteRuntimeRecoveryParentTopology(requested), requested.declaredTopology))
    { if (failure) failure->assign("remote runtime recovery handoff parent topology semantic change is invalid"_ctv); return false; }
    if (!remoteRuntimeRecoveryHandoffValid(requested) || !remoteRuntimeRecoveryCohortValid(childRequested) ||
        childRequested.phase != MothershipRemoteRuntimeRecoveryPhase::admitted ||
        cluster.clusterUUID != requested.clusterUUID || cluster.clusterUUID != childRequested.clusterUUID ||
        cluster.deploymentMode != MothershipClusterDeploymentMode::remote || cluster.provider != MothershipClusterProvider::vultr ||
        cluster.nBrains != 3 || cluster.topology != requested.declaredTopology || cluster.remoteProdigyPath != childRequested.runtimeRoot ||
        childRequested.operationID != requested.childOperationID)
    { if (failure) failure->assign("remote runtime recovery handoff request is invalid"_ctv); return false; }
    String parentTopologyBytes = {}, parentTopologySHA256 = {}, observedBytes = {}, observedSHA256 = {};
    auto parentTopology = remoteRuntimeRecoveryParentTopology(requested);
    auto observed = requested.observedTopology, declared = requested.declaredTopology;
    if (!BitseryEngine::serialize(observedBytes, observed) || !prodigyComputeSHA256Hex(observedBytes, observedSHA256, failure) ||
        childRequested.topologySHA256 != observedSHA256)
    { if (failure && failure->empty()) failure->assign("remote runtime recovery handoff observed topology binding differs"_ctv); return false; }
    for (uint32_t index = 0; index < childRequested.members.size(); ++index)
      if (childRequested.members[index].machineUUID != requested.observedTopology.machines[index].uuid)
      { if (failure) failure->assign("remote runtime recovery handoff child member order differs"_ctv); return false; }
    MothershipRemoteRuntimeRecoveryCohortRecord parent = {};
    if (!loadRemoteRuntimeRecoveryCohort(requested.clusterUUID, requested.parentOperationID, parent, failure) ||
        !remoteRuntimeRecoveryAllProofsSealed(parent))
    { if (failure && failure->empty()) failure->assign("remote runtime recovery handoff parent lacks sealed evidence"_ctv); return false; }
    const bool frozenParent = parent.phase == MothershipRemoteRuntimeRecoveryPhase::frozen &&
        !remoteRuntimeRecoveryAllMembersInstalled(parent);
    const bool activatedParent = parent.phase == MothershipRemoteRuntimeRecoveryPhase::activationStarted &&
        remoteRuntimeRecoveryAllMembersInstalled(parent) && requested.version >= 3 &&
        requested.kind == MothershipRemoteRuntimeRecoveryHandoffRecord::Kind::activationStarted;
    if ((!frozenParent && !activatedParent) ||
        (frozenParent && requested.version >= 3 && requested.kind != MothershipRemoteRuntimeRecoveryHandoffRecord::Kind::frozenBeforeInstallation))
    { if (failure) failure->assign("remote runtime recovery handoff parent phase is not eligible"_ctv); return false; }
    String parentBytes = {}, parentSHA256 = {};
    if (!BitseryEngine::serialize(parentTopologyBytes, parentTopology) ||
        !prodigyComputeSHA256Hex(parentTopologyBytes, parentTopologySHA256, failure)) return false;
    auto parentCopy = parent;
    if (!BitseryEngine::serialize(parentBytes, parentCopy) || !prodigyComputeSHA256Hex(parentBytes, parentSHA256, failure)) return false;
    if (requested.parentCohortSHA256 != parentSHA256)
    { if (failure) failure->assign("remote runtime recovery handoff parent cohort digest differs"_ctv); return false; }
    if (parent.topologySHA256 != parentTopologySHA256)
    { if (failure) failure->assign("remote runtime recovery handoff parent topology digest differs"_ctv); return false; }
    if (!remoteRuntimeRecoveryParentToDeclaredTopologyValid(parentTopology, declared))
    { if (failure) failure->assign("remote runtime recovery handoff parent-to-declared topology differs beyond version"_ctv); return false; }
    if ((frozenParent && (parent.sourceBundleSHA256 != childRequested.sourceBundleSHA256 ||
                          parent.sourceContractSHA256 != childRequested.sourceContractSHA256 ||
                          parent.sourceProdigySHA256 != childRequested.sourceProdigySHA256 ||
                          parent.sourceMothershipSHA256 != childRequested.sourceMothershipSHA256)) ||
        (activatedParent && (parent.targetBundleSHA256 != childRequested.sourceBundleSHA256 ||
                             parent.targetContractSHA256 != childRequested.sourceContractSHA256 ||
                             parent.targetProdigySHA256 != childRequested.sourceProdigySHA256 ||
                             parent.targetMothershipSHA256 != childRequested.sourceMothershipSHA256)))
    { if (failure) failure->assign("remote runtime recovery handoff parent source artifact differs"_ctv); return false; }
    for (uint32_t index = 0; index < parent.members.size(); ++index)
      if (parent.members[index].machineUUID != childRequested.members[index].machineUUID ||
          parent.members[index].linuxMachineID != childRequested.members[index].linuxMachineID ||
          (frozenParent && parent.members[index].bootID != childRequested.members[index].bootID))
      { if (failure) failure->assign("remote runtime recovery handoff source machine or boot changed"_ctv); return false; }
    MothershipUpgradeAdmissionRecord admission = {};
    String admissionBytes = {}, admissionSHA256 = {};
    if ((!activatedParent && (!loadUpgradeAdmission(requested.clusterUUID, requested.childOperationID, admission, failure) || !admission.eligible ||
        (admission.approvedPath != uint8_t(MothershipUpgradePath::sameLogicalRollout) &&
         admission.approvedPath != uint8_t(MothershipUpgradePath::sameLogicalCohortRecovery)) ||
        admission.authorityGeneration != childRequested.authorityGeneration ||
        admission.sourceBundleSHA256 != childRequested.sourceBundleSHA256 ||
        admission.sourceContractSHA256 != childRequested.sourceContractSHA256 ||
        admission.sourceProdigySHA256 != childRequested.sourceProdigySHA256 || admission.sourceMothershipSHA256 != childRequested.sourceMothershipSHA256 ||
        admission.targetBundleSHA256 != childRequested.targetBundleSHA256 || admission.targetContractSHA256 != childRequested.targetContractSHA256 ||
        !BitseryEngine::serialize(admissionBytes, admission) || !prodigyComputeSHA256Hex(admissionBytes, admissionSHA256, failure) ||
        admissionSHA256 != requested.childAdmissionSHA256 || childRequested.admissionRecordSHA256 != admissionSHA256)) ||
        (activatedParent && (!remoteRuntimeRecoveryActivationBindingDigest(parent, childRequested, admissionSHA256, failure) ||
                             admissionSHA256 != requested.childAdmissionSHA256 ||
                             childRequested.admissionRecordSHA256 != admissionSHA256)))
    { if (failure && failure->empty()) failure->assign("remote runtime recovery handoff child admission differs"_ctv); return false; }
    String childSHA256 = {};
    if (!remoteRuntimeRecoveryInitialCohortDigest(childRequested, childSHA256, failure) || childSHA256 != requested.childCohortSHA256)
    { if (failure && failure->empty()) failure->assign("remote runtime recovery handoff child cohort differs"_ctv); return false; }
    Vector<String> existingCohorts = {};
    if (!db.listValues(remoteRuntimeRecoveryCohortsColumnFamily, existingCohorts, failure)) return false;
    for (const String& bytes : existingCohorts)
    {
      MothershipRemoteRuntimeRecoveryCohortRecord other = {};
      if (!BitseryEngine::deserializeSafe(bytes, other) || !remoteRuntimeRecoveryCohortValid(other))
      { if (failure) failure->assign("remote runtime recovery handoff encountered an invalid prior cohort"_ctv); return false; }
      if (other.clusterUUID != requested.clusterUUID || remoteRuntimeRecoveryTerminal(other.phase)) continue;
      bool otherSuperseded = false;
      if ((other.phase == MothershipRemoteRuntimeRecoveryPhase::frozen ||
           other.phase == MothershipRemoteRuntimeRecoveryPhase::activationStarted) &&
          !remoteRuntimeRecoveryParentSuperseded(other, otherSuperseded, failure)) return false;
      if (otherSuperseded) continue;
      if (other.operationID != requested.parentOperationID && other.operationID != requested.childOperationID)
      { if (failure) failure->assign("remote runtime recovery handoff has an unresolved overlapping cohort"_ctv); return false; }
    }
    Vector<String> existingHandoffs = {};
    if (!db.listValues(remoteRuntimeRecoveryHandoffsColumnFamily, existingHandoffs, failure)) return false;
    for (const String& bytes : existingHandoffs)
    {
      MothershipRemoteRuntimeRecoveryHandoffRecord other = {};
      if (!BitseryEngine::deserializeSafe(bytes, other) || !remoteRuntimeRecoveryHandoffValid(other))
      { if (failure) failure->assign("remote runtime recovery handoff is corrupt or unsupported"_ctv); return false; }
      if (other.clusterUUID != requested.clusterUUID) continue;
      if (other.parentOperationID == requested.parentOperationID && other.childOperationID != requested.childOperationID)
      { if (failure) failure->assign("remote runtime recovery handoff parent already has a different child"_ctv); return false; }
      if (other.childOperationID == requested.childOperationID && other.parentOperationID != requested.parentOperationID)
      { if (failure) failure->assign("remote runtime recovery handoff child already has a different parent"_ctv); return false; }
    }
    // A successor may extend an existing handoff (frozen -> activation-started
    // -> successor).  It is a cycle only when the requested child already has
    // a descendant path back to the requested parent.
    uint128_t descendant = requested.childOperationID;
    for (uint32_t depth = 0; depth <= existingHandoffs.size(); ++depth)
    {
      bool found = false;
      for (const String& bytes : existingHandoffs)
      {
        MothershipRemoteRuntimeRecoveryHandoffRecord other = {};
        if (!BitseryEngine::deserializeSafe(bytes, other) || !remoteRuntimeRecoveryHandoffValid(other))
        { if (failure) failure->assign("remote runtime recovery handoff is corrupt or unsupported"_ctv); return false; }
        if (other.clusterUUID != requested.clusterUUID || other.parentOperationID != descendant) continue;
        if (other.childOperationID == requested.parentOperationID)
        { if (failure) failure->assign("remote runtime recovery handoff cycle is invalid"_ctv); return false; }
        descendant = other.childOperationID;
        found = true;
        break;
      }
      if (!found) break;
      // More edges than the finite handoff set means we revisited a node.
      // Reject even if that pre-existing cycle does not contain the requested
      // parent: its successor relation is not a trustworthy lineage.
      if (depth == existingHandoffs.size())
      { if (failure) failure->assign("remote runtime recovery handoff cycle is invalid"_ctv); return false; }
    }
    String parentKey = {}, encoded = {}, readFailure = {};
    remoteRuntimeRecoveryHandoffKey(requested.clusterUUID, requested.parentOperationID, parentKey);
    if (db.read(remoteRuntimeRecoveryHandoffsColumnFamily, parentKey, encoded, &readFailure))
    {
      MothershipRemoteRuntimeRecoveryHandoffRecord existing = {};
      String existingBytes = {}, requestedBytes = {}; auto requestedCopy = requested;
      if (!BitseryEngine::deserializeSafe(encoded, existing) || !remoteRuntimeRecoveryHandoffValid(existing) ||
          !BitseryEngine::serialize(existingBytes, existing) || !BitseryEngine::serialize(requestedBytes, requestedCopy) || existingBytes != requestedBytes)
      { if (failure) failure->assign("remote runtime recovery handoff parent already has a different child"_ctv); return false; }
    }
    else if (!readFailure.equal("record not found"_ctv)) { if (failure) *failure = readFailure; return false; }
    String childKey = {}, childBytes = {}, childReadFailure = {};
    remoteRuntimeRecoveryKey(requested.clusterUUID, requested.childOperationID, childKey);
    if (db.read(remoteRuntimeRecoveryCohortsColumnFamily, childKey, childBytes, &childReadFailure))
    {
      MothershipRemoteRuntimeRecoveryCohortRecord existing = {};
      if (!BitseryEngine::deserializeSafe(childBytes, existing) || !remoteRuntimeRecoveryCohortValid(existing) ||
          !remoteRuntimeRecoveryIdentityMatches(existing, childRequested))
      { if (failure) failure->assign("remote runtime recovery handoff child cohort conflicts"_ctv); return false; }
    }
    else if (!childReadFailure.equal("record not found"_ctv)) { if (failure) *failure = childReadFailure; return false; }
    if (failure) failure->clear();
    return true;
  }

  bool validateRemoteRuntimeRecoveryHandoff(
      const MothershipRemoteRuntimeRecoveryHandoffRecord& requested,
      const MothershipProdigyCluster& cluster,
      const MothershipRemoteRuntimeRecoveryCohortRecord& childRequested,
      String *failure = nullptr)
  {
    RemoteRuntimeRecoveryLock lock = {};
    return lockRemoteRuntimeRecovery(lock, failure) &&
        validateRemoteRuntimeRecoveryHandoffLocked(requested, cluster, childRequested, failure);
  }

  bool admitRemoteRuntimeRecoveryHandoff(
      const MothershipRemoteRuntimeRecoveryHandoffRecord& requested,
      const MothershipProdigyCluster& cluster,
      const MothershipRemoteRuntimeRecoveryCohortRecord& childRequested,
      MothershipRemoteRuntimeRecoveryHandoffRecord& handoffRecorded,
      MothershipRemoteRuntimeRecoveryCohortRecord& childRecorded,
      bool& resumed, String *failure = nullptr)
  {
    handoffRecorded = {}; childRecorded = {}; resumed = false;
    RemoteRuntimeRecoveryLock lock = {};
    if (!lockRemoteRuntimeRecovery(lock, failure) ||
        !validateRemoteRuntimeRecoveryHandoffLocked(requested, cluster, childRequested, failure)) return false;
    String parentKey = {}, encoded = {}, readFailure = {};
    remoteRuntimeRecoveryHandoffKey(requested.clusterUUID, requested.parentOperationID, parentKey);
    if (db.read(remoteRuntimeRecoveryHandoffsColumnFamily, parentKey, encoded, &readFailure))
    {
      MothershipRemoteRuntimeRecoveryHandoffRecord existing = {};
      String existingBytes = {}, requestedBytes = {}; auto requestedCopy = requested;
      if (!BitseryEngine::deserializeSafe(encoded, existing) || !remoteRuntimeRecoveryHandoffValid(existing) ||
          !BitseryEngine::serialize(existingBytes, existing) || !BitseryEngine::serialize(requestedBytes, requestedCopy) || existingBytes != requestedBytes)
      { if (failure) failure->assign("remote runtime recovery handoff parent already has a different child"_ctv); return false; }
      handoffRecorded = existing;
    }
    else if (!readFailure.equal("record not found"_ctv)) { if (failure) *failure = readFailure; return false; }
    else
    {
      BitseryEngine::serialize(encoded, requested);
      if (!db.write(remoteRuntimeRecoveryHandoffsColumnFamily, parentKey, encoded, failure)) return false;
      handoffRecorded = requested;
    }
    String childKey = {}, childBytes = {}, childReadFailure = {};
    remoteRuntimeRecoveryKey(requested.clusterUUID, requested.childOperationID, childKey);
    if (db.read(remoteRuntimeRecoveryCohortsColumnFamily, childKey, childBytes, &childReadFailure))
    {
      MothershipRemoteRuntimeRecoveryCohortRecord existing = {};
      if (!BitseryEngine::deserializeSafe(childBytes, existing) || !remoteRuntimeRecoveryCohortValid(existing) ||
          !remoteRuntimeRecoveryIdentityMatches(existing, childRequested))
      { if (failure) failure->assign("remote runtime recovery handoff child cohort conflicts"_ctv); return false; }
      childRecorded = existing; resumed = true;
    }
    else if (!childReadFailure.equal("record not found"_ctv)) { if (failure) *failure = childReadFailure; return false; }
    else
    {
      BitseryEngine::serialize(childBytes, childRequested);
      if (!db.write(remoteRuntimeRecoveryCohortsColumnFamily, childKey, childBytes, failure)) return false;
      childRecorded = childRequested;
    }
    if (failure) failure->clear();
    return true;
  }

  // Ordinary upgrade admission uses this read-only interlock before it starts
  // another process cohort.  Scan under the same lock and validate every
  // record exactly as cohort admission does, so corrupt unrelated durable
  // state cannot be mistaken for an empty recovery set.
  bool remoteRuntimeRecoveryPending(uint128_t clusterUUID, bool& pending, String *failure = nullptr)
  {
    pending = false;
    if (clusterUUID == 0)
    {
      if (failure) failure->assign("remote runtime recovery cluster ID is required"_ctv);
      return false;
    }
    RemoteRuntimeRecoveryLock lock = {};
    if (!lockRemoteRuntimeRecovery(lock, failure)) return false;
    Vector<String> cohorts = {};
    if (!db.listValues(remoteRuntimeRecoveryCohortsColumnFamily, cohorts, failure)) return false;
    for (const String& bytes : cohorts)
    {
      MothershipRemoteRuntimeRecoveryCohortRecord record = {};
      if (!BitseryEngine::deserializeSafe(bytes, record) || !remoteRuntimeRecoveryCohortValid(record))
      {
        if (failure) failure->assign("remote runtime recovery encountered an invalid prior cohort"_ctv);
        return false;
      }
      if (record.clusterUUID == clusterUUID && !remoteRuntimeRecoveryTerminal(record.phase))
      {
        bool superseded = false;
        if ((record.phase == MothershipRemoteRuntimeRecoveryPhase::frozen ||
             record.phase == MothershipRemoteRuntimeRecoveryPhase::activationStarted) &&
            !remoteRuntimeRecoveryParentSuperseded(record, superseded, failure)) return false;
        if (!superseded) pending = true;
      }
    }
    if (failure) failure->clear();
    return true;
  }

  // This is deliberately not an ordinary phase transition: a controller may
  // abandon only a cohort for which it has proved that no fence (and therefore
  // no frozen-process evidence or target install) was produced.  Retain the
  // admitted identity and an optional staging receipt for audit/replay, while
  // making the terminal record non-blocking for a fresh operation.
  bool withdrawRemoteRuntimeRecoveryCohort(uint128_t clusterUUID, uint128_t operationID,
                                           MothershipRemoteRuntimeRecoveryCohortRecord& recorded,
                                           String *failure = nullptr)
  {
    recorded = {};
    if (clusterUUID == 0 || operationID == 0)
    {
      if (failure) failure->assign("remote runtime recovery cluster and operation IDs are required"_ctv);
      return false;
    }
    RemoteRuntimeRecoveryLock lock = {};
    if (!lockRemoteRuntimeRecovery(lock, failure)) return false;
    MothershipRemoteRuntimeRecoveryCohortRecord current = {};
    if (!loadRemoteRuntimeRecoveryCohort(clusterUUID, operationID, current, failure)) return false;
    if (current.phase == MothershipRemoteRuntimeRecoveryPhase::withdrawnBeforeFence)
    {
      recorded = current;
      if (failure) failure->clear();
      return true;
    }
    if (current.phase != MothershipRemoteRuntimeRecoveryPhase::admitted &&
        current.phase != MothershipRemoteRuntimeRecoveryPhase::staged)
    {
      if (failure) failure->assign("remote runtime recovery cohort can be withdrawn only before fence"_ctv);
      return false;
    }
    for (const auto& member : current.members)
    {
      if (!member.stateSHA256.empty() || !member.secretsSHA256.empty() ||
          !member.containerInventorySHA256.empty() || !member.privateLoaderSHA256.empty() ||
          !member.retainedNetworkSHA256.empty() || member.targetRuntimeInstalled || member.phaseReceipts.size() > 1)
      {
        if (failure) failure->assign("remote runtime recovery withdrawal has pre-fence effects"_ctv);
        return false;
      }
    }
    auto withdrawn = current;
    withdrawn.phase = MothershipRemoteRuntimeRecoveryPhase::withdrawnBeforeFence;
    if (!remoteRuntimeRecoveryCohortValid(withdrawn))
    {
      if (failure) failure->assign("remote runtime recovery withdrawal record is invalid"_ctv);
      return false;
    }
    String key = {}, encoded = {};
    remoteRuntimeRecoveryKey(clusterUUID, operationID, key);
    BitseryEngine::serialize(encoded, withdrawn);
    if (!db.write(remoteRuntimeRecoveryCohortsColumnFamily, key, encoded, failure)) return false;
    recorded = std::move(withdrawn);
    if (failure) failure->clear();
    return true;
  }

  // This terminal transition is intentionally separate from normal phase
  // advancement.  It is available only from frozen evidence, after the caller
  // has restored the original source runtimes and checked their fresh health.
  // The registry records that fact without replacing any sealed proof or the
  // original source-process identity.
  bool abortRemoteRuntimeRecoveryCohort(const MothershipRemoteRuntimeRecoveryCohortRecord& candidate,
                                        MothershipRemoteRuntimeRecoveryCohortRecord& recorded,
                                        String *failure = nullptr)
  {
    recorded = {};
    RemoteRuntimeRecoveryLock lock = {};
    if (!lockRemoteRuntimeRecovery(lock, failure)) return false;
    if (candidate.phase != MothershipRemoteRuntimeRecoveryPhase::abortedBeforeInstallation ||
        !remoteRuntimeRecoveryCohortValid(candidate))
    {
      if (failure) failure->assign("remote runtime recovery abort candidate is invalid"_ctv);
      return false;
    }
    MothershipRemoteRuntimeRecoveryCohortRecord current = {};
    if (!loadRemoteRuntimeRecoveryCohort(candidate.clusterUUID, candidate.operationID, current, failure) ||
        !remoteRuntimeRecoveryIdentityMatches(current, candidate))
    {
      if (failure && failure->empty()) failure->assign("remote runtime recovery abort identity differs"_ctv);
      return false;
    }
    if (current.phase == MothershipRemoteRuntimeRecoveryPhase::abortedBeforeInstallation)
    {
      String currentBytes = {}, candidateBytes = {};
      auto currentCopy = current, candidateCopy = candidate;
      if (!BitseryEngine::serialize(currentBytes, currentCopy) || !BitseryEngine::serialize(candidateBytes, candidateCopy) ||
          currentBytes != candidateBytes)
      {
        if (failure) failure->assign("remote runtime recovery abort replay differs"_ctv);
        return false;
      }
      recorded = current;
      if (failure) failure->clear();
      return true;
    }
    const bool anyTargetRuntimeInstalled = std::any_of(current.members.begin(), current.members.end(),
        [](const auto& member) { return member.targetRuntimeInstalled; });
    if (current.phase != MothershipRemoteRuntimeRecoveryPhase::frozen ||
        !remoteRuntimeRecoveryAllProofsSealed(current) || anyTargetRuntimeInstalled)
    {
      if (failure) failure->assign("remote runtime recovery can be aborted only from frozen uninstalled evidence"_ctv);
      return false;
    }
    bool superseded = false;
    if (!remoteRuntimeRecoveryParentSuperseded(current, superseded, failure)) return false;
    if (superseded)
    {
      if (failure) failure->assign("remote runtime recovery parent is superseded by a typed child handoff"_ctv);
      return false;
    }
    auto preserved = candidate;
    preserved.phase = MothershipRemoteRuntimeRecoveryPhase::frozen;
    for (auto& member : preserved.members) member.phaseReceipts.pop_back();
    String currentBytes = {}, preservedBytes = {};
    auto currentCopy = current;
    if (!BitseryEngine::serialize(currentBytes, currentCopy) || !BitseryEngine::serialize(preservedBytes, preserved) ||
        currentBytes != preservedBytes)
    {
      if (failure) failure->assign("remote runtime recovery abort mutates frozen evidence"_ctv);
      return false;
    }
    String key = {}, encoded = {};
    remoteRuntimeRecoveryKey(candidate.clusterUUID, candidate.operationID, key);
    auto replacement = candidate;
    BitseryEngine::serialize(encoded, replacement);
    if (!db.write(remoteRuntimeRecoveryCohortsColumnFamily, key, encoded, failure)) return false;
    recorded = std::move(replacement);
    if (failure) failure->clear();
    return true;
  }

  bool advanceRemoteRuntimeRecoveryCohort(const MothershipRemoteRuntimeRecoveryCohortRecord& candidate,
                                          MothershipRemoteRuntimeRecoveryPhase nextPhase,
                                          MothershipRemoteRuntimeRecoveryCohortRecord& recorded,
                                          bool& resumed, String *failure = nullptr)
  {
    recorded = {}; resumed = false;
    RemoteRuntimeRecoveryLock lock = {};
    if (!lockRemoteRuntimeRecovery(lock, failure)) return false;
    if (nextPhase == MothershipRemoteRuntimeRecoveryPhase::withdrawnBeforeFence ||
        nextPhase == MothershipRemoteRuntimeRecoveryPhase::abortedBeforeInstallation ||
        !remoteRuntimeRecoveryCohortValid(candidate) || candidate.phase != nextPhase)
    { if (failure) failure->assign("remote runtime recovery transition candidate is invalid"_ctv); return false; }
    MothershipRemoteRuntimeRecoveryCohortRecord current = {};
    if (!loadRemoteRuntimeRecoveryCohort(candidate.clusterUUID, candidate.operationID, current, failure) ||
        !remoteRuntimeRecoveryIdentityMatches(current, candidate))
    { if (failure && failure->empty()) failure->assign("remote runtime recovery transition identity differs"_ctv); return false; }
    if (current.phase == MothershipRemoteRuntimeRecoveryPhase::frozen ||
        current.phase == MothershipRemoteRuntimeRecoveryPhase::activationStarted)
    {
      bool superseded = false;
      if (!remoteRuntimeRecoveryParentSuperseded(current, superseded, failure)) return false;
      if (superseded)
      { if (failure) failure->assign("remote runtime recovery parent is superseded by a typed child handoff"_ctv); return false; }
    }
    const uint8_t currentPhase = uint8_t(current.phase), requestedPhase = uint8_t(nextPhase);
    if (requestedPhase < currentPhase || requestedPhase > currentPhase + 1)
    { if (failure) failure->assign("remote runtime recovery phase regresses or skips"_ctv); return false; }
    for (uint32_t index = 0; index < current.members.size(); ++index)
    {
      const auto& before = current.members[index]; const auto& after = candidate.members[index];
      if (before.stateSHA256 != after.stateSHA256 || before.secretsSHA256 != after.secretsSHA256 ||
          before.containerInventorySHA256 != after.containerInventorySHA256 ||
          before.privateLoaderSHA256 != after.privateLoaderSHA256 ||
          before.retainedNetworkSHA256 != after.retainedNetworkSHA256)
      {
        if (remoteRuntimeRecoveryMemberProofSealed(before) || requestedPhase < uint8_t(MothershipRemoteRuntimeRecoveryPhase::frozen) ||
            !remoteRuntimeRecoveryMemberProofSealed(after))
        { if (failure) failure->assign("remote runtime recovery stopped proof mutates or is premature"_ctv); return false; }
      }
      if (before.targetRuntimeInstalled != after.targetRuntimeInstalled &&
          (before.targetRuntimeInstalled || requestedPhase != uint8_t(MothershipRemoteRuntimeRecoveryPhase::installed) ||
           !after.targetRuntimeInstalled))
      { if (failure) failure->assign("remote runtime recovery installed member marker mutates or is premature"_ctv); return false; }
      if (before.phaseReceipts.size() > after.phaseReceipts.size() ||
          after.phaseReceipts.size() != remoteRuntimeRecoveryPhaseReceiptCount(nextPhase))
      { if (failure) failure->assign("remote runtime recovery phase receipt regresses or skips"_ctv); return false; }
      for (uint32_t receiptIndex = 0; receiptIndex < before.phaseReceipts.size(); ++receiptIndex)
        if (before.phaseReceipts[receiptIndex].operationMarker != after.phaseReceipts[receiptIndex].operationMarker ||
            before.phaseReceipts[receiptIndex].receiptSHA256 != after.phaseReceipts[receiptIndex].receiptSHA256)
        { if (failure) failure->assign("remote runtime recovery phase receipt mutates"_ctv); return false; }
    }
    if (requestedPhase >= uint8_t(MothershipRemoteRuntimeRecoveryPhase::activationStarted) &&
        (!remoteRuntimeRecoveryAllProofsSealed(candidate) || !remoteRuntimeRecoveryAllMembersInstalled(candidate)))
    { if (failure) failure->assign("remote runtime recovery activation requires every sealed stopped store proof"_ctv); return false; }
    if (requestedPhase == currentPhase)
    {
      String currentBytes = {}, candidateBytes = {};
      auto currentCopy = current, candidateCopy = candidate;
      if (!BitseryEngine::serialize(currentBytes, currentCopy) || !BitseryEngine::serialize(candidateBytes, candidateCopy) || currentBytes != candidateBytes)
      { if (failure) failure->assign("remote runtime recovery same-phase replay differs"_ctv); return false; }
      recorded = current; resumed = true; if (failure) failure->clear(); return true;
    }
    String key = {}, encoded = {}; remoteRuntimeRecoveryKey(candidate.clusterUUID, candidate.operationID, key);
    auto replacement = candidate;
    BitseryEngine::serialize(encoded, replacement);
    if (!db.write(remoteRuntimeRecoveryCohortsColumnFamily, key, encoded, failure)) return false;
    recorded = std::move(replacement); if (failure) failure->clear(); return true;
  }

  // Each target owns its own record. The key is an owned string: a literal
  // initializer is read-only and would drop the appended target identity.
  static String statefulReseedRecordKey(uint128_t target) {
    String key = {}, identity = {};
    key.assign("stateful-reseed:"_ctv);
    identity.assignItoh(target); key.append(identity);
    return key;
  }

  static String statefulReseedStageKey(uint128_t target) {
    String key = {}, identity = {};
    key.assign("stateful-reseed-stage:"_ctv);
    identity.assignItoh(target); key.append(identity);
    return key;
  }

  bool loadStatefulReseed(uint128_t target, MothershipStatefulReseedRecord& record, bool& found,
                          String *failure = nullptr) {
    record = {}; found = false;
    String key = statefulReseedRecordKey(target), encoded, readFailure;
    if (!target) return false;
    if (!db.read(nametagAllMastersColumnFamily, key, encoded, &readFailure)) {
      if (readFailure == "record not found"_ctv) return true;
      if (failure) *failure = readFailure;
      return false;
    }
    found = BitseryEngine::deserializeSafe(encoded, record) && mothershipStatefulReseedRecordValid(record) &&
        record.intent.stale.targetContainerUUID == target;
    if (!found) {
      MothershipStatefulReseedRecordLegacy legacy = {};
      if (BitseryEngine::deserializeSafe(encoded, legacy)) {
        record.intent = std::move(legacy.intent); record.cut = std::move(legacy.cut);
        record.authorityDispatched = legacy.authorityDispatched; record.receipt = std::move(legacy.receipt);
        record.retirementConfirmed = legacy.retirementConfirmed; record.manifestVersion = 0;
        found = mothershipStatefulReseedRecordValid(record) && record.intent.stale.targetContainerUUID == target;
      }
    }
    if (!found && failure) failure->assign("stored reseed record is invalid"_ctv);
    return found;
  }

  bool persistStatefulReseed(MothershipStatefulReseedRecord& proposed, String *failure = nullptr) {
    G6OperationLock lock;
    if (!mothershipStatefulReseedRecordValid(proposed) || !lockG6Operations(lock, failure)) return false;
    MothershipStatefulReseedRecord current;
    bool found = false;
    const auto target = proposed.intent.stale.targetContainerUUID;
    if (!loadStatefulReseed(target, current, found, failure)) return false;
    if (found && current.intent == proposed.intent) {
      if (current.manifestVersion != proposed.manifestVersion || current.donors != proposed.donors) {
        if (failure) failure->assign("reseed donor manifest differs from durable job"_ctv);
        return false;
      }
      if (current.cut.protocolVersion && proposed.cut.protocolVersion && current.cut != proposed.cut) {
        if (failure) failure->assign("reseed conflicts with the durable target or source cut"_ctv);
        return false;
      }
      // The first verified cut and completion receipt remain authoritative,
      // but the terminal retirement acknowledgement is a monotonic later bit.
      if (!proposed.cut.protocolVersion) {
        proposed = std::move(current);
        return true;
      }
      if (current.receipt.protocolVersion) {
        if (proposed.receipt.protocolVersion && proposed.receipt != current.receipt) {
          if (failure) failure->assign("reseed conflicts with the durable completion receipt"_ctv);
          return false;
        }
        const bool confirm = proposed.retirementConfirmed;
        proposed = std::move(current);
        proposed.retirementConfirmed |= confirm;
      }
      proposed.authorityDispatched |= current.authorityDispatched;
    } else if (proposed.cut.protocolVersion || proposed.receipt.protocolVersion ||
               (found && (current.authorityDispatched || current.intent.source.retainUntilMilliseconds > Time::now<TimeResolution::ms>()))) {
      if (failure) failure->assign("reseed already owns the target or dispatched authority"_ctv);
      return false;
    }
    if (!found || !(current.intent == proposed.intent)) {
      MothershipStatefulReseedStageRecord staged;
      bool stagedFound = false;
      if (!loadStatefulReseedStage(target, staged, stagedFound, failure)) return false;
      if (stagedFound && (!mothershipStatefulReseedStageMatchesIntent(staged, proposed.intent) ||
          !mothershipStatefulReseedDeadlineValid(proposed.intent.source.retainUntilMilliseconds,
                                               Time::now<TimeResolution::ms>()))) {
        if (failure) failure->assign("reseed intent differs from the active stage or its deadline has expired"_ctv);
        return false;
      }
    }
    String key = statefulReseedRecordKey(target), encoded;
    return BitseryEngine::serialize(encoded, proposed) && db.write(nametagAllMastersColumnFamily, key, encoded, failure);
  }

  bool statefulReseedStageAuthorized(const MothershipStatefulReseedStageRecord& record, String *failure) {
    // Only the same-cluster local donor stage remains; a retired remote stage
    // record never authorizes a reseed.
    if (mothershipStatefulReseedStageRecordValid(record)) return true;
    if (failure && failure->empty()) failure->assign("reseed stage is not a valid same-cluster local donor stage"_ctv);
    return false;
  }

  bool loadStatefulReseedStage(uint128_t target, MothershipStatefulReseedStageRecord& record, bool& found,
                               String *failure = nullptr) {
    record = {}; found = false;
    String key = statefulReseedStageKey(target), encoded, readFailure;
    if (!target) return false;
    if (!db.read(nametagAllMastersColumnFamily, key, encoded, &readFailure)) {
      if (readFailure == "record not found"_ctv) return true;
      if (failure) *failure = readFailure;
      return false;
    }
    found = BitseryEngine::deserializeSafe(encoded, record) && statefulReseedStageAuthorized(record, failure) &&
        record.intent.stale.targetContainerUUID == target;
    if (!found && failure) failure->assign("stored reseed staging record is invalid"_ctv);
    return found;
  }

  bool persistStatefulReseedStage(MothershipStatefulReseedStageRecord& proposed, bool& resumed,
                                  String *failure = nullptr, uint64_t now = 0) {
    resumed = false; G6OperationLock lock;
    if (!lockG6Operations(lock, failure) || !statefulReseedStageAuthorized(proposed, failure)) return false;
    MothershipStatefulReseedStageRecord current; bool found = false;
    const auto target = proposed.intent.stale.targetContainerUUID;
    if (!loadStatefulReseedStage(target, current, found, failure)) return false;
    if (found) {
      if (!(current.intent == proposed.intent)) {
        const auto previousDeadline = current.intent.source.retainUntilMilliseconds;
        const auto proposedDeadline = proposed.intent.source.retainUntilMilliseconds;
        current.intent.source.retainUntilMilliseconds = proposedDeadline;
        if (!now) now = Time::now<TimeResolution::ms>();
        if (!mothershipStatefulReseedUsesLocalDonor(proposed.intent.stale, proposed.intent.source) ||
            !(current.intent == proposed.intent) || previousDeadline > now ||
            !mothershipStatefulReseedDeadlineValid(proposedDeadline, now)) {
          if (failure) failure->assign("reseed staging already owns the stale target"_ctv);
          return false;
        }
        // Brain's member-stage binding does not contain the source-cut deadline.
        // Only an operation that has yet to enter reseeding may renew it.
        MothershipStatefulReseedRecord admitted;
        bool admittedFound = false;
        if (!loadStatefulReseed(target, admitted, admittedFound, failure)) return false;
        if (admittedFound) {
          if (failure) failure->assign("reseed is already admitted; its source-cut deadline is fixed"_ctv);
          return false;
        }
      }
      resumed = true;
      // The runtime-assigned identity is append-only.
      if (current.replacementContainerUUID) {
        if (proposed.replacementContainerUUID && proposed.replacementContainerUUID != current.replacementContainerUUID) {
          if (failure) failure->assign("reseed staging replacement identity changed"_ctv);
          return false;
        }
        proposed.replacementContainerUUID = current.replacementContainerUUID;
      }
    }
    String key = statefulReseedStageKey(target), encoded;
    return statefulReseedStageAuthorized(proposed, failure) && BitseryEngine::serialize(encoded, proposed) &&
        db.write(nametagAllMastersColumnFamily, key, encoded, failure);
  }

  // Brain has already acknowledged disposal of the old fenced replacement.
  // Its durable stage stays the exact retry key until the new intent is saved.
  bool replaceSupersededTruthReseedStage(const MothershipStatefulReseedStageRecord& previous,
      const MothershipStatefulReseedStageRecord& next, String *failure)
  {
    G6OperationLock lock;
    if (!lockG6Operations(lock, failure) || !statefulReseedStageAuthorized(next, failure) ||
        next.replacementContainerUUID || !mothershipTruthReseedSupersedes(previous.intent, next.intent)) return false;
    const auto target = next.intent.stale.targetContainerUUID;
    MothershipStatefulReseedStageRecord current;
    bool found = false;
    if (!loadStatefulReseedStage(target, current, found, failure) || !found ||
        current.intent != previous.intent || current.replacementContainerUUID != previous.replacementContainerUUID) return false;
    MothershipStatefulReseedRecord oldJob;
    if (!loadStatefulReseed(target, oldJob, found, failure)) return false;
    if (found && (oldJob.retirementConfirmed || !mothershipStatefulReseedStageMatchesIntent(previous, oldJob.intent) ||
        !db.remove(nametagAllMastersColumnFamily, statefulReseedRecordKey(target), failure))) return false;
    auto copy = next;
    String encoded;
    return BitseryEngine::serialize(encoded, copy) &&
        db.write(nametagAllMastersColumnFamily, statefulReseedStageKey(target), encoded, failure);
  }

private:

public:

  bool loadLocalVMBoundary(uint128_t vmBoundaryUUID, MothershipLocalVMBoundaryDescriptor& descriptor,
                           String *failure = nullptr)
  {
    descriptor = {};
    if (vmBoundaryUUID == 0) { if (failure) failure->assign("local VM boundary UUID is required"_ctv); return false; }
    String key = {}, encoded = {}; key.assignItoh(vmBoundaryUUID);
    if (!db.read(localVMBoundariesColumnFamily, key, encoded, failure)) return false;
    if (!BitseryEngine::deserializeSafe(encoded, descriptor) ||
        !mothershipLocalVMBoundaryDescriptorValid(descriptor) || descriptor.vmBoundaryUUID != vmBoundaryUUID)
    { descriptor = {}; if (failure) failure->assign("local VM boundary is corrupt or unsupported"_ctv); return false; }
    if (failure) failure->clear(); return true;
  }

  // This is deliberately a registry-only listing primitive.  Callers which
  // need to prove that the external VM still matches the recorded descriptor
  // must separately use the sealed executor query.
  bool listLocalVMBoundaries(uint128_t clusterUUID,
                             Vector<MothershipLocalVMBoundaryDescriptor>& descriptors,
                             String *failure = nullptr)
  {
    descriptors.clear();
    if (clusterUUID == 0)
    { if (failure) failure->assign("local VM boundary listing requires a cluster UUID"_ctv); return false; }
    Vector<String> values = {};
    if (!db.listValues(localVMBoundariesColumnFamily, values, failure)) return false;
    for (const auto& value : values)
    {
      MothershipLocalVMBoundaryDescriptor candidate = {};
      if (!BitseryEngine::deserializeSafe(value, candidate) ||
          !mothershipLocalVMBoundaryDescriptorValid(candidate) ||
          !localVMBoundaryPublicKeySafeForInspection(candidate))
      { if (failure) failure->assign("local VM boundary registry contains a corrupt record"_ctv); return false; }
      if (candidate.clusterUUID == clusterUUID) descriptors.push_back(std::move(candidate));
    }
    if (failure) failure->clear();
    return true;
  }

  // Inspection accepts only the exact active set for the current three-machine
  // local topology.  Retired records remain useful audit history and are not
  // part of that live set.
  static bool activeLocalVMBoundariesExactForMachines(
      uint128_t clusterUUID, const Vector<uint128_t>& expectedMachineUUIDs,
      const Vector<MothershipLocalVMBoundaryDescriptor>& descriptors, String *failure = nullptr)
  {
    if (clusterUUID == 0 || expectedMachineUUIDs.size() != 3)
    { if (failure) failure->assign("local VM boundary inspection requires exactly three machine identities"_ctv); return false; }
    Vector<uint32_t> matches = {};
    Vector<uint128_t> activeBoundaryUUIDs = {};
    for (uint32_t index = 0; index < expectedMachineUUIDs.size(); ++index)
    {
      if (expectedMachineUUIDs[index] == 0)
      { if (failure) failure->assign("local VM boundary inspection requires nonzero machine identities"_ctv); return false; }
      for (uint32_t prior = 0; prior < index; ++prior)
        if (expectedMachineUUIDs[prior] == expectedMachineUUIDs[index])
        { if (failure) failure->assign("local VM boundary inspection topology contains duplicate machine identities"_ctv); return false; }
      matches.push_back(0);
    }
    for (const auto& descriptor : descriptors)
    {
      if (descriptor.clusterUUID != clusterUUID)
      { if (failure) failure->assign("local VM boundary inspection received a boundary from another cluster"_ctv); return false; }
      if (descriptor.retired) continue;
      for (uint128_t activeBoundaryUUID : activeBoundaryUUIDs)
        if (activeBoundaryUUID == descriptor.vmBoundaryUUID)
        { if (failure) failure->assign("local VM boundary inspection found duplicate active boundary identities"_ctv); return false; }
      activeBoundaryUUIDs.push_back(descriptor.vmBoundaryUUID);
      uint32_t index = 0;
      for (; index < expectedMachineUUIDs.size(); ++index)
        if (expectedMachineUUIDs[index] == descriptor.machineUUID) break;
      if (index == expectedMachineUUIDs.size())
      { if (failure) failure->assign("local VM boundary inspection found an active orphan boundary"_ctv); return false; }
      if (++matches[index] != 1)
      { if (failure) failure->assign("local VM boundary inspection found duplicate active boundaries"_ctv); return false; }
    }
    for (uint32_t count : matches)
      if (count != 1)
      { if (failure) failure->assign("local VM boundary inspection found a machine without one active boundary"_ctv); return false; }
    if (failure) failure->clear();
    return true;
  }

  bool findActiveLocalVMBoundary(uint128_t clusterUUID, uint128_t machineUUID,
                                 MothershipLocalVMBoundaryDescriptor& descriptor,
                                 String *failure = nullptr)
  {
    descriptor = {};
    if (clusterUUID == 0 || machineUUID == 0)
    { if (failure) failure->assign("local VM boundary lookup requires exact cluster and machine identities"_ctv); return false; }
    Vector<String> values = {};
    if (!db.listValues(localVMBoundariesColumnFamily, values, failure)) return false;
    uint32_t matches = 0;
    for (const auto& value : values)
    {
      MothershipLocalVMBoundaryDescriptor candidate = {};
      if (!BitseryEngine::deserializeSafe(value, candidate) ||
          !mothershipLocalVMBoundaryDescriptorValid(candidate))
      { if (failure) failure->assign("local VM boundary registry contains a corrupt record"_ctv); return false; }
      if (!candidate.retired && candidate.clusterUUID == clusterUUID && candidate.machineUUID == machineUUID)
      { descriptor = std::move(candidate); ++matches; }
    }
    if (matches != 1)
    {
      descriptor = {};
      if (failure) failure->assign("cluster machine does not have one exact active local VM boundary"_ctv);
      return false;
    }
    if (failure) failure->clear(); return true;
  }

  bool registerLocalVMBoundary(const MothershipLocalVMBoundaryDescriptor& requested,
                               MothershipLocalVMBoundaryDescriptor& recorded, bool& resumed,
                               String *failure = nullptr)
  {
    recorded = {}; resumed = false;
    if (!mothershipLocalVMBoundaryDescriptorValid(requested, failure) || requested.retired) return false;
    if (!localVMBoundaryPublicKeySafeForInspection(requested))
    { if (failure) failure->assign("local VM boundary host public key contains a control character"_ctv); return false; }
    G6OperationLock lock;
    if (!lockG6Operations(lock, failure)) return false;
    String key = {}, encoded = {}, readFailure = {}; key.assignItoh(requested.vmBoundaryUUID);
    if (db.read(localVMBoundariesColumnFamily, key, encoded, &readFailure))
    {
      if (!BitseryEngine::deserializeSafe(encoded, recorded) ||
          !mothershipLocalVMBoundaryDescriptorValid(recorded) ||
          !mothershipLocalVMBoundaryDescriptorEqual(recorded, requested))
      { recorded = {}; if (failure) failure->assign("local VM boundary UUID conflicts with its immutable record"_ctv); return false; }
      resumed = true; if (failure) failure->clear(); return true;
    }
    if (!readFailure.equal("record not found"_ctv)) { if (failure) *failure = readFailure; return false; }
    Vector<String> values = {};
    if (!db.listValues(localVMBoundariesColumnFamily, values, failure)) return false;
    for (const auto& value : values)
    {
      MothershipLocalVMBoundaryDescriptor prior = {};
      if (!BitseryEngine::deserializeSafe(value, prior) || !mothershipLocalVMBoundaryDescriptorValid(prior))
      { if (failure) failure->assign("local VM boundary registry contains a corrupt record"_ctv); return false; }
      if (!prior.retired && prior.clusterUUID == requested.clusterUUID && prior.machineUUID == requested.machineUUID)
      { if (failure) failure->assign("local cluster machine already has an active VM boundary"_ctv); return false; }
    }
    recorded = requested; auto copy = recorded; BitseryEngine::serialize(encoded, copy);
    if (!db.write(localVMBoundariesColumnFamily, key, encoded, failure)) { recorded = {}; return false; }
    if (failure) failure->clear(); return true;
  }

  // Refreshing a sealed launcher is not boundary re-registration.  The lock
  // makes the read/compare/write replacement atomic, and the comparison pins
  // every identity and provider-state proof while allowing only a new proven
  // executor digest.
  bool refreshLocalVMBoundaryExecutor(const MothershipLocalVMBoundaryDescriptor& expected,
                                      const MothershipLocalVMBoundaryDescriptor& requested,
                                      MothershipLocalVMBoundaryDescriptor& recorded,
                                      bool& resumed, String *failure = nullptr)
  {
    recorded = {}; resumed = false;
    if (!mothershipLocalVMBoundaryDescriptorValid(expected, failure) || expected.retired ||
        !mothershipLocalVMBoundaryDescriptorValid(requested, failure) || requested.retired ||
        !mothershipLocalVMBoundaryDescriptorSameIdentityAndState(expected, requested) ||
        expected.executorSHA256 == requested.executorSHA256)
    {
      if (failure && failure->empty())
        failure->assign("local VM boundary refresh requires one exact executor-only compare-and-swap"_ctv);
      return false;
    }
    G6OperationLock lock;
    if (!lockG6Operations(lock, failure)) return false;
    String key = {}, encoded = {}; key.assignItoh(requested.vmBoundaryUUID);
    if (!db.read(localVMBoundariesColumnFamily, key, encoded, failure) ||
        !BitseryEngine::deserializeSafe(encoded, recorded) ||
        !mothershipLocalVMBoundaryDescriptorValid(recorded) || recorded.retired)
    {
      recorded = {};
      if (failure && failure->empty()) failure->assign("local VM boundary refresh requires one active durable boundary"_ctv);
      return false;
    }
    if (mothershipLocalVMBoundaryDescriptorEqual(recorded, requested))
    {
      resumed = true;
      if (failure) failure->clear();
      return true;
    }
    if (!mothershipLocalVMBoundaryDescriptorEqual(recorded, expected))
    {
      recorded = {};
      if (failure) failure->assign("local VM boundary changed since its executor refresh proof"_ctv);
      return false;
    }
    recorded = requested;
    auto copy = recorded; BitseryEngine::serialize(encoded, copy);
    if (!db.write(localVMBoundariesColumnFamily, key, encoded, failure)) { recorded = {}; return false; }
    if (failure) failure->clear();
    return true;
  }

  bool loadNametagSourceBaseline(uint128_t operationUUID, MothershipNametagSourceBaselineRecord& recorded,
                                 bool& found, String *failure = nullptr)
  {
    recorded = {}; found = false; String key = {}, encoded = {}, readFailure = {};
    if (!nametagSourceBaselineKey(operationUUID, key)) { if (failure) failure->assign("source baseline operation identity is invalid"_ctv); return false; }
    if (!db.read(nametagSourceBaselineRecordsColumnFamily, key, encoded, &readFailure)) {
      if (readFailure.equal("record not found"_ctv)) { if (failure) failure->clear(); return true; }
      if (failure) *failure = readFailure; return false;
    }
    if (!BitseryEngine::deserializeSafe(encoded, recorded) || !mothershipNametagSourceBaselineRecordValid(recorded) ||
        recorded.command.operationUUID != operationUUID) {
      recorded = {}; if (failure) failure->assign("source baseline record is corrupt or unsupported"_ctv); return false;
    }
    found = true; if (failure) failure->clear(); return true;
  }

  bool persistNametagSourceBaselineIntent(const MothershipNametagSourceBaselineIntent& proposed,
      MothershipNametagSourceBaselineIntent& recorded,
      bool& resumed, String *failure = nullptr)
  {
    recorded = {}; resumed = false;
    if (!mothershipNametagSourceBaselineIntentValid(proposed)) { if (failure) failure->assign("source baseline intent is invalid"_ctv); return false; }
    G6OperationLock lock; if (!lockG6Operations(lock, failure)) return false;
    String key = {}, encoded = {}, readFailure = {};
    if (!nametagSourceBaselineKey(proposed.command.operationUUID, key)) return false;
    if (db.read(nametagSourceBaselineIntentsColumnFamily, key, encoded, &readFailure)) {
      if (!BitseryEngine::deserializeSafe(encoded, recorded) || !mothershipNametagSourceBaselineIntentValid(recorded)) {
        recorded = {}; if (failure) failure->assign("source baseline intent is corrupt"_ctv); return false;
      }
      String oldBytes = {}, newBytes = {}; auto oldCopy = recorded; auto newCopy = proposed;
      resumed = BitseryEngine::serialize(oldBytes, oldCopy) && BitseryEngine::serialize(newBytes, newCopy) && oldBytes.equal(newBytes);
      if (!resumed && failure) failure->assign("source baseline intent conflicts with durable operation"_ctv);
      return resumed;
    }
    if (!readFailure.equal("record not found"_ctv)) { if (failure) *failure = readFailure; return false; }
    if (proposed.command.protocolVersion != proposed.command.singleShardVersion) {
      if (failure) failure->assign("new Nametag source baseline requires the single-shard protocol"_ctv);
      return false;
    }
    recorded = proposed; auto copy = recorded;
    return BitseryEngine::serialize(encoded, copy) && db.write(nametagSourceBaselineIntentsColumnFamily, key, encoded, failure);
  }

  bool loadNametagSourceBaselineIntent(uint128_t operationUUID, MothershipNametagSourceBaselineIntent& recorded,
      bool& found, String *failure = nullptr)
  {
    recorded = {}; found = false; String key = {}, encoded = {}, readFailure = {};
    if (!nametagSourceBaselineKey(operationUUID, key)) return false;
    if (!db.read(nametagSourceBaselineIntentsColumnFamily, key, encoded, &readFailure)) {
      if (readFailure.equal("record not found"_ctv)) { if (failure) failure->clear(); return true; }
      if (failure) *failure = readFailure; return false;
    }
    if (!BitseryEngine::deserializeSafe(encoded, recorded) || !mothershipNametagSourceBaselineIntentValid(recorded) ||
        recorded.command.operationUUID != operationUUID) { recorded = {}; if (failure) failure->assign("source baseline intent is corrupt"_ctv); return false; }
    found = true; if (failure) failure->clear(); return true;
  }

  bool recordNametagSourceBaseline(const MothershipNametagSourceBaselineRecord& requested,
                                   MothershipNametagSourceBaselineRecord& recorded, bool& resumed,
                                   String *failure = nullptr)
  {
    recorded = {}; resumed = false;
    if (!mothershipNametagSourceBaselineRecordValid(requested)) {
      if (failure) failure->assign("source baseline record does not bind an exact completed EWR command"_ctv); return false;
    }
    G6OperationLock lock; if (!lockG6Operations(lock, failure)) return false;
    String key = {}, encoded = {}, readFailure = {};
    if (!nametagSourceBaselineKey(requested.command.operationUUID, key)) return false;
    if (db.read(nametagSourceBaselineRecordsColumnFamily, key, encoded, &readFailure)) {
      if (!BitseryEngine::deserializeSafe(encoded, recorded) || !mothershipNametagSourceBaselineRecordValid(recorded)) {
        recorded = {}; if (failure) failure->assign("source baseline durable record is corrupt"_ctv); return false;
      }
      String oldBytes = {}, newBytes = {}; auto oldCopy = recorded; auto newCopy = requested;
      resumed = BitseryEngine::serialize(oldBytes, oldCopy) && BitseryEngine::serialize(newBytes, newCopy) && oldBytes.equal(newBytes);
      if (!resumed && failure) failure->assign("source baseline operation conflicts with immutable completed receipt"_ctv);
      return resumed;
    }
    if (!readFailure.equal("record not found"_ctv)) { if (failure) *failure = readFailure; return false; }
    MothershipNametagSourceBaselineIntent intent; bool found = false;
    if (!loadNametagSourceBaselineIntent(requested.command.operationUUID, intent, found, failure) || !found ||
        !prodigyNametagSourceBaselineCommandSameOperation(requested.command, intent.command)) {
      if (failure && failure->empty()) failure->assign("source baseline receipt requires its exact admitted intent"_ctv);
      return false;
    }
    recorded = requested; auto copy = recorded;
    return BitseryEngine::serialize(encoded, copy) && db.write(nametagSourceBaselineRecordsColumnFamily, key, encoded, failure);
  }

  bool admitLocalVMMachineFault(const MothershipLocalVMMachineFaultRequest& requested,
                                const MothershipPhysicalFaultMachineObservation& admission,
                                MothershipLocalVMMachineFaultRecord& recorded,
                                bool& resumed, String *failure = nullptr)
  {
    recorded = {}; resumed = false;
    if (!mothershipLocalVMMachineFaultRequestValid(requested, failure)) return false;
    if (!mothershipPhysicalFaultMachineObservationValid(admission) ||
        admission.clusterUUID != requested.clusterUUID || admission.machineUUID != requested.machineUUID ||
        admission.stateSHA256 != requested.expectedBootSHA256)
    { if (failure) failure->assign("local VM fault admission observation does not bind the exact request"_ctv); return false; }
    G6OperationLock lock;
    if (!lockG6Operations(lock, failure)) return false;
    MothershipLocalVMBoundaryDescriptor boundary = {};
    if (!loadLocalVMBoundary(requested.vmBoundaryUUID, boundary, failure) || boundary.retired ||
        boundary.clusterUUID != requested.clusterUUID || boundary.machineUUID != requested.machineUUID ||
        (requested.protocolVersion >= MothershipLocalVMMachineFaultRequest::unreadyUpgradeRecoveryVersion &&
         boundary.immutableStateSHA256 != requested.expectedBoundarySHA256))
    { if (failure && failure->empty()) failure->assign("local VM fault does not bind an active exact VM boundary"_ctv); return false; }
    String key = {}, encoded = {}, readFailure = {}; key.assignItoh(requested.operationUUID);
    if (db.read(localVMFaultsColumnFamily, key, encoded, &readFailure))
    {
      if (!BitseryEngine::deserializeSafe(encoded, recorded) ||
          !mothershipLocalVMMachineFaultRecordValid(recorded) ||
          !mothershipLocalVMMachineFaultReplayAdmissible(recorded.request, requested) ||
          !mothershipPhysicalFaultMachineObservationEqual(recorded.admission, admission))
      { recorded = {}; if (failure) failure->assign("local VM fault operation conflicts with its immutable request"_ctv); return false; }
      resumed = true; if (failure) failure->clear(); return true;
    }
    if (!readFailure.equal("record not found"_ctv)) { if (failure) *failure = readFailure; return false; }
    recorded.request = requested; recorded.admission = admission;
    auto copy = recorded; BitseryEngine::serialize(encoded, copy);
    if (!db.write(localVMFaultsColumnFamily, key, encoded, failure)) { recorded = {}; return false; }
    if (failure) failure->clear(); return true;
  }

  bool loadLocalVMMachineFault(uint128_t operationUUID, MothershipLocalVMMachineFaultRecord& recorded,
                               String *failure = nullptr)
  {
    recorded = {};
    if (operationUUID == 0) { if (failure) failure->assign("local VM fault operation UUID is required"_ctv); return false; }
    String key = {}, encoded = {}; key.assignItoh(operationUUID);
    if (!db.read(localVMFaultsColumnFamily, key, encoded, failure)) return false;
    if (!BitseryEngine::deserializeSafe(encoded, recorded) ||
        !mothershipLocalVMMachineFaultRecordValid(recorded) || recorded.request.operationUUID != operationUUID)
    { recorded = {}; if (failure) failure->assign("local VM fault record is corrupt or unsupported"_ctv); return false; }
    if (failure) failure->clear(); return true;
  }

  bool recordLocalVMMachineFaultReceipt(const MothershipLocalVMMachineFaultRequest& request,
                                        const MothershipLocalVMMachineFaultReceipt& receipt,
                                        MothershipLocalVMMachineFaultRecord& recorded,
                                        bool& resumed, String *failure = nullptr)
  {
    recorded = {}; resumed = false;
    if (!mothershipLocalVMMachineFaultReceiptValid(request, receipt, failure)) return false;
    G6OperationLock lock;
    if (!lockG6Operations(lock, failure)) return false;
    String key = {}, encoded = {}; key.assignItoh(request.operationUUID);
    if (!db.read(localVMFaultsColumnFamily, key, encoded, failure) ||
        !BitseryEngine::deserializeSafe(encoded, recorded) ||
        !mothershipLocalVMMachineFaultRecordValid(recorded) ||
        !mothershipLocalVMMachineFaultRequestEqual(recorded.request, request) ||
        !mothershipPhysicalFaultMachineObservationEqual(recorded.admission, receipt.before))
    { if (failure && failure->empty()) failure->assign("local VM fault receipt has no exact durable request"_ctv); return false; }
    if (recorded.hasReceipt)
    {
      resumed = mothershipPhysicalFaultExactSerializedEqual(recorded.receipt, receipt);
      if (!resumed && failure) failure->assign("local VM fault receipt conflicts with the durable receipt"_ctv);
      return resumed;
    }
    recorded.hasReceipt = true; recorded.receipt = receipt; auto copy = recorded;
    BitseryEngine::serialize(encoded, copy);
    return db.write(localVMFaultsColumnFamily, key, encoded, failure);
  }

  bool loadLocalAuthorityRecoveryCohort(uint128_t operationUUID,
                                         MothershipLocalAuthorityRecoveryCohortRecord& recorded,
                                         String *failure = nullptr)
  {
    recorded = {};
    if (operationUUID == 0)
    { if (failure) failure->assign("local authority recovery operation UUID is required"_ctv); return false; }
    String key = {}, encoded = {}; key.assignItoh(operationUUID);
    if (!db.read(localAuthorityRecoveryCohortsColumnFamily, key, encoded, failure)) return false;
    if (!BitseryEngine::deserializeSafe(encoded, recorded) ||
        !mothershipLocalAuthorityRecoveryCohortRecordValid(recorded) ||
        recorded.request.operationUUID != operationUUID)
    {
      recorded = {};
      if (failure) failure->assign("local authority recovery cohort is corrupt or unsupported"_ctv);
      return false;
    }
    if (failure) failure->clear();
    return true;
  }

  bool admitLocalAuthorityRecoveryCohort(const MothershipLocalAuthorityRecoveryCohortRequest& requested,
                                         MothershipLocalAuthorityRecoveryCohortRecord& recorded,
                                         bool& resumed, String *failure = nullptr)
  {
    recorded = {}; resumed = false;
    if (!mothershipLocalAuthorityRecoveryCohortRequestValid(requested, failure)) return false;
    G6OperationLock lock;
    if (!lockG6Operations(lock, failure)) return false;
    if (requested.protocolVersion >= MothershipLocalAuthorityRecoveryCohortRequest::interruptedUpgradeVersion &&
        !localRecoveryRuntimeAuthorityMatches(requested, failure)) return false;
    String key = {}, encoded = {}, readFailure = {}; key.assignItoh(requested.operationUUID);
    if (db.read(localAuthorityRecoveryCohortsColumnFamily, key, encoded, &readFailure))
    {
      if (!BitseryEngine::deserializeSafe(encoded, recorded) ||
          !mothershipLocalAuthorityRecoveryCohortRecordValid(recorded) ||
          !mothershipPhysicalFaultExactSerializedEqual(recorded.request, requested))
      {
        recorded = {};
        if (failure) failure->assign("local authority recovery operation UUID conflicts with immutable cohort"_ctv);
        return false;
      }
      resumed = true;
      if (failure) failure->clear();
      return true;
    }
    if (!readFailure.equal("record not found"_ctv)) { if (failure) *failure = readFailure; return false; }
    recorded.protocolVersion = requested.protocolVersion;
    recorded.request = requested;
    recorded.phase = MothershipLocalAuthorityRecoveryPhase::admitted;
    for (const auto& executor : requested.executors)
    {
      MothershipLocalAuthorityRecoveryBoundaryProgress progress = {};
      progress.boundaryUUID = executor.boundaryUUID;
      recorded.boundaries.push_back(std::move(progress));
      if (requested.protocolVersion >= MothershipLocalAuthorityRecoveryCohortRequest::interruptedUpgradeVersion) {
        MothershipLocalRecoveryRuntimeProgress runtime;
        runtime.boundaryUUID=executor.boundaryUUID; recorded.runtimeProgress.push_back(std::move(runtime));
      }
    }
    auto copy = recorded; BitseryEngine::serialize(encoded, copy);
    if (!db.write(localAuthorityRecoveryCohortsColumnFamily, key, encoded, failure)) { recorded = {}; return false; }
    if (failure) failure->clear();
    return true;
  }

  bool localRecoveryRuntimeAuthorityMatches(const MothershipLocalAuthorityRecoveryCohortRequest& requested,
                                            String *failure=nullptr)
  {
    if (!mothershipLocalRecoveryRuntimeIntentValid(requested)) {
      if (failure) failure->assign("local runtime recovery durable intent is invalid"_ctv);
      return false;
    }
    const auto& runtime=requested.runtime;
    MothershipUpgradeAdmissionRecord admission;
    if (!loadUpgradeAdmission(requested.clusterUUID,runtime.upgradeOperationUUID,admission,failure)) return false;
    String encoded,admissionSHA;
    const bool normalAdmission = admission.eligible && admission.approvedPath == 1;
    const bool incompleteObservationRecovery = requested.protocolVersion >=
            MothershipLocalAuthorityRecoveryCohortRequest::admittedRuntimeUpgradeVersion &&
        !admission.eligible &&
        admission.approvedPath == 0 &&
        admission.firstStopGate ==
            "generation-fenced peer upgrade observation is incomplete"_ctv;
    if (!BitseryEngine::serialize(encoded,admission) || !prodigyComputeSHA256Hex(encoded,admissionSHA,failure) ||
        (!normalAdmission && !incompleteObservationRecovery) || admission.clusterUUID!=requested.clusterUUID ||
        admission.operationID!=runtime.upgradeOperationUUID || admissionSHA!=runtime.admissionSHA256 ||
        admission.targetContractSHA256!=runtime.targetContractSHA256) {
      if (failure) failure->assign("local runtime recovery differs from its admitted upgrade"_ctv);
      return false;
    }
    // The protocol-two interrupted-upgrade cohort is retired with its
    // cross-cluster gateways; request validity already rejects it.
    const auto& identity=requested.admittedRuntime;
    if (admission.sourceBundleSHA256!=identity.sourceBundleSHA256 ||
        admission.sourceContractSHA256!=identity.sourceContractSHA256 ||
        admission.sourceReleaseID!=identity.sourceReleaseID ||
        admission.sourceProdigySHA256!=identity.sourceProdigySHA256 ||
        admission.sourceMothershipSHA256!=identity.sourceMothershipSHA256 ||
        admission.targetBundleSHA256!=identity.targetBundleSHA256 ||
        admission.authorityGeneration!=identity.authorityGeneration ||
        admission.masterUUID!=identity.masterUUID || admission.masterBootNs!=identity.masterBootNs ||
        admission.semanticObservationSHA256!=identity.semanticObservationSHA256) {
      if (failure) failure->assign("local runtime recovery changed its immutable admitted runtime identity"_ctv);
      return false;
    }
    if (requested.protocolVersion ==
            MothershipLocalAuthorityRecoveryCohortRequest::admittedRuntimeSupersedingUpgradeVersion ||
        requested.protocolVersion ==
            MothershipLocalAuthorityRecoveryCohortRequest::admittedRuntimePlanBoundSupersedingUpgradeVersion) {
      MothershipLocalAuthorityRecoveryCohortRecord predecessor;
      String predecessorBytes,predecessorSHA;
      if (!loadLocalAuthorityRecoveryCohort(
              runtime.predecessorRecoveryUUID,predecessor,failure) ||
          !BitseryEngine::serialize(predecessorBytes,predecessor) ||
          !prodigyComputeSHA256Hex(predecessorBytes,predecessorSHA,failure) ||
          !mothershipLocalReleasedRuntimeRecoveryCanBeSuperseded(
              predecessor,predecessorSHA,requested,failure)) return false;
    }
    Vector<String> values;
    if (!db.listValues(localAuthorityRecoveryCohortsColumnFamily,values,failure)) return false;
    Vector<MothershipLocalAuthorityRecoveryCohortRecord> cohorts;
    for (const auto& bytes:values) {
      MothershipLocalAuthorityRecoveryCohortRecord cohort;
      if (!BitseryEngine::deserializeSafe(bytes,cohort) ||
          cohort.protocolVersion != cohort.request.protocolVersion ||
          !mothershipLocalAuthorityRecoveryCohortEnvelopeValid(cohort.request)) {
        if (failure) failure->assign("local runtime recovery encountered an invalid prior cohort envelope"_ctv);
        return false;
      }
      // Recovery history is cluster-owned: another cluster's cohort cannot
      // authorize or block this one. A cohort that still carries retired
      // cross-cluster gateway authorities no longer decodes, so it fails
      // closed above rather than being reinterpreted as current authority.
      if (cohort.request.clusterUUID != requested.clusterUUID) continue;
      if (!mothershipLocalAuthorityRecoveryCohortRecordValid(cohort)) {
        if (failure) failure->assign("local runtime recovery encountered an invalid prior cohort"_ctv);
        return false;
      }
      cohorts.push_back(std::move(cohort));
    }
    for (const auto& other:cohorts) {
      if (other.request.clusterUUID!=requested.clusterUUID ||
          other.request.operationUUID==requested.operationUUID ||
          other.phase==MothershipLocalAuthorityRecoveryPhase::recovered) continue;
      String otherBytes,otherSHA;
      if (!BitseryEngine::serialize(otherBytes,other) ||
          !prodigyComputeSHA256Hex(otherBytes,otherSHA,failure)) return false;
      bool superseded=mothershipLocalReleasedRuntimeRecoveryCanBeSuperseded(
          other,otherSHA,requested,nullptr);
      for (const auto& successor:cohorts) {
        if (superseded) break;
        superseded=successor.request.clusterUUID==requested.clusterUUID &&
            successor.request.operationUUID!=other.request.operationUUID &&
            mothershipLocalReleasedRuntimeRecoveryCanBeSuperseded(
                other,otherSHA,successor.request,nullptr);
      }
      if (!superseded) {
        if(failure) failure->assign("local runtime recovery has an unresolved prior cohort"_ctv);
        return false;
      }
    }
    return true;
  }

  bool checkpointLocalRecoveryRuntime(uint128_t operationUUID,const MothershipLocalRecoveryRuntimeProgress& next,
      MothershipLocalAuthorityRecoveryCohortRecord& recorded,String *failure=nullptr)
  {
    G6OperationLock lock;
    if (!lockG6Operations(lock,failure) || !loadLocalAuthorityRecoveryCohort(operationUUID,recorded,failure) ||
        recorded.protocolVersion<MothershipLocalAuthorityRecoveryCohortRecord::interruptedUpgradeVersion) return false;
    for (uint32_t i=0;i<recorded.runtimeProgress.size();++i) {
      auto& prior=recorded.runtimeProgress[i]; if (prior.boundaryUUID!=next.boundaryUUID) continue;
      if (mothershipPhysicalFaultExactSerializedEqual(prior,next)) return true;
      if (recorded.phase==MothershipLocalAuthorityRecoveryPhase::recovered ||
          recorded.boundaries[i].phase<MothershipLocalAuthorityRecoveryPhase::armed ||
          (prior.installDispatched && !next.installDispatched) ||
          (!prior.stateSHA256.empty() && prior.stateSHA256!=next.stateSHA256) ||
          (!prior.secretsSHA256.empty() && prior.secretsSHA256!=next.secretsSHA256) ||
          (!prior.activationBootID.empty() && prior.activationBootID!=next.activationBootID) ||
          (!next.activationBootID.empty() && recorded.boundaries[i].phase<MothershipLocalAuthorityRecoveryPhase::released)) {
        if(failure)failure->assign("local runtime recovery checkpoint changed or skipped durable evidence"_ctv);
        return false;
      }
      prior=next;
      if(!mothershipLocalAuthorityRecoveryCohortRecordValid(recorded,failure))return false;
      String key,bytes;key.assignItoh(operationUUID);BitseryEngine::serialize(bytes,recorded);
      return db.write(localAuthorityRecoveryCohortsColumnFamily,key,bytes,failure);
    }
    if(failure)failure->assign("local runtime recovery checkpoint has no admitted boundary"_ctv);
    return false;
  }

  // Each boundary advances independently.  The cohort phase is the minimum
  // durable boundary phase, which makes a crash between executor receipts
  // resumable without authorizing a skipped cohort transition.
  bool advanceLocalAuthorityRecoveryCohort(uint128_t operationUUID, uint128_t boundaryUUID,
                                           MothershipLocalAuthorityRecoveryPhase phase,
                                           const String& receiptSHA256,
                                           MothershipLocalAuthorityRecoveryCohortRecord& recorded,
                                           bool& resumed, String *failure = nullptr)
  {
    recorded = {}; resumed = false;
    if (operationUUID == 0 || boundaryUUID == 0 ||
        !mothershipLocalAuthorityRecoveryPhaseValid(phase) ||
        phase == MothershipLocalAuthorityRecoveryPhase::admitted ||
        !mothershipPhysicalFaultDigestValid(receiptSHA256))
    { if (failure) failure->assign("local authority recovery advance requires one receipt-bearing boundary phase"_ctv); return false; }
    G6OperationLock lock;
    if (!lockG6Operations(lock, failure) || !loadLocalAuthorityRecoveryCohort(operationUUID, recorded, failure)) return false;
    uint32_t index = recorded.boundaries.size();
    for (uint32_t candidate = 0; candidate < recorded.boundaries.size(); ++candidate)
      if (recorded.boundaries[candidate].boundaryUUID == boundaryUUID) { index = candidate; break; }
    if (index == recorded.boundaries.size())
    { if (failure) failure->assign("local authority recovery boundary is not in this cohort"_ctv); return false; }
    auto& progress = recorded.boundaries[index];
    if (recorded.phase == MothershipLocalAuthorityRecoveryPhase::recovered)
    {
      resumed = progress.phase == phase && progress.receiptSHA256 == receiptSHA256;
      if (!resumed && failure) failure->assign("recovered local authority recovery cohort is immutable"_ctv);
      return resumed;
    }
    if (progress.phase == phase)
    {
      resumed = progress.receiptSHA256 == receiptSHA256;
      if (!resumed && failure) failure->assign("local authority recovery boundary receipt conflicts with durable progress"_ctv);
      return resumed;
    }
    if (uint8_t(phase) != uint8_t(progress.phase) + 1)
    { if (failure) failure->assign("local authority recovery boundary phase is stale or skips durable progress"_ctv); return false; }
    if (phase > MothershipLocalAuthorityRecoveryPhase::armed &&
        uint8_t(recorded.phase) + 1 != uint8_t(phase))
    {
      if (failure) failure->assign("local authority recovery cannot cross a cohort barrier before every boundary"_ctv);
      return false;
    }
    progress.phase = phase; progress.receiptSHA256 = receiptSHA256;
    MothershipLocalAuthorityRecoveryPhase common = MothershipLocalAuthorityRecoveryPhase::recovered;
    for (const auto& candidate : recorded.boundaries)
      if (uint8_t(candidate.phase) < uint8_t(common)) common = candidate.phase;
    recorded.phase = common;
    if (!mothershipLocalAuthorityRecoveryCohortRecordValid(recorded, failure)) return false;
    String key = {}, encoded = {}; key.assignItoh(operationUUID); auto copy = recorded;
    BitseryEngine::serialize(encoded, copy);
    if (!db.write(localAuthorityRecoveryCohortsColumnFamily, key, encoded, failure)) return false;
    if (failure) failure->clear();
    return true;
  }

  bool clusterExists(const String& name, bool& exists, String *failure = nullptr)
  {
    exists = false;

    if (name.size() == 0)
    {
      if (failure)
      {
        failure->assign("cluster name required");
      }
      return false;
    }

    String serialized;
    String readFailure;
    if (db.read(clustersColumnFamily, name, serialized, &readFailure))
    {
      exists = true;
      if (failure)
      {
        failure->clear();
      }
      return true;
    }

    if (readFailure.equal("record not found"_ctv))
    {
      if (failure)
      {
        failure->clear();
      }
      return true;
    }

    if (failure)
    {
      *failure = readFailure;
    }
    return false;
  }

  bool getClusterNameByUUID(uint128_t clusterUUID, String& name, String *failure = nullptr)
  {
    name.clear();

    if (clusterUUID == 0)
    {
      if (failure)
      {
        failure->assign("clusterUUID required");
      }
      return false;
    }

    String clusterUUIDKey = {};
    renderClusterUUIDKey(clusterUUID, clusterUUIDKey);
    return db.read(clustersByUUIDColumnFamily, clusterUUIDKey, name, failure);
  }

  bool validateClusterForUpsert(const MothershipProdigyCluster& cluster, MothershipProdigyCluster& normalizedCluster, String *failure = nullptr)
  {
    if (cluster.internalTransportProfile != MothershipInternalTransportProfile::tls &&
        cluster.internalTransportProfile != MothershipInternalTransportProfile::aegisX25519V1)
    {
      if (failure) failure->assign("invalid internal transport profile"_ctv);
      return false;
    }
    if (!mothershipManagementEndpointValid(cluster.managementEndpoint))
    {
      if (failure) failure->assign("managementEndpoint must be empty or a complete pinned global unicast IPv6 endpoint"_ctv);
      return false;
    }
    MothershipProdigyCluster candidate = cluster;
    if (candidate.bgpAuthorizedOriginPrefixes.size() > 256 ||
        (candidate.bgpAuthorizedOriginPrefixes.empty() == false && !mothershipClusterBGPEnabled(candidate)))
    {
      if (failure) failure->assign("BGP origin authorization requires an enabled BGP configuration and at most 256 prefixes"_ctv);
      return false;
    }
    for (uint32_t index = 0; index < candidate.bgpAuthorizedOriginPrefixes.size(); ++index)
    {
      const IPPrefix& prefix = candidate.bgpAuthorizedOriginPrefixes[index];
      if (prefix.cidr > (prefix.network.is6 ? 128 : 32) || !prefix.equals(prefix.canonicalized()))
      {
        if (failure) failure->assign("BGP origin authorization prefixes must be canonical"_ctv);
        return false;
      }
      if (!mothershipProviderBGPOriginPrefixAllowed(prefix))
      {
        if (failure) failure->assign("BGP origin authorization prefixes must not be ULA"_ctv);
        return false;
      }
      for (uint32_t other = 0; other < index; ++other)
        if (prefix.equals(candidate.bgpAuthorizedOriginPrefixes[other]))
        {
          if (failure) failure->assign("BGP origin authorization prefixes must be unique"_ctv);
          return false;
        }
    }
    if (normalizeClusterForStorage(candidate, failure) == false)
    {
      return false;
    }

    Vector<ClusterMachine> candidateClaims = {};
    collectClaimedClusterMachines(candidate, candidateClaims);
    if (candidateClaims.empty())
    {
      normalizedCluster = std::move(candidate);
      if (failure)
      {
        failure->clear();
      }
      return true;
    }

    Vector<MothershipProdigyCluster> clusters = {};
    if (listClusters(clusters, failure) == false)
    {
      return false;
    }

    for (const MothershipProdigyCluster& existingCluster : clusters)
    {
      if (existingCluster.name.equals(candidate.name) || (candidate.clusterUUID != 0 && existingCluster.clusterUUID == candidate.clusterUUID))
      {
        continue;
      }

      Vector<ClusterMachine> existingClaims = {};
      collectClaimedClusterMachines(existingCluster, existingClaims);
      for (const ClusterMachine& candidateMachine : candidateClaims)
      {
        for (const ClusterMachine& existingMachine : existingClaims)
        {
          if (candidateMachine.sameIdentityAs(existingMachine) == false)
          {
            continue;
          }

          String label = {};
          candidateMachine.renderIdentityLabel(label);
          if (failure)
          {
            failure->snprintf<"machine '{}' already belongs to cluster '{}'"_ctv>(label, existingCluster.name);
          }
          return false;
        }
      }
    }

    normalizedCluster = std::move(candidate);
    if (failure)
    {
      failure->clear();
    }
    return true;
  }

  bool upsertCluster(const MothershipProdigyCluster& cluster, MothershipProdigyCluster *storedCluster = nullptr, String *failure = nullptr)
  {
    return upsertClusterWithBGPOriginPolicyMode(cluster, false, nullptr, storedCluster, failure);
  }

  bool persistTestPublicIngressPolicy(const MothershipProdigyCluster& expected,
      const String& source, const Vector<MothershipTestPublicIngressBinding>& bindings,
      const BGPOriginPolicyLock& heldPolicyLock, String& failure)
  {
    auto section = db.section();
    MothershipProdigyCluster current = {};
    if (heldPolicyLock.fd < 0 || !getCluster(expected.name, current, &failure) ||
        current.clusterUUID == 0 || current.clusterUUID != expected.clusterUUID ||
        current.deploymentMode != MothershipClusterDeploymentMode::test || !current.test.enableFakeIpv4Boundary ||
        current.datacenterFragment != expected.datacenterFragment ||
        !current.test.workspaceRoot.equals(expected.test.workspaceRoot) || current.topology != expected.topology ||
        !current.test.fakePublicIngressSourcePreservingIPv4.equals(expected.test.fakePublicIngressSourcePreservingIPv4) ||
        current.test.fakePublicIngressBindings != expected.test.fakePublicIngressBindings ||
        !mothershipTestClusterPublicIngressSourcePreservingIPv4Valid(source) ||
        !mothershipTestPublicIngressBindingsValid(current, bindings))
    {
      if (failure.empty()) failure.assign("test public ingress policy or cluster ownership changed"_ctv);
      return false;
    }
    if (source.equals(current.test.fakePublicIngressSourcePreservingIPv4) &&
        bindings == current.test.fakePublicIngressBindings) return true;
    current.test.fakePublicIngressSourcePreservingIPv4 = source;
    current.test.fakePublicIngressBindings = bindings;
    String serialized = {};
    serializeClusterValue(current, serialized);
    return db.write(clustersColumnFamily, current.name, serialized, &failure);
  }

  // DNS and ACME are normally immutable cluster identity.  A cluster created
  // without either may make one initial, complete enablement through the
  // explicit administration command below; it cannot rotate, disable, or
  // partially alter that identity through this exception.
  bool enableInitialDNSACME(const String& identity,
                            MothershipClusterProvider dnsProvider,
                            const String& dnsProviderCredentialName,
                            const ProdigyACMEConfig& acme,
                            MothershipProdigyCluster *storedCluster = nullptr,
                            String *failure = nullptr,
                            const BGPOriginPolicyLock *heldPolicyLock = nullptr,
                            const String& acmeAccountName = {})
  {
    BGPOriginPolicyLock ownedPolicyLock = {};
    if (heldPolicyLock == nullptr)
    {
      if (lockBGPOriginPolicy(ownedPolicyLock, failure) == false)
      {
        return false;
      }
      heldPolicyLock = &ownedPolicyLock;
    }
    else if (heldPolicyLock->fd < 0)
    {
      if (failure) failure->assign("BGP origin policy lock required"_ctv);
      return false;
    }
    auto section = db.section();

    MothershipProdigyCluster existing = {};
    if (getClusterByIdentity(identity, existing, failure) == false)
    {
      return false;
    }

    if (existing.dnsProvider != MothershipClusterProvider::unknown ||
        existing.dnsProviderCredentialName.size() != 0 || existing.acme.configured())
    {
      if (failure) failure->assign("cluster DNS/ACME is already configured"_ctv);
      return false;
    }
    if (dnsProvider == MothershipClusterProvider::unknown ||
        dnsProviderCredentialName.size() == 0 || acme.configured() == false)
    {
      if (failure) failure->assign("initial DNS/ACME enablement requires complete DNS and ACME configuration"_ctv);
      return false;
    }

    MothershipProdigyCluster candidate = existing;
    candidate.dnsProvider = dnsProvider;
    candidate.dnsProviderCredentialName = dnsProviderCredentialName;
    candidate.acme = acme;
    candidate.acmeAccountName = acmeAccountName;
    return upsertClusterWithBGPOriginPolicyMode(candidate, false, heldPolicyLock, storedCluster, failure, true);
  }

  // A cluster that references a Mothership ACME account follows that
  // account's contact.  This is the sole durable change to a configured
  // cluster's ACME contact: it requires the existing reference, keeps the
  // managed Certbot fields, and is idempotent when already applied.  Inline
  // (unreferenced) ACME configuration remains immutable.
  bool applyACMEAccountContact(const String& identity,
                               const MothershipACMEAccount& account,
                               MothershipProdigyCluster *storedCluster = nullptr,
                               String *failure = nullptr,
                               const BGPOriginPolicyLock *heldPolicyLock = nullptr,
                               bool *changed = nullptr)
  {
    if (changed) *changed = false;
    BGPOriginPolicyLock ownedPolicyLock = {};
    if (heldPolicyLock == nullptr)
    {
      if (lockBGPOriginPolicy(ownedPolicyLock, failure) == false) return false;
      heldPolicyLock = &ownedPolicyLock;
    }
    else if (heldPolicyLock->fd < 0)
    {
      if (failure) failure->assign("BGP origin policy lock required"_ctv);
      return false;
    }
    auto section = db.section();

    if (mothershipValidateACMEAccount(account, failure) == false) return false;
    MothershipProdigyCluster existing = {};
    if (getClusterByIdentity(identity, existing, failure) == false) return false;
    if (existing.acmeAccountName.empty() || existing.acmeAccountName.equals(account.name) == false)
    {
      if (failure) failure->assign("cluster does not reference this acme account"_ctv);
      return false;
    }
    MothershipProdigyCluster candidate = existing;
    mothershipApplyACMEAccountContact(account, candidate.acme);
    if (candidate.acme == existing.acme)
    {
      if (storedCluster) *storedCluster = existing;
      if (failure) failure->clear();
      return true;
    }
    if (changed) *changed = true;
    return upsertClusterWithBGPOriginPolicyMode(candidate, false, heldPolicyLock, storedCluster, failure, false, false, true);
  }

  // DNS/ACME identity is otherwise immutable.  This is the sole durable
  // reference rotation: caller holds the same full-record lock across its
  // configure acknowledgement and this exact expected-old CAS.
  bool rotateDNSCredentialReference(const String& identity,
                                    const String& expectedOldCredentialName,
                                    const String& newCredentialName,
                                    MothershipProdigyCluster *storedCluster = nullptr,
                                    String *failure = nullptr,
                                    const BGPOriginPolicyLock *heldPolicyLock = nullptr)
  {
    BGPOriginPolicyLock ownedPolicyLock = {};
    if (heldPolicyLock == nullptr)
    {
      if (lockBGPOriginPolicy(ownedPolicyLock, failure) == false) return false;
      heldPolicyLock = &ownedPolicyLock;
    }
    else if (heldPolicyLock->fd < 0)
    {
      if (failure) failure->assign("BGP origin policy lock required"_ctv);
      return false;
    }
    auto section = db.section();

    if (expectedOldCredentialName.empty() || newCredentialName.empty())
    {
      if (failure) failure->assign("DNS credential rotation requires expected and new credential names"_ctv);
      return false;
    }
    MothershipProdigyCluster existing = {};
    if (getClusterByIdentity(identity, existing, failure) == false) return false;
    if (existing.dnsProvider == MothershipClusterProvider::unknown ||
        existing.dnsProviderCredentialName.empty() || existing.acme.configured() == false)
    {
      if (failure) failure->assign("cluster requires complete configured DNS and ACME before credential rotation"_ctv);
      return false;
    }
    if (existing.dnsProviderCredentialName.equals(expectedOldCredentialName) == false)
    {
      if (failure) failure->assign("cluster DNS credential reference does not match expected old credential"_ctv);
      return false;
    }
    if (expectedOldCredentialName.equals(newCredentialName))
    {
      if (storedCluster) *storedCluster = existing;
      if (failure) failure->clear();
      return true;
    }
    MothershipProdigyCluster candidate = existing;
    candidate.dnsProviderCredentialName = newCredentialName;
    return upsertClusterWithBGPOriginPolicyMode(candidate, false, heldPolicyLock, storedCluster, failure, false, true);
  }

  // Ordinary cluster writers do not own BGP origin policy. Serialize every
  // full-record update with the policy lock and retain the durable policy from
  // the latest record so a stale unrelated update cannot silently erase it.
  bool upsertClusterWithBGPOriginPolicyMode(const MothershipProdigyCluster& cluster,
                                             bool replaceBGPOriginPolicy,
                                             const BGPOriginPolicyLock *heldPolicyLock,
                                             MothershipProdigyCluster *storedCluster = nullptr,
                                             String *failure = nullptr,
                                             bool allowInitialDNSACMEEnablement = false,
                                             bool allowDNSCredentialRotation = false,
                                             bool allowACMEAccountContactUpdate = false)
  {
    BGPOriginPolicyLock ownedPolicyLock = {};
    if (heldPolicyLock == nullptr)
    {
      if (lockBGPOriginPolicy(ownedPolicyLock, failure) == false)
      {
        return false;
      }
    }
    else if (heldPolicyLock->fd < 0)
    {
      if (failure) failure->assign("BGP origin policy lock required"_ctv);
      return false;
    }
    auto section = db.section();

    String serialized;
    MothershipProdigyCluster stored = cluster;

    MothershipProdigyCluster existingCluster = {};
    String existingFailure = {};
    bool hadExistingCluster = getCluster(cluster.name, existingCluster, &existingFailure);
    if (hadExistingCluster == false && existingFailure.equal("record not found"_ctv) == false)
    {
      if (failure)
      {
        *failure = existingFailure;
      }
      return false;
    }

    if (hadExistingCluster && stored.clusterUUID == 0)
    {
      stored.clusterUUID = existingCluster.clusterUUID;
    }

    if (!hadExistingCluster && !stored.test.fakePublicIngressBindings.empty())
    {
      if (failure) failure->assign("new clusters require live public ingress binding configuration"_ctv);
      return false;
    }

    if (hadExistingCluster && replaceBGPOriginPolicy == false)
    {
      stored.bgpAuthorizedOriginPrefixes = existingCluster.bgpAuthorizedOriginPrefixes;
    }

    // An account-referenced contact is owned by applyACMEAccountContact.  An
    // ordinary full-record update may carry a contact read before the latest
    // account change, so it retains the durable contact instead of reverting
    // it (or failing the unrelated update).
    if (hadExistingCluster && allowACMEAccountContactUpdate == false && existingCluster.acmeAccountName.size() > 0 &&
        stored.acmeAccountName.equals(existingCluster.acmeAccountName))
    {
      stored.acme = existingCluster.acme;
    }

    if (hadExistingCluster && mothershipClusterUsesVirtualDatacenter(stored))
    {
      // Existing callers carry a synthesized control path.  Validate the rest
      // of the update normally, then regenerate this derived field below.
      stored.controls.clear();
      stored.test.fakePublicIngressSourcePreservingIPv4 = existingCluster.test.fakePublicIngressSourcePreservingIPv4;
      stored.test.fakePublicIngressBindings = existingCluster.test.fakePublicIngressBindings;
    }

    // Preserve the established configuration-error ordering.  Fragment
    // allocation scans the registry and also enforces virtual-datacenter
    // tenancy; malformed cluster requests must still fail their own schema
    // validation before either of those cross-record checks.  Zero is the
    // new-cluster "allocate for me" value, so give only this validation copy
    // a nonzero placeholder and validate the final allocated record again
    // below.
    MothershipProdigyCluster preflight = stored;
    if (preflight.datacenterFragment == 0) preflight.datacenterFragment = 1;
    if (validateClusterForUpsert(preflight, preflight, failure) == false)
    {
      return false;
    }

    // An existing record owns its mesh prefix permanently. A new record gets
    // a globally unique prefix before validation/configuration can publish it.
    if (hadExistingCluster)
    {
      stored.datacenterFragment = existingCluster.datacenterFragment;
    }
    if (allocateDatacenterFragment(stored, hadExistingCluster, failure) == false)
    {
      return false;
    }

    // Once a fleet aggregate exists, normal cluster onboarding owns the exact
    // local /48 policy.  This is intentionally after tag allocation and
    // before final storage validation, so a caller cannot substitute a peer
    // site prefix and IPv4-only/old records remain unchanged without a pool.
    MothershipPublicIPv6FleetPool fleetPool = {}; String fleetPoolFailure = {};
    if (loadPublicIPv6FleetPool(fleetPool, &fleetPoolFailure))
    {
      if (!reconcilePublicIPv6FleetCluster(fleetPool, stored, failure)) return false;
    }
    else if (!fleetPoolFailure.equal("record not found"_ctv))
    {
      if (failure) *failure = fleetPoolFailure;
      return false;
    }

    if (validateClusterForUpsert(stored, stored, failure) == false)
    {
      return false;
    }

    if (mothershipClusterUsesVirtualDatacenter(stored))
    {
      // The final fragment changes the derived control socket domain; regenerate
      // controls after validation has accepted the finalized record.
      mothershipResolveTestClusterControlRecord(stored.controls, stored);
    }

    if (hadExistingCluster && existingCluster.clusterUUID != 0 && stored.clusterUUID != existingCluster.clusterUUID)
    {
      if (failure)
      {
        failure->assign("clusterUUID is immutable for an existing cluster");
      }
      return false;
    }

    const bool initialDNSACMEEnablement = hadExistingCluster && allowInitialDNSACMEEnablement &&
        existingCluster.dnsProvider == MothershipClusterProvider::unknown &&
        existingCluster.dnsProviderCredentialName.size() == 0 && existingCluster.acme.configured() == false &&
        stored.dnsProvider != MothershipClusterProvider::unknown && stored.dnsProviderCredentialName.size() > 0 &&
        stored.acme.configured();

    if (hadExistingCluster && stored.dnsProvider != existingCluster.dnsProvider && initialDNSACMEEnablement == false)
    {
      if (failure)
      {
        failure->assign("dnsProvider is immutable for an existing cluster");
      }
      return false;
    }

    if (hadExistingCluster && stored.acmeAccountName.equals(existingCluster.acmeAccountName) == false && initialDNSACMEEnablement == false)
    {
      if (failure)
      {
        failure->assign("acmeAccountName is immutable for an existing cluster");
      }
      return false;
    }

    // Only the referenced account's contact may change; the managed Certbot
    // fields and any inline contact stay immutable.
    const bool acmeAccountContactUpdate = hadExistingCluster && allowACMEAccountContactUpdate &&
        existingCluster.acmeAccountName.size() > 0 && stored.acmeAccountName.equals(existingCluster.acmeAccountName) &&
        stored.acme.certbotInstall.equals(existingCluster.acme.certbotInstall) &&
        stored.acme.certbotPath.equals(existingCluster.acme.certbotPath) &&
        stored.acme.certbotVersion.equals(existingCluster.acme.certbotVersion);
    if (hadExistingCluster && (stored.acme == existingCluster.acme) == false && initialDNSACMEEnablement == false &&
        acmeAccountContactUpdate == false)
    {
      if (failure)
      {
        failure->assign("acme config is immutable for an existing cluster");
      }
      return false;
    }

    if (hadExistingCluster && stored.dnsProviderCredentialName.equals(existingCluster.dnsProviderCredentialName) == false &&
        initialDNSACMEEnablement == false && allowDNSCredentialRotation == false)
    {
      if (failure)
      {
        failure->assign("dnsProviderCredentialName is immutable for an existing cluster outside DNS credential rotation");
      }
      return false;
    }

    String existingUUIDOwner = {};
    String uuidIndexFailure = {};
    bool uuidMapped = getClusterNameByUUID(stored.clusterUUID, existingUUIDOwner, &uuidIndexFailure);
    if (uuidMapped)
    {
      if (existingUUIDOwner.equals(stored.name) == false)
      {
        if (failure)
        {
          failure->assign("clusterUUID already exists");
        }
        return false;
      }
    }
    else if (uuidIndexFailure.equal("record not found"_ctv) == false)
    {
      if (failure)
      {
        *failure = uuidIndexFailure;
      }
      return false;
    }

    serializeClusterValue(stored, serialized);
    if (db.write(clustersColumnFamily, stored.name, serialized, failure) == false)
    {
      return false;
    }

    String clusterUUIDKey = {};
    renderClusterUUIDKey(stored.clusterUUID, clusterUUIDKey);
    if (db.write(clustersByUUIDColumnFamily, clusterUUIDKey, stored.name, failure) == false)
    {
      if (hadExistingCluster)
      {
        String rollbackSerialized = {};
        serializeClusterValue(existingCluster, rollbackSerialized);
        String rollbackFailure = {};
        (void)db.write(clustersColumnFamily, existingCluster.name, rollbackSerialized, &rollbackFailure);
      }
      else
      {
        String rollbackFailure = {};
        (void)db.remove(clustersColumnFamily, stored.name, &rollbackFailure);
      }

      return false;
    }

    if (storedCluster != nullptr)
    {
      *storedCluster = stored;
    }

    return true;
  }

  // The authorize/revoke commands hold this lock across their registry decision
  // and any dependent Brain RPC. They are the only callers permitted to replace
  // the durable policy vector.
  bool upsertClusterBGPOriginPolicy(const MothershipProdigyCluster& cluster,
                                    const BGPOriginPolicyLock& heldPolicyLock,
                                    MothershipProdigyCluster *storedCluster = nullptr,
                                    String *failure = nullptr)
  {
    return upsertClusterWithBGPOriginPolicyMode(cluster, true, &heldPolicyLock, storedCluster, failure);
  }

  bool createCluster(const MothershipProdigyCluster& cluster, MothershipProdigyCluster *storedCluster = nullptr, String *failure = nullptr)
  {
    BGPOriginPolicyLock policyLock = {};
    if (!lockBGPOriginPolicy(policyLock, failure)) return false;
    auto section = db.section();
    bool exists = false;
    if (clusterExists(cluster.name, exists, failure) == false)
    {
      return false;
    }

    if (exists)
    {
      if (failure)
      {
        failure->assign("cluster already exists");
      }
      return false;
    }

    return upsertClusterWithBGPOriginPolicyMode(cluster, false, &policyLock, storedCluster, failure);
  }

  // A refresh observation (clusterReport, a topology fetch, a failed Brain
  // request) owns only lastRefreshMs, lastRefreshFailure and, when it observed
  // one, the topology.  It applies exactly those to the current record, so a
  // command that read the cluster before a long Brain round trip cannot
  // revert what another command persisted meanwhile.  It never recreates a
  // removed cluster.
  bool persistClusterObservation(const MothershipProdigyCluster& observed, bool includesTopology,
                                 MothershipProdigyCluster *storedCluster = nullptr, String *failure = nullptr)
  {
    BGPOriginPolicyLock policyLock = {};
    if (!lockBGPOriginPolicy(policyLock, failure)) return false;
    auto section = db.section();
    MothershipProdigyCluster current = {};
    if (!getCluster(observed.name, current, failure)) return false;
    if (observed.clusterUUID != 0 && current.clusterUUID != observed.clusterUUID)
    {
      if (failure) failure->assign("cluster identity changed during refresh"_ctv);
      return false;
    }
    current.lastRefreshMs = observed.lastRefreshMs;
    current.lastRefreshFailure = observed.lastRefreshFailure;
    if (includesTopology) current.topology = observed.topology;
    return upsertClusterWithBGPOriginPolicyMode(current, false, &policyLock, storedCluster, failure);
  }

  bool getCluster(const String& name, MothershipProdigyCluster& cluster, String *failure = nullptr)
  {
    if (name.size() == 0)
    {
      if (failure)
      {
        failure->assign("cluster name required");
      }
      return false;
    }

    String serialized;
    if (db.read(clustersColumnFamily, name, serialized, failure) == false)
    {
      return false;
    }

    if (deserializeClusterValue(reinterpret_cast<const uint8_t *>(serialized.data()), serialized.size(), cluster, failure) == false)
    {
      return false;
    }

    return true;
  }

  bool getClusterByIdentity(const String& identity, MothershipProdigyCluster& cluster, String *failure = nullptr)
  {
    auto section = db.section();
    if (identity.size() == 0)
    {
      if (failure)
      {
        failure->assign("cluster identity required");
      }
      return false;
    }

    String getFailure = {};
    if (getCluster(identity, cluster, &getFailure))
    {
      if (failure)
      {
        failure->clear();
      }
      return true;
    }

    if (getFailure.equal("record not found"_ctv) == false)
    {
      if (failure)
      {
        *failure = getFailure;
      }
      return false;
    }

    String clusterName = {};
    if (db.read(clustersByUUIDColumnFamily, identity, clusterName, &getFailure))
    {
      return getCluster(clusterName, cluster, failure);
    }

    if (getFailure.equal("record not found"_ctv) == false)
    {
      if (failure)
      {
        *failure = getFailure;
      }
      return false;
    }

    if (failure)
    {
      failure->assign("record not found"_ctv);
    }
    return false;
  }

  bool removeClusterByIdentity(const String& identity, String *failure = nullptr)
  {
    MothershipProdigyCluster cluster = {};
    if (getClusterByIdentity(identity, cluster, failure) == false)
    {
      return false;
    }

    return removeCluster(cluster.name, failure);
  }

  bool removeCluster(const String& name, String *failure = nullptr)
  {
    if (name.size() == 0)
    {
      if (failure)
      {
        failure->assign("cluster name required");
      }
      return false;
    }

    G6OperationLock lock;
    if (!lockG6Operations(lock, failure)) return false;

    MothershipProdigyCluster cluster = {};
    if (getCluster(name, cluster, failure) == false)
    {
      return false;
    }

    String serializedCluster = {};
    serializeClusterValue(cluster, serializedCluster);

    if (db.remove(clustersColumnFamily, name, failure) == false)
    {
      return false;
    }

    if (cluster.clusterUUID != 0)
    {
      String clusterUUIDKey = {};
      renderClusterUUIDKey(cluster.clusterUUID, clusterUUIDKey);

      String removeIndexFailure = {};
      if (db.remove(clustersByUUIDColumnFamily, clusterUUIDKey, &removeIndexFailure) == false && removeIndexFailure.equal("record not found"_ctv) == false)
      {
        String rollbackFailure = {};
        (void)db.write(clustersColumnFamily, cluster.name, serializedCluster, &rollbackFailure);

        if (failure)
        {
          *failure = removeIndexFailure;
        }
        return false;
      }
    }

    return true;
  }

  bool listClusters(Vector<MothershipProdigyCluster>& clusters, String *failure = nullptr)
  {
    clusters.clear();

    Vector<String> serializedClusters;
    if (db.listValues(clustersColumnFamily, serializedClusters, failure) == false)
    {
      return false;
    }

    for (const String& serialized : serializedClusters)
    {
      MothershipProdigyCluster cluster = {};
      if (deserializeClusterValue(reinterpret_cast<const uint8_t *>(serialized.data()), serialized.size(), cluster, failure) == false)
      {
        return false;
      }

      clusters.push_back(cluster);
    }

    return true;
  }

};
