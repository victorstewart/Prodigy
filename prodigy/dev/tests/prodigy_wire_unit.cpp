#include <prodigy/ingress.validation.h>
#include <prodigy/wire.h>
#include <prodigy/version.h>
#include <prodigy/deployment.plan.admission.h>
#include <prodigy/bundle.artifact.h>
#include <prodigy/neuron/container.inplace.root.h>
#include <prodigy/neuron/startup.failure.h>
#include <prodigy/neuron/resize.adoption.h>
#include <services/debug.h>
#include <switchboard/common/structs.h>

#include <fcntl.h>
#include <linux/fs.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#include <cstdio>
#include <cstdlib>
#include <string_view>
#include <thread>
#include <unistd.h>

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
      String line;
      line.append("FAIL: "_ctv);
      line.append(name);
      line.append('\n');
      (void)write(STDERR_FILENO, line.data(), line.size());
      failed += 1;
    }
  }
};

// Drives the retired system-container launch-plan slot that every ContainerPlan
// still carries, without the rest of the plan around it.
struct RetiredSystemContainerPlanProbe {};

template <typename S>
static void serialize(S&& serializer, RetiredSystemContainerPlanProbe&)
{
  (void)prodigySerializeRetiredSystemContainerPlan(serializer);
}

static bool equalStringVector(const Vector<String>& lhs, const Vector<String>& rhs)
{
  if (lhs.size() != rhs.size())
  {
    return false;
  }

  for (uint32_t index = 0; index < lhs.size(); index += 1)
  {
    if (lhs[index].equal(rhs[index]) == false)
    {
      return false;
    }
  }

  return true;
}

static bool equalIPAddressVector(const Vector<IPAddress>& lhs, const Vector<IPAddress>& rhs)
{
  if (lhs.size() != rhs.size())
  {
    return false;
  }

  for (uint32_t index = 0; index < lhs.size(); index += 1)
  {
    if (lhs[index].equals(rhs[index]) == false)
    {
      return false;
    }
  }

  return true;
}

static bool equalTlsIdentity(const TlsIdentity& lhs, const TlsIdentity& rhs)
{
  return lhs.name.equal(rhs.name) &&
         lhs.generation == rhs.generation &&
         lhs.notBeforeMs == rhs.notBeforeMs &&
         lhs.notAfterMs == rhs.notAfterMs &&
         lhs.certPem.equal(rhs.certPem) &&
         lhs.keyPem.equal(rhs.keyPem) &&
         lhs.chainPem.equal(rhs.chainPem) &&
         equalStringVector(lhs.dnsSans, rhs.dnsSans) &&
         equalIPAddressVector(lhs.ipSans, rhs.ipSans) &&
         equalStringVector(lhs.tags, rhs.tags);
}

static bool equalApiCredential(const ApiCredential& lhs, const ApiCredential& rhs)
{
  if (lhs.name.equal(rhs.name) == false ||
      lhs.provider.equal(rhs.provider) == false ||
      lhs.generation != rhs.generation ||
      lhs.expiresAtMs != rhs.expiresAtMs ||
      lhs.activeFromMs != rhs.activeFromMs ||
      lhs.sunsetAtMs != rhs.sunsetAtMs ||
      lhs.material.equal(rhs.material) == false ||
      lhs.metadata.size() != rhs.metadata.size())
  {
    return false;
  }

  for (const auto& [key, value] : lhs.metadata)
  {
    auto it = rhs.metadata.find(key);
    if (it == rhs.metadata.end() || it->second.equal(value) == false)
    {
      return false;
    }
  }

  return true;
}

static bool equalTlsResumptionWormholeConfig(const TlsResumptionWormholeConfig& lhs, const TlsResumptionWormholeConfig& rhs)
{
  return equalStringVector(lhs.alpns, rhs.alpns) &&
         equalStringVector(lhs.sniNames, rhs.sniNames);
}

static bool equalWormholeDNSConfig(const WormholeDNSConfig& lhs, const WormholeDNSConfig& rhs)
{
  return lhs.provider.equal(rhs.provider) &&
         lhs.credentialName.equal(rhs.credentialName) &&
         lhs.zone.equal(rhs.zone) &&
         lhs.name.equal(rhs.name) &&
         lhs.type.equal(rhs.type) &&
         lhs.ttl == rhs.ttl &&
         lhs.allowSingleMachine == rhs.allowSingleMachine;
}

static bool equalTlsResumptionSnapshots(const Vector<TlsResumptionSnapshot>& lhs, const Vector<TlsResumptionSnapshot>& rhs)
{
  if (lhs.size() != rhs.size())
  {
    return false;
  }

  for (uint32_t index = 0; index < lhs.size(); index += 1)
  {
    if (prodigyTlsResumptionSnapshotsEqual(lhs[index], rhs[index]) == false)
    {
      return false;
    }
  }

  return true;
}

static bool equalTlsResumptionApplyResult(const TlsResumptionApplyResult& lhs, const TlsResumptionApplyResult& rhs)
{
  return lhs.wormholeName.equal(rhs.wormholeName) &&
         lhs.generation == rhs.generation &&
         lhs.success == rhs.success &&
         lhs.failureReason.equal(rhs.failureReason);
}

static bool equalTlsIdentityApplyResult(const TlsIdentityApplyResult& lhs, const TlsIdentityApplyResult& rhs)
{
  return lhs.identityName.equal(rhs.identityName) &&
         lhs.generation == rhs.generation &&
         lhs.success == rhs.success &&
         lhs.failureReason.equal(rhs.failureReason);
}

static bool equalCredentialApplyAck(const CredentialApplyAck& lhs, const CredentialApplyAck& rhs)
{
  if (lhs.tlsResults.size() != rhs.tlsResults.size() ||
      lhs.resumptionResults.size() != rhs.resumptionResults.size())
  {
    return false;
  }
  for (uint32_t index = 0; index < lhs.tlsResults.size(); index += 1)
  {
    if (equalTlsIdentityApplyResult(lhs.tlsResults[index], rhs.tlsResults[index]) == false)
    {
      return false;
    }
  }
  for (uint32_t index = 0; index < lhs.resumptionResults.size(); index += 1)
  {
    if (equalTlsResumptionApplyResult(lhs.resumptionResults[index], rhs.resumptionResults[index]) == false)
    {
      return false;
    }
  }
  return true;
}

static bool equalCredentialBundle(const CredentialBundle& lhs, const CredentialBundle& rhs)
{
  if (lhs.bundleGeneration != rhs.bundleGeneration ||
      lhs.tlsIdentities.size() != rhs.tlsIdentities.size() ||
      lhs.apiCredentials.size() != rhs.apiCredentials.size() ||
      equalTlsResumptionSnapshots(lhs.tlsResumptionSnapshots, rhs.tlsResumptionSnapshots) == false)
  {
    return false;
  }

  for (uint32_t index = 0; index < lhs.tlsIdentities.size(); index += 1)
  {
    if (equalTlsIdentity(lhs.tlsIdentities[index], rhs.tlsIdentities[index]) == false)
    {
      return false;
    }
  }

  for (uint32_t index = 0; index < lhs.apiCredentials.size(); index += 1)
  {
    if (equalApiCredential(lhs.apiCredentials[index], rhs.apiCredentials[index]) == false)
    {
      return false;
    }
  }

  return true;
}

static bool equalCredentialDelta(const CredentialDelta& lhs, const CredentialDelta& rhs)
{
  if (lhs.bundleGeneration != rhs.bundleGeneration ||
      lhs.updatedTls.size() != rhs.updatedTls.size() ||
      lhs.updatedApi.size() != rhs.updatedApi.size() ||
      equalTlsResumptionSnapshots(lhs.updatedResumptionSnapshots, rhs.updatedResumptionSnapshots) == false ||
      lhs.reason.equal(rhs.reason) == false ||
      equalStringVector(lhs.removedTlsNames, rhs.removedTlsNames) == false ||
      equalStringVector(lhs.removedApiNames, rhs.removedApiNames) == false ||
      equalStringVector(lhs.removedResumptionWormholeNames, rhs.removedResumptionWormholeNames) == false)
  {
    return false;
  }

  for (uint32_t index = 0; index < lhs.updatedTls.size(); index += 1)
  {
    if (equalTlsIdentity(lhs.updatedTls[index], rhs.updatedTls[index]) == false)
    {
      return false;
    }
  }

  for (uint32_t index = 0; index < lhs.updatedApi.size(); index += 1)
  {
    if (equalApiCredential(lhs.updatedApi[index], rhs.updatedApi[index]) == false)
    {
      return false;
    }
  }

  return true;
}

static bool equalRoutableResourceLeaseReport(const RoutableResourceLeaseReport& lhs, const RoutableResourceLeaseReport& rhs)
{
  if (lhs.success != rhs.success || lhs.failure.equal(rhs.failure) == false || lhs.leases.size() != rhs.leases.size())
  {
    return false;
  }
  for (uint32_t index = 0; index < lhs.leases.size(); index += 1)
  {
    if ((lhs.leases[index] == rhs.leases[index]) == false)
    {
      return false;
    }
  }
  return true;
}

static bool equalWhitehole(const Whitehole& lhs, const Whitehole& rhs)
{
  return lhs.transport == rhs.transport &&
         lhs.family == rhs.family &&
         lhs.source == rhs.source &&
         lhs.hasAddress == rhs.hasAddress &&
         lhs.address.equals(rhs.address) &&
         lhs.sourcePort == rhs.sourcePort &&
         lhs.bindingNonce == rhs.bindingNonce;
}

static bool equalWormhole(const Wormhole& lhs, const Wormhole& rhs)
{
  return lhs.name.equal(rhs.name) &&
         lhs.externalAddress.equals(rhs.externalAddress) &&
         lhs.deliveryAddress.equals(rhs.deliveryAddress) &&
         lhs.externalPort == rhs.externalPort &&
         lhs.containerPort == rhs.containerPort &&
         lhs.layer4 == rhs.layer4 &&
         lhs.isQuic == rhs.isQuic &&
         lhs.userCapacity.minimum == rhs.userCapacity.minimum &&
         lhs.userCapacity.maximum == rhs.userCapacity.maximum &&
         lhs.hasQuicCidKeyState == rhs.hasQuicCidKeyState &&
         lhs.source == rhs.source &&
         lhs.routablePrefixUUID == rhs.routablePrefixUUID &&
         lhs.hasTlsResumptionConfig == rhs.hasTlsResumptionConfig &&
         equalTlsResumptionWormholeConfig(lhs.tlsResumption, rhs.tlsResumption) &&
         lhs.hasDNSConfig == rhs.hasDNSConfig &&
         equalWormholeDNSConfig(lhs.dns, rhs.dns) &&
         lhs.quicCidKeyState.rotationHours == rhs.quicCidKeyState.rotationHours &&
         lhs.quicCidKeyState.activeKeyIndex == rhs.quicCidKeyState.activeKeyIndex &&
         lhs.quicCidKeyState.rotatedAtMs == rhs.quicCidKeyState.rotatedAtMs &&
         lhs.quicCidKeyState.keyMaterialByIndex[0] == rhs.quicCidKeyState.keyMaterialByIndex[0] &&
         lhs.quicCidKeyState.keyMaterialByIndex[1] == rhs.quicCidKeyState.keyMaterialByIndex[1];
}

static bool equalContainerParameters(const ContainerParameters& lhs, const ContainerParameters& rhs)
{
  if (lhs.uuid != rhs.uuid ||
      lhs.statefulTopology != rhs.statefulTopology ||
      lhs.deploymentID != rhs.deploymentID ||
      lhs.taskAttemptNumber != rhs.taskAttemptNumber ||
      lhs.memoryMB != rhs.memoryMB ||
      lhs.storageMB != rhs.storageMB ||
      lhs.nLogicalCores != rhs.nLogicalCores ||
      lhs.isolatedChildCgroups.size() != rhs.isolatedChildCgroups.size() ||
      lhs.backgroundChildCgroup != rhs.backgroundChildCgroup ||
      lhs.neuronFD != rhs.neuronFD ||
      lhs.lowCPU != rhs.lowCPU ||
      lhs.highCPU != rhs.highCPU ||
      lhs.private6.equals(rhs.private6) == false ||
      lhs.wormholes.size() != rhs.wormholes.size() ||
      lhs.whiteholes.size() != rhs.whiteholes.size() ||
      lhs.justCrashed != rhs.justCrashed ||
      lhs.datacenterUniqueTag != rhs.datacenterUniqueTag ||
      lhs.applicationName.equals(rhs.applicationName) == false ||
      lhs.ownRoles != rhs.ownRoles ||
      lhs.shardGroup != rhs.shardGroup ||
      lhs.shardGroups != rhs.shardGroups ||
      lhs.flags.size() != rhs.flags.size() ||
      lhs.ownServices.size() != rhs.ownServices.size() ||
      lhs.subscriptionPairings.size() != rhs.subscriptionPairings.size() ||
      lhs.advertisementPairings.size() != rhs.advertisementPairings.size() ||
      lhs.hasCredentialBundle != rhs.hasCredentialBundle)
  {
    return false;
  }

  for (uint32_t index = 0; index < lhs.isolatedChildCgroups.size(); index += 1)
  {
    if (lhs.isolatedChildCgroups[index] != rhs.isolatedChildCgroups[index])
    {
      return false;
    }
  }

  for (uint32_t index = 0; index < lhs.flags.size(); index += 1)
  {
    if (lhs.flags[index] != rhs.flags[index])
    {
      return false;
    }
  }

  for (uint32_t index = 0; index < lhs.ownServices.size(); index += 1)
  {
    const ContainerOwnService& left = lhs.ownServices[index];
    const ContainerOwnService& right = rhs.ownServices[index];
    if (left.role != right.role || left.shardGroup != right.shardGroup || left.port != right.port)
    {
      return false;
    }
  }

  for (uint32_t index = 0; index < lhs.subscriptionPairings.size(); index += 1)
  {
    if (!(lhs.subscriptionPairings[index] == rhs.subscriptionPairings[index]))
    {
      return false;
    }
  }

  for (uint32_t index = 0; index < lhs.advertisementPairings.size(); index += 1)
  {
    if (!(lhs.advertisementPairings[index] == rhs.advertisementPairings[index]))
    {
      return false;
    }
  }

  for (uint32_t index = 0; index < lhs.wormholes.size(); index += 1)
  {
    if (equalWormhole(lhs.wormholes[index], rhs.wormholes[index]) == false)
    {
      return false;
    }
  }

  for (uint32_t index = 0; index < lhs.whiteholes.size(); index += 1)
  {
    if (equalWhitehole(lhs.whiteholes[index], rhs.whiteholes[index]) == false)
    {
      return false;
    }
  }

  if (lhs.hasCredentialBundle)
  {
    return equalCredentialBundle(lhs.credentialBundle, rhs.credentialBundle);
  }

  return true;
}

static TlsIdentity makeTlsIdentity(void)
{
  TlsIdentity identity;
  identity.name.assign("container.internal"_ctv);
  identity.generation = 7;
  identity.notBeforeMs = 111;
  identity.notAfterMs = 222;
  identity.certPem.assign("cert"_ctv);
  identity.keyPem.assign("key"_ctv);
  identity.chainPem.assign("chain"_ctv);
  identity.dnsSans.push_back("a.internal"_ctv);
  identity.dnsSans.push_back("b.internal"_ctv);
  identity.ipSans.push_back(IPAddress("fd00::1", true));
  identity.tags.push_back("inbound"_ctv);
  return identity;
}

static ApiCredential makeApiCredential(void)
{
  ApiCredential credential;
  credential.name.assign("telnyx_bearer"_ctv);
  credential.provider.assign("telnyx"_ctv);
  credential.generation = 5;
  credential.expiresAtMs = 999;
  credential.activeFromMs = 333;
  credential.sunsetAtMs = 1111;
  credential.material.assign("secret-token"_ctv);
  credential.metadata.insert_or_assign("scope"_ctv, "sms"_ctv);
  credential.metadata.insert_or_assign("region"_ctv, "global"_ctv);
  return credential;
}

static TlsResumptionKeyEpoch makeTlsResumptionKeyEpoch(uint8_t seed)
{
  TlsResumptionKeyEpoch epoch;
  epoch.generation = 9000 + seed;
  epoch.role = (seed % 2) == 0 ? TlsResumptionKeyRole::issueAndAccept : TlsResumptionKeyRole::acceptOnly;
  for (uint32_t index = 0; index < sizeof(epoch.keyID); index += 1)
  {
    epoch.keyID[index] = uint8_t(seed + index);
  }
  for (uint32_t index = 0; index < sizeof(epoch.masterSecret); index += 1)
  {
    epoch.masterSecret[index] = uint8_t(0x80u + seed + index);
  }
  epoch.issueUntilMs = 222'000 + seed;
  epoch.acceptUntilMs = 333'000 + seed;
  return epoch;
}

static TlsResumptionWormholeConfig makeTlsResumptionWormholeConfig(void)
{
  TlsResumptionWormholeConfig config;
  config.alpns.push_back("h3"_ctv);
  config.sniNames.push_back("api.example.com"_ctv);
  return config;
}

static TlsResumptionSnapshot makeTlsResumptionSnapshot(void)
{
  TlsResumptionSnapshot snapshot;
  snapshot.generation = 12'345;
  snapshot.wormholeName.assign("public-api-quic"_ctv);
  snapshot.keyRing.push_back(makeTlsResumptionKeyEpoch(1));
  snapshot.keyRing.push_back(makeTlsResumptionKeyEpoch(2));
  return snapshot;
}

static TlsResumptionApplyResult makeTlsResumptionApplyResult(void)
{
  TlsResumptionApplyResult result;
  result.wormholeName.assign("public-api-quic"_ctv);
  result.generation = 12'346;
  result.success = false;
  result.failureReason.assign("stale generation"_ctv);
  return result;
}

static TlsResumptionApplyAck makeTlsResumptionApplyAck(void)
{
  TlsResumptionApplyAck ack;
  ack.results.push_back(makeTlsResumptionApplyResult());
  return ack;
}

static TlsIdentityApplyResult makeTlsIdentityApplyResult(void)
{
  TlsIdentityApplyResult tls;
  tls.identityName.assign("api-public"_ctv);
  tls.generation = 77;
  tls.success = false;
  tls.failureReason.assign("key rejected"_ctv);
  return tls;
}

static CredentialApplyAck makeCredentialApplyAck(void)
{
  CredentialApplyAck ack;
  ack.tlsResults.push_back(makeTlsIdentityApplyResult());
  ack.resumptionResults.push_back(makeTlsResumptionApplyResult());
  return ack;
}

static ContainerOwnService makeOwnService(uint8_t role, uint32_t shardGroup, uint16_t port)
{
  ContainerOwnService own = {};
  own.role = role;
  own.shardGroup = shardGroup;
  own.port = port;
  return own;
}

static ProdigyPairingFrame makePairingFrame(uint8_t role, uint32_t serviceShardGroup, uint32_t peerShardGroup, uint16_t port,
                                            uint128_t secret, uint128_t address, const char *peer)
{
  ProdigyPairingFrame frame = {};
  frame.activate = true;
  frame.role = role;
  frame.serviceShardGroup = serviceShardGroup;
  frame.peerShardGroup = peerShardGroup;
  frame.port = port;
  frame.secret = secret;
  frame.address = address;
  (void)frame.setPeerApplicationName(reinterpret_cast<const uint8_t *>(peer), strlen(peer));
  return frame;
}

static String readSDKFixture(const char *name)
{
  String bytes = {};
  char path[1024] = {};
  std::snprintf(path, sizeof(path), "%s/%s", PRODIGY_SDK_FIXTURE_DIR, name);
  FILE *file = std::fopen(path, "rb");
  if (file == nullptr) return bytes;
  uint8_t buffer[4096];
  size_t got = 0;
  while ((got = std::fread(buffer, 1, sizeof(buffer), file)) > 0) bytes.append(buffer, got);
  std::fclose(file);
  return bytes;
}

static ContainerParameters makeContainerParameters(void)
{
  ContainerParameters parameters;
  parameters.uuid = uint128_t(0x1122334455667788ULL);
  parameters.uuid <<= 64;
  parameters.uuid |= uint128_t(0x99AABBCCDDEEFF00ULL);
  parameters.deploymentID = 0x1234000000000055ULL;
  parameters.taskAttemptNumber = 3;
  parameters.memoryMB = 1024;
  parameters.storageMB = 2048;
  parameters.nLogicalCores = 3;
  parameters.isolatedChildCgroups.push_back(120);
  parameters.isolatedChildCgroups.push_back(121);
  parameters.backgroundChildCgroup = 122;
  parameters.neuronFD = 5;
  parameters.lowCPU = 7;
  parameters.highCPU = 9;
  parameters.applicationName.assign("Inventory"_ctv);
  parameters.ownServices.push_back(makeOwnService(uint8_t(ProdigySDK::ServiceRole::clients), ProdigySDK::NoShardGroup, 19'111));
  parameters.ownServices.push_back(makeOwnService(uint8_t(ProdigySDK::ServiceRole::siblings), ProdigySDK::NoShardGroup, 19'112));
  parameters.subscriptionPairings.push_back(makePairingFrame(uint8_t(ProdigySDK::ServiceRole::clients), 2, 2, 3210, 11, 12, "Catalog"));
  parameters.subscriptionPairings.push_back(makePairingFrame(uint8_t(ProdigySDK::ServiceRole::clients), ProdigySDK::NoShardGroup,
                                                             ProdigySDK::NoShardGroup, 6543, 21, 22, "Ledger"));
  parameters.advertisementPairings.push_back(makePairingFrame(uint8_t(ProdigySDK::ServiceRole::clients), ProdigySDK::NoShardGroup,
                                                              ProdigySDK::NoShardGroup, 19'111, 31, 32, "Gateway"));
  parameters.private6 = IPPrefix("fd00::10", true, 64);
  parameters.justCrashed = true;
  parameters.datacenterUniqueTag = 17;
  parameters.flags.push_back(44);
  parameters.flags.push_back(55);
  parameters.hasCredentialBundle = true;
  parameters.credentialBundle.bundleGeneration = 1234;
  parameters.credentialBundle.tlsIdentities.push_back(makeTlsIdentity());
  parameters.credentialBundle.apiCredentials.push_back(makeApiCredential());
  parameters.credentialBundle.tlsResumptionSnapshots.push_back(makeTlsResumptionSnapshot());
  return parameters;
}

static Wormhole makeContainerParametersWormhole(void)
{
  Wormhole wormhole = {};
  wormhole.name.assign("public-api-quic"_ctv);
  wormhole.externalAddress = IPAddress("2001:db8::44", true);
  wormhole.deliveryAddress = IPAddress("2001:db8:1::44", true);
  wormhole.externalPort = 443;
  wormhole.containerPort = 8443;
  wormhole.layer4 = IPPROTO_UDP;
  wormhole.isQuic = true;
  wormhole.userCapacity.minimum = 1;
  wormhole.userCapacity.maximum = 32;
  wormhole.hasQuicCidKeyState = true;
  wormhole.source = ExternalAddressSource::registeredRoutablePrefix;
  wormhole.routablePrefixUUID = uint128_t(0xAABBCCDD0011);
  wormhole.hasTlsResumptionConfig = true;
  wormhole.tlsResumption = makeTlsResumptionWormholeConfig();
  wormhole.hasDNSConfig = true;
  wormhole.dns.provider = "cloudflare"_ctv;
  wormhole.dns.credentialName = "cf-prod"_ctv;
  wormhole.dns.zone = "example.com"_ctv;
  wormhole.dns.name = "api.example.com"_ctv;
  wormhole.dns.type = "AAAA"_ctv;
  wormhole.dns.ttl = 300;
  wormhole.quicCidKeyState.rotationHours = 12;
  wormhole.quicCidKeyState.activeKeyIndex = 1;
  wormhole.quicCidKeyState.rotatedAtMs = 123'456'789;
  wormhole.quicCidKeyState.keyMaterialByIndex[0] = uint128_t(0x1111222233334444ULL);
  wormhole.quicCidKeyState.keyMaterialByIndex[1] = uint128_t(0xAAAABBBBCCCCDDDDULL);
  return wormhole;
}

static StatefulMeshRoles makeStatefulMeshRoles(void)
{
  StatefulDeploymentPlan plan = {};
  prodigyDeriveStatefulServicePrefixes(plan, 501);
  return StatefulMeshRoles::forShardGroup(plan, 501, 7);
}

static CredentialDelta makeCredentialDelta(void)
{
  CredentialDelta delta;
  delta.bundleGeneration = 4321;
  delta.updatedTls.push_back(makeTlsIdentity());
  delta.removedTlsNames.push_back("old.internal"_ctv);
  delta.updatedApi.push_back(makeApiCredential());
  delta.removedApiNames.push_back("legacy_token"_ctv);
  delta.updatedResumptionSnapshots.push_back(makeTlsResumptionSnapshot());
  delta.removedResumptionWormholeNames.push_back("old-api-quic"_ctv);
  delta.reason.assign("rotation"_ctv);
  return delta;
}

static RoutableResourceLeaseReport makeRoutableResourceLeaseReport(void)
{
  RoutableResourceLeaseReport report = {};
  report.success = true;

  RoutableResourceLease lease = {};
  lease.kind = RoutableResourceLeaseKind::dnsRecord;
  lease.owner.applicationID = 501;
  lease.owner.deploymentID = 6001;
  lease.owner.lineageID = 7001;
  lease.owner.name.assign("api"_ctv);
  lease.registeredPrefixUUID = uint128_t(0x8888);
  lease.address = IPAddress("203.0.113.10", false);
  lease.dnsProvider.assign("cloudflare"_ctv);
  lease.dnsCredentialName.assign("cf-prod"_ctv);
  lease.dnsZone.assign("example.com"_ctv);
  lease.dnsName.assign("api.example.com"_ctv);
  lease.dnsType.assign("A"_ctv);
  lease.dnsTTL = 300;
  report.leases.push_back(std::move(lease));
  return report;
}

template <typename T, typename Equal>
static void expectWireRoundTrip(TestSuite& suite, const T& expected, const char *decodeName, const char *roundTripName, Equal equal)
{
  String encoded;
  BitseryEngine::serialize(encoded, expected);

  T decoded;
  suite.expect(BitseryEngine::deserializeSafe(encoded, decoded), decodeName);
  suite.expect(equal(expected, decoded), roundTripName);
}

// Keep the established stateful-plan layout independent of the serializer so
// the compatibility test detects changes to any existing stateful-plan byte.
struct LegacyStatefulDeploymentPlan {
  StatefulDeploymentPlan plan = {};
  bool allMasters = false;
  bool seedingAlways = false; // retired: every stateful application is durable
};
template<class S> static void serialize(S&& serializer, LegacyStatefulDeploymentPlan& legacy)
{
  auto& plan = legacy.plan;
  serializer.value8b(plan.clientPrefix); serializer.value8b(plan.siblingPrefix);
  serializer.value8b(plan.cousinPrefix); serializer.value8b(plan.seedingPrefix); serializer.value8b(plan.shardingPrefix);
  serializer.value1b(plan.allowUpdateInPlace); serializer.value1b(legacy.seedingAlways);
  serializer.value1b(plan.neverShard); serializer.value1b(legacy.allMasters);
}

// The scaler layout before minValue/maxValue were retired.
struct LegacyBoundedScaler {
  Scaler scaler = {};
  uint32_t minValue = 0;
  uint32_t maxValue = 0;
};
template<class S> static void serialize(S&& serializer, LegacyBoundedScaler& legacy)
{
  auto& scaler = legacy.scaler;
  serializer.text1b(scaler.name, UINT32_MAX); serializer.value8b(scaler.percentile);
  serializer.value4b(scaler.lookbackSeconds); serializer.value8b(scaler.threshold);
  serializer.value1b(scaler.direction); serializer.value4b(legacy.minValue); serializer.value4b(legacy.maxValue);
}

static StatefulDeploymentPlan makeStatefulWriterPlan()
{
  StatefulDeploymentPlan plan = {};
  plan.neverShard = true;
  plan.clientPrefix = prodigyRuntimeStatefulServicePrefix(42, 9);
  plan.siblingPrefix = prodigyRuntimeStatefulServicePrefix(42, 11);
  plan.cousinPrefix = prodigyRuntimeStatefulServicePrefix(42, 12);
  plan.seedingPrefix = prodigyRuntimeStatefulServicePrefix(42, 13);
  plan.shardingPrefix = prodigyRuntimeStatefulServicePrefix(42, 14);
  return plan;
}

// The global single-writer mode, its topics and its writer byte (2) were
// retired with multi-cluster support. The slots stay reserved; the local
// writer modes keep their established bytes and the retired byte fails closed.
static void testRetiredGlobalSingleWriterPlan(TestSuite& suite)
{
  static_assert(uint16_t(MothershipTopic::reserved70) == 70);
  static_assert(uint16_t(MothershipTopic::reserved71) == 71);
  static_assert(uint16_t(MothershipTopic::reserved72) == 72);
  static_assert(uint16_t(NeuronTopic::reserved76) == 76);
  static_assert(uint16_t(ContainerTopic::reserved33) == 33);
  static_assert(uint8_t(StatefulWriterMode::reserved2) == 2);
  auto mode = makeStatefulWriterPlan();
  for (bool allMasters : {false, true}) {
    mode.writerMode = allMasters ? StatefulWriterMode::allMasters : StatefulWriterMode::localSingleWriter;
    LegacyStatefulDeploymentPlan legacy{mode, allMasters}; String oldBytes = {}, newBytes = {};
    BitseryEngine::serialize(oldBytes, legacy); BitseryEngine::serialize(newBytes, mode);
    StatefulDeploymentPlan restored = {};
    suite.expect(oldBytes == newBytes && BitseryEngine::deserializeSafe(oldBytes, restored) &&
        restored.writerMode == mode.writerMode,
        allMasters ? "all_masters_plan_preserves_legacy_bytes" : "local_writer_plan_preserves_legacy_bytes");
  }
  mode.writerMode = StatefulWriterMode::allMasters;
  String bytes = {}; BitseryEngine::serialize(bytes, mode);
  suite.expect(bytes.size() == 44 && bytes[43] == 1, "stateful_writer_mode_is_final_plan_byte");
  // The retired seedingAlways byte stays in place as zero.  A persisted
  // memory-only plan fails closed instead of being reinterpreted as durable.
  {
    LegacyStatefulDeploymentPlan memoryOnly{mode, true, true}; String memoryBytes = {};
    BitseryEngine::serialize(memoryBytes, memoryOnly);
    StatefulDeploymentPlan restored = {};
    suite.expect(bytes[41] == 0 && memoryBytes.size() == bytes.size() && memoryBytes[41] == 1 &&
                     !BitseryEngine::deserializeSafe(memoryBytes, restored),
                 "stateful_plan_rejects_a_retired_memory_only_seeding_always_byte");
  }
  for (uint8_t retired : {uint8_t(2), uint8_t(3), uint8_t(255)}) {
    auto malformed = bytes; malformed[43] = retired;
    StatefulDeploymentPlan restored = {};
    suite.expect(!BitseryEngine::deserializeSafe(malformed, restored), "stateful_plan_rejects_retired_or_unknown_writer_mode");
  }
}

// Untagged legacy bounds stay inert even when the retired words are nonzero.
static void testRetiredScalerBoundsKeepTheLayout(TestSuite& suite)
{
  Scaler scaler = {};
  scaler.name.assign("runtime.container.cpu_util_pct"_ctv);
  scaler.percentile = 95; scaler.lookbackSeconds = 60; scaler.threshold = 80;
  LegacyBoundedScaler unbounded{scaler, 0, 0}, bounded{scaler, 3, 3066};
  String legacyUnbounded = {}, legacyBounded = {}, current = {};
  BitseryEngine::serialize(legacyUnbounded, unbounded);
  BitseryEngine::serialize(legacyBounded, bounded);
  BitseryEngine::serialize(current, scaler);
  Scaler restored = {};
  String reencoded = {};
  const bool decoded = BitseryEngine::deserializeSafe(legacyBounded, restored);
  BitseryEngine::serialize(reencoded, restored);
  suite.expect(current == legacyUnbounded && decoded && restored.threshold == scaler.threshold && reencoded == legacyUnbounded,
               "scaler_retired_bounds_keep_the_layout_and_are_ignored");
}

// Independent pre-queue layout for the two constructive relocation phases.
struct LegacyMemberMove {
  ProdigyStatefulServingAuthority value;
};

template <typename S>
static void serialize(S&& s, LegacyMemberMove& move)
{
  auto& a = move.value;
  s.value8b(a.deploymentID); s.value2b(a.applicationID);
  s.value8b(a.operationID); s.value8b(a.revision); s.value1b(a.phase);
  s.value4b(a.sourceEpoch); s.value4b(a.targetEpoch); s.object(a.targetConfig);
  s.value1b(a.allMasters); s.container(a.members, 4096);
  s.value16b(a.relocationSourceUUID); s.value16b(a.replacementContainerUUID); s.value16b(a.relocationMachineUUID);
}

static void testSequentialRelocationWire(TestSuite& suite)
{
  using Phase = StatefulWorkerTopologyUpgradePhase;
  constexpr size_t tag = 8 + 2 + 8 + 8;
  for (Phase phase : {Phase::relocatingMember, Phase::retiringMember})
  {
    LegacyMemberMove fixture = {};
    auto& authority = fixture.value;
    authority.phase = phase;
    authority.allMasters = true;
    authority.members.resize(4);
    authority.relocationSourceUUID = 1;
    authority.replacementContainerUUID = 4;
    authority.relocationMachineUUID = 14;
    String old = {}, single = {}, encoded = {};
    suite.expect(BitseryEngine::serialize(old, fixture) && BitseryEngine::serialize(single, authority) &&
                 old == single, "relocation_single_unchanged_bytes");
    authority.pendingRelocations.push_back({2, 15});
    authority.pendingRelocations.push_back({3, (uint128_t(1) << 100) + 16});
    ProdigyStatefulServingAuthority restored = {};
    suite.expect(BitseryEngine::serialize(encoded, authority) && authority.phase == phase &&
                 encoded.size() == old.size() + 2 + 64 && uint8_t(encoded[tag]) == (0x80 | uint8_t(phase)) &&
                 BitseryEngine::deserializeSafe(encoded, restored) && restored == authority &&
                 restored.pendingRelocation(2) && !restored.pendingRelocation(15), "relocation_queue_round_trip");
    if (encoded.size() != old.size() + 66 || restored.pendingRelocations.size() != 2) continue;
    std::swap(restored.pendingRelocations[0], restored.pendingRelocations[1]);
    suite.expect(restored != authority, "relocation_queue_order_matters");
    suite.expect(BitseryEngine::deserializeSafe(single, restored) && restored.pendingRelocations.empty(),
                 "relocation_legacy_clears_queue");
    for (uint8_t bad : {0x80, 0x86, 0xff})
    {
      auto invalid = encoded;
      invalid[tag] = bad;
      suite.expect(!BitseryEngine::deserializeSafe(invalid, restored), "relocation_queue_illegal_phase");
    }
    for (uint16_t count : {0, 4, 4096, 65535})
    {
      auto invalid = encoded;
      invalid[old.size()] = count & 255;
      invalid[old.size() + 1] = count >> 8;
      if (!count) invalid.resize(old.size() + 2);
      suite.expect(!BitseryEngine::deserializeSafe(invalid, restored), "relocation_queue_bad_count");
    }
    encoded.resize(encoded.size() - 1);
    suite.expect(!BitseryEngine::deserializeSafe(encoded, restored), "relocation_queue_truncated");
  }
}

// Vertical scalers carry no plan bounds. The retired maximum tag (0x40) is
// malformed, and untagged legacy bound words stay inert.
static void testRetiredVerticalMaximumWire(TestSuite& suite)
{
  VerticalScaler rule = {};
  rule.name.assign("runtime.container.cpu_util_pct"_ctv);
  rule.resource = ScalingDimension::cpu;
  rule.increment = 1;
  String plain = {};
  BitseryEngine::serialize(plain, rule);
  // Final 14 bytes are direction, two reserved words, resource and increment.
  const size_t tag = plain.size() - 14;
  VerticalScaler restored = {};
  suite.expect(BitseryEngine::deserializeSafe(plain, restored) && restored.increment == 1 &&
               restored.minEvaluationIntervalSeconds == 120, "vertical_plain_layout_round_trips");
  auto legacy = plain;
  legacy[tag + 1] = 2;
  legacy[tag + 5] = 4;
  suite.expect(BitseryEngine::deserializeSafe(legacy, restored) &&
               restored.minEvaluationIntervalSeconds == 120, "vertical_untagged_legacy_bounds_stay_inert");
  for (uint8_t retired : {uint8_t(0x40), uint8_t(0xc0)})
  {
    auto malformed = plain;
    malformed[tag] = retired;
    malformed[tag + 5] = 4;
    suite.expect(!BitseryEngine::deserializeSafe(malformed, restored), "vertical_retired_maximum_tag_is_rejected");
  }
  // A main-era Brain writes the direction byte back unchanged with zeroed
  // words. The rule then decodes without an interval; the autoscaler
  // reports it as disabled instead of acting on it.
  auto zeroed = plain;
  zeroed[tag] = 0x80;
  suite.expect(BitseryEngine::deserializeSafe(zeroed, restored) && restored.minEvaluationIntervalSeconds == 0,
               "vertical_tagged_zero_interval_decodes_disabled");
}

static void testWorkerBundleTransitionWire(TestSuite& suite)
{
  using namespace ProdigyIngressValidation;
  const auto topic = NeuronTopic::transitionToNewBundle;
  String frame;
  ProdigyWorkerBundleTransitionBinding decoded = {};
  auto decode = [&] {
    auto *message = reinterpret_cast<Message *>(frame.data());
    return decodeWorkerBundleTransitionPayload(message->args, message->terminal(), decoded);
  };
  auto ingress = [&] {
    auto *message = reinterpret_cast<Message *>(frame.data());
    return validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal());
  };
  Message::construct(frame, topic, legacyWorkerBundleTransition);
  auto *legacy = reinterpret_cast<Message *>(frame.data());
  suite.expect(decode() && ingress() && decoded.empty() &&
      legacy->terminal() - legacy->args == 1 && legacy->args[0] == 1,
      "worker_transition_legacy_wire_is_exact_and_leaves_binding_empty");

  ProdigyWorkerBundleTransitionBinding binding = {};
  binding.operationID = 1;
  binding.sourceBundleSHA256.assign("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv);
  binding.targetBundleSHA256.assign("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"_ctv);
  binding.clusterUUID = 2;
  binding.masterUUID = 3;
  binding.masterBootNs = 4;
  binding.authorityGeneration = 5;
  String encoded;
  BitseryEngine::serialize(encoded, binding);
  frame.clear();
  Message::construct(frame, topic, boundWorkerBundleTransition, encoded);
  suite.expect(decode() && ingress() && decoded == binding, "worker_transition_bound_exact_roundtrip");
  auto *bound = reinterpret_cast<Message *>(frame.data());
  suite.expect(!decodeWorkerBundleTransitionPayload(bound->args, bound->terminal() - 1, decoded),
      "worker_transition_bound_rejects_truncation");
  suite.expect(!validateNeuronPayloadForBrain(bound->topic, bound->args, bound->terminal()),
      "worker_transition_cannot_reverse_direction");
  frame.clear();
  Message::construct(frame, topic, boundWorkerBundleTransition, encoded, uint8_t(0));
  suite.expect(!ingress(), "worker_transition_bound_rejects_extra_argument");
  frame.clear();
  Message::construct(frame, topic, legacyWorkerBundleTransition, encoded);
  suite.expect(!ingress(), "worker_transition_legacy_rejects_extended_payload");
  frame.clear();
  Message::construct(frame, topic, boundWorkerBundleTransition);
  suite.expect(!ingress(), "worker_transition_bound_rejects_missing_binding");
  frame.clear();
  Message::construct(frame, topic, uint8_t(99));
  suite.expect(!ingress(), "worker_transition_rejects_unknown_marker");
  frame.clear();
  Message::construct(frame, topic, solicitWorkerBundleResetReceipt);
  auto *solicitation = reinterpret_cast<Message *>(frame.data());
  uint8_t marker = 0;
  suite.expect(decodeWorkerBundleTransitionPayload(solicitation->args, solicitation->terminal(), decoded, &marker) &&
      decoded.empty() && marker == solicitWorkerBundleResetReceipt &&
      solicitation->terminal() - solicitation->args == 1 && ingress(),
      "worker_reset_solicitation_is_exact_legacy_sized_noop_marker");
  suite.expect(!validateNeuronPayloadForBrain(solicitation->topic, solicitation->args, solicitation->terminal()),
      "worker_reset_solicitation_cannot_be_replayed_as_the_reply");

  frame.clear();
  Message::construct(frame, topic, solicitWorkerBundleResetReceipt, encoded);
  auto *ready = reinterpret_cast<Message *>(frame.data());
  WorkerBundleResetReceipt receipt;
  suite.expect(decodeWorkerBundleResetReceipt(ready->args, ready->terminal(), receipt) && receipt.binding == binding &&
      receipt.marker == solicitWorkerBundleResetReceipt &&
      validateNeuronPayloadForBrain(ready->topic, ready->args, ready->terminal()) && !ingress(),
      "worker_reset_readiness_receipt_is_exact_and_directional");
  frame.clear();
  Message::construct(frame, topic, workerBundleResetResult, encoded, uint64_t(7), uint8_t(1));
  auto *accepted = reinterpret_cast<Message *>(frame.data());
  suite.expect(decodeWorkerBundleResetReceipt(accepted->args, accepted->terminal(), receipt) &&
      receipt.binding == binding && receipt.sequence == 7 && receipt.applied == 1 && !ingress(),
      "worker_reset_result_echoes_exact_binding_and_sequence");
  frame.clear();
  Message::construct(frame, topic, workerBundleResetResult, encoded, uint64_t(7), uint8_t(2));
  auto *invalid = reinterpret_cast<Message *>(frame.data());
  suite.expect(!decodeWorkerBundleResetReceipt(invalid->args, invalid->terminal(), receipt),
      "worker_reset_result_rejects_nonboolean_status");

  frame.clear();
  Message::construct(frame, topic, retireWorkerBundleResetCarrier, encoded, uint64_t(7));
  auto *retire = reinterpret_cast<Message *>(frame.data());
  uint64_t retireSequence = 0;
  suite.expect(decodeWorkerBundleTransitionPayload(retire->args, retire->terminal(), decoded, &marker, &retireSequence) &&
      decoded == binding && marker == retireWorkerBundleResetCarrier && retireSequence == 7 && ingress() &&
      !validateNeuronPayloadForBrain(retire->topic, retire->args, retire->terminal()),
      "worker_reset_retirement_request_is_exact_and_directional");
  frame.clear();
  Message::construct(frame, topic, retireWorkerBundleResetCarrier, encoded, uint64_t(0));
  auto *zeroRetire = reinterpret_cast<Message *>(frame.data());
  suite.expect(!decodeWorkerBundleTransitionPayload(zeroRetire->args, zeroRetire->terminal(), decoded, &marker, &retireSequence),
      "worker_reset_retirement_request_rejects_zero_sequence");
  frame.clear();
  Message::construct(frame, topic, rebindWorkerBundleResetCarrier, encoded);
  auto *rebind = reinterpret_cast<Message *>(frame.data());
  suite.expect(decodeWorkerBundleTransitionPayload(rebind->args, rebind->terminal(), decoded, &marker) &&
      decoded == binding && marker == rebindWorkerBundleResetCarrier &&
      !decodeWorkerBundleResetReceipt(rebind->args, rebind->terminal(), receipt),
      "worker_carrier_rebind_is_exact_and_directional");
  frame.clear();
  Message::construct(frame, topic, rebindWorkerBundleResetCarrier, encoded, uint64_t(7));
  auto *rebindTail = reinterpret_cast<Message *>(frame.data());
  suite.expect(!decodeWorkerBundleTransitionPayload(rebindTail->args, rebindTail->terminal(), decoded, &marker),
      "worker_carrier_rebind_rejects_trailing_bytes");
  frame.clear();
  Message::construct(frame, topic, workerBundleResetRetirementResult, encoded, uint64_t(7), uint8_t(1));
  auto *retired = reinterpret_cast<Message *>(frame.data());
  suite.expect(decodeWorkerBundleResetReceipt(retired->args, retired->terminal(), receipt) &&
      receipt.marker == workerBundleResetRetirementResult && receipt.binding == binding && receipt.sequence == 7 &&
      receipt.applied == 1 && validateNeuronPayloadForBrain(retired->topic, retired->args, retired->terminal()) && !ingress(),
      "worker_reset_retirement_result_is_exact_and_directional");

  ProdigyBoundWorkerSwitchboardReset proof;
  proof.binding = binding;
  proof.machineUUID = 6;
  proof.sequence = 7;
  suite.expect(prodigyBoundWorkerSwitchboardResetValid(proof), "worker_reset_empty_owner_set_is_well_formed");
  proof.owners.owners.push_back({100, 10, binding.targetBundleSHA256});
  proof.replicatedOwners.push_back({102, 12, binding.sourceBundleSHA256});
  String resetPayload;
  BitseryEngine::serialize(resetPayload, proof);
  ProdigyBoundWorkerSwitchboardReset restored = {};
  suite.expect(BitseryEngine::deserializeSafe(resetPayload, restored) &&
      prodigyBoundWorkerSwitchboardResetValid(restored) && restored.binding == binding &&
      restored.machineUUID == proof.machineUUID && restored.sequence == proof.sequence &&
      restored.owners.owners.size() == 1 && restored.owners.owners.front().containerUUID == 10 &&
      restored.replicatedOwners.size() == 1 && restored.replicatedOwners.front().containerID == 102 &&
      restored.replicatedOwners.front().containerUUID == 12 &&
      restored.replicatedOwners.front().revision == binding.sourceBundleSHA256,
      "worker_reset_proof_roundtrips_local_and_replicated_owners");
  proof.replicatedOwners.front().containerID = 100;
  suite.expect(!prodigyBoundWorkerSwitchboardResetValid(proof), "worker_reset_rejects_replicated_local_id_collision");
  proof.replicatedOwners.front().containerID = 102;
  proof.replicatedOwners.front().containerUUID = 10;
  suite.expect(!prodigyBoundWorkerSwitchboardResetValid(proof), "worker_reset_rejects_replicated_local_uuid_collision");
  proof.replicatedOwners.front().containerUUID = 12;
  proof.owners.owners.push_back({101, 10, binding.targetBundleSHA256});
  suite.expect(!prodigyBoundWorkerSwitchboardResetValid(proof), "worker_reset_proof_rejects_duplicate_owner_uuid");
  proof.owners.owners.back().containerUUID = 11;
  proof.owners.owners.back().containerID = 99;
  suite.expect(!prodigyBoundWorkerSwitchboardResetValid(proof), "worker_reset_proof_rejects_unordered_owner_ids");
  frame.clear();
  binding.targetBundleSHA256 = binding.sourceBundleSHA256;
  BitseryEngine::serialize(encoded, binding);
  Message::construct(frame, topic, boundWorkerBundleTransition, encoded);
  suite.expect(!ingress(), "worker_transition_rejects_same_source_and_target");
  frame.clear();
  binding.targetBundleSHA256.assign("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"_ctv);
  binding.authorityGeneration = 0;
  BitseryEngine::serialize(encoded, binding);
  Message::construct(frame, topic, boundWorkerBundleTransition, encoded);
  suite.expect(!ingress(), "worker_transition_rejects_missing_authority");

  frame.clear();
  const String refusal = workerBundlePreparationRefusal(0x7121);
  Message::construct(frame, NeuronTopic::updateBundle, false, binding.targetBundleSHA256, refusal);
  auto *refused = reinterpret_cast<Message *>(frame.data());
  suite.expect(validateNeuronPayloadForBrain(refused->topic, refused->args, refused->terminal()) &&
      refusal != workerBundlePreparationRefusal(0x7122),
      "worker_preparation_refusal_uses_existing_negative_stage_shape_and_exact_operation");
  frame.clear();
  Message::construct(frame, NeuronTopic::updateBundle, true, binding.targetBundleSHA256,
                     workerBundleTransitionStageCapability);
  auto *advertisement = reinterpret_cast<Message *>(frame.data());
  suite.expect(validateNeuronPayloadForBrain(advertisement->topic, advertisement->args, advertisement->terminal()),
      "worker_transition_capability_uses_existing_stage_ack_shape");
}

// Same-container in-place update: exact wire in both directions, the
// admission rule that keeps the container's identity, and the quiescent
// sequence (exchange, adopt, start, retire) with rollback in the same
// container.  The sequence has no step that can create or destroy a container.
struct InPlaceFakeSteps {
  Vector<String> calls;
  bool exchangeOK[2] = {true, true};
  bool adoptOK = true;
  bool startOK[2] = {true, true};
  bool restoreOK = true;
  uint32_t exchanges = 0;
  uint32_t starts = 0;
  bool exchanged = false;
  ContainerInPlaceUpdateResult reported = ContainerInPlaceUpdateResult::applied;
  uint32_t receipts = 0;

  void note(const char *call)
  {
    String value = {};
    value.assign(call);
    calls.push_back(value);
  }

  bool exchangeArtifact(String& report)
  {
    const bool ok = exchangeOK[std::min<uint32_t>(exchanges, 1)];
    exchanges += 1;
    note(ok ? "exchange" : "exchange-failed");
    if (ok) exchanged = !exchanged;
    else report.assign("exchange failed"_ctv);
    return ok;
  }

  bool adoptPlan(String& report)
  {
    note(adoptOK ? "adopt" : "adopt-failed");
    if (!adoptOK) report.assign("adopt failed"_ctv);
    return adoptOK;
  }

  ProdigyHostTask<bool> startProcess(String& report)
  {
    const bool ok = startOK[std::min<uint32_t>(starts, 1)];
    starts += 1;
    note(ok ? "start" : "start-failed");
    if (!ok) report.assign("start failed"_ctv);
    co_return ok;
  }

  bool abandoned(void) const
  {
    return false;
  }

  bool restorePlan(String& report)
  {
    note(restoreOK ? "restore" : "restore-failed");
    if (!restoreOK) report.assign("restore failed"_ctv);
    return restoreOK;
  }

  void retireArtifact(void)
  {
    note("retire");
  }

  void reportReceipt(ContainerInPlaceUpdateResult result, const String&)
  {
    note("receipt");
    reported = result;
    receipts += 1;
  }

  bool sequence(std::initializer_list<const char *> expected) const
  {
    if (calls.size() != expected.size()) return false;
    uint32_t index = 0;
    for (const char *call : expected)
    {
      if (!calls[index].equals(call)) return false;
      index += 1;
    }
    return true;
  }
};

// The fake steps never suspend, so the update settles before this returns.
static ContainerInPlaceUpdateResult completeInPlaceUpdateInline(InPlaceFakeSteps& steps)
{
  ContainerInPlaceUpdateResult result = ContainerInPlaceUpdateResult::stopping;
  bool settled = false;
  auto drive = [&]() -> void {
    result = co_await prodigyCompleteContainerInPlaceUpdate(steps);
    settled = true;
  };
  drive();
  return settled ? result : ContainerInPlaceUpdateResult::stopping;
}

// The question and answer use identical arguments. A legacy UUID is still
// readable, but only the extended form identifies an initial operation.
static void testContainerLaunchedWire(TestSuite& suite)
{
  using namespace ProdigyIngressValidation;
  static_assert(uint16_t(NeuronTopic::containerLaunched) == 85);
  constexpr uint128_t uuid = (uint128_t(1) << 100) + 7;
  constexpr uint64_t operation = (uint64_t(1) << 55) + 9;
  String frame;
  ProdigyWire::ContainerLaunched launch;
  auto check = [&](bool valid, uint128_t id, auto... tail) {
    frame.clear();
    Message::construct(frame, NeuronTopic::containerLaunched, id, tail...);
    auto *message = reinterpret_cast<Message *>(frame.data());
    return validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()) == valid &&
           validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal()) == valid &&
           decodeContainerLaunched(message->args, message->terminal(), launch) == valid;
  };
  suite.expect(check(true, uuid, operation) && launch.containerUUID == uuid && launch.operationID == operation &&
                   check(true, uuid, operation + 1) && launch.operationID == operation + 1,
               "container_launched_wire_distinguishes_operations_on_one_uuid");
  suite.expect(check(true, uuid) && launch.containerUUID == uuid && !launch.operationID,
               "container_launched_wire_names_one_container");
  suite.expect(check(false, 0) && check(false, 0, operation) && check(false, uuid, uint8_t(1)) &&
                   check(false, uuid, uint64_t(0)) && check(false, uuid, operation, uint8_t(1)),
               "container_launched_wire_rejects_missing_identity_or_trailing_bytes");

  const String bootstrap("bootstrap"_ctv); // unaligned end, followed by fixed argument padding
  uint128_t replacement = 0;
  uint64_t decodedOperation = 0;
  String view;
  auto spin = [&](bool valid, uint128_t replace, auto... tail) {
    frame.clear();
    Message::construct(frame, NeuronTopic::spinContainer, replace, bootstrap, tail...);
    auto *message = reinterpret_cast<Message *>(frame.data());
    return validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal()) == valid &&
           decodeSpinContainer(message->args, message->terminal(), replacement, view, decodedOperation) == valid &&
           (!valid || (replacement == replace && view.equals(bootstrap)));
  };
  suite.expect(spin(true, 0, operation) && decodedOperation == operation &&
                   spin(true, 0) && !decodedOperation && spin(true, uuid) && !decodedOperation,
               "spin_wire_optional_aligned_operation_preserves_bootstrap_and_legacy_replacement");
  suite.expect(spin(false, uuid, operation) && spin(false, 0, uint64_t(0)) &&
                   spin(false, 0, uint32_t(1)) && spin(false, 0, operation, uint8_t(1)),
               "spin_wire_rejects_extended_replacement_zero_short_and_trailing_operation");
}

// The master tells its own machine's Neuron which management endpoint to
// deliver locally. The topic is appended, Neuron-bound only, and its payload
// is empty, an address alone (not on this machine) or address and port.
static void testManagementEndpointDeliveryWire(TestSuite& suite)
{
  using namespace ProdigyIngressValidation;
  static_assert(uint16_t(NeuronTopic::configureManagementEndpointDelivery) == 86);
  auto frameFor = [](const String& payload) {
    String frame = {};
    Message::construct(frame, NeuronTopic::configureManagementEndpointDelivery, payload);
    return frame;
  };
  SwitchboardManagementEndpointDelivery delivery = {};
  delivery.address[0] = 0x20;
  delivery.address[15] = 0x01;
  delivery.port = 8443;
  String payload = {};
  BitseryEngine::serialize(payload, delivery);
  String frame = frameFor(payload);
  auto *message = reinterpret_cast<Message *>(frame.data());
  suite.expect(validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal()) &&
                   !validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()),
               "management_endpoint_delivery_is_neuron_bound_only");

  SwitchboardManagementEndpointDelivery decoded = {};
  suite.expect(BitseryEngine::deserializeSafe(payload, decoded) && decoded == delivery && decoded.configured(),
               "management_endpoint_delivery_roundtrips");

  SwitchboardManagementEndpointDelivery removal = {};
  String removalPayload = {};
  BitseryEngine::serialize(removalPayload, removal);
  SwitchboardManagementEndpointDelivery decodedRemoval = delivery;
  suite.expect(BitseryEngine::deserializeSafe(removalPayload, decodedRemoval) && decodedRemoval.empty(),
               "management_endpoint_delivery_empty_payload_removes");

  SwitchboardManagementEndpointDelivery absent = delivery;
  absent.port = 0;
  String absentPayload = {};
  BitseryEngine::serialize(absentPayload, absent);
  SwitchboardManagementEndpointDelivery decodedAbsent = {};
  suite.expect(BitseryEngine::deserializeSafe(absentPayload, decodedAbsent) && decodedAbsent == absent &&
                   !decodedAbsent.configured() && !decodedAbsent.empty(),
               "management_endpoint_delivery_address_alone_means_not_on_this_machine");
  static_assert(sizeof(switchboard_host_management6_key) == 20);

  SwitchboardManagementEndpointDelivery partial = {};
  partial.port = 8443;
  String partialPayload = {};
  BitseryEngine::serialize(partialPayload, partial);
  SwitchboardManagementEndpointDelivery decodedPartial = {};
  String oversize = {};
  oversize.assign(payload.data(), payload.size());
  for (int index = 0; index < 64; ++index) oversize.append("x"_ctv);
  String oversizeFrame = frameFor(oversize);
  auto *oversizeMessage = reinterpret_cast<Message *>(oversizeFrame.data());
  suite.expect(!BitseryEngine::deserializeSafe(partialPayload, decodedPartial) &&
                   !validateNeuronPayloadForNeuron(oversizeMessage->topic, oversizeMessage->args, oversizeMessage->terminal()),
               "management_endpoint_delivery_rejects_partial_or_oversize_payloads");

  // The configure request carries the whole config; the response is bounded.
  MothershipManagementEndpointConfigureRequest request = {};
  request.config.address = delivery.address;
  request.config.port = delivery.port;
  request.config.clusterStaticPrivateKey.fill(1);
  request.config.mothershipStaticPublicKey.fill(2);
  request.config.psk.fill(3);
  String requestBytes = {};
  BitseryEngine::serialize(requestBytes, request);
  MothershipManagementEndpointConfigureRequest decodedRequest = {};
  MothershipManagementEndpointConfigureResponse response = {};
  response.failure.assign("only the master configures the management endpoint"_ctv);
  String responseBytes = {};
  BitseryEngine::serialize(responseBytes, response);
  MothershipManagementEndpointConfigureResponse decodedResponse = {};
  suite.expect(BitseryEngine::deserializeSafe(requestBytes, decodedRequest) && decodedRequest.config == request.config &&
                   BitseryEngine::deserializeSafe(responseBytes, decodedResponse) && !decodedResponse.success &&
                   decodedResponse.failure.equals(response.failure),
               "management_endpoint_configure_request_and_response_roundtrip");
}

// The cloned child's startup failure packet (step, errno, bounded text) is
// refused whole unless every field is valid; the reason it becomes keeps the
// container failure report's 256-byte bound and passes Brain's ingress.
static void testContainerStartupFailureWire(TestSuite& suite)
{
  using namespace ProdigyIngressValidation;
  uint8_t frame[prodigyContainerStartupFailureFrameMaxBytes + 8] = {};
  ContainerStartupFailure decoded = {};
  const char *text = "proc: -> /containers/1/rootfs/proc";
  uint64_t bytes = containerStartupFailureEncode(frame, ContainerStartupStep::mount, EACCES, text, std::strlen(text));
  suite.expect(containerStartupFailureDecode(frame, bytes, decoded) && decoded.step == ContainerStartupStep::mount &&
                   decoded.error == EACCES && std::strcmp(decoded.text, text) == 0,
               "startup_failure_packet_round_trips_step_errno_text");
  char reason[prodigyContainerStartupFailureReasonMaxBytes + 1] = {};
  containerStartupFailureFormat(reason, sizeof(reason), decoded);
  suite.expect(std::strcmp(reason, "startup failed before exec: mount proc: -> /containers/1/rootfs/proc (errno 13 EACCES)") == 0,
               "startup_failure_reason_names_step_detail_and_errno");

  auto refused = [&](auto&& corrupt, uint64_t size) {
    uint8_t copy[sizeof(frame)] = {};
    memcpy(copy, frame, sizeof(frame));
    corrupt(copy);
    return containerStartupFailureDecode(copy, size, decoded) == false;
  };
  suite.expect(refused([](uint8_t *f) { f[0] ^= 1; }, bytes), "startup_failure_packet_refuses_bad_magic");
  suite.expect(refused([](uint8_t *f) { f[4] = uint8_t(ContainerStartupStep::none); }, bytes) &&
                   refused([](uint8_t *f) { f[4] = uint8_t(ContainerStartupStep::count); }, bytes),
               "startup_failure_packet_refuses_unknown_step");
  suite.expect(refused([](uint8_t *f) { f[5] = 1; }, bytes), "startup_failure_packet_refuses_reserved_bits");
  suite.expect(refused([](uint8_t *f) { int32_t e = -1; memcpy(f + 8, &e, 4); }, bytes) &&
                   refused([](uint8_t *f) { int32_t e = 4096; memcpy(f + 8, &e, 4); }, bytes),
               "startup_failure_packet_refuses_errno_out_of_range");
  suite.expect(refused([](uint8_t *f) { f[sizeof(ContainerStartupFailureFrameHeader)] = '\n'; }, bytes),
               "startup_failure_packet_refuses_unprintable_text");
  suite.expect(refused([](uint8_t *) {}, bytes - 1) && refused([](uint8_t *) {}, bytes + 1),
               "startup_failure_packet_refuses_size_mismatch");
  suite.expect(refused([](uint8_t *f) { uint16_t n = prodigyContainerStartupFailureTextMaxBytes + 1; memcpy(f + 6, &n, 2); },
                       sizeof(ContainerStartupFailureFrameHeader) + prodigyContainerStartupFailureTextMaxBytes + 1),
               "startup_failure_packet_refuses_text_over_bound");

  // The sender cuts text at the bound and masks unprintable bytes.
  char longText[400];
  memset(longText, 'x', sizeof(longText));
  longText[3] = '\n';
  bytes = containerStartupFailureEncode(frame, ContainerStartupStep::exec, ENOENT, longText, sizeof(longText));
  suite.expect(bytes == prodigyContainerStartupFailureFrameMaxBytes && containerStartupFailureDecode(frame, bytes, decoded) &&
                   decoded.textBytes == prodigyContainerStartupFailureTextMaxBytes && decoded.text[3] == '.',
               "startup_failure_sender_bounds_and_masks_text");
  const uint64_t reasonBytes = containerStartupFailureFormat(reason, sizeof(reason), decoded);
  suite.expect(reasonBytes <= prodigyContainerStartupFailureReasonMaxBytes &&
                   std::strstr(reason, "startup failed before exec: exec xxx.") == reason &&
                   std::strstr(reason, " (errno 2 ENOENT)") == reason + reasonBytes - std::strlen(" (errno 2 ENOENT)"),
               "startup_failure_reason_keeps_step_and_errno_within_bound");

  String report = {};
  report.append(reason, reasonBytes);
  String wire = {};
  Message::construct(wire, NeuronTopic::containerFailed, uint128_t(7), int64_t(1), int(0), report, false);
  auto *message = reinterpret_cast<Message *>(wire.data());
  suite.expect(validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()),
               "startup_failure_reason_passes_container_failed_ingress");
}

// The process an in-place update starts runs under a plan that has signalled
// no runtime readiness and carries only the pairings keyed when the old
// process stopped, so neither its startup parameters nor the Neuron's
// inventory carry the old process's secrets or readiness.
static void testContainerInPlaceStartPlan(TestSuite& suite)
{
  ContainerPlan requested = {};
  requested.uuid = 0x52;
  requested.config.applicationID = 4'321;
  requested.config.versionID = 2;
  requested.runtimeReady = true;
  const uint128_t staleSecret = 0x5151, keyedSecret = 0x7272;
  requested.subscriptionPairings.emplace(uint64_t(31), staleSecret, uint128_t(0x99), uint64_t(31), uint16_t(4'100));
  requested.advertisementPairings.emplace(uint64_t(32), staleSecret, uint128_t(0x98), uint64_t(32));

  bytell_hash_subvector<uint64_t, SubscriptionPairing> keyedSubscriptions;
  bytell_hash_subvector<uint64_t, AdvertisementPairing> keyedAdvertisements;
  keyedSubscriptions.emplace(uint64_t(31), keyedSecret, uint128_t(0x99), uint64_t(31), uint16_t(4'100));
  keyedAdvertisements.emplace(uint64_t(32), keyedSecret, uint128_t(0x98), uint64_t(32));

  auto onlySecret = [](const ContainerPlan& plan, uint128_t secret) -> bool {
    uint32_t count = 0;
    for (const auto& [service, pairings] : plan.subscriptionPairings.map)
      for (const SubscriptionPairing& pairing : pairings)
      {
        if (pairing.secret != secret) return false;
        ++count;
      }
    for (const auto& [service, pairings] : plan.advertisementPairings.map)
      for (const AdvertisementPairing& pairing : pairings)
      {
        if (pairing.secret != secret) return false;
        ++count;
      }
    return count == 2;
  };

  ContainerPlan keyed = requested;
  prodigyPrepareInPlaceStartPlan(keyed, true, keyedSubscriptions, keyedAdvertisements);
  suite.expect(keyed.runtimeReady == false && onlySecret(keyed, keyedSecret) &&
                   keyed.config.deploymentID() == requested.config.deploymentID(),
               "inplace_start_plan_carries_the_keyed_secrets_and_no_runtime_readiness");

  ContainerPlan unkeyed = requested;
  prodigyPrepareInPlaceStartPlan(unkeyed, false, keyedSubscriptions, keyedAdvertisements);
  suite.expect(unkeyed.runtimeReady == false && unkeyed.subscriptionPairings.map.empty() &&
                   unkeyed.advertisementPairings.map.empty(),
               "inplace_start_plan_without_keyed_pairings_starts_with_none_rather_than_stale_ones");
}

static void testContainerInPlaceUpdateWireAndSequencing(TestSuite& suite)
{
  using namespace ProdigyIngressValidation;
  static_assert(uint16_t(NeuronTopic::updateContainerInPlace) == uint16_t(NeuronTopic::reserved80) + 1);
  String frame;
  auto toNeuron = [&](uint128_t uuid, const String& bootstrap) {
    frame.clear();
    Message::construct(frame, NeuronTopic::updateContainerInPlace, uuid, bootstrap);
    auto *message = reinterpret_cast<Message *>(frame.data());
    return validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal());
  };
  auto toBrain = [&](uint128_t uuid, uint64_t deploymentID, uint8_t result, const String& report) {
    frame.clear();
    Message::construct(frame, NeuronTopic::updateContainerInPlace, uuid, deploymentID, result, report);
    auto *message = reinterpret_cast<Message *>(frame.data());
    return validateNeuronPayloadForBrain(message->topic, message->args, message->terminal());
  };
  const String bootstrap = "bootstrap"_ctv;
  const String report = "report"_ctv;
  String oversized = {};
  for (uint32_t index = 0; index <= prodigyContainerInPlaceUpdateReportMaximumBytes; ++index) oversized.append("x"_ctv);
  suite.expect(toNeuron(7, bootstrap) && !toNeuron(0, bootstrap), "inplace_update_command_wire_names_one_container");
  suite.expect(toBrain(7, 9, uint8_t(ContainerInPlaceUpdateResult::applied), report) &&
                   toBrain(7, 9, uint8_t(ContainerInPlaceUpdateResult::failed), report) &&
                   toBrain(7, 9, uint8_t(ContainerInPlaceUpdateResult::stopping), String()),
               "inplace_update_receipt_wire_is_exact");
  suite.expect(!toBrain(0, 9, 0, report) && !toBrain(7, 0, 0, report) &&
                   !toBrain(7, 9, uint8_t(ContainerInPlaceUpdateResult::stopping) + 1, report) &&
                   !toBrain(7, 9, 0, oversized),
               "inplace_update_receipt_wire_rejects_unknown_identity_result_or_unbounded_report");

  ContainerPlan running = {};
  running.uuid = 0x51;
  running.fragment = 9;
  running.isStateful = true;
  running.shardGroup = 2;
  running.config.applicationID = 4'321;
  running.config.versionID = 1;
  running.config.type = ApplicationType::stateful;
  running.config.storageMB = 1'024;
  running.config.memoryMB = 512;
  running.config.nLogicalCores = 1;
  running.config.containerBlobSHA256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv;
  running.config.containerBlobBytes = 4'096;
  ContainerPlan requested = running;
  requested.config.versionID = 2;
  requested.config.memoryMB = 1'024;
  requested.config.storageMB = 2'048;
  requested.config.containerBlobSHA256 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"_ctv;
  String failure = {};
  suite.expect(prodigyContainerInPlaceUpdateAdmissible(running, requested, &failure),
               "inplace_update_admits_a_new_binary_for_the_same_container");
  auto refused = [&](auto mutate) {
    ContainerPlan changed = requested;
    mutate(changed);
    return prodigyContainerInPlaceUpdateAdmissible(running, changed, nullptr) == false;
  };
  suite.expect(refused([](ContainerPlan& plan) { plan.uuid = 0x52; }) &&
                   refused([](ContainerPlan& plan) { plan.fragment = 10; }) &&
                   refused([](ContainerPlan& plan) { plan.shardGroup = 3; }) &&
                   refused([](ContainerPlan& plan) { plan.config.runAsID = 1; }) &&
                   refused([](ContainerPlan& plan) { plan.config.versionID = 1; }) &&
                   refused([](ContainerPlan& plan) { plan.config.storageMB = 512; }) &&
                   refused([](ContainerPlan& plan) { plan.config.storageMB = 0; }) &&
                   refused([](ContainerPlan& plan) { plan.config.nLogicalCores = 2; }) &&
                   refused([](ContainerPlan& plan) { plan.useHostNetworkNamespace = true; }) &&
                   refused([](ContainerPlan& plan) { plan.whiteholes.push_back(Whitehole {}); }) &&
                   refused([](ContainerPlan& plan) { plan.assignedGPUMemoryMBs.push_back(1); }) &&
                   refused([](ContainerPlan& plan) { plan.config.containerBlobBytes = 0; }),
               "inplace_update_refuses_any_change_to_the_containers_identity_ownership_or_devices");

  {
    InPlaceFakeSteps steps;
    suite.expect(completeInPlaceUpdateInline(steps) == ContainerInPlaceUpdateResult::applied &&
                     steps.sequence({"exchange", "adopt", "start", "retire", "receipt"}) &&
                     steps.exchanged && steps.receipts == 1,
                 "inplace_update_swaps_the_artifact_then_starts_the_new_binary_and_reports_once");
  }
  {
    InPlaceFakeSteps steps;
    steps.startOK[0] = false;
    suite.expect(completeInPlaceUpdateInline(steps) == ContainerInPlaceUpdateResult::rolledBack &&
                     steps.sequence({"exchange", "adopt", "start-failed", "restore", "exchange", "start", "retire", "receipt"}) &&
                     !steps.exchanged && steps.reported == ContainerInPlaceUpdateResult::rolledBack,
                 "inplace_update_new_binary_start_failure_restarts_the_old_binary_in_the_same_container");
  }
  {
    InPlaceFakeSteps steps;
    steps.adoptOK = false;
    suite.expect(completeInPlaceUpdateInline(steps) == ContainerInPlaceUpdateResult::rolledBack &&
                     steps.sequence({"exchange", "adopt-failed", "exchange", "start", "retire", "receipt"}) &&
                     !steps.exchanged,
                 "inplace_update_adopt_failure_restores_the_old_artifact_without_restoring_an_unadopted_plan");
  }
  {
    InPlaceFakeSteps steps;
    steps.exchangeOK[0] = false;
    suite.expect(completeInPlaceUpdateInline(steps) == ContainerInPlaceUpdateResult::rolledBack &&
                     steps.sequence({"exchange-failed", "start", "retire", "receipt"}) && !steps.exchanged,
                 "inplace_update_exchange_failure_restarts_the_untouched_old_binary");
  }
  {
    InPlaceFakeSteps steps;
    steps.startOK[0] = false;
    steps.startOK[1] = false;
    suite.expect(completeInPlaceUpdateInline(steps) == ContainerInPlaceUpdateResult::failed &&
                     steps.sequence({"exchange", "adopt", "start-failed", "restore", "exchange", "start-failed", "receipt"}) &&
                     steps.reported == ContainerInPlaceUpdateResult::failed && steps.receipts == 1,
                 "inplace_update_reports_failed_only_when_neither_binary_starts");
  }
}

// A repeated command is answered from the container's own record and never
// runs an update twice; a crash between staging and exchange is resolved from
// the journal against the deployment the plan expects.
static void testContainerInPlaceUpdateIdempotenceAndCrashJournal(TestSuite& suite)
{
  using Disposition = ContainerInPlaceUpdateCommandDisposition;
  suite.expect(prodigyContainerInPlaceUpdateCommandDisposition(1, true, 2, false, 2) == Disposition::awaitRunning &&
                   prodigyContainerInPlaceUpdateCommandDisposition(1, true, 3, false, 2) == Disposition::refuseBusy,
               "inplace_update_repeat_while_running_awaits_the_same_update");
  suite.expect(prodigyContainerInPlaceUpdateCommandDisposition(1, false, 2, true, 2) == Disposition::repeatOutcome &&
                   prodigyContainerInPlaceUpdateCommandDisposition(2, false, 2, true, 2) == Disposition::repeatOutcome,
               "inplace_update_repeat_after_an_outcome_reports_the_recorded_outcome");
  suite.expect(prodigyContainerInPlaceUpdateCommandDisposition(2, false, 0, false, 2) == Disposition::alreadyApplied,
               "inplace_update_repeat_on_the_requested_deployment_is_already_applied");
  suite.expect(prodigyContainerInPlaceUpdateCommandDisposition(1, false, 0, false, 2) == Disposition::start &&
                   prodigyContainerInPlaceUpdateCommandDisposition(1, false, 2, true, 3) == Disposition::start,
               "inplace_update_a_new_target_starts_an_update");
  suite.expect(prodigyContainerInPlaceUpdateResultIsOutcome(ContainerInPlaceUpdateResult::stopping) == false &&
                   prodigyContainerInPlaceUpdateResultIsOutcome(ContainerInPlaceUpdateResult::rolledBack),
               "inplace_update_stopping_is_a_notice_not_an_outcome");

  ContainerInPlaceArtifactJournal journal = {};
  journal.liveDeploymentID = 11;
  journal.stagedDeploymentID = 12;
  journal.liveRoot = 101;
  journal.stagedRoot = 202;
  String encoded = {};
  journal.encode(encoded);
  ContainerInPlaceArtifactJournal decoded = {};
  suite.expect(decoded.decode(encoded) && decoded.liveDeploymentID == 11 && decoded.stagedDeploymentID == 12 &&
                   decoded.liveRoot == 101 && decoded.stagedRoot == 202,
               "inplace_journal_round_trips");
  String truncated = {};
  truncated.assign(encoded.data(), encoded.size() - 1);
  ContainerInPlaceArtifactJournal rejected = {};
  suite.expect(!rejected.decode(truncated) && !rejected.decode("inplace-journal-v1 11 11 101 202\n"_ctv) &&
                   !rejected.decode("inplace-journal-v2 11 12 101 202\n"_ctv) && !rejected.decode(String()) &&
                   !rejected.decode("inplace-journal-v1 11 12 101 202\nextra"_ctv) &&
                   !rejected.decode("inplace-journal-v1 11 12 -1 202\n"_ctv) &&
                   !rejected.decode("inplace-journal-v1 11 12 18446744073709551616 202\n"_ctv),
               "inplace_journal_rejects_torn_invalid_or_unknown_records");

  using Resolution = ContainerInPlaceStagingResolution;
  suite.expect(prodigyResolveContainerInPlaceStaging(nullptr, 101, 202, 12, false) == Resolution::unresolved,
               "inplace_staging_without_a_journal_preserves_both_roots");
  suite.expect(prodigyResolveContainerInPlaceStaging(&journal, 101, 202, 11, false) == Resolution::retireStaging &&
                   prodigyResolveContainerInPlaceStaging(&journal, 202, 101, 12, true) == Resolution::retireStaging,
               "inplace_staging_is_retired_when_the_live_root_holds_the_expected_artifact");
  suite.expect(prodigyResolveContainerInPlaceStaging(&journal, 101, 202, 12, false) == Resolution::exchangeThenRetireStaging,
               "inplace_staging_holding_the_expected_artifact_is_exchanged_in_when_nothing_runs");
  suite.expect(prodigyResolveContainerInPlaceStaging(&journal, 101, 202, 12, true) == Resolution::unresolved &&
                   prodigyResolveContainerInPlaceStaging(&journal, 303, 202, 12, false) == Resolution::unresolved &&
                   prodigyResolveContainerInPlaceStaging(&journal, 101, 202, 13, false) == Resolution::unresolved,
               "inplace_staging_never_swaps_under_a_running_process_or_an_unknown_root");

  suite.expect(prodigyResolveContainerInPlaceStaging(&journal, 101, 303, 11, false) == Resolution::unresolved &&
                   prodigyResolveContainerInPlaceStaging(&journal, 202, 202, 11, false) == Resolution::unresolved &&
                   prodigyResolveContainerInPlaceStaging(&journal, 202, 0, 11, false) == Resolution::unresolved &&
                   prodigyResolveContainerInPlaceStaging(&journal, 202, 0, 12, true) == Resolution::retireStaging &&
                   prodigyResolveContainerInPlaceStaging(&journal, 202, 101, 11, false) == Resolution::exchangeThenRetireStaging,
               "inplace_staging_requires_the_recorded_pair_before_exchange_or_retirement");

  // Received container roots are Btrfs subvolumes: both roots report inode
  // 256, so only their subvolume IDs tell them apart.
  {
    const uint64_t live = prodigyContainerArtifactRootIdentity(prodigyBtrfsSubvolumeRootInode, 261);
    const uint64_t staged = prodigyContainerArtifactRootIdentity(prodigyBtrfsSubvolumeRootInode, 262);
    ContainerInPlaceArtifactJournal subvolumes = {};
    subvolumes.liveDeploymentID = 11;
    subvolumes.stagedDeploymentID = 12;
    subvolumes.liveRoot = live;
    subvolumes.stagedRoot = staged;
    String failure = {};
    const bool complete = subvolumes.complete(failure);
    if (complete == false) std::fprintf(stderr, "subvolume journal: %s\n", failure.c_str());
    suite.expect(live == 261 && staged == 262 && complete,
                 "inplace_journal_tells_two_btrfs_subvolume_roots_apart");
    suite.expect(prodigyResolveContainerInPlaceStaging(&subvolumes, staged, live, 12, false) == Resolution::retireStaging &&
                     prodigyResolveContainerInPlaceStaging(&subvolumes, live, staged, 12, false) == Resolution::exchangeThenRetireStaging,
                 "inplace_journal_follows_btrfs_subvolume_roots_across_the_exchange");
    suite.expect(prodigyContainerArtifactRootIdentity(4242, 261) == 4242 &&
                     prodigyContainerArtifactRootIdentity(prodigyBtrfsSubvolumeRootInode, 0) == prodigyBtrfsSubvolumeRootInode,
                 "inplace_root_identity_is_the_inode_for_a_plain_directory");
    ContainerInPlaceArtifactJournal sameRoot = subvolumes;
    sameRoot.stagedRoot = sameRoot.liveRoot;
    failure.clear();
    suite.expect(sameRoot.complete(failure) == false && failure.equal("in-place artifact journal is incomplete"_ctv),
                 "inplace_journal_that_cannot_tell_its_roots_apart_is_refused");
  }
}

static bool createBtrfsSubvolume(const String& path)
{
  String copy = path;
  pid_t child = fork();
  if (child == 0)
  {
    execlp("btrfs", "btrfs", "subvolume", "create", copy.c_str(), (char *)nullptr);
    _exit(127);
  }
  int status = 0;
  pid_t result;
  do result = waitpid(child, &status, 0);
  while (result < 0 && errno == EINTR);
  return child > 0 && result == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

// Real Btrfs roots, as the Neuron receives them: two subvolumes, each with
// root inode 256.  Run by prodigy_inplace_artifact_root_btrfs_fixture on a
// private loop-mounted Btrfs image.
static void testContainerInPlaceRootsOnBtrfs(TestSuite& suite, const char *fixture)
{
  String live = {};
  String staged = {};
  String moved = {};
  live.snprintf<"{}/1234"_ctv>(String(fixture));
  staged.snprintf<"{}/1234.inplace"_ctv>(String(fixture));
  moved.snprintf<"{}/1234.renamed"_ctv>(String(fixture));
  suite.expect(createBtrfsSubvolume(live) && createBtrfsSubvolume(staged), "inplace_btrfs_fixture_creates_two_subvolume_roots");
  struct stat liveStatus = {};
  struct stat stagedStatus = {};
  suite.expect(::lstat(live.c_str(), &liveStatus) == 0 && ::lstat(staged.c_str(), &stagedStatus) == 0 &&
                   liveStatus.st_ino == stagedStatus.st_ino && uint64_t(liveStatus.st_ino) == prodigyBtrfsSubvolumeRootInode,
               "inplace_btrfs_subvolume_roots_share_root_inode_256");

  ContainerInPlaceArtifactJournal journal = {};
  journal.liveDeploymentID = 11;
  journal.stagedDeploymentID = 12;
  const bool read = prodigyReadContainerArtifactRootIdentity(live.c_str(), journal.liveRoot) &&
      prodigyReadContainerArtifactRootIdentity(staged.c_str(), journal.stagedRoot);
  String failure = {};
  const bool complete = read && journal.complete(failure);
  if (complete == false) std::fprintf(stderr, "btrfs in-place journal: %s\n", failure.size() ? failure.c_str() : "roots unreadable");
  suite.expect(complete, "inplace_btrfs_journal_tells_the_live_and_staged_subvolumes_apart");

  using Resolution = ContainerInPlaceStagingResolution;
  uint64_t liveNow = 0, stagedNow = 0;
  suite.expect(prodigyReadContainerArtifactRootIdentity(live.c_str(), liveNow) &&
                   prodigyReadContainerArtifactRootIdentity(staged.c_str(), stagedNow) &&
                   prodigyResolveContainerInPlaceStaging(&journal, liveNow, stagedNow, 12, false) == Resolution::exchangeThenRetireStaging,
               "inplace_btrfs_journal_sees_the_staged_artifact_before_the_exchange");
  const bool exchanged = ::syscall(SYS_renameat2, AT_FDCWD, staged.c_str(), AT_FDCWD, live.c_str(), RENAME_EXCHANGE) == 0;
  suite.expect(exchanged && prodigyReadContainerArtifactRootIdentity(live.c_str(), liveNow) && liveNow == journal.stagedRoot &&
                   prodigyReadContainerArtifactRootIdentity(staged.c_str(), stagedNow) &&
                   prodigyResolveContainerInPlaceStaging(&journal, liveNow, stagedNow, 12, false) == Resolution::retireStaging,
               "inplace_btrfs_journal_accepts_the_exchanged_subvolumes");
  uint64_t movedIdentity = 0;
  suite.expect(::rename(live.c_str(), moved.c_str()) == 0 &&
                   prodigyReadContainerArtifactRootIdentity(moved.c_str(), movedIdentity) && movedIdentity == journal.stagedRoot,
               "inplace_btrfs_root_keeps_its_identity_across_a_rename");
}

// The values of the SDK fixture payload.stateful_member_retired.notice.bin.
static ProdigyStatefulMemberRetirementNotice statefulMemberRetirementNoticeFixture(void)
{
  auto range = [](uint8_t start) -> uint128_t {
    uint128_t value = 0;
    for (int index = 15; index >= 0; index -= 1) value = (value << 8) | uint8_t(start + index);
    return value;
  };
  ProdigyStatefulMemberRetirementNotice notice = {};
  notice.sequence = 9;
  notice.containerUUID = range(0x40);
  notice.address = range(0x50);
  notice.shardGroup = 2;
  notice.replacementContainerUUID = range(0x60);
  notice.replacementAddress = range(0x70);
  return notice;
}

// The retirement notice and ack are fixed little-endian layouts. Every
// direction's ingress accepts exactly the layout and rejects anything else.
static void testStatefulMemberRetirementWire(TestSuite& suite)
{
  using namespace ProdigyIngressValidation;
  static_assert(uint16_t(NeuronTopic::statefulMemberRetired) == 82);
  static_assert(uint16_t(ContainerTopic::statefulMemberRetired) == 37);
  static_assert(prodigyStatefulMemberRetirementNoticeBytes == 77);
  static_assert(prodigyStatefulMemberRetirementControlBytes == 87);
  static_assert(prodigyStatefulMemberRetirementAckBytes == 25);

  const ProdigyStatefulMemberRetirementNotice notice = statefulMemberRetirementNoticeFixture();
  String payload;
  suite.expect(ProdigyWire::serializeStatefulMemberRetirementNoticePayload(payload, notice) &&
               payload.size() == 77, "member_retirement_notice_serializes_fixed_layout");
  const uint8_t *bytes = reinterpret_cast<const uint8_t *>(payload.data());
  uint64_t sequence = 0;
  memcpy(&sequence, bytes + 1, 8);
  uint32_t shardGroup = 0;
  memcpy(&shardGroup, bytes + 41, 4);
  suite.expect(bytes[0] == 2 && sequence == 9 && bytes[9] == 0x40 && bytes[25] == 0x50 && shardGroup == 2 &&
                   bytes[45] == 0x60 && bytes[61] == 0x70,
               "member_retirement_notice_v2_has_no_application_or_deployment");
  ProdigyStatefulMemberRetirementNotice decoded = {};
  suite.expect(ProdigyWire::deserializeStatefulMemberRetirementNoticePayload(bytes, payload.size(), decoded) &&
               decoded == notice, "member_retirement_notice_round_trips");
  suite.expect(!ProdigyWire::deserializeStatefulMemberRetirementNoticePayload(bytes, payload.size() - 1, decoded),
               "member_retirement_notice_rejects_short_payload");
  {
    String tailed = payload;
    tailed.append(uint8_t(0));
    suite.expect(!ProdigyWire::deserializeStatefulMemberRetirementNoticePayload(
                     reinterpret_cast<const uint8_t *>(tailed.data()), tailed.size(), decoded),
                 "member_retirement_notice_rejects_trailing_bytes");
    String v1 = payload;
    v1.data()[0] = 1;
    suite.expect(!ProdigyWire::deserializeStatefulMemberRetirementNoticePayload(
                     reinterpret_cast<const uint8_t *>(v1.data()), v1.size(), decoded),
                 "member_retirement_notice_rejects_version_1");
  }
  // Every SDK decodes the shared fixture built from these same values.
  const String fixture = readSDKFixture("payload.stateful_member_retired.notice.bin");
  suite.expect(fixture.size() == prodigyStatefulMemberRetirementNoticeBytes && fixture.equals(payload),
               "member_retirement_notice_matches_sdk_fixture_bytes");

  ProdigyStatefulMemberRetirementNotice invalid = notice;
  invalid.replacementContainerUUID = notice.containerUUID;
  suite.expect(!ProdigyWire::serializeStatefulMemberRetirementNoticePayload(payload, invalid),
               "member_retirement_notice_rejects_self_replacement");
  invalid = notice;
  invalid.replacementContainerUUID = 0;
  suite.expect(!ProdigyWire::serializeStatefulMemberRetirementNoticePayload(payload, invalid),
               "member_retirement_notice_rejects_replacement_address_without_member");

  // Brain to Neuron: the application and deployment ahead of the notice.
  ProdigyStatefulMemberRetirementControl control = {};
  control.applicationID = 0x1234;
  control.deploymentID = (uint64_t(0x1234) << 48) | 9;
  control.notice = notice;
  String controlPayload;
  ProdigyStatefulMemberRetirementControl decodedControl = {};
  suite.expect(ProdigyWire::serializeStatefulMemberRetirementControlPayload(controlPayload, control) &&
                   controlPayload.size() == 87 &&
                   ProdigyWire::deserializeStatefulMemberRetirementControlPayload(
                       reinterpret_cast<const uint8_t *>(controlPayload.data()), controlPayload.size(), decodedControl) &&
                   decodedControl == control,
               "member_retirement_control_round_trips");
  ProdigyWire::serializeStatefulMemberRetirementNoticePayload(payload, notice);
  suite.expect(memcmp(controlPayload.data() + 10, payload.data(), payload.size()) == 0,
               "member_retirement_control_carries_the_exact_notice");
  ProdigyStatefulMemberRetirementControl invalidControl = control;
  invalidControl.deploymentID = (uint64_t(0x4321) << 48) | 9;
  suite.expect(!ProdigyWire::serializeStatefulMemberRetirementControlPayload(controlPayload, invalidControl),
               "member_retirement_control_binds_deployment_to_application");
  ProdigyWire::serializeStatefulMemberRetirementControlPayload(controlPayload, control);

  ProdigyStatefulMemberRetirementAck ack = {};
  ack.sequence = 7;
  ack.containerUUID = notice.containerUUID;
  String ackPayload;
  ProdigyStatefulMemberRetirementAck decodedAck = {};
  suite.expect(ProdigyWire::serializeStatefulMemberRetirementAckPayload(ackPayload, ack) && ackPayload.size() == 25 &&
               ProdigyWire::deserializeStatefulMemberRetirementAckPayload(
                   reinterpret_cast<const uint8_t *>(ackPayload.data()), ackPayload.size(), decodedAck) &&
               decodedAck == ack, "member_retirement_ack_round_trips");
  {
    ProdigyStatefulMemberRetirementAck fixtureAck = {};
    fixtureAck.sequence = 9;
    fixtureAck.containerUUID = notice.containerUUID;
    String fixtureAckPayload;
    suite.expect(ProdigyWire::serializeStatefulMemberRetirementAckPayload(fixtureAckPayload, fixtureAck) &&
                     fixtureAckPayload.equals(readSDKFixture("payload.stateful_member_retired_ack.notice.bin")),
                 "member_retirement_ack_matches_sdk_fixture_bytes");
  }

  String frame;
  Message::construct(frame, NeuronTopic::statefulMemberRetired, uint128_t(5), controlPayload);
  auto *message = reinterpret_cast<Message *>(frame.data());
  suite.expect(validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal()),
               "member_retirement_brain_to_neuron_frame_accepted");
  frame.clear();
  Message::construct(frame, NeuronTopic::statefulMemberRetired, uint128_t(0), controlPayload);
  message = reinterpret_cast<Message *>(frame.data());
  suite.expect(!validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal()),
               "member_retirement_brain_to_neuron_requires_recipient");
  frame.clear();
  Message::construct(frame, NeuronTopic::statefulMemberRetired, uint128_t(5), ackPayload);
  message = reinterpret_cast<Message *>(frame.data());
  suite.expect(validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()),
               "member_retirement_neuron_to_brain_ack_accepted");
  frame.clear();
  Message::construct(frame, NeuronTopic::statefulMemberRetired, uint128_t(5), controlPayload);
  message = reinterpret_cast<Message *>(frame.data());
  suite.expect(!validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()),
               "member_retirement_neuron_to_brain_rejects_oversized_payload");

  frame.clear();
  suite.expect(ProdigyWire::constructPackedFrame(frame, ContainerTopic::statefulMemberRetired, payload), "notice_frame");
  message = reinterpret_cast<Message *>(frame.data());
  suite.expect(validateContainerPayloadForHub(message->topic, message->args, message->terminal()) &&
               !validateContainerPayloadForNeuron(message->topic, message->args, message->terminal()),
               "member_retirement_notice_only_flows_neuron_to_container");
  frame.clear();
  suite.expect(ProdigyWire::constructPackedFrame(frame, ContainerTopic::statefulMemberRetired, ackPayload), "ack_frame");
  message = reinterpret_cast<Message *>(frame.data());
  suite.expect(validateContainerPayloadForNeuron(message->topic, message->args, message->terminal()) &&
               !validateContainerPayloadForHub(message->topic, message->args, message->terminal()),
               "member_retirement_ack_only_flows_container_to_neuron");
}

// The Brain names the deployment to the Neuron; the member hears only its
// group and the count.
static void testStatefulShardGroupsWire(TestSuite& suite)
{
  using namespace ProdigyIngressValidation;
  StatefulShardGroups relay = {};
  relay.deploymentID = (uint64_t(0x1234) << 48) | 3;
  relay.shardGroup = 1;
  relay.groups = 2;
  String relayed;
  BitseryEngine::serialize(relayed, relay);
  StatefulShardGroupsNotice notice = {};
  notice.shardGroup = 1;
  notice.groups = 2;
  String member;
  BitseryEngine::serialize(member, notice);
  suite.expect(relayed.size() == prodigyStatefulShardGroupsWireBytes &&
                   member.size() == prodigyStatefulShardGroupsNoticeWireBytes && member.size() == 9 &&
                   uint8_t(member.data()[0]) == 2,
               "shard_groups_member_notice_is_version_two_and_carries_no_deployment");

  String frame;
  Message::construct(frame, NeuronTopic::statefulShardGroups, uint128_t(5), relayed);
  auto *message = reinterpret_cast<Message *>(frame.data());
  suite.expect(validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal()),
               "shard_groups_brain_to_neuron_names_the_deployment");
  frame.clear();
  Message::construct(frame, ContainerTopic::statefulShardGroups, member);
  message = reinterpret_cast<Message *>(frame.data());
  suite.expect(validateContainerPayloadForHub(message->topic, message->args, message->terminal()),
               "shard_groups_member_notice_accepted_by_the_hub");
  frame.clear();
  Message::construct(frame, ContainerTopic::statefulShardGroups, relayed);
  message = reinterpret_cast<Message *>(frame.data());
  suite.expect(!validateContainerPayloadForHub(message->topic, message->args, message->terminal()),
               "shard_groups_hub_rejects_a_frame_carrying_a_deployment");
}

// The Neuron's resize adoption decisions (prodigy/neuron/resize.adoption.h).
static void testResizeAdoptionWaitsForTheReadyFrame(TestSuite& suite)
{
  ProdigyWire::ResizeAdoptionDeclaration declared = {};
  declared.acknowledgesResize = true;
  declared.adoptionTimeoutSeconds = 9;
  const ProdigyResizeGrant previous = {2, 2000, 1024, 4096};
  ProdigyWire::ResourceDelta delta = {};
  delta.deltaID = 31;
  delta.nLogicalCores = 4;
  delta.cpuMillis = 4000;
  delta.memoryMB = 2048;
  delta.storageMB = 4096;
  {
    // Sent before the first ready frame: nothing happens, and no timer runs,
    // until that frame declares adoption.
    ProdigyResizeAdoption resize;
    auto action = resize.begin(delta, previous, {}, false);
    const bool waits = !action.apply && !action.send && !action.armTimer && !action.reply &&
        resize.stage == ProdigyResizeAdoption::Stage::awaitingReady;
    action = resize.containerReady(declared);
    const bool applies = action.apply && !action.armTimer;
    action = resize.applied(true);
    suite.expect(waits && applies && action.send && action.armTimer && resize.timeoutSeconds == 9,
                 "resize_adoption_timer_starts_at_the_ready_frame_not_at_send");
  }
  {
    // A first ready frame that does not declare adoption: the Neuron's own
    // step, reported notDeclared.
    ProdigyResizeAdoption resize;
    (void)resize.begin(delta, previous, {}, false);
    auto action = resize.containerReady({});
    const bool applies = action.apply && !action.armTimer;
    action = resize.applied(true);
    suite.expect(applies && action.reply && action.finished && action.granted &&
                     action.outcome == ProdigyResizeOutcome::notDeclared,
                 "resize_adoption_undeclared_first_ready_frame_completes_not_declared");
  }
  {
    // A rejection's code reaches the Brain's reply.
    ProdigyResizeAdoption resize;
    (void)resize.begin(delta, previous, declared);
    (void)resize.applied(true);
    ProdigyWire::ResourceDelta reply = delta;
    reply.phase = ProdigyWire::ResourceDeltaPhase::rejected;
    reply.reasonCode = ProdigyWire::ResourceDeltaReasonCode::relaunchRequired;
    const auto action = resize.answer(reply);
    suite.expect(action.reply && action.outcome == ProdigyResizeOutcome::rejected && action.revert &&
                     action.reasonCode == ProdigyWire::ResourceDeltaReasonCode::relaunchRequired,
                 "resize_adoption_rejection_carries_its_reason_code");
  }
}

static void testResizeAdoptionDecisions(TestSuite& suite)
{
  using Phase = ProdigyWire::ResourceDeltaPhase;
  using Outcome = ProdigyResizeOutcome;
  ProdigyWire::ResizeAdoptionDeclaration declared = {};
  declared.acknowledgesResize = true;
  declared.adoptionTimeoutSeconds = 7;
  const ProdigyWire::ResizeAdoptionDeclaration undeclared = {};
  const ProdigyResizeGrant previous = {2, 2000, 1024, 4096};
  auto request = [](uint64_t id, uint16_t cores, uint32_t memoryMB, bool down) {
    ProdigyWire::ResourceDelta delta = {};
    delta.deltaID = id;
    delta.nLogicalCores = cores;
    delta.cpuMillis = uint32_t(cores) * 1000;
    delta.memoryMB = memoryMB;
    delta.storageMB = 4096;
    delta.isDownscale = down;
    return delta;
  };
  auto answer = [](const ProdigyWire::ResourceDelta& target, Phase phase, const char *why = nullptr) {
    ProdigyWire::ResourceDelta reply = target;
    reply.phase = phase;
    if (why) reply.reason.assign(why);
    return reply;
  };

  {
    ProdigyResizeAdoption resize;
    auto action = resize.begin(request(32, 2, 255, true), previous, declared, true, 25);
    suite.expect(action.reply && action.finished && !action.granted && !action.apply && !action.send &&
                     !action.armTimer && action.outcome == Outcome::failed && action.reason.size() &&
                     resize.stage == ProdigyResizeAdoption::Stage::finished,
                 "resize_refuses_a_63_mib_child_before_asking_for_shrink");
    action = resize.begin(request(33, 2, 256, true), previous, declared, true, 25);
    suite.expect(action.send && action.armTimer && !action.apply, "resize_accepts_exact_child_floor");
    action = resize.begin(request(34, 2, 255, true), previous, undeclared, true, 0);
    suite.expect(action.apply && !action.send, "resize_without_background_share_has_no_child_floor");
    action = resize.begin(request(35, 2, 2048, false), previous, undeclared, true, 51);
    suite.expect(action.finished && action.outcome == Outcome::failed && !action.apply && !action.send,
                 "resize_refuses_invalid_child_percentage_before_growth");
  }

  {
    // Undeclared: apply, then complete on the Neuron's own step.
    ProdigyResizeAdoption resize;
    auto action = resize.begin(request(5, 4, 2048, false), previous, undeclared);
    suite.expect(action.apply && !action.send && !action.armTimer && !action.reply, "resize_undeclared_applies_first");
    action = resize.applied(true);
    suite.expect(action.reply && action.finished && action.granted && action.send && !action.armTimer &&
                     action.outcome == Outcome::notDeclared,
                 "resize_undeclared_completes_without_handshake");
  }

  {
    // Upscale: grow, ask, adopted.
    ProdigyResizeAdoption resize;
    const auto target = request(6, 4, 2048, false);
    auto action = resize.begin(target, previous, declared);
    suite.expect(action.apply && !action.send && !action.reply, "resize_upscale_grows_before_asking");
    action = resize.applied(true);
    suite.expect(action.send && action.armTimer && !action.reply && resize.timeoutSeconds == 7, "resize_upscale_asks_after_growing");
    action = resize.answer(answer(request(99, 4, 2048, false), Phase::adopted));
    suite.expect(!action.reply && !action.finished, "resize_answer_for_another_delta_id_is_ignored");
    action = resize.answer(answer(target, Phase::adopted));
    suite.expect(action.reply && action.finished && action.granted && action.cancelTimer && !action.revert &&
                     action.outcome == Outcome::adopted,
                 "resize_upscale_adopted");
  }

  {
    // Upscale rejected: CPU and memory go back.
    ProdigyResizeAdoption resize;
    const auto target = request(7, 4, 2048, false);
    (void)resize.begin(target, previous, declared);
    (void)resize.applied(true);
    auto action = resize.answer(answer(target, Phase::rejected, "cannot add workers"));
    suite.expect(action.revert && action.reply && action.finished && !action.granted && action.outcome == Outcome::rejected &&
                     action.reason.equals("cannot add workers"_ctv),
                 "resize_upscale_rejected_reverts");
  }

  {
    // Upscale that never answers: revert only below the previous grant.
    ProdigyResizeAdoption unused;
    (void)unused.begin(request(8, 4, 2048, false), previous, declared);
    (void)unused.applied(true);
    auto action = unused.timedOut(previous.memoryMB - ProdigyResizeAdoption::revertMarginMB(previous.memoryMB));
    suite.expect(action.revert && action.reply && action.finished && !action.granted && action.outcome == Outcome::timedOut,
                 "resize_upscale_timeout_reverts_below_previous_grant");
    for (const uint64_t charge : {uint64_t(previous.memoryMB) - ProdigyResizeAdoption::revertMarginMB(previous.memoryMB) + 1,
                                  uint64_t(previous.memoryMB), uint64_t(UINT64_MAX)})
    {
      ProdigyResizeAdoption uncertain;
      (void)uncertain.begin(request(8, 4, 2048, false), previous, declared);
      (void)uncertain.applied(true);
      action = uncertain.timedOut(charge);
      suite.expect(!action.revert && action.reply && action.finished && action.granted && action.outcome == Outcome::timedOut,
                   "resize_timeout_keeps_grant_without_verified_margin");
    }
    ProdigyResizeAdoption used;
    (void)used.begin(request(9, 4, 2048, false), previous, declared);
    (void)used.applied(true);
    action = used.timedOut(previous.memoryMB - 1);
    suite.expect(!action.revert && action.reply && action.granted && action.outcome == Outcome::timedOut,
                 "resize_upscale_timeout_keeps_grant_in_use_as_granted_not_adopted");
    action = used.timedOut(0);
    suite.expect(!action.reply && !action.revert, "resize_timeout_after_completion_is_ignored");
  }

  {
    // Deferred, then a partial adopted, then complete.
    ProdigyResizeAdoption resize;
    const auto target = request(10, 6, 4096, false);
    (void)resize.begin(target, previous, declared);
    (void)resize.applied(true);
    auto action = resize.answer(answer(target, Phase::deferred, "not quiescent"));
    suite.expect(action.cancelTimer && !action.armTimer && action.reply && !action.finished && action.granted &&
                     action.outcome == Outcome::deferred && !resize.timerRunning,
                 "resize_deferred_stops_the_timer_and_reports_once");
    action = resize.answer(answer(target, Phase::deferred, "not quiescent"));
    suite.expect(!action.reply, "resize_repeated_deferral_reports_nothing_new");
    action = resize.timedOut(0);
    suite.expect(!action.reply && !action.revert, "resize_deferred_never_times_out");
    auto partial = answer(target, Phase::adopted);
    partial.nLogicalCores = 5;
    partial.cpuMillis = 5000;
    action = resize.answer(partial);
    suite.expect(action.armTimer && !action.reply && resize.timerRunning, "resize_partial_adoption_restarts_the_timer");
    action = resize.answer(answer(target, Phase::adopted));
    suite.expect(action.reply && action.finished && action.outcome == Outcome::adopted, "resize_defer_then_adopt_completes");
  }

  {
    // Downscale: ask first; the cgroup is lowered only after adopted.
    ProdigyResizeAdoption resize;
    const auto target = request(11, 1, 512, true);
    auto action = resize.begin(target, previous, declared);
    suite.expect(!action.apply && action.send && action.armTimer, "resize_downscale_asks_before_touching_the_cgroup");
    action = resize.answer(answer(target, Phase::deferred, "draining"));
    suite.expect(!action.apply && action.reply && !action.granted, "resize_downscale_deferred_leaves_cgroup");
    action = resize.answer(answer(target, Phase::adopted));
    suite.expect(action.apply && !action.reply && !action.finished, "resize_downscale_shrinks_only_after_adopted");
    action = resize.applied(true);
    suite.expect(action.reply && action.finished && action.granted && !action.send && action.outcome == Outcome::adopted,
                 "resize_downscale_completes_after_shrink");

    ProdigyResizeAdoption refused;
    (void)refused.begin(request(12, 1, 512, true), previous, declared);
    action = refused.answer(answer(request(12, 1, 512, true), Phase::rejected, "busy"));
    suite.expect(!action.revert && !action.apply && action.reply && action.outcome == Outcome::rejected,
                 "resize_downscale_rejected_leaves_cgroup_untouched");
    ProdigyResizeAdoption silent;
    (void)silent.begin(request(13, 1, 512, true), previous, declared);
    action = silent.timedOut(0);
    suite.expect(!action.revert && !action.apply && action.reply && action.outcome == Outcome::timedOut && !action.granted,
                 "resize_downscale_timeout_leaves_cgroup_untouched");
  }

  {
    // Reconnect: the pending request is asked again with its deltaID.
    ProdigyResizeAdoption resize;
    const auto target = request(14, 4, 2048, false);
    (void)resize.begin(target, previous, declared);
    (void)resize.applied(true);
    auto action = resize.containerReady(declared);
    suite.expect(action.send && !action.apply && !action.reply && resize.request.deltaID == 14,
                 "resize_reconnect_resends_the_pending_request");
    action = resize.containerReady(undeclared);
    suite.expect(action.reply && action.finished && action.outcome == Outcome::notDeclared,
                 "resize_reconnect_without_declaration_completes_on_neuron_step");
  }

  {
    // A failed apply reports failed with nothing granted.
    ProdigyResizeAdoption resize;
    (void)resize.begin(request(15, 4, 2048, false), previous, declared);
    auto action = resize.applied(false, "partition invalid"_ctv);
    suite.expect(action.reply && action.finished && !action.granted && action.outcome == Outcome::failed,
                 "resize_failed_apply_reports_failed");
  }

  {
    // Queueing: same deltaID coalesces; a different one waits; newest wins.
    ProdigyResizeAdoptionQueue queue;
    suite.expect(queue.admit(request(20, 4, 2048, false), 2) == ProdigyResizeAdoptionQueue::Admission::start &&
                     queue.admit(request(20, 4, 2048, false), 2) == ProdigyResizeAdoptionQueue::Admission::coalesced &&
                     queue.admit(request(21, 5, 2048, false), 2) == ProdigyResizeAdoptionQueue::Admission::queued &&
                     queue.admit(request(22, 6, 2048, false), 2) == ProdigyResizeAdoptionQueue::Admission::queued &&
                     queue.admit(request(22, 6, 2048, false), 2) == ProdigyResizeAdoptionQueue::Admission::coalesced,
                 "resize_queue_coalesces_and_keeps_newest");
    ProdigyResizeAdoptionQueue::Queued next = {};
    ProdigyResizeAdoption::Action done = {};
    done.reply = done.finished = true;
    done.outcome = ProdigyResizeOutcome::adopted;
    queue.current.request = request(20, 4, 2048, false);
    suite.expect(queue.finish(done, next) && next.request.deltaID == 22 && queue.active,
                 "resize_queue_starts_newest_after_current");
    queue.current.request = next.request;
    suite.expect(!queue.finish(done, next) && !queue.active &&
                     queue.admit(request(22, 6, 2048, false), 2) == ProdigyResizeAdoptionQueue::Admission::finished &&
                     queue.finishedReply.outcome == ProdigyResizeOutcome::adopted && !queue.active,
                 "resize_queue_answers_a_resend_of_a_finished_delta_id_without_reapplying");
  }
}

static uint128_t fixtureByteRange(uint8_t start)
{
  uint128_t value = 0;
  for (int index = 15; index >= 0; index -= 1) value = (value << 8) | uint8_t(start + index);
  return value;
}

static bool everyTruncationRejected(const String& bytes, auto&& decode)
{
  for (uint64_t size = 0; size < bytes.size(); size += 1)
  {
    if (decode(reinterpret_cast<const uint8_t *>(bytes.data()), size)) return false;
  }
  return true;
}

// Topics 4/5: the container is told the peer application, the role and both
// shard groups.  The bytes are the SDK fixtures every SDK decodes.
static void testPairingByNameWire(TestSuite& suite)
{
  using namespace ProdigyIngressValidation;
  constexpr uint64_t service = 0x0003010000000003ULL; // application 3, clients, shard group 2
  static_assert(prodigyPairingServiceRole(service) == uint8_t(ProdigySDK::ServiceRole::clients));
  static_assert(prodigyPairingServiceShardGroup(service) == 2);
  static_assert(prodigyPairingFrameVersion == 2 && prodigyPairingFrameFixedBytes == 47 && prodigyStartupPairingFixedBytes == 45);

  SubscriptionPairing subscription(fixtureByteRange(0x00), fixtureByteRange(0x20), service, 3210, 2, "Inventory"_ctv);
  ProdigyPairingFrame subscriptionFrame = {};
  String subscriptionPayload;
  suite.expect(ProdigyWire::containerPairingFrameFor(subscription, true, subscriptionFrame) &&
                   prodigyEncodePairingFrame(subscriptionFrame, subscriptionPayload) &&
                   subscriptionPayload.size() == 47 + 9 &&
                   subscriptionPayload.equals(readSDKFixture("payload.subscription_pairing.activate.bin")),
               "pairing_subscription_frame_matches_sdk_fixture_bytes");

  AdvertisementPairing advertisement(fixtureByteRange(0x00), fixtureByteRange(0x20), service, ProdigySDK::NoShardGroup, "Gateway"_ctv);
  ProdigyPairingFrame advertisementFrame = {};
  String advertisementPayload;
  suite.expect(ProdigyWire::containerPairingFrameFor(advertisement, 3210, true, advertisementFrame) &&
                   prodigyEncodePairingFrame(advertisementFrame, advertisementPayload) &&
                   advertisementPayload.size() == 47 + 7 &&
                   advertisementPayload.equals(readSDKFixture("payload.advertisement_pairing.activate.bin")),
               "pairing_advertisement_frame_matches_sdk_fixture_bytes");

  ProdigyPairingFrame decoded = {};
  suite.expect(ProdigyWire::deserializeContainerPairingPayload(reinterpret_cast<const uint8_t *>(subscriptionPayload.data()),
                                                                subscriptionPayload.size(), decoded) &&
                   decoded == subscriptionFrame && decoded.role == uint8_t(ProdigySDK::ServiceRole::clients) &&
                   decoded.serviceShardGroup == 2 && decoded.peerShardGroup == 2 && decoded.port == 3210 &&
                   decoded.nameLength == 9 && memcmp(decoded.peerApplicationName.data(), "Inventory", 9) == 0,
               "pairing_frame_decodes_name_role_groups");

  auto decodeFrame = [](const uint8_t *bytes, uint64_t size) {
    ProdigyPairingFrame frame = {};
    return prodigyDecodePairingFrame(bytes, size, frame);
  };
  suite.expect(everyTruncationRejected(subscriptionPayload, decodeFrame), "pairing_frame_rejects_every_truncation");
  auto mutated = [&](uint64_t offset, uint8_t value) {
    String bytes = subscriptionPayload;
    bytes[offset] = char(value);
    return decodeFrame(reinterpret_cast<const uint8_t *>(bytes.data()), bytes.size());
  };
  {
    String tailed = subscriptionPayload;
    tailed.append(char(0));
    suite.expect(!decodeFrame(reinterpret_cast<const uint8_t *>(tailed.data()), tailed.size()),
                 "pairing_frame_rejects_trailing_bytes");
  }
  suite.expect(!mutated(0, 0) && !mutated(0, 1) && !mutated(0, 3), "pairing_frame_rejects_unknown_versions");
  suite.expect(!mutated(1, 2), "pairing_frame_rejects_activate_above_one");
  suite.expect(!mutated(2, 0) && !mutated(2, 6) && !mutated(2, 255), "pairing_frame_rejects_roles_0_6_255");
  suite.expect(!mutated(3, 1), "pairing_frame_rejects_nonzero_reserved");
  suite.expect(!mutated(47, ' ') && !mutated(47, 0) && !mutated(46, 0) && !mutated(46, 97),
               "pairing_frame_rejects_bad_names");

  // A pairing outside the five roles (topologyBridge, slot 6) or with no
  // valid peer name is never framed.
  const uint64_t bridge = (uint64_t(3) << 48) | (uint64_t(6) << 40) | 3;
  suite.expect(!ProdigyWire::containerPairingFrameFor(SubscriptionPairing(1, 2, bridge, 7, 2, "Inventory"_ctv), true, subscriptionFrame) &&
                   !ProdigyWire::containerPairingFrameFor(AdvertisementPairing(1, 2, bridge, 2, "Inventory"_ctv), 7, true, advertisementFrame),
               "pairing_on_slot_6_is_never_framed");
  suite.expect(!ProdigyWire::containerPairingFrameFor(SubscriptionPairing(1, 2, service, 7, 2, String()), true, subscriptionFrame) &&
                   !ProdigyWire::containerPairingFrameFor(SubscriptionPairing(1, 2, service, 7, 2, "Bad Name"_ctv), true, subscriptionFrame),
               "pairing_without_a_valid_peer_name_is_never_framed");

  // Ingress validates both topics in the new layout, Neuron to container only.
  String frame;
  suite.expect(ProdigyWire::constructPackedFrame(frame, ContainerTopic::subscriptionPairing, subscriptionPayload), "pairing_frame_pack");
  Message *message = reinterpret_cast<Message *>(frame.data());
  suite.expect(validateContainerPayloadForHub(message->topic, message->args, message->terminal()),
               "pairing_subscription_frame_accepted_by_hub");
  suite.expect(frame.equals(readSDKFixture("frame.subscription_pairing.activate.bin")),
               "pairing_subscription_message_matches_sdk_fixture_bytes");
  frame.clear();
  String shortPayload = advertisementPayload;
  shortPayload.resize(shortPayload.size() - 1);
  ProdigyWire::constructPackedFrame(frame, ContainerTopic::advertisementPairing, shortPayload);
  message = reinterpret_cast<Message *>(frame.data());
  suite.expect(!validateContainerPayloadForHub(message->topic, message->args, message->terminal()),
               "pairing_short_advertisement_frame_rejected_by_hub");

  // Brain to Neuron: service, port, peer group and peer name, always with the
  // replay byte.
  ProdigyWire::NeuronPairingControl control = {};
  control.secret = 0x11;
  control.address = 0x22;
  control.service = service;
  control.port = 3210;
  control.peerShardGroup = 2;
  control.peerApplicationName.assign("Inventory"_ctv);
  control.activate = true;
  control.replayRuntime = true;
  String controlPayload;
  ProdigyWire::NeuronPairingControl decodedControl = {};
  suite.expect(ProdigyWire::serializeNeuronPairingControlPayload(controlPayload, control) &&
                   controlPayload.size() == 16 + 16 + 8 + 2 + 4 + 1 + 9 + 1 + 1 &&
                   uint8_t(controlPayload[46]) == 9 && uint8_t(controlPayload[56]) == 1 && uint8_t(controlPayload[57]) == 1 &&
                   ProdigyWire::deserializeNeuronPairingControlPayload(
                       reinterpret_cast<const uint8_t *>(controlPayload.data()), controlPayload.size(), decodedControl) &&
                   decodedControl.service == service && decodedControl.peerShardGroup == 2 &&
                   decodedControl.peerApplicationName.equals("Inventory"_ctv) && decodedControl.replayRuntime,
               "pairing_control_round_trips_with_peer_name_and_replay");
  auto decodeControl = [](const uint8_t *bytes, uint64_t size) {
    ProdigyWire::NeuronPairingControl value = {};
    return ProdigyWire::deserializeNeuronPairingControlPayload(bytes, size, value);
  };
  suite.expect(everyTruncationRejected(controlPayload, decodeControl), "pairing_control_rejects_every_truncation");
  {
    String tailed = controlPayload;
    tailed.append(char(0));
    String badName = controlPayload;
    badName[47] = ' ';
    String longName = controlPayload;
    longName[46] = char(97);
    suite.expect(!decodeControl(reinterpret_cast<const uint8_t *>(tailed.data()), tailed.size()) &&
                     !decodeControl(reinterpret_cast<const uint8_t *>(badName.data()), badName.size()) &&
                     !decodeControl(reinterpret_cast<const uint8_t *>(longName.data()), longName.size()),
                 "pairing_control_rejects_trailing_and_bad_names");
  }
  // As the Brain sends it: the container UUID, then the control unprefixed.
  String brainFrame;
  const uint32_t brainOffset = Message::appendHeader(brainFrame, NeuronTopic::subscriptionPairing);
  Message::append(brainFrame, uint128_t(5));
  Message::append<Alignment::one>(brainFrame, controlPayload.data(), uint32_t(controlPayload.size()));
  Message::finish(brainFrame, brainOffset);
  message = reinterpret_cast<Message *>(brainFrame.data());
  suite.expect(validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal()),
               "pairing_control_accepted_by_neuron");
}

// The single-holder notice v2 names the member's role and shard group.
static void testSingleHolderWire(TestSuite& suite)
{
  static_assert(prodigySingleHolderNoticeBytes == 16);
  ProdigySingleHolderNotice notice = {};
  notice.role = uint8_t(ProdigySDK::ServiceRole::clients);
  notice.shardGroup = 2;
  notice.generation = 7;
  notice.isHolder = true;
  String payload;
  prodigyEncodeSingleHolderNotice(notice, payload);
  suite.expect(payload.size() == 16 && payload.equals(readSDKFixture("payload.single_holder.holder.bin")),
               "single_holder_v2_matches_sdk_fixture_bytes");
  ProdigySingleHolderNotice decoded = {};
  suite.expect(prodigyDecodeSingleHolderNotice(reinterpret_cast<const uint8_t *>(payload.data()), payload.size(), decoded) &&
                   decoded == notice,
               "single_holder_v2_round_trips");
  auto decode = [](const uint8_t *bytes, uint64_t size) {
    ProdigySingleHolderNotice value = {};
    return prodigyDecodeSingleHolderNotice(bytes, size, value);
  };
  suite.expect(everyTruncationRejected(payload, decode), "single_holder_rejects_every_truncation");
  auto mutated = [&](uint64_t offset, uint8_t value) {
    String bytes = payload;
    bytes[offset] = char(value);
    return decode(reinterpret_cast<const uint8_t *>(bytes.data()), bytes.size());
  };
  String tailed = payload;
  tailed.append(char(0));
  suite.expect(!decode(reinterpret_cast<const uint8_t *>(tailed.data()), tailed.size()), "single_holder_rejects_trailing_bytes");
  suite.expect(!mutated(0, 1) && !mutated(0, 3), "single_holder_rejects_version_1_and_unknown_versions");
  suite.expect(!mutated(1, 0) && !mutated(1, 6) && !mutated(1, 255), "single_holder_rejects_roles_0_6_255");
  suite.expect(!mutated(2, 2) && !mutated(3, 1), "single_holder_rejects_bad_holder_and_reserved");
  String zeroGeneration = payload;
  for (uint32_t index = 8; index < 16; index += 1) zeroGeneration[index] = 0;
  suite.expect(!decode(reinterpret_cast<const uint8_t *>(zeroGeneration.data()), zeroGeneration.size()),
               "single_holder_rejects_generation_zero");

  using namespace ProdigyIngressValidation;
  String frame;
  Message::construct(frame, NeuronTopic::singleHolder, uint128_t(5), payload);
  Message *message = reinterpret_cast<Message *>(frame.data());
  suite.expect(validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal()),
               "single_holder_v2_accepted_by_neuron");
  frame.clear();
  ProdigyWire::constructPackedFrame(frame, ContainerTopic::singleHolder, payload);
  message = reinterpret_cast<Message *>(frame.data());
  suite.expect(validateContainerPayloadForHub(message->topic, message->args, message->terminal()),
               "single_holder_v2_accepted_by_hub");
}

// PRDPAR04 is the compact startup form: the container is told its own name,
// roles and groups, own services and pairing tails.  PRDPBF04 prefixes the
// full Bitsery form; each reader rejects the other's magic.
static void testStartupChildControls04(TestSuite& suite)
{
  ContainerParameters parameters = {};
  parameters.applicationName.assign("Inventory"_ctv);
  parameters.uuid = 41;
  parameters.deploymentID = 0x0005000000000009ULL;
  parameters.taskAttemptNumber = 7;
  parameters.memoryMB = 1024;
  parameters.storageMB = 512;
  parameters.nLogicalCores = 2;
  parameters.neuronFD = 68;
  parameters.backgroundChildCgroup = 67;
  const auto clients = uint8_t(ProdigySDK::ServiceRole::clients);
  parameters.ownServices.push_back(makeOwnService(clients, ProdigySDK::NoShardGroup, 19111));
  parameters.subscriptionPairings.push_back(makePairingFrame(clients, 2, 2, 3210, 11, 12, "Catalog"));
  parameters.advertisementPairings.push_back(makePairingFrame(clients, ProdigySDK::NoShardGroup, 4, 19111, 13, 14, "Gateway"));
  constexpr int32_t marker = 0x51525354;
  for (int32_t fd = 3; fd < 66; ++fd) parameters.isolatedChildCgroups.push_back(fd);
  parameters.isolatedChildCgroups.push_back(marker);

  for (bool full : {false, true})
  {
    const auto encode = full ? ProdigyWire::serializeFullContainerParameters : ProdigyWire::serializeContainerParameters;
    String bytes;
    ContainerParameters decoded = {};
    const bool encoded = encode(bytes, parameters);
    suite.expect(encoded && bytes.size() >= 8 && !std::memcmp(bytes.data(), full ? "PRDPBF04" : "PRDPAR04", 8) &&
                     ProdigyWire::deserializeStartupContainerParameters(bytes, decoded) &&
                     decoded.isolatedChildCgroups == parameters.isolatedChildCgroups &&
                     decoded.backgroundChildCgroup == 67 && decoded.neuronFD == 68 &&
                     decoded.subscriptionPairings == parameters.subscriptionPairings &&
                     decoded.advertisementPairings == parameters.advertisementPairings &&
                     decoded.taskAttemptNumber == 7 && decoded.deploymentID == parameters.deploymentID,
                 "startup_04_preserves_64_child_descriptors_and_task_identity");
    if (!encoded) continue;
    String retired = bytes;
    retired[7] = '3';
    ContainerParameters rejectedVersion = {};
    suite.expect(!ProdigyWire::deserializeStartupContainerParameters(retired, rejectedVersion),
                 "startup_04_rejects_retired_pairing_layout");
    auto *slot = static_cast<uint8_t *>(memmem(bytes.data(), bytes.size(), &marker, sizeof(marker)));
    suite.expect(slot != nullptr, "startup_04_last_isolated_child_present");
    if (!slot) continue;
    for (int32_t bad : {-2, -1, 0, 1, 2})
    {
      ContainerParameters invalid = parameters;
      invalid.isolatedChildCgroups.back() = bad;
      String rejected;
      std::memcpy(slot, &bad, sizeof(bad));
      suite.expect(!encode(rejected, invalid) && rejected.size() == 0,
                   "startup_04_writers_refuse_invalid_isolated_child");
      suite.expect(!ProdigyWire::deserializeStartupContainerParameters(bytes, decoded) &&
                       decoded.isolatedChildCgroups == parameters.isolatedChildCgroups &&
                       decoded.backgroundChildCgroup == 67,
                   "startup_04_refuses_invalid_isolated_child_without_partial_publication");
    }
    ContainerParameters oversized = parameters;
    oversized.isolatedChildCgroups.push_back(69);
    suite.expect(!encode(bytes, oversized) && bytes.size() == 0, "startup_04_refuses_a_65th_child");

    ContainerParameters next = parameters;
    next.isolatedChildCgroups.clear();
    next.backgroundChildCgroup = -1;
    next.taskAttemptNumber = 8;
    suite.expect(encode(bytes, next) && ProdigyWire::deserializeStartupContainerParameters(bytes, decoded) &&
                     decoded.isolatedChildCgroups.empty() && decoded.backgroundChildCgroup == -1 &&
                     decoded.taskAttemptNumber == 8 && decoded.uuid == parameters.uuid && decoded.neuronFD == 68,
                 "startup_04_replaces_prior_child_controls_in_reused_output");
  }
}

static void testStartupParametersV4(TestSuite& suite)
{
  const String fixture = readSDKFixture("startup.container_parameters.full.bin");
  ContainerParameters decoded = {};
  suite.expect(fixture.size() > 8 && std::memcmp(fixture.data(), "PRDPAR04", 8) == 0 &&
                   ProdigyWire::deserializeContainerParameters(fixture, decoded),
               "startup_v4_decodes_sdk_fixture");
  suite.expect(decoded.applicationName.equals("Inventory"_ctv) && decoded.ownRoles == 0x16 && decoded.shardGroup == 2 &&
                   decoded.shardGroups == 4 && decoded.ownServices.size() == 2 &&
                   decoded.ownServices[0].role == uint8_t(ProdigySDK::ServiceRole::clients) && decoded.ownServices[0].port == 3210 &&
                   decoded.ownServices[1].role == uint8_t(ProdigySDK::ServiceRole::siblings) && decoded.ownServices[1].port == 3211 &&
                   decoded.subscriptionPairings.size() == 1 && decoded.advertisementPairings.size() == 1 &&
                   decoded.subscriptionPairings[0].activate && decoded.subscriptionPairings[0].peerShardGroup == 2 &&
                   decoded.advertisementPairings[0].peerShardGroup == ProdigySDK::NoShardGroup &&
                   decoded.advertisementPairings[0].nameLength == 7 &&
                   decoded.deploymentID == 0x0005000000000009ULL && decoded.taskAttemptNumber == 1 &&
                   decoded.isolatedChildCgroups.size() == 1 && decoded.isolatedChildCgroups[0] == 7 &&
                   decoded.backgroundChildCgroup == 8,
               "startup_v4_fixture_fields");
  // backgroundChildCgroup is -1 or an FD of at least 3 in both startup
  // forms: each writer refuses, and each reader rejects, anything else.
  {
    bool compactRefuses = true, fullRefuses = true, compactRejects = true, fullRejects = true;
    for (int32_t invalid : {-2, 0, 1, 2})
    {
      ContainerParameters bad = decoded;
      bad.backgroundChildCgroup = invalid;
      String compact = {}, full = {};
      compactRefuses = compactRefuses && !ProdigyWire::serializeContainerParameters(compact, bad);
      fullRefuses = fullRefuses && !ProdigyWire::serializeFullContainerParameters(full, bad);
      ContainerParameters valid = decoded;
      valid.backgroundChildCgroup = 3;
      if (ProdigyWire::serializeContainerParameters(compact, valid) && ProdigyWire::serializeFullContainerParameters(full, valid))
      {
        // The compact field sits at a fixed offset; the full form's is found
        // by its unique value.
        const uint64_t offset = 8 + 16 + 4 + 4 + 2 + 1 + 4 * valid.isolatedChildCgroups.size();
        std::memcpy(reinterpret_cast<uint8_t *>(compact.data()) + offset, &invalid, sizeof(invalid));
        ContainerParameters ignored = {};
        compactRejects = compactRejects && !ProdigyWire::deserializeContainerParameters(compact, ignored);
        valid.backgroundChildCgroup = 0x5A5A5A5A;
        String marked = {};
        const int32_t marker = 0x5A5A5A5A;
        if (ProdigyWire::serializeFullContainerParameters(marked, valid))
        {
          uint8_t *base = reinterpret_cast<uint8_t *>(marked.data());
          uint8_t *at = static_cast<uint8_t *>(memmem(base, marked.size(), &marker, sizeof(marker)));
          if (at != nullptr)
          {
            std::memcpy(at, &invalid, sizeof(invalid));
            fullRejects = fullRejects && !ProdigyWire::deserializeFullContainerParameters(marked, ignored);
          }
          else fullRejects = false;
        }
        else fullRejects = false;
      }
      else compactRejects = fullRejects = false;
    }
    auto roundTrips = [&](int32_t fd) {
      ContainerParameters expected = decoded;
      expected.backgroundChildCgroup = fd;
      expected.neuronFD = 11; // The original fixture's neuronFD is also the minimum valid child FD.
      auto matches = [&](const ContainerParameters& result) {
        return result.isolatedChildCgroups == expected.isolatedChildCgroups &&
               result.backgroundChildCgroup == fd && result.neuronFD == expected.neuronFD;
      };
      String compact = {}, full = {};
      ContainerParameters compactBack = {}, fullBack = {};
      return ProdigyWire::serializeContainerParameters(compact, expected) &&
          ProdigyWire::deserializeContainerParameters(compact, compactBack) && matches(compactBack) &&
          ProdigyWire::serializeFullContainerParameters(full, expected) &&
          ProdigyWire::deserializeFullContainerParameters(full, fullBack) && matches(fullBack);
    };
    suite.expect(compactRefuses && fullRefuses, "startup_writers_refuse_a_background_child_cgroup_below_3_other_than_minus_1");
    suite.expect(compactRejects && fullRejects, "startup_readers_reject_a_background_child_cgroup_below_3_other_than_minus_1");
    suite.expect(roundTrips(3), "startup_forms_carry_the_minimum_background_child_descriptor");
    suite.expect(roundTrips(-1) && ContainerParameters {}.backgroundChildCgroup == -1,
                 "startup_forms_carry_an_absent_background_child_as_minus_1");
  }
  // Every byte this layout owns re-encodes exactly.  The embedded credential
  // bundle writes its metadata map in hash order, so only its decoded value
  // is compared.
  String reencoded;
  ContainerParameters withoutBundle = decoded;
  withoutBundle.hasCredentialBundle = false;
  String unbundled;
  const bool encodedBoth = ProdigyWire::serializeContainerParameters(reencoded, decoded) &&
      ProdigyWire::serializeContainerParameters(unbundled, withoutBundle);
  // has_credential_bundle(1) then deployment_id(8) task_attempt_number(4).
  const uint64_t ownedPrefix = unbundled.size() - 12;
  ContainerParameters redecoded = {};
  suite.expect(encodedBoth && reencoded.size() == fixture.size() && ownedPrefix < fixture.size() &&
                   std::memcmp(reencoded.data(), fixture.data(), ownedPrefix) == 0 &&
                   std::memcmp(reencoded.data() + reencoded.size() - 12, fixture.data() + fixture.size() - 12, 12) == 0 &&
                   ProdigyWire::deserializeContainerParameters(reencoded, redecoded) && equalContainerParameters(decoded, redecoded),
               "startup_v4_reencodes_sdk_fixture_bytes");
  ContainerParameters ignored = {};
  suite.expect(everyTruncationRejected(fixture, [&](const uint8_t *bytes, uint64_t size) {
                 String view = {};
                 view.assign(bytes, size);
                 return ProdigyWire::deserializeContainerParameters(view, ignored);
               }),
               "startup_v4_rejects_every_truncation");
  auto rejectsRetiredStartup = [&](String bytes, char version) {
    if (bytes.size() < 8) return false;
    bytes[7] = version;
    return !ProdigyWire::deserializeContainerParameters(bytes, ignored) &&
           !ProdigyWire::deserializeFullContainerParameters(bytes, ignored) &&
           !ProdigyWire::deserializeStartupContainerParameters(bytes, ignored);
  };
  suite.expect(rejectsRetiredStartup(fixture, '1'), "startup_rejects_prdpar01");
  suite.expect(rejectsRetiredStartup(fixture, '2'), "startup_rejects_prdpar02");
  suite.expect(rejectsRetiredStartup(fixture, '3'), "startup_rejects_prdpar03");

  // The application name sits after the isolated cgroups, the background
  // child cgroup and three fds.
  const uint64_t nameOffset = 8 + 16 + 4 + 4 + 2 + 1 + 4 + 4 + 4 + 4 + 4;
  suite.expect(uint8_t(fixture[nameOffset]) == 9 && fixture[nameOffset + 1] == 'I', "startup_v4_name_offset");
  auto mutated = [&](uint64_t offset, uint8_t value) {
    String bytes = fixture;
    bytes[offset] = char(value);
    ContainerParameters out = {};
    return ProdigyWire::deserializeContainerParameters(bytes, out);
  };
  const uint64_t rolesOffset = nameOffset + 1 + 9;
  const uint64_t firstOwnRoleOffset = rolesOffset + 1 + 4 + 4 + 4;
  suite.expect(!mutated(nameOffset + 1, ' ') && !mutated(nameOffset, 0) && !mutated(nameOffset, 97),
               "startup_v4_rejects_bad_application_names");
  suite.expect(!mutated(rolesOffset, 0x01) && !mutated(rolesOffset, 0x40) && !mutated(rolesOffset, 0x80),
               "startup_v4_rejects_own_role_bits_outside_1_to_5");
  suite.expect(!mutated(firstOwnRoleOffset, 0) && !mutated(firstOwnRoleOffset, 6) && !mutated(firstOwnRoleOffset, 255),
               "startup_v4_rejects_own_service_roles_0_6_255");
  const uint64_t firstSubscriptionRoleOffset = firstOwnRoleOffset + 2 * (1 + 4 + 2) + 4;
  suite.expect(uint8_t(fixture[firstSubscriptionRoleOffset]) == uint8_t(ProdigySDK::ServiceRole::clients) &&
                   !mutated(firstSubscriptionRoleOffset, 0) && !mutated(firstSubscriptionRoleOffset, 6) &&
                   !mutated(firstSubscriptionRoleOffset, 255),
               "startup_v4_rejects_pairing_roles_0_6_255");
  {
    String tailed = fixture;
    tailed.append(char(0));
    suite.expect(!ProdigyWire::deserializeContainerParameters(tailed, ignored), "startup_v4_rejects_trailing_bytes");
  }

  // The full form carries the same identity, and the readers do not cross.
  ContainerParameters full = makeContainerParameters();
  full.ownRoles = prodigyOwnRoleBit(uint8_t(ProdigySDK::ServiceRole::clients)) | prodigyOwnRoleBit(uint8_t(ProdigySDK::ServiceRole::siblings));
  full.shardGroup = 2;
  full.shardGroups = 4;
  full.wormholes.push_back(makeContainerParametersWormhole());
  String fullBytes;
  ContainerParameters fullDecoded = {};
  suite.expect(ProdigyWire::serializeFullContainerParameters(fullBytes, full) &&
                   fullBytes.size() >= 8 && std::memcmp(fullBytes.data(), "PRDPBF04", 8) == 0 &&
                   ProdigyWire::deserializeFullContainerParameters(fullBytes, fullDecoded) &&
                   equalContainerParameters(full, fullDecoded) &&
                   ProdigyWire::deserializeStartupContainerParameters(fullBytes, fullDecoded) &&
                   equalContainerParameters(full, fullDecoded),
               "startup_full_form_round_trips_under_prdpbf04");
  suite.expect(rejectsRetiredStartup(fullBytes, '1'), "startup_rejects_prdpbf01");
  suite.expect(rejectsRetiredStartup(fullBytes, '2'), "startup_rejects_prdpbf02");
  suite.expect(rejectsRetiredStartup(fullBytes, '3'), "startup_rejects_prdpbf03");
  suite.expect(!ProdigyWire::deserializeContainerParameters(fullBytes, ignored), "startup_compact_reader_rejects_prdpbf04");
  suite.expect(!ProdigyWire::deserializeFullContainerParameters(fixture, ignored), "startup_full_reader_rejects_prdpar04");
  suite.expect(ProdigyWire::deserializeStartupContainerParameters(fixture, ignored) && equalContainerParameters(decoded, ignored),
               "startup_dispatch_reads_prdpar04");
  String unprefixed;
  BitseryEngine::serialize(unprefixed, full);
  suite.expect(!ProdigyWire::deserializeStartupContainerParameters(unprefixed, ignored), "startup_rejects_unprefixed_bitsery");
  String fullTailed = fullBytes;
  fullTailed.append(char(0));
  suite.expect(!ProdigyWire::deserializeFullContainerParameters(fullTailed, ignored), "startup_full_rejects_trailing_bytes");
}

// PRDPBF04 carries each pairing as exactly its startup tail (reserved byte
// included, then nameLength name bytes), refuses a nonzero reserved byte and a
// name length of 0 or above 96, and holds at most prodigyContainerPairingsMax
// pairings in each direction, as PRDPAR04 does.
static void testFullStartupPairingsAreTails(TestSuite& suite)
{
  ContainerParameters full = makeContainerParameters();
  full.subscriptionPairings.resize(1);
  full.advertisementPairings.clear();
  String fullBytes;
  suite.expect(ProdigyWire::serializeFullContainerParameters(fullBytes, full), "full_pairing_encodes");
  uint8_t tail[prodigyPairingFrameMaxBytes] = {};
  const uint32_t tailBytes = prodigyEncodePairingTail(full.subscriptionPairings[0], tail);
  const uint8_t *found = static_cast<const uint8_t *>(memmem(fullBytes.data(), fullBytes.size(), tail, tailBytes));
  suite.expect(tailBytes == prodigyStartupPairingFixedBytes + full.subscriptionPairings[0].nameLength && found != nullptr &&
                   memmem(found + 1, fullBytes.data() + fullBytes.size() - found - 1, tail, tailBytes) == nullptr,
               "full_pairing_is_exactly_the_startup_tail");
  if (found == nullptr) return;
  const uint64_t at = uint64_t(found - fullBytes.data());
  ContainerParameters ignored = {};
  auto mutated = [&](uint64_t offset, uint8_t value) {
    String bytes = fullBytes;
    bytes[offset] = char(value);
    ContainerParameters out = {};
    return ProdigyWire::deserializeFullContainerParameters(bytes, out);
  };
  suite.expect(!mutated(at + 1, 1) && !mutated(at + 1, 0xFF), "full_pairing_rejects_a_nonzero_reserved_byte");
  suite.expect(!mutated(at + tailBytes - full.subscriptionPairings[0].nameLength - 1, 0) &&
                   !mutated(at + tailBytes - full.subscriptionPairings[0].nameLength - 1, 97),
               "full_pairing_rejects_name_length_0_and_97");

  // One more name byte costs one more byte: nothing rides after the name.
  ContainerParameters longer = full;
  uint8_t extended[ProdigySDK::MaxApplicationNameBytes] = {};
  std::memcpy(extended, full.subscriptionPairings[0].peerApplicationName.data(), full.subscriptionPairings[0].nameLength);
  extended[full.subscriptionPairings[0].nameLength] = 'X';
  String longerBytes;
  suite.expect(longer.subscriptionPairings[0].setPeerApplicationName(extended, full.subscriptionPairings[0].nameLength + 1) &&
                   ProdigyWire::serializeFullContainerParameters(longerBytes, longer) &&
                   longerBytes.size() == fullBytes.size() + 1,
               "full_pairing_carries_only_name_length_name_bytes");

  // The cap: a writer refuses one more than prodigyContainerPairingsMax, and
  // a reader refuses an array that claims and carries one more.
  ContainerParameters atLimit = full;
  atLimit.subscriptionPairings.assign(prodigyContainerPairingsMax, full.subscriptionPairings[0]);
  String limitBytes;
  ContainerParameters limitDecoded = {};
  suite.expect(ProdigyWire::serializeFullContainerParameters(limitBytes, atLimit) &&
                   ProdigyWire::deserializeFullContainerParameters(limitBytes, limitDecoded) &&
                   limitDecoded.subscriptionPairings.size() == prodigyContainerPairingsMax,
               "full_startup_carries_the_pairing_limit");
  ContainerParameters beyond = atLimit;
  beyond.subscriptionPairings.push_back(full.subscriptionPairings[0]);
  String refused;
  suite.expect(!ProdigyWire::serializeFullContainerParameters(refused, beyond) &&
                   !ProdigyWire::serializeContainerParameters(refused, beyond),
               "startup_writers_refuse_one_pairing_past_the_limit");
  // Bitsery's size prefix for one element is the single byte before the
  // tail; for limit + 1 it is 0xC0 | (n >> 24), n >> 16, then n as u16 LE.
  const uint32_t over = prodigyContainerPairingsMax + 1;
  String crafted = {};
  crafted.append(fullBytes.data(), at - 1);
  const uint8_t size[4] = {uint8_t(0xC0u | (over >> 24)), uint8_t(over >> 16), uint8_t(over), uint8_t(over >> 8)};
  crafted.append(size, sizeof(size));
  for (uint32_t index = 0; index < over; ++index) crafted.append(tail, tailBytes);
  crafted.append(fullBytes.data() + at + tailBytes, fullBytes.size() - at - tailBytes);
  String craftedAtLimit = {};
  craftedAtLimit.append(fullBytes.data(), at - 1);
  const uint8_t limitSize[4] = {uint8_t(0xC0u | (prodigyContainerPairingsMax >> 24)), uint8_t(prodigyContainerPairingsMax >> 16),
                                uint8_t(prodigyContainerPairingsMax), uint8_t(prodigyContainerPairingsMax >> 8)};
  craftedAtLimit.append(limitSize, sizeof(limitSize));
  for (uint32_t index = 0; index < prodigyContainerPairingsMax; ++index) craftedAtLimit.append(tail, tailBytes);
  craftedAtLimit.append(fullBytes.data() + at + tailBytes, fullBytes.size() - at - tailBytes);
  suite.expect(uint8_t(fullBytes[at - 1]) == 1 && ProdigyWire::deserializeFullContainerParameters(craftedAtLimit, ignored) &&
                   !ProdigyWire::deserializeFullContainerParameters(crafted, ignored),
               "full_reader_refuses_one_pairing_past_the_limit");
}

// The application report names each plan subscription that cannot pair
// because its application has no deployment.
static void testUnpairedSubscriptionReport(TestSuite& suite)
{
  ApplicationStatusReport report = {};
  report.applicationID = 0x2BC2;
  report.applicationName.assign("Gateway"_ctv);
  UnpairedSubscription unpaired = {};
  unpaired.applicationName.assign("Catalog"_ctv);
  unpaired.role = uint8_t(ProdigySDK::ServiceRole::clients);
  unpaired.shardGroup = 2;
  report.unpairedSubscriptions.push_back(unpaired);
  String encoded;
  BitseryEngine::serialize(encoded, report);
  ApplicationStatusReport decoded = {};
  suite.expect(BitseryEngine::deserializeSafe(encoded, decoded) && decoded.unpairedSubscriptions.size() == 1 &&
                   decoded.unpairedSubscriptions[0].applicationName.equals("Catalog"_ctv) &&
                   decoded.unpairedSubscriptions[0].role == unpaired.role && decoded.unpairedSubscriptions[0].shardGroup == 2,
               "application_report_round_trips_unpaired_subscriptions");
  String text;
  decoded.stringify(text);
  std::string_view view(reinterpret_cast<const char *>(text.data()), text.size());
  suite.expect(view.find("unpairedSubscription: Catalog clients shardGroup=2") != std::string_view::npos,
               "application_report_prints_unpaired_subscriptions");
}

// The previous reader must never apply an identified command as a plain delta.
struct LegacyMachineBudgetWire {
  String schema;
  int64_t delta = 0;
  uint32_t budget = 0;
  bool success = false;
  bool hasTopology = false;
  ClusterTopology topology;
  String failure;
};

template <typename S>
static void serialize(S&& serializer, LegacyMachineBudgetWire& value)
{
  serializer.text1b(value.schema, UINT32_MAX);
  serializer.value8b(value.delta);
  serializer.value4b(value.budget);
  serializer.value1b(value.success);
  serializer.value1b(value.hasTopology);
  serializer.object(value.topology);
  serializer.text1b(value.failure, UINT32_MAX);
}

static void testMachineBudgetReceipts(TestSuite& suite)
{
  DeltaMachineBudget request, decoded;
  request.schema.assign("workers"_ctv);
  request.delta = -3;
  LegacyMachineBudgetWire legacy;
  legacy.schema.assign(request.schema);
  legacy.delta = request.delta;
  String previous, plain;
  BitseryEngine::serialize(previous, legacy);
  BitseryEngine::serialize(plain, request);
  suite.expect(!plain.empty() && plain.equals(previous), "machine_budget_legacy_wire_unchanged");

  request.operationID.assign("00000000-0000-4000-8000-000000000002"_ctv);
  String identified;
  BitseryEngine::serialize(identified, request);
  suite.expect(BitseryEngine::deserializeSafe(identified, decoded) && decoded.schema.equals(request.schema) &&
                   decoded.delta == request.delta && decoded.operationID.equals(request.operationID) && !decoded.replayed &&
                   !BitseryEngine::deserializeSafe(identified, legacy) && legacy.schema.empty() && legacy.delta == INT64_MIN,
               "machine_budget_identified_command_refused_by_legacy_reader");
  request.success = true;
  request.hasTopology = true;
  request.budget = 7;
  request.replayed = true;
  String response;
  BitseryEngine::serialize(response, request);
  suite.expect(BitseryEngine::deserializeSafe(response, decoded) && decoded.replayed && decoded.success &&
                   decoded.hasTopology && decoded.budget == 7 && decoded.operationID.equals(request.operationID) &&
                   decoded.schema.equals(request.schema) && decoded.delta == request.delta,
               "machine_budget_replay_echoes_exact_receipt");
  suite.expect(BitseryEngine::deserializeSafe(plain, decoded) && decoded.operationID.empty() && !decoded.replayed,
               "machine_budget_legacy_decode_clears_identity");
  response[response.size() - 1] = 2;
  suite.expect(!BitseryEngine::deserializeSafe(response, decoded), "machine_budget_rejects_invalid_replay_marker");
  identified.resize(identified.size() - 1);
  suite.expect(!BitseryEngine::deserializeSafe(identified, decoded), "machine_budget_rejects_truncated_identity");

  ProdigyMasterAuthorityRuntimeState state, restored;
  state.generation = 20;
  auto& receipts = state.machineBudgetReceipts;
  request.success = request.hasTopology = request.replayed = false;
  request.budget = 0;
  suite.expect(prodigyInsertMachineBudgetReceipt(receipts, request, 7, 19) &&
                   !prodigyInsertMachineBudgetReceipt(receipts, request, 4, 20),
               "machine_budget_duplicate_uuid_cannot_replace_receipt");
  const auto *found = prodigyFindMachineBudgetReceipt(receipts, request.operationID);
  const bool exact = found && prodigyMachineBudgetReceiptMatches(*found, request);
  ++request.delta;
  const bool wrongDelta = found && !prodigyMachineBudgetReceiptMatches(*found, request);
  --request.delta;
  request.schema.assign("other"_ctv);
  suite.expect(exact && wrongDelta && found && !prodigyMachineBudgetReceiptMatches(*found, request),
               "machine_budget_identity_binds_schema_and_signed_delta");
  request.operationID.assign("00000000-0000-4000-8000-000000000001"_ctv);
  suite.expect(prodigyInsertMachineBudgetReceipt(receipts, request, 0, 20) &&
                   receipts.front().operationID.equals(request.operationID) &&
                   !prodigyMachineBudgetReceiptsValid(receipts, 19) && prodigyMachineBudgetReceiptsValid(receipts, 20),
               "machine_budget_canonical_uuid_order_and_generation_bound");
  String bytes;
  BitseryEngine::serialize(bytes, state);
  suite.expect(bytes.size() > 16 && bytes[8] == 46 && BitseryEngine::deserializeSafe(bytes, restored) &&
                   restored.machineBudgetReceipts == receipts && restored.machineSchemas.empty() &&
                   restored.resizeAdoptions.empty() && restored.nextResizeDeltaID == 1,
               "machine_budget_v46_survives_schema_removal_without_resize_state");
  if (bytes.size() > 16)
  {
    String badGeneration;
    badGeneration.assign(bytes);
    // The final field in the final receipt is its little-endian generation.
    badGeneration[badGeneration.size() - 8] = 21;
    suite.expect(!BitseryEngine::deserializeSafe(badGeneration, restored),
                 "machine_budget_rejects_receipt_from_future_revision");
  }
  state.nextResizeDeltaID = 2;
  BitseryEngine::serialize(bytes, state);
  suite.expect(bytes.size() > 16 && bytes[8] == 46 && BitseryEngine::deserializeSafe(bytes, restored) &&
                   restored.machineBudgetReceipts == receipts && restored.nextResizeDeltaID == 2,
               "machine_budget_v46_preserves_resize_tail");
  suite.expect(!prodigyEraseMachineBudgetReceipt(receipts, request.operationID, 19) &&
                   prodigyEraseMachineBudgetReceipt(receipts, request.operationID, 20) && receipts.size() == 1,
               "machine_budget_rollback_requires_exact_generation");
  receipts.clear();
  BitseryEngine::serialize(bytes, state);
  suite.expect(bytes.size() > 16 && bytes[8] == 45 && BitseryEngine::deserializeSafe(bytes, restored) &&
                   restored.machineBudgetReceipts.empty() && restored.nextResizeDeltaID == 2,
               "machine_budget_v45_resets_old_receipts");
  if (bytes.size() > 16)
  {
    // v45 ends with nextResizeDeltaID and an empty resize vector.
    String noncanonical;
    noncanonical.assign(bytes);
    noncanonical[noncanonical.size() - 9] = 1;
    suite.expect(!BitseryEngine::deserializeSafe(noncanonical, restored),
                 "machine_budget_preserves_v45_nonempty_rule");
    bytes[8] = 46;
    bytes.append(uint8_t(0));
    suite.expect(!BitseryEngine::deserializeSafe(bytes, restored), "machine_budget_v46_rejects_empty_receipt_tail");
  }

  bool inserted = true;
  for (uint32_t n = 1; n <= prodigyMachineBudgetReceiptMaximumRecords; ++n)
  {
    char uuid[37];
    std::snprintf(uuid, sizeof(uuid), "00000000-0000-4000-8000-%012u", unsigned(n));
    request.operationID.assign(String(reinterpret_cast<uint8_t *>(uuid), 36, Copy::no, 36));
    inserted &= prodigyInsertMachineBudgetReceipt(receipts, request, n, n);
  }
  request.operationID.assign("ffffffff-ffff-4fff-8fff-ffffffffffff"_ctv);
  suite.expect(inserted && !prodigyInsertMachineBudgetReceipt(receipts, request, 3, 5000) &&
                   receipts.size() == prodigyMachineBudgetReceiptMaximumRecords &&
                   prodigyMachineBudgetReceiptsValid(receipts, 5000) && receipts.front().budget == 1,
               "machine_budget_at_capacity_refuses_new_without_eviction");
}

static void testConditionalHandoff(TestSuite& suite)
{
  using Phase = ProdigyConditionalHandoffPhase;
  ProdigyConditionalHandoff request = {}, decoded = {};
  String bytes = {};
  auto roundTrips = [&](ProdigyConditionalHandoff& value) {
    return BitseryEngine::serialize(bytes, value) && BitseryEngine::deserializeSafe(bytes, decoded) && decoded == value;
  };
  suite.expect(roundTrips(request) && !prodigyConditionalHandoffValid(request), "handoff_absent_only_in_authority");
  request.operationID = 23;
  request.deploymentID = 17;
  request.shardGroup = 2;
  request.sourceEpoch = 3;
  request.predecessorUUID = (uint128_t(1) << 100) | 7;
  request.successorUUID = 8;
  request.predecessorMachineUUID = 9;
  request.successorMachineUUID = 10;
  request.predecessorAddress = (uint128_t(0x20010db8) << 96) | 1;
  request.successorAddress = (uint128_t(0x20010db8) << 96) | 2;
  request.slot = 3;
  request.oldRevision = 18;
  request.standbyRevision = 21;
  request.newRevision = 23;
  suite.expect(BitseryEngine::serialize(bytes, request) && !BitseryEngine::deserializeSafe(bytes, decoded),
               "handoff_inactive_requires_exact_default");

  for (auto phase : {Phase::prepareStandby, Phase::fenceOld, Phase::verifyReplacement, Phase::activateReplacement})
  {
    request.phase = phase;
    suite.expect(prodigyConditionalHandoffValid(request) && roundTrips(request) &&
                     request.recipientUUID() == (phase == Phase::fenceOld ? request.predecessorUUID : request.successorUUID),
                 "handoff_request_routes_by_phase");
    auto reply = request;
    reply.response = true;
    suite.expect(prodigyConditionalHandoffMatches(request, reply) && !reply.ready && roundTrips(reply),
                 "handoff_matched_pending_is_not_ready");
    if (phase == Phase::prepareStandby)
    {
      reply.baseProof.assign("abcdef0123456789abcdef0123456789"_ctv);
      reply.baseProof[0] = 0;
      suite.expect(!prodigyConditionalHandoffValid(reply), "handoff_pending_prepare_has_no_base");
      auto early = request;
      early.baseProof = reply.baseProof;
      suite.expect(!prodigyConditionalHandoffValid(early), "handoff_prepare_request_has_no_base");
    }
    else
    {
      auto changed = reply;
      changed.baseProof[31] = 0;
      suite.expect(!prodigyConditionalHandoffMatches(request, changed), "handoff_pending_reply_preserves_base");
      changed.baseProof.clear();
      suite.expect(!prodigyConditionalHandoffValid(changed), "handoff_later_phases_require_base");
    }
    reply.ready = true;
    if (phase == Phase::fenceOld)
    {
      suite.expect(!prodigyConditionalHandoffMatches(request, reply), "handoff_fence_needs_exact_proof");
      reply.proof.assign("0123456789abcdef0123456789abcdef"_ctv);
      reply.proof[0] = 0;
    }
    suite.expect(prodigyConditionalHandoffMatches(request, reply) && roundTrips(reply), "handoff_exact_ready_reply");
    auto altered = reply;
    altered.baseProof[31] = 0;
    if (phase != Phase::prepareStandby)
      suite.expect(!prodigyConditionalHandoffMatches(request, altered), "handoff_ready_reply_preserves_base");
    altered.baseProof.clear();
    suite.expect(!prodigyConditionalHandoffValid(altered), "handoff_ready_reply_requires_base");
    request.baseProof = reply.baseProof;
    request.proof = reply.proof;
    if (phase == Phase::verifyReplacement || phase == Phase::activateReplacement)
    {
      reply.proof[31] = 0;
      suite.expect(!prodigyConditionalHandoffMatches(request, reply), "handoff_proof_must_match_after_embedded_zero");
    }
  }
  auto stale = request;
  stale.response = true;
  stale.successorAddress = 0;
  suite.expect(!prodigyConditionalHandoffValid(stale), "handoff_requires_successor_address");
  stale.successorAddress = stale.predecessorAddress;
  suite.expect(!prodigyConditionalHandoffValid(stale), "handoff_distinct_peer_addresses");
  stale.successorAddress = request.successorAddress + 1;
  suite.expect(!prodigyConditionalHandoffMatches(request, stale), "handoff_binds_successor_address");
  stale.successorAddress = request.successorAddress;
  stale.predecessorAddress += 2;
  suite.expect(!prodigyConditionalHandoffMatches(request, stale), "handoff_binds_predecessor_address");
  stale.predecessorAddress = request.predecessorAddress;
  --stale.standbyRevision;
  suite.expect(!prodigyConditionalHandoffMatches(request, stale), "handoff_rejects_other_standby_revision");
  request.newRevision = request.standbyRevision;
  suite.expect(!prodigyConditionalHandoffValid(request), "handoff_must_advance_both_revisions");
}

static void testConditionalSlotTopology(TestSuite& suite)
{
  StatefulTopology topology = {};
  topology.shardGroup = 1;
  topology.workerCount = 8;
  topology.topologyEpoch = 11;
  topology.sourceEpoch = 10;
  topology.targetEpoch = 11;
  topology.bridgeMode = StatefulTopologyBridgeMode::bidirectional;
  topology.servingMode = StatefulTopologyServingMode::serve;
  String legacy = {};
  suite.expect(BitseryEngine::serialize(legacy, topology) && legacy.size() == 30 && legacy.data()[29] == 3,
               "conditional_slot_legacy_bridge_unchanged");

  topology.conditionalSlotRevision = 19;
  StatefulTopology decoded = {};
  for (uint8_t slot = 0; slot <= 3; ++slot)
  {
    topology.conditionalSlot = slot;
    String bytes = {};
    suite.expect(BitseryEngine::serialize(bytes, topology) && bytes.size() == 40 && bytes.data()[29] == 0x83 &&
                     bytes.data()[30] == 1 && BitseryEngine::deserializeSafe(bytes, decoded) && decoded == topology,
                 "conditional_slot_standby_and_owners_preserve_worker_topology");
  }
  suite.expect(BitseryEngine::deserializeSafe(legacy, decoded) && !decoded.hasConditionalSlotExtension(),
               "conditional_slot_legacy_decode_clears_assignment");
  String malformed = {};
  if (!BitseryEngine::serialize(malformed, topology) || malformed.size() != 40)
  {
    suite.expect(false, "conditional_slot_fixture_encodes");
    return;
  }
  malformed.data()[30] = 2;
  suite.expect(!BitseryEngine::deserializeSafe(malformed, decoded), "conditional_slot_unknown_version");
  malformed.data()[30] = 1;
  malformed.data()[31] = 4;
  suite.expect(!BitseryEngine::deserializeSafe(malformed, decoded), "conditional_slot_fourth_owner_refused");
  malformed.data()[31] = 0;
  std::memset(malformed.data() + 32, 0, 8);
  suite.expect(!BitseryEngine::deserializeSafe(malformed, decoded), "conditional_slot_zero_revision_refused");

  ContainerParameters startup = {}, received = {};
  startup.applicationName.assign("Inventory"_ctv);
  startup.shardGroups = 2;
  startup.shardGroup = topology.shardGroup;
  startup.statefulTopology = topology;
  String output = {};
  suite.expect(!ProdigyWire::serializeContainerParameters(output, startup) && output.size() == 0 &&
                   ProdigyWire::serializeFullContainerParameters(output, startup) &&
                   ProdigyWire::deserializeStartupContainerParameters(output, received) &&
                   received.statefulTopology == topology,
               "conditional_slot_only_full_startup_carries_assignment");
  startup.shardGroup = 0;
  suite.expect(!ProdigyWire::serializeFullContainerParameters(output, startup), "conditional_slot_wrong_group_refused");
  startup.shardGroup = topology.shardGroup;
  startup.statefulTopology.conditionalSlotRevision = 0;
  suite.expect(!ProdigyWire::serializeFullContainerParameters(output, startup), "conditional_slot_owner_needs_revision");
}

// A container artifact travels in one control frame; Mothership refuses one
// that cannot fit, naming the artifact size and the shared frame limit.
static void testContainerArtifactWireLimit(TestSuite& suite)
{
  constexpr uint64_t limit = ProdigyWire::maxControlFrameBytes;
  static_assert(limit == 256ULL * 1024ULL * 1024ULL);

  // The fixed envelope covers every alignment of the real frame layouts: the
  // spin frame (header, applicationID, plan value, artifact) and the Neuron
  // delivery frame (header, deploymentID, artifact).
  bool spinCovered = true;
  bool deliveryCovered = true;
  for (uint32_t planBytes = 0; planBytes < 24; ++planBytes)
  {
    for (uint32_t artifactBytes = 0; artifactBytes < 24; ++artifactBytes)
    {
      String plan;
      const std::string planText(planBytes, 'p');
      plan.assign(planText.data(), planText.size());
      String artifact;
      const std::string artifactText(artifactBytes, 'a');
      artifact.assign(artifactText.data(), artifactText.size());

      String spin;
      const uint32_t spinHeader = Message::appendHeader(spin, NeuronTopic::requestContainerBlob);
      Message::append(spin, uint16_t(7));
      Message::appendValue(spin, plan);
      Message::appendValue(spin, artifact);
      Message::finish(spin, spinHeader);
      spinCovered = spinCovered &&
          uint64_t(spin.size()) <= artifactBytes + planBytes + sizeof(uint16_t) + ProdigyWire::artifactFrameFixedBytes;

      String delivery;
      Message::construct(delivery, NeuronTopic::requestContainerBlob, uint64_t(1), artifact);
      deliveryCovered = deliveryCovered &&
          uint64_t(delivery.size()) <= artifactBytes + sizeof(uint64_t) + ProdigyWire::artifactFrameFixedBytes;
    }
  }
  suite.expect(spinCovered, "artifact_frame_envelope_covers_the_spin_frame");
  suite.expect(deliveryCovered, "artifact_frame_envelope_covers_the_neuron_delivery_frame");

  const uint64_t companion = 100;
  const uint64_t largest = limit - ProdigyWire::artifactFrameFixedBytes - companion;
  suite.expect(ProdigyWire::containerArtifactFitsWire(largest, companion),
               "artifact_at_the_wire_limit_fits");
  String failure;
  suite.expect(ProdigyWire::containerArtifactFitsWire(largest + 1, companion, &failure) == false &&
                   failure == "artifact is 268435293 bytes compressed; the Prodigy wire limit is 268435456 bytes (256 MiB) per message, 164 of which the deployment message itself needs"_ctv,
               "artifact_one_byte_past_the_wire_limit_is_refused_with_both_sizes");
  failure.clear();
  suite.expect(ProdigyWire::containerArtifactFitsWire(5ULL * 1024ULL * 1024ULL * 1024ULL, companion, &failure) == false &&
                   failure.size() > 0,
               "artifact_above_4_gib_is_refused_without_truncation");
  suite.expect(ProdigyWire::containerArtifactFitsWire(UINT32_MAX, 0) == false &&
                   ProdigyWire::containerArtifactFitsWire(0, UINT64_MAX) == false,
               "artifact_wire_check_never_wraps");
}

int main(int argc, char **argv)
{
  TestSuite suite;
  if (argc == 2 && std::strcmp(argv[1], "--named-pairings-only") == 0)
  {
    testPairingByNameWire(suite);
    testStartupChildControls04(suite);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  if (argc == 2 && std::strcmp(argv[1], "--launch-receipts") == 0)
  {
    testContainerLaunchedWire(suite);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  if (argc == 2 && std::strcmp(argv[1], "--startup-child-controls") == 0)
  {
    testStartupChildControls04(suite);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  if (argc == 2 && std::strcmp(argv[1], "--conditional-slot") == 0)
  {
    testConditionalSlotTopology(suite);
    testConditionalHandoff(suite);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  if (argc == 2 && std::strcmp(argv[1], "--machine-budget-receipts") == 0)
  {
    testMachineBudgetReceipts(suite);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  if (argc == 2)
  {
    testContainerInPlaceRootsOnBtrfs(suite, argv[1]);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  testContainerArtifactWireLimit(suite);
  testMachineBudgetReceipts(suite);
  testConditionalSlotTopology(suite);
  testConditionalHandoff(suite);
  testResizeAdoptionDecisions(suite);
  testResizeAdoptionWaitsForTheReadyFrame(suite);
  suite.expect(std::strcmp(prodigyMothershipTopicName(MothershipTopic::statefulStoreSeedPairingPreflight),
                           "statefulStoreSeedPairingPreflight") == 0,
               "mothership_names_stateful_seed_pairing_preflight");
  testStatefulMemberRetirementWire(suite);
  testPairingByNameWire(suite);
  testSingleHolderWire(suite);
  testStartupChildControls04(suite);
  testStartupParametersV4(suite);
  testFullStartupPairingsAreTails(suite);
  testUnpairedSubscriptionReport(suite);
  testStatefulShardGroupsWire(suite);
  testWorkerBundleTransitionWire(suite);
  testContainerInPlaceUpdateWireAndSequencing(suite);
  testContainerLaunchedWire(suite);
  testManagementEndpointDeliveryWire(suite);
  testContainerStartupFailureWire(suite);
  testContainerInPlaceStartPlan(suite);
  testContainerInPlaceUpdateIdempotenceAndCrashJournal(suite);
  testRetiredGlobalSingleWriterPlan(suite);
  testRetiredScalerBoundsKeepTheLayout(suite);
  testSequentialRelocationWire(suite);
  testRetiredVerticalMaximumWire(suite);

  {
    // The inventory failure topic: an empty request to the Neuron, a
    // serialized profile back to the Brain, nothing else either way.
    static_assert(uint16_t(NeuronTopic::machineHardwareInventoryFailure) == 84);
    using namespace ProdigyIngressValidation;
    String frame;
    const auto accepted = [&](bool toBrain, auto&&...args) {
      frame.clear();
      Message::construct(frame, NeuronTopic::machineHardwareInventoryFailure, args...);
      auto *message = reinterpret_cast<Message *>(frame.data());
      return toBrain ? validateNeuronPayloadForBrain(message->topic, message->args, message->terminal())
                     : validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal());
    };
    String profile;
    profile.assign("profile"_ctv);
    suite.expect(accepted(false), "inventory_failure_request_reaches_neuron_empty");
    suite.expect(!accepted(false, profile), "inventory_failure_request_carries_no_payload");
    suite.expect(accepted(true, profile), "inventory_failure_report_reaches_brain_with_profile");
    suite.expect(!accepted(true), "inventory_failure_report_requires_profile");
  }

  {
    // The local topology handoff left. Neuron topic 78 stays reserved and
    // container topic 35 keeps its name while an SDK still names it; ingress
    // rejects every payload on both.
    static_assert(uint16_t(NeuronTopic::reserved78) == 78);
    static_assert(uint16_t(ContainerTopic::statefulLocalTopologyHandoff) == 35);
    String encoded;
    encoded.assign("authority"_ctv);
    String frame;
    Message::construct(frame, NeuronTopic::reserved78, uint128_t(1), encoded);
    Message *message = reinterpret_cast<Message *>(frame.data());
    const bool neuronRejected =
        !ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()) &&
        !ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal());
    frame.clear();
    Message::construct(frame, ContainerTopic::statefulLocalTopologyHandoff, encoded);
    message = reinterpret_cast<Message *>(frame.data());
    const bool containerRejected =
        !ProdigyIngressValidation::validateContainerPayloadForNeuron(message->topic, message->args, message->terminal()) &&
        !ProdigyIngressValidation::validateContainerPayloadForHub(message->topic, message->args, message->terminal());
    suite.expect(neuronRejected && containerRejected, "retired_local_topology_handoff_topics_rejected");
  }

  {
    // The kv retained handoff left; its positional Mothership and Neuron
    // topics stay reserved and every payload is rejected.
    static_assert(uint16_t(MothershipTopic::reserved54) == 54);
    static_assert(uint16_t(NeuronTopic::reserved80) == 80);
    String encoded;
    encoded.assign("payload"_ctv);
    String frame;
    Message::construct(frame, MothershipTopic::reserved54, encoded);
    Message *message = reinterpret_cast<Message *>(frame.data());
    const bool mothershipRejected =
        !ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal());
    frame.clear();
    Message::construct(frame, NeuronTopic::reserved80, encoded);
    message = reinterpret_cast<Message *>(frame.data());
    const bool neuronRejected =
        !ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()) &&
        !ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal());
    suite.expect(mothershipRejected && neuronRejected, "retired_hot_retained_handoff_topics_rejected");
  }

  {
    // The Mothership tunnel provider left. Its configuration topic and the
    // system-container artifact replication topic stay reserved and every
    // payload is rejected.
    static_assert(uint16_t(MothershipTopic::reserved27) == 27);
    static_assert(uint16_t(BrainTopic::reserved25) == 25);
    String encoded;
    encoded.assign("payload"_ctv);
    String frame;
    Message::construct(frame, MothershipTopic::reserved27, encoded);
    Message *message = reinterpret_cast<Message *>(frame.data());
    const bool mothershipRejected =
        !ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal());
    frame.clear();
    Message::construct(frame, BrainTopic::reserved25, uint8_t(1), String("sha"_ctv), uint64_t(1), encoded);
    message = reinterpret_cast<Message *>(frame.data());
    const bool brainRejected =
        !ProdigyIngressValidation::validateBrainPayload(message->topic, message->args, message->terminal());
    suite.expect(mothershipRejected && brainRejected && String(prodigyMothershipTopicName(MothershipTopic::reserved27)).equal("reserved27"_ctv),
                 "retired_tunnel_provider_topics_rejected");
  }

  {
    // Materialized stateful recovery and retained stateful re-arm left; their
    // positional Mothership topics stay reserved and every payload is rejected.
    // A spinContainer frame no longer carries a retained storage source.
    static_assert(uint16_t(MothershipTopic::reserved31) == 31);
    static_assert(uint16_t(MothershipTopic::reserved68) == 68);
    String encoded;
    encoded.assign("payload"_ctv);
    String frame;
    bool mothershipRejected = true;
    for (MothershipTopic topic : {MothershipTopic::reserved31, MothershipTopic::reserved68})
    {
      frame.clear();
      Message::construct(frame, topic, encoded);
      Message *message = reinterpret_cast<Message *>(frame.data());
      mothershipRejected = mothershipRejected &&
          !ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal());
    }
    frame.clear();
    Message::construct(frame, NeuronTopic::spinContainer, uint128_t(0), String("bootstrap"_ctv));
    Message *message = reinterpret_cast<Message *>(frame.data());
    const bool plainSpinAccepted =
        ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal());
    frame.clear();
    Message::construct(frame, NeuronTopic::spinContainer, uint128_t(0), String("bootstrap"_ctv), String("source"_ctv));
    message = reinterpret_cast<Message *>(frame.data());
    const bool retainedSourceRejected =
        !ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal());
    suite.expect(mothershipRejected && plainSpinAccepted && retainedSourceRejected,
                 "retired_materialized_recovery_and_retained_rearm_topics_rejected");
  }


  {
    // Cross-cluster stateless admission and paired source retirement left;
    // their positional Mothership topics stay reserved and are rejected.
    static_assert(uint16_t(MothershipTopic::reserved37) == 37);
    static_assert(uint16_t(MothershipTopic::reserved38) == 38);
    static_assert(uint16_t(MothershipTopic::reserved39) == 39);
    static_assert(uint16_t(MothershipTopic::reserved40) == 40);
    bool rejected = true;
    for (MothershipTopic topic : {MothershipTopic::reserved37, MothershipTopic::reserved38,
                                  MothershipTopic::reserved39, MothershipTopic::reserved40})
    {
      String frame;
      Message::construct(frame, topic, uint8_t(1), uint128_t(1));
      Message *message = reinterpret_cast<Message *>(frame.data());
      rejected = rejected && !ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal());
    }
    suite.expect(rejected, "retired_cross_cluster_mothership_topics_rejected");
  }

  {
    // The cross-cluster stateful data authority left; its positional Neuron
    // and container topics stay reserved and every payload is rejected.
    static_assert(uint16_t(NeuronTopic::reserved54) == 54);
    static_assert(uint16_t(ContainerTopic::reserved19) == 19);
    String encoded;
    encoded.assign("payload"_ctv);
    String frame;
    Message::construct(frame, NeuronTopic::reserved54, uint128_t(1), encoded);
    Message *message = reinterpret_cast<Message *>(frame.data());
    const bool neuronRejected =
        !ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()) &&
        !ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal());
    frame.clear();
    Message::construct(frame, ContainerTopic::reserved19, encoded);
    message = reinterpret_cast<Message *>(frame.data());
    const bool containerRejected =
        !ProdigyIngressValidation::validateContainerPayloadForNeuron(message->topic, message->args, message->terminal()) &&
        !ProdigyIngressValidation::validateContainerPayloadForHub(message->topic, message->args, message->terminal());
    suite.expect(neuronRejected && containerRejected, "retired_stateful_data_authority_topics_rejected");
  }

  {
    static_assert(uint16_t(MothershipTopic::applyStatefulStoreSeedAuthority) == 62);
    // The retired three-site qualification left; its positional Mothership,
    // Neuron and container topics stay reserved and every payload is rejected.
    static_assert(uint16_t(MothershipTopic::reserved63) == 63);
    static_assert(uint16_t(MothershipTopic::reserved64) == 64);
    static_assert(uint16_t(NeuronTopic::reserved63) == 63);
    static_assert(uint16_t(NeuronTopic::reserved64) == 64);
    static_assert(uint16_t(NeuronTopic::reserved66) == 66);
    static_assert(uint16_t(NeuronTopic::reserved69) == 69);
    static_assert(uint16_t(NeuronTopic::reserved70) == 70);
    static_assert(uint16_t(NeuronTopic::reserved72) == 72);
    static_assert(uint16_t(NeuronTopic::reserved73) == 73);
    static_assert(uint16_t(NeuronTopic::reserved74) == 74);
    static_assert(uint16_t(NeuronTopic::reserved75) == 75);
    static_assert(uint16_t(ContainerTopic::reserved24) == 24);
    static_assert(uint16_t(ContainerTopic::reserved25) == 25);
    static_assert(uint16_t(ContainerTopic::reserved26) == 26);
    static_assert(uint16_t(ContainerTopic::reserved29) == 29);
    static_assert(uint16_t(ContainerTopic::reserved30) == 30);
    static_assert(uint16_t(ContainerTopic::reserved31) == 31);
    static_assert(uint16_t(ContainerTopic::reserved32) == 32);
    String encoded;
    encoded.assign("payload"_ctv);
    String frame;
    Message::construct(frame, MothershipTopic::reserved63, encoded);
    Message *message = reinterpret_cast<Message *>(frame.data());
    const bool mothershipRejected =
        !ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal());
    bool neuronRejected = true;
    for (NeuronTopic topic : {NeuronTopic::reserved63, NeuronTopic::reserved64, NeuronTopic::reserved69,
                              NeuronTopic::reserved70, NeuronTopic::reserved72, NeuronTopic::reserved73,
                              NeuronTopic::reserved74, NeuronTopic::reserved75})
    {
      frame.clear();
      Message::construct(frame, topic, uint128_t(1), encoded);
      message = reinterpret_cast<Message *>(frame.data());
      neuronRejected = neuronRejected &&
          !ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()) &&
          !ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal());
    }
    bool containerRejected = true;
    for (ContainerTopic topic : {ContainerTopic::reserved24, ContainerTopic::reserved25, ContainerTopic::reserved29,
                                 ContainerTopic::reserved30, ContainerTopic::reserved31, ContainerTopic::reserved32})
    {
      frame.clear();
      Message::construct(frame, topic, encoded);
      message = reinterpret_cast<Message *>(frame.data());
      containerRejected = containerRejected &&
          !ProdigyIngressValidation::validateContainerPayloadForNeuron(message->topic, message->args, message->terminal()) &&
          !ProdigyIngressValidation::validateContainerPayloadForHub(message->topic, message->args, message->terminal());
    }
    suite.expect(mothershipRejected && neuronRejected && containerRejected,
                 "retired_three_site_qualification_topics_rejected");

    // The single-site source baseline left Prodigy; its three slots stay
    // reserved and every ingress boundary rejects them.
    frame.clear();
    Message::construct(frame, MothershipTopic::reserved64, encoded);
    message = reinterpret_cast<Message *>(frame.data());
    bool baselineRejected =
        !ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal());
    frame.clear();
    Message::construct(frame, NeuronTopic::reserved66, uint128_t(1), encoded);
    message = reinterpret_cast<Message *>(frame.data());
    baselineRejected = baselineRejected &&
        !ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()) &&
        !ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal());
    frame.clear();
    Message::construct(frame, ContainerTopic::reserved26, encoded);
    message = reinterpret_cast<Message *>(frame.data());
    baselineRejected = baselineRejected &&
        !ProdigyIngressValidation::validateContainerPayloadForNeuron(message->topic, message->args, message->terminal()) &&
        !ProdigyIngressValidation::validateContainerPayloadForHub(message->topic, message->args, message->terminal());
    suite.expect(baselineRejected, "retired_source_baseline_topics_rejected");

    // Seed authority version 5 carried the qualification seed-fault tail. A
    // persisted or delivered v5 authority must fail closed on decode.
    ProdigyStatefulStoreSeedAuthority retired = {};
    retired.protocolVersion = ProdigyStatefulStoreSeedAuthority::retiredQualificationSeedFaultVersion;
    retired.operationUUID = 2; retired.targetContainerUUID = 5; retired.sourceContainerUUID = 8;
    String retiredBytes;
    BitseryEngine::serialize(retiredBytes, retired);
    ProdigyStatefulStoreSeedAuthority retiredDecoded = {};
    suite.expect(!retiredBytes.empty() && !BitseryEngine::deserializeSafe(retiredBytes, retiredDecoded) &&
                 !prodigyStatefulStoreSeedAuthorityValid(retired),
                 "retired_qualification_seed_authority_version_fails_closed");
  }

  {
    Wormhole wormhole = {};
    wormhole.name.assign("public"_ctv);
    wormhole.externalAddress = IPAddress("2001:db8::44", true);
    wormhole.externalPort = 8443;
    wormhole.containerPort = 9443;
    wormhole.layer4 = IPPROTO_TCP;
    Vector<Wormhole> wormholes = {wormhole};
    SwitchboardWormholeDesiredState ordinary = {};
    ordinary.wormholes = wormholes;
    String legacy = {}, encoded = {};
    BitseryEngine::serialize(legacy, wormholes);
    suite.expect(prodigyEncodeWormholeDesiredState(ordinary, encoded) && encoded == legacy,
                 "wormhole_desired_ordinary_encoding_preserves_legacy_bytes");
    SwitchboardWormholeDesiredState decoded = {};
    suite.expect(prodigyDecodeWormholeDesiredState(legacy, decoded) && !decoded.retiring() &&
                     decoded.wormholes.size() == 1 && equalWormhole(decoded.wormholes.front(), wormhole),
                 "wormhole_desired_accepts_legacy_ordinary_vector");

    // The envelope is the one retirement marker, with an explicit action.
    SwitchboardWormholeDesiredState replacement = ordinary;
    replacement.retirement = SwitchboardWormholeRetirement::drain;
    replacement.replacementSourceUUID = 0x51;
    replacement.replacementSuccessorDeploymentID = (uint64_t(17) << 48) | 2;
    replacement.replacementWaiterDeploymentID = (uint64_t(17) << 48) | 1;
    suite.expect(prodigyEncodeWormholeDesiredState(replacement, encoded) && encoded != legacy &&
                     prodigyDecodeWormholeDesiredState(encoded, decoded) &&
                     decoded.retirement == SwitchboardWormholeRetirement::drain &&
                     decoded.replacementSourceUUID == replacement.replacementSourceUUID &&
                     decoded.replacementSuccessorDeploymentID == replacement.replacementSuccessorDeploymentID &&
                     decoded.replacementWaiterDeploymentID == replacement.replacementWaiterDeploymentID,
                 "wormhole_desired_replacement_envelope_roundtrip");
    Vector<Wormhole> legacyDecoded = {};
    suite.expect(!BitseryEngine::deserializeSafe(encoded, legacyDecoded),
                 "wormhole_desired_legacy_reader_rejects_replacement_envelope");
    String ordinaryRevision = {}, replacementRevision = {};
    suite.expect(prodigyComputeWormholeDesiredStateRevision(1, legacy, ordinaryRevision) &&
                     prodigyComputeWormholeDesiredStateRevision(1, encoded, replacementRevision) &&
                     ordinaryRevision != replacementRevision,
                 "wormhole_desired_replacement_changes_applied_revision");
    String corrupted = encoded;
    corrupted[1] = 'X';
    suite.expect(!prodigyDecodeWormholeDesiredState(corrupted, decoded),
                 "wormhole_desired_unknown_envelope_never_falls_back_to_public");
    corrupted = encoded;
    corrupted.resize(corrupted.size() - 1);
    suite.expect(!prodigyDecodeWormholeDesiredState(corrupted, decoded),
                 "wormhole_desired_truncated_envelope_rejected");
    auto restore = replacement;
    restore.retirement = SwitchboardWormholeRetirement::restore;
    String restoreEncoded = {}, restoreRevision = {};
    suite.expect(prodigyEncodeWormholeDesiredState(restore, restoreEncoded) &&
                     prodigyDecodeWormholeDesiredState(restoreEncoded, decoded) &&
                     decoded.retirement == SwitchboardWormholeRetirement::restore &&
                     decoded.replacementSuccessorDeploymentID == restore.replacementSuccessorDeploymentID &&
                     prodigyComputeWormholeDesiredStateRevision(1, restoreEncoded, restoreRevision) &&
                     restoreRevision != replacementRevision && restoreRevision != ordinaryRevision,
                 "wormhole_desired_restore_marker_roundtrip_has_its_own_revision");
    // The action is the first body byte, right after the magic.
    String unknownAction = encoded;
    unknownAction[sizeof(prodigyWormholeDesiredMagic)] = 3;
    suite.expect(!prodigyDecodeWormholeDesiredState(unknownAction, decoded),
                 "wormhole_desired_unknown_action_rejected");
    auto invalid = replacement;
    invalid.retirement = SwitchboardWormholeRetirement(3);
    suite.expect(!prodigyEncodeWormholeDesiredState(invalid, corrupted),
                 "wormhole_desired_unknown_action_not_encoded");

    // An envelope without a retirement action (the retired COUSIN
    // pair-admission form) and a nonzero retired pair-admission count may
    // never decode.
    auto envelope = [&](const SwitchboardWormholeDesiredState& state, String& out, int64_t retiredCountOffset) {
      auto copy = state;
      String body = {};
      BitseryEngine::serialize(body, copy);
      if (retiredCountOffset >= 0) body[uint64_t(retiredCountOffset)] = 1;
      out.clear();
      const bool reserved = out.reserve(sizeof(prodigyWormholeDesiredMagic) + body.size());
      out.append(prodigyWormholeDesiredMagic, sizeof(prodigyWormholeDesiredMagic));
      out.append(body);
      return reserved;
    };
    suite.expect(envelope(ordinary, corrupted, -1) && !prodigyDecodeWormholeDesiredState(corrupted, decoded),
                 "wormhole_desired_retired_pair_admission_envelope_rejected");
    String replacementBody = {};
    auto replacementCopy = replacement;
    BitseryEngine::serialize(replacementBody, replacementCopy);
    const int64_t retiredCountOffset = int64_t(replacementBody.size()) - 16 - 8 - 8 - 1;
    suite.expect(replacementBody[uint64_t(retiredCountOffset)] == 0 &&
                     envelope(replacement, corrupted, retiredCountOffset) &&
                     !prodigyDecodeWormholeDesiredState(corrupted, decoded),
                 "wormhole_desired_nonempty_retired_pair_admission_ports_rejected");
    invalid = replacement;
    invalid.replacementSuccessorDeploymentID = 0;
    suite.expect(!prodigyWormholeDesiredStateValid(invalid), "wormhole_desired_replacement_requires_drain_binding");
    invalid = ordinary;
    invalid.replacementSourceUUID = 1;
    suite.expect(!prodigyWormholeDesiredStateValid(invalid), "wormhole_desired_ordinary_rejects_replacement_fields");
  }

  expectWireRoundTrip(suite, makeTlsResumptionKeyEpoch(9), "tls_resumption_key_epoch_decode_state", "tls_resumption_key_epoch_roundtrip_state", prodigyTlsResumptionKeyEpochsEqual);
  expectWireRoundTrip(suite, makeTlsResumptionSnapshot(), "tls_resumption_snapshot_decode_state", "tls_resumption_snapshot_roundtrip_state", prodigyTlsResumptionSnapshotsEqual);
  expectWireRoundTrip(suite, makeTlsResumptionApplyResult(), "tls_resumption_apply_result_decode_state", "tls_resumption_apply_result_roundtrip_state", equalTlsResumptionApplyResult);
  expectWireRoundTrip(suite, makeTlsIdentityApplyResult(), "tls_identity_apply_result_decode_state", "tls_identity_apply_result_roundtrip_state", equalTlsIdentityApplyResult);
  expectWireRoundTrip(suite, makeRoutableResourceLeaseReport(), "routable_resource_lease_report_decode_state", "routable_resource_lease_report_roundtrip_state", equalRoutableResourceLeaseReport);

  {
    ProdigyResumptionRegistry registry;
    TlsResumptionSnapshot snapshot = makeTlsResumptionSnapshot();
    TlsResumptionApplyResult applyResult = {};

    suite.expect(registry.applySnapshot(snapshot, &applyResult), "tls_resumption_registry_applies_valid_snapshot");
    suite.expect(
        applyResult.success &&
            applyResult.wormholeName.equal(snapshot.wormholeName) &&
            applyResult.generation == snapshot.generation &&
            applyResult.failureReason.empty(),
        "tls_resumption_registry_apply_result_has_no_secret_material");
    suite.expect(registry.snapshotsByWormhole.size() == 1, "tls_resumption_registry_stores_by_wormhole");

    const TlsResumptionSnapshot *found = registry.find(snapshot.wormholeName);
    suite.expect(found != nullptr && found->generation == snapshot.generation, "tls_resumption_registry_lookup_matches_bindings");

    const TlsResumptionKeyEpoch *issueKey = registry.currentIssueKey(snapshot.wormholeName, 111'002);
    suite.expect(issueKey != nullptr && issueKey->generation == snapshot.keyRing[1].generation, "tls_resumption_registry_selects_issue_key");

    bool crossThreadFound = false;
    std::thread lookupThread([&]() {
      const TlsResumptionKeyEpoch *threadIssueKey = registry.currentIssueKey(snapshot.wormholeName, 111'002);
      crossThreadFound = threadIssueKey != nullptr && threadIssueKey->generation == snapshot.keyRing[1].generation;
    });
    lookupThread.join();
    suite.expect(crossThreadFound, "tls_resumption_registry_lookup_is_thread_stable");

    const TlsResumptionKeyEpoch *acceptKey = registry.acceptKeyByID(
        snapshot.wormholeName,
        snapshot.keyRing[0].keyID,
        111'001);
    suite.expect(acceptKey != nullptr && acceptKey->generation == snapshot.keyRing[0].generation, "tls_resumption_registry_selects_accept_key_by_id");

    TlsResumptionSnapshot stale = snapshot;
    stale.generation -= 1;
    TlsResumptionApplyResult staleResult = {};
    suite.expect(registry.applySnapshot(stale, &staleResult) == false, "tls_resumption_registry_rejects_stale_generation");
    suite.expect(
        staleResult.success == false &&
            staleResult.failureReason.equal("stale generation"_ctv),
        "tls_resumption_registry_reports_stale_generation");

    TlsResumptionSnapshot invalid = snapshot;
    invalid.wormholeName.assign("invalid-secret"_ctv);
    invalid.generation += 1;
    for (uint8_t& byte : invalid.keyRing[0].masterSecret)
    {
      byte = 0;
    }
    TlsResumptionApplyResult invalidResult = {};
    suite.expect(registry.applySnapshot(invalid, &invalidResult) == false, "tls_resumption_registry_rejects_empty_secret");
    suite.expect(
        invalidResult.success == false &&
            invalidResult.failureReason.equal("epoch master secret required"_ctv),
        "tls_resumption_registry_reports_empty_secret");

    Vector<String> removedWormholeNames = {};
    removedWormholeNames.push_back(snapshot.wormholeName);
    const uint64_t removalGeneration = snapshot.generation + 2;
    Vector<TlsResumptionApplyResult> removalResults;
    suite.expect(registry.applyDelta({}, removedWormholeNames, removalGeneration, &removalResults), "tls_resumption_registry_applies_removal_delta");
    suite.expect(
        removalResults.size() == 1 &&
            removalResults[0].success &&
            removalResults[0].wormholeName.equal(snapshot.wormholeName) &&
            removalResults[0].generation == removalGeneration,
        "tls_resumption_registry_reports_removal_delta");
    suite.expect(registry.find(snapshot.wormholeName) == nullptr, "tls_resumption_registry_removes_wormhole");
  }

  {
    // A resumption-only acknowledgement is a CredentialApplyAck with no TLS
    // identity results; the Neuron forwards it and the Brain settles by it.
    CredentialApplyAck expected = {};
    expected.resumptionResults = makeTlsResumptionApplyAck().results;
    String encoded;
    suite.expect(ProdigyWire::serializeCredentialApplyAck(encoded, expected), "resumption_only_credential_ack_encode_wire");

    String frame;
    suite.expect(ProdigyWire::constructPackedFrame(frame, ContainerTopic::credentialsRefresh, encoded),
                 "resumption_only_credential_ack_frame_encode_wire");
    Message *message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        ProdigyIngressValidation::validateContainerPayloadForNeuron(message->topic, message->args, message->terminal()),
        "resumption_only_credential_ack_valid_for_neuron");

    CredentialApplyAck decoded;
    suite.expect(
        ProdigyWire::deserializeCredentialApplyAckFramePayload(message->args, uint64_t(message->terminal() - message->args), decoded) &&
            decoded.tlsResults.empty() && decoded.resumptionResults.size() == 1 &&
            equalTlsResumptionApplyResult(expected.resumptionResults[0], decoded.resumptionResults[0]),
        "resumption_only_credential_ack_frame_roundtrip_wire");

    // Any other acknowledgement tag is malformed.
    String retagged = {};
    retagged.assign(encoded);
    std::memcpy(retagged.data(), "PRDACK01", 8);
    String retaggedFrame = {};
    suite.expect(ProdigyWire::constructPackedFrame(retaggedFrame, ContainerTopic::credentialsRefresh, retagged),
                 "retagged_credential_ack_frame_encode_wire");
    message = reinterpret_cast<Message *>(retaggedFrame.data());
    suite.expect(
        ProdigyIngressValidation::validateContainerPayloadForNeuron(message->topic, message->args, message->terminal()) == false,
        "retagged_credential_ack_rejected_by_neuron");
  }

  {
    CredentialApplyAck expected = makeCredentialApplyAck();
    String encoded;
    suite.expect(ProdigyWire::serializeCredentialApplyAck(encoded, expected), "credential_apply_ack_encode_wire");

    CredentialApplyAck decoded;
    suite.expect(ProdigyWire::deserializeCredentialApplyAck(encoded, decoded), "credential_apply_ack_decode_wire");
    suite.expect(equalCredentialApplyAck(expected, decoded), "credential_apply_ack_roundtrip_wire");

    String frame;
    suite.expect(
        ProdigyWire::constructPackedFrame(frame, ContainerTopic::credentialsRefresh, encoded),
        "credential_apply_ack_frame_encode_wire");
    Message *message = reinterpret_cast<Message *>(frame.data());

    suite.expect(
        ProdigyIngressValidation::validateContainerPayloadForNeuron(message->topic, message->args, message->terminal()),
        "credential_apply_ack_valid_for_neuron");
    suite.expect(
        ProdigyIngressValidation::validateContainerPayloadForHub(message->topic, message->args, message->terminal()) == false,
        "credential_apply_ack_not_valid_as_hub_delta");

    CredentialApplyAck decodedFromFrame;
    suite.expect(
        ProdigyWire::deserializeCredentialApplyAckFramePayload(message->args, uint64_t(message->terminal() - message->args), decodedFromFrame),
        "credential_apply_ack_frame_decode_wire");
    suite.expect(equalCredentialApplyAck(expected, decodedFromFrame), "credential_apply_ack_frame_roundtrip_wire");
  }

  {
    // Retired multi-cluster positional slots keep their byte layout. Writers
    // emit them empty or zero; a reader rejects any other value.
    ContainerParameters params = makeContainerParameters();
    String bytes = {};
    ContainerParameters decoded = {};
    suite.expect(ProdigyWire::serializeContainerParameters(bytes, params) &&
                     ProdigyWire::deserializeContainerParameters(bytes, decoded),
                 "container_params_without_retired_global_tail_roundtrip");
    String tailed = bytes;
    tailed.append("PRDTRU01"_ctv);
    tailed.append(char(1));
    suite.expect(!ProdigyWire::deserializeContainerParameters(tailed, decoded),
                 "container_params_reject_retired_global_single_writer_tail");
    tailed = bytes;
    tailed.append(char(0));
    suite.expect(!ProdigyWire::deserializeContainerParameters(tailed, decoded),
                 "container_params_reject_any_trailing_bytes");

    // No system-container kind is valid. The ContainerPlan slot keeps its byte
    // layout: writers emit kind none and empty slots; readers reject content.
    RetiredSystemContainerPlanProbe system = {};
    String systemBytes = {};
    BitseryEngine::serialize(systemBytes, system);
    RetiredSystemContainerPlanProbe systemDecoded = {};
    // kind(1) digest(1) bytes(8) policy version(4) IPv4(4) IPv6(16) port(2)
    // protocol(1) flags(2), nine empty strings, three UUIDs, three generations.
    constexpr uint64_t retiredSystemPlanBytes = 1 + 1 + 8 + 4 + 4 + 16 + 2 + 1 + 2 + 9 + 3 * 16 + 3 * 8;
    suite.expect(systemBytes.size() == retiredSystemPlanBytes && systemBytes[0] == 0 &&
                     BitseryEngine::deserializeSafe(systemBytes, systemDecoded),
                 "system_container_plan_writes_retired_slot_empty");
    String liveSystem = systemBytes;
    liveSystem[liveSystem.size() - 1] = 1;
    suite.expect(!BitseryEngine::deserializeSafe(liveSystem, systemDecoded),
                 "system_container_plan_rejects_live_retired_gateway_slot");
    bool everyKindRejected = true;
    for (SystemContainerKind kind : {SystemContainerKind::reserved1, SystemContainerKind::reserved2})
    {
      liveSystem = systemBytes;
      liveSystem[0] = char(kind);
      everyKindRejected = everyKindRejected && !BitseryEngine::deserializeSafe(liveSystem, systemDecoded);
    }
    suite.expect(everyKindRejected, "system_container_plan_rejects_retired_tunnel_provider_and_gateway_kinds");
    liveSystem = systemBytes;
    liveSystem[1 + 1 + 8 + 4] = 1; // IPv4 egress peer
    suite.expect(!BitseryEngine::deserializeSafe(liveSystem, systemDecoded),
                 "system_container_plan_rejects_retired_egress_peer");
    liveSystem = systemBytes;
    liveSystem[1 + 1 + 8] = 1;                          // policy version
    liveSystem[1 + 1 + 8 + 4 + 4 + 16 + 2] = 17;        // protocol
    suite.expect(BitseryEngine::deserializeSafe(liveSystem, systemDecoded),
                 "system_container_plan_ignores_default_policy_version_and_protocol");

    // The tunnel-provider connectivity kind and its payload are retired.
    MothershipConnectivity connectivity = {};
    String connectivityBytes = {};
    BitseryEngine::serialize(connectivityBytes, connectivity);
    MothershipConnectivity connectivityDecoded = {};
    prodigyRetiredTunnelProviderConnectivityDecoded = false;
    suite.expect(connectivityBytes.size() > 1 && connectivityBytes[0] == 0 &&
                     BitseryEngine::deserializeSafe(connectivityBytes, connectivityDecoded) &&
                     connectivityDecoded.kind == MothershipConnectivityKind::ssh &&
                     prodigyRetiredTunnelProviderConnectivityDecoded == false,
                 "mothership_connectivity_ssh_roundtrips_with_empty_retired_payload");
    String liveConnectivity = connectivityBytes;
    liveConnectivity[0] = char(MothershipConnectivityKind::reserved1);
    suite.expect(!BitseryEngine::deserializeSafe(liveConnectivity, connectivityDecoded) &&
                     prodigyRetiredTunnelProviderConnectivityDecoded,
                 "mothership_connectivity_rejects_retired_tunnel_provider_kind");
    prodigyRetiredTunnelProviderConnectivityDecoded = false;
    liveConnectivity = connectivityBytes;
    liveConnectivity[liveConnectivity.size() - 1] = 1; // last client-auth text: one byte
    liveConnectivity.append('k');
    suite.expect(!BitseryEngine::deserializeSafe(liveConnectivity, connectivityDecoded),
                 "mothership_connectivity_rejects_retired_tunnel_provider_payload");

    MothershipConnectivityStatusReport connectivityReport = {};
    connectivityReport.kind.assign("ssh"_ctv);
    String connectivityReportBytes = {};
    BitseryEngine::serialize(connectivityReportBytes, connectivityReport);
    MothershipConnectivityStatusReport connectivityReportDecoded = {};
    // kind text (1 + 3), then the retired tunnel-provider phase byte.
    String livePhase = connectivityReportBytes;
    livePhase[4] = 3;
    suite.expect(connectivityReportBytes.size() > 4 && connectivityReportBytes[4] == 0 &&
                     BitseryEngine::deserializeSafe(connectivityReportBytes, connectivityReportDecoded) &&
                     !BitseryEngine::deserializeSafe(livePhase, connectivityReportDecoded),
                 "mothership_connectivity_report_rejects_retired_tunnel_provider_phase");

    SwitchboardOverlayMachineRoute route = {};
    route.machineFragment = 0x123456;
    String routeBytes = {};
    BitseryEngine::serialize(routeBytes, route);
    SwitchboardOverlayMachineRoute routeDecoded = {};
    String liveRoute = routeBytes;
    if (liveRoute.size()) liveRoute[liveRoute.size() - 1] = 1;
    suite.expect(routeBytes.size() && routeBytes[routeBytes.size() - 1] == 0 &&
                     BitseryEngine::deserializeSafe(routeBytes, routeDecoded) &&
                     !BitseryEngine::deserializeSafe(liveRoute, routeDecoded),
                 "overlay_machine_route_rejects_retired_redirect_fragment");

    BrainReconcileStateRequest reconcile = {};
    reconcile.deploymentIDs.push_back((uint64_t(42) << 48) | 7);
    String reconcileBytes = {};
    BitseryEngine::serialize(reconcileBytes, reconcile);
    BrainReconcileStateRequest reconcileDecoded = {};
    String liveReconcile = reconcileBytes;
    if (liveReconcile.size()) liveReconcile[liveReconcile.size() - 1] = 1;
    suite.expect(reconcileBytes.size() && reconcileBytes[reconcileBytes.size() - 1] == 0 &&
                     BitseryEngine::deserializeSafe(reconcileBytes, reconcileDecoded) &&
                     !BitseryEngine::deserializeSafe(liveReconcile, reconcileDecoded),
                 "reconcile_state_request_rejects_retired_gateway_artifacts");
    // deploymentIDs (count 1 + 8), then the retired system artifact: digest
    // text length and eight artifact byte-count bytes.
    String liveSystemArtifact = reconcileBytes;
    if (liveSystemArtifact.size() > 10) liveSystemArtifact[10 + 1] = 1;
    suite.expect(reconcileBytes.size() == 1 + 8 + 1 + 8 + 1 &&
                     !BitseryEngine::deserializeSafe(liveSystemArtifact, reconcileDecoded),
                 "reconcile_state_request_rejects_retired_system_artifact");

    // Version 8 drops the retired single-writer mesh receipt container. Version
    // 7 still writes it as one zero count byte and rejects a receipt.
    DeploymentIdentityReport identity = {};
    identity.version = ProdigyDeploymentIdentityReportCurrentVersion;
    identity.found = true;
    identity.deploymentID = (uint64_t(42) << 48) | 7;
    String v8Bytes = {}, v7Bytes = {};
    BitseryEngine::serialize(v8Bytes, identity);
    auto v7Identity = identity;
    v7Identity.version = 7;
    BitseryEngine::serialize(v7Bytes, v7Identity);
    DeploymentIdentityReport identityDecoded = {};
    suite.expect(ProdigyDeploymentIdentityReportCurrentVersion == 8 && v7Bytes.size() == v8Bytes.size() + 1 &&
                     v7Bytes[v7Bytes.size() - 1] == 0 &&
                     BitseryEngine::deserializeSafe(v8Bytes, identityDecoded) && identityDecoded.version == 8 &&
                     BitseryEngine::deserializeSafe(v7Bytes, identityDecoded) && identityDecoded.version == 7,
                 "deployment_identity_v8_omits_retired_receipts_and_v7_still_decodes");
    String liveV7 = v7Bytes;
    liveV7[liveV7.size() - 1] = 1;
    suite.expect(!BitseryEngine::deserializeSafe(liveV7, identityDecoded),
                 "deployment_identity_v7_rejects_retired_truth_mesh_receipts");
    suite.expect(!prodigyDeploymentIdentityReportVersionSupported(9),
                 "deployment_identity_rejects_unknown_future_version");

    // A failed-deployment record carrying the retired qualification
    // cancellation prefix fails closed instead of degrading to plain text.
    FailedDeploymentRecord retiredCancellation = {};
    retiredCancellation.reason.append("PRODIGY_OPERATOR_CANCEL_QUALIFICATION_V1"_ctv);
    retiredCancellation.reason.append(char(0));
    retiredCancellation.reason.append("payload"_ctv);
    retiredCancellation.applicationID = 42;
    retiredCancellation.deploymentID = (uint64_t(42) << 48) | 7;
    String cancellationBytes = {};
    BitseryEngine::serialize(cancellationBytes, retiredCancellation);
    FailedDeploymentRecord cancellationDecoded = {};
    suite.expect(!BitseryEngine::deserializeSafe(cancellationBytes, cancellationDecoded),
                 "failed_deployment_record_rejects_retired_qualification_cancellation");
  }

  {
    ContainerParameters expected = makeContainerParameters();
    String encoded;
    suite.expect(ProdigyWire::serializeContainerParameters(encoded, expected), "container_params_encode_wire");

    ContainerParameters decoded;
    suite.expect(ProdigyWire::deserializeContainerParameters(encoded, decoded), "container_params_decode_wire");
    suite.expect(equalContainerParameters(expected, decoded), "container_params_roundtrip_wire");
  }

  {
    ContainerPlan plan = {};
    ContainerParameters expected = makeContainerParameters();
    suite.expect(plan.statefulStoreSeedAuthority.protocolVersion == 0 &&
                 expected.statefulStoreSeedAuthority.protocolVersion == 0,
                 "container_seed_authority_defaults_absent");
    String encoded;
    BitseryEngine::serialize(encoded, expected);
    ContainerParameters decoded = {};
    suite.expect(BitseryEngine::deserializeSafe(encoded, decoded) &&
                 decoded.statefulStoreSeedAuthority.protocolVersion == 0,
                 "container_params_absent_authority_roundtrip");

    String authorityTail;
    BitseryEngine::serialize(authorityTail, expected.statefulStoreSeedAuthority);
    suite.expect(encoded.size() >= authorityTail.size(), "container_params_authority_tail_size");
    if (encoded.size() >= authorityTail.size())
    {
      encoded.resize(encoded.size() - authorityTail.size());
      decoded.statefulStoreSeedAuthority.protocolVersion = ProdigyStatefulStoreSeedAuthority::version;
      suite.expect(BitseryEngine::deserializeSafe(encoded, decoded) &&
                   decoded.statefulStoreSeedAuthority.protocolVersion == 0,
                   "container_params_legacy_tail_authority_absent");
    }

    auto& authority = expected.statefulStoreSeedAuthority;
    authority.protocolVersion = ProdigyStatefulStoreSeedAuthority::localSourceCutVersion;
    authority.authorityGeneration = 1;
    authority.operationUUID = 2;
    authority.applicationID = 5;
    authority.storeKind = DeploymentIdentityStoreKind::graph;
    authority.shardGroup = 0;
    authority.nShardGroups = 1;
    authority.targetClusterUUID = 3;
    authority.targetDeploymentID = 4;
    authority.targetContainerUUID = 5;
    authority.sourceClusterUUID = 3;
    authority.sourceDeploymentID = 7;
    authority.sourceContainerUUID = 8;
    authority.seedGeneration = 9;
    authority.fixtureSHA256.assign("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    authority.sourceContentWatermarkSHA256 = authority.fixtureSHA256;
    authority.sourceCatchupWatermarkSHA256 = authority.fixtureSHA256;
    authority.sourceBaselineOperationUUID = authority.operationUUID;
    authority.sourceRequestUUID = 30; authority.sourceMemberRequestUUID = 31;
    authority.cutUUID = 32; authority.cutGeneration = 33;
    authority.sourceCutScope = ProdigyStatefulStoreSourceCutScope::fullShardGroup;
    authority.retainUntilMilliseconds = 22;
    BitseryEngine::serialize(encoded, expected);
    suite.expect(prodigyStatefulStoreSeedAuthorityValid(authority) &&
                 BitseryEngine::deserializeSafe(encoded, decoded) &&
                 prodigyStatefulStoreSeedAuthorityValid(decoded.statefulStoreSeedAuthority) &&
                 decoded.statefulStoreSeedAuthority.targetContainerUUID == authority.targetContainerUUID &&
                 decoded.statefulStoreSeedAuthority.sourceContainerUUID == authority.sourceContainerUUID &&
                 decoded.statefulStoreSeedAuthority.sourceContentWatermarkSHA256 == authority.sourceContentWatermarkSHA256,
                 "container_params_populated_authority_roundtrip");

    {
      // Only a local seed remains. The v3/v4 cross-cluster versions, a remote
      // source cluster and a non-zero seed route fail closed.
      auto legacy = authority; legacy.protocolVersion = ProdigyStatefulStoreSeedAuthority::version;
      legacy.expectedCatchupWatermarkSHA256 = authority.fixtureSHA256;
      auto sourceCut = authority; sourceCut.protocolVersion = ProdigyStatefulStoreSeedAuthority::sourceCutVersion;
      auto remoteSource = authority; remoteSource.sourceClusterUUID = 6;
      auto routed = authority; routed.seedRouteUUID = 26;
      suite.expect(!prodigyStatefulStoreSeedAuthorityValid(legacy) && !prodigyStatefulStoreSeedAuthorityValid(sourceCut) &&
                   !prodigyStatefulStoreSeedAuthorityValid(remoteSource) && !prodigyStatefulStoreSeedAuthorityValid(routed),
                   "seed_authority_rejects_retired_cross_cluster_forms");
    }

    auto candidateAuthority = authority;
    candidateAuthority.protocolVersion = ProdigyStatefulStoreSeedAuthority::donorPoolVersion;
    candidateAuthority.sourceDeploymentID = 24;
    candidateAuthority.sourceContainerUUID = 25;
    candidateAuthority.manifestSHA256 = authority.fixtureSHA256;
    ProdigyStatefulStoreSeedCandidateAuthorization local = {};
    local.sourceClusterUUID = 3; local.sourceDeploymentID = 24; local.sourceContainerUUID = 25;
    local.pairingID = 29; local.sourceRequestUUID = 30; local.sourceMemberRequestUUID = 31;
    local.cutUUID = 32; local.cutGeneration = 33;
    candidateAuthority.candidateAuthorizations.push_back(local);
    suite.expect(prodigyStatefulStoreSeedAuthorityValid(candidateAuthority),
                 "local_candidate_carries_pairing_without_lease");
    {
      // A donor pool names feeders only: any number of donors is valid with no
      // range assignment, and the pool round-trips exactly at v8.
      auto pool = candidateAuthority;
      auto second = local; second.sourceContainerUUID = 35; second.pairingID = 36;
      auto third = local; third.sourceContainerUUID = 37; third.pairingID = 38;
      pool.candidateAuthorizations.push_back(second); pool.candidateAuthorizations.push_back(third);
      String poolEncoded; ProdigyStatefulStoreSeedAuthority poolDecoded;
      suite.expect(prodigyStatefulStoreSeedAuthorityValid(pool) && BitseryEngine::serialize(poolEncoded, pool) &&
                   BitseryEngine::deserializeSafe(poolEncoded, poolDecoded) &&
                   poolDecoded.candidateAuthorizations == pool.candidateAuthorizations &&
                   prodigyStatefulStoreSeedAuthorityValid(poolDecoded),
                   "donor_pool_roundtrips_without_range_assignment");
      auto duplicate = pool; duplicate.candidateAuthorizations[2].pairingID = duplicate.candidateAuthorizations[1].pairingID;
      suite.expect(!prodigyStatefulStoreSeedAuthorityValid(duplicate), "donor_pool_rejects_duplicate_pairing");

      // A retained v7 record still decodes; its range words are consumed and
      // discarded, and the decoded authority is never valid.
      auto legacy = pool; legacy.protocolVersion = ProdigyStatefulStoreSeedAuthority::candidateAuthorizationVersion;
      String legacyEncoded; ProdigyStatefulStoreSeedAuthority legacyDecoded;
      suite.expect(BitseryEngine::serialize(legacyEncoded, legacy) && legacyEncoded.size() == poolEncoded.size() + 3 * 8 &&
                   BitseryEngine::deserializeSafe(legacyEncoded, legacyDecoded) &&
                   legacyDecoded.candidateAuthorizations == pool.candidateAuthorizations &&
                   legacyDecoded.protocolVersion == ProdigyStatefulStoreSeedAuthority::candidateAuthorizationVersion &&
                   !prodigyStatefulStoreSeedAuthorityValid(legacyDecoded),
                   "legacy_range_block_authority_decodes_but_is_invalid");

      // The retired cross-cluster donor carried a session lease, a seed route
      // and gateway machines from another cluster. Any of them fails closed.
      auto leased = pool; leased.candidateAuthorizations[1].leaseGeneration = 4;
      auto routedDonor = pool; routedDonor.candidateAuthorizations[1].seedRouteUUID = 26;
      auto targetGateway = pool; targetGateway.candidateAuthorizations[1].targetGatewayMachineUUID = 27;
      auto sourceGateway = pool; sourceGateway.candidateAuthorizations[1].sourceGatewayMachineUUID = 28;
      auto remoteDonor = pool; remoteDonor.candidateAuthorizations[1].sourceClusterUUID = 23;
      auto remotePrimary = pool; remotePrimary.sourceClusterUUID = 23;
      for (auto& candidate : remotePrimary.candidateAuthorizations) candidate.sourceClusterUUID = 23;
      suite.expect(!prodigyStatefulStoreSeedAuthorityValid(leased) && !prodigyStatefulStoreSeedAuthorityValid(routedDonor) &&
                   !prodigyStatefulStoreSeedAuthorityValid(targetGateway) && !prodigyStatefulStoreSeedAuthorityValid(sourceGateway) &&
                   !prodigyStatefulStoreSeedAuthorityValid(remoteDonor) && !prodigyStatefulStoreSeedAuthorityValid(remotePrimary),
                   "donor_pool_rejects_retired_cross_cluster_donor_slots");
    }
  }

  {
    ContainerParameters expected = makeContainerParameters();
    expected.wormholes.push_back(makeContainerParametersWormhole());

    String encoded;
    suite.expect(ProdigyWire::serializeFullContainerParameters(encoded, expected), "container_params_full_payload_encode");
    int fd = Memfd::create("test.container.params"_ctv);
    suite.expect(fd >= 0 && Memfd::writeAll(fd, encoded), "container_params_full_payload_memfd_write");

    char fdText[32] = {};
    snprintf(fdText, sizeof(fdText), "%d", fd);
    setenv("PRODIGY_PARAMS_FD", fdText, 1);

    char arg0[] = "prodigy_wire_unit";
    char *argv[] = {arg0, nullptr};
    ContainerParameters decoded;
    suite.expect(
        ProdigyWire::readContainerParametersFromProcessArgs(1, argv, decoded),
        "container_params_process_args_decode_full_wormhole_payload");
    suite.expect(equalContainerParameters(expected, decoded), "container_params_process_args_full_wormhole_roundtrip");

    unsetenv("PRODIGY_PARAMS_FD");
    if (fd >= 0)
    {
      close(fd);
    }
  }

  {
    StatefulMeshRoles roles = makeStatefulMeshRoles();
    suite.expect(roles.classify(roles.client) == StatefulMeshRole::client, "stateful_mesh_roles_classify_client");
    suite.expect(roles.classify(roles.sibling) == StatefulMeshRole::sibling, "stateful_mesh_roles_classify_sibling");
    suite.expect(roles.classify(roles.cousin) == StatefulMeshRole::cousin, "stateful_mesh_roles_classify_cousin");
    suite.expect(roles.classify(roles.seeding) == StatefulMeshRole::seeding, "stateful_mesh_roles_classify_seeding");
    suite.expect(roles.classify(roles.sharding) == StatefulMeshRole::sharding, "stateful_mesh_roles_classify_sharding");

    // A sharding member subscribes to every prior group's sharding and
    // cousin services; its own-group roles must still classify them.
    StatefulDeploymentPlan plan = {};
    prodigyDeriveStatefulServicePrefixes(plan, 501);
    const StatefulMeshRoles prior = StatefulMeshRoles::forShardGroup(plan, 501, 0);
    suite.expect(roles.classify(prior.sharding) == StatefulMeshRole::sharding &&
                     roles.classify(prior.cousin) == StatefulMeshRole::cousin &&
                     roles.classify(plan.shardingPrefix) == StatefulMeshRole::sharding,
                 "stateful_mesh_roles_classify_another_groups_role");
    StatefulDeploymentPlan otherApplication = {};
    prodigyDeriveStatefulServicePrefixes(otherApplication, 502);
    suite.expect(roles.classify(StatefulMeshRoles::forShardGroup(otherApplication, 502, 0).sharding) == StatefulMeshRole::none &&
                     roles.classify(0) == StatefulMeshRole::none,
                 "stateful_mesh_roles_classify_rejects_another_applications_role");
  }

  {
    CredentialBundle expected = makeContainerParameters().credentialBundle;
    String encoded;
    suite.expect(ProdigyWire::serializeCredentialBundle(encoded, expected), "credential_bundle_encode_wire");

    CredentialBundle decoded;
    suite.expect(ProdigyWire::deserializeCredentialBundle(encoded, decoded), "credential_bundle_decode_wire");
    suite.expect(equalCredentialBundle(expected, decoded), "credential_bundle_roundtrip_wire");

    CredentialBundle invalidRole = expected;
    invalidRole.tlsResumptionSnapshots[0].keyRing[0].role = TlsResumptionKeyRole(99);
    suite.expect(
        ProdigyWire::serializeCredentialBundle(encoded, invalidRole) == false,
        "credential_bundle_rejects_invalid_tls_resumption_key_role");
  }

  {
    CredentialDelta expected = makeCredentialDelta();
    String encoded;
    suite.expect(ProdigyWire::serializeCredentialDelta(encoded, expected), "credential_delta_encode_wire");

    CredentialDelta decoded;
    suite.expect(ProdigyWire::deserializeCredentialDelta(encoded, decoded), "credential_delta_decode_wire");
    suite.expect(equalCredentialDelta(expected, decoded), "credential_delta_roundtrip_wire");
  }

  {
    ProdigyWire::ResourceDelta request = {};
    request.deltaID = 0x1122334455667788ULL;
    request.cpuMode = ProdigyWire::ResourceDeltaCPUMode::shared;
    request.nLogicalCores = 2;
    request.cpuMillis = 1500;
    request.memoryMB = 4096;
    request.storageMB = 8192;
    request.graceSeconds = 30;
    String encoded;
    ProdigyWire::ResourceDelta decoded = {};
    suite.expect(ProdigyWire::serializeResourceDelta(encoded, request) && encoded.size() == 37 &&
                     ProdigyWire::deserializeResourceDelta(encoded.data(), encoded.size(), decoded) && decoded == request,
                 "resource_delta_v2_request_roundtrip_wire");

    ProdigyWire::ResourceDelta deferred = request;
    deferred.phase = ProdigyWire::ResourceDeltaPhase::deferred;
    deferred.reason.assign("member not quiescent"_ctv);
    suite.expect(ProdigyWire::serializeResourceDelta(encoded, deferred) &&
                     ProdigyWire::deserializeResourceDelta(encoded.data(), encoded.size(), decoded) && decoded == deferred,
                 "resource_delta_v2_deferred_reason_roundtrip_wire");

    ProdigyWire::ResourceDelta invalid = request;
    invalid.reason.assign("x"_ctv);
    suite.expect(!ProdigyWire::serializeResourceDelta(encoded, invalid), "resource_delta_v2_reason_only_on_rejected_or_deferred");
    invalid = deferred;
    invalid.reason.clear();
    for (uint32_t index = 0; index <= ProdigyWire::ResourceDelta::maxReasonBytes; ++index) invalid.reason.append("r"_ctv);
    suite.expect(!ProdigyWire::serializeResourceDelta(encoded, invalid), "resource_delta_v2_reason_bounded");
    invalid = request;
    invalid.deltaID = 0;
    suite.expect(!ProdigyWire::serializeResourceDelta(encoded, invalid), "resource_delta_v2_requires_delta_id");

    // A dedicated grant states its CPU range; a shared one carries none.
    ProdigyWire::ResourceDelta dedicated = request;
    dedicated.cpuMode = ProdigyWire::ResourceDeltaCPUMode::dedicated;
    dedicated.nLogicalCores = 4;
    dedicated.cpuMillis = 4000;
    dedicated.lowCPU = 12;
    dedicated.highCPU = 15;
    suite.expect(ProdigyWire::serializeResourceDelta(encoded, dedicated) &&
                     ProdigyWire::deserializeResourceDelta(encoded.data(), encoded.size(), decoded) && decoded == dedicated &&
                     decoded.lowCPU == 12 && decoded.highCPU == 15,
                 "resource_delta_v2_dedicated_cpu_range_roundtrip_wire");
    invalid = dedicated;
    invalid.lowCPU = 16;
    suite.expect(!ProdigyWire::serializeResourceDelta(encoded, invalid), "resource_delta_v2_refuses_inverted_cpu_range");
    invalid = request;
    invalid.highCPU = 3;
    suite.expect(!ProdigyWire::serializeResourceDelta(encoded, invalid), "resource_delta_v2_shared_carries_no_cpu_range");

    // A rejection names why in machine-readable form; only rejected and
    // deferred carry a code.
    ProdigyWire::ResourceDelta relaunch = request;
    relaunch.phase = ProdigyWire::ResourceDeltaPhase::rejected;
    relaunch.reasonCode = ProdigyWire::ResourceDeltaReasonCode::relaunchRequired;
    relaunch.reason.assign("caches sized at start"_ctv);
    suite.expect(ProdigyWire::serializeResourceDelta(encoded, relaunch) &&
                     ProdigyWire::deserializeResourceDelta(encoded.data(), encoded.size(), decoded) && decoded == relaunch &&
                     decoded.reasonCode == ProdigyWire::ResourceDeltaReasonCode::relaunchRequired,
                 "resource_delta_v2_rejection_reason_code_roundtrip_wire");
    invalid = request;
    invalid.reasonCode = ProdigyWire::ResourceDeltaReasonCode::belowAllocated;
    suite.expect(!ProdigyWire::serializeResourceDelta(encoded, invalid), "resource_delta_v2_reason_code_only_on_rejected_or_deferred");
    (void)ProdigyWire::serializeResourceDelta(encoded, relaunch);
    // The reason code sits right before the u16 reason length.
    encoded.data()[encoded.size() - relaunch.reason.size() - 3] = 3;
    suite.expect(!ProdigyWire::deserializeResourceDelta(encoded.data(), encoded.size(), decoded),
                 "resource_delta_v2_refuses_unknown_reason_code");

    // The retired v1 payload and a truncated or padded v2 payload are refused.
    // v1 was cores(u16) memoryMB(u32) storageMB(u32) isDownscale(u8) graceSeconds(u32).
    String legacy;
    {
      ProdigyWire::Writer writer(legacy);
      writer.u16(4);
      writer.u32(1024);
      writer.u32(2048);
      writer.boolean(false);
      writer.u32(30);
    }
    suite.expect(!ProdigyWire::deserializeResourceDelta(legacy.data(), legacy.size(), decoded),
                 "resource_delta_v2_refuses_v1_payload");
    (void)ProdigyWire::serializeResourceDelta(encoded, request);
    suite.expect(!ProdigyWire::deserializeResourceDelta(encoded.data(), encoded.size() - 1, decoded), "resource_delta_v2_refuses_truncated");
    encoded.append("\0"_ctv);
    suite.expect(!ProdigyWire::deserializeResourceDelta(encoded.data(), encoded.size(), decoded), "resource_delta_v2_refuses_trailing");
  }

  {
    ProdigyWire::ResizeAdoptionDeclaration declared = {};
    declared.acknowledgesResize = true;
    declared.adoptionTimeoutSeconds = 45;
    String encoded;
    ProdigyWire::ResizeAdoptionDeclaration decoded = {};
    suite.expect(ProdigyWire::serializeResizeAdoptionDeclaration(encoded, declared) && encoded.size() == 4 &&
                     ProdigyWire::deserializeResizeAdoptionDeclaration(encoded.data(), encoded.size(), decoded) &&
                     decoded.acknowledgesResize && decoded.adoptionTimeoutSeconds == 45,
                 "resize_adoption_declaration_roundtrip_wire");
    decoded.acknowledgesResize = true;
    suite.expect(!ProdigyWire::deserializeResizeAdoptionDeclaration(nullptr, 0, decoded) && !decoded.acknowledgesResize,
                 "resize_adoption_empty_ready_frame_is_refused");
    uint8_t emptyArgs[1] = {};
    suite.expect(!ProdigyIngressValidation::validateContainerPayloadForNeuron(uint16_t(ContainerTopic::healthy), emptyArgs, emptyArgs),
                 "resize_adoption_ingress_refuses_an_empty_ready_frame");
    ProdigyWire::ResizeAdoptionDeclaration silent = {};
    silent.adoptionTimeoutSeconds = 0;
    suite.expect(ProdigyWire::serializeResizeAdoptionDeclaration(encoded, silent) && encoded.size() == 4 &&
                     ProdigyWire::deserializeResizeAdoptionDeclaration(encoded.data(), encoded.size(), decoded) &&
                     !decoded.acknowledgesResize &&
                     decoded.adoptionTimeoutSeconds == ProdigyWire::ResizeAdoptionDeclaration::defaultTimeoutSeconds &&
                     ProdigyIngressValidation::validateContainerPayloadForNeuron(uint16_t(ContainerTopic::healthy), encoded.data(),
                                                                                 encoded.data() + encoded.size()),
                 "resize_adoption_declaration_without_acknowledgement_ignores_its_timeout");
    declared.adoptionTimeoutSeconds = 601;
    suite.expect(!ProdigyWire::serializeResizeAdoptionDeclaration(encoded, declared), "resize_adoption_timeout_capped_at_600");
    String overlong = {};
    {
      ProdigyWire::Writer writer(overlong);
      writer.u8(1);
      writer.boolean(true);
      writer.u16(601);
    }
    suite.expect(!ProdigyWire::deserializeResizeAdoptionDeclaration(overlong.data(), overlong.size(), decoded),
                 "resize_adoption_declared_timeout_over_600_is_refused");
  }

  {
    CredentialDelta expected = makeCredentialDelta();
    String encoded;
    suite.expect(ProdigyWire::serializeCredentialDelta(encoded, expected), "credential_delta_frame_encode_wire_payload");

    String frame;
    suite.expect(
        ProdigyWire::constructPackedFrame(frame, ContainerTopic::credentialsRefresh, encoded),
        "credential_delta_frame_encode_wire");
    Message *message = reinterpret_cast<Message *>(frame.data());

    CredentialDelta decoded;
    suite.expect(
        ProdigyWire::deserializeCredentialDeltaFramePayload(message->args, uint64_t(message->terminal() - message->args), decoded),
        "credential_delta_frame_decode_wire");
    suite.expect(equalCredentialDelta(expected, decoded), "credential_delta_frame_roundtrip_wire");
  }

  {
    TaskExecutionRecord once = {};
    once.executionID = 0x1002000000000003ULL;
    once.applicationID = 0x1002;
    once.versionID = 3;
    once.policy = TaskExecutionPolicy::runOnce;
    once.state = TaskExecutionState::running;
    once.currentAttemptNumber = 1;
    TaskAttemptRecord failed = {};
    failed.attemptNumber = 1;
    failed.state = TaskExecutionState::failed;
    failed.termination.kind = TaskTerminationKind::exited;
    failed.termination.exitCode = 42;
    suite.expect(taskExecutionCommitAttempt(once, failed, 1000), "task_run_once_failure_commits");
    suite.expect(
        once.state == TaskExecutionState::failed &&
            once.attemptsFailed == 1 &&
            once.completedAtMs == 1000 &&
            once.expiresAtMs == 1000 + prodigyTaskExecutionRecordRetentionMs &&
            once.expired(once.expiresAtMs) &&
            once.hasFinalAttempt,
        "task_run_once_failure_is_terminal_and_retained_24h");

    TaskExecutionRecord retry = {};
    retry.policy = TaskExecutionPolicy::untilSucceeded;
    retry.state = TaskExecutionState::running;
    retry.currentAttemptNumber = 1;
    suite.expect(taskExecutionCommitAttempt(retry, failed, 2000), "task_until_success_failure_commits");
    suite.expect(
        retry.state == TaskExecutionState::retrying &&
            retry.attemptsFailed == 1 &&
            retry.terminal() == false &&
            retry.hasLatestNonSuccessAttempt &&
            retry.hasFinalAttempt == false,
        "task_until_success_failure_retries_without_final_record");
    suite.expect(taskExecutionTransition(retry, TaskExecutionState::assigned, 2100), "task_until_success_retry_reassigns");
    suite.expect(taskExecutionTransition(retry, TaskExecutionState::running, 2100), "task_until_success_retry_runs");
    TaskAttemptRecord succeeded = failed;
    succeeded.attemptNumber = 2;
    succeeded.state = TaskExecutionState::succeeded;
    succeeded.termination.exitCode = 0;
    suite.expect(taskExecutionCommitAttempt(retry, succeeded, 3000), "task_until_success_success_commits");
    suite.expect(
        retry.state == TaskExecutionState::succeeded &&
            retry.attemptsSucceeded == 1 &&
            retry.attemptsFailed == 1 &&
            retry.currentAttemptNumber == 2 &&
            retry.hasFinalAttempt,
        "task_until_success_success_finishes_logical_execution");

    TaskExecutionRecord exhausted = {};
    exhausted.policy = TaskExecutionPolicy::untilSucceeded;
    exhausted.state = TaskExecutionState::running;
    exhausted.currentAttemptNumber = prodigyTaskUntilSucceededMaximumAttempts - 1u;
    TaskAttemptRecord finalFailure = failed;
    finalFailure.attemptNumber = prodigyTaskUntilSucceededMaximumAttempts;
    suite.expect(taskExecutionCommitAttempt(exhausted, finalFailure, 3500),
                 "task_until_success_final_allowed_failure_commits");
    suite.expect(exhausted.state == TaskExecutionState::failed &&
                    exhausted.attemptsFailed == 1 &&
                    exhausted.hasFinalAttempt &&
                    exhausted.completedAtMs == 3500 &&
                    exhausted.expiresAtMs == 3500 + prodigyTaskExecutionRecordRetentionMs,
                 "task_until_success_exhaustion_is_terminal_and_retained");
    TaskExecutionRecord exhaustedTerminal = exhausted;
    TaskAttemptRecord forbiddenRetry = finalFailure;
    forbiddenRetry.attemptNumber += 1;
    suite.expect(taskExecutionCommitAttempt(exhausted, forbiddenRetry, 3600) == false && exhausted == exhaustedTerminal,
                 "task_until_success_terminal_execution_rejects_fixture_mutating_retry");

    String encoded;
    BitseryEngine::serialize(encoded, retry);
    TaskExecutionRecord decoded = {};
    suite.expect(BitseryEngine::deserializeSafe(encoded, decoded) && decoded == retry, "task_execution_record_roundtrip_wire");

    TaskAttemptJournalRecord journal = {};
    journal.deploymentID = once.executionID;
    journal.attemptNumber = 7;
    journal.containerUUID = uint128_t(0x5555);
    journal.state = TaskAttemptJournalState::terminal;
    journal.updatedAtMs = 4000;
    journal.hasTermination = true;
    journal.termination = succeeded.termination;
    encoded.clear();
    BitseryEngine::serialize(encoded, journal);
    TaskAttemptJournalRecord decodedJournal = {};
    suite.expect(BitseryEngine::deserializeSafe(encoded, decodedJournal) && decodedJournal == journal && journal.terminalOutbox(), "task_attempt_journal_roundtrip_wire");

    String frame;
    Message::construct(frame, MothershipTopic::pullTaskReport, uint64_t(once.executionID));
    Message *message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()),
        "task_report_request_valid_for_mothership");

    TaskTermination termination = {};
    termination.kind = TaskTerminationKind::exited;
    termination.result.assign("done"_ctv);
    String serializedTermination;
    BitseryEngine::serialize(serializedTermination, termination);
    frame.clear();
    Message::construct(frame, NeuronTopic::taskAttemptTerminal, once.executionID, uint32_t(7), uint128_t(0x5555), serializedTermination);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()),
        "task_attempt_terminal_valid_for_brain");
    frame.clear();
    Message::construct(frame, NeuronTopic::taskAttemptTerminalAck, once.executionID, uint32_t(7));
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal()),
        "task_attempt_terminal_ack_valid_for_neuron");

    frame.clear();
    Message::construct(frame, NeuronTopic::registration, int64_t(101), "kernel"_ctv, "os"_ctv, "version"_ctv, true, "0123456789abcdef"_ctv);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()),
        "neuron_registration_with_installed_bundle_digest_valid_for_brain");
    frame.clear();
    Message::construct(frame, NeuronTopic::registration, int64_t(101), "kernel"_ctv, "os"_ctv, "version"_ctv,
                       true, "0123456789abcdef"_ctv, uint8_t(1), uint8_t(2), uint8_t(1));
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()),
        "neuron_registration_accepts_legacy_retired_cousin_discovery_byte");
    frame.clear();
    Message::construct(frame, NeuronTopic::registration, int64_t(101), "kernel"_ctv, "os"_ctv, "version"_ctv,
                       true, "0123456789abcdef"_ctv, uint8_t(1), uint8_t(2), uint8_t(2));
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        !ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()),
        "neuron_registration_rejects_unknown_retired_cousin_discovery_byte");
    frame.clear();
    Message::construct(frame, NeuronTopic::registration, int64_t(101), "kernel"_ctv, "os"_ctv, "version"_ctv,
        true, "0123456789abcdef"_ctv, uint8_t(1), uint8_t(3), uint8_t(1), uint8_t(1), uint8_t(3));
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()),
        "neuron_registration_accepts_legacy_retired_capability_values");
    // The pair, cousin discovery and cousin purpose bytes are retired
    // positional slots. A current Neuron writes zero for each of them.
    frame.clear();
    Message::construct(frame, NeuronTopic::registration, int64_t(101), "kernel"_ctv, "os"_ctv, "version"_ctv,
        true, "0123456789abcdef"_ctv, uint8_t(1), uint8_t(0), uint8_t(0), uint8_t(1), uint8_t(0));
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()),
        "neuron_registration_accepts_zeroed_retired_capability_slots");
    frame.clear();
    Message::construct(frame, NeuronTopic::registration, int64_t(101), "kernel"_ctv, "os"_ctv, "version"_ctv,
        true, "0123456789abcdef"_ctv, uint8_t(1), uint8_t(0), uint8_t(0), uint8_t(2));
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(!ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()),
        "neuron_registration_rejects_unknown_lifecycle_version");
    for (uint8_t pairVersion : {uint8_t(0), uint8_t(1), uint8_t(2), uint8_t(3), uint8_t(4)}) {
      frame.clear();
      Message::construct(frame, NeuronTopic::registration, int64_t(101), "kernel"_ctv, "os"_ctv, "version"_ctv,
          true, "0123456789abcdef"_ctv, uint8_t(1), pairVersion);
      message = reinterpret_cast<Message *>(frame.data());
      suite.expect(ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()) ==
          (pairVersion <= 3), "neuron_registration_retired_pair_slot_accepts_zero_or_legacy_versions");
    }
    for (uint8_t purposeVersion : {uint8_t(0), uint8_t(1), uint8_t(2), uint8_t(3), uint8_t(4)}) {
      frame.clear();
      Message::construct(frame, NeuronTopic::registration, int64_t(101), "kernel"_ctv, "os"_ctv, "version"_ctv,
          true, "0123456789abcdef"_ctv, uint8_t(1), uint8_t(2), uint8_t(1), uint8_t(1), purposeVersion);
      message = reinterpret_cast<Message *>(frame.data());
      const bool purposeAccepted = purposeVersion == 0 || purposeVersion == 2 || purposeVersion == 3;
      suite.expect(ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()) == purposeAccepted,
          "neuron_registration_retired_purpose_slot_after_lifecycle");
      if (purposeAccepted) {
        frame.clear();
        Message::construct(frame, NeuronTopic::registration, int64_t(101), "kernel"_ctv, "os"_ctv, "version"_ctv,
            true, "0123456789abcdef"_ctv, uint8_t(1), uint8_t(2), uint8_t(1), uint8_t(1), purposeVersion, uint8_t(1));
        message = reinterpret_cast<Message *>(frame.data());
        suite.expect(!ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()),
            "neuron_registration_rejects_unrecognized_extra_tail");
      }
    }

    // binaryVersion is followed by the processInstance the Neuron runs as.
    frame.clear();
    Message::construct(frame, NeuronTopic::registration, int64_t(101), "kernel"_ctv, "os"_ctv, "version"_ctv,
        true, "0123456789abcdef"_ctv, uint8_t(1), uint8_t(0), uint8_t(0), uint8_t(1), uint8_t(0), uint64_t(ProdigyBinaryVersion),
        "pid:4242:987654"_ctv);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()),
        "neuron_registration_accepts_process_instance_after_binary_version");
    frame.clear();
    Message::construct(frame, NeuronTopic::registration, int64_t(101), "kernel"_ctv, "os"_ctv, "version"_ctv,
        true, "0123456789abcdef"_ctv, uint8_t(1), uint8_t(0), uint8_t(0), uint8_t(1), uint8_t(0), uint64_t(ProdigyBinaryVersion));
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(!ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()),
        "neuron_registration_requires_process_instance_after_binary_version");
    suite.expect(prodigyProcessInstanceValid("4f1c2a9e8d7b6c5a4f1c2a9e8d7b6c5a"_ctv) && prodigyProcessInstanceValid("pid:1:2"_ctv) &&
        !prodigyProcessInstanceValid(String()) && !prodigyProcessInstanceValid("a b"_ctv) &&
        !prodigyProcessInstanceValid("0123456789012345678901234567890123456789012345678901234567890123456789"_ctv),
        "process_instance_shape");

    // Retired cross-cluster topics keep their numbers as reserved slots and
    // every ingress direction rejects them, with or without a payload.
    static_assert(uint16_t(MothershipTopic::reserved41) == 41 && uint16_t(MothershipTopic::reserved72) == 72);
    static_assert(uint16_t(NeuronTopic::reserved40) == 40 && uint16_t(NeuronTopic::reserved76) == 76);
    static_assert(uint16_t(ContainerTopic::reserved16) == 16 && uint16_t(ContainerTopic::reserved33) == 33);
    static_assert(uint16_t(ContainerTopic::reserved36) == 36);
    {
      const String probe = "retired"_ctv;
      for (uint16_t value : {41, 42, 43, 44, 45, 46, 47, 48, 49, 52, 53, 55, 56, 57, 58, 59, 60, 61, 63, 67, 70, 71, 72}) {
        frame.clear(); Message::construct(frame, MothershipTopic(value));
        message = reinterpret_cast<Message *>(frame.data());
        const bool empty = ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal());
        frame.clear(); Message::construct(frame, MothershipTopic(value), probe);
        message = reinterpret_cast<Message *>(frame.data());
        suite.expect(!empty && !ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()),
            "mothership_reserved_topics_are_rejected");
      }
      for (uint16_t value : {40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 54, 55, 56, 57, 58, 59,
                             62, 63, 64, 65, 69, 70, 71, 72, 73, 74, 75, 76}) {
        frame.clear(); Message::construct(frame, NeuronTopic(value), probe);
        message = reinterpret_cast<Message *>(frame.data());
        suite.expect(!ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()) &&
            !ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal()),
            "neuron_reserved_topics_are_rejected_in_both_directions");
      }
      for (uint16_t value : {16, 17, 18, 19, 20, 21, 24, 25, 29, 30, 31, 32, 33, 36}) {
        frame.clear(); Message::construct(frame, ContainerTopic(value), probe);
        message = reinterpret_cast<Message *>(frame.data());
        suite.expect(!ProdigyIngressValidation::validateContainerPayloadForNeuron(message->topic, message->args, message->terminal()) &&
            !ProdigyIngressValidation::validateContainerPayloadForHub(message->topic, message->args, message->terminal()),
            "container_reserved_topics_are_rejected_in_both_directions");
      }
    }
    frame.clear();
    Message::construct(frame, NeuronTopic::updateBundle, true, "0123456789abcdef"_ctv, ""_ctv);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()),
        "neuron_bundle_stage_digest_ack_valid_for_brain");
    frame.clear();
    Message::construct(frame, NeuronTopic::updateBundle, "bundle"_ctv, "0123456789abcdef"_ctv);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal()),
        "neuron_bundle_stage_request_valid_for_neuron");

    // The update request is explicitly framed so a new coordinator never
    // mistakes an unframed legacy bundle for a concurrency-aware request.
    frame.clear();
    Message::construct(
        frame,
        MothershipTopic::updateProdigy,
        ProdigyUpdateSelfConcurrencyRequestTag,
        uint8_t(ProdigyUpdateSelfMinimumConcurrency),
        "bundle"_ctv);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()),
        "update_prodigy_concurrency_request_accepts_tag_limit_and_bundle");

    frame.clear();
    Message::construct(frame, MothershipTopic::updateProdigy, "bundle"_ctv);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()),
        "update_prodigy_legacy_bundle_remains_structurally_valid");

    frame.clear();
    Message::construct(frame, MothershipTopic::updateProdigy, "wrong-update-tag"_ctv,
                       uint8_t(ProdigyUpdateSelfMinimumConcurrency), "bundle"_ctv);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()) == false,
        "update_prodigy_concurrency_request_rejects_wrong_tag");

    frame.clear();
    Message::construct(frame, MothershipTopic::updateProdigy, ProdigyUpdateSelfConcurrencyRequestTag,
                       uint8_t(ProdigyUpdateSelfMinimumConcurrency - 1), "bundle"_ctv);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()) == false,
        "update_prodigy_concurrency_request_rejects_zero_limit");

    frame.clear();
    Message::construct(frame, MothershipTopic::updateProdigy, ProdigyUpdateSelfConcurrencyRequestTag,
                       uint8_t(ProdigyUpdateSelfMaximumConcurrency + 1), "bundle"_ctv);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()) == false,
        "update_prodigy_concurrency_request_rejects_limit_above_two");

    frame.clear();
    Message::construct(frame, MothershipTopic::updateProdigy, ProdigyUpdateSelfConcurrencyRequestTag,
                       uint8_t(ProdigyUpdateSelfMinimumConcurrency));
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()) == false,
        "update_prodigy_concurrency_request_requires_bundle");

    frame.clear();
    Message::construct(frame, MothershipTopic::updateProdigy, ProdigyUpdateSelfConcurrencyRequestTag,
                       uint8_t(ProdigyUpdateSelfMinimumConcurrency), "bundle"_ctv, "trailing"_ctv);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()) == false,
        "update_prodigy_concurrency_request_rejects_trailing_payload");

    ContainerLogsOperation logs = {};
    logs.requestID = 71;
    logs.applicationID = 16;
    logs.maximumBytes = 4096;
    logs.success = true;
    ContainerLogEntry& logEntry = logs.entries.emplace_back();
    logEntry.machineUUID = uint128_t(0x7111);
    logEntry.containerUUID = uint128_t(0x7222);
    logEntry.capturedAtMs = 7300;
    logEntry.running = true;
    logEntry.standardOutput.assign("stdout\n"_ctv);
    logEntry.standardError.assign("stderr\n"_ctv);
    encoded.clear();
    BitseryEngine::serialize(encoded, logs);
    ContainerLogsOperation decodedLogs = {};
    suite.expect(
        BitseryEngine::deserializeSafe(encoded, decodedLogs) &&
            decodedLogs.requestID == logs.requestID && decodedLogs.applicationID == logs.applicationID &&
            decodedLogs.entries.size() == 1 && decodedLogs.entries[0].machineUUID == logEntry.machineUUID &&
            decodedLogs.entries[0].containerUUID == logEntry.containerUUID &&
            decodedLogs.entries[0].standardOutput.equal(logEntry.standardOutput) &&
            decodedLogs.entries[0].standardError.equal(logEntry.standardError),
        "container_logs_operation_roundtrip_wire");
    frame.clear();
    Message::construct(frame, MothershipTopic::pullContainerLogs, encoded);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()),
        "container_logs_operation_valid_for_mothership");
    frame.clear();
    Message::construct(frame, NeuronTopic::pullContainerLogs, encoded);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(
        ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()) &&
            ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal()),
        "container_logs_operation_valid_bidirectionally_for_neuron");

    String taskResult;
    taskResult.assign("ok"_ctv);
    suite.expect(
        ProdigyIngressValidation::validateContainerPayloadForNeuron(
            uint16_t(ContainerTopic::taskResult),
            reinterpret_cast<uint8_t *>(taskResult.data()),
            reinterpret_cast<uint8_t *>(taskResult.data() + taskResult.size())),
        "task_result_valid_for_neuron");
    // The retired global single-writer control topics (Mothership 72, Neuron
    // 76, Container 33) reject even a bounded payload that the retired
    // exchange accepted, at every boundary.
    {
      String retiredControl;
      std::array<uint8_t, 1024> retiredControlBytes{};
      retiredControl.assign(retiredControlBytes.data(), retiredControlBytes.size());
      frame.clear(); Message::construct(frame, MothershipTopic::reserved72, retiredControl);
      message = reinterpret_cast<Message *>(frame.data());
      suite.expect(!ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()),
                   "retired_global_single_writer_control_mothership_rejected");
      frame.clear(); Message::construct(frame, NeuronTopic::reserved76, retiredControl);
      message = reinterpret_cast<Message *>(frame.data());
      suite.expect(!ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()),
                   "retired_global_single_writer_control_neuron_to_brain_rejected");
      frame.clear(); Message::construct(frame, NeuronTopic::reserved76, uint128_t(4), retiredControl);
      message = reinterpret_cast<Message *>(frame.data());
      suite.expect(!ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal()),
                   "retired_global_single_writer_control_brain_to_neuron_rejected");
      // Hard cutover: the retired single-application graceful-drain capability and
      // receipts are rejected in both directions with their exact old
      // payloads. The ordinary empty stop is the drain signal for every app.
      for (uint8_t phase : {uint8_t(1), uint8_t(2), uint8_t(3)}) {
        frame.clear(); Message::construct(frame, ContainerTopic::reserved36, uint8_t(1), phase);
        message = reinterpret_cast<Message *>(frame.data());
        suite.expect(!ProdigyIngressValidation::validateContainerPayloadForNeuron(message->topic, message->args, message->terminal()) &&
                     !ProdigyIngressValidation::validateContainerPayloadForHub(message->topic, message->args, message->terminal()),
                     "retired_graceful_drain_rejected_in_both_directions");
      }
      frame.clear(); Message::construct(frame, ContainerTopic::stop);
      message = reinterpret_cast<Message *>(frame.data());
      suite.expect(ProdigyIngressValidation::validateContainerPayloadForHub(message->topic, message->args, message->terminal()),
                   "drain_stop_is_the_ordinary_empty_stop_frame");
      frame.clear(); Message::construct(frame, ContainerTopic::reserved33, retiredControl);
      message = reinterpret_cast<Message *>(frame.data());
      suite.expect(!ProdigyIngressValidation::validateContainerPayloadForNeuron(message->topic, message->args, message->terminal()) &&
                   !ProdigyIngressValidation::validateContainerPayloadForHub(message->topic, message->args, message->terminal()),
                   "retired_global_single_writer_control_container_rejected_in_both_directions");
    }
    String storeReceiptPayload;
    ProdigyStatefulStoreReceipt storeReceipt;
    // A native catch-up receipt uses the authenticated local control stream
    // in a cluster with no enrolled cousins. Routed proofs keep their carrier.
    for (uint32_t version = 1; version <= 7; ++version) {
      auto receipt = storeReceipt;
      receipt.protocolVersion = version;
      suite.expect(receipt.usesLocalSeedPairing() == (version == 5 || version == 6),
                   "store_receipt_uses_local_control_only_for_local_cut_and_native_handoff");
    }
    storeReceipt.protocolVersion = ProdigyStatefulStoreReceipt::localSourceCutVersion;
    suite.expect(BitseryEngine::serialize(storeReceiptPayload, storeReceipt), "local_store_receipt_fixture_encodes");
    frame.clear(); Message::construct(frame, ContainerTopic::statefulStoreReceipt, storeReceiptPayload);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(ProdigyIngressValidation::validateContainerPayloadForNeuron(message->topic, message->args, message->terminal()),
                 "local_store_receipt_container_to_neuron_accepts_encoded_frame");
    suite.expect(!ProdigyIngressValidation::validateContainerPayloadForNeuron(message->topic, message->args, message->terminal() - 1),
                 "local_store_receipt_container_to_neuron_rejects_truncated_frame");

    // New control topics use the ordinary bounded variable framing. These
    // tests pass explicit frame bounds so truncation/trailing bytes cannot be
    // hidden by a stale Message::size field.
    ProdigyUpgradeAdmissionObservationRequest upgradeRequest = {};
    upgradeRequest.receiptVersion = 1; upgradeRequest.authorityGeneration = 2;
    upgradeRequest.requesterTransportGeneration = 3; upgradeRequest.masterUUID = 4;
    upgradeRequest.masterBootNs = 5; upgradeRequest.nonce = 6; upgradeRequest.requestedAtMs = 7;
    upgradeRequest.operationID.assignItoh(uint128_t(1));
    upgradeRequest.targetBundleSHA256.assign("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv);
    upgradeRequest.targetContractSHA256.assign("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"_ctv);
    upgradeRequest.requiredStagingBytes = 4096;
    String upgradePayload = {}; BitseryEngine::serialize(upgradePayload, upgradeRequest);
    frame.clear(); Message::construct(frame, BrainTopic::observeUpgradeAdmission, upgradePayload);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(ProdigyIngressValidation::validateBrainPayload(message->topic, message->args, message->terminal()),
                 "upgrade_observation_request_ingress_valid");
    suite.expect(!ProdigyIngressValidation::validateBrainPayload(message->topic, message->args, message->terminal() - 1),
                 "upgrade_observation_request_ingress_truncated");
    frame.append(uint8_t(0));
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(!ProdigyIngressValidation::validateBrainPayload(uint16_t(BrainTopic::observeUpgradeAdmission), message->args,
                 reinterpret_cast<uint8_t *>(frame.data() + frame.size())), "upgrade_observation_request_ingress_trailing");
    ProdigyUpgradeAdmissionPeerObservation upgradeResponse = {}; upgradeResponse.brainUUID=8; upgradeResponse.machineUUID=8;
    upgradeResponse.receiptVersion=1; upgradeResponse.authorityGeneration=2; upgradeResponse.requesterTransportGeneration=3;
    upgradeResponse.masterUUID=4; upgradeResponse.masterBootNs=5; upgradeResponse.nonce=6; upgradeResponse.observedAtMs=7;
    upgradePayload.clear(); BitseryEngine::serialize(upgradePayload, upgradeResponse);
    frame.clear(); Message::construct(frame, BrainTopic::observeUpgradeAdmissionResponse, upgradePayload); message = reinterpret_cast<Message *>(frame.data());
    suite.expect(ProdigyIngressValidation::validateBrainPayload(message->topic,message->args,message->terminal()), "upgrade_observation_response_ingress_valid");
    suite.expect(!ProdigyIngressValidation::validateBrainPayload(message->topic,message->args,message->terminal()-1), "upgrade_observation_response_ingress_truncated");
    frame.clear(); Message::construct(frame, BrainTopic::advertiseCapabilities, uint64_t(1)); message = reinterpret_cast<Message *>(frame.data());
    suite.expect(ProdigyIngressValidation::validateBrainPayload(message->topic, message->args, message->terminal()), "upgrade_capability_ingress_valid");
    suite.expect(!ProdigyIngressValidation::validateBrainPayload(message->topic, message->args, message->terminal() - 1), "upgrade_capability_ingress_truncated");
    for (uint8_t response : {uint8_t(0), uint8_t(1)})
    {
      String digest;
      if (response) digest.assign("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv);
      frame.clear(); Message::construct(frame, BrainTopic::observeAuthorityElection, response, uint64_t(7),
          response ? uint64_t(14) : uint64_t(0), digest);
      message = reinterpret_cast<Message *>(frame.data());
      suite.expect(ProdigyIngressValidation::validateBrainPayload(message->topic, message->args, message->terminal()),
          "authority_election_frontier_ingress_valid");
      suite.expect(!ProdigyIngressValidation::validateBrainPayload(message->topic, message->args, message->terminal() - 1),
          "authority_election_frontier_ingress_truncated");
      suite.expect(!ProdigyIngressValidation::validateBrainPayload(message->topic, message->args, message->terminal() + 1),
          "authority_election_frontier_ingress_trailing");
      frame.clear(); Message::construct(frame, BrainTopic::observeAuthorityElection, response, uint64_t(0),
          response ? uint64_t(14) : uint64_t(0), digest);
      message = reinterpret_cast<Message *>(frame.data());
      suite.expect(!ProdigyIngressValidation::validateBrainPayload(message->topic, message->args, message->terminal()),
          "authority_election_frontier_ingress_zero_nonce_rejected");
    }
    ProdigyDeploymentPlacementPolicy placement = {}; placement.applicationID=1; placement.versionID=2;
    placement.operationID.assign("00000000-0000-4000-8000-000000000001"_ctv); placement.eligibleMachineUUIDs.push_back(3);
    String placementPayload = {}; BitseryEngine::serialize(placementPayload, placement);
    frame.clear(); Message::construct(frame, MothershipTopic::commitDeploymentPlacementPolicy, placementPayload); message = reinterpret_cast<Message *>(frame.data());
    suite.expect(ProdigyIngressValidation::validateMothershipPayload(message->topic,message->args,message->terminal()), "placement_policy_ingress_valid");
    suite.expect(!ProdigyIngressValidation::validateMothershipPayload(message->topic,message->args,message->terminal()-1), "placement_policy_ingress_truncated");

    {
      static_assert(uint16_t(MothershipTopic::configureManagementEndpoint) == 77);
      static_assert(uint16_t(MothershipTopic::reserved78) == 78 && uint16_t(MothershipTopic::reserved80) == 80 &&
                    uint16_t(MothershipTopic::reserved82) == 82);
      // Parked notification and retired qualification slots reject every payload.
      for (auto topic : {MothershipTopic::reserved78, MothershipTopic::reserved79, MothershipTopic::reserved80,
                         MothershipTopic::reserved82})
      {
        String encoded = {};
        Message::construct(encoded, topic, String());
        auto *control = reinterpret_cast<Message *>(encoded.data());
        suite.expect(!ProdigyIngressValidation::validateMothershipPayload(control->topic, control->args, control->terminal()),
                     "parked_mothership_topic_rejected");
      }
    }

    {
      using Report = ListMachinePurchases;
      constexpr auto topic = MothershipTopic::listMachinePurchases;
      static_assert(uint16_t(topic) == 81 && Report::requestBytes == 30);
      static_assert(uint16_t(MothershipTopic::resolveMachinePurchase) == 83);
      suite.expect(std::strcmp(prodigyMothershipTopicName(topic), "listMachinePurchases") == 0,
                   "purchase_wire_topic_name");
      Report query = {};
      query.clusterUUID = (uint128_t(0x12) << 120) | 0x34;
      auto accepts = [&](Report input, bool truncate = false) {
        String encoded = {};
        Message::constructSerialized(encoded, input, topic);
        auto *control = reinterpret_cast<Message *>(encoded.data());
        return ProdigyIngressValidation::validateMothershipPayload(
            control->topic, control->args, control->terminal() - (truncate ? 1 : 0));
      };
      suite.expect(accepts(query) && !accepts(query, true), "purchase_wire_exact_query");
      suite.expect(!accepts(Report{}), "purchase_wire_requires_cluster");
      Report invalid = query;
      for (uint32_t version : {1u, 2u, 4u})
      {
        invalid.version = version;
        suite.expect(query.version == 3 && !accepts(invalid), "purchase_wire_rejects_unknown_version");
      }
      invalid = query;
      invalid.generation = 1;
      suite.expect(!accepts(invalid), "purchase_wire_rejects_query_generation");
      invalid = query;
      invalid.outcome = Report::unsupportedSize;
      suite.expect(!accepts(invalid), "purchase_wire_rejects_error_as_query");
      invalid = query;
      invalid.rows.push_back({1, 0, 1, Report::notPurchased});
      suite.expect(!accepts(invalid), "purchase_wire_rejects_query_rows");

      Report reply = query;
      reply.outcome = Report::complete;
      reply.generation = 0x0807060504030201ULL;
      reply.rows.push_back({0x1817161514131211ULL, 0x24232221, 0x34333231, Report::pending});
      reply.rows[0].schema = "s"_ctv;
      // Pin the little-endian header, compact row count and row layout independently of the decoder.
      constexpr uint8_t expected[] = {
          3, 0, 0, 0, 1, 0x34, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12,
          1, 2, 3, 4, 5, 6, 7, 8, 1,
          0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
          0x21, 0x22, 0x23, 0x24, 0x31, 0x32, 0x33, 0x34, 1,
          1, 's', 0, 0, 0, 0};
      String payload = {};
      BitseryEngine::serialize(payload, reply);
      Report received = {};
      suite.expect(payload.size() == sizeof(expected) && !std::memcmp(payload.data(), expected, sizeof(expected)) &&
                       BitseryEngine::deserializeSafe(payload, received) &&
                       prodigyMachinePurchaseReportValid(received, query.clusterUUID) && !accepts(received),
                   "purchase_wire_exact_reply_only");
      // A row bound to an instruction must name its schema.
      reply.rows[0].schema.clear();
      suite.expect(!prodigyMachinePurchaseReportValid(reply, query.clusterUUID), "purchase_wire_instruction_names_schema");
    }

    String lifecyclePayload;
    for (unsigned index = 0; index < 4096; ++index) lifecyclePayload.append('x');
    for (const auto topic : {MothershipTopic::requestTransportCredentialLifecycle, MothershipTopic::pullTransportCredentialLifecycle})
    {
      frame.clear(); Message::construct(frame, topic, lifecyclePayload); message = reinterpret_cast<Message *>(frame.data());
      suite.expect(ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()) &&
          !ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal() - 1),
          "transport_lifecycle_operator_ingress_accepts_bound_and_rejects_truncation");
      auto oversized = lifecyclePayload; oversized.append('x');
      frame.clear(); Message::construct(frame, topic, oversized); message = reinterpret_cast<Message *>(frame.data());
      suite.expect(!ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()),
          "transport_lifecycle_operator_ingress_rejects_oversized_payload");
    }
    frame.clear(); Message::construct(frame, NeuronTopic::transportCredentialLifecycle, uint128_t(1), lifecyclePayload);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal()) &&
        !ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal() - 1),
        "transport_lifecycle_projection_ingress_checks_frame_boundaries");
    frame.clear(); Message::construct(frame, NeuronTopic::transportCredentialLifecycle, uint128_t(0), lifecyclePayload);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(!ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal()),
        "transport_lifecycle_projection_ingress_rejects_zero_nonce");
    lifecyclePayload.clear();
    for (unsigned index = 0; index < 1048577; ++index) lifecyclePayload.append('x');
    frame.clear(); Message::construct(frame, NeuronTopic::transportCredentialLifecycle, uint128_t(1), lifecyclePayload);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(!ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal()),
        "transport_lifecycle_projection_ingress_rejects_oversized_payload");
    for (const uint8_t invalid : {uint8_t(0), uint8_t(1), uint8_t(2), uint8_t(3)})
    {
      frame.clear(); Message::construct(frame, NeuronTopic::transportCredentialLifecycleAck,
          uint128_t(invalid == 1 ? 0 : 1), uint64_t(invalid == 2 ? 0 : 2), uint8_t(invalid == 3 ? 2 : 1));
      message = reinterpret_cast<Message *>(frame.data());
      suite.expect(ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()) == (invalid == 0),
          "transport_lifecycle_ack_ingress_checks_nonce_generation_and_boolean");
    }

    ProdigyUpgradeAdmissionReportRequest admissionRequest = {};
    admissionRequest.operationID.assignItoh(uint128_t(1));
    admissionRequest.targetBundleSHA256.assign("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv);
    admissionRequest.targetContractSHA256.assign("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"_ctv);
    admissionRequest.requiredStagingBytes = 4096;
    String admissionPayload = {}; BitseryEngine::serialize(admissionPayload, admissionRequest);
    frame.clear(); Message::construct(frame, MothershipTopic::pullUpgradeAdmissionReport, admissionPayload);
    message = reinterpret_cast<Message *>(frame.data());
    suite.expect(ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()),
                 "upgrade_admission_capacity_request_ingress_valid");
    suite.expect(!ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal() - 1),
                 "upgrade_admission_capacity_request_ingress_truncated");

    // The stateful store seed authority is a Brain command bound to one
    // target container and capped at the stateful control envelope bound.
    {
      static_assert(ProdigyStatefulControlEnvelopeMaximumBytes == 16384);
      const auto topic = NeuronTopic::statefulStoreSeedAuthority;
      String payload = {};
      payload.reserve(ProdigyStatefulControlEnvelopeMaximumBytes + 1);
      payload.resize(ProdigyStatefulControlEnvelopeMaximumBytes);
      const auto constructCommand = [&](uint128_t containerUUID) {
        frame.clear();
        Message::construct(frame, topic, containerUUID, payload);
        message = reinterpret_cast<Message *>(frame.data());
      };
      constructCommand(1);
      suite.expect(ProdigyIngressValidation::validateNeuronPayloadForNeuron(
          message->topic, message->args, message->terminal()), "brain_command_ingress_accepts_exact_payload_bound");
      suite.expect(!ProdigyIngressValidation::validateNeuronPayloadForBrain(
          message->topic, message->args, message->terminal()), "brain_command_ingress_rejects_reversed_direction");
      suite.expect(!ProdigyIngressValidation::validateNeuronPayloadForNeuron(
          message->topic, message->args, message->terminal() - 1), "brain_command_ingress_rejects_truncation");
      frame.append(uint8_t(0));
      message = reinterpret_cast<Message *>(frame.data());
      suite.expect(!ProdigyIngressValidation::validateNeuronPayloadForNeuron(
          message->topic, message->args, reinterpret_cast<uint8_t *>(frame.data() + frame.size())),
          "brain_command_ingress_rejects_trailing_bytes");
      payload.append('x');
      constructCommand(1);
      suite.expect(!ProdigyIngressValidation::validateNeuronPayloadForNeuron(
          message->topic, message->args, message->terminal()), "brain_command_ingress_rejects_oversized_payload");
      payload.resize(1);
      constructCommand(0);
      suite.expect(!ProdigyIngressValidation::validateNeuronPayloadForNeuron(
          message->topic, message->args, message->terminal()), "brain_command_ingress_rejects_zero_container");
    }
    // The retired cross-cluster MASQUE gateway and private BGP frames
    // (Mothership 55-61, Neuron 55-59) reject the frames they once carried.
    {
      String gatewayAuthorityRequest = {};
      gatewayAuthorityRequest.resize(64);
      const String gatewayArtifactBlob = "artifact"_ctv;
      for (uint16_t value : {55, 56, 57, 58, 59, 60, 61}) {
        frame.clear(); Message::construct(frame, MothershipTopic(value), gatewayAuthorityRequest, gatewayArtifactBlob);
        message = reinterpret_cast<Message *>(frame.data());
        suite.expect(!ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()),
                     "retired_masque_gateway_mothership_frames_rejected");
      }
      for (uint16_t value : {55, 56, 57, 58, 59}) {
        frame.clear(); Message::construct(frame, NeuronTopic(value), gatewayAuthorityRequest);
        message = reinterpret_cast<Message *>(frame.data());
        suite.expect(!ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()) &&
                     !ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal()),
                     "retired_masque_gateway_neuron_frames_rejected");
      }
    }

    Vector<uint8_t> oversizedTaskResult;
    oversizedTaskResult.resize(prodigyTaskResultMaxBytes + 1);
    suite.expect(
        ProdigyIngressValidation::validateContainerPayloadForNeuron(
            uint16_t(ContainerTopic::taskResult),
            oversizedTaskResult.data(),
            oversizedTaskResult.data() + oversizedTaskResult.size()) == false,
        "task_result_oversize_rejected_for_neuron");
  }

  return (suite.failed == 0) ? 0 : 1;
}
