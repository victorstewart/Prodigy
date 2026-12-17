#pragma once

#include <algorithm>
#include <cctype>
#include <cstring>
#include <memory>
#include <type_traits>
#include <utility>
#include <vector>

#include <prodigy/machine.hardware.types.h>
#include <prodigy/runtime.environment.h>
#include <prodigy/enums/datacenter.h>
#include <networking/ip.h>
#include <networking/private4.h>
#include <services/prodigy.h>
#include <services/vault.h>
#include <prodigy/container.contract.h>
#include <prodigy/persistent.codec.h>
#include <prodigy/transport.credentials.h>
#include <prodigy/biphasal.key.h>
#include <prodigy/server.state.h>
#include <prodigy/sha256.digest.h>
#include <prodigy/pairing.wire.h>
#include <macros/datacenter.h>
#include <switchboard/common/constants.h>

#ifndef PRODIGY_ENABLE_CREATE_TIMING_ATTRIBUTION
#define PRODIGY_ENABLE_CREATE_TIMING_ATTRIBUTION PRODIGY_DEBUG
#endif

class MothershipResponse {
public:

  bool success;
  String failure; // string failure response
};

// A tagged updateProdigy frame cannot be mistaken for a bundle by older
// Brains, which reject this non-artifact tag before a follower transition.
constexpr inline auto ProdigyUpdateSelfConcurrencyRequestTag =
    "prodigy-update-concurrency-v1"_ctv;
constexpr inline uint8_t ProdigyUpdateSelfMinimumConcurrency = 1;
constexpr inline uint8_t ProdigyUpdateSelfMaximumConcurrency = 2;
// Version 24 is the first binary that understands the unambiguous v9
// master-authority persistence tail used by explicit follower concurrency.
constexpr inline uint64_t ProdigyUpdateSelfConcurrencyMinimumVersion = 24;

// This is deliberately not an application-wide destroy request.  The exact
// application/version/successor triple is the authority for a recovery action.
class CancelDeploymentRequest {
public:
  String applicationName;
  uint16_t applicationID = 0;
  uint64_t activeVersionID = 0;
  uint64_t successorVersionID = 0;
  String operationID;
  String reason;
};

template <typename S>
static void serialize(S&& serializer, CancelDeploymentRequest& request)
{
  serializer.text1b(request.applicationName, 128);
  serializer.value2b(request.applicationID);
  serializer.value8b(request.activeVersionID);
  serializer.value8b(request.successorVersionID);
  serializer.text1b(request.operationID, 36);
  serializer.text1b(request.reason, 512);
}
class CancelDeploymentResponse : public MothershipResponse {
public:
  CancelDeploymentResult result = CancelDeploymentResult::rejected;
  CancelDeploymentPhase phase = CancelDeploymentPhase::none;
  String operationID;
  uint16_t applicationID = 0;
  uint64_t activeVersionID = 0;
  uint64_t successorVersionID = 0;
  uint64_t cancelledDeploymentID = 0;
  uint64_t successorDeploymentID = 0;
  uint64_t durableGeneration = 0;
};

template <typename S>
static void serialize(S&& serializer, CancelDeploymentResponse& response)
{
  serializer.value1b(response.success);
  serializer.text1b(response.failure, UINT32_MAX);
  uint8_t result = uint8_t(response.result);
  serializer.value1b(result);
  response.result = CancelDeploymentResult(result);
  uint8_t phase = uint8_t(response.phase);
  serializer.value1b(phase);
  response.phase = CancelDeploymentPhase(phase);
  serializer.text1b(response.operationID, 36);
  serializer.value2b(response.applicationID);
  serializer.value8b(response.activeVersionID);
  serializer.value8b(response.successorVersionID);
  serializer.value8b(response.cancelledDeploymentID);
  serializer.value8b(response.successorDeploymentID);
  serializer.value8b(response.durableGeneration);
}

static inline bool prodigyCanonicalOperationUUID(const String& value)
{
  if (value.size() != 36)
  {
    return false;
  }
  for (uint32_t index = 0; index < value.size(); ++index)
  {
    const char c = value[index];
    if (index == 8 || index == 13 || index == 18 || index == 23)
    {
      if (c != '-') return false;
      continue;
    }
    if ((c < '0' || c > '9') && (c < 'a' || c > 'f'))
    {
      return false;
    }
  }
  return true;
}

enum class ProdigyLocalBundleRecoveryWitnessRepairAction : uint8_t {
  query = 1,
  retire = 2,
  queryLegacy = 3,
  migrateLegacy = 4
};

class ProdigyLocalBundleRecoveryWitnessMachineScope {
public:
  uint128_t machineUUID = 0;
  bool bundleRegistered = false;
  uint32_t bootstrapCount = 0;
  String bootstrapInventorySHA256;
};

template <typename S>
static void serialize(S&& serializer, ProdigyLocalBundleRecoveryWitnessMachineScope& scope)
{
  serializer.value16b(scope.machineUUID);
  serializer.value1b(scope.bundleRegistered);
  serializer.value4b(scope.bootstrapCount);
  serializer.text1b(scope.bootstrapInventorySHA256, 64);
}

// This scope contains only non-secret identities and fingerprints. The raw
// captured bootstraps remain in the existing updateSelf authority owner.
class ProdigyLocalBundleRecoveryWitnessRepairScope {
public:
  uint128_t operationUUID = 0;
  uint128_t clusterUUID = 0;
  uint64_t expectedAuthorityGeneration = 0;
  uint128_t expectedMasterUUID = 0;
  int64_t expectedMasterBootNs = 0;
  String installedBundleSHA256;
  String witnessExpectedBundleSHA256;
  Vector<ProdigyLocalBundleRecoveryWitnessMachineScope> machines;
};

template <typename S>
static void serialize(S&& serializer, ProdigyLocalBundleRecoveryWitnessRepairScope& scope)
{
  serializer.value16b(scope.operationUUID);
  serializer.value16b(scope.clusterUUID);
  serializer.value8b(scope.expectedAuthorityGeneration);
  serializer.value16b(scope.expectedMasterUUID);
  serializer.value8b(scope.expectedMasterBootNs);
  serializer.text1b(scope.installedBundleSHA256, 64);
  serializer.text1b(scope.witnessExpectedBundleSHA256, 64);
  serializer.container(scope.machines, 255, [](auto& nested, auto& machine) { nested.object(machine); });
}

static inline bool prodigyLocalBundleRecoveryWitnessRepairScopeValid(
    const ProdigyLocalBundleRecoveryWitnessRepairScope& scope)
{
  if (scope.operationUUID == 0 || scope.clusterUUID == 0 ||
      scope.expectedAuthorityGeneration == 0 || scope.expectedAuthorityGeneration == UINT64_MAX ||
      scope.expectedMasterUUID == 0 || scope.expectedMasterBootNs <= 0 ||
      !prodigyIsSHA256HexDigest(scope.installedBundleSHA256) ||
      !prodigyIsSHA256HexDigest(scope.witnessExpectedBundleSHA256) ||
      scope.machines.empty() || scope.machines.size() > 255)
  {
    return false;
  }
  const bool superseded = !scope.installedBundleSHA256.equals(
      scope.witnessExpectedBundleSHA256);
  uint128_t previousMachine = 0;
  for (const auto& machine : scope.machines)
  {
    if (machine.machineUUID == 0 || machine.machineUUID <= previousMachine ||
        machine.bundleRegistered == superseded ||
        !prodigyIsSHA256HexDigest(machine.bootstrapInventorySHA256))
    {
      return false;
    }
    previousMachine = machine.machineUUID;
  }
  return true;
}

static inline bool prodigyLocalBundleRecoveryWitnessRepairScopeSuperseded(
    const ProdigyLocalBundleRecoveryWitnessRepairScope& scope)
{
  return prodigyLocalBundleRecoveryWitnessRepairScopeValid(scope) &&
      !scope.installedBundleSHA256.equals(scope.witnessExpectedBundleSHA256);
}

static inline bool prodigyLocalBundleRecoveryWitnessRepairScopeSHA256(
    const ProdigyLocalBundleRecoveryWitnessRepairScope& scope, String& digest)
{
  if (!prodigyLocalBundleRecoveryWitnessRepairScopeValid(scope)) return false;
  String encoded = {};
  auto copy = scope;
  return BitseryEngine::serialize(encoded, copy) && prodigyComputeSHA256Hex(encoded, digest);
}

class ProdigyLocalBundleRecoveryWitnessRepairReceipt {
public:
  ProdigyLocalBundleRecoveryWitnessRepairScope scope;
  String scopeSHA256;
  int64_t acceptedAtMs = 0;
  uint64_t retiredAtAuthorityGeneration = 0;
};

template <typename S>
static void serialize(S&& serializer, ProdigyLocalBundleRecoveryWitnessRepairReceipt& receipt)
{
  serializer.object(receipt.scope);
  serializer.text1b(receipt.scopeSHA256, 64);
  serializer.value8b(receipt.acceptedAtMs);
  serializer.value8b(receipt.retiredAtAuthorityGeneration);
}

static inline bool prodigyLocalBundleRecoveryWitnessRepairReceiptValid(
    const ProdigyLocalBundleRecoveryWitnessRepairReceipt& receipt)
{
  String digest = {};
  return prodigyLocalBundleRecoveryWitnessRepairScopeSHA256(receipt.scope, digest) &&
      digest.equals(receipt.scopeSHA256) && receipt.acceptedAtMs > 0 &&
      receipt.retiredAtAuthorityGeneration == receipt.scope.expectedAuthorityGeneration + 1;
}

class ProdigyLocalBundleRecoveryWitnessRepairJournal {
public:
  static constexpr uint32_t legacyVersion = 1;
  static constexpr uint32_t previousVersion = 2;
  static constexpr uint32_t version = 3;
  uint32_t protocolVersion = version;
  Vector<ProdigyLocalBundleRecoveryWitnessRepairReceipt> receipts;
};

template <typename S>
static void serialize(S&& serializer, ProdigyLocalBundleRecoveryWitnessRepairJournal& journal)
{
  serializer.value4b(journal.protocolVersion);
  serializer.container(journal.receipts, 64, [](auto& nested, auto& receipt) { nested.object(receipt); });
}

static inline bool prodigyLocalBundleRecoveryWitnessRepairJournalValid(
    const ProdigyLocalBundleRecoveryWitnessRepairJournal& journal)
{
  if ((journal.protocolVersion != ProdigyLocalBundleRecoveryWitnessRepairJournal::legacyVersion &&
       journal.protocolVersion != ProdigyLocalBundleRecoveryWitnessRepairJournal::previousVersion &&
       journal.protocolVersion != ProdigyLocalBundleRecoveryWitnessRepairJournal::version) ||
      journal.receipts.size() > 64)
  {
    return false;
  }
  for (uint32_t index = 0; index < journal.receipts.size(); ++index)
  {
    const auto& receipt = journal.receipts[index];
    if (!prodigyLocalBundleRecoveryWitnessRepairReceiptValid(receipt) ||
        (journal.protocolVersion != ProdigyLocalBundleRecoveryWitnessRepairJournal::version &&
         receipt.scope.machines.size() != 3) ||
        (journal.protocolVersion == ProdigyLocalBundleRecoveryWitnessRepairJournal::legacyVersion &&
         prodigyLocalBundleRecoveryWitnessRepairScopeSuperseded(receipt.scope))) return false;
    for (uint32_t earlier = 0; earlier < index; ++earlier)
      if (journal.receipts[earlier].scope.operationUUID == receipt.scope.operationUUID ||
          journal.receipts[earlier].scopeSHA256 == receipt.scopeSHA256)
        return false;
  }
  return true;
}

// Reserved task-execution identities are the existing schema-neutral carrier
// for replicated maintenance journals. Deployment IDs always include a
// nonzero application ID in their high bits, so this identity cannot collide.
constexpr static uint64_t prodigyLocalBundleRecoveryWitnessRepairJournalExecutionID = 2;
constexpr static uint64_t prodigyLocalBundleRecoveryWitnessRepairJournalVersionID = 0x4c4257520001ULL;
constexpr static uint64_t prodigyLocalBundleRecoveryWitnessRepairJournalMaximumPayloadBytes =
    64 * 1024;

// One shared payload serves inspection and repair in both directions. `response`
// prevents a reflected request from being accepted as a durable receipt.
class RepairLocalBundleRecoveryWitness {
public:
  static constexpr uint32_t legacyVersion = 2;
  static constexpr uint32_t version = 3;
  uint32_t protocolVersion = version;
  bool response = false;
  ProdigyLocalBundleRecoveryWitnessRepairAction action =
      ProdigyLocalBundleRecoveryWitnessRepairAction::query;
  uint128_t operationUUID = 0;
  uint128_t clusterUUID = 0;
  ProdigyLocalBundleRecoveryWitnessRepairScope scope;
  String scopeSHA256;
  bool witnessPresent = false;
  bool eligible = false;
  bool success = false;
  bool idempotent = false;
  bool completed = false;
  uint64_t durableGeneration = 0;
  int64_t acceptedAtMs = 0;
  String failure;
};

template <typename S>
static void serialize(S&& serializer, RepairLocalBundleRecoveryWitness& payload)
{
  serializer.value4b(payload.protocolVersion);
  serializer.value1b(payload.response);
  serializer.value1b(payload.action);
  serializer.value16b(payload.operationUUID);
  serializer.value16b(payload.clusterUUID);
  serializer.object(payload.scope);
  serializer.text1b(payload.scopeSHA256, 64);
  serializer.value1b(payload.witnessPresent);
  serializer.value1b(payload.eligible);
  serializer.value1b(payload.success);
  serializer.value1b(payload.idempotent);
  serializer.value1b(payload.completed);
  serializer.value8b(payload.durableGeneration);
  serializer.value8b(payload.acceptedAtMs);
  serializer.text1b(payload.failure, 4096);
}

template <typename S>
static void serialize(S&& serializer, MothershipResponse& response)
{
  serializer.value1b(response.success);
  serializer.text1b(response.failure, UINT32_MAX);
}

namespace Vault {

static inline bool operator==(const SSHKeyPackage& lhs, const SSHKeyPackage& rhs)
{
  return lhs.privateKeyOpenSSH.equals(rhs.privateKeyOpenSSH) && lhs.publicKeyOpenSSH.equals(rhs.publicKeyOpenSSH);
}

static inline bool operator!=(const SSHKeyPackage& lhs, const SSHKeyPackage& rhs)
{
  return (lhs == rhs) == false;
}

template <typename S>
static void serialize(S&& serializer, SSHKeyPackage& package)
{
  serializer.text1b(package.privateKeyOpenSSH, UINT32_MAX);
  serializer.text1b(package.publicKeyOpenSSH, UINT32_MAX);
}

} // namespace Vault

// Value 1 was the retired Mothership tunnel provider. It stays reserved (never
// reuse or renumber); a record or plan carrying it fails closed.
enum class MothershipConnectivityKind : uint8_t {
  ssh = 0,
  reserved1 = 1
};

// Retired Mothership tunnel-provider payload, kept only for its byte layout:
// artifact digest (text, 64), artifact bytes (u64), dial endpoint (text), the
// version-2 egress policy (u32 version, u32 IPv4, 16 IPv6 bytes, u16 port, u8
// protocol, u8 family, u8 ingress) and three client certificate/key texts.
// Writers emit the canonical empty payload. A reader accepts only an empty
// payload; it ignores the policy version and protocol bytes, which earlier
// writers always filled with their defaults, and rejects any other content.
template <typename S>
static bool prodigySerializeRetiredMothershipTunnelProviderSpec(S&& serializer)
{
  using Serializer = std::remove_cv_t<std::remove_reference_t<S>>;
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
  uint32_t policyVersion = 2;
  serializer.value4b(policyVersion);
  uint32_t address4 = 0;
  serializer.value4b(address4);
  present |= address4 != 0;
  for (uint32_t index = 0; index < 16; ++index)
  {
    uint8_t byte = 0;
    serializer.value1b(byte);
    present |= byte != 0;
  }
  uint16_t port = 0;
  serializer.value2b(port);
  present |= port != 0;
  uint8_t protocol = 6;
  serializer.value1b(protocol);
  for (uint32_t index = 0; index < 2; ++index)
  {
    uint8_t flag = 0;
    serializer.value1b(flag);
    present |= flag != 0;
  }
  for (uint32_t index = 0; index < 3; ++index)
  {
    text.clear();
    serializer.text1b(text, UINT32_MAX);
    present |= !text.empty();
  }
  if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
    if constexpr (requires { serializer.adapter().error(bitsery::ReaderError::InvalidData); })
      if (present)
      {
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
        return false;
      }
  return true;
}

struct MothershipConnectivity {
  MothershipConnectivityKind kind = MothershipConnectivityKind::ssh;
};

// Set by a reader that met the retired tunnel-provider connectivity kind, so
// a record owner can name the removed feature instead of a generic decode
// failure. Readers clear it before decoding.
inline thread_local bool prodigyRetiredTunnelProviderConnectivityDecoded = false;

template <typename S>
static void serialize(S&& serializer, MothershipConnectivity& connectivity)
{
  using Serializer = std::remove_cv_t<std::remove_reference_t<S>>;
  serializer.value1b(connectivity.kind);
  if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
    if constexpr (requires { serializer.adapter().error(bitsery::ReaderError::InvalidData); })
      if (connectivity.kind != MothershipConnectivityKind::ssh)
      {
        prodigyRetiredTunnelProviderConnectivityDecoded =
            connectivity.kind == MothershipConnectivityKind::reserved1;
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
        return;
      }
  (void)prodigySerializeRetiredMothershipTunnelProviderSpec(serializer);
}

static inline bool operator==(const MothershipConnectivity& lhs, const MothershipConnectivity& rhs)
{
  return lhs.kind == rhs.kind;
}

// The cluster's half of the Mothership management endpoint (see
// prodigy/mothership.management.h), pinned by Mothership at createCluster and
// delivered with MothershipTopic::configureManagementEndpoint. Every Brain
// holds it: any Brain may become master, and a non-master relays. The cluster
// static private key and the PSK are secrets; persistence splits them out.
// An all-zero config means no endpoint is registered.
struct MothershipManagementEndpointConfig {
  // Public IPv6 address and TCP port Switchboard steers to the master Brain.
  std::array<uint8_t, 16> address = {};
  uint16_t port = 0;
  std::array<uint8_t, 32> clusterStaticPrivateKey = {};
  std::array<uint8_t, 32> mothershipStaticPublicKey = {};
  std::array<uint8_t, 32> psk = {};

  bool empty(void) const
  {
    uint8_t bits = 0;
    for (uint8_t byte : address) bits |= byte;
    for (uint8_t byte : clusterStaticPrivateKey) bits |= byte;
    for (uint8_t byte : mothershipStaticPublicKey) bits |= byte;
    for (uint8_t byte : psk) bits |= byte;
    return bits == 0 && port == 0;
  }

  // Every part present. A partial config is invalid, never "half on".
  bool configured(void) const
  {
    auto nonZero = [](const auto& bytes) -> bool {
      uint8_t bits = 0;
      for (uint8_t byte : bytes) bits |= byte;
      return bits != 0;
    };
    return port != 0 && nonZero(address) && nonZero(clusterStaticPrivateKey) &&
           nonZero(mothershipStaticPublicKey) && nonZero(psk);
  }

  void clear(void)
  {
    address.fill(0);
    port = 0;
    OPENSSL_cleanse(clusterStaticPrivateKey.data(), clusterStaticPrivateKey.size());
    mothershipStaticPublicKey.fill(0);
    OPENSSL_cleanse(psk.data(), psk.size());
  }
};

template <typename S>
static void serialize(S&& serializer, MothershipManagementEndpointConfig& config)
{
  for (uint8_t& byte : config.address) serializer.value1b(byte);
  serializer.value2b(config.port);
  for (uint8_t& byte : config.clusterStaticPrivateKey) serializer.value1b(byte);
  for (uint8_t& byte : config.mothershipStaticPublicKey) serializer.value1b(byte);
  for (uint8_t& byte : config.psk) serializer.value1b(byte);
  using Serializer = std::remove_cv_t<std::remove_reference_t<S>>;
  if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
    if constexpr (requires { serializer.adapter().error(bitsery::ReaderError::InvalidData); })
      if (!config.empty() && !config.configured())
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
}

static inline bool operator==(const MothershipManagementEndpointConfig& lhs, const MothershipManagementEndpointConfig& rhs)
{
  return lhs.address == rhs.address && lhs.port == rhs.port &&
         CRYPTO_memcmp(lhs.clusterStaticPrivateKey.data(), rhs.clusterStaticPrivateKey.data(), 32) == 0 &&
         lhs.mothershipStaticPublicKey == rhs.mothershipStaticPublicKey &&
         CRYPTO_memcmp(lhs.psk.data(), rhs.psk.data(), 32) == 0;
}

// NeuronTopic::configureManagementEndpointDelivery payload. Address and port:
// this machine delivers the endpoint to its host stack (the master's own
// machine). Address alone: this machine must not hold it, which also clears
// what a restarted Neuron cannot remember. All-zero: nothing is configured.
struct SwitchboardManagementEndpointDelivery {
  std::array<uint8_t, 16> address = {};
  uint16_t port = 0;

  bool empty(void) const
  {
    uint8_t bits = 0;
    for (uint8_t byte : address) bits |= byte;
    return bits == 0 && port == 0;
  }

  bool configured(void) const
  {
    uint8_t bits = 0;
    for (uint8_t byte : address) bits |= byte;
    return bits != 0 && port != 0;
  }

  bool operator==(const SwitchboardManagementEndpointDelivery& other) const
  {
    return address == other.address && port == other.port;
  }
};

template <typename S>
static void serialize(S&& serializer, SwitchboardManagementEndpointDelivery& delivery)
{
  for (uint8_t& byte : delivery.address) serializer.value1b(byte);
  serializer.value2b(delivery.port);
  using Serializer = std::remove_cv_t<std::remove_reference_t<S>>;
  if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
    if constexpr (requires { serializer.adapter().error(bitsery::ReaderError::InvalidData); })
      if (delivery.port != 0 && !delivery.configured())
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
}

// MothershipTopic::configureManagementEndpoint request. An empty config
// removes the endpoint. The response is a MothershipTopic frame carrying
// MothershipManagementEndpointConfigureResponse.
struct MothershipManagementEndpointConfigureRequest {
  MothershipManagementEndpointConfig config;
};

template <typename S>
static void serialize(S&& serializer, MothershipManagementEndpointConfigureRequest& request)
{
  serializer.object(request.config);
}

struct MothershipManagementEndpointConfigureResponse {
  bool success = false;
  String failure;
};

template <typename S>
static void serialize(S&& serializer, MothershipManagementEndpointConfigureResponse& response)
{
  serializer.value1b(response.success);
  serializer.text1b(response.failure, 4096);
}

// The non-secret parts of a configured endpoint: address, port and the
// Mothership static public key. Each secret is either fully present or (in a
// public persisted snapshot) fully absent.
static inline bool prodigyMothershipManagementEndpointPublicPartsValid(const MothershipManagementEndpointConfig& config)
{
  auto nonZero = [](const auto& bytes) -> bool {
    uint8_t bits = 0;
    for (uint8_t byte : bytes) bits |= byte;
    return bits != 0;
  };
  return config.port != 0 && nonZero(config.address) && nonZero(config.mothershipStaticPublicKey) &&
         nonZero(config.clusterStaticPrivateKey) == nonZero(config.psk);
}

// Retired Mothership tunnel-provider desired state in the master authority:
// a connectivity record followed by three gateway certificate/key texts.
// Writers emit ssh with empty retired payloads; readers reject anything else.
template <typename S>
static bool prodigySerializeRetiredMothershipTunnelProviderDesiredState(S&& serializer)
{
  using Serializer = std::remove_cv_t<std::remove_reference_t<S>>;
  uint8_t kind = 0;
  serializer.value1b(kind);
  if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
    if constexpr (requires { serializer.adapter().error(bitsery::ReaderError::InvalidData); })
      if (kind != 0)
      {
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
        return false;
      }
  if (!prodigySerializeRetiredMothershipTunnelProviderSpec(serializer)) return false;
  bool present = false;
  for (uint32_t index = 0; index < 3; ++index)
  {
    String text = {};
    serializer.text1b(text, UINT32_MAX);
    present |= !text.empty();
  }
  if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
    if constexpr (requires { serializer.adapter().error(bitsery::ReaderError::InvalidData); })
      if (present)
      {
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
        return false;
      }
  return true;
}

// Retired system-container launch plan carried in every ContainerPlan: kind
// (u8), artifact digest (text, 64) and bytes (u64), the version-2 egress
// policy, then the retired cross-cluster MASQUE gateway slots (nine strings,
// three UUIDs, three generations). No system container kind is valid any
// more. Writers emit kind none and empty slots; a reader rejects any other
// content. It ignores the egress policy version and protocol bytes, which
// earlier writers always filled with their defaults. The layout is unchanged.
template <typename S>
static bool prodigySerializeRetiredSystemContainerPlan(S&& serializer)
{
  using Serializer = std::remove_cv_t<std::remove_reference_t<S>>;
  bool present = false;
  uint8_t kind = 0;
  serializer.value1b(kind);
  present |= kind != 0;
  String text = {};
  serializer.text1b(text, 64);
  present |= !text.empty();
  uint64_t artifactBytes = 0;
  serializer.value8b(artifactBytes);
  present |= artifactBytes != 0;
  uint32_t policyVersion = 2;
  serializer.value4b(policyVersion);
  uint32_t address4 = 0;
  serializer.value4b(address4);
  present |= address4 != 0;
  for (uint32_t index = 0; index < 16; ++index)
  {
    uint8_t byte = 0;
    serializer.value1b(byte);
    present |= byte != 0;
  }
  uint16_t port = 0;
  serializer.value2b(port);
  present |= port != 0;
  uint8_t protocol = 6;
  serializer.value1b(protocol);
  for (uint32_t index = 0; index < 2; ++index)
  {
    uint8_t flag = 0;
    serializer.value1b(flag);
    present |= flag != 0;
  }
  for (uint32_t limit : {255u, 128u, 16u, 512u, 128u, 64u, 64u, 64u, 15u})
  {
    String retired = {};
    serializer.text1b(retired, limit);
    present |= !retired.empty();
  }
  for (uint32_t index = 0; index < 3; ++index)
  {
    uint128_t retired = 0;
    serializer.value16b(retired);
    present |= retired != 0;
  }
  for (uint32_t index = 0; index < 3; ++index)
  {
    uint64_t retired = 0;
    serializer.value8b(retired);
    present |= retired != 0;
  }
  if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
    if constexpr (requires { serializer.adapter().error(bitsery::ReaderError::InvalidData); })
      if (present)
      {
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
        return false;
      }
  return true;
}

class BrainReconcileStateRequest {
public:

  Vector<uint64_t> deploymentIDs;
};

template <typename S>
static void serialize(S&& serializer, BrainReconcileStateRequest& request)
{
  using Serializer = std::remove_cv_t<std::remove_reference_t<S>>;
  serializer.object(request.deploymentIDs);
  // Retired system-container artifact reference (digest text, 64; bytes u64).
  // Writers emit it empty; a reader rejects any other content.
  String retiredSystemArtifactSha256 = {};
  serializer.text1b(retiredSystemArtifactSha256, 64);
  uint64_t retiredSystemArtifactBytes = 0;
  serializer.value8b(retiredSystemArtifactBytes);
  if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
    if constexpr (requires { serializer.adapter().error(bitsery::ReaderError::InvalidData); })
      if (!retiredSystemArtifactSha256.empty() || retiredSystemArtifactBytes != 0)
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
  // Retired cross-cluster MASQUE gateway artifact inventory. Writers emit the
  // canonical empty container (one zero count byte); readers accept only it.
  uint8_t retiredGatewayArtifactCount = 0;
  serializer.value1b(retiredGatewayArtifactCount);
  if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
    if constexpr (requires { serializer.adapter().error(bitsery::ReaderError::InvalidData); })
      if (retiredGatewayArtifactCount != 0)
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
}

static inline const char *machineCpuArchitectureName(MachineCpuArchitecture architecture)
{
  switch (architecture)
  {
    case MachineCpuArchitecture::x86_64:
      {
        return "x86_64";
      }
    case MachineCpuArchitecture::aarch64:
      {
        return "aarch64";
      }
    case MachineCpuArchitecture::arm:
      {
        return "arm";
      }
    case MachineCpuArchitecture::riscv64:
      {
        return "riscv64";
      }
    case MachineCpuArchitecture::unknown:
    default:
      {
        return "unknown";
      }
  }
}

static inline bool parseMachineCpuArchitecture(const String& text, MachineCpuArchitecture& architecture)
{
  architecture = MachineCpuArchitecture::unknown;

  if (text.equal("x86_64"_ctv) || text.equal("amd64"_ctv))
  {
    architecture = MachineCpuArchitecture::x86_64;
    return true;
  }

  if (text.equal("aarch64"_ctv) || text.equal("arm64"_ctv))
  {
    architecture = MachineCpuArchitecture::aarch64;
    return true;
  }

  if (text.equal("arm"_ctv))
  {
    architecture = MachineCpuArchitecture::arm;
    return true;
  }

  if (text.equal("riscv64"_ctv) || text.equal("riscv"_ctv))
  {
    architecture = MachineCpuArchitecture::riscv64;
    return true;
  }

  return false;
}

static inline bool prodigyMachineCpuArchitectureSupportedTarget(MachineCpuArchitecture architecture)
{
  return architecture == MachineCpuArchitecture::x86_64 || architecture == MachineCpuArchitecture::aarch64 || architecture == MachineCpuArchitecture::riscv64;
}

static inline void prodigyNormalizeIsaFeature(const String& source, String& normalized)
{
  normalized.clear();
  normalized.reserve(source.size());
  for (uint64_t index = 0; index < source.size(); ++index)
  {
    normalized.append(char(std::tolower(unsigned(source[index]))));
  }

  if (normalized.equal("avx512"_ctv))
  {
    normalized.assign("avx512f"_ctv);
  }
  else if (normalized.equal("neon"_ctv))
  {
    normalized.assign("asimd"_ctv);
  }
}

static inline void prodigyAppendNormalizedIsaFeature(Vector<String>& features, const String& feature)
{
  String normalized = {};
  prodigyNormalizeIsaFeature(feature, normalized);
  if (normalized.size() == 0)
  {
    return;
  }

  for (const String& existing : features)
  {
    if (existing.equals(normalized))
    {
      return;
    }
  }

  features.push_back(std::move(normalized));
}

static inline bool prodigyIsaFeaturesContain(const Vector<String>& features, const String& requiredFeature)
{
  String normalized = {};
  prodigyNormalizeIsaFeature(requiredFeature, normalized);
  for (const String& candidate : features)
  {
    if (candidate.equals(normalized))
    {
      return true;
    }
  }

  return false;
}

static inline bool prodigyIsaFeaturesMeetRequirements(const Vector<String>& available, const Vector<String>& required)
{
  for (const String& requiredFeature : required)
  {
    if (prodigyIsaFeaturesContain(available, requiredFeature) == false)
    {
      return false;
    }
  }

  return true;
}

enum class MachineSchemaCpuCapabilityProvenance : uint8_t {
  unavailable = 0,
  providerAuthoritative = 1,
  observedMachineHardware = 2
};

class MachineSchemaCpuCapability {
public:

  MachineCpuArchitecture architecture = MachineCpuArchitecture::unknown;
  String cpuPlatform;
  Vector<String> isaFeatures;
  MachineSchemaCpuCapabilityProvenance provenance = MachineSchemaCpuCapabilityProvenance::unavailable;

  bool authoritative(void) const
  {
    return provenance == MachineSchemaCpuCapabilityProvenance::providerAuthoritative || provenance == MachineSchemaCpuCapabilityProvenance::observedMachineHardware;
  }

  bool operator==(const MachineSchemaCpuCapability& other) const
  {
    if (architecture != other.architecture || cpuPlatform.equals(other.cpuPlatform) == false || provenance != other.provenance || isaFeatures.size() != other.isaFeatures.size())
    {
      return false;
    }

    for (uint32_t index = 0; index < isaFeatures.size(); ++index)
    {
      if (isaFeatures[index].equals(other.isaFeatures[index]) == false)
      {
        return false;
      }
    }

    return true;
  }

  bool operator!=(const MachineSchemaCpuCapability& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, MachineSchemaCpuCapability& capability)
{
  serializer.value1b(capability.architecture);
  serializer.text1b(capability.cpuPlatform, UINT32_MAX);
  serializer.container(capability.isaFeatures, UINT32_MAX);
  serializer.value1b(capability.provenance);
}

enum class ExternalAddressTransport : uint8_t {

  tcp = 0,
  quic = 1
};

enum class ExternalAddressFamily : uint8_t {

  ipv4 = 0,
  ipv6 = 1
};

enum class ExternalAddressSource : uint8_t {

  distributableSubnet = 0,
  hostPublicAddress = 1,
  registeredRoutablePrefix = 2
};

enum class ExternalSubnetRouting : uint8_t {

  switchboardBGP = 0,
  switchboardPinnedRoute = 1
};

enum class ExternalSubnetUsage : uint8_t {

  wormholes = 0,
  whiteholes = 1,
  both = 2,
  interCluster = 3
};

enum class RoutableIngressScope : uint8_t {

  switchboardFleet = 0,
  singleMachine = 1
};

enum class RoutablePrefixKind : uint8_t {

  BGP = 0,
  elastic = 1
};

enum class ElasticPrefixIntent : uint8_t {

  any = 0,
  create = 1,
  anyOrCreate = 2
};

class Whitehole {
public:

  ExternalAddressTransport transport = ExternalAddressTransport::tcp;
  ExternalAddressFamily family = ExternalAddressFamily::ipv6;
  ExternalAddressSource source = ExternalAddressSource::registeredRoutablePrefix;
  bool hasAddress = false;
  IPAddress address;
  uint16_t sourcePort = 0;
  uint64_t bindingNonce = 0;
};

static inline bool whiteholeDeclarationValid(const Whitehole& whitehole)
{
  return (whitehole.transport == ExternalAddressTransport::tcp || whitehole.transport == ExternalAddressTransport::quic) &&
         (whitehole.family == ExternalAddressFamily::ipv4 || whitehole.family == ExternalAddressFamily::ipv6) &&
         (whitehole.source == ExternalAddressSource::hostPublicAddress ||
          whitehole.source == ExternalAddressSource::registeredRoutablePrefix);
}

static inline bool resolvedWhiteholesValid(const Vector<Whitehole>& whiteholes)
{
  if (whiteholes.empty() || whiteholes.size() > MAX_WHITEHOLE_BINDINGS)
  {
    return false;
  }

  class WhiteholeTupleKey {
  public:

    uint32_t address[4] = {};
    uint32_t attributes = 0;

    explicit WhiteholeTupleKey(const Whitehole& whitehole)
    {
      memcpy(address, whitehole.address.v6, sizeof(address));
      attributes = uint32_t(whitehole.sourcePort) |
                   (uint32_t(whitehole.transport) << 16) |
                   (uint32_t(whitehole.address.is6) << 24);
    }

    uint64_t hash(void) const
    {
      return Hasher::hash<Hasher::SeedPolicy::thread_shared>(reinterpret_cast<const uint8_t *>(this), sizeof(*this));
    }

    bool equals(const WhiteholeTupleKey& other) const
    {
      return memcmp(address, other.address, sizeof(address)) == 0 && attributes == other.attributes;
    }
  };
  static_assert(sizeof(WhiteholeTupleKey) == 20);

  bytell_hash_set<WhiteholeTupleKey> tuples = {};
  tuples.reserve(whiteholes.size());
  for (const Whitehole& whitehole : whiteholes)
  {
    if (whiteholeDeclarationValid(whitehole) == false || whitehole.hasAddress == false ||
        whitehole.address.isNull() || whitehole.sourcePort == 0 || whitehole.bindingNonce == 0 ||
        whitehole.address.is6 != (whitehole.family == ExternalAddressFamily::ipv6))
    {
      return false;
    }
    if (tuples.emplace(WhiteholeTupleKey(whitehole)).second == false)
    {
      return false;
    }
  }
  return true;
}

template <typename S>
static void serialize(S&& serializer, Whitehole& need)
{
  serializer.value1b(need.transport);
  serializer.value1b(need.family);
  serializer.value1b(need.source);
  serializer.value1b(need.hasAddress);
  serializer.object(need.address);
  serializer.value2b(need.sourcePort);
  serializer.value8b(need.bindingNonce);
}

class DistributableExternalSubnet {
public:

  uint128_t uuid = 0;
  String name;
  RoutablePrefixKind kind = RoutablePrefixKind::BGP;
  IPPrefix subnet;
  IPPrefix deliverySubnet;
  ExternalSubnetRouting routing = ExternalSubnetRouting::switchboardBGP;
  ExternalSubnetUsage usage = ExternalSubnetUsage::wormholes;
  RoutableIngressScope ingressScope = RoutableIngressScope::switchboardFleet;
  uint128_t machineUUID = 0;
  String providerPool;
  String providerAllocationID;
  String providerAssociationID;
  bool releaseOnRemove = false;
};

template <typename S>
static void serialize(S&& serializer, DistributableExternalSubnet& subnet)
{
  serializer.value16b(subnet.uuid);
  serializer.text1b(subnet.name, UINT32_MAX);
  serializer.value1b(subnet.kind);
  serializer.object(subnet.subnet);
  serializer.object(subnet.deliverySubnet);
  serializer.value1b(subnet.routing);
  serializer.value1b(subnet.usage);
  serializer.value1b(subnet.ingressScope);
  serializer.value16b(subnet.machineUUID);
  serializer.text1b(subnet.providerPool, UINT32_MAX);
  serializer.text1b(subnet.providerAllocationID, UINT32_MAX);
  serializer.text1b(subnet.providerAssociationID, UINT32_MAX);
  serializer.value1b(subnet.releaseOnRemove);
}

class ProdigyPendingElasticAddressRelease {
public:

  constexpr static uint8_t currentVersion = 1;

  uint8_t version = currentVersion;
  uint64_t operationID = 0;
  uint64_t transitionGeneration = 0;
  uint128_t transactionNonce = 0;
  DistributableExternalSubnet prefix;
  uint32_t attempts = 0;
  int64_t nextAttemptMs = 0;
  String lastFailure;

  bool operator==(const ProdigyPendingElasticAddressRelease& other) const
  {
    return version == other.version && operationID == other.operationID &&
           transitionGeneration == other.transitionGeneration &&
           transactionNonce == other.transactionNonce &&
           prefix.uuid == other.prefix.uuid && prefix.name.equals(other.prefix.name) &&
           prefix.kind == other.prefix.kind && prefix.subnet.equals(other.prefix.subnet) &&
           prefix.deliverySubnet.equals(other.prefix.deliverySubnet) &&
           prefix.routing == other.prefix.routing && prefix.usage == other.prefix.usage &&
           prefix.ingressScope == other.prefix.ingressScope &&
           prefix.machineUUID == other.prefix.machineUUID &&
           prefix.providerPool.equals(other.prefix.providerPool) &&
           prefix.providerAllocationID.equals(other.prefix.providerAllocationID) &&
           prefix.providerAssociationID.equals(other.prefix.providerAssociationID) &&
           prefix.releaseOnRemove == other.prefix.releaseOnRemove &&
           attempts == other.attempts && nextAttemptMs == other.nextAttemptMs &&
           lastFailure.equals(other.lastFailure);
  }

  bool operator!=(const ProdigyPendingElasticAddressRelease& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyPendingElasticAddressRelease& release)
{
  serializer.value1b(release.version);
  serializer.value8b(release.operationID);
  serializer.value8b(release.transitionGeneration);
  serializer.value16b(release.transactionNonce);
  serializer.object(release.prefix);
  serializer.value4b(release.attempts);
  serializer.value8b(release.nextAttemptMs);
  serializer.text1b(release.lastFailure, UINT32_MAX);
}

class RoutableSubnetRegistration {
public:

  DistributableExternalSubnet subnet;
  ExternalAddressFamily family = ExternalAddressFamily::ipv4;
  ElasticPrefixIntent elasticIntent = ElasticPrefixIntent::create;
  String requestedAddress;
  bool success = false;
  bool created = false;
  String failure;
};

template <typename S>
static void serialize(S&& serializer, RoutableSubnetRegistration& payload)
{
  serializer.object(payload.subnet);
  serializer.value1b(payload.family);
  serializer.value1b(payload.elasticIntent);
  serializer.text1b(payload.requestedAddress, UINT32_MAX);
  serializer.value1b(payload.success);
  serializer.value1b(payload.created);
  serializer.text1b(payload.failure, UINT32_MAX);
}

class ProdigyPendingElasticAddressAssignment {
public:

  constexpr static uint8_t currentVersion = 1;

  uint8_t version = currentVersion;
  uint64_t operationID = 0;
  uint64_t transitionGeneration = 0;
  uint128_t transactionNonce = 0;
  uint128_t machineUUID = 0;
  String machineCloudID;
  IPPrefix expectedDeliveryPrefix;
  RoutableSubnetRegistration registration;
  String providerPlan;
  String providerPlanBindingDigest;
  bool compensating = false;
  uint32_t attempts = 0;
  int64_t nextAttemptMs = 0;
  String lastFailure;

  bool operator==(const ProdigyPendingElasticAddressAssignment& other) const
  {
    return version == other.version && operationID == other.operationID &&
           transitionGeneration == other.transitionGeneration &&
           transactionNonce == other.transactionNonce && machineUUID == other.machineUUID &&
           machineCloudID.equals(other.machineCloudID) &&
           expectedDeliveryPrefix.equals(other.expectedDeliveryPrefix) &&
           registration.subnet.uuid == other.registration.subnet.uuid &&
           registration.subnet.name.equals(other.registration.subnet.name) &&
           registration.subnet.kind == other.registration.subnet.kind &&
           registration.subnet.subnet.equals(other.registration.subnet.subnet) &&
           registration.subnet.deliverySubnet.equals(other.registration.subnet.deliverySubnet) &&
           registration.subnet.routing == other.registration.subnet.routing &&
           registration.subnet.usage == other.registration.subnet.usage &&
           registration.subnet.ingressScope == other.registration.subnet.ingressScope &&
           registration.subnet.machineUUID == other.registration.subnet.machineUUID &&
           registration.subnet.providerPool.equals(other.registration.subnet.providerPool) &&
           registration.subnet.providerAllocationID.equals(other.registration.subnet.providerAllocationID) &&
           registration.subnet.providerAssociationID.equals(other.registration.subnet.providerAssociationID) &&
           registration.subnet.releaseOnRemove == other.registration.subnet.releaseOnRemove &&
           registration.family == other.registration.family &&
           registration.elasticIntent == other.registration.elasticIntent &&
           registration.requestedAddress.equals(other.registration.requestedAddress) &&
           registration.success == other.registration.success &&
           registration.created == other.registration.created &&
           registration.failure.equals(other.registration.failure) &&
           providerPlan.equals(other.providerPlan) &&
           providerPlanBindingDigest.equals(other.providerPlanBindingDigest) &&
           compensating == other.compensating &&
           attempts == other.attempts && nextAttemptMs == other.nextAttemptMs &&
           lastFailure.equals(other.lastFailure);
  }

  bool operator!=(const ProdigyPendingElasticAddressAssignment& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyPendingElasticAddressAssignment& assignment)
{
  serializer.value1b(assignment.version);
  serializer.value8b(assignment.operationID);
  serializer.value8b(assignment.transitionGeneration);
  serializer.value16b(assignment.transactionNonce);
  serializer.value16b(assignment.machineUUID);
  serializer.text1b(assignment.machineCloudID, UINT32_MAX);
  serializer.object(assignment.expectedDeliveryPrefix);
  serializer.object(assignment.registration);
  serializer.text1b(assignment.providerPlan, UINT32_MAX);
  serializer.text1b(assignment.providerPlanBindingDigest, UINT32_MAX);
  serializer.value1b(assignment.compensating);
  serializer.value4b(assignment.attempts);
  serializer.value8b(assignment.nextAttemptMs);
  serializer.text1b(assignment.lastFailure, UINT32_MAX);
}

class RoutableSubnetUnregistration {
public:

  String name;
  bool success = false;
  bool removed = false;
  String failure;
};

template <typename S>
static void serialize(S&& serializer, RoutableSubnetUnregistration& payload)
{
  serializer.text1b(payload.name, UINT32_MAX);
  serializer.value1b(payload.success);
  serializer.value1b(payload.removed);
  serializer.text1b(payload.failure, UINT32_MAX);
}

class RoutableSubnetRegistryReport {
public:

  Vector<DistributableExternalSubnet> subnets;
  bool success = false;
  String failure;
};

template <typename S>
static void serialize(S&& serializer, RoutableSubnetRegistryReport& payload)
{
  serializer.object(payload.subnets);
  serializer.value1b(payload.success);
  serializer.text1b(payload.failure, UINT32_MAX);
}

class SwitchboardOverlayMachineRoute {
public:

  // For overlay routes this is { datacenterFragment:8, machineFragment:24 }.
  // The field name is retained for the wire format and existing map layout.
  uint32_t machineFragment = 0;
  IPAddress nextHop = {};
  IPAddress sourceAddress = {};
  bool useGatewayMAC = false;
  String nextHopMAC;

  bool operator==(const SwitchboardOverlayMachineRoute& other) const
  {
    return machineFragment == other.machineFragment && nextHop.equals(other.nextHop) && sourceAddress.equals(other.sourceAddress) && useGatewayMAC == other.useGatewayMAC && nextHopMAC.equals(other.nextHopMAC);
  }

  bool operator!=(const SwitchboardOverlayMachineRoute& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, SwitchboardOverlayMachineRoute& route)
{
  serializer.value4b(route.machineFragment);
  serializer.object(route.nextHop);
  serializer.object(route.sourceAddress);
  serializer.value1b(route.useGatewayMAC);
  serializer.text1b(route.nextHopMAC, UINT32_MAX);
  // Retired cross-cluster MASQUE local-container redirect fragment. Writers
  // emit zero; a reader rejects any other value. The byte layout is unchanged.
  uint8_t retiredLocalContainerRedirectFragment = 0;
  serializer.value1b(retiredLocalContainerRedirectFragment);
  if constexpr (requires { serializer.adapter().isCompletedSuccessfully(); })
    if (retiredLocalContainerRedirectFragment != 0)
      serializer.adapter().error(bitsery::ReaderError::InvalidData);
}

class SwitchboardOverlayHostedIngressRoute {
public:

  IPPrefix prefix;
  // Same full overlay identity as SwitchboardOverlayMachineRoute.
  uint32_t machineFragment = 0;

  bool operator==(const SwitchboardOverlayHostedIngressRoute& other) const
  {
    return machineFragment == other.machineFragment && prefix.equals(other.prefix);
  }

  bool operator!=(const SwitchboardOverlayHostedIngressRoute& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, SwitchboardOverlayHostedIngressRoute& route)
{
  serializer.object(route.prefix);
  serializer.value4b(route.machineFragment);
}

class SwitchboardOverlayRoutingConfig {
public:

  bool containerNetworkViaOverlay = false;
  Vector<IPPrefix> overlaySubnets;
  Vector<SwitchboardOverlayMachineRoute> machineRoutes;
  Vector<SwitchboardOverlayHostedIngressRoute> hostedIngressRoutes;

  bool operator==(const SwitchboardOverlayRoutingConfig& other) const
  {
    if (containerNetworkViaOverlay != other.containerNetworkViaOverlay || overlaySubnets.size() != other.overlaySubnets.size() || machineRoutes.size() != other.machineRoutes.size() || hostedIngressRoutes.size() != other.hostedIngressRoutes.size())
    {
      return false;
    }

    for (uint32_t index = 0; index < overlaySubnets.size(); ++index)
    {
      if (overlaySubnets[index].equals(other.overlaySubnets[index]) == false)
      {
        return false;
      }
    }

    for (uint32_t index = 0; index < machineRoutes.size(); ++index)
    {
      if (machineRoutes[index] != other.machineRoutes[index])
      {
        return false;
      }
    }

    for (uint32_t index = 0; index < hostedIngressRoutes.size(); ++index)
    {
      if (hostedIngressRoutes[index] != other.hostedIngressRoutes[index])
      {
        return false;
      }
    }

    return true;
  }

  bool operator!=(const SwitchboardOverlayRoutingConfig& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, SwitchboardOverlayRoutingConfig& config)
{
  serializer.value1b(config.containerNetworkViaOverlay);
  serializer.container(config.overlaySubnets, UINT32_MAX);
  serializer.container(config.machineRoutes, UINT32_MAX);
  serializer.container(config.hostedIngressRoutes, UINT32_MAX);
}

class MachineConfig {
public:

  enum class MachineKind : uint8_t {
    bareMetal = 0,
    vm = 1
  };

  MachineKind kind = MachineKind::bareMetal;
  String slug;
  String ipxeScriptURL;
  String vmImageURI;
  String gcpInstanceTemplate;
  String gcpInstanceTemplateSpot;
  String providerMachineType;
  MachineSchemaCpuCapability cpu;

  // These are total machine resources for this machine type. The distributable
  // pool can be smaller after ownership limits and Prodigy/OS reserves.
  uint32_t nLogicalCores;
  uint32_t nMemoryMB;
  uint32_t nStorageMB;
  bool providesHostPublic4 = false;
  bool providesHostPublic6 = false;
};

template <typename S>
static void serialize(S&& serializer, MachineConfig& config)
{
  serializer.value1b(config.kind);
  serializer.text1b(config.slug, UINT32_MAX);
  serializer.text1b(config.ipxeScriptURL, UINT32_MAX);
  serializer.text1b(config.vmImageURI, UINT32_MAX);
  serializer.text1b(config.gcpInstanceTemplate, UINT32_MAX);
  serializer.text1b(config.gcpInstanceTemplateSpot, UINT32_MAX);
  serializer.text1b(config.providerMachineType, UINT32_MAX);
  serializer.object(config.cpu);
  serializer.value4b(config.nLogicalCores);
  serializer.value4b(config.nMemoryMB);
  serializer.value4b(config.nStorageMB);
  serializer.value1b(config.providesHostPublic4);
  serializer.value1b(config.providesHostPublic6);
}

static inline bool machineConfigProvidesHostPublicFamily(const MachineConfig& config, ExternalAddressFamily family)
{
  return (family == ExternalAddressFamily::ipv4) ? config.providesHostPublic4 : config.providesHostPublic6;
}

enum class ClusterMachineSource : uint8_t {

  adopted = 0,
  created = 1
};

enum class ClusterMachineBacking : uint8_t {

  owned = 0,
  cloud = 1
};

static inline const char *clusterMachineBackingName(ClusterMachineBacking backing)
{
  switch (backing)
  {
    case ClusterMachineBacking::owned:
      {
        return "owned";
      }
    case ClusterMachineBacking::cloud:
      {
        return "cloud";
      }
  }

  return "unknown";
}

enum class ClusterMachineOwnershipMode : uint8_t {

  wholeMachine = 0,
  hardCaps = 1,
  percentages = 2
};

class ClusterMachineOwnership {
public:

  ClusterMachineOwnershipMode mode = ClusterMachineOwnershipMode::wholeMachine;

  uint32_t nLogicalCoresCap = 0;
  uint32_t nMemoryMBCap = 0;
  uint32_t nStorageMBCap = 0;

  uint16_t nLogicalCoresBasisPoints = 0;
  uint16_t nMemoryBasisPoints = 0;
  uint16_t nStorageBasisPoints = 0;

  bool operator==(const ClusterMachineOwnership& other) const
  {
    return mode == other.mode && nLogicalCoresCap == other.nLogicalCoresCap && nMemoryMBCap == other.nMemoryMBCap && nStorageMBCap == other.nStorageMBCap && nLogicalCoresBasisPoints == other.nLogicalCoresBasisPoints && nMemoryBasisPoints == other.nMemoryBasisPoints && nStorageBasisPoints == other.nStorageBasisPoints;
  }

  bool operator!=(const ClusterMachineOwnership& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, ClusterMachineOwnership& ownership)
{
  serializer.value1b(ownership.mode);
  serializer.value4b(ownership.nLogicalCoresCap);
  serializer.value4b(ownership.nMemoryMBCap);
  serializer.value4b(ownership.nStorageMBCap);
  serializer.value2b(ownership.nLogicalCoresBasisPoints);
  serializer.value2b(ownership.nMemoryBasisPoints);
  serializer.value2b(ownership.nStorageBasisPoints);
}

class ClusterMachineCloud {
public:

  String schema;
  String providerMachineType;
  String cloudID;

  bool operator==(const ClusterMachineCloud& other) const
  {
    return schema.equals(other.schema) && providerMachineType.equals(other.providerMachineType) && cloudID.equals(other.cloudID);
  }

  bool operator!=(const ClusterMachineCloud& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, ClusterMachineCloud& cloud)
{
  serializer.text1b(cloud.schema, UINT32_MAX);
  serializer.text1b(cloud.providerMachineType, UINT32_MAX);
  serializer.text1b(cloud.cloudID, UINT32_MAX);
}

class ClusterMachinePeerAddress {
public:

  String address;
  uint8_t cidr = 0;
  String gateway;

  bool operator==(const ClusterMachinePeerAddress& other) const
  {
    return address.equals(other.address) && cidr == other.cidr && gateway.equals(other.gateway);
  }

  bool operator!=(const ClusterMachinePeerAddress& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, ClusterMachinePeerAddress& peerAddress)
{
  serializer.text1b(peerAddress.address, UINT32_MAX);
  serializer.value1b(peerAddress.cidr);
  serializer.text1b(peerAddress.gateway, UINT32_MAX);
}

class ClusterMachineSSH {
public:

  String address;
  uint16_t port = 22;
  String user;
  String privateKeyPath;
  String hostPublicKeyOpenSSH;

  bool operator==(const ClusterMachineSSH& other) const
  {
    return address.equals(other.address) && port == other.port && user.equals(other.user) && privateKeyPath.equals(other.privateKeyPath) && hostPublicKeyOpenSSH.equals(other.hostPublicKeyOpenSSH);
  }

  bool operator!=(const ClusterMachineSSH& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, ClusterMachineSSH& ssh)
{
  serializer.text1b(ssh.address, UINT32_MAX);
  serializer.value2b(ssh.port);
  serializer.text1b(ssh.user, UINT32_MAX);
  serializer.text1b(ssh.privateKeyPath, UINT32_MAX);
  serializer.text1b(ssh.hostPublicKeyOpenSSH, UINT32_MAX);
}

class ClusterMachineAddress {
public:

  String address;
  uint8_t cidr = 0;
  String gateway;

  bool operator==(const ClusterMachineAddress& other) const
  {
    return address.equals(other.address) && cidr == other.cidr && gateway.equals(other.gateway);
  }

  bool operator!=(const ClusterMachineAddress& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, ClusterMachineAddress& address)
{
  serializer.text1b(address.address, UINT32_MAX);
  serializer.value1b(address.cidr);
  serializer.text1b(address.gateway, UINT32_MAX);
}

class ClusterMachineAddresses {
public:

  Vector<ClusterMachineAddress> privateAddresses;
  Vector<ClusterMachineAddress> publicAddresses;

  bool operator==(const ClusterMachineAddresses& other) const
  {
    if (privateAddresses.size() != other.privateAddresses.size() || publicAddresses.size() != other.publicAddresses.size())
    {
      return false;
    }

    for (uint32_t index = 0; index < privateAddresses.size(); ++index)
    {
      if (privateAddresses[index] != other.privateAddresses[index])
      {
        return false;
      }
    }

    for (uint32_t index = 0; index < publicAddresses.size(); ++index)
    {
      if (publicAddresses[index] != other.publicAddresses[index])
      {
        return false;
      }
    }

    return true;
  }

  bool operator!=(const ClusterMachineAddresses& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, ClusterMachineAddresses& addresses)
{
  serializer.container(addresses.privateAddresses, UINT32_MAX, [](S& serializer, ClusterMachineAddress& value) {
    serializer.object(value);
  });
  serializer.container(addresses.publicAddresses, UINT32_MAX, [](S& serializer, ClusterMachineAddress& value) {
    serializer.object(value);
  });
}

class ClusterMachine {
public:

  ClusterMachineSource source = ClusterMachineSource::adopted;
  ClusterMachineBacking backing = ClusterMachineBacking::owned;
  MachineConfig::MachineKind kind = MachineConfig::MachineKind::vm;
  MachineLifetime lifetime = MachineLifetime::reserved;
  bool isBrain = false;

  bool hasCloud = false;
  ClusterMachineCloud cloud;
  ClusterMachineSSH ssh;
  ClusterMachineAddresses addresses;
  Vector<ClusterMachinePeerAddress> peerAddresses;

  uint128_t uuid = 0;
  uint32_t rackUUID = 0;
  int64_t creationTimeMs = 0;
  bool hasInternetAccess = false;

  uint32_t totalLogicalCores = 0;
  uint32_t totalMemoryMB = 0;
  uint32_t totalStorageMB = 0;
  MachineHardwareProfile hardware;
  String vmImageURI;

  ClusterMachineOwnership ownership;
  uint32_t ownedLogicalCores = 0;
  uint32_t ownedMemoryMB = 0;
  uint32_t ownedStorageMB = 0;

  static bool parseIPAddressLiteral(const String& text, IPAddress& address)
  {
    String ownedText = {};
    ownedText.assign(text);

    struct in_addr parsedIPv4 = {};
    if (inet_pton(AF_INET, ownedText.c_str(), &parsedIPv4) == 1)
    {
      address = {};
      address.v4 = parsedIPv4.s_addr;
      address.is6 = false;
      return true;
    }

    struct in6_addr address6 = {};
    if (inet_pton(AF_INET6, ownedText.c_str(), &address6) == 1)
    {
      address = {};
      memcpy(address.v6, &address6, sizeof(address6));
      address.is6 = true;
      return true;
    }

    return false;
  }

  static uint32_t hashIdentityBytes(const uint8_t *bytes, uint64_t size)
  {
    uint32_t hash = 0;

    for (uint64_t index = 0; index < size; ++index)
    {
      hash = (hash * 131u) + bytes[index];
    }

    if (hash == 0)
    {
      hash = 1;
    }

    return hash;
  }

  static bool renderIPAddressLiteral(const IPAddress& address, String& text)
  {
    char buffer[INET6_ADDRSTRLEN] = {};

    if (address.is6)
    {
      if (inet_ntop(AF_INET6, address.v6, buffer, sizeof(buffer)) == nullptr)
      {
        return false;
      }
    }
    else
    {
      if (inet_ntop(AF_INET, &address.v4, buffer, sizeof(buffer)) == nullptr)
      {
        return false;
      }
    }

    text.assign(buffer);
    return true;
  }

  bool resolvePrivate4(uint32_t& resolvedPrivate4) const
  {
    for (const ClusterMachineAddress& candidate : addresses.privateAddresses)
    {
      if (candidate.address.size() == 0)
      {
        continue;
      }

      struct in_addr parsedIPv4 = {};
      String privateAddressText = {};
      privateAddressText.assign(candidate.address);
      if (inet_pton(AF_INET, privateAddressText.c_str(), &parsedIPv4) == 1)
      {
        resolvedPrivate4 = parsedIPv4.s_addr;
        return true;
      }
    }

    return false;
  }

  bool resolvePrivate4Gateway(uint32_t& resolvedGatewayPrivate4) const
  {
    for (const ClusterMachineAddress& candidate : addresses.privateAddresses)
    {
      if (candidate.address.size() == 0 || candidate.gateway.size() == 0)
      {
        continue;
      }

      struct in_addr parsedIPv4 = {};
      struct in_addr parsedGatewayIPv4 = {};
      String privateAddressText = {};
      String gatewayText = {};
      privateAddressText.assign(candidate.address);
      gatewayText.assign(candidate.gateway);
      if (inet_pton(AF_INET, privateAddressText.c_str(), &parsedIPv4) == 1 && inet_pton(AF_INET, gatewayText.c_str(), &parsedGatewayIPv4) == 1)
      {
        resolvedGatewayPrivate4 = parsedGatewayIPv4.s_addr;
        return true;
      }
    }

    return false;
  }

  bool resolvePeerAddressCandidate(const ClusterMachinePeerAddress& candidate, IPAddress& resolvedAddress, String *resolvedAddressText = nullptr) const
  {
    resolvedAddress = {};

    if (candidate.address.size() == 0 || parseIPAddressLiteral(candidate.address, resolvedAddress) == false)
    {
      return false;
    }

    if (resolvedAddressText)
    {
      resolvedAddressText->assign(candidate.address);
    }

    return true;
  }

  bool peerAddressMatches(const IPAddress& address, const String *addressText = nullptr) const
  {
    if (address.isNull())
    {
      return false;
    }

    auto matchesLiteral = [&](const String& literal) -> bool {
      if (literal.size() == 0)
      {
        return false;
      }

      if (addressText && literal.equals(*addressText))
      {
        return true;
      }

      IPAddress parsed = {};
      return parseIPAddressLiteral(literal, parsed) && parsed.equals(address);
    };

    for (const ClusterMachinePeerAddress& candidate : peerAddresses)
    {
      if (matchesLiteral(candidate.address))
      {
        return true;
      }
    }

    for (const ClusterMachineAddress& candidate : addresses.privateAddresses)
    {
      if (matchesLiteral(candidate.address))
      {
        return true;
      }
    }

    for (const ClusterMachineAddress& candidate : addresses.publicAddresses)
    {
      if (matchesLiteral(candidate.address))
      {
        return true;
      }
    }

    if (matchesLiteral(ssh.address))
    {
      return true;
    }

    if (address.is6 == false)
    {
      uint32_t resolvedPrivate4 = 0;
      if (resolvePrivate4(resolvedPrivate4) && resolvedPrivate4 == address.v4)
      {
        return true;
      }
    }

    return false;
  }

  bool resolvePeerAddress(IPAddress& resolvedAddress, String *resolvedAddressText = nullptr) const
  {
    auto tryTextAddress = [&](const String& text) -> bool {
      if (text.size() == 0)
      {
        return false;
      }

      if (parseIPAddressLiteral(text, resolvedAddress) == false)
      {
        return false;
      }

      if (resolvedAddressText)
      {
        resolvedAddressText->assign(text);
      }

      return true;
    };

    for (const ClusterMachinePeerAddress& candidate : peerAddresses)
    {
      if (tryTextAddress(candidate.address))
      {
        return true;
      }
    }

    for (const ClusterMachineAddress& candidate : addresses.privateAddresses)
    {
      if (tryTextAddress(candidate.address))
      {
        return true;
      }
    }

    // `ssh.address` can carry an external route used by Mothership. For
    // brain-to-brain traffic, only fall back to it after private connectivity.
    if (tryTextAddress(ssh.address))
    {
      return true;
    }

    for (const ClusterMachineAddress& candidate : addresses.publicAddresses)
    {
      if (tryTextAddress(candidate.address))
      {
        return true;
      }
    }

    return false;
  }

  bool sameIdentityAs(const ClusterMachine& other) const
  {
    if (uuid != 0 && other.uuid != 0)
    {
      return uuid == other.uuid;
    }

    IPAddress resolvedAddress = {};
    bool havePeerAddress = resolvePeerAddress(resolvedAddress);
    if (havePeerAddress && other.peerAddressMatches(resolvedAddress))
    {
      return true;
    }

    IPAddress otherResolvedAddress = {};
    bool otherHasPeerAddress = other.resolvePeerAddress(otherResolvedAddress);
    if (otherHasPeerAddress && peerAddressMatches(otherResolvedAddress))
    {
      return true;
    }

    if (cloudPresent() && other.cloudPresent() && cloud.cloudID.size() > 0 && other.cloud.cloudID.size() > 0 && cloud.cloudID.equals(other.cloud.cloudID))
    {
      return true;
    }

    if (ssh.address.size() > 0 && other.ssh.address.size() > 0 && ssh.address.equals(other.ssh.address))
    {
      return true;
    }

    uint32_t resolvedPrivate4 = 0;
    uint32_t otherResolvedPrivate4 = 0;
    if ((havePeerAddress == false || otherHasPeerAddress == false) && resolvePrivate4(resolvedPrivate4) && other.resolvePrivate4(otherResolvedPrivate4) && resolvedPrivate4 == otherResolvedPrivate4)
    {
      return true;
    }

    return false;
  }

  bool operator==(const ClusterMachine& other) const
  {
    if (cloudPresent() != other.cloudPresent())
    {
      return false;
    }

    if (peerAddresses.size() != other.peerAddresses.size())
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

    return source == other.source && backing == other.backing && kind == other.kind && lifetime == other.lifetime && isBrain == other.isBrain && (cloudPresent() == false || cloud == other.cloud) && ssh == other.ssh && addresses == other.addresses && uuid == other.uuid && rackUUID == other.rackUUID && creationTimeMs == other.creationTimeMs && hasInternetAccess == other.hasInternetAccess && totalLogicalCores == other.totalLogicalCores && totalMemoryMB == other.totalMemoryMB && totalStorageMB == other.totalStorageMB && hardware == other.hardware && vmImageURI.equals(other.vmImageURI) && ownership == other.ownership && ownedLogicalCores == other.ownedLogicalCores && ownedMemoryMB == other.ownedMemoryMB && ownedStorageMB == other.ownedStorageMB;
  }

  bool operator!=(const ClusterMachine& other) const
  {
    return (*this == other) == false;
  }

  bool preservesIdentityAndConfigurationForRackUpdate(const ClusterMachine& other) const
  {
    if (uuid == 0 || uuid != other.uuid)
    {
      return false;
    }

    if (peerAddresses.size() != other.peerAddresses.size())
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

    return source == other.source && backing == other.backing && kind == other.kind &&
           lifetime == other.lifetime && isBrain == other.isBrain &&
           cloudPresent() == other.cloudPresent() &&
           (cloudPresent() == false || cloud == other.cloud) && ssh == other.ssh &&
           addresses == other.addresses && creationTimeMs == other.creationTimeMs &&
           vmImageURI == other.vmImageURI && ownership == other.ownership;
  }

  void renderIdentityLabel(String& label) const
  {
    label.clear();

    if (cloudPresent() && cloud.cloudID.size() > 0)
    {
      label.assign(cloud.cloudID);
      return;
    }

    for (const ClusterMachineAddress& candidate : addresses.privateAddresses)
    {
      if (candidate.address.size() > 0)
      {
        label.assign(candidate.address);
        return;
      }
    }

    if (ssh.address.size() > 0)
    {
      label.assign(ssh.address);
      return;
    }

    for (const ClusterMachineAddress& candidate : addresses.publicAddresses)
    {
      if (candidate.address.size() > 0)
      {
        label.assign(candidate.address);
        return;
      }
    }

    if (creationTimeMs > 0)
    {
      label.snprintf<"machine-{itoa}"_ctv>(creationTimeMs);
      return;
    }

    label.assign("unknown-machine"_ctv);
  }

  bool cloudPresent(void) const
  {
    return hasCloud || cloud.schema.size() > 0 || cloud.providerMachineType.size() > 0 || cloud.cloudID.size() > 0;
  }
};

template <typename S>
static void serialize(S&& serializer, ClusterMachine& machine)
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
  serializer.container(machine.peerAddresses, UINT32_MAX, [](S& serializer, ClusterMachinePeerAddress& value) {
    serializer.object(value);
  });
  serializer.value16b(machine.uuid);
  serializer.value4b(machine.rackUUID);
  serializer.value8b(machine.creationTimeMs);
  serializer.value1b(machine.hasInternetAccess);
  serializer.value4b(machine.totalLogicalCores);
  serializer.value4b(machine.totalMemoryMB);
  serializer.value4b(machine.totalStorageMB);
  serializer.object(machine.hardware);
  serializer.text1b(machine.vmImageURI, UINT32_MAX);
  serializer.object(machine.ownership);
  serializer.value4b(machine.ownedLogicalCores);
  serializer.value4b(machine.ownedMemoryMB);
  serializer.value4b(machine.ownedStorageMB);
}

class ClusterTopology {
public:

  uint64_t version = 0;
  Vector<ClusterMachine> machines;

  bool operator==(const ClusterTopology& other) const
  {
    if (version != other.version || machines.size() != other.machines.size())
    {
      return false;
    }

    for (uint32_t index = 0; index < machines.size(); ++index)
    {
      if (machines[index] != other.machines[index])
      {
        return false;
      }
    }

    return true;
  }

  bool operator!=(const ClusterTopology& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, ClusterTopology& topology)
{
  serializer.value8b(topology.version);
  serializer.object(topology.machines);
}

static inline bool prodigyNormalizeClusterMachinePeerAddress(const ClusterMachinePeerAddress& input, ClusterMachinePeerAddress& normalized)
{
  normalized = {};

  IPAddress address = {};
  if (input.address.size() == 0 || ClusterMachine::parseIPAddressLiteral(input.address, address) == false)
  {
    return false;
  }

  if (ClusterMachine::renderIPAddressLiteral(address, normalized.address) == false)
  {
    return false;
  }

  uint8_t maxCidr = address.is6 ? uint8_t(128) : uint8_t(32);
  normalized.cidr = input.cidr > maxCidr ? maxCidr : input.cidr;

  if (input.gateway.size() > 0)
  {
    IPAddress gateway = {};
    if (ClusterMachine::parseIPAddressLiteral(input.gateway, gateway) == false || gateway.is6 != address.is6 || ClusterMachine::renderIPAddressLiteral(gateway, normalized.gateway) == false)
    {
      return false;
    }
  }

  return true;
}

static inline bool prodigyClusterMachinePeerAddressIsPrivate(const ClusterMachinePeerAddress& candidate)
{
  ClusterMachinePeerAddress normalized = {};
  if (prodigyNormalizeClusterMachinePeerAddress(candidate, normalized) == false)
  {
    return false;
  }

  IPAddress address = {};
  if (ClusterMachine::parseIPAddressLiteral(normalized.address, address) == false)
  {
    return false;
  }

  if (address.is6)
  {
    return (address.v6[0] & 0xfe) == 0xfc;
  }

  uint32_t hostOrder = ntohl(address.v4);
  return (hostOrder & 0xff000000u) == 0x0a000000u || (hostOrder & 0xfff00000u) == 0xac100000u || (hostOrder & 0xffff0000u) == 0xc0a80000u;
}

static inline bool prodigyClusterMachinePeerAddressSubnetKey(const ClusterMachinePeerAddress& candidate, String& subnetKey, bool privateOnly = false)
{
  subnetKey.clear();

  ClusterMachinePeerAddress normalized = {};
  if (prodigyNormalizeClusterMachinePeerAddress(candidate, normalized) == false || normalized.cidr == 0)
  {
    return false;
  }

  if (privateOnly && prodigyClusterMachinePeerAddressIsPrivate(normalized) == false)
  {
    return false;
  }

  IPAddress address = {};
  if (ClusterMachine::parseIPAddressLiteral(normalized.address, address) == false)
  {
    return false;
  }

  if (address.is6)
  {
    uint8_t masked[16] = {};
    memcpy(masked, address.v6, sizeof(masked));
    uint8_t bitsRemaining = normalized.cidr;
    for (uint32_t index = 0; index < 16; ++index)
    {
      if (bitsRemaining >= 8)
      {
        bitsRemaining -= 8;
        continue;
      }

      if (bitsRemaining == 0)
      {
        masked[index] = 0;
      }
      else
      {
        masked[index] &= uint8_t(0xffu << (8 - bitsRemaining));
        bitsRemaining = 0;
      }
    }

    IPAddress maskedAddress = {};
    memcpy(maskedAddress.v6, masked, sizeof(masked));
    maskedAddress.is6 = true;
    if (ClusterMachine::renderIPAddressLiteral(maskedAddress, subnetKey) == false)
    {
      subnetKey.clear();
      return false;
    }
  }
  else
  {
    uint32_t hostOrder = ntohl(address.v4);
    uint32_t mask = (normalized.cidr == 32) ? 0xffffffffu : (0xffffffffu << (32 - normalized.cidr));
    uint32_t maskedHostOrder = hostOrder & mask;

    IPAddress maskedAddress = {};
    maskedAddress.v4 = htonl(maskedHostOrder);
    maskedAddress.is6 = false;
    if (ClusterMachine::renderIPAddressLiteral(maskedAddress, subnetKey) == false)
    {
      subnetKey.clear();
      return false;
    }
  }

  subnetKey.append('/');
  String prefixText = {};
  prefixText.snprintf<"{itoa}"_ctv>(unsigned(normalized.cidr));
  subnetKey.append(prefixText);
  return true;
}

static inline void prodigyAppendUniqueClusterMachinePeerAddress(Vector<ClusterMachinePeerAddress>& candidates, const ClusterMachinePeerAddress& candidate)
{
  ClusterMachinePeerAddress normalized = {};
  if (prodigyNormalizeClusterMachinePeerAddress(candidate, normalized) == false)
  {
    return;
  }

  for (ClusterMachinePeerAddress& existing : candidates)
  {
    if (existing.address.equals(normalized.address))
    {
      if (existing.cidr == 0 || (normalized.cidr > 0 && normalized.cidr < existing.cidr))
      {
        existing.cidr = normalized.cidr;
      }

      if (existing.gateway.size() == 0 && normalized.gateway.size() > 0)
      {
        existing.gateway = normalized.gateway;
      }
      return;
    }
  }

  candidates.push_back(normalized);
}

static inline bool prodigyClusterMachinePeerAddressesEqual(const Vector<ClusterMachinePeerAddress>& lhs, const Vector<ClusterMachinePeerAddress>& rhs)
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

static inline bool prodigyNormalizeClusterMachineAddressLiteral(const String& input, String& normalized)
{
  normalized.clear();

  IPAddress address = {};
  if (input.size() == 0 || ClusterMachine::parseIPAddressLiteral(input, address) == false)
  {
    return false;
  }

  return ClusterMachine::renderIPAddressLiteral(address, normalized);
}

static inline bool prodigyNormalizeClusterMachineAddress(const ClusterMachineAddress& input, ClusterMachineAddress& normalized)
{
  normalized = {};

  IPAddress address = {};
  if (input.address.size() == 0 || ClusterMachine::parseIPAddressLiteral(input.address, address) == false)
  {
    return false;
  }

  if (ClusterMachine::renderIPAddressLiteral(address, normalized.address) == false)
  {
    return false;
  }

  uint8_t maxCidr = address.is6 ? uint8_t(128) : uint8_t(32);
  normalized.cidr = input.cidr > maxCidr ? maxCidr : input.cidr;

  if (input.gateway.size() > 0)
  {
    IPAddress gateway = {};
    if (ClusterMachine::parseIPAddressLiteral(input.gateway, gateway) == false || gateway.is6 != address.is6 || ClusterMachine::renderIPAddressLiteral(gateway, normalized.gateway) == false)
    {
      return false;
    }
  }

  return true;
}

static inline void prodigyAppendUniqueClusterMachineAddress(Vector<ClusterMachineAddress>& addresses, const ClusterMachineAddress& candidate)
{
  ClusterMachineAddress normalized = {};
  if (prodigyNormalizeClusterMachineAddress(candidate, normalized) == false)
  {
    return;
  }

  for (ClusterMachineAddress& existing : addresses)
  {
    if (existing.address.equals(normalized.address))
    {
      if (existing.cidr == 0 || (normalized.cidr > 0 && normalized.cidr < existing.cidr))
      {
        existing.cidr = normalized.cidr;
      }

      if (existing.gateway.size() == 0 && normalized.gateway.size() > 0)
      {
        existing.gateway = normalized.gateway;
      }
      return;
    }
  }

  addresses.push_back(normalized);
}

static inline void prodigyAppendUniqueClusterMachineAddress(Vector<ClusterMachineAddress>& addresses, const String& candidate, uint8_t cidr = 0, const String& gateway = {})
{
  ClusterMachineAddress address = {};
  address.address = candidate;
  address.cidr = cidr;
  address.gateway = gateway;
  prodigyAppendUniqueClusterMachineAddress(addresses, address);
}

static inline const ClusterMachineAddress *prodigyFirstClusterMachineAddress(const Vector<ClusterMachineAddress>& addresses)
{
  for (const ClusterMachineAddress& candidate : addresses)
  {
    if (candidate.address.size() > 0)
    {
      return &candidate;
    }
  }

  return nullptr;
}

static inline bool prodigyResolveFirstClusterMachineAddressLiteral(const Vector<ClusterMachineAddress>& addresses, String& literal)
{
  literal.clear();

  const ClusterMachineAddress *candidate = prodigyFirstClusterMachineAddress(addresses);
  if (candidate == nullptr)
  {
    return false;
  }

  literal.assign(candidate->address);
  return true;
}

static inline void prodigyAssignClusterMachineAddressesFromPeerCandidates(ClusterMachineAddresses& addresses, const Vector<ClusterMachinePeerAddress>& candidates)
{
  addresses.privateAddresses.clear();
  addresses.publicAddresses.clear();

  for (const ClusterMachinePeerAddress& candidate : candidates)
  {
    ClusterMachinePeerAddress normalized = {};
    if (prodigyNormalizeClusterMachinePeerAddress(candidate, normalized) == false)
    {
      continue;
    }

    if (prodigyClusterMachinePeerAddressIsPrivate(normalized))
    {
      prodigyAppendUniqueClusterMachineAddress(addresses.privateAddresses, normalized.address, normalized.cidr, normalized.gateway);
    }
    else
    {
      prodigyAppendUniqueClusterMachineAddress(addresses.publicAddresses, normalized.address, normalized.cidr, normalized.gateway);
    }
  }
}

static inline void prodigyCollectClusterMachinePeerAddresses(const ClusterMachine& machine, Vector<ClusterMachinePeerAddress>& candidates)
{
  candidates.clear();

  if (machine.peerAddresses.empty() == false)
  {
    for (const ClusterMachinePeerAddress& candidate : machine.peerAddresses)
    {
      prodigyAppendUniqueClusterMachinePeerAddress(candidates, candidate);
    }
    return;
  }

  for (const ClusterMachineAddress& address : machine.addresses.privateAddresses)
  {
    prodigyAppendUniqueClusterMachinePeerAddress(candidates, ClusterMachinePeerAddress {address.address, address.cidr, address.gateway});
  }

  for (const ClusterMachineAddress& address : machine.addresses.publicAddresses)
  {
    prodigyAppendUniqueClusterMachinePeerAddress(candidates, ClusterMachinePeerAddress {address.address, address.cidr, address.gateway});
  }

  if (machine.ssh.address.size() > 0)
  {
    prodigyAppendUniqueClusterMachinePeerAddress(candidates, ClusterMachinePeerAddress {machine.ssh.address, 0});
  }
}

static inline void prodigyNormalizeClusterTopologyPeerAddresses(ClusterTopology& topology)
{
  bytell_hash_map<String, uint32_t> privateSubnetCounts;
  bytell_hash_map<String, uint32_t> subnetCounts;
  Vector<Vector<ClusterMachinePeerAddress>> normalizedCandidates;
  Vector<uint8_t> machineHasExplicitPeerAddresses;
  normalizedCandidates.resize(topology.machines.size());
  machineHasExplicitPeerAddresses.resize(topology.machines.size());

  for (uint32_t machineIndex = 0; machineIndex < topology.machines.size(); ++machineIndex)
  {
    const ClusterMachine& machine = topology.machines[machineIndex];
    machineHasExplicitPeerAddresses[machineIndex] = machine.peerAddresses.empty() ? uint8_t(0) : uint8_t(1);
    prodigyCollectClusterMachinePeerAddresses(machine, normalizedCandidates[machineIndex]);

    Vector<String> seenPrivateSubnets;
    Vector<String> seenSubnets;
    for (const ClusterMachinePeerAddress& candidate : normalizedCandidates[machineIndex])
    {
      String privateSubnetKey = {};
      if (prodigyClusterMachinePeerAddressSubnetKey(candidate, privateSubnetKey, true))
      {
        bool duplicate = false;
        for (const String& existing : seenPrivateSubnets)
        {
          if (existing == privateSubnetKey)
          {
            duplicate = true;
            break;
          }
        }

        if (duplicate == false)
        {
          seenPrivateSubnets.push_back(privateSubnetKey);
          privateSubnetCounts[privateSubnetKey] += 1;
        }
      }

      String subnetKey = {};
      if (prodigyClusterMachinePeerAddressSubnetKey(candidate, subnetKey, false))
      {
        bool duplicate = false;
        for (const String& existing : seenSubnets)
        {
          if (existing == subnetKey)
          {
            duplicate = true;
            break;
          }
        }

        if (duplicate == false)
        {
          seenSubnets.push_back(subnetKey);
          subnetCounts[subnetKey] += 1;
        }
      }
    }
  }

  auto compareAddressLiterals = [](const String& lhs, const String& rhs) -> bool {
    return std::lexicographical_compare(lhs.data(), lhs.data() + lhs.size(), rhs.data(), rhs.data() + rhs.size());
  };

  for (uint32_t machineIndex = 0; machineIndex < topology.machines.size(); ++machineIndex)
  {
    Vector<ClusterMachinePeerAddress>& candidates = normalizedCandidates[machineIndex];

    std::sort(candidates.begin(), candidates.end(), [&](const ClusterMachinePeerAddress& lhs, const ClusterMachinePeerAddress& rhs) {
      String lhsPrivateSubnet = {};
      String rhsPrivateSubnet = {};
      uint32_t lhsPrivateSubnetCount = prodigyClusterMachinePeerAddressSubnetKey(lhs, lhsPrivateSubnet, true) ? privateSubnetCounts[lhsPrivateSubnet] : 0;
      uint32_t rhsPrivateSubnetCount = prodigyClusterMachinePeerAddressSubnetKey(rhs, rhsPrivateSubnet, true) ? privateSubnetCounts[rhsPrivateSubnet] : 0;
      if (lhsPrivateSubnetCount != rhsPrivateSubnetCount)
      {
        return lhsPrivateSubnetCount > rhsPrivateSubnetCount;
      }

      bool lhsIsPrivate = prodigyClusterMachinePeerAddressIsPrivate(lhs);
      bool rhsIsPrivate = prodigyClusterMachinePeerAddressIsPrivate(rhs);
      if (lhsIsPrivate != rhsIsPrivate)
      {
        return lhsIsPrivate;
      }

      String lhsSubnet = {};
      String rhsSubnet = {};
      uint32_t lhsSubnetCount = prodigyClusterMachinePeerAddressSubnetKey(lhs, lhsSubnet, false) ? subnetCounts[lhsSubnet] : 0;
      uint32_t rhsSubnetCount = prodigyClusterMachinePeerAddressSubnetKey(rhs, rhsSubnet, false) ? subnetCounts[rhsSubnet] : 0;
      if (lhsSubnetCount != rhsSubnetCount)
      {
        return lhsSubnetCount > rhsSubnetCount;
      }

      bool lhsHasPrefix = lhs.cidr > 0;
      bool rhsHasPrefix = rhs.cidr > 0;
      if (lhsHasPrefix != rhsHasPrefix)
      {
        return lhsHasPrefix;
      }

      if (lhs.address.equals(rhs.address) == false)
      {
        return compareAddressLiterals(lhs.address, rhs.address);
      }

      if (lhs.cidr != rhs.cidr)
      {
        return lhs.cidr < rhs.cidr;
      }

      return false;
    });

    if (machineHasExplicitPeerAddresses[machineIndex])
    {
      topology.machines[machineIndex].peerAddresses.clear();
      for (const ClusterMachinePeerAddress& candidate : candidates)
      {
        prodigyAppendUniqueClusterMachinePeerAddress(topology.machines[machineIndex].peerAddresses, candidate);
      }

      ClusterMachineAddresses normalizedAddresses = {};
      for (const ClusterMachineAddress& address : topology.machines[machineIndex].addresses.privateAddresses)
      {
        prodigyAppendUniqueClusterMachineAddress(normalizedAddresses.privateAddresses, address);
      }
      for (const ClusterMachineAddress& address : topology.machines[machineIndex].addresses.publicAddresses)
      {
        prodigyAppendUniqueClusterMachineAddress(normalizedAddresses.publicAddresses, address);
      }
      topology.machines[machineIndex].addresses = std::move(normalizedAddresses);
    }
    else
    {
      prodigyAssignClusterMachineAddressesFromPeerCandidates(topology.machines[machineIndex].addresses, candidates);
    }
  }
}

static inline uint32_t clusterTopologyBrainCount(const ClusterTopology& topology)
{
  uint32_t nBrains = 0;

  for (const ClusterMachine& machine : topology.machines)
  {
    if (machine.isBrain)
    {
      nBrains += 1;
    }
  }

  return nBrains;
}

static inline bool clusterTopologyBrainCountSatisfiesQuorum(uint32_t nBrains)
{
  return (nBrains >= 3) && ((nBrains % 2) == 1);
}

// The Neuron leaves the first cores of its CPU set to the host and never
// gives them to a container. The Brain derives a machine's owned cores from
// the same count, so it cannot admit a core the Neuron will not give; a
// cluster's machineReservedResources may only reserve more.
constexpr static uint32_t prodigyNeuronReservedLogicalCores = 2;

static inline uint32_t prodigyNeuronReservedLogicalCoreCount(uint32_t totalLogicalCores)
{
  return (totalLogicalCores > prodigyNeuronReservedLogicalCores) ? prodigyNeuronReservedLogicalCores : 0;
}

class ProdigyMachineReservedResources {
public:

  uint32_t logicalCores = 2;
  uint32_t memoryMB = 4096;
  uint32_t storageMB = 4096;

  bool operator==(const ProdigyMachineReservedResources& other) const
  {
    return logicalCores == other.logicalCores && memoryMB == other.memoryMB && storageMB == other.storageMB;
  }
};

constexpr static ProdigyMachineReservedResources prodigyMachineReservedResources = {};
constexpr static ProdigyMachineReservedResources prodigySmokeMachineReservedResources = {0, 0, 0};

static inline const char *prodigyMachineReservedResourcesProfileName(const ProdigyMachineReservedResources& resources)
{
  if (resources == prodigyMachineReservedResources)
  {
    return "production";
  }
  if (resources == prodigySmokeMachineReservedResources)
  {
    return "smoke";
  }
  return "custom";
}

template <typename S>
static void serialize(S&& serializer, ProdigyMachineReservedResources& resources)
{
  serializer.value4b(resources.logicalCores);
  serializer.value4b(resources.memoryMB);
  serializer.value4b(resources.storageMB);
}

class ProdigyContainerRuntimeLimits {
public:

  uint32_t maxPids = 4096; // every container cgroup's pids.max; plans never set it
  uint32_t maxIsolatedChildMemoryMB = 1024;
  uint32_t maxIsolatedChildCgroups = 64;
  // The background child gets this percentage of the container's memory, and
  // never less than minBackgroundChildMemoryMB.
  uint32_t maxBackgroundChildMemoryPercent = 50;
  uint32_t minBackgroundChildMemoryMB = 64;
  uint64_t maxCompressedBlobBytes = 4ULL * 1024ULL * 1024ULL * 1024ULL;
  uint64_t maxArtifactBytes = 4ULL * 1024ULL * 1024ULL * 1024ULL;
  uint64_t maxLaunchMetadataBytes = 64ULL * 1024ULL;
  uint64_t maxPendingCreateMarkerBytes = 256ULL;
  uint32_t maxLaunchMetadataArrayEntries = 256;
  uint32_t maxLaunchMetadataEntryBytes = 4096;
  uint32_t maxLaunchMetadataPathBytes = 4096;
  uint32_t maxLaunchMetadataArchitectureBytes = 64;
  uint32_t maxArtifactEntries = 65'536;
};

constexpr static ProdigyContainerRuntimeLimits prodigyContainerRuntimeLimits = {};

static inline uint32_t clusterMachineResolveDistributableResourcePool(uint32_t total, uint32_t reserve)
{
  return (total > reserve) ? (total - reserve) : 0;
}

static inline uint32_t clusterMachineResolvePercentageShare(uint32_t total, uint16_t basisPoints)
{
  if (total == 0)
  {
    return 0;
  }

  uint64_t scaled = (uint64_t(total) * uint64_t(basisPoints)) / 10'000ULL;
  if (scaled == 0)
  {
    scaled = 1;
  }

  return uint32_t(scaled);
}

static inline bool clusterMachineResolveOwnedResources(const ClusterMachineOwnership& ownership, uint32_t totalLogicalCores, uint32_t totalMemoryMB, uint32_t totalStorageMB, uint32_t& nLogicalCores, uint32_t& nMemoryMB, uint32_t& nStorageMB, const ProdigyMachineReservedResources& reservedResources, String *failure = nullptr)
{
  nLogicalCores = 0;
  nMemoryMB = 0;
  nStorageMB = 0;

  const uint32_t logicalCoresPool = clusterMachineResolveDistributableResourcePool(
      totalLogicalCores, std::max(reservedResources.logicalCores, prodigyNeuronReservedLogicalCoreCount(totalLogicalCores)));
  const uint32_t memoryMBPool = clusterMachineResolveDistributableResourcePool(totalMemoryMB, reservedResources.memoryMB);
  const uint32_t storageMBPool = clusterMachineResolveDistributableResourcePool(totalStorageMB, reservedResources.storageMB);

  switch (ownership.mode)
  {
    case ClusterMachineOwnershipMode::wholeMachine:
      {
        nLogicalCores = logicalCoresPool;
        nMemoryMB = memoryMBPool;
        nStorageMB = storageMBPool;
        return true;
      }
    case ClusterMachineOwnershipMode::hardCaps:
      {
        if (ownership.nLogicalCoresCap == 0 || ownership.nMemoryMBCap == 0 || ownership.nStorageMBCap == 0)
        {
          if (failure)
          {
            failure->assign("hardCaps ownership requires all resource caps"_ctv);
          }
          return false;
        }

        nLogicalCores = std::min(logicalCoresPool, ownership.nLogicalCoresCap);
        nMemoryMB = std::min(memoryMBPool, ownership.nMemoryMBCap);
        nStorageMB = std::min(storageMBPool, ownership.nStorageMBCap);
        return true;
      }
    case ClusterMachineOwnershipMode::percentages:
      {
        auto validBasisPoints = [](uint16_t basisPoints) -> bool {
          return basisPoints > 0 && basisPoints <= 10'000;
        };

        if (validBasisPoints(ownership.nLogicalCoresBasisPoints) == false || validBasisPoints(ownership.nMemoryBasisPoints) == false || validBasisPoints(ownership.nStorageBasisPoints) == false)
        {
          if (failure)
          {
            failure->assign("percentages ownership requires basis points in (0, 10000]"_ctv);
          }
          return false;
        }

        nLogicalCores = std::min(logicalCoresPool, clusterMachineResolvePercentageShare(totalLogicalCores, ownership.nLogicalCoresBasisPoints));
        nMemoryMB = std::min(memoryMBPool, clusterMachineResolvePercentageShare(totalMemoryMB, ownership.nMemoryBasisPoints));
        nStorageMB = std::min(storageMBPool, clusterMachineResolvePercentageShare(totalStorageMB, ownership.nStorageBasisPoints));
        return true;
      }
  }

  if (failure)
  {
    failure->assign("unknown ownership mode"_ctv);
  }
  return false;
}

static inline bool clusterMachineResolveOwnedResources(const ClusterMachineOwnership& ownership, uint32_t totalLogicalCores, uint32_t totalMemoryMB, uint32_t totalStorageMB, uint32_t& nLogicalCores, uint32_t& nMemoryMB, uint32_t& nStorageMB, String *failure = nullptr)
{
  return clusterMachineResolveOwnedResources(ownership, totalLogicalCores, totalMemoryMB, totalStorageMB, nLogicalCores, nMemoryMB, nStorageMB, prodigyMachineReservedResources, failure);
}

static inline bool clusterMachineResolveOwnedResourcesFromConfig(const ClusterMachineOwnership& ownership, const MachineConfig& config, uint32_t& nLogicalCores, uint32_t& nMemoryMB, uint32_t& nStorageMB, const ProdigyMachineReservedResources& reservedResources, String *failure = nullptr)
{
  return clusterMachineResolveOwnedResources(ownership, config.nLogicalCores, config.nMemoryMB, config.nStorageMB, nLogicalCores, nMemoryMB, nStorageMB, reservedResources, failure);
}

static inline bool clusterMachineResolveOwnedResourcesFromConfig(const ClusterMachineOwnership& ownership, const MachineConfig& config, uint32_t& nLogicalCores, uint32_t& nMemoryMB, uint32_t& nStorageMB, String *failure = nullptr)
{
  return clusterMachineResolveOwnedResources(ownership, config.nLogicalCores, config.nMemoryMB, config.nStorageMB, nLogicalCores, nMemoryMB, nStorageMB, failure);
}

static inline bool clusterMachineApplyOwnedResourcesFromTotals(ClusterMachine& machine, uint32_t totalLogicalCores, uint32_t totalMemoryMB, uint32_t totalStorageMB, const ProdigyMachineReservedResources& reservedResources, String *failure = nullptr)
{
  machine.totalLogicalCores = totalLogicalCores;
  machine.totalMemoryMB = totalMemoryMB;
  machine.totalStorageMB = totalStorageMB;
  return clusterMachineResolveOwnedResources(machine.ownership, totalLogicalCores, totalMemoryMB, totalStorageMB, machine.ownedLogicalCores, machine.ownedMemoryMB, machine.ownedStorageMB, reservedResources, failure);
}

static inline bool clusterMachineApplyOwnedResourcesFromTotals(ClusterMachine& machine, uint32_t totalLogicalCores, uint32_t totalMemoryMB, uint32_t totalStorageMB, String *failure = nullptr)
{
  return clusterMachineApplyOwnedResourcesFromTotals(machine, totalLogicalCores, totalMemoryMB, totalStorageMB, prodigyMachineReservedResources, failure);
}

static inline bool clusterMachineApplyOwnedResourcesFromConfig(ClusterMachine& machine, const MachineConfig& config, const ProdigyMachineReservedResources& reservedResources, String *failure = nullptr)
{
  return clusterMachineApplyOwnedResourcesFromTotals(machine, config.nLogicalCores, config.nMemoryMB, config.nStorageMB, reservedResources, failure);
}

static inline bool clusterMachineApplyOwnedResourcesFromConfig(ClusterMachine& machine, const MachineConfig& config, String *failure = nullptr)
{
  return clusterMachineApplyOwnedResourcesFromTotals(machine, config.nLogicalCores, config.nMemoryMB, config.nStorageMB, failure);
}

class CreateMachinesInstruction {
public:

  MachineConfig::MachineKind kind = MachineConfig::MachineKind::vm;
  MachineLifetime lifetime = MachineLifetime::reserved;
  ClusterMachineBacking backing = ClusterMachineBacking::cloud;
  ClusterMachineCloud cloud;
  uint32_t count = 0;
  bool isBrain = false;
  String region;
  String zone;

  bool operator==(const CreateMachinesInstruction& other) const
  {
    return kind == other.kind && lifetime == other.lifetime && backing == other.backing && cloud == other.cloud && count == other.count && isBrain == other.isBrain && region.equals(other.region) && zone.equals(other.zone);
  }

  bool operator!=(const CreateMachinesInstruction& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, CreateMachinesInstruction& instruction)
{
  serializer.value1b(instruction.kind);
  serializer.value1b(instruction.lifetime);
  serializer.value1b(instruction.backing);
  serializer.object(instruction.cloud);
  serializer.value4b(instruction.count);
  serializer.value1b(instruction.isBrain);
  serializer.text1b(instruction.region, UINT32_MAX);
  serializer.text1b(instruction.zone, UINT32_MAX);
}

// A planning limit for one member of this exact managed machine type.
// Values are simultaneously deployable after fixed costs and the Neuron
// allowance. dataMB is a supported fresh volume, not a sum of raw disks.
// This is neither observed free space nor authority to acquire a machine.
struct ProdigyMachineDeployableCapacity {
  uint32_t logicalCores = 0;
  uint32_t memoryMB = 0;
  uint32_t artifactMB = 0;
  uint32_t dataMB = 0;

  bool operator==(const ProdigyMachineDeployableCapacity&) const = default;
  bool empty() const { return *this == ProdigyMachineDeployableCapacity {}; }
  bool valid() const
  {
    return logicalCores && logicalCores <= INT32_MAX && memoryMB && memoryMB <= INT32_MAX &&
           uint64_t(artifactMB) + dataMB <= INT32_MAX;
  }
};

// Kinds 0 and 1 keep their original bytes when no capacity is supplied.
// A tagged kind carries a complete net shape, never a partially known one.
template <typename S>
static void prodigySerializeManagedMachineKind(S& serializer, MachineConfig::MachineKind& kind,
                                              ProdigyMachineDeployableCapacity& deployable)
{
  uint8_t encoded = uint8_t(kind) | (deployable.empty() ? 0 : 0x80);
  serializer.value1b(encoded);
  if (encoded & 0x80)
  {
    serializer.value4b(deployable.logicalCores);
    serializer.value4b(deployable.memoryMB);
    serializer.value4b(deployable.artifactMB);
    serializer.value4b(deployable.dataMB);
  }
  if constexpr (requires { serializer.adapter().isCompletedSuccessfully(); })
  {
    kind = MachineConfig::MachineKind(encoded & 0x7f);
    if (!(encoded & 0x80)) deployable = {};
    if ((kind != MachineConfig::MachineKind::bareMetal && kind != MachineConfig::MachineKind::vm) ||
        ((encoded & 0x80) && !deployable.valid()))
      serializer.adapter().error(bitsery::ReaderError::InvalidData);
  }
}

class ProdigyManagedMachineSchema {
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
  ProdigyMachineDeployableCapacity deployable = {};

  bool operator==(const ProdigyManagedMachineSchema& other) const
  {
    return schema.equals(other.schema) && kind == other.kind && lifetime == other.lifetime && ipxeScriptURL.equals(other.ipxeScriptURL) && vmImageURI.equals(other.vmImageURI) && gcpInstanceTemplate.equals(other.gcpInstanceTemplate) && gcpInstanceTemplateSpot.equals(other.gcpInstanceTemplateSpot) && providerMachineType.equals(other.providerMachineType) && providerReservationID.equals(other.providerReservationID) && region.equals(other.region) && zone.equals(other.zone) && cpu == other.cpu && budget == other.budget && deployable == other.deployable;
  }

  bool operator!=(const ProdigyManagedMachineSchema& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyManagedMachineSchema& schema)
{
  serializer.text1b(schema.schema, UINT32_MAX);
  prodigySerializeManagedMachineKind(serializer, schema.kind, schema.deployable);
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

class ProdigyManagedMachineSchemaPatch {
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
  ProdigyMachineDeployableCapacity deployable = {};
};

template <typename S>
static void serialize(S&& serializer, ProdigyManagedMachineSchemaPatch& patch)
{
  serializer.text1b(patch.schema, UINT32_MAX);
  serializer.value1b(patch.hasKind);
  prodigySerializeManagedMachineKind(serializer, patch.kind, patch.deployable);
  serializer.value1b(patch.hasLifetime);
  serializer.value1b(patch.lifetime);
  serializer.value1b(patch.hasIpxeScriptURL);
  serializer.text1b(patch.ipxeScriptURL, UINT32_MAX);
  serializer.value1b(patch.hasVmImageURI);
  serializer.text1b(patch.vmImageURI, UINT32_MAX);
  serializer.value1b(patch.hasGcpInstanceTemplate);
  serializer.text1b(patch.gcpInstanceTemplate, UINT32_MAX);
  serializer.value1b(patch.hasGcpInstanceTemplateSpot);
  serializer.text1b(patch.gcpInstanceTemplateSpot, UINT32_MAX);
  serializer.value1b(patch.hasProviderMachineType);
  serializer.text1b(patch.providerMachineType, UINT32_MAX);
  serializer.value1b(patch.hasProviderReservationID);
  serializer.text1b(patch.providerReservationID, UINT32_MAX);
  serializer.value1b(patch.hasRegion);
  serializer.text1b(patch.region, UINT32_MAX);
  serializer.value1b(patch.hasZone);
  serializer.text1b(patch.zone, UINT32_MAX);
  serializer.value1b(patch.hasCpu);
  serializer.object(patch.cpu);
  serializer.value1b(patch.hasBudget);
  serializer.value4b(patch.budget);
}

static inline ProdigyManagedMachineSchema *prodigyFindManagedMachineSchema(Vector<ProdigyManagedMachineSchema>& machineSchemas, const String& schema)
{
  for (ProdigyManagedMachineSchema& candidate : machineSchemas)
  {
    if (candidate.schema.equals(schema))
    {
      return &candidate;
    }
  }

  return nullptr;
}

static inline const ProdigyManagedMachineSchema *prodigyFindManagedMachineSchema(const Vector<ProdigyManagedMachineSchema>& machineSchemas, const String& schema)
{
  for (const ProdigyManagedMachineSchema& candidate : machineSchemas)
  {
    if (candidate.schema.equals(schema))
    {
      return &candidate;
    }
  }

  return nullptr;
}

static inline bool prodigyUpsertManagedMachineSchema(
    Vector<ProdigyManagedMachineSchema>& machineSchemas,
    const ProdigyManagedMachineSchemaPatch& patch,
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

  if (!patch.deployable.empty() && !patch.deployable.valid())
  {
    if (failure) failure->assign("invalid deployable machine capacity"_ctv);
    return false;
  }

  ProdigyManagedMachineSchema *existing = prodigyFindManagedMachineSchema(machineSchemas, patch.schema);
  if (existing == nullptr)
  {
    machineSchemas.push_back(ProdigyManagedMachineSchema {});
    existing = &machineSchemas.back();
    existing->schema = patch.schema;
    if (created)
    {
      *created = true;
    }
  }

  // An authoritative CPU refresh carries the entire shape, including
  // absence. A local identity edit must never inherit the old promise.
  if (patch.hasCpu || !patch.deployable.empty())
    existing->deployable = patch.deployable;
  else if ((patch.hasKind && patch.kind != existing->kind) ||
           (patch.hasLifetime && patch.lifetime != existing->lifetime) ||
           (patch.hasProviderMachineType && patch.providerMachineType != existing->providerMachineType) ||
           (patch.hasProviderReservationID && patch.providerReservationID != existing->providerReservationID) ||
           (patch.hasRegion && patch.region != existing->region) ||
           (patch.hasZone && patch.zone != existing->zone) ||
           (patch.hasVmImageURI && patch.vmImageURI != existing->vmImageURI) ||
           (patch.hasIpxeScriptURL && patch.ipxeScriptURL != existing->ipxeScriptURL) ||
           (patch.hasGcpInstanceTemplate && patch.gcpInstanceTemplate != existing->gcpInstanceTemplate) ||
           (patch.hasGcpInstanceTemplateSpot && patch.gcpInstanceTemplateSpot != existing->gcpInstanceTemplateSpot))
    existing->deployable = {};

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

static inline void prodigyBuildMachineConfigFromManagedMachineSchema(const ProdigyManagedMachineSchema& schema, MachineConfig& config)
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

static inline bool prodigyDeltaManagedMachineBudget(
    Vector<ProdigyManagedMachineSchema>& machineSchemas,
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

  ProdigyManagedMachineSchema *existing = prodigyFindManagedMachineSchema(machineSchemas, schema);
  if (existing == nullptr)
  {
    if (failure)
    {
      failure->snprintf<"machine schema '{}' not found"_ctv>(schema);
    }
    return false;
  }

  // A reduction below zero is an operator error, never a silent clamp: the
  // budget is a ceiling and must not land somewhere the operator did not ask.
  // Bound an increase before adding it so even INT64_MAX cannot overflow.
  const int64_t current = existing->budget;
  if (delta < -current)
  {
    if (failure)
    {
      failure->snprintf<"machine schema '{}' budget {itoa} cannot be reduced by {itoa}"_ctv>(
          schema, uint64_t(current), uint64_t(0) - uint64_t(delta));
    }
    return false;
  }
  existing->budget = uint32_t(current + std::min(delta, INT32_MAX - current));
  if (finalBudget)
  {
    *finalBudget = existing->budget;
  }
  return true;
}

static inline bool prodigyDeleteManagedMachineSchema(
    Vector<ProdigyManagedMachineSchema>& machineSchemas,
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
    if (it->schema == schema)
    {
      machineSchemas.erase(it);
      if (removed)
      {
        *removed = true;
      }
      return true;
    }
  }

  return true;
}

class MachineProvisioningProgress {
public:

  ClusterMachineCloud cloud;
  ClusterMachineSSH ssh;
  ClusterMachineAddresses addresses;
  String providerName;
  String status;
  bool ready = false;

  bool operator==(const MachineProvisioningProgress& other) const
  {
    return cloud == other.cloud && ssh == other.ssh && addresses == other.addresses && providerName.equals(other.providerName) && status.equals(other.status) && ready == other.ready;
  }

  bool operator!=(const MachineProvisioningProgress& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, MachineProvisioningProgress& progress)
{
  serializer.object(progress.cloud);
  serializer.object(progress.ssh);
  serializer.object(progress.addresses);
  serializer.text1b(progress.providerName, UINT32_MAX);
  serializer.text1b(progress.status, UINT32_MAX);
  serializer.value1b(progress.ready);
}

class ProdigyTimingAttribution {
public:

  uint64_t providerWaitNs = 0;
  uint64_t runtimeOwnedNs = 0;

  bool operator==(const ProdigyTimingAttribution& other) const
  {
    return providerWaitNs == other.providerWaitNs && runtimeOwnedNs == other.runtimeOwnedNs;
  }

  bool operator!=(const ProdigyTimingAttribution& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyTimingAttribution& attribution)
{
  serializer.value8b(attribution.providerWaitNs);
  serializer.value8b(attribution.runtimeOwnedNs);
}

static inline uint64_t prodigyTimingAttributionTotalNs(const ProdigyTimingAttribution& attribution)
{
  return attribution.providerWaitNs + attribution.runtimeOwnedNs;
}

static inline void prodigyFinalizeTimingAttribution(uint64_t totalNs, uint64_t providerWaitNs, ProdigyTimingAttribution& attribution)
{
  attribution = {};
  attribution.providerWaitNs = std::min<uint64_t>(providerWaitNs, totalNs);
  attribution.runtimeOwnedNs = totalNs - attribution.providerWaitNs;
}

static inline void prodigyAccumulateTimingAttribution(ProdigyTimingAttribution& destination, const ProdigyTimingAttribution& source)
{
  destination.providerWaitNs += source.providerWaitNs;
  destination.runtimeOwnedNs += source.runtimeOwnedNs;
}

class BrainReachabilityProbeResult {
public:

  String brainLabel;
  bool reachable = false;
  uint32_t latencyMs = 0;
  String failure;

  bool operator==(const BrainReachabilityProbeResult& other) const
  {
    return brainLabel.equals(other.brainLabel) && reachable == other.reachable && latencyMs == other.latencyMs && failure.equals(other.failure);
  }

  bool operator!=(const BrainReachabilityProbeResult& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, BrainReachabilityProbeResult& result)
{
  serializer.text1b(result.brainLabel, UINT32_MAX);
  serializer.value1b(result.reachable);
  serializer.value4b(result.latencyMs);
  serializer.text1b(result.failure, UINT32_MAX);
}

constexpr static const char *prodigyCertbotManagedInstall = "bundle";
constexpr static const char *prodigyCertbotManagedPath = "/opt/prodigy/certbot/bin/certbot";
constexpr static const char *prodigyCertbotManagedVersion = "5.6.0";
constexpr static const char *prodigyCertbotManagedWheelhouse = "prodigy.certbot-5.6.0.wheelhouse.tar.zst";

class ProdigyACMEConfig {
public:

  String accountEmail;
  String certbotInstall;
  String certbotPath;
  String certbotVersion;
  bool termsAgreed = false;

  bool configured(void) const
  {
    return accountEmail.size() > 0 || certbotInstall.size() > 0 || certbotPath.size() > 0 || certbotVersion.size() > 0 || termsAgreed;
  }

  bool operator==(const ProdigyACMEConfig& other) const
  {
    return accountEmail.equals(other.accountEmail) && certbotInstall.equals(other.certbotInstall) && certbotPath.equals(other.certbotPath) && certbotVersion.equals(other.certbotVersion) && termsAgreed == other.termsAgreed;
  }
};

// The single owner of the ACME contact shape Prodigy accepts: local@domain
// where the domain is a dotted DNS name whose final label is 2..63 letters.
// It is deliberately narrower than RFC 5322 so a contact can be passed to
// Certbot's --email argument without quoting or interpretation.
static inline bool prodigyACMEAccountEmailValid(const String& email)
{
  if (email.size() < 6 || email.size() > 254)
  {
    return false;
  }
  int64_t at = -1;
  for (uint64_t index = 0; index < email.size(); ++index)
  {
    if (email[index] == '@')
    {
      if (at >= 0)
      {
        return false;
      }
      at = int64_t(index);
    }
  }
  if (at <= 0 || at > 64 || uint64_t(at) + 1 >= email.size())
  {
    return false;
  }
  for (int64_t index = 0; index < at; ++index)
  {
    const unsigned char byte = static_cast<unsigned char>(email[uint64_t(index)]);
    const bool alnum = (byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z') || (byte >= '0' && byte <= '9');
    if (alnum == false && (byte == 0 || std::strchr("!#$%&'*+-/=?^_`{|}~.", byte) == nullptr))
    {
      return false;
    }
    if (byte == '.' && (index == 0 || index + 1 == at || email[uint64_t(index - 1)] == '.'))
    {
      return false;
    }
    // A leading '-' would make Certbot's argument parser read the contact as
    // an option instead of the value of --email.
    if (byte == '-' && index == 0)
    {
      return false;
    }
  }
  uint64_t labelStart = uint64_t(at) + 1;
  uint32_t labels = 0;
  for (uint64_t index = labelStart; index <= email.size(); ++index)
  {
    if (index < email.size() && email[index] != '.')
    {
      continue;
    }
    const uint64_t length = index - labelStart;
    if (length == 0 || length > 63 || email[labelStart] == '-' || email[index - 1] == '-')
    {
      return false;
    }
    const bool finalLabel = index == email.size();
    for (uint64_t offset = labelStart; offset < index; ++offset)
    {
      const unsigned char byte = static_cast<unsigned char>(email[offset]);
      const bool letter = (byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z');
      const bool digit = byte >= '0' && byte <= '9';
      if (finalLabel ? letter == false : (letter == false && digit == false && byte != '-'))
      {
        return false;
      }
    }
    if (finalLabel && length < 2)
    {
      return false;
    }
    labels += 1;
    labelStart = index + 1;
  }
  return labels >= 2;
}

template <typename S>
static void serialize(S&& serializer, ProdigyACMEConfig& config)
{
  serializer.text1b(config.accountEmail, UINT32_MAX);
  serializer.text1b(config.certbotInstall, UINT32_MAX);
  serializer.text1b(config.certbotPath, UINT32_MAX);
  serializer.text1b(config.certbotVersion, UINT32_MAX);
  serializer.value1b(config.termsAgreed);
}

class AddMachines {
public:

  String bootstrapSshUser;
  Vault::SSHKeyPackage bootstrapSshKeyPackage;
  Vault::SSHKeyPackage bootstrapSshHostKeyPackage;
  String bootstrapSshPrivateKeyPath;
  String remoteProdigyPath;
  String controlSocketPath;
  ProdigyACMEConfig acme;
  uint128_t clusterUUID = 0;
  MachineCpuArchitecture architecture = MachineCpuArchitecture::unknown;
  Vector<ClusterMachine> adoptedMachines;
  Vector<ClusterMachine> readyMachines;
  Vector<ClusterMachine> removedMachines;

  bool isProgress = false;
  Vector<MachineProvisioningProgress> provisioningProgress;
  bool hasTimingAttribution = false;
  ProdigyTimingAttribution timingAttribution;
  String reachabilityProbeAddress;
  Vector<BrainReachabilityProbeResult> reachabilityResults;
  bool success = false;
  bool hasTopology = false;
  ClusterTopology topology;
  String failure;

  bool operator==(const AddMachines& other) const
  {
    if (adoptedMachines.size() != other.adoptedMachines.size() || readyMachines.size() != other.readyMachines.size() || removedMachines.size() != other.removedMachines.size() || provisioningProgress.size() != other.provisioningProgress.size() || reachabilityResults.size() != other.reachabilityResults.size() || bootstrapSshUser.equals(other.bootstrapSshUser) == false || bootstrapSshKeyPackage != other.bootstrapSshKeyPackage || bootstrapSshHostKeyPackage != other.bootstrapSshHostKeyPackage || bootstrapSshPrivateKeyPath.equals(other.bootstrapSshPrivateKeyPath) == false || remoteProdigyPath.equals(other.remoteProdigyPath) == false || controlSocketPath.equals(other.controlSocketPath) == false || !(acme == other.acme) || clusterUUID != other.clusterUUID || architecture != other.architecture || isProgress != other.isProgress
        || hasTimingAttribution != other.hasTimingAttribution || timingAttribution != other.timingAttribution
        || reachabilityProbeAddress.equals(other.reachabilityProbeAddress) == false || success != other.success || hasTopology != other.hasTopology || topology != other.topology || failure.equals(other.failure) == false)
    {
      return false;
    }

    for (uint32_t index = 0; index < adoptedMachines.size(); ++index)
    {
      if (adoptedMachines[index] != other.adoptedMachines[index])
      {
        return false;
      }
    }

    for (uint32_t index = 0; index < readyMachines.size(); ++index)
    {
      if (readyMachines[index] != other.readyMachines[index])
      {
        return false;
      }
    }

    for (uint32_t index = 0; index < removedMachines.size(); ++index)
    {
      if (removedMachines[index] != other.removedMachines[index])
      {
        return false;
      }
    }

    for (uint32_t index = 0; index < provisioningProgress.size(); ++index)
    {
      if (provisioningProgress[index] != other.provisioningProgress[index])
      {
        return false;
      }
    }

    for (uint32_t index = 0; index < reachabilityResults.size(); ++index)
    {
      if (reachabilityResults[index] != other.reachabilityResults[index])
      {
        return false;
      }
    }

    return true;
  }

  bool operator!=(const AddMachines& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, AddMachines& payload)
{
  serializer.text1b(payload.bootstrapSshUser, UINT32_MAX);
  serializer.object(payload.bootstrapSshKeyPackage);
  serializer.object(payload.bootstrapSshHostKeyPackage);
  serializer.text1b(payload.bootstrapSshPrivateKeyPath, UINT32_MAX);
  serializer.text1b(payload.remoteProdigyPath, UINT32_MAX);
  serializer.text1b(payload.controlSocketPath, UINT32_MAX);
  serializer.object(payload.acme);
  serializer.value16b(payload.clusterUUID);
  serializer.value1b(payload.architecture);
  serializer.object(payload.adoptedMachines);
  serializer.object(payload.readyMachines);
  serializer.object(payload.removedMachines);
  serializer.value1b(payload.isProgress);
  serializer.object(payload.provisioningProgress);
  serializer.value1b(payload.hasTimingAttribution);
  serializer.object(payload.timingAttribution);
  serializer.text1b(payload.reachabilityProbeAddress, UINT32_MAX);
  serializer.object(payload.reachabilityResults);
  serializer.value1b(payload.success);
  serializer.value1b(payload.hasTopology);
  serializer.object(payload.topology);
  serializer.text1b(payload.failure, UINT32_MAX);
}

class OperatingSystemUpdatePolicy {
public:

  String osID;
  String targetVersionID;
  String command;
  bool includeVMs = false;
};

template <typename S>
static void serialize(S&& serializer, OperatingSystemUpdatePolicy& policy)
{
  serializer.text1b(policy.osID, UINT32_MAX);
  serializer.text1b(policy.targetVersionID, UINT32_MAX);
  serializer.text1b(policy.command, UINT32_MAX);
  serializer.value1b(policy.includeVMs);
}

class ApiCredential {
public:

  String name;
  String provider;
  uint64_t generation = 0;
  int64_t expiresAtMs = 0;
  int64_t activeFromMs = 0;
  int64_t sunsetAtMs = 0;
  String material;
  bytell_hash_map<String, String> metadata;
};

template <typename S>
static void serialize(S&& serializer, ApiCredential& credential)
{
  serializer.text1b(credential.name, UINT32_MAX);
  serializer.text1b(credential.provider, UINT32_MAX);
  serializer.value8b(credential.generation);
  serializer.value8b(credential.expiresAtMs);
  serializer.value8b(credential.activeFromMs);
  serializer.value8b(credential.sunsetAtMs);
  serializer.text1b(credential.material, UINT32_MAX);
  serializer.ext(credential.metadata, bitsery::ext::BytellHashMap {}, [](S& serializer, String& key, String& value) {
    serializer.text1b(key, UINT32_MAX);
    serializer.text1b(value, UINT32_MAX);
  });
}

class BrainConfig {
public:

  bytell_hash_map<String, MachineConfig> configBySlug;
  uint128_t clusterUUID = 0;
  uint8_t datacenterFragment = 0;
  uint32_t autoscaleIntervalSeconds = 180;
  uint16_t sharedCPUOvercommitPermille = 1000;
  ProdigyMachineReservedResources machineReservedResources;
  uint32_t requiredBrainCount = 0;
  MachineCpuArchitecture architecture = MachineCpuArchitecture::unknown;
  String bootstrapSshUser;
  Vault::SSHKeyPackage bootstrapSshKeyPackage;
  Vault::SSHKeyPackage bootstrapSshHostKeyPackage;
  String bootstrapSshPrivateKeyPath;
  String remoteProdigyPath;
  String controlSocketPath;
  Vector<DistributableExternalSubnet> distributableExternalSubnets;
  String dnsProvider;
  ApiCredential dnsCredential;
  ProdigyACMEConfig acme;

  // Generic VM image URI for cloud providers (e.g., GCP: projects/<p>/global/images/<image>)
  String vmImageURI;
  bool osUpdatesEnabled = false;
  Vector<OperatingSystemUpdatePolicy> osUpdatePolicies;
  uint32_t maxOSDrains = 1;
  uint32_t machineUpdateCadenceMins = 15;
  ProdigyRuntimeEnvironmentConfig runtimeEnvironment;
};

template <typename S>
static void serialize(S&& serializer, BrainConfig& config)
{
  serializer.object(config.configBySlug);
  serializer.value16b(config.clusterUUID);
  serializer.value1b(config.datacenterFragment);
  serializer.value4b(config.autoscaleIntervalSeconds);
  serializer.value2b(config.sharedCPUOvercommitPermille);
  serializer.object(config.machineReservedResources);
  serializer.value4b(config.requiredBrainCount);
  serializer.value1b(config.architecture);
  serializer.text1b(config.bootstrapSshUser, UINT32_MAX);
  serializer.object(config.bootstrapSshKeyPackage);
  serializer.object(config.bootstrapSshHostKeyPackage);
  serializer.text1b(config.bootstrapSshPrivateKeyPath, UINT32_MAX);
  serializer.text1b(config.remoteProdigyPath, UINT32_MAX);
  serializer.text1b(config.controlSocketPath, UINT32_MAX);
  serializer.object(config.distributableExternalSubnets);
  serializer.text1b(config.dnsProvider, UINT32_MAX);
  serializer.object(config.dnsCredential);
  serializer.object(config.acme);
  serializer.text1b(config.vmImageURI, UINT32_MAX);
  serializer.value1b(config.osUpdatesEnabled);
  serializer.container(config.osUpdatePolicies, UINT32_MAX);
  serializer.value4b(config.maxOSDrains);
  serializer.value4b(config.machineUpdateCadenceMins);
  serializer.object(config.runtimeEnvironment);
}

class UpsertMachineSchemas {
public:

  Vector<ProdigyManagedMachineSchemaPatch> patches;
  uint32_t upserted = 0;
  uint32_t created = 0;
  bool hasTimingAttribution = false;
  ProdigyTimingAttribution timingAttribution;
  bool success = false;
  bool hasTopology = false;
  ClusterTopology topology;
  String failure;
};

template <typename S>
static void serialize(S&& serializer, UpsertMachineSchemas& payload)
{
  serializer.object(payload.patches);
  serializer.value4b(payload.upserted);
  serializer.value4b(payload.created);
  serializer.value1b(payload.hasTimingAttribution);
  serializer.object(payload.timingAttribution);
  serializer.value1b(payload.success);
  serializer.value1b(payload.hasTopology);
  serializer.object(payload.topology);
  serializer.text1b(payload.failure, UINT32_MAX);
}

// The deployed cluster report is positional. Keep review data in a separate
// request/reply with numeric fields only. A zero generation is never a receipt.
// Version 3 names each held purchase so an operator can match it in the
// provider console before resolving it. Versions 1 and 2 were never released;
// version 2's last-observed reasons left with the parked purchase observation.
struct ListMachinePurchases {
  enum : uint8_t {
    pending = 1,        // reserved; no recorded failure, still owned by the master
    notPurchased,       // recorded failure; no request was recorded in this reservation
    unresolvedPurchase, // recorded failure; a recorded request may have been accepted
    partiallyConfirmed, // recorded failure; the provider confirmed some machines
    legacyReservation, missingIntent
  };
  static constexpr uint32_t currentVersion = 3;
  static constexpr bool supportsVersion(uint32_t value) { return value == currentVersion; }
  // Per-row identity and text bounds. A larger journal reports unsupportedSize.
  static constexpr uint32_t identityLimit = 1024;
  static constexpr uint32_t textLimit = 256;
  struct Row {
    uint64_t operationID = 0;
    uint32_t instruction = 0;
    uint32_t count = 0;
    uint8_t reason = 0;
    String schema, region, provider;
    Vector<String> launchTokens; // recorded request identities in ordinal order
    Vector<String> cloudIDs;     // provider IDs confirmed for this instruction
  };
  // The two independently serialized journal vectors each admit UINT16_MAX
  // entries. Each operation contributes at most one current instruction.
  static constexpr uint32_t limit = 2u * UINT16_MAX;
  static constexpr uint32_t headerBytes = 4 + 1 + 16 + 8;
  static constexpr uint32_t requestBytes = headerBytes + 1; // empty Bitsery row count
  static constexpr uint32_t maximumBytes = 64u << 20;
  enum : uint8_t { query, complete, unsupportedSize };
  uint8_t outcome = query;
  uint32_t version = currentVersion;
  uint128_t clusterUUID = 0;
  uint64_t generation = 0;
  Vector<Row> rows;
};

template <typename S>
static void serialize(S&& serializer, ListMachinePurchases& report)
{
  using Status = ListMachinePurchases;
  serializer.value4b(report.version);
  serializer.value1b(report.outcome);
  serializer.value16b(report.clusterUUID);
  serializer.value8b(report.generation);
  serializer.container(report.rows, Status::limit, [](auto& nested, auto& row) {
    nested.value8b(row.operationID);
    nested.value4b(row.instruction);
    nested.value4b(row.count);
    nested.value1b(row.reason);
    nested.text1b(row.schema, Status::textLimit);
    nested.text1b(row.region, Status::textLimit);
    nested.text1b(row.provider, 64);
    nested.container(row.launchTokens, Status::identityLimit, [](auto& item, String& token) { item.text1b(token, 64); });
    nested.container(row.cloudIDs, Status::identityLimit, [](auto& item, String& id) { item.text1b(id, Status::textLimit); });
  });
}

static inline bool prodigyMachinePurchaseReportValid(const ListMachinePurchases& report, uint128_t cluster)
{
  using Status = ListMachinePurchases;
  if (!cluster || report.clusterUUID != cluster || !Status::supportsVersion(report.version) || !report.generation ||
      report.outcome != Status::complete || report.rows.size() > Status::limit) return false;
  bytell_hash_set<uint64_t> identities;
  for (const auto& row : report.rows)
  {
    const bool noInstruction = row.reason == Status::legacyReservation || row.reason == Status::missingIntent;
    if (!row.operationID || row.reason < Status::pending || row.reason > Status::missingIntent ||
        (row.reason == Status::missingIntent) != (row.count == 0) ||
        noInstruction != (row.instruction == UINT32_MAX) ||
        noInstruction != row.schema.empty() || (noInstruction && (!row.region.empty() || !row.provider.empty())) ||
        row.launchTokens.size() > row.count || row.cloudIDs.size() > row.count ||
        (row.reason == Status::notPurchased && (!row.launchTokens.empty() || !row.cloudIDs.empty())) ||
        (row.reason == Status::unresolvedPurchase && (row.launchTokens.empty() || !row.cloudIDs.empty())) ||
        (row.reason == Status::partiallyConfirmed && (row.launchTokens.empty() || row.cloudIDs.empty())) ||
        (!row.cloudIDs.empty() && row.launchTokens.empty()) || row.provider.empty() != row.launchTokens.empty())
      return false;
    bytell_hash_set<String> seen;
    for (const auto& token : row.launchTokens)
      if (!prodigyIsSHA256HexDigest(token) || !seen.insert(token).second) return false;
    for (const auto& id : row.cloudIDs)
      if (id.empty() || !seen.insert(id).second) return false;
    if (!identities.insert(row.operationID).second) return false;
  }
  return true;
}

// One topic and one payload: Mothership sends the resolution and the Brain
// returns the same payload with success or failure once every current Brain
// holds the result.
struct ResolveMachinePurchase {
  enum : uint8_t { release = 1, adopt, retry };
  static constexpr uint32_t currentVersion = 1;
  static constexpr uint32_t failureLimit = 1024;
  uint32_t version = currentVersion;
  uint128_t clusterUUID = 0;
  uint64_t operationID = 0;
  uint8_t action = 0;
  Vector<String> cloudIDs; // adopt only
  bool success = false;
  String failure;
};

template <typename S>
static void serialize(S&& serializer, ResolveMachinePurchase& payload)
{
  serializer.value4b(payload.version);
  serializer.value16b(payload.clusterUUID);
  serializer.value8b(payload.operationID);
  serializer.value1b(payload.action);
  serializer.container(payload.cloudIDs, ListMachinePurchases::identityLimit, [](auto& item, String& id) {
    item.text1b(id, ListMachinePurchases::textLimit);
  });
  serializer.value1b(payload.success);
  serializer.text1b(payload.failure, ResolveMachinePurchase::failureLimit);
}

static inline bool prodigyResolveMachinePurchaseRequestValid(const ResolveMachinePurchase& request)
{
  using Request = ResolveMachinePurchase;
  if (request.version != Request::currentVersion || !request.clusterUUID || !request.operationID ||
      request.action < Request::release || request.action > Request::retry || request.success ||
      !request.failure.empty() || (request.action == Request::adopt) == request.cloudIDs.empty()) return false;
  bytell_hash_set<String> seen;
  for (const auto& id : request.cloudIDs)
    if (id.empty() || !seen.insert(id).second) return false;
  return true;
}

static inline bool prodigyResolveMachinePurchaseResponseValid(const ResolveMachinePurchase& request,
                                                              const ResolveMachinePurchase& response)
{
  if (response.version != request.version || response.clusterUUID != request.clusterUUID ||
      response.operationID != request.operationID || response.action != request.action ||
      response.cloudIDs.size() != request.cloudIDs.size() || response.success != response.failure.empty())
    return false;
  for (uint32_t index = 0; index < request.cloudIDs.size(); ++index)
    if (!response.cloudIDs[index].equals(request.cloudIDs[index])) return false;
  return true;
}

class DeltaMachineBudget {
public:

  String schema;
  int64_t delta = 0;
  uint32_t budget = 0;
  bool success = false;
  bool hasTopology = false;
  ClusterTopology topology;
  String failure;
  String operationID;
  bool replayed = false;
};

constexpr inline uint32_t prodigyMachineBudgetSchemaMaximumBytes = ListMachinePurchases::textLimit;
constexpr inline uint32_t prodigyMachineBudgetReceiptMaximumRecords = 4096;

template <typename S>
static void serialize(S&& serializer, DeltaMachineBudget& payload)
{
  constexpr bool writing = ProdigyPersistentSerializerIsWriter<std::remove_cvref_t<S>>::value;
  bool identified = false;
  if constexpr (writing)
  {
    identified = !payload.operationID.empty();
    if (identified && (!prodigyCanonicalOperationUUID(payload.operationID) || payload.schema.empty() ||
                       payload.schema.size() > prodigyMachineBudgetSchemaMaximumBytes)) return;
    if (!identified && payload.replayed) return;
  }
  // Older readers reject the trailing fields. Even a prefix-only reader sees
  // an empty schema and a reduction larger than any representable budget.
  String empty;
  int64_t sentinel = INT64_MIN;
  serializer.text1b(identified ? empty : payload.schema, UINT32_MAX);
  serializer.value8b(identified ? sentinel : payload.delta);
  serializer.value4b(payload.budget);
  serializer.value1b(payload.success);
  serializer.value1b(payload.hasTopology);
  serializer.object(payload.topology);
  serializer.text1b(payload.failure, UINT32_MAX);
  if constexpr (!writing)
  {
    identified = payload.schema.empty() && payload.delta == INT64_MIN;
    payload.operationID.clear();
    payload.replayed = false;
  }
  if (!identified) return;
  uint8_t version = 1;
  uint8_t replayed = payload.replayed;
  serializer.value1b(version);
  serializer.text1b(payload.operationID, 36);
  serializer.text1b(payload.schema, prodigyMachineBudgetSchemaMaximumBytes);
  serializer.value8b(payload.delta);
  serializer.value1b(replayed);
  if constexpr (!writing)
  {
    if (version != 1 || !prodigyCanonicalOperationUUID(payload.operationID) || payload.schema.empty() || replayed > 1)
      serializer.adapter().error(bitsery::ReaderError::InvalidData);
    payload.replayed = replayed == 1;
  }
}

// Keep receipts outside machineSchemas. Deleting or replacing a schema must
// never make a previously accepted additive command available again.
struct ProdigyMachineBudgetReceipt {
  String operationID;
  String schema;
  int64_t delta = 0;
  uint32_t budget = 0;
  uint64_t generation = 0;

  bool operator==(const ProdigyMachineBudgetReceipt& other) const
  {
    return operationID.equals(other.operationID) && schema.equals(other.schema) &&
           delta == other.delta && budget == other.budget && generation == other.generation;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyMachineBudgetReceipt& receipt)
{
  serializer.text1b(receipt.operationID, 36);
  serializer.text1b(receipt.schema, prodigyMachineBudgetSchemaMaximumBytes);
  serializer.value8b(receipt.delta);
  serializer.value4b(receipt.budget);
  serializer.value8b(receipt.generation);
}

static inline bool prodigyMachineBudgetReceiptMatches(
    const ProdigyMachineBudgetReceipt& receipt, const DeltaMachineBudget& request)
{
  return receipt.operationID.equals(request.operationID) && receipt.schema.equals(request.schema) &&
         receipt.delta == request.delta;
}

static inline bool prodigyMachineBudgetReceiptValid(const ProdigyMachineBudgetReceipt& receipt)
{
  return prodigyCanonicalOperationUUID(receipt.operationID) && !receipt.schema.empty() &&
         receipt.schema.size() <= prodigyMachineBudgetSchemaMaximumBytes && receipt.budget <= INT32_MAX &&
         receipt.generation && receipt.generation != UINT64_MAX;
}

static inline bool prodigyMachineBudgetReceiptsValid(
    const Vector<ProdigyMachineBudgetReceipt>& receipts, uint64_t generation)
{
  if (receipts.size() > prodigyMachineBudgetReceiptMaximumRecords) return false;
  for (size_t i = 0; i < receipts.size(); ++i)
  {
    const auto& receipt = receipts[i];
    if (!prodigyMachineBudgetReceiptValid(receipt) || receipt.generation > generation ||
        (i && std::memcmp(receipts[i - 1].operationID.data(), receipt.operationID.data(), 36) >= 0)) return false;
  }
  return true;
}

static inline auto prodigyMachineBudgetReceiptPosition(auto& receipts, const String& operationID)
{
  return std::lower_bound(receipts.begin(), receipts.end(), operationID,
      [](const auto& receipt, const String& id) {
        return std::lexicographical_compare(receipt.operationID.data(), receipt.operationID.data() + receipt.operationID.size(),
                                            id.data(), id.data() + id.size());
      });
}

static inline const ProdigyMachineBudgetReceipt *prodigyFindMachineBudgetReceipt(
    const Vector<ProdigyMachineBudgetReceipt>& receipts, const String& operationID)
{
  if (!prodigyCanonicalOperationUUID(operationID)) return nullptr;
  auto it = prodigyMachineBudgetReceiptPosition(receipts, operationID);
  return it != receipts.end() && it->operationID.equals(operationID) ? &*it : nullptr;
}

static inline bool prodigyInsertMachineBudgetReceipt(
    Vector<ProdigyMachineBudgetReceipt>& receipts, const DeltaMachineBudget& request,
    uint32_t budget, uint64_t generation)
{
  if (receipts.size() >= prodigyMachineBudgetReceiptMaximumRecords) return false;
  ProdigyMachineBudgetReceipt receipt;
  receipt.operationID.assign(request.operationID);
  receipt.schema.assign(request.schema);
  receipt.delta = request.delta;
  receipt.budget = budget;
  receipt.generation = generation;
  if (!prodigyMachineBudgetReceiptValid(receipt)) return false;
  auto it = prodigyMachineBudgetReceiptPosition(receipts, receipt.operationID);
  if (it != receipts.end() && it->operationID.equals(receipt.operationID)) return false;
  receipts.insert(it, std::move(receipt));
  return true;
}

// Only a pre-submission rollback may release a staged identifier.
static inline bool prodigyEraseMachineBudgetReceipt(
    Vector<ProdigyMachineBudgetReceipt>& receipts, const String& operationID, uint64_t generation)
{
  if (!prodigyCanonicalOperationUUID(operationID)) return false;
  auto it = prodigyMachineBudgetReceiptPosition(receipts, operationID);
  if (it == receipts.end() || !it->operationID.equals(operationID) || it->generation != generation) return false;
  receipts.erase(it);
  return true;
}

class DeleteMachineSchema {
public:

  String schema;
  bool removed = false;
  bool success = false;
  bool hasTopology = false;
  ClusterTopology topology;
  String failure;
};

template <typename S>
static void serialize(S&& serializer, DeleteMachineSchema& payload)
{
  serializer.text1b(payload.schema, UINT32_MAX);
  serializer.value1b(payload.removed);
  serializer.value1b(payload.success);
  serializer.value1b(payload.hasTopology);
  serializer.object(payload.topology);
  serializer.text1b(payload.failure, UINT32_MAX);
}

// HSE needs 256 2MB pages for max performance, all other memory is file-backed 4K pages

class ApplicationConfigBase { // maybe if we garauntee only ever dealing with current or last version, we can write a simple translation
public:

  uint64_t config_version = 0;
};

enum class ApplicationCPUMode : uint8_t {
  isolated = 0,
  shared = 1
};

constexpr static uint32_t prodigyCPUUnitsPerCore = 1000u;
constexpr static uint16_t prodigySharedCPUOvercommitMinPermille = 1000u;
constexpr static uint16_t prodigySharedCPUOvercommitMaxPermille = 2000u;

static inline uint32_t prodigyRoundUpDivideU64(uint64_t numerator, uint64_t denominator)
{
  if (denominator == 0)
  {
    return 0;
  }

  return uint32_t((numerator + denominator - 1u) / denominator);
}

// The terminal signal a Neuron reports for a process that did not report
// healthy within its plan's msTilHealthy.  The process still runs: Brain
// decides whether it is replaced, rolled back or held out of service.
constexpr inline int prodigyContainerHealthDeadlineSignal = -1;

// The signal a Neuron reports for a member whose in-place recovery it holds:
// it adopted no process and keeps both roots untouched until a later
// authoritative upload resolves them. Brain records the hold for the
// operator; it is not a crash, and the member is neither killed nor replaced.
constexpr inline int prodigyContainerRecoveryHeldSignal = -2;

class ApplicationConfig : public ApplicationConfigBase {
public:

  ApplicationType type = ApplicationType::stateless;
  TaskExecutionPolicy taskExecutionPolicy = TaskExecutionPolicy::runOnce;

  bytell_hash_set<int> capabilities;
  bool rootFilesystemReadOnly = false;
  uint16_t runAsID = 0;

  static uint16_t extractApplicationID(uint64_t deploymentID)
  {
    return deploymentID >> 48;
  }

  uint16_t applicationID = 0;
  uint64_t versionID = 0; // this is only 48 bits max
  MachineCpuArchitecture architecture = MachineCpuArchitecture::unknown;
  Vector<String> requiredIsaFeatures;
  String containerBlobSHA256;
  uint64_t containerBlobBytes = 0;

  uint64_t deploymentID(void) const
  {
    return (((uint64_t)applicationID) << 48) | versionID;
  }

  // maximum storage space required including size of the initial filesystem
  // once quota-ing is enabled, a scan will initiate that takes 30-60 seconds to do (but maybe only when using clear which is 200+MB)
  // but eventaully it will come into sync
  uint32_t filesystemMB = 0;
  uint32_t storageMB = 0; // always mounted at /storage

  // What the machine reserves: the image grant plus the data backing,
  // which is never below the loop minimum for a positive storageMB.
  uint32_t totalStorageMB(void) const
  {
    return filesystemMB + prodigyContainerStorageBackingMB(storageMB);
  }

  uint32_t memoryMB = 0; // standard container memory request

  uint32_t totalMemoryMB(void) const
  {
    return memoryMB;
  }

  uint32_t nLogicalCores = 0;
  uint32_t isolatedChildMemoryMB = 0;
  // Exactly this many isolated child cgroups exist beside the main process:
  // between 1 and maxIsolatedChildCgroups with isolatedChildMemoryMB, else 0.
  uint32_t isolatedChildCgroups = 0;
  // A container with this set gets one more child cgroup, `background`, beside
  // its main process: pids.max 1, cpu.idle, and memory.max at this percentage
  // of memoryMB, rescaled whenever the container's memory changes. 0 means none.
  uint32_t backgroundChildMemoryPercent = 0;
  ApplicationCPUMode cpuMode = ApplicationCPUMode::isolated;
  uint32_t sharedCPUMillis = 0;
  uint32_t msTilHealthy = 0; // a started process reports healthy within this, or its Neuron reports it failing health
  uint32_t sTilHealthcheck = 0;
  uint32_t sTilKillable = 0; // upon being instructed to stop, if the container hasn't stopped by these many seconds kill it
  uint32_t minGPUs = 0;
  uint32_t gpuMemoryGB = 0;
  uint32_t nicSpeedGbps = 0;
  uint32_t minInternetDownloadMbps = 0;
  uint32_t minInternetUploadMbps = 0;
  uint32_t maxInternetLatencyMs = 0;
  // A recovering container (one that reports recoveryProgress) is failed
  // only when its progress stops advancing for this long. 0 means
  // prodigyDefaultRecoveryStallMs.
  uint32_t msRecoveryStall = 0;
};

constexpr static uint32_t prodigyDefaultRecoveryStallMs = 120'000;

static inline int64_t prodigyRecoveryStallMs(const ApplicationConfig& config)
{
  return config.msRecoveryStall ? int64_t(config.msRecoveryStall) : int64_t(prodigyDefaultRecoveryStallMs);
}

static inline bool prodigyApplicationIsolatedChildCgroupsValid(const ApplicationConfig& config)
{
  if (config.isolatedChildMemoryMB == 0) return config.isolatedChildCgroups == 0;
  return config.isolatedChildCgroups >= 1 &&
         config.isolatedChildCgroups <= prodigyContainerRuntimeLimits.maxIsolatedChildCgroups;
}

// The background child's memory.max in MiB for a container of memoryMB.
static inline uint32_t prodigyBackgroundChildMemoryMB(uint32_t memoryMB, uint32_t percent)
{
  return uint32_t((uint64_t(memoryMB) * percent) / 100);
}

static inline bool prodigyApplicationBackgroundChildValid(const ApplicationConfig& config)
{
  if (config.backgroundChildMemoryPercent == 0) return true;
  return config.backgroundChildMemoryPercent <= prodigyContainerRuntimeLimits.maxBackgroundChildMemoryPercent &&
         prodigyBackgroundChildMemoryMB(config.memoryMB, config.backgroundChildMemoryPercent) >=
             prodigyContainerRuntimeLimits.minBackgroundChildMemoryMB;
}

static inline bool applicationUsesSharedCPUs(const ApplicationConfig& config)
{
  return config.cpuMode == ApplicationCPUMode::shared;
}

static inline bool applicationUsesIsolatedCPUs(const ApplicationConfig& config)
{
  return applicationUsesSharedCPUs(config) == false;
}

static inline uint32_t applicationRequestedCPUMillis(const ApplicationConfig& config)
{
  if (applicationUsesSharedCPUs(config))
  {
    if (config.sharedCPUMillis > 0)
    {
      return config.sharedCPUMillis;
    }
  }

  return config.nLogicalCores * prodigyCPUUnitsPerCore;
}

// A vertical CPU step moves a shared-CPU application's core count and, when
// it requests an explicit millicore budget, moves that budget by the same
// number of cores' worth. The budget is what placement charges against the
// machine's shared pool and what the slice's cpu.max quota enforces, so the
// two stay in step with the core count the application is told it has.
static inline void applicationApplyCPUCoreTarget(ApplicationConfig& config, uint32_t targetCores)
{
  if (applicationUsesSharedCPUs(config) && config.sharedCPUMillis > 0 && targetCores != config.nLogicalCores)
  {
    const int64_t millis = int64_t(config.sharedCPUMillis) +
        (int64_t(targetCores) - int64_t(config.nLogicalCores)) * int64_t(prodigyCPUUnitsPerCore);
    config.sharedCPUMillis = millis < 1 ? 1u : (millis > int64_t(UINT32_MAX) ? UINT32_MAX : uint32_t(millis));
  }
  config.nLogicalCores = targetCores;
}

static inline uint32_t applicationSharedCPUCoreHint(const ApplicationConfig& config)
{
  if (applicationUsesSharedCPUs(config))
  {
    if (config.nLogicalCores > 0)
    {
      return config.nLogicalCores;
    }

    return prodigyRoundUpDivideU64(applicationRequestedCPUMillis(config), prodigyCPUUnitsPerCore);
  }

  return config.nLogicalCores;
}

static inline uint32_t applicationRequiredIsolatedCores(const ApplicationConfig& config)
{
  return applicationUsesIsolatedCPUs(config) ? config.nLogicalCores : 0u;
}

static inline uint32_t prodigyStatefulWorkerCountForLogicalCores(uint32_t nLogicalCores)
{
  if (nLogicalCores <= 2)
  {
    return 1;
  }

  return (nLogicalCores - 2);
}

// A stateful member adopts a larger core grant live: the store decides in
// its running process what the extra cores do (more workers, a wider pool).
// Prodigy delivers cores; the database owns its worker count. So a plan that
// allows in-place updates steps every core change in place, dedicated or
// shared. Only a plan that forbids it needs a new cohort.
static inline bool prodigyStatefulCPUStepRequiresTopologyUpgrade(const ApplicationConfig& live, uint32_t targetLogicalCores,
                                                                 bool allowUpdateInPlace)
{
  return live.nLogicalCores != targetLogicalCores && !allowUpdateInPlace;
}

template <typename S>
static void serialize(S&& serializer, ApplicationConfig& config)
{
  serializer.value8b(config.config_version);
  serializer.value8b(config.type);
  serializer.object(config.capabilities);
  serializer.value1b(config.rootFilesystemReadOnly);
  serializer.value2b(config.runAsID);
  serializer.value2b(config.applicationID);
  serializer.value8b(config.versionID);
  serializer.value1b(config.architecture);
  serializer.container(config.requiredIsaFeatures, UINT32_MAX);
  serializer.text1b(config.containerBlobSHA256, 64);
  serializer.value8b(config.containerBlobBytes);
  serializer.value4b(config.filesystemMB);
  serializer.value4b(config.storageMB);
  serializer.value4b(config.memoryMB);
  serializer.value4b(config.nLogicalCores);
  serializer.value4b(config.isolatedChildMemoryMB);
  serializer.value4b(config.isolatedChildCgroups);
  serializer.value4b(config.backgroundChildMemoryPercent);
  serializer.value1b(config.cpuMode);
  serializer.value4b(config.sharedCPUMillis);
  serializer.value4b(config.msTilHealthy);
  serializer.value4b(config.sTilHealthcheck);
  serializer.value4b(config.sTilKillable);
  serializer.value4b(config.minGPUs);
  serializer.value4b(config.gpuMemoryGB);
  serializer.value4b(config.nicSpeedGbps);
  serializer.value4b(config.minInternetDownloadMbps);
  serializer.value4b(config.minInternetUploadMbps);
  serializer.value4b(config.maxInternetLatencyMs);
  serializer.value1b(config.taskExecutionPolicy);
  serializer.value4b(config.msRecoveryStall);
}

constexpr static int64_t prodigyTaskExecutionRecordRetentionMs = 24LL * 60LL * 60LL * 1000LL;
constexpr static uint32_t prodigyTaskResultMaxBytes = 64u * 1024u;
// Evidence tasks may retry after a transient worker failure, but their
// Mothership-owned execution record must reach a terminal state without
// repeatedly re-running a completed or permanently failing fixture.
constexpr static uint32_t prodigyTaskUntilSucceededMaximumAttempts = 3u;

constexpr static const char *prodigyTaskExecutionPolicyName(TaskExecutionPolicy policy)
{
  switch (policy)
  {
    case TaskExecutionPolicy::runOnce:
      return "runOnce";
    case TaskExecutionPolicy::untilSucceeded:
      return "untilSucceeded";
  }

  return "unknown";
}

constexpr static const char *prodigyTaskExecutionStateName(TaskExecutionState state)
{
  switch (state)
  {
    case TaskExecutionState::accepted:
      return "accepted";
    case TaskExecutionState::assigned:
      return "assigned";
    case TaskExecutionState::running:
      return "running";
    case TaskExecutionState::retrying:
      return "retrying";
    case TaskExecutionState::succeeded:
      return "succeeded";
    case TaskExecutionState::failed:
      return "failed";
    case TaskExecutionState::cancelled:
      return "cancelled";
    case TaskExecutionState::lost:
      return "lost";
  }

  return "unknown";
}

constexpr static const char *prodigyTaskTerminationKindName(TaskTerminationKind kind)
{
  switch (kind)
  {
    case TaskTerminationKind::none:
      return "none";
    case TaskTerminationKind::exited:
      return "exited";
    case TaskTerminationKind::signaled:
      return "signaled";
    case TaskTerminationKind::oomKilled:
      return "oomKilled";
    case TaskTerminationKind::startupFailed:
      return "startupFailed";
    case TaskTerminationKind::placementFailed:
      return "placementFailed";
    case TaskTerminationKind::cancelled:
      return "cancelled";
    case TaskTerminationKind::lost:
      return "lost";
  }

  return "unknown";
}

constexpr static const char *prodigyTaskAttemptJournalStateName(TaskAttemptJournalState state)
{
  switch (state)
  {
    case TaskAttemptJournalState::accepted:
      return "accepted";
    case TaskAttemptJournalState::running:
      return "running";
    case TaskAttemptJournalState::terminal:
      return "terminal";
    case TaskAttemptJournalState::acknowledged:
      return "acknowledged";
  }

  return "unknown";
}

constexpr static bool taskExecutionTerminal(TaskExecutionState state)
{
  return state == TaskExecutionState::succeeded || state == TaskExecutionState::failed || state == TaskExecutionState::cancelled || state == TaskExecutionState::lost;
}

constexpr static bool taskTerminationSucceeded(TaskTerminationKind kind, int32_t exitCode)
{
  return kind == TaskTerminationKind::exited && exitCode == 0;
}

class TaskTermination {
public:

  TaskTerminationKind kind = TaskTerminationKind::none;
  int32_t exitCode = 0;
  int32_t signal = 0;
  bool oomKilled = false;
  int64_t observedAtMs = 0;
  String summary;
  String result;

  bool succeeded(void) const
  {
    return taskTerminationSucceeded(kind, exitCode);
  }

  bool operator==(const TaskTermination& other) const
  {
    return kind == other.kind && exitCode == other.exitCode && signal == other.signal && oomKilled == other.oomKilled && observedAtMs == other.observedAtMs && summary == other.summary && result == other.result;
  }
};

template <typename S>
static void serialize(S&& serializer, TaskTermination& termination)
{
  serializer.value1b(termination.kind);
  serializer.value4b(termination.exitCode);
  serializer.value4b(termination.signal);
  serializer.value1b(termination.oomKilled);
  serializer.value8b(termination.observedAtMs);
  serializer.text1b(termination.summary, UINT32_MAX);
  serializer.text1b(termination.result, prodigyTaskResultMaxBytes);
}

class TaskAttemptRecord {
public:

  uint32_t attemptNumber = 0;
  uint128_t containerUUID = 0;
  uint32_t machinePrivate4 = 0;
  TaskExecutionState state = TaskExecutionState::accepted;
  int64_t acceptedAtMs = 0;
  int64_t assignedAtMs = 0;
  int64_t startedAtMs = 0;
  int64_t completedAtMs = 0;
  TaskTermination termination;
  bool noRelaunchTombstone = false;

  bool terminal(void) const
  {
    return taskExecutionTerminal(state);
  }

  bool operator==(const TaskAttemptRecord& other) const
  {
    return attemptNumber == other.attemptNumber && containerUUID == other.containerUUID && machinePrivate4 == other.machinePrivate4 && state == other.state && acceptedAtMs == other.acceptedAtMs && assignedAtMs == other.assignedAtMs && startedAtMs == other.startedAtMs && completedAtMs == other.completedAtMs && termination == other.termination && noRelaunchTombstone == other.noRelaunchTombstone;
  }
};

template <typename S>
static void serialize(S&& serializer, TaskAttemptRecord& attempt)
{
  serializer.value4b(attempt.attemptNumber);
  serializer.value16b(attempt.containerUUID);
  serializer.value4b(attempt.machinePrivate4);
  serializer.value1b(attempt.state);
  serializer.value8b(attempt.acceptedAtMs);
  serializer.value8b(attempt.assignedAtMs);
  serializer.value8b(attempt.startedAtMs);
  serializer.value8b(attempt.completedAtMs);
  serializer.object(attempt.termination);
  serializer.value1b(attempt.noRelaunchTombstone);
}

static inline uint128_t prodigyTaskAttemptJournalKey(uint64_t deploymentID, uint32_t attemptNumber)
{
  return (uint128_t(deploymentID) << 64) | uint128_t(attemptNumber);
}

class TaskAttemptJournalRecord {
public:

  uint64_t deploymentID = 0;
  uint32_t attemptNumber = 0;
  uint128_t containerUUID = 0;
  TaskAttemptJournalState state = TaskAttemptJournalState::accepted;
  int64_t updatedAtMs = 0;
  int64_t expiresAtMs = 0;
  bool hasTermination = false;
  TaskTermination termination;

  uint128_t key(void) const
  {
    return prodigyTaskAttemptJournalKey(deploymentID, attemptNumber);
  }

  bool terminalOutbox(void) const
  {
    return state == TaskAttemptJournalState::terminal && hasTermination;
  }

  bool expired(int64_t nowMs) const
  {
    return state == TaskAttemptJournalState::acknowledged && expiresAtMs > 0 && nowMs >= expiresAtMs;
  }

  bool operator==(const TaskAttemptJournalRecord& other) const
  {
    return deploymentID == other.deploymentID && attemptNumber == other.attemptNumber && containerUUID == other.containerUUID && state == other.state && updatedAtMs == other.updatedAtMs && expiresAtMs == other.expiresAtMs && hasTermination == other.hasTermination && termination == other.termination;
  }
};

template <typename S>
static void serialize(S&& serializer, TaskAttemptJournalRecord& record)
{
  serializer.value8b(record.deploymentID);
  serializer.value4b(record.attemptNumber);
  serializer.value16b(record.containerUUID);
  serializer.value1b(record.state);
  serializer.value8b(record.updatedAtMs);
  serializer.value8b(record.expiresAtMs);
  serializer.value1b(record.hasTermination);
  serializer.object(record.termination);
}

class TaskExecutionRecord {
public:

  uint64_t executionID = 0;
  uint16_t applicationID = 0;
  uint64_t versionID = 0;
  TaskExecutionPolicy policy = TaskExecutionPolicy::runOnce;
  TaskExecutionState state = TaskExecutionState::accepted;
  String fingerprint;
  uint32_t currentAttemptNumber = 0;
  uint32_t attemptsStarted = 0;
  uint32_t attemptsSucceeded = 0;
  uint32_t attemptsFailed = 0;
  uint32_t attemptsLost = 0;
  uint32_t attemptsCancelled = 0;
  int64_t acceptedAtMs = 0;
  int64_t updatedAtMs = 0;
  int64_t completedAtMs = 0;
  int64_t expiresAtMs = 0;
  bool hasLatestNonSuccessAttempt = false;
  TaskAttemptRecord latestNonSuccessAttempt;
  bool hasFinalAttempt = false;
  TaskAttemptRecord finalAttempt;

  bool terminal(void) const
  {
    return taskExecutionTerminal(state);
  }

  bool expired(int64_t nowMs) const
  {
    return terminal() && expiresAtMs > 0 && nowMs >= expiresAtMs;
  }

  bool operator==(const TaskExecutionRecord& other) const
  {
    return executionID == other.executionID && applicationID == other.applicationID && versionID == other.versionID && policy == other.policy && state == other.state && fingerprint == other.fingerprint && currentAttemptNumber == other.currentAttemptNumber && attemptsStarted == other.attemptsStarted && attemptsSucceeded == other.attemptsSucceeded && attemptsFailed == other.attemptsFailed && attemptsLost == other.attemptsLost && attemptsCancelled == other.attemptsCancelled && acceptedAtMs == other.acceptedAtMs && updatedAtMs == other.updatedAtMs && completedAtMs == other.completedAtMs && expiresAtMs == other.expiresAtMs && hasLatestNonSuccessAttempt == other.hasLatestNonSuccessAttempt && latestNonSuccessAttempt == other.latestNonSuccessAttempt && hasFinalAttempt == other.hasFinalAttempt && finalAttempt == other.finalAttempt;
  }
};

template <typename S>
static void serialize(S&& serializer, TaskExecutionRecord& record)
{
  serializer.value8b(record.executionID);
  serializer.value2b(record.applicationID);
  serializer.value8b(record.versionID);
  serializer.value1b(record.policy);
  serializer.value1b(record.state);
  serializer.text1b(record.fingerprint, UINT32_MAX);
  serializer.value4b(record.currentAttemptNumber);
  serializer.value4b(record.attemptsStarted);
  serializer.value4b(record.attemptsSucceeded);
  serializer.value4b(record.attemptsFailed);
  serializer.value4b(record.attemptsLost);
  serializer.value4b(record.attemptsCancelled);
  serializer.value8b(record.acceptedAtMs);
  serializer.value8b(record.updatedAtMs);
  serializer.value8b(record.completedAtMs);
  serializer.value8b(record.expiresAtMs);
  serializer.value1b(record.hasLatestNonSuccessAttempt);
  serializer.object(record.latestNonSuccessAttempt);
  serializer.value1b(record.hasFinalAttempt);
  serializer.object(record.finalAttempt);
}

static inline bool taskExecutionStateTransitionAllowed(TaskExecutionState from, TaskExecutionState to)
{
  if (taskExecutionTerminal(from))
  {
    return false;
  }

  if (from == to)
  {
    return true;
  }

  switch (from)
  {
    case TaskExecutionState::accepted:
      return to == TaskExecutionState::assigned || to == TaskExecutionState::failed || to == TaskExecutionState::cancelled || to == TaskExecutionState::lost;
    case TaskExecutionState::assigned:
      return to == TaskExecutionState::running || to == TaskExecutionState::succeeded || to == TaskExecutionState::failed || to == TaskExecutionState::cancelled || to == TaskExecutionState::lost || to == TaskExecutionState::retrying;
    case TaskExecutionState::running:
      return to == TaskExecutionState::succeeded || to == TaskExecutionState::failed || to == TaskExecutionState::cancelled || to == TaskExecutionState::lost || to == TaskExecutionState::retrying;
    case TaskExecutionState::retrying:
      return to == TaskExecutionState::assigned || to == TaskExecutionState::cancelled || to == TaskExecutionState::lost;
    case TaskExecutionState::succeeded:
    case TaskExecutionState::failed:
    case TaskExecutionState::cancelled:
    case TaskExecutionState::lost:
      return false;
  }

  return false;
}

static inline bool taskExecutionTransition(TaskExecutionRecord& record, TaskExecutionState next, int64_t nowMs, String *failure = nullptr)
{
  if (taskExecutionStateTransitionAllowed(record.state, next) == false)
  {
    if (failure)
    {
      failure->snprintf<"invalid task execution transition from {} to {}"_ctv>(String(prodigyTaskExecutionStateName(record.state)), String(prodigyTaskExecutionStateName(next)));
    }
    return false;
  }

  record.state = next;
  record.updatedAtMs = nowMs;
  if (taskExecutionTerminal(next) && record.completedAtMs == 0)
  {
    record.completedAtMs = nowMs;
    record.expiresAtMs = nowMs + prodigyTaskExecutionRecordRetentionMs;
  }

  return true;
}

static inline TaskExecutionState taskExecutionStateForAttemptTermination(TaskExecutionPolicy policy,
                                                                          const TaskTermination& termination,
                                                                          uint32_t attemptNumber)
{
  if (termination.succeeded())
  {
    return TaskExecutionState::succeeded;
  }
  if (termination.kind == TaskTerminationKind::cancelled)
  {
    return TaskExecutionState::cancelled;
  }
  if (termination.kind == TaskTerminationKind::lost && policy == TaskExecutionPolicy::runOnce)
  {
    return TaskExecutionState::lost;
  }
  if (policy == TaskExecutionPolicy::untilSucceeded && attemptNumber < prodigyTaskUntilSucceededMaximumAttempts)
  {
    return TaskExecutionState::retrying;
  }
  if (termination.kind == TaskTerminationKind::lost)
  {
    return TaskExecutionState::lost;
  }

  return TaskExecutionState::failed;
}

static inline bool taskExecutionCommitAttempt(TaskExecutionRecord& record, const TaskAttemptRecord& attempt, int64_t nowMs, String *failure = nullptr)
{
  if (attempt.attemptNumber == 0)
  {
    if (failure)
    {
      failure->assign("task attempt number must be nonzero"_ctv);
    }
    return false;
  }
  if (record.currentAttemptNumber != 0 && attempt.attemptNumber < record.currentAttemptNumber)
  {
    if (failure)
    {
      failure->assign("task attempt number moved backwards"_ctv);
    }
    return false;
  }

  TaskExecutionState next = taskExecutionStateForAttemptTermination(record.policy, attempt.termination, attempt.attemptNumber);
  if (taskExecutionTransition(record, next, nowMs, failure) == false)
  {
    return false;
  }

  record.currentAttemptNumber = attempt.attemptNumber;
  record.hasFinalAttempt = taskExecutionTerminal(record.state);
  if (record.hasFinalAttempt)
  {
    record.finalAttempt = attempt;
  }

  if (attempt.termination.succeeded())
  {
    record.attemptsSucceeded += 1;
  }
  else if (attempt.termination.kind == TaskTerminationKind::cancelled)
  {
    record.attemptsCancelled += 1;
    record.hasLatestNonSuccessAttempt = true;
    record.latestNonSuccessAttempt = attempt;
  }
  else if (attempt.termination.kind == TaskTerminationKind::lost)
  {
    record.attemptsLost += 1;
    record.hasLatestNonSuccessAttempt = true;
    record.latestNonSuccessAttempt = attempt;
  }
  else
  {
    record.attemptsFailed += 1;
    record.hasLatestNonSuccessAttempt = true;
    record.latestNonSuccessAttempt = attempt;
  }

  return true;
}

// The taskReport suffix naming why the task ended: the deciding attempt's
// termination kind and summary (` termination=<kind> reason="<summary>"`).
// The final attempt decides a terminal task; otherwise the latest failed,
// lost or cancelled attempt explains a retry. Empty when neither exists.
static inline String prodigyTaskExecutionReportOutcome(const TaskExecutionRecord& record)
{
  String outcome = {};
  const TaskAttemptRecord *attempt = record.hasFinalAttempt ? &record.finalAttempt
                                     : (record.hasLatestNonSuccessAttempt ? &record.latestNonSuccessAttempt : nullptr);
  if (attempt == nullptr)
  {
    return outcome;
  }
  // One printable line: the summary can carry a crash report.
  String reason = {};
  const String& summary = attempt->termination.summary;
  for (uint64_t index = 0; index < summary.size() && index < 512; ++index)
  {
    char c = char(summary[index]);
    if (c == '\0')
    {
      break;
    }
    if (c == '"')
    {
      c = '\'';
    }
    else if (c < 32 || c > 126)
    {
      c = ' ';
    }
    reason.append(c);
  }
  String kind = {};
  kind.assign(prodigyTaskTerminationKindName(attempt->termination.kind));
  outcome.snprintf<" termination={} reason=\"{}\""_ctv>(kind, reason);
  return outcome;
}

// Value 2 was the retired cross-cluster global single writer. It stays
// reserved (never reuse); a plan carrying it fails to decode.
enum class StatefulWriterMode : uint8_t {
  localSingleWriter = 0,
  allMasters = 1,
  reserved2 = 2
};

class StatefulDeploymentPlan {
public:

  // 1 member of a shard group per rack (implies 1 per machine)
  // 1 member of a shard group per machine

  // always 3 per group

  // if no previous deployment, start with 1 shard group

  // Derived by prodigyDeriveStatefulServicePrefixes, never authored in a plan.
  uint64_t clientPrefix = 0;
  uint64_t siblingPrefix = 0;
  uint64_t cousinPrefix = 0;
  uint64_t seedingPrefix = 0;
  uint64_t shardingPrefix = 0;

  bool allowUpdateInPlace = false; // for some versions we might not allow this so that we can change data formats etc

  // if we autoscaled the resources when (neverShard == true) then we'd have to include logic about what to do when the instances don't fit on any machine type
  // and then also when a new application version was submitted we'd have to choose the larger of the two
  bool neverShard = false;

  StatefulWriterMode writerMode = StatefulWriterMode::localSingleWriter;
};

template <typename S>
static void serialize(S&& serializer, StatefulDeploymentPlan& plan)
{
  serializer.value8b(plan.clientPrefix);
  serializer.value8b(plan.siblingPrefix);
  serializer.value8b(plan.cousinPrefix);
  serializer.value8b(plan.seedingPrefix);
  serializer.value8b(plan.shardingPrefix);

  serializer.value1b(plan.allowUpdateInPlace);
  // Retired seedingAlways byte: every stateful application is durable.  It is
  // written as zero; a persisted memory-only plan fails closed instead of
  // being reinterpreted as durable.
  uint8_t retiredSeedingAlways = 0;
  serializer.value1b(retiredSeedingAlways);
  if constexpr (requires { serializer.adapter().isCompletedSuccessfully(); })
    if (retiredSeedingAlways != 0)
      serializer.adapter().error(bitsery::ReaderError::InvalidData);
  serializer.value1b(plan.neverShard);
  // Preserve legacy local/all-masters bytes. The retired global single-writer
  // value and anything above it fail closed.
  serializer.value1b(plan.writerMode);
  if constexpr (requires { serializer.adapter().isCompletedSuccessfully(); })
    if (uint8_t(plan.writerMode) > uint8_t(StatefulWriterMode::allMasters))
      serializer.adapter().error(bitsery::ReaderError::InvalidData);
}

static inline uint64_t prodigyRuntimeStatefulServicePrefix(uint16_t applicationID, uint8_t serviceID)
{
  return (uint64_t(applicationID) << 48) | (uint64_t(serviceID) << 40) | (uint64_t(nShardsPerStatefulApplication) - 1);
}

// A deployment plan never carries stateful role prefixes.  Mothership fills
// them from the application ID with the canonical MeshStatefulRole numbering
// and Brain admits only that derivation; the fields stay in the durable plan
// because the wire and persisted formats carry them.
// A reserved application name follows ProdigySDK::applicationNameValid.
// Brain's reservation and a deployment plan's top-level "name" share it.
static inline bool prodigyApplicationNameValid(const String& applicationName)
{
  return ProdigySDK::applicationNameValid(applicationName.data(), size_t(applicationName.size()));
}

static inline void prodigyDeriveStatefulServicePrefixes(StatefulDeploymentPlan& plan, uint16_t applicationID)
{
  plan.clientPrefix = MeshServices::generateStatefulService(applicationID, MeshStatefulRole::clients);
  plan.siblingPrefix = MeshServices::generateStatefulService(applicationID, MeshStatefulRole::siblings);
  plan.cousinPrefix = MeshServices::generateStatefulService(applicationID, MeshStatefulRole::cousins);
  plan.seedingPrefix = MeshServices::generateStatefulService(applicationID, MeshStatefulRole::seeding);
  plan.shardingPrefix = plan.neverShard ? 0 : MeshServices::generateStatefulService(applicationID, MeshStatefulRole::sharding);
}

static inline bool prodigyStatefulServicePrefixesDerived(const StatefulDeploymentPlan& plan, uint16_t applicationID)
{
  StatefulDeploymentPlan derived = plan;
  prodigyDeriveStatefulServicePrefixes(derived, applicationID);
  return plan.clientPrefix == derived.clientPrefix && plan.siblingPrefix == derived.siblingPrefix &&
      plan.cousinPrefix == derived.cousinPrefix && plan.seedingPrefix == derived.seedingPrefix &&
      plan.shardingPrefix == derived.shardingPrefix;
}

// A successor pairs with its live predecessor through these roles, so both
// must name each role by the same service.  A predecessor admitted under an
// older numbering (Truth once used slot 3 for seeding and 4 for cousins)
// would pair the successor's seeding with its cousins.  Sharding is compared
// only when both deployments have it: neverShard leaves it unset.
static inline bool prodigyStatefulServicePrefixesCompatible(const StatefulDeploymentPlan& active,
                                                           const StatefulDeploymentPlan& successor)
{
  return active.clientPrefix == successor.clientPrefix && active.siblingPrefix == successor.siblingPrefix &&
      active.cousinPrefix == successor.cousinPrefix && active.seedingPrefix == successor.seedingPrefix &&
      (active.shardingPrefix == 0 || successor.shardingPrefix == 0 || active.shardingPrefix == successor.shardingPrefix);
}

static inline uint64_t prodigyDefaultStatefulTopologyBridgePrefix(uint16_t applicationID)
{
  if (applicationID == 0)
  {
    return 0;
  }

  return prodigyRuntimeStatefulServicePrefix(applicationID, 6);
}

enum class StatefulMeshRole : uint8_t {
  none,
  client,
  sibling,
  cousin,
  seeding,
  sharding,
  topologyBridge
};

class StatefulMeshRoles {
public:

  uint64_t client = 0;
  uint64_t sibling = 0;
  uint64_t cousin = 0;
  uint64_t seeding = 0;
  uint64_t sharding = 0;
  uint64_t topologyBridge = 0;

  bool hasDistinctServices() const
  {
    // Compare materialized service identities, not the caller's raw prefixes:
    // replacing their group bits can make different input values alias.
    const uint64_t services[] = {client, sibling, cousin, seeding, sharding, topologyBridge};
    for (uint32_t index = 0; index < 6; ++index)
      for (uint32_t other = index + 1; other < 6; ++other)
        if (services[index] != 0 && services[index] == services[other]) return false;
    return true;
  }

  // A member's roles are its own group's services, but a sharding member
  // also subscribes to every prior group's sharding and cousin services.
  // A role therefore matches its own service, its prefix, and the same role
  // in any other shard group.
  StatefulMeshRole classify(uint64_t service) const
  {
    auto matches = [service](uint64_t role) -> bool {
      return role != 0 && service != 0 &&
          (role == service || MeshServices::convertShardToPrefix(role) == MeshServices::convertShardToPrefix(service));
    };

    if (matches(client))
    {
      return StatefulMeshRole::client;
    }

    if (matches(sibling))
    {
      return StatefulMeshRole::sibling;
    }

    if (matches(cousin))
    {
      return StatefulMeshRole::cousin;
    }

    if (matches(seeding))
    {
      return StatefulMeshRole::seeding;
    }

    if (matches(sharding))
    {
      return StatefulMeshRole::sharding;
    }

    if (matches(topologyBridge))
    {
      return StatefulMeshRole::topologyBridge;
    }

    return StatefulMeshRole::none;
  }

  static StatefulMeshRoles forShardGroup(const StatefulDeploymentPlan& plan, uint16_t applicationID, uint32_t shardGroup)
  {
    StatefulMeshRoles roles;
    if (plan.clientPrefix != 0)
    {
      roles.client = MeshServices::constrainPrefixToGroup(plan.clientPrefix, shardGroup);
    }

    if (plan.siblingPrefix != 0)
    {
      roles.sibling = MeshServices::constrainPrefixToGroup(plan.siblingPrefix, shardGroup);
    }

    if (plan.cousinPrefix != 0)
    {
      roles.cousin = MeshServices::constrainPrefixToGroup(plan.cousinPrefix, shardGroup);
    }

    if (plan.seedingPrefix != 0)
    {
      roles.seeding = MeshServices::constrainPrefixToGroup(plan.seedingPrefix, shardGroup);
    }

    if (plan.shardingPrefix != 0)
    {
      roles.sharding = MeshServices::constrainPrefixToGroup(plan.shardingPrefix, shardGroup);
    }

    if (uint64_t topologyBridgePrefix = prodigyDefaultStatefulTopologyBridgePrefix(applicationID); topologyBridgePrefix != 0)
    {
      roles.topologyBridge = MeshServices::constrainPrefixToGroup(topologyBridgePrefix, shardGroup);
    }
    return roles;
  }

  static StatefulMeshRoles forShardGroup(const StatefulDeploymentPlan& plan, uint32_t shardGroup)
  {
    return forShardGroup(plan, 0, shardGroup);
  }
};

static inline bool prodigyStatefulMeshRolesConfigured(const StatefulMeshRoles& roles)
{
  return (roles.client != 0 || roles.sibling != 0 || roles.cousin != 0 || roles.seeding != 0 || roles.sharding != 0 || roles.topologyBridge != 0);
}

template <typename S>
static void serialize(S&& serializer, StatefulMeshRoles& roles)
{
  serializer.value8b(roles.client);
  serializer.value8b(roles.sibling);
  serializer.value8b(roles.cousin);
  serializer.value8b(roles.seeding);
  serializer.value8b(roles.sharding);
  // Reserved legacy bridge slot. Active retained transitions still need its original value.
  serializer.value8b(roles.topologyBridge);
}

template <typename... ServiceMaps>
static inline bool prodigyStatefulBridgeServicesAbsent(uint64_t bridge, const ServiceMaps&... maps)
{
  const auto usesBridge = [bridge](const auto& map) {
    return std::any_of(map.begin(), map.end(), [bridge](const auto& entry) {
      return entry.first == bridge || MeshRegistry::prefixContains(bridge, entry.first);
    });
  };
  return bridge != 0 && (... && !usesBridge(maps));
}

enum class StatefulTopologyServingMode : uint8_t {
  none,
  serve,
  catchupOnly,
  drainOnly,
  // Retired cross-cluster application data authority. Never reuse; decoding
  // it fails closed.
  reserved4,
  allMastersSeedBootstrap
};

enum class StatefulTopologyBridgeMode : uint8_t {
  none,
  sourceToTarget,
  targetToSource,
  bidirectional
};

enum class StatefulWorkerTopologyUpgradePhase : uint8_t {
  none,
  greenBootstrap,
  blueDraining,
  // Retired cross-cluster application data authority (3) and remote
  // all-masters seed bootstrap (4) and its initial variant (5). Never reuse;
  // decoding any of them fails closed.
  reserved3,
  reserved4,
  reserved5,
  memberSeedBootstrap,
  relocatingMember,
  retiringMember
};

static inline bool prodigyMemberRelocationPhase(StatefulWorkerTopologyUpgradePhase phase)
{
  return phase == StatefulWorkerTopologyUpgradePhase::relocatingMember ||
         phase == StatefulWorkerTopologyUpgradePhase::retiringMember;
}

// Binding of a local member seed bootstrap. Source and target clusters are
// always the local cluster; a binding naming another cluster was the retired
// remote all-masters seed bootstrap and fails to decode.
class ProdigyAllMastersSeedBootstrap {
public:
  uint128_t sourceClusterUUID = 0;
  uint128_t targetClusterUUID = 0;
  uint64_t targetDeploymentID = 0;
  uint128_t qualificationRunUUID = 0;
  uint128_t successorOperationUUID = 0;
  uint32_t shardGroup = 0;
  uint64_t expectedSeedGeneration = 0;

  bool operator==(const ProdigyAllMastersSeedBootstrap& o) const {
    return sourceClusterUUID == o.sourceClusterUUID && targetClusterUUID == o.targetClusterUUID &&
        targetDeploymentID == o.targetDeploymentID && qualificationRunUUID == o.qualificationRunUUID &&
        successorOperationUUID == o.successorOperationUUID && shardGroup == o.shardGroup &&
        expectedSeedGeneration == o.expectedSeedGeneration;
  }
};

template <typename S>
static void serialize(S&& s, ProdigyAllMastersSeedBootstrap& v)
{
  s.value16b(v.sourceClusterUUID); s.value16b(v.targetClusterUUID);
  s.value8b(v.targetDeploymentID); s.value16b(v.qualificationRunUUID);
  s.value16b(v.successorOperationUUID); s.value4b(v.shardGroup);
  s.value8b(v.expectedSeedGeneration);
}

static constexpr uint64_t ProdigyMemberSeedBootstrapCapability = uint64_t(1) << 21;
static constexpr uint64_t ProdigyDormantBridgeSlotNormalizationCapability = uint64_t(1) << 22;
static constexpr uint64_t ProdigyMemberRelocationCapability = uint64_t(1) << 27;
static constexpr uint64_t ProdigyInitialServingCohortV1Capability = uint64_t(1) << 32;
static constexpr uint64_t ProdigySequentialRelocationCapability = uint64_t(1) << 30;
// The peer decodes the v38 authority slot, which carries the management
// endpoint and late-launch holds together.
static constexpr uint64_t ProdigyLateLaunchHealthGraceCapability = uint64_t(1) << 31;
static constexpr uint64_t ProdigyConditionalSlotCapability = uint64_t(1) << 33;
// The bounded reader accepts v46 machine budget receipts in the authority snapshot.
static constexpr uint64_t ProdigyMachineBudgetReceiptCapability = uint64_t(1) << 34;
// A slot-aware reader may predate conditional moves and their retained proof.
static constexpr uint64_t ProdigyConditionalHandoffCapability = uint64_t(1) << 35;
// Bit 26 was a retired single-holder seed bootstrap capability; never reuse
// it. Mixed builds must never count that receipt as relocation support.
static_assert((ProdigyMemberRelocationCapability & ((uint64_t(1) << 26) |
    ProdigyMemberSeedBootstrapCapability | ProdigyDormantBridgeSlotNormalizationCapability)) == 0);

class StatefulTopology {
public:

  uint64_t operationID = 0;
  uint32_t shardGroup = 0;
  uint32_t topologyEpoch = 0;
  uint32_t workerCount = 0;
  StatefulTopologyServingMode servingMode = StatefulTopologyServingMode::none;
  uint32_t sourceEpoch = 0;
  uint32_t targetEpoch = 0;
  StatefulTopologyBridgeMode bridgeMode = StatefulTopologyBridgeMode::none;
  ProdigyAllMastersSeedBootstrap allMastersSeedBootstrap;

  // Revision zero is legacy. With a revision, zero is a standby and
  // slots 1..3 identify conditional owners independently of worker count.
  uint8_t conditionalSlot = 0;
  uint64_t conditionalSlotRevision = 0;

  bool operator==(const StatefulTopology&) const = default;

  bool hasConditionalSlotExtension() const
  {
    return conditionalSlot != 0 || conditionalSlotRevision != 0;
  }

  bool conditionalSlotValid() const
  {
    return conditionalSlot <= 3 && (conditionalSlot == 0 || conditionalSlotRevision != 0);
  }

  bool configured(void) const
  {
    return (hasConditionalSlotExtension() || operationID != 0 || topologyEpoch != 0 || workerCount != 0 || servingMode != StatefulTopologyServingMode::none || sourceEpoch != 0 || targetEpoch != 0 || bridgeMode != StatefulTopologyBridgeMode::none);
  }
};

template <typename S>
static void serialize(S&& serializer, StatefulTopology& topology)
{
  serializer.value8b(topology.operationID);
  serializer.value4b(topology.shardGroup);
  serializer.value4b(topology.topologyEpoch);
  serializer.value4b(topology.workerCount);
  serializer.value1b(topology.servingMode);
  serializer.value4b(topology.sourceEpoch);
  serializer.value4b(topology.targetEpoch);
  // Legacy readers reject bridge values above bidirectional before
  // consuming either tail. Only negotiated plans carry the high bit.
  constexpr bool writing = ProdigyPersistentSerializerIsWriter<std::remove_cvref_t<S>>::value;
  constexpr uint8_t slotTag = 0x80;
  uint8_t bridge = 0;
  if constexpr (writing)
  {
    bridge = uint8_t(topology.bridgeMode);
    if (bridge > uint8_t(StatefulTopologyBridgeMode::bidirectional)) bridge = 0x7f;
    if (topology.hasConditionalSlotExtension()) bridge |= slotTag;
  }
  serializer.value1b(bridge);
  if constexpr (!writing)
  {
    topology.bridgeMode = StatefulTopologyBridgeMode(bridge & ~slotTag);
    topology.conditionalSlot = 0;
    topology.conditionalSlotRevision = 0;
    // The retired cross-cluster data-authority mode carried an incompatible tail.
    if (uint8_t(topology.bridgeMode) > uint8_t(StatefulTopologyBridgeMode::bidirectional) ||
        topology.servingMode == StatefulTopologyServingMode::reserved4)
      serializer.adapter().error(bitsery::ReaderError::InvalidData);
  }
  if (topology.servingMode == StatefulTopologyServingMode::allMastersSeedBootstrap)
  {
    serializer.object(topology.allMastersSeedBootstrap);
    // A binding across two clusters was the retired remote all-masters seed
    // bootstrap; it fails closed.
    if constexpr (requires { serializer.adapter().isCompletedSuccessfully(); })
      if (topology.allMastersSeedBootstrap.sourceClusterUUID != topology.allMastersSeedBootstrap.targetClusterUUID)
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
  }
  if (bridge & slotTag)
  {
    uint8_t version = 1;
    serializer.value1b(version);
    serializer.value1b(topology.conditionalSlot);
    serializer.value8b(topology.conditionalSlotRevision);
    if constexpr (!writing)
      if (version != 1 || !topology.conditionalSlotRevision || !topology.conditionalSlotValid())
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
  }
}

enum class ProdigyConditionalHandoffPhase : uint8_t {
  none = 0,
  prepareStandby = 1,
  fenceOld = 2,
  verifyReplacement = 3,
  activateReplacement = 4
};

// A single request and its reply name the same two container incarnations.
// The standby supplies the base proof at preparation. The predecessor adds
// the terminal proof at fencing. Both are echoed unchanged thereafter.
struct ProdigyConditionalHandoff {
  uint8_t protocolVersion = 1;
  ProdigyConditionalHandoffPhase phase = ProdigyConditionalHandoffPhase::none;
  bool response = false, ready = false;
  uint64_t operationID = 0, deploymentID = 0;
  uint32_t shardGroup = 0, sourceEpoch = 0;
  uint128_t predecessorUUID = 0, successorUUID = 0;
  uint128_t predecessorMachineUUID = 0, successorMachineUUID = 0;
  // Same IPv6 representation as the KV peer address.
  uint128_t predecessorAddress = 0, successorAddress = 0;
  uint8_t slot = 0;
  uint64_t oldRevision = 0, standbyRevision = 0, newRevision = 0;
  String baseProof, proof;

  bool operator==(const ProdigyConditionalHandoff&) const = default;

  uint128_t recipientUUID() const
  {
    return phase == ProdigyConditionalHandoffPhase::fenceOld ? predecessorUUID : successorUUID;
  }
};

static inline bool prodigyConditionalHandoffValid(const ProdigyConditionalHandoff& v)
{
  using Phase = ProdigyConditionalHandoffPhase;
  if (v.protocolVersion != 1 || v.phase < Phase::prepareStandby || v.phase > Phase::activateReplacement ||
      (!v.response && v.ready) || !v.operationID || !v.deploymentID || v.shardGroup == UINT32_MAX || !v.sourceEpoch ||
      !v.predecessorUUID || !v.successorUUID || v.predecessorUUID == v.successorUUID ||
      !v.predecessorAddress || !v.successorAddress || v.predecessorAddress == v.successorAddress ||
      !v.predecessorMachineUUID || !v.successorMachineUUID || !v.slot || v.slot > 3 ||
      !v.oldRevision || !v.standbyRevision || v.newRevision <= v.oldRevision || v.newRevision <= v.standbyRevision)
    return false;

  const bool needsBase = v.phase != Phase::prepareStandby || v.ready;
  const bool needsProof = (v.phase == Phase::fenceOld && v.ready) ||
      v.phase == Phase::verifyReplacement || v.phase == Phase::activateReplacement;
  return v.baseProof.size() == (needsBase ? 32u : 0u) && v.proof.size() == (needsProof ? 32u : 0u);
}

static inline bool prodigyConditionalHandoffMatches(const ProdigyConditionalHandoff& request,
                                                   const ProdigyConditionalHandoff& response)
{
  if (request.response || !response.response || !prodigyConditionalHandoffValid(request) ||
      !prodigyConditionalHandoffValid(response)) return false;

  auto expected = request;
  expected.response = true;
  expected.ready = response.ready;
  if (request.phase == ProdigyConditionalHandoffPhase::prepareStandby) expected.baseProof = response.baseProof;
  if (request.phase == ProdigyConditionalHandoffPhase::fenceOld) expected.proof = response.proof;
  return expected == response;
}

template <typename S>
static void serialize(S&& s, ProdigyConditionalHandoff& v)
{
  uint8_t flags = uint8_t(v.response) | (uint8_t(v.ready) << 1);
  s.value1b(v.protocolVersion); s.value1b(v.phase); s.value1b(flags);
  s.value8b(v.operationID); s.value8b(v.deploymentID);
  s.value4b(v.shardGroup); s.value4b(v.sourceEpoch);
  s.value16b(v.predecessorUUID); s.value16b(v.successorUUID);
  s.value16b(v.predecessorMachineUUID); s.value16b(v.successorMachineUUID);
  s.value16b(v.predecessorAddress); s.value16b(v.successorAddress);
  s.value1b(v.slot);
  s.value8b(v.oldRevision); s.value8b(v.standbyRevision); s.value8b(v.newRevision);
  s.text1b(v.baseProof, 32);
  s.text1b(v.proof, 32);
  if constexpr (!ProdigyPersistentSerializerIsWriter<std::remove_cvref_t<S>>::value)
  {
    v.response = (flags & 1) != 0;
    v.ready = (flags & 2) != 0;
    // Only an exact default value may represent absence in an enclosing authority.
    if (flags > 3 || (!prodigyConditionalHandoffValid(v) && v != ProdigyConditionalHandoff{}))
      s.adapter().error(bitsery::ReaderError::InvalidData);
  }
}

// Only the local member seed bootstrap remains: source and target cluster are
// the same cluster.
static inline bool prodigyStatefulTopologyIsAllMastersSeedBootstrap(const StatefulTopology& topology)
{
  const auto& v = topology.allMastersSeedBootstrap;
  return topology.servingMode == StatefulTopologyServingMode::allMastersSeedBootstrap &&
      v.sourceClusterUUID != 0 && v.targetClusterUUID == v.sourceClusterUUID &&
      v.targetDeploymentID != 0 && v.qualificationRunUUID != 0 && v.successorOperationUUID != 0 &&
      v.shardGroup == topology.shardGroup && v.expectedSeedGeneration != 0;
}

static inline bool prodigyStatefulTopologyIsLocalMemberSeedBootstrap(const StatefulTopology& topology)
{
  return prodigyStatefulTopologyIsAllMastersSeedBootstrap(topology);
}

static inline void prodigyPopulateDefaultStatefulTopology(StatefulTopology& topology, uint32_t shardGroup, const ApplicationConfig& config)
{
  topology.shardGroup = shardGroup;

  if (topology.workerCount == 0)
  {
    topology.workerCount = prodigyStatefulWorkerCountForLogicalCores(config.nLogicalCores);
  }

  if (topology.topologyEpoch == 0)
  {
    topology.topologyEpoch = topology.workerCount;
  }

  if (topology.sourceEpoch == 0)
  {
    topology.sourceEpoch = topology.topologyEpoch;
  }

  if (topology.targetEpoch == 0)
  {
    topology.targetEpoch = topology.topologyEpoch;
  }

  if (topology.servingMode == StatefulTopologyServingMode::none)
  {
    topology.servingMode = StatefulTopologyServingMode::serve;
  }
}

static inline bool prodigyStatefulTopologyServesClients(const StatefulTopology& topology)
{
  return topology.servingMode == StatefulTopologyServingMode::serve ||
      prodigyStatefulTopologyIsAllMastersSeedBootstrap(topology);
}

static inline bool prodigyStatefulTopologyShouldAdvertiseBridge(const StatefulTopology& topology)
{
  switch (topology.bridgeMode)
  {
    case StatefulTopologyBridgeMode::sourceToTarget:
      {
        return (topology.topologyEpoch != 0 && topology.topologyEpoch == topology.sourceEpoch);
      }
    case StatefulTopologyBridgeMode::targetToSource:
      {
        return (topology.topologyEpoch != 0 && topology.topologyEpoch == topology.targetEpoch);
      }
    case StatefulTopologyBridgeMode::bidirectional:
      {
        return (topology.topologyEpoch != 0 && (topology.topologyEpoch == topology.sourceEpoch || topology.topologyEpoch == topology.targetEpoch));
      }
    case StatefulTopologyBridgeMode::none:
    default:
      {
        return false;
      }
  }
}

static inline bool prodigyStatefulTopologyShouldSubscribeBridge(const StatefulTopology& topology)
{
  switch (topology.bridgeMode)
  {
    case StatefulTopologyBridgeMode::sourceToTarget:
      {
        return (topology.topologyEpoch != 0 && topology.topologyEpoch == topology.targetEpoch);
      }
    case StatefulTopologyBridgeMode::targetToSource:
      {
        return (topology.topologyEpoch != 0 && topology.topologyEpoch == topology.sourceEpoch);
      }
    case StatefulTopologyBridgeMode::bidirectional:
      {
        return (topology.topologyEpoch != 0 && (topology.topologyEpoch == topology.sourceEpoch || topology.topologyEpoch == topology.targetEpoch));
      }
    case StatefulTopologyBridgeMode::none:
    default:
      {
        return false;
      }
  }
}

class ProdigyStatefulWorkerTopologyUpgradeOperation {
public:

  uint64_t deploymentID = 0;
  uint16_t applicationID = 0;
  uint64_t operationID = 0;
  StatefulWorkerTopologyUpgradePhase phase = StatefulWorkerTopologyUpgradePhase::none;
  uint32_t sourceWorkerCount = 0;
  uint32_t targetWorkerCount = 0;
  uint32_t sourceEpoch = 0;
  uint32_t targetEpoch = 0;
  uint16_t targetLogicalCores = 0;
  uint32_t targetMemoryMB = 0;
  uint32_t targetStorageMB = 0;
  Vector<uint32_t> lockedShardGroups;
  int64_t updatedAtMs = 0;

  bool operator==(const ProdigyStatefulWorkerTopologyUpgradeOperation& other) const
  {
    if (deploymentID != other.deploymentID || applicationID != other.applicationID || operationID != other.operationID || phase != other.phase || sourceWorkerCount != other.sourceWorkerCount || targetWorkerCount != other.targetWorkerCount || sourceEpoch != other.sourceEpoch || targetEpoch != other.targetEpoch || targetLogicalCores != other.targetLogicalCores || targetMemoryMB != other.targetMemoryMB || targetStorageMB != other.targetStorageMB || updatedAtMs != other.updatedAtMs || lockedShardGroups.size() != other.lockedShardGroups.size())
    {
      return false;
    }

    for (uint32_t index = 0; index < lockedShardGroups.size(); ++index)
    {
      if (lockedShardGroups[index] != other.lockedShardGroups[index])
      {
        return false;
      }
    }

    return true;
  }

  bool operator!=(const ProdigyStatefulWorkerTopologyUpgradeOperation& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyStatefulWorkerTopologyUpgradeOperation& operation)
{
  serializer.value8b(operation.deploymentID);
  serializer.value2b(operation.applicationID);
  serializer.value8b(operation.operationID);
  serializer.value1b(operation.phase);
  serializer.value4b(operation.sourceWorkerCount);
  serializer.value4b(operation.targetWorkerCount);
  serializer.value4b(operation.sourceEpoch);
  serializer.value4b(operation.targetEpoch);
  serializer.value2b(operation.targetLogicalCores);
  serializer.value4b(operation.targetMemoryMB);
  serializer.value4b(operation.targetStorageMB);
  serializer.object(operation.lockedShardGroups);
  serializer.value8b(operation.updatedAtMs);
}

class ProdigyStatefulServingAuthorityMember {
public:
  uint128_t containerUUID = 0;
  uint128_t machineUUID = 0;
  uint32_t shardGroup = 0;
  bool isSource = false;
  bool advertiseClient = false;
  String planSHA256;

  bool operator==(const ProdigyStatefulServingAuthorityMember& other) const
  {
    return containerUUID == other.containerUUID && machineUUID == other.machineUUID && shardGroup == other.shardGroup &&
           isSource == other.isSource && advertiseClient == other.advertiseClient && planSHA256.equals(other.planSHA256);
  }
  bool operator!=(const ProdigyStatefulServingAuthorityMember& other) const { return !(*this == other); }
};

template <typename S>
static void serialize(S&& serializer, ProdigyStatefulServingAuthorityMember& member)
{
  serializer.value16b(member.containerUUID); serializer.value16b(member.machineUUID);
  serializer.value4b(member.shardGroup); serializer.value1b(member.isSource);
  serializer.value1b(member.advertiseClient); serializer.text1b(member.planSHA256, 64);
}

static inline bool prodigyStatefulServingApplicationConfigEqual(const ApplicationConfig& a, const ApplicationConfig& b)
{
  String as = {}, bs = {}; ApplicationConfig ac = a, bc = b;
  Vector<int> acaps = {}, bcaps = {};
  for (int value : ac.capabilities) acaps.push_back(value);
  for (int value : bc.capabilities) bcaps.push_back(value);
  std::sort(acaps.begin(), acaps.end()); std::sort(bcaps.begin(), bcaps.end());
  ac.capabilities.clear(); bc.capabilities.clear();
  BitseryEngine::serialize(as, ac); BitseryEngine::serialize(bs, bc);
  return acaps == bcaps && as.equals(bs);
}

// Only the active move has a replacement incarnation. Later moves reserve
// placement in order while the original members continue serving.
struct ProdigyMemberRelocationReservation {
  uint128_t sourceUUID = 0;
  uint128_t machineUUID = 0;

  bool operator==(const ProdigyMemberRelocationReservation&) const = default;
};

class ProdigyStatefulServingAuthority {
public:
  uint64_t deploymentID = 0;
  uint16_t applicationID = 0;
  uint64_t operationID = 0;
  uint64_t revision = 0;
  StatefulWorkerTopologyUpgradePhase phase = StatefulWorkerTopologyUpgradePhase::none;
  uint32_t sourceEpoch = 0;
  uint32_t targetEpoch = 0;
  ApplicationConfig targetConfig;
  bool allMasters = false;
  // Canonical order: shardGroup, isSource, containerUUID.
  Vector<ProdigyStatefulServingAuthorityMember> members;
  ProdigyAllMastersSeedBootstrap allMastersSeedBootstrap;
  // A member repair reserves one fresh UUID before the scheduler can launch it.
  // Its binding names the authenticated quarantined incarnation in qualificationRunUUID.
  uint128_t replacementContainerUUID = 0;
  // A constructive move reserves one destination before admitting its launch.
  // Source and destination stay bound across leadership changes.
  uint128_t relocationSourceUUID = 0;
  uint128_t relocationMachineUUID = 0;
  Vector<ProdigyMemberRelocationReservation> pendingRelocations;
  // Last confirmed response, retained through retirement and activation.
  ProdigyConditionalHandoff conditionalHandoff = {};
  // Temporary permission for a fresh triple. Bits follow the sealed, sorted
  // member order and may only advance for that exact operation.
  bool initialCohortV1 = false;
  uint8_t initialLaunchAcks = 0;

  bool pendingRelocation(uint128_t uuid) const
  {
    return std::any_of(pendingRelocations.begin(), pendingRelocations.end(),
        [uuid](const auto& move) { return move.sourceUUID == uuid; });
  }

  bool operator==(const ProdigyStatefulServingAuthority& other) const
  {
    if (initialCohortV1 != other.initialCohortV1 || initialLaunchAcks != other.initialLaunchAcks ||
        deploymentID != other.deploymentID || applicationID != other.applicationID || operationID != other.operationID ||
        revision != other.revision || phase != other.phase || sourceEpoch != other.sourceEpoch || targetEpoch != other.targetEpoch ||
        allMasters != other.allMasters || pendingRelocations != other.pendingRelocations ||
        !(conditionalHandoff == other.conditionalHandoff) ||
        !prodigyStatefulServingApplicationConfigEqual(targetConfig, other.targetConfig) ||
        (prodigyMemberRelocationPhase(phase) &&
         (relocationSourceUUID != other.relocationSourceUUID || relocationMachineUUID != other.relocationMachineUUID ||
          replacementContainerUUID != other.replacementContainerUUID)) ||
        (phase == StatefulWorkerTopologyUpgradePhase::memberSeedBootstrap &&
         (replacementContainerUUID != other.replacementContainerUUID || !(allMastersSeedBootstrap == other.allMastersSeedBootstrap))) ||
        members.size() != other.members.size()) return false;
    for (uint32_t i = 0; i < members.size(); ++i) if (members[i] != other.members[i]) return false;
    return true;
  }
  bool operator!=(const ProdigyStatefulServingAuthority& other) const { return !(*this == other); }
};

// An abort before cutover: the same operation returns to the source epoch
// with every original member, including the source, and without the
// replacement. Nothing retires, so it needs no retirement witness.
static inline bool prodigyMemberRelocationAbort(const ProdigyStatefulServingAuthority& previous,
                                                const ProdigyStatefulServingAuthority& next)
{
  if (previous.phase != StatefulWorkerTopologyUpgradePhase::relocatingMember ||
      next.phase != StatefulWorkerTopologyUpgradePhase::none || next.operationID != previous.operationID ||
      next.targetEpoch != previous.sourceEpoch || !next.pendingRelocations.empty()) return false;
  uint32_t retained = 0;
  for (const auto& member : previous.members)
  {
    const bool kept = std::any_of(next.members.begin(), next.members.end(), [&](const auto& candidate) {
      return candidate.containerUUID == member.containerUUID && candidate.machineUUID == member.machineUUID &&
             candidate.shardGroup == member.shardGroup;
    });
    if (member.containerUUID == previous.replacementContainerUUID ? kept : !kept) return false;
    retained += kept;
  }
  return retained == next.members.size() &&
         std::any_of(next.members.begin(), next.members.end(), [&](const auto& member) {
           return member.containerUUID == previous.relocationSourceUUID;
         });
}

template <typename S>
static void serialize(S&& serializer, ProdigyStatefulServingAuthority& authority)
{
  serializer.value8b(authority.deploymentID); serializer.value2b(authority.applicationID);
  serializer.value8b(authority.operationID); serializer.value8b(authority.revision);
  // Keep the original phase and layout byte-for-byte for an empty queue.
  constexpr uint8_t queued = 0x80;
  // Older validators reject this phase byte. Emit only after every voter
  // negotiated the V1 purpose. Ordinary serving decisions keep their bytes.
  constexpr uint8_t initialV1 = 0x40;
  // Preserve legacy bytes when there is no acknowledged handoff.
  constexpr uint8_t handoff = 0x20;
  uint8_t phase = uint8_t(authority.phase) | (authority.pendingRelocations.empty() ? 0 : queued) |
                  (authority.initialCohortV1 ? initialV1 : 0) |
                  (authority.conditionalHandoff == ProdigyConditionalHandoff{} ? 0 : handoff);
  serializer.value1b(phase);
  if constexpr (requires { serializer.adapter().isCompletedSuccessfully(); })
  {
    authority.pendingRelocations.clear();
    authority.initialCohortV1 = (phase & initialV1) != 0;
    authority.initialLaunchAcks = 0;
    authority.conditionalHandoff = {};
    authority.phase = StatefulWorkerTopologyUpgradePhase(phase & ~(queued | initialV1 | handoff));
    if (authority.initialCohortV1 && phase != initialV1)
    {
      serializer.adapter().error(bitsery::ReaderError::InvalidData);
      return;
    }
    if ((phase & handoff) && ((phase & queued) || (authority.phase != StatefulWorkerTopologyUpgradePhase::none &&
        !prodigyMemberRelocationPhase(authority.phase))))
    {
      serializer.adapter().error(bitsery::ReaderError::InvalidData);
      return;
    }
    if ((phase & queued) && !prodigyMemberRelocationPhase(authority.phase))
    {
      serializer.adapter().error(bitsery::ReaderError::InvalidData);
      return;
    }
  }
  serializer.value4b(authority.sourceEpoch); serializer.value4b(authority.targetEpoch); serializer.object(authority.targetConfig);
  serializer.value1b(authority.allMasters); serializer.container(authority.members, 4096);
  if (authority.initialCohortV1) serializer.value1b(authority.initialLaunchAcks);
  // The retired cross-cluster data-authority (3) and remote all-masters seed
  // bootstrap (4, 5) phases carried tails this build cannot interpret, so
  // such an authority fails closed.
  if constexpr (requires { serializer.adapter().isCompletedSuccessfully(); })
    if (authority.phase == StatefulWorkerTopologyUpgradePhase::reserved3 ||
        authority.phase == StatefulWorkerTopologyUpgradePhase::reserved4 ||
        authority.phase == StatefulWorkerTopologyUpgradePhase::reserved5)
    {
      serializer.adapter().error(bitsery::ReaderError::InvalidData);
      return;
    }
  if (prodigyMemberRelocationPhase(authority.phase))
  {
    serializer.value16b(authority.relocationSourceUUID);
    serializer.value16b(authority.replacementContainerUUID);
    serializer.value16b(authority.relocationMachineUUID);
    if (phase & queued)
    {
      // One of the bounded 4096 members is already moving. Never truncate
      // an oversized queue to an apparently valid prefix.
      uint16_t count = authority.pendingRelocations.size() < 4096 ? uint16_t(authority.pendingRelocations.size()) : 0;
      serializer.value2b(count);
      if (!count || count >= 4096 || count >= authority.members.size())
      {
        if constexpr (requires { serializer.adapter().isCompletedSuccessfully(); })
          serializer.adapter().error(bitsery::ReaderError::InvalidData);
        return;
      }
      if constexpr (requires { serializer.adapter().isCompletedSuccessfully(); })
        authority.pendingRelocations.resize(count);
      for (auto& move : authority.pendingRelocations)
      {
        serializer.value16b(move.sourceUUID);
        serializer.value16b(move.machineUUID);
      }
    }
  }
  if (phase & handoff)
  {
    serializer.object(authority.conditionalHandoff);
    if constexpr (requires { serializer.adapter().isCompletedSuccessfully(); })
      if (!authority.conditionalHandoff.response || !authority.conditionalHandoff.ready ||
          !prodigyConditionalHandoffValid(authority.conditionalHandoff))
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
  }
  if (authority.phase == StatefulWorkerTopologyUpgradePhase::memberSeedBootstrap) {
    serializer.object(authority.allMastersSeedBootstrap);
    serializer.value16b(authority.replacementContainerUUID);
    if constexpr (requires { serializer.adapter().isCompletedSuccessfully(); })
      if (authority.allMastersSeedBootstrap.sourceClusterUUID != authority.allMastersSeedBootstrap.targetClusterUUID)
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
  }
}

// Legacy topology decisions cover the deployment's remaining shard groups;
// member seed decisions have one explicit repair scope. Both use the same
// serving authority package and may coexist with disjoint member UUIDs.
static inline bool prodigyStatefulServingAuthoritySameScope(
    const ProdigyStatefulServingAuthority& a, const ProdigyStatefulServingAuthority& b)
{
  if (a.deploymentID != b.deploymentID) return false;
  if (a.phase == StatefulWorkerTopologyUpgradePhase::memberSeedBootstrap || b.phase == StatefulWorkerTopologyUpgradePhase::memberSeedBootstrap)
    return a.phase == b.phase && a.allMastersSeedBootstrap.qualificationRunUUID == b.allMastersSeedBootstrap.qualificationRunUUID;
  return true;
}

static inline bool prodigyStatefulServingAuthorityMatchesShard(
    const ProdigyStatefulServingAuthority& authority, uint64_t deploymentID, uint32_t shardGroup)
{
  return authority.deploymentID == deploymentID &&
      (authority.phase == StatefulWorkerTopologyUpgradePhase::memberSeedBootstrap
       ? authority.allMastersSeedBootstrap.shardGroup == shardGroup
       : std::any_of(authority.members.begin(), authority.members.end(), [&](const auto& member) {
           return member.shardGroup == shardGroup;
         }));
}

static inline bool prodigyStatefulServingAuthorityCoversLaunch(
    const ProdigyStatefulServingAuthority& authority, uint64_t deployment, uint32_t shard, uint128_t uuid)
{
  if (authority.initialCohortV1)
    return authority.deploymentID == deployment &&
        std::any_of(authority.members.begin(), authority.members.end(), [&](const auto& member) {
          return member.shardGroup == shard && member.containerUUID == uuid;
        });
  if (authority.phase == StatefulWorkerTopologyUpgradePhase::memberSeedBootstrap)
    return authority.deploymentID == deployment && authority.allMastersSeedBootstrap.shardGroup == shard &&
        authority.replacementContainerUUID == uuid;
  return prodigyStatefulServingAuthorityMatchesShard(authority, deployment, shard);
}

class ProdigyDeferredStatefulScaleIntent {
public:

  uint64_t deploymentID = 0;
  uint16_t applicationID = 0;
  uint32_t targetShardGroups = 0;
  uint16_t targetLogicalCores = 0;
  uint32_t targetMemoryMB = 0;
  uint32_t targetStorageMB = 0;
  int64_t updatedAtMs = 0;

  bool operator==(const ProdigyDeferredStatefulScaleIntent& other) const
  {
    return (deploymentID == other.deploymentID && applicationID == other.applicationID && targetShardGroups == other.targetShardGroups && targetLogicalCores == other.targetLogicalCores && targetMemoryMB == other.targetMemoryMB && targetStorageMB == other.targetStorageMB && updatedAtMs == other.updatedAtMs);
  }

  bool operator!=(const ProdigyDeferredStatefulScaleIntent& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyDeferredStatefulScaleIntent& intent)
{
  serializer.value8b(intent.deploymentID);
  serializer.value2b(intent.applicationID);
  serializer.value4b(intent.targetShardGroups);
  serializer.value2b(intent.targetLogicalCores);
  serializer.value4b(intent.targetMemoryMB);
  serializer.value4b(intent.targetStorageMB);
  serializer.value8b(intent.updatedAtMs);
}

// One in-flight same-container update (stateful.allowUpdateInPlace), kept in
// the replicated master authority from before the command is sent until its
// outcome is known.  A Brain that takes over resolves it against the member's
// Neuron inventory: in the successor deployment means applied, still in the
// predecessor means not applied yet (the same command is sent again and the
// Neuron answers it from its own record), anywhere else halts the rollout.
class ProdigyStatefulInPlaceUpdateOperation {
public:

  uint64_t successorDeploymentID = 0;
  uint64_t predecessorDeploymentID = 0;
  uint128_t containerUUID = 0;
  uint128_t machineUUID = 0;
  int64_t issuedAtMs = 0;

  bool valid(void) const
  {
    return successorDeploymentID != 0 && predecessorDeploymentID != 0 &&
        successorDeploymentID != predecessorDeploymentID && containerUUID != 0 && machineUUID != 0;
  }

  bool operator==(const ProdigyStatefulInPlaceUpdateOperation& other) const
  {
    return successorDeploymentID == other.successorDeploymentID && predecessorDeploymentID == other.predecessorDeploymentID &&
        containerUUID == other.containerUUID && machineUUID == other.machineUUID && issuedAtMs == other.issuedAtMs;
  }

  bool operator!=(const ProdigyStatefulInPlaceUpdateOperation& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyStatefulInPlaceUpdateOperation& operation)
{
  serializer.value8b(operation.successorDeploymentID);
  serializer.value8b(operation.predecessorDeploymentID);
  serializer.value16b(operation.containerUUID);
  serializer.value16b(operation.machineUUID);
  serializer.value8b(operation.issuedAtMs);
}

// The holder of one shard group's `clients` number in a deployment whose
// stateful.writerMode is not allMasters.
// The generation grows on every holder change, including a revoke that
// leaves no holder (holderUUID 0).  It is persisted before any member is told
// or paired, so it is monotonic across master failover.
class ProdigySingleHolderRecord {
public:

  uint64_t service = 0;
  uint64_t generation = 0;
  uint128_t holderUUID = 0;

  bool operator==(const ProdigySingleHolderRecord& other) const
  {
    return service == other.service && generation == other.generation && holderUUID == other.holderUUID;
  }

  bool valid(void) const
  {
    // A record names one shard group's clients service of an application.
    return (service >> 48) != 0 && MeshServices::isShard(service) && generation != 0;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigySingleHolderRecord& record)
{
  serializer.value8b(record.service);
  serializer.value8b(record.generation);
  serializer.value16b(record.holderUUID);
}

// Canonical order is strictly increasing service: one record per service number.
static inline bool prodigySingleHolderRecordsValid(const Vector<ProdigySingleHolderRecord>& records)
{
  for (uint32_t index = 0; index < records.size(); ++index)
  {
    if (records[index].valid() == false || (index > 0 && records[index - 1].service >= records[index].service))
    {
      return false;
    }
  }
  return true;
}

static inline ProdigySingleHolderRecord *prodigyFindSingleHolderRecord(Vector<ProdigySingleHolderRecord>& records, uint64_t service)
{
  for (ProdigySingleHolderRecord& record : records)
  {
    if (record.service == service) return &record;
  }
  return nullptr;
}

static inline const ProdigySingleHolderRecord *prodigyFindSingleHolderRecord(const Vector<ProdigySingleHolderRecord>& records,
                                                                             uint64_t service)
{
  for (const ProdigySingleHolderRecord& record : records)
  {
    if (record.service == service) return &record;
  }
  return nullptr;
}

static inline void prodigyUpsertSingleHolderRecord(Vector<ProdigySingleHolderRecord>& records, const ProdigySingleHolderRecord& record)
{
  uint32_t index = 0;
  while (index < records.size() && records[index].service < record.service) ++index;
  if (index < records.size() && records[index].service == record.service)
  {
    records[index] = record;
    return;
  }
  records.insert(records.begin() + index, record);
}

// Canonical order is strictly increasing container UUID: one update per member.
static inline bool prodigyStatefulInPlaceUpdateOperationsValid(const Vector<ProdigyStatefulInPlaceUpdateOperation>& operations)
{
  for (uint32_t index = 0; index < operations.size(); ++index)
  {
    if (operations[index].valid() == false ||
        (index > 0 && operations[index - 1].containerUUID >= operations[index].containerUUID))
    {
      return false;
    }
  }
  return true;
}

static inline void prodigyUpsertStatefulInPlaceUpdateOperation(Vector<ProdigyStatefulInPlaceUpdateOperation>& operations,
                                                                const ProdigyStatefulInPlaceUpdateOperation& operation)
{
  uint32_t index = 0;
  while (index < operations.size() && operations[index].containerUUID < operation.containerUUID) ++index;
  if (index < operations.size() && operations[index].containerUUID == operation.containerUUID)
  {
    operations[index] = operation;
    return;
  }
  operations.insert(operations.begin() + index, operation);
}

static inline bool prodigyEraseStatefulInPlaceUpdateOperation(Vector<ProdigyStatefulInPlaceUpdateOperation>& operations, uint128_t containerUUID)
{
  for (uint32_t index = 0; index < operations.size(); ++index)
  {
    if (operations[index].containerUUID == containerUUID)
    {
      operations.erase(operations.begin() + index);
      return true;
    }
  }
  return false;
}

// One bucket of the stateless surge-promotion window: the minimum surge
// target observed by any autoscale tick inside [bucketStartMs, +width).
class ProdigyStatelessAutoscaleSurgeSample {
public:

  int64_t bucketStartMs = 0;
  uint32_t minimumSurge = 0;

  bool operator==(const ProdigyStatelessAutoscaleSurgeSample& other) const
  {
    return bucketStartMs == other.bucketStartMs && minimumSurge == other.minimumSurge;
  }

  bool operator!=(const ProdigyStatelessAutoscaleSurgeSample& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyStatelessAutoscaleSurgeSample& sample)
{
  serializer.value8b(sample.bucketStartMs);
  serializer.value4b(sample.minimumSurge);
}

// The window is divided into this many buckets; one extra bucket may be
// partially outside the window while the current one fills.
constexpr inline uint32_t ProdigyStatelessAutoscaleSurgeBuckets = 24;
constexpr inline uint32_t ProdigyStatelessAutoscaleMaximumSurgeSamples = ProdigyStatelessAutoscaleSurgeBuckets + 1;
constexpr inline uint32_t ProdigyStatelessAutoscaleMaximumStates = 4096;

// Durable autoscale state of one stateless deployment: its autoscaled base
// and surge targets, and the surge-to-base promotion / base demotion clocks.
// A promoted Brain restores it so failover keeps grown capacity.
class ProdigyStatelessAutoscaleState {
public:

  uint64_t deploymentID = 0;
  uint16_t applicationID = 0;
  uint32_t targetBase = 0;
  uint32_t targetSurge = 0;
  // Start of the current promotion observation; promotion needs a full window.
  int64_t observationStartMs = 0;
  // Start of the current uninterrupted downscale signal; zero when not held.
  int64_t downscaleSinceMs = 0;
  Vector<ProdigyStatelessAutoscaleSurgeSample> surgeSamples;

  bool operator==(const ProdigyStatelessAutoscaleState& other) const
  {
    if (deploymentID != other.deploymentID || applicationID != other.applicationID ||
        targetBase != other.targetBase || targetSurge != other.targetSurge ||
        observationStartMs != other.observationStartMs || downscaleSinceMs != other.downscaleSinceMs ||
        surgeSamples.size() != other.surgeSamples.size())
    {
      return false;
    }
    for (uint32_t index = 0; index < surgeSamples.size(); ++index)
    {
      if (surgeSamples[index] != other.surgeSamples[index]) return false;
    }
    return true;
  }

  bool operator!=(const ProdigyStatelessAutoscaleState& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyStatelessAutoscaleState& state)
{
  serializer.value8b(state.deploymentID);
  serializer.value2b(state.applicationID);
  serializer.value4b(state.targetBase);
  serializer.value4b(state.targetSurge);
  serializer.value8b(state.observationStartMs);
  serializer.value8b(state.downscaleSinceMs);
  serializer.container(state.surgeSamples, ProdigyStatelessAutoscaleMaximumSurgeSamples,
      [](auto& nested, ProdigyStatelessAutoscaleSurgeSample& sample) { nested.object(sample); });
}

// Canonical form: one record per deployment in ascending deployment order,
// each with strictly ascending sample buckets.
static inline bool prodigyStatelessAutoscaleStatesValid(const Vector<ProdigyStatelessAutoscaleState>& states)
{
  if (states.size() > ProdigyStatelessAutoscaleMaximumStates) return false;
  for (uint32_t index = 0; index < states.size(); ++index)
  {
    const ProdigyStatelessAutoscaleState& state = states[index];
    if (state.deploymentID == 0 || state.applicationID == 0 ||
        (index > 0 && states[index - 1].deploymentID >= state.deploymentID) ||
        state.surgeSamples.size() > ProdigyStatelessAutoscaleMaximumSurgeSamples ||
        state.observationStartMs < 0 || state.downscaleSinceMs < 0)
    {
      return false;
    }
    for (uint32_t sample = 1; sample < state.surgeSamples.size(); ++sample)
    {
      if (state.surgeSamples[sample - 1].bucketStartMs >= state.surgeSamples[sample].bucketStartMs) return false;
    }
  }
  return true;
}


class StatelessDeploymentPlan {
public:

  uint32_t nBase = 0;

  // assume 5 racks each with 1 machine, and a concentration limit of 35% (to give some wiggle room... allowing stateless application to only deploy 3 instances.. yet this would subject them to movability?? they'd only be movable to other reserved machines though...)

  /* case study

     assume 35% maxPerRackRatio and 3 application server base instances... each rack (and machine) would have 33% concentration

     during normal operation

        these instances could be moved to any other reserved machine. every instance could be moved in the same operation, so we'd have to be careful that the moves don't occur
        simultaneously or all instances could be killed at the same time.

        when surge instances are added, they'd be added to the other 2 reserved machines, each machine now having 20% concentration. when the 6th is added, it could be added to any
        machine, which would now have 2/6 or 33%. the point is we need to make sure when this 2/6 occurs, that we aren't over the concentration limit. if we only had 4 racks, the
        concentration limit would need to be 40% and if we had 3 racks it would need to be 50%.

        but as soon as we add another machine (spot or reserved), if it landed on an existing rack... it's possible that rack is already at the concentration limit due to unbalanced
        scheduling. and even if distribution were equal... thus 20% on each... we still couldn't fill that machine with the same number of instances as the other because then we'd be at 40% rack concentration.

        so maybe we do both machine and rack concentrations... but set the rack concentration to at least 41% and the machine concentration to 34%

        but it's possible we were only scheduled onto say 4 of the 5 reserved machines... so each machine is now 25%

        not a complete analysis but approximately we should be fine!!! because if we failed to schedule, we'd attempt compaction, which would ensure rebalancing..

     if one machine failed

        we could lose at most the concentration limit

     if one failed they'd jump to 50%. no action would be taken when the  concentration is breached. and those instances could not be moved either.
  */

  // maxPerMachineRatio < maxPerRackRatio
  // if there is only 1 machine per rack, the maxPerMachineRatio is always breached before maxPerRackRatio
  // if there are 2 machines per rack, then maxPerRackRatio imposes the bound
  // as we scale, we'll drastically lower these ratios to single digits
  float maxPerRackRatio = 0.0f;
  float maxPerMachineRatio = 0.0f; // relative to rack %

  bool moveableDuringCompaction = false;
};

template <typename S>
static void serialize(S&& serializer, StatelessDeploymentPlan& plan)
{
  serializer.value4b(plan.nBase);
  serializer.value4b(plan.maxPerRackRatio);
  serializer.value4b(plan.maxPerMachineRatio);

  serializer.value1b(plan.moveableDuringCompaction);
}

class FailureReport {
public:

  uint128_t containerUUID;
  String report; // maybe sometimes coredumps, maybe sometimes traces, maybe sometimes messages
  int64_t approxTimeMs;
  uint32_t nthCrash;
  int signal;
  bool restarted;
  bool wasCanary;

  void stringify(String& string, uint8_t nTabs) const
  {
    string.appendTabs(nTabs);
    string.append("Failure Report:\n"_ctv);

    string.snprintf_tab_add<"\tnreport: {}\n"_ctv>(nTabs, report);
    string.snprintf_tab_add<"\tnapproxTime: {}\n"_ctv>(nTabs, String::epochMsToDateTime(approxTimeMs));
    string.snprintf_tab_add<"\tnnthCrash: {itoa}\n"_ctv>(nTabs, nthCrash);
    string.snprintf_tab_add<"\tnsignal: {itoa}\n"_ctv>(nTabs, signal);
    string.snprintf_tab_add<"\tnrestarted: {}\n"_ctv>(nTabs, restarted ? String("true"_ctv) : String("false"_ctv));
    string.snprintf_tab_add<"\tnwasCanary: {}\n"_ctv>(nTabs, wasCanary ? String("true"_ctv) : String("false"_ctv));
  }
};

template <typename S>
static void serialize(S&& serializer, FailureReport& freport)
{
  serializer.value16b(freport.containerUUID);
  serializer.text1b(freport.report, UINT32_MAX);
  serializer.value8b(freport.approxTimeMs);
  serializer.value4b(freport.nthCrash);
  serializer.value4b(freport.signal);
  serializer.value1b(freport.restarted);
  serializer.value1b(freport.wasCanary);
}

constexpr static uint32_t containerLogsDefaultMaximumBytes = 64U * 1024U;
constexpr static uint32_t containerLogsMaximumBytes = 1024U * 1024U;
constexpr static uint32_t containerLogsMaximumEntries = 64;
constexpr static uint32_t containerLogsMaximumWireBytes = containerLogsMaximumBytes + 16U * 1024U;

class ContainerLogEntry {
public:

  uint128_t machineUUID = 0;
  uint128_t containerUUID = 0;
  int64_t capturedAtMs = 0;
  bool running = false;
  bool truncated = false;
  String standardOutput;
  String standardError;
};

template <typename S>
static void serialize(S&& serializer, ContainerLogEntry& entry)
{
  serializer.value16b(entry.machineUUID);
  serializer.value16b(entry.containerUUID);
  serializer.value8b(entry.capturedAtMs);
  serializer.value1b(entry.running);
  serializer.value1b(entry.truncated);
  serializer.text1b(entry.standardOutput, containerLogsMaximumBytes);
  serializer.text1b(entry.standardError, containerLogsMaximumBytes);
}

class ContainerLogsOperation {
public:

  uint64_t requestID = 0;
  uint16_t applicationID = 0;
  uint128_t containerUUID = 0;
  uint32_t maximumBytes = containerLogsDefaultMaximumBytes;
  bool includeRunning = true;
  bool includeFailed = true;
  bool success = false;
  bool truncated = false;
  String failure;
  Vector<ContainerLogEntry> entries;
};

template <typename S>
static void serialize(S&& serializer, ContainerLogsOperation& operation)
{
  serializer.value8b(operation.requestID);
  serializer.value2b(operation.applicationID);
  serializer.value16b(operation.containerUUID);
  serializer.value4b(operation.maximumBytes);
  serializer.value1b(operation.includeRunning);
  serializer.value1b(operation.includeFailed);
  serializer.value1b(operation.success);
  serializer.value1b(operation.truncated);
  serializer.text1b(operation.failure, 4096);
  serializer.container(operation.entries, containerLogsMaximumEntries, [](S& serializer, ContainerLogEntry& entry) {
    serializer.object(entry);
  });
}

class ScalerState {
public:

  String name;
  double value;
  int64_t queryTimeMs;

  ScalerState()
      : value(0),
        queryTimeMs(0)
  {}
  ScalerState(const String& _name, double _value, int64_t _queryTimeMs)
      : name(_name),
        value(_value),
        queryTimeMs(_queryTimeMs)
  {}

  void stringify(String& string, uint8_t nTabs) const
  {
    string.appendTabs(nTabs);
    string.append("Scaler:\n"_ctv);

    string.snprintf_tab_add<"\tname: {}\n"_ctv>(nTabs, name);
    string.snprintf_tab_add<"\tnvalue: {dtoa:2}\n"_ctv>(nTabs, value);
    string.snprintf_tab_add<"\tnqueryTime: {}\n"_ctv>(nTabs, String::epochMsToDateTime(queryTimeMs));
  }
};

template <typename S>
static void serialize(S&& serializer, ScalerState& state)
{
  serializer.text1b(state.name, UINT32_MAX);
  serializer.value8b(state.value);
  serializer.value8b(state.queryTimeMs);
}

// What the container's latest answer, or the Neuron, concluded. Reported to
// the Brain and kept per member; values 1-3 equal the resourceDelta answer
// phases (ProdigyWire::ResourceDeltaPhase).
enum class ProdigyResizeOutcome : uint8_t {
  notDeclared = 0, // the container does not acknowledge resizes
  adopted = 1,
  rejected = 2,
  deferred = 3,    // interim: the grant is in place, adoption pending
  timedOut = 4,
  failed = 5       // the Neuron could not apply the grant
};

constexpr static uint8_t prodigyResizeOutcomeMax = uint8_t(ProdigyResizeOutcome::failed);
// ProdigyWire::ResourceDeltaReasonCode::belowAllocated, the largest reason code.
constexpr static uint8_t prodigyResizeReasonCodeMax = 2;
// A subscription of a live deployment's plan that no live deployment of the
// subscribed application advertises, so it cannot pair: the application has
// no deployment, or none advertises that role or group.  A reserved name that
// never deploys (a typo) stays visible here.
class UnpairedSubscription {
public:

  String applicationName;
  uint8_t role = 0; // ProdigySDK::ServiceRole
  uint32_t shardGroup = ProdigySDK::NoShardGroup;

  bool operator==(const UnpairedSubscription&) const = default;
};

template <typename S>
static void serialize(S&& serializer, UnpairedSubscription& subscription)
{
  serializer.text1b(subscription.applicationName, ProdigySDK::MaxApplicationNameBytes);
  serializer.value1b(subscription.role);
  serializer.value4b(subscription.shardGroup);
}

static inline const char *prodigyServiceRoleName(uint8_t role)
{
  switch (role)
  {
    case uint8_t(ProdigySDK::ServiceRole::clients): return "clients";
    case uint8_t(ProdigySDK::ServiceRole::siblings): return "siblings";
    case uint8_t(ProdigySDK::ServiceRole::cousins): return "cousins";
    case uint8_t(ProdigySDK::ServiceRole::seeding): return "seeding";
    case uint8_t(ProdigySDK::ServiceRole::sharding): return "sharding";
    default: return "invalid";
  }
}

static inline void prodigyStringifyUnpairedSubscriptions(String& string, uint8_t nTabs,
                                                         const Vector<UnpairedSubscription>& unpairedSubscriptions)
{
  for (const UnpairedSubscription& unpaired : unpairedSubscriptions)
  {
    String role = {};
    role.assign(prodigyServiceRoleName(unpaired.role));
    if (unpaired.shardGroup == ProdigySDK::NoShardGroup)
    {
      string.snprintf_tab_add<"unpairedSubscription: {} {} (no deployment advertises it)\n"_ctv>(
          nTabs, unpaired.applicationName, role);
    }
    else
    {
      string.snprintf_tab_add<"unpairedSubscription: {} {} shardGroup={itoa} (no deployment advertises it)\n"_ctv>(
          nTabs, unpaired.applicationName, role, unpaired.shardGroup);
    }
  }
}

// A pairing activation a Neuron refused because the container could not be
// told the peer (NeuronTopic::pairingActivationRefused). The pairing is not
// in effect for those containers.
class RefusedPairing {
public:

  String applicationName; // the application whose role was paired
  uint8_t role = 0; // ProdigySDK::ServiceRole
  uint32_t shardGroup = ProdigySDK::NoShardGroup;
  bool advertisement = false; // the refusing container advertised the role
  uint32_t containers = 0;

  bool operator==(const RefusedPairing&) const = default;
};

template <typename S>
static void serialize(S&& serializer, RefusedPairing& refused)
{
  serializer.text1b(refused.applicationName, ProdigySDK::MaxApplicationNameBytes);
  serializer.value1b(refused.role);
  serializer.value4b(refused.shardGroup);
  serializer.value1b(refused.advertisement);
  serializer.value4b(refused.containers);
}

class DeploymentStatusReport {
public:

  uint64_t versionID;
  // The Brain's ID for this deployment, so an operator command can name it
  // as NAME@VERSION without composing it.
  uint64_t deploymentID = 0;

  DeploymentState state = DeploymentState::none;
  int64_t stateSinceMs;
  // This deployment's subscriptions that nothing advertises (contract 4(b)).
  Vector<UnpairedSubscription> unpairedSubscriptions;
  // Pairings this deployment's Neurons refused to apply.
  Vector<RefusedPairing> refusedPairings;

  bool isStateful;
  uint32_t nShardGroups;

  uint32_t nTarget;
  uint32_t nTargetBase;
  uint32_t nTargetSurge;

  uint32_t nDeployed;
  uint32_t nDeployedCanary;
  uint32_t nDeployedBase;
  uint32_t nDeployedSurge;

  uint32_t nHealthy;
  uint32_t nHealthyCanary;
  uint32_t nHealthyBase;
  uint32_t nHealthySurge;

  uint32_t nCrashes;
  uint32_t nTlsIdentityExpected;
  uint32_t nTlsIdentityFresh;
  uint32_t nTlsIdentityStale;
  uint32_t nTlsIdentityPending;
  // Healthy containers with wormholes, and those whose wormhole routes every
  // target machine's Switchboard has applied. A process can be healthy before
  // its external routes are programmed; clients wait for applied.
  uint32_t nWormholeRoutesExpected = 0;
  uint32_t nWormholeRoutesApplied = 0;

  Vector<ScalerState> lastScalerStates;
  Vector<FailureReport> failureReports;

  // Per-container runtime resources (reported by brain from neuron runtime state)
  class ContainerRuntime {
  public:

    uint128_t uuid;
    uint16_t nLogicalCores;
    uint32_t memoryMB;
    uint32_t storageMB;

    ContainerRuntime() = default;
    ContainerRuntime(uint128_t _uuid, uint16_t _cores, uint32_t _memMB, uint32_t _storMB)
        : uuid(_uuid),
          nLogicalCores(_cores),
          memoryMB(_memMB),
          storageMB(_storMB)
    {}

    void stringify(String& string, uint8_t nTabs) const
    {
      string.appendTabs(nTabs);
      string.snprintf_tab_add<"containerRuntime: cores={itoa} memMB={itoa} storMB={itoa} uuid={itoa}\n"_ctv>(nTabs, nLogicalCores, memoryMB, storageMB, uuid);
    }
  };

  template <typename S>
  friend void serialize(S&& serializer, DeploymentStatusReport::ContainerRuntime& rt);

  // Bitsery serialize for nested ContainerRuntime
  template <typename S>
  static void serialize(S&& serializer, ContainerRuntime& rt)
  {
    serializer.value16b(rt.uuid);
    serializer.value2b(rt.nLogicalCores);
    serializer.value4b(rt.memoryMB);
    serializer.value4b(rt.storageMB);
  }

  Vector<ContainerRuntime> containerRuntimes;

  // A member's latest resize adoption answer (prodigy/types.h
  // ProdigyResizeOutcome), set only from the container's reply. Printed
  // under its containerRuntime line as storeAdoption=<adopted|deferred|
  // rejected|timedOut|notDeclared>. A member with no reply yet has none.
  class StoreAdoption {
  public:

    uint128_t uuid = 0;
    uint64_t deltaID = 0;
    uint8_t outcome = 0;
    uint8_t failures = 0;
    uint16_t cores = 0;
    uint32_t memoryMB = 0;
    uint32_t storageMB = 0;
    // deferred: the first deferral of this deltaID (wall-clock UTC ms) and
    // its age in seconds when the report was made.
    int64_t deferredSinceMs = 0;
    int64_t deferredAgeSeconds = 0;
    // ProdigyWire::ResourceDeltaReasonCode of a rejection or deferral.
    uint8_t reasonCode = 0;
    String reason;

    static const char *reasonCodeName(uint8_t value)
    {
      switch (value)
      {
        case 1: return "relaunchRequired";
        case 2: return "belowAllocated";
        default: return "unspecified";
      }
    }

    static const char *outcomeName(uint8_t value)
    {
      switch (ProdigyResizeOutcome(value))
      {
        case ProdigyResizeOutcome::notDeclared: return "notDeclared";
        case ProdigyResizeOutcome::adopted: return "adopted";
        case ProdigyResizeOutcome::rejected: return "rejected";
        case ProdigyResizeOutcome::deferred: return "deferred";
        case ProdigyResizeOutcome::timedOut: return "timedOut";
        case ProdigyResizeOutcome::failed: return "failed";
      }
      return "unknown";
    }

    void stringify(String& string, uint8_t nTabs) const
    {
      string.appendTabs(nTabs);
      String name = {};
      name.assign(outcomeName(outcome));
      String code = {};
      code.assign(reasonCodeName(reasonCode));
      switch (ProdigyResizeOutcome(outcome))
      {
        case ProdigyResizeOutcome::adopted:
          {
            string.snprintf_tab_add<"storeAdoption=adopted cores={itoa} memMB={itoa} storMB={itoa} deltaID={itoa} uuid={itoa}\n"_ctv>(
                nTabs, cores, memoryMB, storageMB, deltaID, uuid);
            break;
          }
        case ProdigyResizeOutcome::deferred:
          {
            char since[32] = {};
            const time_t seconds = time_t(deferredSinceMs / 1000);
            struct tm utc = {};
            if (gmtime_r(&seconds, &utc) == nullptr || strftime(since, sizeof(since), "%Y-%m-%dT%H:%M:%SZ", &utc) == 0)
              since[0] = '\0';
            String sinceText = {};
            sinceText.assign(since);
            string.snprintf_tab_add<"storeAdoption=deferred reason=\"{}\" code={} since={} ageSeconds={itoa} deltaID={itoa} uuid={itoa}\n"_ctv>(
                nTabs, reason, code, sinceText, deferredAgeSeconds, deltaID, uuid);
            break;
          }
        case ProdigyResizeOutcome::rejected:
          {
            string.snprintf_tab_add<"storeAdoption=rejected reason=\"{}\" code={} failures={itoa} deltaID={itoa} uuid={itoa}\n"_ctv>(
                nTabs, reason, code, failures, deltaID, uuid);
            break;
          }
        default:
          {
            string.snprintf_tab_add<"storeAdoption={} failures={itoa} deltaID={itoa} uuid={itoa}\n"_ctv>(
                nTabs, name, failures, deltaID, uuid);
            break;
          }
      }
    }
  };

  template <typename S>
  static void serialize(S&& serializer, StoreAdoption& adoption)
  {
    serializer.value16b(adoption.uuid);
    serializer.value8b(adoption.deltaID);
    serializer.value1b(adoption.outcome);
    serializer.value1b(adoption.failures);
    serializer.value2b(adoption.cores);
    serializer.value4b(adoption.memoryMB);
    serializer.value4b(adoption.storageMB);
    serializer.value8b(adoption.deferredSinceMs);
    serializer.value8b(adoption.deferredAgeSeconds);
    serializer.value1b(adoption.reasonCode);
    serializer.text1b(adoption.reason, 256);
  }

  Vector<StoreAdoption> storeAdoptions;
  // Why a pending rollout is not taking its next step, naming what it waits
  // for; empty when it is not held.
  String rolloutHold;
  // Set while stateful members wait because every candidate machine already
  // hosts a live member of their shard group: the group, and how many more
  // machines free of it the wait needs. UINT32_MAX and 0 when not blocked.
  uint32_t separationBlockedShardGroup = UINT32_MAX;
  uint32_t separationMachinesNeeded = 0;

  void stringify(String& string, uint8_t nTabs) const
  {
    string.appendTabs(nTabs);
    string.snprintf_tab_add<"versionID: {itoa}\n"_ctv>(nTabs, versionID);
    string.snprintf_tab_add<"deploymentID: {itoa}\n"_ctv>(nTabs, deploymentID);
    prodigyStringifyUnpairedSubscriptions(string, nTabs, unpairedSubscriptions);
    for (const RefusedPairing& refused : refusedPairings)
    {
      String role = {};
      role.assign(prodigyServiceRoleName(refused.role));
      String direction = {};
      direction.assign(refused.advertisement ? "advertisement" : "subscription");
      if (refused.shardGroup == ProdigySDK::NoShardGroup)
      {
        string.snprintf_tab_add<"refusedPairing: {} {} {} on {itoa} containers (the peer could not be named)\n"_ctv>(
            nTabs, direction, refused.applicationName, role, refused.containers);
      }
      else
      {
        string.snprintf_tab_add<"refusedPairing: {} {} {} shardGroup={itoa} on {itoa} containers (the peer could not be named)\n"_ctv>(
            nTabs, direction, refused.applicationName, role, refused.shardGroup, refused.containers);
      }
    }

    string.appendTabs(nTabs);
    string.append("state: "_ctv);

    switch (state)
    {
      case DeploymentState::none:
        {
          string.append("DeploymentState::none\n"_ctv);
          break;
        }
      case DeploymentState::waitingToDeploy:
        {
          string.append("DeploymentState::waitingToDeploy\n"_ctv);
          break;
        }
      case DeploymentState::canaries:
        {
          string.append("DeploymentState::canaries\n"_ctv);
          break;
        }
      case DeploymentState::deploying:
        {
          string.append("DeploymentState::deploying\n"_ctv);
          break;
        }
      case DeploymentState::running:
        {
          string.append("DeploymentState::running\n"_ctv);
          break;
        }
      case DeploymentState::decommissioning:
        {
          string.append("DeploymentState::decommissioning\n"_ctv);
          break;
        }
      case DeploymentState::failed:
        {
          string.append("DeploymentState::failed\n"_ctv);
          break;
        }
    }

    string.snprintf_tab_add<"stateSince: {}\n"_ctv>(nTabs, String::epochMsToDateTime(stateSinceMs));

    string.appendTabs(nTabs);

    if (isStateful)
    {
      string.append("isStateful: true"_ctv);
      string.snprintf_tab_add<"nShardGroups: {itoa}\n"_ctv>(nTabs, nShardGroups);
    }
    else
    {
      string.append("isStateful: false"_ctv);
    }

    string.snprintf_tab_add<"nTarget: {itoa}\n"_ctv>(nTabs, nTarget);
    string.snprintf_tab_add<"nTargetBase: {itoa}\n"_ctv>(nTabs, nTargetBase);
    string.snprintf_tab_add<"nTargetSurge: {itoa}\n"_ctv>(nTabs, nTargetSurge);

    string.snprintf_tab_add<"nDeployed: {itoa}\n"_ctv>(nTabs, nDeployed);
    string.snprintf_tab_add<"nDeployedCanary: {itoa}\n"_ctv>(nTabs, nDeployedCanary);
    string.snprintf_tab_add<"nDeployedBase: {itoa}\n"_ctv>(nTabs, nDeployedBase);
    string.snprintf_tab_add<"nDeployedSurge: {itoa}\n"_ctv>(nTabs, nDeployedSurge);

    string.snprintf_tab_add<"nHealthy: {itoa}\n"_ctv>(nTabs, nHealthy);
    string.snprintf_tab_add<"nHealthyCanary: {itoa}\n"_ctv>(nTabs, nHealthyCanary);
    string.snprintf_tab_add<"nHealthyBase: {itoa}\n"_ctv>(nTabs, nHealthyBase);
    string.snprintf_tab_add<"nHealthySurge: {itoa}\n"_ctv>(nTabs, nHealthySurge);

    string.appendTabs(nTabs);
    string.append("containerRuntimes:\n"_ctv);

    for (const ContainerRuntime& runtime : containerRuntimes)
    {
      runtime.stringify(string, nTabs + 1);
      for (const StoreAdoption& adoption : storeAdoptions)
        if (adoption.uuid == runtime.uuid) adoption.stringify(string, nTabs + 2);
    }

    for (const ScalerState& scalerState : lastScalerStates)
    {
      scalerState.stringify(string, nTabs);
    }

    string.snprintf_tab_add<"nCrashes: {itoa}\n"_ctv>(nTabs, nCrashes);
    if (nTlsIdentityExpected > 0 || nTlsIdentityFresh > 0 || nTlsIdentityStale > 0 || nTlsIdentityPending > 0)
    {
      string.snprintf_tab_add<"tlsIdentities expected={itoa} fresh={itoa} stale={itoa} pending={itoa}\n"_ctv>(
          nTabs,
          nTlsIdentityExpected,
          nTlsIdentityFresh,
          nTlsIdentityStale,
          nTlsIdentityPending);
    }

    if (nWormholeRoutesExpected > 0 || nWormholeRoutesApplied > 0)
    {
      string.snprintf_tab_add<"wormholeRoutes expected={itoa} applied={itoa}\n"_ctv>(
          nTabs,
          nWormholeRoutesExpected,
          nWormholeRoutesApplied);
    }

    if (rolloutHold.size() > 0)
    {
      string.snprintf_tab_add<"rolloutHold: {}\n"_ctv>(nTabs, rolloutHold);
    }

    if (separationBlockedShardGroup != UINT32_MAX)
    {
      string.snprintf_tab_add<"separationBlocked: shardGroup={itoa} machinesNeeded={itoa}\n"_ctv>(nTabs, separationBlockedShardGroup, separationMachinesNeeded);
    }

    for (const FailureReport& report : failureReports)
    {
      report.stringify(string, nTabs);
    }
  }
};

template <typename S>
void serialize(S&& serializer, DeploymentStatusReport::ContainerRuntime& rt)
{
  serializer.value16b(rt.uuid);
  serializer.value2b(rt.nLogicalCores);
  serializer.value4b(rt.memoryMB);
  serializer.value4b(rt.storageMB);
}

template <typename S>
static void serialize(S&& serializer, DeploymentStatusReport& report)
{
  serializer.value8b(report.versionID);
  serializer.value8b(report.deploymentID);

  serializer.value1b(report.state);
  serializer.value8b(report.stateSinceMs);
  serializer.object(report.unpairedSubscriptions);
  serializer.object(report.refusedPairings);

  serializer.value1b(report.isStateful);
  serializer.value4b(report.nShardGroups);

  serializer.value4b(report.nTarget);
  serializer.value4b(report.nTargetBase);
  serializer.value4b(report.nTargetSurge);

  serializer.value4b(report.nDeployed);
  serializer.value4b(report.nDeployedCanary);
  serializer.value4b(report.nDeployedBase);
  serializer.value4b(report.nDeployedSurge);

  serializer.value4b(report.nHealthy);
  serializer.value4b(report.nHealthyCanary);
  serializer.value4b(report.nHealthyBase);
  serializer.value4b(report.nHealthySurge);

  serializer.value4b(report.nCrashes);
  serializer.value4b(report.nTlsIdentityExpected);
  serializer.value4b(report.nTlsIdentityFresh);
  serializer.value4b(report.nTlsIdentityStale);
  serializer.value4b(report.nTlsIdentityPending);

  serializer.object(report.failureReports);
  serializer.object(report.lastScalerStates);
  serializer.object(report.containerRuntimes);
  serializer.text1b(report.rolloutHold, 4096);
  serializer.value4b(report.separationBlockedShardGroup);
  serializer.value4b(report.separationMachinesNeeded);
  serializer.value4b(report.nWormholeRoutesExpected);
  serializer.value4b(report.nWormholeRoutesApplied);
  serializer.container(report.storeAdoptions, 4096,
      [](auto& nested, DeploymentStatusReport::StoreAdoption& adoption) { DeploymentStatusReport::serialize(nested, adoption); });
}

class ApplicationStatusReport {
public:

  uint16_t applicationID;
  String applicationName;
  Vector<DeploymentStatusReport> deploymentReports;
  Vector<UnpairedSubscription> unpairedSubscriptions;

  void stringify(String& string, uint8_t nTabs = 0) const
  {
    string.appendTabs(nTabs);
    if (applicationName.size())
    {
      string.snprintf_tab_add<"Application: {}\n"_ctv>(nTabs, applicationName);
    }
    else if (auto it = MeshRegistry::applicationNameMappings.find(applicationID); it != MeshRegistry::applicationNameMappings.end())
    {
      string.snprintf_tab_add<"Application: {}\n"_ctv>(nTabs, it->second);
    }
    else
    {
      string.snprintf_tab_add<"Application: {itoa}\n"_ctv>(nTabs, applicationID);
    }

    for (const DeploymentStatusReport& dreport : deploymentReports)
    {
      dreport.stringify(string, nTabs + 1);
      string.append("\n");
    }

    prodigyStringifyUnpairedSubscriptions(string, nTabs + 1, unpairedSubscriptions);
  }
};

enum class DeploymentIdentityStoreKind : uint8_t {
  unknown = 0, kv = 1, graph = 2, truth = 3
};

#define PRODIGY_STATEFUL_STORE_RESEED_VERSION 1

struct ProdigyStatefulStoreReseed {
  static constexpr uint32_t version = PRODIGY_STATEFUL_STORE_RESEED_VERSION;
  static constexpr uint32_t bootstrapQueryVersion = 2;
  static constexpr uint32_t memberStageVersion = 3;
  static constexpr uint32_t memberRetirementVersion = 4;
  uint32_t protocolVersion = version;
  bool response = false;
  bool required = false;
  uint128_t targetClusterUUID = 0;
  uint64_t targetDeploymentID = 0;
  uint128_t targetContainerUUID = 0;
  uint16_t applicationID = 0;
  DeploymentIdentityStoreKind storeKind = DeploymentIdentityStoreKind::unknown;
  uint32_t shardGroup = UINT32_MAX;
  uint32_t nShardGroups = 0;
  uint128_t bootstrapSourceClusterUUID = 0;
  uint128_t bootstrapOperationUUID = 0;
  uint64_t bootstrapSeedGeneration = 0;
  bool staged = false;
  bool completed = false;
  uint128_t replacementContainerUUID = 0;

  bool checksBootstrap() const { return protocolVersion == bootstrapQueryVersion; }
  bool stagesMember() const { return protocolVersion == memberStageVersion; }
  bool retiresMember() const { return protocolVersion == memberRetirementVersion; }
  bool operator==(const ProdigyStatefulStoreReseed&) const = default;
};

template <typename S> static void serialize(S&& s, ProdigyStatefulStoreReseed& value) {
  s.value4b(value.protocolVersion); s.value1b(value.response); s.value1b(value.required);
  s.value16b(value.targetClusterUUID); s.value8b(value.targetDeploymentID); s.value16b(value.targetContainerUUID);
  s.value2b(value.applicationID); s.value1b(value.storeKind); s.value4b(value.shardGroup); s.value4b(value.nShardGroups);
  if (value.checksBootstrap() || value.stagesMember() || value.retiresMember()) {
    s.value16b(value.bootstrapSourceClusterUUID); s.value16b(value.bootstrapOperationUUID);
    s.value8b(value.bootstrapSeedGeneration); s.value1b(value.staged);
    if (value.stagesMember()) s.value16b(value.replacementContainerUUID);
    if (value.retiresMember()) s.value1b(value.completed);
  }
}

static inline bool prodigyStatefulStoreReseedValid(const ProdigyStatefulStoreReseed& value,
                                                   bool fromLocalContainer = false) {
  return (value.protocolVersion == value.version || value.checksBootstrap() || value.stagesMember() || value.retiresMember()) &&
      // Only a kv store reseeds one member.  The Brain checks the kind against
      // the target deployment's plan; the application ID proves nothing.
      value.applicationID != 0 &&
      value.storeKind == DeploymentIdentityStoreKind::kv && value.targetDeploymentID != 0 &&
      uint16_t(value.targetDeploymentID >> 48) == value.applicationID && value.targetContainerUUID != 0 &&
      value.shardGroup < value.nShardGroups && (value.response || (!value.required && !value.staged)) &&
      ((value.stagesMember() && value.response && value.staged)
        ? value.replacementContainerUUID && value.replacementContainerUUID != value.targetContainerUUID
        : !value.replacementContainerUUID) &&
      (value.checksBootstrap() || value.stagesMember() || value.retiresMember()
        ? !fromLocalContainer && !value.required && value.bootstrapSeedGeneration && value.targetClusterUUID &&
            value.bootstrapSourceClusterUUID == value.targetClusterUUID && value.bootstrapOperationUUID && (!value.retiresMember() || !value.completed || value.response)
        : !value.staged && !value.bootstrapSeedGeneration && !value.bootstrapSourceClusterUUID && !value.bootstrapOperationUUID &&
            (fromLocalContainer ? value.response && value.required && !value.targetClusterUUID : value.targetClusterUUID != 0));
}

enum class ProdigyStatefulStoreSourceCutAction : uint8_t { prepare = 1, query = 2, release = 3 };
enum class ProdigyStatefulStoreSourceCutScope : uint8_t { fullShardGroup = 1 };

class ProdigyStatefulStoreSourceCut {
public:
  static constexpr uint32_t version = 1;
  static constexpr uint32_t manifestVersion = 2;
  uint32_t protocolVersion = version;
  ProdigyStatefulStoreSourceCutAction action = ProdigyStatefulStoreSourceCutAction::prepare;
  bool response = false;
  uint128_t operationUUID = 0, requestUUID = 0, memberRequestUUID = 0;
  uint128_t sourceClusterUUID = 0;
  uint64_t sourceDeploymentID = 0;
  uint128_t sourceContainerUUID = 0;
  uint16_t applicationID = 0;
  DeploymentIdentityStoreKind storeKind = DeploymentIdentityStoreKind::unknown;
  uint32_t shardGroup = UINT32_MAX, nShardGroups = 0;
  ProdigyStatefulStoreSourceCutScope scope = ProdigyStatefulStoreSourceCutScope::fullShardGroup;
  int64_t retainUntilMilliseconds = 0;
  uint128_t cutUUID = 0;
  uint64_t cutGeneration = 0;
  String contentSHA256, headsSHA256;
  // v2: native immutable snapshot manifest, emitted only by the source.
  String manifestSHA256;
  bool ready = false, released = false;
  String failure;
  bool operator==(const ProdigyStatefulStoreSourceCut&) const = default;
};
template <typename S> static void serialize(S&& s, ProdigyStatefulStoreSourceCut& v) {
  s.value4b(v.protocolVersion); s.value1b(v.action); s.value1b(v.response);
  s.value16b(v.operationUUID); s.value16b(v.requestUUID); s.value16b(v.memberRequestUUID);
  s.value16b(v.sourceClusterUUID); s.value8b(v.sourceDeploymentID); s.value16b(v.sourceContainerUUID);
  s.value2b(v.applicationID); s.value1b(v.storeKind); s.value4b(v.shardGroup); s.value4b(v.nShardGroups);
  s.value1b(v.scope); s.value8b(v.retainUntilMilliseconds); s.value16b(v.cutUUID); s.value8b(v.cutGeneration);
  s.text1b(v.contentSHA256, 64); s.text1b(v.headsSHA256, 64);
  if (v.protocolVersion >= ProdigyStatefulStoreSourceCut::manifestVersion) s.text1b(v.manifestSHA256, 64);
  s.value1b(v.ready); s.value1b(v.released);
  s.text1b(v.failure, 1024);
}
static inline bool prodigyStatefulStoreSourceCutValid(const ProdigyStatefulStoreSourceCut& v) {
  // The Brain checks the kind against the source deployment's plan.
  const bool kind = v.applicationID != 0 &&
      (v.storeKind == DeploymentIdentityStoreKind::graph || v.storeKind == DeploymentIdentityStoreKind::kv);
  if (((v.protocolVersion != v.version && v.protocolVersion != v.manifestVersion) || !kind) || v.operationUUID == 0 || v.requestUUID == 0 ||
      v.sourceClusterUUID == 0 || v.sourceContainerUUID == 0 || v.sourceDeploymentID == 0 ||
      uint16_t(v.sourceDeploymentID >> 48) != v.applicationID || v.nShardGroups == 0 || v.shardGroup >= v.nShardGroups ||
      v.scope != ProdigyStatefulStoreSourceCutScope::fullShardGroup || v.retainUntilMilliseconds <= 0 ||
      v.failure.size() > 1024 || (v.cutUUID == 0) != (v.cutGeneration == 0) ||
      (v.protocolVersion < v.manifestVersion && !v.manifestSHA256.empty())) return false;
  if (v.action != ProdigyStatefulStoreSourceCutAction::prepare && v.action != ProdigyStatefulStoreSourceCutAction::query &&
      v.action != ProdigyStatefulStoreSourceCutAction::release) return false;
  if (!v.response) return !v.ready && !v.released && v.failure.empty() && v.contentSHA256.empty() && v.headsSHA256.empty() && v.manifestSHA256.empty() &&
      (v.action == ProdigyStatefulStoreSourceCutAction::prepare ? v.cutUUID == 0 : v.cutUUID != 0);
  if (v.memberRequestUUID == 0 && (v.failure.empty() || v.action != ProdigyStatefulStoreSourceCutAction::prepare)) return false;
  if (!v.failure.empty()) return !v.ready && !v.released && v.contentSHA256.empty() && v.headsSHA256.empty() && v.manifestSHA256.empty() &&
      (v.action == ProdigyStatefulStoreSourceCutAction::prepare ? v.cutUUID == 0 : v.cutUUID != 0);
  if (v.action == ProdigyStatefulStoreSourceCutAction::release)
    return v.cutUUID != 0 && !v.ready && v.contentSHA256.empty() && v.headsSHA256.empty() && v.manifestSHA256.empty();
  if (v.released || (v.action == ProdigyStatefulStoreSourceCutAction::query && v.cutUUID == 0)) return false;
  if (v.ready) return v.cutUUID != 0 && prodigyIsSHA256HexDigest(v.contentSHA256) && prodigyIsSHA256HexDigest(v.headsSHA256) &&
      (v.protocolVersion < v.manifestVersion || prodigyIsSHA256HexDigest(v.manifestSHA256));
  return v.contentSHA256.empty() && v.headsSHA256.empty() && v.manifestSHA256.empty() &&
      (v.action != ProdigyStatefulStoreSourceCutAction::prepare || v.cutUUID == 0);
}
static inline bool prodigyStatefulStoreSourceCutContextEqual(const ProdigyStatefulStoreSourceCut& a, const ProdigyStatefulStoreSourceCut& b) {
  return a.protocolVersion == b.protocolVersion && a.action == b.action && a.operationUUID == b.operationUUID &&
      a.requestUUID == b.requestUUID && a.memberRequestUUID == b.memberRequestUUID && a.sourceClusterUUID == b.sourceClusterUUID &&
      a.sourceDeploymentID == b.sourceDeploymentID && a.sourceContainerUUID == b.sourceContainerUUID && a.applicationID == b.applicationID &&
      a.storeKind == b.storeKind && a.shardGroup == b.shardGroup && a.nShardGroups == b.nShardGroups && a.scope == b.scope &&
      a.retainUntilMilliseconds == b.retainUntilMilliseconds;
}
static inline bool prodigyStatefulStoreSourceCutResponseMatches(const ProdigyStatefulStoreSourceCut& request, const ProdigyStatefulStoreSourceCut& response) {
  return !request.response && response.response && prodigyStatefulStoreSourceCutValid(request) &&
      prodigyStatefulStoreSourceCutValid(response) && prodigyStatefulStoreSourceCutContextEqual(request, response) &&
      (request.action == ProdigyStatefulStoreSourceCutAction::prepare ||
       (request.cutUUID == response.cutUUID && request.cutGeneration == response.cutGeneration));
}

enum class ProdigyStatefulStoreReceiptState : uint8_t { active = 1, withdrawn = 2 };

// One paired feeder of an immutable native manifest. Prodigy only pairs every
// candidate with the receiving store; the store divides the manifest into its
// own pieces and may pull any piece from any live candidate. v7 frames also
// carried a fixed per-donor range block; that block is decoded and discarded.
class ProdigyStatefulStoreSeedCandidateAuthorization {
public:
  uint128_t sourceClusterUUID = 0; uint64_t sourceDeploymentID = 0; uint128_t sourceContainerUUID = 0;
  uint128_t seedRouteUUID = 0, targetGatewayMachineUUID = 0, sourceGatewayMachineUUID = 0;
  uint128_t pairingID = 0;
  uint128_t sourceRequestUUID = 0, sourceMemberRequestUUID = 0, cutUUID = 0;
  uint64_t cutGeneration = 0;
  // Every donor is local and carries its pairing hash. Local donors carry
  // lease generation 0 (a lease generation was the cross-cluster donor lease).
  // seedRouteUUID and both gateway machine UUIDs are retired cross-cluster
  // slots: they stay on the wire and must be zero.
  uint64_t leaseGeneration = 0;
  bool operator==(const ProdigyStatefulStoreSeedCandidateAuthorization&) const = default;
};
template <typename S> static void serializeStatefulStoreSeedCandidate(S&& s, ProdigyStatefulStoreSeedCandidateAuthorization& value, uint32_t authorityVersion) {
  s.value16b(value.sourceClusterUUID); s.value8b(value.sourceDeploymentID); s.value16b(value.sourceContainerUUID);
  s.value16b(value.seedRouteUUID); s.value16b(value.targetGatewayMachineUUID); s.value16b(value.sourceGatewayMachineUUID);
  s.value16b(value.pairingID);
  s.value16b(value.sourceRequestUUID); s.value16b(value.sourceMemberRequestUUID); s.value16b(value.cutUUID); s.value8b(value.cutGeneration);
  s.value8b(value.leaseGeneration);
  if (authorityVersion == 7) {
    // Retired v7 range block. Re-encoding writes the unassigned sentinel, which
    // no v7 reader accepts as coverage.
    uint32_t retiredFirstRange = UINT32_MAX, retiredRangeCount = 0;
    s.value4b(retiredFirstRange); s.value4b(retiredRangeCount);
  }
}

// The persisted all-masters placement is projected as this bounded desired
// authority.  It is neither a receipt nor an alternative placement record:
// Mothership copies it only from its durable registry row and every hop
// binds it to the target process before delivery.
class ProdigyStatefulStoreSeedAuthority {
public:
  static constexpr uint32_t version = 3;
  static constexpr uint32_t sourceCutVersion = 4;
  // 5 carried the retired three-site Nametag seed-fault qualification. It is
  // never reused: decoding it fails closed.
  static constexpr uint32_t retiredQualificationSeedFaultVersion = 5;
  static constexpr uint32_t localSourceCutVersion = 6;
  // v7 carried Mothership-assigned per-donor range blocks. It is decode-only:
  // a donor's death stalled its block, so no v7 authority is valid.
  static constexpr uint32_t candidateAuthorizationVersion = 7;
  // v8 names the paired donor pool only; the receiving store owns its pieces.
  static constexpr uint32_t donorPoolVersion = 8;
  uint32_t protocolVersion = version;
  uint64_t authorityGeneration = 0;
  uint128_t operationUUID = 0;
  uint16_t applicationID = 0;
  DeploymentIdentityStoreKind storeKind = DeploymentIdentityStoreKind::unknown;
  uint32_t shardGroup = UINT32_MAX;
  uint32_t nShardGroups = 0;
  uint128_t targetClusterUUID = 0;
  uint64_t targetDeploymentID = 0;
  uint128_t targetContainerUUID = 0;
  uint128_t sourceClusterUUID = 0;
  uint64_t sourceDeploymentID = 0;
  uint128_t sourceContainerUUID = 0;
  uint64_t seedGeneration = 0;
  String fixtureSHA256;
  String expectedCatchupWatermarkSHA256;
  // v3 appends the exact native EWR source boundary. These fields are not a
  // caller fixture and must be echoed by the target's native receipt.
  String sourceContentWatermarkSHA256;
  String sourceCatchupWatermarkSHA256;
  // v4 binds the immutable, retained native source cut and baseline provenance.
  uint128_t sourceBaselineOperationUUID = 0;
  uint128_t sourceRequestUUID = 0;
  uint128_t sourceMemberRequestUUID = 0;
  uint128_t seedRouteUUID = 0;
  uint128_t cutUUID = 0;
  uint64_t cutGeneration = 0;
  ProdigyStatefulStoreSourceCutScope sourceCutScope = ProdigyStatefulStoreSourceCutScope::fullShardGroup;
  uint64_t retainUntilMilliseconds = 0;
  // v7 is the actual native snapshot manifest, not a content watermark.
  String manifestSHA256;
  Vector<ProdigyStatefulStoreSeedCandidateAuthorization> candidateAuthorizations;
};
// v7 and v8 both carry a candidate donor list on the wire; only v8 is valid.
static inline bool prodigyStatefulStoreSeedAuthorityHasCandidates(uint32_t version) {
  return version == ProdigyStatefulStoreSeedAuthority::candidateAuthorizationVersion ||
      version == ProdigyStatefulStoreSeedAuthority::donorPoolVersion;
}
static inline bool prodigyStatefulStoreSeedAuthorityHasSourceCut(uint32_t version) {
  return version == ProdigyStatefulStoreSeedAuthority::sourceCutVersion ||
      version == ProdigyStatefulStoreSeedAuthority::localSourceCutVersion ||
      prodigyStatefulStoreSeedAuthorityHasCandidates(version);
}
static inline bool prodigyStatefulStoreSeedAuthorityUsesLocalSourceCut(uint32_t version) {
  return version == ProdigyStatefulStoreSeedAuthority::localSourceCutVersion ||
      prodigyStatefulStoreSeedAuthorityHasCandidates(version);
}
static inline bool prodigyStatefulStoreSeedPrimaryIsLocal(const ProdigyStatefulStoreSeedAuthority& authority) {
  return authority.protocolVersion == ProdigyStatefulStoreSeedAuthority::localSourceCutVersion ||
      (prodigyStatefulStoreSeedAuthorityHasCandidates(authority.protocolVersion) &&
       authority.sourceClusterUUID != 0 && authority.sourceClusterUUID == authority.targetClusterUUID);
}
template <typename S> static void serialize(S&& s, ProdigyStatefulStoreSeedAuthority& value) {
  s.value4b(value.protocolVersion); s.value8b(value.authorityGeneration); s.value16b(value.operationUUID);
  s.value2b(value.applicationID); s.value1b(value.storeKind); s.value4b(value.shardGroup); s.value4b(value.nShardGroups);
  s.value16b(value.targetClusterUUID); s.value8b(value.targetDeploymentID); s.value16b(value.targetContainerUUID);
  s.value16b(value.sourceClusterUUID); s.value8b(value.sourceDeploymentID); s.value16b(value.sourceContainerUUID);
  s.value8b(value.seedGeneration); s.text1b(value.fixtureSHA256, 64); s.text1b(value.expectedCatchupWatermarkSHA256, 64);
  if (value.protocolVersion >= 3) { s.text1b(value.sourceContentWatermarkSHA256, 64); s.text1b(value.sourceCatchupWatermarkSHA256, 64); }
  if (value.protocolVersion >= 4) {
    s.value16b(value.sourceBaselineOperationUUID); s.value16b(value.sourceRequestUUID);
    s.value16b(value.sourceMemberRequestUUID); s.value16b(value.seedRouteUUID); s.value16b(value.cutUUID); s.value8b(value.cutGeneration);
    s.value1b(value.sourceCutScope); s.value8b(value.retainUntilMilliseconds);
  }
  // The retired seed-fault qualification version carried a tail this build
  // cannot interpret, so such an authority fails closed.
  if constexpr (requires { s.adapter().isCompletedSuccessfully(); })
    if (value.protocolVersion == ProdigyStatefulStoreSeedAuthority::retiredQualificationSeedFaultVersion)
      s.adapter().error(bitsery::ReaderError::InvalidData);
  if (value.protocolVersion >= ProdigyStatefulStoreSeedAuthority::candidateAuthorizationVersion) {
    s.text1b(value.manifestSHA256, 64);
    const uint32_t version = value.protocolVersion;
    s.container(value.candidateAuthorizations, 64, [version](auto& nested, auto& candidate) {
      serializeStatefulStoreSeedCandidate(nested, candidate, version);
    });
  }
}
// Only a local seed remains: the source cluster and every donor's cluster are
// the target cluster. Versions 3 and 4, a remote primary and a remote donor
// were the retired cross-cluster seed and fail closed.
static inline bool prodigyStatefulStoreSeedAuthorityValid(const ProdigyStatefulStoreSeedAuthority& value) {
  if (!prodigyStatefulStoreSeedPrimaryIsLocal(value)) return false;
  if (value.protocolVersion == ProdigyStatefulStoreSeedAuthority::candidateAuthorizationVersion) return false;
  if (value.protocolVersion == ProdigyStatefulStoreSeedAuthority::donorPoolVersion) {
    if (!prodigyIsSHA256HexDigest(value.manifestSHA256) || value.candidateAuthorizations.empty() || value.candidateAuthorizations.size() > 64) return false;
    bytell_hash_set<uint128_t> pairings, containers;
    for (const auto& candidate : value.candidateAuthorizations) {
      if (!pairings.insert(candidate.pairingID).second || !containers.insert(candidate.sourceContainerUUID).second) return false;
      if (!candidate.sourceClusterUUID || candidate.sourceClusterUUID != value.targetClusterUUID ||
          !candidate.sourceDeploymentID || !candidate.sourceContainerUUID || !candidate.pairingID ||
          !candidate.sourceRequestUUID || !candidate.sourceMemberRequestUUID || !candidate.cutUUID || !candidate.cutGeneration ||
          candidate.leaseGeneration != 0 || candidate.sourceContainerUUID == value.targetContainerUUID ||
          candidate.seedRouteUUID || candidate.targetGatewayMachineUUID || candidate.sourceGatewayMachineUUID) return false;
    }
    if (std::none_of(value.candidateAuthorizations.begin(), value.candidateAuthorizations.end(), [&](const auto& candidate) {
          return candidate.sourceClusterUUID == value.sourceClusterUUID &&
              candidate.sourceDeploymentID == value.sourceDeploymentID &&
              candidate.sourceContainerUUID == value.sourceContainerUUID && candidate.seedRouteUUID == value.seedRouteUUID &&
              candidate.sourceRequestUUID == value.sourceRequestUUID && candidate.sourceMemberRequestUUID == value.sourceMemberRequestUUID &&
              candidate.cutUUID == value.cutUUID && candidate.cutGeneration == value.cutGeneration;
        })) return false;
  }
  return (value.protocolVersion == ProdigyStatefulStoreSeedAuthority::version || prodigyStatefulStoreSeedAuthorityHasSourceCut(value.protocolVersion)) && value.authorityGeneration != 0 &&
      value.operationUUID != 0 && value.applicationID != 0 && value.storeKind != DeploymentIdentityStoreKind::unknown &&
      value.shardGroup < value.nShardGroups && value.targetClusterUUID != 0 && value.targetDeploymentID != 0 &&
      value.targetContainerUUID != 0 && value.sourceClusterUUID != 0 &&
      value.sourceClusterUUID == value.targetClusterUUID &&
      value.sourceDeploymentID != 0 && value.sourceContainerUUID != 0 &&
      value.sourceContainerUUID != value.targetContainerUUID && value.seedGeneration != 0 && prodigyIsSHA256HexDigest(value.fixtureSHA256) &&
      (prodigyStatefulStoreSeedAuthorityHasSourceCut(value.protocolVersion) ? value.expectedCatchupWatermarkSHA256.empty() :
       prodigyIsSHA256HexDigest(value.expectedCatchupWatermarkSHA256)) &&
      prodigyIsSHA256HexDigest(value.sourceContentWatermarkSHA256) && prodigyIsSHA256HexDigest(value.sourceCatchupWatermarkSHA256) &&
      (!prodigyStatefulStoreSeedAuthorityHasSourceCut(value.protocolVersion) ||
       (value.sourceBaselineOperationUUID != 0 && value.sourceRequestUUID != 0 && value.sourceMemberRequestUUID != 0 &&
        value.seedRouteUUID == 0 && value.cutUUID != 0 && value.cutGeneration != 0 && value.sourceCutScope == ProdigyStatefulStoreSourceCutScope::fullShardGroup &&
        value.retainUntilMilliseconds != 0));
}

class ProdigyStatefulStoreSeedPairingPreflight { public:
  static constexpr uint32_t version = 1; uint32_t protocolVersion = version; bool response = false, accepted = false;
  ProdigyStatefulStoreSeedAuthority authority; Vector<uint128_t> pairingIDs; String failure;
};
template <typename S> static void serialize(S&& s, ProdigyStatefulStoreSeedPairingPreflight& v) { s.value4b(v.protocolVersion); s.value1b(v.response); s.value1b(v.accepted); s.object(v.authority); s.container(v.pairingIDs, 64, [](auto& archive, auto& id) { archive.value16b(id); }); s.text1b(v.failure, 1024); }

// Native store observation relayed through the existing container -> Neuron
// -> Brain receipt channel.  It is deliberately an observation, not launch
// authority: every field is emitted by the store after its own apply/session
// boundary has committed it.  Missing fields make the receipt invalid.
class ProdigyStatefulStoreReceipt {
public:
  static constexpr uint32_t version = 3;
  static constexpr uint32_t sourceCutVersion = 4;
  static constexpr uint32_t localSourceCutVersion = 5;
  static constexpr uint32_t localHandoffSeedVersion = 6;
  uint32_t protocolVersion = version;
  ProdigyStatefulStoreReceiptState state = ProdigyStatefulStoreReceiptState::active;
  uint128_t localContainerUUID = 0;
  uint128_t localClusterUUID = 0;
  uint64_t deploymentID = 0;
  DeploymentIdentityStoreKind storeKind = DeploymentIdentityStoreKind::unknown;
  uint32_t shardGroup = UINT32_MAX;
  uint32_t nShardGroups = 0;
  bool writable = false;
  uint128_t siblingSessionUUID = 0;
  uint64_t siblingSessionGeneration = 0;
  bool siblingSessionHealthy = false;
  uint128_t seededFromClusterUUID = 0;
  uint128_t seededFromContainerUUID = 0;
  uint64_t seedGeneration = 0;
  String seedFixtureSHA256;
  String appliedWatermarkSHA256;
  // v3 is the native source boundary accepted with a remote seed authority.
  // It must not be inferred from the seed fixture or identity.
  String sourceContentWatermarkSHA256;
  String sourceCatchupWatermarkSHA256;
  // The native target hashes the committed snapshot before queued replay. It
  // then proves its committed heads dominate the transferred cut vector after
  // replay; no hash equality establishes head dominance.
  uint128_t operationUUID = 0;
  uint128_t sourceBaselineOperationUUID = 0;
  uint128_t sourceRequestUUID = 0;
  uint128_t sourceMemberRequestUUID = 0;
  uint128_t seedRouteUUID = 0;
  uint64_t sourceDeploymentID = 0;
  uint128_t cutUUID = 0;
  uint64_t cutGeneration = 0;
  ProdigyStatefulStoreSourceCutScope sourceCutScope = ProdigyStatefulStoreSourceCutScope::fullShardGroup;
  uint64_t retainUntilMilliseconds = 0;
  String materializedContentSHA256;
  String materializedHeadsSHA256;
  bool cutMaterialized = false;
  bool committedHeadsDominateCut = false;
  uint128_t seedJobUUID = 0;
  String seedManifestSHA256, seedReceiptSHA256, terminalFrontierSHA256;

  bool usesLocalSeedPairing() const
  {
    return protocolVersion == localSourceCutVersion || protocolVersion == localHandoffSeedVersion;
  }

  bool operator==(const ProdigyStatefulStoreReceipt&) const = default;
};

template <typename S>
static void serialize(S&& serializer, ProdigyStatefulStoreReceipt& value)
{
  serializer.value4b(value.protocolVersion); serializer.value1b(value.state);
  serializer.value16b(value.localContainerUUID); serializer.value16b(value.localClusterUUID);
  serializer.value8b(value.deploymentID); serializer.value1b(value.storeKind);
  serializer.value4b(value.shardGroup); serializer.value4b(value.nShardGroups); serializer.value1b(value.writable);
  serializer.value16b(value.siblingSessionUUID); serializer.value8b(value.siblingSessionGeneration);
  serializer.value1b(value.siblingSessionHealthy); serializer.value16b(value.seededFromClusterUUID);
  serializer.value16b(value.seededFromContainerUUID); serializer.value8b(value.seedGeneration);
  serializer.text1b(value.seedFixtureSHA256, 64); serializer.text1b(value.appliedWatermarkSHA256, 64);
  if (value.protocolVersion >= 3) {
    serializer.text1b(value.sourceContentWatermarkSHA256, 64);
    serializer.text1b(value.sourceCatchupWatermarkSHA256, 64);
  }
  if (value.protocolVersion >= 4) {
    serializer.value16b(value.operationUUID); serializer.value16b(value.sourceBaselineOperationUUID);
    serializer.value16b(value.sourceRequestUUID); serializer.value16b(value.sourceMemberRequestUUID);
    serializer.value16b(value.seedRouteUUID); serializer.value8b(value.sourceDeploymentID); serializer.value16b(value.cutUUID); serializer.value8b(value.cutGeneration);
    serializer.value1b(value.sourceCutScope); serializer.value8b(value.retainUntilMilliseconds);
    serializer.text1b(value.materializedContentSHA256, 64); serializer.text1b(value.materializedHeadsSHA256, 64);
    serializer.value1b(value.cutMaterialized); serializer.value1b(value.committedHeadsDominateCut);
  }
  if (value.protocolVersion >= ProdigyStatefulStoreReceipt::localHandoffSeedVersion) {
    serializer.value16b(value.seedJobUUID); serializer.text1b(value.seedManifestSHA256,64); serializer.text1b(value.seedReceiptSHA256,64); serializer.text1b(value.terminalFrontierSHA256,64);
  }
}

static inline uint128_t prodigyLocalStatefulSeedPairingID(uint128_t secret)
{
  if (!secret) return 0;
  // Receipts are serialized into deployment identity reports. Commit to the
  // exact AEGIS pairing without exposing its transport key in those reports.
  String material, encoded, digest;
  material.assign("prodigy-local-stateful-seed-pairing-v1:"_ctv);
  encoded.assignItoh(secret);
  material.append(encoded);
  if (!prodigyComputeSHA256Hex(material, digest)) return 0;
  return String::numberFromHexString<uint128_t>(digest.substr(0, 32, Copy::no));
}

static inline bool prodigyStatefulStoreReceiptValid(const ProdigyStatefulStoreReceipt& value)
{
  const bool local = value.protocolVersion == ProdigyStatefulStoreReceipt::localSourceCutVersion;
  const bool localHandoff = value.protocolVersion == ProdigyStatefulStoreReceipt::localHandoffSeedVersion;
  return (value.protocolVersion == ProdigyStatefulStoreReceipt::version || value.protocolVersion == ProdigyStatefulStoreReceipt::sourceCutVersion || local || localHandoff) &&
      (value.state == ProdigyStatefulStoreReceiptState::active || value.state == ProdigyStatefulStoreReceiptState::withdrawn) &&
      value.localContainerUUID != 0 && value.localClusterUUID != 0 && value.deploymentID != 0 &&
      value.storeKind != DeploymentIdentityStoreKind::unknown && value.shardGroup < value.nShardGroups &&
      (localHandoff ? !value.writable : value.writable) &&
      value.siblingSessionUUID != 0 && value.siblingSessionGeneration != 0 &&
      (value.state == ProdigyStatefulStoreReceiptState::active ? value.siblingSessionHealthy : !value.siblingSessionHealthy) &&
      value.seededFromClusterUUID != 0 && value.seededFromContainerUUID != 0 && value.seedGeneration != 0 &&
      prodigyIsSHA256HexDigest(value.seedFixtureSHA256) && prodigyIsSHA256HexDigest(value.appliedWatermarkSHA256) &&
      prodigyIsSHA256HexDigest(value.sourceContentWatermarkSHA256) && prodigyIsSHA256HexDigest(value.sourceCatchupWatermarkSHA256) &&
      ((value.protocolVersion != ProdigyStatefulStoreReceipt::sourceCutVersion && !local && !localHandoff) ||
       (value.operationUUID != 0 && value.sourceBaselineOperationUUID != 0 && value.sourceRequestUUID != 0 &&
        value.sourceMemberRequestUUID != 0 && (local || localHandoff ? value.seedRouteUUID == 0 : value.seedRouteUUID != 0) &&
        (local || localHandoff ? value.seededFromClusterUUID == value.localClusterUUID : value.seededFromClusterUUID != value.localClusterUUID) &&
        value.sourceDeploymentID != 0 && value.cutUUID != 0 && value.cutGeneration != 0 &&
        value.sourceCutScope == ProdigyStatefulStoreSourceCutScope::fullShardGroup && value.retainUntilMilliseconds != 0 &&
        prodigyIsSHA256HexDigest(value.materializedContentSHA256) && prodigyIsSHA256HexDigest(value.materializedHeadsSHA256) &&
        value.cutMaterialized && value.committedHeadsDominateCut)) &&
      (!localHandoff || (value.seedJobUUID != 0 && prodigyIsSHA256HexDigest(value.seedManifestSHA256) &&
        prodigyIsSHA256HexDigest(value.seedReceiptSHA256) && prodigyIsSHA256HexDigest(value.terminalFrontierSHA256)));
}

// A native proof is usable only for the exact durable authority that requested it.
static inline bool prodigyStatefulStoreReceiptMatchesSourceCutAuthority(
    const ProdigyStatefulStoreReceipt& receipt, const ProdigyStatefulStoreSeedAuthority& authority,
    bool handoffStaging = false)
{
  const bool local = prodigyStatefulStoreSeedPrimaryIsLocal(authority);
  if (handoffStaging && (!local || authority.sourceDeploymentID != authority.targetDeploymentID ||
                         receipt.seedJobUUID != authority.cutUUID)) return false;
  const auto requiredVersion = handoffStaging ? ProdigyStatefulStoreReceipt::localHandoffSeedVersion :
      (local ? ProdigyStatefulStoreReceipt::localSourceCutVersion : ProdigyStatefulStoreReceipt::sourceCutVersion);
  return receipt.protocolVersion == requiredVersion &&
      prodigyStatefulStoreSeedAuthorityHasSourceCut(authority.protocolVersion) &&
      prodigyStatefulStoreReceiptValid(receipt) && prodigyStatefulStoreSeedAuthorityValid(authority) &&
      receipt.operationUUID == authority.operationUUID && receipt.sourceBaselineOperationUUID == authority.sourceBaselineOperationUUID &&
      receipt.sourceRequestUUID == authority.sourceRequestUUID && receipt.sourceMemberRequestUUID == authority.sourceMemberRequestUUID &&
      receipt.seedRouteUUID == authority.seedRouteUUID &&
      receipt.localClusterUUID == authority.targetClusterUUID && receipt.deploymentID == authority.targetDeploymentID &&
      receipt.localContainerUUID == authority.targetContainerUUID && receipt.storeKind == authority.storeKind &&
      receipt.shardGroup == authority.shardGroup && receipt.nShardGroups == authority.nShardGroups &&
      receipt.seededFromClusterUUID == authority.sourceClusterUUID && receipt.sourceDeploymentID == authority.sourceDeploymentID &&
      receipt.seededFromContainerUUID == authority.sourceContainerUUID && receipt.seedGeneration == authority.seedGeneration &&
      receipt.cutUUID == authority.cutUUID && receipt.cutGeneration == authority.cutGeneration &&
      receipt.sourceCutScope == authority.sourceCutScope && receipt.retainUntilMilliseconds == authority.retainUntilMilliseconds &&
      receipt.seedFixtureSHA256 == authority.fixtureSHA256 &&
      receipt.sourceContentWatermarkSHA256 == authority.sourceContentWatermarkSHA256 &&
      receipt.sourceCatchupWatermarkSHA256 == authority.sourceCatchupWatermarkSHA256 &&
      receipt.materializedContentSHA256 == authority.sourceContentWatermarkSHA256 &&
      receipt.materializedHeadsSHA256 == authority.sourceCatchupWatermarkSHA256;
}

// Authenticated recovery context. The prior receipt is an expectation only;
// the target must independently re-emit its own still-live materialization.
class ProdigyStatefulStoreProofRecovery {
public:
  ProdigyStatefulStoreSeedAuthority authority = {};
  ProdigyStatefulStoreReceipt expected = {};
  uint128_t nonce = 0;
  bool response = false;
  bool accepted = false;
};
template <typename S> static void serialize(S&& serializer, ProdigyStatefulStoreProofRecovery& value) {
  serializer.object(value.authority); serializer.object(value.expected); serializer.value16b(value.nonce);
  serializer.value1b(value.response); serializer.value1b(value.accepted);
}
static inline bool prodigyStatefulStoreProofRecoveryValid(const ProdigyStatefulStoreProofRecovery& value) {
  return value.nonce != 0 && (value.response || !value.accepted) && value.expected.state == ProdigyStatefulStoreReceiptState::active &&
      prodigyStatefulStoreReceiptMatchesSourceCutAuthority(value.expected, value.authority);
}

// This is a single-site source-population control operation. The probe
// namespace is derived from the operation and immutable manifest digest; the
// caller never supplies one.
enum class ProdigyStatefulStoreSourceBaselineAction : uint8_t { execute = 1, query = 2 };
class ProdigyStatefulStoreSourceBaselineCommand {
public:
  static constexpr uint32_t version = 1;
  static constexpr uint32_t singleShardVersion = 2;
  uint32_t protocolVersion = version;
  constexpr uint32_t hotColdShardGroups() const { return protocolVersion == singleShardVersion ? 1u : 3u; }
  ProdigyStatefulStoreSourceBaselineAction action = ProdigyStatefulStoreSourceBaselineAction::execute;
  uint128_t operationUUID = 0, ewrClusterUUID = 0;
  // The entire EWR input tuple is carried through the probe operation.  This
  // is deliberately independent of the later all-masters record: source
  // population is the prerequisite that creates its source data.
  uint64_t probeDeploymentID = 0, hotDeploymentID = 0, coldDeploymentID = 0;
  uint64_t radarDeploymentID = 0, pulseDeploymentID = 0, truthDeploymentID = 0;
  String fixtureManifestSHA256;
  int64_t deadlineAtMilliseconds = 0;
};
template <typename S>
static void serialize(S&& serializer, ProdigyStatefulStoreSourceBaselineCommand& value)
{ serializer.value4b(value.protocolVersion); serializer.value1b(value.action); serializer.value16b(value.operationUUID);
  serializer.value16b(value.ewrClusterUUID); serializer.value8b(value.probeDeploymentID);
  serializer.value8b(value.hotDeploymentID); serializer.value8b(value.coldDeploymentID); serializer.value8b(value.radarDeploymentID);
  serializer.value8b(value.pulseDeploymentID); serializer.value8b(value.truthDeploymentID);
  serializer.text1b(value.fixtureManifestSHA256, 64); serializer.value8b(value.deadlineAtMilliseconds); }

// Resolve this command's fixed roles from the selected manifest. Other
// products may omit these applications without losing the shared codec.
struct ProdigySourceBaselineApplications {
  // Neither the platform resolver nor the probe can supply a store proof.
  // Keep this restriction local to the baseline operation.
  static std::optional<uint16_t> storeID(const String& name)
  {
    const auto id = MeshRegistry::presetApplicationID(name);
    if (id == MeshRegistry::DNS::applicationID || id == MeshRegistry::sourceBaselineProbeID) return std::nullopt;
    return id;
  }

  // Older manifests supply only mesh rows or site policy. Inherit the
  // compatibility names in that case, never the compatibility IDs.
  // Repeated application names or repeated command fields fail to compile.
#define PRODIGY_MESH_APPLICATION(app, id)
#define PRODIGY_MESH_ROLE(app, role)
#define PRODIGY_BASELINE_APPLICATION(role, app) \
  struct Bound##app {}; \
  static constexpr auto role##Name = #app ""_ctv;
#ifdef PRODIGY_MESH_PRESET_MANIFEST
#include PRODIGY_MESH_PRESET_MANIFEST
#endif
#ifndef PRODIGY_BASELINE_APPLICATIONS_PRESENT
#include <services/mesh.presets.compat.inc>
#endif
#undef PRODIGY_BASELINE_APPLICATIONS_PRESENT
#undef PRODIGY_BASELINE_APPLICATION
#undef PRODIGY_MESH_ROLE
#undef PRODIGY_MESH_APPLICATION

  std::optional<uint16_t> hot = storeID(hotName);
  std::optional<uint16_t> cold = storeID(coldName);
  std::optional<uint16_t> radar = storeID(radarName);
  std::optional<uint16_t> pulse = storeID(pulseName);
  std::optional<uint16_t> truth = storeID(truthName);
};

static inline bool prodigyStatefulStoreSourceBaselineCommandValid(const ProdigyStatefulStoreSourceBaselineCommand& value)
{
  const ProdigySourceBaselineApplications apps = {};
  return (value.protocolVersion == ProdigyStatefulStoreSourceBaselineCommand::version ||
          value.protocolVersion == ProdigyStatefulStoreSourceBaselineCommand::singleShardVersion) &&
      (value.action == ProdigyStatefulStoreSourceBaselineAction::execute || value.action == ProdigyStatefulStoreSourceBaselineAction::query) &&
      value.operationUUID != 0 && value.ewrClusterUUID != 0 && value.probeDeploymentID != 0 &&
      value.hotDeploymentID != 0 && value.coldDeploymentID != 0 && value.radarDeploymentID != 0 &&
      value.pulseDeploymentID != 0 && value.truthDeploymentID != 0 &&
      ApplicationConfig::extractApplicationID(value.probeDeploymentID) == MeshRegistry::sourceBaselineProbeID &&
      ApplicationConfig::extractApplicationID(value.hotDeploymentID) == apps.hot &&
      ApplicationConfig::extractApplicationID(value.coldDeploymentID) == apps.cold &&
      ApplicationConfig::extractApplicationID(value.radarDeploymentID) == apps.radar &&
      ApplicationConfig::extractApplicationID(value.pulseDeploymentID) == apps.pulse &&
      ApplicationConfig::extractApplicationID(value.truthDeploymentID) == apps.truth &&
      prodigyIsSHA256HexDigest(value.fixtureManifestSHA256) && value.deadlineAtMilliseconds > 0;
}

class ProdigyStatefulStoreSourceBaselineStoreDigest {
public:
  uint16_t applicationID = 0;
  uint32_t shardGroup = UINT32_MAX;
  String digest;
};
template <typename S>
static void serialize(S&& serializer, ProdigyStatefulStoreSourceBaselineStoreDigest& value)
{ serializer.value2b(value.applicationID); serializer.value4b(value.shardGroup); serializer.text1b(value.digest, 64); }
static inline bool prodigyStatefulStoreSourceBaselineStoreDigestsValid(
    const Vector<ProdigyStatefulStoreSourceBaselineStoreDigest>& values, uint32_t protocolVersion)
{
  if (protocolVersion != ProdigyStatefulStoreSourceBaselineCommand::version &&
      protocolVersion != ProdigyStatefulStoreSourceBaselineCommand::singleShardVersion) return false;
  const uint32_t groups = protocolVersion == ProdigyStatefulStoreSourceBaselineCommand::singleShardVersion ? 1u : 3u;
  if (values.size() != 3 + 2 * groups) return false;
  const ProdigySourceBaselineApplications apps = {};
  for (const auto& value : values) {
    const bool expected =
        ((value.applicationID == apps.hot || value.applicationID == apps.cold) && value.shardGroup < groups) ||
        ((value.applicationID == apps.pulse || value.applicationID == apps.radar ||
          value.applicationID == apps.truth) && value.shardGroup == 0);
    if (!expected || !prodigyIsSHA256HexDigest(value.digest)) return false;
    for (const auto& prior : values)
      if (&prior != &value && prior.applicationID == value.applicationID && prior.shardGroup == value.shardGroup) return false;
  }
  return true;
}
class ProdigyStatefulStoreSourceBaselineReceipt {
public:
  static constexpr uint32_t version = 1;
  uint32_t protocolVersion = version;
  uint128_t operationUUID = 0, ewrClusterUUID = 0, localContainerUUID = 0;
  uint64_t probeDeploymentID = 0;
  String fixtureManifestSHA256, canonicalReadbackDigest;
  int64_t deadlineAtMilliseconds = 0, observedAtMilliseconds = 0;
  Vector<ProdigyStatefulStoreSourceBaselineStoreDigest> storeDigests;
};
template <typename S>
static void serialize(S&& serializer, ProdigyStatefulStoreSourceBaselineReceipt& value)
{ serializer.value4b(value.protocolVersion); serializer.value16b(value.operationUUID); serializer.value16b(value.ewrClusterUUID);
  serializer.value16b(value.localContainerUUID); serializer.value8b(value.probeDeploymentID);
  serializer.text1b(value.fixtureManifestSHA256, 64); serializer.text1b(value.canonicalReadbackDigest, 64);
  serializer.value8b(value.deadlineAtMilliseconds); serializer.value8b(value.observedAtMilliseconds);
  serializer.container(value.storeDigests, 9); }
static inline bool prodigyStatefulStoreSourceBaselineReceiptValid(const ProdigyStatefulStoreSourceBaselineReceipt& value)
{ return value.operationUUID != 0 &&
      value.ewrClusterUUID != 0 && value.localContainerUUID != 0 && value.probeDeploymentID != 0 &&
      ApplicationConfig::extractApplicationID(value.probeDeploymentID) == MeshRegistry::sourceBaselineProbeID &&
      prodigyIsSHA256HexDigest(value.fixtureManifestSHA256) && prodigyIsSHA256HexDigest(value.canonicalReadbackDigest) &&
      value.deadlineAtMilliseconds > 0 && value.observedAtMilliseconds > 0 &&
      value.observedAtMilliseconds <= value.deadlineAtMilliseconds &&
      prodigyStatefulStoreSourceBaselineStoreDigestsValid(value.storeDigests, value.protocolVersion); }

static inline bool prodigyStatefulStoreSourceBaselineReceiptMatches(const ProdigyStatefulStoreSourceBaselineCommand& command,
    const ProdigyStatefulStoreSourceBaselineReceipt& receipt)
{
  return prodigyStatefulStoreSourceBaselineReceiptValid(receipt) && receipt.protocolVersion == command.protocolVersion &&
      receipt.operationUUID == command.operationUUID && receipt.ewrClusterUUID == command.ewrClusterUUID &&
      receipt.probeDeploymentID == command.probeDeploymentID &&
      receipt.fixtureManifestSHA256 == command.fixtureManifestSHA256 &&
      receipt.deadlineAtMilliseconds == command.deadlineAtMilliseconds;
}

static inline bool prodigyStatefulStoreSourceBaselineReceiptEmpty(const ProdigyStatefulStoreSourceBaselineReceipt& value)
{
  return value.operationUUID == 0 && value.ewrClusterUUID == 0 && value.localContainerUUID == 0 &&
      value.probeDeploymentID == 0 && value.fixtureManifestSHA256.empty() && value.canonicalReadbackDigest.empty() &&
      value.deadlineAtMilliseconds == 0 && value.observedAtMilliseconds == 0 && value.storeDigests.empty();
}

// Retries supply the same input before admission assigns an absolute deadline.
// Execute and query carry the same input regardless of their direction.
static inline bool prodigyStatefulStoreSourceBaselineCommandSameInput(
    const ProdigyStatefulStoreSourceBaselineCommand& left, const ProdigyStatefulStoreSourceBaselineCommand& right)
{
  return left.protocolVersion == right.protocolVersion && left.operationUUID == right.operationUUID &&
      left.ewrClusterUUID == right.ewrClusterUUID && left.probeDeploymentID == right.probeDeploymentID &&
      left.hotDeploymentID == right.hotDeploymentID && left.coldDeploymentID == right.coldDeploymentID &&
      left.radarDeploymentID == right.radarDeploymentID && left.pulseDeploymentID == right.pulseDeploymentID &&
      left.truthDeploymentID == right.truthDeploymentID && left.fixtureManifestSHA256 == right.fixtureManifestSHA256;
}

// Once admitted, every replay and cache lookup must also match the frozen deadline.
static inline bool prodigyStatefulStoreSourceBaselineCommandSameOperation(
    const ProdigyStatefulStoreSourceBaselineCommand& left, const ProdigyStatefulStoreSourceBaselineCommand& right)
{
  return prodigyStatefulStoreSourceBaselineCommandSameInput(left, right) &&
      left.deadlineAtMilliseconds == right.deadlineAtMilliseconds;
}

// One topic and one payload serve both directions.  Direction is the role;
// splitting command and receipt topics would create a second control plane.
enum class ProdigyStatefulStoreSourceBaselineDirection : uint8_t { execute = 1, query = 2, receipt = 3 };
class ProdigyStatefulStoreSourceBaselineEnvelope {
public:
  static constexpr uint32_t version = 1;
  uint32_t protocolVersion = version;
  ProdigyStatefulStoreSourceBaselineDirection direction = ProdigyStatefulStoreSourceBaselineDirection::execute;
  ProdigyStatefulStoreSourceBaselineCommand command;
  ProdigyStatefulStoreSourceBaselineReceipt receipt;
};
template <typename S>
static void serialize(S&& serializer, ProdigyStatefulStoreSourceBaselineEnvelope& value)
{ serializer.value4b(value.protocolVersion); serializer.value1b(value.direction); serializer.object(value.command); serializer.object(value.receipt); }
static inline bool prodigyStatefulStoreSourceBaselineEnvelopeValid(const ProdigyStatefulStoreSourceBaselineEnvelope& value)
{
  if (value.protocolVersion != ProdigyStatefulStoreSourceBaselineEnvelope::version) return false;
  if (value.direction == ProdigyStatefulStoreSourceBaselineDirection::execute)
    return prodigyStatefulStoreSourceBaselineCommandValid(value.command) &&
        value.command.action == ProdigyStatefulStoreSourceBaselineAction::execute &&
        prodigyStatefulStoreSourceBaselineReceiptEmpty(value.receipt);
  if (value.direction == ProdigyStatefulStoreSourceBaselineDirection::query)
    return prodigyStatefulStoreSourceBaselineCommandValid(value.command) &&
        value.command.action == ProdigyStatefulStoreSourceBaselineAction::query &&
        prodigyStatefulStoreSourceBaselineReceiptEmpty(value.receipt);
  return value.direction == ProdigyStatefulStoreSourceBaselineDirection::receipt &&
      prodigyStatefulStoreSourceBaselineCommandValid(value.command) &&
      prodigyStatefulStoreSourceBaselineReceiptMatches(value.command, value.receipt);
}

// Source compatibility for existing baseline callers. The aliases use the
// same types, serializers and operation comparison as the native protocol.
using ProdigyNametagSourceBaselineAction = ProdigyStatefulStoreSourceBaselineAction;
using ProdigyNametagSourceBaselineDirection = ProdigyStatefulStoreSourceBaselineDirection;
using ProdigyNametagSourceBaselineEnvelope = ProdigyStatefulStoreSourceBaselineEnvelope;
[[maybe_unused]] static constexpr auto& prodigyNametagSourceBaselineCommandSameOperation =
    prodigyStatefulStoreSourceBaselineCommandSameOperation;

// A bounded, live projection of one stateful member.  This deliberately
// references existing seed and catch-up evidence rather than creating an
// admission/claim record for an observation endpoint.
class DeploymentIdentityStatefulMember {
public:
  DeploymentIdentityStoreKind storeKind = DeploymentIdentityStoreKind::unknown;
  uint32_t shardGroup = UINT32_MAX;
  uint128_t replicaUUID = 0;
  uint128_t clusterUUID = 0;
  uint128_t machineUUID = 0;
  uint128_t containerUUID = 0;
  uint128_t clientMeshAddress = 0; // v7, an opted-in diagnostic on the authenticated identity pull
  bool writable = false;
  bool clientServing = false;
  bool allMasters = false;
  uint128_t siblingSessionUUID = 0;
  uint64_t siblingSessionGeneration = 0;
  bool siblingSessionHealthy = false;
  uint128_t seededFromClusterUUID = 0;
  uint128_t seededFromContainerUUID = 0;
  String seedCatchupSHA256;
  uint64_t seedCatchupGeneration = 0;
  String replayWatermarkSHA256;
  String catchupWatermarkSHA256;
  // v4 DeploymentIdentityReport appends these direct native store values.
  // Unlike the historic seed/catch-up fields, neither may be reconstructed
  // from authority metadata by a coordinator.
  String sourceContentWatermarkSHA256;
  String sourceCatchupWatermarkSHA256;
  // v5 carries the authenticated native receipt, not an inferred projection.
  ProdigyStatefulStoreReceipt nativeSourceCutReceipt = {.protocolVersion = 0};
};

template <typename S>
static void serialize(S&& serializer, DeploymentIdentityStatefulMember& member)
{
  serializer.value1b(member.storeKind); serializer.value4b(member.shardGroup);
  serializer.value16b(member.replicaUUID); serializer.value16b(member.clusterUUID);
  serializer.value16b(member.machineUUID); serializer.value16b(member.containerUUID);
  serializer.value1b(member.writable); serializer.value1b(member.clientServing); serializer.value1b(member.allMasters);
  serializer.value16b(member.siblingSessionUUID); serializer.value8b(member.siblingSessionGeneration);
  serializer.value1b(member.siblingSessionHealthy); serializer.value16b(member.seededFromClusterUUID);
  serializer.value16b(member.seededFromContainerUUID); serializer.text1b(member.seedCatchupSHA256, 64);
  serializer.value8b(member.seedCatchupGeneration); serializer.text1b(member.replayWatermarkSHA256, 64);
  serializer.text1b(member.catchupWatermarkSHA256, 64);
}

template <typename S>
static void serializeDeploymentIdentityStatefulMemberV4(S&& serializer, DeploymentIdentityStatefulMember& member)
{
  serialize(serializer, member);
  serializer.text1b(member.sourceContentWatermarkSHA256, 64);
  serializer.text1b(member.sourceCatchupWatermarkSHA256, 64);
}

// Read-only, versioned observed deployment identity.  It is not a durable
// admission receipt: it describes the current live or persisted authority
// view, and a coordinator must not infer a launch or retirement authorization
// from its absence or presence.
class DeploymentIdentityReport {
public:
  uint32_t version = 1;
  bool found = false;
  bool live = false;
  uint16_t applicationID = 0;
  uint64_t deploymentID = 0;
  uint64_t versionID = 0;
  uint128_t clusterUUID = 0;
  String canonicalPlanSHA256 = {};
  String containerBlobSHA256 = {};
  uint64_t containerBlobBytes = 0;
  uint64_t authorityGeneration = 0;
  uint128_t masterUUID = 0;
  int64_t masterBootNs = 0;
  DeploymentState state = DeploymentState::none;
  uint32_t nTarget = 0;
  uint32_t nDeployed = 0;
  uint32_t nHealthy = 0;
  uint32_t acknowledgedPeerCount = 0;
  bool isStateful = false;
  bool useHostNetworkNamespace = false;
  uint128_t observedPrefixUUID = 0;
  String observedEndpointIPv4 = {};
  uint16_t observedEndpointPort = 0;
  uint128_t observedEndpointMachineUUID = 0;
  bool profileEligible = false;
  uint32_t selectedShardGroup = UINT32_MAX;
  uint32_t nShardGroups = 0;
  bool statefulCohortReady = false;
  String normalizedDeploymentPlan;
  Vector<ProdigyStatefulServingAuthorityMember> statefulCohort;
  // ContainerPlan is defined below; these are its existing private runtime
  // record bytes, not another plan codec. Only the authenticated observer sees
  // them, and the canonical serving owner computes each matching digest.
  Vector<String> statefulCohortRuntimeStates;
  String statefulCohortFailure;
  // v3: exact, per-replica stateful evidence. v4 appends authenticated native
  // source-boundary values. The cap covers the largest
  // supported deployment observation while keeping a hostile pull bounded.
  Vector<DeploymentIdentityStatefulMember> statefulRuntimeCohort;
  bool statefulRuntimeCohortConverged = false;
};

// Version 8 is v7 without the retired cross-cluster app6 Truth mesh receipt
// container. Versions 3-7 keep that container's position and must carry it
// empty (one zero count byte); a report with receipts fails to decode.
inline constexpr uint32_t ProdigyDeploymentIdentityReportCurrentVersion = 8;

// Supported versions are additive; consumers still enforce the minimum
// version containing the fields on which their specific decision depends.
static inline bool prodigyDeploymentIdentityReportVersionSupported(uint32_t version, uint32_t minimum = 1)
{
  return minimum >= 1 && minimum <= ProdigyDeploymentIdentityReportCurrentVersion && version >= minimum &&
      version <= ProdigyDeploymentIdentityReportCurrentVersion;
}

template <typename S>
static void serialize(S&& serializer, DeploymentIdentityReport& report)
{
  serializer.value4b(report.version);
  serializer.value1b(report.found);
  serializer.value1b(report.live);
  serializer.value2b(report.applicationID);
  serializer.value8b(report.deploymentID);
  serializer.value8b(report.versionID);
  serializer.value16b(report.clusterUUID);
  serializer.text1b(report.canonicalPlanSHA256, 64);
  serializer.text1b(report.containerBlobSHA256, 64);
  serializer.value8b(report.containerBlobBytes);
  serializer.value8b(report.authorityGeneration);
  serializer.value16b(report.masterUUID);
  serializer.value8b(report.masterBootNs);
  serializer.value1b(report.state);
  serializer.value4b(report.nTarget);
  serializer.value4b(report.nDeployed);
  serializer.value4b(report.nHealthy);
  serializer.value4b(report.acknowledgedPeerCount);
  serializer.value1b(report.isStateful);
  serializer.value1b(report.useHostNetworkNamespace);
  serializer.value16b(report.observedPrefixUUID);
  serializer.text1b(report.observedEndpointIPv4, 64);
  serializer.value2b(report.observedEndpointPort);
  serializer.value16b(report.observedEndpointMachineUUID);
  serializer.value1b(report.profileEligible);
  if (report.version >= 2) {
    serializer.value4b(report.selectedShardGroup); serializer.value4b(report.nShardGroups);
    serializer.value1b(report.statefulCohortReady); serializer.text1b(report.normalizedDeploymentPlan, 1024 * 1024);
    serializer.container(report.statefulCohort, 3);
    serializer.container(report.statefulCohortRuntimeStates, 3, [](auto& nested, String& bytes) { nested.text1b(bytes, 1024 * 1024); });
    serializer.text1b(report.statefulCohortFailure, 1024);
  }
  if (report.version >= 3) {
    serializer.container(report.statefulRuntimeCohort, 64, [&](auto& nested, DeploymentIdentityStatefulMember& member) {
      if (report.version >= 4) serializeDeploymentIdentityStatefulMemberV4(nested, member);
      else serialize(nested, member);
      if (report.version >= 5) nested.object(member.nativeSourceCutReceipt);
      if (report.version >= 7) nested.value16b(member.clientMeshAddress);
    });
    serializer.value1b(report.statefulRuntimeCohortConverged);
    if (report.version < 8)
    {
      // Retired app6 Truth mesh receipts: canonical empty container only.
      uint8_t retiredReceiptCount = 0;
      serializer.value1b(retiredReceiptCount);
      if constexpr (requires { serializer.adapter().isCompletedSuccessfully(); })
        if (retiredReceiptCount != 0)
          serializer.adapter().error(bitsery::ReaderError::InvalidData);
    }
  }
}

template <typename S>
static void serialize(S&& serializer, ApplicationStatusReport& report)
{
  serializer.value2b(report.applicationID);
  serializer.text1b(report.applicationName, UINT32_MAX);
  serializer.object(report.deploymentReports);
  serializer.object(report.unpairedSubscriptions);
}

static inline bool prodigyReportRenderIPAddressLiteral(const IPAddress& address, String& text)
{
  char buffer[INET6_ADDRSTRLEN] = {};

  if (address.is6)
  {
    if (inet_ntop(AF_INET6, address.v6, buffer, sizeof(buffer)) == nullptr)
    {
      return false;
    }
  }
  else
  {
    if (inet_ntop(AF_INET, &address.v4, buffer, sizeof(buffer)) == nullptr)
    {
      return false;
    }
  }

  text.assign(buffer);
  return true;
}

static inline void prodigyStringifyMachineToolCaptures(const Vector<MachineToolCapture>& captures, String& string, uint8_t nTabs)
{
  for (const MachineToolCapture& capture : captures)
  {
    string.appendTabs(nTabs);
    string.snprintf_add<"tool={} phase={} attempted={itoa} succeeded={itoa} exitCode={itoa}\n"_ctv>(
        capture.tool,
        capture.phase,
        capture.attempted ? 1u : 0u,
        capture.succeeded ? 1u : 0u,
        uint32_t(capture.exitCode >= 0 ? capture.exitCode : 0));

    if (capture.failure.size() > 0)
    {
      string.appendTabs(nTabs + 1);
      string.snprintf_add<"failure={}\n"_ctv>(capture.failure);
    }

    if (capture.command.size() > 0)
    {
      string.appendTabs(nTabs + 1);
      string.snprintf_add<"command={}\n"_ctv>(capture.command);
    }

    if (capture.output.size() > 0)
    {
      string.appendTabs(nTabs + 1);
      string.append("output:\n"_ctv);
      string.appendTabs(nTabs + 2);
      string.append(capture.output);
      if (capture.output[capture.output.size() - 1] != '\n')
      {
        string.append('\n');
      }
    }
  }
}

static inline void prodigyStringifyMachineHardwareProfile(const MachineHardwareProfile& hardware, String& string, uint8_t nTabs)
{
  string.appendTabs(nTabs);
  // A zero figure is a measurement only when its section names no failure.
  string.snprintf_add<"collectedAtMs={itoa} inventoryComplete={itoa} benchmarksComplete={itoa} inventoryFailure={} benchmarkFailure={}\n"_ctv>(
      uint64_t(hardware.collectedAtMs > 0 ? hardware.collectedAtMs : 0),
      hardware.inventoryComplete ? 1u : 0u,
      hardware.benchmarksComplete ? 1u : 0u,
      hardware.inventoryFailure,
      hardware.benchmarkFailure);

  string.appendTabs(nTabs);
  string.snprintf_add<"cpu: model={} vendor={} arch={} logicalCores={itoa} physicalCores={itoa} sockets={itoa} numaNodes={itoa} threadsPerCore={itoa} l3CacheMB={itoa} singleThreadScore={itoa} multiThreadScore={itoa}\n"_ctv>(
      hardware.cpu.model,
      hardware.cpu.vendor,
      hardware.cpu.architectureVersion,
      hardware.cpu.logicalCores,
      hardware.cpu.physicalCores,
      hardware.cpu.sockets,
      hardware.cpu.numaNodes,
      hardware.cpu.threadsPerCore,
      hardware.cpu.l3CacheMB,
      uint32_t(hardware.cpu.singleThreadScore > UINT32_MAX ? UINT32_MAX : hardware.cpu.singleThreadScore),
      uint32_t(hardware.cpu.multiThreadScore > UINT32_MAX ? UINT32_MAX : hardware.cpu.multiThreadScore));
  if (hardware.cpu.isaFeatures.empty() == false)
  {
    string.appendTabs(nTabs + 1);
    string.append("isaFeatures="_ctv);
    for (uint32_t i = 0; i < hardware.cpu.isaFeatures.size(); ++i)
    {
      if (i != 0)
      {
        string.append(","_ctv);
      }
      string.append(hardware.cpu.isaFeatures[i]);
    }
    string.append('\n');
  }
  prodigyStringifyMachineToolCaptures(hardware.cpu.captures, string, nTabs + 1);

  string.appendTabs(nTabs);
  string.snprintf_add<"memory: totalMB={itoa} latencyNs={itoa} readBandwidthMBps={itoa} writeBandwidthMBps={itoa}\n"_ctv>(
      hardware.memory.totalMB,
      hardware.memory.latencyNs,
      hardware.memory.readBandwidthMBps,
      hardware.memory.writeBandwidthMBps);
  for (const MachineMemoryModuleHardwareProfile& module : hardware.memory.modules)
  {
    string.appendTabs(nTabs + 1);
    string.snprintf_add<"module locator={} sizeMB={itoa} speedMTps={itoa} manufacturer={} partNumber={}\n"_ctv>(
        module.locator,
        module.sizeMB,
        module.speedMTps,
        module.manufacturer,
        module.partNumber);
  }
  prodigyStringifyMachineToolCaptures(hardware.memory.captures, string, nTabs + 1);

  string.appendTabs(nTabs);
  string.snprintf_add<"disks={itoa}\n"_ctv>(uint32_t(hardware.disks.size()));
  for (const MachineDiskHardwareProfile& disk : hardware.disks)
  {
    string.appendTabs(nTabs + 1);
    string.snprintf_add<"disk name={} path={} model={} sizeMB={itoa} mountPath={} pcieLink={}\n"_ctv>(
        disk.name,
        disk.path,
        disk.model,
        uint32_t(disk.sizeMB > UINT32_MAX ? UINT32_MAX : disk.sizeMB),
        disk.mountPath,
        disk.pcieLink);
    string.appendTabs(nTabs + 2);
    string.snprintf_add<"benchmark seqReadMBps={itoa} seqWriteMBps={itoa} randReadIops={itoa} randWriteIops={itoa} randReadP99Us={itoa} randWriteP99Us={itoa}\n"_ctv>(
        disk.benchmark.sequentialReadMBps,
        disk.benchmark.sequentialWriteMBps,
        disk.benchmark.randomReadIops,
        disk.benchmark.randomWriteIops,
        disk.benchmark.randomReadLatencyP99Us,
        disk.benchmark.randomWriteLatencyP99Us);
    prodigyStringifyMachineToolCaptures(disk.captures, string, nTabs + 2);
    prodigyStringifyMachineToolCaptures(disk.benchmark.captures, string, nTabs + 2);
  }

  string.appendTabs(nTabs);
  String internetSourceAddress = {};
  if (hardware.network.internet.sourceAddress.isNull() == false)
  {
    (void)ClusterMachine::renderIPAddressLiteral(hardware.network.internet.sourceAddress, internetSourceAddress);
  }
  string.snprintf_add<"internet latencyMs={itoa} downloadMbps={itoa} uploadMbps={itoa} server={} interface={} source={} attempted={itoa} failure={}\n"_ctv>(
      hardware.network.internet.latencyMs,
      hardware.network.internet.downloadMbps,
      hardware.network.internet.uploadMbps,
      hardware.network.internet.serverName,
      hardware.network.internet.interfaceName,
      internetSourceAddress,
      hardware.network.internet.attempted ? 1u : 0u,
      hardware.network.internet.failure);
  prodigyStringifyMachineToolCaptures(hardware.network.captures, string, nTabs + 1);
  prodigyStringifyMachineToolCaptures(hardware.network.internet.captures, string, nTabs + 1);
  for (const MachineNicHardwareProfile& nic : hardware.network.nics)
  {
    string.appendTabs(nTabs + 1);
    string.snprintf_add<"nic name={} driver={} model={} mac={} busAddress={} linkSpeedMbps={itoa} up={itoa}\n"_ctv>(
        nic.name,
        nic.driver,
        nic.model,
        nic.mac,
        nic.busAddress,
        nic.linkSpeedMbps,
        nic.up ? 1u : 0u);
    for (const MachineNicSubnetHardwareProfile& subnet : nic.subnets)
    {
      String addressText = {};
      String networkText = {};
      String gatewayText = {};
      (void)prodigyReportRenderIPAddressLiteral(subnet.address, addressText);
      (void)prodigyReportRenderIPAddressLiteral(subnet.subnet.network, networkText);
      (void)prodigyReportRenderIPAddressLiteral(subnet.gateway, gatewayText);
      string.appendTabs(nTabs + 2);
      string.snprintf_add<"subnet address={} network={}/{itoa} gateway={} internetReachable={itoa}\n"_ctv>(
          addressText,
          networkText,
          uint32_t(subnet.subnet.cidr),
          gatewayText,
          subnet.internetReachable ? 1u : 0u);
    }
    prodigyStringifyMachineToolCaptures(nic.captures, string, nTabs + 2);
  }

  string.appendTabs(nTabs);
  string.snprintf_add<"gpus={itoa}\n"_ctv>(uint32_t(hardware.gpus.size()));
  for (const MachineGpuHardwareProfile& gpu : hardware.gpus)
  {
    string.appendTabs(nTabs + 1);
    string.snprintf_add<"gpu vendor={} model={} busAddress={} memoryMB={itoa}\n"_ctv>(
        gpu.vendor,
        gpu.model,
        gpu.busAddress,
        gpu.memoryMB);
    prodigyStringifyMachineToolCaptures(gpu.captures, string, nTabs + 2);
  }

  if (hardware.captures.empty() == false)
  {
    string.appendTabs(nTabs);
    string.append("globalCaptures:\n"_ctv);
    prodigyStringifyMachineToolCaptures(hardware.captures, string, nTabs + 1);
  }
}

static inline void prodigyAppendCommaSeparatedTextList(const Vector<String>& values, String& string)
{
  for (uint32_t index = 0; index < values.size(); ++index)
  {
    if (index != 0)
    {
      string.append(","_ctv);
    }

    string.append(values[index]);
  }
}

static inline void prodigyAppendClusterMachineAddressSummary(const ClusterMachineAddress& value, String& string)
{
  string.append(value.address);

  if (value.cidr > 0)
  {
    String cidrText = {};
    cidrText.snprintf<"/{itoa}"_ctv>(unsigned(value.cidr));
    string.append(cidrText);
  }

  if (value.gateway.size() > 0)
  {
    string.append(" via "_ctv);
    string.append(value.gateway);
  }
}

static inline void prodigyAppendCommaSeparatedClusterMachineAddressList(const Vector<ClusterMachineAddress>& values, String& string)
{
  for (uint32_t index = 0; index < values.size(); ++index)
  {
    if (index != 0)
    {
      string.append(","_ctv);
    }

    prodigyAppendClusterMachineAddressSummary(values[index], string);
  }
}

class MachineStatusReport {
public:

  String state;
  bool isBrain = false;
  bool controlPlaneReachable = false;
  bool runtimeReady = false;
  bool currentMaster = false;
  bool decommissioning = false;
  bool rebooting = false;
  bool updatingOS = false;
  bool hardwareFailure = false;
  int64_t bootTimeMs = 0;
  int64_t uptimeMs = 0;
  String machineUUID;
  String source;
  String backing;
  String lifetime;
  String provider;
  String region;
  String zone;
  uint32_t rackUUID = 0;
  bool hasCloud = false;
  ClusterMachineCloud cloud;
  ClusterMachineSSH ssh;
  ClusterMachineAddresses addresses;
  uint32_t totalLogicalCores = 0;
  uint32_t totalMemoryMB = 0;
  uint32_t totalStorageMB = 0;
  uint32_t ownedLogicalCores = 0;
  uint32_t ownedMemoryMB = 0;
  uint32_t ownedStorageMB = 0;
  Vector<String> deployedContainers;
  Vector<String> applicationNames;
  Vector<String> deploymentIDs;
  Vector<String> shardGroups;
  uint32_t activeContainers = 0;
  uint32_t reservedContainers = 0;
  uint32_t activeIsolatedLogicalCores = 0;
  uint32_t reservedIsolatedLogicalCores = 0;
  uint32_t activeSharedCPUMillis = 0;
  uint32_t reservedSharedCPUMillis = 0;
  uint32_t activeMemoryMB = 0;
  uint32_t reservedMemoryMB = 0;
  uint32_t activeStorageMB = 0;
  uint32_t reservedStorageMB = 0;
  String runningProdigyVersion;
  String approvedBundleSHA256;
  String updateStage;
  String stagedBundleSHA256;
  MachineHardwareProfile hardware;

  void stringify(String& string, uint8_t nTabs = 0) const
  {
    String roleText = {};
    if (isBrain)
    {
      roleText.assign("brain"_ctv);
    }
    else
    {
      roleText.assign("worker"_ctv);
    }

    string.appendTabs(nTabs);
    String privateAddressesText = {};
    String publicAddressesText = {};
    prodigyAppendCommaSeparatedClusterMachineAddressList(addresses.privateAddresses, privateAddressesText);
    prodigyAppendCommaSeparatedClusterMachineAddressList(addresses.publicAddresses, publicAddressesText);
    if (cloudPresent())
    {
      string.snprintf_add<"Machine: state={} role={} cloudSchema={} providerMachineType={} cloudID={} publicAddresses={} privateAddresses={}\n"_ctv>(
          state,
          roleText,
          cloud.schema,
          cloud.providerMachineType,
          cloud.cloudID,
          publicAddressesText,
          privateAddressesText);
    }
    else
    {
      string.snprintf_add<"Machine: state={} role={} publicAddresses={} privateAddresses={}\n"_ctv>(
          state,
          roleText,
          publicAddressesText,
          privateAddressesText);
    }
    string.appendTabs(nTabs + 1);
    string.snprintf_add<"identity uuid={} source={} backing={} lifetime={} provider={} region={} zone={} rackUUID={itoa} sshAddress={} sshPort={itoa}\n"_ctv>(
        machineUUID,
        source,
        backing,
        lifetime,
        provider,
        region,
        zone,
        rackUUID,
        ssh.address,
        unsigned(ssh.port));
    string.appendTabs(nTabs + 1);
    string.snprintf_add<"lifecycle controlPlaneReachable={itoa} runtimeReady={itoa} currentMaster={itoa} decommissioning={itoa} rebooting={itoa} updatingOS={itoa} hardwareFailure={itoa} bootTimeMs={itoa} uptimeMs={itoa}\n"_ctv>(
        controlPlaneReachable ? 1u : 0u,
        runtimeReady ? 1u : 0u,
        currentMaster ? 1u : 0u,
        decommissioning ? 1u : 0u,
        rebooting ? 1u : 0u,
        updatingOS ? 1u : 0u,
        hardwareFailure ? 1u : 0u,
        uint64_t(bootTimeMs > 0 ? bootTimeMs : 0),
        uint64_t(uptimeMs > 0 ? uptimeMs : 0));
    string.appendTabs(nTabs + 1);
    string.snprintf_add<"owned logicalCores={itoa}/{itoa} memoryMB={itoa}/{itoa} storageMB={itoa}/{itoa}\n"_ctv>(
        ownedLogicalCores,
        totalLogicalCores,
        ownedMemoryMB,
        totalMemoryMB,
        ownedStorageMB,
        totalStorageMB);
    string.appendTabs(nTabs + 1);
    string.append("placement containers="_ctv);
    prodigyAppendCommaSeparatedTextList(deployedContainers, string);
    string.append(" applications="_ctv);
    prodigyAppendCommaSeparatedTextList(applicationNames, string);
    string.append(" deploymentIDs="_ctv);
    prodigyAppendCommaSeparatedTextList(deploymentIDs, string);
    string.append(" shardGroups="_ctv);
    prodigyAppendCommaSeparatedTextList(shardGroups, string);
    string.append('\n');
    string.appendTabs(nTabs + 1);
    string.snprintf_add<"capacity active containers={itoa} isolatedLogicalCores={itoa} sharedCPUMillis={itoa} memoryMB={itoa} storageMB={itoa} reserved containers={itoa} isolatedLogicalCores={itoa} sharedCPUMillis={itoa} memoryMB={itoa} storageMB={itoa}\n"_ctv>(
        activeContainers,
        activeIsolatedLogicalCores,
        activeSharedCPUMillis,
        activeMemoryMB,
        activeStorageMB,
        reservedContainers,
        reservedIsolatedLogicalCores,
        reservedSharedCPUMillis,
        reservedMemoryMB,
        reservedStorageMB);
    string.appendTabs(nTabs + 1);
    string.snprintf_add<"maintenance runningProdigyVersion={} approvedBundleSHA256={} updateStage={} stagedBundleSHA256={}\n"_ctv>(
        runningProdigyVersion,
        approvedBundleSHA256,
        updateStage,
        stagedBundleSHA256);
    prodigyStringifyMachineHardwareProfile(hardware, string, nTabs + 1);
  }

  bool cloudPresent(void) const
  {
    return hasCloud || cloud.schema.size() > 0 || cloud.providerMachineType.size() > 0 || cloud.cloudID.size() > 0;
  }
};

template <typename S>
static void serialize(S&& serializer, MachineStatusReport& report)
{
  serializer.text1b(report.state, UINT32_MAX);
  serializer.value1b(report.isBrain);
  serializer.value1b(report.controlPlaneReachable);
  serializer.value1b(report.runtimeReady);
  serializer.value1b(report.currentMaster);
  serializer.value1b(report.decommissioning);
  serializer.value1b(report.rebooting);
  serializer.value1b(report.updatingOS);
  serializer.value1b(report.hardwareFailure);
  serializer.value8b(report.bootTimeMs);
  serializer.value8b(report.uptimeMs);
  serializer.text1b(report.machineUUID, UINT32_MAX);
  serializer.text1b(report.source, UINT32_MAX);
  serializer.text1b(report.backing, UINT32_MAX);
  serializer.text1b(report.lifetime, UINT32_MAX);
  serializer.text1b(report.provider, UINT32_MAX);
  serializer.text1b(report.region, UINT32_MAX);
  serializer.text1b(report.zone, UINT32_MAX);
  serializer.value4b(report.rackUUID);
  bool hasCloud = report.cloudPresent();
  serializer.value1b(hasCloud);
  report.hasCloud = hasCloud;
  if (hasCloud)
  {
    serializer.object(report.cloud);
  }
  else
  {
    report.cloud = {};
  }
  serializer.object(report.ssh);
  serializer.object(report.addresses);
  serializer.value4b(report.totalLogicalCores);
  serializer.value4b(report.totalMemoryMB);
  serializer.value4b(report.totalStorageMB);
  serializer.value4b(report.ownedLogicalCores);
  serializer.value4b(report.ownedMemoryMB);
  serializer.value4b(report.ownedStorageMB);
  serializer.container(report.deployedContainers, UINT32_MAX, [](S& serializer, String& value) {
    serializer.text1b(value, UINT32_MAX);
  });
  serializer.container(report.applicationNames, UINT32_MAX, [](S& serializer, String& value) {
    serializer.text1b(value, UINT32_MAX);
  });
  serializer.container(report.deploymentIDs, UINT32_MAX, [](S& serializer, String& value) {
    serializer.text1b(value, UINT32_MAX);
  });
  serializer.container(report.shardGroups, UINT32_MAX, [](S& serializer, String& value) {
    serializer.text1b(value, UINT32_MAX);
  });
  serializer.value4b(report.activeContainers);
  serializer.value4b(report.reservedContainers);
  serializer.value4b(report.activeIsolatedLogicalCores);
  serializer.value4b(report.reservedIsolatedLogicalCores);
  serializer.value4b(report.activeSharedCPUMillis);
  serializer.value4b(report.reservedSharedCPUMillis);
  serializer.value4b(report.activeMemoryMB);
  serializer.value4b(report.reservedMemoryMB);
  serializer.value4b(report.activeStorageMB);
  serializer.value4b(report.reservedStorageMB);
  serializer.text1b(report.runningProdigyVersion, UINT32_MAX);
  serializer.text1b(report.approvedBundleSHA256, UINT32_MAX);
  serializer.text1b(report.updateStage, UINT32_MAX);
  serializer.text1b(report.stagedBundleSHA256, UINT32_MAX);
  serializer.object(report.hardware);
}

struct MothershipConnectivityStatusReport {
  String kind;
  String lastFailure;

  void stringify(String& string) const
  {
    if (kind.size() > 0)
    {
      string.snprintf_add<"mothershipConnectivity kind={} lastFailure={}\n"_ctv>(kind, lastFailure);
    }
  }
};

template <typename S>
static void serialize(S&& serializer, MothershipConnectivityStatusReport& report)
{
  using Serializer = std::remove_cv_t<std::remove_reference_t<S>>;
  serializer.text1b(report.kind, UINT32_MAX);
  // Retired tunnel-provider phase byte. Writers emit zero; a reader rejects
  // any other value. The byte layout is unchanged.
  uint8_t retiredTunnelProviderPhase = 0;
  serializer.value1b(retiredTunnelProviderPhase);
  if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
    if constexpr (requires { serializer.adapter().error(bitsery::ReaderError::InvalidData); })
      if (retiredTunnelProviderPhase != 0)
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
  serializer.text1b(report.lastFailure, UINT32_MAX);
}

class ClusterStatusReport {
public:

  bool hasTopology = false;
  ClusterTopology topology;
  uint32_t nMachines;
  uint32_t nSpotMachines;

  uint32_t nApplications;
  Vector<MachineStatusReport> machineReports;
  Vector<ApplicationStatusReport> applicationReports;
  MothershipConnectivityStatusReport mothershipConnectivity;

  void stringify(String& string) const
  {
    string.snprintf_add<"hasTopology: {itoa}\n"_ctv>(hasTopology ? 1u : 0u);
    if (hasTopology)
    {
      string.snprintf_add<"topologyVersion: {itoa}\n"_ctv>(topology.version);
      string.snprintf_add<"topologyMachines: {itoa}\n"_ctv>(uint32_t(topology.machines.size()));
    }
    string.snprintf_add<"nMachines: {itoa}\n"_ctv>(nMachines);
    string.snprintf_add<"nSpotMachines: {itoa}\n"_ctv>(nSpotMachines);
    string.snprintf_add<"nApplications: {itoa}\n"_ctv>(nApplications);
    mothershipConnectivity.stringify(string);

    for (const MachineStatusReport& mreport : machineReports)
    {
      mreport.stringify(string, 1);
    }

    for (const ApplicationStatusReport& areport : applicationReports)
    {
      areport.stringify(string, 1);
    }
  }
};

template <typename S>
static void serialize(S&& serializer, ClusterStatusReport& report)
{
  serializer.value1b(report.hasTopology);
  serializer.object(report.topology);
  serializer.value4b(report.nMachines);
  serializer.value4b(report.nSpotMachines);
  serializer.value4b(report.nApplications);
  serializer.object(report.machineReports);
  serializer.object(report.applicationReports);
  serializer.object(report.mothershipConnectivity);
}

// A separate versioned report for release admission.  It intentionally does
// not extend ClusterStatusReport, whose positional wire format is deployed.
// The outer request carries target-specific work; an old Brain cannot decode
// it and therefore cannot accidentally attest capacity for another target.
class ProdigyUpgradeAdmissionReportRequest {
public:
  uint32_t version = 1;
  String operationID = {};
  String targetBundleSHA256 = {};
  String targetContractSHA256 = {};
  uint64_t requiredStagingBytes = 0;
};

template <typename S>
static void serialize(S&& serializer, ProdigyUpgradeAdmissionReportRequest& request)
{
  serializer.value4b(request.version);
  serializer.text1b(request.operationID, 34);
  serializer.text1b(request.targetBundleSHA256, 64);
  serializer.text1b(request.targetContractSHA256, 64);
  serializer.value8b(request.requiredStagingBytes);
}

// Version 3 asks the peer to answer with a ProdigyUpgradeAdmissionPeerResponse,
// which adds its container storage observation. A version-2 requester (an
// older master) still receives the bare observation it can decode, and an
// older peer drops a version-3 request, so the master's observation stays
// incomplete and admission fails closed rather than misreading either shape.
inline constexpr uint32_t ProdigyUpgradeAdmissionObservationLegacyRequestVersion = 2;
inline constexpr uint32_t ProdigyUpgradeAdmissionObservationStorageRequestVersion = 3;

class ProdigyUpgradeAdmissionObservationRequest {
public:
  uint32_t version = ProdigyUpgradeAdmissionObservationStorageRequestVersion;
  uint64_t receiptVersion = 0;
  uint64_t authorityGeneration = 0;
  uint64_t requesterTransportGeneration = 0;
  uint128_t masterUUID = 0;
  int64_t masterBootNs = 0;
  uint64_t nonce = 0;
  int64_t requestedAtMs = 0;
  String operationID = {};
  String targetBundleSHA256 = {};
  String targetContractSHA256 = {};
  uint64_t requiredStagingBytes = 0;
};

template <typename S>
static void serialize(S&& serializer, ProdigyUpgradeAdmissionObservationRequest& request)
{
  serializer.value4b(request.version); serializer.value8b(request.receiptVersion);
  serializer.value8b(request.authorityGeneration); serializer.value8b(request.requesterTransportGeneration);
  serializer.value16b(request.masterUUID); serializer.value8b(request.masterBootNs);
  serializer.value8b(request.nonce); serializer.value8b(request.requestedAtMs);
  serializer.text1b(request.operationID, 34);
  serializer.text1b(request.targetBundleSHA256, 64);
  serializer.text1b(request.targetContractSHA256, 64);
  serializer.value8b(request.requiredStagingBytes);
}

class ProdigyUpgradeAdmissionPeerObservation {
public:
  uint128_t brainUUID = 0;
  uint128_t machineUUID = 0;
  uint64_t receiptVersion = 0;
  uint64_t authorityGeneration = 0;
  uint64_t requesterTransportGeneration = 0;
  uint128_t masterUUID = 0;
  int64_t masterBootNs = 0;
  uint64_t nonce = 0;
  int64_t observedAtMs = 0;
  bool codeSupportsSerialFollowers = false;
  bool localInstalledBundleVerified = false;
  bool stateUploadFresh = false;
  bool authorityAcknowledged = false;
  bool recoveryWitnessAcknowledged = false;
  String operationID = {};
  String targetBundleSHA256 = {};
  String targetContractSHA256 = {};
  uint64_t requiredStagingBytes = 0;
  uint64_t stagingAvailableBytes = 0;
  bool stagingCapacityProbeComplete = false;
  bool stagingCapacityVerified = false;
  String installedBundleSHA256 = {};
};

template <typename S>
static void serialize(S&& serializer, ProdigyUpgradeAdmissionPeerObservation& observation)
{
  serializer.value16b(observation.brainUUID);
  serializer.value16b(observation.machineUUID);
  serializer.value8b(observation.receiptVersion);
  serializer.value8b(observation.authorityGeneration);
  serializer.value8b(observation.requesterTransportGeneration);
  serializer.value16b(observation.masterUUID); serializer.value8b(observation.masterBootNs);
  serializer.value8b(observation.nonce); serializer.value8b(observation.observedAtMs);
  serializer.value1b(observation.codeSupportsSerialFollowers);
  serializer.value1b(observation.localInstalledBundleVerified);
  serializer.value1b(observation.stateUploadFresh);
  serializer.value1b(observation.authorityAcknowledged);
  serializer.value1b(observation.recoveryWitnessAcknowledged);
  serializer.text1b(observation.operationID, 34);
  serializer.text1b(observation.targetBundleSHA256, 64);
  serializer.text1b(observation.targetContractSHA256, 64);
  serializer.value8b(observation.requiredStagingBytes);
  serializer.value8b(observation.stagingAvailableBytes);
  serializer.value1b(observation.stagingCapacityProbeComplete);
  serializer.value1b(observation.stagingCapacityVerified);
  serializer.text1b(observation.installedBundleSHA256, UINT32_MAX);
}

// Containers on one member's machine that declare storageMB, and how many of
// those run on storage whose quota the current runtime cannot enforce. A warm
// or cold restart refuses such a container, so a rollout that restarts or
// re-adopts it would take it down. Unobserved means unproven.
class ProdigyUpgradeAdmissionStorageObservation {
public:
  uint128_t brainUUID = 0;
  uint128_t machineUUID = 0;
  bool observed = false;
  uint32_t declaredStorageContainers = 0;
  uint32_t unenforceableStorageContainers = 0;
};

template <typename S>
static void serialize(S&& serializer, ProdigyUpgradeAdmissionStorageObservation& storage)
{
  serializer.value16b(storage.brainUUID);
  serializer.value16b(storage.machineUUID);
  serializer.value1b(storage.observed);
  serializer.value4b(storage.declaredStorageContainers);
  serializer.value4b(storage.unenforceableStorageContainers);
}

// A peer's answer to a version-3 observation request.
class ProdigyUpgradeAdmissionPeerResponse {
public:
  ProdigyUpgradeAdmissionPeerObservation observation = {};
  ProdigyUpgradeAdmissionStorageObservation storage = {};
};

template <typename S>
static void serialize(S&& serializer, ProdigyUpgradeAdmissionPeerResponse& response)
{
  serializer.object(response.observation);
  serializer.object(response.storage);
}

// A classified runtime object delta is authorization data, not a request to
// load an arbitrary replacement.  The two digests name the exact old and new
// bytes read from the already-approved source and target bundles.
enum class ProdigyRuntimeBPFDeltaClass : uint8_t {
  none = 0,
  primaryBalancer = 1,
};

struct ProdigyRuntimeBPFDelta {
  ProdigyRuntimeBPFDeltaClass kind = ProdigyRuntimeBPFDeltaClass::none;
  String sourceSHA256 = {};
  String targetSHA256 = {};

  bool empty(void) const { return kind == ProdigyRuntimeBPFDeltaClass::none; }
};
template <typename S>
static void serialize(S&& serializer, ProdigyRuntimeBPFDelta& delta)
{
  serializer.value1b(delta.kind);
  serializer.text1b(delta.sourceSHA256, 64);
  serializer.text1b(delta.targetSHA256, 64);
}

inline constexpr uint64_t ProdigyPrivateRetainedAdmissionMinimumVersion = 70;
inline constexpr uint64_t ProdigyPrivateRetainedPrimaryBalancerMinimumVersion = 70;

class ProdigyAdmittedUpdateRequest {
public:
  uint32_t version = 1;
  String operationID, sourceBundleSHA256, targetBundleSHA256, targetContractSHA256;
  uint64_t authorityGeneration = 0;
  uint64_t receiptVersion = 0;
  uint64_t nonce = 0;
  uint64_t requiredStagingBytes = 0;
  bool requiresEmptyWorkloadSet = false;
  uint128_t masterUUID = 0;
  int64_t masterBootNs = 0;
  // Version two binds the admitted rollout's durable Brain batch policy.
  // Zero preserves the v1 admitted request's default behavior.
  uint8_t brainConcurrency = 0;
  // Version three carries a classified runtime-object change. Current
  // receivers reject v3 until their lifecycle owner can execute the handoff.
  ProdigyRuntimeBPFDelta runtimeBPFDelta = {};
  // Version four carries a private workload receipt. Version five also
  // authorizes the exact primary balancer delta through the same upgrade.
  String retainedPrivateWorkloadSHA256;
};
template <typename S>
static void serialize(S&& serializer, ProdigyAdmittedUpdateRequest& request)
{
  serializer.value4b(request.version);
  serializer.text1b(request.operationID, 34);
  serializer.text1b(request.sourceBundleSHA256, 64);
  serializer.text1b(request.targetBundleSHA256, 64);
  serializer.text1b(request.targetContractSHA256, 64);
  serializer.value8b(request.authorityGeneration);
  serializer.value16b(request.masterUUID);
  serializer.value8b(request.masterBootNs);
  serializer.value8b(request.receiptVersion);
  serializer.value8b(request.nonce);
  serializer.value8b(request.requiredStagingBytes);
  serializer.value1b(request.requiresEmptyWorkloadSet);
  if (request.version >= 2) serializer.value1b(request.brainConcurrency);
  if (request.version >= 3) serializer.object(request.runtimeBPFDelta);
  if (request.version >= 4) serializer.text1b(request.retainedPrivateWorkloadSHA256, 64);
}

class MothershipUpgradeAdmissionReport {
public:
  uint32_t version = 4;
  uint128_t clusterUUID = 0;
  uint64_t observationReceiptVersion = 0;
  uint64_t authorityGeneration = 0;
  uint128_t masterUUID = 0;
  int64_t masterBootNs = 0;
  uint64_t observationNonce = 0;
  int64_t observedAtMs = 0;
  bool master = false;
  bool authorityQuorumHealthy = false;
  bool authorityAcknowledged = false;
  bool recoveryWitnessAcknowledged = false;
  bool currentUpdaterSupportsSerialFollowers = false;
  bool fleetBundleDigestsFresh = false;
  bool fleetInventoriesFresh = false;
  bool observationComplete = false;
  uint32_t commissionedBrainCount = 0;
  uint32_t healthyCommissionedBrainCount = 0;
  uint32_t activeDeploymentCount = 0;
  uint64_t readySchedulableStorageBytes = 0;
  bool commissionedPeerTransportVerified = false;
  String operationID = {};
  String targetBundleSHA256 = {};
  String targetContractSHA256 = {};
  uint64_t requiredStagingBytes = 0;
  bool stagingCapacityResponsesComplete = false;
  bool stagingCapacityComplete = false;
  String masterApprovedBundleSHA256 = {};
  String masterRunningProdigyVersion = {};
  Vector<ProdigyUpgradeAdmissionPeerObservation> peers = {};
  String retainedPrivateWorkloadSHA256;
  // Version 6: the retained digest is always carried (empty when unused),
  // followed by each observed member's container storage, in peer order,
  // and the count of non-Brain machines hosting declared-storage containers,
  // which no member observation covers. Versions 4 and 5 carry neither.
  Vector<ProdigyUpgradeAdmissionStorageObservation> storage = {};
  uint32_t unobservedDeclaredStorageMachines = 0;
};

inline constexpr uint32_t MothershipUpgradeAdmissionReportStorageVersion = 6;

template <typename S>
static void serialize(S&& serializer, MothershipUpgradeAdmissionReport& report)
{
  serializer.value4b(report.version);
  serializer.value16b(report.clusterUUID);
  serializer.value8b(report.observationReceiptVersion);
  serializer.value8b(report.authorityGeneration); serializer.value16b(report.masterUUID);
  serializer.value8b(report.masterBootNs); serializer.value8b(report.observationNonce);
  serializer.value8b(report.observedAtMs); serializer.value1b(report.master);
  serializer.value1b(report.authorityQuorumHealthy);
  serializer.value1b(report.authorityAcknowledged);
  serializer.value1b(report.recoveryWitnessAcknowledged);
  serializer.value1b(report.currentUpdaterSupportsSerialFollowers);
  serializer.value1b(report.fleetBundleDigestsFresh);
  serializer.value1b(report.fleetInventoriesFresh);
  serializer.value1b(report.observationComplete);
  serializer.value4b(report.commissionedBrainCount); serializer.value4b(report.healthyCommissionedBrainCount);
  serializer.value4b(report.activeDeploymentCount);
  serializer.value8b(report.readySchedulableStorageBytes); serializer.value1b(report.commissionedPeerTransportVerified);
  serializer.text1b(report.operationID, 34);
  serializer.text1b(report.targetBundleSHA256, 64);
  serializer.text1b(report.targetContractSHA256, 64);
  serializer.value8b(report.requiredStagingBytes);
  serializer.value1b(report.stagingCapacityResponsesComplete);
  serializer.value1b(report.stagingCapacityComplete);
  serializer.text1b(report.masterApprovedBundleSHA256, UINT32_MAX);
  serializer.text1b(report.masterRunningProdigyVersion, UINT32_MAX);
  serializer.container(report.peers, 256);
  if (report.version >= 5) serializer.text1b(report.retainedPrivateWorkloadSHA256, 64);
  if (report.version >= MothershipUpgradeAdmissionReportStorageVersion)
  {
    serializer.container(report.storage, 256);
    serializer.value4b(report.unobservedDeclaredStorageMachines);
  }
}

// Typed per-member serial-rollout receipts. The coordinating master records
// each receipt no later than the moment its own gate relies on the fact, so a
// lower sequence number is causal evidence, not a sampling artefact. Kinds are
// wire-stable; append only.
enum class ProdigyUpgradeRolloutReceiptKind : uint8_t {
  none = 0,
  bundleStaged = 1,
  followerTransitionIssued = 2,
  registration = 3,
  installedBundleDigestVerified = 4,
  stateUploaded = 5,
  authorityAcknowledged = 6,
  followerReady = 7,
  masterTransferIssued = 8,
  // Worker machines transition before any follower Brain. A worker has no
  // Brain, so its receipts name the worker's machine UUID as the member.
  workerBundleStaged = 9,
  workerTransitionIssued = 10,
  workerRegistration = 11,
  workerStateUploaded = 12,
};

inline constexpr uint8_t ProdigyUpgradeRolloutReceiptKindMaximum = 12;

static inline const char *prodigyUpgradeRolloutReceiptKindName(ProdigyUpgradeRolloutReceiptKind kind)
{
  switch (kind)
  {
    case ProdigyUpgradeRolloutReceiptKind::bundleStaged: return "bundleStaged";
    case ProdigyUpgradeRolloutReceiptKind::followerTransitionIssued: return "followerTransitionIssued";
    case ProdigyUpgradeRolloutReceiptKind::registration: return "registration";
    case ProdigyUpgradeRolloutReceiptKind::installedBundleDigestVerified: return "installedBundleDigestVerified";
    case ProdigyUpgradeRolloutReceiptKind::stateUploaded: return "stateUploaded";
    case ProdigyUpgradeRolloutReceiptKind::authorityAcknowledged: return "authorityAcknowledged";
    case ProdigyUpgradeRolloutReceiptKind::followerReady: return "followerReady";
    case ProdigyUpgradeRolloutReceiptKind::masterTransferIssued: return "masterTransferIssued";
    case ProdigyUpgradeRolloutReceiptKind::workerBundleStaged: return "workerBundleStaged";
    case ProdigyUpgradeRolloutReceiptKind::workerTransitionIssued: return "workerTransitionIssued";
    case ProdigyUpgradeRolloutReceiptKind::workerRegistration: return "workerRegistration";
    case ProdigyUpgradeRolloutReceiptKind::workerStateUploaded: return "workerStateUploaded";
    case ProdigyUpgradeRolloutReceiptKind::none: break;
  }
  return "none";
}

class ProdigyUpgradeRolloutReceipt {
public:
  uint64_t sequence = 0;
  uint8_t kind = 0;
  uint128_t brainUUID = 0;
  uint128_t machineUUID = 0;
  int64_t memberBootNs = 0;
  int64_t recordedAtMs = 0;
  uint64_t authorityGeneration = 0;
  String bundleSHA256 = {};

  bool operator==(const ProdigyUpgradeRolloutReceipt& other) const
  {
    return sequence == other.sequence && kind == other.kind && brainUUID == other.brainUUID &&
           machineUUID == other.machineUUID && memberBootNs == other.memberBootNs &&
           recordedAtMs == other.recordedAtMs && authorityGeneration == other.authorityGeneration &&
           bundleSHA256.equals(other.bundleSHA256);
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyUpgradeRolloutReceipt& receipt)
{
  serializer.value8b(receipt.sequence);
  serializer.value1b(receipt.kind);
  serializer.value16b(receipt.brainUUID);
  serializer.value16b(receipt.machineUUID);
  serializer.value8b(receipt.memberBootNs);
  serializer.value8b(receipt.recordedAtMs);
  serializer.value8b(receipt.authorityGeneration);
  serializer.text1b(receipt.bundleSHA256, 64);
}

// A machine's durable primary-balancer handoff. Neuron owns the journal under
// /var/lib/prodigy; bpffs retains only the program pins. The receipt and the
// journal record live here so that a reader that does not own Switchboard
// (Mothership observing a disposable test machine's filesystem) decodes the
// exact bytes Neuron persists.
struct ProdigyPrimaryBalancerHandoffReceipt {
  enum class Phase : uint8_t { prepared, applied, verified, rolledBack, committed };
  uint128_t operationID = 0;
  String operationBindingSHA256 = {}, targetObjectSHA256 = {};
  uint32_t primaryIfindex = 0, primaryXDPFlags = 0, predecessorPrimaryProgramID = 0, successorPrimaryProgramID = 0;
  uint32_t secondaryIfindex = 0, predecessorSecondaryProgramID = 0, successorSecondaryProgramID = 0;
  uint64_t predecessorTag = 0, successorTag = 0;
  bool secondaryOwned = false;
  Phase phase = Phase::prepared;
};

template <typename S>
static void serialize(S&& serializer, ProdigyPrimaryBalancerHandoffReceipt& receipt)
{
  serializer.value16b(receipt.operationID);
  serializer.text1b(receipt.operationBindingSHA256, 64);
  serializer.text1b(receipt.targetObjectSHA256, 64);
  serializer.value4b(receipt.primaryIfindex); serializer.value4b(receipt.primaryXDPFlags);
  serializer.value4b(receipt.predecessorPrimaryProgramID); serializer.value4b(receipt.successorPrimaryProgramID);
  serializer.value4b(receipt.secondaryIfindex); serializer.value4b(receipt.predecessorSecondaryProgramID);
  serializer.value4b(receipt.successorSecondaryProgramID); serializer.value1b(receipt.secondaryOwned);
  serializer.value8b(receipt.predecessorTag); serializer.value8b(receipt.successorTag);
  serializer.value1b(receipt.phase);
}

// Path of the journal relative to the machine's /var/lib.
inline constexpr const char ProdigyPrimaryBalancerHandoffJournalVarLibPath[] = "prodigy/primary-balancer-handoff.v1";
inline constexpr uint64_t ProdigyPrimaryBalancerHandoffJournalMaximumBytes = 512;

// The single journal layout, shared by Neuron's owner and every reader.
template <typename S, typename Journal>
static void prodigySerializePrimaryBalancerHandoffJournal(S&& serializer, Journal& journal)
{
  serializer.text1b(journal.sourceBundleSHA256, 64);
  serializer.text1b(journal.targetBundleSHA256, 64);
  serializer.text1b(journal.sourceObjectSHA256, 64);
  serializer.object(journal.receipt);
}

struct ProdigyPrimaryBalancerHandoffJournalRecord {
  String sourceBundleSHA256, targetBundleSHA256, sourceObjectSHA256;
  ProdigyPrimaryBalancerHandoffReceipt receipt;
};

template <typename S>
static void serialize(S&& serializer, ProdigyPrimaryBalancerHandoffJournalRecord& record)
{
  prodigySerializePrimaryBalancerHandoffJournal(serializer, record);
}

// One coordinator incarnation's receipt log. Sequences are strictly increasing
// within (coordinatorUUID, coordinatorBootNs); a restarted or replacement
// coordinator starts a new incarnation and never reuses an earlier log.
// Version 2 adds worker receipts and the expected worker count. Version 3
// names the incarnation a resumed coordinator took the rollout over from.
class ProdigyUpgradeRolloutReport {
public:
  static constexpr uint32_t currentVersion = 3;
  uint32_t version = currentVersion;
  uint128_t clusterUUID = 0;
  uint128_t coordinatorUUID = 0;
  int64_t coordinatorBootNs = 0;
  bool master = false;
  uint8_t phase = 0;
  uint32_t expectedFollowers = 0;
  String targetBundleSHA256 = {};
  String failure = {};
  Vector<ProdigyUpgradeRolloutReceipt> receipts = {};
  uint32_t expectedWorkers = 0;
  // Nonzero only for a Brain promoted after the coordinator failed that
  // resumed its rollout on the target bundle: the failed coordinator
  // incarnation. Such a coordinator never relinquishes. Its
  // masterTransferIssued receipt names itself and its verified running
  // target digest: the authority stays on a target-running master.
  uint128_t resumedFromCoordinatorUUID = 0;
  int64_t resumedFromCoordinatorBootNs = 0;

  bool resumed(void) const { return resumedFromCoordinatorUUID != 0; }
};

static inline bool prodigyUpgradeRolloutReportVersionSupported(uint32_t version)
{
  return version >= 1 && version <= ProdigyUpgradeRolloutReport::currentVersion;
}

template <typename S>
static void serialize(S&& serializer, ProdigyUpgradeRolloutReport& report)
{
  serializer.value4b(report.version);
  serializer.value16b(report.clusterUUID);
  serializer.value16b(report.coordinatorUUID);
  serializer.value8b(report.coordinatorBootNs);
  serializer.value1b(report.master);
  serializer.value1b(report.phase);
  serializer.value4b(report.expectedFollowers);
  serializer.text1b(report.targetBundleSHA256, 64);
  serializer.text1b(report.failure, 4096);
  serializer.container(report.receipts, 4096);
  if (report.version >= 2) serializer.value4b(report.expectedWorkers);
  if (report.version >= 3)
  {
    serializer.value16b(report.resumedFromCoordinatorUUID);
    serializer.value8b(report.resumedFromCoordinatorBootNs);
  }
}

static inline void prodigyStripMachineHardwareCapturesForClusterReport(MachineHardwareProfile& hardware)
{
  hardware.captures.clear();
  hardware.cpu.captures.clear();
  // The transparent hugepage result is the machine's configuration, not a raw
  // tool dump: a few short lines that every report keeps.
  Vector<MachineToolCapture> transparentHugepages = {};
  for (const MachineToolCapture& capture : hardware.memory.captures)
  {
    if (capture.tool.equal("transparent_hugepage"_ctv)) transparentHugepages.push_back(capture);
  }
  hardware.memory.captures = std::move(transparentHugepages);

  for (MachineDiskHardwareProfile& disk : hardware.disks)
  {
    disk.captures.clear();
    disk.benchmark.captures.clear();
  }

  hardware.network.captures.clear();
  hardware.network.internet.captures.clear();
  for (MachineNicHardwareProfile& nic : hardware.network.nics)
  {
    nic.captures.clear();
  }

  for (MachineGpuHardwareProfile& gpu : hardware.gpus)
  {
    gpu.captures.clear();
  }
}

static inline void prodigyStripMachineHardwareCapturesForBrainTransport(MachineHardwareProfile& hardware)
{
  Vector<MachineToolCapture> kernelIPv6Routes = {};
  for (const MachineToolCapture& capture : hardware.network.captures)
  {
    if (capture.tool.equal("ip"_ctv) && capture.phase.equal("route-show-ipv6"_ctv) && capture.succeeded)
    {
      kernelIPv6Routes.push_back(capture);
    }
  }

  prodigyStripMachineHardwareCapturesForClusterReport(hardware);
  hardware.network.captures = std::move(kernelIPv6Routes);
}

static inline void prodigyStripMachineHardwareCapturesFromClusterTopology(ClusterTopology& topology)
{
  for (ClusterMachine& machine : topology.machines)
  {
    prodigyStripMachineHardwareCapturesForClusterReport(machine.hardware);
  }
}

static inline void prodigyPrepareClusterStatusReportForTransport(ClusterStatusReport& report)
{
  prodigyStripMachineHardwareCapturesFromClusterTopology(report.topology);

  for (MachineStatusReport& machine : report.machineReports)
  {
    prodigyStripMachineHardwareCapturesForClusterReport(machine.hardware);
  }
}

class ServiceUserCapacity {
public:

  uint32_t minimum = 0; // normal planned user capacity; services may exceed this under overload
  uint32_t maximum = 0; // hard cap when nonzero
};

template <typename S>
static void serialize(S&& serializer, ServiceUserCapacity& capacity)
{
  serializer.value4b(capacity.minimum);
  serializer.value4b(capacity.maximum);
}

static inline uint32_t serviceUserCapacityPlanningWeight(const ServiceUserCapacity& capacity)
{
  if (capacity.minimum > 0)
  {
    return capacity.minimum;
  }

  if (capacity.maximum > 0)
  {
    return capacity.maximum;
  }

  return 1;
}

class WormholeDNSConfig {
public:

  String provider;
  String credentialName;
  String zone;
  String name;
  String bindingName;
  String type;
  uint32_t ttl = 0;
  bool allowSingleMachine = false;
};

template <typename S>
static void serialize(S&& serializer, WormholeDNSConfig& config)
{
  serializer.text1b(config.provider, UINT32_MAX);
  serializer.text1b(config.credentialName, UINT32_MAX);
  serializer.text1b(config.zone, UINT32_MAX);
  serializer.text1b(config.name, UINT32_MAX);
  serializer.text1b(config.bindingName, UINT32_MAX);
  serializer.text1b(config.type, UINT32_MAX);
  serializer.value4b(config.ttl);
  serializer.value1b(config.allowSingleMachine);
}

constexpr static uint16_t prodigyDefaultCertificateRenewAfterLifetimePermille = 667;

static inline bool prodigySafePathSegment(const String& value)
{
  if (value.size() == 0 || value.equal("."_ctv) || value.equal(".."_ctv))
  {
    return false;
  }
  for (uint64_t index = 0; index < value.size(); index += 1)
  {
    const unsigned char c = static_cast<unsigned char>(value[index]);
    if (std::isalnum(c) == false && c != '_' && c != '-' && c != '.')
    {
      return false;
    }
  }
  return true;
}

class WormholePublicTLSConfig {
public:

  String wormholeName;
  String identityName;
  Vector<String> domains;
  String issuer;
  String keyType;
  bool staging = false;
  uint16_t renewAfterLifetimePermille = prodigyDefaultCertificateRenewAfterLifetimePermille;

  WormholePublicTLSConfig()
  {
    issuer.assign("letsencrypt"_ctv);
    keyType.assign("ecdsa"_ctv);
  }
};

template <typename S>
static void serialize(S&& serializer, WormholePublicTLSConfig& config)
{
  serializer.text1b(config.wormholeName, UINT32_MAX);
  serializer.text1b(config.identityName, UINT32_MAX);
  serializer.container(config.domains, UINT32_MAX, [](S& serializer, String& domain) {
    serializer.text1b(domain, UINT32_MAX);
  });
  serializer.text1b(config.issuer, UINT32_MAX);
  serializer.text1b(config.keyType, UINT32_MAX);
  serializer.value1b(config.staging);
  serializer.value2b(config.renewAfterLifetimePermille);
}

static inline bool normalizeDNSRecordType(String& type)
{
  String normalized = {};
  for (uint32_t index = 0; index < type.size(); ++index)
  {
    normalized.append(char(std::toupper(static_cast<unsigned char>(type[index]))));
  }
  type = std::move(normalized);

  return type.equal("A"_ctv) || type.equal("AAAA"_ctv) || type.equal("CNAME"_ctv) || type.equal("TXT"_ctv);
}

struct Wormhole {

  String name;
  IPAddress externalAddress; // will include whether ipv6 or not
  IPAddress deliveryAddress;
  uint16_t externalPort;
  uint16_t containerPort;
  uint8_t layer4; // tcp or udp
  bool isQuic; // if udp, is this quic
  ServiceUserCapacity userCapacity;
  bool hasQuicCidKeyState = false;
  ExternalAddressSource source = ExternalAddressSource::distributableSubnet;
  uint128_t routablePrefixUUID = 0;
  bool hasTlsResumptionConfig = false;
  TlsResumptionWormholeConfig tlsResumption;
  bool hasDNSConfig = false;
  WormholeDNSConfig dns;
  class QuicCidKeyState {
  public:

    uint32_t rotationHours = 24;
    uint8_t activeKeyIndex = 0;
    int64_t rotatedAtMs = 0;
    uint128_t keyMaterialByIndex[2] = {};
  } quicCidKeyState;
};

template <typename S>
static void serialize(S&& serializer, Wormhole::QuicCidKeyState& state)
{
  serializer.value4b(state.rotationHours);
  serializer.value1b(state.activeKeyIndex);
  serializer.value8b(state.rotatedAtMs);
  serializer.value16b(state.keyMaterialByIndex[0]);
  serializer.value16b(state.keyMaterialByIndex[1]);
}

template <typename S>
static void serialize(S&& serializer, Wormhole& wormhole)
{
  serializer.text1b(wormhole.name, UINT32_MAX);
  serializer.object(wormhole.externalAddress);
  serializer.object(wormhole.deliveryAddress);
  serializer.value2b(wormhole.externalPort);
  serializer.value2b(wormhole.containerPort);
  serializer.value1b(wormhole.layer4);
  serializer.value1b(wormhole.isQuic);
  serializer.object(wormhole.userCapacity);
  serializer.value1b(wormhole.hasQuicCidKeyState);
  serializer.value1b(wormhole.source);
  serializer.value16b(wormhole.routablePrefixUUID);
  serializer.value1b(wormhole.hasTlsResumptionConfig);
  serializer.object(wormhole.tlsResumption);
  serializer.value1b(wormhole.hasDNSConfig);
  serializer.object(wormhole.dns);
  serializer.object(wormhole.quicCidKeyState);
}

enum class SwitchboardWormholeOperationStatus : uint8_t {
  request = 0,
  applied,
  rejected,
  rollbackFailed,
};

struct SwitchboardWormholeOperation {
  constexpr static uint32_t maximumDesiredBytes = 1024u * 1024u;

  uint32_t containerID = 0;
  SwitchboardWormholeOperationStatus status = SwitchboardWormholeOperationStatus::request;
  String revision;
  String desired;
};

template <typename S>
static void serialize(S&& serializer, SwitchboardWormholeOperation& operation)
{
  serializer.value4b(operation.containerID);
  serializer.value1b(operation.status);
  serializer.text1b(operation.revision, 64);
  serializer.text1b(operation.desired, SwitchboardWormholeOperation::maximumDesiredBytes);
}

// A co-resident Brain may attach this proof to a checkpoint's ordinary
// Switchboard reset. The echo form remains the reset for remote peers.
struct SwitchboardLocalWormholeSnapshot {
  static constexpr uint8_t version = 1;
  static constexpr uint32_t maximumOwners = 252;
  static constexpr uint32_t maximumBytes = 32 * 1024;
  struct Owner {
    uint32_t containerID = 0;
    uint128_t containerUUID = 0;
    String revision;
  };
  uint8_t protocolVersion = version;
  Vector<Owner> owners;
};

template <typename S>
static void serialize(S&& serializer, SwitchboardLocalWormholeSnapshot& snapshot)
{
  serializer.value1b(snapshot.protocolVersion);
  serializer.container(snapshot.owners, SwitchboardLocalWormholeSnapshot::maximumOwners,
      [](auto& nested, auto& owner) {
        nested.value4b(owner.containerID);
        nested.value16b(owner.containerUUID);
        nested.text1b(owner.revision, 64);
      });
}

static inline bool wormholeTargetBindingsUnique(const Vector<Wormhole>& wormholes)
{
  for (uint32_t index = 0; index < wormholes.size(); ++index)
  {
    for (uint32_t other = index + 1; other < wormholes.size(); ++other)
    {
      if (wormholes[index].containerPort == wormholes[other].containerPort &&
          wormholes[index].layer4 == wormholes[other].layer4)
      {
        return false;
      }
    }
  }
  return true;
}

// The revisioned runtime desired state wraps the embedded, unversioned
// deployment/application Wormhole wire layout. An ordinary publication always
// travels as that legacy vector; only a retirement marker uses the envelope.
//
// A retirement marker is one format with an explicit action:
// - drain: a stateless member with a live successor leaves every new-flow
//   ring for its endpoints (TCP and UDP); its targets stay until its stop.
// - restore: the successor was lost before the stop; the member returns to
//   the rings and serves again.
// Envelope body: action(1) wormholes retiredPairAdmissionPortCount(1, zero)
// sourceUUID(16) successorDeploymentID(8) waiterDeploymentID(8).
enum class SwitchboardWormholeRetirement : uint8_t
{
  none = 0,
  drain = 1,
  restore = 2,
};

struct SwitchboardWormholeDesiredState {
  static constexpr uint32_t maximumWormholes = 1024;
  SwitchboardWormholeRetirement retirement = SwitchboardWormholeRetirement::none;
  Vector<Wormhole> wormholes = {};
  // Keep a marker bound to the launch UUID even if its fragment is reused.
  uint128_t replacementSourceUUID = 0;
  uint64_t replacementSuccessorDeploymentID = 0;
  uint64_t replacementWaiterDeploymentID = 0;

  bool retiring(void) const { return retirement != SwitchboardWormholeRetirement::none; }
};

template <typename S>
static void serialize(S&& serializer, SwitchboardWormholeDesiredState& state)
{
  uint8_t action = uint8_t(state.retirement);
  serializer.value1b(action);
  state.retirement = SwitchboardWormholeRetirement(action);
  serializer.container(state.wormholes, SwitchboardWormholeDesiredState::maximumWormholes,
      [](auto& nested, Wormhole& wormhole) { nested.object(wormhole); });
  // Retired cross-cluster COUSIN pair-admission TCP ports. Writers emit the
  // canonical empty container (one zero count byte); readers accept only it.
  uint8_t retiredPairAdmissionPortCount = 0;
  serializer.value1b(retiredPairAdmissionPortCount);
  if constexpr (requires { serializer.adapter().isCompletedSuccessfully(); })
    if (retiredPairAdmissionPortCount != 0)
    {
      serializer.adapter().error(bitsery::ReaderError::InvalidData);
      return;
    }
  serializer.value16b(state.replacementSourceUUID);
  serializer.value8b(state.replacementSuccessorDeploymentID);
  serializer.value8b(state.replacementWaiterDeploymentID);
}

static inline bool prodigyWormholeDesiredStateValid(const SwitchboardWormholeDesiredState& state)
{
  const bool retiring = state.retiring();
  if (retiring && state.retirement != SwitchboardWormholeRetirement::drain &&
      state.retirement != SwitchboardWormholeRetirement::restore) return false;
  if ((retiring && (state.replacementSourceUUID == 0 || state.replacementSuccessorDeploymentID == 0 ||
                    state.replacementWaiterDeploymentID == 0 || state.wormholes.empty())) ||
      (!retiring && (state.replacementSourceUUID || state.replacementSuccessorDeploymentID ||
                     state.replacementWaiterDeploymentID)) ||
      state.wormholes.size() > SwitchboardWormholeDesiredState::maximumWormholes ||
      !wormholeTargetBindingsUnique(state.wormholes)) return false;
  return true;
}

// A legacy vector begins with its element count. Zero followed by trailing
// bytes cannot be a valid legacy vector, so old readers reject this envelope
// without attempting a large allocation. Malformed envelopes never downgrade.
constexpr inline uint8_t prodigyWormholeDesiredMagic[] = {0, 'P', 'R', 'D', 'W', 'H', 1, 0};

static inline bool prodigyEncodeWormholeDesiredState(const SwitchboardWormholeDesiredState& state, String& encoded)
{
  encoded.clear();
  if (!prodigyWormholeDesiredStateValid(state)) return false;
  auto copy = state;
  String body = {};
  const bool legacy = !state.retiring();
  if (legacy)
  {
    if (!BitseryEngine::serialize(body, copy.wormholes)) return false;
  }
  else
  {
    if (!BitseryEngine::serialize(body, copy) ||
        !encoded.reserve(sizeof(prodigyWormholeDesiredMagic) + body.size())) return false;
    encoded.append(prodigyWormholeDesiredMagic, sizeof(prodigyWormholeDesiredMagic));
  }
  if (legacy) encoded = std::move(body);
  else encoded.append(body);
  if (encoded.empty() || encoded.size() > SwitchboardWormholeOperation::maximumDesiredBytes)
  { encoded.clear(); return false; }
  return true;
}

static inline bool prodigyDecodeWormholeDesiredState(const String& encoded, SwitchboardWormholeDesiredState& state)
{
  state = {};
  if (encoded.empty() || encoded.size() > SwitchboardWormholeOperation::maximumDesiredBytes) return false;
  SwitchboardWormholeDesiredState decoded = {};
  if (encoded.size() > 1 && encoded[0] == 0)
  {
    if (encoded.size() <= sizeof(prodigyWormholeDesiredMagic) ||
        std::memcmp(encoded.data(), prodigyWormholeDesiredMagic, sizeof(prodigyWormholeDesiredMagic)) != 0) return false;
    String body = {};
    const uint64_t bytes = encoded.size() - sizeof(prodigyWormholeDesiredMagic);
    if (!body.reserve(bytes)) return false;
    body.append(encoded.data() + sizeof(prodigyWormholeDesiredMagic), bytes);
    // The envelope carries only a retirement marker.
    if (!BitseryEngine::deserializeSafe(body, decoded) || !decoded.retiring()) return false;
  }
  else if (!BitseryEngine::deserializeSafe(encoded, decoded.wormholes)) return false;
  if (!prodigyWormholeDesiredStateValid(decoded)) return false;
  state = std::move(decoded);
  return true;
}

static inline bool wormholeDNSRecordType(const Wormhole& wormhole, String& type, String *failure = nullptr)
{
  type = wormhole.dns.type;
  if (type.size() == 0)
  {
    if (wormhole.externalAddress.is6)
    {
      type.assign("AAAA"_ctv);
    }
    else
    {
      type.assign("A"_ctv);
    }
  }
  if (normalizeDNSRecordType(type) == false)
  {
    if (failure)
    {
      failure->assign("wormhole DNS record type must be A, AAAA, CNAME, or TXT"_ctv);
    }
    return false;
  }
  if ((type.equal("A"_ctv) && wormhole.externalAddress.is6) || (type.equal("AAAA"_ctv) && wormhole.externalAddress.is6 == false) || type.equal("CNAME"_ctv) || type.equal("TXT"_ctv))
  {
    if (failure)
    {
      failure->assign("wormhole DNS record type must match the claimed address family"_ctv);
    }
    return false;
  }
  return true;
}

static inline bool wormholeUsesQuicCidEncryption(const Wormhole& wormhole)
{
  return wormhole.isQuic && wormhole.layer4 == IPPROTO_UDP;
}

static inline bool wormholeSupportsTlsResumption(const Wormhole& wormhole)
{
  return wormhole.layer4 == IPPROTO_TCP ||
         (wormhole.layer4 == IPPROTO_UDP && wormhole.isQuic);
}

static inline uint8_t wormholeQuicCidInactiveKeyIndex(const Wormhole::QuicCidKeyState& state)
{
  return (state.activeKeyIndex == 0) ? 1 : 0;
}

static inline void wormholeQuicCidExtractKeyBytes(uint128_t keyMaterial, uint8_t key[16])
{
  if (key == nullptr)
  {
    return;
  }

  memcpy(key, &keyMaterial, 16);
}

static inline void wormholeQuicCidStoreKeyBytes(uint128_t& keyMaterial, const uint8_t key[16])
{
  if (key == nullptr)
  {
    keyMaterial = 0;
    return;
  }

  memcpy(&keyMaterial, key, 16);
}

static inline uint8_t wormholeQuicCidKeyMaterialPhase(uint128_t keyMaterial)
{
  uint8_t key[16] = {};
  wormholeQuicCidExtractKeyBytes(keyMaterial, key);
  return prodigyBiphasalKeyPhase(key);
}

static inline bool wormholeQuicCidForceKeyMaterialPhase(uint128_t& keyMaterial, uint8_t phase)
{
  uint8_t key[16] = {};
  wormholeQuicCidExtractKeyBytes(keyMaterial, key);
  uint8_t before = prodigyBiphasalKeyPhase(key);
  prodigyForceBiphasalKeyPhase(key, phase);
  wormholeQuicCidStoreKeyBytes(keyMaterial, key);
  return before != (phase & 0x01u);
}

static inline bool distributableExternalSubnetMatchesFamily(const DistributableExternalSubnet& subnet, ExternalAddressFamily family)
{
  return subnet.subnet.network.is6 == (family == ExternalAddressFamily::ipv6);
}

static inline bool distributableExternalSubnetContainsAddress(const DistributableExternalSubnet& subnet, const IPAddress& address)
{
  return subnet.subnet.network.is6 == address.is6 && subnet.subnet.containsAddress(address);
}

static inline const IPPrefix& distributableExternalSubnetSwitchboardSubnet(const DistributableExternalSubnet& subnet)
{
  return subnet.deliverySubnet.network.isNull() ? subnet.subnet : subnet.deliverySubnet;
}

static inline const IPAddress& wormholeSwitchboardAddress(const Wormhole& wormhole)
{
  return wormhole.deliveryAddress.isNull() ? wormhole.externalAddress : wormhole.deliveryAddress;
}

static inline bool distributableExternalSubnetIsHostPrefix(const DistributableExternalSubnet& subnet)
{
  return subnet.subnet.cidr == (subnet.subnet.network.is6 ? 128 : 32);
}

static inline bool ipPrefixesOverlap(const IPPrefix& lhs, const IPPrefix& rhs)
{
  if (lhs.network.is6 != rhs.network.is6)
  {
    return false;
  }

  uint8_t maxCidr = lhs.network.is6 ? 128 : 32;
  if (lhs.cidr > maxCidr || rhs.cidr > maxCidr)
  {
    return false;
  }

  IPPrefix a = lhs.canonicalized();
  IPPrefix b = rhs.canonicalized();
  return a.containsAddress(b.network) || b.containsAddress(a.network);
}

static inline uint8_t distributableExternalSubnetRequiredHostBits(ExternalAddressFamily family)
{
  if (family == ExternalAddressFamily::ipv6)
  {
    return 40;
  }

  return 16;
}

static inline bool routableExternalSubnetHasSupportedBreadth(const DistributableExternalSubnet& subnet)
{
  return subnet.subnet.cidr <= (subnet.subnet.network.is6 ? 128 : 32);
}

static inline bool distributableExternalSubnetCanAllocateAddresses(const DistributableExternalSubnet& subnet)
{
  return subnet.subnet.hostBits() >= distributableExternalSubnetRequiredHostBits(
                                         subnet.subnet.network.is6 ? ExternalAddressFamily::ipv6 : ExternalAddressFamily::ipv4);
}

static inline bool distributableExternalSubnetAllowsWormholes(const DistributableExternalSubnet& subnet)
{
  return subnet.usage == ExternalSubnetUsage::wormholes || subnet.usage == ExternalSubnetUsage::both;
}

static inline bool distributableExternalSubnetAllowsWhiteholes(const DistributableExternalSubnet& subnet)
{
  return subnet.usage == ExternalSubnetUsage::whiteholes || subnet.usage == ExternalSubnetUsage::both;
}

static inline bool interClusterRoutableSubnetValid(const DistributableExternalSubnet& subnet)
{
  return subnet.kind == RoutablePrefixKind::BGP && subnet.routing == ExternalSubnetRouting::switchboardBGP &&
      subnet.ingressScope == RoutableIngressScope::switchboardFleet && subnet.machineUUID == 0 &&
      subnet.subnet.network.is6 && (subnet.subnet.network.v6[0] & 0xe0u) == 0x20u &&
      subnet.subnet.cidr == 48 && subnet.subnet.equals(subnet.subnet.canonicalized());
}

static inline bool externalSubnetUsageIsValid(ExternalSubnetUsage usage)
{
  return usage == ExternalSubnetUsage::wormholes || usage == ExternalSubnetUsage::whiteholes || usage == ExternalSubnetUsage::both ||
      usage == ExternalSubnetUsage::interCluster;
}

static inline bool routableIngressScopeIsValid(RoutableIngressScope scope)
{
  return scope == RoutableIngressScope::switchboardFleet || scope == RoutableIngressScope::singleMachine;
}

static inline bool routablePrefixKindIsValid(RoutablePrefixKind kind)
{
  return kind == RoutablePrefixKind::BGP || kind == RoutablePrefixKind::elastic;
}

static inline bool elasticPrefixIntentIsValid(ElasticPrefixIntent intent)
{
  return intent == ElasticPrefixIntent::any || intent == ElasticPrefixIntent::create || intent == ElasticPrefixIntent::anyOrCreate;
}

class TlsIdentity {
public:

  String name;
  uint64_t generation = 0;
  int64_t notBeforeMs = 0;
  int64_t notAfterMs = 0;
  String certPem;
  String keyPem;
  String chainPem;
  Vector<String> dnsSans;
  Vector<IPAddress> ipSans;
  Vector<String> tags;
};

template <typename S>
static void serialize(S&& serializer, TlsIdentity& identity)
{
  serializer.text1b(identity.name, UINT32_MAX);
  serializer.value8b(identity.generation);
  serializer.value8b(identity.notBeforeMs);
  serializer.value8b(identity.notAfterMs);
  serializer.text1b(identity.certPem, UINT32_MAX);
  serializer.text1b(identity.keyPem, UINT32_MAX);
  serializer.text1b(identity.chainPem, UINT32_MAX);

  serializer.container(identity.dnsSans, UINT32_MAX, [](S& serializer, String& san) {
    serializer.text1b(san, UINT32_MAX);
  });
  serializer.object(identity.ipSans);
  serializer.container(identity.tags, UINT32_MAX, [](S& serializer, String& tag) {
    serializer.text1b(tag, UINT32_MAX);
  });
}

static inline bool prodigyStringVectorsEqual(const Vector<String>& lhs, const Vector<String>& rhs)
{
  if (lhs.size() != rhs.size())
  {
    return false;
  }
  for (uint32_t index = 0; index < lhs.size(); ++index)
  {
    if (lhs[index].equals(rhs[index]) == false)
    {
      return false;
    }
  }
  return true;
}

static inline bool prodigyIPVectorsEqual(const Vector<IPAddress>& lhs, const Vector<IPAddress>& rhs)
{
  if (lhs.size() != rhs.size())
  {
    return false;
  }
  for (uint32_t index = 0; index < lhs.size(); ++index)
  {
    if (lhs[index].equals(rhs[index]) == false)
    {
      return false;
    }
  }
  return true;
}

static inline bool prodigyTlsIdentitiesEqual(const TlsIdentity& lhs, const TlsIdentity& rhs)
{
  return lhs.name.equals(rhs.name) &&
         lhs.generation == rhs.generation &&
         lhs.notBeforeMs == rhs.notBeforeMs &&
         lhs.notAfterMs == rhs.notAfterMs &&
         lhs.certPem.equals(rhs.certPem) &&
         lhs.keyPem.equals(rhs.keyPem) &&
         lhs.chainPem.equals(rhs.chainPem) &&
         prodigyStringVectorsEqual(lhs.dnsSans, rhs.dnsSans) &&
         prodigyIPVectorsEqual(lhs.ipSans, rhs.ipSans) &&
         prodigyStringVectorsEqual(lhs.tags, rhs.tags);
}

class CredentialBundle {
public:

  Vector<TlsIdentity> tlsIdentities;
  Vector<ApiCredential> apiCredentials;
  Vector<TlsResumptionSnapshot> tlsResumptionSnapshots;
  uint64_t bundleGeneration = 0;
};

template <typename S>
static void serialize(S&& serializer, CredentialBundle& bundle)
{
  serializer.object(bundle.tlsIdentities);
  serializer.object(bundle.apiCredentials);
  serializer.object(bundle.tlsResumptionSnapshots);
  serializer.value8b(bundle.bundleGeneration);
}

class CredentialDelta {
public:

  uint64_t bundleGeneration = 0;
  Vector<TlsIdentity> updatedTls;
  Vector<String> removedTlsNames;
  Vector<ApiCredential> updatedApi;
  Vector<String> removedApiNames;
  Vector<TlsResumptionSnapshot> updatedResumptionSnapshots;
  Vector<String> removedResumptionWormholeNames;
  String reason;
};

template <typename S>
static void serialize(S&& serializer, CredentialDelta& delta)
{
  serializer.value8b(delta.bundleGeneration);
  serializer.object(delta.updatedTls);
  serializer.container(delta.removedTlsNames, UINT32_MAX, [](S& serializer, String& name) {
    serializer.text1b(name, UINT32_MAX);
  });
  serializer.object(delta.updatedApi);
  serializer.container(delta.removedApiNames, UINT32_MAX, [](S& serializer, String& name) {
    serializer.text1b(name, UINT32_MAX);
  });
  serializer.object(delta.updatedResumptionSnapshots);
  serializer.container(delta.removedResumptionWormholeNames, UINT32_MAX, [](S& serializer, String& name) {
    serializer.text1b(name, UINT32_MAX);
  });
  serializer.text1b(delta.reason, UINT32_MAX);
}

class TlsResumptionApplyAck {
public:

  Vector<TlsResumptionApplyResult> results;
};

template <typename S>
static void serialize(S&& serializer, TlsResumptionApplyAck& ack)
{
  serializer.object(ack.results);
}

class TlsIdentityApplyResult {
public:

  String identityName;
  uint64_t generation = 0;
  bool success = false;
  String failureReason;
};

template <typename S>
static void serialize(S&& serializer, TlsIdentityApplyResult& result)
{
  serializer.text1b(result.identityName, UINT32_MAX);
  serializer.value8b(result.generation);
  serializer.value1b(result.success);
  serializer.text1b(result.failureReason, UINT32_MAX);
}

class CredentialApplyAck {
public:

  Vector<TlsIdentityApplyResult> tlsResults;
  Vector<TlsResumptionApplyResult> resumptionResults;
};

template <typename S>
static void serialize(S&& serializer, CredentialApplyAck& ack)
{
  serializer.object(ack.tlsResults);
  serializer.object(ack.resumptionResults);
}

static void applyCredentialDelta(CredentialBundle& bundle, const CredentialDelta& delta)
{
  auto eraseTlsByName = [&](const String& name) {
    for (auto it = bundle.tlsIdentities.begin(); it != bundle.tlsIdentities.end();)
    {
      if (it->name.equal(name))
      {
        it = bundle.tlsIdentities.erase(it);
      }
      else
      {
        ++it;
      }
    }
  };

  auto eraseApiByName = [&](const String& name) {
    for (auto it = bundle.apiCredentials.begin(); it != bundle.apiCredentials.end();)
    {
      if (it->name.equal(name))
      {
        it = bundle.apiCredentials.erase(it);
      }
      else
      {
        ++it;
      }
    }
  };

  auto eraseResumptionByWormholeName = [&](const String& wormholeName) {
    for (auto it = bundle.tlsResumptionSnapshots.begin(); it != bundle.tlsResumptionSnapshots.end();)
    {
      if (it->wormholeName.equal(wormholeName))
      {
        it = bundle.tlsResumptionSnapshots.erase(it);
      }
      else
      {
        ++it;
      }
    }
  };

  for (const String& name : delta.removedTlsNames)
  {
    eraseTlsByName(name);
  }

  for (const String& name : delta.removedApiNames)
  {
    eraseApiByName(name);
  }

  for (const String& wormholeName : delta.removedResumptionWormholeNames)
  {
    eraseResumptionByWormholeName(wormholeName);
  }

  for (const TlsIdentity& identity : delta.updatedTls)
  {
    eraseTlsByName(identity.name);
    bundle.tlsIdentities.push_back(identity);
  }

  for (const ApiCredential& credential : delta.updatedApi)
  {
    eraseApiByName(credential.name);
    bundle.apiCredentials.push_back(credential);
  }

  for (const TlsResumptionSnapshot& snapshot : delta.updatedResumptionSnapshots)
  {
    eraseResumptionByWormholeName(snapshot.wormholeName);
    bundle.tlsResumptionSnapshots.push_back(snapshot);
  }

  bundle.bundleGeneration = delta.bundleGeneration;
}

static inline bool applyCredentialBundleResumptionLocally(
    ProdigyResumptionRegistry& registry,
    const CredentialBundle& bundle,
    TlsResumptionApplyAck& ack)
{
  ack = {};
  bool sawResumption = false;

  for (const TlsResumptionSnapshot& snapshot : bundle.tlsResumptionSnapshots)
  {
    TlsResumptionApplyResult applyResult = {};
    (void)registry.applySnapshot(snapshot, &applyResult);
    ack.results.push_back(applyResult);
    sawResumption = true;
  }

  return sawResumption;
}

static inline bool applyCredentialDeltaResumptionLocally(
    ProdigyResumptionRegistry& registry,
    CredentialBundle& bundle,
    const CredentialDelta& delta,
    TlsResumptionApplyAck& ack)
{
  ack = {};
  bool sawResumption = delta.updatedResumptionSnapshots.empty() == false ||
                       delta.removedResumptionWormholeNames.empty() == false;

  if (sawResumption)
  {
    if (registry.applyDelta(
            delta.updatedResumptionSnapshots,
            delta.removedResumptionWormholeNames,
            delta.bundleGeneration,
            &ack.results) == false)
    {
      return true;
    }
  }

  applyCredentialDelta(bundle, delta);
  return sawResumption;
}

class ApplicationIDReserveRequest {
public:

  String applicationName;
  uint16_t requestedApplicationID = 0; // 0 => auto-assign next available
  bool createIfMissing = true;
};

template <typename S>
static void serialize(S&& serializer, ApplicationIDReserveRequest& request)
{
  serializer.text1b(request.applicationName, UINT32_MAX);
  serializer.value2b(request.requestedApplicationID);
  serializer.value1b(request.createIfMissing);
}

class ApplicationIDReserveResponse : public MothershipResponse {
public:

  String applicationName;
  uint16_t applicationID = 0;
  bool created = false;
};

template <typename S>
static void serialize(S&& serializer, ApplicationIDReserveResponse& response)
{
  serializer.value1b(response.success);
  serializer.text1b(response.failure, UINT32_MAX);
  serializer.text1b(response.applicationName, UINT32_MAX);
  serializer.value2b(response.applicationID);
  serializer.value1b(response.created);
}

// Mothership asks the master Brain for the version ID of one release: the
// artifact it will submit and its plan, serialized with config.versionID zero.
// The master answers only once the reservation is durable on every Brain.
class DeploymentVersionReserveRequest {
public:

  uint16_t applicationID = 0;
  String artifactSHA256;
  String planSHA256;
};

template <typename S>
static void serialize(S&& serializer, DeploymentVersionReserveRequest& request)
{
  serializer.value2b(request.applicationID);
  serializer.text1b(request.artifactSHA256, 64);
  serializer.text1b(request.planSHA256, 64);
}

// Brain's refusal of a deployment ID it already holds. After an exact
// resubmission of the latest release (a reservation with created == false),
// this refusal means that very release is already admitted.
constexpr static const char *prodigyDeploymentIDAlreadyExistsFailure = "invalid plan: deploymentID already exists";

class DeploymentVersionReserveResponse : public MothershipResponse {
public:

  uint16_t applicationID = 0;
  uint64_t versionID = 0;
  // False when the request repeated the application's latest release and
  // received that release's existing version ID.
  bool created = false;
};

template <typename S>
static void serialize(S&& serializer, DeploymentVersionReserveResponse& response)
{
  serializer.value1b(response.success);
  serializer.text1b(response.failure, 4096);
  serializer.value2b(response.applicationID);
  serializer.value8b(response.versionID);
  serializer.value1b(response.created);
}

class ApplicationServiceIdentity {
public:

  enum class Kind : uint8_t {
    unspecified = 0,
    stateless = 1,
    stateful = 2
  };

  uint16_t applicationID = 0;
  String serviceName;
  uint8_t serviceSlot = 0; // 1..255
  Kind kind = Kind::unspecified;
};

template <typename S>
static void serialize(S&& serializer, ApplicationServiceIdentity& identity)
{
  serializer.value2b(identity.applicationID);
  serializer.text1b(identity.serviceName, UINT32_MAX);
  serializer.value1b(identity.serviceSlot);
  serializer.value1b(identity.kind);
}

class ApplicationServiceReserveRequest {
public:

  String applicationName;
  uint16_t applicationID = 0;
  String serviceName;
  uint8_t requestedServiceSlot = 0; // 0 => auto-assign next available
  ApplicationServiceIdentity::Kind kind = ApplicationServiceIdentity::Kind::unspecified;
  bool createIfMissing = true;
};

template <typename S>
static void serialize(S&& serializer, ApplicationServiceReserveRequest& request)
{
  serializer.text1b(request.applicationName, UINT32_MAX);
  serializer.value2b(request.applicationID);
  serializer.text1b(request.serviceName, UINT32_MAX);
  serializer.value1b(request.requestedServiceSlot);
  serializer.value1b(request.kind);
  serializer.value1b(request.createIfMissing);
}

class ApplicationServiceReserveResponse : public MothershipResponse {
public:

  String applicationName;
  uint16_t applicationID = 0;
  String serviceName;
  uint64_t service = 0;
  uint8_t serviceSlot = 0;
  ApplicationServiceIdentity::Kind kind = ApplicationServiceIdentity::Kind::unspecified;
  bool created = false;
};

template <typename S>
static void serialize(S&& serializer, ApplicationServiceReserveResponse& response)
{
  serializer.value1b(response.success);
  serializer.text1b(response.failure, UINT32_MAX);
  serializer.text1b(response.applicationName, UINT32_MAX);
  serializer.value2b(response.applicationID);
  serializer.text1b(response.serviceName, UINT32_MAX);
  serializer.value8b(response.service);
  serializer.value1b(response.serviceSlot);
  serializer.value1b(response.kind);
  serializer.value1b(response.created);
}

class ApplicationTlsVaultFactory {
public:

  uint16_t applicationID = 0;
  uint64_t factoryGeneration = 0;
  uint8_t keySourceMode = 0; // 0=generate, 1=import
  uint8_t scheme = 0; // CryptoScheme
  String rootCertPem;
  String rootKeyPem;
  String intermediateCertPem;
  String intermediateKeyPem;
  uint32_t defaultLeafValidityDays = 15;
  int64_t createdAtMs = 0;
  int64_t updatedAtMs = 0;
};

enum class ProdigyCertificateLifecycleMode : uint8_t {
  managed = 0,
  externalManual = 1,
};

class PublicTlsCertificateSpec {
public:

  uint16_t applicationID = 0;
  uint64_t deploymentID = 0;
  String wormholeName;
  String identityName;
  Vector<String> domains;
  String issuer;
  String keyType;
  bool staging = false;
  String dnsProvider;
  String dnsCredentialName;
  String dnsZone;
  uint32_t dnsTTL = 0;
  uint16_t renewAfterLifetimePermille = prodigyDefaultCertificateRenewAfterLifetimePermille;
};

template <typename S>
static void serialize(S&& serializer, PublicTlsCertificateSpec& spec)
{
  serializer.value2b(spec.applicationID);
  serializer.value8b(spec.deploymentID);
  serializer.text1b(spec.wormholeName, UINT32_MAX);
  serializer.text1b(spec.identityName, UINT32_MAX);
  serializer.container(spec.domains, UINT32_MAX, [](S& serializer, String& domain) {
    serializer.text1b(domain, UINT32_MAX);
  });
  serializer.text1b(spec.issuer, UINT32_MAX);
  serializer.text1b(spec.keyType, UINT32_MAX);
  serializer.value1b(spec.staging);
  serializer.text1b(spec.dnsProvider, UINT32_MAX);
  serializer.text1b(spec.dnsCredentialName, UINT32_MAX);
  serializer.text1b(spec.dnsZone, UINT32_MAX);
  serializer.value4b(spec.dnsTTL);
  serializer.value2b(spec.renewAfterLifetimePermille);
}

static inline bool prodigyPublicTlsCertificateSpecsEqual(const PublicTlsCertificateSpec& lhs, const PublicTlsCertificateSpec& rhs)
{
  return lhs.applicationID == rhs.applicationID &&
         lhs.deploymentID == rhs.deploymentID &&
         lhs.wormholeName.equals(rhs.wormholeName) &&
         lhs.identityName.equals(rhs.identityName) &&
         prodigyStringVectorsEqual(lhs.domains, rhs.domains) &&
         lhs.issuer.equals(rhs.issuer) &&
         lhs.keyType.equals(rhs.keyType) &&
         lhs.staging == rhs.staging &&
         lhs.dnsProvider.equals(rhs.dnsProvider) &&
         lhs.dnsCredentialName.equals(rhs.dnsCredentialName) &&
         lhs.dnsZone.equals(rhs.dnsZone) &&
         lhs.dnsTTL == rhs.dnsTTL &&
         lhs.renewAfterLifetimePermille == rhs.renewAfterLifetimePermille;
}

class AcmeDNS01ChallengeState {
public:

  String provider;
  String credentialName;
  String zone;
  String name;
  String validation;
  uint32_t ttl = 0;
};

template <typename S>
static void serialize(S&& serializer, AcmeDNS01ChallengeState& state)
{
  serializer.text1b(state.provider, UINT32_MAX);
  serializer.text1b(state.credentialName, UINT32_MAX);
  serializer.text1b(state.zone, UINT32_MAX);
  serializer.text1b(state.name, UINT32_MAX);
  serializer.text1b(state.validation, UINT32_MAX);
  serializer.value4b(state.ttl);
}

static inline bool prodigyACMEDNS01ChallengeStatesEqual(const AcmeDNS01ChallengeState& lhs, const AcmeDNS01ChallengeState& rhs)
{
  return lhs.provider.equals(rhs.provider) &&
         lhs.credentialName.equals(rhs.credentialName) &&
         lhs.zone.equals(rhs.zone) &&
         lhs.name.equals(rhs.name) &&
         lhs.validation.equals(rhs.validation) &&
         lhs.ttl == rhs.ttl;
}

static inline bool prodigyACMEDNS01ChallengeStateVectorsEqual(const Vector<AcmeDNS01ChallengeState>& lhs, const Vector<AcmeDNS01ChallengeState>& rhs)
{
  if (lhs.size() != rhs.size())
  {
    return false;
  }
  for (uint32_t index = 0; index < lhs.size(); ++index)
  {
    if (prodigyACMEDNS01ChallengeStatesEqual(lhs[index], rhs[index]) == false)
    {
      return false;
    }
  }
  return true;
}

class PublicTlsCertificateState {
public:

  PublicTlsCertificateSpec spec;
  TlsIdentity identity;
  String certbotCertName;
  String lineagePath;
  uint64_t generation = 0;
  int64_t nextRenewAtMs = 0;
  int64_t lastAttemptMs = 0;
  int64_t lastSuccessMs = 0;
  uint32_t failureCount = 0;
  String lastFailure;
  Vector<AcmeDNS01ChallengeState> pendingDNS01Challenges;
  bool releasePending = false;
};

template <typename S>
static void serialize(S&& serializer, PublicTlsCertificateState& state)
{
  serializer.object(state.spec);
  serializer.object(state.identity);
  serializer.text1b(state.certbotCertName, UINT32_MAX);
  serializer.text1b(state.lineagePath, UINT32_MAX);
  serializer.value8b(state.generation);
  serializer.value8b(state.nextRenewAtMs);
  serializer.value8b(state.lastAttemptMs);
  serializer.value8b(state.lastSuccessMs);
  serializer.value4b(state.failureCount);
  serializer.text1b(state.lastFailure, UINT32_MAX);
  serializer.object(state.pendingDNS01Challenges);
  serializer.value1b(state.releasePending);
}

static inline bool prodigyPublicTlsCertificateStatesEqual(const PublicTlsCertificateState& lhs, const PublicTlsCertificateState& rhs)
{
  return prodigyPublicTlsCertificateSpecsEqual(lhs.spec, rhs.spec) &&
         prodigyTlsIdentitiesEqual(lhs.identity, rhs.identity) &&
         lhs.certbotCertName.equals(rhs.certbotCertName) &&
         lhs.lineagePath.equals(rhs.lineagePath) &&
         lhs.generation == rhs.generation &&
         lhs.nextRenewAtMs == rhs.nextRenewAtMs &&
         lhs.lastAttemptMs == rhs.lastAttemptMs &&
         lhs.lastSuccessMs == rhs.lastSuccessMs &&
         lhs.failureCount == rhs.failureCount &&
         lhs.lastFailure.equals(rhs.lastFailure) &&
         prodigyACMEDNS01ChallengeStateVectorsEqual(lhs.pendingDNS01Challenges, rhs.pendingDNS01Challenges) &&
         lhs.releasePending == rhs.releasePending;
}

static inline bool prodigyCanonicalACMEDNSIdentifier(const String& identifier, String& canonical, String *failure = nullptr)
{
  canonical.clear();
  if (failure)
  {
    failure->clear();
  }

  bool wildcard = identifier.size() > 2 && identifier[0] == '*' && identifier[1] == '.';
  uint64_t start = wildcard ? 2 : 0;
  uint64_t end = identifier.size();
  while (end > start && identifier[end - 1] == '.')
  {
    end -= 1;
  }
  if (end <= start)
  {
    if (failure)
    {
      failure->assign("ACME DNS-01 identifier is empty"_ctv);
    }
    return false;
  }

  String dnsIdentifier = {};
  for (uint64_t index = start; index < end; index += 1)
  {
    unsigned char c = static_cast<unsigned char>(identifier[index]);
    if (c > 127)
    {
      if (failure)
      {
        failure->assign("ACME DNS-01 identifier is not a valid DNS name"_ctv);
      }
      return false;
    }
    dnsIdentifier.append(char(std::tolower(c)));
  }
  IPAddress parsedAddress = {};
  if (ClusterMachine::parseIPAddressLiteral(dnsIdentifier, parsedAddress))
  {
    if (failure)
    {
      failure->assign("ACME DNS-01 identifier must be a DNS name"_ctv);
    }
    return false;
  }
  if (dnsIdentifier.size() > 253)
  {
    if (failure)
    {
      failure->assign("ACME DNS-01 identifier is not a valid DNS name"_ctv);
    }
    return false;
  }

  uint64_t labelStart = 0;
  while (labelStart < dnsIdentifier.size())
  {
    uint64_t labelEnd = labelStart;
    while (labelEnd < dnsIdentifier.size() && dnsIdentifier[labelEnd] != '.')
    {
      labelEnd += 1;
    }
    uint64_t labelSize = labelEnd - labelStart;
    if (labelSize == 0 || labelSize > 63 || dnsIdentifier[labelStart] == '-' || dnsIdentifier[labelEnd - 1] == '-')
    {
      if (failure)
      {
        failure->assign("ACME DNS-01 identifier is not a valid DNS name"_ctv);
      }
      return false;
    }
    for (uint64_t index = labelStart; index < labelEnd; index += 1)
    {
      char c = dnsIdentifier[index];
      if (std::isalnum(static_cast<unsigned char>(c)) == false && c != '-')
      {
        if (failure)
        {
          failure->assign("ACME DNS-01 identifier is not a valid DNS name"_ctv);
        }
        return false;
      }
    }
    labelStart = labelEnd + 1;
  }

  if (wildcard)
  {
    canonical.assign("*."_ctv);
  }
  canonical.append(dnsIdentifier);
  return true;
}

static inline bool prodigyACMEDNS01RecordName(const String& identifier, String& recordName, String *failure = nullptr)
{
  recordName.clear();
  String canonical = {};
  if (prodigyCanonicalACMEDNSIdentifier(identifier, canonical, failure) == false)
  {
    return false;
  }

  recordName.assign("_acme-challenge."_ctv);
  uint64_t nameStart = canonical.size() > 2 && canonical[0] == '*' && canonical[1] == '.' ? 2 : 0;
  recordName.append(canonical.data() + nameStart, canonical.size() - nameStart);
  recordName.append("."_ctv);
  return true;
}

class AcmeDNS01ChallengeRequest {
public:

  uint128_t clusterUUID = 0;
  uint16_t applicationID = 0;
  uint64_t deploymentID = 0;
  String wormholeName;
  String certName;
  String identifier;
  String validation;
};

template <typename S>
static void serialize(S&& serializer, AcmeDNS01ChallengeRequest& request)
{
  serializer.value16b(request.clusterUUID);
  serializer.value2b(request.applicationID);
  serializer.value8b(request.deploymentID);
  serializer.text1b(request.wormholeName, UINT32_MAX);
  serializer.text1b(request.certName, UINT32_MAX);
  serializer.text1b(request.identifier, UINT32_MAX);
  serializer.text1b(request.validation, UINT32_MAX);
}

class AcmeDNS01ChallengeResponse : public MothershipResponse {
public:

  String recordName;
  String provider;
  String zone;
  uint32_t ttl = 0;
};

template <typename S>
static void serialize(S&& serializer, AcmeDNS01ChallengeResponse& response)
{
  serializer.value1b(response.success);
  serializer.text1b(response.failure, UINT32_MAX);
  serializer.text1b(response.recordName, UINT32_MAX);
  serializer.text1b(response.provider, UINT32_MAX);
  serializer.text1b(response.zone, UINT32_MAX);
  serializer.value4b(response.ttl);
}

class AcmeLineageImportRequest {
public:

  uint128_t clusterUUID = 0;
  uint16_t applicationID = 0;
  uint64_t deploymentID = 0;
  String wormholeName;
  String certName;
  String lineagePath;
  Vector<String> renewedDomains;
};

template <typename S>
static void serialize(S&& serializer, AcmeLineageImportRequest& request)
{
  serializer.value16b(request.clusterUUID);
  serializer.value2b(request.applicationID);
  serializer.value8b(request.deploymentID);
  serializer.text1b(request.wormholeName, UINT32_MAX);
  serializer.text1b(request.certName, UINT32_MAX);
  serializer.text1b(request.lineagePath, UINT32_MAX);
  serializer.container(request.renewedDomains, UINT32_MAX, [](S& serializer, String& domain) {
    serializer.text1b(domain, UINT32_MAX);
  });
}

class AcmeLineageImportResponse : public MothershipResponse {
public:

  String certName;
  uint64_t generation = 0;
  int64_t nextRenewAtMs = 0;
};

template <typename S>
static void serialize(S&& serializer, AcmeLineageImportResponse& response)
{
  serializer.value1b(response.success);
  serializer.text1b(response.failure, UINT32_MAX);
  serializer.text1b(response.certName, UINT32_MAX);
  serializer.value8b(response.generation);
  serializer.value8b(response.nextRenewAtMs);
}

class PrivateTlsVaultLifecycleState {
public:

  uint16_t applicationID = 0;
  uint64_t factoryGeneration = 0;
  ProdigyCertificateLifecycleMode mode = ProdigyCertificateLifecycleMode::managed;
  int64_t rootNotBeforeMs = 0;
  int64_t rootNotAfterMs = 0;
  int64_t intermediateNotBeforeMs = 0;
  int64_t intermediateNotAfterMs = 0;
  int64_t leafNotBeforeMs = 0;
  int64_t leafNotAfterMs = 0;
  int64_t leafNextRenewAtMs = 0;
  int64_t nextRenewAtMs = 0;
  int64_t lastAttemptMs = 0;
  int64_t lastSuccessMs = 0;
  uint32_t failureCount = 0;
  String lastFailure;
};

template <typename S>
static void serialize(S&& serializer, PrivateTlsVaultLifecycleState& state)
{
  serializer.value2b(state.applicationID);
  serializer.value8b(state.factoryGeneration);
  serializer.value1b(state.mode);
  serializer.value8b(state.rootNotBeforeMs);
  serializer.value8b(state.rootNotAfterMs);
  serializer.value8b(state.intermediateNotBeforeMs);
  serializer.value8b(state.intermediateNotAfterMs);
  serializer.value8b(state.leafNotBeforeMs);
  serializer.value8b(state.leafNotAfterMs);
  serializer.value8b(state.leafNextRenewAtMs);
  serializer.value8b(state.nextRenewAtMs);
  serializer.value8b(state.lastAttemptMs);
  serializer.value8b(state.lastSuccessMs);
  serializer.value4b(state.failureCount);
  serializer.text1b(state.lastFailure, UINT32_MAX);
}

static inline bool prodigyPrivateTlsVaultLifecycleStatesEqual(const PrivateTlsVaultLifecycleState& lhs, const PrivateTlsVaultLifecycleState& rhs)
{
  return lhs.applicationID == rhs.applicationID &&
         lhs.factoryGeneration == rhs.factoryGeneration &&
         lhs.mode == rhs.mode &&
         lhs.rootNotBeforeMs == rhs.rootNotBeforeMs &&
         lhs.rootNotAfterMs == rhs.rootNotAfterMs &&
         lhs.intermediateNotBeforeMs == rhs.intermediateNotBeforeMs &&
         lhs.intermediateNotAfterMs == rhs.intermediateNotAfterMs &&
         lhs.leafNotBeforeMs == rhs.leafNotBeforeMs &&
         lhs.leafNotAfterMs == rhs.leafNotAfterMs &&
         lhs.leafNextRenewAtMs == rhs.leafNextRenewAtMs &&
         lhs.nextRenewAtMs == rhs.nextRenewAtMs &&
         lhs.lastAttemptMs == rhs.lastAttemptMs &&
         lhs.lastSuccessMs == rhs.lastSuccessMs &&
         lhs.failureCount == rhs.failureCount &&
         lhs.lastFailure.equals(rhs.lastFailure);
}

static inline int64_t prodigyCertificateRenewAtMs(int64_t notBeforeMs, int64_t notAfterMs, uint16_t renewAfterLifetimePermille)
{
  if (notAfterMs <= notBeforeMs)
  {
    return 0;
  }
  if (renewAfterLifetimePermille == 0 || renewAfterLifetimePermille >= 1000)
  {
    renewAfterLifetimePermille = prodigyDefaultCertificateRenewAfterLifetimePermille;
  }
  return notBeforeMs + int64_t((__int128(notAfterMs - notBeforeMs) * renewAfterLifetimePermille) / 1000);
}

static inline int64_t prodigyEarliestPositiveMs(int64_t lhs, int64_t rhs)
{
  if (lhs <= 0)
  {
    return rhs;
  }
  if (rhs <= 0)
  {
    return lhs;
  }
  return lhs < rhs ? lhs : rhs;
}

template <typename S>
static void serialize(S&& serializer, ApplicationTlsVaultFactory& factory)
{
  serializer.value2b(factory.applicationID);
  serializer.value8b(factory.factoryGeneration);
  serializer.value1b(factory.keySourceMode);
  serializer.value1b(factory.scheme);
  serializer.text1b(factory.rootCertPem, UINT32_MAX);
  serializer.text1b(factory.rootKeyPem, UINT32_MAX);
  serializer.text1b(factory.intermediateCertPem, UINT32_MAX);
  serializer.text1b(factory.intermediateKeyPem, UINT32_MAX);
  serializer.value4b(factory.defaultLeafValidityDays);
  serializer.value8b(factory.createdAtMs);
  serializer.value8b(factory.updatedAtMs);
}

class TlsVaultFactoryUpsertRequest {
public:

  uint16_t applicationID = 0;
  uint8_t mode = 0; // 0=generate, 1=import
  uint8_t scheme = 0; // CryptoScheme
  String importRootCertPem;
  String importRootKeyPem;
  String importIntermediateCertPem;
  String importIntermediateKeyPem;
  uint32_t defaultLeafValidityDays = 15;
};

template <typename S>
static void serialize(S&& serializer, TlsVaultFactoryUpsertRequest& request)
{
  serializer.value2b(request.applicationID);
  serializer.value1b(request.mode);
  serializer.value1b(request.scheme);
  serializer.text1b(request.importRootCertPem, UINT32_MAX);
  serializer.text1b(request.importRootKeyPem, UINT32_MAX);
  serializer.text1b(request.importIntermediateCertPem, UINT32_MAX);
  serializer.text1b(request.importIntermediateKeyPem, UINT32_MAX);
  serializer.value4b(request.defaultLeafValidityDays);
}

class TlsVaultFactoryUpsertResponse : public MothershipResponse {
public:

  uint16_t applicationID = 0;
  uint64_t factoryGeneration = 0;
  bool created = false;
  uint8_t mode = 0;
  String generatedRootCertPem;
  String generatedRootKeyPem;
  String generatedIntermediateCertPem;
  String generatedIntermediateKeyPem;
  uint32_t effectiveLeafValidityDays = 15;
};

template <typename S>
static void serialize(S&& serializer, TlsVaultFactoryUpsertResponse& response)
{
  serializer.value1b(response.success);
  serializer.text1b(response.failure, UINT32_MAX);
  serializer.value2b(response.applicationID);
  serializer.value8b(response.factoryGeneration);
  serializer.value1b(response.created);
  serializer.value1b(response.mode);
  serializer.text1b(response.generatedRootCertPem, UINT32_MAX);
  serializer.text1b(response.generatedRootKeyPem, UINT32_MAX);
  serializer.text1b(response.generatedIntermediateCertPem, UINT32_MAX);
  serializer.text1b(response.generatedIntermediateKeyPem, UINT32_MAX);
  serializer.value4b(response.effectiveLeafValidityDays);
}

class DeploymentTlsIssuancePolicy {
public:

  uint16_t applicationID = 0;
  bool enablePerContainerLeafs = false;
  uint32_t leafValidityDays = 0; // 0 => factory default
  Vector<String> identityNames;
  Vector<String> dnsSans;
  Vector<IPAddress> ipSans;
};

template <typename S>
static void serialize(S&& serializer, DeploymentTlsIssuancePolicy& policy)
{
  serializer.value2b(policy.applicationID);
  serializer.value1b(policy.enablePerContainerLeafs);
  serializer.value4b(policy.leafValidityDays);
  serializer.container(policy.identityNames, UINT32_MAX, [](S& serializer, String& name) {
    serializer.text1b(name, UINT32_MAX);
  });
  serializer.container(policy.dnsSans, UINT32_MAX, [](S& serializer, String& san) {
    serializer.text1b(san, UINT32_MAX);
  });
  serializer.object(policy.ipSans);
}

class ApplicationApiCredentialSet {
public:

  uint16_t applicationID = 0;
  uint64_t setGeneration = 0;
  Vector<ApiCredential> credentials;
  int64_t createdAtMs = 0;
  int64_t updatedAtMs = 0;
};

template <typename S>
static void serialize(S&& serializer, ApplicationApiCredentialSet& set)
{
  serializer.value2b(set.applicationID);
  serializer.value8b(set.setGeneration);
  serializer.object(set.credentials);
  serializer.value8b(set.createdAtMs);
  serializer.value8b(set.updatedAtMs);
}

class ApiCredentialSetUpsertRequest {
public:

  uint16_t applicationID = 0;
  Vector<ApiCredential> upsertCredentials;
  Vector<String> removeCredentialNames;
  String reason;
};

template <typename S>
static void serialize(S&& serializer, ApiCredentialSetUpsertRequest& request)
{
  serializer.value2b(request.applicationID);
  serializer.object(request.upsertCredentials);
  serializer.container(request.removeCredentialNames, UINT32_MAX, [](S& serializer, String& name) {
    serializer.text1b(name, UINT32_MAX);
  });
  serializer.text1b(request.reason, UINT32_MAX);
}

class ApiCredentialSetUpsertResponse : public MothershipResponse {
public:

  uint16_t applicationID = 0;
  uint64_t setGeneration = 0;
  Vector<String> updatedNames;
  Vector<String> removedNames;
};

template <typename S>
static void serialize(S&& serializer, ApiCredentialSetUpsertResponse& response)
{
  serializer.value1b(response.success);
  serializer.text1b(response.failure, UINT32_MAX);
  serializer.value2b(response.applicationID);
  serializer.value8b(response.setGeneration);
  serializer.container(response.updatedNames, UINT32_MAX, [](S& serializer, String& name) {
    serializer.text1b(name, UINT32_MAX);
  });
  serializer.container(response.removedNames, UINT32_MAX, [](S& serializer, String& name) {
    serializer.text1b(name, UINT32_MAX);
  });
}

class DeploymentApiCredentialPolicy {
public:

  uint16_t applicationID = 0;
  Vector<String> requiredCredentialNames;
  bool refreshPushEnabled = false;
};

template <typename S>
static void serialize(S&& serializer, DeploymentApiCredentialPolicy& policy)
{
  serializer.value2b(policy.applicationID);
  serializer.container(policy.requiredCredentialNames, UINT32_MAX, [](S& serializer, String& name) {
    serializer.text1b(name, UINT32_MAX);
  });
  serializer.value1b(policy.refreshPushEnabled);
}

class ClientTlsMintRequest {
public:

  uint16_t applicationID = 0;
  uint8_t scheme = 0; // CryptoScheme
  String name;
  String subjectCommonName;
  Vector<String> dnsSans;
  Vector<IPAddress> ipSans;
  uint32_t validityDays = 0; // 0 => factory default
  Vector<String> tags;
  String reason;
};

template <typename S>
static void serialize(S&& serializer, ClientTlsMintRequest& request)
{
  serializer.value2b(request.applicationID);
  serializer.value1b(request.scheme);
  serializer.text1b(request.name, UINT32_MAX);
  serializer.text1b(request.subjectCommonName, UINT32_MAX);
  serializer.container(request.dnsSans, UINT32_MAX, [](S& serializer, String& san) {
    serializer.text1b(san, UINT32_MAX);
  });
  serializer.object(request.ipSans);
  serializer.value4b(request.validityDays);
  serializer.container(request.tags, UINT32_MAX, [](S& serializer, String& tag) {
    serializer.text1b(tag, UINT32_MAX);
  });
  serializer.text1b(request.reason, UINT32_MAX);
}

class ClientTlsMintResponse : public MothershipResponse {
public:

  uint16_t applicationID = 0;
  String name;
  uint64_t generation = 0;
  int64_t notBeforeMs = 0;
  int64_t notAfterMs = 0;
  String certPem;
  String keyPem;
  String chainPem;
  uint64_t issuerFactoryGeneration = 0;
};

template <typename S>
static void serialize(S&& serializer, ClientTlsMintResponse& response)
{
  serializer.value1b(response.success);
  serializer.text1b(response.failure, UINT32_MAX);
  serializer.value2b(response.applicationID);
  serializer.text1b(response.name, UINT32_MAX);
  serializer.value8b(response.generation);
  serializer.value8b(response.notBeforeMs);
  serializer.value8b(response.notAfterMs);
  serializer.text1b(response.certPem, UINT32_MAX);
  serializer.text1b(response.keyPem, UINT32_MAX);
  serializer.text1b(response.chainPem, UINT32_MAX);
  serializer.value8b(response.issuerFactoryGeneration);
}

class ProdigyTransportTLSAuthority {
public:

  uint64_t generation = 0;
  String clusterRootCertPem;
  String clusterRootKeyPem;

  bool configured(void) const
  {
    return clusterRootCertPem.size() > 0;
  }

  bool canMintForCluster(void) const
  {
    return clusterRootCertPem.size() > 0 && clusterRootKeyPem.size() > 0;
  }

  bool operator==(const ProdigyTransportTLSAuthority& other) const
  {
    return generation == other.generation && clusterRootCertPem.equals(other.clusterRootCertPem) && clusterRootKeyPem.equals(other.clusterRootKeyPem);
  }

  bool operator!=(const ProdigyTransportTLSAuthority& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyTransportTLSAuthority& authority)
{
  serializer.value8b(authority.generation);
  serializer.text1b(authority.clusterRootCertPem, UINT32_MAX);
  serializer.text1b(authority.clusterRootKeyPem, UINT32_MAX);
}

class ProdigyPersistentUpdateSelfFollowerBoot {
public:

  uint128_t peerKey = 0;
  int64_t bootNs = 0;

  bool operator==(const ProdigyPersistentUpdateSelfFollowerBoot& other) const
  {
    return peerKey == other.peerKey && bootNs == other.bootNs;
  }

  bool operator!=(const ProdigyPersistentUpdateSelfFollowerBoot& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyPersistentUpdateSelfFollowerBoot& state)
{
  serializer.value16b(state.peerKey);
  serializer.value8b(state.bootNs);
}

class ProdigyPersistentUpdateSelfMachineRecoveryWitness {
public:

  uint128_t machineUUID = 0;
  bool bundleRegistered = false;
  Vector<String> containerBootstraps;

  bool operator==(const ProdigyPersistentUpdateSelfMachineRecoveryWitness& other) const
  {
    return machineUUID == other.machineUUID && bundleRegistered == other.bundleRegistered &&
           containerBootstraps == other.containerBootstraps;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyPersistentUpdateSelfMachineRecoveryWitness& witness)
{
  serializer.value16b(witness.machineUUID);
  serializer.value1b(witness.bundleRegistered);
  serializer.object(witness.containerBootstraps);
}

// Version 26 of the cumulative master-authority runtime record carries this
// binding only when the admitted worker transition has one. Binary version 70
// is the first that can move live workers in place.
constexpr inline uint64_t ProdigyWorkerBundleTransitionBindingMinimumVersion = 70;
struct ProdigyWorkerBundleTransitionBinding {
  uint128_t operationID = 0;
  String sourceBundleSHA256;
  String targetBundleSHA256;
  uint128_t clusterUUID = 0;
  uint128_t masterUUID = 0;
  int64_t masterBootNs = 0;
  uint64_t authorityGeneration = 0;

  bool empty(void) const
  {
    return operationID == 0 && sourceBundleSHA256.empty() && targetBundleSHA256.empty() &&
        clusterUUID == 0 && masterUUID == 0 && masterBootNs == 0 && authorityGeneration == 0;
  }

  bool operator==(const ProdigyWorkerBundleTransitionBinding&) const = default;
};

static inline bool prodigyWorkerBundleTransitionBindingValid(const ProdigyWorkerBundleTransitionBinding& binding)
{
  return binding.operationID != 0 && binding.clusterUUID != 0 && binding.masterUUID != 0 &&
      binding.masterBootNs > 0 && binding.authorityGeneration != 0 &&
      prodigyIsSHA256HexDigest(binding.sourceBundleSHA256) && prodigyIsSHA256HexDigest(binding.targetBundleSHA256) &&
      binding.sourceBundleSHA256 != binding.targetBundleSHA256;
}

template <typename S>
static void serialize(S&& serializer, ProdigyWorkerBundleTransitionBinding& binding)
{
  serializer.value16b(binding.operationID);
  serializer.text1b(binding.sourceBundleSHA256, 64);
  serializer.text1b(binding.targetBundleSHA256, 64);
  serializer.value16b(binding.clusterUUID);
  serializer.value16b(binding.masterUUID);
  serializer.value8b(binding.masterBootNs);
  serializer.value8b(binding.authorityGeneration);
}

struct ProdigyBoundWorkerSwitchboardReset {
  static constexpr uint8_t version = 3;
  uint8_t protocolVersion = version;
  ProdigyWorkerBundleTransitionBinding binding;
  uint128_t machineUUID = 0;
  uint64_t sequence = 0;
  SwitchboardLocalWormholeSnapshot owners;
  Vector<SwitchboardLocalWormholeSnapshot::Owner> replicatedOwners;
};

// Reserved for a distinct terminal release. A carrier reset or retirement
// receipt has an ordinary sequence and conveys no install-root authority.
constexpr inline uint64_t ProdigyWorkerBundlePredecessorRelease = uint64_t{1} << 63;

template <typename S>
static void serialize(S&& serializer, ProdigyBoundWorkerSwitchboardReset& proof)
{
  serializer.value1b(proof.protocolVersion);
  serializer.object(proof.binding);
  serializer.value16b(proof.machineUUID);
  serializer.value8b(proof.sequence);
  serializer.object(proof.owners);
  serializer.container(proof.replicatedOwners, SwitchboardLocalWormholeSnapshot::maximumOwners,
      [](auto& nested, auto& owner) {
        nested.value4b(owner.containerID);
        nested.value16b(owner.containerUUID);
        nested.text1b(owner.revision, 64);
      });
}

static inline bool prodigyBoundWorkerSwitchboardResetValid(const ProdigyBoundWorkerSwitchboardReset& proof)
{
  if (proof.protocolVersion != ProdigyBoundWorkerSwitchboardReset::version ||
      !prodigyWorkerBundleTransitionBindingValid(proof.binding) || !proof.machineUUID || !proof.sequence ||
      proof.owners.protocolVersion != SwitchboardLocalWormholeSnapshot::version ||
      proof.owners.owners.size() + proof.replicatedOwners.size() > SwitchboardLocalWormholeSnapshot::maximumOwners)
    return false;

  bytell_hash_set<uint32_t> seenIDs;
  bytell_hash_set<uint128_t> seenUUIDs;
  for (const auto *owners : {&proof.owners.owners, &proof.replicatedOwners})
  {
    uint32_t priorID = 0;
    for (const auto& owner : *owners)
    {
      if (owner.containerID <= priorID || !owner.containerUUID || !seenIDs.insert(owner.containerID).second ||
          !seenUUIDs.insert(owner.containerUUID).second || !prodigyIsSHA256HexDigest(owner.revision)) return false;
      priorID = owner.containerID;
    }
  }
  return true;
}

class ProdigyPersistentUpdateSelfState;
template <typename S>
static void serialize(S&&, ProdigyPersistentUpdateSelfState&);

// Only the codec and the two Brain frame builders need a Basics String.
// Its const data() is writable, so do not expose it from a shared capture.
class ProdigyUpdateBundle {
  friend class Brain;
  template <typename S> friend void serialize(S&&, ProdigyPersistentUpdateSelfState&);
  std::shared_ptr<const String> sealed;

  const String& get() const
  {
    static const String emptyValue = {};
    return sealed ? *sealed : emptyValue;
  }

public:
  const uint8_t *data() const & { return get().data(); }
  const uint8_t *data() const && = delete;
  uint64_t size() const { return get().size(); }
  uint64_t capacity() const { return get().tentativeCapacity(); }
  bool empty() const { return !sealed; }
  bool owned() const { return !sealed || sealed->ownsMemory(); }
  bool equals(const String& other) const { return get().equals(other); }
  bool equals(const ProdigyUpdateBundle& other) const { return sealed == other.sealed || equals(other.get()); }
  void clear() { sealed.reset(); }
  void reset() { clear(); }

  // Publish only after allocating and detaching every borrowed byte.
  bool take(String&& next)
  {
    if (next.empty()) { clear(); return true; }
    if (next.size() > UINT32_MAX || !next.data()) return false;
    try
    {
      ProdigyOwningSchemaVisitor owner;
      owner.text1b(next, UINT32_MAX);
      if (!owner.ok()) return false;
      sealed = std::make_shared<const String>(std::move(next));
      return true;
    }
    catch (const std::bad_alloc&) { return false; }
  }

  bool assign(const uint8_t *bytes, uint64_t count)
  {
    if (count && (!bytes || count > UINT32_MAX)) return false;
    String view = {};
    if (count) view.setInvariant(reinterpret_cast<const char *>(bytes), count);
    return take(std::move(view));
  }
  bool assign(const String& value) { return assign(value.data(), value.size()); }
  ProdigyUpdateBundle& operator=(const String& value)
  {
    if (!assign(value)) throw std::bad_alloc();
    return *this;
  }
};

static inline bool prodigyComputeSHA256Hex(const ProdigyUpdateBundle& bundle, String& digest, String *failure = nullptr)
{
  return prodigyComputeSHA256Hex(bundle.data(), bundle.size(), digest, failure);
}

class ProdigyPersistentUpdateSelfState {
public:

  enum class Phase : uint8_t {
    idle,
    waitingForBundleEchos,
    waitingForFollowerReboots,
    waitingForRelinquishEchos
  };

  uint8_t state = 0;
  uint32_t expectedEchos = 0;
  uint32_t bundleEchos = 0;
  uint32_t relinquishEchos = 0;
  uint128_t plannedMasterPeerKey = 0;
  uint128_t pendingDesignatedMasterPeerKey = 0;
  bool useStagedBundleOnly = false;
  ProdigyUpdateBundle bundleBlob;
  Vector<uint128_t> bundleEchoPeerKeys;
  Vector<uint128_t> relinquishEchoPeerKeys;
  Vector<ProdigyPersistentUpdateSelfFollowerBoot> followerBootNsByPeerKey;
  Vector<uint128_t> followerRebootedPeerKeys;
  // Worker transitions are serial and survive a master restart.  A worker is
  // complete only after its staged digest, new registration, and state upload.
  String workerExpectedBundleSHA256;
  ProdigyWorkerBundleTransitionBinding workerBundleTransition;
  String bootstrapCheckpointSHA256;
  Vector<uint128_t> workerRetirementAuthorizedMachineUUIDs;
  String workerFailure;
  Vector<uint128_t> workerMachineUUIDs;
  Vector<uint128_t> workerStagedMachineUUIDs;
  Vector<uint128_t> workerTransitionIssuedMachineUUIDs;
  Vector<uint128_t> workerRebootedMachineUUIDs;
  Vector<uint128_t> workerStateUploadedMachineUUIDs;
  // The master Brain and its local Neuron exec in the same process. Preserve
  // the already-authoritative state-upload payload until the replacement
  // binary has proved its digest and the local Neuron has re-adopted every
  // live container. Serialized payloads keep this transaction owner
  // independent of the later ContainerPlan type declaration.
  uint128_t localMachineUUID = 0;
  bool localBundleRegistered = false;
  Vector<String> localContainerBootstraps;
  // Version-three master-authority records capture every commissioned machine under
  // one master-authority transaction. Payload bytes remain sidecar secrets.
  Vector<ProdigyPersistentUpdateSelfMachineRecoveryWitness> machineRecoveryWitnesses;

  bool active(void) const
  {
    return state != 0 || expectedEchos != 0 || bundleEchos != 0 || relinquishEchos != 0 || plannedMasterPeerKey != 0 || pendingDesignatedMasterPeerKey != 0 || useStagedBundleOnly || bundleBlob.size() > 0 || bundleEchoPeerKeys.empty() == false || relinquishEchoPeerKeys.empty() == false || followerBootNsByPeerKey.empty() == false || followerRebootedPeerKeys.empty() == false || workerExpectedBundleSHA256.size() > 0 || !workerBundleTransition.empty() || workerFailure.size() > 0 || workerMachineUUIDs.empty() == false || workerStagedMachineUUIDs.empty() == false || workerTransitionIssuedMachineUUIDs.empty() == false || workerRebootedMachineUUIDs.empty() == false || workerStateUploadedMachineUUIDs.empty() == false || localMachineUUID != 0 || localBundleRegistered || localContainerBootstraps.empty() == false || machineRecoveryWitnesses.empty() == false;
  }

  bool operator==(const ProdigyPersistentUpdateSelfState& other) const
  {
    if (bootstrapCheckpointSHA256 != other.bootstrapCheckpointSHA256 ||
        workerRetirementAuthorizedMachineUUIDs != other.workerRetirementAuthorizedMachineUUIDs)
      return false;
    return state == other.state && expectedEchos == other.expectedEchos && bundleEchos == other.bundleEchos && relinquishEchos == other.relinquishEchos && plannedMasterPeerKey == other.plannedMasterPeerKey && pendingDesignatedMasterPeerKey == other.pendingDesignatedMasterPeerKey && useStagedBundleOnly == other.useStagedBundleOnly && bundleBlob.equals(other.bundleBlob) && bundleEchoPeerKeys == other.bundleEchoPeerKeys && relinquishEchoPeerKeys == other.relinquishEchoPeerKeys && followerBootNsByPeerKey == other.followerBootNsByPeerKey && followerRebootedPeerKeys == other.followerRebootedPeerKeys && workerExpectedBundleSHA256.equals(other.workerExpectedBundleSHA256) && workerBundleTransition == other.workerBundleTransition && workerFailure.equals(other.workerFailure) && workerMachineUUIDs == other.workerMachineUUIDs && workerStagedMachineUUIDs == other.workerStagedMachineUUIDs && workerTransitionIssuedMachineUUIDs == other.workerTransitionIssuedMachineUUIDs && workerRebootedMachineUUIDs == other.workerRebootedMachineUUIDs && workerStateUploadedMachineUUIDs == other.workerStateUploadedMachineUUIDs && localMachineUUID == other.localMachineUUID && localBundleRegistered == other.localBundleRegistered && localContainerBootstraps == other.localContainerBootstraps && machineRecoveryWitnesses == other.machineRecoveryWitnesses;
  }

  bool operator!=(const ProdigyPersistentUpdateSelfState& other) const
  {
    return (*this == other) == false;
  }
};

static inline bool prodigyPersistentWorkerBundleTransitionValid(
    const ProdigyPersistentUpdateSelfState& state, uint64_t generation)
{
  const auto& binding = state.workerBundleTransition;
  if (binding.empty())
    return state.bootstrapCheckpointSHA256.empty() && state.workerRetirementAuthorizedMachineUUIDs.empty();
  if (!prodigyWorkerBundleTransitionBindingValid(binding) || binding.authorityGeneration > generation ||
      binding.targetBundleSHA256 != state.workerExpectedBundleSHA256 || state.workerMachineUUIDs.empty() ||
      (!state.bootstrapCheckpointSHA256.empty() &&
       (state.localMachineUUID != binding.masterUUID || !prodigyIsSHA256HexDigest(state.bootstrapCheckpointSHA256))))
    return false;
  bytell_hash_set<uint128_t> unique;
  const auto contains = [](const auto& cohort, uint128_t uuid) {
    return std::find(cohort.begin(), cohort.end(), uuid) != cohort.end();
  };
  for (uint128_t uuid : state.workerRetirementAuthorizedMachineUUIDs)
    if (!uuid || !unique.insert(uuid).second || !contains(state.workerMachineUUIDs, uuid) ||
        !contains(state.workerTransitionIssuedMachineUUIDs, uuid) || !contains(state.workerRebootedMachineUUIDs, uuid))
      return false;
  return true;
}

static bool prodigyPersistentUpdateSelfStatesEquivalent(
    ProdigyPersistentUpdateSelfState lhs,
    ProdigyPersistentUpdateSelfState rhs)
{
  auto canonicalizeWorkerSets = [](ProdigyPersistentUpdateSelfState& state) {
    std::sort(state.workerMachineUUIDs.begin(), state.workerMachineUUIDs.end());
    std::sort(state.workerStagedMachineUUIDs.begin(), state.workerStagedMachineUUIDs.end());
    std::sort(state.workerTransitionIssuedMachineUUIDs.begin(),
              state.workerTransitionIssuedMachineUUIDs.end());
    std::sort(state.workerRebootedMachineUUIDs.begin(),
              state.workerRebootedMachineUUIDs.end());
    std::sort(state.workerStateUploadedMachineUUIDs.begin(),
              state.workerStateUploadedMachineUUIDs.end());
    std::sort(state.workerRetirementAuthorizedMachineUUIDs.begin(), state.workerRetirementAuthorizedMachineUUIDs.end());
  };
  canonicalizeWorkerSets(lhs);
  canonicalizeWorkerSets(rhs);
  return lhs == rhs;
}

template <typename S>
static void serialize(S&& serializer, ProdigyPersistentUpdateSelfState& state)
{
  serializer.value1b(state.state);
  serializer.value4b(state.expectedEchos);
  serializer.value4b(state.bundleEchos);
  serializer.value4b(state.relinquishEchos);
  serializer.value16b(state.plannedMasterPeerKey);
  serializer.value16b(state.pendingDesignatedMasterPeerKey);
  serializer.value1b(state.useStagedBundleOnly);
  ProdigyUpdateBundle decodedBundle;
  if constexpr (requires { serializer.frozenUpdateBundle(state.bundleBlob); })
    serializer.frozenUpdateBundle(state.bundleBlob);
  else if constexpr (ProdigyPersistentSerializerIsWriter<std::remove_cvref_t<S>>::value)
    serializer.text1b(state.bundleBlob.get(), UINT32_MAX);
  else
  {
    // The String adapter ignores a false reserve result. Stop the read
    // before Bitsery writes through a failed allocation.
    struct CheckedBytes final : String {
      bool reserve(uint64_t capacity, uint64_t keep = 0) override
      {
        if (!String::reserve(capacity, keep)) throw std::bad_alloc();
        return true;
      }
    } decoded;
    try { serializer.text1b(static_cast<String&>(decoded), UINT32_MAX); }
    catch (const std::bad_alloc&) { serializer.adapter().error(bitsery::ReaderError::InvalidData); return; }
    if (serializer.adapter().error() != bitsery::ReaderError::NoError) return;
    if (!decodedBundle.take(std::move(decoded)))
    {
      serializer.adapter().error(bitsery::ReaderError::InvalidData);
      return;
    }
  }
  serializer.object(state.bundleEchoPeerKeys);
  serializer.object(state.relinquishEchoPeerKeys);
  serializer.object(state.followerBootNsByPeerKey);
  serializer.object(state.followerRebootedPeerKeys);
  serializer.text1b(state.workerExpectedBundleSHA256, UINT32_MAX);
  serializer.text1b(state.workerFailure, UINT32_MAX);
  serializer.object(state.workerMachineUUIDs);
  serializer.object(state.workerStagedMachineUUIDs);
  serializer.object(state.workerTransitionIssuedMachineUUIDs);
  serializer.object(state.workerRebootedMachineUUIDs);
  serializer.object(state.workerStateUploadedMachineUUIDs);
  serializer.value16b(state.localMachineUUID);
  serializer.value1b(state.localBundleRegistered);
  serializer.object(state.localContainerBootstraps);
  if constexpr (!ProdigyPersistentSerializerIsWriter<std::remove_cvref_t<S>>::value)
    if (serializer.adapter().error() == bitsery::ReaderError::NoError) state.bundleBlob = std::move(decodedBundle);
  // All-machine recovery witnesses are framed by the enclosing master-authority
  // record version. They cannot be conditionally read here: updateSelf is a
  // nested object and old outer records contain subsequent fields.
}

class ProdigyPendingAddMachinesOperation {
public:

  uint64_t operationID = 0;
  AddMachines request;
  ClusterTopology plannedTopology;
  Vector<ClusterMachine> machinesToBootstrap;
  uint32_t resumeAttempts = 0;
  int64_t updatedAtMs = 0;
  String lastFailure;

  bool operator==(const ProdigyPendingAddMachinesOperation& other) const
  {
    if (operationID != other.operationID || request != other.request || plannedTopology != other.plannedTopology || machinesToBootstrap.size() != other.machinesToBootstrap.size() || resumeAttempts != other.resumeAttempts || updatedAtMs != other.updatedAtMs || lastFailure.equals(other.lastFailure) == false)
    {
      return false;
    }

    for (uint32_t index = 0; index < machinesToBootstrap.size(); ++index)
    {
      if (machinesToBootstrap[index] != other.machinesToBootstrap[index])
      {
        return false;
      }
    }

    return true;
  }

  bool operator!=(const ProdigyPendingAddMachinesOperation& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyPendingAddMachinesOperation& operation)
{
  serializer.value8b(operation.operationID);
  serializer.object(operation.request);
  serializer.object(operation.plannedTopology);
  serializer.object(operation.machinesToBootstrap);
  serializer.value4b(operation.resumeAttempts);
  serializer.value8b(operation.updatedAtMs);
  serializer.text1b(operation.lastFailure, UINT32_MAX);
}

// One provider request covers [ordinal, ordinal + count) in the active
// instruction. Scope is a configured namespace, never proof of account
// identity. An empty account cannot authorize post-crash adoption.
struct ProdigyPurchaseAttempt {
  uint64_t operationID = 0;
  uint128_t clusterUUID = 0;
  uint32_t instructionIndex = 0;
  uint32_t ordinal = 0;
  uint32_t count = 0;
  CreateMachinesInstruction instruction;
  String provider, scope, account, requestIdentity;

  bool operator==(const ProdigyPurchaseAttempt& other) const
  {
    return operationID == other.operationID && clusterUUID == other.clusterUUID &&
        instructionIndex == other.instructionIndex && ordinal == other.ordinal &&
        count == other.count && instruction == other.instruction &&
        provider.equals(other.provider) && scope.equals(other.scope) &&
        account.equals(other.account) && requestIdentity.equals(other.requestIdentity);
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyPurchaseAttempt& attempt)
{
  serializer.value8b(attempt.operationID);
  serializer.value16b(attempt.clusterUUID);
  serializer.value4b(attempt.instructionIndex);
  serializer.value4b(attempt.ordinal);
  serializer.value4b(attempt.count);
  serializer.object(attempt.instruction);
  serializer.text1b(attempt.provider, 64);
  serializer.text1b(attempt.scope, UINT32_MAX);
  serializer.text1b(attempt.account, UINT32_MAX);
  serializer.text1b(attempt.requestIdentity, 64);
}

// The add-machines journal is durable before a provider accepts a create.  The
// immutable create work must therefore live outside its legacy positional
// record: old snapshots cannot be taught an extra field in that record.
class ProdigyPendingAddMachinesProvisioningIntent {
public:

  uint64_t operationID = 0;
  uint32_t nextInstructionIndex = 0;
  Vector<CreateMachinesInstruction> instructions;
  Vector<ProdigyPurchaseAttempt> purchaseAttempts; // Outer v43 tail only.
  Vector<String> confirmedCloudIDs; // Outer v44 tail, current instruction only.
  // Provider IDs are short (EC2 i-..., Vultr UUIDs). Bound them on read.
  static constexpr uint32_t cloudIDLimit = ListMachinePurchases::textLimit;

  bool operator==(const ProdigyPendingAddMachinesProvisioningIntent& other) const
  {
    return operationID == other.operationID &&
        nextInstructionIndex == other.nextInstructionIndex &&
        instructions == other.instructions && purchaseAttempts == other.purchaseAttempts &&
        prodigyStringVectorsEqual(confirmedCloudIDs, other.confirmedCloudIDs);
  }

  bool operator!=(const ProdigyPendingAddMachinesProvisioningIntent& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyPendingAddMachinesProvisioningIntent& intent)
{
  serializer.value8b(intent.operationID);
  serializer.value4b(intent.nextInstructionIndex);
  serializer.object(intent.instructions);
}

// Only the provider acceptance callback can bind a planned machine to the
// current instruction. An ID may be confirmed before a boot assigns its UUID.
static inline bool prodigyConfirmedCloudIDsValid(
    const ProdigyPendingAddMachinesOperation& operation,
    const ProdigyPendingAddMachinesProvisioningIntent& intent,
    bytell_hash_set<String> *allConfirmed = nullptr)
{
  if (intent.confirmedCloudIDs.empty()) return true;
  if (!intent.operationID || operation.operationID != intent.operationID ||
      intent.purchaseAttempts.empty() || intent.instructions.empty()) return false;
  const auto& instruction = intent.instructions.front();
  const auto& machines = operation.plannedTopology.machines;
  if (intent.confirmedCloudIDs.size() > instruction.count ||
      intent.confirmedCloudIDs.size() > machines.size()) return false;

  bytell_hash_set<String> local;
  auto& confirmed = allConfirmed ? *allConfirmed : local;
  for (const auto& id : intent.confirmedCloudIDs)
  {
    if (id.empty() || id.size() > ProdigyPendingAddMachinesProvisioningIntent::cloudIDLimit ||
        !confirmed.insert(id).second) return false;
    const ClusterMachine *found = nullptr;
    for (const auto& machine : machines)
    {
      if (!machine.cloud.cloudID.equals(id)) continue;
      if (found || machine.source != ClusterMachineSource::created ||
          machine.backing != ClusterMachineBacking::cloud || machine.kind != instruction.kind ||
          machine.lifetime != instruction.lifetime || machine.isBrain != instruction.isBrain ||
          !machine.cloud.schema.equals(instruction.cloud.schema) ||
          !machine.cloud.providerMachineType.equals(instruction.cloud.providerMachineType))
        return false;
      found = &machine;
    }
    if (!found || (found->uuid && std::any_of(machines.begin(), machines.end(), [&](const auto& machine) {
          return &machine != found && machine.uuid == found->uuid;
        }))) return false;
  }
  return true;
}

static inline bool prodigyPurchaseAttemptsValid(
    const ProdigyPendingAddMachinesOperation& operation,
    const ProdigyPendingAddMachinesProvisioningIntent& intent,
    bytell_hash_set<String> *allIdentities = nullptr,
    bytell_hash_set<String> *allConfirmed = nullptr)
{
  if (!operation.operationID || operation.operationID != intent.operationID ||
      !operation.request.clusterUUID || intent.instructions.empty() || intent.purchaseAttempts.empty())
    return false;
  const auto& instruction = intent.instructions.front();
  const auto& first = intent.purchaseAttempts.front();
  const bool batch = first.provider.equals("aws"_ctv);
  if ((!batch && !first.provider.equals("vultr"_ctv)) || first.scope.empty() ||
      instruction.region.empty() || instruction.cloud.schema.empty() ||
      instruction.cloud.providerMachineType.empty() || !instruction.cloud.cloudID.empty() ||
      instruction.backing != ClusterMachineBacking::cloud ||
      (instruction.kind != MachineConfig::MachineKind::vm &&
       instruction.kind != MachineConfig::MachineKind::bareMetal) ||
      (instruction.lifetime != MachineLifetime::ondemand &&
       instruction.lifetime != MachineLifetime::reserved && instruction.lifetime != MachineLifetime::spot))
    return false;

  uint32_t next = 0;
  bytell_hash_set<String> local;
  auto& identities = allIdentities ? *allIdentities : local;
  for (const auto& attempt : intent.purchaseAttempts)
  {
    if (attempt.operationID != operation.operationID || attempt.clusterUUID != operation.request.clusterUUID ||
        attempt.instructionIndex != intent.nextInstructionIndex || attempt.instruction != instruction ||
        attempt.ordinal != next || !attempt.count || attempt.count > instruction.count - next ||
        attempt.count != (batch ? instruction.count : 1u) ||
        !attempt.provider.equals(first.provider) || !attempt.scope.equals(first.scope) ||
        !attempt.account.equals(first.account) || !prodigyIsSHA256HexDigest(attempt.requestIdentity) ||
        !identities.insert(attempt.requestIdentity).second)
      return false;
    next += attempt.count;
  }
  return next == instruction.count && prodigyConfirmedCloudIDsValid(operation, intent, allConfirmed);
}

static inline bool prodigyPendingAddMachinesProvisioningIntentsValid(
    const Vector<ProdigyPendingAddMachinesOperation>& operations,
    const Vector<ProdigyPendingAddMachinesProvisioningIntent>& intents)
{
  bytell_hash_set<String> identities, confirmed;
  for (uint32_t index = 0; index < intents.size(); ++index)
  {
    const auto& intent = intents[index];
    if (intent.operationID == 0 || intent.instructions.empty() ||
        uint64_t(intent.nextInstructionIndex) + intent.instructions.size() > UINT32_MAX)
    {
      return false;
    }
    if (std::any_of(intents.begin(), intents.begin() + index, [&](const auto& previous) {
          return previous.operationID == intent.operationID;
        }))
    {
      return false;
    }
    const auto matches = [&](const auto& operation) { return operation.operationID == intent.operationID; };
    const auto operation = std::find_if(operations.begin(), operations.end(), matches);
    if (operation == operations.end() || std::any_of(operation + 1, operations.end(), matches) ||
        ((!intent.purchaseAttempts.empty() || !intent.confirmedCloudIDs.empty()) &&
         !prodigyPurchaseAttemptsValid(*operation, intent, &identities, &confirmed)))
      return false;
    for (const auto& instruction : intent.instructions)
      if (instruction.backing != ClusterMachineBacking::cloud ||
          instruction.cloud.schema.empty() || instruction.count == 0 ||
          instruction.lifetime == MachineLifetime::owned)
      {
        return false;
      }
  }
  return true;
}

class ProdigyPendingAutonomousProvisioningOperation {
public:

  uint64_t operationID = 0;
  uint64_t deploymentID = 0;
  uint8_t applicationLifetime = 0;
  String machineSchema;
  uint32_t count = 0;

  bool operator==(const ProdigyPendingAutonomousProvisioningOperation& other) const
  {
    return operationID == other.operationID && deploymentID == other.deploymentID &&
           applicationLifetime == other.applicationLifetime &&
           machineSchema.equals(other.machineSchema) && count == other.count;
  }

  bool operator!=(const ProdigyPendingAutonomousProvisioningOperation& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyPendingAutonomousProvisioningOperation& operation)
{
  serializer.value8b(operation.operationID);
  serializer.value8b(operation.deploymentID);
  serializer.value1b(operation.applicationLifetime);
  serializer.text1b(operation.machineSchema, UINT32_MAX);
  serializer.value4b(operation.count);
}

class ProdigyPendingMachineRetirement {
public:

  uint64_t retirementID = 0;
  uint64_t topologyVersion = 0;
  ClusterMachine machine;
  bool evacuationComplete = false;
  bool destroyRequired = false;
  bool destroySucceeded = false;

  bool operator==(const ProdigyPendingMachineRetirement& other) const
  {
    return retirementID == other.retirementID && topologyVersion == other.topologyVersion &&
           machine == other.machine &&
           evacuationComplete == other.evacuationComplete &&
           destroyRequired == other.destroyRequired &&
           destroySucceeded == other.destroySucceeded;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyPendingMachineRetirement& retirement)
{
  serializer.value8b(retirement.retirementID);
  serializer.value8b(retirement.topologyVersion);
  serializer.object(retirement.machine);
  serializer.value1b(retirement.evacuationComplete);
  serializer.value1b(retirement.destroyRequired);
  serializer.value1b(retirement.destroySucceeded);
}

class ProdigyMachineRetirementJournal {
public:

  constexpr static uint8_t currentVersion = 1;

  uint8_t version = currentVersion;
  Vector<ProdigyPendingMachineRetirement> retirements;
};

template <typename S>
static void serialize(S&& serializer, ProdigyMachineRetirementJournal& journal)
{
  serializer.value1b(journal.version);
  serializer.object(journal.retirements);
}

enum class RoutableResourceLeaseKind : uint8_t {
  wormholeAddress = 0,
  whiteholeAddressPort = 1,
  dnsRecord = 2
};

class RoutableResourceLeaseOwner {
public:

  uint16_t applicationID = 0;
  uint64_t deploymentID = 0;
  uint64_t lineageID = 0;
  String name;

  bool operator==(const RoutableResourceLeaseOwner& other) const
  {
    return applicationID == other.applicationID && deploymentID == other.deploymentID && lineageID == other.lineageID && name.equals(other.name);
  }
};

template <typename S>
static void serialize(S&& serializer, RoutableResourceLeaseOwner& owner)
{
  serializer.value2b(owner.applicationID);
  serializer.value8b(owner.deploymentID);
  serializer.value8b(owner.lineageID);
  serializer.text1b(owner.name, UINT32_MAX);
}

class RoutableResourceLease {
public:

  RoutableResourceLeaseKind kind = RoutableResourceLeaseKind::wormholeAddress;
  RoutableResourceLeaseOwner owner;
  uint128_t registeredPrefixUUID = 0;
  IPAddress address;
  uint16_t sourcePort = 0;
  String dnsProvider;
  String dnsCredentialName;
  String dnsZone;
  String dnsName;
  String dnsType;
  uint32_t dnsTTL = 0;
  bool dnsDeletePending = false;
  uint64_t dnsIntentRevision = 0;

  bool operator==(const RoutableResourceLease& other) const
  {
    return kind == other.kind && owner == other.owner && registeredPrefixUUID == other.registeredPrefixUUID && address.equals(other.address) && sourcePort == other.sourcePort && dnsProvider.equals(other.dnsProvider) && dnsCredentialName.equals(other.dnsCredentialName) && dnsZone.equals(other.dnsZone) && dnsName.equals(other.dnsName) && dnsType.equals(other.dnsType) && dnsTTL == other.dnsTTL && dnsDeletePending == other.dnsDeletePending && dnsIntentRevision == other.dnsIntentRevision;
  }
};

template <typename S>
static void serialize(S&& serializer, RoutableResourceLease& lease)
{
  serializer.value1b(lease.kind);
  serializer.object(lease.owner);
  serializer.value16b(lease.registeredPrefixUUID);
  serializer.object(lease.address);
  serializer.value2b(lease.sourcePort);
  serializer.text1b(lease.dnsProvider, UINT32_MAX);
  serializer.text1b(lease.dnsCredentialName, UINT32_MAX);
  serializer.text1b(lease.dnsZone, UINT32_MAX);
  serializer.text1b(lease.dnsName, UINT32_MAX);
  serializer.text1b(lease.dnsType, UINT32_MAX);
  serializer.value4b(lease.dnsTTL);
  serializer.value1b(lease.dnsDeletePending);
  serializer.value8b(lease.dnsIntentRevision);
}

class RoutableResourceLeaseReport {
public:

  Vector<RoutableResourceLease> leases;
  bool success = false;
  String failure;
};

template <typename S>
static void serialize(S&& serializer, RoutableResourceLeaseReport& payload)
{
  serializer.object(payload.leases);
  serializer.value1b(payload.success);
  serializer.text1b(payload.failure, UINT32_MAX);
}

static inline bool routableResourceLeaseOwnersCompatible(const RoutableResourceLeaseOwner& lhs, const RoutableResourceLeaseOwner& rhs)
{
  if (lhs.deploymentID != 0 && lhs.deploymentID == rhs.deploymentID)
  {
    return true;
  }

  return lhs.applicationID != 0 && lhs.applicationID == rhs.applicationID && lhs.lineageID != 0 && lhs.lineageID == rhs.lineageID;
}

static inline bool routableResourceDNSPartEquals(const String& lhs, const String& rhs, bool trimTrailingDot)
{
  size_t lhsSize = lhs.size();
  size_t rhsSize = rhs.size();
  if (trimTrailingDot)
  {
    while (lhsSize > 0 && lhs[lhsSize - 1] == '.')
    {
      lhsSize -= 1;
    }
    while (rhsSize > 0 && rhs[rhsSize - 1] == '.')
    {
      rhsSize -= 1;
    }
  }
  if (lhsSize != rhsSize)
  {
    return false;
  }
  for (size_t index = 0; index < lhsSize; ++index)
  {
    if (std::tolower(static_cast<unsigned char>(lhs[index])) != std::tolower(static_cast<unsigned char>(rhs[index])))
    {
      return false;
    }
  }
  return true;
}

static inline bool routableResourceDNSIdentityMatches(const RoutableResourceLease& lhs, const RoutableResourceLease& rhs)
{
  return routableResourceDNSPartEquals(lhs.dnsProvider, rhs.dnsProvider, false) &&
         routableResourceDNSPartEquals(lhs.dnsZone, rhs.dnsZone, true) &&
         routableResourceDNSPartEquals(lhs.dnsName, rhs.dnsName, true) &&
         routableResourceDNSPartEquals(lhs.dnsType, rhs.dnsType, false);
}

static inline bool routableResourceLeaseResourcesIntersect(const RoutableResourceLease& lhs, const RoutableResourceLease& rhs)
{
  if (lhs.kind == RoutableResourceLeaseKind::dnsRecord && rhs.kind == RoutableResourceLeaseKind::dnsRecord)
  {
    return routableResourceDNSIdentityMatches(lhs, rhs);
  }

  if (lhs.kind == RoutableResourceLeaseKind::wormholeAddress && rhs.kind == RoutableResourceLeaseKind::wormholeAddress)
  {
    return lhs.address.isNull() == false && lhs.address.equals(rhs.address);
  }

  if (lhs.kind == RoutableResourceLeaseKind::whiteholeAddressPort && rhs.kind == RoutableResourceLeaseKind::whiteholeAddressPort)
  {
    return lhs.sourcePort != 0 && lhs.sourcePort == rhs.sourcePort && lhs.address.equals(rhs.address);
  }

  return false;
}

static inline bool routableResourceLeasesConflict(const RoutableResourceLease& lhs, const RoutableResourceLease& rhs)
{
  return routableResourceLeaseOwnersCompatible(lhs.owner, rhs.owner) == false && routableResourceLeaseResourcesIntersect(lhs, rhs);
}

enum class ApiCredentialExpirySeverity : uint8_t {
  warning,
  expired,
};

class ApiCredentialExpiryNotice {
public:
  uint64_t stableID = 0;
  uint16_t applicationID = 0;
  String name;
  String provider;
  uint64_t generation = 0;
  int64_t deadlineMs = 0;
  int64_t createdAtMs = 0;
  ApiCredentialExpirySeverity severity = ApiCredentialExpirySeverity::warning;
  bool acknowledged = false;
  bool resolved = false;
};

template <typename S>
static void serialize(S&& serializer, ApiCredentialExpiryNotice& notice)
{
  serializer.value8b(notice.stableID);
  serializer.value2b(notice.applicationID);
  serializer.text1b(notice.name, UINT32_MAX);
  serializer.text1b(notice.provider, UINT32_MAX);
  serializer.value8b(notice.generation);
  serializer.value8b(notice.deadlineMs);
  serializer.value8b(notice.createdAtMs);
  serializer.value1b(notice.severity);
  serializer.value1b(notice.acknowledged);
  serializer.value1b(notice.resolved);
}

// One shared payload is used for Brain delivery, Mothership acknowledgement,
// and Mothership snapshot requests. It deliberately has no credential material.
class ApiCredentialExpiryNoticePayload {
public:
  uint128_t clusterUUID = 0;
  ApiCredentialExpiryNotice notice;
  bool includeAcknowledged = false;
  bool requestSnapshot = false;
  bool acknowledge = false;
  bool snapshotComplete = false;
};

template <typename S>
static void serialize(S&& serializer, ApiCredentialExpiryNoticePayload& payload)
{
  serializer.value16b(payload.clusterUUID);
  serializer.object(payload.notice);
  serializer.value1b(payload.includeAcknowledged);
  serializer.value1b(payload.requestSnapshot);
  serializer.value1b(payload.acknowledge);
  serializer.value1b(payload.snapshotComplete);
}

class ProdigyDeploymentPlacementPolicy {
public:
  uint16_t applicationID = 0;
  uint64_t versionID = 0;
  String operationID;
  Vector<uint128_t> eligibleMachineUUIDs;
};

template <typename S>
static void serialize(S&& serializer, ProdigyDeploymentPlacementPolicy& policy)
{
  serializer.value2b(policy.applicationID);
  serializer.value8b(policy.versionID);
  serializer.text1b(policy.operationID, 36);
  serializer.container(policy.eligibleMachineUUIDs, 256, [](auto& nested, uint128_t& uuid) {
    nested.value16b(uuid);
  });
}

class CommitDeploymentPlacementPolicyResponse {
public:
  bool success = false;
  uint64_t durableGeneration = 0;
  String failure;
  ProdigyDeploymentPlacementPolicy policy;
};

template <typename S>
static void serialize(S&& serializer, CommitDeploymentPlacementPolicyResponse& response)
{
  serializer.value1b(response.success);
  serializer.value8b(response.durableGeneration);
  serializer.text1b(response.failure, 4096);
  serializer.object(response.policy);
}

static inline bool prodigyDeploymentPlacementPolicyValid(const ProdigyDeploymentPlacementPolicy& policy)
{
  if (policy.applicationID == 0 || policy.versionID == 0 ||
      prodigyCanonicalOperationUUID(policy.operationID) == false ||
      policy.eligibleMachineUUIDs.empty() || policy.eligibleMachineUUIDs.size() > 256)
  {
    return false;
  }
  uint128_t previous = 0;
  for (uint128_t machineUUID : policy.eligibleMachineUUIDs)
  {
    if (machineUUID == 0 || (previous != 0 && machineUUID <= previous)) return false;
    previous = machineUUID;
  }
  return true;
}

static inline bool prodigyDeploymentPlacementPoliciesEqual(
    const Vector<ProdigyDeploymentPlacementPolicy>& lhs,
    const Vector<ProdigyDeploymentPlacementPolicy>& rhs)
{
  if (lhs.size() != rhs.size()) return false;
  for (uint32_t index = 0; index < lhs.size(); ++index)
  {
    if (lhs[index].applicationID != rhs[index].applicationID ||
        lhs[index].versionID != rhs[index].versionID ||
        lhs[index].operationID.equals(rhs[index].operationID) == false ||
        lhs[index].eligibleMachineUUIDs != rhs[index].eligibleMachineUUIDs)
    {
      return false;
    }
  }
  return true;
}

constexpr uint32_t ProdigyMachineFragmentAssignmentMaximumRecords = 65'535;

class ProdigyMachineFragmentAssignment {
public:

  uint128_t machineUUID = 0;
  uint32_t fragment = 0;

  bool operator==(const ProdigyMachineFragmentAssignment& other) const
  {
    return machineUUID == other.machineUUID && fragment == other.fragment;
  }

  bool operator!=(const ProdigyMachineFragmentAssignment& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyMachineFragmentAssignment& assignment)
{
  serializer.value16b(assignment.machineUUID);
  serializer.value4b(assignment.fragment);
}

static inline bool prodigyMachineFragmentAssignmentsValid(
    const Vector<ProdigyMachineFragmentAssignment>& assignments)
{
  if (assignments.size() > ProdigyMachineFragmentAssignmentMaximumRecords)
  {
    return false;
  }

  bytell_hash_set<uint32_t> fragments;
  fragments.reserve(assignments.size());
  uint128_t previousUUID = 0;
  for (uint32_t index = 0; index < assignments.size(); ++index)
  {
    const ProdigyMachineFragmentAssignment& assignment = assignments[index];
    if (assignment.machineUUID == 0 || assignment.fragment == 0 || assignment.fragment > 0x00ffffffu ||
        (index > 0 && assignment.machineUUID <= previousUUID) ||
        fragments.insert(assignment.fragment).second == false)
    {
      return false;
    }
    previousUUID = assignment.machineUUID;
  }
  return true;
}

// Versioned, same-deployment topology handoff authority. It transfers local
// serving incarnations, never data ownership between clusters.
static constexpr uint32_t prodigyStatefulLocalTopologyHandoffVersion = 1;
static constexpr uint32_t prodigyStatefulLocalTopologyHandoffCohortSize = 3;
static constexpr uint32_t prodigyStatefulLocalTopologyHandoffMaxMembers =
    2 * prodigyStatefulLocalTopologyHandoffCohortSize;

enum class StatefulLocalTopologyHandoffPhase : uint8_t {
  sourceFenceRequested = 1, sourceFenced = 2, targetStaged = 3, targetActivated = 4
};
enum class StatefulLocalTopologyHandoffMemberRole : uint8_t { source = 1, target = 2 };

class StatefulLocalTopologyHandoffMember {
public:
  StatefulLocalTopologyHandoffMemberRole role = StatefulLocalTopologyHandoffMemberRole::source;
  uint128_t memberUUID = 0, containerUUID = 0, machineUUID = 0;
  uint32_t topologyEpoch = 0;
  bool operator==(const StatefulLocalTopologyHandoffMember&) const = default;
};
template <typename S> static void serialize(S&& s, StatefulLocalTopologyHandoffMember& v) {
  s.value1b(v.role); s.value16b(v.memberUUID); s.value16b(v.containerUUID); s.value16b(v.machineUUID); s.value4b(v.topologyEpoch);
}

class StatefulLocalTopologyHandoffAuthority {
public:
  uint32_t version = prodigyStatefulLocalTopologyHandoffVersion;
  uint128_t operationUUID = 0, seedJobUUID = 0;
  uint64_t authorityRevision = 0, previousAuthorityRevision = 0, deploymentID = 0;
  uint32_t shardGroup = 0, nShardGroups = 0, sourceTopologyEpoch = 0, targetTopologyEpoch = 0;
  StatefulLocalTopologyHandoffPhase phase = StatefulLocalTopologyHandoffPhase::sourceFenceRequested;
  String seedManifestSHA256, seedReceiptSHA256, terminalFrontierSHA256, sourceFenceReceiptSHA256, targetStagingReceiptSHA256;
  Vector<StatefulLocalTopologyHandoffMember> members;
  bool operator==(const StatefulLocalTopologyHandoffAuthority&) const = default;
};
template <typename S> static void serialize(S&& s, StatefulLocalTopologyHandoffAuthority& v) {
  s.value4b(v.version); s.value16b(v.operationUUID); s.value8b(v.authorityRevision);
  s.value8b(v.previousAuthorityRevision); s.value8b(v.deploymentID);
  s.value4b(v.shardGroup); s.value4b(v.nShardGroups); s.value4b(v.sourceTopologyEpoch); s.value4b(v.targetTopologyEpoch);
  s.value1b(v.phase); s.value16b(v.seedJobUUID); s.text1b(v.seedManifestSHA256, 64); s.text1b(v.seedReceiptSHA256, 64);
  s.text1b(v.terminalFrontierSHA256, 64); s.text1b(v.sourceFenceReceiptSHA256, 64); s.text1b(v.targetStagingReceiptSHA256, 64);
  s.container(v.members, prodigyStatefulLocalTopologyHandoffMaxMembers, [](auto& n, auto& m) { n.object(m); });
}

static inline bool prodigyStatefulLocalTopologyHandoffAuthorityValid(const StatefulLocalTopologyHandoffAuthority& a) {
  if (a.version != prodigyStatefulLocalTopologyHandoffVersion || a.operationUUID == 0 || a.authorityRevision == 0 ||
      a.deploymentID == 0 || a.nShardGroups == 0 || a.shardGroup >= a.nShardGroups || a.sourceTopologyEpoch == 0 ||
      a.targetTopologyEpoch == 0 || a.sourceTopologyEpoch == a.targetTopologyEpoch || a.seedJobUUID == 0 ||
      !prodigyIsSHA256HexDigest(a.seedManifestSHA256) || a.members.empty() || a.members.size() > prodigyStatefulLocalTopologyHandoffMaxMembers ||
      uint8_t(a.phase) < uint8_t(StatefulLocalTopologyHandoffPhase::sourceFenceRequested) || uint8_t(a.phase) > uint8_t(StatefulLocalTopologyHandoffPhase::targetActivated)) return false;
  const bool requested = a.phase == StatefulLocalTopologyHandoffPhase::sourceFenceRequested;
  if (requested ? a.previousAuthorityRevision != 0
                : a.previousAuthorityRevision == 0 || a.previousAuthorityRevision >= a.authorityRevision)
    return false;

  if (a.members.size() != prodigyStatefulLocalTopologyHandoffMaxMembers) return false;
  for (uint32_t index = 0; index < a.members.size(); ++index)
  {
    const auto& member = a.members[index];
    const bool source = index < prodigyStatefulLocalTopologyHandoffCohortSize;
    const auto requiredRole = source ? StatefulLocalTopologyHandoffMemberRole::source
                                     : StatefulLocalTopologyHandoffMemberRole::target;
    const auto requiredEpoch = source ? a.sourceTopologyEpoch : a.targetTopologyEpoch;
    if (!member.memberUUID || !member.containerUUID || !member.machineUUID ||
        member.role != requiredRole || member.topologyEpoch != requiredEpoch) return false;
    if (index > 0 && a.members[index - 1].role == requiredRole &&
        a.members[index - 1].containerUUID >= member.containerUUID) return false;
    for (uint32_t previous = 0; previous < index; ++previous)
    {
      const auto& peer = a.members[previous];
      if (peer.memberUUID == member.memberUUID || peer.containerUUID == member.containerUUID ||
          (peer.role == member.role && peer.machineUUID == member.machineUUID)) return false;
    }
  }

  const bool staged = uint8_t(a.phase) >= uint8_t(StatefulLocalTopologyHandoffPhase::targetStaged);
  const auto digestInPhase = [](bool present, const String& digest) {
    return present ? prodigyIsSHA256HexDigest(digest) : digest.empty();
  };
  return digestInPhase(!requested, a.terminalFrontierSHA256) &&
      digestInPhase(!requested, a.sourceFenceReceiptSHA256) &&
      digestInPhase(staged, a.seedReceiptSHA256) && digestInPhase(staged, a.targetStagingReceiptSHA256);
}

class ProdigyLocalTopologySiblingReplayMarker {
public:
  uint64_t deploymentID = 0;
  uint64_t operationID = 0;
  uint32_t sourceEpoch = 0;
  uint32_t targetEpoch = 0;
  bool operator==(const ProdigyLocalTopologySiblingReplayMarker& other) const {
    return deploymentID == other.deploymentID && operationID == other.operationID &&
        sourceEpoch == other.sourceEpoch && targetEpoch == other.targetEpoch;
  }
  bool operator!=(const ProdigyLocalTopologySiblingReplayMarker& other) const { return !(*this == other); }
};
template <typename S>
static void serialize(S&& serializer, ProdigyLocalTopologySiblingReplayMarker& marker)
{
  serializer.value8b(marker.deploymentID); serializer.value8b(marker.operationID);
  serializer.value4b(marker.sourceEpoch); serializer.value4b(marker.targetEpoch);
}
static inline bool prodigyLocalTopologySiblingReplayMarkersValid(const Vector<ProdigyLocalTopologySiblingReplayMarker>& markers)
{
  for (uint32_t index = 0; index < markers.size(); ++index) {
    const auto& marker = markers[index];
    if (!marker.deploymentID || !marker.operationID || !marker.sourceEpoch || !marker.targetEpoch || marker.sourceEpoch == marker.targetEpoch ||
        (index && std::tie(markers[index - 1].deploymentID, markers[index - 1].operationID) >= std::tie(marker.deploymentID, marker.operationID))) return false;
  }
  return true;
}

// A stateful member's permanent retirement. Brain records it once, when it
// destroys a launched member whose UUID will never return, and
// delivers it to every other member of the same application until each has
// acknowledged it. The record is master authority state: it is persisted and
// replicated before delivery, so a promoted master neither drops nor
// re-mints it. A member present while the record is outstanding is a
// recipient; one destroyed before acknowledging stops being one.

// One member's in-place resize, kept in the replicated master authority
// state (v45 tail) so its deltaID and outcome survive a master takeover.
// Every send of this target, including re-sends after a reconnect, a Neuron
// restart or a takeover, carries the same deltaID. A newer target, or a retry
// after a refusal, gets a new one.
constexpr static uint32_t prodigyResizeAdoptionMaximumRecords = 4096;
constexpr static uint32_t prodigyResizeAdoptionReasonMaxBytes = 256;

class ProdigyResizeAdoptionRecord {
public:
  uint128_t containerUUID = 0;
  uint64_t deploymentID = 0;
  uint64_t deltaID = 0;
  // The target, in the base units adjustContainerResources carries.
  uint16_t cores = 0;
  uint32_t memoryMB = 0;
  uint32_t storageMB = 0;
  bool isDownscale = false;
  // False until the first reply for this deltaID.
  bool answered = false;
  uint8_t outcome = uint8_t(ProdigyResizeOutcome::notDeclared);
  // Refusals (rejected or timed out) of this target; the second marks the
  // member resizeRefused.
  uint8_t failures = 0;
  // What the store reported adopting (adopted only).
  uint16_t adoptedCores = 0;
  uint32_t adoptedMemoryMB = 0;
  uint32_t adoptedStorageMB = 0;
  // Wall-clock UTC ms of this deltaID's first deferral; 0 if never deferred.
  int64_t deferredSinceMs = 0;
  // ProdigyWire::ResourceDeltaReasonCode of the latest rejection or deferral.
  uint8_t reasonCode = 0;
  String reason;

  // Sent and not finished: the member is still being resized.
  bool outstanding(void) const
  {
    return !answered || outcome == uint8_t(ProdigyResizeOutcome::deferred);
  }

  bool operator==(const ProdigyResizeAdoptionRecord& other) const
  {
    return containerUUID == other.containerUUID && deploymentID == other.deploymentID && deltaID == other.deltaID &&
        cores == other.cores && memoryMB == other.memoryMB && storageMB == other.storageMB &&
        isDownscale == other.isDownscale && answered == other.answered && outcome == other.outcome &&
        failures == other.failures && adoptedCores == other.adoptedCores && adoptedMemoryMB == other.adoptedMemoryMB &&
        adoptedStorageMB == other.adoptedStorageMB && deferredSinceMs == other.deferredSinceMs &&
        reasonCode == other.reasonCode && reason.equals(other.reason);
  }
  bool operator!=(const ProdigyResizeAdoptionRecord& other) const { return !(*this == other); }
};

template <typename S>
static void serialize(S&& serializer, ProdigyResizeAdoptionRecord& record)
{
  serializer.value16b(record.containerUUID);
  serializer.value8b(record.deploymentID);
  serializer.value8b(record.deltaID);
  serializer.value2b(record.cores);
  serializer.value4b(record.memoryMB);
  serializer.value4b(record.storageMB);
  serializer.value1b(record.isDownscale);
  serializer.value1b(record.answered);
  serializer.value1b(record.outcome);
  serializer.value1b(record.failures);
  serializer.value2b(record.adoptedCores);
  serializer.value4b(record.adoptedMemoryMB);
  serializer.value4b(record.adoptedStorageMB);
  serializer.value8b(record.deferredSinceMs);
  serializer.value1b(record.reasonCode);
  serializer.text1b(record.reason, prodigyResizeAdoptionReasonMaxBytes);
}

// Canonical: sorted by container, one record per container, ids below next.
static bool prodigyResizeAdoptionRecordsValid(const Vector<ProdigyResizeAdoptionRecord>& records, uint64_t nextDeltaID)
{
  if (records.size() > prodigyResizeAdoptionMaximumRecords || nextDeltaID == 0) return false;
  for (size_t index = 0; index < records.size(); ++index)
  {
    const auto& record = records[index];
    if (record.containerUUID == 0 || record.deltaID == 0 || record.deltaID >= nextDeltaID ||
        record.outcome > prodigyResizeOutcomeMax || record.reasonCode > prodigyResizeReasonCodeMax ||
        record.reason.size() > prodigyResizeAdoptionReasonMaxBytes ||
        (index > 0 && !(records[index - 1].containerUUID < record.containerUUID)))
      return false;
  }
  return true;
}

constexpr static uint32_t prodigyStatefulMemberRetirementMaximumRecords = 4096;
constexpr static uint32_t prodigyStatefulMemberRetirementMaximumAcknowledgements = 4096;

class ProdigyStatefulMemberRetirement {
public:
  uint64_t sequence = 0;
  // The master authority generation that first carried this record. Brain
  // delivers it only once that generation is durable on a Brain quorum.
  uint64_t recordedGeneration = 0;
  uint16_t applicationID = 0;
  uint64_t deploymentID = 0;
  uint128_t containerUUID = 0;
  uint128_t address = 0;
  uint32_t shardGroup = 0;
  // Zero when the member was removed without a successor. Otherwise
  // delivery waits until this successor's pairings have been sent.
  uint128_t replacementContainerUUID = 0;
  uint128_t replacementAddress = 0;
  // Sorted, unique recipient container UUIDs that acknowledged the notice.
  Vector<uint128_t> acknowledgedBy;

  bool operator==(const ProdigyStatefulMemberRetirement& other) const
  {
    return sequence == other.sequence && recordedGeneration == other.recordedGeneration &&
        applicationID == other.applicationID && deploymentID == other.deploymentID &&
        containerUUID == other.containerUUID && address == other.address && shardGroup == other.shardGroup &&
        replacementContainerUUID == other.replacementContainerUUID && replacementAddress == other.replacementAddress &&
        acknowledgedBy == other.acknowledgedBy;
  }
  bool operator!=(const ProdigyStatefulMemberRetirement& other) const { return !(*this == other); }
};

template <typename S>
static void serialize(S&& serializer, ProdigyStatefulMemberRetirement& record)
{
  serializer.value8b(record.sequence); serializer.value8b(record.recordedGeneration);
  serializer.value2b(record.applicationID); serializer.value8b(record.deploymentID);
  serializer.value16b(record.containerUUID); serializer.value16b(record.address);
  serializer.value4b(record.shardGroup);
  serializer.value16b(record.replacementContainerUUID); serializer.value16b(record.replacementAddress);
  serializer.container(record.acknowledgedBy, prodigyStatefulMemberRetirementMaximumAcknowledgements,
      [](auto& nested, uint128_t& uuid) { nested.value16b(uuid); });
}

static inline bool prodigyStatefulMemberRetirementValid(const ProdigyStatefulMemberRetirement& record)
{
  if (record.sequence == 0 || record.sequence == UINT64_MAX || record.recordedGeneration == 0 ||
      record.applicationID == 0 || uint16_t(record.deploymentID >> 48) != record.applicationID ||
      record.containerUUID == 0 || record.replacementContainerUUID == record.containerUUID ||
      (record.replacementContainerUUID == 0 && record.replacementAddress != 0) ||
      record.acknowledgedBy.size() > prodigyStatefulMemberRetirementMaximumAcknowledgements) return false;
  for (uint32_t index = 0; index < record.acknowledgedBy.size(); ++index)
  {
    const uint128_t uuid = record.acknowledgedBy[index];
    if (uuid == 0 || uuid == record.containerUUID || (index && record.acknowledgedBy[index - 1] >= uuid)) return false;
  }
  return true;
}

// The master authority generation carries the mastership term in its high
// bits. A self-elected master opens a term above every term it can observe,
// so each revision of a later term orders after every revision of an earlier
// one, including revisions that only a crashed master made durable. Ordering
// by generation is therefore ordering by (term, generation within the term).
// Records written before terms existed are term zero; no field is added.
constexpr static uint32_t prodigyMasterAuthorityTermShift = 40;
// The last term would reach the UINT64_MAX version marker, so it is never opened.
constexpr static uint64_t prodigyMasterAuthorityTermLimit = (uint64_t(1) << (64 - prodigyMasterAuthorityTermShift)) - 1;

static inline uint64_t prodigyMasterAuthorityTerm(uint64_t generation)
{
  return generation >> prodigyMasterAuthorityTermShift;
}

// Local evidence for this voter. It must not be projected from a peer's
// authority package or copied into a shared topology transition.
struct ProdigyAuthorityEnrollment {
  enum class Phase : uint8_t { inactive, collecting, prepared, active };
  Phase phase = Phase::inactive;
  uint128_t clusterUUID = 0;
  uint128_t voterUUID = 0;
  uint64_t topologyVersion = 0;
  uint64_t generation = 0;
  uint32_t timeoutMs = 0;
  std::vector<uint128_t> voters;
  String digest;

  bool operator==(const ProdigyAuthorityEnrollment&) const = default;

  bool valid() const
  {
    if (phase == Phase::inactive) return *this == ProdigyAuthorityEnrollment{};
    if (!clusterUUID || !voterUUID || !topologyVersion || !generation || !timeoutMs ||
        prodigyMasterAuthorityTerm(generation) + 1 >= prodigyMasterAuthorityTermLimit ||
        voters.empty() || voters.size() > UINT8_MAX) return false;
    uint128_t previous = 0;
    bool includesSelf = false;
    for (const auto voter : voters)
    {
      if (voter <= previous) return false;
      if (voter == voterUUID) includesSelf = true;
      previous = voter;
    }
    if (!includesSelf) return false;
    if (phase == Phase::collecting) return digest.empty();
    return (phase == Phase::prepared || phase == Phase::active) && prodigyIsSHA256HexDigest(digest);
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyAuthorityEnrollment& enrollment)
{
  constexpr bool writing = ProdigyPersistentSerializerIsWriter<std::remove_cvref_t<S>>::value;
  serializer.value1b(enrollment.phase);
  serializer.value16b(enrollment.clusterUUID);
  serializer.value16b(enrollment.voterUUID);
  serializer.value8b(enrollment.topologyVersion);
  serializer.value8b(enrollment.generation);
  serializer.value4b(enrollment.timeoutMs);
  uint8_t count = uint8_t(enrollment.voters.size());
  serializer.value1b(count);
  if constexpr (!writing) enrollment.voters.resize(count);
  for (auto& voter : enrollment.voters) serializer.value16b(voter);
  serializer.text1b(enrollment.digest, 64);
}

// One application's deployment version high-water mark. The master hands out
// every version ID from it: a new release gets one above every version the
// cluster knows, and the release that holds the mark is recorded so an exact
// resubmission of the latest release gets its ID back. Any other release,
// including an older one deployed again, gets a new, higher ID. Records are
// never removed, so an ID is never handed out twice.
constexpr static uint64_t prodigyDeploymentVersionMaximumID = (uint64_t(1) << 48) - 1;
constexpr static uint32_t prodigyDeploymentVersionReservationMaximumRecords = 65535;

class ProdigyDeploymentVersionReservation {
public:
  uint16_t applicationID = 0;
  uint64_t highWaterVersionID = 0;
  String artifactSHA256;
  String planSHA256;
  // Unlike the high-water hashes, the first conditional assignment belongs
  // to the application forever. Only a new reservation may opt in.
  bool conditionalGenesisEligible = false;
  uint64_t initialConditionalDeploymentID = 0;
  uint64_t initialConditionalOperationID = 0;

  bool operator==(const ProdigyDeploymentVersionReservation& other) const
  {
    return applicationID == other.applicationID && highWaterVersionID == other.highWaterVersionID &&
        conditionalGenesisEligible == other.conditionalGenesisEligible &&
        initialConditionalDeploymentID == other.initialConditionalDeploymentID &&
        initialConditionalOperationID == other.initialConditionalOperationID &&
        artifactSHA256.equals(other.artifactSHA256) && planSHA256.equals(other.planSHA256);
  }
  bool operator!=(const ProdigyDeploymentVersionReservation& other) const { return !(*this == other); }
};

template <typename S>
static void serialize(S&& serializer, ProdigyDeploymentVersionReservation& reservation)
{
  // v36 stays positional. Clear any reused reader storage before reading
  // the optional v47 tail in the enclosing authority record.
  if constexpr (!ProdigyPersistentSerializerIsWriter<std::remove_cvref_t<S>>::value)
  {
    reservation.conditionalGenesisEligible = false;
    reservation.initialConditionalDeploymentID = 0;
    reservation.initialConditionalOperationID = 0;
  }
  serializer.value2b(reservation.applicationID);
  serializer.value8b(reservation.highWaterVersionID);
  serializer.text1b(reservation.artifactSHA256, 64);
  serializer.text1b(reservation.planSHA256, 64);
}

static inline bool prodigyDeploymentVersionReservationValid(const ProdigyDeploymentVersionReservation& reservation)
{
  if (reservation.initialConditionalDeploymentID || reservation.initialConditionalOperationID)
  {
    if (!reservation.conditionalGenesisEligible || !reservation.initialConditionalOperationID ||
        reservation.initialConditionalDeploymentID != ((uint64_t(reservation.applicationID) << 48) | 1)) return false;
  }
  return reservation.applicationID != 0 && reservation.highWaterVersionID != 0 &&
      reservation.highWaterVersionID <= prodigyDeploymentVersionMaximumID &&
      prodigyIsSHA256HexDigest(reservation.artifactSHA256) && prodigyIsSHA256HexDigest(reservation.planSHA256);
}

// Canonical: strictly increasing application ID, one record per application.
static inline bool prodigyDeploymentVersionReservationsValid(const Vector<ProdigyDeploymentVersionReservation>& reservations)
{
  if (reservations.size() > prodigyDeploymentVersionReservationMaximumRecords) return false;
  for (uint32_t index = 0; index < reservations.size(); ++index)
  {
    if (!prodigyDeploymentVersionReservationValid(reservations[index]) ||
        (index && reservations[index - 1].applicationID >= reservations[index].applicationID)) return false;
  }
  return true;
}

static inline bool prodigyHasConditionalGenesisReservations(const Vector<ProdigyDeploymentVersionReservation>& reservations)
{
  return std::any_of(reservations.begin(), reservations.end(),
      [](const auto& reservation) { return reservation.conditionalGenesisEligible; });
}

// Both vectors are canonical by application ID. A later snapshot may skip
// versions, but cannot retrofit legacy eligibility or reuse a bound slot.
static inline bool prodigyDeploymentVersionReservationsPreserved(
    const Vector<ProdigyDeploymentVersionReservation>& previous,
    const Vector<ProdigyDeploymentVersionReservation>& incoming)
{
  if (!prodigyDeploymentVersionReservationsValid(previous) || !prodigyDeploymentVersionReservationsValid(incoming))
    return false;
  auto next = incoming.begin();
  for (const auto& prior : previous)
  {
    while (next != incoming.end() && next->applicationID < prior.applicationID) ++next;
    if (next == incoming.end() || next->applicationID != prior.applicationID ||
        next->highWaterVersionID < prior.highWaterVersionID ||
        next->conditionalGenesisEligible != prior.conditionalGenesisEligible) return false;
    if (next->highWaterVersionID == prior.highWaterVersionID &&
        (!next->artifactSHA256.equals(prior.artifactSHA256) || !next->planSHA256.equals(prior.planSHA256))) return false;
    if ((prior.initialConditionalDeploymentID || prior.highWaterVersionID != 1) &&
        (next->initialConditionalDeploymentID != prior.initialConditionalDeploymentID ||
         next->initialConditionalOperationID != prior.initialConditionalOperationID)) return false;
    ++next;
  }
  return true;
}

// v47 has exactly one tag per v36 row. Only a bound assignment carries
// the extra IDs. No second application index or separately ordered list.
template <typename S, typename Reservations>
static inline bool prodigyConditionalGenesisTail(S& serializer, Reservations& reservations)
{
  bool present = false;
  for (auto& reservation : reservations)
  {
    uint8_t tag = !reservation.conditionalGenesisEligible ? 0 : reservation.initialConditionalDeploymentID ? 2 : 1;
    serializer.value1b(tag);
    if (tag > 2) return false;
    if constexpr (!ProdigyPersistentSerializerIsWriter<std::remove_cvref_t<S>>::value)
      reservation.conditionalGenesisEligible = tag != 0;
    if (tag == 2)
    {
      serializer.value8b(reservation.initialConditionalDeploymentID);
      serializer.value8b(reservation.initialConditionalOperationID);
      if (!reservation.initialConditionalDeploymentID || !prodigyDeploymentVersionReservationValid(reservation)) return false;
    }
    present |= tag != 0;
  }
  return present;
}

// Records are canonical by strictly increasing sequence, every sequence was
// minted below the durable next sequence, and one member retires once.
static inline bool prodigyStatefulMemberRetirementsValid(const Vector<ProdigyStatefulMemberRetirement>& records,
                                                         uint64_t nextSequence)
{
  if (records.size() > prodigyStatefulMemberRetirementMaximumRecords || nextSequence == 0) return false;
  for (uint32_t index = 0; index < records.size(); ++index)
  {
    const auto& record = records[index];
    if (!prodigyStatefulMemberRetirementValid(record) || record.sequence >= nextSequence ||
        (index && records[index - 1].sequence >= record.sequence)) return false;
    for (uint32_t earlier = 0; earlier < index; ++earlier)
      if (records[earlier].containerUUID == record.containerUUID) return false;
  }
  return true;
}

// A container's recovery progress (ContainerTopic::recoveryProgress), and
// the Neuron's relay of it (NeuronTopic::containerRecoveryProgress). A fixed
// little-endian layout (ProdigyWire) so every SDK encodes it without a
// serializer. Nothing in it is store-specific.
enum class RecoveryPhase : uint8_t {
  starting = 0,
  seeding = 1,
  replaying = 2,
  growthCopy = 3,
  // Copy complete, waiting on its sources. A stall here is the sources'.
  waitingOnSources = 4,
  // Held, needs an operator. Valid in any container state.
  held = 200
};

constexpr static uint8_t prodigyRecoveryProgressVersion = 1;
constexpr static uint32_t prodigyRecoveryProgressReasonMaxBytes = 128;
constexpr static int64_t prodigyRecoveryProgressRelayIntervalMs = 1'000;

static inline bool prodigyRecoveryPhaseValid(uint8_t phase)
{
  return phase <= uint8_t(RecoveryPhase::waitingOnSources) || phase == uint8_t(RecoveryPhase::held);
}

static inline const char *prodigyRecoveryPhaseName(RecoveryPhase phase)
{
  switch (phase)
  {
    case RecoveryPhase::starting: return "starting";
    case RecoveryPhase::seeding: return "seeding";
    case RecoveryPhase::replaying: return "replaying";
    case RecoveryPhase::growthCopy: return "growthCopy";
    case RecoveryPhase::waitingOnSources: return "waitingOnSources";
    case RecoveryPhase::held: return "held";
  }
  return "unknown";
}

class ProdigyRecoveryProgress {
public:
  uint8_t version = prodigyRecoveryProgressVersion;
  RecoveryPhase phase = RecoveryPhase::starting;
  uint64_t value = 0;
  uint64_t total = 0; // 0 = unknown
  String reason;      // required for held, empty otherwise

  bool held(void) const
  {
    return phase == RecoveryPhase::held;
  }

  // A higher phase, or the same phase with a strictly larger value.
  bool advancesFrom(const ProdigyRecoveryProgress& previous) const
  {
    return uint8_t(phase) > uint8_t(previous.phase) || (phase == previous.phase && value > previous.value);
  }

  bool operator==(const ProdigyRecoveryProgress& other) const
  {
    return version == other.version && phase == other.phase && value == other.value && total == other.total &&
        reason.equals(other.reason);
  }
};

static inline bool prodigyRecoveryProgressValid(const ProdigyRecoveryProgress& progress)
{
  if (progress.version != prodigyRecoveryProgressVersion || !prodigyRecoveryPhaseValid(uint8_t(progress.phase)) ||
      progress.reason.size() > prodigyRecoveryProgressReasonMaxBytes) return false;
  return progress.held() ? progress.reason.size() > 0 : progress.reason.size() == 0;
}

// The notice Neuron forwards to a surviving member, and that member's
// acknowledgement. Both are fixed little-endian layouts (ProdigyWire) so
// every SDK decodes them without a serializer. The container-facing notice
// (version 2) names only members; Brain hands Neuron the recipient's own
// application and deployment beside it (ProdigyStatefulMemberRetirementControl).
constexpr static uint8_t prodigyStatefulMemberRetirementNoticeVersion = 2;
constexpr static uint8_t prodigyStatefulMemberRetirementAckVersion = 1;
// version, sequence, containerUUID, address, shardGroup,
// replacementContainerUUID, replacementAddress
constexpr static uint32_t prodigyStatefulMemberRetirementNoticeBytes = 1 + 8 + 16 + 16 + 4 + 16 + 16;
constexpr static uint32_t prodigyStatefulMemberRetirementAckBytes = 1 + 8 + 16;
// applicationID, deploymentID, then the notice
constexpr static uint32_t prodigyStatefulMemberRetirementControlBytes = 2 + 8 + prodigyStatefulMemberRetirementNoticeBytes;

class ProdigyStatefulMemberRetirementNotice {
public:
  uint8_t version = prodigyStatefulMemberRetirementNoticeVersion;
  uint64_t sequence = 0;
  uint128_t containerUUID = 0;
  uint128_t address = 0;
  uint32_t shardGroup = 0;
  uint128_t replacementContainerUUID = 0;
  uint128_t replacementAddress = 0;

  bool operator==(const ProdigyStatefulMemberRetirementNotice&) const = default;
};

// Brain to Neuron only: the notice plus the application and deployment whose
// members may receive it.
class ProdigyStatefulMemberRetirementControl {
public:
  uint16_t applicationID = 0;
  uint64_t deploymentID = 0;
  ProdigyStatefulMemberRetirementNotice notice;

  bool operator==(const ProdigyStatefulMemberRetirementControl&) const = default;
};

class ProdigyStatefulMemberRetirementAck {
public:
  uint8_t version = prodigyStatefulMemberRetirementAckVersion;
  uint64_t sequence = 0;
  uint128_t containerUUID = 0;

  bool operator==(const ProdigyStatefulMemberRetirementAck&) const = default;
};

static inline bool prodigyStatefulMemberRetirementNoticeValid(const ProdigyStatefulMemberRetirementNotice& notice)
{
  return notice.version == prodigyStatefulMemberRetirementNoticeVersion && notice.sequence != 0 &&
      notice.sequence != UINT64_MAX && notice.containerUUID != 0 &&
      notice.replacementContainerUUID != notice.containerUUID &&
      (notice.replacementContainerUUID != 0 || notice.replacementAddress == 0);
}

static inline bool prodigyStatefulMemberRetirementControlValid(const ProdigyStatefulMemberRetirementControl& control)
{
  return control.applicationID != 0 && uint16_t(control.deploymentID >> 48) == control.applicationID &&
      prodigyStatefulMemberRetirementNoticeValid(control.notice);
}

static inline bool prodigyStatefulMemberRetirementAckValid(const ProdigyStatefulMemberRetirementAck& ack)
{
  return ack.version == prodigyStatefulMemberRetirementAckVersion && ack.sequence != 0 &&
      ack.sequence != UINT64_MAX && ack.containerUUID != 0;
}

static inline ProdigyStatefulMemberRetirementControl prodigyStatefulMemberRetirementControlFor(
    const ProdigyStatefulMemberRetirement& record)
{
  ProdigyStatefulMemberRetirementControl control = {};
  control.applicationID = record.applicationID;
  control.deploymentID = record.deploymentID;
  control.notice.sequence = record.sequence;
  control.notice.containerUUID = record.containerUUID;
  control.notice.address = record.address;
  control.notice.shardGroup = record.shardGroup;
  control.notice.replacementContainerUUID = record.replacementContainerUUID;
  control.notice.replacementAddress = record.replacementAddress;
  return control;
}

// The serial rollout coordinator's durable record (master-authority v34
// tail). The coordinating master writes it with every durable progress batch,
// so a Brain promoted after the coordinator fails knows which operation was in
// flight, from which bundle to which, and which Brains and workers it covers.
// Peer echoes, send credits and the bundle payload stay process-local.
enum class ProdigyUpgradeRolloutCoordinatorPhase : uint8_t {
  none = 0,
  workers = 1,
  bundleStaging = 2,
  followers = 3,
  masterTransfer = 4,
};

constexpr static uint32_t prodigyUpgradeRolloutCoordinatorMaximumMembers = 4096;

class ProdigyUpgradeRolloutCoordinatorRecord {
public:
  uint128_t operationID = 0;
  String sourceBundleSHA256;
  String targetBundleSHA256;
  // The Brain that ran this phase and its boot identity.
  uint128_t coordinatorUUID = 0;
  int64_t coordinatorBootNs = 0;
  uint8_t phase = 0;
  // Sorted, unique. Every Brain of the rollout other than its coordinator.
  Vector<uint128_t> followerBrainUUIDs;
  // Sorted, unique subsets of followerBrainUUIDs and workerMachineUUIDs.
  Vector<uint128_t> readyFollowerBrainUUIDs;
  Vector<uint128_t> workerMachineUUIDs;
  Vector<uint128_t> workerStateUploadedMachineUUIDs;

  bool empty(void) const
  {
    return operationID == 0 && sourceBundleSHA256.empty() && targetBundleSHA256.empty() && coordinatorUUID == 0 &&
        coordinatorBootNs == 0 && phase == 0 && followerBrainUUIDs.empty() && readyFollowerBrainUUIDs.empty() &&
        workerMachineUUIDs.empty() && workerStateUploadedMachineUUIDs.empty();
  }

  bool workersComplete(void) const { return workerStateUploadedMachineUUIDs.size() == workerMachineUUIDs.size(); }

  bool operator==(const ProdigyUpgradeRolloutCoordinatorRecord& other) const
  {
    return operationID == other.operationID && sourceBundleSHA256.equals(other.sourceBundleSHA256) &&
        targetBundleSHA256.equals(other.targetBundleSHA256) && coordinatorUUID == other.coordinatorUUID &&
        coordinatorBootNs == other.coordinatorBootNs && phase == other.phase &&
        followerBrainUUIDs == other.followerBrainUUIDs && readyFollowerBrainUUIDs == other.readyFollowerBrainUUIDs &&
        workerMachineUUIDs == other.workerMachineUUIDs &&
        workerStateUploadedMachineUUIDs == other.workerStateUploadedMachineUUIDs;
  }
  bool operator!=(const ProdigyUpgradeRolloutCoordinatorRecord& other) const { return !(*this == other); }
};

template <typename S>
static void serialize(S&& serializer, ProdigyUpgradeRolloutCoordinatorRecord& record)
{
  serializer.value16b(record.operationID);
  serializer.text1b(record.sourceBundleSHA256, 64);
  serializer.text1b(record.targetBundleSHA256, 64);
  serializer.value16b(record.coordinatorUUID);
  serializer.value8b(record.coordinatorBootNs);
  serializer.value1b(record.phase);
  auto uuids = [&](Vector<uint128_t>& values) {
    serializer.container(values, prodigyUpgradeRolloutCoordinatorMaximumMembers,
        [](auto& nested, uint128_t& uuid) { nested.value16b(uuid); });
  };
  uuids(record.followerBrainUUIDs);
  uuids(record.readyFollowerBrainUUIDs);
  uuids(record.workerMachineUUIDs);
  uuids(record.workerStateUploadedMachineUUIDs);
}

static inline bool prodigyUpgradeRolloutCoordinatorRecordValid(const ProdigyUpgradeRolloutCoordinatorRecord& record)
{
  if (record.empty()) return true;
  const auto canonical = [](const Vector<uint128_t>& values) {
    for (uint32_t index = 0; index < values.size(); ++index)
      if (values[index] == 0 || (index && values[index - 1] >= values[index])) return false;
    return true;
  };
  const auto subset = [](const Vector<uint128_t>& part, const Vector<uint128_t>& whole) {
    return std::all_of(part.begin(), part.end(), [&](uint128_t uuid) {
      return std::binary_search(whole.begin(), whole.end(), uuid);
    });
  };
  return record.operationID != 0 && prodigyIsSHA256HexDigest(record.sourceBundleSHA256) &&
      prodigyIsSHA256HexDigest(record.targetBundleSHA256) &&
      !record.sourceBundleSHA256.equals(record.targetBundleSHA256) && record.coordinatorUUID != 0 &&
      record.coordinatorBootNs > 0 && record.phase >= uint8_t(ProdigyUpgradeRolloutCoordinatorPhase::workers) &&
      record.phase <= uint8_t(ProdigyUpgradeRolloutCoordinatorPhase::masterTransfer) &&
      canonical(record.followerBrainUUIDs) && canonical(record.readyFollowerBrainUUIDs) &&
      canonical(record.workerMachineUUIDs) && canonical(record.workerStateUploadedMachineUUIDs) &&
      !std::binary_search(record.followerBrainUUIDs.begin(), record.followerBrainUUIDs.end(), record.coordinatorUUID) &&
      subset(record.readyFollowerBrainUUIDs, record.followerBrainUUIDs) &&
      subset(record.workerStateUploadedMachineUUIDs, record.workerMachineUUIDs);
}

// An awaited launch already received a missed-health report. The absolute
// wall-clock expiry survives a Brain takeover on a different machine.
struct ProdigyLateLaunchHealthGrace {
  uint128_t containerUUID = 0;
  uint64_t deploymentID = 0;
  int64_t dueAtMs = 0;

  bool operator==(const ProdigyLateLaunchHealthGrace&) const = default;
};

inline constexpr size_t prodigyLateLaunchHealthGraceMaximumRecords = 65536;
inline constexpr size_t prodigyServedDeploymentMaximumRecords = 65536;

template <typename S>
static void serialize(S&& serializer, ProdigyLateLaunchHealthGrace& grace)
{
  serializer.value16b(grace.containerUUID);
  serializer.value8b(grace.deploymentID);
  serializer.value8b(grace.dueAtMs);
}

class ProdigyMasterAuthorityRuntimeState {
public:

  uint64_t generation = 0;
  bool hasCompletedInitialMasterElection = false;
  ProdigyTransportTLSAuthority transportTLSAuthority;
  uint64_t nextMintedClientTlsGeneration = 1;
  uint64_t nextTlsResumptionGeneration = 1;
  uint64_t nextPendingAddMachinesOperationID = 1;
  uint64_t nextPendingElasticAddressOperationID = 1;
  uint64_t nextDNSIntentRevision = 1;
  ProdigyResumptionRegistry::SnapshotMap tlsResumptionSnapshotsByWormhole;
  Vector<ProdigyPendingAddMachinesOperation> pendingAddMachinesOperations;
  Vector<ProdigyPendingAddMachinesProvisioningIntent> pendingAddMachinesProvisioningIntents;
  Vector<ProdigyPendingAutonomousProvisioningOperation> pendingAutonomousProvisioningOperations;
  Vector<ProdigyPendingElasticAddressAssignment> pendingElasticAddressAssignments;
  Vector<ProdigyPendingElasticAddressRelease> pendingElasticAddressReleases;
  Vector<ProdigyStatefulWorkerTopologyUpgradeOperation> statefulWorkerTopologyUpgradeOperations;
  Vector<ProdigyStatefulServingAuthority> statefulServingAuthorities;
  Vector<ProdigyDeferredStatefulScaleIntent> deferredStatefulScaleIntents;
  // Version-31 tail: in-flight same-container updates, canonical by member.
  Vector<ProdigyStatefulInPlaceUpdateOperation> statefulInPlaceUpdates;
  // Version-32 tail: autoscaled stateless targets and promotion clocks.
  Vector<ProdigyStatelessAutoscaleState> statelessAutoscaleStates;
  // Version-35 tail: the holder and generation of every single-holder service
  // number, canonical by service.
  Vector<ProdigySingleHolderRecord> singleHolders;
  // Version-36 tail: per-application deployment version high-water marks,
  // canonical by application ID.
  Vector<ProdigyDeploymentVersionReservation> deploymentVersionReservations;
  // Version-38 tail: the cluster half of the Mothership management endpoint.
  // Replicated to every Brain with this record; persistence moves its two
  // secrets (cluster static private key, PSK) into the snapshot sidecar.
  MothershipManagementEndpointConfig mothershipManagementEndpoint;
  // Held launches follow the endpoint in v38, canonical by container UUID.
  Vector<ProdigyLateLaunchHealthGrace> lateLaunchHealthGraces;
  // Then every deployment that has completed a rollout, ascending.  Known
  // says the list is complete; without it (an older record, or one a Brain
  // that cannot decode v38 kept from replicating) it is only a lower bound.
  Vector<uint64_t> servedDeployments;
  bool servedDeploymentHistoryKnown = false;
  Vector<ApiCredentialExpiryNotice> apiCredentialExpiryNotices;
  // Version 46, strictly ordered by operation UUID.
  Vector<ProdigyMachineBudgetReceipt> machineBudgetReceipts;
  Vector<ProdigyManagedMachineSchema> machineSchemas;
  Vector<RoutableResourceLease> routableResourceLeases;
  Vector<PublicTlsCertificateState> publicTlsCertificates;
  Vector<PrivateTlsVaultLifecycleState> privateTlsVaultLifecycles;
  bytell_hash_map<uint64_t, TaskExecutionRecord> taskExecutions;
  ProdigyPersistentUpdateSelfState updateSelf;
  // Version-six master-authority tail.  This registry is deliberately separate
  // from positional DeploymentPlan bytes.
  Vector<ProdigyDeploymentPlacementPolicy> deploymentPlacementPolicies;
  // Zero is the pre-v21 unlimited follower behavior. Explicit requests use
  // one or two and persist their durable transition/readiness checkpoints.
  uint8_t updateSelfFollowerConcurrency = 0;
  Vector<uint128_t> updateSelfFollowerTransitionIssuedPeerKeys;
  Vector<uint128_t> updateSelfFollowerReadyPeerKeys;
  // Durable container-network identity. Entries are canonical by machine UUID
  // and retained after retirement so a 24-bit prefix is never reassigned.
  Vector<ProdigyMachineFragmentAssignment> machineFragmentAssignments;
  // Public enrollment ledger; its one authority root is in the snapshot sidecar.
  Vector<ProdigyTransportCredentialEnrollment> transportCredentialEnrollments;
  Vector<ProdigyTransportCredentialEnrollmentOperation> transportCredentialEnrollmentOperations;
  // Version-33 tail: durable permanent-retirement notices for stateful
  // members and the next cluster-wide notice sequence.
  uint64_t nextStatefulMemberRetirementSequence = 1;
  Vector<ProdigyStatefulMemberRetirement> statefulMemberRetirements;
  // Version-34 tail: the serial rollout coordinator record.
  ProdigyUpgradeRolloutCoordinatorRecord upgradeRolloutCoordinator;
  // Version-45 tail: in-place resize adoption per member and the next
  // cluster-wide deltaID.
  uint64_t nextResizeDeltaID = 1;
  Vector<ProdigyResizeAdoptionRecord> resizeAdoptions;
  // Never serialized in this public runtime record. Persistence extracts it to
  // ProdigyPersistentBrainSnapshotSecrets before writing the snapshot.
  ProdigyTransportCredentialAuthorityRoot transportCredentialAuthorityRoot;

  bool operator==(const ProdigyMasterAuthorityRuntimeState& other) const
  {
    if (generation != other.generation || hasCompletedInitialMasterElection != other.hasCompletedInitialMasterElection || transportTLSAuthority != other.transportTLSAuthority || nextMintedClientTlsGeneration != other.nextMintedClientTlsGeneration || nextTlsResumptionGeneration != other.nextTlsResumptionGeneration || nextPendingAddMachinesOperationID != other.nextPendingAddMachinesOperationID || nextPendingElasticAddressOperationID != other.nextPendingElasticAddressOperationID || nextDNSIntentRevision != other.nextDNSIntentRevision || tlsResumptionSnapshotsByWormhole.size() != other.tlsResumptionSnapshotsByWormhole.size() || pendingAddMachinesOperations.size() != other.pendingAddMachinesOperations.size() || pendingAddMachinesProvisioningIntents.size() != other.pendingAddMachinesProvisioningIntents.size() || pendingAutonomousProvisioningOperations.size() != other.pendingAutonomousProvisioningOperations.size() || pendingElasticAddressAssignments.size() != other.pendingElasticAddressAssignments.size() || pendingElasticAddressReleases.size() != other.pendingElasticAddressReleases.size() || statefulWorkerTopologyUpgradeOperations.size() != other.statefulWorkerTopologyUpgradeOperations.size() || statefulServingAuthorities.size() != other.statefulServingAuthorities.size() || deferredStatefulScaleIntents.size() != other.deferredStatefulScaleIntents.size() || apiCredentialExpiryNotices.size() != other.apiCredentialExpiryNotices.size() || machineSchemas.size() != other.machineSchemas.size() || routableResourceLeases.size() != other.routableResourceLeases.size() || publicTlsCertificates.size() != other.publicTlsCertificates.size() || privateTlsVaultLifecycles.size() != other.privateTlsVaultLifecycles.size() || taskExecutions.size() != other.taskExecutions.size() || updateSelf != other.updateSelf || updateSelfFollowerConcurrency != other.updateSelfFollowerConcurrency || updateSelfFollowerTransitionIssuedPeerKeys != other.updateSelfFollowerTransitionIssuedPeerKeys || updateSelfFollowerReadyPeerKeys != other.updateSelfFollowerReadyPeerKeys ||
        prodigyDeploymentPlacementPoliciesEqual(deploymentPlacementPolicies, other.deploymentPlacementPolicies) == false ||
        machineFragmentAssignments != other.machineFragmentAssignments ||
        statelessAutoscaleStates.size() != other.statelessAutoscaleStates.size() ||
        nextStatefulMemberRetirementSequence != other.nextStatefulMemberRetirementSequence ||
        statefulMemberRetirements != other.statefulMemberRetirements ||
        upgradeRolloutCoordinator != other.upgradeRolloutCoordinator ||
        nextResizeDeltaID != other.nextResizeDeltaID || resizeAdoptions != other.resizeAdoptions ||
        deploymentVersionReservations != other.deploymentVersionReservations ||
        machineBudgetReceipts != other.machineBudgetReceipts ||
        (mothershipManagementEndpoint == other.mothershipManagementEndpoint) == false ||
        lateLaunchHealthGraces != other.lateLaunchHealthGraces ||
        servedDeployments != other.servedDeployments ||
        servedDeploymentHistoryKnown != other.servedDeploymentHistoryKnown ||
        transportCredentialEnrollments != other.transportCredentialEnrollments ||
        transportCredentialEnrollmentOperations.size() != other.transportCredentialEnrollmentOperations.size() ||
        transportCredentialAuthorityRoot.authorityEpoch != other.transportCredentialAuthorityRoot.authorityEpoch ||
        transportCredentialAuthorityRoot.keyEpoch != other.transportCredentialAuthorityRoot.keyEpoch ||
        transportCredentialAuthorityRoot.authorityGeneration != other.transportCredentialAuthorityRoot.authorityGeneration ||
        CRYPTO_memcmp(transportCredentialAuthorityRoot.root, other.transportCredentialAuthorityRoot.root,
                      ProdigyTransportCredentialAuthorityRootBytes) != 0)
    {
      return false;
    }
    for (uint32_t index = 0; index < transportCredentialEnrollmentOperations.size(); ++index)
    {
      const auto& left = transportCredentialEnrollmentOperations[index]; const auto& right = other.transportCredentialEnrollmentOperations[index];
      if (!(left == right)) return false;
    }

    for (const auto& [key, snapshot] : tlsResumptionSnapshotsByWormhole)
    {
      auto it = other.tlsResumptionSnapshotsByWormhole.find(key);
      if (it == other.tlsResumptionSnapshotsByWormhole.end() || prodigyTlsResumptionSnapshotsEqual(it->second, snapshot) == false)
      {
        return false;
      }
    }

    for (uint32_t index = 0; index < pendingAddMachinesOperations.size(); ++index)
    {
      if (pendingAddMachinesOperations[index] != other.pendingAddMachinesOperations[index])
      {
        return false;
      }
    }

    for (uint32_t index = 0; index < pendingAddMachinesProvisioningIntents.size(); ++index)
    {
      if (pendingAddMachinesProvisioningIntents[index] != other.pendingAddMachinesProvisioningIntents[index])
      {
        return false;
      }
    }

    for (uint32_t index = 0; index < pendingAutonomousProvisioningOperations.size(); ++index)
    {
      if (pendingAutonomousProvisioningOperations[index] != other.pendingAutonomousProvisioningOperations[index])
      {
        return false;
      }
    }

    for (uint32_t index = 0; index < pendingElasticAddressReleases.size(); ++index)
    {
      if (pendingElasticAddressReleases[index] != other.pendingElasticAddressReleases[index])
      {
        return false;
      }
    }

    for (uint32_t index = 0; index < pendingElasticAddressAssignments.size(); ++index)
    {
      if ((pendingElasticAddressAssignments[index] == other.pendingElasticAddressAssignments[index]) == false)
      {
        return false;
      }
    }

    for (uint32_t index = 0; index < statefulWorkerTopologyUpgradeOperations.size(); ++index)
    {
      if (statefulWorkerTopologyUpgradeOperations[index] != other.statefulWorkerTopologyUpgradeOperations[index])
      {
        return false;
      }
    }

    if (statefulInPlaceUpdates != other.statefulInPlaceUpdates) return false;
    for (uint32_t index = 0; index < statelessAutoscaleStates.size(); ++index)
    {
      if (statelessAutoscaleStates[index] != other.statelessAutoscaleStates[index]) return false;
    }
    if (singleHolders != other.singleHolders) return false;
    for (uint32_t index = 0; index < statefulServingAuthorities.size(); ++index)
    {
      if (statefulServingAuthorities[index] != other.statefulServingAuthorities[index]) return false;
    }

    for (uint32_t index = 0; index < deferredStatefulScaleIntents.size(); ++index)
    {
      if (deferredStatefulScaleIntents[index] != other.deferredStatefulScaleIntents[index])
      {
        return false;
      }
    }

    for (uint32_t index = 0; index < apiCredentialExpiryNotices.size(); ++index)
    {
      const auto& a = apiCredentialExpiryNotices[index];
      const auto& b = other.apiCredentialExpiryNotices[index];
      if (a.stableID != b.stableID ||
          a.applicationID != b.applicationID ||
          a.name.equals(b.name) == false ||
          a.provider.equals(b.provider) == false ||
          a.generation != b.generation ||
          a.deadlineMs != b.deadlineMs ||
          a.createdAtMs != b.createdAtMs ||
          a.severity != b.severity ||
          a.acknowledged != b.acknowledged ||
          a.resolved != b.resolved)
      {
        return false;
      }
    }

    for (uint32_t index = 0; index < machineSchemas.size(); ++index)
    {
      if (machineSchemas[index] != other.machineSchemas[index])
      {
        return false;
      }
    }

    for (uint32_t index = 0; index < routableResourceLeases.size(); ++index)
    {
      if ((routableResourceLeases[index] == other.routableResourceLeases[index]) == false)
      {
        return false;
      }
    }

    for (uint32_t index = 0; index < publicTlsCertificates.size(); ++index)
    {
      if (prodigyPublicTlsCertificateStatesEqual(publicTlsCertificates[index], other.publicTlsCertificates[index]) == false)
      {
        return false;
      }
    }

    for (uint32_t index = 0; index < privateTlsVaultLifecycles.size(); ++index)
    {
      if (prodigyPrivateTlsVaultLifecycleStatesEqual(privateTlsVaultLifecycles[index], other.privateTlsVaultLifecycles[index]) == false)
      {
        return false;
      }
    }

    for (const auto& [executionID, record] : taskExecutions)
    {
      auto otherIt = other.taskExecutions.find(executionID);
      if (otherIt == other.taskExecutions.end() || (record == otherIt->second) == false)
      {
        return false;
      }
    }

    return true;
  }

  bool operator!=(const ProdigyMasterAuthorityRuntimeState& other) const
  {
    return (*this == other) == false;
  }
};

class BrainReplicatedContainerRuntimeState;
class ProdigyServingRuntimeStates;

// Only the transition writer projects these local fields. The package and
// decoder continue to use the actual coordinator state and its peer keys.
struct ProdigyAuthorityRuntimeProjection {
  ProdigyPersistentUpdateSelfState updateSelf;
  uint8_t followerConcurrency = 0;
  Vector<uint128_t> emptyPeerKeys;
  bool canonicalElectionFrontier = false;
};

template <typename S, typename State>
static void prodigySerializeMasterAuthorityRuntimeState(
    S&& serializer,
    State& state,
    Vector<BrainReplicatedContainerRuntimeState> *containerRuntimeStates,
    ProdigyServingRuntimeStates *servingRuntimeStates,
    ProdigyAuthorityRuntimeProjection *projection = nullptr);

template <typename S>
static void serialize(S&& serializer, ProdigyMasterAuthorityRuntimeState& state)
{
  prodigySerializeMasterAuthorityRuntimeState(serializer, state, nullptr, nullptr);
}

class ProdigyMasterAuthorityStateTransitionAck {
public:

  uint64_t generation = 0;
  uint128_t peerUUID = 0;
  int64_t peerBootNs = 0;
  String transitionDigest;
};

template <typename S>
static void serialize(S&& serializer, ProdigyMasterAuthorityStateTransitionAck& ack)
{
  serializer.value8b(ack.generation);
  serializer.value16b(ack.peerUUID);
  serializer.value8b(ack.peerBootNs);
  serializer.text1b(ack.transitionDigest, 64);
}

class ProdigyMetricSample {
public:

  int64_t ms = 0;
  uint64_t deploymentID = 0;
  uint128_t containerUUID = 0;
  uint64_t metricKey = 0;
  float value = 0;

  bool operator==(const ProdigyMetricSample& other) const
  {
    return ms == other.ms && deploymentID == other.deploymentID && containerUUID == other.containerUUID && metricKey == other.metricKey && value == other.value;
  }

  bool operator!=(const ProdigyMetricSample& other) const
  {
    return (*this == other) == false;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyMetricSample& sample)
{
  serializer.value8b(sample.ms);
  serializer.value8b(sample.deploymentID);
  serializer.value16b(sample.containerUUID);
  serializer.value8b(sample.metricKey);
  serializer.value4b(sample.value);
}

template <typename S>
static void prodigySerializeMetricSamplesWide(S&& serializer, Vector<ProdigyMetricSample>& samples)
{
  serializer.container(samples, UINT32_MAX, [](auto& nested, ProdigyMetricSample& sample) {
    nested.object(sample);
  });
}

class ProdigyMetricSamplesSnapshot {
public:

  Vector<ProdigyMetricSample> samples;
};

template <typename S>
static void serialize(S&& serializer, ProdigyMetricSamplesSnapshot& snapshot)
{
  prodigySerializeMetricSamplesWide(serializer, snapshot.samples);
}

class Scaler {
public:

  enum class Direction : uint8_t {
    upscale = 0,
    downscale = 1
  };

  static constexpr uint32_t defaultMinEvaluationIntervalSeconds = 120;

  String name;
  double percentile = 0; // percentile in (0, 100]
  uint32_t lookbackSeconds;
  uint32_t minEvaluationIntervalSeconds = defaultMinEvaluationIntervalSeconds;
  double threshold;
  Direction direction = Direction::upscale; // some applications (like databases) might not downscale ever
  // A scaler has no bounds: it grows while its metric says so until the
  // cluster runs out of resources.  Floors are the plan's own stateless.nBase
  // and config resources, and a stateful application's current shard groups.
};

class ProdigyMetrics {
public:

  enum class Builtin : uint8_t {
    runtimeContainerCpuUtilPct = 1,
    runtimeContainerMemoryUtilPct = 2,
    runtimeContainerStorageUtilPct = 3,
    runtimeIngressQueueWaitComposite = 4,
    runtimeIngressHandlerComposite = 5
  };

  constexpr static uint32_t defaultNeuronCollectionCadenceMs = 5000;

  constexpr static const char *runtimeContainerCpuUtilPctName = "runtime.container.cpu_util_pct";
  constexpr static const char *runtimeContainerMemoryUtilPctName = "runtime.container.memory_util_pct";
  constexpr static const char *runtimeContainerStorageUtilPctName = "runtime.container.storage_util_pct";
  // Application measurements. Usable pressure is derived by Brain for a stateful plan.
  constexpr static const char *kvStorageAllocatedBytesName = "kv.storageAllocatedBytes";
  constexpr static const char *kvStorageGrantBytesName = "kv.storageGrantBytes";
  constexpr static const char *kvStorageWriteReserveBytesName = "kv.storageWriteReserveBytes";
  constexpr static const char *kvStorageUsablePressurePctName = "kv.storageUsablePressurePct";
  constexpr static const char *runtimeIngressQueueWaitCompositeName = "runtime.ingress.queue_wait_us.composite";
  constexpr static const char *runtimeIngressHandlerCompositeName = "runtime.ingress.handler_us.composite";
  // Reported for a container with a background child; never a scaling dimension.
  constexpr static const char *runtimeContainerBackgroundChildMemoryBytesName = "runtime.container.background_child.memory_bytes";
  constexpr static const char *runtimeContainerBackgroundPeakMemoryPctName = "runtime.container.background_child.peak_container_memory_pct";
  constexpr static const char *runtimeContainerBackgroundChildOOMKillsName = "runtime.container.background_child.oom_kills";
  constexpr static const char *runtimeStatefulTopologyCutoverReadyName = "runtime.stateful.topology.cutover.ready";
  constexpr static const char *runtimeStatefulTopologyCutoverSourceEpochName = "runtime.stateful.topology.cutover.source_epoch";
  constexpr static const char *runtimeStatefulTopologyCutoverTargetEpochName = "runtime.stateful.topology.cutover.target_epoch";

  static uint64_t stableMetricHash(const uint8_t *bytes, uint64_t length)
  {
    // Metric names must hash consistently across processes/machines.
    // Do not use randomized per-thread seeds here.
    uint64_t hash = 1'469'598'103'934'665'603ULL; // FNV-1a offset basis
    for (uint64_t i = 0; i < length; i++)
    {
      hash ^= uint64_t(bytes[i]);
      hash *= 1'099'511'628'211ULL; // FNV-1a prime
    }

    return hash;
  }

  static uint64_t metricKeyForName(const String& metricName)
  {
    return stableMetricHash(reinterpret_cast<const uint8_t *>(metricName.data()), uint64_t(metricName.size()));
  }

  static uint64_t metricKeyForName(const char *metricName)
  {
    if (metricName == nullptr)
    {
      return 0;
    }
    const uint8_t *bytes = reinterpret_cast<const uint8_t *>(metricName);
    uint64_t length = 0;
    while (bytes[length] != '\0')
    {
      length += 1;
    }
    return stableMetricHash(bytes, length);
  }

  static const char *nameForBuiltin(Builtin metric)
  {
    switch (metric)
    {
      case Builtin::runtimeContainerCpuUtilPct:
        return runtimeContainerCpuUtilPctName;
      case Builtin::runtimeContainerMemoryUtilPct:
        return runtimeContainerMemoryUtilPctName;
      case Builtin::runtimeContainerStorageUtilPct:
        return runtimeContainerStorageUtilPctName;
      case Builtin::runtimeIngressQueueWaitComposite:
        return runtimeIngressQueueWaitCompositeName;
      case Builtin::runtimeIngressHandlerComposite:
        return runtimeIngressHandlerCompositeName;
    }

    return nullptr;
  }

  static const char *nameForScalingDimension(ScalingDimension dimension)
  {
    switch (dimension)
    {
      case ScalingDimension::cpu:
        return runtimeContainerCpuUtilPctName;
      case ScalingDimension::memory:
        return runtimeContainerMemoryUtilPctName;
      case ScalingDimension::storage:
        return runtimeContainerStorageUtilPctName;
      case ScalingDimension::runtimeIngressQueueWaitComposite:
        return runtimeIngressQueueWaitCompositeName;
      case ScalingDimension::runtimeIngressHandlerComposite:
        return runtimeIngressHandlerCompositeName;
      default:
        break;
    }

    return nullptr;
  }

  static uint64_t keyForBuiltin(Builtin metric)
  {
    return metricKeyForName(nameForBuiltin(metric));
  }

  static uint64_t keyForScalingDimension(ScalingDimension dimension)
  {
    const char *metricName = nameForScalingDimension(dimension);
    if (metricName == nullptr)
    {
      return 0;
    }

    return metricKeyForName(metricName);
  }

  constexpr static uint64_t maskForScalingDimension(ScalingDimension dimension)
  {
    return (uint64_t(1) << uint8_t(dimension));
  }

  constexpr static bool maskHasScalingDimension(uint64_t mask, ScalingDimension dimension)
  {
    return (mask & maskForScalingDimension(dimension)) > 0;
  }

  static uint64_t runtimeContainerCpuUtilPctKey(void)
  {
    static const uint64_t key = keyForBuiltin(Builtin::runtimeContainerCpuUtilPct);
    return key;
  }

  static uint64_t runtimeContainerMemoryUtilPctKey(void)
  {
    static const uint64_t key = keyForBuiltin(Builtin::runtimeContainerMemoryUtilPct);
    return key;
  }

  static uint64_t runtimeContainerStorageUtilPctKey(void)
  {
    static const uint64_t key = keyForBuiltin(Builtin::runtimeContainerStorageUtilPct);
    return key;
  }

  static uint64_t kvStorageAllocatedBytesKey(void)
  {
    static const uint64_t key = metricKeyForName(kvStorageAllocatedBytesName);
    return key;
  }

  static uint64_t kvStorageGrantBytesKey(void)
  {
    static const uint64_t key = metricKeyForName(kvStorageGrantBytesName);
    return key;
  }

  static uint64_t kvStorageWriteReserveBytesKey(void)
  {
    static const uint64_t key = metricKeyForName(kvStorageWriteReserveBytesName);
    return key;
  }

  static uint64_t kvStorageUsablePressurePctKey(void)
  {
    static const uint64_t key = metricKeyForName(kvStorageUsablePressurePctName);
    return key;
  }

  static uint64_t runtimeContainerBackgroundChildMemoryBytesKey(void)
  {
    static const uint64_t key = metricKeyForName(runtimeContainerBackgroundChildMemoryBytesName);
    return key;
  }

  static uint64_t runtimeContainerBackgroundPeakMemoryPctKey(void)
  {
    static const uint64_t key = metricKeyForName(runtimeContainerBackgroundPeakMemoryPctName);
    return key;
  }

  static uint64_t runtimeContainerBackgroundChildOOMKillsKey(void)
  {
    static const uint64_t key = metricKeyForName(runtimeContainerBackgroundChildOOMKillsName);
    return key;
  }

  static uint64_t runtimeIngressQueueWaitCompositeKey(void)
  {
    static const uint64_t key = keyForBuiltin(Builtin::runtimeIngressQueueWaitComposite);
    return key;
  }

  static uint64_t runtimeIngressHandlerCompositeKey(void)
  {
    static const uint64_t key = keyForBuiltin(Builtin::runtimeIngressHandlerComposite);
    return key;
  }

  static uint64_t runtimeStatefulTopologyCutoverReadyKey(void)
  {
    static const uint64_t key = metricKeyForName(runtimeStatefulTopologyCutoverReadyName);
    return key;
  }

  static uint64_t runtimeStatefulTopologyCutoverSourceEpochKey(void)
  {
    static const uint64_t key = metricKeyForName(runtimeStatefulTopologyCutoverSourceEpochName);
    return key;
  }

  static uint64_t runtimeStatefulTopologyCutoverTargetEpochKey(void)
  {
    static const uint64_t key = metricKeyForName(runtimeStatefulTopologyCutoverTargetEpochName);
    return key;
  }
};

template <typename S>
static void serialize(S&& serializer, Scaler& scaler)
{
  serializer.text1b(scaler.name, UINT32_MAX);
  serializer.value8b(scaler.percentile);
  serializer.value4b(scaler.lookbackSeconds);
  serializer.value8b(scaler.threshold);
  // Only 0 and 1 were valid directions. Old controllers abstain from an
  // explicitly tagged rule; old minValue/maxValue bytes never opt in.
  constexpr uint8_t hasEvaluationInterval = 0x80;
  uint8_t direction = uint8_t(scaler.direction);
  uint32_t interval = 0;
  uint32_t reserved = 0;
  using Serializer = std::remove_cvref_t<S>;
  if constexpr (ProdigyPersistentSerializerIsWriter<Serializer>::value)
  {
    if (scaler.minEvaluationIntervalSeconds != Scaler::defaultMinEvaluationIntervalSeconds)
    {
      direction |= hasEvaluationInterval;
      interval = scaler.minEvaluationIntervalSeconds;
    }
  }
  serializer.value1b(direction);
  serializer.value4b(interval);
  serializer.value4b(reserved);
  if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
  {
    const bool tagged = (direction & hasEvaluationInterval) != 0;
    direction &= ~hasEvaluationInterval;
    if (direction > uint8_t(Scaler::Direction::downscale) || (tagged && reserved != 0))
    {
      serializer.adapter().error(bitsery::ReaderError::InvalidData);
      return;
    }
    scaler.direction = Scaler::Direction(direction);
    // A retired-word writer can preserve the tag while discarding the wait.
    // Keep that rule disabled until an authority supplies its interval
    // again; the autoscaler reports every such disabled rule.
    scaler.minEvaluationIntervalSeconds = tagged ? interval : Scaler::defaultMinEvaluationIntervalSeconds;
  }
}

class HorizontalScaler : public Scaler {
public:

  ApplicationLifetime lifetime; // we'll have threshold for surge and for base with varying lookback periods and statistical operations
};

template <typename S>
static void serialize(S&& serializer, HorizontalScaler& scaler)
{
  serialize(serializer, static_cast<Scaler&>(scaler));

  serializer.value1b(scaler.lifetime);
}

class VerticalScaler : public Scaler {
public:

  ScalingDimension resource;
  uint32_t increment = 0;
};

template <typename S>
static void serialize(S&& serializer, VerticalScaler& scaler)
{
  serialize(serializer, static_cast<Scaler&>(scaler));

  serializer.value1b(scaler.resource);
  serializer.value4b(scaler.increment);
}

// A pairing as Prodigy holds it: the internal service number plus the peer's
// identity, so a container can be told the peer by name.  The identity does
// not take part in equality: one pairing is its secret, address, service (and
// port), whatever name it was delivered under.
class SubscriptionPairing {
public:

  uint128_t secret;
  uint128_t address; // this is the address of the advertiser
  uint64_t service;
  uint16_t port; // the port on which the advertiser advertises this service
  uint32_t peerShardGroup = ProdigySDK::NoShardGroup; // the advertiser's own shard group
  String peerApplicationName; // the advertiser's application

  bool operator==(const SubscriptionPairing& other) const
  {
    return (secret == other.secret) && (address == other.address) && (service == other.service) && (port == other.port);
  }

  SubscriptionPairing() = default;
  SubscriptionPairing(uint128_t _secret, uint128_t _address, uint64_t _service, uint16_t _port)
      : secret(_secret),
        address(_address),
        service(_service),
        port(_port)
  {}
  SubscriptionPairing(uint128_t _secret, uint128_t _address, uint64_t _service, uint16_t _port,
                      uint32_t _peerShardGroup, const String& _peerApplicationName)
      : secret(_secret),
        address(_address),
        service(_service),
        port(_port),
        peerShardGroup(_peerShardGroup),
        peerApplicationName(_peerApplicationName)
  {}
};

template <typename S>
static void serialize(S&& serializer, SubscriptionPairing& pairing)
{
  serializer.value16b(pairing.secret);
  serializer.value16b(pairing.address);
  serializer.value8b(pairing.service);
  serializer.value2b(pairing.port);
  serializer.value4b(pairing.peerShardGroup);
  serializer.text1b(pairing.peerApplicationName, ProdigySDK::MaxApplicationNameBytes);
}

class AdvertisementPairing {
public:

  uint128_t secret;
  uint128_t address; // this is the address of the subscriber
  uint64_t service;
  uint32_t peerShardGroup = ProdigySDK::NoShardGroup; // the subscriber's own shard group
  String peerApplicationName; // the subscriber's application

  bool operator==(const AdvertisementPairing& other) const
  {
    return (secret == other.secret) && (address == other.address) && (service == other.service);
  }

  AdvertisementPairing() = default;
  AdvertisementPairing(uint128_t _secret, uint128_t _address, uint64_t _service)
      : secret(_secret),
        address(_address),
        service(_service)
  {}
  AdvertisementPairing(uint128_t _secret, uint128_t _address, uint64_t _service,
                       uint32_t _peerShardGroup, const String& _peerApplicationName)
      : secret(_secret),
        address(_address),
        service(_service),
        peerShardGroup(_peerShardGroup),
        peerApplicationName(_peerApplicationName)
  {}
};

template <typename S>
static void serialize(S&& serializer, AdvertisementPairing& pairing)
{
  serializer.value16b(pairing.secret);
  serializer.value16b(pairing.address);
  serializer.value8b(pairing.service);
  serializer.value4b(pairing.peerShardGroup);
  serializer.text1b(pairing.peerApplicationName, ProdigySDK::MaxApplicationNameBytes);
}

class ServiceBlueprint {
public:

  uint64_t service;
  ContainerState startAt;
  ContainerState stopAt;

  ServiceBlueprint(uint64_t _service, ContainerState _startAt, ContainerState _stopAt)
      : service(_service),
        startAt(_startAt),
        stopAt(_stopAt)
  {}
  ServiceBlueprint() = default;
};

static inline bool serviceBlueprintActiveAtContainerState(const ServiceBlueprint& blueprint, ContainerState state)
{
  switch (state)
  {
    case ContainerState::scheduled:
    case ContainerState::crashedRestarting:
      return blueprint.startAt == ContainerState::scheduled;
    case ContainerState::healthy:
      return blueprint.startAt == ContainerState::scheduled ||
             blueprint.startAt == ContainerState::healthy;
    default:
      return false;
  }
}

template <typename S>
static void serialize(S&& serializer, ServiceBlueprint& blueprint)
{
  serializer.value8b(blueprint.service);
  serializer.value1b(blueprint.startAt);
  serializer.value1b(blueprint.stopAt);
}

class Subscription : public ServiceBlueprint {
public:

  SubscriptionNature nature; // any, some, all

  Subscription(uint64_t _service, ContainerState _startAt, ContainerState _stopAt, SubscriptionNature _nature)
      : ServiceBlueprint(_service, _startAt, _stopAt),
        nature(_nature)
  {}
  Subscription() = default;
};

template <typename S>
static void serialize(S&& serializer, Subscription& subscription)
{
  serialize(serializer, static_cast<ServiceBlueprint&>(subscription));
  serializer.value1b(subscription.nature);
}

class Advertisement : public ServiceBlueprint {
public:

  uint16_t port; // if 0, chosen dynamically
  ServiceUserCapacity userCapacity;

  Advertisement(uint64_t _service, ContainerState _startAt, ContainerState _stopAt, uint16_t _port)
      : ServiceBlueprint(_service, _startAt, _stopAt),
        port(_port)
  {}
  Advertisement() = default;
};

template <typename S>
static void serialize(S&& serializer, Advertisement& advertisement)
{
  serialize(serializer, static_cast<ServiceBlueprint&>(advertisement));
  serializer.value2b(advertisement.port);
  serializer.object(advertisement.userCapacity);
}

class AssignedGPUDevice {
public:

  String vendor;
  String model;
  String busAddress;
  uint32_t memoryMB = 0;
};

enum class ContainerNetworkAccess : uint8_t {

  unrestricted = 0,
  declaredOnly = 1
};

template <typename S>
static void serialize(S&& serializer, AssignedGPUDevice& gpu)
{
  serializer.text1b(gpu.vendor, UINT32_MAX);
  serializer.text1b(gpu.model, UINT32_MAX);
  serializer.text1b(gpu.busAddress, UINT32_MAX);
  serializer.value4b(gpu.memoryMB);
}

// No stateless container outlives a stop by more than this. The stop topic is
// also the drain signal for a stateless container whose TCP wormholes are
// being withdrawn behind a successor: Neuron sends it only after every router
// has stopped admitting new flows, so the bound starts when the application
// can no longer receive new work. An application that keeps serving existing
// connections and never exits is killed when it expires, together with every
// process left in its cgroup, so it can neither hold a rollout nor linger.
// A shorter declared sTilKillable still applies; an unset one uses the bound.
constexpr static uint32_t prodigyStatelessStopTimeoutSeconds = 15;

// Prodigy publishes a container's wormholes, counts it healthy and only then
// replaces (and drains) its predecessor. A container that declares a TCP
// wormhole is therefore healthy only once Neuron has connected to each declared
// container port from inside the container's network namespace. Its own
// healthy report starts this bound; a container still not accepting on every
// such port when it expires is failed without restart, so its deployment fails
// by name and the predecessor keeps serving.
constexpr static uint32_t prodigyContainerTCPListenerProofTimeoutMs = 30'000;
constexpr static uint32_t prodigyContainerTCPListenerProbeIntervalMs = 250;

class ContainerPlan {
public:

  uint128_t uuid;
  ApplicationConfig config;
  String applicationName; // the container's own application; the Brain names it from its reservations
  bytell_hash_map<uint64_t, Subscription> subscriptions;
  bytell_hash_map<uint64_t, Advertisement> advertisements;
  bytell_hash_subvector<uint64_t, SubscriptionPairing> subscriptionPairings;
  bytell_hash_subvector<uint64_t, AdvertisementPairing> advertisementPairings;
  bool restartOnFailure;
  uint32_t taskAttemptNumber = 0;

  uint8_t fragment;
  Vector<Wormhole> wormholes;
  Vector<Whitehole> whiteholes;
  ContainerNetworkAccess networkAccess = ContainerNetworkAccess::unrestricted;
  bool useHostNetworkNamespace = false;
  Vector<IPPrefix> addresses; // directly assigned interface addresses; currently just the container-network IPv6
  Vector<uint32_t> assignedGPUMemoryMBs; // exact whole-GPU slots assigned to this container for accounting/restore
  Vector<AssignedGPUDevice> assignedGPUDevices; // physical GPU identity carried into the neuron runtime for namespace device injection

  // not used by neuron, but stored for safe keeping for when brain retires or ever crashes
  ApplicationLifetime lifetime; // brain will update this because canary -> reserved and surge -> reserved are possible
  ContainerState state; // neuron will update this itself
  bool runtimeReady = false; // neuron will update this itself
  int64_t createdAtMs;
  uint32_t shardGroup;
  uint32_t nShardGroups = 0;

  bool requiresDatacenterUniqueTag;
  bool isStateful = false;
  StatefulMeshRoles statefulMeshRoles;
  StatefulTopology statefulTopology;

  // Append-only seed authority. A zero protocolVersion is the explicit
  // absence until a seed is scheduled.
  ProdigyStatefulStoreSeedAuthority statefulStoreSeedAuthority = {.protocolVersion = 0};

  bool hasCredentialBundle = false;
  CredentialBundle credentialBundle;

  // How this member was created, not what its topology is: true only for a
  // member constructed from nothing (genesis) that has never reported
  // healthy. The first healthy report clears it for good, so a member that
  // has served and comes back empty must recover from its seeding peers
  // instead of serving an empty store as a writer.
  bool initialEmptyStoreAuthorized = false;

  // The member reported "held, needs an operator" (RecoveryPhase::held).
  // Set by its Neuron, replicated by the Brain, so a takeover keeps the
  // member out of decisions before the Neuron replays its frame.
  bool recoveryHeld = false;
  String recoveryHeldReason;
  int64_t recoveryHeldSinceMs = 0;

  // Local to the admitted Neuron spin. Never part of the serialized plan or its digest.
  uint64_t initialLaunchOperationID = 0;

  template <typename T>
  static bool extractFixedArgBounded(uint8_t *& cursor, uint8_t *terminal, T& value)
  {
    static_assert(std::is_trivially_copyable_v<T>);

    constexpr uintptr_t alignmentMask = uintptr_t(alignof(T) - 1);
    uintptr_t aligned = (reinterpret_cast<uintptr_t>(cursor) + alignmentMask) & ~alignmentMask;
    uint8_t *alignedCursor = reinterpret_cast<uint8_t *>(aligned);

    if (alignedCursor > terminal || (terminal - alignedCursor) < ptrdiff_t(sizeof(T)))
    {
      return false;
    }

    value = *reinterpret_cast<T *>(alignedCursor);
    cursor = alignedCursor + sizeof(T);
    return true;
  }

  bool updateAdvertisement(uint8_t *args, uint8_t *terminal)
  {
    // secret(16) address(16) service(8) [applicationID(2)] activate(1)
    AdvertisementPairing pairing;
    uint16_t applicationID = 0;
    bool activate;

    if (extractFixedArgBounded(args, terminal, pairing.secret) == false)
    {
      return false;
    }
    if (extractFixedArgBounded(args, terminal, pairing.address) == false)
    {
      return false;
    }
    if (extractFixedArgBounded(args, terminal, pairing.service) == false)
    {
      return false;
    }

    // Backward/forward compatibility:
    // some senders include applicationID before activate, others do not.
    if (terminal - args >= ptrdiff_t(sizeof(uint16_t) + sizeof(bool)))
    {
      if (extractFixedArgBounded(args, terminal, applicationID) == false)
      {
        return false;
      }
    }

    if (extractFixedArgBounded(args, terminal, activate) == false)
    {
      return false;
    }
    (void)applicationID;

    return applyAdvertisementPairing(pairing, activate);
  }

  // A re-delivered pairing keeps its place; only a known peer identity
  // replaces the one held.
  template <typename Pairing>
  static void refreshPairingIdentity(bytell_hash_subvector<uint64_t, Pairing>& pairings, const Pairing& pairing)
  {
    if (pairing.peerApplicationName.size() == 0) return;
    auto it = pairings.find(pairing.service);
    if (it == pairings.end()) return;
    for (Pairing& existing : it->second)
    {
      if (existing == pairing)
      {
        existing.peerShardGroup = pairing.peerShardGroup;
        existing.peerApplicationName = pairing.peerApplicationName;
      }
    }
  }

  // The held record of a pairing, so a withdrawal that names only the
  // capability can still tell the container which peer it was.
  template <typename Pairing>
  static const Pairing *findPairing(const bytell_hash_subvector<uint64_t, Pairing>& pairings, const Pairing& pairing)
  {
    auto it = pairings.map.find(pairing.service);
    if (it == pairings.map.end()) return nullptr;
    for (const Pairing& existing : it->second)
    {
      if (existing == pairing) return &existing;
    }
    return nullptr;
  }

  bool applyAdvertisementPairing(const AdvertisementPairing& pairing, bool activate)
  {
    if (activate)
    {
      bool replaced = false;
      if (auto existingIt = advertisementPairings.find(pairing.service); existingIt != advertisementPairings.end())
      {
        Vector<AdvertisementPairing>& existing = existingIt->second;
        for (auto it = existing.begin(); it != existing.end();)
        {
          // Treat address+service as the stable endpoint identity for advertisements.
          // If a reconnect rotates secret without a prior deactivate, replace stale entry.
          if (it->address == pairing.address &&
              it->service == pairing.service &&
              it->secret != pairing.secret)
          {
            it = existing.erase(it);
            replaced = true;
          }
          else
          {
            ++it;
          }
        }
      }

      if (advertisementPairings.hasEntryFor(pairing.service, pairing) == false)
      {
        advertisementPairings.insert(pairing.service, pairing);
        return true;
      }

      refreshPairingIdentity(advertisementPairings, pairing);
      return replaced;
    }

    bool erased = false;
    while (advertisementPairings.eraseEntry(pairing.service, pairing))
    {
      erased = true;
    }

    return erased;
  }

  bool updateSubscription(uint8_t *args, uint8_t *terminal)
  {
    // secret(16) address(16) service(8) port(2) [applicationID(2)] activate(1)
    SubscriptionPairing pairing;
    uint16_t applicationID = 0;
    bool activate;

    if (extractFixedArgBounded(args, terminal, pairing.secret) == false)
    {
      return false;
    }
    if (extractFixedArgBounded(args, terminal, pairing.address) == false)
    {
      return false;
    }
    if (extractFixedArgBounded(args, terminal, pairing.service) == false)
    {
      return false;
    }
    if (extractFixedArgBounded(args, terminal, pairing.port) == false)
    {
      return false;
    }

    // Backward/forward compatibility:
    // some senders include applicationID before activate, others do not.
    if (terminal - args >= ptrdiff_t(sizeof(uint16_t) + sizeof(bool)))
    {
      if (extractFixedArgBounded(args, terminal, applicationID) == false)
      {
        return false;
      }
    }

    if (extractFixedArgBounded(args, terminal, activate) == false)
    {
      return false;
    }
    (void)applicationID;

    return applySubscriptionPairing(pairing, activate);
  }

  bool applySubscriptionPairing(const SubscriptionPairing& pairing, bool activate)
  {
    if (activate)
    {
      bool replaced = false;
      if (auto existingIt = subscriptionPairings.find(pairing.service); existingIt != subscriptionPairings.end())
      {
        Vector<SubscriptionPairing>& existing = existingIt->second;
        for (auto it = existing.begin(); it != existing.end();)
        {
          // Treat address+service+port as the stable endpoint identity for subscriptions.
          // If a reconnect rotates secret without a prior deactivate, replace stale entry.
          if (it->address == pairing.address &&
              it->service == pairing.service &&
              it->port == pairing.port &&
              it->secret != pairing.secret)
          {
            it = existing.erase(it);
            replaced = true;
          }
          else
          {
            ++it;
          }
        }
      }

      if (subscriptionPairings.hasEntryFor(pairing.service, pairing) == false)
      {
        subscriptionPairings.insert(pairing.service, pairing);
        return true;
      }

      refreshPairingIdentity(subscriptionPairings, pairing);
      return replaced;
    }

    bool erased = false;
    while (subscriptionPairings.eraseEntry(pairing.service, pairing))
    {
      erased = true;
    }

    return erased;
  }

  void prepareForRestartSchedule(void)
  {
    state = ContainerState::scheduled;
  }

  bool usesSharedCPUs(void) const
  {
    return applicationUsesSharedCPUs(config);
  }
  bool usesIsolatedCPUs(void) const
  {
    return usesSharedCPUs() == false;
  }
  uint32_t logicalCores(void) const
  {
    return config.nLogicalCores;
  }
  uint32_t memoryMB(void) const
  {
    return config.memoryMB;
  }
  uint32_t filesystemMB(void) const
  {
    return config.filesystemMB;
  }
  uint32_t stopTimeoutSeconds(void) const
  {
    if (config.type == ApplicationType::stateless && isStateful == false)
    {
      return (config.sTilKillable == 0 || config.sTilKillable > prodigyStatelessStopTimeoutSeconds)
          ? prodigyStatelessStopTimeoutSeconds
          : config.sTilKillable;
    }
    return config.sTilKillable;
  }
};

template <typename S>
static void serialize(S&& serializer, ContainerPlan& plan)
{
  serializer.value16b(plan.uuid);
  serializer.object(plan.config);

  serializer.ext(plan.subscriptions, bitsery::ext::BytellHashMap {}, [](S& serializer, uint64_t& service, Subscription& subscription) {
    serializer.value8b(service);
    serializer.object(subscription);
  });

  serializer.ext(plan.advertisements, bitsery::ext::BytellHashMap {}, [](S& serializer, uint64_t& service, Advertisement& advertisement) {
    serializer.value8b(service);
    serializer.object(advertisement);
  });

  serializer.ext(plan.subscriptionPairings, bitsery::ext::BytellHashSubvector {}, [](S& serializer, uint64_t& service, Vector<SubscriptionPairing>& pairings) {
    serializer.value8b(service);
    serializer.container(pairings, UINT32_MAX);
  });

  serializer.ext(plan.advertisementPairings, bitsery::ext::BytellHashSubvector {}, [](S& serializer, uint64_t& service, Vector<AdvertisementPairing>& pairings) {
    serializer.value8b(service);
    serializer.container(pairings, UINT32_MAX);
  });

  serializer.value1b(plan.restartOnFailure);
  serializer.value4b(plan.taskAttemptNumber);
  serializer.value1b(plan.fragment);
  (void)prodigySerializeRetiredSystemContainerPlan(serializer);
  serializer.object(plan.wormholes);
  serializer.object(plan.whiteholes);
  serializer.value1b(plan.networkAccess);
  serializer.value1b(plan.useHostNetworkNamespace);
  serializer.object(plan.addresses);
  serializer.object(plan.assignedGPUMemoryMBs);
  serializer.object(plan.assignedGPUDevices);

  serializer.value1b(plan.lifetime);
  serializer.value1b(plan.state);
  serializer.value1b(plan.runtimeReady);
  serializer.value8b(plan.createdAtMs);
  serializer.value4b(plan.shardGroup);
  serializer.value4b(plan.nShardGroups);

  serializer.value1b(plan.requiresDatacenterUniqueTag);
  serializer.value1b(plan.isStateful);
  serializer.object(plan.statefulMeshRoles);
  serializer.object(plan.statefulTopology);
  // The retired data-authority client-port tail followed reserved4 topologies,
  // which no longer decode.
  serializer.value1b(plan.hasCredentialBundle);
  serializer.object(plan.credentialBundle);
  serializer.text1b(plan.applicationName, ProdigySDK::MaxApplicationNameBytes);
  serializer.value1b(plan.initialEmptyStoreAuthorized);
  serializer.value1b(plan.recoveryHeld);
  serializer.text1b(plan.recoveryHeldReason, prodigyRecoveryProgressReasonMaxBytes);
  serializer.value8b(plan.recoveryHeldSinceMs);
}

class NeuronContainerMetricPolicy {
public:

  uint64_t scalingDimensionsMask = 0;
  uint32_t metricsCadenceMs = 0;
};

template <typename S>
static void serialize(S&& serializer, NeuronContainerMetricPolicy& policy)
{
  serializer.value8b(policy.scalingDimensionsMask);
  serializer.value4b(policy.metricsCadenceMs);
}

class NeuronContainerBootstrap {
public:

  ContainerPlan plan;
  NeuronContainerMetricPolicy metricPolicy;
};

template <typename S>
static void serialize(S&& serializer, NeuronContainerBootstrap& bootstrap)
{
  serializer.object(bootstrap.plan);
  serializer.object(bootstrap.metricPolicy);
  // A trailing tail was the retired global single-writer membership. A
  // bootstrap carrying it must never launch, so it fails closed.
  if constexpr (requires { serializer.adapter().isCompletedSuccessfully(); })
    if (!serializer.adapter().isCompletedSuccessfully())
      serializer.adapter().error(bitsery::ReaderError::InvalidData);
}

class BrainReplicatedContainerRuntimeState {
public:

  uint128_t machineUUID = 0;
  uint32_t machinePrivate4 = 0;
  ContainerPlan plan;
  uint16_t runtimeLogicalCores = 0;
  uint32_t runtimeMemoryMB = 0;
  uint32_t runtimeStorageMB = 0;
  String wormholeRuntimeRevision;
  String wormholeRuntimeDesired;
  Vector<uint32_t> wormholeRuntimePendingMachines;
  Vector<uint32_t> wormholeRuntimeFailedMachines;
  String wormholeRuntimeFailure;
  bool wormholeRuntimeFailureSuppressedReady = false;
};

template <typename S>
static void serialize(S&& serializer, BrainReplicatedContainerRuntimeState& state)
{
  serializer.value16b(state.machineUUID);
  serializer.value4b(state.machinePrivate4);
  serializer.object(state.plan);
  serializer.value2b(state.runtimeLogicalCores);
  serializer.value4b(state.runtimeMemoryMB);
  serializer.value4b(state.runtimeStorageMB);
  serializer.text1b(state.wormholeRuntimeRevision, 64);
  serializer.text1b(state.wormholeRuntimeDesired, SwitchboardWormholeOperation::maximumDesiredBytes);
  serializer.object(state.wormholeRuntimePendingMachines);
  serializer.object(state.wormholeRuntimeFailedMachines);
  serializer.text1b(state.wormholeRuntimeFailure, 4096);
  serializer.value1b(state.wormholeRuntimeFailureSuppressedReady);
}

// Validate the paired assignment while its temporary serving proof exists.
// A retired cohort leaves the binding on the reservation indefinitely.
static inline bool prodigyInitialConditionalCohortsValid(
    const ProdigyMasterAuthorityRuntimeState& state, const Vector<BrainReplicatedContainerRuntimeState>& payload)
{
  const auto& reservations = state.deploymentVersionReservations;
  for (const auto& cohort : state.statefulServingAuthorities)
  {
    if (!cohort.initialCohortV1) continue;
    auto found = std::lower_bound(reservations.begin(), reservations.end(), cohort.applicationID,
        [](const auto& row, uint16_t id) { return row.applicationID < id; });
    const bool conditional = found != reservations.end() && found->applicationID == cohort.applicationID &&
                             found->conditionalGenesisEligible;
    if (conditional && (!found->initialConditionalOperationID ||
        found->initialConditionalOperationID != cohort.operationID ||
        found->initialConditionalDeploymentID != cohort.deploymentID)) return false;
    unsigned count = 0;
    for (const auto& member : payload)
    {
      if (member.plan.config.deploymentID() != cohort.deploymentID) continue;
      if (member.plan.statefulTopology.hasConditionalSlotExtension() != conditional) return false;
      ++count;
    }
    if (count != 3) return false;
  }
  return true;
}

// A serving decision can outlive its Ring callback and can be read by a
// snapshot worker during the next decision. Detach borrowed String fields
// once on publication. No mutable reference to a published plan escapes.
class ProdigyServingRuntimeStates {
public:
  using States = Vector<BrainReplicatedContainerRuntimeState>;

  const States& get() const
  {
    static const States emptyStates;
    return sealed ? *sealed : emptyStates;
  }
  operator const States&() const { return get(); }
  auto begin() const { return get().begin(); }
  auto end() const { return get().end(); }
  auto size() const { return get().size(); }
  bool empty() const { return get().empty(); }
  const auto& operator[](size_t i) const { return get()[i]; }

  void clear() { sealed.reset(); }
  ProdigyServingRuntimeStates& operator=(States next)
  {
    ProdigyOwningSchemaVisitor visitor;
    visitor.container(next, 4096);
    if (!visitor.ok()) throw std::bad_alloc();
    sealed = next.empty() ? nullptr : std::make_shared<const States>(std::move(next));
    return *this;
  }

  void push_back(BrainReplicatedContainerRuntimeState state)
  {
    auto next = get();
    next.push_back(std::move(state));
    *this = std::move(next);
  }

private:
  std::shared_ptr<const States> sealed;
};

// Decode-time reason for an unsupported runtime-state record or retired
// feature. The reader sets it before failing closed and the persistent loader
// reports it to the operator.
inline thread_local const char *prodigyMasterAuthorityRuntimeStateRetiredStateFailure = nullptr;

// Compatibility-test hook only. When non-zero (8-29, never 6), a writer emits
// that exact pre-v30 cumulative layout, with every retired multi-cluster slot
// written as the canonical empty container, so tests can prove that old
// single-cluster records still decode. Production code never sets it.
inline thread_local uint64_t prodigyMasterAuthorityRuntimeStateLegacyWriteVersionForTesting = 0;

constexpr inline const char *prodigyMasterAuthorityRuntimeStateRetiredStatelessAdmissionFailure =
    "persistent brain runtime state carries live cross-cluster stateless deployment admissions; "
    "this single-cluster Prodigy no longer supports them. Migrate that state off (or downgrade) before upgrading";
constexpr inline const char *prodigyMasterAuthorityRuntimeStateRetiredStatelessRetirementFailure =
    "persistent brain runtime state carries live cross-cluster stateless deployment retirements; "
    "this single-cluster Prodigy no longer supports them. Migrate that state off (or downgrade) before upgrading";
constexpr inline const char *prodigyMasterAuthorityRuntimeStateRetiredClusterPairEnrollmentFailure =
    "persistent brain runtime state carries live cluster-pair enrollments; "
    "this single-cluster Prodigy no longer supports them. Migrate that state off (or downgrade) before upgrading";
constexpr inline const char *prodigyMasterAuthorityRuntimeStateRetiredClusterPairOperationFailure =
    "persistent brain runtime state carries live cluster-pair enrollment operations; "
    "this single-cluster Prodigy no longer supports them. Migrate that state off (or downgrade) before upgrading";
constexpr inline const char *prodigyMasterAuthorityRuntimeStateRetiredCousinPermissionFailure =
    "persistent brain runtime state carries live cross-cluster COUSIN service permissions; "
    "this single-cluster Prodigy no longer supports them. Migrate that state off (or downgrade) before upgrading";
constexpr inline const char *prodigyMasterAuthorityRuntimeStateRetiredCousinRouteFailure =
    "persistent brain runtime state carries live cross-cluster COUSIN routes; "
    "this single-cluster Prodigy no longer supports them. Migrate that state off (or downgrade) before upgrading";
constexpr inline const char *prodigyMasterAuthorityRuntimeStateRetiredGatewayAuthorityFailure =
    "persistent brain runtime state carries live cross-cluster MASQUE gateway authorities; "
    "this single-cluster Prodigy no longer supports them. Migrate that state off (or downgrade) before upgrading";
constexpr inline const char *prodigyMasterAuthorityRuntimeStateRetiredGlobalSingleWriterFailure =
    "persistent brain runtime state carries live global single-writer membership projections; "
    "this single-cluster Prodigy no longer supports them. Migrate that state off (or downgrade) before upgrading";
constexpr inline const char *prodigyMasterAuthorityRuntimeStateRetiredLocalTopologyHandoffFailure =
    "persistent brain runtime state carries a live local topology handoff or native sibling replay marker; "
    "this Prodigy no longer runs them. Let the topology operation finish (or downgrade) before upgrading";
constexpr inline const char *prodigyMasterAuthorityRuntimeStateRetiredMaterializedRecoveryFailure =
    "persistent brain runtime state carries a live materialized stateful recovery operation or retry; "
    "this Prodigy no longer runs them. Let the recovery finish (or downgrade) before upgrading";
constexpr inline const char *prodigyMasterAuthorityRuntimeStateAmbiguousV37Failure =
    "persistent brain runtime state version 37 is ambiguous between the management endpoint and held launch deadlines";
constexpr inline const char *prodigyMasterAuthorityRuntimeStateRetiredTunnelProviderFailure =
    "persistent brain runtime state carries a Mothership tunnel-provider configuration; "
    "this Prodigy no longer supports the tunnel provider. Reconfigure the cluster for ssh connectivity (or downgrade) before upgrading";
constexpr inline const char *prodigyMasterAuthorityRuntimeStateRetiredRetainedRearmFailure =
    "persistent brain runtime state carries a live retained stateful re-arm proof; "
    "this Prodigy no longer runs retained re-arm. Let the re-arm finish (or downgrade) before upgrading";

// Package-only version-five framing keeps its optional container view inside the
// final runtime-state field, so legacy package records retain their exact outer
// boundary before metric samples.
template <typename S, typename State>
static void prodigySerializeMasterAuthorityRuntimeState(
    S&& serializer,
    State& state,
    Vector<BrainReplicatedContainerRuntimeState> *containerRuntimeStates,
    ProdigyServingRuntimeStates *servingRuntimeStates,
    ProdigyAuthorityRuntimeProjection *projection)
{
  auto& updateSelf = projection ? projection->updateSelf : state.updateSelf;
  auto& followerConcurrency = projection ? projection->followerConcurrency : state.updateSelfFollowerConcurrency;
  auto& issuedPeers = projection ? projection->emptyPeerKeys : state.updateSelfFollowerTransitionIssuedPeerKeys;
  auto& readyPeers = projection ? projection->emptyPeerKeys : state.updateSelfFollowerReadyPeerKeys;
  const bool canonical = projection && projection->canonicalElectionFrontier;
  constexpr uint64_t versionMarker = UINT64_MAX;
  // Versions 6-8 are the P6 placement/serving/admission layouts. The
  // divergent concurrency layout must never reuse version 6; version 9
  // appends its durable transition state after the cumulative P6 tails.
  // Version 10 appended cluster-pair enrollment descriptors; version 11
  // appends internal transport credential enrollment descriptors; version 12
  // appended durable pair-enrollment operations; versions 13 and 14 permitted
  // their revocation and epoch-rotation rows; version 15 appended local COUSIN
  // deployment policy; version 16 tags each transport operation row so
  // lifecycle receipts cannot be misread as the legacy enrollment layout;
  // version 17 appends the canonical machine-to-container-network-fragment
  // registry; version 18 appended COUSIN route authority records; version 19
  // appends durable managed-machine create intent outside the legacy pending
  // add-machines record. Version 20 appended the cross-cluster MASQUE gateway
  // authority ledger. Version 21 appended stateless retirement receipts;
  // version 22 appends immutable retained-deployment re-arm proofs beside the
  // existing recovery-operation ledger. Versions 23/24 are decode-only: their
  // retired database-repair tails must be empty. Version 25 appended global
  // single-writer membership projections. Version 26 appends the scoped, local
  // topology handoff authorities. Version 27 appends immutable native
  // sibling-replay operation markers. Version 28 appends an admitted local
  // worker bundle transition binding and version 29 its bootstrap-checkpoint
  // commit proof; both retain all preceding slots.
  //
  // Version 30 is the single-cluster layout. It is cumulative through v29
  // but omits every multi-cluster slot: stateless admissions (v8), cluster
  // pair enrollments (v10) and their operations (v12), local COUSIN service
  // permissions (v15), COUSIN routes (v18), cross-cluster MASQUE gateway
  // authorities (v20), stateless retirements (v21) and global single-writer
  // membership projections (v25). It always carries the v28 worker bundle
  // transition and v29 commit proof tails, in their v29 position, empty when
  // no transition is admitted. Versions 1-29 still decode; each of their
  // retired slots must be the canonical empty container (one zero count
  // byte), otherwise decoding fails closed and names the retired feature.
  // A pre-v30 binary cannot read v30 and fails closed.
  //
  // Version 31 is v30 plus one tail: the in-flight same-container stateful
  // updates. It is written only while one is in flight, which a Brain admits
  // only once every connected Neuron runs this Prodigy, so every other record
  // stays v30.
  //
  // Version 32 is cumulative through v31 and appends the stateless autoscale
  // states (autoscaled base/surge targets and surge-promotion clocks). A
  // writer emits v32 only when that slot is non-empty, so a record without
  // stateless autoscale state keeps its v30/v31 bytes. A pre-v32 binary
  // cannot read v32 and fails closed.
  //
  // Version 33 is cumulative through v32 and appends the stateful member
  // retirement tail: the next notice sequence and the outstanding notices.
  // A writer emits it only when that tail is not empty, so a record without
  // retirements keeps its earlier bytes. A pre-v33 binary fails closed on it.
  //
  // Version 34 is cumulative through v33 and appends the serial rollout
  // coordinator record. A writer emits v34 only while a rollout is recorded,
  // so every other record keeps its earlier bytes: v34 is exactly the v33
  // encoding of the same state followed by this tail. A pre-v34 binary fails
  // closed on it.
  //
  // Version 35 is cumulative through v34 and appends the single-holder
  // records (holder and generation per service number, canonical by service).
  // A writer emits v35 only while a record exists, so every other record keeps
  // its earlier bytes. A pre-v35 binary fails closed on it.
  //
  // Version 36 is cumulative through v35 and appends the per-application
  // deployment version high-water marks. A writer emits v36 only when that
  // slot is non-empty, so a record without reservations keeps its earlier
  // bytes. A pre-v36 binary cannot read v36 and fails closed.
  //
  // Version 37 had two incompatible experimental layouts, with no producer
  // discriminator. Version 38 appends both slots to v36, endpoint first.
  // Without either feature the writer retains the earlier layout.
  constexpr uint64_t singleClusterVersion = 30;
  constexpr uint64_t statefulInPlaceUpdateVersion = 31;
  constexpr uint64_t statelessAutoscaleVersion = 32;
  constexpr uint64_t statefulMemberRetirementVersion = 33;
  constexpr uint64_t upgradeRolloutCoordinatorVersion = 34;
  constexpr uint64_t singleHolderVersion = 35;
  constexpr uint64_t deploymentVersionReservationVersion = 36;
  constexpr uint64_t endpointAndGraceVersion = 38;
  // 39 and 40 carried the retired Brain-driven shard handoff records. They
  // were never written by a released Brain and are rejected on read.
  constexpr uint64_t retiredShardHandoffVersion = 39;
  constexpr uint64_t retiredShardSuccessorVersion = 40;
  constexpr uint64_t budgetNotificationsVersion = 41;
  constexpr uint64_t budgetProvidersVersion = 42;
  constexpr uint64_t purchaseAttemptsVersion = 43;
  constexpr uint64_t confirmedCloudIDsVersion = 44;
  // Version 45 is cumulative through v44 and appends the resize adoption
  // tail: the next deltaID and one record per member being or last resized.
  // A writer emits it only when that tail is not empty, so other records
  // keep their earlier bytes. A pre-v45 binary fails closed on it.
  constexpr uint64_t resizeAdoptionVersion = 45;
  // Version 46 appends the ID-sorted receipts to the cumulative v45 layout.
  constexpr uint64_t machineBudgetReceiptVersion = 46;
  constexpr uint64_t conditionalGenesisVersion = 47;
  constexpr uint64_t explicitVersion = conditionalGenesisVersion;
  using Serializer = std::remove_cv_t<std::remove_reference_t<S>>;
  if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
    state.transportCredentialAuthorityRoot = {};
  uint64_t version = 0;
  bool hasRetiredMaterializedRecoverySlot = false;
  bool hasApiCredentialExpiryNotices = false;
  bool hasAllMachineRecoveryWitnesses = false;
  bool hasRetiredMaterializedRecoveryRetrySlot = false;
  bool hasContainerRuntimeStates = false;
  bool hasDeploymentPlacementPolicies = false;
  bool hasStatefulServingAuthorities = false;
  bool hasRetiredAdmissionSlot = false;
  bool hasExplicitUpdateSelfFollowerConcurrency = false;
  bool permitsZeroUpdateSelfFollowerConcurrency = false;
  bool hasRetiredClusterPairEnrollmentSlot = false;
  bool hasTransportCredentialEnrollments = false;
  bool hasRetiredClusterPairOperationSlot = false;
  bool hasRetiredCousinPermissionSlot = false;
  bool permitsTransportCredentialLifecycleOperations = false;
  bool hasMachineFragmentAssignments = false;
  bool hasRetiredCousinRouteSlot = false;
  bool hasPendingAddMachinesProvisioningIntents = false;
  bool hasRetiredGatewayAuthoritySlot = false;
  bool hasRetiredRetirementSlot = false;
  bool hasRetiredRetainedRearmSlot = false;
  bool hasRetiredStoreSelections = false;
  bool hasRetiredMemberRepairs = false;
  bool hasRetiredGlobalSingleWriterSlot = false;
  bool hasStatefulLocalTopologyHandoffs = false;
  bool hasLocalTopologySiblingReplayMarkers = false;
  bool hasWorkerBundleTransition = false;
  bool hasWorkerBundleCommitProof = false;
  bool hasStatelessAutoscaleStates = false;
  bool hasStatefulInPlaceUpdates = false;
  bool hasStatefulMemberRetirements = false;
  bool hasUpgradeRolloutCoordinator = false;
  bool hasSingleHolders = false;
  bool hasDeploymentVersionReservations = false;
  bool hasEndpointAndGrace = false;

  // Slot presence for every explicit version >= 8 (and the reader's view of
  // every explicit version). Retired multi-cluster slots exist only before v30.
  auto applyVersionLayout = [&](uint64_t layoutVersion) {
    const bool legacy = layoutVersion < singleClusterVersion;
    hasRetiredMaterializedRecoverySlot = true;
    hasApiCredentialExpiryNotices = layoutVersion >= 2;
    hasAllMachineRecoveryWitnesses = layoutVersion >= 3;
    hasRetiredMaterializedRecoveryRetrySlot = layoutVersion >= 4;
    hasContainerRuntimeStates = layoutVersion == 5 || (layoutVersion >= 6 && containerRuntimeStates != nullptr);
    hasDeploymentPlacementPolicies = layoutVersion >= 6;
    hasStatefulServingAuthorities = layoutVersion >= 7;
    hasRetiredAdmissionSlot = legacy && layoutVersion >= 8;
    hasExplicitUpdateSelfFollowerConcurrency = layoutVersion >= 9;
    // v10+ (including v30) may carry the zero concurrency placeholder.
    permitsZeroUpdateSelfFollowerConcurrency = layoutVersion >= 10;
    hasRetiredClusterPairEnrollmentSlot = legacy && layoutVersion >= 10;
    hasTransportCredentialEnrollments = layoutVersion >= 11;
    hasRetiredClusterPairOperationSlot = legacy && layoutVersion >= 12;
    hasRetiredCousinPermissionSlot = legacy && layoutVersion >= 15;
    permitsTransportCredentialLifecycleOperations = layoutVersion >= 16;
    hasMachineFragmentAssignments = layoutVersion >= 17;
    hasRetiredCousinRouteSlot = legacy && layoutVersion >= 18;
    hasPendingAddMachinesProvisioningIntents = layoutVersion >= 19;
    hasRetiredGatewayAuthoritySlot = legacy && layoutVersion >= 20;
    hasRetiredRetirementSlot = legacy && layoutVersion >= 21;
    hasRetiredRetainedRearmSlot = layoutVersion >= 22;
    hasRetiredStoreSelections = layoutVersion == 23 || layoutVersion == 24;
    hasRetiredMemberRepairs = layoutVersion == 24;
    hasRetiredGlobalSingleWriterSlot = legacy && layoutVersion >= 25;
    hasStatefulLocalTopologyHandoffs = layoutVersion >= 26;
    hasLocalTopologySiblingReplayMarkers = layoutVersion >= 27;
    hasWorkerBundleTransition = layoutVersion >= 28;
    hasWorkerBundleCommitProof = layoutVersion >= 29;
    hasStatefulInPlaceUpdates = layoutVersion >= statefulInPlaceUpdateVersion;
    hasStatelessAutoscaleStates = layoutVersion >= statelessAutoscaleVersion;
    hasStatefulMemberRetirements = layoutVersion >= statefulMemberRetirementVersion;
    hasUpgradeRolloutCoordinator = layoutVersion >= upgradeRolloutCoordinatorVersion;
    hasSingleHolders = layoutVersion >= singleHolderVersion;
    hasDeploymentVersionReservations = layoutVersion >= deploymentVersionReservationVersion;
    hasEndpointAndGrace = layoutVersion >= endpointAndGraceVersion;
  };

  if constexpr (ProdigyPersistentSerializerIsWriter<Serializer>::value)
  {
    hasApiCredentialExpiryNotices = state.apiCredentialExpiryNotices.empty() == false;
    hasAllMachineRecoveryWitnesses = updateSelf.machineRecoveryWitnesses.empty() == false;
    hasDeploymentPlacementPolicies = state.deploymentPlacementPolicies.empty() == false;
    hasStatefulServingAuthorities = state.statefulServingAuthorities.empty() == false;
    // The two merged histories used incompatible v6 layouts. Placement-only
    // state now uses the already cumulative v7 layout with empty serving tails.
    if (hasDeploymentPlacementPolicies) hasStatefulServingAuthorities = true;
    if (hasStatefulServingAuthorities) hasDeploymentPlacementPolicies = true;
    // Version six has a package-only container slot before the policy tail.
    // Emit that slot even when empty whenever the enclosing package supplies it.
    hasContainerRuntimeStates = containerRuntimeStates != nullptr &&
                                (containerRuntimeStates->empty() == false || hasDeploymentPlacementPolicies);
    // Any state that needs a tail from version eight onward is written in the
    // cumulative v30 layout, so only the v1-v7 minimal-version selection is
    // computed here. It stays byte-identical to the pre-v30 writer.
    const bool workerBundleTransitionPresent =
        !updateSelf.workerBundleTransition.empty() || !updateSelf.bootstrapCheckpointSHA256.empty() ||
        !updateSelf.workerRetirementAuthorizedMachineUUIDs.empty();
    const bool statefulMemberRetirementTailPresent =
        !state.statefulMemberRetirements.empty() || state.nextStatefulMemberRetirementSequence != 1;
    const bool needsVersionEightTail =
        followerConcurrency != 0 ||
        !state.transportCredentialEnrollments.empty() || !state.transportCredentialEnrollmentOperations.empty() ||
        !state.machineFragmentAssignments.empty() || !state.pendingAddMachinesProvisioningIntents.empty() ||
        workerBundleTransitionPresent;
    const uint64_t legacyWriteVersion = prodigyMasterAuthorityRuntimeStateLegacyWriteVersionForTesting;
    const bool conditionalGenesis = prodigyHasConditionalGenesisReservations(state.deploymentVersionReservations);
    if (!prodigyDeploymentVersionReservationsValid(state.deploymentVersionReservations)) return;
    if (conditionalGenesis || !state.machineBudgetReceipts.empty())
    {
      if (!prodigyMachineBudgetReceiptsValid(state.machineBudgetReceipts, state.generation)) return;
      version = conditionalGenesis ? conditionalGenesisVersion : machineBudgetReceiptVersion;
      applyVersionLayout(version);
    }
    else if (!state.resizeAdoptions.empty() || state.nextResizeDeltaID != 1)
    {
      version = resizeAdoptionVersion;
      applyVersionLayout(version);
    }
    else if (std::any_of(state.pendingAddMachinesProvisioningIntents.begin(),
                    state.pendingAddMachinesProvisioningIntents.end(),
                    [](const auto& intent) { return !intent.confirmedCloudIDs.empty(); }))
    {
      version = confirmedCloudIDsVersion;
      applyVersionLayout(version);
    }
    else if (std::any_of(state.pendingAddMachinesProvisioningIntents.begin(),
                    state.pendingAddMachinesProvisioningIntents.end(),
                    [](const auto& intent) { return !intent.purchaseAttempts.empty(); }))
    {
      version = purchaseAttemptsVersion;
      applyVersionLayout(version);
    }
    else if (legacyWriteVersion >= 8 && legacyWriteVersion < singleClusterVersion)
    {
      version = legacyWriteVersion;
      applyVersionLayout(version);
    }
    else if (!state.mothershipManagementEndpoint.empty() || !state.lateLaunchHealthGraces.empty() ||
             !state.servedDeployments.empty() || state.servedDeploymentHistoryKnown)
    {
      version = endpointAndGraceVersion;
      applyVersionLayout(version);
    }
    else if (!state.deploymentVersionReservations.empty())
    {
      version = deploymentVersionReservationVersion;
      applyVersionLayout(version);
    }
    else if (!state.singleHolders.empty())
    {
      version = singleHolderVersion;
      applyVersionLayout(version);
    }
    else if (!state.upgradeRolloutCoordinator.empty())
    {
      version = upgradeRolloutCoordinatorVersion;
      applyVersionLayout(version);
    }
    else if (statefulMemberRetirementTailPresent)
    {
      version = statefulMemberRetirementVersion;
      applyVersionLayout(version);
    }
    else if (!state.statelessAutoscaleStates.empty())
    {
      version = statelessAutoscaleVersion;
      applyVersionLayout(version);
    }
    else if (!state.statefulInPlaceUpdates.empty())
    {
      version = statefulInPlaceUpdateVersion;
      applyVersionLayout(version);
    }
    else if (needsVersionEightTail)
    {
      version = singleClusterVersion;
      applyVersionLayout(version);
    }
    else
    {
      // Version-four framing is cumulative: emit the earlier optional fields
      // (empty when unused) so a version-three reader has an unambiguous tail.
      if (hasAllMachineRecoveryWitnesses || hasContainerRuntimeStates || hasDeploymentPlacementPolicies || hasStatefulServingAuthorities)
      {
        hasRetiredMaterializedRecoverySlot = true;
        hasApiCredentialExpiryNotices = true;
        hasAllMachineRecoveryWitnesses = true;
        hasRetiredMaterializedRecoveryRetrySlot = true;
      }
      if (hasApiCredentialExpiryNotices || hasAllMachineRecoveryWitnesses || hasContainerRuntimeStates || hasDeploymentPlacementPolicies || hasStatefulServingAuthorities)
      {
        version = 1;
        if (hasApiCredentialExpiryNotices) version = 2;
        if (hasAllMachineRecoveryWitnesses) version = 3;
        if (hasRetiredMaterializedRecoveryRetrySlot) version = 4;
        if (hasContainerRuntimeStates) version = 5;
        if (hasDeploymentPlacementPolicies) version = 6;
        if (hasStatefulServingAuthorities) version = 7;
      }
    }
    if (version != 0)
    {
      uint64_t marker = versionMarker;
      serializer.value8b(marker);
      serializer.value8b(version);
    }
    serializer.value8b(state.generation);
  }
  else
  {
    serializer.value8b(state.generation);
    if (state.generation == versionMarker)
    {
      serializer.value8b(version);
      serializer.value8b(state.generation);
      if ((version < 1 || version > explicitVersion) ||
          (version == 5 && containerRuntimeStates == nullptr) ||
          state.generation == versionMarker)
      {
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
        return;
      }
      if (version == retiredShardHandoffVersion || version == retiredShardSuccessorVersion)
      {
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
        return;
      }
      if (version == 37)
      {
        prodigyMasterAuthorityRuntimeStateRetiredStateFailure = prodigyMasterAuthorityRuntimeStateAmbiguousV37Failure;
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
        return;
      }
      // P6 and the concurrent main line assigned different byte layouts to
      // version six. There is no producer discriminator in the record, so a
      // merged reader must not guess. P6's active admission records use v8;
      // a retained v6 record requires an explicit migration before upgrade.
      if (version == 6)
      {
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
        return;
      }
      applyVersionLayout(version);
    }
  }

  // Versions 8-29 carried retired multi-cluster containers at these points.
  // Writers emit the canonical empty container; readers accept only it.
  auto retiredEmptySlot = [&](bool present, const char *reason) -> bool {
    if (!present) return true;
    uint8_t countPrefix = 0;
    serializer.value1b(countPrefix);
    if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
    {
      if (countPrefix != 0)
      {
        prodigyMasterAuthorityRuntimeStateRetiredStateFailure = reason;
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
        return false;
      }
    }
    return true;
  };

  serializer.value1b(state.hasCompletedInitialMasterElection);
  serializer.object(state.transportTLSAuthority);
  serializer.value8b(state.nextMintedClientTlsGeneration);
  serializer.value8b(state.nextTlsResumptionGeneration);
  serializer.value8b(state.nextPendingAddMachinesOperationID);
  serializer.value8b(state.nextPendingElasticAddressOperationID);
  serializer.value8b(state.nextDNSIntentRevision);
  // Replication receipts bind the iteration order of the old owned envelope.
  // Copying a Bytell table rehashes it. A borrowed table can therefore write
  // the same entries in a different order. Elections append sorted maps later.
  auto authorityMap = [&](auto& entries) {
    if (canonical)
    {
      std::remove_cvref_t<decltype(entries)> empty;
      serializer.object(empty);
    }
    else if (projection && entries.size() > 1)
    {
      auto owned = entries;
      serializer.object(owned);
    }
    else serializer.object(entries);
  };
  authorityMap(state.tlsResumptionSnapshotsByWormhole);
  serializer.object(state.pendingAddMachinesOperations);
  serializer.object(state.pendingAutonomousProvisioningOperations);
  serializer.object(state.pendingElasticAddressAssignments);
  serializer.object(state.pendingElasticAddressReleases);
  serializer.object(state.statefulWorkerTopologyUpgradeOperations);
  serializer.object(state.deferredStatefulScaleIntents);
  // Versions 1 and 4 added the retired materialized stateful recovery
  // operations and their retries. Writers emit the canonical empty container;
  // readers accept only it.
  if (!retiredEmptySlot(hasRetiredMaterializedRecoverySlot || hasApiCredentialExpiryNotices,
                        prodigyMasterAuthorityRuntimeStateRetiredMaterializedRecoveryFailure)) return;
  if (hasApiCredentialExpiryNotices)
  {
    serializer.object(state.apiCredentialExpiryNotices);
  }
  else if constexpr (ProdigyPersistentSerializerIsWriter<Serializer>::value == false)
  {
    state.apiCredentialExpiryNotices.clear();
  }
  if (!retiredEmptySlot(hasRetiredMaterializedRecoveryRetrySlot,
                        prodigyMasterAuthorityRuntimeStateRetiredMaterializedRecoveryFailure)) return;
  serializer.object(state.machineSchemas);
  serializer.object(state.routableResourceLeases);
  serializer.object(state.publicTlsCertificates);
  serializer.object(state.privateTlsVaultLifecycles);
  authorityMap(state.taskExecutions);
  // Retired Mothership tunnel-provider desired state. Writers emit the empty
  // ssh form; a reader rejects any tunnel-provider content.
  if (!prodigySerializeRetiredMothershipTunnelProviderDesiredState(serializer))
  {
    if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
      prodigyMasterAuthorityRuntimeStateRetiredStateFailure = prodigyMasterAuthorityRuntimeStateRetiredTunnelProviderFailure;
    return;
  }
  serializer.object(updateSelf);
  if (hasAllMachineRecoveryWitnesses)
  {
    serializer.object(updateSelf.machineRecoveryWitnesses);
  }
  else if constexpr (ProdigyPersistentSerializerIsWriter<Serializer>::value == false)
  {
    updateSelf.machineRecoveryWitnesses.clear();
  }
  if (hasContainerRuntimeStates)
  {
    serializer.container(*containerRuntimeStates, 4096);
  }
  else if constexpr (ProdigyPersistentSerializerIsWriter<Serializer>::value == false)
  {
    if (containerRuntimeStates != nullptr)
    {
      containerRuntimeStates->clear();
    }
  }
  if (hasDeploymentPlacementPolicies)
  {
    serializer.container(state.deploymentPlacementPolicies, 4096);
  }
  else if constexpr (ProdigyPersistentSerializerIsWriter<Serializer>::value == false)
  {
    state.deploymentPlacementPolicies.clear();
  }
  if (hasStatefulServingAuthorities)
  {
    if constexpr (ProdigyPersistentSerializerIsWriter<Serializer>::value)
    {
      if (projection)
        serializer.container(state.statefulServingAuthorities, 4096, [canonical](auto& nested, const auto& source) {
          if (!canonical && source.targetConfig.capabilities.size() <= 1)
          {
            nested.object(source);
            return;
          }
          auto authority = source;
          if (canonical) authority.targetConfig.capabilities.clear();
          nested.object(authority);
        });
      else serializer.container(state.statefulServingAuthorities, 4096);
    }
    else serializer.container(state.statefulServingAuthorities, 4096);
    if (servingRuntimeStates != nullptr)
    {
      if constexpr (requires { serializer.frozenServingStates(*servingRuntimeStates); })
        serializer.frozenServingStates(*servingRuntimeStates);
      else if constexpr (ProdigyPersistentSerializerIsWriter<Serializer>::value)
        serializer.container(servingRuntimeStates->get(), 4096);
      else
      {
        ProdigyServingRuntimeStates::States decoded;
        serializer.container(decoded, 4096);
        *servingRuntimeStates = std::move(decoded);
      }
    }
  }
  else if constexpr (ProdigyPersistentSerializerIsWriter<Serializer>::value == false)
  {
    state.statefulServingAuthorities.clear();
    if (servingRuntimeStates != nullptr) servingRuntimeStates->clear();
  }
  if (!retiredEmptySlot(hasRetiredAdmissionSlot,
                        prodigyMasterAuthorityRuntimeStateRetiredStatelessAdmissionFailure)) return;
  if (hasExplicitUpdateSelfFollowerConcurrency)
  {
    serializer.value1b(followerConcurrency);
    serializer.object(issuedPeers);
    serializer.object(readyPeers);
    if constexpr (ProdigyPersistentSerializerIsWriter<Serializer>::value == false)
    {
      if ((followerConcurrency < ProdigyUpdateSelfMinimumConcurrency && !permitsZeroUpdateSelfFollowerConcurrency) ||
          followerConcurrency > ProdigyUpdateSelfMaximumConcurrency)
      {
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
      }
    }
  }
  else if constexpr (ProdigyPersistentSerializerIsWriter<Serializer>::value == false)
  {
    followerConcurrency = 0;
    issuedPeers.clear();
    readyPeers.clear();
  }
  if (!retiredEmptySlot(hasRetiredClusterPairEnrollmentSlot,
                        prodigyMasterAuthorityRuntimeStateRetiredClusterPairEnrollmentFailure)) return;
  if (hasTransportCredentialEnrollments)
  {
    serializer.container(state.transportCredentialEnrollments, ProdigyTransportCredentialEnrollmentMaximumRecords,
        [](auto& nested, ProdigyTransportCredentialEnrollment& enrollment) { nested.object(enrollment); });
    serializer.container(state.transportCredentialEnrollmentOperations, ProdigyTransportCredentialEnrollmentMaximumRecords,
        [permitsTransportCredentialLifecycleOperations](auto& nested, ProdigyTransportCredentialEnrollmentOperation& operation) {
          prodigySerializeTransportCredentialEnrollmentOperation(nested, operation, permitsTransportCredentialLifecycleOperations);
        });
    if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
      if ((!permitsTransportCredentialLifecycleOperations && std::any_of(
              state.transportCredentialEnrollmentOperations.begin(), state.transportCredentialEnrollmentOperations.end(),
              [](const auto& operation) { return operation.protocolVersion != 1; })) ||
          (permitsTransportCredentialLifecycleOperations && std::any_of(
              state.transportCredentialEnrollmentOperations.begin(), state.transportCredentialEnrollmentOperations.end(),
              [](const auto& operation) { return operation.protocolVersion != 1 && operation.protocolVersion != 2; })))
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
  }
  else if constexpr (ProdigyPersistentSerializerIsWriter<Serializer>::value == false)
  {
    state.transportCredentialEnrollments.clear();
    state.transportCredentialEnrollmentOperations.clear();
  }
  if (!retiredEmptySlot(hasRetiredClusterPairOperationSlot,
                        prodigyMasterAuthorityRuntimeStateRetiredClusterPairOperationFailure)) return;
  if (!retiredEmptySlot(hasRetiredCousinPermissionSlot,
                        prodigyMasterAuthorityRuntimeStateRetiredCousinPermissionFailure)) return;
  if (hasMachineFragmentAssignments)
  {
    serializer.container(state.machineFragmentAssignments,
        ProdigyMachineFragmentAssignmentMaximumRecords,
        [](auto& nested, ProdigyMachineFragmentAssignment& assignment) { nested.object(assignment); });
    if constexpr (ProdigyPersistentSerializerIsWriter<Serializer>::value == false)
    {
      if (prodigyMachineFragmentAssignmentsValid(state.machineFragmentAssignments) == false)
      {
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
      }
    }
  }
  else if constexpr (ProdigyPersistentSerializerIsWriter<Serializer>::value == false)
  {
    state.machineFragmentAssignments.clear();
  }
  if (!retiredEmptySlot(hasRetiredCousinRouteSlot,
                        prodigyMasterAuthorityRuntimeStateRetiredCousinRouteFailure)) return;
  if (hasPendingAddMachinesProvisioningIntents)
  {
    serializer.object(state.pendingAddMachinesProvisioningIntents);
  }
  else if constexpr (ProdigyPersistentSerializerIsWriter<Serializer>::value == false)
  {
    state.pendingAddMachinesProvisioningIntents.clear();
  }
  if (!retiredEmptySlot(hasRetiredGatewayAuthoritySlot,
                        prodigyMasterAuthorityRuntimeStateRetiredGatewayAuthorityFailure)) return;
  if (!retiredEmptySlot(hasRetiredRetirementSlot,
                        prodigyMasterAuthorityRuntimeStateRetiredStatelessRetirementFailure)) return;
  // Version 22 added the retired retained stateful re-arm proofs.
  if (!retiredEmptySlot(hasRetiredRetainedRearmSlot,
                        prodigyMasterAuthorityRuntimeStateRetiredRetainedRearmFailure)) return;
  if (!retiredEmptySlot(hasRetiredGlobalSingleWriterSlot,
                        prodigyMasterAuthorityRuntimeStateRetiredGlobalSingleWriterFailure)) return;
  // Versions 26 and 27 added the retired local topology handoffs and native
  // sibling replay markers. Writers emit the canonical empty container;
  // readers accept only it.
  if (!retiredEmptySlot(hasStatefulLocalTopologyHandoffs,
                        prodigyMasterAuthorityRuntimeStateRetiredLocalTopologyHandoffFailure) ||
      !retiredEmptySlot(hasLocalTopologySiblingReplayMarkers,
                        prodigyMasterAuthorityRuntimeStateRetiredLocalTopologyHandoffFailure)) return;
  if (hasWorkerBundleTransition)
  {
    serializer.object(updateSelf.workerBundleTransition);
  }
  else if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
  {
    updateSelf.workerBundleTransition = {};
  }
  if (hasWorkerBundleCommitProof)
  {
    serializer.text1b(updateSelf.bootstrapCheckpointSHA256, 64);
    serializer.container(updateSelf.workerRetirementAuthorizedMachineUUIDs, 4096,
        [](auto& nested, uint128_t& uuid) { nested.value16b(uuid); });
  }
  else if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
  {
    updateSelf.bootstrapCheckpointSHA256.clear();
    updateSelf.workerRetirementAuthorizedMachineUUIDs.clear();
  }
  if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
    // v28/v29 carried these tails only for an admitted transition; the
    // cumulative v30 layout carries them empty when there is none.
    if ((hasWorkerBundleTransition && version < singleClusterVersion &&
         updateSelf.workerBundleTransition.empty()) ||
        !prodigyPersistentWorkerBundleTransitionValid(updateSelf, state.generation))
      serializer.adapter().error(bitsery::ReaderError::InvalidData);
  // v23/v24 appended application-database repair containers. Their writer
  // encodes an empty container as one zero byte. Accept only that canonical
  // empty form; reject active retired state before allocating or discarding
  // any payload. Production writers never emit these tails; only the
  // compatibility-test legacy layout does, and always empty.
  for (bool present : {hasRetiredStoreSelections, hasRetiredMemberRepairs})
  {
    if (!present) continue;
    uint8_t countPrefix = 0;
    serializer.value1b(countPrefix);
    if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
    {
      if (countPrefix != 0)
      {
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
        return;
      }
    }
  }
  if (hasStatefulInPlaceUpdates)
  {
    serializer.container(state.statefulInPlaceUpdates, 65536);
    if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
    {
      if (!prodigyStatefulInPlaceUpdateOperationsValid(state.statefulInPlaceUpdates))
      {
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
        return;
      }
    }
  }
  else if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
  {
    state.statefulInPlaceUpdates.clear();
  }
  if (hasStatelessAutoscaleStates)
  {
    serializer.container(state.statelessAutoscaleStates, ProdigyStatelessAutoscaleMaximumStates,
        [](auto& nested, ProdigyStatelessAutoscaleState& autoscale) { nested.object(autoscale); });
    if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
    {
      // A v32 record exists only to carry this slot. A later cumulative
      // version carries it as an ordinary slot, empty when unused, as v32
      // carries the v31 in-place tail.
      if ((version == statelessAutoscaleVersion && state.statelessAutoscaleStates.empty()) ||
          !prodigyStatelessAutoscaleStatesValid(state.statelessAutoscaleStates))
      {
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
        return;
      }
    }
  }
  else if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
  {
    state.statelessAutoscaleStates.clear();
  }
  if (hasStatefulMemberRetirements)
  {
    serializer.value8b(state.nextStatefulMemberRetirementSequence);
    serializer.container(state.statefulMemberRetirements, prodigyStatefulMemberRetirementMaximumRecords,
        [](auto& nested, ProdigyStatefulMemberRetirement& record) { nested.object(record); });
    if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
      if (!prodigyStatefulMemberRetirementsValid(state.statefulMemberRetirements, state.nextStatefulMemberRetirementSequence))
      {
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
        return;
      }
  }
  else if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
  {
    state.nextStatefulMemberRetirementSequence = 1;
    state.statefulMemberRetirements.clear();
  }
  if (hasUpgradeRolloutCoordinator)
  {
    serializer.object(state.upgradeRolloutCoordinator);
    if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
    {
      // A v34 record exists only to carry this tail.
      if ((version == upgradeRolloutCoordinatorVersion && state.upgradeRolloutCoordinator.empty()) ||
          !prodigyUpgradeRolloutCoordinatorRecordValid(state.upgradeRolloutCoordinator))
      {
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
        return;
      }
    }
  }
  else if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
  {
    state.upgradeRolloutCoordinator = {};
  }
  if (hasSingleHolders)
  {
    serializer.container(state.singleHolders, 65536);
    if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
    {
      // A v35 record exists only to carry this tail.
      if ((version == singleHolderVersion && state.singleHolders.empty()) ||
          !prodigySingleHolderRecordsValid(state.singleHolders))
      {
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
        return;
      }
    }
  }
  else if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
  {
    state.singleHolders.clear();
  }
  if (hasDeploymentVersionReservations)
  {
    serializer.container(state.deploymentVersionReservations, prodigyDeploymentVersionReservationMaximumRecords,
        [](auto& nested, ProdigyDeploymentVersionReservation& reservation) { nested.object(reservation); });
    if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
    {
      // A v36 record exists only to carry this slot.
      if ((version == deploymentVersionReservationVersion && state.deploymentVersionReservations.empty()) ||
          !prodigyDeploymentVersionReservationsValid(state.deploymentVersionReservations))
      {
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
        return;
      }
    }
  }
  else if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
  {
    state.deploymentVersionReservations.clear();
  }
  if (hasEndpointAndGrace)
  {
    // Field by field: the public persisted snapshot carries this tail with
    // its two secrets zeroed (they live in the snapshot sidecar), so the
    // config codec's all-or-nothing check runs after the sidecar merge.
    auto& endpoint = state.mothershipManagementEndpoint;
    for (auto& byte : endpoint.address) serializer.value1b(byte);
    serializer.value2b(endpoint.port);
    for (auto& byte : endpoint.clusterStaticPrivateKey) serializer.value1b(byte);
    for (auto& byte : endpoint.mothershipStaticPublicKey) serializer.value1b(byte);
    for (auto& byte : endpoint.psk) serializer.value1b(byte);
    serializer.container(state.lateLaunchHealthGraces, prodigyLateLaunchHealthGraceMaximumRecords);
    serializer.value1b(state.servedDeploymentHistoryKnown);
    serializer.container(state.servedDeployments, prodigyServedDeploymentMaximumRecords,
        [](auto& s, uint64_t& deploymentID) { s.value8b(deploymentID); });
    if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
    {
      if (endpoint.empty() ? (version == endpointAndGraceVersion && state.lateLaunchHealthGraces.empty() &&
                              state.servedDeployments.empty() && !state.servedDeploymentHistoryKnown)
                           : !prodigyMothershipManagementEndpointPublicPartsValid(endpoint))
      {
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
        return;
      }
      uint128_t previousUUID = 0;
      for (const auto& grace : state.lateLaunchHealthGraces)
      {
        if (grace.containerUUID <= previousUUID || grace.deploymentID == 0 || grace.dueAtMs <= 0)
        {
          serializer.adapter().error(bitsery::ReaderError::InvalidData);
          return;
        }
        previousUUID = grace.containerUUID;
      }
      uint64_t previousDeploymentID = 0;
      for (uint64_t deploymentID : state.servedDeployments)
      {
        if (deploymentID <= previousDeploymentID)
        {
          serializer.adapter().error(bitsery::ReaderError::InvalidData);
          return;
        }
        previousDeploymentID = deploymentID;
      }
    }
  }
  else if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
  {
    state.mothershipManagementEndpoint = {};
    state.lateLaunchHealthGraces.clear();
    state.servedDeployments.clear();
    state.servedDeploymentHistoryKnown = false;
  }
  if (version >= budgetNotificationsVersion)
  {
    // Versions 41 and later keep the retired shard handoff slot as an
    // always-empty container so their byte layout is unchanged.
    Vector<uint8_t> retiredShardHandoffs;
    serializer.container1b(retiredShardHandoffs, 0);
  }
  // v41 and v42 carried the parked operator notification directories. Their
  // slots stay in every later frame and must be empty: nothing in this build
  // can interpret a destination, provider or provider binding.
  if (version >= budgetNotificationsVersion)
  {
    Vector<String> retired;
    serializer.container(retired, 0, [](auto& nested, String& value) { nested.text1b(value, 0); });
    if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
    {
      if (version == budgetNotificationsVersion || version == budgetProvidersVersion || !retired.empty())
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
    }
  }
  if (version >= budgetProvidersVersion)
  {
    Vector<String> retiredProviders, retiredBindings;
    serializer.container(retiredProviders, 0, [](auto& nested, String& value) { nested.text1b(value, 0); });
    serializer.container(retiredBindings, 0, [](auto& nested, String& value) { nested.text1b(value, 0); });
    if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
    {
      if (!retiredProviders.empty() || !retiredBindings.empty())
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
    }
  }
  // The v19 positional intent codec remains byte-identical. A v43 frame
  // carries one vector per intent in the same order, including empty rows.
  bool hasAttempts = false;
  for (auto& intent : state.pendingAddMachinesProvisioningIntents)
  {
    if (version >= purchaseAttemptsVersion)
    {
      serializer.object(intent.purchaseAttempts);
      hasAttempts |= !intent.purchaseAttempts.empty();
    }
    else if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
      intent.purchaseAttempts.clear();
  }
  // Append all confirmations after every v43 row. Earlier frames cannot
  // attribute an existing machine to this purchase, even on object reuse.
  bool hasConfirmed = false;
  for (auto& intent : state.pendingAddMachinesProvisioningIntents)
  {
    if (version >= confirmedCloudIDsVersion)
    {
      const uint32_t limit = intent.instructions.empty() ? 0 : intent.instructions.front().count;
      serializer.container(intent.confirmedCloudIDs, limit, [](auto& nested, String& id) {
        nested.text1b(id, ProdigyPendingAddMachinesProvisioningIntent::cloudIDLimit);
      });
      hasConfirmed |= !intent.confirmedCloudIDs.empty();
    }
    else if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
      intent.confirmedCloudIDs.clear();
  }
  if (version >= resizeAdoptionVersion)
  {
    serializer.value8b(state.nextResizeDeltaID);
    serializer.container(state.resizeAdoptions, prodigyResizeAdoptionMaximumRecords,
        [](auto& nested, ProdigyResizeAdoptionRecord& record) { nested.object(record); });
    if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
      // A v45 record exists only to carry this tail.
      if ((version == resizeAdoptionVersion && state.resizeAdoptions.empty() && state.nextResizeDeltaID == 1) ||
          !prodigyResizeAdoptionRecordsValid(state.resizeAdoptions, state.nextResizeDeltaID))
      {
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
        return;
      }
  }
  else if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
  {
    state.nextResizeDeltaID = 1;
    state.resizeAdoptions.clear();
  }
  if (version >= machineBudgetReceiptVersion)
  {
    serializer.container(state.machineBudgetReceipts, prodigyMachineBudgetReceiptMaximumRecords,
        [](auto& nested, auto& receipt) { nested.object(receipt); });
    if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
      if ((version == machineBudgetReceiptVersion && state.machineBudgetReceipts.empty()) ||
          !prodigyMachineBudgetReceiptsValid(state.machineBudgetReceipts, state.generation))
      {
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
        return;
      }
  }
  else if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
    state.machineBudgetReceipts.clear();
  if (version >= conditionalGenesisVersion &&
      !prodigyConditionalGenesisTail(serializer, state.deploymentVersionReservations))
  {
    if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value)
      serializer.adapter().error(bitsery::ReaderError::InvalidData);
    return;
  }
  if constexpr (ProdigyPersistentSerializerIsWriter<Serializer>::value == false)
  {
    // v45 and later carry purchase attempts and confirmations only when present.
    if (((version == purchaseAttemptsVersion || version == confirmedCloudIDsVersion) && !hasAttempts) ||
        (version == confirmedCloudIDsVersion && !hasConfirmed) ||
        !prodigyPendingAddMachinesProvisioningIntentsValid(
            state.pendingAddMachinesOperations,
            state.pendingAddMachinesProvisioningIntents))
    {
      serializer.adapter().error(bitsery::ReaderError::InvalidData);
    }
  }
}

// The resources a plan was submitted with: the floor vertical scaling never
// goes below, on any master. The Brain records it when it admits the plan;
// an in-place resize changes plan.config, never this. Zero means not
// recorded (a plan built in process, never admitted), and the live config
// serves as the floor.
class VerticalScalingFloor {
public:

  uint32_t nLogicalCores = 0;
  uint32_t memoryMB = 0;
  uint32_t storageMB = 0;

  bool recorded(void) const
  {
    return nLogicalCores != 0 || memoryMB != 0 || storageMB != 0;
  }

  void record(const ApplicationConfig& config)
  {
    nLogicalCores = config.nLogicalCores;
    memoryMB = config.memoryMB;
    storageMB = config.storageMB;
  }
};

template <typename S>
static void serialize(S&& serializer, VerticalScalingFloor& floor)
{
  serializer.value4b(floor.nLogicalCores);
  serializer.value4b(floor.memoryMB);
  serializer.value4b(floor.storageMB);
}

class DeploymentPlan {
public:

  ApplicationConfig config;

  uint32_t minimumSubscriberCapacity = 0; // UINT32_MAX for something like application server which load balancers subscribe to them then push traffic to, where capacity does not depend on stress because only a handful of load balancers

  // Stateful applications may combine shard-group and resource scalers.
  // StatefulDeploymentPlan::neverShard controls whether groups can grow.
  Vector<HorizontalScaler> horizontalScalers;
  Vector<VerticalScaler> verticalScalers;

  // Resolve the plan context only after all fields have been read, in any
  // JSON order. Worker topology counts stateful cores in 16 bits.
  bool validVerticalScalerIncrements() const
  {
    for (const auto& scaler : verticalScalers)
    {
      if (isStateful && scaler.resource == ScalingDimension::cpu && scaler.increment > UINT16_MAX)
        return false;
    }
    return true;
  }

  // A stateful deployment's vertical scalers never lower memory or storage:
  // its store sized itself to them. CPU may go down. A smaller memory or
  // storage size is a plan update (a relaunch), never an in-place resize.
  bool statefulVerticalScalersKeepMemoryAndStorage() const
  {
    if (!isStateful) return true;
    for (const auto& scaler : verticalScalers)
      if (scaler.direction == Scaler::Direction::downscale && scaler.resource != ScalingDimension::cpu)
        return false;
    return true;
  }

  bool isStateful = false; // we can't use unions of objects so this is easiest. and even if we subclassed, we'd still have to check the type then cast.. so this is ths same process and cleaner
  StatefulDeploymentPlan stateful;
  StatelessDeploymentPlan stateless;

  // Global canary requirements for all deployments
  uint32_t canaryCount = 0;
  uint32_t canariesMustLiveForMinutes = 0;

  Vector<Wormhole> wormholes; // these allow access to the application via the Internet
  Vector<WormholePublicTLSConfig> publicTLS;

  Vector<Whitehole> whiteholes;
  ContainerNetworkAccess networkAccess = ContainerNetworkAccess::unrestricted;

  bool useHostNetworkNamespace = false;

  Vector<Subscription> subscriptions;
  Vector<Advertisement> advertisements; // these do not include the base stateful services

  bool moveConstructively = false; // whether true or false, we'll always first attempt updates in place... also used when we're moving or compacting

  // custom data injectors
  bool requiresDatacenterUniqueTag = false;

  // optional credential policies (validated by brain against registered state)
  bool hasTlsIssuancePolicy = false;
  DeploymentTlsIssuancePolicy tlsIssuancePolicy;
  bool hasApiCredentialPolicy = false;
  DeploymentApiCredentialPolicy apiCredentialPolicy;

  VerticalScalingFloor verticalFloor;
};

// The store protocol a stateful deployment speaks follows from what its plan
// declares, never from the application ID Mothership happened to assign it:
//   kv:    a store that may shard (neverShard unset);
//   graph: a one-group store whose members all write, or the older
//          retained-source profile with one writer and one egress whitehole;
//   truth: a one-group single writer with no egress, which owns its own
//          global writer election.
// The kind follows from shape alone, so any application's stateful plan gets
// one. A kv store may take the retained-runtime rollover, the stateful
// preparation and all-masters seed bootstrap cohorts, member reseeds and
// source cuts; a graph store may take source cuts, and a canonical graph
// plan recovers a retained member only as one settled group-zero cohort.
// Prodigy itself acts on truth only by reporting it. Each protocol runs only
// when the store or an operator asks for it.
static inline DeploymentIdentityStoreKind prodigyDeploymentStoreKind(const DeploymentPlan& plan)
{
  if (!plan.isStateful) return DeploymentIdentityStoreKind::unknown;
  if (!plan.stateful.neverShard) return DeploymentIdentityStoreKind::kv;
  if (plan.stateful.writerMode == StatefulWriterMode::allMasters || plan.whiteholes.size() == 1)
    return DeploymentIdentityStoreKind::graph;
  if (plan.whiteholes.empty()) return DeploymentIdentityStoreKind::truth;
  return DeploymentIdentityStoreKind::unknown;
}

template <typename S>
static void serialize(S&& serializer, DeploymentPlan& plan)
{
  serializer.object(plan.config);
  serializer.value4b(plan.minimumSubscriberCapacity);
  serializer.object(plan.horizontalScalers);
  serializer.object(plan.verticalScalers);

  serializer.value1b(plan.isStateful);
  serializer.object(plan.stateful);
  serializer.object(plan.stateless);

  serializer.value4b(plan.canaryCount);
  serializer.value4b(plan.canariesMustLiveForMinutes);

  serializer.object(plan.wormholes);
  serializer.object(plan.publicTLS);

  serializer.object(plan.whiteholes);
  serializer.value1b(plan.networkAccess);

  serializer.value1b(plan.useHostNetworkNamespace);

  serializer.object(plan.subscriptions);
  serializer.object(plan.advertisements);

  serializer.value1b(plan.moveConstructively);
  serializer.value1b(plan.requiresDatacenterUniqueTag);

  serializer.value1b(plan.hasTlsIssuancePolicy);
  serializer.object(plan.tlsIssuancePolicy);
  serializer.value1b(plan.hasApiCredentialPolicy);
  serializer.object(plan.apiCredentialPolicy);
  serializer.object(plan.verticalFloor);
}

// A plan never carries config.versionID. The master Brain assigns it per
// release (MothershipTopic::reserveDeploymentVersionID): Mothership names the
// release by its artifact digest and the digest of its plan serialized with
// no version or artifact identity, so an exact resubmission of the
// application's latest release names the same release and keeps its ID.
static inline bool mothershipDeploymentPlanReleaseSHA256(const DeploymentPlan& plan, String& planSHA256,
                                                         String *failure = nullptr)
{
  DeploymentPlan release = plan;
  release.config.versionID = 0;
  release.config.containerBlobSHA256.clear();
  release.config.containerBlobBytes = 0;
  String serialized = {};
  BitseryEngine::serialize(serialized, release);
  if (serialized.empty())
  {
    if (failure) failure->assign("deployment plan could not be serialized for its release digest"_ctv);
    return false;
  }
  return prodigyComputeSHA256Hex(serialized, planSHA256, failure);
}

// stateful.writerMode is the single-holder signal.  Under allMasters every
// member is paired with every subscriber.  Under any other writer mode
// (localSingleWriter) Prodigy chooses one holder per shard group, and only
// that holder is paired with subscribers of other applications; pairings
// with members of the same application (siblings) still reach every member.
static inline bool prodigyPlanHasSingleHolder(const DeploymentPlan& plan)
{
  return plan.isStateful && plan.config.type == ApplicationType::stateful &&
         plan.stateful.writerMode != StatefulWriterMode::allMasters && plan.stateful.clientPrefix != 0;
}

// True when `service` is the plan's derived `clients` role of one shard group
// (or its whole-service prefix): the number a holder record is keyed by.
static inline bool prodigyPlanAdvertisementIsSingleHolder(const DeploymentPlan& plan, uint64_t service)
{
  if (prodigyPlanHasSingleHolder(plan) == false || service == 0)
  {
    return false;
  }
  const uint64_t clients = plan.stateful.clientPrefix;
  return service == clients ||
         (MeshServices::isShard(service) && MeshServices::isPrefix(clients) && MeshServices::prefixContainsShard(clients, service));
}

// Cold reconstruction of a recovered in-place stateful successor admits only
// this lineage.  Keep the compatibility invariant with the durable plan type.
static inline bool prodigyMaterializedStatefulRecoveryPlansAreCompatible(
    const DeploymentPlan& active, const DeploymentPlan& successor)
{
  return active.isStateful && successor.isStateful &&
         active.config.type == ApplicationType::stateful && successor.config.type == ApplicationType::stateful &&
         active.config.applicationID == successor.config.applicationID &&
         successor.stateful.allowUpdateInPlace && successor.canaryCount == 0 &&
         successor.config.nLogicalCores == active.config.nLogicalCores &&
         successor.config.totalMemoryMB() == active.config.totalMemoryMB() &&
         successor.config.totalStorageMB() == active.config.totalStorageMB() &&
         successor.stateful.clientPrefix == active.stateful.clientPrefix &&
         successor.stateful.siblingPrefix == active.stateful.siblingPrefix &&
         successor.stateful.cousinPrefix == active.stateful.cousinPrefix &&
         successor.stateful.seedingPrefix == active.stateful.seedingPrefix &&
         successor.stateful.shardingPrefix == active.stateful.shardingPrefix &&
         successor.stateful.writerMode == active.stateful.writerMode;
}

class FailedDeploymentRecordPayload {
public:

  String reason;
  uint16_t applicationID = 0;
  uint64_t deploymentID = 0;
  int64_t failedAtMs = 0;
  DeploymentStatusReport terminalReport;
};

template <typename S>
static void serialize(S&& serializer, FailedDeploymentRecordPayload& record)
{
  serializer.text1b(record.reason, UINT32_MAX);
  serializer.value2b(record.applicationID);
  serializer.value8b(record.deploymentID);
  serializer.value8b(record.failedAtMs);
  serializer.object(record.terminalReport);
}

class FailedDeploymentOperatorCancellationPayload {
public:
  FailedDeploymentRecordPayload failure;
  String operationID;
  uint64_t successorDeploymentID = 0;
  CancelDeploymentPhase phase = CancelDeploymentPhase::none;
  uint64_t durableGeneration = 0;
  int64_t completedAtMs = 0;
};

template <typename S>
static void serialize(S&& serializer, FailedDeploymentOperatorCancellationPayload& record)
{
  serializer.object(record.failure);
  serializer.text1b(record.operationID, 36);
  serializer.value8b(record.successorDeploymentID);
  uint8_t phase = uint8_t(record.phase);
  serializer.value1b(phase);
  record.phase = CancelDeploymentPhase(phase);
  serializer.value8b(record.durableGeneration);
  serializer.value8b(record.completedAtMs);
}

class FailedDeploymentRecord {
public:

  String reason;
  uint16_t applicationID = 0;
  uint64_t deploymentID = 0;
  int64_t failedAtMs = 0;
  bool hasTerminalReport = false;
  DeploymentStatusReport terminalReport;
  bool hasOperatorCancellation = false;
  String operationID;
  uint64_t successorDeploymentID = 0;
  CancelDeploymentPhase cancellationPhase = CancelDeploymentPhase::none;
  uint64_t cancellationGeneration = 0;
  int64_t cancellationCompletedAtMs = 0;
};

class DeploymentCancellationAcknowledgement {
public:
  String operationID;
  uint64_t durableGeneration = 0;
  uint128_t peerUUID = 0;
  int64_t peerBootNs = 0;
};

template <typename S>
static void serialize(S&& serializer, DeploymentCancellationAcknowledgement& acknowledgement)
{
  serializer.text1b(acknowledgement.operationID, 36);
  serializer.value8b(acknowledgement.durableGeneration);
  serializer.value16b(acknowledgement.peerUUID);
  serializer.value8b(acknowledgement.peerBootNs);
}

template <typename S>
static void serialize(S&& serializer, FailedDeploymentRecord& record)
{
  // Keep reason-only records byte-compatible with the former String map value.
  // Structured records remain one text1b value so existing snapshots can still
  // be decoded, while old binaries retain the opaque value instead of rejecting
  // the entire master-authority package.
  constexpr static char structuredPrefix[] = "PRODIGY_FAILED_DEPLOYMENT_REPORT_V1\0";
  constexpr static uint64_t structuredPrefixBytes = sizeof(structuredPrefix) - 1;
  // Retired cross-cluster qualification cancellation. A record carrying this
  // prefix fails closed instead of degrading to its reason text.
  constexpr static char retiredQualificationPrefix[] = "PRODIGY_OPERATOR_CANCEL_QUALIFICATION_V1\0";
  constexpr static uint64_t retiredQualificationPrefixBytes = sizeof(retiredQualificationPrefix) - 1;
  constexpr static char cancellationPrefix[] = "PRODIGY_OPERATOR_CANCEL_V1\0";
  constexpr static uint64_t cancellationPrefixBytes = sizeof(cancellationPrefix) - 1;
  using Serializer = std::remove_cv_t<std::remove_reference_t<S>>;

  // The owning persistence visitors do not produce the legacy encoded record
  // below.  Detach the source fields directly before that temporary encoding
  // is discarded, including the structured terminal report payload.
  if constexpr (requires { serializer.detachPersistentValue(record.reason); })
  {
    serializer.detachPersistentValue(record.reason);
    if (record.hasTerminalReport || record.hasOperatorCancellation)
    {
      serializer.detachPersistentValue(record.terminalReport);
    }
    if (record.hasOperatorCancellation)
    {
      serializer.detachPersistentValue(record.operationID);
    }
    return;
  }

  String encoded = {};
  if constexpr (ProdigyPersistentSerializerIsWriter<Serializer>::value)
  {
    if (record.hasOperatorCancellation)
    {
      FailedDeploymentOperatorCancellationPayload payload = {};
      payload.failure.reason = record.reason;
      payload.failure.applicationID = record.applicationID;
      payload.failure.deploymentID = record.deploymentID;
      payload.failure.failedAtMs = record.failedAtMs;
      payload.failure.terminalReport = record.terminalReport;
      payload.operationID = record.operationID;
      payload.successorDeploymentID = record.successorDeploymentID;
      payload.phase = record.cancellationPhase;
      payload.durableGeneration = record.cancellationGeneration;
      payload.completedAtMs = record.cancellationCompletedAtMs;

      String serializedPayload = {};
      BitseryEngine::serialize(serializedPayload, payload);
      encoded.append(cancellationPrefix, cancellationPrefixBytes);
      encoded.append(serializedPayload);
    }
    else if (record.hasTerminalReport)
    {
      FailedDeploymentRecordPayload payload = {};
      payload.reason = record.reason;
      payload.applicationID = record.applicationID;
      payload.deploymentID = record.deploymentID;
      payload.failedAtMs = record.failedAtMs;
      payload.terminalReport = record.terminalReport;

      String serializedPayload = {};
      BitseryEngine::serialize(serializedPayload, payload);
      encoded.append(structuredPrefix, structuredPrefixBytes);
      encoded.append(serializedPayload);
    }
    else
    {
      encoded = record.reason;
    }
  }

  serializer.text1b(encoded, UINT32_MAX);

  if constexpr (ProdigyPersistentSerializerIsWriter<Serializer>::value == false)
  {
    record = {};
    if (encoded.size() >= retiredQualificationPrefixBytes &&
        memcmp(encoded.data(), retiredQualificationPrefix, retiredQualificationPrefixBytes) == 0)
    {
      if constexpr (requires { serializer.adapter().error(bitsery::ReaderError::InvalidData); })
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
      return;
    }
    if (encoded.size() >= cancellationPrefixBytes && memcmp(encoded.data(), cancellationPrefix, cancellationPrefixBytes) == 0)
    {
      String serializedPayload = encoded.substr(cancellationPrefixBytes, encoded.size() - cancellationPrefixBytes, Copy::no);
      FailedDeploymentOperatorCancellationPayload payload = {};
      if (BitseryEngine::deserializeSafe(serializedPayload, payload) &&
          prodigyCanonicalOperationUUID(payload.operationID) &&
          payload.failure.applicationID != 0 && payload.failure.deploymentID != 0 &&
          payload.successorDeploymentID != 0 &&
          uint16_t(payload.failure.deploymentID >> 48) == payload.failure.applicationID &&
          uint16_t(payload.successorDeploymentID >> 48) == payload.failure.applicationID &&
          payload.failure.deploymentID != payload.successorDeploymentID &&
          payload.durableGeneration != 0 &&
          uint8_t(payload.phase) >= uint8_t(CancelDeploymentPhase::accepted) &&
          uint8_t(payload.phase) <= uint8_t(CancelDeploymentPhase::completed))
      {
        record.reason = std::move(payload.failure.reason);
        record.applicationID = payload.failure.applicationID;
        record.deploymentID = payload.failure.deploymentID;
        record.failedAtMs = payload.failure.failedAtMs;
        record.hasTerminalReport = true;
        record.terminalReport = std::move(payload.failure.terminalReport);
        record.hasOperatorCancellation = true;
        record.operationID = std::move(payload.operationID);
        record.successorDeploymentID = payload.successorDeploymentID;
        record.cancellationPhase = payload.phase;
        record.cancellationGeneration = payload.durableGeneration;
        record.cancellationCompletedAtMs = payload.completedAtMs;
        return;
      }
    }
    if (encoded.size() >= structuredPrefixBytes && memcmp(encoded.data(), structuredPrefix, structuredPrefixBytes) == 0)
    {
      String serializedPayload = encoded.substr(structuredPrefixBytes, encoded.size() - structuredPrefixBytes, Copy::no);
      FailedDeploymentRecordPayload payload = {};
      if (BitseryEngine::deserializeSafe(serializedPayload, payload))
      {
        record.reason = std::move(payload.reason);
        record.applicationID = payload.applicationID;
        record.deploymentID = payload.deploymentID;
        record.failedAtMs = payload.failedAtMs;
        record.hasTerminalReport = true;
        record.terminalReport = std::move(payload.terminalReport);
        return;
      }
    }

    // A legacy or malformed tagged entry remains available as its original
    // reason text; one damaged terminal report cannot invalidate the snapshot.
    record.reason = std::move(encoded);
  }
}

class ProdigyPersistentMasterAuthorityPackage {
public:

  bytell_hash_map<uint16_t, ApplicationTlsVaultFactory> tlsVaultFactoriesByApp;
  bytell_hash_map<uint16_t, ApplicationApiCredentialSet> apiCredentialSetsByApp;
  bytell_hash_map<String, uint16_t> reservedApplicationIDsByName;
  bytell_hash_map<uint16_t, String> reservedApplicationNamesByID;
  Vector<ApplicationServiceIdentity> reservedApplicationServices;
  uint16_t nextReservableApplicationID = 1;
  // Full authoritative live container views are captured by Brain for crash recovery.
  // Snapshot persistence retains only their identities publicly; full records
  // live in the paired private sidecar.
  Vector<BrainReplicatedContainerRuntimeState> containerRuntimeStates;
  // Immutable desired serving plans are separate from observed live plans:
  // preparing a cutover must not change cold-start observations before ACK.
  // Their full content uses this package's existing private snapshot owner.
  ProdigyServingRuntimeStates servingRuntimeStates;
  bytell_hash_map<uint64_t, DeploymentPlan> deploymentPlans;
  bytell_hash_map<uint64_t, FailedDeploymentRecord> failedDeployments;
  ProdigyMasterAuthorityRuntimeState runtimeState;
};

template <typename Key, typename Value>
class ProdigyPersistentMapEntry {
public:

  Key key = {};
  Value value = {};
};

template <typename Key, typename Value>
class ProdigyPersistentMapEntryRef {
public:

  const Key *key = nullptr;
  const Value *value = nullptr;
};

static inline bool prodigyPersistentStringComesBefore(const String& lhs, const String& rhs)
{
  size_t common = std::min(lhs.size(), rhs.size());
  int cmp = std::memcmp(lhs.data(), rhs.data(), common);
  if (cmp != 0)
  {
    return cmp < 0;
  }

  return lhs.size() < rhs.size();
}

template <typename S, typename Key, typename Value, typename SerializeKey, typename SerializeValue, typename Compare>
static void prodigyWritePersistentMapAsEntries(
    S&& serializer,
    bytell_hash_map<Key, Value>& map,
    SerializeKey&& serializeKey,
    SerializeValue&& serializeValue,
    Compare&& compare)
{
  if constexpr (requires { serializer.detachPersistentMap(map); })
  {
    // The ownership visitor must rebuild the map before it visits keys. Hash
    // table keys are const after insertion; assigning a detached String via
    // the normal writer's const_cast path would leave that invariant broken.
    serializer.detachPersistentMap(map);
    return;
  }

  Vector<ProdigyPersistentMapEntryRef<Key, Value>> entries = {};
  entries.reserve(map.size());
  for (const auto& [key, value] : map)
  {
    entries.push_back(ProdigyPersistentMapEntryRef<Key, Value> {&key, &value});
  }

  std::sort(entries.begin(), entries.end(), [&](const auto& lhs, const auto& rhs) -> bool {
    return compare(*lhs.key, *rhs.key);
  });
  serializer.container(entries, UINT32_MAX, [&](S& serializer, ProdigyPersistentMapEntryRef<Key, Value>& entry) {
    serializeKey(serializer, const_cast<Key&>(*entry.key));
    serializeValue(serializer, const_cast<Value&>(*entry.value));
  });
}

template <typename S, typename Key, typename Value, typename SerializeKey, typename SerializeValue, typename Compare>
static void prodigyReadPersistentMapAsEntries(
    S&& serializer,
    bytell_hash_map<Key, Value>& map,
    SerializeKey&& serializeKey,
    SerializeValue&& serializeValue,
    Compare&& compare)
{
  Vector<ProdigyPersistentMapEntry<Key, Value>> entries = {};
  serializer.container(entries, UINT32_MAX, [&](S& serializer, ProdigyPersistentMapEntry<Key, Value>& entry) {
    serializeKey(serializer, entry.key);
    serializeValue(serializer, entry.value);
  });

  if (serializer.adapter().error() != bitsery::ReaderError::NoError)
  {
    return;
  }

  std::sort(entries.begin(), entries.end(), [&](const auto& lhs, const auto& rhs) -> bool {
    return compare(lhs.key, rhs.key);
  });

  bytell_hash_map<Key, Value> decoded = {};
  decoded.reserve(entries.size());
  for (ProdigyPersistentMapEntry<Key, Value>& entry : entries)
  {
    decoded.insert_or_assign(std::move(entry.key), std::move(entry.value));
  }

  map.swap(decoded);
}

template <typename S, typename Key, typename Value, typename SerializeKey, typename SerializeValue, typename Compare>
static void prodigySerializePersistentMapAsEntries(
    S&& serializer,
    bytell_hash_map<Key, Value>& map,
    SerializeKey&& serializeKey,
    SerializeValue&& serializeValue,
    Compare&& compare)
{
  using Serializer = std::remove_cv_t<std::remove_reference_t<S>>;
  if constexpr (ProdigyPersistentSerializerIsWriter<Serializer>::value)
  {
    prodigyWritePersistentMapAsEntries(
        serializer,
        map,
        std::forward<SerializeKey>(serializeKey),
        std::forward<SerializeValue>(serializeValue),
        std::forward<Compare>(compare));
  }
  else
  {
    prodigyReadPersistentMapAsEntries(
        serializer,
        map,
        std::forward<SerializeKey>(serializeKey),
        std::forward<SerializeValue>(serializeValue),
        std::forward<Compare>(compare));
  }
}

template <typename S>
static void serialize(S&& serializer, ProdigyPersistentMasterAuthorityPackage& package)
{
  serializer.object(package.tlsVaultFactoriesByApp);
  serializer.object(package.apiCredentialSetsByApp);
  prodigySerializePersistentMapAsEntries(
      serializer,
      package.reservedApplicationIDsByName,
      [](S& serializer, String& key) {
        serializer.text1b(key, UINT32_MAX);
      },
      [](S& serializer, uint16_t& value) {
        serializer.value2b(value);
      },
      [](const String& lhs, const String& rhs) -> bool {
        return prodigyPersistentStringComesBefore(lhs, rhs);
      });
  prodigySerializePersistentMapAsEntries(
      serializer,
      package.reservedApplicationNamesByID,
      [](S& serializer, uint16_t& key) {
        serializer.value2b(key);
      },
      [](S& serializer, String& value) {
        serializer.text1b(value, UINT32_MAX);
      },
      [](const uint16_t& lhs, const uint16_t& rhs) -> bool {
        return lhs < rhs;
      });
  serializer.object(package.reservedApplicationServices);

  serializer.value2b(package.nextReservableApplicationID);
  serializer.object(package.deploymentPlans);
  serializer.object(package.failedDeployments);
  prodigySerializeMasterAuthorityRuntimeState(
      serializer, package.runtimeState, &package.containerRuntimeStates, &package.servingRuntimeStates);
}

// One service this member advertises, as its startup parameters name it.
class ContainerOwnService {
public:

  uint8_t role = 0; // ProdigySDK::ServiceRole
  uint32_t shardGroup = ProdigySDK::NoShardGroup;
  uint16_t port = 0;

  bool operator==(const ContainerOwnService&) const = default;
};

template <typename S>
static void serialize(S&& serializer, ContainerOwnService& service)
{
  serializer.value1b(service.role);
  serializer.value4b(service.shardGroup);
  serializer.value2b(service.port);
}

// A startup pairing in the full form: exactly the startup tail of
// prodigy/pairing.wire.h (the body from `role` onward, activate implied), so
// the reserved byte is carried and must be 0, and only nameLength name bytes
// follow.  A reader refuses a nonzero reserved byte and a length of 0 or above
// 96; the name's alphabet is checked by prodigyContainerParametersIdentityValid
// after decoding.
template <typename S>
static void serialize(S&& serializer, ProdigyPairingFrame& frame)
{
  using Serializer = std::remove_cv_t<std::remove_reference_t<S>>;
  constexpr bool reader = !ProdigyPersistentSerializerIsWriter<Serializer>::value &&
      requires { serializer.adapter().error(bitsery::ReaderError::InvalidData); };
  uint8_t reserved = 0;
  serializer.value1b(frame.role);
  serializer.value1b(reserved);
  serializer.value4b(frame.serviceShardGroup);
  serializer.value4b(frame.peerShardGroup);
  serializer.value2b(frame.port);
  serializer.value16b(frame.secret);
  serializer.value16b(frame.address);
  serializer.value8b(frame.pairingToken);
  serializer.value1b(frame.nameLength);
  if constexpr (reader)
  {
    frame.peerApplicationName = {};
    if (reserved != 0 || frame.nameLength == 0 || frame.nameLength > ProdigySDK::MaxApplicationNameBytes)
    {
      frame.nameLength = 0;
      serializer.adapter().error(bitsery::ReaderError::InvalidData);
      return;
    }
  }
  // A writer never holds an impossible length: the encoders refuse such a
  // frame before serializing (prodigyContainerParametersIdentityValid).
  const uint8_t nameLength = frame.nameLength > ProdigySDK::MaxApplicationNameBytes ? 0 : frame.nameLength;
  for (uint8_t index = 0; index < nameLength; ++index) serializer.value1b(frame.peerApplicationName[index]);
}

// The own-roles bit of a role: bit r is set when this member holds role r.
constexpr static uint8_t prodigyOwnRoleBit(uint8_t role)
{
  return uint8_t(1u << role);
}

static inline bool prodigyBackgroundChildCgroupValid(int32_t fd)
{
  return fd == -1 || fd >= 3;
}

class ContainerParameters { // startup payload for container launch; stateful topology metadata uses the full serializer path
public:

  uint128_t uuid;
  uint64_t deploymentID = 0;
  uint32_t taskAttemptNumber = 0;

  uint32_t memoryMB;
  uint32_t storageMB;
  uint16_t nLogicalCores;
  Vector<int32_t> isolatedChildCgroups;
  // The inherited cgroup FD for the container's background child, or -1 when
  // it has none. Every startup form refuses any other value below 3.
  int32_t backgroundChildCgroup = -1;
  ApplicationCPUMode cpuMode = ApplicationCPUMode::isolated;
  uint32_t requestedCPUMillis = 0;

  int neuronFD;
  int lowCPU;
  int highCPU;

  // What a container learns about its place in the mesh: its own name, the
  // roles it holds, its group, what it advertises, and its peers by name.
  // Prodigy's numeric services stay in the Neuron's ContainerPlan.
  String applicationName;
  uint8_t ownRoles = 0;
  uint32_t shardGroup = ProdigySDK::NoShardGroup;
  uint32_t shardGroups = 0;
  Vector<ContainerOwnService> ownServices;
  Vector<ProdigyPairingFrame> subscriptionPairings; // startup tails, activate implied
  Vector<ProdigyPairingFrame> advertisementPairings;

  IPPrefix private6;
  Vector<Wormhole> wormholes;
  Vector<Whitehole> whiteholes;

  bool justCrashed; // restartable containers would receive this

  uint8_t datacenterUniqueTag = 0;

  bool hasCredentialBundle = false;
  CredentialBundle credentialBundle;
  StatefulTopology statefulTopology;

  Vector<uint64_t> flags;

  // Appended after the legacy payload tail. A zero protocolVersion means no
  // startup authority was supplied, including legacy producers without the
  // appended tail.
  ProdigyStatefulStoreSeedAuthority statefulStoreSeedAuthority = {.protocolVersion = 0};
};

// Only the optional background descriptor has an absent (-1) encoding.
// Each entry in the isolated list names an actual inherited descriptor.
static inline bool prodigyContainerChildCgroupsValid(const ContainerParameters& parameters)
{
  if (parameters.isolatedChildCgroups.size() > prodigyContainerRuntimeLimits.maxIsolatedChildCgroups ||
      !prodigyBackgroundChildCgroupValid(parameters.backgroundChildCgroup)) return false;
  for (int32_t fd : parameters.isolatedChildCgroups)
    if (fd < 3) return false;
  return true;
}

// Every reader of either startup form applies this: an own name of 1-96
// bytes of [A-Za-z0-9_.-] not starting with a digit, role bits 1-5 only, own services and peers on one
// of the five roles, and every peer named.
static inline bool prodigyContainerParametersIdentityValid(const ContainerParameters& parameters)
{
  constexpr uint8_t roleBits = prodigyOwnRoleBit(1) | prodigyOwnRoleBit(2) | prodigyOwnRoleBit(3) |
      prodigyOwnRoleBit(4) | prodigyOwnRoleBit(5);
  if (!ProdigySDK::applicationNameValid(parameters.applicationName.data(), parameters.applicationName.size()) ||
      (parameters.ownRoles & uint8_t(~roleBits)) != 0)
  {
    return false;
  }
  for (const ContainerOwnService& service : parameters.ownServices)
  {
    if (!ProdigySDK::serviceRoleValid(service.role)) return false;
  }
  for (const ProdigyPairingFrame& pairing : parameters.subscriptionPairings)
  {
    if (!prodigyPairingFrameEncodable(pairing)) return false;
  }
  for (const ProdigyPairingFrame& pairing : parameters.advertisementPairings)
  {
    if (!prodigyPairingFrameEncodable(pairing)) return false;
  }
  return true;
}

enum class StatefulInitialStoreDisposition : uint64_t {
  mustRecover = 0,
  initialEmptyAuthorized = 1
};

constexpr static uint32_t prodigyContainerStartupFlagShardGroupIndex = 0;
constexpr static uint32_t prodigyContainerStartupFlagShardGroupCountIndex = 1;
constexpr static uint32_t prodigyContainerStartupFlagInitialStoreDispositionIndex = 2;

static inline StatefulInitialStoreDisposition prodigyStatefulInitialStoreDispositionFromStartupFlags(
    const Vector<uint64_t>& flags)
{
  if (flags.size() <= prodigyContainerStartupFlagInitialStoreDispositionIndex ||
      flags[prodigyContainerStartupFlagInitialStoreDispositionIndex] !=
          uint64_t(StatefulInitialStoreDisposition::initialEmptyAuthorized))
  {
    return StatefulInitialStoreDisposition::mustRecover;
  }
  return StatefulInitialStoreDisposition::initialEmptyAuthorized;
}

// A member of a newly constructed shard group subscribes to its group's
// seeding role from its first healthy report. Once it has served, that
// subscription starts at scheduled, so every later launch has its feeders.
static inline void prodigyStatefulSeedingSubscribesFromScheduled(bytell_hash_map<uint64_t, Subscription>& subscriptions,
                                                                 uint64_t seeding)
{
  if (auto it = subscriptions.find(seeding); seeding != 0 && it != subscriptions.end() &&
      it->second.startAt == ContainerState::healthy)
    it->second.startAt = ContainerState::scheduled;
}

static inline StatefulInitialStoreDisposition prodigyStatefulInitialStoreDispositionForPlan(
    const ContainerPlan& plan)
{
  if (!plan.isStateful || plan.config.type != ApplicationType::stateful || plan.nShardGroups == 0 ||
      plan.shardGroup >= plan.nShardGroups || plan.statefulTopology.shardGroup != plan.shardGroup ||
      plan.statefulMeshRoles.sibling == 0 || plan.statefulMeshRoles.seeding == 0 ||
      !prodigyStatefulMeshRolesConfigured(plan.statefulMeshRoles) ||
      !plan.statefulMeshRoles.hasDistinctServices() ||
      !prodigyStatefulTopologyServesClients(plan.statefulTopology) ||
      (plan.statefulTopology.servingMode != StatefulTopologyServingMode::serve &&
       !prodigyStatefulTopologyIsAllMastersSeedBootstrap(plan.statefulTopology)))
  {
    return StatefulInitialStoreDisposition::mustRecover;
  }

  // Every member subscribes to its own group's seeding role, so the
  // subscriptions no longer say how the member was created; the plan's
  // construction fact does.
  if (!plan.initialEmptyStoreAuthorized) return StatefulInitialStoreDisposition::mustRecover;

  bool siblingDeclared = false;
  for (const auto& [service, subscription] : plan.subscriptions)
  {
    const StatefulMeshRole role = plan.statefulMeshRoles.classify(service);
    if (role == StatefulMeshRole::sibling && service == plan.statefulMeshRoles.sibling &&
        subscription.startAt == ContainerState::scheduled &&
        subscription.stopAt == ContainerState::destroying && subscription.nature == SubscriptionNature::all)
    {
      siblingDeclared = true;
    }
    else if (role == StatefulMeshRole::seeding && service == plan.statefulMeshRoles.seeding &&
             subscription.startAt == ContainerState::scheduled && subscription.stopAt == ContainerState::destroying &&
             (subscription.nature == SubscriptionNature::all ||
              (subscription.nature == SubscriptionNature::none &&
               prodigyStatefulTopologyIsAllMastersSeedBootstrap(plan.statefulTopology))))
    {
    }
    else
    {
      return StatefulInitialStoreDisposition::mustRecover;
    }
  }

  return siblingDeclared ? StatefulInitialStoreDisposition::initialEmptyAuthorized :
      StatefulInitialStoreDisposition::mustRecover;
}

template <typename S>
static void prodigySerializeContainerParameterFields(S&& serializer, ContainerParameters& params)
{
  serializer.value16b(params.uuid);
  serializer.value8b(params.deploymentID);
  serializer.value4b(params.taskAttemptNumber);
  serializer.value4b(params.memoryMB);
  serializer.value4b(params.storageMB);
  serializer.value2b(params.nLogicalCores);
  serializer.container(params.isolatedChildCgroups, 64, [](S& s, int32_t& fd) {
    s.value4b(fd);
  });
  serializer.value4b(params.backgroundChildCgroup);
  {
    using Serializer = std::remove_cv_t<std::remove_reference_t<S>>;
    if constexpr (!ProdigyPersistentSerializerIsWriter<Serializer>::value &&
                  requires { serializer.adapter().error(bitsery::ReaderError::InvalidData); })
    {
      if (!prodigyContainerChildCgroupsValid(params))
      {
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
        return;
      }
    }
  }
  serializer.value1b(params.cpuMode);
  serializer.value4b(params.requestedCPUMillis);

  serializer.value4b(params.neuronFD);
  serializer.value4b(params.lowCPU);
  serializer.value4b(params.highCPU);

  serializer.text1b(params.applicationName, ProdigySDK::MaxApplicationNameBytes);
  serializer.value1b(params.ownRoles);
  serializer.value4b(params.shardGroup);
  serializer.value4b(params.shardGroups);
  serializer.container(params.ownServices, size_t(prodigyContainerPairingsMax));
  serializer.container(params.subscriptionPairings, size_t(prodigyContainerPairingsMax));
  serializer.container(params.advertisementPairings, size_t(prodigyContainerPairingsMax));

  serializer.object(params.private6);
  serializer.object(params.wormholes);
  serializer.object(params.whiteholes);

  serializer.value1b(params.justCrashed);
  serializer.value1b(params.datacenterUniqueTag);

  serializer.value1b(params.hasCredentialBundle);
  serializer.object(params.credentialBundle);
  serializer.object(params.statefulTopology);
  serializer.container8b(params.flags, UINT32_MAX);
}

template <typename S>
static void serialize(S&& serializer, ContainerParameters& params)
{
  prodigySerializeContainerParameterFields(serializer, params);

  // Bitsery startup payloads predate this authority.  Only consume the
  // append-only tail when it is present so retained launches remain readable.
  if constexpr (requires { serializer.adapter().isCompletedSuccessfully(); })
  {
    if (!serializer.adapter().isCompletedSuccessfully())
    {
      serializer.object(params.statefulStoreSeedAuthority);
      // A further tail was the retired global single-writer membership. A
      // payload carrying it must never launch, so it fails closed.
      if (!serializer.adapter().isCompletedSuccessfully())
        serializer.adapter().error(bitsery::ReaderError::InvalidData);
    }
    else
    {
      params.statefulStoreSeedAuthority = {.protocolVersion = 0};
    }
  }
  else
  {
    serializer.object(params.statefulStoreSeedAuthority);
  }
}

// A Prodigy instance as a Neuron reports it at registration: its systemd
// unit's InvocationID, or pid:<pid>:<start time>. 1..64 characters of
// [0-9A-Za-z:-].
static inline bool prodigyProcessInstanceValid(const String& instance)
{
  if (instance.size() == 0 || instance.size() > 64) return false;
  for (uint64_t index = 0; index < instance.size(); ++index)
  {
    const char c = char(instance[index]);
    if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == ':' || c == '-')) return false;
  }
  return true;
}
