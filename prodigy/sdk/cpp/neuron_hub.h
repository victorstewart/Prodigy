/* SPDX-License-Identifier: Apache-2.0 */

#pragma once

#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <limits>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#if defined(__linux__)
#include <pthread.h>
#include <sched.h>
#endif

#include "prodigy_service_role.h"

namespace ProdigySDK {
constexpr inline char SDKVersion[] = "1.0.0";
constexpr inline char WireSeries[] = "WIRE_V2";
constexpr inline std::uint32_t WireProtocolVersion = 5;
// Decoder limits shared by every Prodigy SDK. A frame larger than
// MaxMessageFrameBytes (the neuron's own control-frame ceiling) is rejected
// before its body is buffered, and a collection count is rejected before any
// allocation when it exceeds MaxWireCollectionElements or when the remaining
// payload is too short to encode that many elements.
constexpr inline std::uint32_t MaxMessageFrameBytes = 256u * 1024u * 1024u;
constexpr inline std::uint32_t MaxWireCollectionElements = 16u * 1024u;

enum class Result : std::int32_t {
  ok = 0,
  again = 1,
  eof = -1,
  io = -2,
  protocol = -3,
  argument = -4,
};

using Bytes = std::vector<std::uint8_t>;
using U128 = std::array<std::uint8_t, 16>;

struct IPAddress {
  U128 address {};
  bool isIPv6 = false;
};

struct IPPrefix {
  U128 address {};
  std::uint8_t cidr = 0;
  bool isIPv6 = false;
};

struct TlsIdentity {
  std::string name;
  std::uint64_t generation = 0;
  std::int64_t notBeforeMs = 0;
  std::int64_t notAfterMs = 0;
  std::string certPEM;
  std::string keyPEM;
  std::string chainPEM;
  std::vector<std::string> dnsSANs;
  std::vector<IPAddress> ipSANs;
  std::vector<std::string> tags;
};

struct ApiCredential {
  std::string name;
  std::string provider;
  std::uint64_t generation = 0;
  std::int64_t expiresAtMs = 0;
  std::int64_t activeFromMs = 0;
  std::int64_t sunsetAtMs = 0;
  std::string material;
  std::map<std::string, std::string> metadata;
};

enum class TlsResumptionKeyRole : std::uint8_t {
  issueAndAccept = 0,
  acceptOnly = 1,
};

struct TlsResumptionKeyEpoch {
  std::uint64_t generation = 0;
  TlsResumptionKeyRole role = TlsResumptionKeyRole::acceptOnly;
  std::array<std::uint8_t, 16> keyID {};
  std::array<std::uint8_t, 32> masterSecret {};
  std::int64_t issueUntilMs = 0;
  std::int64_t acceptUntilMs = 0;
};

struct TlsResumptionSnapshot {
  std::uint64_t generation = 0;
  std::string wormholeName;
  std::vector<TlsResumptionKeyEpoch> keyRing;
};

struct TlsResumptionApplyResult {
  std::string wormholeName;
  std::uint64_t generation = 0;
  bool success = false;
  std::string failureReason;
};

struct TlsIdentityApplyResult {
  std::string identityName;
  std::uint64_t generation = 0;
  bool success = false;
  std::string failureReason;
};

struct CredentialBundle {
  std::vector<TlsIdentity> tlsIdentities;
  std::vector<ApiCredential> apiCredentials;
  std::vector<TlsResumptionSnapshot> tlsResumptionSnapshots;
  std::uint64_t bundleGeneration = 0;
};

struct CredentialDelta {
  std::uint64_t bundleGeneration = 0;
  std::vector<TlsIdentity> updatedTLS;
  std::vector<std::string> removedTLSNames;
  std::vector<ApiCredential> updatedAPI;
  std::vector<std::string> removedAPINames;
  std::vector<TlsResumptionSnapshot> updatedResumptionSnapshots;
  std::vector<std::string> removedResumptionWormholeNames;
  std::string reason;
};

struct TlsResumptionApplyAck {
  std::vector<TlsResumptionApplyResult> results;
};

struct CredentialApplyAck {
  std::vector<TlsIdentityApplyResult> tlsResults;
  std::vector<TlsResumptionApplyResult> resumptionResults;
};

static inline bool credentialDeltaHasResumption(const CredentialDelta& delta)
{
  return delta.updatedResumptionSnapshots.empty() == false ||
         delta.removedResumptionWormholeNames.empty() == false;
}

static inline void applyCredentialDelta(CredentialBundle& bundle, const CredentialDelta& delta)
{
  auto eraseTlsByName = [&](const std::string& name) {
    for (auto it = bundle.tlsIdentities.begin(); it != bundle.tlsIdentities.end();)
    {
      if (it->name == name)
      {
        it = bundle.tlsIdentities.erase(it);
      }
      else
      {
        ++it;
      }
    }
  };

  auto eraseApiByName = [&](const std::string& name) {
    for (auto it = bundle.apiCredentials.begin(); it != bundle.apiCredentials.end();)
    {
      if (it->name == name)
      {
        it = bundle.apiCredentials.erase(it);
      }
      else
      {
        ++it;
      }
    }
  };

  for (const std::string& name : delta.removedTLSNames)
  {
    eraseTlsByName(name);
  }
  for (const std::string& name : delta.removedAPINames)
  {
    eraseApiByName(name);
  }

  for (const TlsIdentity& identity : delta.updatedTLS)
  {
    eraseTlsByName(identity.name);
    bundle.tlsIdentities.push_back(identity);
  }
  for (const ApiCredential& credential : delta.updatedAPI)
  {
    eraseApiByName(credential.name);
    bundle.apiCredentials.push_back(credential);
  }

  bundle.bundleGeneration = delta.bundleGeneration;
}

// One of this member's own advertised services.
struct OwnService {
  ServiceRole role {};
  std::uint32_t shardGroup = NoShardGroup;
  std::uint16_t port = 0;

  bool operator==(const OwnService&) const = default;
};

// A pairing as this container sees it. In a subscription pairing the peer is
// the advertiser: its application, the role it advertises and its group. In
// an advertisement pairing the peer is the subscriber's application; role and
// serviceShardGroup say which of this container's own services it is for, and
// peerShardGroup is the subscriber's own group. Both directions use this one
// record; startup pairings have activate set.
struct Pairing {
  bool activate = false;
  ServiceRole role {};
  std::uint32_t serviceShardGroup = NoShardGroup;
  std::uint32_t peerShardGroup = NoShardGroup;
  std::uint16_t port = 0;
  U128 secret {};
  U128 address {};
  // Transitional and opaque. Only the Aegis pairing hash reads it;
  // applications must not, and it will be removed.
  std::uint64_t pairingToken = 0;
  std::string peerApplicationName;

  bool peerIs(std::string_view name, ServiceRole peerRole) const
  {
    return role == peerRole && peerApplicationName == name;
  }

  bool operator==(const Pairing&) const = default;
};

using AdvertisementPairing = Pairing;
using SubscriptionPairing = Pairing;

// One resize operation on ContainerTopic::resourceDelta, both directions. The
// Neuron sends phase request with the target; the container answers with the
// same deltaID and adopted (what it now uses; it may answer more than once as
// adoption progresses), rejected, or deferred (grant fine, adoption pending).
enum class ResourceDeltaPhase : std::uint8_t {
  request = 0,
  adopted = 1,
  rejected = 2,
  deferred = 3,
};

enum class ResourceDeltaCPUMode : std::uint8_t {
  dedicated = 0,
  shared = 1,
};

// Why a store rejected or deferred: unspecified; relaunchRequired (only a
// relaunch at the new size can do this); belowAllocated (the target is below
// what the store has allocated).
enum class ResourceDeltaReasonCode : std::uint8_t {
  unspecified = 0,
  relaunchRequired = 1,
  belowAllocated = 2,
};

struct ResourceDelta {
  static constexpr std::uint8_t version = 2;
  static constexpr std::size_t maxReasonBytes = 256;

  ResourceDeltaPhase phase = ResourceDeltaPhase::request;
  std::uint64_t deltaID = 0;
  ResourceDeltaCPUMode cpuMode = ResourceDeltaCPUMode::dedicated;
  // Dedicated: whole cores. Shared: the core hint only; cpuMillis is the grant.
  std::uint16_t logicalCores = 0;
  std::uint32_t cpuMillis = 0;
  std::uint32_t memoryMB = 0;
  std::uint32_t storageMB = 0;
  // Dedicated: the inclusive CPU range of the grant. Shared: 0, 0.
  std::uint16_t lowCPU = 0;
  std::uint16_t highCPU = 0;
  bool isDownscale = false;
  std::uint32_t graceSeconds = 0;
  // Rejected and deferred only; unspecified otherwise.
  ResourceDeltaReasonCode reasonCode = ResourceDeltaReasonCode::unspecified;
  std::string reason;

  bool operator==(const ResourceDelta&) const = default;
};

// Payload of every ready frame (ContainerTopic::healthy): whether this
// container answers resizes and, when it does, how long the Neuron waits for
// an answer that is not deferred. With acknowledgesResize false the timeout is
// ignored and reads as the default.
struct ResizeAdoptionDeclaration {
  static constexpr std::uint8_t version = 1;
  static constexpr std::uint16_t defaultTimeoutSeconds = 30;
  static constexpr std::uint16_t maxTimeoutSeconds = 600;

  bool acknowledgesResize = false;
  std::uint16_t adoptionTimeoutSeconds = defaultTimeoutSeconds;

  bool operator==(const ResizeAdoptionDeclaration&) const = default;
};

struct MetricPair {
  std::uint64_t key = 0;
  std::uint64_t value = 0;
};

// Another member of this container's stateful application is permanently
// retired: its identity never returns. Restarts, in-place updates and
// transient disconnects never produce one. A non-zero replacement names the
// member that took its place; that member's pairings were delivered first.
struct StatefulMemberRetirement {
  std::uint64_t sequence = 0;
  U128 containerUUID {};
  U128 address {};
  std::uint32_t shardGroup = 0;
  U128 replacementContainerUUID {};
  U128 replacementAddress {};
};

struct ControlPolicy {
  bool credentialsRefreshAck = false;
};

constexpr inline std::size_t MaxIsolatedChildCgroups = 64;

struct ContainerParameters {
  U128 uuid {};
  std::uint32_t memoryMB = 0;
  std::uint32_t storageMB = 0;
  std::uint16_t logicalCores = 0;
  std::vector<std::int32_t> isolatedChildCgroups;
  // The background child's inherited cgroup FD, or -1 when there is none.
  std::int32_t backgroundChildCgroup = -1;
  std::int32_t neuronFD = -1;
  std::int32_t lowCPU = 0;
  std::int32_t highCPU = 0;
  // This container's own application name.
  std::string applicationName;
  // Bit r is set when this member holds role r (1-5); see holdsRole.
  std::uint8_t ownRoles = 0;
  // NoShardGroup and 0 when stateless.
  std::uint32_t shardGroup = NoShardGroup;
  std::uint32_t shardGroups = 0;
  std::vector<OwnService> ownServices;
  std::vector<SubscriptionPairing> subscriptionPairings;
  std::vector<AdvertisementPairing> advertisementPairings;
  IPPrefix private6;
  bool justCrashed = false;
  std::uint8_t datacenterUniqueTag = 0;
  std::vector<std::uint64_t> flags;
  std::optional<CredentialBundle> credentialBundle;
  std::uint32_t taskAttemptNumber = 0;

  bool holdsRole(ServiceRole role) const
  {
    return serviceRoleValid(std::uint8_t(role)) && (ownRoles & (1u << std::uint8_t(role))) != 0;
  }

  // Sharding is held only by members of a sharded plan.
  bool sharded(void) const
  {
    return holdsRole(ServiceRole::sharding);
  }
};

// A dedicated-CPU container's cores as the kernel holds them now
// (NeuronHub::currentCPURange). ContainerParameters' lowCPU and highCPU are
// only the cores the container launched on: the Neuron may move them while it
// runs and re-pins every pinned thread to the same index.
struct ContainerCPURange {
  std::int32_t lowCPU = -1;
  std::int32_t highCPU = -1;

  bool operator==(const ContainerCPURange& other) const = default;
};

enum class ContainerTopic : std::uint16_t {
  none = 0,
  ping = 1,
  pong = 2,
  stop = 3,
  advertisementPairing = 4,
  subscriptionPairing = 5,
  healthy = 6,
  message = 7,
  resourceDelta = 8,
  datacenterUniqueTag = 9,
  statistics = 10,
  // 11 carried the retired resource delta ack; never reused, ingress rejects it.
  reserved11 = 11,
  credentialsRefresh = 12,
  wormholesRefresh = 13,
  runtimeReady = 14,
  taskResult = 15,
  // 16-21 carried retired cross-cluster cousin sessions, cousin carrier
  // frames, cross-cluster stateful data authority and single-writer mesh
  // receipts; 24, 25 and 29 carried the retired three-site
  // qualification.  The slots stay reserved (never reuse or renumber) and
  // ingress rejects them.
  reserved16 = 16,
  reserved17 = 17,
  reserved18 = 18,
  reserved19 = 19,
  reserved20 = 20,
  reserved21 = 21,
  statefulStoreReceipt = 22,
  statefulStoreSeedAuthority = 23,
  reserved24 = 24,
  reserved25 = 25,
  reserved26 = 26,
  statefulStoreSourceCut = 27,
  statefulStoreProofRecovery = 28,
  reserved29 = 29,
  // 30-36 are Prodigy-internal topics no SDK container receives.
  statefulMemberRetired = 37,
  // Neuron -> container only: this member's status for one of its
  // single-holder advertisements.
  singleHolder = 38,
  // Neuron -> container only: the member's shard group and the deployment's
  // current shard-group count, sent when the count grows. No reply; the SDK
  // accepts it and ignores the body.
  statefulShardGroups = 39,
  // 40 is container -> Neuron recovery progress, which no SDK sends yet.
  // One encoded conditional handoff, relayed to a member of a group with
  // conditional routing. The SDK accepts it and ignores the body.
  conditionalHandoff = 41,
};

// The single-holder notice body: exactly 16 bytes, little-endian, packed:
// version u8 (2), role u8 (1-5), is_holder u8 (0/1), reserved u8 (0),
// shard_group u32, generation u64 (never 0).
constexpr inline std::uint8_t SingleHolderNoticeVersion = 2;
constexpr inline std::size_t SingleHolderNoticeBytes = 16;

struct SingleHolderNotice {
  ServiceRole role {};
  std::uint32_t shardGroup = NoShardGroup;
  std::uint64_t generation = 0;
  bool isHolder = false;

  bool operator==(const SingleHolderNotice&) const = default;
};

// This member's latest status for one single-holder advertisement.  Before
// the first notice it is unknown, generation 0 and not the holder.
struct SingleHolderState {
  bool known = false;
  std::uint64_t generation = 0;
  bool isHolder = false;

  bool operator==(const SingleHolderState&) const = default;
};

// Strict: exactly 16 bytes, version 2, a role of 1-5, is_holder 0 or 1,
// reserved 0 and a nonzero generation.
inline Result decodeSingleHolderNotice(const std::uint8_t *payload, std::size_t payloadSize, SingleHolderNotice& notice)
{
  notice = {};
  if (payload == nullptr || payloadSize != SingleHolderNoticeBytes || payload[0] != SingleHolderNoticeVersion ||
      serviceRoleValid(payload[1]) == false || payload[2] > 1 || payload[3] != 0)
  {
    return Result::protocol;
  }

  std::uint32_t shardGroup = 0;
  std::uint64_t generation = 0;
  for (std::size_t index = 0; index < 4; ++index)
  {
    shardGroup |= std::uint32_t(payload[4 + index]) << (8 * index);
  }
  for (std::size_t index = 0; index < 8; ++index)
  {
    generation |= std::uint64_t(payload[8 + index]) << (8 * index);
  }
  if (generation == 0)
  {
    return Result::protocol;
  }

  notice.role = ServiceRole(payload[1]);
  notice.isHolder = payload[2] == 1;
  notice.shardGroup = shardGroup;
  notice.generation = generation;
  return Result::ok;
}

inline Result decodeSingleHolderNotice(const Bytes& payload, SingleHolderNotice& notice)
{
  return decodeSingleHolderNotice(payload.data(), payload.size(), notice);
}

inline void encodeSingleHolderNotice(const SingleHolderNotice& notice, Bytes& output)
{
  output.assign(SingleHolderNoticeBytes, 0);
  output[0] = SingleHolderNoticeVersion;
  output[1] = std::uint8_t(notice.role);
  output[2] = notice.isHolder ? 1 : 0;
  for (std::size_t index = 0; index < 4; ++index)
  {
    output[4 + index] = std::uint8_t(notice.shardGroup >> (8 * index));
  }
  for (std::size_t index = 0; index < 8; ++index)
  {
    output[8 + index] = std::uint8_t(notice.generation >> (8 * index));
  }
}

struct MessageFrame {
  ContainerTopic topic = ContainerTopic::none;
  Bytes payload;
};

using ReadAllFromFD = std::function<Result(int, Bytes&)>;

class NeuronHub;

class Dispatch {
public:

  virtual ~Dispatch() = default;

  virtual void beginShutdown(NeuronHub& hub)
  {
    (void)hub;
  }

  virtual void endOfDynamicArgs(NeuronHub& hub)
  {
    (void)hub;
  }

  virtual void advertisementPairing(NeuronHub& hub, const AdvertisementPairing& pairing)
  {
    (void)hub;
    (void)pairing;
  }

  virtual void subscriptionPairing(NeuronHub& hub, const SubscriptionPairing& pairing)
  {
    (void)hub;
    (void)pairing;
  }

  // A resize request. A hub that called declareResizeAdoption answers it, now
  // or later, with adoptResourceDelta, rejectResourceDelta or
  // deferResourceDelta and the request's deltaID; otherwise the Neuron's own
  // step has completed it and hub.parameters already shows the target.
  virtual void resourceDelta(NeuronHub& hub, const ResourceDelta& delta)
  {
    (void)hub;
    (void)delta;
  }

  virtual void credentialsRefresh(NeuronHub& hub, const CredentialDelta& delta)
  {
    (void)hub;
    (void)delta;
  }

  virtual void wormholesRefreshRaw(NeuronHub& hub, const Bytes& payload)
  {
    (void)hub;
    (void)payload;
  }

  virtual void messageFromProdigy(NeuronHub& hub, const Bytes& payload)
  {
    (void)hub;
    (void)payload;
  }

  // Return true once the retirement is durably applied: the hub then queues
  // the acknowledgement. Return false to acknowledge later with
  // NeuronHub::queueStatefulMemberRetiredAck. Until acknowledged, Prodigy
  // redelivers the notice to each new process incarnation; a notice may
  // therefore arrive more than once and must be applied idempotently.
  virtual bool statefulMemberRetired(NeuronHub& hub, const StatefulMemberRetirement& retirement)
  {
    (void)hub;
    (void)retirement;
    return false;
  }

  // This member's status for its single-holder service (role, shardGroup).
  // Prodigy pairs subscribers of other applications only with the holder;
  // the generation grows on every holder change.
  virtual void singleHolder(NeuronHub& hub, ServiceRole role, std::uint32_t shardGroup, std::uint64_t generation, bool isHolder)
  {
    (void)hub;
    (void)role;
    (void)shardGroup;
    (void)generation;
    (void)isHolder;
  }
};

namespace Detail {
constexpr static std::uint8_t frameHeaderSize = 8;
constexpr static std::uint8_t frameAlignment = 16;

// Smallest wire encoding of one element of each decoded collection.
constexpr static std::size_t wireStringMinBytes = 4;                       // u32 length
constexpr static std::size_t wireStringPairMinBytes = 8;                   // two strings
constexpr static std::size_t wireIPAddressMinBytes = 17;                   // 16 bytes + bool
constexpr static std::size_t wireTlsIdentityMinBytes = 52;                 // 4 strings, u64, 2 i64, 3 arrays
constexpr static std::size_t wireApiCredentialMinBytes = 48;               // 3 strings, u64, 3 i64, map
constexpr static std::size_t wireTlsResumptionKeyEpochMinBytes = 73;       // u64, u8, 16, 32, 2 i64
constexpr static std::size_t wireTlsResumptionSnapshotMinBytes = 16;       // u64, string, array
constexpr static std::size_t wireApplyResultMinBytes = 17;                 // string, u64, bool, string
constexpr static std::size_t wireOwnServiceMinBytes = 7;                   // u8, u32, u16
constexpr static std::size_t wirePairingTailMinBytes = 54;                 // fixed tail, 1-byte name
constexpr static std::size_t wireFlagMinBytes = 8;                         // u64

static inline bool validMessageFrameSize(std::uint32_t frameSize)
{
  return frameSize >= frameHeaderSize &&
         frameSize <= MaxMessageFrameBytes &&
         (frameSize % frameAlignment) == 0;
}
constexpr static std::array<std::uint8_t, 8> containerParametersMagic = {'P', 'R', 'D', 'P', 'A', 'R', '0', '3'};
constexpr static std::array<std::uint8_t, 8> credentialBundleMagic = {'P', 'R', 'D', 'B', 'U', 'N', '0', '1'};
constexpr static std::array<std::uint8_t, 8> credentialDeltaMagic = {'P', 'R', 'D', 'D', 'E', 'L', '0', '1'};
constexpr static std::array<std::uint8_t, 8> tlsResumptionApplyAckMagic = {'P', 'R', 'D', 'A', 'C', 'K', '0', '1'};
constexpr static std::array<std::uint8_t, 8> credentialApplyAckMagic = {'P', 'R', 'D', 'C', 'A', 'C', '0', '1'};

// The pairing body (topics 4 and 5): version u8 (1), activate u8 (0/1),
// role u8 (1-5), reserved u8 (0), serviceShardGroup u32, peerShardGroup u32,
// port u16, secret u128, address u128, pairingToken u64, nameLength u8
// (1-96), peerApplicationName.
constexpr static std::uint8_t pairingFrameVersion = 1;
constexpr static std::size_t pairingFrameFixedBytes = 55;

static inline std::uint32_t readU32LE(const std::uint8_t *data)
{
  return std::uint32_t(data[0]) | (std::uint32_t(data[1]) << 8) | (std::uint32_t(data[2]) << 16) | (std::uint32_t(data[3]) << 24);
}

static inline std::uint16_t readU16LE(const std::uint8_t *data)
{
  return std::uint16_t(data[0]) | (std::uint16_t(data[1]) << 8);
}

static inline std::uint64_t readU64LE(const std::uint8_t *data)
{
  return std::uint64_t(data[0]) | (std::uint64_t(data[1]) << 8) | (std::uint64_t(data[2]) << 16) | (std::uint64_t(data[3]) << 24) | (std::uint64_t(data[4]) << 32) | (std::uint64_t(data[5]) << 40) | (std::uint64_t(data[6]) << 48) | (std::uint64_t(data[7]) << 56);
}

static inline std::int32_t readI32LE(const std::uint8_t *data)
{
  const std::uint32_t raw = readU32LE(data);
  std::int32_t value = 0;
  std::memcpy(&value, &raw, sizeof(value));
  return value;
}

static inline std::int64_t readI64LE(const std::uint8_t *data)
{
  const std::uint64_t raw = readU64LE(data);
  std::int64_t value = 0;
  std::memcpy(&value, &raw, sizeof(value));
  return value;
}

static inline void appendU8(Bytes& output, std::uint8_t value)
{
  output.push_back(value);
}

static inline void appendU16LE(Bytes& output, std::uint16_t value)
{
  output.push_back(static_cast<std::uint8_t>(value & 0xffu));
  output.push_back(static_cast<std::uint8_t>((value >> 8) & 0xffu));
}

static inline void appendU32LE(Bytes& output, std::uint32_t value)
{
  output.push_back(static_cast<std::uint8_t>(value & 0xffu));
  output.push_back(static_cast<std::uint8_t>((value >> 8) & 0xffu));
  output.push_back(static_cast<std::uint8_t>((value >> 16) & 0xffu));
  output.push_back(static_cast<std::uint8_t>((value >> 24) & 0xffu));
}

static inline void appendU64LE(Bytes& output, std::uint64_t value)
{
  for (std::uint32_t shift = 0; shift < 64; shift += 8)
  {
    output.push_back(static_cast<std::uint8_t>((value >> shift) & 0xffu));
  }
}

static inline void appendI64LE(Bytes& output, std::int64_t value)
{
  std::uint64_t raw = 0;
  std::memcpy(&raw, &value, sizeof(raw));
  appendU64LE(output, raw);
}

static inline void appendBool(Bytes& output, bool value)
{
  appendU8(output, value ? 1u : 0u);
}

static inline bool appendString(Bytes& output, const std::string& value)
{
  if (value.size() > std::numeric_limits<std::uint32_t>::max())
  {
    return false;
  }

  appendU32LE(output, static_cast<std::uint32_t>(value.size()));
  output.insert(output.end(), value.begin(), value.end());
  return true;
}

static inline bool appendStringVector(Bytes& output, const std::vector<std::string>& values)
{
  if (values.size() > std::numeric_limits<std::uint32_t>::max())
  {
    return false;
  }

  appendU32LE(output, static_cast<std::uint32_t>(values.size()));
  for (const std::string& value : values)
  {
    if (appendString(output, value) == false)
    {
      return false;
    }
  }

  return true;
}

class Reader {
private:

  const std::uint8_t *data = nullptr;
  std::size_t size = 0;
  std::size_t offset = 0;

public:

  Reader(const std::uint8_t *input, std::size_t inputSize)
      : data(input),
        size(inputSize)
  {
  }

  std::size_t remaining(void) const
  {
    return size - offset;
  }

  bool done(void) const
  {
    return offset == size;
  }

  bool raw(std::size_t count, const std::uint8_t *& value)
  {
    if (count > remaining())
    {
      return false;
    }

    value = (count == 0 || data == nullptr) ? nullptr : data + offset;
    offset += count;
    return true;
  }

  bool u8(std::uint8_t& value)
  {
    const std::uint8_t *bytes = nullptr;
    if (raw(1, bytes) == false || bytes == nullptr)
    {
      return false;
    }

    value = bytes[0];
    return true;
  }

  bool boolean(bool& value)
  {
    std::uint8_t rawValue = 0;
    if (u8(rawValue) == false || rawValue > 1)
    {
      return false;
    }

    value = rawValue != 0;
    return true;
  }

  bool u16(std::uint16_t& value)
  {
    const std::uint8_t *bytes = nullptr;
    if (raw(2, bytes) == false || bytes == nullptr)
    {
      return false;
    }

    value = readU16LE(bytes);
    return true;
  }

  bool u32(std::uint32_t& value)
  {
    const std::uint8_t *bytes = nullptr;
    if (raw(4, bytes) == false || bytes == nullptr)
    {
      return false;
    }

    value = readU32LE(bytes);
    return true;
  }

  bool collectionCount(std::uint32_t& value, std::size_t minElementBytes)
  {
    return u32(value) &&
           value <= MaxWireCollectionElements &&
           static_cast<std::size_t>(value) <= remaining() / minElementBytes;
  }

  bool i32(std::int32_t& value)
  {
    const std::uint8_t *bytes = nullptr;
    if (raw(4, bytes) == false || bytes == nullptr)
    {
      return false;
    }

    value = readI32LE(bytes);
    return true;
  }

  bool u64(std::uint64_t& value)
  {
    const std::uint8_t *bytes = nullptr;
    if (raw(8, bytes) == false || bytes == nullptr)
    {
      return false;
    }

    value = readU64LE(bytes);
    return true;
  }

  bool i64(std::int64_t& value)
  {
    const std::uint8_t *bytes = nullptr;
    if (raw(8, bytes) == false || bytes == nullptr)
    {
      return false;
    }

    value = readI64LE(bytes);
    return true;
  }

  bool u128(U128& value)
  {
    const std::uint8_t *bytes = nullptr;
    if (raw(value.size(), bytes) == false || bytes == nullptr)
    {
      return false;
    }

    std::memcpy(value.data(), bytes, value.size());
    return true;
  }

  template <std::size_t N>
  bool fixedBytes(std::array<std::uint8_t, N>& value)
  {
    const std::uint8_t *bytes = nullptr;
    if (raw(value.size(), bytes) == false || bytes == nullptr)
    {
      return false;
    }

    std::memcpy(value.data(), bytes, value.size());
    return true;
  }

  bool string(std::string& value)
  {
    std::uint32_t length = 0;
    if (u32(length) == false)
    {
      return false;
    }

    if (length == 0)
    {
      value.clear();
      return true;
    }

    const std::uint8_t *bytes = nullptr;
    if (raw(length, bytes) == false)
    {
      return false;
    }

    value.assign(reinterpret_cast<const char *>(bytes), length);
    return true;
  }
};

static inline bool consumeMagic(Reader& reader, const std::array<std::uint8_t, 8>& magic)
{
  const std::uint8_t *bytes = nullptr;
  if (reader.raw(magic.size(), bytes) == false || bytes == nullptr)
  {
    return false;
  }

  return std::memcmp(bytes, magic.data(), magic.size()) == 0;
}

static inline bool decodeIPAddress(Reader& reader, IPAddress& address)
{
  return reader.u128(address.address) &&
         reader.boolean(address.isIPv6);
}

static inline bool decodeIPPrefix(Reader& reader, IPPrefix& prefix)
{
  return reader.u128(prefix.address) &&
         reader.boolean(prefix.isIPv6) &&
         reader.u8(prefix.cidr);
}

static inline bool decodeStringVector(Reader& reader, std::vector<std::string>& values)
{
  std::uint32_t count = 0;
  if (reader.collectionCount(count, wireStringMinBytes) == false)
  {
    return false;
  }

  values.clear();
  values.reserve(count);
  for (std::uint32_t index = 0; index < count; index += 1)
  {
    std::string value;
    if (reader.string(value) == false)
    {
      return false;
    }

    values.push_back(std::move(value));
  }

  return true;
}

static inline bool decodeIPAddressVector(Reader& reader, std::vector<IPAddress>& values)
{
  std::uint32_t count = 0;
  if (reader.collectionCount(count, wireIPAddressMinBytes) == false)
  {
    return false;
  }

  values.clear();
  values.reserve(count);
  for (std::uint32_t index = 0; index < count; index += 1)
  {
    IPAddress value;
    if (decodeIPAddress(reader, value) == false)
    {
      return false;
    }

    values.push_back(value);
  }

  return true;
}

static inline bool decodeTlsIdentity(Reader& reader, TlsIdentity& identity)
{
  return reader.string(identity.name) &&
         reader.u64(identity.generation) &&
         reader.i64(identity.notBeforeMs) &&
         reader.i64(identity.notAfterMs) &&
         reader.string(identity.certPEM) &&
         reader.string(identity.keyPEM) &&
         reader.string(identity.chainPEM) &&
         decodeStringVector(reader, identity.dnsSANs) &&
         decodeIPAddressVector(reader, identity.ipSANs) &&
         decodeStringVector(reader, identity.tags);
}

static inline bool decodeApiCredential(Reader& reader, ApiCredential& credential)
{
  std::uint32_t metadataCount = 0;
  if (reader.string(credential.name) == false ||
      reader.string(credential.provider) == false ||
      reader.u64(credential.generation) == false ||
      reader.i64(credential.expiresAtMs) == false ||
      reader.i64(credential.activeFromMs) == false ||
      reader.i64(credential.sunsetAtMs) == false ||
      reader.string(credential.material) == false ||
      reader.collectionCount(metadataCount, wireStringPairMinBytes) == false)
  {
    return false;
  }

  credential.metadata.clear();
  for (std::uint32_t index = 0; index < metadataCount; index += 1)
  {
    std::string key;
    std::string value;
    if (reader.string(key) == false || reader.string(value) == false)
    {
      return false;
    }

    credential.metadata[std::move(key)] = std::move(value);
  }

  return true;
}

static inline bool validTlsResumptionKeyRole(std::uint8_t value)
{
  return value <= static_cast<std::uint8_t>(TlsResumptionKeyRole::acceptOnly);
}

static inline bool decodeTlsResumptionKeyEpoch(Reader& reader, TlsResumptionKeyEpoch& epoch)
{
  std::uint8_t role = 0;
  if (reader.u64(epoch.generation) == false ||
      reader.u8(role) == false ||
      validTlsResumptionKeyRole(role) == false ||
      reader.fixedBytes(epoch.keyID) == false ||
      reader.fixedBytes(epoch.masterSecret) == false ||
      reader.i64(epoch.issueUntilMs) == false ||
      reader.i64(epoch.acceptUntilMs) == false)
  {
    return false;
  }

  epoch.role = static_cast<TlsResumptionKeyRole>(role);
  return true;
}

static inline bool decodeTlsResumptionSnapshot(Reader& reader, TlsResumptionSnapshot& snapshot)
{
  std::uint32_t keyCount = 0;
  if (reader.u64(snapshot.generation) == false ||
      reader.string(snapshot.wormholeName) == false ||
      reader.collectionCount(keyCount, wireTlsResumptionKeyEpochMinBytes) == false)
  {
    return false;
  }

  snapshot.keyRing.clear();
  snapshot.keyRing.reserve(keyCount);
  for (std::uint32_t index = 0; index < keyCount; index += 1)
  {
    TlsResumptionKeyEpoch epoch;
    if (decodeTlsResumptionKeyEpoch(reader, epoch) == false)
    {
      return false;
    }

    snapshot.keyRing.push_back(epoch);
  }

  return true;
}

static inline bool decodeTlsResumptionSnapshots(Reader& reader, std::vector<TlsResumptionSnapshot>& snapshots)
{
  std::uint32_t count = 0;
  if (reader.collectionCount(count, wireTlsResumptionSnapshotMinBytes) == false)
  {
    return false;
  }

  snapshots.clear();
  snapshots.reserve(count);
  for (std::uint32_t index = 0; index < count; index += 1)
  {
    TlsResumptionSnapshot snapshot;
    if (decodeTlsResumptionSnapshot(reader, snapshot) == false)
    {
      return false;
    }

    snapshots.push_back(std::move(snapshot));
  }

  return true;
}

static inline bool appendTlsResumptionApplyResults(Bytes& output, const std::vector<TlsResumptionApplyResult>& results)
{
  if (results.size() > std::numeric_limits<std::uint32_t>::max())
  {
    return false;
  }

  appendU32LE(output, static_cast<std::uint32_t>(results.size()));
  for (const TlsResumptionApplyResult& result : results)
  {
    if (appendString(output, result.wormholeName) == false)
    {
      return false;
    }

    appendU64LE(output, result.generation);
    appendBool(output, result.success);
    if (appendString(output, result.failureReason) == false)
    {
      return false;
    }
  }

  return true;
}

static inline bool decodeTlsResumptionApplyResults(Reader& reader, std::vector<TlsResumptionApplyResult>& results)
{
  std::uint32_t count = 0;
  if (reader.collectionCount(count, wireApplyResultMinBytes) == false)
  {
    return false;
  }

  results.clear();
  results.reserve(count);
  for (std::uint32_t index = 0; index < count; index += 1)
  {
    TlsResumptionApplyResult result;
    if (reader.string(result.wormholeName) == false ||
        reader.u64(result.generation) == false ||
        reader.boolean(result.success) == false ||
        reader.string(result.failureReason) == false)
    {
      return false;
    }

    results.push_back(std::move(result));
  }

  return true;
}

static inline bool appendTlsResumptionApplyAckFields(Bytes& output, const TlsResumptionApplyAck& result)
{
  return appendTlsResumptionApplyResults(output, result.results);
}

static inline bool decodeTlsResumptionApplyAckFields(Reader& reader, TlsResumptionApplyAck& result)
{
  return decodeTlsResumptionApplyResults(reader, result.results);
}

static inline bool appendTlsIdentityApplyResults(Bytes& output, const std::vector<TlsIdentityApplyResult>& results)
{
  if (results.size() > std::numeric_limits<std::uint32_t>::max())
  {
    return false;
  }

  appendU32LE(output, static_cast<std::uint32_t>(results.size()));
  for (const TlsIdentityApplyResult& result : results)
  {
    if (appendString(output, result.identityName) == false)
    {
      return false;
    }

    appendU64LE(output, result.generation);
    appendBool(output, result.success);
    if (appendString(output, result.failureReason) == false)
    {
      return false;
    }
  }

  return true;
}

static inline bool decodeTlsIdentityApplyResults(Reader& reader, std::vector<TlsIdentityApplyResult>& results)
{
  std::uint32_t count = 0;
  if (reader.collectionCount(count, wireApplyResultMinBytes) == false)
  {
    return false;
  }

  results.clear();
  results.reserve(count);
  for (std::uint32_t index = 0; index < count; index += 1)
  {
    TlsIdentityApplyResult result;
    if (reader.string(result.identityName) == false ||
        reader.u64(result.generation) == false ||
        reader.boolean(result.success) == false ||
        reader.string(result.failureReason) == false)
    {
      return false;
    }

    results.push_back(std::move(result));
  }

  return true;
}

static inline bool appendCredentialApplyAckFields(Bytes& output, const CredentialApplyAck& result)
{
  return appendTlsIdentityApplyResults(output, result.tlsResults) &&
         appendTlsResumptionApplyResults(output, result.resumptionResults);
}

static inline bool decodeCredentialApplyAckFields(Reader& reader, CredentialApplyAck& result)
{
  return decodeTlsIdentityApplyResults(reader, result.tlsResults) &&
         decodeTlsResumptionApplyResults(reader, result.resumptionResults);
}

static inline bool decodeCredentialBundleBaseFields(Reader& reader, CredentialBundle& bundle)
{
  std::uint32_t tlsCount = 0;
  std::uint32_t apiCount = 0;
  if (reader.collectionCount(tlsCount, wireTlsIdentityMinBytes) == false)
  {
    return false;
  }

  bundle.tlsIdentities.clear();
  bundle.tlsIdentities.reserve(tlsCount);
  for (std::uint32_t index = 0; index < tlsCount; index += 1)
  {
    TlsIdentity identity;
    if (decodeTlsIdentity(reader, identity) == false)
    {
      return false;
    }

    bundle.tlsIdentities.push_back(std::move(identity));
  }

  if (reader.collectionCount(apiCount, wireApiCredentialMinBytes) == false)
  {
    return false;
  }

  bundle.apiCredentials.clear();
  bundle.apiCredentials.reserve(apiCount);
  for (std::uint32_t index = 0; index < apiCount; index += 1)
  {
    ApiCredential credential;
    if (decodeApiCredential(reader, credential) == false)
    {
      return false;
    }

    bundle.apiCredentials.push_back(std::move(credential));
  }

  bundle.tlsResumptionSnapshots.clear();
  return reader.u64(bundle.bundleGeneration);
}

static inline bool decodeCredentialBundleFields(Reader& reader, CredentialBundle& bundle)
{
  return decodeCredentialBundleBaseFields(reader, bundle) &&
         decodeTlsResumptionSnapshots(reader, bundle.tlsResumptionSnapshots);
}

// `nameLength u8` then 1-96 bytes of [A-Za-z0-9_.-].
static inline bool decodeApplicationName(Reader& reader, std::string& name)
{
  std::uint8_t length = 0;
  const std::uint8_t *bytes = nullptr;
  if (reader.u8(length) == false || reader.raw(length, bytes) == false ||
      applicationNameValid(bytes, length) == false)
  {
    return false;
  }

  name.assign(reinterpret_cast<const char *>(bytes), length);
  return true;
}

// The pairing body from `role` onward, as startup carries it.
static inline bool decodePairingTail(Reader& reader, Pairing& pairing)
{
  std::uint8_t role = 0;
  std::uint8_t reserved = 0;
  if (reader.u8(role) == false || reader.u8(reserved) == false ||
      serviceRoleValid(role) == false || reserved != 0)
  {
    return false;
  }

  pairing.role = ServiceRole(role);
  return reader.u32(pairing.serviceShardGroup) &&
         reader.u32(pairing.peerShardGroup) &&
         reader.u16(pairing.port) &&
         reader.u128(pairing.secret) &&
         reader.u128(pairing.address) &&
         reader.u64(pairing.pairingToken) &&
         decodeApplicationName(reader, pairing.peerApplicationName);
}

static inline bool decodePairingPayload(Reader& reader, Pairing& pairing)
{
  std::uint8_t version = 0;
  return reader.u8(version) && version == pairingFrameVersion &&
         reader.boolean(pairing.activate) &&
         decodePairingTail(reader, pairing) &&
         reader.done();
}

static inline void appendPairingTail(Bytes& output, const Pairing& pairing)
{
  appendU8(output, std::uint8_t(pairing.role));
  appendU8(output, 0);
  appendU32LE(output, pairing.serviceShardGroup);
  appendU32LE(output, pairing.peerShardGroup);
  appendU16LE(output, pairing.port);
  output.insert(output.end(), pairing.secret.begin(), pairing.secret.end());
  output.insert(output.end(), pairing.address.begin(), pairing.address.end());
  appendU64LE(output, pairing.pairingToken);
  appendU8(output, std::uint8_t(pairing.peerApplicationName.size()));
  output.insert(output.end(), pairing.peerApplicationName.begin(), pairing.peerApplicationName.end());
}

static inline bool resourceDeltaReasoned(ResourceDeltaPhase phase)
{
  return phase == ResourceDeltaPhase::rejected || phase == ResourceDeltaPhase::deferred;
}

static inline bool resourceDeltaCPURangeValid(const ResourceDelta& delta)
{
  return delta.cpuMode == ResourceDeltaCPUMode::shared ? (delta.lowCPU | delta.highCPU) == 0 : delta.lowCPU <= delta.highCPU;
}

static inline bool decodeResourceDeltaPayload(Reader& reader, ResourceDelta& delta)
{
  std::uint8_t version = 0, phase = 0, cpuMode = 0, reasonCode = 0;
  std::uint16_t reasonBytes = 0;
  const std::uint8_t *reason = nullptr;
  if (reader.u8(version) == false || version != ResourceDelta::version ||
      reader.u8(phase) == false || phase > static_cast<std::uint8_t>(ResourceDeltaPhase::deferred) ||
      reader.u64(delta.deltaID) == false || delta.deltaID == 0 ||
      reader.u8(cpuMode) == false || cpuMode > static_cast<std::uint8_t>(ResourceDeltaCPUMode::shared) ||
      reader.u16(delta.logicalCores) == false ||
      reader.u32(delta.cpuMillis) == false ||
      reader.u32(delta.memoryMB) == false ||
      reader.u32(delta.storageMB) == false ||
      reader.u16(delta.lowCPU) == false ||
      reader.u16(delta.highCPU) == false ||
      reader.boolean(delta.isDownscale) == false ||
      reader.u32(delta.graceSeconds) == false ||
      reader.u8(reasonCode) == false || reasonCode > static_cast<std::uint8_t>(ResourceDeltaReasonCode::belowAllocated) ||
      reader.u16(reasonBytes) == false || reasonBytes > ResourceDelta::maxReasonBytes ||
      reader.raw(reasonBytes, reason) == false ||
      reader.done() == false)
  {
    return false;
  }

  delta.phase = static_cast<ResourceDeltaPhase>(phase);
  delta.cpuMode = static_cast<ResourceDeltaCPUMode>(cpuMode);
  delta.reasonCode = static_cast<ResourceDeltaReasonCode>(reasonCode);
  if ((resourceDeltaReasoned(delta.phase) == false && (reasonBytes > 0 || reasonCode != 0)) ||
      resourceDeltaCPURangeValid(delta) == false)
  {
    return false;
  }

  delta.reason.assign(reinterpret_cast<const char *>(reason), reasonBytes);
  return true;
}

constexpr static std::uint8_t statefulMemberRetirementVersion = 2;
constexpr static std::size_t statefulMemberRetirementNoticeBytes = 1 + 8 + 16 + 16 + 4 + 16 + 16;
constexpr static std::uint8_t statefulMemberRetirementAckVersion = 1;
constexpr static std::size_t statefulMemberRetirementAckBytes = 1 + 8 + 16;

static inline bool zeroU128(const U128& value)
{
  for (std::uint8_t byte : value)
  {
    if (byte != 0) return false;
  }
  return true;
}

static inline bool decodeStatefulMemberRetirementPayload(Reader& reader, StatefulMemberRetirement& retirement)
{
  std::uint8_t version = 0;
  return reader.u8(version) && version == statefulMemberRetirementVersion &&
         reader.u64(retirement.sequence) &&
         reader.u128(retirement.containerUUID) &&
         reader.u128(retirement.address) &&
         reader.u32(retirement.shardGroup) &&
         reader.u128(retirement.replacementContainerUUID) &&
         reader.u128(retirement.replacementAddress) &&
         reader.done() &&
         retirement.sequence != 0 && retirement.sequence != UINT64_MAX &&
         zeroU128(retirement.containerUUID) == false &&
         retirement.replacementContainerUUID != retirement.containerUUID &&
         (zeroU128(retirement.replacementContainerUUID) == false || zeroU128(retirement.replacementAddress));
}

static inline bool validTopic(std::uint16_t rawTopic)
{
  return rawTopic <= static_cast<std::uint16_t>(ContainerTopic::statefulStoreProofRecovery) ||
         rawTopic == static_cast<std::uint16_t>(ContainerTopic::statefulMemberRetired) ||
         rawTopic == static_cast<std::uint16_t>(ContainerTopic::singleHolder) ||
         rawTopic == static_cast<std::uint16_t>(ContainerTopic::statefulShardGroups) ||
         rawTopic == static_cast<std::uint16_t>(ContainerTopic::conditionalHandoff);
}
} // namespace Detail

inline Result decodeCredentialBundle(const std::uint8_t *data, std::size_t size, CredentialBundle& bundle)
{
  if (data == nullptr && size > 0)
  {
    return Result::argument;
  }

  Detail::Reader reader(data, size);
  CredentialBundle decoded;
  if (Detail::consumeMagic(reader, Detail::credentialBundleMagic) == false ||
      Detail::decodeCredentialBundleFields(reader, decoded) == false ||
      reader.done() == false)
  {
    return Result::protocol;
  }

  bundle = std::move(decoded);
  return Result::ok;
}

inline Result decodeCredentialBundle(const Bytes& input, CredentialBundle& bundle)
{
  return decodeCredentialBundle(input.data(), input.size(), bundle);
}

inline Result decodeCredentialDelta(const std::uint8_t *data, std::size_t size, CredentialDelta& delta)
{
  if (data == nullptr && size > 0)
  {
    return Result::argument;
  }

  Detail::Reader reader(data, size);
  CredentialDelta decoded;
  std::uint32_t updatedTLSCount = 0;
  std::uint32_t updatedAPICount = 0;
  if (Detail::consumeMagic(reader, Detail::credentialDeltaMagic) == false ||
      reader.u64(decoded.bundleGeneration) == false ||
      reader.collectionCount(updatedTLSCount, Detail::wireTlsIdentityMinBytes) == false)
  {
    return Result::protocol;
  }

  decoded.updatedTLS.clear();
  decoded.updatedTLS.reserve(updatedTLSCount);
  for (std::uint32_t index = 0; index < updatedTLSCount; index += 1)
  {
    TlsIdentity identity;
    if (Detail::decodeTlsIdentity(reader, identity) == false)
    {
      return Result::protocol;
    }

    decoded.updatedTLS.push_back(std::move(identity));
  }

  if (Detail::decodeStringVector(reader, decoded.removedTLSNames) == false ||
      reader.collectionCount(updatedAPICount, Detail::wireApiCredentialMinBytes) == false)
  {
    return Result::protocol;
  }

  decoded.updatedAPI.clear();
  decoded.updatedAPI.reserve(updatedAPICount);
  for (std::uint32_t index = 0; index < updatedAPICount; index += 1)
  {
    ApiCredential credential;
    if (Detail::decodeApiCredential(reader, credential) == false)
    {
      return Result::protocol;
    }

    decoded.updatedAPI.push_back(std::move(credential));
  }

  if (Detail::decodeStringVector(reader, decoded.removedAPINames) == false ||
      reader.string(decoded.reason) == false ||
      Detail::decodeTlsResumptionSnapshots(reader, decoded.updatedResumptionSnapshots) == false ||
      Detail::decodeStringVector(reader, decoded.removedResumptionWormholeNames) == false ||
      reader.done() == false)
  {
    return Result::protocol;
  }

  delta = std::move(decoded);
  return Result::ok;
}

inline Result decodeCredentialDelta(const Bytes& input, CredentialDelta& delta)
{
  return decodeCredentialDelta(input.data(), input.size(), delta);
}

inline Result decodeContainerParameters(const std::uint8_t *data, std::size_t size, ContainerParameters& parameters)
{
  if (data == nullptr && size > 0)
  {
    return Result::argument;
  }

  auto decode = [&]() -> Result {
    Detail::Reader reader(data, size);
    ContainerParameters decoded;
    std::uint8_t isolatedChildCgroupCount = 0;
    std::uint32_t ownServiceCount = 0;
    std::uint32_t flagCount = 0;
    bool hasCredentialBundle = false;

    if (Detail::consumeMagic(reader, Detail::containerParametersMagic) == false ||
        reader.u128(decoded.uuid) == false ||
        reader.u32(decoded.memoryMB) == false ||
        reader.u32(decoded.storageMB) == false ||
        reader.u16(decoded.logicalCores) == false ||
        reader.u8(isolatedChildCgroupCount) == false ||
        isolatedChildCgroupCount > MaxIsolatedChildCgroups)
    {
      return Result::protocol;
    }

    decoded.isolatedChildCgroups.reserve(isolatedChildCgroupCount);
    for (std::uint8_t index = 0; index < isolatedChildCgroupCount; index += 1)
    {
      std::int32_t cgroupFD = 0;
      if (reader.i32(cgroupFD) == false || cgroupFD < 3)
      {
        return Result::protocol;
      }

      decoded.isolatedChildCgroups.push_back(cgroupFD);
    }

    if (reader.i32(decoded.backgroundChildCgroup) == false ||
        (decoded.backgroundChildCgroup != -1 && decoded.backgroundChildCgroup < 3) ||
        reader.i32(decoded.neuronFD) == false ||
        reader.i32(decoded.lowCPU) == false ||
        reader.i32(decoded.highCPU) == false ||
        Detail::decodeApplicationName(reader, decoded.applicationName) == false ||
        reader.u8(decoded.ownRoles) == false ||
        (decoded.ownRoles & 0xC1u) != 0 ||
        reader.u32(decoded.shardGroup) == false ||
        reader.u32(decoded.shardGroups) == false ||
        reader.collectionCount(ownServiceCount, Detail::wireOwnServiceMinBytes) == false)
    {
      return Result::protocol;
    }

    decoded.ownServices.reserve(ownServiceCount);
    for (std::uint32_t index = 0; index < ownServiceCount; index += 1)
    {
      std::uint8_t role = 0;
      OwnService service;
      if (reader.u8(role) == false || serviceRoleValid(role) == false ||
          reader.u32(service.shardGroup) == false || reader.u16(service.port) == false)
      {
        return Result::protocol;
      }

      service.role = ServiceRole(role);
      decoded.ownServices.push_back(service);
    }

    auto decodePairings = [&](std::vector<Pairing>& pairings) -> bool {
      std::uint32_t count = 0;
      if (reader.collectionCount(count, Detail::wirePairingTailMinBytes) == false)
      {
        return false;
      }

      pairings.reserve(count);
      for (std::uint32_t index = 0; index < count; index += 1)
      {
        Pairing pairing;
        pairing.activate = true;
        if (Detail::decodePairingTail(reader, pairing) == false)
        {
          return false;
        }

        pairings.push_back(std::move(pairing));
      }

      return true;
    };

    if (decodePairings(decoded.subscriptionPairings) == false ||
        decodePairings(decoded.advertisementPairings) == false)
    {
      return Result::protocol;
    }

    if (Detail::decodeIPPrefix(reader, decoded.private6) == false)
    {
      return Result::protocol;
    }

    if (reader.boolean(decoded.justCrashed) == false ||
        reader.u8(decoded.datacenterUniqueTag) == false ||
        reader.collectionCount(flagCount, Detail::wireFlagMinBytes) == false)
    {
      return Result::protocol;
    }

    decoded.flags.clear();
    decoded.flags.reserve(flagCount);
    for (std::uint32_t index = 0; index < flagCount; index += 1)
    {
      std::uint64_t flag = 0;
      if (reader.u64(flag) == false)
      {
        return Result::protocol;
      }

      decoded.flags.push_back(flag);
    }

    if (reader.boolean(hasCredentialBundle) == false)
    {
      return Result::protocol;
    }

    if (hasCredentialBundle)
    {
      CredentialBundle bundle;
      if (Detail::decodeCredentialBundleFields(reader, bundle) == false)
      {
        return Result::protocol;
      }

      decoded.credentialBundle = std::move(bundle);
    }
    else
    {
      decoded.credentialBundle.reset();
    }

    // deployment_id is carried on the wire but not exposed to applications.
    std::uint64_t deploymentID = 0;
    if (reader.u64(deploymentID) == false ||
        reader.u32(decoded.taskAttemptNumber) == false ||
        reader.done() == false)
    {
      return Result::protocol;
    }

    parameters = std::move(decoded);
    return Result::ok;
  };

  return decode();
}

inline Result decodeContainerParameters(const Bytes& input, ContainerParameters& parameters)
{
  return decodeContainerParameters(input.data(), input.size(), parameters);
}

inline Result loadContainerParametersFromEnvOrArgv(
    int argc,
    char *argv[],
    ContainerParameters& parameters,
    const ReadAllFromFD& readAllFromFD = {})
{
  if (const char *fdText = std::getenv("PRODIGY_PARAMS_FD"); fdText != nullptr && *fdText != '\0')
  {
    if (!readAllFromFD)
    {
      return Result::argument;
    }

    char *end = nullptr;
    long fd = std::strtol(fdText, &end, 10);
    if (end == fdText ||
        end == nullptr ||
        *end != '\0' ||
        fd < std::numeric_limits<int>::min() ||
        fd > std::numeric_limits<int>::max())
    {
      return Result::argument;
    }

    Bytes bytes;
    Result result = readAllFromFD(static_cast<int>(fd), bytes);
    if (result != Result::ok)
    {
      return result;
    }

    return decodeContainerParameters(bytes, parameters);
  }

  if (argc > 1 && argv != nullptr && argv[1] != nullptr)
  {
    const auto *data = reinterpret_cast<const std::uint8_t *>(argv[1]);
    return decodeContainerParameters(data, std::strlen(argv[1]), parameters);
  }

  return Result::argument;
}

// Strict pairing body decode (topics 4 and 5): version 1, activate 0 or 1,
// a role of 1-5, reserved 0, a valid peer name and no trailing byte.
inline Result decodePairingPayload(const std::uint8_t *payload, std::size_t payloadSize, Pairing& pairing)
{
  if (payload == nullptr && payloadSize > 0)
  {
    return Result::argument;
  }

  Detail::Reader reader(payload, payloadSize);
  Pairing decoded;
  if (payloadSize < Detail::pairingFrameFixedBytes || Detail::decodePairingPayload(reader, decoded) == false)
  {
    return Result::protocol;
  }

  pairing = std::move(decoded);
  return Result::ok;
}

inline Result decodePairingPayload(const Bytes& payload, Pairing& pairing)
{
  return decodePairingPayload(payload.data(), payload.size(), pairing);
}

// Encodes the pairing body; the pairing must carry a role of 1-5 and a valid
// peer name.
inline Result encodePairingPayload(const Pairing& pairing, Bytes& output)
{
  output.clear();
  const auto *name = reinterpret_cast<const std::uint8_t *>(pairing.peerApplicationName.data());
  if (serviceRoleValid(std::uint8_t(pairing.role)) == false ||
      applicationNameValid(name, pairing.peerApplicationName.size()) == false)
  {
    return Result::argument;
  }

  output.reserve(Detail::pairingFrameFixedBytes + pairing.peerApplicationName.size());
  Detail::appendU8(output, Detail::pairingFrameVersion);
  Detail::appendBool(output, pairing.activate);
  Detail::appendPairingTail(output, pairing);
  return Result::ok;
}

inline Result decodeAdvertisementPairingPayload(const std::uint8_t *payload, std::size_t payloadSize, AdvertisementPairing& pairing)
{
  return decodePairingPayload(payload, payloadSize, pairing);
}

inline Result decodeAdvertisementPairingPayload(const Bytes& payload, AdvertisementPairing& pairing)
{
  return decodePairingPayload(payload, pairing);
}

inline Result decodeSubscriptionPairingPayload(const std::uint8_t *payload, std::size_t payloadSize, SubscriptionPairing& pairing)
{
  return decodePairingPayload(payload, payloadSize, pairing);
}

inline Result decodeSubscriptionPairingPayload(const Bytes& payload, SubscriptionPairing& pairing)
{
  return decodePairingPayload(payload, pairing);
}

// Strict: version 2, sequence u64, containerUUID u128, address u128,
// shardGroup u32, replacementContainerUUID u128, replacementAddress u128,
// exactly 77 bytes. Version 1 is rejected. The acknowledgement keeps version 1.
inline Result decodeStatefulMemberRetirementPayload(const std::uint8_t *payload, std::size_t payloadSize,
                                                    StatefulMemberRetirement& retirement)
{
  if (payload == nullptr && payloadSize > 0)
  {
    return Result::argument;
  }

  Detail::Reader reader(payload, payloadSize);
  return payloadSize == Detail::statefulMemberRetirementNoticeBytes &&
                 Detail::decodeStatefulMemberRetirementPayload(reader, retirement)
             ? Result::ok
             : Result::protocol;
}

inline Result decodeStatefulMemberRetirementPayload(const Bytes& payload, StatefulMemberRetirement& retirement)
{
  return decodeStatefulMemberRetirementPayload(payload.data(), payload.size(), retirement);
}

// version(1) sequence(8) retiredContainerUUID(16)
inline Result buildStatefulMemberRetiredAckPayload(Bytes& output, const StatefulMemberRetirement& retirement)
{
  if (retirement.sequence == 0 || retirement.sequence == UINT64_MAX || Detail::zeroU128(retirement.containerUUID))
  {
    return Result::argument;
  }

  output.clear();
  Detail::appendU8(output, Detail::statefulMemberRetirementAckVersion);
  Detail::appendU64LE(output, retirement.sequence);
  output.insert(output.end(), retirement.containerUUID.begin(), retirement.containerUUID.end());
  return Result::ok;
}

inline Result decodeResourceDeltaPayload(const std::uint8_t *payload, std::size_t payloadSize, ResourceDelta& delta)
{
  if (payload == nullptr && payloadSize > 0)
  {
    return Result::argument;
  }

  Detail::Reader reader(payload, payloadSize);
  return Detail::decodeResourceDeltaPayload(reader, delta) ? Result::ok : Result::protocol;
}

inline Result decodeResourceDeltaPayload(const Bytes& payload, ResourceDelta& delta)
{
  return decodeResourceDeltaPayload(payload.data(), payload.size(), delta);
}

inline Result buildResourceDeltaPayload(Bytes& output, const ResourceDelta& delta)
{
  const bool reasoned = Detail::resourceDeltaReasoned(delta.phase);
  if (static_cast<std::uint8_t>(delta.phase) > static_cast<std::uint8_t>(ResourceDeltaPhase::deferred) ||
      static_cast<std::uint8_t>(delta.cpuMode) > static_cast<std::uint8_t>(ResourceDeltaCPUMode::shared) ||
      static_cast<std::uint8_t>(delta.reasonCode) > static_cast<std::uint8_t>(ResourceDeltaReasonCode::belowAllocated) ||
      delta.deltaID == 0 || delta.reason.size() > ResourceDelta::maxReasonBytes ||
      (reasoned == false && (delta.reason.empty() == false || delta.reasonCode != ResourceDeltaReasonCode::unspecified)) ||
      Detail::resourceDeltaCPURangeValid(delta) == false)
  {
    return Result::argument;
  }

  output.clear();
  Detail::appendU8(output, ResourceDelta::version);
  Detail::appendU8(output, static_cast<std::uint8_t>(delta.phase));
  Detail::appendU64LE(output, delta.deltaID);
  Detail::appendU8(output, static_cast<std::uint8_t>(delta.cpuMode));
  Detail::appendU16LE(output, delta.logicalCores);
  Detail::appendU32LE(output, delta.cpuMillis);
  Detail::appendU32LE(output, delta.memoryMB);
  Detail::appendU32LE(output, delta.storageMB);
  Detail::appendU16LE(output, delta.lowCPU);
  Detail::appendU16LE(output, delta.highCPU);
  Detail::appendBool(output, delta.isDownscale);
  Detail::appendU32LE(output, delta.graceSeconds);
  Detail::appendU8(output, static_cast<std::uint8_t>(delta.reasonCode));
  Detail::appendU16LE(output, static_cast<std::uint16_t>(delta.reason.size()));
  output.insert(output.end(), delta.reason.begin(), delta.reason.end());
  return Result::ok;
}

inline Result buildResizeAdoptionDeclarationPayload(Bytes& output, const ResizeAdoptionDeclaration& declaration)
{
  if (declaration.acknowledgesResize &&
      (declaration.adoptionTimeoutSeconds == 0 || declaration.adoptionTimeoutSeconds > ResizeAdoptionDeclaration::maxTimeoutSeconds))
  {
    return Result::argument;
  }

  output.clear();
  Detail::appendU8(output, ResizeAdoptionDeclaration::version);
  Detail::appendBool(output, declaration.acknowledgesResize);
  Detail::appendU16LE(output, declaration.acknowledgesResize ? declaration.adoptionTimeoutSeconds : ResizeAdoptionDeclaration::defaultTimeoutSeconds);
  return Result::ok;
}

inline Result decodeResizeAdoptionDeclarationPayload(const std::uint8_t *payload, std::size_t payloadSize, ResizeAdoptionDeclaration& declaration)
{
  if (payload == nullptr && payloadSize > 0)
  {
    return Result::argument;
  }

  Detail::Reader reader(payload, payloadSize);
  std::uint8_t version = 0;
  bool acknowledgesResize = false;
  std::uint16_t timeoutSeconds = 0;
  if (reader.u8(version) == false || version != ResizeAdoptionDeclaration::version ||
      reader.boolean(acknowledgesResize) == false || reader.u16(timeoutSeconds) == false || reader.done() == false ||
      (acknowledgesResize && (timeoutSeconds == 0 || timeoutSeconds > ResizeAdoptionDeclaration::maxTimeoutSeconds)))
  {
    return Result::protocol;
  }

  declaration.acknowledgesResize = acknowledgesResize;
  declaration.adoptionTimeoutSeconds = acknowledgesResize ? timeoutSeconds : ResizeAdoptionDeclaration::defaultTimeoutSeconds;
  return Result::ok;
}

inline Result decodeResizeAdoptionDeclarationPayload(const Bytes& payload, ResizeAdoptionDeclaration& declaration)
{
  return decodeResizeAdoptionDeclarationPayload(payload.data(), payload.size(), declaration);
}

inline Result decodeTlsResumptionApplyAckPayload(const std::uint8_t *payload, std::size_t payloadSize, TlsResumptionApplyAck& result)
{
  if (payload == nullptr && payloadSize > 0)
  {
    return Result::argument;
  }

  Detail::Reader reader(payload, payloadSize);
  return Detail::consumeMagic(reader, Detail::tlsResumptionApplyAckMagic) &&
                 Detail::decodeTlsResumptionApplyAckFields(reader, result) &&
                 reader.done()
             ? Result::ok
             : Result::protocol;
}

inline Result decodeTlsResumptionApplyAckPayload(const Bytes& payload, TlsResumptionApplyAck& result)
{
  return decodeTlsResumptionApplyAckPayload(payload.data(), payload.size(), result);
}

inline Result decodeCredentialApplyAckPayload(const std::uint8_t *payload, std::size_t payloadSize, CredentialApplyAck& result)
{
  if (payload == nullptr && payloadSize > 0)
  {
    return Result::argument;
  }

  Detail::Reader reader(payload, payloadSize);
  return Detail::consumeMagic(reader, Detail::credentialApplyAckMagic) &&
                 Detail::decodeCredentialApplyAckFields(reader, result) &&
                 reader.done()
             ? Result::ok
             : Result::protocol;
}

inline Result decodeCredentialApplyAckPayload(const Bytes& payload, CredentialApplyAck& result)
{
  return decodeCredentialApplyAckPayload(payload.data(), payload.size(), result);
}

inline Result buildMessageFrame(
    Bytes& output,
    ContainerTopic topic,
    const std::uint8_t *payload,
    std::size_t payloadSize)
{
  if (payload == nullptr && payloadSize > 0)
  {
    return Result::argument;
  }

  if (payloadSize > MaxMessageFrameBytes - Detail::frameHeaderSize)
  {
    return Result::argument;
  }

  const std::size_t baseSize = Detail::frameHeaderSize + payloadSize;
  const std::uint8_t padding = static_cast<std::uint8_t>((Detail::frameAlignment - (baseSize % Detail::frameAlignment)) % Detail::frameAlignment);
  const std::size_t frameSize = baseSize + padding;

  output.assign(frameSize, 0);
  output[0] = static_cast<std::uint8_t>(frameSize & 0xffu);
  output[1] = static_cast<std::uint8_t>((frameSize >> 8) & 0xffu);
  output[2] = static_cast<std::uint8_t>((frameSize >> 16) & 0xffu);
  output[3] = static_cast<std::uint8_t>((frameSize >> 24) & 0xffu);

  const std::uint16_t rawTopic = static_cast<std::uint16_t>(topic);
  output[4] = static_cast<std::uint8_t>(rawTopic & 0xffu);
  output[5] = static_cast<std::uint8_t>((rawTopic >> 8) & 0xffu);
  output[6] = padding;
  output[7] = Detail::frameHeaderSize;

  if (payloadSize > 0)
  {
    std::memcpy(output.data() + Detail::frameHeaderSize, payload, payloadSize);
  }

  return Result::ok;
}

inline Result buildMessageFrame(Bytes& output, ContainerTopic topic, const Bytes& payload)
{
  return buildMessageFrame(output, topic, payload.data(), payload.size());
}

// The ready frame always carries the declaration; the default declares that
// this container does not answer resizes.
inline Result buildReadyFrame(Bytes& output, const ResizeAdoptionDeclaration& declaration = {})
{
  Bytes payload;
  Result result = buildResizeAdoptionDeclarationPayload(payload, declaration);
  if (result != Result::ok)
  {
    return result;
  }

  return buildMessageFrame(output, ContainerTopic::healthy, payload);
}

inline Result buildResourceDeltaFrame(Bytes& output, const ResourceDelta& delta)
{
  Bytes payload;
  Result result = buildResourceDeltaPayload(payload, delta);
  if (result != Result::ok)
  {
    return result;
  }

  return buildMessageFrame(output, ContainerTopic::resourceDelta, payload);
}

inline Result buildRuntimeReadyFrame(Bytes& output)
{
  return buildMessageFrame(output, ContainerTopic::runtimeReady, nullptr, 0);
}

inline Result buildTaskResultFrame(Bytes& output, const Bytes& result)
{
  constexpr std::size_t maxTaskResultBytes = 64u * 1024u;
  if (result.size() > maxTaskResultBytes)
  {
    return Result::argument;
  }
  return buildMessageFrame(output, ContainerTopic::taskResult, result);
}

template <typename MetricPairs>
Result buildStatisticsFrame(Bytes& output, const MetricPairs& metrics)
{
  Bytes payload;
  for (const auto& metric : metrics)
  {
    Detail::appendU64LE(payload, static_cast<std::uint64_t>(metric.key));
    Detail::appendU64LE(payload, static_cast<std::uint64_t>(metric.value));
  }

  return buildMessageFrame(output, ContainerTopic::statistics, payload);
}

inline Result buildCredentialsRefreshAckFrame(Bytes& output)
{
  return buildMessageFrame(output, ContainerTopic::credentialsRefresh, nullptr, 0);
}

inline Result buildTlsResumptionApplyAckPayload(Bytes& output, const TlsResumptionApplyAck& result)
{
  output.clear();
  output.insert(output.end(), Detail::tlsResumptionApplyAckMagic.begin(), Detail::tlsResumptionApplyAckMagic.end());
  return Detail::appendTlsResumptionApplyAckFields(output, result) ? Result::ok : Result::argument;
}

inline Result buildCredentialsRefreshAckFrame(Bytes& output, const TlsResumptionApplyAck& result)
{
  Bytes payload;
  Result payloadResult = buildTlsResumptionApplyAckPayload(payload, result);
  if (payloadResult != Result::ok)
  {
    output.clear();
    return payloadResult;
  }

  return buildMessageFrame(output, ContainerTopic::credentialsRefresh, payload);
}

inline Result buildCredentialApplyAckPayload(Bytes& output, const CredentialApplyAck& result)
{
  output.clear();
  output.insert(output.end(), Detail::credentialApplyAckMagic.begin(), Detail::credentialApplyAckMagic.end());
  return Detail::appendCredentialApplyAckFields(output, result) ? Result::ok : Result::argument;
}

inline Result buildCredentialsRefreshAckFrame(Bytes& output, const CredentialApplyAck& result)
{
  Bytes payload;
  Result payloadResult = buildCredentialApplyAckPayload(payload, result);
  if (payloadResult != Result::ok)
  {
    output.clear();
    return payloadResult;
  }

  return buildMessageFrame(output, ContainerTopic::credentialsRefresh, payload);
}

inline Result encodeMessageFrames(const std::vector<MessageFrame>& frames, std::vector<Bytes>& output)
{
  output.clear();
  output.reserve(frames.size());
  for (const MessageFrame& frame : frames)
  {
    Bytes bytes;
    Result result = buildMessageFrame(bytes, frame.topic, frame.payload);
    if (result != Result::ok)
    {
      output.clear();
      return result;
    }

    output.push_back(std::move(bytes));
  }

  return Result::ok;
}

inline Result parseMessageFrame(const std::uint8_t *data, std::size_t size, MessageFrame& frame)
{
  if (data == nullptr)
  {
    return size == 0 ? Result::protocol : Result::argument;
  }

  if (size < Detail::frameHeaderSize)
  {
    return Result::protocol;
  }

  const std::uint32_t frameSize = Detail::readU32LE(data);
  const std::uint16_t rawTopic = Detail::readU16LE(data + 4);
  const std::uint8_t padding = data[6];
  const std::uint8_t headerSize = data[7];

  if (headerSize != Detail::frameHeaderSize ||
      frameSize != size ||
      Detail::validMessageFrameSize(frameSize) == false ||
      Detail::validTopic(rawTopic) == false)
  {
    return Result::protocol;
  }

  const std::size_t payloadSize = size - Detail::frameHeaderSize;
  if (padding > payloadSize)
  {
    return Result::protocol;
  }

  frame.topic = static_cast<ContainerTopic>(rawTopic);
  frame.payload.assign(
      data + Detail::frameHeaderSize,
      data + Detail::frameHeaderSize + (payloadSize - padding));
  return Result::ok;
}

inline Result parseMessageFrame(const Bytes& input, MessageFrame& frame)
{
  return parseMessageFrame(input.data(), input.size(), frame);
}

inline Result decodeMetricPairs(const std::uint8_t *payload, std::size_t payloadSize, std::vector<MetricPair>& metrics)
{
  if (payload == nullptr && payloadSize > 0)
  {
    return Result::argument;
  }

  if ((payloadSize % 16) != 0)
  {
    return Result::protocol;
  }

  metrics.clear();
  metrics.reserve(payloadSize / 16);
  for (std::size_t offset = 0; offset < payloadSize; offset += 16)
  {
    MetricPair pair;
    pair.key = Detail::readU64LE(payload + offset);
    pair.value = Detail::readU64LE(payload + offset + 8);
    metrics.push_back(pair);
  }

  return Result::ok;
}

inline Result decodeMetricPairs(const Bytes& payload, std::vector<MetricPair>& metrics)
{
  return decodeMetricPairs(payload.data(), payload.size(), metrics);
}

class FrameDecoder {
private:

  Bytes buffer;

public:

  void clear(void)
  {
    buffer.clear();
  }

  Result feed(const std::uint8_t *data, std::size_t size, std::vector<MessageFrame>& frames)
  {
    if (data == nullptr && size > 0)
    {
      return Result::argument;
    }

    if (size > 0)
    {
      buffer.insert(buffer.end(), data, data + size);
    }

    while (true)
    {
      if (buffer.size() < Detail::frameHeaderSize)
      {
        return Result::ok;
      }

      const std::uint32_t frameSize = Detail::readU32LE(buffer.data());
      const std::uint8_t headerSize = buffer[7];
      if (headerSize != Detail::frameHeaderSize ||
          Detail::validMessageFrameSize(frameSize) == false)
      {
        return Result::protocol;
      }

      if (frameSize > buffer.size())
      {
        return Result::ok;
      }

      MessageFrame frame;
      Result result = parseMessageFrame(buffer.data(), frameSize, frame);
      if (result != Result::ok)
      {
        return result;
      }

      frames.push_back(std::move(frame));
      buffer.erase(buffer.begin(), buffer.begin() + frameSize);
    }
  }

  Result feed(const Bytes& input, std::vector<MessageFrame>& frames)
  {
    return feed(input.data(), input.size(), frames);
  }
};

class NeuronHub {
private:

  Dispatch *dispatch = nullptr;
  ControlPolicy controlPolicy;
  bool shutdown = false;
  std::vector<MessageFrame> queuedResponses;
  // The latest single-holder notice per own service (role, shard group).
  std::map<std::pair<ServiceRole, std::uint32_t>, SingleHolderState> singleHolderStates;
  ResizeAdoptionDeclaration resizeAdoption;
  // The pending request and this container's latest answer to it. The answer
  // is re-sent after every ready frame and on a repeated request, so an
  // adoption finished while disconnected is still heard.
  std::optional<ResourceDelta> pendingResourceDelta;
  Bytes pendingResourceDeltaReply;

  void applyResourceDelta(const ResourceDelta& delta)
  {
    parameters.logicalCores = delta.logicalCores;
    parameters.memoryMB = delta.memoryMB;
    parameters.storageMB = delta.storageMB;
    if (delta.cpuMode == ResourceDeltaCPUMode::dedicated)
    {
      parameters.lowCPU = delta.lowCPU;
      parameters.highCPU = delta.highCPU;
    }
  }

  // Answer the pending request; the answer echoes the request's CPU mode, CPU
  // range, isDownscale and graceSeconds. adopted carries what the container
  // now uses and may be queued more than once as adoption progresses; the
  // latest wins.
  Result queueResourceDeltaAnswer(ResourceDelta answer)
  {
    if (pendingResourceDelta.has_value() == false || answer.deltaID != pendingResourceDelta->deltaID ||
        answer.phase == ResourceDeltaPhase::request)
    {
      return Result::argument;
    }

    answer.cpuMode = pendingResourceDelta->cpuMode;
    answer.lowCPU = pendingResourceDelta->lowCPU;
    answer.highCPU = pendingResourceDelta->highCPU;
    answer.isDownscale = pendingResourceDelta->isDownscale;
    answer.graceSeconds = pendingResourceDelta->graceSeconds;
    Bytes payload;
    Result result = buildResourceDeltaPayload(payload, answer);
    if (result != Result::ok)
    {
      return result;
    }

    if (answer.phase == ResourceDeltaPhase::adopted)
    {
      applyResourceDelta(answer);
    }

    pendingResourceDeltaReply = payload;
    queuedResponses.push_back(MessageFrame {ContainerTopic::resourceDelta, std::move(payload)});
    return Result::ok;
  }

public:

  ContainerParameters parameters;

  // The container's current cores, one contiguous range. Containers do not
  // mount cgroupfs: a short-lived thread asks for every CPU and the kernel
  // clamps the request to the container's cpuset. A shared-CPU container may
  // not set its affinity, so it reads the shared cores it already has. Linux
  // only; false with errno set otherwise.
  static bool currentCPURange(ContainerCPURange& range)
  {
    range = {};
#if defined(__linux__)
    cpu_set_t set;
    CPU_ZERO(&set);
    pthread_t probe;
    auto probeMain = [](void *argument) -> void * {
      cpu_set_t *granted = static_cast<cpu_set_t *>(argument);
      cpu_set_t every;
      CPU_ZERO(&every);
      for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu) CPU_SET(cpu, &every);
      (void)sched_setaffinity(0, sizeof(every), &every);
      CPU_ZERO(granted);
      if (sched_getaffinity(0, sizeof(*granted), granted) != 0) CPU_ZERO(granted);
      return nullptr;
    };
    if (pthread_create(&probe, nullptr, probeMain, &set) != 0 || pthread_join(probe, nullptr) != 0) return false;
    for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu)
    {
      if (CPU_ISSET(cpu, &set) == 0) continue;
      if (range.lowCPU < 0) range.lowCPU = cpu;
      else if (cpu != range.highCPU + 1)
      {
        range = {};
        return false;
      }
      range.highCPU = cpu;
    }
    return range.lowCPU >= 0;
#else
    errno = ENOSYS;
    return false;
#endif
  }

  // Pin the calling thread to the index-th core of the container's current
  // range, then read the range again: if the Neuron moved the cores in
  // between, pin again on the new range. A move after this returns is the
  // Neuron's to follow. errno is ERANGE for an index past the last core and
  // EAGAIN if the cores kept moving.
  static bool pinThisThreadToCPUIndex(unsigned index, int *pinnedCPU = nullptr)
  {
#if defined(__linux__)
    for (int attempt = 0; attempt < 16; ++attempt)
    {
      ContainerCPURange before, after;
      if (currentCPURange(before) == false) return false;
      const int cpu = before.lowCPU + int(index);
      if (index > unsigned(before.highCPU - before.lowCPU))
      {
        errno = ERANGE;
        return false;
      }
      cpu_set_t set;
      CPU_ZERO(&set);
      CPU_SET(cpu, &set);
      if (sched_setaffinity(0, sizeof(set), &set) != 0)
      {
        // EINVAL: the core left the container between the read and the pin.
        if (errno == EINVAL) continue;
        return false;
      }
      if (currentCPURange(after) == false) return false;
      if (after == before)
      {
        if (pinnedCPU) *pinnedCPU = cpu;
        return true;
      }
    }
    errno = EAGAIN;
    return false;
#else
    (void)index;
    (void)pinnedCPU;
    errno = ENOSYS;
    return false;
#endif
  }

  // Status of one of this member's own services.  Before the first notice
  // it is unknown (and not the holder).
  SingleHolderState singleHolderState(ServiceRole role, std::uint32_t shardGroup) const
  {
    if (auto it = singleHolderStates.find({role, shardGroup}); it != singleHolderStates.end())
    {
      return it->second;
    }

    return {};
  }

  explicit NeuronHub(Dispatch *target, ContainerParameters startupParameters)
      : dispatch(target),
        parameters(std::move(startupParameters))
  {}

  NeuronHub& withControlPolicy(ControlPolicy policy)
  {
    controlPolicy = std::move(policy);
    return *this;
  }

  NeuronHub& withAutoAcks(void)
  {
    controlPolicy.credentialsRefreshAck = true;
    return *this;
  }

  // Declare that this container answers resizes. Call before the first ready
  // frame; the timeout (1..600 s) bounds how long the Neuron waits for an
  // answer that is not deferred.
  Result declareResizeAdoption(std::uint16_t timeoutSeconds = ResizeAdoptionDeclaration::defaultTimeoutSeconds)
  {
    if (timeoutSeconds == 0 || timeoutSeconds > ResizeAdoptionDeclaration::maxTimeoutSeconds)
    {
      return Result::argument;
    }

    resizeAdoption = ResizeAdoptionDeclaration {true, timeoutSeconds};
    return Result::ok;
  }

  const ResizeAdoptionDeclaration& resizeAdoptionDeclaration(void) const
  {
    return resizeAdoption;
  }

  const std::optional<ResourceDelta>& pendingResourceDeltaRequest(void) const
  {
    return pendingResourceDelta;
  }

  Result adoptResourceDelta(std::uint64_t deltaID, std::uint16_t logicalCores, std::uint32_t cpuMillis, std::uint32_t memoryMB, std::uint32_t storageMB)
  {
    if (pendingResourceDelta.has_value() == false)
    {
      return Result::argument;
    }

    ResourceDelta answer = *pendingResourceDelta;
    answer.phase = ResourceDeltaPhase::adopted;
    answer.deltaID = deltaID;
    answer.logicalCores = logicalCores;
    answer.cpuMillis = cpuMillis;
    answer.memoryMB = memoryMB;
    answer.storageMB = storageMB;
    answer.reasonCode = ResourceDeltaReasonCode::unspecified;
    answer.reason.clear();
    return queueResourceDeltaAnswer(std::move(answer));
  }

  // code says why in machine-readable form: relaunchRequired when only a
  // relaunch at the new size can do it, belowAllocated when the target is
  // below what the store has allocated.
  Result rejectResourceDelta(std::uint64_t deltaID, std::string reason, ResourceDeltaReasonCode code = ResourceDeltaReasonCode::unspecified)
  {
    if (pendingResourceDelta.has_value() == false)
    {
      return Result::argument;
    }

    ResourceDelta answer = *pendingResourceDelta;
    answer.phase = ResourceDeltaPhase::rejected;
    answer.deltaID = deltaID;
    answer.reasonCode = code;
    answer.reason = std::move(reason);
    return queueResourceDeltaAnswer(std::move(answer));
  }

  Result deferResourceDelta(std::uint64_t deltaID, std::string reason, ResourceDeltaReasonCode code = ResourceDeltaReasonCode::unspecified)
  {
    if (pendingResourceDelta.has_value() == false)
    {
      return Result::argument;
    }

    ResourceDelta answer = *pendingResourceDelta;
    answer.phase = ResourceDeltaPhase::deferred;
    answer.deltaID = deltaID;
    answer.reasonCode = code;
    answer.reason = std::move(reason);
    return queueResourceDeltaAnswer(std::move(answer));
  }

  bool shutdownRequested(void) const
  {
    return shutdown;
  }

  void applyCredentialDeltaLocally(const CredentialDelta& delta)
  {
    if (parameters.credentialBundle.has_value() == false)
    {
      parameters.credentialBundle = CredentialBundle {};
    }

    applyCredentialDelta(*parameters.credentialBundle, delta);
  }

  // The ready frame, then the latest answer to the pending resize, as one
  // byte sequence.
  Result signalReady(Bytes& output) const
  {
    Result result = buildReadyFrame(output, resizeAdoption);
    if (result != Result::ok || pendingResourceDeltaReply.empty())
    {
      return result;
    }

    Bytes reply;
    result = buildMessageFrame(reply, ContainerTopic::resourceDelta, pendingResourceDeltaReply);
    if (result == Result::ok)
    {
      output.insert(output.end(), reply.begin(), reply.end());
    }
    return result;
  }

  Result signalRuntimeReady(Bytes& output) const
  {
    return buildRuntimeReadyFrame(output);
  }

  Result publishStatistic(Bytes& output, std::uint64_t metricKey, std::uint64_t metricValue) const
  {
    return buildStatisticsFrame(output, std::vector<MetricPair> {
                                            {metricKey, metricValue}
    });
  }

  template <typename MetricPairs>
  Result publishStatistics(Bytes& output, const MetricPairs& metrics) const
  {
    return buildStatisticsFrame(output, metrics);
  }

  Result acknowledgeCredentialsRefresh(Bytes& output) const
  {
    return buildCredentialsRefreshAckFrame(output);
  }

  Result acknowledgeCredentialsRefresh(Bytes& output, const TlsResumptionApplyAck& result) const
  {
    return buildCredentialsRefreshAckFrame(output, result);
  }

  Result acknowledgeCredentialsRefresh(Bytes& output, const CredentialApplyAck& result) const
  {
    return buildCredentialsRefreshAckFrame(output, result);
  }

  // Queues the ready frame, then the latest answer to the pending resize.
  void queueReady(void)
  {
    Bytes declaration;
    (void)buildResizeAdoptionDeclarationPayload(declaration, resizeAdoption);
    queuedResponses.push_back(MessageFrame {ContainerTopic::healthy, std::move(declaration)});
    if (pendingResourceDeltaReply.empty() == false)
    {
      queuedResponses.push_back(MessageFrame {ContainerTopic::resourceDelta, pendingResourceDeltaReply});
    }
  }

  void queueRuntimeReady(void)
  {
    queuedResponses.push_back(MessageFrame {ContainerTopic::runtimeReady, {}});
  }

  Result queueTaskResult(Bytes result)
  {
    constexpr std::size_t maxTaskResultBytes = 64u * 1024u;
    if (result.size() > maxTaskResultBytes)
    {
      return Result::argument;
    }
    queuedResponses.push_back(MessageFrame {ContainerTopic::taskResult, std::move(result)});
    return Result::ok;
  }

  template <typename MetricPairs>
  void queueStatistics(const MetricPairs& metrics)
  {
    Bytes payload;
    for (const auto& metric : metrics)
    {
      Detail::appendU64LE(payload, static_cast<std::uint64_t>(metric.key));
      Detail::appendU64LE(payload, static_cast<std::uint64_t>(metric.value));
    }

    queuedResponses.push_back(MessageFrame {
        ContainerTopic::statistics,
        std::move(payload),
    });
  }

  void queueCredentialsRefreshAck(void)
  {
    queuedResponses.push_back(MessageFrame {ContainerTopic::credentialsRefresh, {}});
  }

  Result queueCredentialsRefreshAck(const TlsResumptionApplyAck& result)
  {
    Bytes payload;
    Result buildResult = buildTlsResumptionApplyAckPayload(payload, result);
    if (buildResult != Result::ok)
    {
      return buildResult;
    }

    queuedResponses.push_back(MessageFrame {
        ContainerTopic::credentialsRefresh,
        std::move(payload),
    });
    return Result::ok;
  }

  Result queueCredentialsRefreshAck(const CredentialApplyAck& result)
  {
    Bytes payload;
    Result buildResult = buildCredentialApplyAckPayload(payload, result);
    if (buildResult != Result::ok)
    {
      return buildResult;
    }

    queuedResponses.push_back(MessageFrame {
        ContainerTopic::credentialsRefresh,
        std::move(payload),
    });
    return Result::ok;
  }

  // Acknowledges a retirement the application has durably applied. Needed
  // only when Dispatch::statefulMemberRetired returned false.
  Result queueStatefulMemberRetiredAck(const StatefulMemberRetirement& retirement)
  {
    Bytes payload;
    Result result = buildStatefulMemberRetiredAckPayload(payload, retirement);
    if (result != Result::ok)
    {
      return result;
    }

    queuedResponses.push_back(MessageFrame {ContainerTopic::statefulMemberRetired, std::move(payload)});
    return Result::ok;
  }

  Result drainQueuedResponseBytes(std::vector<Bytes>& output)
  {
    std::vector<MessageFrame> frames;
    frames.swap(queuedResponses);
    return encodeMessageFrames(frames, output);
  }

  Result handleFrame(const MessageFrame& frame, std::vector<MessageFrame>& automaticResponses)
  {
    switch (frame.topic)
    {
      case ContainerTopic::none:
        {
          if (dispatch != nullptr)
          {
            dispatch->endOfDynamicArgs(*this);
          }

          return Result::ok;
        }
      case ContainerTopic::ping:
        {
          automaticResponses.push_back(MessageFrame {ContainerTopic::ping, {}});
          return Result::ok;
        }
      case ContainerTopic::pong:
      case ContainerTopic::healthy:
      case ContainerTopic::runtimeReady:
      case ContainerTopic::statistics:
      case ContainerTopic::taskResult:
      case ContainerTopic::statefulStoreReceipt:
      case ContainerTopic::statefulStoreSeedAuthority:
      case ContainerTopic::statefulStoreProofRecovery:
      case ContainerTopic::statefulStoreSourceCut:
      case ContainerTopic::statefulShardGroups:
      case ContainerTopic::conditionalHandoff:
        {
          return Result::ok;
        }
      case ContainerTopic::stop:
        {
          shutdown = true;
          if (dispatch != nullptr)
          {
            dispatch->beginShutdown(*this);
          }

          return Result::ok;
        }
      case ContainerTopic::advertisementPairing:
        {
          AdvertisementPairing pairing;
          Result result = decodePairingPayload(frame.payload, pairing);
          if (result != Result::ok)
          {
            return result;
          }

          if (dispatch != nullptr)
          {
            dispatch->advertisementPairing(*this, pairing);
          }

          return Result::ok;
        }
      case ContainerTopic::subscriptionPairing:
        {
          SubscriptionPairing pairing;
          Result result = decodePairingPayload(frame.payload, pairing);
          if (result != Result::ok)
          {
            return result;
          }

          if (dispatch != nullptr)
          {
            dispatch->subscriptionPairing(*this, pairing);
          }

          return Result::ok;
        }
      case ContainerTopic::resourceDelta:
        {
          ResourceDelta request;
          Result result = decodeResourceDeltaPayload(frame.payload, request);
          if (result != Result::ok)
          {
            return result;
          }

          if (request.phase != ResourceDeltaPhase::request)
          {
            return Result::ok;
          }

          // The Neuron re-sends a pending request on every connection. The
          // same deltaID is the same resize: repeat the latest answer.
          if (pendingResourceDelta.has_value() && request.deltaID == pendingResourceDelta->deltaID)
          {
            if (pendingResourceDeltaReply.empty() == false)
            {
              automaticResponses.push_back(MessageFrame {ContainerTopic::resourceDelta, pendingResourceDeltaReply});
            }

            return Result::ok;
          }

          pendingResourceDelta = request;
          pendingResourceDeltaReply.clear();
          if (resizeAdoption.acknowledgesResize == false)
          {
            // Undeclared: the Neuron's own step completed the resize.
            applyResourceDelta(request);
          }

          if (dispatch != nullptr)
          {
            dispatch->resourceDelta(*this, request);
          }

          return Result::ok;
        }
      case ContainerTopic::datacenterUniqueTag:
        {
          if (frame.payload.size() != 1)
          {
            return Result::protocol;
          }

          parameters.datacenterUniqueTag = frame.payload[0];
          return Result::ok;
        }
      case ContainerTopic::message:
        {
          if (dispatch != nullptr)
          {
            dispatch->messageFromProdigy(*this, frame.payload);
          }

          return Result::ok;
        }
      case ContainerTopic::credentialsRefresh:
        {
          if (frame.payload.empty())
          {
            return Result::ok;
          }

          CredentialDelta delta;
          Result result = decodeCredentialDelta(frame.payload, delta);
          if (result != Result::ok)
          {
            return result;
          }

          if (dispatch != nullptr)
          {
            dispatch->credentialsRefresh(*this, delta);
          }

          if (controlPolicy.credentialsRefreshAck && credentialDeltaHasResumption(delta) == false)
          {
            queueCredentialsRefreshAck();
          }

          return Result::ok;
        }
      case ContainerTopic::wormholesRefresh:
        {
          if (dispatch != nullptr)
          {
            dispatch->wormholesRefreshRaw(*this, frame.payload);
          }

          return Result::ok;
        }
      case ContainerTopic::statefulMemberRetired:
        {
          StatefulMemberRetirement retirement;
          Result result = decodeStatefulMemberRetirementPayload(frame.payload, retirement);
          if (result != Result::ok)
          {
            return result;
          }

          if (dispatch != nullptr && dispatch->statefulMemberRetired(*this, retirement))
          {
            Bytes payload;
            result = buildStatefulMemberRetiredAckPayload(payload, retirement);
            if (result != Result::ok)
            {
              return result;
            }
            automaticResponses.push_back(MessageFrame {ContainerTopic::statefulMemberRetired, std::move(payload)});
          }

          return Result::ok;
        }
      case ContainerTopic::singleHolder:
        {
          SingleHolderNotice notice;
          Result result = decodeSingleHolderNotice(frame.payload, notice);
          if (result != Result::ok)
          {
            return result;
          }

          singleHolderStates[{notice.role, notice.shardGroup}] = SingleHolderState {true, notice.generation, notice.isHolder};
          if (dispatch != nullptr)
          {
            dispatch->singleHolder(*this, notice.role, notice.shardGroup, notice.generation, notice.isHolder);
          }

          return Result::ok;
        }
      case ContainerTopic::reserved11:
      case ContainerTopic::reserved16:
      case ContainerTopic::reserved17:
      case ContainerTopic::reserved18:
      case ContainerTopic::reserved19:
      case ContainerTopic::reserved20:
      case ContainerTopic::reserved21:
      case ContainerTopic::reserved24:
      case ContainerTopic::reserved25:
      case ContainerTopic::reserved26:
      case ContainerTopic::reserved29:
        {
          return Result::protocol;
        }
    }

    return Result::protocol;
  }
};
} // namespace ProdigySDK
