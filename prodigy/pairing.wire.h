#pragma once

// A pairing as a container sees it: the peer application's name, the role of
// the paired service and its shard groups, then the address and the rest.
// ContainerTopic::advertisementPairing and ::subscriptionPairing carry this one
// body; the direction supplies the meaning. In a subscriber's frame the peer
// is the advertiser; in an advertiser's frame the peer is the subscriber, and
// role/serviceShardGroup say which of the advertiser's own services it is.
//
// Body, little-endian, packed, 55 + n bytes:
//   0   version            u8   1
//   1   activate           u8   0 revoke, 1 add or refresh
//   2   role               u8   ProdigySDK::ServiceRole (1-5)
//   3   reserved           u8   0
//   4   serviceShardGroup  u32  the paired service's group, or NoShardGroup
//   8   peerShardGroup     u32  the peer member's own group, or NoShardGroup
//   12  port               u16  the advertiser's port
//   14  secret             u128
//   30  address            u128 the peer container's address
//   46  pairingToken       u64  transitional: the internal service number,
//                               removed once no application reads it
//   54  nameLength         u8   1-96
//   55  peerApplicationName     n bytes of [A-Za-z0-9_.-]
//
// Inside Prodigy a service is a 64-bit number: application ID in the top 16
// bits, the role's slot in the next 8, and the shard group (+1, or all ones
// for a whole-application prefix, or 0 for a stateless service) in the low
// 10. pairingServiceRole and pairingServiceShardGroup turn that number into
// what a container is told.

#include <array>
#include <cstdint>
#include <cstring>

#include <prodigy/sdk/cpp/prodigy_service_role.h>

constexpr static uint8_t prodigyPairingFrameVersion = 1;
constexpr static uint32_t prodigyPairingFrameFixedBytes = 55;
constexpr static uint32_t prodigyPairingFrameMaxBytes =
    prodigyPairingFrameFixedBytes + uint32_t(ProdigySDK::MaxApplicationNameBytes);
// The body without version and activate, as the startup parameters carry it.
constexpr static uint32_t prodigyStartupPairingFixedBytes = prodigyPairingFrameFixedBytes - 2;
// The most pairings a container holds in each direction, and the most own
// services it declares: the startup forms (PRDPAR03 and PRDPBF03) refuse a
// longer array, and the Neuron refuses an activation that would pass it.
// Equal to the SDKs' MaxWireCollectionElements.
constexpr static uint32_t prodigyContainerPairingsMax = 16u * 1024u;

struct ProdigyPairingFrame {
  bool activate = false;
  uint8_t role = 0;
  uint32_t serviceShardGroup = ProdigySDK::NoShardGroup;
  uint32_t peerShardGroup = ProdigySDK::NoShardGroup;
  uint16_t port = 0;
  __uint128_t secret = 0;
  __uint128_t address = 0;
  uint64_t pairingToken = 0;
  uint8_t nameLength = 0;
  std::array<uint8_t, ProdigySDK::MaxApplicationNameBytes> peerApplicationName = {};

  bool operator==(const ProdigyPairingFrame& other) const
  {
    return activate == other.activate && role == other.role && serviceShardGroup == other.serviceShardGroup &&
        peerShardGroup == other.peerShardGroup && port == other.port && secret == other.secret &&
        address == other.address && pairingToken == other.pairingToken && nameLength == other.nameLength &&
        std::memcmp(peerApplicationName.data(), other.peerApplicationName.data(), nameLength) == 0;
  }

  bool setPeerApplicationName(const uint8_t *name, uint64_t size)
  {
    if (name == nullptr || ProdigySDK::applicationNameValid(name, size) == false) return false;
    nameLength = uint8_t(size);
    peerApplicationName = {};
    std::memcpy(peerApplicationName.data(), name, size);
    return true;
  }
};

constexpr static uint8_t prodigyServiceRoleSlot(uint64_t service)
{
  return uint8_t(service >> 40);
}

// The role a container is told for an internal service number, or 0 when the
// service's slot is not one of the five roles (never delivered).
constexpr static uint8_t prodigyPairingServiceRole(uint64_t service)
{
  const uint8_t slot = prodigyServiceRoleSlot(service);
  return ProdigySDK::serviceRoleValid(slot) ? slot : 0;
}

constexpr static uint32_t prodigyPairingServiceShardGroup(uint64_t service)
{
  constexpr uint64_t groupBits = (1ull << 10) - 1;
  const uint64_t low = service & groupBits;
  return (low == 0 || low == groupBits) ? ProdigySDK::NoShardGroup : uint32_t(low - 1);
}

namespace ProdigyPairingWireDetail {
template <typename T>
static inline void put(uint8_t *&cursor, T value, uint32_t bytes)
{
  for (uint32_t index = 0; index < bytes; ++index) *cursor++ = uint8_t(value >> (8 * index));
}

template <typename T>
static inline T get(const uint8_t *&cursor, uint32_t bytes)
{
  T value = 0;
  for (uint32_t index = 0; index < bytes; ++index) value |= T(*cursor++) << (8 * index);
  return value;
}
} // namespace ProdigyPairingWireDetail

// Encodes the body from `role` onward (the startup form). Returns its size.
static inline uint32_t prodigyEncodePairingTail(const ProdigyPairingFrame& frame, uint8_t *body)
{
  using namespace ProdigyPairingWireDetail;
  uint8_t *cursor = body;
  put(cursor, frame.role, 1);
  put(cursor, uint8_t(0), 1);
  put(cursor, frame.serviceShardGroup, 4);
  put(cursor, frame.peerShardGroup, 4);
  put(cursor, frame.port, 2);
  put(cursor, frame.secret, 16);
  put(cursor, frame.address, 16);
  put(cursor, frame.pairingToken, 8);
  put(cursor, frame.nameLength, 1);
  std::memcpy(cursor, frame.peerApplicationName.data(), frame.nameLength);
  cursor += frame.nameLength;
  return uint32_t(cursor - body);
}

// Returns false unless every field is valid. The frame must name a peer.
static inline bool prodigyPairingFrameEncodable(const ProdigyPairingFrame& frame)
{
  return ProdigySDK::serviceRoleValid(frame.role) &&
      ProdigySDK::applicationNameValid(frame.peerApplicationName.data(), frame.nameLength);
}

template <typename StringType>
static inline bool prodigyEncodePairingFrame(const ProdigyPairingFrame& frame, StringType& output)
{
  output.clear();
  if (prodigyPairingFrameEncodable(frame) == false) return false;
  uint8_t body[prodigyPairingFrameMaxBytes] = {};
  body[0] = prodigyPairingFrameVersion;
  body[1] = frame.activate ? 1 : 0;
  const uint32_t size = 2 + prodigyEncodePairingTail(frame, body + 2);
  output.append(body, size);
  return true;
}

// Decodes the body from `role` onward; `size` must cover exactly the tail
// when `exact`, otherwise at least it. Sets `consumed`.
static inline bool prodigyDecodePairingTail(const uint8_t *body, uint64_t size, ProdigyPairingFrame& frame,
                                            uint64_t& consumed, bool exact)
{
  using namespace ProdigyPairingWireDetail;
  consumed = 0;
  if (body == nullptr || size < prodigyStartupPairingFixedBytes) return false;
  const uint8_t *cursor = body;
  frame.role = get<uint8_t>(cursor, 1);
  const uint8_t reserved = get<uint8_t>(cursor, 1);
  frame.serviceShardGroup = get<uint32_t>(cursor, 4);
  frame.peerShardGroup = get<uint32_t>(cursor, 4);
  frame.port = get<uint16_t>(cursor, 2);
  frame.secret = get<__uint128_t>(cursor, 16);
  frame.address = get<__uint128_t>(cursor, 16);
  frame.pairingToken = get<uint64_t>(cursor, 8);
  frame.nameLength = get<uint8_t>(cursor, 1);
  const uint64_t total = prodigyStartupPairingFixedBytes + frame.nameLength;
  if (reserved != 0 || ProdigySDK::serviceRoleValid(frame.role) == false || size < total || (exact && size != total) ||
      ProdigySDK::applicationNameValid(cursor, frame.nameLength) == false)
  {
    return false;
  }
  frame.peerApplicationName = {};
  std::memcpy(frame.peerApplicationName.data(), cursor, frame.nameLength);
  consumed = total;
  return true;
}

// Strict: version 1, activate 0 or 1, a role of 1-5, reserved 0, a valid name
// of 1-96 bytes, and no byte beyond the name.
static inline bool prodigyDecodePairingFrame(const uint8_t *body, uint64_t size, ProdigyPairingFrame& frame)
{
  frame = {};
  uint64_t consumed = 0;
  if (body == nullptr || size < prodigyPairingFrameFixedBytes || body[0] != prodigyPairingFrameVersion || body[1] > 1 ||
      prodigyDecodePairingTail(body + 2, size - 2, frame, consumed, true) == false)
  {
    frame = {};
    return false;
  }
  frame.activate = body[1] == 1;
  return true;
}
