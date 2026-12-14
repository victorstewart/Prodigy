#pragma once

// The single-holder notice: Prodigy tells a member its status for one of its
// single-holder advertisements.  Brain sends it to the member's Neuron on
// NeuronTopic::singleHolder (containerUUID(16) then a variable string of this
// body); the Neuron relays the body unchanged on ContainerTopic::singleHolder.
//
// Body, exactly 16 bytes, little-endian, packed (version 1, which named the
// service by number, is rejected):
//   version     u8   2
//   role        u8   the member's own role (ProdigySDK::ServiceRole, 1-5)
//   is_holder   u8   1 this member holds the role, 0 it does not
//   reserved    u8   0
//   shard_group u32  the role's shard group, or NoShardGroup
//   generation  u64  the holder generation of that role and group, never 0

#include <cstdint>
#include <cstring>

#include <prodigy/sdk/cpp/prodigy_service_role.h>

struct ProdigySingleHolderNotice {
  uint8_t role = 0;
  uint32_t shardGroup = ProdigySDK::NoShardGroup;
  uint64_t generation = 0;
  bool isHolder = false;

  bool operator==(const ProdigySingleHolderNotice& other) const
  {
    return role == other.role && shardGroup == other.shardGroup && generation == other.generation &&
        isHolder == other.isHolder;
  }
};

constexpr static uint8_t prodigySingleHolderNoticeVersion = 2;
constexpr static uint32_t prodigySingleHolderNoticeBytes = 1 + 1 + 1 + 1 + 4 + 8;

static inline void prodigyEncodeSingleHolderNotice(const ProdigySingleHolderNotice& notice,
                                                   uint8_t (&body)[prodigySingleHolderNoticeBytes])
{
  body[0] = prodigySingleHolderNoticeVersion;
  body[1] = notice.role;
  body[2] = notice.isHolder ? 1 : 0;
  body[3] = 0;
  for (uint32_t index = 0; index < 4; ++index) body[4 + index] = uint8_t(notice.shardGroup >> (8 * index));
  for (uint32_t index = 0; index < 8; ++index) body[8 + index] = uint8_t(notice.generation >> (8 * index));
}

template <typename StringType>
static inline void prodigyEncodeSingleHolderNotice(const ProdigySingleHolderNotice& notice, StringType& output)
{
  uint8_t body[prodigySingleHolderNoticeBytes] = {};
  prodigyEncodeSingleHolderNotice(notice, body);
  output.clear();
  output.append(body, prodigySingleHolderNoticeBytes);
}

// Strict: exactly 16 bytes, version 2, a role of 1-5, is_holder 0 or 1,
// reserved 0 and a nonzero generation.
static inline bool prodigyDecodeSingleHolderNotice(const uint8_t *body, uint64_t size, ProdigySingleHolderNotice& notice)
{
  notice = {};
  if (body == nullptr || size != prodigySingleHolderNoticeBytes || body[0] != prodigySingleHolderNoticeVersion ||
      ProdigySDK::serviceRoleValid(body[1]) == false || body[2] > 1 || body[3] != 0)
  {
    return false;
  }
  notice.role = body[1];
  notice.isHolder = body[2] == 1;
  notice.shardGroup = 0;
  for (uint32_t index = 0; index < 4; ++index) notice.shardGroup |= uint32_t(body[4 + index]) << (8 * index);
  for (uint32_t index = 0; index < 8; ++index) notice.generation |= uint64_t(body[8 + index]) << (8 * index);
  if (notice.generation == 0)
  {
    notice = {};
    return false;
  }
  return true;
}
