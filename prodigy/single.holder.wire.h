#pragma once

// The single-holder notice: Prodigy tells a member its status for one of its
// single-holder advertisements.  Brain sends it to the member's Neuron on
// NeuronTopic::singleHolder (containerUUID(16) then a variable string of this
// body); the Neuron relays the body unchanged on ContainerTopic::singleHolder.
//
// Body, exactly 18 bytes, little-endian, packed:
//   version    u8   1
//   service    u64  the member's own service number for the role
//   generation u64  the holder generation of that service number, never 0
//   is_holder  u8   1 this member holds the role, 0 it does not

#include <cstdint>
#include <cstring>

struct ProdigySingleHolderNotice {
  uint64_t service = 0;
  uint64_t generation = 0;
  bool isHolder = false;

  bool operator==(const ProdigySingleHolderNotice& other) const
  {
    return service == other.service && generation == other.generation && isHolder == other.isHolder;
  }
};

constexpr static uint8_t prodigySingleHolderNoticeVersion = 1;
constexpr static uint32_t prodigySingleHolderNoticeBytes = 18;

static inline void prodigyEncodeSingleHolderNotice(const ProdigySingleHolderNotice& notice,
                                                   uint8_t (&body)[prodigySingleHolderNoticeBytes])
{
  body[0] = prodigySingleHolderNoticeVersion;
  for (uint32_t index = 0; index < 8; ++index)
  {
    body[1 + index] = uint8_t(notice.service >> (8 * index));
    body[9 + index] = uint8_t(notice.generation >> (8 * index));
  }
  body[17] = notice.isHolder ? 1 : 0;
}

template <typename StringType>
static inline void prodigyEncodeSingleHolderNotice(const ProdigySingleHolderNotice& notice, StringType& output)
{
  uint8_t body[prodigySingleHolderNoticeBytes] = {};
  prodigyEncodeSingleHolderNotice(notice, body);
  output.clear();
  output.append(body, prodigySingleHolderNoticeBytes);
}

// Strict: exactly 18 bytes, version 1, a nonzero service and generation, and
// is_holder 0 or 1.
static inline bool prodigyDecodeSingleHolderNotice(const uint8_t *body, uint64_t size, ProdigySingleHolderNotice& notice)
{
  notice = {};
  if (body == nullptr || size != prodigySingleHolderNoticeBytes || body[0] != prodigySingleHolderNoticeVersion ||
      body[17] > 1)
  {
    return false;
  }
  for (uint32_t index = 0; index < 8; ++index)
  {
    notice.service |= uint64_t(body[1 + index]) << (8 * index);
    notice.generation |= uint64_t(body[9 + index]) << (8 * index);
  }
  notice.isHolder = body[17] == 1;
  if (notice.service == 0 || notice.generation == 0)
  {
    notice = {};
    return false;
  }
  return true;
}
