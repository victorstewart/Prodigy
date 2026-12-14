/* SPDX-License-Identifier: Apache-2.0 */

#pragma once

#include <cstddef>
#include <cstdint>

// The one role numbering every Prodigy application sees. A container learns
// each peer as (application name, role, shard group) and never as a number.
// Prodigy's runtime, the native hub and every SDK use these values; an
// application includes this header (or its SDK's mirror) and defines no copy.
namespace ProdigySDK {

enum class ServiceRole : std::uint8_t {
  clients = 1,
  siblings = 2,
  cousins = 3,
  seeding = 4,
  sharding = 5,
};

// A stateless application's service, or a peer that has no shard group.
inline constexpr std::uint32_t NoShardGroup = 0xFFFFFFFFu;
inline constexpr std::size_t MaxApplicationNameBytes = 96;

constexpr bool serviceRoleValid(std::uint8_t role)
{
  return role >= std::uint8_t(ServiceRole::clients) && role <= std::uint8_t(ServiceRole::sharding);
}

// Application names are 1-96 bytes of [A-Za-z0-9_.-] that do not start with
// a digit, so a name never reads as a numeric deployment ID.
constexpr bool applicationNameByteValid(std::uint8_t c)
{
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' ||
      c == '.';
}

constexpr bool applicationNameValid(const std::uint8_t *name, std::size_t size)
{
  if (size == 0 || size > MaxApplicationNameBytes || (name[0] >= '0' && name[0] <= '9')) return false;
  for (std::size_t index = 0; index < size; ++index)
  {
    if (!applicationNameByteValid(name[index])) return false;
  }
  return true;
}

} // namespace ProdigySDK
