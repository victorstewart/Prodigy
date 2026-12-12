#pragma once

#include <algorithm>
#include <cstdint>
#include <types/types.string.h>

enum class BudgetNotificationEnvironment : uint8_t { none, production, sandbox };

struct BudgetNotificationDestination
{
  String installationID;
  BudgetNotificationEnvironment environment = BudgetNotificationEnvironment::none;
  String topic;
  String deviceToken;
  String deviceName = {};
  uint64_t registeredAtUnixMs = 0;

  bool operator==(const BudgetNotificationDestination&) const = default;
  bool operator!=(const BudgetNotificationDestination&) const = default;
};

inline bool prodigyBudgetNotificationAlphanumeric(char c)
{
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

inline bool prodigyValidBudgetNotificationInstallationID(const String& value)
{
  if (value.empty() || value.size() > 128)
    return false;
  for (char c : value)
    if (!prodigyBudgetNotificationAlphanumeric(c) && c != '-' && c != '_')
      return false;
  return true;
}

inline bool prodigyValidBudgetNotificationTopic(const String& value)
{
  if (value.empty() || value.size() > 255)
    return false;
  bool separator = true;
  for (char c : value)
  {
    if (c == '.' ? separator : (!prodigyBudgetNotificationAlphanumeric(c) && c != '-'))
      return false;
    separator = c == '.';
  }
  return !separator;
}

constexpr inline uint32_t prodigyBudgetProviderLimit = 256;
constexpr inline uint32_t prodigyBudgetProviderSigningKeyLimit = 4096;

struct BudgetNotificationProvider
{
  String topic;
  BudgetNotificationEnvironment environment = BudgetNotificationEnvironment::none;
  String teamID;
  String keyID;
  String signingKeyPKCS8;

  bool operator==(const BudgetNotificationProvider&) const = default;

  void clearSigningKey()
  {
    if (signingKeyPKCS8.ownsMemory()) signingKeyPKCS8.secureReset();
    else signingKeyPKCS8.reset();
  }

  ~BudgetNotificationProvider() { clearSigningKey(); }
};

inline bool prodigyValidBudgetNotificationProviderIdentity(const BudgetNotificationProvider& provider)
{
  return (provider.environment == BudgetNotificationEnvironment::production ||
          provider.environment == BudgetNotificationEnvironment::sandbox) &&
         prodigyValidBudgetNotificationTopic(provider.topic);
}

inline bool prodigyValidBudgetNotificationProviderMetadata(const BudgetNotificationProvider& provider)
{
  auto validID = [](const String& value) {
    if (value.size() != 10) return false;
    for (char c : value)
      if (!(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9')) return false;
    return true;
  };
  return prodigyValidBudgetNotificationProviderIdentity(provider) &&
         validID(provider.teamID) && validID(provider.keyID);
}

inline bool prodigyBudgetProviderBefore(const BudgetNotificationProvider& a, const BudgetNotificationProvider& b)
{
  if (a.environment != b.environment) return a.environment < b.environment;
  return std::lexicographical_compare(a.topic.begin(), a.topic.end(), b.topic.begin(), b.topic.end());
}

inline bool prodigyValidBudgetNotificationDeviceToken(const String& value)
{
  // The wire format bounds the canonical hex string, not a fixed APNs token size.
  if (value.empty() || value.size() > 512 || value.size() % 2)
    return false;
  for (char c : value)
    if (!(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f'))
      return false;
  return true;
}

inline bool prodigyValidBudgetNotificationAddress(const BudgetNotificationDestination& destination)
{
  return (destination.environment == BudgetNotificationEnvironment::production ||
          destination.environment == BudgetNotificationEnvironment::sandbox) &&
         prodigyValidBudgetNotificationInstallationID(destination.installationID) &&
         prodigyValidBudgetNotificationTopic(destination.topic);
}

inline bool prodigyValidBudgetNotificationDestination(const BudgetNotificationDestination& destination)
{
  return prodigyValidBudgetNotificationAddress(destination) &&
         prodigyValidBudgetNotificationDeviceToken(destination.deviceToken);
}

constexpr inline uint32_t prodigyBudgetDestinationLimit = 256;

// Single-line UTF-8 labels for operator display. Decode independently of the
// process locale and reject malformed sequences and terminal direction controls.
inline bool prodigyValidBudgetNotificationDeviceName(const String& name)
{
  if (name.empty() || name.size() > 128) return false;
  const auto *bytes = reinterpret_cast<const uint8_t *>(name.data());
  bool visible = false;
  for (uint32_t i = 0; i < name.size();)
  {
    uint32_t c = bytes[i++];
    if (c >= 0x80)
    {
      if (c < 0xc2 || c > 0xf4) return false;
      const uint32_t count = c < 0xe0 ? 1 : c < 0xf0 ? 2 : 3;
      if (i + count > name.size()) return false;
      c &= 0x7f >> (count + 1);
      for (uint32_t j = 0; j < count; ++j)
      {
        const auto next = bytes[i++];
        if ((next & 0xc0) != 0x80) return false;
        c = (c << 6) | (next & 0x3f);
      }
      if ((count == 2 && c < 0x800) || (count == 3 && c < 0x10000) ||
          (c >= 0xd800 && c <= 0xdfff) || c > 0x10ffff) return false;
    }
    if (c < 0x20 || (c >= 0x7f && c <= 0x9f) || c == 0xad || c == 0x61c ||
        c == 0x200b || c == 0x200e || c == 0x200f || (c >= 0x2028 && c <= 0x202e) ||
        (c >= 0x2060 && c <= 0x206f) || c == 0xfeff || (c >= 0xfdd0 && c <= 0xfdef) ||
        (c & 0xffff) >= 0xfffe || (c >= 0xe0000 && c <= 0xe007f)) return false;
    if (c == ' ' || c == 0xa0 || c == 0x1680 || (c >= 0x2000 && c <= 0x200d) ||
        c == 0x202f || c == 0x205f || c == 0x3000 || (c >= 0x300 && c <= 0x36f) ||
        (c >= 0xfe00 && c <= 0xfe0f) || (c >= 0xe0100 && c <= 0xe01ef)) continue;
    visible = true;
  }
  return visible;
}
