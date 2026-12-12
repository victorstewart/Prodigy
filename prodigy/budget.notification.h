#pragma once

#include <cstdint>
#include <types/types.string.h>

enum class BudgetNotificationEnvironment : uint8_t { none, production, sandbox };

struct BudgetNotificationDestination
{
  String installationID;
  BudgetNotificationEnvironment environment = BudgetNotificationEnvironment::none;
  String topic;
  String deviceToken;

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

inline bool prodigyValidBudgetNotificationDestination(const BudgetNotificationDestination& destination)
{
  return (destination.environment == BudgetNotificationEnvironment::production ||
          destination.environment == BudgetNotificationEnvironment::sandbox) &&
         prodigyValidBudgetNotificationInstallationID(destination.installationID) &&
         prodigyValidBudgetNotificationTopic(destination.topic) &&
         prodigyValidBudgetNotificationDeviceToken(destination.deviceToken);
}
