#pragma once

#include <prodigy/budget.alert.apns.h>
#include <algorithm>
#include <cstdio>
#include <memory>
#include <vector>

// These callbacks may only consult already resident provider state on the Ring.
// Zero means unavailable. A new usable key must publish a new generation.
struct ProdigyBudgetAlertProvider
{
  void *context = nullptr;
  uint64_t (*generation)(void *, const BudgetNotificationDestination&) = nullptr;
  std::string_view (*authorization)(void *, const BudgetNotificationDestination&, uint64_t) = nullptr;
};

class BrainBudgetAlerts final
{
  struct Recipient
  {
    BudgetNotificationDestination destination;
    ProdigyBudgetAlertAPNs transport;
    uint64_t attempted = 0;
    uint64_t generation = 0;

    explicit Recipient(const BudgetNotificationDestination& current) : transport(current)
    {
      destination.environment = current.environment;
      destination.installationID.assign(current.installationID);
      destination.topic.assign(current.topic);
      destination.deviceToken.assign(current.deviceToken);
      destination.registeredAtUnixMs = current.registeredAtUnixMs;
    }

    // A display name edit does not create a new delivery target.
    bool matches(const BudgetNotificationDestination& current) const
    {
      return destination.environment == current.environment &&
             destination.registeredAtUnixMs == current.registeredAtUnixMs &&
             destination.installationID.equal(current.installationID) &&
             destination.topic.equal(current.topic) && destination.deviceToken.equal(current.deviceToken);
    }

    void reap()
    {
      const auto result = transport.takeResult();
      if (result && *result != ProdigyBudgetAlertAPNs::Outcome::accepted)
        std::fprintf(stderr, "Mothership budget alert failed outcome=%u. Check outstanding machine demand.\n", unsigned(*result));
    }
  };

  // Operations are owned by the HTTP admission queue. Never arm a wake or
  // suspend placement. The existing Brain heartbeat drains terminal replies.
  CoroutineStack stack;
  std::vector<std::unique_ptr<Recipient>> recipients;

public:
  ProdigyHostHttpSubmission http;
  ProdigyBudgetAlertProvider provider;

  void cancel() { recipients.clear(); }

  void invalidate(BudgetNotificationEnvironment environment, const String& topic)
  {
    std::erase_if(recipients, [&](const auto& recipient) {
      return recipient->destination.environment == environment && recipient->destination.topic == topic;
    });
  }

  void reconcile(const Vector<BudgetNotificationDestination>& registered,
                 uint64_t latestDemand, bool durable)
  {
    std::erase_if(recipients, [&](const auto& recipient) {
      recipient->reap();
      return !latestDemand || std::none_of(registered.begin(), registered.end(),
          [&](const auto& entry) { return recipient->matches(entry); });
    });
    if (!latestDemand || !durable) return;

    for (const auto& current : registered)
    {
      if (!prodigyValidBudgetNotificationDestination(current)) continue;
      auto found = std::find_if(recipients.begin(), recipients.end(), [&](const auto& entry) {
        return entry->matches(current);
      });
      auto& recipient = found == recipients.end()
          ? *recipients.emplace_back(std::make_unique<Recipient>(current)) : **found;
      const uint64_t generation = provider.generation
          ? provider.generation(provider.context, current) : 0;
      if (generation == recipient.generation && latestDemand <= recipient.attempted) continue;
      if (generation != recipient.generation) recipient.transport.cancel();
      recipient.attempted = latestDemand;
      recipient.generation = generation;

      const auto authorization = generation && provider.authorization && http
          ? provider.authorization(provider.context, current, generation) : std::string_view{};
      if (authorization.empty())
      {
        std::fprintf(stderr, "Mothership budget alert provider unavailable. Check outstanding machine demand.\n");
        continue;
      }
      const auto result = recipient.transport.submitNewShortfall(
          http, stack, authorization, MultiCurlClient::Clock::now() + MultiCurlClient::Config{}.defaultOverallTimeout,
          generation);
      if (result != ProdigyBudgetAlertAPNs::Submission::submitted &&
          result != ProdigyBudgetAlertAPNs::Submission::coalesced)
        std::fprintf(stderr, "Mothership budget alert submission failed. Check outstanding machine demand.\n");
      recipient.reap();
    }
  }
};
