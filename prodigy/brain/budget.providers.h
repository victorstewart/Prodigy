#pragma once

#include <prodigy/brain/budget.alerts.h>
#include <prodigy/budget.notification.provider.h>
#include <prodigy/artifact.io.h>
#include <functional>

// Ring-owned. Only immutable provisioning inputs cross to the worker. An
// already published signer stays readable while its replacement is prepared.
class BrainBudgetProviders final
{
  using Signer = ProdigyBudgetNotificationAuthorization;
  using Providers = Vector<BudgetNotificationProvider>;
  struct Configuration
  {
    BudgetNotificationProvider value;
    uint64_t generation;

    Configuration(const BudgetNotificationProvider& input, uint64_t identity) : generation(identity)
    {
      value.environment = input.environment;
      value.topic.assign(input.topic);
      value.teamID.assign(input.teamID);
      value.keyID.assign(input.keyID);
      value.signingKeyPKCS8.assign(input.signingKeyPKCS8);
    }
  };
  struct Registration
  {
    std::shared_ptr<const Configuration> config;
    std::shared_ptr<const Signer> ready;
    bool preparing = false;
    bool failed = false;
  };

  // The host connection pool is Ring-local. Never recycle a generation on
  // demotion, replacement, or recreation of a Brain on the same thread.
  inline static thread_local uint64_t lastGeneration = 0;
  std::vector<std::shared_ptr<Registration>> contexts;

  const Signer *lookup(const BudgetNotificationDestination& target) const
  {
    for (const auto& context : contexts)
      if (context->config->value.environment == target.environment && context->config->value.topic == target.topic)
        return context->ready.get();
    return nullptr;
  }

public:
  bool empty() const { return contexts.empty(); }
  void clear() { contexts.clear(); }

  ProdigyBudgetAlertProvider provider()
  {
    return {this,
      [](void *owner, const BudgetNotificationDestination& target) -> uint64_t {
        const auto *signer = static_cast<BrainBudgetProviders *>(owner)->lookup(target);
        return signer ? signer->generation(target) : 0;
      },
      [](void *owner, const BudgetNotificationDestination& target, uint64_t generation) -> std::string_view {
        const auto *signer = static_cast<BrainBudgetProviders *>(owner)->lookup(target);
        if (!generation || !signer || signer->generation(target) != generation) return {};
        return signer->authorization(target);
      }};
  }

  // Withdraw changed identities even while a replacement is persisting.
  void reconcile(const Providers& providers, BrainBudgetAlerts& alerts, bool durable)
  {
    std::erase_if(contexts, [&](const auto& context) {
      const auto& value = context->config->value;
      if (std::find(providers.begin(), providers.end(), value) != providers.end()) return false;
      alerts.invalidate(value.environment, value.topic);
      return true;
    });
    if (!durable) return;
    for (const auto& input : providers)
    {
      if (lastGeneration == UINT64_MAX || std::any_of(contexts.begin(), contexts.end(), [&](const auto& context) {
            return context->config->value == input;
          })) continue;
      auto next = std::make_shared<Registration>();
      next->config = std::make_shared<Configuration>(input, ++lastGeneration);
      contexts.push_back(std::move(next));
    }
  }

  void prepare(ProdigyArtifactIO& worker, const std::function<const Providers *()>& current,
               const std::function<void()>& changed)
  {
    for (const auto& context : contexts)
    {
      if (context->preparing || context->failed || (context->ready && !context->ready->refreshDue())) continue;
      const std::weak_ptr<Registration> registration = context;
      auto result = std::make_shared<std::shared_ptr<const Signer>>();
      auto complete = [registration, result, current, changed] {
        auto live = registration.lock();
        if (!live) return;
        live->preparing = false;
        const auto *providers = current();
        if (!providers || std::find(providers->begin(), providers->end(), live->config->value) == providers->end())
          return;
        if (*result)
          live->ready = std::move(*result);
        else
        {
          live->failed = true;
          std::fprintf(stderr, "Mothership budget authorization preparation failed. Check provider configuration.\n");
        }
        changed();
      };
      context->preparing = worker.submitFinal(0,
          [registration, config = context->config, prior = context->ready, result] {
            if (registration.expired()) return;
            if (prior && !prior->refreshDue())
            {
              *result = prior;
              return;
            }
            const auto& input = config->value;
            const auto key = ProdigyBudgetProvider::decode(input);
            if (!key) return;
            auto candidate = std::make_shared<Signer>(input.topic, input.environment,
                std::string_view(reinterpret_cast<const char *>(input.teamID.data()), input.teamID.size()),
                std::string_view(reinterpret_cast<const char *>(input.keyID.data()), input.keyID.size()),
                key.get(), config->generation);
            if (!registration.expired() && candidate->refresh()) *result = std::move(candidate);
          },
          complete, [complete](std::exception_ptr) { complete(); });
      // Queue pressure leaves the entry eligible on the next existing heartbeat.
      if (!context->preparing) break;
    }
  }
};
