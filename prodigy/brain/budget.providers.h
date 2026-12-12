#pragma once

#include <prodigy/brain/budget.alerts.h>
#include <prodigy/budget.notification.authorization.h>
#include <prodigy/artifact.io.h>
#include <functional>

// Ring-owned. Only immutable provisioning inputs cross to the worker. An
// already published signer stays readable while its replacement is prepared.
class BrainBudgetProviders final
{
  using Signer = ProdigyBudgetNotificationAuthorization;
  using Environment = BudgetNotificationEnvironment;
  struct Configuration
  {
    String topic;
    Environment environment;
    std::string teamID, keyID;
    std::shared_ptr<EVP_PKEY> handle;
    uint64_t generation;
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
      if (context->config->environment == target.environment && context->config->topic == target.topic)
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

  uint64_t provision(const String& topic, Environment environment, std::string_view teamID,
                     std::string_view keyID, std::shared_ptr<EVP_PKEY> handle)
  {
    if (!handle || !prodigyValidBudgetNotificationTopic(topic) ||
        (environment != Environment::production && environment != Environment::sandbox) ||
        !Signer::validID(teamID) || !Signer::validID(keyID) || lastGeneration == UINT64_MAX)
      return 0;
    auto config = std::make_shared<Configuration>();
    config->topic.assign(topic);
    config->environment = environment;
    config->teamID.assign(teamID);
    config->keyID.assign(keyID);
    config->handle = std::move(handle);
    config->generation = ++lastGeneration;
    auto next = std::make_shared<Registration>();
    next->config = config;
    for (auto& context : contexts)
      if (context->config->environment == environment && context->config->topic == topic)
      {
        context = std::move(next);
        return config->generation;
      }
    contexts.push_back(std::move(next));
    return config->generation;
  }

  bool invalidate(const String& topic, Environment environment, uint64_t generation)
  {
    return std::erase_if(contexts, [&](const auto& context) {
      return context->config->generation == generation && context->config->environment == environment &&
             context->config->topic == topic;
    }) != 0;
  }

  void prepare(ProdigyArtifactIO& worker, const std::function<void()>& changed)
  {
    for (const auto& context : contexts)
    {
      if (context->preparing || context->failed || (context->ready && !context->ready->refreshDue())) continue;
      const std::weak_ptr<Registration> registration = context;
      auto result = std::make_shared<std::shared_ptr<const Signer>>();
      auto complete = [registration, result, changed] {
        auto live = registration.lock();
        if (!live) return;
        live->preparing = false;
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
            auto candidate = std::make_shared<Signer>(config->topic, config->environment,
                config->teamID, config->keyID, config->handle.get(), config->generation);
            if (!registration.expired() && candidate->refresh()) *result = std::move(candidate);
          },
          complete, [complete](std::exception_ptr) { complete(); });
      // Queue pressure leaves the entry eligible on the next existing heartbeat.
      if (!context->preparing) break;
    }
  }
};
