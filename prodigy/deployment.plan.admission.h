#pragma once

// The plan-only part of Brain's spinApplication admission.  Every
// application takes exactly these generic checks: its
// deployment plan is the source of truth for its own shape.  Cluster-state
// checks (reservation, deployment ID ownership, retained recovery) follow in
// Brain.

#include <prodigy/types.h>
#include <prodigy/application.container.privileges.h>

static inline bool prodigyValidateTaskDeploymentPlan(const DeploymentPlan& plan, String& failure)
{
  failure.clear();
  if (plan.config.type != ApplicationType::task)
  {
    return true;
  }

  if (plan.config.taskExecutionPolicy != TaskExecutionPolicy::runOnce && plan.config.taskExecutionPolicy != TaskExecutionPolicy::untilSucceeded)
  {
    failure.assign("invalid plan: taskExecutionPolicy must be runOnce or untilSucceeded"_ctv);
    return false;
  }
  if (plan.isStateful)
  {
    failure.assign("invalid plan: task deployments cannot be stateful"_ctv);
    return false;
  }
  if (plan.stateless.nBase != 1)
  {
    failure.assign("invalid plan: task deployments require the normalized implicit single attempt"_ctv);
    return false;
  }
  if (plan.canaryCount > 0 || plan.canariesMustLiveForMinutes > 0)
  {
    failure.assign("invalid plan: task deployments cannot configure canaries"_ctv);
    return false;
  }
  if (plan.horizontalScalers.empty() == false || plan.verticalScalers.empty() == false)
  {
    failure.assign("invalid plan: task deployments cannot configure scalers"_ctv);
    return false;
  }
  if (plan.wormholes.empty() == false || plan.publicTLS.empty() == false || plan.advertisements.empty() == false)
  {
    failure.assign("invalid plan: task deployments cannot publish inbound services"_ctv);
    return false;
  }

  return true;
}

static inline bool prodigyValidateApplicationContainerPrivileges(const DeploymentPlan& plan, String& failure)
{
  failure.clear();
  if (prodigyApplicationContainerPrivilegesAllowed(plan.useHostNetworkNamespace, plan.config))
  {
    return true;
  }
  failure.assign("invalid plan: host network namespace or requested capability is not approved for applications"_ctv);
  return false;
}

// A plan advertises only its own application's roles. A subscriber of
// another application's role would otherwise be paired with this plan's
// containers, so Mothership and Brain both refuse such a plan.
static inline bool prodigyValidatePlanAdvertisesOwnApplication(const DeploymentPlan& plan, String& failure)
{
  failure.clear();
  for (const Advertisement& advertisement : plan.advertisements)
  {
    if (uint16_t(advertisement.service >> 48) != plan.config.applicationID)
    {
      failure.assign("invalid plan: an advertisement must name a role of the plan's own application"_ctv);
      return false;
    }
  }
  return true;
}

static inline bool prodigyValidateDeploymentPlanAdmission(const DeploymentPlan& plan, String& failure)
{
  failure.clear();
  // Role prefixes are never authored: only the canonical derivation from the
  // application ID is admitted, and a stateless plan carries none.
  if (plan.isStateful ? !prodigyStatefulServicePrefixesDerived(plan.stateful, plan.config.applicationID)
                      : (plan.stateful.clientPrefix | plan.stateful.siblingPrefix | plan.stateful.cousinPrefix |
                         plan.stateful.seedingPrefix | plan.stateful.shardingPrefix) != 0)
  {
    failure.assign("invalid plan: stateful mesh role prefixes must be derived from config.applicationID"_ctv);
    return false;
  }
  // A container is told every pairing as (application, role, group), so a
  // declared service must sit on one of the five roles.  topologyBridge is
  // never declared: the runtime derives it.
  for (const Advertisement& advertisement : plan.advertisements)
  {
    if (prodigyPairingServiceRole(advertisement.service) == 0)
    {
      failure.assign("invalid plan: every advertisement must name a role: clients, siblings, cousins, seeding or sharding"_ctv);
      return false;
    }
  }
  if (prodigyValidatePlanAdvertisesOwnApplication(plan, failure) == false) return false;
  for (const Subscription& subscription : plan.subscriptions)
  {
    if (prodigyPairingServiceRole(subscription.service) == 0)
    {
      failure.assign("invalid plan: every subscription must name a role: clients, siblings, cousins, seeding or sharding"_ctv);
      return false;
    }
  }
  if (plan.isStateful && !StatefulMeshRoles::forShardGroup(plan.stateful, plan.config.applicationID, 0).hasDistinctServices())
  {
    failure.assign("invalid plan: stateful mesh roles must identify distinct services"_ctv);
    return false;
  }
  if (prodigyApplicationIsolatedChildCgroupsValid(plan.config) == false)
  {
    failure.assign("invalid plan: isolatedChildCgroups must be between 1 and maxIsolatedChildCgroups with isolatedChildMemoryMB, else 0"_ctv);
    return false;
  }
  if (prodigyApplicationBackgroundChildValid(plan.config) == false)
  {
    failure.assign("invalid plan: backgroundChildMemoryPercent must be 0, or between 1 and maxBackgroundChildMemoryPercent giving at least minBackgroundChildMemoryMB"_ctv);
    return false;
  }
  if (!plan.validVerticalScalerIncrements())
  {
    failure.assign("invalid plan: stateful vertical cpu increment cannot exceed 65535"_ctv);
    return false;
  }
  if (!plan.statefulVerticalScalersKeepMemoryAndStorage())
  {
    failure.assign("invalid plan: a stateful vertical scaler cannot lower memory or storage; a smaller size is a plan update"_ctv);
    return false;
  }
  if (prodigyValidateTaskDeploymentPlan(plan, failure) == false) return false;
  if (prodigyValidateApplicationContainerPrivileges(plan, failure) == false) return false;
  if (plan.isStateful && plan.canaryCount > 0)
  {
    failure.assign("invalid plan: stateful canaries are not supported; use stateful blue-green topology rollout"_ctv);
    return false;
  }
  return true;
}
