#pragma once

#include <cstdint>
#include <string_view>

#include <prodigy/types.h>

// A deployment-targeted command names its deployment as NAME (the
// application's current deployment), NAME@VERSION, or the numeric deployment
// ID operators use.
struct MothershipDeploymentSelector {
  uint64_t deploymentID = 0;
  String applicationName;
  uint64_t versionID = 0; // 0: the current deployment
};

static inline bool mothershipParseDeploymentSelectorDecimal(std::string_view text, uint64_t maximum, uint64_t& value)
{
  value = 0;
  if (text.empty() || text.size() > 20 || (text.size() > 1 && text[0] == '0')) return false;
  for (char c : text)
  {
    if (c < '0' || c > '9') return false;
    const uint64_t digit = uint64_t(c - '0');
    if (value > (maximum - digit) / 10) return false;
    value = value * 10 + digit;
  }
  return value != 0;
}

static inline bool mothershipParseDeploymentSelector(std::string_view text, MothershipDeploymentSelector& selector,
                                                     String& failure)
{
  selector = {};
  failure.clear();
  if (text.empty() == false && text[0] >= '0' && text[0] <= '9')
  {
    if (mothershipParseDeploymentSelectorDecimal(text, UINT64_MAX, selector.deploymentID) == false)
    {
      failure.assign("a numeric deployment selector must be a nonzero deployment ID"_ctv);
      return false;
    }
    return true;
  }
  const size_t at = text.find('@');
  const std::string_view name = text.substr(0, at);
  if (ProdigySDK::applicationNameValid(reinterpret_cast<const uint8_t *>(name.data()), name.size()) == false)
  {
    failure.assign("a deployment selector must be NAME, NAME@VERSION or a deployment ID"_ctv);
    return false;
  }
  if (at != std::string_view::npos &&
      mothershipParseDeploymentSelectorDecimal(text.substr(at + 1), (uint64_t(1) << 48) - 1, selector.versionID) == false)
  {
    failure.assign("a deployment selector version must be a nonzero version ID"_ctv);
    return false;
  }
  selector.applicationName.assign(name.data(), name.size());
  return true;
}

// Picks the deployment a NAME or NAME@VERSION selector names from the master's
// report for that application. The ID is the one the Brain reports; Mothership
// never composes it.
static inline bool mothershipSelectReportedDeployment(const ApplicationStatusReport& report,
                                                      const MothershipDeploymentSelector& selector,
                                                      uint64_t& deploymentID, String& failure)
{
  deploymentID = 0;
  failure.clear();
  if (selector.versionID != 0)
  {
    for (const DeploymentStatusReport& deployment : report.deploymentReports)
    {
      if (deployment.versionID == selector.versionID && deployment.deploymentID != 0)
      {
        deploymentID = deployment.deploymentID;
        return true;
      }
    }
    failure.snprintf<"application {} has no deployment of version {itoa}"_ctv>(selector.applicationName, selector.versionID);
    return false;
  }
  // NAME means the serving deployment: during a rollout the running
  // predecessor until its successor runs. With none running, the newest that
  // has not failed. The Brain lists the newest deployment first.
  for (const DeploymentStatusReport& deployment : report.deploymentReports)
  {
    if (deployment.state == DeploymentState::running && deployment.deploymentID != 0)
    {
      deploymentID = deployment.deploymentID;
      return true;
    }
  }
  for (const DeploymentStatusReport& deployment : report.deploymentReports)
  {
    if (deployment.state != DeploymentState::failed && deployment.deploymentID != 0)
    {
      deploymentID = deployment.deploymentID;
      return true;
    }
  }
  failure.snprintf<"application {} has no current deployment"_ctv>(selector.applicationName);
  return false;
}
