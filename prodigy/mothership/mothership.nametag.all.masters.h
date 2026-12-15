#pragma once

// The selected preset supplies the source site's policy. Report checks
// only observe existing deployments and never change their serving roles.

#include <array>
#include <prodigy/types.h>
#include <prodigy/mothership/mothership.cluster.types.h>
#include <prodigy/persistent.state.h>

// The deployments one source baseline names inside its one cluster.
class MothershipNametagAllMastersSite {
public:
  uint128_t clusterUUID = 0;
  uint64_t pulseDeploymentID = 0;
  uint64_t hotDeploymentID = 0;
  uint64_t coldDeploymentID = 0;
  uint64_t radarDeploymentID = 0;
  uint64_t truthDeploymentID = 0;
};

namespace MothershipBaselinePolicy {
  enum class Writer { allMasters, singleWriter };
  // The command supplies its group count. An explicit zero is never a request
  // to inherit the count.
  inline constexpr auto declaredGroups = std::nullopt;
  struct Store {
    DeploymentIdentityStoreKind kind;
    std::optional<uint32_t> groups;
    Writer writer;

    constexpr bool matches(std::optional<uint32_t> requiredGroups, Writer requiredWriter) const
    {
      return groups == requiredGroups && writer == requiredWriter &&
          kind != DeploymentIdentityStoreKind::unknown &&
          (kind != DeploymentIdentityStoreKind::truth || writer == Writer::singleWriter);
    }
  };

  using Site = MothershipNametagAllMastersSite;
  struct Role : Store {
    uint64_t Site::*deployment;
    uint64_t ProdigyStatefulStoreSourceBaselineCommand::*commandDeployment;
    std::optional<uint16_t> ProdigySourceBaselineApplications::*application;
  };

  // The typed rows below are referenced by their required command fields.
  // Missing or duplicate rows are compile errors. A mesh-only manifest keeps
  // the standalone policy and resolves its application IDs from that mesh.
#define PRODIGY_MESH_APPLICATION(app, id)
#define PRODIGY_MESH_ROLE(app, role)
#define PRODIGY_BASELINE_SITE(mode, providerName, region, count) \
  inline constexpr auto deploymentMode = MothershipClusterDeploymentMode::mode; \
  inline constexpr auto provider = MothershipClusterProvider::providerName; \
  inline constexpr auto scope = region##_ctv; \
  inline constexpr uint32_t brains = count;
#define PRODIGY_BASELINE_STORE(role, kind, groups, writer) \
  inline constexpr Role role{{DeploymentIdentityStoreKind::kind, groups, Writer::writer}, \
      &Site::role##DeploymentID, &ProdigyStatefulStoreSourceBaselineCommand::role##DeploymentID, \
      &ProdigySourceBaselineApplications::role};
#ifdef PRODIGY_MESH_PRESET_MANIFEST
#include PRODIGY_MESH_PRESET_MANIFEST
#endif
#ifndef PRODIGY_BASELINE_PRESENT
#include <services/mesh.presets.compat.inc>
#endif
#undef PRODIGY_BASELINE_PRESENT
#undef PRODIGY_BASELINE_STORE
#undef PRODIGY_BASELINE_SITE
#undef PRODIGY_MESH_ROLE
#undef PRODIGY_MESH_APPLICATION

  // The two command versions share three single-group receipt slots and
  // two variable-group slots. Only the elected writer supplies a single
  // serving advertisement. A preset cannot change that protocol.
  static_assert(brains > 0);
  static_assert(pulse.matches(1, Writer::allMasters) && radar.matches(1, Writer::allMasters));
  static_assert(hot.matches(declaredGroups, Writer::allMasters) && cold.matches(declaredGroups, Writer::allMasters));
  static_assert(truth.matches(1, Writer::singleWriter));

  // Keep the report order of the public call independent of manifest order.
  inline constexpr Role roles[] = {pulse, hot, cold, radar, truth};
  using Reports = std::array<const DeploymentIdentityReport *, std::size(roles)>;
}

// A name alone cannot establish cluster identity or placement.
static inline bool mothershipNametagAllMastersPreparedSiteMatches(
    const String& expectedName, const MothershipProdigyCluster& cluster)
{
  return !expectedName.empty() && cluster.name.equal(expectedName) && cluster.clusterUUID != 0 &&
      cluster.deploymentMode == MothershipBaselinePolicy::deploymentMode &&
      cluster.provider == MothershipBaselinePolicy::provider && cluster.providerScope == MothershipBaselinePolicy::scope &&
      cluster.nBrains == MothershipBaselinePolicy::brains && cluster.topology.machines.size() == MothershipBaselinePolicy::brains;
}

// The report carries the deployment's own checked-in plan. Prodigy verifies
// only that the bytes are that deployment's plan; the plan, not Prodigy,
// decides the store's shape.
static inline bool mothershipDeploymentPlanReportAuthentic(const DeploymentIdentityReport& report)
{
  DeploymentPlan plan; String digest;
  return BitseryEngine::deserializeSafe(report.normalizedDeploymentPlan, plan) &&
      prodigyComputeSHA256Hex(report.normalizedDeploymentPlan, digest) && digest == report.canonicalPlanSHA256 &&
      plan.config.applicationID == report.applicationID && plan.config.deploymentID() == report.deploymentID &&
      report.nShardGroups >= 1;
}

namespace MothershipBaselinePolicy {
  static inline bool plansAuthentic(const Reports& reports)
  {
    for (size_t i = 0; i < reports.size(); ++i)
      if (reports[i] ? !mothershipDeploymentPlanReportAuthentic(*reports[i]) :
          roles[i].writer != Writer::singleWriter) return false;
    return true;
  }

  static inline bool cohortReady(const DeploymentIdentityReport& report, uint128_t clusterUUID,
      uint64_t deploymentID, std::optional<uint16_t> applicationID, uint32_t groups)
  {
    const auto members = groups * 3;
    return prodigyDeploymentIdentityReportVersionSupported(report.version, 4) &&
        report.found && report.live && report.isStateful && report.clusterUUID == clusterUUID &&
        report.deploymentID == deploymentID && report.applicationID == applicationID &&
        report.nShardGroups == groups && report.nTarget == members && report.nDeployed == members &&
        report.nHealthy == members && report.statefulRuntimeCohort.size() == members;
  }
}

static inline bool mothershipNametagDatabasePlanReportsAuthentic(const DeploymentIdentityReport& pulse,
    const DeploymentIdentityReport& hot, const DeploymentIdentityReport& cold,
    const DeploymentIdentityReport& radar, const DeploymentIdentityReport *truth)
{
  return MothershipBaselinePolicy::plansAuthentic({&pulse, &hot, &cold, &radar, truth});
}

static inline bool mothershipNametagAllMastersDeploymentReadyForSeedSelection(const DeploymentIdentityReport& report,
    uint128_t clusterUUID, uint64_t deploymentID, std::optional<uint16_t> applicationID, uint32_t groups,
    DeploymentIdentityStoreKind kind)
{
  if (!MothershipBaselinePolicy::cohortReady(report, clusterUUID, deploymentID, applicationID, groups)) return false;
  for (uint32_t group = 0; group < groups; ++group) {
    uint32_t replicas = 0;
    for (const auto& member : report.statefulRuntimeCohort) {
      if (member.shardGroup != group) continue;
      if (member.storeKind != kind || member.clusterUUID != clusterUUID || member.machineUUID == 0 ||
          member.containerUUID == 0 || member.replicaUUID != member.containerUUID || !member.allMasters) return false;
      ++replicas;
    }
    if (replicas != 3) return false;
  }
  return true;
}

// A single-writer group has three physical replicas. Only one may
// advertise the client role observed by Brain.
static inline uint128_t mothershipSingleWriterContainerObserved(const DeploymentIdentityReport& report,
    uint128_t clusterUUID, uint64_t deploymentID, std::optional<uint16_t> applicationID,
    DeploymentIdentityStoreKind kind)
{
  if (!MothershipBaselinePolicy::cohortReady(report, clusterUUID, deploymentID, applicationID, 1)) return 0;
  uint128_t writer = 0;
  for (size_t index = 0; index < report.statefulRuntimeCohort.size(); ++index) {
    const auto& member = report.statefulRuntimeCohort[index];
    if (member.storeKind != kind || member.shardGroup != 0 ||
        member.allMasters || member.clusterUUID != clusterUUID || member.machineUUID == 0 ||
        member.containerUUID == 0 || member.replicaUUID != member.containerUUID) return 0;
    for (size_t previous = 0; previous < index; ++previous)
      if (report.statefulRuntimeCohort[previous].containerUUID == member.containerUUID ||
          report.statefulRuntimeCohort[previous].machineUUID == member.machineUUID) return 0;
    if (member.clientServing) {
      if (writer != 0) return 0;
      writer = member.containerUUID;
    }
  }
  return writer;
}

static inline uint128_t mothershipNametagTruthWriterContainerObserved(const DeploymentIdentityReport& report,
    const MothershipBaselinePolicy::Site& site)
{
  return mothershipSingleWriterContainerObserved(report, site.clusterUUID, site.truthDeploymentID,
      ProdigySourceBaselineApplications{}.truth, MothershipBaselinePolicy::truth.kind);
}

static inline bool mothershipNametagTruthWriterObserved(const DeploymentIdentityReport& report,
    const MothershipBaselinePolicy::Site& site)
{
  return mothershipNametagTruthWriterContainerObserved(report, site) != 0;
}

namespace MothershipBaselinePolicy {
  static inline bool ready(const Site& site, const Reports& reports, uint32_t groups)
  {
    if (groups == 1 && !plansAuthentic(reports)) return false;
    const ProdigySourceBaselineApplications apps = {};
    for (size_t i = 0; i < reports.size(); ++i) {
      const auto& role = roles[i];
      const auto deployment = site.*role.deployment;
      const auto application = apps.*role.application;
      const auto count = role.groups.value_or(groups);
      const auto *report = reports[i];
      if (role.writer == Writer::singleWriter) {
        // The legacy four-report interface omits both the deployment and its report.
        if (!deployment && !report) continue;
        if (!deployment || !report || count != 1 ||
            !mothershipSingleWriterContainerObserved(*report, site.clusterUUID, deployment, application, role.kind))
          return false;
      } else if (!report || !mothershipNametagAllMastersDeploymentReadyForSeedSelection(
          *report, site.clusterUUID, deployment, application, count, role.kind)) return false;
    }
    return true;
  }
}

static inline bool mothershipNametagAllMastersSiteReadyForSeedSelection(const MothershipBaselinePolicy::Site& site,
    const DeploymentIdentityReport& pulse, const DeploymentIdentityReport& hot,
    const DeploymentIdentityReport& cold, const DeploymentIdentityReport& radar,
    const DeploymentIdentityReport *truth, uint32_t hotColdGroups)
{
  return MothershipBaselinePolicy::ready(site, {&pulse, &hot, &cold, &radar, truth}, hotColdGroups);
}
