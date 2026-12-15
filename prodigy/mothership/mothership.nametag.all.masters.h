#pragma once

// Nametag all-masters predicates used by the single-site Nametag source
// baseline: the registered EWR source cluster identity and the readiness of
// its Pulse, Hot, Cold, Radar and Truth deployments.  No member is selected,
// seeded, drained, fenced, or retired by these helpers.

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

// The source baseline runs only on the registered EWR Vultr three-Brain
// cluster.  Names are operator labels, not geographic authority: the UUID,
// provider and scope must all match as well.
static inline bool mothershipNametagAllMastersPreparedSiteMatches(
    const String& expectedName, const MothershipProdigyCluster& cluster)
{
  return !expectedName.empty() && cluster.name.equal(expectedName) && cluster.clusterUUID != 0 &&
      cluster.deploymentMode == MothershipClusterDeploymentMode::remote &&
      cluster.provider == MothershipClusterProvider::vultr && cluster.providerScope == "ewr"_ctv &&
      cluster.nBrains == 3 && cluster.topology.machines.size() == 3;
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

static inline bool mothershipNametagDatabasePlanReportsAuthentic(const DeploymentIdentityReport& pulse,
    const DeploymentIdentityReport& hot, const DeploymentIdentityReport& cold,
    const DeploymentIdentityReport& radar, const DeploymentIdentityReport *truth)
{
  return mothershipDeploymentPlanReportAuthentic(pulse) && mothershipDeploymentPlanReportAuthentic(hot) &&
      mothershipDeploymentPlanReportAuthentic(cold) && mothershipDeploymentPlanReportAuthentic(radar) &&
      (!truth || mothershipDeploymentPlanReportAuthentic(*truth));
}

static inline bool mothershipNametagAllMastersDeploymentReadyForSeedSelection(const DeploymentIdentityReport& report,
    uint128_t clusterUUID, uint64_t deploymentID, std::optional<uint16_t> applicationID, uint32_t groups,
    DeploymentIdentityStoreKind kind)
{
  if (!prodigyDeploymentIdentityReportVersionSupported(report.version, 4) || !report.found || !report.live || !report.isStateful ||
      report.clusterUUID != clusterUUID || report.deploymentID != deploymentID || report.applicationID != applicationID ||
      report.nShardGroups != groups || report.nTarget != groups * 3 || report.nDeployed != groups * 3 ||
      report.nHealthy != groups * 3 || report.statefulRuntimeCohort.size() != groups * 3) return false;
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

static inline uint128_t mothershipNametagTruthWriterContainerObserved(const DeploymentIdentityReport& report,
    const MothershipNametagAllMastersSite& site)
{
  // Truth's normal single-master group has three physical replicas, not
  // three client-serving writers. Brain observes the selected master from
  // its current runtime advertisement.
  if (!prodigyDeploymentIdentityReportVersionSupported(report.version, 4) || !report.found || !report.live || !report.isStateful ||
      report.clusterUUID != site.clusterUUID || report.deploymentID != site.truthDeploymentID ||
      report.applicationID != ProdigySourceBaselineApplications{}.truth || report.nShardGroups != 1 ||
      report.nTarget != 3 || report.nDeployed != 3 || report.nHealthy != 3 ||
      report.statefulRuntimeCohort.size() != 3) return 0;
  uint128_t writer = 0;
  for (size_t index = 0; index < report.statefulRuntimeCohort.size(); ++index) {
    const auto& member = report.statefulRuntimeCohort[index];
    if (member.storeKind != DeploymentIdentityStoreKind::truth || member.shardGroup != 0 ||
        member.allMasters || member.clusterUUID != site.clusterUUID || member.machineUUID == 0 ||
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

static inline bool mothershipNametagTruthWriterObserved(const DeploymentIdentityReport& report,
    const MothershipNametagAllMastersSite& site)
{
  return mothershipNametagTruthWriterContainerObserved(report, site) != 0;
}

static inline bool mothershipNametagAllMastersSiteReadyForSeedSelection(const MothershipNametagAllMastersSite& site,
    const DeploymentIdentityReport& pulse, const DeploymentIdentityReport& hot,
    const DeploymentIdentityReport& cold, const DeploymentIdentityReport& radar,
    const DeploymentIdentityReport *truth, uint32_t hotColdGroups)
{
  const ProdigySourceBaselineApplications apps = {};
  return (hotColdGroups != 1 || mothershipNametagDatabasePlanReportsAuthentic(pulse, hot, cold, radar, truth)) &&
      mothershipNametagAllMastersDeploymentReadyForSeedSelection(pulse, site.clusterUUID, site.pulseDeploymentID,
             apps.pulse, 1, DeploymentIdentityStoreKind::graph) &&
      mothershipNametagAllMastersDeploymentReadyForSeedSelection(hot, site.clusterUUID, site.hotDeploymentID,
             apps.hot, hotColdGroups, DeploymentIdentityStoreKind::kv) &&
      mothershipNametagAllMastersDeploymentReadyForSeedSelection(cold, site.clusterUUID, site.coldDeploymentID,
             apps.cold, hotColdGroups, DeploymentIdentityStoreKind::kv) &&
      mothershipNametagAllMastersDeploymentReadyForSeedSelection(radar, site.clusterUUID, site.radarDeploymentID,
             apps.radar, 1, DeploymentIdentityStoreKind::graph) &&
      ((site.truthDeploymentID == 0 && truth == nullptr) || (site.truthDeploymentID != 0 && truth != nullptr &&
       mothershipNametagTruthWriterObserved(*truth, site)));
}
