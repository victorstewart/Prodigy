#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <iterator>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

#include <prodigy/containerstore.h>
#include <prodigy/dev/tests/container_store_test_root.h>
#include <prodigy/mothership/mothership.cluster.registry.h>
#include <prodigy/mothership/mothership.daemon.h>
#include <enums/datacenter.h>
#include <networking/message.h>

static String digest(char value)
{
  String result = {};
  for (uint32_t index = 0; index < 64; ++index) result.append(value);
  return result;
}


static DeploymentIdentityReport allMastersReceipt(uint128_t clusterUUID, uint64_t deploymentID,
    uint16_t applicationID, uint32_t groups, DeploymentIdentityStoreKind kind)
{
  DeploymentIdentityReport report = {};
  report.version = 3; report.found = report.live = report.isStateful = true;
  report.clusterUUID = clusterUUID; report.deploymentID = deploymentID; report.applicationID = applicationID;
  report.nShardGroups = groups; report.nTarget = report.nDeployed = report.nHealthy = groups * 3;
  report.statefulRuntimeCohortConverged = true;
  for (uint32_t group = 0; group < groups; ++group) for (uint32_t replica = 0; replica < 3; ++replica) {
    auto& member = report.statefulRuntimeCohort.emplace_back();
    member.storeKind = kind; member.shardGroup = group;
    member.clusterUUID = clusterUUID; member.machineUUID = 0xe000 + (clusterUUID - 0x100) * 10 + replica;
    member.replicaUUID = member.containerUUID = 0xf000 + uint64_t(clusterUUID) * 100 + group * 3 + replica;
    member.writable = member.clientServing = member.allMasters = true;
    member.siblingSessionUUID = member.containerUUID + 0x100; member.siblingSessionGeneration = 1;
    member.siblingSessionHealthy = true; member.seededFromClusterUUID = clusterUUID + 1;
    member.seededFromContainerUUID = member.containerUUID + 0x200; member.seedCatchupSHA256 = digest('b');
    member.seedCatchupGeneration = 1; member.replayWatermarkSHA256 = digest('c');
    member.catchupWatermarkSHA256 = digest('d');
    member.sourceContentWatermarkSHA256 = digest('e'); member.sourceCatchupWatermarkSHA256 = digest('f');
  }
  return report;
}

// Role prefixes are Mothership's derivation for the plan's application and
// neverShard choice; set neverShard first.
static void setNametagDatabaseRoles(DeploymentPlan& plan)
{
  prodigyDeriveStatefulServicePrefixes(plan.stateful, plan.config.applicationID);
}

static DeploymentIdentityReport planReport(const DeploymentPlan& plan, uint32_t groups)
{
  DeploymentIdentityReport report = allMastersReceipt(0x100, plan.config.deploymentID(), plan.config.applicationID,
      groups, DeploymentIdentityStoreKind::kv);
  report.version = 4;
  assert(BitseryEngine::serialize(report.normalizedDeploymentPlan, plan));
  assert(prodigyComputeSHA256Hex(report.normalizedDeploymentPlan, report.canonicalPlanSHA256));
  return report;
}

// Every Nametag deployment plan is its own source of truth.  Mothership only
// authenticates that a reported plan is that deployment's plan; shapes the
// removed Nametag gates refused (horizontal scalers on any store, partial
// group bounds, vertical scalers, sharded graphs, single-writer Hot, App6
// with `all` client subscriptions) all pass, while forged bytes do not.
static void nametagPlansTakeGenericAdmission()
{
  for (uint16_t app : {MeshRegistry::Hot::applicationID, MeshRegistry::Cold::applicationID,
                       MeshRegistry::Radar::applicationID, MeshRegistry::Pulse::applicationID,
                       MeshRegistry::Truth::applicationID}) {
    DeploymentPlan plan = {};
    plan.isStateful = true;
    plan.config.type = ApplicationType::stateful;
    plan.config.versionID = 1;
    plan.config.applicationID = app;
    plan.stateful.neverShard = app != MeshRegistry::Hot::applicationID && app != MeshRegistry::Cold::applicationID;
    setNametagDatabaseRoles(plan);
    plan.stateful.writerMode = StatefulWriterMode::localSingleWriter;
    HorizontalScaler grow = {};
    grow.name.assign("runtime.container.cpu_util_pct"_ctv);
    grow.percentile = 95; grow.lookbackSeconds = 60; grow.threshold = 75;
    grow.lifetime = ApplicationLifetime::base;
    plan.horizontalScalers.push_back(grow);
    VerticalScaler resize = {};
    resize.name.assign("runtime.container.memory_util_pct"_ctv);
    resize.percentile = 95; resize.lookbackSeconds = 60; resize.threshold = 80;
    resize.resource = ScalingDimension::memory; resize.increment = 512;
    plan.verticalScalers.push_back(resize);
    plan.config.nLogicalCores = 1;
    for (uint32_t groups : {1u, 2u, 5u}) {
      DeploymentIdentityReport report = planReport(plan, groups);
      assert(mothershipDeploymentPlanReportAuthentic(report));
      DeploymentIdentityReport forged = report;
      forged.canonicalPlanSHA256 = digest('0');
      assert(!mothershipDeploymentPlanReportAuthentic(forged));
      forged = report; forged.applicationID = MeshRegistry::Nametag::applicationID;
      assert(!mothershipDeploymentPlanReportAuthentic(forged));
      forged = report; forged.nShardGroups = 0;
      assert(!mothershipDeploymentPlanReportAuthentic(forged));
    }
  }

  DeploymentPlan app6 = {};
  app6.config.applicationID = MeshRegistry::Nametag::applicationID;
  app6.config.type = ApplicationType::stateless;
  app6.config.versionID = 1;
  app6.subscriptions.emplace_back(MeshRegistry::Hot::clients, ContainerState::healthy, ContainerState::destroying,
      SubscriptionNature::all);
  app6.subscriptions.emplace_back(MeshServices::constrainPrefixToGroup(MeshRegistry::Cold::clients, 0),
      ContainerState::scheduled, ContainerState::destroying, SubscriptionNature::any);
  assert(mothershipDeploymentPlanReportAuthentic(planReport(app6, 1)));

  // A source baseline accepts whatever plans the stores were deployed from.
  MothershipNametagAllMastersSite site = {};
  site.clusterUUID = 0x100;
  DeploymentIdentityReport reports[4];
  const uint16_t apps[4] = {MeshRegistry::Pulse::applicationID, MeshRegistry::Hot::applicationID,
      MeshRegistry::Cold::applicationID, MeshRegistry::Radar::applicationID};
  for (uint32_t index = 0; index < 4; ++index) {
    DeploymentPlan plan = {};
    plan.isStateful = true;
    plan.config.type = ApplicationType::stateful;
    plan.config.versionID = 1;
    plan.config.applicationID = apps[index];
    plan.config.nLogicalCores = 1;
    plan.stateful.writerMode = StatefulWriterMode::allMasters;
    const bool graph = index == 0 || index == 3;
    plan.stateful.neverShard = graph;
    setNametagDatabaseRoles(plan);
    VerticalScaler resize = {};
    resize.name.assign("runtime.container.memory_util_pct"_ctv);
    resize.percentile = 95; resize.lookbackSeconds = 60; resize.threshold = 80;
    resize.resource = ScalingDimension::memory; resize.increment = 512;
    plan.verticalScalers.push_back(resize);
    reports[index] = planReport(plan, 1);
    for (auto& member : reports[index].statefulRuntimeCohort)
      member.storeKind = graph ? DeploymentIdentityStoreKind::graph : DeploymentIdentityStoreKind::kv;
  }
  site.pulseDeploymentID = reports[0].deploymentID;
  site.hotDeploymentID = reports[1].deploymentID;
  site.coldDeploymentID = reports[2].deploymentID;
  site.radarDeploymentID = reports[3].deploymentID;
  assert(mothershipNametagAllMastersSiteReadyForSeedSelection(site, reports[0], reports[1], reports[2], reports[3],
      nullptr, 1));
  reports[3].canonicalPlanSHA256 = digest('0');
  assert(!mothershipNametagAllMastersSiteReadyForSeedSelection(site, reports[0], reports[1], reports[2], reports[3],
      nullptr, 1));
}

static int testStatefulReseedRegistry(const char *mothership = nullptr)
{
  auto directory = (std::filesystem::temp_directory_path() / "prodigy-stateful-reseed-XXXXXX").string();
  assert(::mkdtemp(directory.data()) != nullptr);
  // A mothership command leaves its daemon serving this state directory, so a
  // run that invokes one reaches the stores through that same daemon.
  if (mothership)
  {
    assert(::setenv("PRODIGY_MOTHERSHIP_TIDESDB_PATH", directory.c_str(), 1) == 0);
    MothershipDaemon::installClient(mothership);
  }
  const auto registryPath = directory + "/clusters";
  String path(registryPath.c_str()), failure;
  auto registry = std::make_unique<MothershipClusterRegistry>(path);
  MothershipStatefulReseedRecord reseed;
  auto& recovery = reseed.intent;
  recovery.stale.targetClusterUUID = 0x310;
  recovery.stale.targetDeploymentID = (uint64_t(3) << 48) | 1;
  recovery.stale.targetContainerUUID = 0x311;
  recovery.stale.applicationID = 3;
  recovery.stale.storeKind = DeploymentIdentityStoreKind::kv;
  recovery.stale.shardGroup = 1; recovery.stale.nShardGroups = 3;
  recovery.replacementDeploymentID = recovery.stale.targetDeploymentID;
  recovery.replacementContainerUUID = 0x312;
  recovery.replacementPlanSHA256 = digest('d');
  recovery.seedGeneration = 2;
  auto& donor = recovery.source;
  donor.operationUUID = 0x316; donor.requestUUID = 0x317;
  donor.sourceClusterUUID = recovery.stale.targetClusterUUID;
  donor.sourceDeploymentID = recovery.stale.targetDeploymentID;
  donor.sourceContainerUUID = 0x319; donor.applicationID = 3;
  donor.storeKind = DeploymentIdentityStoreKind::kv;
  donor.shardGroup = 1; donor.nShardGroups = 3;
  donor.retainUntilMilliseconds = Time::now<TimeResolution::ms>() + 30'000;
  assert(mothershipStatefulReseedRecordValid(reseed));
  auto missingCommitments = reseed;
  missingCommitments.manifestVersion = MothershipStatefulReseedRecord::donorEvidenceVersion;
  missingCommitments.donors.push_back({donor, 0, 0, 0});
  assert(!mothershipStatefulReseedRecordValid(missingCommitments));

  // The retired cross-cluster route and gateway slots must stay zero.
  auto localWithRoute = recovery; localWithRoute.seedRouteUUID = 0x31b;
  assert(!mothershipStatefulReseedIntentValid(localWithRoute));
  auto localWithGateway = recovery; localWithGateway.targetGatewayMachineUUID = 0x314;
  assert(!mothershipStatefulReseedIntentValid(localWithGateway));
  auto foreignDonor = recovery; foreignDonor.source.sourceClusterUUID = 0x318;
  assert(!mothershipStatefulReseedIntentValid(foreignDonor));
  auto localSelfSeed = recovery; localSelfSeed.source.sourceContainerUUID = localSelfSeed.stale.targetContainerUUID;
  assert(!mothershipStatefulReseedIntentValid(localSelfSeed));
  auto legacyGraph = recovery;
  legacyGraph.stale.applicationID = 2; legacyGraph.stale.storeKind = DeploymentIdentityStoreKind::graph;
  legacyGraph.stale.targetDeploymentID = (uint64_t(2) << 48) | 1; legacyGraph.replacementDeploymentID = legacyGraph.stale.targetDeploymentID;
  legacyGraph.source.applicationID = 2; legacyGraph.source.storeKind = DeploymentIdentityStoreKind::graph; legacyGraph.source.sourceDeploymentID = legacyGraph.stale.targetDeploymentID;
  assert(!mothershipStatefulReseedIntentValid(legacyGraph));
  MothershipStatefulReseedRecord localRecord; localRecord.intent = recovery;
  localRecord.cut = recovery.source; localRecord.cut.response = localRecord.cut.ready = true;
  localRecord.cut.memberRequestUUID = 0x31c; localRecord.cut.cutUUID = 0x31d; localRecord.cut.cutGeneration = 1;
  localRecord.cut.contentSHA256 = digest('a'); localRecord.cut.headsSHA256 = digest('b');
  ProdigyStatefulStoreSeedAuthority localAuthority;
  assert(mothershipStatefulReseedAuthority(localRecord, localAuthority) &&
      localAuthority.protocolVersion == ProdigyStatefulStoreSeedAuthority::localSourceCutVersion &&
      localAuthority.sourceClusterUUID == localAuthority.targetClusterUUID && !localAuthority.seedRouteUUID);
  ProdigyStatefulStoreReceipt localReceipt;
  localReceipt.protocolVersion = ProdigyStatefulStoreReceipt::localSourceCutVersion;
  localReceipt.localContainerUUID = localAuthority.targetContainerUUID;
  localReceipt.localClusterUUID = localAuthority.targetClusterUUID;
  localReceipt.deploymentID = localAuthority.targetDeploymentID;
  localReceipt.storeKind = localAuthority.storeKind; localReceipt.shardGroup = localAuthority.shardGroup;
  localReceipt.nShardGroups = localAuthority.nShardGroups; localReceipt.writable = true;
  localReceipt.siblingSessionUUID = 0x31e; localReceipt.siblingSessionGeneration = localAuthority.seedGeneration;
  localReceipt.siblingSessionHealthy = true; localReceipt.seededFromClusterUUID = localAuthority.sourceClusterUUID;
  localReceipt.seededFromContainerUUID = localAuthority.sourceContainerUUID;
  localReceipt.seedGeneration = localAuthority.seedGeneration; localReceipt.seedFixtureSHA256 = localAuthority.fixtureSHA256;
  localReceipt.appliedWatermarkSHA256 = digest('c');
  localReceipt.sourceContentWatermarkSHA256 = localReceipt.materializedContentSHA256 = localAuthority.sourceContentWatermarkSHA256;
  localReceipt.sourceCatchupWatermarkSHA256 = localReceipt.materializedHeadsSHA256 = localAuthority.sourceCatchupWatermarkSHA256;
  localReceipt.operationUUID = localAuthority.operationUUID;
  localReceipt.sourceBaselineOperationUUID = localAuthority.sourceBaselineOperationUUID;
  localReceipt.sourceRequestUUID = localAuthority.sourceRequestUUID;
  localReceipt.sourceMemberRequestUUID = localAuthority.sourceMemberRequestUUID;
  localReceipt.sourceDeploymentID = localAuthority.sourceDeploymentID;
  localReceipt.cutUUID = localAuthority.cutUUID; localReceipt.cutGeneration = localAuthority.cutGeneration;
  localReceipt.sourceCutScope = localAuthority.sourceCutScope;
  localReceipt.retainUntilMilliseconds = localAuthority.retainUntilMilliseconds;
  localReceipt.cutMaterialized = localReceipt.committedHeadsDominateCut = true;
  assert(prodigyStatefulStoreReceiptMatchesSourceCutAuthority(localReceipt, localAuthority));
  localReceipt.seedRouteUUID = 0x31f;
  assert(!prodigyStatefulStoreReceiptMatchesSourceCutAuthority(localReceipt, localAuthority));
  localReceipt.seedRouteUUID = 0;
  auto query = mothershipStatefulReseedStagingQuery(recovery);
  assert(prodigyStatefulStoreReseedValid(query) && query.checksBootstrap() && !query.staged &&
         query.targetContainerUUID == recovery.replacementContainerUUID && query.shardGroup == 1 && query.nShardGroups == 3);
  auto response = query;
  response.staged = response.response = true;
  String encodedStaging;
  ProdigyStatefulStoreReseed decodedStaging;
  assert(prodigyStatefulStoreReseedValid(response) && BitseryEngine::serialize(encodedStaging, response) &&
         encodedStaging.size() <= 128 && BitseryEngine::deserializeSafe(encodedStaging, decodedStaging) &&
         decodedStaging == response && !prodigyStatefulStoreReseedValid(decodedStaging, true));
  auto retirement = mothershipStatefulReseedRetirementQuery(recovery);
  assert(prodigyStatefulStoreReseedValid(retirement) && retirement.retiresMember() && !retirement.completed &&
      retirement.targetContainerUUID == recovery.replacementContainerUUID);
  auto retirementResponse = retirement; retirementResponse.response = retirementResponse.completed = true;
  String encodedRetirement; ProdigyStatefulStoreReseed decodedRetirement;
  assert(prodigyStatefulStoreReseedValid(retirementResponse) && BitseryEngine::serialize(encodedRetirement, retirementResponse) &&
      BitseryEngine::deserializeSafe(encodedRetirement, decodedRetirement) && decodedRetirement == retirementResponse);
  localRecord.authorityDispatched = true; localRecord.receipt = localReceipt; localRecord.retirementConfirmed = true;
  assert(mothershipStatefulReseedRecordValid(localRecord));

  auto truth = localRecord;
  auto& truthIntent = truth.intent;
  auto& truthSource = truthIntent.source;
  truthIntent.stale.applicationID = MeshRegistry::Truth::applicationID;
  truthIntent.stale.storeKind = DeploymentIdentityStoreKind::truth;
  truthIntent.stale.targetDeploymentID = (uint64_t(MeshRegistry::Truth::applicationID) << 48) | 1;
  truthIntent.replacementDeploymentID = truthSource.sourceDeploymentID = truthIntent.stale.targetDeploymentID;
  truthSource.applicationID = truthIntent.stale.applicationID;
  truthSource.storeKind = truthIntent.stale.storeKind;
  truthSource.protocolVersion = ProdigyStatefulStoreSourceCut::singleHolderVersion;
  truthSource.sourceHolderGeneration = 18;
  truthSource.staleContainerUUID = truthIntent.stale.targetContainerUUID;
  auto truthCut = truthSource;
  truthCut.response = truthCut.ready = true;
  truthCut.memberRequestUUID = localRecord.cut.memberRequestUUID;
  truthCut.cutUUID = localRecord.cut.cutUUID;
  truthCut.cutGeneration = localRecord.cut.cutGeneration;
  truthCut.contentSHA256 = localRecord.cut.contentSHA256;
  truthCut.headsSHA256 = localRecord.cut.headsSHA256;
  truthCut.manifestSHA256 = digest('f');
  truth.cut = truthCut;
  truth.manifestVersion = MothershipStatefulReseedRecord::donorEvidenceVersion;
  truth.donors.push_back({truthSource, 0, 0, 0});
  const auto pairing = uint128_t(0x31e);
  truth.donorEvidence.push_back({truthCut, pairing, 0});
  ProdigyStatefulStoreSeedAuthority truthAuthority;
  assert(mothershipStatefulReseedAuthority(truth, truthAuthority) &&
      truthAuthority.protocolVersion == ProdigyStatefulStoreSeedAuthority::singleHolderVersion &&
      truthAuthority.sourceHolderGeneration == 18 && truthAuthority.staleContainerUUID == truthSource.staleContainerUUID);
  auto& follower = truth.receipt;
  follower.protocolVersion = ProdigyStatefulStoreReceipt::singleHolderVersion;
  follower.deploymentID = follower.sourceDeploymentID = truthIntent.replacementDeploymentID;
  follower.storeKind = DeploymentIdentityStoreKind::truth;
  follower.writable = false;
  follower.sourceHolderGeneration = truthSource.sourceHolderGeneration;
  follower.staleContainerUUID = truthSource.staleContainerUUID;
  follower.seedJobUUID = truthCut.cutUUID;
  follower.seedManifestSHA256 = truthCut.manifestSHA256;
  follower.seedReceiptSHA256 = digest('e');
  follower.terminalFrontierSHA256 = digest('c');
  String truthBytes;
  MothershipStatefulReseedRecord decodedTruth;
  assert(mothershipStatefulReseedRecordValid(truth) && BitseryEngine::serialize(truthBytes, truth) &&
      BitseryEngine::deserializeSafe(truthBytes, decodedTruth) && mothershipStatefulReseedRecordValid(decodedTruth) &&
      decodedTruth.receipt == follower);
  auto wrongFollower = follower;
  wrongFollower.sourceHolderGeneration++;
  assert(!prodigyStatefulStoreReceiptMatchesSourceCutAuthority(wrongFollower, truthAuthority));
  wrongFollower = follower;
  wrongFollower.writable = true;
  assert(!prodigyStatefulStoreReceiptMatchesSourceCutAuthority(wrongFollower, truthAuthority));
  wrongFollower = follower;
  wrongFollower.seedManifestSHA256 = digest('c');
  assert(!prodigyStatefulStoreReceiptMatchesSourceCutAuthority(wrongFollower, truthAuthority));
  wrongFollower = follower;
  wrongFollower.staleContainerUUID++;
  assert(!prodigyStatefulStoreReceiptMatchesSourceCutAuthority(wrongFollower, truthAuthority));
  auto wrongCut = truthCut;
  wrongCut.sourceHolderGeneration++;
  auto request = truthSource;
  request.memberRequestUUID = truthCut.memberRequestUUID;
  assert(!prodigyStatefulStoreSourceCutResponseMatches(request, wrongCut));
  auto truthStaging = mothershipStatefulReseedStagingQuery(truthIntent);
  assert(prodigyStatefulStoreReseedValid(truthStaging) && truthStaging.sourceHolderGeneration == 18 &&
      truthStaging.staleContainerUUID == truthIntent.stale.targetContainerUUID);
  truthStaging.sourceHolderGeneration = 0;
  assert(!prodigyStatefulStoreReseedValid(truthStaging));
  auto abandon = mothershipStatefulReseedRetirementQuery(truthIntent);
  abandon.protocolVersion = abandon.memberAbandonmentVersion;
  auto abandoned = abandon;
  abandoned.response = abandoned.completed = true;
  ProdigyStatefulStoreReseed abandonDecoded;
  String abandonBytes;
  assert(prodigyStatefulStoreReseedValid(abandon) && prodigyStatefulStoreReseedValid(abandoned) &&
      BitseryEngine::serialize(abandonBytes, abandoned) && BitseryEngine::deserializeSafe(abandonBytes, abandonDecoded) &&
      abandonDecoded == abandoned);
  MothershipStatefulReseedStageIntent previous, next;
  previous.stale = truthIntent.stale;
  previous.source = truthSource;
  previous.seedGeneration = truthIntent.seedGeneration;
  next = previous;
  ++next.source.operationUUID;
  ++next.seedGeneration;
  assert(!mothershipTruthReseedSupersedes(previous, next));
  ++next.source.sourceHolderGeneration;
  assert(mothershipTruthReseedSupersedes(previous, next));
  std::printf("PASS: truth_reseed_requires_exact_holder_and_fenced_follower_receipt\n");

  auto prematureRetirement = localRecord; prematureRetirement.receipt = {.protocolVersion = 0};
  assert(!mothershipStatefulReseedRecordValid(prematureRetirement));
  query.bootstrapOperationUUID = 0;
  assert(!prodigyStatefulStoreReseedValid(query));
  auto memberStage = recovery.stale;
  memberStage.protocolVersion = memberStage.memberStageVersion;
  memberStage.bootstrapSourceClusterUUID = recovery.source.sourceClusterUUID;
  memberStage.bootstrapOperationUUID = recovery.source.operationUUID;
  memberStage.bootstrapSeedGeneration = recovery.seedGeneration;
  assert(prodigyStatefulStoreReseedValid(memberStage));
  auto memberPending = memberStage; memberPending.response = true;
  assert(prodigyStatefulStoreReseedValid(memberPending) && !memberPending.staged && !memberPending.replacementContainerUUID);
  auto memberReady = memberPending; memberReady.staged = true; memberReady.replacementContainerUUID = recovery.replacementContainerUUID;
  assert(prodigyStatefulStoreReseedValid(memberReady));
  ++memberReady.replacementContainerUUID;
  assert(prodigyStatefulStoreReseedValid(memberReady));
  auto stagedAsStale = recovery; stagedAsStale.stale = memberStage;
  assert(!mothershipStatefulReseedIntentValid(stagedAsStale));
  auto retirementAsStale = recovery; retirementAsStale.stale = retirement;
  assert(!mothershipStatefulReseedIntentValid(retirementAsStale));
  MothershipStatefulReseedStageRecord stage;
  stage.intent.stale = recovery.stale;
  stage.intent.source = recovery.source;
  stage.intent.replacementDeploymentID = recovery.stale.targetDeploymentID;
  stage.intent.seedGeneration = recovery.seedGeneration;
  DeploymentPlan plan;
  plan.config.applicationID = recovery.stale.applicationID;
  plan.config.versionID = 1;
  plan.config.type = ApplicationType::stateful;
  plan.isStateful = true;
  plan.stateful.writerMode = StatefulWriterMode::allMasters;
  assert(BitseryEngine::serialize(stage.intent.replacementPlan, plan));
  assert(prodigyComputeSHA256Hex(stage.intent.replacementPlan, stage.intent.replacementPlanSHA256));
  recovery.replacementPlanSHA256 = stage.intent.replacementPlanSHA256;
  bool resumed = false;
  assert(registry->persistStatefulReseedStage(stage, resumed, &failure) && !resumed);

  // Each target keeps its own reseed records. A key that collapses to its
  // literal prefix would let one target's stage overwrite another's.
  {
    const String recordKey = MothershipClusterRegistry::statefulReseedRecordKey(recovery.stale.targetContainerUUID);
    const String stageKey = MothershipClusterRegistry::statefulReseedStageKey(recovery.stale.targetContainerUUID);
    assert(recordKey.size() > "stateful-reseed:"_ctv.size());
    assert(stageKey.size() > "stateful-reseed-stage:"_ctv.size());
    assert(!(recordKey == MothershipClusterRegistry::statefulReseedRecordKey(0x411)));
    assert(!(stageKey == MothershipClusterRegistry::statefulReseedStageKey(0x411)));
    auto otherStage = stage;
    otherStage.intent.stale.targetContainerUUID = 0x411;
    assert(registry->persistStatefulReseedStage(otherStage, resumed, &failure) && !resumed);
    MothershipStatefulReseedStageRecord loaded;
    bool loadedFound = false;
    assert(registry->loadStatefulReseedStage(recovery.stale.targetContainerUUID, loaded, loadedFound, &failure) &&
           loadedFound && loaded.intent == stage.intent);
    assert(registry->loadStatefulReseedStage(0x411, loaded, loadedFound, &failure) &&
           loadedFound && loaded.intent == otherStage.intent);
    std::printf("PASS: stateful_reseed_records_are_keyed_per_target\n");
  }

  // The expired attempt can have reached Brain before its reply was lost.
  const uint64_t expiredAt = stage.intent.source.retainUntilMilliseconds;
  auto renewedStage = stage;
  renewedStage.intent.source.retainUntilMilliseconds += 10'000;
  assert(!registry->persistStatefulReseedStage(renewedStage, resumed, &failure, expiredAt - 1));
  auto changedOperation = renewedStage;
  ++changedOperation.intent.source.operationUUID;
  assert(!registry->persistStatefulReseedStage(changedOperation, resumed, &failure, expiredAt));
  registry.reset();
  registry = std::make_unique<MothershipClusterRegistry>(path);
  assert(registry->persistStatefulReseedStage(renewedStage, resumed, &failure, expiredAt) && resumed);
  assert(!renewedStage.replacementContainerUUID);
  auto lateStageReply = stage;
  lateStageReply.replacementContainerUUID = recovery.replacementContainerUUID;
  assert(!registry->persistStatefulReseedStage(lateStageReply, resumed, &failure, expiredAt));
  stage = std::move(renewedStage);
  auto invalidStage = stage;
  invalidStage.intent.stale = memberStage;
  assert(!registry->persistStatefulReseedStage(invalidStage, resumed, &failure));
  invalidStage = stage;
  invalidStage.replacementContainerUUID = recovery.stale.targetContainerUUID;
  assert(!registry->persistStatefulReseedStage(invalidStage, resumed, &failure));
  stage.replacementContainerUUID = recovery.replacementContainerUUID;
  assert(registry->persistStatefulReseedStage(stage, resumed, &failure) && resumed);
  invalidStage = stage;
  ++invalidStage.replacementContainerUUID;
  assert(!registry->persistStatefulReseedStage(invalidStage, resumed, &failure));
  auto wrongShard = recovery;
  ++wrongShard.source.shardGroup;
  assert(!mothershipStatefulReseedIntentValid(wrongShard));
  auto heldRenewal = stage;
  heldRenewal.replacementContainerUUID = 0;
  heldRenewal.intent.source.retainUntilMilliseconds += 10'000;
  assert(registry->persistStatefulReseedStage(heldRenewal, resumed, &failure,
                                             stage.intent.source.retainUntilMilliseconds) && resumed);
  assert(heldRenewal.replacementContainerUUID == recovery.replacementContainerUUID);
  assert(!registry->persistStatefulReseed(reseed, &failure));
  stage = heldRenewal;
  donor.retainUntilMilliseconds = stage.intent.source.retainUntilMilliseconds;
  if (mothership)
  {
    // The exact held stage is durable by this point. Exercise the real CLI
    // handoff without any donor traffic or deployment lifecycle operations.
    MothershipProdigyCluster cluster = {};
    cluster.name.assign("reseed-handoff-test"_ctv);
    cluster.clusterUUID = recovery.stale.targetClusterUUID;
    cluster.deploymentMode = MothershipClusterDeploymentMode::test;
    cluster.architecture = nametagCurrentBuildMachineArchitecture();
    cluster.test.specified = true;
    mothershipDeriveTestClusterWorkspaceRoot(cluster.clusterUUID, cluster.test.workspaceRoot);
    cluster.test.machineCount = 1;
    cluster.nBrains = 1;
    cluster.topology.version = 1;
    ClusterMachine machine = {};
    machine.uuid = 0x10000;
    machine.isBrain = true;
    machine.kind = MachineConfig::MachineKind::vm;
    machine.backing = ClusterMachineBacking::owned;
    machine.lifetime = MachineLifetime::owned;
    cluster.topology.machines.push_back(machine);
    // Member reseed is authenticated only over AEGIS. A second, TLS-profile
    // cluster proves Mothership refuses before polling for a quarantine that
    // its Neuron can never relay.
    auto tlsCluster = cluster;
    tlsCluster.name.assign("reseed-handoff-tls-test"_ctv);
    tlsCluster.clusterUUID = recovery.stale.targetClusterUUID + 0x1000;
    tlsCluster.internalTransportProfile = MothershipInternalTransportProfile::tls;
    mothershipDeriveTestClusterWorkspaceRoot(tlsCluster.clusterUUID, tlsCluster.test.workspaceRoot);
    tlsCluster.topology.machines.front().uuid = 0x10001;
    assert(registry->createCluster(tlsCluster, nullptr, &failure));
    cluster.internalTransportProfile = MothershipInternalTransportProfile::aegisX25519V1;
    assert(registry->createCluster(cluster, nullptr, &failure));
    assert(mothershipStatefulReseedControlTransportSupported(MothershipInternalTransportProfile::aegisX25519V1));
    assert(!mothershipStatefulReseedControlTransportSupported(MothershipInternalTransportProfile::tls));

    auto unbound = recovery;
    unbound.replacementContainerUUID = 0;
    unbound.replacementPlanSHA256.clear();
    String unboundBytes, expectedBoundBytes;
    assert(BitseryEngine::serialize(unboundBytes, unbound));
    assert(BitseryEngine::serialize(expectedBoundBytes, recovery));
    const auto input = directory + "/unbound.bin";
    const auto mismatchedInput = directory + "/mismatched-unbound.bin";
    auto mismatched = unbound;
    ++mismatched.seedGeneration;
    String mismatchedBytes;
    assert(BitseryEngine::serialize(mismatchedBytes, mismatched));
    assert(ContainerStore::atomicWriteRuntimeFile(String(mismatchedInput.c_str()), mismatchedBytes, &failure));
    const auto blockedParent = directory + "/regular-file";
    const auto badOutput = blockedParent + "/bound.bin";
    const auto goodOutput = directory + "/bound.bin";
    assert(ContainerStore::atomicWriteRuntimeFile(String(input.c_str()), unboundBytes, &failure));
    assert(ContainerStore::atomicWriteRuntimeFile(String(blockedParent.c_str()), unboundBytes, &failure));
    auto tlsUnbound = unbound;
    tlsUnbound.stale.targetClusterUUID = tlsUnbound.source.sourceClusterUUID = tlsCluster.clusterUUID;
    String tlsUnboundBytes;
    assert(BitseryEngine::serialize(tlsUnboundBytes, tlsUnbound));
    const auto tlsInput = directory + "/tls-unbound.bin";
    const auto tlsOutput = directory + "/tls-bound.bin";
    const auto tlsLog = directory + "/tls-stage.log";
    assert(ContainerStore::atomicWriteRuntimeFile(String(tlsInput.c_str()), tlsUnboundBytes, &failure));
    registry.reset();
    auto runStage = [&](const std::string& inputPath, const std::string& output, const char *logPath = nullptr) {
      const pid_t child = fork();
      assert(child >= 0);
      if (child == 0)
      {
        if (setenv("PRODIGY_MOTHERSHIP_TIDESDB_PATH", directory.c_str(), 1) != 0) _exit(127);
        if (logPath)
        {
          const int log = ::open(logPath, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
          if (log < 0 || ::dup2(log, STDOUT_FILENO) < 0 || ::dup2(log, STDERR_FILENO) < 0) _exit(127);
        }
        execl(mothership, mothership, "stageStatefulReseedReplacement", inputPath.c_str(), output.c_str(), nullptr);
        _exit(127);
      }
      int status = 0;
      assert(waitpid(child, &status, 0) == child && WIFEXITED(status));
      return WEXITSTATUS(status);
    };
    assert(runStage(tlsInput, tlsOutput, tlsLog.c_str()) == EXIT_FAILURE);
    assert(!std::filesystem::exists(tlsOutput));
    {
      String tlsStageLog;
      Filesystem::openReadAtClose(-1, String(tlsLog.c_str()), tlsStageLog);
      const std::string_view logText(reinterpret_cast<const char *>(tlsStageLog.data()), tlsStageLog.size());
      assert(logText.find(mothershipStatefulReseedControlTransportFailure) != std::string_view::npos);
      std::printf("PASS: stateful_reseed_refuses_a_cluster_without_aegis_control_transport\n");
    }
    assert(runStage(mismatchedInput, goodOutput) == EXIT_FAILURE);
    assert(!std::filesystem::exists(goodOutput));
    assert(runStage(input, badOutput) == EXIT_FAILURE);
    assert(!std::filesystem::exists(badOutput));
    assert(runStage(input, goodOutput) == EXIT_SUCCESS);
    String actualBoundBytes;
    Filesystem::openReadAtClose(-1, String(goodOutput.c_str()), actualBoundBytes);
    assert(actualBoundBytes == expectedBoundBytes);
    registry = std::make_unique<MothershipClusterRegistry>(path);
  }
  assert(registry->persistStatefulReseed(reseed, &failure));
  auto postAdmissionRenewal = heldRenewal;
  postAdmissionRenewal.intent.source.retainUntilMilliseconds += 10'000;
  assert(!registry->persistStatefulReseedStage(postAdmissionRenewal, resumed, &failure,
                                              donor.retainUntilMilliseconds));
  auto changed = reseed;
  ++changed.intent.replacementContainerUUID;
  assert(!registry->persistStatefulReseed(changed, &failure));
  reseed.cut = donor;
  reseed.cut.response = reseed.cut.ready = true;
  reseed.cut.memberRequestUUID = 0x320;
  reseed.cut.cutUUID = 0x321; reseed.cut.cutGeneration = 1;
  reseed.cut.contentSHA256 = digest('e'); reseed.cut.headsSHA256 = digest('f');
  assert(registry->persistStatefulReseed(reseed, &failure));
  auto conflictingCut = reseed;
  ++conflictingCut.cut.cutGeneration;
  assert(!registry->persistStatefulReseed(conflictingCut, &failure));
  reseed.authorityDispatched = true;
  assert(registry->persistStatefulReseed(reseed, &failure));
  ProdigyStatefulStoreSeedAuthority reseedAuthority;
  assert(mothershipStatefulReseedAuthority(reseed, reseedAuthority));
  auto persistedReceipt = localReceipt;
  persistedReceipt.localContainerUUID = reseedAuthority.targetContainerUUID;
  persistedReceipt.localClusterUUID = reseedAuthority.targetClusterUUID;
  persistedReceipt.deploymentID = reseedAuthority.targetDeploymentID;
  persistedReceipt.seededFromClusterUUID = reseedAuthority.sourceClusterUUID;
  persistedReceipt.seededFromContainerUUID = reseedAuthority.sourceContainerUUID;
  persistedReceipt.seedGeneration = persistedReceipt.siblingSessionGeneration = reseedAuthority.seedGeneration;
  persistedReceipt.seedFixtureSHA256 = reseedAuthority.fixtureSHA256;
  persistedReceipt.sourceContentWatermarkSHA256 = persistedReceipt.materializedContentSHA256 = reseedAuthority.sourceContentWatermarkSHA256;
  persistedReceipt.sourceCatchupWatermarkSHA256 = persistedReceipt.materializedHeadsSHA256 = reseedAuthority.sourceCatchupWatermarkSHA256;
  persistedReceipt.operationUUID = reseedAuthority.operationUUID;
  persistedReceipt.sourceBaselineOperationUUID = reseedAuthority.sourceBaselineOperationUUID;
  persistedReceipt.sourceRequestUUID = reseedAuthority.sourceRequestUUID;
  persistedReceipt.sourceMemberRequestUUID = reseedAuthority.sourceMemberRequestUUID;
  persistedReceipt.sourceDeploymentID = reseedAuthority.sourceDeploymentID;
  persistedReceipt.cutUUID = reseedAuthority.cutUUID; persistedReceipt.cutGeneration = reseedAuthority.cutGeneration;
  persistedReceipt.sourceCutScope = reseedAuthority.sourceCutScope;
  persistedReceipt.retainUntilMilliseconds = reseedAuthority.retainUntilMilliseconds;
  assert(prodigyStatefulStoreReceiptMatchesSourceCutAuthority(persistedReceipt, reseedAuthority));
  reseed.receipt = persistedReceipt;
  assert(registry->persistStatefulReseed(reseed, &failure));
  reseed.retirementConfirmed = true;
  assert(registry->persistStatefulReseed(reseed, &failure));
  MothershipStatefulReseedRecord confirmed;
  bool confirmedFound = false;
  assert(registry->loadStatefulReseed(reseed.intent.stale.targetContainerUUID, confirmed, confirmedFound, &failure) &&
      confirmedFound && confirmed.retirementConfirmed && confirmed.receipt == persistedReceipt);

  registry.reset();
  {
    MothershipClusterRegistry reopened(path);
    MothershipStatefulReseedStageRecord recoveredStage;
    bool stageFound = false;
    assert(reopened.loadStatefulReseedStage(recovery.stale.targetContainerUUID, recoveredStage, stageFound, &failure) &&
           stageFound && recoveredStage.intent == stage.intent && recoveredStage.replacementContainerUUID == stage.replacementContainerUUID);
    MothershipStatefulReseedRecord recoveredReseed;
    bool reseedFound = false;
    assert(reopened.loadStatefulReseed(reseed.intent.stale.targetContainerUUID, recoveredReseed, reseedFound, &failure) && reseedFound);
    assert(recoveredReseed.authorityDispatched && mothershipStatefulReseedAuthority(recoveredReseed, reseedAuthority) &&
           reseedAuthority.targetContainerUUID == recovery.replacementContainerUUID &&
           reseedAuthority.sourceCatchupWatermarkSHA256 == reseed.cut.headsSHA256 &&
           recoveredReseed.retirementConfirmed);
  }
  std::filesystem::remove_all(directory);
  std::puts("PASS: held member binding, source cut and reseed dispatch survive registry reopen");
  return 0;
}


// Source population is the single-site Nametag control operation that remains
// after the three-site orchestration was retired.
static void testSourceBaseline()
{
  const auto root = std::filesystem::temp_directory_path() / "prodigy-nametag-source-baseline-unit";
  std::filesystem::remove_all(root);
  String path(root.c_str());
  auto registry = std::make_unique<MothershipClusterRegistry>(path);
  String failure = {}; bool resumed = false;
  const auto writeHistoricalFixture = [&](const String& column, const String& prefix, uint128_t operation, auto value) {
    String key, id, bytes, failure;
    id.assignItoh(operation);
    key.append(prefix);
    key.append(id);
    assert(!id.empty() && key.size() == prefix.size() + id.size());
    assert(BitseryEngine::serialize(bytes, value));
    registry.reset();
    {
      TidesDB raw(path, TidesDB::Durability::full);
      assert(raw.write(column, key, bytes, &failure));
    }
    registry = std::make_unique<MothershipClusterRegistry>(path);
  };

  // Source population is deliberately outside the row matrix.  It admits an
  // empty-but-ready EWR cohort, then persists only the authenticated App11
  // readback under its immutable operation tuple.
  auto emptySource = allMastersReceipt(0x100, (uint64_t(MeshRegistry::Hot::applicationID) << 48) | 1,
      MeshRegistry::Hot::applicationID, 3, DeploymentIdentityStoreKind::kv);
  emptySource.version = 4;
  for (auto& member : emptySource.statefulRuntimeCohort) {
    member.sourceContentWatermarkSHA256.clear(); member.sourceCatchupWatermarkSHA256.clear();
  }
  assert(mothershipNametagAllMastersDeploymentReadyForSeedSelection(emptySource, 0x100,
      emptySource.deploymentID, MeshRegistry::Hot::applicationID, 3, DeploymentIdentityStoreKind::kv));
  auto notReady = emptySource; notReady.statefulRuntimeCohort.pop_back();
  assert(!mothershipNametagAllMastersDeploymentReadyForSeedSelection(notReady, 0x100,
      emptySource.deploymentID, MeshRegistry::Hot::applicationID, 3, DeploymentIdentityStoreKind::kv));
  ProdigyNametagSourceBaselineCommand baseline = {};
  baseline.operationUUID = 0xba51; baseline.ewrClusterUUID = 0x100;
  baseline.probeDeploymentID = (uint64_t(11) << 48) | 1;
  baseline.hotDeploymentID = (uint64_t(MeshRegistry::Hot::applicationID) << 48) | 2;
  baseline.coldDeploymentID = (uint64_t(MeshRegistry::Cold::applicationID) << 48) | 3;
  baseline.radarDeploymentID = (uint64_t(MeshRegistry::Radar::applicationID) << 48) | 4;
  baseline.pulseDeploymentID = (uint64_t(MeshRegistry::Pulse::applicationID) << 48) | 5;
  baseline.truthDeploymentID = (uint64_t(MeshRegistry::Truth::applicationID) << 48) | 6;
  // Source-baseline fields are SHA-256 hex digests, not arbitrary fixtures.
  baseline.fixtureManifestSHA256 = digest('a'); baseline.deadlineAtMilliseconds = 100;
  assert(prodigyNametagSourceBaselineCommandValid(baseline));
  auto wrongAppBaseline = baseline;
  wrongAppBaseline.probeDeploymentID = (uint64_t(MeshRegistry::Nametag::applicationID) << 48) | 1;
  assert(!prodigyNametagSourceBaselineCommandValid(wrongAppBaseline));
  auto malformedBaseline = baseline; malformedBaseline.fixtureManifestSHA256.clear();
  assert(!prodigyNametagSourceBaselineCommandValid(malformedBaseline));
  MothershipNametagSourceBaselineExchange baselineRequest = {}; baselineRequest.command = baseline;
  assert(mothershipNametagSourceBaselineExchangeRequestValid(baselineRequest));
  // Exercise the same framing and decoding used by the Mothership and Brain.
  String baselineRequestBytes = {};
  assert(BitseryEngine::serialize(baselineRequestBytes, baselineRequest));
  String baselineWire = {};
  Message::construct(baselineWire, MothershipTopic::nametagSourceBaseline, baselineRequestBytes);
  Message *baselineMessage = reinterpret_cast<Message *>(baselineWire.data());
  assert(baselineMessage->topic == uint16_t(MothershipTopic::nametagSourceBaseline));
  uint8_t *baselineArgs = baselineMessage->args;
  String baselinePayload = {};
  Message::extractToStringView(baselineArgs, baselinePayload);
  assert(baselineArgs == baselineMessage->terminal());
  MothershipNametagSourceBaselineExchange decodedBaselineRequest = {};
  assert(BitseryEngine::deserializeSafe(baselinePayload, decodedBaselineRequest));
  assert(mothershipNametagSourceBaselineExchangeRequestValid(decodedBaselineRequest));
  ProdigyNametagSourceBaselineEnvelope decodedExecute = {};
  decodedExecute.direction = ProdigyNametagSourceBaselineDirection::execute;
  decodedExecute.command = decodedBaselineRequest.command;
  assert(prodigyNametagSourceBaselineEnvelopeValid(decodedExecute));
  ProdigyNametagSourceBaselineReceipt baselineReceipt = {};
  baselineReceipt.operationUUID = baseline.operationUUID; baselineReceipt.ewrClusterUUID = baseline.ewrClusterUUID;
  baselineReceipt.localContainerUUID = 0xc001; baselineReceipt.probeDeploymentID = baseline.probeDeploymentID;
  baselineReceipt.fixtureManifestSHA256 = baseline.fixtureManifestSHA256; baselineReceipt.canonicalReadbackDigest = digest('b');
  baselineReceipt.deadlineAtMilliseconds = baseline.deadlineAtMilliseconds; baselineReceipt.observedAtMilliseconds = 99;
  for (uint16_t applicationID : {uint16_t(MeshRegistry::Hot::applicationID), uint16_t(MeshRegistry::Cold::applicationID)})
    for (uint32_t group = 0; group < 3; ++group) baselineReceipt.storeDigests.push_back({applicationID, group, digest('c')});
  for (uint16_t applicationID : {uint16_t(MeshRegistry::Pulse::applicationID), uint16_t(MeshRegistry::Radar::applicationID), uint16_t(MeshRegistry::Truth::applicationID)})
    baselineReceipt.storeDigests.push_back({applicationID, 0, digest('c')});
  assert(prodigyNametagSourceBaselineReceiptValid(baselineReceipt));
  auto duplicateGroup = baselineReceipt; duplicateGroup.storeDigests[1].shardGroup = 0;
  assert(!prodigyNametagSourceBaselineReceiptValid(duplicateGroup));
  auto staleReceipt = baselineReceipt; staleReceipt.observedAtMilliseconds = 101;
  assert(!prodigyNametagSourceBaselineReceiptValid(staleReceipt));
  MothershipNametagSourceBaselineExchange baselineResponse = {};
  baselineRequest.command.action = ProdigyNametagSourceBaselineAction::query;
  baselineResponse.command = baselineRequest.command; baselineResponse.success = baselineResponse.completed = true; baselineResponse.receipt = baselineReceipt;
  assert(mothershipNametagSourceBaselineExchangeResponseValid(baselineRequest, baselineResponse));
  baselineResponse.receipt.fixtureManifestSHA256 = digest('d');
  assert(!mothershipNametagSourceBaselineExchangeResponseValid(baselineRequest, baselineResponse));
  baselineResponse.receipt = baselineReceipt;
  ++baselineResponse.command.coldDeploymentID;
  assert(!mothershipNametagSourceBaselineExchangeResponseValid(baselineRequest, baselineResponse));
  ProdigyNametagSourceBaselineEnvelope baselineEnvelope = {};
  baselineEnvelope.direction = ProdigyNametagSourceBaselineDirection::receipt;
  baselineEnvelope.command = baseline; baselineEnvelope.receipt = baselineReceipt;
  assert(prodigyNametagSourceBaselineEnvelopeValid(baselineEnvelope));
  auto singleBaseline = baselineEnvelope;
  singleBaseline.command.protocolVersion = baseline.singleShardVersion;
  assert(!prodigyNametagSourceBaselineEnvelopeValid(singleBaseline));
  singleBaseline.receipt.protocolVersion = baseline.singleShardVersion;
  assert(!prodigyNametagSourceBaselineEnvelopeValid(singleBaseline));
  singleBaseline.receipt.storeDigests.clear();
  for (const auto& row : baselineReceipt.storeDigests)
    if (!row.shardGroup) singleBaseline.receipt.storeDigests.push_back(row);
  assert(singleBaseline.receipt.storeDigests.size() == 5 && prodigyNametagSourceBaselineEnvelopeValid(singleBaseline));
  MothershipNametagSourceBaselineRecord singleBaselineRecord;
  singleBaselineRecord.command = singleBaseline.command;
  singleBaselineRecord.receipt = singleBaseline.receipt;
  String singleBaselineBytes;
  MothershipNametagSourceBaselineRecord decodedSingleBaseline;
  assert(mothershipNametagSourceBaselineRecordValid(singleBaselineRecord) &&
      BitseryEngine::serialize(singleBaselineBytes, singleBaselineRecord) &&
      BitseryEngine::deserializeSafe(singleBaselineBytes, decodedSingleBaseline) &&
      mothershipNametagSourceBaselineRecordValid(decodedSingleBaseline));
  ++decodedSingleBaseline.receipt.storeDigests.front().shardGroup;
  assert(!mothershipNametagSourceBaselineRecordValid(decodedSingleBaseline));
  // Query is a direction change, not permission to alter the durable tuple.
  auto baselineQuery = baseline; baselineQuery.action = ProdigyNametagSourceBaselineAction::query;
  assert(prodigyNametagSourceBaselineCommandSameOperation(baseline, baselineQuery));
  auto changedStoreQuery = baselineQuery; ++changedStoreQuery.hotDeploymentID;
  assert(!prodigyNametagSourceBaselineCommandSameOperation(baseline, changedStoreQuery));
  baselineEnvelope.command = baseline;
  baselineEnvelope.direction = ProdigyNametagSourceBaselineDirection::execute;
  baselineEnvelope.receipt = {};
  assert(prodigyNametagSourceBaselineEnvelopeValid(baselineEnvelope));
  baselineEnvelope.receipt = baselineReceipt;
  assert(!prodigyNametagSourceBaselineEnvelopeValid(baselineEnvelope));
  baselineEnvelope.receipt = {};
  baselineEnvelope.command.action = ProdigyNametagSourceBaselineAction::query;
  assert(!prodigyNametagSourceBaselineEnvelopeValid(baselineEnvelope));
  MothershipNametagSourceBaselineIntent baselineIntent = {}; baselineIntent.ewrClusterName.assign("task-ewr"_ctv); baselineIntent.deadlineSeconds = 60;
  baselineIntent.command = baseline; MothershipNametagSourceBaselineIntent recordedBaselineIntent = {};
  assert(!registry->persistNametagSourceBaselineIntent(baselineIntent, recordedBaselineIntent, resumed, &failure));
  writeHistoricalFixture("nametag_source_baseline_intents"_ctv, String{}, baseline.operationUUID, baselineIntent);
  assert(registry->persistNametagSourceBaselineIntent(baselineIntent, recordedBaselineIntent, resumed, &failure) && resumed);
  auto replayConflict = baselineIntent; replayConflict.command.deadlineAtMilliseconds++;
  assert(!registry->persistNametagSourceBaselineIntent(replayConflict, recordedBaselineIntent, resumed, &failure));
  MothershipNametagSourceBaselineRecord baselineRecord = {};
  baselineRecord.command = baseline; baselineRecord.receipt = baselineReceipt;
  MothershipNametagSourceBaselineRecord recordedBaseline = {};
  assert(registry->recordNametagSourceBaseline(baselineRecord, recordedBaseline, resumed, &failure) && !resumed);
  assert(registry->recordNametagSourceBaseline(baselineRecord, recordedBaseline, resumed, &failure) && resumed);
  baselineRecord.receipt.canonicalReadbackDigest = digest('e');
  assert(!registry->recordNametagSourceBaseline(baselineRecord, recordedBaseline, resumed, &failure));
  registry.reset();
  {
    MothershipClusterRegistry reopened(path);
    MothershipNametagSourceBaselineRecord reopenedBaseline = {}; bool baselineFound = false;
    assert(reopened.loadNametagSourceBaseline(baseline.operationUUID, reopenedBaseline, baselineFound, &failure) && baselineFound);
    assert(reopenedBaseline.receipt.canonicalReadbackDigest == baselineReceipt.canonicalReadbackDigest);
  }
  std::filesystem::remove_all(root);
}

int main(int argc, char **argv)
{
  if (ContainerStoreTestRoot::install() == false) return EXIT_FAILURE;
  if ((argc == 2 || argc == 3) && std::string_view(argv[1]) == "--stateful-reseed-only")
    return testStatefulReseedRegistry(argc == 3 ? argv[2] : nullptr);
  nametagPlansTakeGenericAdmission();
  testSourceBaseline();
  std::puts("PASS: nametag source baseline");
  return 0;
}
