// The checked-in Nametag database deployment plans are the only source of
// truth for their stores' shape.  Each one must pass through Mothership's
// deploy-plan parser and Brain's plan admission exactly as written.  The plans
// name their application and carry no version or scaler bounds: Mothership
// derives the application ID, assigns the version, and derives the stateful
// role prefixes and the API credential application, which this unit also
// covers for every plan.
#include <services/debug.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>

#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#ifndef PRODIGY_NAMETAG_DATABASE_PLAN_FIXTURES
#define PRODIGY_NAMETAG_DATABASE_PLAN_FIXTURES ""
#endif

#define PRODIGY_MOTHERSHIP_TEST_ACCESS 1
#define main nametag_mothership_main_disabled
#include <prodigy/mothership/mothership.cpp>
#include <prodigy/dev/tests/container_store_test_root.h>
#undef main
#include <prodigy/deployment.plan.admission.h>
#include <prodigy/retained.container.recovery.h>

class TestSuite {
public:

  int failed = 0;

  void expect(bool condition, const char *name)
  {
    if (condition)
    {
      basics_log("PASS: %s\n", name);
    }
    else
    {
      basics_log("FAIL: %s\n", name);
      failed += 1;
    }
  }
};

// Stands in for Brain's reserveApplicationID (the reservation table starts
// with MeshRegistry's pre-seeded names) and reserveDeploymentVersionID, which
// answers with whatever version the test sets and records each request.
struct FakeBrainIdentity {
  bytell_hash_map<String, uint16_t> reserved = MeshRegistry::applicationIDMappings;
  uint64_t nextVersionID = 1;
  bool versionCreated = true;
  String versionFailure;
  uint32_t versionRequests = 0;
  DeploymentVersionReserveRequest lastVersionRequest;
  uint16_t nextApplicationID = 11;
  uint32_t reserveRequests = 0;
  bool lastCreateIfMissing = false;
  uint16_t lastRequestedApplicationID = 0;

  void install(Mothership& mothership)
  {
    mothership.unitTestReserveApplicationID = [this](ApplicationIDReserveRequest& request, ApplicationIDReserveResponse& response) {
      reserveRequests += 1;
      lastCreateIfMissing = request.createIfMissing;
      lastRequestedApplicationID = request.requestedApplicationID;
      response = {};
      response.applicationName.assign(request.applicationName);
      if (auto it = reserved.find(request.applicationName); it != reserved.end())
      {
        response.success = true;
        response.applicationID = it->second;
        return true;
      }
      if (request.createIfMissing == false)
      {
        response.failure.assign("applicationName not reserved"_ctv);
        return true;
      }
      uint16_t id = request.requestedApplicationID ? request.requestedApplicationID : nextApplicationID++;
      reserved.insert_or_assign(String(request.applicationName), id);
      response.success = true;
      response.created = true;
      response.applicationID = id;
      return true;
    };
    mothership.unitTestReserveDeploymentVersionID = [this](DeploymentVersionReserveRequest& request,
                                                           DeploymentVersionReserveResponse& response) {
      versionRequests += 1;
      lastVersionRequest = request;
      response = {};
      response.applicationID = request.applicationID;
      if (versionFailure.size() > 0)
      {
        response.failure.assign(versionFailure);
        return true;
      }
      response.success = true;
      response.versionID = nextVersionID;
      response.created = versionCreated;
      return true;
    };
  }
};

static std::string nametagFixtureWithArchitecture(const char *file)
{
  std::ifstream source(std::string(PRODIGY_NAMETAG_DATABASE_PLAN_FIXTURES) + "/" + file);
  std::stringstream text;
  text << source.rdbuf();
  std::string json = text.str();
  const std::string configOpen = "\"config\": {";
  const size_t config = json.find(configOpen);
  if (config == std::string::npos) return {};
  json.insert(config + configOpen.size(), "\n    \"architecture\": \"x86_64\",");
  return json;
}

static void replaceOnce(std::string& json, const std::string& from, const std::string& to)
{
  const size_t at = json.find(from);
  if (at != std::string::npos) json.replace(at, from.size(), to);
}

struct NametagDatabasePlanFixture {
  const char *file;
  uint16_t applicationID;
  StatefulWriterMode writerMode;
  bool neverShard;
  uint32_t horizontalScalers;
  uint32_t verticalScalers;
};

int main(void)
{
  if (ContainerStoreTestRoot::install() == false) return EXIT_FAILURE;
  TestSuite suite;

  // "local" plan preparation resolves a live control socket but never dials
  // it; a bound listener satisfies that without any Prodigy.
  char directory[] = "/tmp/prodigy-nametag-plan-XXXXXX";
  if (::mkdtemp(directory) == nullptr) return EXIT_FAILURE;
  std::string socketPath = std::string(directory) + "/control.sock";
  sockaddr_un address = {};
  address.sun_family = AF_UNIX;
  std::strncpy(address.sun_path, socketPath.c_str(), sizeof(address.sun_path) - 1);
  const int listener = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  const bool listening = listener >= 0 &&
      ::bind(listener, reinterpret_cast<sockaddr *>(&address), sizeof(address)) == 0 &&
      ::listen(listener, 1) == 0;
  suite.expect(listening, "nametag_plan_admission_local_control_socket_listens");
  ::setenv("PRODIGY_MOTHERSHIP_SOCKET", socketPath.c_str(), 1);

  const NametagDatabasePlanFixture fixtures[] = {
      {"hot.deployment.plan.v1.json", MeshRegistry::Hot::applicationID, StatefulWriterMode::allMasters, false, 1, 0},
      {"cold.deployment.plan.v1.json", MeshRegistry::Cold::applicationID, StatefulWriterMode::allMasters, false, 1, 0},
      {"radar.deployment.plan.v1.json", MeshRegistry::Radar::applicationID, StatefulWriterMode::allMasters, true, 0, 2},
      {"pulse.deployment.plan.v1.json", MeshRegistry::Pulse::applicationID, StatefulWriterMode::allMasters, true, 0, 1},
      {"truth.deployment.plan.v1.json", MeshRegistry::Truth::applicationID, StatefulWriterMode::localSingleWriter, true, 0, 1},
  };

  Mothership mothership = {};
  FakeBrainIdentity brainIdentity;
  brainIdentity.install(mothership);
  const std::string memoryScalerField =
      R"("verticalScalers": [{"name": "ScalingDimension::memory", "resource": "ScalingDimension::memory", )"
      R"("percentile": 90.0, "lookbackSeconds": 300, "minEvaluationIntervalSeconds": 120, )"
      R"("threshold": 80.0, "direction": "upscale", "increment": 256}],)";
  for (const NametagDatabasePlanFixture& fixture : fixtures)
  {
    // The checked-in plan is fixture-verbatim.  Mothership requires every
    // deployment to name its target machine architecture, which Nametag's
    // render_deployment_plan.py supplies at deploy time; that is the only
    // field added here.
    std::ifstream source(std::string(PRODIGY_NAMETAG_DATABASE_PLAN_FIXTURES) + "/" + fixture.file);
    std::stringstream text;
    text << source.rdbuf();
    std::string json = text.str();
    const std::string configOpen = "\"config\": {";
    const size_t config = json.find(configOpen);
    suite.expect(source.is_open() && config != std::string::npos && json.find("\"architecture\"") == std::string::npos,
                 "nametag_database_plan_fixture_is_checked_in_without_a_deploy_target_architecture");
    if (config == std::string::npos) continue;
    json.insert(config + configOpen.size(), "\n    \"architecture\": \"x86_64\",");
    DeploymentPlan plan = {};
    String failure = {};
    const bool parsed = listening && mothership.unitTestPrepareDeploymentPlan("local", json.c_str(), plan, failure);
    if (!parsed) basics_log("%s: mothership parse failure: %s\n", fixture.file, failure.c_str());
    suite.expect(parsed, "nametag_database_plan_parses_through_the_mothership_deploy_parser");
    if (!parsed) continue;

    // The plan reaches Brain as written, plus what Mothership derives: the
    // MeshRegistry application ID, version 1 of a never-deployed application,
    // the canonical role prefixes and the credential policy's application.
    suite.expect(plan.config.versionID == 1 && plan.apiCredentialPolicy.applicationID == fixture.applicationID &&
                     prodigyStatefulServicePrefixesDerived(plan.stateful, fixture.applicationID),
                 "nametag_database_plan_takes_derived_identity_version_and_prefixes");
    suite.expect(plan.config.applicationID == fixture.applicationID && plan.isStateful &&
                     plan.config.type == ApplicationType::stateful && plan.moveConstructively &&
                     plan.stateful.allowUpdateInPlace && plan.stateful.writerMode == fixture.writerMode &&
                     plan.stateful.neverShard == fixture.neverShard &&
                     plan.horizontalScalers.size() == fixture.horizontalScalers &&
                     plan.verticalScalers.size() == fixture.verticalScalers,
                 "nametag_database_plan_keeps_its_declared_shape_scalers_and_update_policy");
    if (fixture.horizontalScalers)
    {
      const HorizontalScaler& scaler = plan.horizontalScalers[0];
      suite.expect(scaler.lifetime == ApplicationLifetime::base && scaler.direction == Scaler::Direction::upscale,
                   "nametag_hot_cold_plan_keeps_its_unbounded_base_horizontal_scaler");
    }

    // Brain admits it through the plan admission spinApplication runs
    // (Brain::validateDeploymentPlanAdmission), then across the Bitsery wire
    // Mothership sends.
    String admission = {};
    suite.expect(prodigyValidateDeploymentPlanAdmission(plan, admission) && admission.empty(),
                 "nametag_database_plan_passes_brain_admission_as_written");
    String wire = {};
    DeploymentPlan received = {};
    const bool roundTrip = BitseryEngine::serialize(wire, plan) && BitseryEngine::deserializeSafe(wire, received);
    admission.clear();
    suite.expect(roundTrip && prodigyValidateDeploymentPlanAdmission(received, admission) &&
                     received.horizontalScalers.size() == fixture.horizontalScalers &&
                     received.verticalScalers.size() == fixture.verticalScalers,
                 "nametag_database_plan_passes_brain_admission_after_the_spin_wire");
    if (!admission.empty()) basics_log("%s: brain admission failure: %s\n", fixture.file, admission.c_str());
  }

  // Canonical role numbering for every stateful store: clients 1, siblings 2,
  // cousins 3, seeding 4, sharding 5 (absent under neverShard).  Truth's
  // seeding is slot 4 and its cousins slot 3.
  {
    const auto prefix = [](uint16_t app, uint8_t slot) -> uint64_t {
      return (uint64_t(app) << 48) | (uint64_t(slot) << 40) | 0x3ffu;
    };
    struct Expected { const char *file; uint16_t app; bool neverShard; };
    const Expected expected[] = {
        {"truth.deployment.plan.v1.json", 10, true}, {"pulse.deployment.plan.v1.json", 2, true},
        {"radar.deployment.plan.v1.json", 5, true}, {"hot.deployment.plan.v1.json", 3, false},
        {"cold.deployment.plan.v1.json", 4, false}};
    for (const Expected& e : expected)
    {
      DeploymentPlan plan = {};
      String failure = {};
      const bool parsed = mothership.unitTestPrepareDeploymentPlan("local", nametagFixtureWithArchitecture(e.file).c_str(), plan, failure);
      suite.expect(parsed && plan.stateful.clientPrefix == prefix(e.app, 1) && plan.stateful.siblingPrefix == prefix(e.app, 2) &&
                       plan.stateful.cousinPrefix == prefix(e.app, 3) && plan.stateful.seedingPrefix == prefix(e.app, 4) &&
                       plan.stateful.shardingPrefix == (e.neverShard ? 0 : prefix(e.app, 5)),
                   "derived_stateful_prefixes_follow_the_canonical_role_numbering");
    }
    suite.expect(MeshRegistry::Truth::cousins == prefix(10, 3) && MeshRegistry::Truth::seeding == prefix(10, 4) &&
                     MeshRegistry::Pulse::seeding == prefix(2, 4) && MeshRegistry::Radar::seeding == prefix(5, 4) &&
                     MeshRegistry::Hot::cousins == prefix(3, 3) && MeshRegistry::Cold::sharding == prefix(4, 5),
                 "mesh_registry_uses_the_canonical_role_numbering");

    // Brain admits only the derivation: an authored (old Truth) numbering, a
    // sharding prefix under neverShard, or any prefix on a stateless plan.
    DeploymentPlan truth = {};
    String failure = {};
    if (mothership.unitTestPrepareDeploymentPlan("local", nametagFixtureWithArchitecture("truth.deployment.plan.v1.json").c_str(), truth, failure))
    {
      DeploymentPlan swapped = truth;
      std::swap(swapped.stateful.cousinPrefix, swapped.stateful.seedingPrefix);
      String admission = {};
      suite.expect(!prodigyValidateDeploymentPlanAdmission(swapped, admission) && !admission.empty(),
                   "brain_admission_rejects_authored_stateful_role_prefixes");
      DeploymentPlan sharded = truth;
      sharded.stateful.shardingPrefix = prefix(10, 5);
      admission.clear();
      suite.expect(!prodigyValidateDeploymentPlanAdmission(sharded, admission) && !admission.empty(),
                   "brain_admission_rejects_a_sharding_prefix_under_never_shard");
      DeploymentPlan live = truth;
      live.stateful.cousinPrefix = prefix(10, 4);
      live.stateful.seedingPrefix = prefix(10, 3);
      suite.expect(!prodigyStatefulServicePrefixesCompatible(live.stateful, truth.stateful) &&
                       prodigyStatefulServicePrefixesCompatible(truth.stateful, truth.stateful),
                   "a_live_old_truth_numbering_cannot_be_succeeded_by_the_derived_prefixes");
    }
    else
    {
      suite.expect(false, "truth_fixture_parses_for_prefix_admission");
    }
  }

  // The single holder is derived from stateful.writerMode: there is no plan
  // key for it.  Truth's localSingleWriter has one holder per shard group of
  // its `clients` role; allMasters has none.  A stored plan keeps writerMode
  // through the plan codec, so a persisted localSingleWriter deployment comes
  // back up under the single holder.
  {
    const std::string truth = nametagFixtureWithArchitecture("truth.deployment.plan.v1.json");
    auto prepare = [&](const std::string& json, DeploymentPlan& plan) {
      String failure = {};
      return mothership.unitTestPrepareDeploymentPlan("local", json.c_str(), plan, failure);
    };
    DeploymentPlan single = {};
    String admission = {};
    const bool parsed = prepare(truth, single);
    suite.expect(parsed && single.stateful.writerMode == StatefulWriterMode::localSingleWriter &&
                     prodigyPlanHasSingleHolder(single) &&
                     prodigyValidateDeploymentPlanAdmission(single, admission) && admission.empty(),
                 "truth_local_single_writer_plan_has_a_single_holder_and_is_admitted");
    std::string keyed = truth;
    replaceOnce(keyed, "\"name\": \"Truth\",", "\"name\": \"Truth\",\n  \"singleHolderAdvertisements\": [\"clients\"],");
    DeploymentPlan refusedKey = {};
    suite.expect(!prepare(keyed, refusedKey), "the_retired_single_holder_advertisements_key_is_refused_as_unknown");
    std::string masters = truth;
    replaceOnce(masters, "\"writerMode\": \"localSingleWriter\"", "\"writerMode\": \"allMasters\"");
    DeploymentPlan allMasters = {};
    suite.expect(prepare(masters, allMasters) && !prodigyPlanHasSingleHolder(allMasters) &&
                     !prodigyPlanAdvertisementIsSingleHolder(allMasters, MeshServices::constrainPrefixToGroup(allMasters.stateful.clientPrefix, 0)),
                 "an_all_masters_plan_has_no_single_holder");
    if (parsed)
    {
      suite.expect(prodigyPlanAdvertisementIsSingleHolder(single, MeshServices::constrainPrefixToGroup(single.stateful.clientPrefix, 0)) &&
                       prodigyPlanAdvertisementIsSingleHolder(single, MeshServices::constrainPrefixToGroup(single.stateful.clientPrefix, 3)) &&
                       !prodigyPlanAdvertisementIsSingleHolder(single, MeshServices::constrainPrefixToGroup(single.stateful.siblingPrefix, 0)) &&
                       !prodigyPlanAdvertisementIsSingleHolder(single, MeshServices::constrainPrefixToGroup(single.stateful.seedingPrefix, 0)),
                   "single_holder_keys_every_shard_group_of_the_clients_role_and_no_lifecycle_role");
      // A stored plan (the bytes Brain persists) keeps localSingleWriter and
      // decodes under the single holder; nothing refuses it.
      String stored = {};
      BitseryEngine::serialize(stored, single);
      DeploymentPlan restored = {};
      suite.expect(BitseryEngine::deserializeSafe(stored, restored) &&
                       restored.stateful.writerMode == StatefulWriterMode::localSingleWriter &&
                       prodigyPlanHasSingleHolder(restored) &&
                       prodigyValidateDeploymentPlanAdmission(restored, admission) && admission.empty(),
                   "a_stored_local_single_writer_plan_decodes_and_is_admitted_under_the_single_holder");
    }
  }

  // Every plan field Mothership now derives is rejected when a plan carries it.
  {
    const std::string truth = nametagFixtureWithArchitecture("truth.deployment.plan.v1.json");
    auto rejects = [&](const std::string& json) {
      DeploymentPlan plan = {};
      String failure = {};
      const uint32_t requestsBefore = brainIdentity.reserveRequests;
      const bool parsed = mothership.unitTestPrepareDeploymentPlan("local", json.c_str(), plan, failure);
      // A rejected plan never reaches Brain: nothing is reserved for it.
      return !parsed && brainIdentity.reserveRequests == requestsBefore;
    };

    // A plan names its own application with top-level "name" only:
    // config.applicationID is rejected in every form.
    for (const char *applicationID : {"10", "\"10\"", "\"${application:Truth}\""})
    {
      std::string configured = truth;
      replaceOnce(configured, "\"config\": {", std::string("\"config\": {\n    \"applicationID\": ") + applicationID + ",");
      suite.expect(rejects(configured), "config_application_id_is_rejected");
    }
    std::string unnamed = truth;
    replaceOnce(unnamed, "\"name\": \"Truth\",", "");
    suite.expect(rejects(unnamed), "plan_without_a_name_is_rejected");
    for (const char *name : {"\"\"", "\"bad name\"", "\"${application:Truth}\"", "10"})
    {
      std::string invalid = truth;
      replaceOnce(invalid, "\"name\": \"Truth\"", std::string("\"name\": ") + name);
      suite.expect(rejects(invalid), "plan_with_an_invalid_name_is_rejected");
    }

    for (const char *field : {"clientPrefix", "siblingPrefix", "cousinPrefix", "seedingPrefix", "shardingPrefix"})
    {
      std::string authored = truth;
      replaceOnce(authored, "\"stateful\": {", std::string("\"stateful\": {\n    \"") + field + "\": 2815849278735359,");
      suite.expect(rejects(authored), "authored_stateful_role_prefix_is_rejected");
    }

    std::string credentials = truth;
    replaceOnce(credentials, "\"apiCredentials\": {", "\"apiCredentials\": {\n    \"applicationID\": 10,");
    suite.expect(rejects(credentials), "api_credentials_application_id_is_rejected");

    // Mothership assigns every version; a plan never names one.
    for (const char *version : {"\"+1\"", "1", "9"})
    {
      std::string versioned = truth;
      replaceOnce(versioned, "\"config\": {", std::string("\"config\": {\n    \"versionID\": ") + version + ",");
      suite.expect(rejects(versioned), "config_version_id_is_rejected");
    }

    // Prodigy fixes every container's pids.max; a plan never names it.
    std::string pids = truth;
    replaceOnce(pids, "\"config\": {", "\"config\": {\n    \"maxPids\": 4096,");
    suite.expect(pids != truth && rejects(pids), "config_max_pids_is_rejected");

    // isolatedChildCgroups is 1..max with isolatedChildMemoryMB, else 0.
    auto isolated = [&](const char *memoryMB, const char *cgroups) {
      std::string json = truth;
      std::string fields = std::string("\"isolatedChildMemoryMB\": ") + memoryMB + ",";
      if (cgroups) fields += std::string("\n    \"isolatedChildCgroups\": ") + cgroups + ",";
      replaceOnce(json, "\"isolatedChildMemoryMB\": 0,", fields);
      return json;
    };
    suite.expect(rejects(isolated("64", nullptr)), "isolated_child_memory_without_cgroups_is_rejected");
    suite.expect(rejects(isolated("64", "0")), "isolated_child_memory_with_zero_cgroups_is_rejected");
    suite.expect(rejects(isolated("64", "65")), "isolated_child_cgroups_over_max_is_rejected");
    suite.expect(rejects(isolated("0", "1")), "isolated_child_cgroups_without_memory_is_rejected");
    {
      DeploymentPlan plan = {};
      String failure = {};
      String admission = {};
      const bool parsed = mothership.unitTestPrepareDeploymentPlan("local", isolated("64", "2").c_str(), plan, failure);
      suite.expect(parsed && plan.config.isolatedChildMemoryMB == 64 && plan.config.isolatedChildCgroups == 2 &&
                       prodigyValidateDeploymentPlanAdmission(plan, admission),
                   "isolated_child_cgroups_with_memory_is_admitted");
    }

    // Every stateful application is durable: the memory-only flag is gone.
    for (const char *value : {"true", "false"})
    {
      std::string seeding = truth;
      replaceOnce(seeding, "\"stateful\": {", std::string("\"stateful\": {\n    \"seedingAlways\": ") + value + ",");
      suite.expect(rejects(seeding), "stateful_seeding_always_is_rejected");
    }

    // Horizontal limits and vertical floors remain unsupported.
    const std::string hot = nametagFixtureWithArchitecture("hot.deployment.plan.v1.json");
    for (const char *bound : {"minValue", "maxValue"})
    {
      std::string horizontal = hot;
      replaceOnce(horizontal, "\"lifetime\": \"ApplicationLifetime::base\"",
                  std::string("\"lifetime\": \"ApplicationLifetime::base\",\n      \"") + bound + "\": 3");
      suite.expect(rejects(horizontal), "horizontal_scaler_bound_is_rejected");
    }
    auto verticalWith = [&](const char *fields) {
      std::string vertical = truth;
      replaceOnce(vertical, "\"increment\": 256", std::string("\"increment\": 256, ") + fields);
      return vertical;
    };
    for (const char *fields : {"\"minValue\": 4096", "\"maxValue\": 767", "\"maxValue\": 1024, \"maxValue\": 1024"})
      suite.expect(rejects(verticalWith(fields)), "vertical_rejects_floor_or_undersized_or_duplicate_ceiling");
    DeploymentPlan capped = {};
    String capFailure = {};
    suite.expect(mothership.unitTestPrepareDeploymentPlan("local", verticalWith("\"maxValue\": 4096").c_str(), capped, capFailure) &&
                     capped.verticalScalers.size() == 1 && capped.verticalScalers[0].maxValue == 4096 &&
                     prodigyValidateDeploymentPlanAdmission(capped, capFailure),
                 "stateful_vertical_maximum_passes_mothership_and_brain_admission");
    DeploymentPlan unboundedHot = {}, unboundedTruth = {};
    String unboundedFailure = {};
    suite.expect(mothership.unitTestPrepareDeploymentPlan("local", hot.c_str(), unboundedHot, unboundedFailure) &&
                     unboundedHot.horizontalScalers.size() == 1 &&
                     mothership.unitTestPrepareDeploymentPlan("local", truth.c_str(), unboundedTruth, unboundedFailure) &&
                     unboundedTruth.verticalScalers.size() == 1 && unboundedTruth.verticalScalers[0].maxValue == 0,
                 "unbounded_scalers_are_accepted");

    // Stateful plans accept empty or populated scaler lists in either family.
    auto accepts = [&](const std::string& json, DeploymentPlan& plan) {
      String failure = {};
      return mothership.unitTestPrepareDeploymentPlan("local", json.c_str(), plan, failure);
    };
    std::string verticalFirst = truth;
    replaceOnce(verticalFirst, "\"horizontalScalers\": [],\n", "");
    replaceOnce(verticalFirst, "\"whiteholes\": [],", "\"horizontalScalers\": [],\n  \"whiteholes\": [],");
    DeploymentPlan emptyHorizontalBefore = {}, emptyHorizontalAfter = {};
    suite.expect(truth.find("\"horizontalScalers\": [],") != std::string::npos &&
                     verticalFirst.find("\"horizontalScalers\": [],\n  \"whiteholes\"") != std::string::npos &&
                     accepts(truth, emptyHorizontalBefore) && emptyHorizontalBefore.horizontalScalers.empty() &&
                     emptyHorizontalBefore.verticalScalers.size() == 1 &&
                     accepts(verticalFirst, emptyHorizontalAfter) && emptyHorizontalAfter.horizontalScalers.empty() &&
                     emptyHorizontalAfter.verticalScalers.size() == 1,
                 "empty_horizontal_scalers_accompany_populated_vertical_scalers");
    std::string horizontalLast = hot;
    replaceOnce(horizontalLast, "\"verticalScalers\": [],\n", "");
    replaceOnce(horizontalLast, "\"moveConstructively\":", "\"verticalScalers\": [],\n  \"moveConstructively\":");
    DeploymentPlan emptyVerticalAfter = {}, emptyVerticalBefore = {};
    suite.expect(hot.find("\"verticalScalers\": [],") != std::string::npos &&
                     horizontalLast.find("\"verticalScalers\": [],\n  \"moveConstructively\"") != std::string::npos &&
                     accepts(hot, emptyVerticalAfter) && emptyVerticalAfter.verticalScalers.empty() &&
                     emptyVerticalAfter.horizontalScalers.size() == 1 &&
                     accepts(horizontalLast, emptyVerticalBefore) && emptyVerticalBefore.verticalScalers.empty() &&
                     emptyVerticalBefore.horizontalScalers.size() == 1,
                 "empty_vertical_scalers_accompany_populated_horizontal_scalers");
    std::string bothScalers = hot;
    replaceOnce(bothScalers, "\"verticalScalers\": [],", memoryScalerField);
    DeploymentPlan combined = {};
    suite.expect(bothScalers != hot && accepts(bothScalers, combined) && combined.isStateful &&
                     combined.horizontalScalers.size() == 1 && combined.verticalScalers.size() == 1 &&
                     combined.horizontalScalers[0].name.equal("runtime.container.cpu_util_pct"_ctv) &&
                     combined.horizontalScalers[0].lifetime == ApplicationLifetime::base &&
                     combined.horizontalScalers[0].direction == Scaler::Direction::upscale &&
                     combined.verticalScalers[0].name.equal("runtime.container.memory_util_pct"_ctv) &&
                     combined.verticalScalers[0].resource == ScalingDimension::memory &&
                     combined.verticalScalers[0].direction == Scaler::Direction::upscale &&
                     combined.verticalScalers[0].increment == 256,
                 "stateful_plan_keeps_both_scaler_families");

    // canariesMustLiveForMinutes 0 restates the default: accepted without
    // canaries, rejected with them, and a graph plan that states it is the
    // same canonical plan Brain recognises without it.
    const std::string radar = nametagFixtureWithArchitecture("radar.deployment.plan.v1.json");
    std::string radarStated = radar;
    replaceOnce(radarStated, "\"canaryCount\": 0,", "\"canaryCount\": 0,\n  \"canariesMustLiveForMinutes\": 0,");
    DeploymentPlan radarImplicit = {}, radarExplicit = {};
    const bool radarParsed = accepts(radar, radarImplicit);
    suite.expect(radarStated != radar && radarParsed && accepts(radarStated, radarExplicit) &&
                     radarExplicit.canaryCount == 0 && radarExplicit.canariesMustLiveForMinutes == 0,
                 "explicit_zero_canary_lifetime_is_accepted_without_canaries");
    suite.expect(radarParsed && prodigyGraphDeploymentPlanCanonical(radarImplicit, false) &&
                     prodigyGraphDeploymentPlanCanonical(radarExplicit, false),
                 "explicit_zero_canary_lifetime_keeps_the_graph_plan_canonical");
    std::string truthZero = truth;
    replaceOnce(truthZero, "\"canariesMustLiveForMinutes\": 1,", "\"canariesMustLiveForMinutes\": 0,");
    DeploymentPlan truthExplicit = {};
    suite.expect(truthZero != truth && accepts(truthZero, truthExplicit) && truthExplicit.canariesMustLiveForMinutes == 0,
                 "explicit_zero_canary_lifetime_is_accepted_on_a_store_plan");
    std::string canariesWithoutLifetime = truthZero;
    replaceOnce(canariesWithoutLifetime, "\"canaryCount\": 0,", "\"canaryCount\": 1,");
    suite.expect(canariesWithoutLifetime != truthZero && rejects(canariesWithoutLifetime),
                 "canaries_require_a_positive_lifetime");
    std::string negativeLifetime = truth;
    replaceOnce(negativeLifetime, "\"canariesMustLiveForMinutes\": 1,", "\"canariesMustLiveForMinutes\": -1,");
    suite.expect(negativeLifetime != truth && rejects(negativeLifetime), "negative_canary_lifetime_is_rejected");
  }

  // tls issues for the plan's own application: its ID is the one "name"
  // resolves to, and tls.applicationID is rejected in every form.
  {
    const std::string truth = nametagFixtureWithArchitecture("truth.deployment.plan.v1.json");
    auto withTls = [&](const std::string& body, DeploymentPlan& plan) {
      std::string json = truth;
      replaceOnce(json, "\"apiCredentials\": {", "\"tls\": {" + body + "},\n  \"apiCredentials\": {");
      String failure = {};
      return mothership.unitTestPrepareDeploymentPlan("local", json.c_str(), plan, failure);
    };
    DeploymentPlan issued = {}, symbolic = {}, numeric = {};
    suite.expect(withTls("\"enablePerContainerLeafs\": true", issued) && issued.hasTlsIssuancePolicy &&
                     issued.tlsIssuancePolicy.applicationID == MeshRegistry::Truth::applicationID,
                 "tls_issues_for_the_plan_named_application");
    suite.expect(!withTls("\"applicationID\": \"${application:Truth}\"", symbolic), "symbolic_tls_application_id_is_rejected");
    suite.expect(!withTls("\"applicationID\": 10", numeric), "numeric_tls_application_id_is_rejected");
  }

  // Application identity: reserve-if-missing by name.
  {
    const std::string base = nametagFixtureWithArchitecture("truth.deployment.plan.v1.json");
    auto prepareAs = [&](const char *name, DeploymentPlan& plan) {
      std::string json = base;
      replaceOnce(json, "\"name\": \"Truth\"", std::string("\"name\": \"") + name + "\"");
      String failure = {};
      const bool parsed = mothership.unitTestPrepareDeploymentPlan("local", json.c_str(), plan, failure);
      if (!parsed) basics_log("identity prepare %s failure: %s\n", name, failure.c_str());
      return parsed;
    };

    DeploymentPlan fresh = {};
    suite.expect(prepareAs("PlanIdentityFresh", fresh) && brainIdentity.lastCreateIfMissing &&
                     brainIdentity.lastRequestedApplicationID == 0 && fresh.config.applicationID >= 11 &&
                     !MeshRegistry::applicationNameMappings.contains(fresh.config.applicationID) &&
                     brainIdentity.reserved.contains("PlanIdentityFresh"_ctv),
                 "unreserved_application_name_is_reserved_if_missing_at_deploy");
    suite.expect(fresh.apiCredentialPolicy.applicationID == fresh.config.applicationID &&
                     prodigyStatefulServicePrefixesDerived(fresh.stateful, fresh.config.applicationID),
                 "reserved_application_id_drives_credentials_and_prefixes");
    DeploymentPlan freshAgain = {};
    suite.expect(prepareAs("PlanIdentityFresh", freshAgain) &&
                     freshAgain.config.applicationID == fresh.config.applicationID,
                 "reserved_application_name_resolves_to_the_same_id");

    // A battery pre-reserves name -> ID; the plan's name resolves to it.
    brainIdentity.reserved.insert_or_assign("profileSnapshotRenderer"_ctv, uint16_t(17));
    DeploymentPlan renderer = {};
    suite.expect(prepareAs("profileSnapshotRenderer", renderer) && renderer.config.applicationID == 17,
                 "pre_reserved_application_name_resolves_to_its_reserved_id");
    DeploymentPlan pulse = {};
    suite.expect(prepareAs("Pulse", pulse) && pulse.config.applicationID == MeshRegistry::Pulse::applicationID,
                 "mesh_registry_application_name_keeps_its_pre_seeded_id");
  }

  // Mothership takes every version from the master Brain's reservation for
  // the release: the artifact digest and the digest of the plan without its
  // version or artifact identity. It never derives one itself.
  {
    const std::string base = nametagFixtureWithArchitecture("truth.deployment.plan.v1.json");
    auto prepare = [&](DeploymentPlan& plan, String& failure) {
      return mothership.unitTestPrepareDeploymentPlan("local", base.c_str(), plan, failure);
    };
    String failure = {};
    brainIdentity.nextVersionID = 1;
    DeploymentPlan first = {};
    const uint32_t requestsBefore = brainIdentity.versionRequests;
    suite.expect(prepare(first, failure) && first.config.versionID == 1 &&
                     brainIdentity.versionRequests == requestsBefore + 1,
                 "deploy_takes_its_version_from_one_master_reservation");
    String expectedPlanSHA256 = {}, emptyArtifactSHA256 = {};
    suite.expect(mothershipDeploymentPlanReleaseSHA256(first, expectedPlanSHA256) &&
                     prodigyComputeSHA256Hex(String(), emptyArtifactSHA256) &&
                     brainIdentity.lastVersionRequest.applicationID == MeshRegistry::Truth::applicationID &&
                     brainIdentity.lastVersionRequest.planSHA256.equals(expectedPlanSHA256) &&
                     brainIdentity.lastVersionRequest.artifactSHA256.equals(emptyArtifactSHA256),
                 "version_reservation_names_the_release_by_artifact_and_plan_digests");
    DeploymentPlan renumbered = first;
    renumbered.config.versionID = 99;
    String renumberedSHA256 = {};
    suite.expect(mothershipDeploymentPlanReleaseSHA256(renumbered, renumberedSHA256) &&
                     renumberedSHA256.equals(expectedPlanSHA256),
                 "release_digest_ignores_the_assigned_version");
    brainIdentity.nextVersionID = 8;
    DeploymentPlan later = {};
    suite.expect(prepare(later, failure) && later.config.versionID == 8, "deploy_uses_the_reserved_version");
    brainIdentity.nextVersionID = prodigyDeploymentVersionMaximumID + 1;
    DeploymentPlan outOfRange = {};
    suite.expect(!prepare(outOfRange, failure), "deploy_refuses_a_version_outside_the_48_bit_space");
    brainIdentity.nextVersionID = 1;
    brainIdentity.versionFailure.assign("config.versionID cannot be assigned: the application's 48-bit version space is exhausted"_ctv);
    DeploymentPlan exhausted = {};
    suite.expect(!prepare(exhausted, failure) && failure.size() > 0 &&
                     std::string_view(reinterpret_cast<const char *>(failure.data()), failure.size()).find("exhausted") != std::string_view::npos,
                 "deploy_fails_closed_when_the_master_refuses_a_version");
    brainIdentity.versionFailure.clear();
  }

  // A test probe that must reach every member of each Nametag database
  // subscribes to its client prefix with `all`. Nothing in Mothership's deploy
  // parser or Brain's plan admission narrows or rejects that, including for
  // Nametag's own application ID, whose plans were once held to `any`.
  {
    const char *clients[] = {"MeshRegistry::Hot::clients", "MeshRegistry::Cold::clients", "MeshRegistry::Radar::clients",
                             "MeshRegistry::Pulse::clients", "MeshRegistry::Truth::clients"};
    const uint64_t prefixes[] = {MeshRegistry::Hot::clients, MeshRegistry::Cold::clients, MeshRegistry::Radar::clients,
                                 MeshRegistry::Pulse::clients, MeshRegistry::Truth::clients};
    std::string subscriptions;
    for (const char *client : clients)
    {
      if (!subscriptions.empty()) subscriptions += ",";
      subscriptions += std::string("{\"service\": \"") + client +
          "\", \"startAt\": \"ContainerState::scheduled\", \"stopAt\": \"ContainerState::destroying\", "
          "\"nature\": \"SubscriptionNature::all\"}";
    }
    const std::string json = std::string(R"({
  "name": "Nametag",
  "config": {
    "type": "ApplicationType::stateless",
    "architecture": "x86_64",
    "filesystemMB": 64,
    "storageMB": 64,
    "memoryMB": 256,
    "nLogicalCores": 1,
    "msTilHealthy": 10000,
    "sTilHealthcheck": 15,
    "sTilKillable": 30
  },
  "apiCredentials": {"requiredCredentialNames": []},
  "minimumSubscriberCapacity": 1024,
  "isStateful": false,
  "stateless": {"nBase": 1, "maxPerRackRatio": 1.0, "maxPerMachineRatio": 1.0, "moveableDuringCompaction": true},
  "subscriptions": [)") + subscriptions + R"(],
  "advertisements": [],
  "moveConstructively": true,
  "requiresDatacenterUniqueTag": false
})";
    DeploymentPlan plan = {};
    String failure = {};
    const bool parsed = listening && mothership.unitTestPrepareDeploymentPlan("local", json.c_str(), plan, failure);
    if (!parsed) basics_log("all-probe plan: mothership parse failure: %s\n", failure.c_str());
    bool everyPrefixKept = parsed && plan.config.applicationID == MeshRegistry::Nametag::applicationID &&
        plan.subscriptions.size() == 5;
    for (const uint64_t prefix : prefixes)
    {
      bool found = false;
      for (const Subscription& subscription : plan.subscriptions)
        found = found || (subscription.service == prefix && subscription.nature == SubscriptionNature::all &&
                          subscription.startAt == ContainerState::scheduled &&
                          subscription.stopAt == ContainerState::destroying);
      everyPrefixKept = everyPrefixKept && found;
    }
    suite.expect(everyPrefixKept, "mothership_keeps_an_all_subscription_to_each_nametag_database_client_prefix");
    String admission = {};
    suite.expect(parsed && prodigyValidateDeploymentPlanAdmission(plan, admission) && admission.empty(),
                 "brain_admits_an_all_subscription_to_each_nametag_database_client_prefix");
    if (!admission.empty()) basics_log("all-probe plan: brain admission failure: %s\n", admission.c_str());

    const std::string cpuScalerField =
        R"("horizontalScalers": [{"name": "runtime.container.cpu_util_pct", "percentile": 95.0, )"
        R"("lookbackSeconds": 60, "minEvaluationIntervalSeconds": 120, )"
        R"("threshold": 80.0, "direction": "upscale", "lifetime": "ApplicationLifetime::base"}],)";
    auto withScalers = [&](const std::string& scalerFields) {
      std::string input = json;
      replaceOnce(input, "\"advertisements\":", scalerFields + "\n  \"advertisements\":");
      return input;
    };
    DeploymentPlan horizontal = {}, vertical = {}, combined = {};
    const bool horizontalParsed = mothership.unitTestPrepareDeploymentPlan(
        "local", withScalers(cpuScalerField).c_str(), horizontal, failure);
    const bool verticalParsed = mothership.unitTestPrepareDeploymentPlan(
        "local", withScalers(memoryScalerField).c_str(), vertical, failure);
    suite.expect(horizontalParsed && !horizontal.isStateful && horizontal.horizontalScalers.size() == 1 &&
                     horizontal.verticalScalers.empty(), "stateless_plan_accepts_horizontal_scalers_alone");
    suite.expect(verticalParsed && !vertical.isStateful && vertical.verticalScalers.size() == 1 &&
                     vertical.horizontalScalers.empty(), "stateless_plan_accepts_vertical_scalers_alone");

    const std::string intervalField = "\"minEvaluationIntervalSeconds\": 120, ";
    for (const std::string *source : {&cpuScalerField, &memoryScalerField})
    {
      for (const char *invalid : {"", "0", "-1", "1.5", "\"120\"", "4294967296"})
      {
        std::string fields = *source;
        const std::string replaced = *invalid ? std::string("\"minEvaluationIntervalSeconds\": ") + invalid + ", " : "";
        replaceOnce(fields, intervalField, replaced);
        DeploymentPlan rejected = {};
        const uint32_t requestsBefore = brainIdentity.reserveRequests;
        const uint32_t versionsBefore = brainIdentity.versionRequests;
        suite.expect(!mothership.unitTestPrepareDeploymentPlan("local", withScalers(fields).c_str(), rejected, failure) &&
                         brainIdentity.reserveRequests == requestsBefore && brainIdentity.versionRequests == versionsBefore,
                     "new_scaler_rules_require_a_positive_uint32_evaluation_interval");
      }
    }

    std::string customFields = cpuScalerField;
    replaceOnce(customFields, intervalField, "\"minEvaluationIntervalSeconds\": 240, ");
    DeploymentPlan custom = {};
    suite.expect(mothership.unitTestPrepareDeploymentPlan("local", withScalers(customFields).c_str(), custom, failure) &&
                     custom.horizontalScalers.size() == 1 && custom.horizontalScalers[0].minEvaluationIntervalSeconds == 240 &&
                     verticalParsed && vertical.verticalScalers.size() == 1 &&
                     vertical.verticalScalers[0].minEvaluationIntervalSeconds == 120,
                 "scaler_intervals_are_parsed_independently_of_the_lookback");

    const uint32_t applicationRequests = brainIdentity.reserveRequests;
    const uint32_t versionRequests = brainIdentity.versionRequests;
    const bool combinedParsed = mothership.unitTestPrepareDeploymentPlan(
        "local", withScalers(cpuScalerField + memoryScalerField).c_str(), combined, failure);
    suite.expect(!combinedParsed && failure.equal("deployment request rejected"_ctv) &&
                     brainIdentity.reserveRequests == applicationRequests && brainIdentity.versionRequests == versionRequests,
                 "stateless_plan_rejects_both_scaler_families_before_identity_reservation");
  }

  ::unsetenv("PRODIGY_MOTHERSHIP_SOCKET");
  if (listener >= 0) ::close(listener);
  ::unlink(socketPath.c_str());
  ::rmdir(directory);
  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
