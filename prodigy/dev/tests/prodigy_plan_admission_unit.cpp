// Exercise deployment selectors and role resolution independently of any
// application. A selected mesh preset can add its own plan fixtures below.
#include <services/debug.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sstream>
#include <string>
#include <vector>
#include <string_view>

#include <sys/socket.h>
#include <sys/un.h>
#include <dirent.h>
#include <algorithm>
#include <unistd.h>

#define PRODIGY_MOTHERSHIP_TEST_ACCESS 1
#define main mothership_main_disabled
#include <prodigy/mothership/mothership.cpp>
#include <prodigy/dev/tests/container_store_test_root.h>
#undef main
#include <prodigy/deployment.plan.admission.h>
#include <prodigy/dev/tests/test_scratch.h>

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

static void replaceOnce(std::string& json, const std::string& from, const std::string& to)
{
  const size_t at = json.find(from);
  if (at != std::string::npos) json.replace(at, from.size(), to);
}

static bool failureContains(const String& failure, const char *text)
{
  return std::string_view(reinterpret_cast<const char *>(failure.data()), failure.size()).find(text) != std::string_view::npos;
}

// A stateless plan that subscribes to the given service references.
static std::string roleReferencePlan(const char *name, std::initializer_list<const char *> references)
{
  std::string subscriptions;
  for (const char *reference : references)
  {
    if (!subscriptions.empty()) subscriptions += ",";
    subscriptions += std::string("{\"service\": \"") + reference +
        "\", \"startAt\": \"ContainerState::scheduled\", \"stopAt\": \"ContainerState::destroying\", "
        "\"nature\": \"SubscriptionNature::any\"}";
  }
  return std::string(R"({
  "name": ")") + name + R"(",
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
  "subscriptions": [)" + subscriptions + R"(],
  "advertisements": [],
  "moveConstructively": true,
  "requiresDatacenterUniqueTag": false
})";
}

// ${service:App/<role>[.groupN]} resolves to App's role service with no
// deployment check and no reserved service row; any other name is refused.
static void testServiceReferenceRoles(TestSuite& suite, Mothership& mothership, FakeBrainIdentity& brainIdentity)
{
  struct RoleName { const char *name; uint8_t role; };
  const RoleName roles[] = {{"clients", 1}, {"siblings", 2}, {"cousins", 3}, {"seeding", 4}, {"sharding", 5}};
  bool helperResolves = true;
  for (const RoleName& role : roles)
  {
    for (const uint16_t applicationID : {uint16_t(7), uint16_t(4'321), uint16_t(UINT16_MAX)})
    {
      uint64_t service = 0;
      String failure = {};
      helperResolves = helperResolves && mothershipResolveRoleService(String(role.name), false, 0, applicationID, service, failure) &&
          service == MeshServices::generateStatefulService(applicationID, role.role) && failure.empty();
      uint64_t shard = 0;
      helperResolves = helperResolves && mothershipResolveRoleService(String(role.name), true, 3, applicationID, shard, failure) &&
          shard == MeshServices::constrainPrefixToGroup(MeshServices::generateStatefulService(applicationID, role.role), 3) &&
          MeshServices::isShard(shard) && (shard & 0x3ffu) == 4u;
    }
  }
  suite.expect(helperResolves, "service_reference_every_role_and_group_resolves_to_the_role_service");

  bool namesRejected = true;
  for (const char *name : {"server", "http", "resolver", "Clients", "client", "topologyBridge", "clients "})
  {
    uint64_t service = 0xfeed;
    String failure = {};
    namesRejected = namesRejected && !mothershipResolveRoleService(String(name), false, 0, 7, service, failure) &&
        service == 0xfeed && failureContains(failure, "is not a role");
  }
  {
    uint64_t service = 0xfeed;
    String failure = {};
    namesRejected = namesRejected && !mothershipResolveRoleService("clients"_ctv, false, 0, 0, service, failure) &&
        service == 0xfeed && failureContains(failure, "not reserved");
  }
  suite.expect(namesRejected, "service_reference_non_role_names_are_rejected_with_their_reason");

  // Every ${service:...} form the checked-in plans, scripts and SDK examples
  // use is App/clients. It resolves to App's clients role service.
  bool inUseForms = true;
  for (const char *form : {"${service:CMeshPingPongAdvertiser/clients}", "${service:CppMeshPingPongAdvertiser/clients}",
                           "${service:ExampleName/clients}", "${service:GoMeshPingPongAdvertiser/clients}",
                           "${service:HelloProdigy/clients}", "${service:HarnessApp.40/clients}",
                           "${service:PythonMeshPingPongAdvertiser/clients}", "${service:RustMeshPingPongAdvertiser/clients}",
                           "${service:TypeScriptMeshPingPongAdvertiser/clients}", "${svc:ExampleName/clients.group2}"})
  {
    String applicationName = {}, serviceName = {}, failure = {};
    bool hasGroup = false;
    uint32_t group = 0;
    uint64_t service = 0;
    inUseForms = inUseForms && parseServiceReferenceSymbol(String(form), applicationName, serviceName, hasGroup, group) &&
        mothershipResolveRoleService(serviceName, hasGroup, group, 1'234, service, failure) &&
        service == (hasGroup ? MeshServices::constrainPrefixToGroup(MeshServices::generateStatefulService(1'234, 1), group)
                             : MeshServices::generateStatefulService(1'234, 1)) &&
        service == (hasGroup ? ((uint64_t(1'234) << 48) | (uint64_t(1) << 40) | (group + 1)) : ((uint64_t(1'234) << 48) | (uint64_t(1) << 40) | 0x3ffu));
  }
  suite.expect(inUseForms, "service_reference_in_use_clients_forms_resolve_to_the_clients_role_service");

  // A role names the same number an application manifest gives that role.
  // The neutral fixture manifest is expanded here with local macros, so the
  // unit itself compiles no application into MeshRegistry.
  bool registryAgrees = true;
  uint32_t registryRoles = 0;
  {
    uint16_t manifestApplicationID = 0;
    auto agree = [&](const char *roleName, uint64_t expected) {
      uint64_t service = 0;
      String failure = {};
      registryAgrees = registryAgrees && mothershipResolveRoleService(String(roleName), false, 0, manifestApplicationID, service, failure) &&
          service == expected;
      registryRoles += 1;
    };
#define PRODIGY_MESH_APPLICATION(app, id) manifestApplicationID = (id);
#define PRODIGY_MESH_ROLE(app, role) agree(#role, MeshServices::generateStatefulService(manifestApplicationID, MeshStatefulRole::role));
#include <prodigy/dev/tests/fixtures/mesh.presets.fixture.inc>
#undef PRODIGY_MESH_ROLE
#undef PRODIGY_MESH_APPLICATION
  }
  suite.expect(registryAgrees && registryRoles > 0, "service_reference_roles_match_the_manifest_role_values");

  // Through the deploy parser: roles of a stateful and of a stateless
  // reserved application, a group, and a never-reserved application, which
  // is reserved at deploy. Every referenced application other than the plan's
  // own is checked for a deployment.
  brainIdentity.reserved.insert_or_assign("RoleStore"_ctv, uint16_t(40'001));
  brainIdentity.reserved.insert_or_assign("RolePeer"_ctv, uint16_t(40'002));
  Vector<uint16_t> reportRequests = {};
  mothership.unitTestPullApplicationReport = [&](uint16_t applicationID, ApplicationStatusReport& report) {
    reportRequests.push_back(applicationID);
    report = {};
    report.applicationID = applicationID;
    if (applicationID == 40'001 || applicationID == 40'002)
    {
      DeploymentStatusReport& deployment = report.deploymentReports.emplace_back();
      deployment.versionID = 1;
      deployment.deploymentID = (uint64_t(applicationID) << 48) | 1;
      deployment.state = DeploymentState::running;
      deployment.isStateful = applicationID == 40'001;
    }
    return true;
  };
  for (const RoleName& role : roles)
  {
    const std::string storeReference = std::string("${service:RoleStore/") + role.name + "}";
    const std::string peerReference = std::string("${service:RolePeer/") + role.name + "}";
    const std::string groupReference = std::string("${service:RoleStore/") + role.name + ".group2}";
    DeploymentPlan plan = {};
    String failure = {};
    reportRequests.clear();
    const bool parsed = mothership.unitTestPrepareDeploymentPlan("local",
        roleReferencePlan("RoleClient", {storeReference.c_str(), peerReference.c_str(), groupReference.c_str()}).c_str(), plan, failure);
    suite.expect(parsed && plan.subscriptions.size() == 3 &&
                     plan.subscriptions[0].service == MeshServices::generateStatefulService(40'001, role.role) &&
                     plan.subscriptions[1].service == MeshServices::generateStatefulService(40'002, role.role) &&
                     plan.subscriptions[2].service ==
                         MeshServices::constrainPrefixToGroup(MeshServices::generateStatefulService(40'001, role.role), 2) &&
                     reportRequests.size() == 2,
                 "deploy_resolves_each_role_of_a_stateful_and_a_stateless_application_without_a_service_row");
    if (!parsed) basics_log("role plan %s: %s\n", role.name, failure.c_str());
  }

  {
    DeploymentPlan plan = {};
    String failure = {};
    reportRequests.clear();
    brainIdentity.reserved.erase("RoleLater"_ctv);
    const uint32_t requestsBefore = brainIdentity.reserveRequests;
    const bool parsed = mothership.unitTestPrepareDeploymentPlan("local",
        roleReferencePlan("RoleClient", {"${service:RoleLater/clients}", "${service:RoleClient/clients}"}).c_str(), plan, failure);
    const auto later = brainIdentity.reserved.find("RoleLater"_ctv);
    suite.expect(parsed && later != brainIdentity.reserved.end() && brainIdentity.lastCreateIfMissing &&
                     brainIdentity.reserveRequests == requestsBefore + 3 &&
                     plan.subscriptions[0].service == MeshServices::generateStatefulService(later->second, 1) &&
                     plan.subscriptions[1].service == MeshServices::generateStatefulService(plan.config.applicationID, 1) &&
                     reportRequests.size() == 1 && reportRequests[0] == later->second,
                 "deploy_reserves_a_referenced_application_that_is_not_reserved_and_checks_it_for_a_deployment");
    // The warning names the referenced application and the plan.
    {
      const char *tmp = std::getenv("TMPDIR");
      std::string pattern = std::string(tmp && *tmp ? tmp : "/tmp") + "/prodigy-reserve-warning-XXXXXX";
      std::vector<char> name(pattern.begin(), pattern.end());
      name.push_back('\0');
      const int capture = ::mkstemp(name.data());
      std::fflush(stderr);
      const int saved = ::dup(STDERR_FILENO);
      ::dup2(capture, STDERR_FILENO);
      DeploymentPlan again = {};
      String againFailure = {};
      const bool reparsed = mothership.unitTestPrepareDeploymentPlan("local",
          roleReferencePlan("RoleClient", {"${service:RoleLater/clients}"}).c_str(), again, againFailure);
      std::fflush(stderr);
      ::dup2(saved, STDERR_FILENO);
      ::close(saved);
      std::string captured(size_t(::lseek(capture, 0, SEEK_END)), '\0');
      (void)::pread(capture, captured.data(), captured.size(), 0);
      ::close(capture);
      ::unlink(name.data());
      suite.expect(reparsed && captured.find("warning: application RoleLater referenced by RoleClient has no deployment") !=
                                   std::string::npos,
                   "deploy_warns_by_name_about_a_referenced_application_with_no_deployment");
    }
    ApplicationStatusReport empty = {}, failedOnly = {}, live = {};
    failedOnly.deploymentReports.emplace_back().state = DeploymentState::failed;
    live.deploymentReports.emplace_back().state = DeploymentState::deploying;
    suite.expect(!mothershipApplicationReportHasDeployment(empty) && !mothershipApplicationReportHasDeployment(failedOnly) &&
                     mothershipApplicationReportHasDeployment(live),
                 "a_referenced_application_without_a_live_deployment_is_warned_about");
  }

  {
    // Plan A may subscribe to B's role but never advertise it: B's
    // subscribers would be paired with A's containers.
    auto advertising = [&](const char *reference) {
      std::string json = roleReferencePlan("RoleClient", {});
      replaceOnce(json, "\"advertisements\": [],",
                  std::string("\"advertisements\": [{\"service\": \"") + reference +
                      "\", \"startAt\": \"ContainerState::scheduled\", \"stopAt\": \"ContainerState::destroying\", \"port\": 7000}],");
      DeploymentPlan plan = {};
      String failure = {};
      return mothership.unitTestPrepareDeploymentPlan("local", json.c_str(), plan, failure);
    };
    brainIdentity.reserved.erase("RoleForeign"_ctv);
    const uint32_t requestsBefore = brainIdentity.reserveRequests;
    const bool foreignRefused = !advertising("${service:RoleForeign/clients}");
    suite.expect(foreignRefused && brainIdentity.reserved.find("RoleForeign"_ctv) == brainIdentity.reserved.end() &&
                     brainIdentity.reserveRequests == requestsBefore + 1,
                 "deploy_refuses_advertising_another_applications_role_before_reserving_it");
    suite.expect(advertising("${service:RoleClient/clients}") && !advertising("${service:RoleStore/clients}"),
                 "deploy_refuses_a_plan_advertising_another_applications_role");
    DeploymentPlan foreign = {};
    foreign.config.applicationID = 40'003;
    foreign.advertisements.emplace_back().service = MeshServices::generateStatefulService(40'001, 1);
    String failure = {};
    const bool ownRefused = !prodigyValidatePlanAdvertisesOwnApplication(foreign, failure);
    foreign.advertisements[0].service = MeshServices::generateStatefulService(40'003, 1);
    suite.expect(ownRefused && prodigyValidatePlanAdvertisesOwnApplication(foreign, failure),
                 "brain_admission_refuses_an_advertisement_of_another_application");
  }

  {
    auto refused = [&](std::initializer_list<const char *> references) {
      DeploymentPlan plan = {};
      String failure = {};
      const uint32_t requestsBefore = brainIdentity.reserveRequests;
      const bool parsed = mothership.unitTestPrepareDeploymentPlan("local", roleReferencePlan("RoleRefused", references).c_str(), plan, failure);
      return !parsed && brainIdentity.reserveRequests == requestsBefore &&
          brainIdentity.reserved.find("RoleRefused"_ctv) == brainIdentity.reserved.end();
    };
    suite.expect(refused({"${service:RoleStore/server}"}) && refused({"${service:RoleStore/http}"}) &&
                     refused({"${service:RoleStore/clients.group99999}"}) && refused({"${service:RoleStore}"}) &&
                     refused({"${service:bad name/clients}"}) && refused({"${application:RoleStore}"}),
                 "deploy_refuses_a_non_role_service_reference_before_reserving_anything");
    // A plan Mothership refuses for another reason reserves no referenced name.
    std::string unnamed = roleReferencePlan("RoleRefused", {"${service:RoleNeverReserved/clients}"});
    replaceOnce(unnamed, "\"apiCredentials\": {\"requiredCredentialNames\": []},", "");
    const uint32_t requestsBefore = brainIdentity.reserveRequests;
    DeploymentPlan plan = {};
    String failure = {};
    suite.expect(!mothership.unitTestPrepareDeploymentPlan("local", unnamed.c_str(), plan, failure) &&
                     brainIdentity.reserveRequests == requestsBefore &&
                     brainIdentity.reserved.find("RoleNeverReserved"_ctv) == brainIdentity.reserved.end(),
                 "a_refused_plan_reserves_no_referenced_application");
  }

  mothership.unitTestPullApplicationReport = nullptr;
}

// Deployment-targeted commands take NAME, NAME@VERSION or the number. The
// ID comes from the master's report; Mothership never composes it.
static void testDeploymentSelector(TestSuite& suite, Mothership& mothership, FakeBrainIdentity& brainIdentity)
{
  MothershipDeploymentSelector selector = {};
  String failure = {};
  suite.expect(mothershipParseDeploymentSelector("Store", selector, failure) && selector.applicationName.equal("Store"_ctv) &&
                   selector.versionID == 0 && selector.deploymentID == 0 &&
                   mothershipParseDeploymentSelector("Store@7", selector, failure) && selector.applicationName.equal("Store"_ctv) &&
                   selector.versionID == 7 && selector.deploymentID == 0 &&
                   mothershipParseDeploymentSelector("1125899906842631", selector, failure) &&
                   selector.deploymentID == 1125899906842631ull && selector.applicationName.empty(),
               "deployment_selector_parses_name_name_at_version_and_number");
  bool malformedRejected = true;
  for (const char *text : {"", "0", "01", "Store@", "Store@0", "Store@07", "Store@x", "@7", "bad name", "Store@281474976710656",
                           "18446744073709551616", "Store@7@8"})
  {
    malformedRejected = malformedRejected && !mothershipParseDeploymentSelector(text, selector, failure) && failure.size() > 0;
  }
  suite.expect(malformedRejected, "deployment_selector_rejects_malformed_forms");

  // The master lists the newest deployment first.
  const uint64_t currentID = 0x0000'9c41'0000'0009ull, previousID = 0x0000'9c41'0000'0008ull;
  brainIdentity.reserved.insert_or_assign("SelectorStore"_ctv, uint16_t(40'001));
  brainIdentity.reserved.insert_or_assign("SelectorIdle"_ctv, uint16_t(40'003));
  brainIdentity.reserved.erase("SelectorMissing"_ctv);
  mothership.unitTestPullApplicationReport = [&](uint16_t applicationID, ApplicationStatusReport& report) {
    report = {};
    report.applicationID = applicationID;
    if (applicationID == 40'001)
    {
      DeploymentStatusReport& current = report.deploymentReports.emplace_back();
      current.versionID = 9;
      current.deploymentID = currentID;
      current.state = DeploymentState::running;
      DeploymentStatusReport& previous = report.deploymentReports.emplace_back();
      previous.versionID = 8;
      previous.deploymentID = previousID;
      previous.state = DeploymentState::decommissioning;
    }
    else if (applicationID == 40'003)
    {
      DeploymentStatusReport& failed = report.deploymentReports.emplace_back();
      failed.versionID = 4;
      failed.deploymentID = 0x0000'9c43'0000'0004ull;
      failed.state = DeploymentState::failed;
    }
    return true;
  };
  String number = {};
  number.assignItoa(currentID);
  uint64_t byName = 0, byVersion = 0, byNumber = 0, byOlderVersion = 0, unresolved = 0;
  suite.expect(mothership.unitTestResolveNamedDeployment("SelectorStore", byName, failure) &&
                   mothership.unitTestResolveNamedDeployment("SelectorStore@9", byVersion, failure) &&
                   mothership.unitTestResolveNamedDeployment(std::string_view(number.c_str(), number.size()), byNumber, failure) &&
                   byName == currentID && byVersion == currentID && byNumber == currentID,
               "deployment_selector_name_version_and_number_select_the_same_deployment");
  suite.expect(mothership.unitTestResolveNamedDeployment("SelectorStore@8", byOlderVersion, failure) && byOlderVersion == previousID,
               "deployment_selector_version_selects_an_older_deployment_by_its_reported_id");
  const uint32_t requestsBefore = brainIdentity.reserveRequests;
  suite.expect(!mothership.unitTestResolveNamedDeployment("SelectorMissing", unresolved, failure) && unresolved == 0 &&
                   failure.equal("application SelectorMissing is not reserved"_ctv) && !brainIdentity.lastCreateIfMissing &&
                   brainIdentity.reserved.find("SelectorMissing"_ctv) == brainIdentity.reserved.end() &&
                   brainIdentity.reserveRequests == requestsBefore + 1,
               "deployment_selector_rejects_an_unknown_name_without_reserving_it");
  suite.expect(!mothership.unitTestResolveNamedDeployment("SelectorStore@5", unresolved, failure) &&
                   failure.equal("application SelectorStore has no deployment of version 5"_ctv),
               "deployment_selector_rejects_an_unknown_version");
  suite.expect(!mothership.unitTestResolveNamedDeployment("SelectorIdle", unresolved, failure) &&
                   failure.equal("application SelectorIdle has no current deployment"_ctv),
               "deployment_selector_rejects_a_name_with_no_current_deployment");
  mothership.unitTestPullApplicationReport = nullptr;

  // NAME means the serving deployment: the running predecessor during a
  // rollout, then the successor once it runs; with none running, the newest
  // that has not failed.
  {
    MothershipDeploymentSelector byName = {};
    mothershipParseDeploymentSelector("Rollout", byName, failure);
    auto pick = [&](std::initializer_list<DeploymentState> newestFirst) -> uint64_t {
      ApplicationStatusReport report = {};
      uint64_t version = newestFirst.size();
      for (DeploymentState state : newestFirst)
      {
        DeploymentStatusReport& deployment = report.deploymentReports.emplace_back();
        deployment.versionID = version;
        deployment.deploymentID = (uint64_t(40'009) << 48) | version;
        deployment.state = state;
        version -= 1;
      }
      uint64_t selected = 0;
      String reason = {};
      return mothershipSelectReportedDeployment(report, byName, selected, reason) ? (selected & 0xFFFF) : 0;
    };
    suite.expect(pick({DeploymentState::deploying, DeploymentState::running}) == 1 &&
                     pick({DeploymentState::canaries, DeploymentState::running}) == 1,
                 "deployment_selector_name_stays_on_the_serving_deployment_during_a_rollout");
    suite.expect(pick({DeploymentState::running, DeploymentState::decommissioning}) == 2,
                 "deployment_selector_name_moves_to_the_successor_once_it_serves");
    suite.expect(pick({DeploymentState::failed, DeploymentState::running}) == 1,
                 "deployment_selector_name_skips_a_failed_newest_for_the_live_older");
    suite.expect(pick({DeploymentState::failed, DeploymentState::deploying}) == 1 &&
                     pick({DeploymentState::failed}) == 0,
                 "deployment_selector_name_without_a_serving_deployment_takes_the_newest_not_failed");
  }

  // faultTestCluster kill takes the same selector before /shardGroup.
  MothershipTestContainerKillRequest kill = {};
  suite.expect(mothershipParseTestContainerKillRequest("1", "SelectorStore@9/2", "", 3, kill, failure) && kill.bySelector &&
                   kill.deployment.applicationName.equal("SelectorStore"_ctv) && kill.deployment.versionID == 9 &&
                   kill.deploymentID == 0 && kill.shardGroup == 2 &&
                   mothershipParseTestContainerKillRequest("1", "SelectorStore/0", "", 3, kill, failure) && kill.bySelector &&
                   kill.deployment.versionID == 0 && kill.shardGroup == 0 &&
                   !mothershipParseTestContainerKillRequest("1", "Selector Store/0", "", 3, kill, failure),
               "container_kill_selector_accepts_name_and_name_at_version");

  // The Brain's report carries each deployment's ID across the wire.
  ApplicationStatusReport report = {};
  report.applicationID = 40'001;
  report.deploymentReports.emplace_back().deploymentID = currentID;
  String wire = {};
  ApplicationStatusReport decoded = {};
  suite.expect(BitseryEngine::serialize(wire, report) && BitseryEngine::deserializeSafe(wire, decoded) &&
                   decoded.deploymentReports.size() == 1 && decoded.deploymentReports[0].deploymentID == currentID,
               "application_report_carries_each_deployment_id");
}

// The named-service reservation topic is retired: its slot stays reserved and
// Brain ingress refuses every payload on it.
// A release is its artifact plus its plan. Mothership names it by two
// digests, and the Brain decides from them: an exact resubmission of the
// latest release keeps its version, any other release (a rollback included)
// takes the next one (prodigy_brain_deployment_version_tests.h). This checks
// Mothership's half: the same release always yields the same digests, and
// the version and artifact identity the plan carries never change them.
static void testDeploymentReleaseDigests(TestSuite& suite, Mothership& mothership, FakeBrainIdentity& brainIdentity,
                                         const std::string& directory)
{
  auto writeArtifact = [&](const char *name, const char *bytes) -> String {
    String path = {};
    path.assign((directory + "/" + name).c_str());
    FILE *file = std::fopen(path.c_str(), "wb");
    if (file != nullptr)
    {
      std::fputs(bytes, file);
      std::fclose(file);
    }
    return path;
  };
  String artifactA = writeArtifact("release-a.blob", "artifact a");
  String artifactB = writeArtifact("release-b.blob", "artifact b");

  DeploymentPlan plan = {};
  plan.config.applicationID = 40'101;
  plan.config.memoryMB = 512;
  plan.config.nLogicalCores = 1;
  brainIdentity.versionFailure.clear();
  brainIdentity.nextVersionID = 3;
  brainIdentity.versionCreated = true;

  auto reserve = [&](DeploymentPlan candidate, const String& artifact, DeploymentVersionReserveRequest& sent) -> bool {
    bool created = false;
    String failure = {};
    const uint32_t before = brainIdentity.versionRequests;
    const bool reserved = mothership.unitTestReserveDeploymentPlanVersionID(candidate, artifact, created, failure);
    sent = brainIdentity.lastVersionRequest;
    return reserved && brainIdentity.versionRequests == before + 1 && candidate.config.versionID == 3 &&
        sent.applicationID == 40'101 && prodigyIsSHA256HexDigest(sent.artifactSHA256) &&
        prodigyIsSHA256HexDigest(sent.planSHA256);
  };

  DeploymentVersionReserveRequest first = {}, again = {}, carriedIdentity = {}, changedPlan = {}, changedArtifact = {};
  const bool firstSent = reserve(plan, artifactA, first);
  const bool againSent = reserve(plan, artifactA, again);
  suite.expect(firstSent && againSent && first.artifactSHA256.equals(again.artifactSHA256) &&
                   first.planSHA256.equals(again.planSHA256),
               "release_digests_are_stable_for_an_exact_resubmission");

  DeploymentPlan carried = plan;
  carried.config.versionID = 9;
  carried.config.containerBlobSHA256.assign("ffff"_ctv);
  carried.config.containerBlobBytes = 77;
  suite.expect(reserve(carried, artifactA, carriedIdentity) && carriedIdentity.planSHA256.equals(first.planSHA256) &&
                   carriedIdentity.artifactSHA256.equals(first.artifactSHA256),
               "release_digest_ignores_the_version_and_artifact_identity_a_plan_carries");

  DeploymentPlan edited = plan;
  edited.config.memoryMB = 1024;
  suite.expect(reserve(edited, artifactA, changedPlan) && !changedPlan.planSHA256.equals(first.planSHA256) &&
                   changedPlan.artifactSHA256.equals(first.artifactSHA256),
               "release_digest_changes_with_a_plan_only_change");
  suite.expect(reserve(plan, artifactB, changedArtifact) && changedArtifact.planSHA256.equals(first.planSHA256) &&
                   !changedArtifact.artifactSHA256.equals(first.artifactSHA256),
               "release_digest_changes_with_the_artifact");

  ::unlink(artifactA.c_str());
  ::unlink(artifactB.c_str());
}

// An application owner's plans, rendered into one directory, through the
// deploy parser of a Mothership that compiles no application ID. Each plan's
// referenced names are reserved (by the fake Brain, on demand, as a real
// cluster does), and every subscription and advertisement must resolve to a
// role service of a reserved application, never to a placeholder. The plans
// stay with their owner: the directory is the unit's only argument.
static void testPlanDirectoryResolves(TestSuite& suite, Mothership& mothership, FakeBrainIdentity& brainIdentity,
                                      const char *planDirectory)
{
  mothership.unitTestPullApplicationReport = [](uint16_t applicationID, ApplicationStatusReport& report) {
    report = {};
    report.applicationID = applicationID;
    DeploymentStatusReport& deployment = report.deploymentReports.emplace_back();
    deployment.versionID = 1;
    deployment.deploymentID = (uint64_t(applicationID) << 48) | 1;
    deployment.state = DeploymentState::running;
    return true;
  };
  auto reservedID = [&](uint16_t applicationID) {
    for (const auto& [name, id] : brainIdentity.reserved)
    {
      (void)name;
      if (id == applicationID) return true;
    }
    return false;
  };
  std::vector<std::string> paths;
  if (DIR *directory = ::opendir(planDirectory))
  {
    while (dirent *entry = ::readdir(directory))
    {
      const std::string name(entry->d_name);
      if (name.size() > 5 && name.compare(name.size() - 5, 5, ".json") == 0)
        paths.push_back(std::string(planDirectory) + "/" + name);
    }
    ::closedir(directory);
  }
  std::sort(paths.begin(), paths.end());
  suite.expect(paths.empty() == false, "plan_directory_holds_rendered_plans");
  for (const std::string& path : paths)
  {
    DeploymentPlan plan = {};
    String failure = {};
    const std::string argument = "@" + path;
    const bool parsed = mothership.unitTestPrepareDeploymentPlan("local", argument.c_str(), plan, failure);
    bool resolved = parsed && plan.config.applicationID != 0 && reservedID(plan.config.applicationID);
    uint32_t services = 0;
    auto check = [&](uint64_t service, const char *kind) {
      const uint16_t owner = uint16_t(service >> 48);
      const bool dns = service == MeshRegistry::DNS::resolver;
      const bool ok = dns || (owner != 0 && reservedID(owner) && ((service >> 40) & 0xffu) != 0);
      if (!ok) basics_log("plan %s: %s service %llx is not a reserved application's role\n", path.c_str(), kind,
                          (unsigned long long)service);
      resolved = resolved && ok;
      services += 1;
    };
    if (parsed)
    {
      for (const Subscription& subscription : plan.subscriptions) check(subscription.service, "subscription");
      for (const Advertisement& advertisement : plan.advertisements) check(advertisement.service, "advertisement");
    }
    else basics_log("plan %s: %s\n", path.c_str(), failure.c_str());
    basics_log("plan %s: applicationID=%u services=%u resolved=%d\n", path.c_str(), unsigned(plan.config.applicationID),
               services, int(resolved));
    const std::string check_name = "plan_directory_plan_resolves_by_name_and_role: " + path;
    suite.expect(resolved, check_name.c_str());
  }
  mothership.unitTestPullApplicationReport = nullptr;
}

static void testRetiredServiceReservationTopic(TestSuite& suite)
{
  static_assert(uint16_t(MothershipTopic::reserved12) == 12);
  ApplicationServiceReserveRequest request = {};
  request.applicationName.assign("RoleStore"_ctv);
  request.serviceName.assign("clients"_ctv);
  String serialized = {};
  BitseryEngine::serialize(serialized, request);
  bool refused = true;
  for (int form = 0; form < 2; ++form)
  {
    String frame = {};
    if (form == 0) Message::construct(frame, MothershipTopic::reserved12);
    else Message::construct(frame, MothershipTopic::reserved12, serialized);
    Message *message = reinterpret_cast<Message *>(frame.data());
    refused = refused && !ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal());
  }
  suite.expect(refused && String(prodigyMothershipTopicName(MothershipTopic::reserved12)).equal("reserved12"_ctv),
               "ingress_refuses_the_retired_service_reservation_topic");
}

#ifdef PRODIGY_PLAN_ADMISSION_TEST_SOURCE
#include <fstream>
#include <prodigy/retained.container.recovery.h>
#include PRODIGY_PLAN_ADMISSION_TEST_SOURCE
#endif

// With one argument, a directory of rendered plans, the unit checks only that
// those plans resolve (testPlanDirectoryResolves).
int main(int argc, char **argv)
{
  if (ContainerStoreTestRoot::install() == false) return EXIT_FAILURE;
  TestSuite suite;

  // The generic role plans resolve "local" by checking the socket path.
  // Their Brain requests use the in-memory callbacks below.
  std::string directoryTemplate = prodigyTestScratchTemplate("prodigy-plan-XXXXXX");
  char *directory = directoryTemplate.data();
  if (::mkdtemp(directory) == nullptr) return EXIT_FAILURE;
  std::string socketPath = std::string(directory) + "/control.sock";
  sockaddr_un address = {};
  address.sun_family = AF_UNIX;
  std::strncpy(address.sun_path, socketPath.c_str(), sizeof(address.sun_path) - 1);
  const int listener = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  const bool bound = listener >= 0 &&
      ::bind(listener, reinterpret_cast<sockaddr *>(&address), sizeof(address)) == 0;
#ifdef PRODIGY_PLAN_ADMISSION_TEST_SOURCE
  const bool listening = bound && ::listen(listener, 1) == 0;
  suite.expect(listening, productPlanAdmissionListenerCheck);
#else
  suite.expect(bound, "plan_admission_local_control_socket_bound");
#endif
  ::setenv("PRODIGY_MOTHERSHIP_SOCKET", socketPath.c_str(), 1);

  Mothership mothership = {};
  FakeBrainIdentity brainIdentity;
  brainIdentity.install(mothership);
  if (argc == 2)
  {
    testPlanDirectoryResolves(suite, mothership, brainIdentity, argv[1]);
  }
  else
  {
#ifdef PRODIGY_PLAN_ADMISSION_TEST_SOURCE
    testProductPlanAdmission(suite, mothership, brainIdentity, listening);
#endif
    testServiceReferenceRoles(suite, mothership, brainIdentity);
    testDeploymentSelector(suite, mothership, brainIdentity);
    testDeploymentReleaseDigests(suite, mothership, brainIdentity, directory);
    testRetiredServiceReservationTopic(suite);
  }

  ::unsetenv("PRODIGY_MOTHERSHIP_SOCKET");
  if (listener >= 0) ::close(listener);
  ::unlink(socketPath.c_str());
  ::rmdir(directory);
  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
