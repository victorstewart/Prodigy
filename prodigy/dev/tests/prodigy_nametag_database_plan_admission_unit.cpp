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
#include <vector>
#include <string_view>

#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#ifndef PRODIGY_NAMETAG_DATABASE_PLAN_FIXTURES
#define PRODIGY_NAMETAG_DATABASE_PLAN_FIXTURES ""
#endif

#define PRODIGY_MOTHERSHIP_TEST_ACCESS 1
#define main mothership_main_disabled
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
                           "${service:HelloProdigy/clients}", "${service:PingPongSmoke/clients}",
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

  // A role names the same number the compiled registry gives that role.
  bool registryAgrees = true;
  uint32_t registryRoles = 0;
  for (const auto& [key, value] : MeshRegistry::serviceMappings)
  {
    const std::string_view text(reinterpret_cast<const char *>(key.data()), key.size());
    const size_t roleAt = text.rfind("::");
    const size_t applicationAt = text.rfind("::", roleAt - 1);
    if (roleAt == std::string_view::npos || applicationAt == std::string_view::npos) continue;
    String applicationKey = {}, roleName = {};
    applicationKey.assign(text.substr(0, roleAt).data(), roleAt);
    roleName.assign(text.substr(roleAt + 2).data(), text.size() - roleAt - 2);
    if (mothershipServiceRoleFromName(roleName) == 0) continue;
    String name = {};
    name.assign(text.substr(applicationAt + 2, roleAt - applicationAt - 2).data(), roleAt - applicationAt - 2);
    const auto application = MeshRegistry::applicationIDMappings.find(name);
    if (application == MeshRegistry::applicationIDMappings.end()) continue;
    uint64_t service = 0;
    String failure = {};
    registryAgrees = registryAgrees && mothershipResolveRoleService(roleName, false, 0, application->second, service, failure) &&
        service == value;
    registryRoles += 1;
  }
  suite.expect(registryAgrees && registryRoles > 0, "service_reference_roles_match_the_compiled_registry_role_values");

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
      {"hot.deployment.plan.v1.json", MeshRegistry::Hot::applicationID, StatefulWriterMode::allMasters, false, 0, 0},
      {"cold.deployment.plan.v1.json", MeshRegistry::Cold::applicationID, StatefulWriterMode::allMasters, false, 0, 0},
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

    // backgroundChildMemoryPercent is 0, or 1..50 leaving the child at least
    // 64 MB of memoryMB.
    auto background = [&](const char *percent, const char *memoryMB) {
      std::string json = roleReferencePlan("BackgroundWorker", {});
      replaceOnce(json, "\"memoryMB\": 256,", std::string("\"memoryMB\": ") + memoryMB +
                  ",\n    \"backgroundChildMemoryPercent\": " + percent + ",");
      return json;
    };
    auto backgroundAdmitted = [&](const char *percent, const char *memoryMB, uint32_t expected) {
      DeploymentPlan plan = {};
      String failure = {};
      String admission = {};
      return mothership.unitTestPrepareDeploymentPlan("local", background(percent, memoryMB).c_str(), plan, failure) &&
          plan.config.backgroundChildMemoryPercent == expected && prodigyValidateDeploymentPlanAdmission(plan, admission);
    };
    suite.expect(backgroundAdmitted("0", "768", 0), "background_child_zero_is_admitted");
    suite.expect(backgroundAdmitted("1", "6400", 1), "background_child_one_percent_at_the_floor_is_admitted");
    suite.expect(backgroundAdmitted("9", "768", 9), "background_child_floor_is_admitted");
    suite.expect(backgroundAdmitted("50", "768", 50), "background_child_fifty_percent_is_admitted");
    suite.expect(rejects(background("51", "768")), "background_child_over_fifty_percent_is_rejected");
    suite.expect(rejects(background("8", "768")), "background_child_below_floor_is_rejected");
    suite.expect(rejects(background("1", "6399")), "background_child_one_percent_below_floor_is_rejected");
    {
      // Brain admission holds the same bound for a plan that bypassed Mothership.
      DeploymentPlan plan = {};
      String failure = {};
      String admission = {};
      suite.expect(mothership.unitTestPrepareDeploymentPlan("local", background("9", "768").c_str(), plan, failure),
                   "background_child_brain_fixture_parsed");
      plan.config.backgroundChildMemoryPercent = 8;
      suite.expect(prodigyValidateDeploymentPlanAdmission(plan, admission) == false &&
                       admission.size() > 0,
                   "background_child_brain_admission_rejects_below_floor");
    }

    // Every stateful application is durable: the memory-only flag is gone.
    for (const char *value : {"true", "false"})
    {
      std::string seeding = truth;
      replaceOnce(seeding, "\"stateful\": {", std::string("\"stateful\": {\n    \"seedingAlways\": ") + value + ",");
      suite.expect(rejects(seeding), "stateful_seeding_always_is_rejected");
    }

    // Scalers carry no plan bounds: the vertical ceiling is the largest
    // authorized machine shape. The schema contract script covers the
    // horizontal bounds on a stateless plan.
    const std::string hot = nametagFixtureWithArchitecture("hot.deployment.plan.v1.json");
    auto verticalWith = [&](const char *fields) {
      std::string vertical = truth;
      replaceOnce(vertical, "\"increment\": 256", std::string("\"increment\": 256, ") + fields);
      return vertical;
    };
    for (const char *fields : {"\"minValue\": 4096", "\"maxValue\": 4096", "\"maxValue\": 767"})
      suite.expect(rejects(verticalWith(fields)), "vertical_scaler_bound_is_rejected");

    // A stateful store grows only vertically: a horizontal rule is refused
    // before anything is reserved, whatever its vertical rules.
    std::string statefulHorizontal = truth;
    replaceOnce(statefulHorizontal, "\"horizontalScalers\": [],",
                R"("horizontalScalers": [{"name": "runtime.container.cpu_util_pct", "percentile": 95.0, )"
                R"("lookbackSeconds": 60, "minEvaluationIntervalSeconds": 120, "threshold": 80.0, )"
                R"("direction": "upscale", "lifetime": "ApplicationLifetime::base"}],)");
    suite.expect(statefulHorizontal != truth && rejects(statefulHorizontal),
                 "stateful_horizontal_scaler_is_rejected");
    DeploymentPlan unboundedTruth = {};
    String unboundedFailure = {};
    suite.expect(mothership.unitTestPrepareDeploymentPlan("local", truth.c_str(), unboundedTruth, unboundedFailure) &&
                     unboundedTruth.verticalScalers.size() == 1 &&
                     prodigyValidateDeploymentPlanAdmission(unboundedTruth, unboundedFailure),
                 "unbounded_scalers_are_accepted");

    // Stateful plans accept an empty list of either family in any position,
    // and a populated vertical list.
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
                     emptyVerticalAfter.horizontalScalers.empty() &&
                     accepts(horizontalLast, emptyVerticalBefore) && emptyVerticalBefore.verticalScalers.empty() &&
                     emptyVerticalBefore.horizontalScalers.empty(),
                 "empty_vertical_scalers_accompany_empty_horizontal_scalers");
    std::string verticalOnly = hot;
    replaceOnce(verticalOnly, "\"verticalScalers\": [],", memoryScalerField);
    DeploymentPlan combined = {};
    suite.expect(verticalOnly != hot && accepts(verticalOnly, combined) && combined.isStateful &&
                     combined.horizontalScalers.empty() && combined.verticalScalers.size() == 1 &&
                     combined.verticalScalers[0].name.equal("runtime.container.memory_util_pct"_ctv) &&
                     combined.verticalScalers[0].resource == ScalingDimension::memory &&
                     combined.verticalScalers[0].direction == Scaler::Direction::upscale &&
                     combined.verticalScalers[0].increment == 256,
                 "stateful_plan_keeps_its_vertical_rule");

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

  testServiceReferenceRoles(suite, mothership, brainIdentity);
  testDeploymentSelector(suite, mothership, brainIdentity);
  testRetiredServiceReservationTopic(suite);

  ::unsetenv("PRODIGY_MOTHERSHIP_SOCKET");
  if (listener >= 0) ::close(listener);
  ::unlink(socketPath.c_str());
  ::rmdir(directory);
  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
