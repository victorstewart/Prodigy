#include <prodigy/dev/tests/test_scratch.h>
#include <networking/includes.h>
#include <services/debug.h>
#include <prodigy/dev/tests/test_selector.h>

#define PRODIGY_MOTHERSHIP_TEST_ACCESS 1
#define main nametag_mothership_main_disabled
#include <prodigy/mothership/mothership.cpp>
#include <prodigy/dev/tests/container_store_test_root.h>
#undef main
#undef PRODIGY_MOTHERSHIP_TEST_ACCESS

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>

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

class ScriptedGcpPricingClient
{
public:

  using Operation = ProdigyHostHttpOperation;
  Operation::Callback callback;
  Operation::Ticket ticket;
  Vector<Operation::Request> requests;

  static Operation::Ticket submit(void *context, Operation::Request&& request, Operation::Callback callback)
  {
    ScriptedGcpPricingClient& client = *static_cast<ScriptedGcpPricingClient *>(context);
    client.ticket = {client.ticket.identifier + 1, 1};
    client.callback = callback;
    client.requests.push_back(std::move(request));
    return client.ticket;
  }

  static bool cancel(void *, Operation::Ticket)
  {
    return true;
  }

  Operation::Submission submission(void)
  {
    return {this, submit, cancel};
  }

  void complete(const String& body,
                MultiCurlClient::Status status = MultiCurlClient::Status::success,
                long statusCode = 200)
  {
    Operation::Result result;
    result.status = status;
    result.statusCode = statusCode;
    result.body.assign(body);
    Operation::Callback completion = callback;
    completion.function(completion.context, ticket, std::move(result));
  }
};

static bool pricingRequestHasBearer(const MultiCurlClient::Request& request, const String& token)
{
  String expected;
  expected.snprintf<"Bearer {}"_ctv>(token);
  for (const MultiCurlClient::Header& header : request.headers)
  {
    if (header.name == "Authorization"_ctv && header.value == expected)
    {
      return true;
    }
  }
  return false;
}

static String paddedPricingPage(const String& nextPageToken)
{
  String page;
  if (nextPageToken.empty())
  {
    page.assign("{}"_ctv);
  }
  else
  {
    page.append("{\"nextPageToken\":\""_ctv);
    page.append(nextPageToken);
    page.append("\"}"_ctv);
  }
  page.reserve(MothershipGcpPricingHttp::maximumResponseBytes);
  const uint64_t padding = MothershipGcpPricingHttp::maximumResponseBytes - page.size();
  std::memset(page.pend(), ' ', padding);
  page.advance(padding);
  return page;
}

static void testGcpPricingHttp(TestSuite& suite)
{
  const MultiCurlClient::TimePoint deadline = MultiCurlClient::Clock::now() + std::chrono::minutes(1);
  ScriptedGcpPricingClient client;
  CoroutineStack stack;
  Vector<String> responses;
  String failure;
  MothershipGcpPricingHttp http(client.submission(), "pricing-token"_ctv, deadline);
  http.fetchPages(&stack,
                  "compute.googleapis.com"_ctv,
                  "https://compute.googleapis.com/compute/v1/projects/p/zones/z/machineTypes"_ctv,
                  responses,
                  failure);
  suite.expect(stack.hasSuspendedCoroutines() && client.requests.size() == 1,
               "gcp_pricing_first_page_suspends");
  if (client.requests.size() == 1)
  {
    const MultiCurlClient::Request& request = client.requests[0];
    suite.expect(request.resolveHost == "compute.googleapis.com"_ctv &&
                     request.authority == "compute.googleapis.com"_ctv &&
                     request.originPolicy.requiredScheme == "https"_ctv &&
                     request.originPolicy.requiredHost == "compute.googleapis.com"_ctv &&
                     request.originPolicy.requiredAuthority == "compute.googleapis.com"_ctv &&
                     request.originPolicy.requiredService == "443"_ctv &&
                     request.originPolicy.requiredResolveHost == "compute.googleapis.com"_ctv,
                 "gcp_pricing_compute_origin_pinned");
    suite.expect(request.overallDeadline == deadline &&
                     request.responseBytes == MothershipGcpPricingHttp::maximumResponseBytes &&
                     pricingRequestHasBearer(request, "pricing-token"_ctv),
                 "gcp_pricing_absolute_deadline_response_cap_and_token");
  }
  client.complete("{\"items\":[],\"nextPageToken\":\"next page\"}"_ctv);
  suite.expect(stack.hasSuspendedCoroutines() && client.requests.size() == 2 &&
                   client.requests[1].url ==
                       "https://compute.googleapis.com/compute/v1/projects/p/zones/z/machineTypes?pageToken=next%20page"_ctv,
               "gcp_pricing_paginates_with_encoded_token");
  client.complete("{\"items\":[]}"_ctv);
  suite.expect(stack.hasSuspendedCoroutines() == false && responses.size() == 2 && failure.empty(),
               "gcp_pricing_pagination_completes");

  ScriptedGcpPricingClient billingClient;
  CoroutineStack billingStack;
  MothershipGcpPricingHttp billingHttp(billingClient.submission(), "pricing-token"_ctv, deadline);
  billingHttp.fetchPages(&billingStack,
                         "cloudbilling.googleapis.com"_ctv,
                         "https://cloudbilling.googleapis.com/v1/services/x/skus"_ctv,
                         responses,
                         failure);
  suite.expect(billingClient.requests.size() == 1 &&
                   billingClient.requests[0].originPolicy.requiredHost == "cloudbilling.googleapis.com"_ctv,
               "gcp_pricing_billing_origin_pinned");
  billingClient.complete("{}"_ctv);

  ScriptedGcpPricingClient repeatedClient;
  CoroutineStack repeatedStack;
  MothershipGcpPricingHttp repeatedHttp(repeatedClient.submission(), "pricing-token"_ctv, deadline);
  repeatedHttp.fetchPages(&repeatedStack,
                          "compute.googleapis.com"_ctv,
                          "https://compute.googleapis.com/list"_ctv,
                          responses,
                          failure);
  repeatedClient.complete("{\"nextPageToken\":\"same\"}"_ctv);
  repeatedClient.complete("{\"nextPageToken\":\"same\"}"_ctv);
  suite.expect(repeatedClient.requests.size() == 2 &&
                   failure == "GCP pricing page token repeated"_ctv,
               "gcp_pricing_repeated_token_rejected");

  ScriptedGcpPricingClient expiredClient;
  CoroutineStack expiredStack;
  MothershipGcpPricingHttp expiredHttp(expiredClient.submission(),
                                       "pricing-token"_ctv,
                                       MultiCurlClient::Clock::now() - std::chrono::seconds(1));
  expiredHttp.fetchPages(&expiredStack,
                         "compute.googleapis.com"_ctv,
                         "https://compute.googleapis.com/list"_ctv,
                         responses,
                         failure);
  suite.expect(expiredClient.requests.empty() &&
                   failure == "GCP pricing survey deadline exceeded"_ctv,
               "gcp_pricing_deadline_rejected_before_submission");

  bytell_hash_set<String> seen;
  seen.insert("seen"_ctv);
  String oversizedToken;
  for (uint32_t index = 0; index <= MothershipGcpPricingHttp::maximumPageTokenBytes; ++index)
  {
    oversizedToken.append('x');
  }
  suite.expect(MothershipGcpPricingHttp::pagePermitted(MothershipGcpPricingHttp::maximumPages,
                                                       0,
                                                       {},
                                                       {}) == false &&
                   MothershipGcpPricingHttp::pagePermitted(0,
                                                           MothershipGcpPricingHttp::maximumTotalResponseBytes + 1,
                                                           {},
                                                           {}) == false &&
                   MothershipGcpPricingHttp::pagePermitted(0, 0, oversizedToken, {}) == false &&
                   MothershipGcpPricingHttp::pagePermitted(0, 0, "seen"_ctv, seen) == false,
               "gcp_pricing_page_total_token_and_repeat_caps");

  ScriptedGcpPricingClient aggregateClient;
  CoroutineStack aggregateStack;
  MothershipGcpPricingHttp aggregateHttp(aggregateClient.submission(), "pricing-token"_ctv, deadline);
  Vector<String> computeResponses;
  aggregateHttp.fetchPages(&aggregateStack,
                           "compute.googleapis.com"_ctv,
                           "https://compute.googleapis.com/list"_ctv,
                           computeResponses,
                           failure);
  for (uint32_t pageIndex = 0; pageIndex < 4; ++pageIndex)
  {
    String nextPageToken;
    if (pageIndex < 3)
    {
      nextPageToken.assign("compute-"_ctv);
      nextPageToken.append(String(pageIndex + 1));
    }
    aggregateClient.complete(paddedPricingPage(nextPageToken));
    if (failure.empty() == false || (pageIndex < 3 && aggregateStack.hasSuspendedCoroutines() == false))
    {
      basics_log("GCP pricing compute aggregate stopped page=%u failure=%s requests=%llu responses=%llu\n",
                 pageIndex,
                 failure.c_str(),
                 (unsigned long long)aggregateClient.requests.size(),
                 (unsigned long long)computeResponses.size());
      break;
    }
  }
  suite.expect(aggregateStack.hasSuspendedCoroutines() == false && computeResponses.size() == 4 &&
                   failure.empty(),
               "gcp_pricing_compute_pages_consume_shared_budget");

  Vector<String> aggregateBillingResponses;
  aggregateHttp.fetchPages(&aggregateStack,
                           "cloudbilling.googleapis.com"_ctv,
                           "https://cloudbilling.googleapis.com/list"_ctv,
                           aggregateBillingResponses,
                           failure);
  for (uint32_t pageIndex = 0; pageIndex < 4; ++pageIndex)
  {
    String nextPageToken;
    nextPageToken.assign("billing-"_ctv);
    nextPageToken.append(String(pageIndex + 1));
    aggregateClient.complete(paddedPricingPage(nextPageToken));
    if (failure.empty() == false && pageIndex < 3)
    {
      basics_log("GCP pricing billing aggregate stopped page=%u failure=%s requests=%llu responses=%llu\n",
                 pageIndex,
                 failure.c_str(),
                 (unsigned long long)aggregateClient.requests.size(),
                 (unsigned long long)aggregateBillingResponses.size());
      break;
    }
  }
  suite.expect(aggregateClient.requests.size() == 8 &&
                   aggregateBillingResponses.size() == 4 &&
                   aggregateStack.hasSuspendedCoroutines() == false &&
                   failure == "GCP pricing retained response limit exceeded"_ctv,
               "gcp_pricing_exact_aggregate_cap_blocks_next_origin_request");
}

class ScopedEnvVar {
private:

  String name = {};
  String previousValue = {};
  bool hadPreviousValue = false;

public:

  ScopedEnvVar(const char *envName, const char *value)
  {
    name.assign(envName);
    if (const char *previous = getenv(envName); previous && previous[0] != '\0')
    {
      previousValue.assign(previous);
      hadPreviousValue = true;
    }

    setenv(envName, value, 1);
  }

  ~ScopedEnvVar()
  {
    if (hadPreviousValue)
    {
      setenv(name.c_str(), previousValue.c_str(), 1);
    }
    else
    {
      unsetenv(name.c_str());
    }
  }
};

static ProviderMachineOffer makeProviderOffer(const String& type, MachineConfig::MachineKind kind, double hourlyUSD)
{
  ProviderMachineOffer offer = {};
  offer.provider = ProdigyEnvironmentKind::aws;
  offer.providerScope = "us-east-1"_ctv;
  offer.country = "United States"_ctv;
  offer.region = "us-east-1"_ctv;
  offer.zone = "us-east-1a"_ctv;
  offer.providerMachineType = type;
  offer.lifetime = MachineLifetime::ondemand;
  offer.kind = kind;
  offer.nLogicalCores = 8;
  offer.nMemoryMB = 32'768;
  offer.nStorageMB = 262'144;
  offer.nicSpeedMbps = 25'000;
  offer.providesHostPublic4 = true;
  offer.hasInternetAccess = true;
  offer.hourlyUSD = hourlyUSD;
  return offer;
}

static MothershipProviderMachineOffer makeSurveyedOffer(const String& type, MachineConfig::MachineKind kind, uint64_t hourlyMicrousd)
{
  MothershipProviderMachineOffer offer = {};
  offer.provider = MothershipClusterProvider::aws;
  offer.providerScope = "us-east-1"_ctv;
  offer.country = "United States"_ctv;
  offer.region = "us-east-1"_ctv;
  offer.zone = "us-east-1a"_ctv;
  offer.providerMachineType = type;
  offer.billingModel = ProviderMachineBillingModel::hourly;
  offer.kind = kind;
  offer.nLogicalCores = 8;
  offer.nMemoryMB = 32u * 1024u;
  offer.nStorageMBDefault = 100u * 1024u;
  offer.nicSpeedMbps = 25'000;
  offer.providesHostPublic4 = true;
  offer.hourlyMicrousd = hourlyMicrousd;
  offer.priceCompleteness = MothershipProviderOfferPriceCompleteness::computeStorageNetwork;
  return offer;
}

static bool selectionVectorContainsType(
    const Vector<MothershipMachineOfferSelection>& selections,
    const String& providerMachineType,
    uint32_t expectedCount = 0)
{
  for (const MothershipMachineOfferSelection& selection : selections)
  {
    if (selection.providerMachineType.equals(providerMachineType))
    {
      return expectedCount == 0 || selection.count == expectedCount;
    }
  }

  return false;
}

static bool offerVectorContainsType(
    const Vector<MothershipProviderMachineOffer>& offers,
    const String& providerMachineType)
{
  for (const MothershipProviderMachineOffer& offer : offers)
  {
    if (offer.providerMachineType.equals(providerMachineType))
    {
      return true;
    }
  }

  return false;
}

static bool providerVectorContains(const Vector<MothershipClusterProvider>& providers, MothershipClusterProvider provider)
{
  for (MothershipClusterProvider candidate : providers)
  {
    if (candidate == provider)
    {
      return true;
    }
  }

  return false;
}

static bool stringVectorContains(const Vector<String>& strings, const String& value)
{
  for (const String& candidate : strings)
  {
    if (candidate.equals(value))
    {
      return true;
    }
  }

  return false;
}

static bool targetVectorContains(
    const Vector<MothershipProviderScopeTarget>& targets,
    MothershipClusterProvider provider,
    const String& providerScope,
    const String& providerCredentialName)
{
  for (const MothershipProviderScopeTarget& target : targets)
  {
    if (target.provider == provider && target.providerScope.equals(providerScope) && target.providerCredentialName.equals(providerCredentialName))
    {
      return true;
    }
  }

  return false;
}

static bool parseJSON(const char *jsonText, String& storage, simdjson::dom::element& doc, simdjson::dom::parser& parser)
{
  storage.assign(jsonText);
  storage.need(simdjson::SIMDJSON_PADDING);
  return parser.parse(storage.data(), storage.size()).get(doc) == simdjson::SUCCESS;
}

static void testMachinePurchaseStatus(TestSuite& suite)
{
  using Report = ListMachinePurchases;
  constexpr auto topic = MothershipTopic::listMachinePurchases;
  static_assert(uint16_t(topic) == 81);
  constexpr uint128_t cluster = 0x1234;
  Report report = {};
  report.clusterUUID = cluster;
  String frame = {};
  Message::constructSerialized(frame, report, topic);
  frame.append('x');
  auto *message = reinterpret_cast<Message *>(frame.data());
  suite.expect(std::strcmp(prodigyMothershipTopicName(topic), "listMachinePurchases") == 0 &&
                   ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()) &&
                   !ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal() + 1),
               "purchase_cli_exact_query");

  std::string output;
  auto refuses = [&](const char *name) {
    output = "stale";
    suite.expect(!Mothership::unitTestFormatMachinePurchases(report, cluster, output) && output.empty(), name);
  };
  report.generation = 19;
  refuses("purchase_cli_no_query_as_report");
  report.generation = 0;
  report.outcome = Report::unsupportedSize;
  refuses("purchase_cli_no_oversize_as_empty");
  report.outcome = Report::complete;
  refuses("purchase_cli_no_zero_generation");
  report.generation = 19;
  String id = {};
  id.assignItoh(cluster);
  const std::string header = std::string("listMachinePurchases cluster=") + id.c_str() + " generation=19 rows=";
  suite.expect(Mothership::unitTestFormatMachinePurchases(report, cluster, output) && output == header + "0\n",
               "purchase_cli_empty");
  const String token(std::string(64, 'a').c_str());
  const String other(std::string(64, 'b').c_str());
  auto row = [&](uint64_t operation, uint32_t instruction, uint32_t count, uint8_t reason) -> Report::Row& {
    auto& added = report.rows.emplace_back();
    added.operationID = operation;
    added.instruction = instruction;
    added.count = count;
    added.reason = reason;
    if (instruction != UINT32_MAX)
    {
      added.schema = "aws-worker"_ctv;
      added.region = "us-east-1"_ctv;
    }
    return added;
  };
  row(9, 0, 3, Report::pending);
  row(10, 0, 2, Report::notPurchased);
  {
    auto& held = row(11, 3, 2, Report::unresolvedPurchase);
    held.provider = "aws"_ctv;
    held.launchTokens.push_back(token);
  }
  {
    auto& partial = row(12, 1, 2, Report::partiallyConfirmed);
    partial.provider = "vultr"_ctv;
    partial.launchTokens.push_back(token);
    partial.launchTokens.push_back(other);
    partial.cloudIDs.push_back("cb676a46-66fd-4dfb-b839-443f2e6c0b60"_ctv);
  }
  row(13, UINT32_MAX, 4, Report::legacyReservation);
  row(14, UINT32_MAX, 0, Report::missingIntent);
  const std::string a(64, 'a'), b(64, 'b');
  suite.expect(Mothership::unitTestFormatMachinePurchases(report, cluster, output) &&
                   output == header + "6\n"
                       "operation=9 instruction=0 count=3 status=pending schema=aws-worker region=us-east-1\n"
                       "operation=10 instruction=0 count=2 status=held-no-recorded-request resolve=release|adopt|retry schema=aws-worker region=us-east-1\n"
                       "operation=11 instruction=3 count=2 status=held-outcome-unknown resolve=release|adopt|retry schema=aws-worker region=us-east-1 provider=aws launchTokens=" + a + "\n"
                       "operation=12 instruction=1 count=2 status=held-partially-confirmed resolve=adopt schema=aws-worker region=us-east-1 provider=vultr launchTokens=" + a + "," + b +
                       " cloudIDs=cb676a46-66fd-4dfb-b839-443f2e6c0b60\n"
                       "operation=13 count=4 status=legacy-outcome-unknown resolve=release\n"
                       "operation=14 status=intent-missing resolve=release\n",
               "purchase_cli_names_each_hold");
  String bytes;
  BitseryEngine::serialize(bytes, report);
  Report decoded = {};
  suite.expect(BitseryEngine::deserializeSafe(bytes, decoded) && prodigyMachinePurchaseReportValid(decoded, cluster) &&
                   decoded.rows.size() == 6 && decoded.rows[3].cloudIDs.size() == 1 && decoded.rows[3].launchTokens.size() == 2,
               "purchase_report_round_trips_identities");
  report.clusterUUID = cluster + 1;
  refuses("purchase_cli_no_foreign_cluster");
  report.clusterUUID = cluster;
  for (uint32_t version : {1u, 2u, 4u})
  {
    report.version = version;
    refuses("purchase_cli_no_unknown_version");
  }
  report.version = Report::currentVersion;
  report.rows[1].launchTokens.push_back(token);
  refuses("purchase_cli_not_purchased_has_no_request");
  report.rows[1].launchTokens.clear();
  report.rows[2].cloudIDs.push_back("i-0123456789abcdef0"_ctv);
  refuses("purchase_cli_confirmed_ids_are_partial");
  report.rows[2].cloudIDs.clear();
  report.rows[2].launchTokens.front() = "not-a-token"_ctv;
  refuses("purchase_cli_tokens_are_digests");
  report.rows[2].launchTokens.front() = token;
  row(10, 1, 1, Report::notPurchased);
  refuses("purchase_cli_no_duplicate_operation");
}

static void testMachinePurchaseResolutionCli(TestSuite& suite)
{
  using Request = ResolveMachinePurchase;
  static_assert(uint16_t(MothershipTopic::resolveMachinePurchase) == 83);
  Request request = {};
  const char *release[] = {"cluster", "42", "release"};
  const char *adopt[] = {"cluster", "42", "adopt", "i-0123456789abcdef0", "i-0fedcba9876543210"};
  const char *retry[] = {"cluster", "7", "retry"};
  suite.expect(Mothership::unitTestParseMachinePurchaseResolution(3, release, request) &&
                   request.operationID == 42 && request.action == Request::release && request.cloudIDs.empty() &&
                   !request.clusterUUID,
               "purchase_resolve_cli_release");
  suite.expect(Mothership::unitTestParseMachinePurchaseResolution(5, adopt, request) &&
                   request.action == Request::adopt && request.cloudIDs.size() == 2,
               "purchase_resolve_cli_adopt_ids");
  suite.expect(Mothership::unitTestParseMachinePurchaseResolution(3, retry, request) && request.action == Request::retry,
               "purchase_resolve_cli_retry");
  const char *adoptNone[] = {"cluster", "42", "adopt"};
  const char *releaseIDs[] = {"cluster", "42", "release", "i-1"};
  const char *duplicate[] = {"cluster", "42", "adopt", "i-1", "i-1"};
  const char *zero[] = {"cluster", "0", "release"};
  const char *signedID[] = {"cluster", "-4", "release"};
  const char *trailing[] = {"cluster", "4x", "release"};
  const char *unknown[] = {"cluster", "4", "forget"};
  for (auto [argc, argv, name] : {std::tuple{3, adoptNone, "purchase_resolve_cli_adopt_requires_ids"},
                                  std::tuple{4, releaseIDs, "purchase_resolve_cli_ids_only_for_adopt"},
                                  std::tuple{5, duplicate, "purchase_resolve_cli_unique_ids"},
                                  std::tuple{3, zero, "purchase_resolve_cli_operation_required"},
                                  std::tuple{3, signedID, "purchase_resolve_cli_unsigned_operation"},
                                  std::tuple{3, trailing, "purchase_resolve_cli_exact_operation"},
                                  std::tuple{3, unknown, "purchase_resolve_cli_known_action"}})
    suite.expect(!Mothership::unitTestParseMachinePurchaseResolution(argc, argv, request), name);

  // The Brain accepts only a well-formed request frame on topic 83.
  request = {};
  request.clusterUUID = 0x1234;
  request.operationID = 42;
  request.action = Request::adopt;
  request.cloudIDs.push_back("i-0123456789abcdef0"_ctv);
  String frame = {};
  Message::constructSerialized(frame, request, MothershipTopic::resolveMachinePurchase);
  auto *message = reinterpret_cast<Message *>(frame.data());
  suite.expect(ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()),
               "purchase_resolve_wire_accepts_request");
  request.success = true;
  frame.clear();
  Message::constructSerialized(frame, request, MothershipTopic::resolveMachinePurchase);
  message = reinterpret_cast<Message *>(frame.data());
  suite.expect(!ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()),
               "purchase_resolve_wire_rejects_response_shape");
  Request response = request;
  response.success = false;
  response.failure = "refused"_ctv;
  request.success = false;
  suite.expect(prodigyResolveMachinePurchaseResponseValid(request, response), "purchase_resolve_response_failure_valid");
  response.operationID = 43;
  suite.expect(!prodigyResolveMachinePurchaseResponseValid(request, response), "purchase_resolve_response_same_operation");
}

int main(void)
{
  if (prodigyTestSelectorsKnown("PRODIGY_TEST_ONLY", {"list-machine-purchases"}) == false) return 2;
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only && std::strcmp(only, "list-machine-purchases") == 0)
  {
    TestSuite suite = {};
    testMachinePurchaseStatus(suite);
    testMachinePurchaseResolutionCli(suite);
    basics_log("SUMMARY: failed=%d\n", suite.failed);
    return suite.failed == 0 ? 0 : 1;
  }
  if (ContainerStoreTestRoot::install() == false) return EXIT_FAILURE;
  TestSuite suite = {};

  testGcpPricingHttp(suite);
  testMachinePurchaseStatus(suite);
  testMachinePurchaseResolutionCli(suite);

  {
    ProviderMachineOfferSurveyRequest request = {};
    request.country = "united states"_ctv;
    request.machineKindsMask = providerMachineKindMaskBit(MachineConfig::MachineKind::bareMetal);
    request.minNICSpeedGbps = 10;

    ProviderMachineOffer bareMetal = makeProviderOffer("bm.large"_ctv, MachineConfig::MachineKind::bareMetal, 1.0);
    ProviderMachineOffer vm = makeProviderOffer("vm.large"_ctv, MachineConfig::MachineKind::vm, 0.5);
    ProviderMachineOffer slowBareMetal = bareMetal;
    slowBareMetal.providerMachineType = "bm.slow"_ctv;
    slowBareMetal.nicSpeedMbps = 1000;

    suite.expect(providerMachineOfferMatchesSurveyRequest(bareMetal, request), "provider_offer_request_accepts_bare_metal");
    suite.expect(providerMachineOfferMatchesSurveyRequest(vm, request) == false, "provider_offer_request_rejects_vm_when_bare_metal_requested");
    suite.expect(providerMachineOfferMatchesSurveyRequest(slowBareMetal, request) == false, "provider_offer_request_rejects_insufficient_nic_speed_gbps");
  }

  {
    bool providesHostPublic4 = false;
    bool providesHostPublic6 = false;
    String failure = {};

    suite.expect(
        mothershipResolveScopeHostPublicCapabilities(
            MothershipClusterProvider::aws,
            "us-east-1"_ctv,
            providesHostPublic4,
            providesHostPublic6,
            &failure),
        "pricing_host_public_capability_aws_scope");
    suite.expect(providesHostPublic4, "pricing_host_public_capability_aws_public4");
    suite.expect(providesHostPublic6, "pricing_host_public_capability_aws_public6");

    providesHostPublic4 = false;
    providesHostPublic6 = false;
    suite.expect(
        mothershipResolveScopeHostPublicCapabilities(
            MothershipClusterProvider::gcp,
            "projects/my-gcp-project/zones/us-central1-a"_ctv,
            providesHostPublic4,
            providesHostPublic6,
            &failure),
        "pricing_host_public_capability_gcp_scope");
    suite.expect(providesHostPublic4, "pricing_host_public_capability_gcp_public4");
    suite.expect(providesHostPublic6, "pricing_host_public_capability_gcp_public6");

    providesHostPublic4 = false;
    providesHostPublic6 = false;
    suite.expect(
        mothershipResolveScopeHostPublicCapabilities(
            MothershipClusterProvider::azure,
            "sub123/resourcegroup123/eastus"_ctv,
            providesHostPublic4,
            providesHostPublic6,
            &failure),
        "pricing_host_public_capability_azure_scope");
    suite.expect(providesHostPublic4, "pricing_host_public_capability_azure_public4");
    suite.expect(providesHostPublic6, "pricing_host_public_capability_azure_public6");
  }

  {
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    String json = {};
    suite.expect(parseJSON("{\"architecture\":\"x86_64\",\"nLogicalCores\":2,\"memoryGB\":2,\"filesystemMB\":512,\"storageMB\":0,\"rootFilesystemReadOnly\":true,\"runAsID\":65534}", json, doc, parser), "pricing_application_config_gb_json");

    ApplicationConfig config = {};
    String failure = {};
    suite.expect(mothershipParsePricingPlanningApplicationConfigJSON(doc, config, &failure), "pricing_application_config_accepts_mb_or_gb");
    suite.expect(failure.size() == 0, "pricing_application_config_accepts_mb_or_gb_no_failure");
    suite.expect(config.cpuMode == ApplicationCPUMode::isolated, "pricing_application_config_defaults_to_isolated_cpu_mode");
    suite.expect(config.nLogicalCores == 2u, "pricing_application_config_integer_cpu_sets_isolated_core_count");
    suite.expect(config.sharedCPUMillis == 0u, "pricing_application_config_integer_cpu_clears_shared_millis");
    suite.expect(config.memoryMB == 2u * 1024u, "pricing_application_config_memory_gb_to_mb");
    suite.expect(config.filesystemMB == 512u, "pricing_application_config_filesystem_mb_preserved");
    suite.expect(config.storageMB == 0, "pricing_application_config_accepts_zero_storage");
    suite.expect(config.rootFilesystemReadOnly, "pricing_application_config_read_only_root");
    suite.expect(config.runAsID == 65'534, "pricing_application_config_run_as_id");
  }

  {
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    String json = {};
    suite.expect(parseJSON("{\"architecture\":\"x86_64\",\"nLogicalCores\":2,\"memoryMB\":512,\"memoryGB\":1}", json, doc, parser), "pricing_application_config_mixed_units_json");

    ApplicationConfig config = {};
    String failure = {};
    suite.expect(mothershipParsePricingPlanningApplicationConfigJSON(doc, config, &failure) == false, "pricing_application_config_rejects_mb_and_gb_together");
    suite.expect(failure.size() > 0, "pricing_application_config_rejects_mb_and_gb_reason");
  }

  {
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    String json = {};
    suite.expect(parseJSON("{\"architecture\":\"x86_64\",\"nLogicalCores\":1.5,\"memoryGB\":2}", json, doc, parser), "pricing_application_config_fractional_cpu_json");

    ApplicationConfig config = {};
    String failure = {};
    suite.expect(mothershipParsePricingPlanningApplicationConfigJSON(doc, config, &failure), "pricing_application_config_fractional_cpu_accepts_number");
    suite.expect(failure.size() == 0, "pricing_application_config_fractional_cpu_no_failure");
    suite.expect(config.cpuMode == ApplicationCPUMode::shared, "pricing_application_config_fractional_cpu_shared_mode");
    suite.expect(config.sharedCPUMillis == 1500u, "pricing_application_config_fractional_cpu_millis");
    suite.expect(config.nLogicalCores == 2u, "pricing_application_config_fractional_cpu_core_hint");
  }

  {
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    String json = {};
    suite.expect(parseJSON("{\"architecture\":\"x86_64\",\"nLogicalCores\":128,\"memoryGB\":2}", json, doc, parser), "pricing_application_config_large_integer_cpu_json");

    ApplicationConfig config = {};
    String failure = {};
    suite.expect(mothershipParsePricingPlanningApplicationConfigJSON(doc, config, &failure), "pricing_application_config_large_integer_cpu_accepts_number");
    suite.expect(failure.size() == 0, "pricing_application_config_large_integer_cpu_no_failure");
    suite.expect(config.cpuMode == ApplicationCPUMode::isolated, "pricing_application_config_large_integer_cpu_isolated_mode");
    suite.expect(config.nLogicalCores == 128u, "pricing_application_config_large_integer_cpu_core_count");
    suite.expect(config.sharedCPUMillis == 0u, "pricing_application_config_large_integer_cpu_clears_shared_millis");
  }

  {
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    String json = {};
    suite.expect(parseJSON("{\"architecture\":\"x86_64\",\"type\":\"stateless\",\"nLogicalCores\":2,\"memoryGB\":2}", json, doc, parser), "pricing_application_config_rejects_type_json");

    ApplicationConfig config = {};
    String failure = {};
    suite.expect(mothershipParsePricingPlanningApplicationConfigJSON(doc, config, &failure) == false, "pricing_application_config_rejects_type");
    suite.expect(failure.equals("applications[].config.type is not recognized"_ctv), "pricing_application_config_rejects_type_reason");
  }

  {
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    String json = {};
    suite.expect(parseJSON("{\"architecture\":\"x86_64\",\"nLogicalCores\":2,\"memoryGB\":2,\"minGPUs\":1,\"gpuMemoryGB\":24,\"nicSpeedGbps\":10}", json, doc, parser), "pricing_application_config_flat_machine_fields_json");

    ApplicationConfig config = {};
    String failure = {};
    suite.expect(mothershipParsePricingPlanningApplicationConfigJSON(doc, config, &failure), "pricing_application_config_accepts_flat_machine_fields");
    suite.expect(failure.size() == 0, "pricing_application_config_accepts_flat_machine_fields_no_failure");
    suite.expect(config.minGPUs == 1, "pricing_application_config_sets_min_gpus");
    suite.expect(config.gpuMemoryGB == 24, "pricing_application_config_sets_gpu_memory_gb");
    suite.expect(config.nicSpeedGbps == 10, "pricing_application_config_sets_nic_speed_gbps");
  }

  {
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    String json = {};
    suite.expect(parseJSON("{\"architecture\":\"x86_64\",\"nLogicalCores\":2,\"memoryGB\":2,\"maxPids\":4096}", json, doc, parser), "pricing_application_config_rejects_max_pids_json");

    ApplicationConfig config = {};
    String failure = {};
    suite.expect(mothershipParsePricingPlanningApplicationConfigJSON(doc, config, &failure) == false, "pricing_application_config_rejects_max_pids");
    suite.expect(failure.equals("applications[].config.maxPids is not recognized"_ctv), "pricing_application_config_rejects_max_pids_as_unknown");
  }

  {
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    String json = {};
    suite.expect(parseJSON("{\"architecture\":\"x86_64\",\"nLogicalCores\":2,\"memoryGB\":2,\"isolatedChildMemoryMB\":64,\"isolatedChildCgroups\":2}", json, doc, parser), "pricing_application_config_isolated_child_cgroups_json");

    ApplicationConfig config = {};
    String failure = {};
    suite.expect(mothershipParsePricingPlanningApplicationConfigJSON(doc, config, &failure) &&
                     config.isolatedChildCgroups == 2 && config.isolatedChildMemoryMB == 64,
                 "pricing_application_config_accepts_isolated_child_cgroups");
  }

  {
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    String json = {};
    suite.expect(parseJSON("{\"architecture\":\"x86_64\",\"nLogicalCores\":2,\"memoryGB\":2,\"isolatedChildMemoryMB\":64}", json, doc, parser), "pricing_application_config_isolated_child_memory_without_cgroups_json");

    ApplicationConfig config = {};
    String failure = {};
    suite.expect(mothershipParsePricingPlanningApplicationConfigJSON(doc, config, &failure) == false,
                 "pricing_application_config_rejects_isolated_child_memory_without_cgroups");
  }

  {
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    String json = {};
    suite.expect(parseJSON("{\"architecture\":\"x86_64\",\"nLogicalCores\":2,\"memoryGB\":2,\"machineResourceCriteria\":{\"minInternetDownloadMbps\":500}}", json, doc, parser), "pricing_application_config_rejects_internet_criteria_json");

    ApplicationConfig config = {};
    String failure = {};
    suite.expect(mothershipParsePricingPlanningApplicationConfigJSON(doc, config, &failure) == false, "pricing_application_config_rejects_nested_machine_resource_criteria");
    suite.expect(failure.equals("applications[].config.machineResourceCriteria removed; place minGPUs, gpuMemoryGB, and nicSpeedGbps directly on applications[].config"_ctv), "pricing_application_config_rejects_nested_machine_resource_criteria_reason");
  }

  {
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    String json = {};
    suite.expect(parseJSON("{\"architecture\":\"x86_64\",\"nLogicalCores\":2,\"memoryGB\":2,\"minInternetDownloadMbps\":500}", json, doc, parser), "pricing_application_config_rejects_internet_criteria_json");

    ApplicationConfig config = {};
    String failure = {};
    suite.expect(mothershipParsePricingPlanningApplicationConfigJSON(doc, config, &failure) == false, "pricing_application_config_rejects_internet_criteria");
    suite.expect(failure.equals("applications[].config.minInternetDownloadMbps is not supported for planning"_ctv), "pricing_application_config_rejects_internet_criteria_reason");
  }

  {
    ProviderMachineOffer offer = makeProviderOffer("bm.tight"_ctv, MachineConfig::MachineKind::bareMetal, 1.0);
    offer.nLogicalCores = 4;
    offer.nMemoryMB = 16'384;
    offer.nStorageMB = 102'400;

    uint32_t usableLogicalCores = 0;
    uint32_t usableMemoryMB = 0;
    uint32_t usableStorageMB = 0;
    suite.expect(
        providerMachineOfferResolveUsableResources(offer, usableLogicalCores, usableMemoryMB, usableStorageMB),
        "provider_offer_resolve_usable_resources");
    suite.expect(usableLogicalCores == 2, "provider_offer_resolve_usable_resources_cores");
    suite.expect(usableMemoryMB == 12'288, "provider_offer_resolve_usable_resources_memory");
    suite.expect(usableStorageMB == 98'304, "provider_offer_resolve_usable_resources_storage");

    ProviderMachineOfferSurveyRequest request = {};
    request.country = "United States"_ctv;
    request.minLogicalCores = 3;
    suite.expect(providerMachineOfferMatchesSurveyRequest(offer, request) == false, "provider_offer_request_rejects_raw_core_count_without_usable_headroom");
    request.minLogicalCores = 2;
    request.minMemoryMB = 13'000;
    suite.expect(providerMachineOfferMatchesSurveyRequest(offer, request) == false, "provider_offer_request_rejects_raw_memory_without_usable_headroom");
    request.minMemoryMB = 12'000;
    request.minStorageMB = 99'000;
    suite.expect(providerMachineOfferMatchesSurveyRequest(offer, request) == false, "provider_offer_request_rejects_raw_storage_without_usable_headroom");
    request.minStorageMB = 98'000;
    suite.expect(providerMachineOfferMatchesSurveyRequest(offer, request), "provider_offer_request_accepts_usable_capacity_floor");
  }

  {
    ProviderMachineOffer bareMetal = makeProviderOffer("bm.xlarge"_ctv, MachineConfig::MachineKind::bareMetal, 2.0);
    MachineConfig config = {};
    suite.expect(providerMachineOfferBuildMachineConfig(bareMetal, config), "provider_offer_build_machine_config");
    suite.expect(config.kind == MachineConfig::MachineKind::bareMetal, "provider_offer_build_machine_config_preserves_kind");
    suite.expect(config.slug.equals("bm.xlarge"_ctv), "provider_offer_build_machine_config_preserves_slug");
  }

  {
    Vector<MothershipProviderMachineOffer> offers = {};

    MothershipProviderMachineOffer smallStorage = makeSurveyedOffer("small.storage"_ctv, MachineConfig::MachineKind::vm, 1'000'000);
    smallStorage.nStorageMBDefault = 20u * 1024u;
    smallStorage.extraStorageMicrousdPerGBHour = 50'000;
    offers.push_back(smallStorage);

    MothershipProviderMachineOffer largeStorage = makeSurveyedOffer("large.storage"_ctv, MachineConfig::MachineKind::vm, 1'000'000);
    largeStorage.nStorageMBDefault = 100u * 1024u;
    largeStorage.extraStorageMicrousdPerGBHour = 80'000;
    offers.push_back(largeStorage);

    mothershipPruneDominatedOffers(offers);
    suite.expect(offers.size() == 2, "pricing_dominance_keeps_larger_default_storage_offer");
    suite.expect(offerVectorContainsType(offers, "small.storage"_ctv), "pricing_dominance_keeps_small_storage_offer");
    suite.expect(offerVectorContainsType(offers, "large.storage"_ctv), "pricing_dominance_keeps_large_storage_offer");
  }

  {
    uint32_t usableLogicalCores = 0;
    uint32_t usableMemoryMB = 0;
    uint32_t usableStorageMB = 0;
    suite.expect(
        providerMachineOfferResolveUsableResourcesFromTotals(4, 16'384, 102'400, usableLogicalCores, usableMemoryMB, usableStorageMB),
        "provider_offer_resolve_usable_resources_from_totals");
    suite.expect(usableLogicalCores == 2, "provider_offer_resolve_usable_resources_from_totals_cores");
    suite.expect(usableMemoryMB == 12'288, "provider_offer_resolve_usable_resources_from_totals_memory");
    suite.expect(usableStorageMB == 98'304, "provider_offer_resolve_usable_resources_from_totals_storage");
  }

  {
    MothershipMachineOfferSelection selection = {};
    selection.providerMachineType = "bm-explicit"_ctv;
    selection.kind = MachineConfig::MachineKind::bareMetal;
    selection.count = 3;
    selection.storageMB = 524'288;

    String encoded = {};
    BitseryEngine::serialize(encoded, selection);
    MothershipMachineOfferSelection decoded = {};
    suite.expect(BitseryEngine::deserializeSafe(encoded, decoded), "pricing_selection_roundtrip_deserializes");
    suite.expect(decoded.providerMachineType.equals(selection.providerMachineType), "pricing_selection_roundtrip_type");
    suite.expect(decoded.kind == MachineConfig::MachineKind::bareMetal, "pricing_selection_roundtrip_kind");
    suite.expect(decoded.count == 3, "pricing_selection_roundtrip_count");
    suite.expect(decoded.storageMB == 524'288, "pricing_selection_roundtrip_storage");
  }

  {
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    String json = {};
    suite.expect(parseJSON("[{\"providerMachineType\":\"bm-explicit\",\"kind\":\"bareMetal\",\"count\":3,\"storageGB\":512}]", json, doc, parser), "pricing_machine_selection_storage_gb_json");

    Vector<MothershipMachineOfferSelection> selections = {};
    String failure = {};
    suite.expect(mothershipParsePricingMachineSelectionsJSON(doc, selections, &failure), "pricing_machine_selection_accepts_storage_gb");
    suite.expect(failure.size() == 0, "pricing_machine_selection_accepts_storage_gb_no_failure");
    suite.expect(selections.size() == 1, "pricing_machine_selection_accepts_storage_gb_count");
    suite.expect(selections[0].storageMB == 512u * 1024u, "pricing_machine_selection_storage_gb_to_mb");
  }

  {
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    String json = {};
    suite.expect(parseJSON("[{\"providerMachineType\":\"bm-explicit\",\"kind\":\"bareMetal\",\"count\":3,\"isBrain\":true,\"storageGB\":512}]", json, doc, parser), "pricing_machine_selection_rejects_is_brain_json");

    Vector<MothershipMachineOfferSelection> selections = {};
    String failure = {};
    suite.expect(mothershipParsePricingMachineSelectionsJSON(doc, selections, &failure) == false, "pricing_machine_selection_rejects_is_brain");
    suite.expect(failure.equals("machines[].isBrain is not recognized"_ctv), "pricing_machine_selection_rejects_is_brain_reason");
  }

  {
    MothershipClusterRecommendationRequest request = {};
    request.country = "United States"_ctv;
    request.minMachines = 3;
    request.machineKindsMask = providerMachineKindMaskBit(MachineConfig::MachineKind::bareMetal);

    String encoded = {};
    BitseryEngine::serialize(encoded, request);
    MothershipClusterRecommendationRequest decoded = {};
    suite.expect(BitseryEngine::deserializeSafe(encoded, decoded), "pricing_recommendation_request_roundtrip_deserializes");
    suite.expect(decoded.machineKindsMask == providerMachineKindMaskBit(MachineConfig::MachineKind::bareMetal), "pricing_recommendation_request_roundtrip_machine_kind_mask");
    suite.expect(decoded.minMachines == 3, "pricing_recommendation_request_roundtrip_min_machines");
  }

  {
    MothershipClusterRecommendation recommendation = {};
    recommendation.found = true;
    recommendation.withinBudget = true;
    recommendation.country = "United States"_ctv;
    recommendation.totalMachines = 3;
    recommendation.hourlyMicrousd = 4'000'000;

    MothershipMachineOfferSelection cpuSelection = {};
    cpuSelection.providerMachineType = "cpu.large"_ctv;
    cpuSelection.kind = MachineConfig::MachineKind::vm;
    cpuSelection.count = 2;
    cpuSelection.storageMB = 102'400;
    recommendation.machineSelections.push_back(cpuSelection);

    MothershipMachineOfferSelection gpuSelection = {};
    gpuSelection.providerMachineType = "gpu.large"_ctv;
    gpuSelection.kind = MachineConfig::MachineKind::vm;
    gpuSelection.count = 1;
    gpuSelection.storageMB = 204'800;
    recommendation.machineSelections.push_back(gpuSelection);

    String encoded = {};
    BitseryEngine::serialize(encoded, recommendation);
    MothershipClusterRecommendation decoded = {};
    suite.expect(BitseryEngine::deserializeSafe(encoded, decoded), "pricing_recommendation_roundtrip_deserializes");
    suite.expect(decoded.machineSelections.size() == 2, "pricing_recommendation_roundtrip_selection_count");
    suite.expect(decoded.totalMachines == 3, "pricing_recommendation_roundtrip_total_machines");
    suite.expect(decoded.machineSelections[0].providerMachineType.equals("cpu.large"_ctv), "pricing_recommendation_roundtrip_first_selection_type");
    suite.expect(decoded.machineSelections[1].providerMachineType.equals("gpu.large"_ctv), "pricing_recommendation_roundtrip_second_selection_type");
  }

  {
    MothershipClusterCostEstimateRequest request = {};
    request.country = "United States"_ctv;
    request.billingModel = ProviderMachineBillingModel::hourly;
    request.ingressMBPerHour = 1024;
    request.egressMBPerHour = 2048;

    MothershipMachineOfferSelection selection = {};
    selection.providerMachineType = "priced.large"_ctv;
    selection.kind = MachineConfig::MachineKind::vm;
    selection.count = 1;
    selection.storageMB = 30u * 1024u;
    request.machines.push_back(selection);

    Vector<MothershipProviderMachineOffer> offers = {};
    MothershipProviderMachineOffer offer = makeSurveyedOffer("priced.large"_ctv, MachineConfig::MachineKind::vm, 1'000'000);
    offer.nStorageMBDefault = 20u * 1024u;
    offer.extraStorageMicrousdPerGBHour = 100'000;
    offer.ingressMicrousdPerGB = 200'000;
    offer.egressMicrousdPerGB = 300'000;
    offers.push_back(offer);

    MothershipClusterHourlyEstimate estimate = {};
    suite.expect(
        mothershipEstimateClusterHourlyCost(request, offers, estimate),
        "pricing_estimate_includes_storage_and_network_breakdown");
    suite.expect(estimate.fits, "pricing_estimate_includes_storage_and_network_breakdown_fits");
    suite.expect(estimate.computeHourlyMicrousd == 1'000'000, "pricing_estimate_compute_breakdown");
    suite.expect(estimate.storageHourlyMicrousd == 1'000'000, "pricing_estimate_storage_breakdown");
    suite.expect(estimate.ingressHourlyMicrousd == 200'000, "pricing_estimate_ingress_breakdown");
    suite.expect(estimate.egressHourlyMicrousd == 600'000, "pricing_estimate_egress_breakdown");
    suite.expect(estimate.hourlyMicrousd == 2'800'000, "pricing_estimate_total_breakdown");
  }

  {
    MothershipClusterRecommendationRequest request = {};
    request.country = "United States"_ctv;
    request.billingModel = ProviderMachineBillingModel::hourly;
    request.minMachines = 1;
    request.ingressMBPerHour = 1536;
    request.egressMBPerHour = 2560;

    String encoded = {};
    BitseryEngine::serialize(encoded, request);
    MothershipClusterRecommendationRequest decoded = {};
    suite.expect(BitseryEngine::deserializeSafe(encoded, decoded), "pricing_recommendation_request_roundtrip_ingress_egress_deserializes");
    suite.expect(decoded.ingressMBPerHour == 1536, "pricing_recommendation_request_roundtrip_ingress");
    suite.expect(decoded.egressMBPerHour == 2560, "pricing_recommendation_request_roundtrip_egress");
  }

  {
    MothershipClusterRecommendationRequest request = {};
    request.country = "United States"_ctv;
    request.billingModel = ProviderMachineBillingModel::hourly;
    request.minMachines = 2;

    MothershipPlanningApplication frontend = {};
    frontend.name = "frontend"_ctv;
    frontend.instances = 1;
    frontend.config.type = ApplicationType::stateless;
    frontend.config.nLogicalCores = 1;
    frontend.config.memoryMB = 1024;
    frontend.config.filesystemMB = 512;
    frontend.config.storageMB = 1024;
    frontend.config.cpuMode = ApplicationCPUMode::shared;
    frontend.config.sharedCPUMillis = 1000;
    request.applications.push_back(frontend);

    MothershipPlanningApplication inference = {};
    inference.name = "inference"_ctv;
    inference.instances = 1;
    inference.config.type = ApplicationType::stateless;
    inference.config.nLogicalCores = 2;
    inference.config.memoryMB = 4096;
    inference.config.filesystemMB = 1024;
    inference.config.storageMB = 4096;
    inference.config.cpuMode = ApplicationCPUMode::shared;
    inference.config.sharedCPUMillis = 2000;
    inference.config.minGPUs = 1;
    inference.config.gpuMemoryGB = 24;
    request.applications.push_back(inference);

    MothershipProviderScopeTarget target = {};
    target.provider = MothershipClusterProvider::aws;
    target.providerScope = "us-east-1"_ctv;

    Vector<MothershipProviderMachineOffer> offers = {};

    MothershipProviderMachineOffer cpuOffer = {};
    cpuOffer.provider = MothershipClusterProvider::aws;
    cpuOffer.providerScope = "us-east-1"_ctv;
    cpuOffer.country = "United States"_ctv;
    cpuOffer.region = "us-east-1"_ctv;
    cpuOffer.zone = "us-east-1a"_ctv;
    cpuOffer.providerMachineType = "cpu.large"_ctv;
    cpuOffer.billingModel = ProviderMachineBillingModel::hourly;
    cpuOffer.kind = MachineConfig::MachineKind::vm;
    cpuOffer.nLogicalCores = 8;
    cpuOffer.nMemoryMB = 32u * 1024u;
    cpuOffer.nStorageMBDefault = 100u * 1024u;
    cpuOffer.nicSpeedMbps = 25'000;
    cpuOffer.providesHostPublic4 = true;
    cpuOffer.hourlyMicrousd = 1'000'000;
    offers.push_back(cpuOffer);

    MothershipProviderMachineOffer gpuOffer = cpuOffer;
    gpuOffer.providerMachineType = "gpu.large"_ctv;
    gpuOffer.gpuCount = 1;
    gpuOffer.gpuMemoryMBPerDevice = 24u * 1024u;
    gpuOffer.hourlyMicrousd = 3'000'000;
    offers.push_back(gpuOffer);

    MothershipClusterRecommendation recommendation = {};
    suite.expect(
        mothershipRecommendClusterForApplications(request, offers, target, recommendation),
        "pricing_recommendation_accepts_generic_machine_pools");
    suite.expect(recommendation.found, "pricing_recommendation_found");
    suite.expect(recommendation.totalMachines == 2, "pricing_recommendation_total_machines");
    suite.expect(recommendation.machineSelections.size() == 2, "pricing_recommendation_selection_count");
    suite.expect(recommendation.hourlyMicrousd == 4'000'000, "pricing_recommendation_hourly_cost");

    bool sawCPU = false;
    bool sawGPU = false;
    for (const MothershipMachineOfferSelection& selection : recommendation.machineSelections)
    {
      if (selection.providerMachineType.equals("cpu.large"_ctv))
      {
        sawCPU = (selection.count == 1);
      }
      else if (selection.providerMachineType.equals("gpu.large"_ctv))
      {
        sawGPU = (selection.count == 1);
      }
    }

    suite.expect(sawCPU, "pricing_recommendation_contains_cpu_selection");
    suite.expect(sawGPU, "pricing_recommendation_contains_gpu_selection");
  }

  {
    MothershipClusterRecommendationRequest request = {};
    request.country = "United States"_ctv;
    request.billingModel = ProviderMachineBillingModel::hourly;
    request.minMachines = 1;

    MothershipPlanningApplication storageHeavy = {};
    storageHeavy.name = "storage-heavy"_ctv;
    storageHeavy.instances = 1;
    storageHeavy.config.type = ApplicationType::stateless;
    storageHeavy.config.nLogicalCores = 1;
    storageHeavy.config.memoryMB = 1024;
    storageHeavy.config.storageMB = 30u * 1024u;
    storageHeavy.config.cpuMode = ApplicationCPUMode::shared;
    storageHeavy.config.sharedCPUMillis = 1000;
    request.applications.push_back(storageHeavy);

    MothershipProviderScopeTarget target = {};
    target.provider = MothershipClusterProvider::aws;
    target.providerScope = "us-east-1"_ctv;

    Vector<MothershipProviderMachineOffer> offers = {};
    MothershipProviderMachineOffer offer = makeSurveyedOffer("storage.large"_ctv, MachineConfig::MachineKind::vm, 500'000);
    offer.nLogicalCores = 3;
    offer.nMemoryMB = 6u * 1024u;
    offer.nStorageMBDefault = 20u * 1024u;
    offer.extraStorageMicrousdPerGBHour = 100'000;
    offers.push_back(offer);

    MothershipClusterRecommendation recommendation = {};
    suite.expect(
        mothershipRecommendClusterForApplications(request, offers, target, recommendation),
        "pricing_recommendation_realizes_extra_storage_above_default");
    suite.expect(recommendation.found, "pricing_recommendation_realizes_extra_storage_found");
    suite.expect(recommendation.machineSelections.size() == 1, "pricing_recommendation_realizes_extra_storage_selection_count");
    if (recommendation.machineSelections.size() == 1)
    {
      suite.expect(recommendation.machineSelections[0].storageMB == 34u * 1024u, "pricing_recommendation_realizes_extra_storage_selection_storage");
    }
    else
    {
      suite.expect(false, "pricing_recommendation_realizes_extra_storage_selection_storage");
    }
    suite.expect(recommendation.storageHourlyMicrousd == 1'400'000, "pricing_recommendation_realizes_extra_storage_breakdown");
    suite.expect(recommendation.hourlyMicrousd == 1'900'000, "pricing_recommendation_realizes_extra_storage_total");
  }

  {
    MothershipClusterRecommendationRequest request = {};
    request.country = "United States"_ctv;
    request.billingModel = ProviderMachineBillingModel::hourly;
    request.minMachines = 3;

    MothershipPlanningApplication frontend = {};
    frontend.name = "frontend"_ctv;
    frontend.instances = 1;
    frontend.config.type = ApplicationType::stateless;
    frontend.config.nLogicalCores = 1;
    frontend.config.memoryMB = 2u * 1024u;
    frontend.config.filesystemMB = 1024;
    frontend.config.cpuMode = ApplicationCPUMode::shared;
    frontend.config.sharedCPUMillis = 1000;
    frontend.config.nicSpeedGbps = 25;
    request.applications.push_back(frontend);

    MothershipPlanningApplication memoryHeavy = {};
    memoryHeavy.name = "memory-heavy"_ctv;
    memoryHeavy.instances = 1;
    memoryHeavy.config.type = ApplicationType::stateless;
    memoryHeavy.config.nLogicalCores = 2;
    memoryHeavy.config.memoryMB = 24u * 1024u;
    memoryHeavy.config.filesystemMB = 1024;
    memoryHeavy.config.cpuMode = ApplicationCPUMode::shared;
    memoryHeavy.config.sharedCPUMillis = 2000;
    request.applications.push_back(memoryHeavy);

    MothershipPlanningApplication gpuHeavy = {};
    gpuHeavy.name = "gpu-heavy"_ctv;
    gpuHeavy.instances = 1;
    gpuHeavy.config.type = ApplicationType::stateless;
    gpuHeavy.config.nLogicalCores = 2;
    gpuHeavy.config.memoryMB = 8u * 1024u;
    gpuHeavy.config.filesystemMB = 1024;
    gpuHeavy.config.cpuMode = ApplicationCPUMode::shared;
    gpuHeavy.config.sharedCPUMillis = 2000;
    gpuHeavy.config.minGPUs = 1;
    gpuHeavy.config.gpuMemoryGB = 24;
    request.applications.push_back(gpuHeavy);

    MothershipProviderScopeTarget target = {};
    target.provider = MothershipClusterProvider::aws;
    target.providerScope = "us-east-1"_ctv;

    Vector<MothershipProviderMachineOffer> offers = {};

    MothershipProviderMachineOffer cpuOffer = makeSurveyedOffer("cpu.large"_ctv, MachineConfig::MachineKind::vm, 500'000);
    cpuOffer.nLogicalCores = 3;
    cpuOffer.nMemoryMB = 6u * 1024u;
    cpuOffer.nicSpeedMbps = 25'000;
    offers.push_back(cpuOffer);

    MothershipProviderMachineOffer memoryOffer = makeSurveyedOffer("mem.large"_ctv, MachineConfig::MachineKind::vm, 700'000);
    memoryOffer.nLogicalCores = 4;
    memoryOffer.nMemoryMB = 28u * 1024u;
    memoryOffer.nicSpeedMbps = 10'000;
    offers.push_back(memoryOffer);

    MothershipProviderMachineOffer gpuOffer = makeSurveyedOffer("gpu.large"_ctv, MachineConfig::MachineKind::vm, 900'000);
    gpuOffer.nLogicalCores = 4;
    gpuOffer.nMemoryMB = 12u * 1024u;
    gpuOffer.gpuCount = 1;
    gpuOffer.gpuMemoryMBPerDevice = 24u * 1024u;
    gpuOffer.nicSpeedMbps = 10'000;
    offers.push_back(gpuOffer);

    MothershipClusterRecommendation recommendation = {};
    suite.expect(
        mothershipRecommendClusterForApplications(request, offers, target, recommendation),
        "pricing_recommendation_supports_three_machine_types");
    suite.expect(recommendation.found, "pricing_recommendation_supports_three_machine_types_found");
    suite.expect(recommendation.totalMachines == 3, "pricing_recommendation_supports_three_machine_types_total");
    suite.expect(recommendation.machineSelections.size() == 3, "pricing_recommendation_supports_three_machine_types_selection_count");
    suite.expect(selectionVectorContainsType(recommendation.machineSelections, "cpu.large"_ctv, 1), "pricing_recommendation_supports_three_machine_types_contains_cpu");
    suite.expect(selectionVectorContainsType(recommendation.machineSelections, "mem.large"_ctv, 1), "pricing_recommendation_supports_three_machine_types_contains_mem");
    suite.expect(selectionVectorContainsType(recommendation.machineSelections, "gpu.large"_ctv, 1), "pricing_recommendation_supports_three_machine_types_contains_gpu");
  }

  {
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    String json = {};
    suite.expect(parseJSON("[\"all\"]", json, doc, parser), "pricing_parse_providers_all_json");

    Vector<MothershipClusterProvider> providers = {};
    bool allProviders = false;
    String failure = {};
    suite.expect(mothershipParsePricingProvidersJSON(doc, providers, allProviders, &failure), "pricing_parse_providers_all");
    suite.expect(allProviders, "pricing_parse_providers_all_flag");
    suite.expect(providers.empty(), "pricing_parse_providers_all_vector_empty");
    suite.expect(failure.size() == 0, "pricing_parse_providers_all_no_failure");
  }

  {
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    String json = {};
    suite.expect(parseJSON("[\"aws\",\"azure\"]", json, doc, parser), "pricing_parse_providers_explicit_json");

    Vector<MothershipClusterProvider> providers = {};
    bool allProviders = false;
    String failure = {};
    suite.expect(mothershipParsePricingProvidersJSON(doc, providers, allProviders, &failure), "pricing_parse_providers_explicit");
    suite.expect(allProviders == false, "pricing_parse_providers_explicit_not_all");
    suite.expect(providers.size() == 2, "pricing_parse_providers_explicit_count");
    suite.expect(providerVectorContains(providers, MothershipClusterProvider::aws), "pricing_parse_providers_explicit_contains_aws");
    suite.expect(providerVectorContains(providers, MothershipClusterProvider::azure), "pricing_parse_providers_explicit_contains_azure");
  }

  {
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    String json = {};
    suite.expect(parseJSON("[\"all\",\"aws\"]", json, doc, parser), "pricing_parse_providers_mixed_json");

    Vector<MothershipClusterProvider> providers = {};
    bool allProviders = false;
    String failure = {};
    suite.expect(mothershipParsePricingProvidersJSON(doc, providers, allProviders, &failure) == false, "pricing_parse_providers_mixed_rejected");
    suite.expect(failure.equals("providers may specify 'all' or explicit providers, not both"_ctv), "pricing_parse_providers_mixed_reason");
  }

  {
    MothershipProviderMachineOffer offer = {};
    offer.provider = MothershipClusterProvider::azure;
    offer.providerScope = "eastus"_ctv;
    offer.country = "United States"_ctv;
    offer.region = "eastus"_ctv;
    offer.zone = "1"_ctv;
    offer.providerMachineType = "Standard_B1s"_ctv;
    offer.billingModel = ProviderMachineBillingModel::spot;
    offer.kind = MachineConfig::MachineKind::vm;
    offer.nLogicalCores = 1;
    offer.nMemoryMB = 1024;
    offer.nStorageMBDefault = 30'720;
    offer.providesHostPublic4 = true;
    offer.freeTierEligible = true;
    offer.hourlyMicrousd = 12'345;

    String encoded = {};
    BitseryEngine::serialize(encoded, offer);
    MothershipProviderMachineOffer decoded = {};
    suite.expect(BitseryEngine::deserializeSafe(encoded, decoded), "pricing_offer_roundtrip_deserializes");
    suite.expect(decoded.billingModel == ProviderMachineBillingModel::spot, "pricing_offer_roundtrip_billing_model");
    suite.expect(decoded.freeTierEligible, "pricing_offer_roundtrip_free_tier");
    suite.expect(decoded.hourlyMicrousd == 12'345, "pricing_offer_roundtrip_hourly_microusd");
  }

  {
    suite.expect(
        mothershipAwsFreeTierEligible("t2.micro"_ctv, ProviderMachineBillingModel::hourly),
        "pricing_aws_free_tier_accepts_t2_micro");
    suite.expect(
        mothershipAwsFreeTierEligible("t3.micro"_ctv, ProviderMachineBillingModel::hourly),
        "pricing_aws_free_tier_accepts_t3_micro");
    suite.expect(
        mothershipAwsFreeTierEligible("c7i-flex.large"_ctv, ProviderMachineBillingModel::hourly) == false,
        "pricing_aws_free_tier_rejects_c7i_flex_large");
  }

  {
    std::string scratchPath = prodigyTestScratchTemplate("nametag-mothership-pricing-unit-XXXXXX"); char *scratch = scratchPath.data();
    char *created = mkdtemp(scratch);
    suite.expect(created != nullptr, "pricing_targets_mkdtemp_created");
    if (created != nullptr)
    {
      ScopedEnvVar dbOverride("PRODIGY_MOTHERSHIP_TIDESDB_PATH", created);
      String failure = {};

      {
        MothershipProviderCredentialRegistry registry = MothershipProviderCredentialRegistry();

        MothershipProviderCredential awsCredential = {};
        awsCredential.name = "aws-priced"_ctv;
        awsCredential.provider = MothershipClusterProvider::aws;
        awsCredential.material = "aws-secret"_ctv;
        awsCredential.scope = "us-east-1"_ctv;
        suite.expect(registry.createCredential(awsCredential, nullptr, &failure), "pricing_targets_create_aws_credential");

        MothershipProviderCredential gcpCredential = {};
        gcpCredential.name = "gcp-priced"_ctv;
        gcpCredential.provider = MothershipClusterProvider::gcp;
        gcpCredential.material = "gcp-secret"_ctv;
        gcpCredential.scope = "us-central1-a"_ctv;
        suite.expect(registry.createCredential(gcpCredential, nullptr, &failure), "pricing_targets_create_gcp_credential");

        MothershipProviderCredential azureNoScope = {};
        azureNoScope.name = "azure-noscope"_ctv;
        azureNoScope.provider = MothershipClusterProvider::azure;
        azureNoScope.material = "azure-secret"_ctv;
        suite.expect(registry.createCredential(azureNoScope, nullptr, &failure), "pricing_targets_create_azure_noscope_credential");
      }

      Vector<MothershipClusterProvider> requestedProviders = {};
      Vector<String> requestedCredentialNames = {};
      MothershipPricingResolvedTargets resolved = {};
      suite.expect(mothershipResolveStoredPricingTargets(requestedProviders, requestedCredentialNames, resolved, &failure), "pricing_targets_resolve_all_supported_providers");
      suite.expect(resolved.targets.size() == 2, "pricing_targets_resolve_target_count");
      suite.expect(targetVectorContains(resolved.targets, MothershipClusterProvider::aws, "us-east-1"_ctv, "aws-priced"_ctv), "pricing_targets_resolve_contains_aws");
      suite.expect(targetVectorContains(resolved.targets, MothershipClusterProvider::gcp, "us-central1-a"_ctv, "gcp-priced"_ctv), "pricing_targets_resolve_contains_gcp");
      suite.expect(providerVectorContains(resolved.missingCredentialProviders, MothershipClusterProvider::azure), "pricing_targets_resolve_reports_missing_azure");
      suite.expect(stringVectorContains(resolved.skippedCredentialNames, "azure-noscope"_ctv), "pricing_targets_resolve_reports_skipped_noscope");
      suite.expect(providerVectorContains(resolved.missingCredentialProviders, MothershipClusterProvider::aws) == false, "pricing_targets_resolve_no_missing_aws");
      suite.expect(providerVectorContains(resolved.missingCredentialProviders, MothershipClusterProvider::gcp) == false, "pricing_targets_resolve_no_missing_gcp");

      Vector<MothershipClusterProvider> explicitUnsupportedProviders = {};
      explicitUnsupportedProviders.push_back(MothershipClusterProvider::vultr);
      resolved = {};
      suite.expect(mothershipResolveStoredPricingTargets(explicitUnsupportedProviders, requestedCredentialNames, resolved, &failure), "pricing_targets_resolve_unsupported_provider");
      suite.expect(providerVectorContains(resolved.unsupportedProviders, MothershipClusterProvider::vultr), "pricing_targets_resolve_reports_unsupported_provider");

      std::filesystem::remove_all(created);
    }
  }

  basics_log("SUMMARY: failed=%d\n", suite.failed);
  return suite.failed == 0 ? 0 : 1;
}
