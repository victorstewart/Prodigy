#include <networking/includes.h>
#include <services/debug.h>
#include <prodigy/iaas/aws/aws.h>
#include <prodigy/iaas/gcp/gcp.h>
#include <prodigy/iaas/azure/azure.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

class TestSuite {
public:

  int failed = 0;

  void expect(bool condition, const char *name)
  {
    if (condition == false)
    {
      std::fprintf(stderr, "FAIL: %s\n", name);
      failed += 1;
    }
  }
};

static bool stringContains(const String& haystack, const String& needle)
{
  if (needle.size() == 0)
  {
    return true;
  }

  if (haystack.size() < needle.size())
  {
    return false;
  }

  for (uint64_t index = 0; index + needle.size() <= haystack.size(); ++index)
  {
    if (memcmp(haystack.data() + index, needle.data(), needle.size()) == 0)
    {
      return true;
    }
  }

  return false;
}

static void runClusterCreatePreflight(BrainIaaS& iaas,
                                      const BrainIaaSClusterCreatePreflight& preflight,
                                      String& error)
{
  CoroutineStack coro = {};
  iaas.preflightClusterCreate(&coro, preflight, error);
  while (coro.hasSuspendedCoroutines())
  {
    coro.co_consume();
  }
}

class FakeAwsElasticIaaS : public AwsBrainIaaS {
public:

  struct ExpectedCall {
    String bodyContains;
    long httpStatus = 200;
    bool transportOk = true;
    String response;
    bool exact = false;
  };

  TestSuite *suite = nullptr;
  Vector<ExpectedCall> expected = {};
  Vector<ExpectedCall> expectedIAM = {};
  uint32_t nextExpected = 0;
  uint32_t nextExpectedIAM = 0;
  String prepared;

protected:

  ProdigyHostTask<bool> sendElasticEC2Request(CoroutineStack *,
                                              const String& actionBody,
                                              String& response,
                                              String& failure,
                                              long *httpCode = nullptr, const PurchaseFence *purchase = nullptr) override
  {
    if (purchase && !purchase->consume("fixture/us-east-1"_ctv, "us-east-1"_ctv)) co_return false;
    response.clear();
    failure.clear();
    if (httpCode)
    {
      *httpCode = 0;
    }

    bool matched = nextExpected < expected.size();
    if (suite)
    {
      suite->expect(matched, "aws_expected_call_available");
    }
    if (matched == false)
    {
      failure.assign("unexpected aws request"_ctv);
      co_return false;
    }

    const ExpectedCall& call = expected[nextExpected++];
    String bodyText = {};
    bodyText.assign(actionBody);

    if (purchase)
    {
      // Compare the native field and its tag to the exact prepared digest.
      // Never print a launch body, even in a failed synthetic expectation.
      String native, mirror;
      native.append("&ClientToken="_ctv);
      native.append(prepared);
      native.append('&');
      mirror.append("&TagSpecification.1.Tag.3.Value="_ctv);
      mirror.append(prepared);
      suite->expect(prepared.size() == 64 && stringContains(bodyText, "Action=RunInstances&"_ctv) &&
                        stringContains(bodyText, "&LaunchTemplate.LaunchTemplateId=lt-1&"_ctv) &&
                        stringContains(bodyText, native) && stringContains(bodyText, mirror),
                    "aws_bound_submission_matches_prepared_request");
    }
    else if (suite && call.exact)
    {
      suite->expect(bodyText == call.bodyContains, "aws_observe_exact_request");
    }
    else if (suite)
    {
      const bool bodyMatches = call.bodyContains.size() == 0 || stringContains(bodyText, call.bodyContains);
      if (bodyMatches == false)
      {
        String expectedText = {};
        expectedText.assign(call.bodyContains);
        std::fprintf(stderr,
                     "AWS body mismatch: expected='%s' actual='%s'\n",
                     expectedText.c_str(),
                     bodyText.c_str());
      }
      suite->expect(bodyMatches, "aws_body_matches");
    }

    if (httpCode)
    {
      *httpCode = call.httpStatus;
    }
    response.assign(call.response);
    if (call.transportOk == false)
    {
      failure.assign("aws transport failed"_ctv);
      co_return false;
    }

    if (call.httpStatus < 200 || call.httpStatus >= 300)
    {
      if (awsExtractXMLValue(response, "Message", failure) == false)
      {
        failure.assign("aws request failed"_ctv);
      }
      co_return false;
    }

    co_return true;
  }

  ProdigyHostTask<bool> sendIAMRequest(CoroutineStack *,
                                       const String& actionBody,
                                       String& response,
                                       String& failure,
                                       long *httpCode = nullptr) override
  {
    response.clear();
    failure.clear();
    if (httpCode)
    {
      *httpCode = 0;
    }

    bool matched = nextExpectedIAM < expectedIAM.size();
    if (suite)
    {
      suite->expect(matched, "aws_expected_iam_call_available");
    }
    if (matched == false)
    {
      failure.assign("unexpected aws iam request"_ctv);
      co_return false;
    }

    const ExpectedCall& call = expectedIAM[nextExpectedIAM++];
    String bodyText = {};
    bodyText.assign(actionBody);

    if (suite)
    {
      suite->expect(call.bodyContains.size() == 0 || stringContains(bodyText, call.bodyContains), "aws_iam_body_matches");
    }

    if (httpCode)
    {
      *httpCode = call.httpStatus;
    }
    response.assign(call.response);
    if (call.transportOk == false)
    {
      failure.assign("aws iam transport failed"_ctv);
      co_return false;
    }

    if (call.httpStatus < 200 || call.httpStatus >= 300)
    {
      if (awsExtractXMLValue(response, "Message", failure) == false)
      {
        failure.assign("aws iam request failed"_ctv);
      }
      co_return false;
    }

    co_return true;
  }
};

class FakeAzureElasticIaaS : public AzureBrainIaaS {
public:

  struct ExpectedCall {
    String method;
    String urlContains;
    String bodyContains;
    long httpStatus = 200;
    bool transportOk = true;
    String response;
  };

  TestSuite *suite = nullptr;
  Vector<ExpectedCall> expected = {};
  uint32_t nextExpected = 0;

protected:

  ProdigyHostTask<bool> sendARMRaw(CoroutineStack *,
                                   MultiCurlClient::Method method,
                                   const String& url,
                                   const String *body,
                                   String& response,
                                   long *httpStatus,
                                   String& failure) override
  {
    response.clear();
    failure.clear();
    if (httpStatus)
    {
      *httpStatus = 0;
    }

    bool matched = nextExpected < expected.size();
    if (suite)
    {
      suite->expect(matched, "azure_expected_call_available");
    }
    if (matched == false)
    {
      failure.assign("unexpected azure request"_ctv);
      co_return false;
    }

    const ExpectedCall& call = expected[nextExpected++];
    String methodText = {};
    switch (method)
    {
      case MultiCurlClient::Method::get: methodText.assign("GET"_ctv); break;
      case MultiCurlClient::Method::head: methodText.assign("HEAD"_ctv); break;
      case MultiCurlClient::Method::post: methodText.assign("POST"_ctv); break;
      case MultiCurlClient::Method::put: methodText.assign("PUT"_ctv); break;
      case MultiCurlClient::Method::patch: methodText.assign("PATCH"_ctv); break;
      case MultiCurlClient::Method::delete_: methodText.assign("DELETE"_ctv); break;
    }
    String urlText = {};
    urlText.assign(url);
    String bodyText = {};
    if (body != nullptr)
    {
      bodyText.assign(*body);
    }

    if (suite)
    {
      suite->expect(methodText == call.method, "azure_method_matches");
      suite->expect(call.urlContains.size() == 0 || stringContains(urlText, call.urlContains), "azure_url_matches");
      suite->expect(call.bodyContains.size() == 0 || stringContains(bodyText, call.bodyContains), "azure_body_matches");
    }

    if (httpStatus)
    {
      *httpStatus = call.httpStatus;
    }
    response.assign(call.response);
    if (call.transportOk == false)
    {
      failure.assign("azure transport failed"_ctv);
      co_return false;
    }

    co_return true;
  }
};

static void testAwsParseProcessCredentialMaterial(TestSuite& suite)
{
  AwsCredentialMaterial credential = {};
  String failure = {};
  bool ok = parseAwsCredentialMaterial(
      "{\"Version\":1,\"AccessKeyId\":\"ASIAEXAMPLE\",\"SecretAccessKey\":\"secret\",\"SessionToken\":\"session\",\"Expiration\":\"2026-03-22T22:01:11+00:00\"}"_ctv,
      credential,
      &failure);

  suite.expect(ok, "aws_parse_process_credential_material_success");
  suite.expect(failure.size() == 0, "aws_parse_process_credential_material_no_error");
  suite.expect(credential.accessKeyID() == "ASIAEXAMPLE"_ctv, "aws_parse_process_credential_material_access_key");
  suite.expect(credential.secretAccessKey() == "secret"_ctv, "aws_parse_process_credential_material_secret_key");
  suite.expect(credential.sessionToken() == "session"_ctv, "aws_parse_process_credential_material_session_token");
  suite.expect(credential.expirationMs() > 0, "aws_parse_process_credential_material_expiration");
}

static void testAwsParseMetadataCredentialMaterial(TestSuite& suite)
{
  AwsCredentialMaterial credential = {};
  String failure = {};
  bool ok = parseAwsCredentialMaterial(
      "{\"Code\":\"Success\",\"AccessKeyId\":\"ASIAEXAMPLE\",\"SecretAccessKey\":\"secret\",\"Token\":\"metadata-session\",\"Expiration\":\"2026-03-22T22:01:11Z\"}"_ctv,
      credential,
      &failure);

  suite.expect(ok, "aws_parse_metadata_credential_material_success");
  suite.expect(failure.size() == 0, "aws_parse_metadata_credential_material_no_error");
  suite.expect(credential.accessKeyID() == "ASIAEXAMPLE"_ctv, "aws_parse_metadata_credential_material_access_key");
  suite.expect(credential.secretAccessKey() == "secret"_ctv, "aws_parse_metadata_credential_material_secret_key");
  suite.expect(credential.sessionToken() == "metadata-session"_ctv, "aws_parse_metadata_credential_material_session_token");
  suite.expect(credential.expirationMs() > 0, "aws_parse_metadata_credential_material_expiration");
}

static void testAwsPreflightRequiresInstanceProfile(TestSuite& suite)
{
  FakeAwsElasticIaaS aws = {};
  ProdigyRuntimeEnvironmentConfig runtime = {};
  runtime.kind = ProdigyEnvironmentKind::aws;
  runtime.providerScope = "us-east-1"_ctv;
  runtime.providerCredentialMaterial = "{\"accessKeyId\":\"a\",\"secretAccessKey\":\"b\"}"_ctv;
  aws.configureRuntimeEnvironment(runtime);

  MachineConfig config = {};
  config.kind = MachineConfig::MachineKind::vm;
  config.vmImageURI = "ami-123"_ctv;
  config.providerMachineType = "t3.micro"_ctv;
  BrainIaaSClusterCreatePreflight preflight = {};
  preflight.configs.push_back(config);

  String error = {};
  runClusterCreatePreflight(aws, preflight, error);
  suite.expect(error.size() > 0, "aws_preflight_requires_instance_profile_rejected");
  suite.expect(stringContains(error, "instanceProfile"_ctv), "aws_preflight_requires_instance_profile_reason");
}

static void scriptAwsBootstrapPlacement(FakeAwsElasticIaaS& aws)
{
  FakeAwsElasticIaaS::ExpectedCall call = {};
  call.bodyContains = "Action=DescribeVpcs"_ctv;
  call.response = "<DescribeVpcsResponse><vpcSet><item><vpcId>vpc-1</vpcId><isDefault>true</isDefault></item></vpcSet></DescribeVpcsResponse>"_ctv;
  aws.expected.push_back(call);

  call = {};
  call.bodyContains = "Action=DescribeSubnets"_ctv;
  call.response = "<DescribeSubnetsResponse><subnetSet><item><subnetId>subnet-1</subnetId><availabilityZone>us-east-1a</availabilityZone><defaultForAz>true</defaultForAz></item></subnetSet></DescribeSubnetsResponse>"_ctv;
  aws.expected.push_back(call);

  call = {};
  call.bodyContains = "Action=DescribeSecurityGroups"_ctv;
  call.response = "<DescribeSecurityGroupsResponse><securityGroupInfo><item><groupId>sg-1</groupId></item></securityGroupInfo></DescribeSecurityGroupsResponse>"_ctv;
  aws.expected.push_back(call);
}

static void testAwsFailedLaunchDoesNotResubmit(TestSuite& suite)
{
  for (bool transportOk : {false, true})
  {
    FakeAwsElasticIaaS aws = {};
    aws.suite = &suite;
    ProdigyRuntimeEnvironmentConfig runtime = {};
    runtime.kind = ProdigyEnvironmentKind::aws;
    runtime.aws.bootstrapLaunchTemplateName = "fixture"_ctv;
    runtime.aws.bootstrapLaunchTemplateVersion = "1"_ctv;
    aws.configureRuntimeEnvironment(runtime);
    scriptAwsBootstrapPlacement(aws);
    aws.expected.push_back({"Action=AuthorizeSecurityGroupIngress"_ctv, 200, true, {}});
    aws.expected.push_back({"Action=AuthorizeSecurityGroupIngress"_ctv, 200, true, {}});
    aws.expected.push_back({"Action=DescribeLaunchTemplates"_ctv, 200, true,
                            "<launchTemplateSet><item><launchTemplateId>lt-1</launchTemplateId></item></launchTemplateSet>"_ctv});
    // Neither an error body nor a tag-only inventory match proves ownership.
    aws.expected.push_back({"Action=RunInstances"_ctv, 503, transportOk,
                            "<instancesSet><item><instanceId>i-unowned</instanceId></item></instancesSet>"_ctv});
    aws.expected.push_back({"Filter.1.Name=tag%3Aprodigy_launch_token"_ctv, 200, true,
                            "<instancesSet><item><instanceId>i-other</instanceId></item></instancesSet>"_ctv});

    MachineConfig config = {};
    config.kind = MachineConfig::MachineKind::vm;
    config.slug = "fixture"_ctv;
    config.vmImageURI = "ami-123"_ctv;
    config.providerMachineType = "t3.micro"_ctv;
    CoroutineStack stack = {};
    BrainIaaSProvisioningCall call{0x1234, 7, 0};
    bytell_hash_set<Machine *> machines;
    String failure;
    aws.spinMachinesForCall(call, &stack, MachineLifetime::ondemand, config, 1, false, machines, failure);
    suite.expect(!stack.hasSuspendedCoroutines() && !call.settled() && machines.empty() &&
                     aws.nextExpected == aws.expected.size() && stringContains(failure, "reconciliation inconclusive"_ctv),
                 "aws_failed_purchase_holds_after_one_create_and_inventory_only");
  }
}

static void testAwsBoundPurchase(TestSuite& suite)
{
  enum class Scenario { accept, reject, lostAuthority };
  for (Scenario scenario : {Scenario::accept, Scenario::reject, Scenario::lostAuthority})
  {
    FakeAwsElasticIaaS aws;
    aws.suite = &suite;
    ProdigyRuntimeEnvironmentConfig runtime = {};
    runtime.kind = ProdigyEnvironmentKind::aws;
    runtime.providerScope = "fixture/us-east-1"_ctv;
    runtime.aws.bootstrapLaunchTemplateName = "fixture"_ctv;
    runtime.aws.bootstrapLaunchTemplateVersion = "1"_ctv;
    aws.configureRuntimeEnvironment(runtime);
    CoroutineStack stack = {};
    bytell_hash_set<Machine *> machines;
    String failure;
    // Resolve the configured region without any metadata or credential calls.
    aws.expected.push_back({"Action=DescribeInstances"_ctv, 200, true,
                            "<DescribeInstancesResponse><reservationSet/></DescribeInstancesResponse>"_ctv});
    aws.getMachines(&stack, "us-east-1"_ctv, machines, failure);
    suite.expect(!stack.hasSuspendedCoroutines() && failure.empty() && machines.empty() &&
                     aws.nextExpected == 1, "aws_bound_fixture_region");
    scriptAwsBootstrapPlacement(aws);
    aws.expected.push_back({"Action=AuthorizeSecurityGroupIngress"_ctv, 200, true, {}});
    aws.expected.push_back({"Action=AuthorizeSecurityGroupIngress"_ctv, 200, true, {}});
    aws.expected.push_back({"Action=DescribeLaunchTemplates"_ctv, 200, true,
                            "<launchTemplateSet><item><launchTemplateId>lt-1</launchTemplateId></item></launchTemplateSet>"_ctv});
    MachineConfig config = {};
    config.kind = MachineConfig::MachineKind::vm;
    config.slug = "fixture"_ctv;
    config.vmImageURI = "ami-123"_ctv;
    config.providerMachineType = "t3.micro"_ctv;
    struct Progress : BrainIaaSMachineProvisioningProgressSink {
      uint32_t accepted = 0, ready = 0;
      void reportMachineProvisioningAccepted(const String& id) override { accepted += id == "i-fixture"_ctv; }
      void reportMachineProvisioned(const Machine&) override { ++ready; }
      void reportMachineProvisioningProgress(const Vector<MachineProvisioningProgress>&) override {}
    } progress;
    BrainIaaSProvisioningCall call{0x1234, 7, 0, &progress};
    unsigned saved = 0, validated = 0;
    call.bindPurchase(stack, [&](const auto& attempts, auto receipt) {
      ++saved;
      const bool shape = attempts.size() == 1 && attempts.front().ordinal == 0 && attempts.front().count == 1 &&
                         attempts.front().provider == "aws"_ctv && attempts.front().scope == runtime.providerScope &&
                         attempts.front().account.empty() && attempts.front().instruction.region == "us-east-1"_ctv &&
                         attempts.front().requestIdentity.size() == 64 && aws.nextExpected == aws.expected.size();
      suite.expect(shape, "aws_bound_single_batch_before_dispatch");
      if (!shape) { receipt(false); return; }
      aws.prepared = attempts.front().requestIdentity;
      if (scenario == Scenario::accept)
      {
        String reply;
        reply.append("<RunInstancesResponse><instancesSet><item><instanceId>i-fixture</instanceId><clientToken>"_ctv);
        reply.append(aws.prepared);
        reply.append("</clientToken></item></instancesSet></RunInstancesResponse>"_ctv);
        aws.expected.push_back({"Action=RunInstances"_ctv, 200, true, reply});
        // End before readiness checks. A conflicting inventory cannot start a machine.
        aws.expected.push_back({"Action=DescribeInstances"_ctv, 200, true,
          "<DescribeInstancesResponse><reservationSet><item><instancesSet><item><instanceId>i-fixture</instanceId>"
          "<clientToken>different</clientToken><instanceType>t3.micro</instanceType><instanceState><name>pending</name></instanceState>"
          "<placement><availabilityZone>us-east-1a</availabilityZone></placement></item></instancesSet></item>"
          "</reservationSet></DescribeInstancesResponse>"_ctv});
      }
      receipt(scenario != Scenario::reject);
    }, [&] { ++validated; return scenario != Scenario::lostAuthority; });
    aws.spinMachinesForCall(call, &stack, MachineLifetime::ondemand, config, 1, false, machines, failure);
    const bool sent = scenario == Scenario::accept;
    suite.expect(!stack.hasSuspendedCoroutines() && !failure.empty() && !call.settled() && machines.empty() &&
                     saved == 1 && validated == unsigned(scenario != Scenario::reject) &&
                     call.purchaseIssued() == sent && progress.accepted == unsigned(sent) && !progress.ready &&
                     aws.nextExpected == aws.expected.size() && !call.takePurchasePermit(0),
                 "aws_bound_issue_once_or_hold");
  }
}

static void testAwsPreflightChecksProfileAndDryRuns(TestSuite& suite)
{
  FakeAwsElasticIaaS aws = {};
  aws.suite = &suite;

  ProdigyRuntimeEnvironmentConfig runtime = {};
  runtime.kind = ProdigyEnvironmentKind::aws;
  runtime.providerScope = "us-east-1"_ctv;
  runtime.providerCredentialMaterial = "{\"accessKeyId\":\"a\",\"secretAccessKey\":\"b\"}"_ctv;
  runtime.aws.instanceProfileName = "prodigy-controller-profile"_ctv;
  aws.configureRuntimeEnvironment(runtime);

  FakeAwsElasticIaaS::ExpectedCall call = {};
  call.bodyContains = "Action=GetInstanceProfile"_ctv;
  call.response = "<GetInstanceProfileResponse><InstanceProfile><InstanceProfileName>prodigy-controller-profile</InstanceProfileName></InstanceProfile></GetInstanceProfileResponse>"_ctv;
  aws.expectedIAM.push_back(call);

  call = {};
  call.bodyContains = "Action=DescribeInstances"_ctv;
  call.response = "<DescribeInstancesResponse><reservationSet/></DescribeInstancesResponse>"_ctv;
  aws.expected.push_back(call);

  scriptAwsBootstrapPlacement(aws);

  call = {};
  call.bodyContains = "Action=AuthorizeSecurityGroupIngress"_ctv;
  call.httpStatus = 412;
  call.response = "<Response><Errors><Error><Code>DryRunOperation</Code><Message>Request would have succeeded, but DryRun flag is set.</Message></Error></Errors></Response>"_ctv;
  aws.expected.push_back(call);

  call = {};
  call.bodyContains = "IpPermissions.1.IpProtocol=-1"_ctv;
  call.httpStatus = 412;
  call.response = "<Response><Errors><Error><Code>DryRunOperation</Code><Message>Request would have succeeded, but DryRun flag is set.</Message></Error></Errors></Response>"_ctv;
  aws.expected.push_back(call);

  call = {};
  call.bodyContains = "Action=CreateLaunchTemplate"_ctv;
  call.httpStatus = 412;
  call.response = "<Response><Errors><Error><Code>DryRunOperation</Code><Message>Request would have succeeded, but DryRun flag is set.</Message></Error></Errors></Response>"_ctv;
  aws.expected.push_back(call);

  call = {};
  call.bodyContains = "Action=DescribeLaunchTemplates"_ctv;
  call.response = "<DescribeLaunchTemplatesResponse><launchTemplateSet/></DescribeLaunchTemplatesResponse>"_ctv;
  aws.expected.push_back(call);

  call = {};
  call.bodyContains = "Action=RunInstances"_ctv;
  call.httpStatus = 412;
  call.response = "<Response><Errors><Error><Code>DryRunOperation</Code><Message>Request would have succeeded, but DryRun flag is set.</Message></Error></Errors></Response>"_ctv;
  aws.expected.push_back(call);

  MachineConfig config = {};
  config.kind = MachineConfig::MachineKind::vm;
  config.vmImageURI = "ami-123"_ctv;
  config.providerMachineType = "t3.micro"_ctv;
  BrainIaaSClusterCreatePreflight preflight = {};
  preflight.configs.push_back(config);

  String error = {};
  runClusterCreatePreflight(aws, preflight, error);
  suite.expect(error.size() == 0, "aws_preflight_profile_and_dryruns_success");
  suite.expect(aws.nextExpectedIAM == aws.expectedIAM.size(), "aws_preflight_profile_and_dryruns_consumed_iam_calls");
  suite.expect(aws.nextExpected == aws.expected.size(), "aws_preflight_profile_and_dryruns_consumed_ec2_calls");
}

static void testAwsPreflightListsDryRunFailures(TestSuite& suite)
{
  FakeAwsElasticIaaS aws = {};
  aws.suite = &suite;

  ProdigyRuntimeEnvironmentConfig runtime = {};
  runtime.kind = ProdigyEnvironmentKind::aws;
  runtime.providerScope = "us-east-1"_ctv;
  runtime.providerCredentialMaterial = "{\"accessKeyId\":\"a\",\"secretAccessKey\":\"b\"}"_ctv;
  runtime.aws.instanceProfileName = "prodigy-controller-profile"_ctv;
  aws.configureRuntimeEnvironment(runtime);

  FakeAwsElasticIaaS::ExpectedCall call = {};
  call.bodyContains = "Action=GetInstanceProfile"_ctv;
  call.response = "<GetInstanceProfileResponse><InstanceProfile><InstanceProfileName>prodigy-controller-profile</InstanceProfileName></InstanceProfile></GetInstanceProfileResponse>"_ctv;
  aws.expectedIAM.push_back(call);

  call = {};
  call.bodyContains = "Action=DescribeInstances"_ctv;
  call.response = "<DescribeInstancesResponse><reservationSet/></DescribeInstancesResponse>"_ctv;
  aws.expected.push_back(call);

  scriptAwsBootstrapPlacement(aws);

  call = {};
  call.bodyContains = "Action=AuthorizeSecurityGroupIngress"_ctv;
  call.httpStatus = 403;
  call.response = "<Response><Errors><Error><Message>ssh ingress unauthorized</Message></Error></Errors></Response>"_ctv;
  aws.expected.push_back(call);

  call = {};
  call.bodyContains = "IpPermissions.1.IpProtocol=-1"_ctv;
  call.httpStatus = 403;
  call.response = "<Response><Errors><Error><Message>mesh ingress unauthorized</Message></Error></Errors></Response>"_ctv;
  aws.expected.push_back(call);

  call = {};
  call.bodyContains = "Action=CreateLaunchTemplate"_ctv;
  call.httpStatus = 403;
  call.response = "<Response><Errors><Error><Message>template create unauthorized</Message></Error></Errors></Response>"_ctv;
  aws.expected.push_back(call);

  call = {};
  call.bodyContains = "Action=DescribeLaunchTemplates"_ctv;
  call.response = "<DescribeLaunchTemplatesResponse><launchTemplateSet/></DescribeLaunchTemplatesResponse>"_ctv;
  aws.expected.push_back(call);

  call = {};
  call.bodyContains = "Action=RunInstances"_ctv;
  call.httpStatus = 403;
  call.response = "<Response><Errors><Error><Message>run unauthorized</Message></Error></Errors></Response>"_ctv;
  aws.expected.push_back(call);

  MachineConfig config = {};
  config.kind = MachineConfig::MachineKind::vm;
  config.vmImageURI = "ami-123"_ctv;
  config.providerMachineType = "t3.micro"_ctv;
  BrainIaaSClusterCreatePreflight preflight = {};
  preflight.configs.push_back(config);

  String error = {};
  runClusterCreatePreflight(aws, preflight, error);
  suite.expect(error.size() > 0, "aws_preflight_dryrun_failures_rejected");
  suite.expect(stringContains(error, "AuthorizeSecurityGroupIngress(ssh)"_ctv), "aws_preflight_dryrun_failures_lists_ssh");
  suite.expect(stringContains(error, "AuthorizeSecurityGroupIngress(mesh)"_ctv), "aws_preflight_dryrun_failures_lists_mesh");
  suite.expect(stringContains(error, "CreateLaunchTemplate"_ctv), "aws_preflight_dryrun_failures_lists_template_create");
  suite.expect(stringContains(error, "RunInstances"_ctv), "aws_preflight_dryrun_failures_lists_run");
  suite.expect(aws.nextExpectedIAM == aws.expectedIAM.size(), "aws_preflight_dryrun_failures_consumed_iam_calls");
  suite.expect(aws.nextExpected == aws.expected.size(), "aws_preflight_dryrun_failures_consumed_ec2_calls");
}

static void testGcpPreflightRequiresServiceAccount(TestSuite& suite)
{
  GcpBrainIaaS gcp = {};

  ProdigyRuntimeEnvironmentConfig runtime = {};
  runtime.kind = ProdigyEnvironmentKind::gcp;
  runtime.providerScope = "projects/test-project/zones/us-central1-a"_ctv;
  runtime.providerCredentialMaterial = "test-token"_ctv;
  gcp.configureRuntimeEnvironment(runtime);

  MachineConfig config = {};
  config.kind = MachineConfig::MachineKind::vm;
  config.vmImageURI = "projects/debian-cloud/global/images/family/debian-12"_ctv;
  config.providerMachineType = "e2-small"_ctv;
  BrainIaaSClusterCreatePreflight preflight = {};
  preflight.configs.push_back(config);

  String error = {};
  runClusterCreatePreflight(gcp, preflight, error);
  suite.expect(error.size() > 0, "gcp_preflight_requires_service_account_rejected");
  suite.expect(stringContains(error, "serviceAccountEmail"_ctv), "gcp_preflight_requires_service_account_reason");
}

static void testAzurePreflightRequiresManagedIdentity(TestSuite& suite)
{
  FakeAzureElasticIaaS azure = {};

  ProdigyRuntimeEnvironmentConfig runtime = {};
  runtime.kind = ProdigyEnvironmentKind::azure;
  runtime.providerScope = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Network/locations/eastus"_ctv;
  runtime.providerCredentialMaterial = "test-token"_ctv;
  azure.configureRuntimeEnvironment(runtime);

  MachineConfig config = {};
  config.kind = MachineConfig::MachineKind::vm;
  config.vmImageURI = "Canonical:ubuntu-24_04-lts:server:latest"_ctv;
  config.providerMachineType = "Standard_B1s"_ctv;
  BrainIaaSClusterCreatePreflight preflight = {};
  preflight.configs.push_back(config);

  String error = {};
  runClusterCreatePreflight(azure, preflight, error);
  suite.expect(error.size() > 0, "azure_preflight_requires_identity_rejected");
  suite.expect(stringContains(error, "managedIdentity"_ctv), "azure_preflight_requires_identity_reason");
}

static void testAzurePreflightChecksPermissions(TestSuite& suite)
{
  FakeAzureElasticIaaS azure = {};
  azure.suite = &suite;

  ProdigyRuntimeEnvironmentConfig runtime = {};
  runtime.kind = ProdigyEnvironmentKind::azure;
  runtime.providerScope = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Network/locations/eastus"_ctv;
  runtime.providerCredentialMaterial = "test-token"_ctv;
  azure.configureRuntimeEnvironment(runtime);

  FakeAzureElasticIaaS::ExpectedCall call = {};
  call.method = "GET"_ctv;
  call.urlContains = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Authorization/permissions?api-version=2022-04-01"_ctv;
  call.response = "{\"value\":[{\"actions\":[\"*\"],\"notActions\":[]}]}"_ctv;
  azure.expected.push_back(call);

  MachineConfig config = {};
  config.kind = MachineConfig::MachineKind::vm;
  config.vmImageURI = "Canonical:ubuntu-24_04-lts:server:latest"_ctv;
  config.providerMachineType = "Standard_B1s"_ctv;
  BrainIaaSClusterCreatePreflight preflight = {};
  preflight.azureManagedIdentityResourceID = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/prodigy-controller"_ctv;
  preflight.configs.push_back(config);

  String error = {};
  runClusterCreatePreflight(azure, preflight, error);
  suite.expect(error.size() == 0, "azure_preflight_permissions_success");
  suite.expect(azure.nextExpected == azure.expected.size(), "azure_preflight_permissions_consumed_calls");
}

static void testAzurePreflightHonorsNotActions(TestSuite& suite)
{
  FakeAzureElasticIaaS azure = {};
  azure.suite = &suite;

  ProdigyRuntimeEnvironmentConfig runtime = {};
  runtime.kind = ProdigyEnvironmentKind::azure;
  runtime.providerScope = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Network/locations/eastus"_ctv;
  runtime.providerCredentialMaterial = "test-token"_ctv;
  azure.configureRuntimeEnvironment(runtime);

  FakeAzureElasticIaaS::ExpectedCall call = {};
  call.method = "GET"_ctv;
  call.urlContains = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Authorization/permissions?api-version=2022-04-01"_ctv;
  call.response = "{\"value\":[{\"actions\":[\"*\"],\"notActions\":[\"Microsoft.Authorization/*/write\"]}]}"_ctv;
  azure.expected.push_back(call);

  MachineConfig config = {};
  config.kind = MachineConfig::MachineKind::vm;
  config.vmImageURI = "Canonical:ubuntu-24_04-lts:server:latest"_ctv;
  config.providerMachineType = "Standard_B1s"_ctv;
  BrainIaaSClusterCreatePreflight preflight = {};
  preflight.azureManagedIdentityResourceID = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/prodigy-controller"_ctv;
  preflight.configs.push_back(config);

  String error = {};
  runClusterCreatePreflight(azure, preflight, error);
  suite.expect(error.size() > 0, "azure_preflight_not_actions_rejected");
  suite.expect(stringContains(error, "roleAssignments/write"_ctv), "azure_preflight_not_actions_reason");
  suite.expect(azure.nextExpected == azure.expected.size(), "azure_preflight_not_actions_consumed_calls");
}

static void testAzurePreflightListsMissingPermissions(TestSuite& suite)
{
  FakeAzureElasticIaaS azure = {};
  azure.suite = &suite;

  ProdigyRuntimeEnvironmentConfig runtime = {};
  runtime.kind = ProdigyEnvironmentKind::azure;
  runtime.providerScope = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Network/locations/eastus"_ctv;
  runtime.providerCredentialMaterial = "test-token"_ctv;
  azure.configureRuntimeEnvironment(runtime);

  FakeAzureElasticIaaS::ExpectedCall call = {};
  call.method = "GET"_ctv;
  call.urlContains = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Authorization/permissions?api-version=2022-04-01"_ctv;
  call.response = "{\"value\":[{\"actions\":[\"Microsoft.Compute/virtualMachines/read\"],\"notActions\":[]}]}"_ctv;
  azure.expected.push_back(call);

  MachineConfig config = {};
  config.kind = MachineConfig::MachineKind::vm;
  config.vmImageURI = "Canonical:ubuntu-24_04-lts:server:latest"_ctv;
  config.providerMachineType = "Standard_B1s"_ctv;
  BrainIaaSClusterCreatePreflight preflight = {};
  preflight.azureManagedIdentityResourceID = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/prodigy-controller"_ctv;
  preflight.configs.push_back(config);

  String error = {};
  runClusterCreatePreflight(azure, preflight, error);
  suite.expect(error.size() > 0, "azure_preflight_missing_permissions_rejected");
  suite.expect(stringContains(error, "Microsoft.Authorization/roleAssignments/write"_ctv), "azure_preflight_missing_permissions_lists_role_assignment_write");
  suite.expect(stringContains(error, "Microsoft.Compute/virtualMachines/write"_ctv), "azure_preflight_missing_permissions_lists_vm_write");
  suite.expect(stringContains(error, "Microsoft.Network/virtualNetworks/write"_ctv), "azure_preflight_missing_permissions_lists_vnet_write");
  suite.expect(azure.nextExpected == azure.expected.size(), "azure_preflight_missing_permissions_consumed_calls");
}

static void testUnprovenElasticProvidersFailClosed(TestSuite& suite)
{
  FakeAwsElasticIaaS aws;
  FakeAzureElasticIaaS azure;
  suite.expect(aws.supportsTransactionalElasticAddresses() == false,
               "aws_transactional_elastic_addresses_fail_closed");
  suite.expect(azure.supportsTransactionalElasticAddresses() == false,
               "azure_transactional_elastic_addresses_fail_closed");
}

static void testAwsInventoryCompleteness(TestSuite& suite)
{
  const String empty = "<DescribeInstancesResponse><reservationSet/></DescribeInstancesResponse>"_ctv;
  const String row = "<item><metadata><instanceId>i-other</instanceId><instanceType>other</instanceType>"
                     "<availabilityZone>elsewhere</availabilityZone></metadata><instanceId>i-a</instanceId><instanceType>type-a</instanceType>"
                     "<instanceState><name>running</name></instanceState>"
                     "<placement><availabilityZone>test-a</availabilityZone></placement></item>"_ctv;
  auto page = [&](const String& tail, const String& continuation)
  {
    String xml;
    xml.append("<DescribeInstancesResponse><reservationSet><item><instancesSet>"_ctv);
    xml.append(row);
    xml.append(tail);
    xml.append("</instancesSet></item></reservationSet>"_ctv);
    xml.append(continuation);
    xml.append("</DescribeInstancesResponse>"_ctv);
    return xml;
  };
  auto check = [&](const String& first, const String& second, bool success, uint32_t count, const char *label)
  {
    FakeAwsElasticIaaS aws = {};
    aws.suite = &suite;
    aws.expected.push_back({"Action=DescribeInstances"_ctv, 200, true, first});
    if (!second.empty()) aws.expected.push_back({"NextToken=more"_ctv, 200, true, second});
    CoroutineStack coro = {};
    bytell_hash_set<Machine *> machines;
    String failure;
    aws.getMachines(&coro, {}, machines, failure);
    while (coro.hasSuspendedCoroutines()) coro.co_consume();
    suite.expect(failure.empty() == success && machines.size() == count &&
                     aws.nextExpected == aws.expected.size(), label);
    for (Machine *machine : machines)
    {
      suite.expect(machine->cloudID == "i-a"_ctv && machine->type == "type-a"_ctv && machine->zone == "test-a"_ctv,
                   "aws_inventory_uses_direct_identity");
      delete machine;
    }
  };
  const String expected = "fixture-native"_ctv;
  auto matches = [&](const String& echo, bool launch)
  {
    String xml;
    if (launch) xml.append("<RunInstancesResponse><instancesSet><item>"_ctv);
    else xml.append("<DescribeInstancesResponse><reservationSet><item><instancesSet><item>"_ctv);
    xml.append("<instanceId>i-a</instanceId><instanceType>type-a</instanceType><instanceState><name>running</name></instanceState>"
               "<placement><availabilityZone>test-a</availabilityZone></placement>"_ctv);
    xml.append(echo);
    if (launch) xml.append("</item></instancesSet></RunInstancesResponse>"_ctv);
    else xml.append("</item></instancesSet></item></reservationSet></DescribeInstancesResponse>"_ctv);
    AwsInstanceInventory inventory;
    inventory.launchResponse = launch;
    inventory.expectedToken = &expected;
    Vector<String> blocks;
    return awsCollectSetItemBlocks(xml, "instancesSet", blocks, &inventory) && inventory.identities.size() == 1;
  };
  for (bool launch : {false, true})
  {
    suite.expect(matches("<clientToken>fixture-native</clientToken>"_ctv, launch), "aws_native_echo");
    suite.expect(!matches("<clientToken>other</clientToken>"_ctv, launch), "aws_wrong_native_echo");
    suite.expect(!matches("<clientToken>fixture-native</clientToken><clientToken>fixture-native</clientToken>"_ctv, launch),
                 "aws_duplicate_native_echo");
    suite.expect(matches({}, launch) == launch, "aws_inventory_requires_native_echo");
  }
  suite.expect(!matches("<metadata><clientToken>fixture-native</clientToken></metadata>"_ctv, false),
               "aws_nested_echo_is_not_native");
  const String more = page({}, "<nextToken>more</nextToken>"_ctv);
  check(empty, {}, true, 0, "aws_inventory_empty");
  check(more, empty, true, 1, "aws_inventory_complete");
  check(page({}, "<nextToken>more"_ctv), {}, false, 0, "aws_inventory_truncated_token");
  check(more, page("<item>"_ctv, {}), false, 0, "aws_inventory_partial_later_page");
  check(more, page({}, {}), false, 0, "aws_inventory_duplicate_across_pages");
}

static void testAwsPurchaseObservation(TestSuite& suite)
{
  ProdigyPurchaseAttempt attempt = {};
  attempt.operationID = 7;
  attempt.clusterUUID = 0x1234;
  attempt.provider = "aws"_ctv;
  attempt.scope = "fixture/us-east-1"_ctv;
  attempt.requestIdentity = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"_ctv;
  attempt.count = attempt.instruction.count = 2;
  attempt.instruction.kind = MachineConfig::MachineKind::vm;
  attempt.instruction.cloud.schema = "fixture"_ctv;
  attempt.instruction.region = "us-east-1"_ctv;
  attempt.instruction.cloud.providerMachineType = "t3.micro"_ctv;
  auto page = [&](const String& id, const String& token, const String& state, bool more,
                  const String& zone = "us-east-1a"_ctv, const String& plan = "t3.micro"_ctv) {
    String xml;
    xml.append("<DescribeInstancesResponse><reservationSet><item><instancesSet><item><instanceId>"_ctv);
    xml.append(id);
    xml.append("</instanceId><instanceType>"_ctv);
    xml.append(plan);
    xml.append("</instanceType><placement><availabilityZone>"_ctv);
    xml.append(zone);
    xml.append("</availabilityZone></placement><instanceState><name>"_ctv);
    xml.append(state);
    xml.append("</name></instanceState>"_ctv);
    if (!token.empty())
    {
      xml.append("<clientToken>"_ctv);
      xml.append(token);
      xml.append("</clientToken>"_ctv);
    }
    xml.append("</item></instancesSet></item></reservationSet>"_ctv);
    if (more) xml.append("<nextToken>more</nextToken>"_ctv);
    xml.append("</DescribeInstancesResponse>"_ctv);
    return xml;
  };
  const auto& token = attempt.requestIdentity;
  const String first = page("i-a"_ctv, token, "pending"_ctv, true);
  const String last = page("i-b"_ctv, token, "running"_ctv, false);
  const String empty = "<DescribeInstancesResponse><reservationSet/></DescribeInstancesResponse>"_ctv;
  auto check = [&](const String& one, const String& two, bool success, const char *label,
                   const String& lastState = "running"_ctv) {
    FakeAwsElasticIaaS aws;
    aws.suite = &suite;
    ProdigyRuntimeEnvironmentConfig runtime = {};
    runtime.kind = ProdigyEnvironmentKind::aws;
    runtime.providerScope = "fixture/us-east-1"_ctv;
    aws.configureRuntimeEnvironment(runtime);
    String query;
    query.append("Action=DescribeInstances&Version=2016-11-15&Filter.1.Name=client-token&Filter.1.Value.1="_ctv);
    query.append(token);
    if (!one.empty()) aws.expected.push_back({query, 200, true, one, true});
    if (!two.empty())
    {
      query.append("&NextToken=more"_ctv);
      aws.expected.push_back({query, 200, true, two, true});
    }
    CoroutineStack coro = {};
    std::vector<BrainIaaS::AccountAllocation> rows(1);
    String failure = "incomplete"_ctv;
    aws.observePurchase(&coro, attempt, rows, failure);
    while (coro.hasSuspendedCoroutines()) coro.co_consume();
    bool ok = aws.nextExpected == aws.expected.size() && failure.empty() == success;
    if (success)
    {
      ok = ok && rows.size() == 2 && rows[0].cloudID == "i-a"_ctv && rows[1].cloudID == "i-b"_ctv &&
           rows[0].stateName == "pending"_ctv && rows[1].stateName == lastState;
      for (const auto& row : rows)
        ok = ok && row.kind == attempt.instruction.kind && row.region == attempt.instruction.region &&
             row.plan == attempt.instruction.cloud.providerMachineType && row.launchToken == token &&
             row.requestIdentity.empty();
    }
    else ok = ok && rows.empty();
    suite.expect(ok, label);
  };
  check(first, last, true, "aws_observe_complete_native_batch");
  check(first, page("i-b"_ctv, token, "terminated"_ctv, false), true, "aws_observe_preserves_terminated", "terminated"_ctv);
  check(empty, {}, false, "aws_observe_eventual_empty_inconclusive");
  check(first, empty, false, "aws_observe_partial_batch_inconclusive");
  check(first, page("i-a"_ctv, token, "running"_ctv, false), false, "aws_observe_duplicate_id");
  check(first, page("i-b"_ctv, {}, "running"_ctv, false), false, "aws_observe_missing_token");
  check(first, page("i-b"_ctv, "other"_ctv, "running"_ctv, false), false, "aws_observe_foreign_token");
  check(first, page("i-b"_ctv, token, "unknown"_ctv, false), false, "aws_observe_invalid_state");
  check(first, page("i-b"_ctv, token, "running"_ctv, false, "us-west-2a"_ctv), false, "aws_observe_foreign_zone");
  check(first, page("i-b"_ctv, token, "running"_ctv, false, "us-east-1a"_ctv, "other"_ctv), false, "aws_observe_foreign_plan");
  check(first, "<DescribeInstancesResponse>"_ctv, false, "aws_observe_malformed_second_page");
  check(first, page("i-b"_ctv, token, "running"_ctv, false, "us-east-10a"_ctv), false, "aws_observe_region_prefix");
  attempt.count = attempt.instruction.count = 1;
  check(first, last, false, "aws_observe_overfull_batch");
  attempt.scope = "other/us-east-1"_ctv;
  check({}, {}, false, "aws_observe_changed_scope_before_read");
}

int main(void)
{
  TestSuite suite = {};

  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only && std::strcmp(only, "aws-observe-purchase") == 0)
  {
    testAwsPurchaseObservation(suite);
    std::fprintf(stderr, "SUMMARY: failed=%d\n", suite.failed);
    return suite.failed == 0 ? 0 : 1;
  }

  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only && std::strcmp(only, "aws-failed-purchase") == 0)
  {
    testAwsFailedLaunchDoesNotResubmit(suite);
    testAwsBoundPurchase(suite);
    testAwsInventoryCompleteness(suite);
    std::fprintf(stderr, "SUMMARY: failed=%d\n", suite.failed);
    return suite.failed == 0 ? 0 : 1;
  }

  testAwsParseProcessCredentialMaterial(suite);
  testAwsParseMetadataCredentialMaterial(suite);
  testAwsPreflightRequiresInstanceProfile(suite);
  testAwsFailedLaunchDoesNotResubmit(suite);
  testAwsBoundPurchase(suite);
  testAwsInventoryCompleteness(suite);
  testAwsPreflightChecksProfileAndDryRuns(suite);
  testAwsPreflightListsDryRunFailures(suite);
  testGcpPreflightRequiresServiceAccount(suite);
  testAzurePreflightRequiresManagedIdentity(suite);
  testAzurePreflightChecksPermissions(suite);
  testAzurePreflightHonorsNotActions(suite);
  testAzurePreflightListsMissingPermissions(suite);
  testUnprovenElasticProvidersFailClosed(suite);

  std::fprintf(stderr, "SUMMARY: failed=%d\n", suite.failed);
  return suite.failed == 0 ? 0 : 1;
}
