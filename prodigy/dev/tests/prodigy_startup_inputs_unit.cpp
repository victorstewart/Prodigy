#include <prodigy/startup.inputs.h>
#include <services/debug.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <initializer_list>
#include <string>
#include <vector>
#include <sys/stat.h>
#include <unistd.h>
#include <prodigy/dev/tests/test_scratch.h>

// First-boot inputs carry bootstrap SSH keys and transport TLS keys.

class TestSuite {
public:

  int failed = 0;

  void expect(bool condition, const char *name)
  {
    std::fprintf(stderr, "%s: %s\n", condition ? "PASS" : "FAIL", name);
    failed += condition ? 0 : 1;
  }
};

static bool parse(std::initializer_list<const char *> values, ProdigyStartupArguments& arguments, String& failure)
{
  std::vector<char *> argv;
  argv.push_back(const_cast<char *>("prodigy"));
  for (const char *value : values)
  {
    argv.push_back(const_cast<char *>(value));
  }
  argv.push_back(nullptr);
  return prodigyParseStartupArguments(int(argv.size() - 1), argv.data(), arguments, failure);
}

static void testBootJSONArgumentRejected(TestSuite& suite)
{
  ProdigyStartupArguments arguments = {};
  String failure = {};
  suite.expect(parse({"--boot-json={\"nodeRole\":\"brain\"}"}, arguments, failure) == false, "inline_boot_json_rejected");
  suite.expect(failure.size() > 0 && arguments.bootJSONPath.size() == 0, "inline_boot_json_reports_failure");

  suite.expect(parse({"--boot-json", "{}"}, arguments, failure) == false, "separate_boot_json_rejected");

  suite.expect(parse({"--boot-json-path=/var/lib/prodigy/boot.json", "--isolated", "--netdev=bond0",
                      "--transport-tls-json-path=/var/lib/prodigy/transport.tls.json",
                      "--persist-only", "--reset-brain-snapshot", "--print-boot-state"},
                     arguments, failure),
               "boot_json_path_accepted");
  suite.expect(arguments.bootJSONPath.equals("/var/lib/prodigy/boot.json"_ctv), "boot_json_path_parsed");
  suite.expect(arguments.transportTLSJSONPath.equals("/var/lib/prodigy/transport.tls.json"_ctv), "transport_tls_path_parsed");
  suite.expect(arguments.haveNetdev && arguments.netdev.equals("bond0"_ctv), "netdev_parsed");
  suite.expect(arguments.persistOnly && arguments.resetBrainSnapshot && arguments.printBootState, "flags_parsed");
}

static String text(const std::string& value)
{
  String result = {};
  result.assign(value.c_str());
  return result;
}

static bool writeFile(const std::string& path, const std::string& contents, mode_t mode)
{
  FILE *file = std::fopen(path.c_str(), "wb");
  if (file == nullptr)
  {
    return false;
  }
  bool ok = std::fwrite(contents.data(), 1, contents.size(), file) == contents.size();
  ok = std::fclose(file) == 0 && ok;
  return ok && ::chmod(path.c_str(), mode) == 0;
}

static bool reads(const std::string& path, String& content)
{
  String failure = {};
  const bool ok = prodigyReadPrivateInputFile(text(path), content, failure);
  if (ok == false)
  {
    std::fprintf(stderr, "  read rejected: %s\n", failure.c_str());
  }
  return ok;
}

static void testPrivateInputFile(TestSuite& suite, const std::string& root)
{
  String content = {};
  const std::string privateFile = root + "/boot.json";
  suite.expect(writeFile(privateFile, "{\"nodeRole\":\"brain\"}", 0600), "private_input_fixture");
  suite.expect(reads(privateFile, content) && content.equals("{\"nodeRole\":\"brain\"}"_ctv), "private_input_read");

  const std::string link = root + "/boot.link.json";
  suite.expect(::symlink(privateFile.c_str(), link.c_str()) == 0, "symlink_fixture");
  suite.expect(reads(link, content) == false && content.size() == 0, "symlinked_input_rejected");

  const std::string writable = root + "/writable.json";
  suite.expect(writeFile(writable, "{}", 0620), "group_writable_fixture");
  suite.expect(reads(writable, content) == false, "group_writable_input_rejected");
  suite.expect(writeFile(writable, "{}", 0602), "world_writable_fixture");
  suite.expect(reads(writable, content) == false, "world_writable_input_rejected");

  suite.expect(reads(root, content) == false, "directory_input_rejected");

  const std::string fifo = root + "/boot.fifo";
  suite.expect(::mkfifo(fifo.c_str(), 0600) == 0, "fifo_fixture");
  suite.expect(reads(fifo, content) == false, "fifo_input_rejected_without_blocking");

  const std::string large = root + "/large.json";
  suite.expect(writeFile(large, std::string(prodigyPrivateInputFileMaximumBytes + 1, 'x'), 0600), "oversized_fixture");
  suite.expect(reads(large, content) == false && content.size() == 0, "oversized_input_rejected");
  const std::string limit = root + "/limit.json";
  suite.expect(writeFile(limit, std::string(prodigyPrivateInputFileMaximumBytes, 'x'), 0600), "limit_fixture");
  suite.expect(reads(limit, content) && content.size() == prodigyPrivateInputFileMaximumBytes, "input_at_limit_accepted");

  if (::geteuid() == 0)
  {
    const std::string foreign = root + "/foreign.json";
    suite.expect(writeFile(foreign, "{}", 0600) && ::chown(foreign.c_str(), 65534, 65534) == 0, "foreign_owner_fixture");
    suite.expect(reads(foreign, content) == false, "input_owned_by_another_user_rejected");
  }
  else
  {
    std::fprintf(stderr, "SKIP: foreign owner input case needs root\n");
  }
}

int main(void)
{
  TestSuite suite;
  testBootJSONArgumentRejected(suite);

  std::string scratchTemplate = prodigyTestScratchTemplate("prodigy-startup-inputs-XXXXXX");
  char *scratch = scratchTemplate.data();
  if (::mkdtemp(scratch) == nullptr)
  {
    std::fprintf(stderr, "mkdtemp failed\n");
    return EXIT_FAILURE;
  }
  const std::string root(scratch);
  testPrivateInputFile(suite, root);
  std::error_code cleanupError = {};
  std::filesystem::remove_all(root, cleanupError);
  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
