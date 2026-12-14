// ProdigyTestOwnedScratch::claim (tests/test_scratch.h) must refuse a scratch
// root it cannot prove is this user's own real directory, and delete nothing
// when it refuses. TMPDIR may be the world-writable /tmp, so another user can
// plant the predictable name first.
#include <prodigy/dev/tests/test_scratch.h>

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <string>

#include <sys/stat.h>
#include <unistd.h>

static int failures = 0;

static void expect(bool condition, const char *name)
{
  std::printf("%s: %s\n", condition ? "PASS" : "FAIL", name);
  if (condition == false) failures += 1;
}

static bool canaryIntact(const std::string& target)
{
  std::ifstream file(target + "/canary");
  std::string text;
  std::getline(file, text);
  return text == "keep";
}

int main(void)
{
  std::string basePath = prodigyTestScratchTemplate("prodigy-test-owned-scratch-unit-XXXXXX");
  if (::mkdtemp(basePath.data()) == nullptr)
  {
    std::perror("mkdtemp");
    return EXIT_FAILURE;
  }
  const std::string base = basePath;
  const std::string target = base + "/victim";
  ::mkdir(target.c_str(), 0700);
  std::ofstream(target + "/canary") << "keep\n";

  // A planted symlink to someone's directory: refused, its target untouched.
  {
    const std::string root = base + "/planted-link.scratch";
    expect(::symlink(target.c_str(), root.c_str()) == 0, "plant_symlink_root");
    int fd = -1;
    std::string failure;
    expect(ProdigyTestOwnedScratch::claim(root, fd, failure) == false && fd < 0, "symlink_root_refused");
    expect(canaryIntact(target), "symlink_target_untouched");
  }

  // A directory writable by others (stands in for one another user owns, which
  // an unprivileged test cannot create): refused, contents untouched.
  {
    const std::string root = base + "/open.scratch";
    ::mkdir(root.c_str(), 0700);
    ::chmod(root.c_str(), 0777);
    std::ofstream(root + "/canary") << "keep\n";
    int fd = -1;
    std::string failure;
    expect(ProdigyTestOwnedScratch::claim(root, fd, failure) == false && fd < 0, "world_writable_root_refused");
    expect(canaryIntact(root), "world_writable_root_untouched");
  }

  // A regular file at the name: refused.
  {
    const std::string root = base + "/file.scratch";
    std::ofstream(root) << "x";
    int fd = -1;
    std::string failure;
    expect(ProdigyTestOwnedScratch::claim(root, fd, failure) == false && fd < 0, "file_root_refused");
  }

  // A fresh name, and then the same root again: claimed and locked; a second
  // claim while the first holds it is refused.
  {
    const std::string root = base + "/fresh.scratch";
    int first = -1, second = -1;
    std::string failure;
    struct stat created = {};
    expect(ProdigyTestOwnedScratch::claim(root, first, failure) && first >= 0 && ::lstat(root.c_str(), &created) == 0 &&
               S_ISDIR(created.st_mode) && (created.st_mode & 0777) == 0700,
           "fresh_root_created_0700_and_claimed");
    expect(ProdigyTestOwnedScratch::claim(root, second, failure) == false && second < 0, "held_root_refused_to_second_claim");
    if (first >= 0) ::close(first);
    expect(ProdigyTestOwnedScratch::claim(root, second, failure) && second >= 0, "released_owned_root_reclaimed");
    if (second >= 0) ::close(second);
  }

  std::error_code error = {};
  ::chmod((base + "/open.scratch").c_str(), 0700);
  std::filesystem::remove_all(base, error);
  std::printf("SUMMARY: failed=%d\n", failures);
  return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
