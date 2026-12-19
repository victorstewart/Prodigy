// Linked into every Prodigy test executable (prodigy/dev/CMakeLists.txt).
//
// Refuses to run as root in the host's initial PID namespace. A test that
// signals a computed pid of -1 as root (kill(-1, SIGKILL)) kills every process
// on the machine; inside a private PID namespace the same mistake reaches only
// the test's own processes. CTest applies the same rule before any test runs
// (tests/prodigy_test_pid_namespace_check.sh).
//
// As root it also refuses, unless the administrator's disposable-boundary
// marker is present:
// - a process whose user and mount namespaces are both the initial ones: it
//   shares the host's mounts, so every path below is the host's own;
// - a host path a unit may write (/containers, /run/prodigy) that exists and
//   has no proven private root. Proof is a private (non-shared) tmpfs mounted
//   at that path, or the unit's declaration that it redirects the container
//   store (container_store_test_root.h defines
//   prodigyTestRedirectsContainersRoot). An absent path holds no host data.
//   /sys/fs/cgroup is checked before the first cgroup write
//   (prodigyTestRequireCgroupBoundary), and / by the crash-report guard below.
//
// Also keeps Basics' Guardian from writing /crashreport.txt on the host's root
// (see prodigy/container.root.files.h).
#if defined(__linux__)
#include "test_host_path_guard.h"
#include <linux/magic.h>
#include <sys/vfs.h>
#include <sys/xattr.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../../container.root.files.h"

// Defined (weakly, with value 1) by container_store_test_root.h in every unit
// that moves the container store and the Neuron runtime parent off the host.
extern const int prodigyTestRedirectsContainersRoot __attribute__((weak));

static int prodigyTestPrivateTmpfsAt(const char *path)
{
   FILE *mountinfo = fopen("/proc/self/mountinfo", "re");
   if (mountinfo == NULL) return 0;
   char line[4096];
   int privateTmpfs = 0;
   // A later mount at the same point hides the earlier one; the last wins.
   while (fgets(line, sizeof(line), mountinfo))
      prodigyTestMountinfoLine(line, path, &privateTmpfs);
   fclose(mountinfo);
   return privateTmpfs;
}

static void prodigyTestRefuse(const char *reason, const char *detail)
{
   fprintf(stderr, "REFUSED: %s (%s).\n"
                   "Run: prodigy/dev/tests/prodigy_test_pid_namespace.sh <ctest or test binary>, as a non-root user,\n"
                   "or inside a disposable Linux guest that carries /run/prodigy-disposable-linux.\n",
           reason, detail);
   _exit(2);
}

__attribute__((constructor)) static void prodigyTestRefuseRootOutsidePidNamespace(void)
{
   if (geteuid() != 0) return;

   // The kernel's initial PID namespace always has inode 0xEFFFFFFC.
   char link[64] = {0};
   const ssize_t length = readlink("/proc/self/ns/pid", link, sizeof(link) - 1);
   if (length <= 0 || strcmp(link, "pid:[4026531836]") == 0)
   {
      fprintf(stderr, "REFUSED: Prodigy tests run as root only inside a private PID namespace (pid namespace '%s').\n"
                      "Run: prodigy/dev/tests/prodigy_test_pid_namespace.sh <ctest or test binary>\n",
              length > 0 ? link : "unreadable");
      _exit(2);
   }
   // As the namespace's pid 1 the test would never reap orphans, and a
   // daemon it stopped would stay a zombie that still looks alive.
   if (getpid() == 1)
   {
      fprintf(stderr, "REFUSED: a Prodigy test must not be pid 1 of its PID namespace; that init does not reap orphans.\n"
                      "Run: prodigy/dev/tests/prodigy_test_pid_namespace.sh <ctest or test binary>\n");
      _exit(2);
   }

   if (verifiedDisposableLinuxMarker()) return;

   struct stat user, mount;
   if (stat("/proc/self/ns/user", &user) != 0 || stat("/proc/self/ns/mnt", &mount) != 0)
      prodigyTestRefuse("cannot read this process's user and mount namespaces", "/proc/self/ns");
   if (!prodigyTestPrivateNamespace(user.st_ino, mount.st_ino))
      prodigyTestRefuse("root shares the host's user and mount namespaces", "initial user and mount namespace");

   const int redirects = &prodigyTestRedirectsContainersRoot != NULL && prodigyTestRedirectsContainersRoot == 1;
   for (const char *const *path = (const char *const[]){"/containers", "/run/prodigy", NULL}; *path; ++path)
   {
      struct stat entry;
      const int exists = !(lstat(*path, &entry) != 0 && errno == ENOENT);
      if (prodigyTestHostPathAllowed(exists, redirects, exists && prodigyTestPrivateTmpfsAt(*path))) continue;
      prodigyTestRefuse("root could write a host path that has no private root", *path);
   }
}

// Called after the opt-in check, before the first cgroup operation. PID
// isolation does not contain a write to a shared cgroup hierarchy.
void prodigyTestRequireCgroupBoundary(const char *path)
{
   if (geteuid() != 0) return;
   struct stat user, mount;
   const int privateNamespace = stat("/proc/self/ns/user", &user) == 0 &&
                                stat("/proc/self/ns/mnt", &mount) == 0 &&
                                prodigyTestPrivateNamespace(user.st_ino, mount.st_ino);
   struct statfs fs;
   const int cgroup2 = statfs(path, &fs) == 0 && fs.f_type == CGROUP2_SUPER_MAGIC;
   const int hierarchyRoot = strcmp(path, "/sys/fs/cgroup") == 0;

   // systemd marks a delegated scope with user.delegate. A process may
   // already be inside the reaping wrapper's child of that scope.
   int delegated = 0;
   if (privateNamespace && cgroup2 && !hierarchyRoot)
   {
      char *scope = strdup(path);
      if (scope)
      {
         char *suffix = strstr(scope, ".scope");
         if (suffix && (suffix[6] == '/' || suffix[6] == '\0'))
         {
            suffix[6] = '\0';
            char value = 0;
            delegated = getxattr(scope, "user.delegate", &value, 1) == 1 && value == '1';
         }
         free(scope);
      }
   }
   if (prodigyTestCgroupAllowed(privateNamespace, cgroup2, hierarchyRoot, delegated,
                                 verifiedDisposableLinuxMarker())) return;
   fprintf(stderr, "REFUSED: %s needs an isolated delegated cgroup v2 scope or a disposable Linux boundary.\n", path);
   _exit(2);
}

// Basics' Guardian creates /crashreport.txt when a Ring boots. A test
// executable outside a Prodigy container root would create and truncate the
// host's file, so Guardian's crash handlers stay off there and a fatal signal
// keeps its default action. (Container workloads do not carry this guard;
// inside its own container root a process keeps its crash report.)
__attribute__((constructor)) static void prodigyTestRefuseHostRootCrashReport(void)
{
   if (prodigyProcessIsInsideItsContainerRoot()) return;
   (void)setenv("BASICS_DISABLE_GUARDIAN_TERMINATE_SIGNALS", "1", 1);
}
#endif
