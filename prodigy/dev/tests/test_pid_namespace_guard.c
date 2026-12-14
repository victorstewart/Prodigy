// Linked into every Prodigy test executable (prodigy/dev/CMakeLists.txt).
//
// Refuses to run as root in the host's initial PID namespace. A test that
// signals a computed pid of -1 as root (kill(-1, SIGKILL)) kills every process
// on the machine; inside a private PID namespace the same mistake reaches only
// the test's own processes. CTest applies the same rule before any test runs
// (tests/prodigy_test_pid_namespace_check.sh).
//
// Also keeps Basics' Guardian from writing /crashreport.txt on the host's root
// (see prodigy/container.root.files.h).
#if defined(__linux__)
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "../../container.root.files.h"

__attribute__((constructor)) static void prodigyTestRefuseRootOutsidePidNamespace(void)
{
   if (geteuid() != 0) return;

   // The kernel's initial PID namespace always has inode 0xEFFFFFFC.
   char link[64] = {0};
   const ssize_t length = readlink("/proc/self/ns/pid", link, sizeof(link) - 1);
   if (length > 0 && strcmp(link, "pid:[4026531836]") != 0)
   {
      // As the namespace's pid 1 the test would never reap orphans, and a
      // daemon it stopped would stay a zombie that still looks alive.
      if (getpid() != 1) return;
      fprintf(stderr, "REFUSED: a Prodigy test must not be pid 1 of its PID namespace; that init does not reap orphans.\n"
                      "Run: prodigy/dev/tests/prodigy_test_pid_namespace.sh <ctest or test binary>\n");
      _exit(2);
   }

   fprintf(stderr, "REFUSED: Prodigy tests run as root only inside a private PID namespace (pid namespace '%s').\n"
                   "Run: prodigy/dev/tests/prodigy_test_pid_namespace.sh <ctest or test binary>\n",
           length > 0 ? link : "unreadable");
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
