// Linked into every Prodigy test executable (prodigy/dev/CMakeLists.txt).
//
// Refuses to run as root in the host's initial PID namespace. A test that
// signals a computed pid of -1 as root (kill(-1, SIGKILL)) kills every process
// on the machine; inside a private PID namespace the same mistake reaches only
// the test's own processes. CTest applies the same rule before any test runs
// (tests/prodigy_test_pid_namespace_check.sh).
#if defined(__linux__)
#include <stdio.h>
#include <string.h>
#include <unistd.h>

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
#endif
