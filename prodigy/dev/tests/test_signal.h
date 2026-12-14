#pragma once

// The one way a Prodigy test signals a process it started.
//
// A pid read from a missing pid file, a failed fork/spawn or an unset field is
// -1 or 0. As root, kill(-1, sig) signals every process on the machine and
// kill(0, sig) the caller's whole process group; pid 1 is init. These helpers
// refuse any pid at or below 1 (errno EINVAL, nothing signalled) and otherwise
// behave exactly like kill(2). prodigy_test_signal_contract.py rejects a direct
// kill() or killpg() in the test tree.

#include <cerrno>
#include <csignal>
#include <sys/types.h>

inline int prodigyTestKill(pid_t pid, int signal)
{
   if (pid <= 1)
   {
      errno = EINVAL;
      return -1;
   }
   return ::kill(pid, signal);
}

// Signals the process group led by pgid (kill(-pgid, signal)).
inline int prodigyTestKillGroup(pid_t pgid, int signal)
{
   if (pgid <= 1)
   {
      errno = EINVAL;
      return -1;
   }
   return ::kill(-pgid, signal);
}
