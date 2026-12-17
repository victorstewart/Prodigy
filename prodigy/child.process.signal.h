#pragma once

#include <errno.h>
#include <signal.h>
#include <sys/types.h>

// The one way Prodigy signals a process by pid. A pid from a failed spawn, an
// unset field or a parsed file can be -1, 0 or 1: as root, kill(-1, sig)
// signals every process on the machine, kill(0, sig) the caller's own process
// group, and 1 is init. These refuse any pid at or below 1 (errno EINVAL,
// nothing signalled) and otherwise behave exactly like kill(2).
//
// A stored pid names the same process only while it is an unreaped child of
// this process (SIGCHLD stays default-waitable, below, so nothing reaps it
// behind the owner's back) or is re-identified first; prefer a pidfd for any
// other pid held across an await.
static inline int prodigySignalProcess(pid_t pid, int signal)
{
  if (pid <= 1)
  {
    errno = EINVAL;
    return -1;
  }
  return ::kill(pid, signal);
}

// Signals the process group led by pgid (kill(-pgid, signal)).
static inline int prodigySignalProcessGroup(pid_t pgid, int signal)
{
  if (pgid <= 1)
  {
    errno = EINVAL;
    return -1;
  }
  return ::kill(-pgid, signal);
}

static inline bool prodigySigchldIsDefaultWaitable(const struct sigaction& action)
{
  return action.sa_handler == SIG_DFL && (action.sa_flags & SA_NOCLDWAIT) == 0;
}

static inline bool prodigyEnsureSigchldDefaultWaitable(void)
{
  struct sigaction currentSigChld = {};
  if (sigaction(SIGCHLD, nullptr, &currentSigChld) != 0)
  {
    return false;
  }

  if (prodigySigchldIsDefaultWaitable(currentSigChld))
  {
    return true;
  }

  struct sigaction defaultSigChld = {};
  sigemptyset(&defaultSigChld.sa_mask);
  defaultSigChld.sa_handler = SIG_DFL;
  defaultSigChld.sa_flags = 0;
  return sigaction(SIGCHLD, &defaultSigChld, nullptr) == 0;
}
