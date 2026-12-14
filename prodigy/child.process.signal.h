#pragma once

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <sys/types.h>
#include <unistd.h>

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

// Whether a process that is not this process's child has finished: it no
// longer exists, or it has exited and only waits to be reaped (a zombie,
// state Z or X in /proc/<pid>/stat). kill(pid, 0) succeeds on a zombie, so a
// wait for ESRCH alone never ends while whatever adopted the process (a PID
// namespace's init or a subreaper) does not reap it. A pid at or below 1 names
// no process to wait for and reads as finished.
static inline bool prodigyProcessFinished(pid_t pid)
{
  if (pid <= 1) return true;
  if (::kill(pid, 0) != 0 && errno == ESRCH) return true;
  char path[32];
  (void)::snprintf(path, sizeof(path), "/proc/%d/stat", int(pid));
  const int fd = ::open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return errno == ENOENT || errno == ESRCH;
  char text[512];
  ssize_t length;
  do length = ::read(fd, text, sizeof(text)); while (length < 0 && errno == EINTR);
  const int readErrno = errno;
  ::close(fd);
  if (length < 0) return readErrno == ESRCH;
  // The command name may itself contain ')', so the state follows the last.
  ssize_t paren = length - 1;
  while (paren >= 0 && text[paren] != ')') --paren;
  if (paren < 0 || paren + 2 >= length) return false;
  return text[paren + 2] == 'Z' || text[paren + 2] == 'X';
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
