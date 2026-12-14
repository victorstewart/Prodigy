# Sourced, not run. The one way a Prodigy test script signals a process.
#
# A pid read from a missing or stale file, or an unset variable, can be empty,
# 0, 1 or -1. As root, `kill -KILL -- -1` signals every process on the machine
# and `kill 0` the caller's whole process group; pid 1 is init. These helpers
# refuse anything that is not a decimal pid above 1, signal nothing for it and
# return 1. Otherwise they behave like kill(1) and return its status.
#
#   prodigy_test_signal SIGNAL PID...      SIGNAL: TERM, KILL, INT, 0, ...
#   prodigy_test_signal_group SIGNAL PGID  signals the process group PGID
#
# prodigy_test_signal_contract.py rejects a bare kill on a variable in the
# test tree.

prodigy_test_signal()
{
   local signal="$1" pid status=0
   shift
   for pid in "$@"
   do
      if [[ ! "${pid}" =~ ^[1-9][0-9]*$ ]] || (( pid <= 1 ))
      then
         echo "prodigy_test_signal: refusing to signal pid '${pid}'" >&2
         status=1
         continue
      fi
      kill -s "${signal}" "${pid}" || status=1
   done
   return "${status}"
}

prodigy_test_signal_group()
{
   local signal="$1" pgid="$2"
   if [[ ! "${pgid}" =~ ^[1-9][0-9]*$ ]] || (( pgid <= 1 ))
   then
      echo "prodigy_test_signal_group: refusing to signal process group '${pgid}'" >&2
      return 1
   fi
   kill -s "${signal}" -- "-${pgid}"
}
