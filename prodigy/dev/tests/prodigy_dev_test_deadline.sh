#!/usr/bin/env bash
# Hold one privileged harness test to an internal deadline below its CTest
# TIMEOUT.
#
# CTest kills a timed-out test with SIGKILL. No trap in the test runs then, so
# a test cluster it created leaks: the harness never asks Mothership to remove
# it. CMake therefore derives PRODIGY_DEV_TEST_DEADLINE_SECONDS from each
# privileged harness test's TIMEOUT, leaving a margin for that cleanup. When
# the deadline passes, this runner sends TERM once to the test's own processes,
# including a Mothership command that may be blocked. The tests' TERM and EXIT
# traps then run and ask Mothership to remove what they created; the runner
# waits for them to finish.
#
# The runner never touches a cluster itself. It signals only descendants in
# its own session, so it leaves the virtual-datacenter provider and its fake
# machines alone: Mothership starts the provider in a session of its own, and
# removing them stays Mothership's job.
set -uo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/prodigy_test_signal.sh"

(( $# > 0 )) || { echo "usage: $0 COMMAND [ARG...]" >&2; exit 2; }

deadline_seconds="${PRODIGY_DEV_TEST_DEADLINE_SECONDS:-}"
if ! [[ "${deadline_seconds}" =~ ^[1-9][0-9]*$ ]]
then
   echo "FAIL: PRODIGY_DEV_TEST_DEADLINE_SECONDS must give this test's internal deadline below its CTest TIMEOUT" >&2
   exit 2
fi

session="$(ps -o sid= -p "$$" | tr -d '[:space:]')"
if ! [[ "${session}" =~ ^[0-9]+$ ]]
then
   echo "FAIL: cannot read this runner's session; the internal deadline needs Linux ps" >&2
   exit 2
fi

# Descendants of this runner in its session, except the runner and its timer.
test_processes()
{
   ps -e -o pid=,ppid=,sid=,stat= | awk -v root="$$" -v session="${session}" -v timer="${timer_pid:-0}" '
      { pid[NR] = $1; parent[NR] = $2; sid[NR] = $3; state[NR] = $4 }
      END {
         member[root] = 1
         for (changed = 1; changed; )
         {
            changed = 0
            for (i = 1; i <= NR; i++)
               if (!(pid[i] in member) && (parent[i] in member) && sid[i] == session && state[i] !~ /^Z/)
               {
                  member[pid[i]] = 1
                  changed = 1
               }
         }
         for (p in member)
            if (p != root && p != timer)
               print p
      }'
}

process_running()
{
   local state
   state="$(ps -o stat= -p "$1" 2>/dev/null | tr -d '[:space:]')"
   [[ -n "${state}" && "${state}" != Z* ]]
}

reason=
on_signal()
{
   [[ -n "${reason}" ]] || reason="runner received $1"
}
trap 'on_signal HUP' HUP
trap 'on_signal INT' INT
trap 'on_signal TERM' TERM

"$@" &
child=$!
sleep "${deadline_seconds}" &
timer_pid=$!

while :
do
   wait -n
   status=$?
   if ! prodigy_test_signal 0 "${child}" 2>/dev/null
   then
      prodigy_test_signal TERM "${timer_pid}" 2>/dev/null
      wait "${timer_pid}" 2>/dev/null
      exit "${status}"
   fi
   if ! prodigy_test_signal 0 "${timer_pid}" 2>/dev/null
   then
      reason="internal deadline of ${deadline_seconds}s expired"
   fi
   [[ -z "${reason}" ]] || break
done

prodigy_test_signal TERM "${timer_pid}" 2>/dev/null
mapfile -t targets < <(test_processes)
echo "FAIL: ${reason}; sending TERM to the test's ${#targets[@]} processes so its traps ask Mothership to remove its cluster" >&2
if (( ${#targets[@]} > 0 ))
then
   ps -o pid=,args= -p "$(IFS=,; echo "${targets[*]}")" >&2 2>/dev/null
   prodigy_test_signal TERM "${targets[@]}" 2>/dev/null
fi

# The test's cleanup runs inside the processes just signalled, and a harness
# may outlive its parent script. Wait for every one of them; CTest's own
# TIMEOUT stays the backstop if a cleanup hangs.
wait "${child}" 2>/dev/null
for target in "${targets[@]}"
do
   while process_running "${target}"
   do
      sleep 0.2
   done
done
echo "FAIL: test ended by ${reason}" >&2
[[ "${reason}" == runner* ]] && exit 143
exit 124
