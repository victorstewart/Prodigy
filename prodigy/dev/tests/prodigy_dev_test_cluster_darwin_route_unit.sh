#!/usr/bin/env bash
set -Eeuo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/prodigy_test_signal.sh"

source_launcher="${1:-}"
[[ -r "${source_launcher}" ]] || {
   echo "usage: $0 /path/to/prodigy_dev_test_cluster.sh" >&2
   exit 2
}

fail()
{
   echo "FAIL: $*" >&2
   exit 1
}

work_root="$(mktemp -d /tmp/prodigy-darwin-route-unit.XXXXXX)"
cleanup()
{
   [[ "${work_root}" == /tmp/prodigy-darwin-route-unit.* ]] || return
   rm -rf -- "${work_root}"
}
trap cleanup EXIT

fixture_repo="${work_root}/repo"
mock_bin="${work_root}/bin"
subject="${fixture_repo}/prodigy/dev/tests/prodigy_dev_test_cluster.sh"
instance="${work_root}/instance.json"
inspection="${work_root}/inspection.json"
event_log="${work_root}/events"
route_state_file="${work_root}/route-state"
output="${work_root}/output"
mkdir -p "${mock_bin}" "$(dirname "${subject}")" "${fixture_repo}/build"
fixture_repo="$(cd "${fixture_repo}" && pwd -P)"
subject="${fixture_repo}/prodigy/dev/tests/prodigy_dev_test_cluster.sh"

sed \
   -e "s#/usr/sbin/netstat#${mock_bin}/netstat#g" \
   -e "s#/usr/bin/sudo#${mock_bin}/sudo#g" \
   -e "s#/sbin/route#${mock_bin}/route#g" \
   "${source_launcher}" > "${subject}"
# The launcher sources its signal helper from its own directory.
cp "$(dirname "${source_launcher}")/prodigy_test_signal.sh" "$(dirname "${subject}")/"

jq -n '{name:"nametag-prodigy",labels:{"dev.prodigy.bpf-authorized":"guest-only"},environment:{PRODIGY_DEV_ALLOW_BPF_ATTACH:"1",PRODIGY_BPF_AUTHORIZATION:"guest-only"}}' > "${instance}"
jq -n --arg source "${fixture_repo}" '[{configuration:{platform:{os:"linux"},capAdd:["ALL"],mounts:[{source:$source,destination:"/root/prodigy"}]},status:{networks:[{network:"default",ipv4Address:"192.168.64.4/24",mtu:1280}]}}]' > "${inspection}"

cat > "${mock_bin}/mock" <<'EOF'
#!/usr/bin/env bash
tool="${0##*/}"
exact_route()
{
   local mtu="${1:-1280}"
   printf '%s\n' \
      'destination: 198.18.0.0' \
      '       mask: 255.255.0.0' \
      '    gateway: 192.168.64.4' \
      ' recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire' \
      "        0         0         0         0         0         0     ${mtu}         0"
}

case "${tool}" in
   uname)
      [[ "${1:-}" == -s ]] || exit 64
      echo Darwin
      ;;
   container)
      case "${1:-}" in
         system) echo "status running" ;;
         inspect) cat "${INSPECTION_FILE}" ;;
         exec)
            if [[ "${5:-}" == sh && "${6:-}" == -c ]]
            then
               # The launcher delivering an interrupt inside the guest.
               [[ "${9:-}" == /run/prodigy-dev-test-cluster.pgid ]] || exit 69
               echo "container interrupt ${10:-}" >> "${EVENT_LOG}"
               : > "${GUEST_SIGNAL_FILE}"
               exit 0
            fi
            echo "container exec" >> "${EVENT_LOG}"
            exit "${CONTAINER_EXEC_STATUS:-0}"
            ;;
         *) exit 64 ;;
      esac
      ;;
   launcher)
      echo "launcher ${1:-}" >> "${EVENT_LOG}"
      case "${1:-}" in
         run)
            # Stand-in for the disposable Apple Linux Dev run: the guest exists only while the
            # host command runs, and is destroyed after it exits or is terminated.
            [[ "${2:-}" == "${APPLE_LINUX_DEV_INSTANCE:-}" && "${3:-}" == -- ]] || exit 68
            [[ "${LAUNCHER_RUN_STATUS:-0}" == 0 ]] || exit "${LAUNCHER_RUN_STATUS}"
            shift 3
            child=
            trap 'kill -TERM "${child}" 2>/dev/null; wait "${child}"; child_status=$?; echo "launcher destroy" >> "${EVENT_LOG}"; exit "${child_status}"' TERM
            # Like the real run, restore the terminal-interrupt default a background child loses.
            APPLE_LINUX_DEV_CONTAINER="$(jq -r .name "${APPLE_LINUX_DEV_INSTANCE}")" \
               perl -e '$SIG{INT} = $SIG{QUIT} = "DEFAULT"; exec { $ARGV[0] } @ARGV or die "exec: $!\n"' -- "$@" &
            child=$!
            wait "${child}"
            child_status=$?
            echo "launcher destroy" >> "${EVENT_LOG}"
            exit "${child_status}" ;;
         verify) exit 0 ;;
         exec)
            [[ "${2:-}" == "${APPLE_LINUX_DEV_INSTANCE:-}" && "${3:-}" == -- &&
               "${4:-}" == env && "${5:-}" == -C && "${6:-}" == /root/prodigy ]] || exit 67
            [[ " $* " == *" /run/prodigy-dev-test-cluster.pgid "* ]] || exit 69
            if [[ "${GUEST_BLOCKS:-0}" == 1 ]]
            then
               # Like Apple `container exec`, this client ignores host signals and returns only
               # when the guest command ends, which here takes an interrupt inside the guest.
               trap '' HUP INT TERM
               for _ in $(seq 1 400)
               do
                  if [[ -e "${GUEST_SIGNAL_FILE}" ]]
                  then
                     echo "guest stopped" >> "${EVENT_LOG}"
                     exit 130
                  fi
                  sleep 0.02
               done
               echo "guest finished" >> "${EVENT_LOG}"
            fi
            exit "${LAUNCHER_EXEC_STATUS:-0}" ;;
         *) exit 64 ;;
      esac
      ;;
   sudo)
      exec "$@"
      ;;
   route)
      [[ "${1:-}" == -n ]] || exit 64
      operation="${2:-}"
      echo "route ${operation}" >> "${EVENT_LOG}"
      case "${operation}" in
         get)
            if [[ -e "${ROUTE_STATE_FILE}" ]]
            then
               if [[ "${ROUTE_SCENARIO}" == post-add-wrong-prefix ]]
               then
                  printf '%s\n' 'destination: 198.18.0.0' '       mask: 255.255.255.0' '    gateway: 192.168.64.4'
               else
                  exact_route
               fi
            elif [[ "${ROUTE_SCENARIO}" == exact ]]
            then
               exact_route
            elif [[ "${ROUTE_SCENARIO}" == exact-conflict ]]
            then
               printf '%s\n' 'destination: 198.18.0.0' '       mask: 255.255.0.0' '    gateway: 192.168.64.99'
            elif [[ "${ROUTE_SCENARIO}" == exact-mtu-conflict ]]
            then
               exact_route 1500
            else
               printf '%s\n' 'destination: default' '    gateway: 192.168.64.1'
            fi
            ;;
         add)
            [[ "$*" == "-n add -net 198.18.0.0/16 192.168.64.4 -mtu 1280" ]] || exit 65
            : > "${ROUTE_STATE_FILE}"
            ;;
         delete)
            [[ "$*" == "-n delete -net 198.18.0.0/16 192.168.64.4" ]] || exit 66
            rm -f "${ROUTE_STATE_FILE}"
            ;;
         *) exit 64 ;;
      esac
      ;;
   netstat)
      echo netstat >> "${EVENT_LOG}"
      case "${ROUTE_SCENARIO}" in
         exact) echo "198.18.0/16 192.168.64.4" ;;
         exact-conflict) echo "198.18.0/16 192.168.64.99" ;;
         exact-mtu-conflict) echo "198.18.0/16 192.168.64.4" ;;
         more-specific-host) echo "198.18.0.3 192.168.64.4" ;;
         more-specific-range) echo "198.18.128/17 192.168.64.4" ;;
         *) [[ ! -e "${ROUTE_STATE_FILE}" ]] || echo "198.18.0/16 192.168.64.4" ;;
      esac
      ;;
   *)
      exit 64
      ;;
esac
EOF
chmod +x "${subject}" "${mock_bin}/mock"
for tool in uname container launcher sudo route netstat
do
   ln -s mock "${mock_bin}/${tool}"
done

base_env=(
   "PATH=${mock_bin}:${PATH}"
   "APPLE_LINUX_DEV_LAUNCHER=${mock_bin}/launcher"
   "PRODIGY_APPLE_CONTAINER_INSTANCE=${instance}"
   "INSPECTION_FILE=${inspection}"
   "EVENT_LOG=${event_log}"
   "ROUTE_STATE_FILE=${route_state_file}"
   "TMPDIR=${work_root}/"
   "CONTAINER_EXEC_STATUS=0"
   "LAUNCHER_EXEC_STATUS=0"
   "APPLE_LINUX_DEV_INSTANCE=${instance}"
   "GUEST_SIGNAL_FILE=${work_root}/guest-signal"
)
status=0

run_case()
{
   local scenario="$1"
   local exec_status="${2:-0}"
   : > "${event_log}"
   rm -f "${route_state_file}"
   set +e
   env "${base_env[@]}" "ROUTE_SCENARIO=${scenario}" "LAUNCHER_EXEC_STATUS=${exec_status}" "APPLE_LINUX_DEV_INSTANCE=${instance}" \
      "${subject}" "${fixture_repo}/build/prodigy" > "${output}" 2>&1
   status=$?
   set -e
}

expect()
{
   local expected_status="$1"
   local expected_events="$2"
   local actual_events
   actual_events="$(paste -sd, "${event_log}")"
   [[ "${status}" -eq "${expected_status}" && "${actual_events}" == "${expected_events}" ]] || {
      cat "${output}" >&2
      fail "status/events: expected ${expected_status} [${expected_events}], got ${status} [${actual_events}]"
   }
}

run_case exact
expect 0 'launcher run,launcher verify,netstat,route get,netstat,launcher exec,launcher destroy'

run_case default
expect 0 'launcher run,launcher verify,netstat,route get,route add,route get,netstat,launcher exec,route delete,launcher destroy'
[[ ! -e "${route_state_file}" ]] || fail "owned route survived successful cleanup"

run_case default 37
expect 37 'launcher run,launcher verify,netstat,route get,route add,route get,netstat,launcher exec,route delete,launcher destroy'

for qualification in management-endpoint management-endpoint-fallback
do
   : > "${event_log}"
   set +e
   env "${base_env[@]}" ROUTE_SCENARIO=default "${subject}" "${fixture_repo}/build/prodigy" \
      --runtime-qualification="${qualification}" > "${output}" 2>&1
   status=$?
   set -e
   expect 0 'launcher run,launcher verify,launcher exec,launcher destroy'
   grep -Fq "APPLE_GUEST_ONLY: guest=nametag-prodigy scenario=${qualification}" "${output}" ||
      fail "missing route-free guest selection"
   [[ ! -e "${route_state_file}" ]] || fail "guest-only scenario added a host route"
done

run_case exact-conflict
expect 1 'launcher run,launcher verify,netstat,route get,launcher destroy'
grep -Fq 'already uses a different gateway: 192.168.64.99' "${output}" || fail "missing exact-route conflict diagnostic"

run_case exact-mtu-conflict
expect 1 'launcher run,launcher verify,netstat,route get,launcher destroy'
grep -Fq 'already uses a different MTU: 1500' "${output}" || fail "missing exact-route MTU conflict diagnostic"

run_case more-specific-host
expect 1 'launcher run,launcher verify,netstat,launcher destroy'
grep -Fq '198.18.0.3 via 192.168.64.4' "${output}" || fail "missing host-route conflict diagnostic"

run_case more-specific-range
expect 1 'launcher run,launcher verify,netstat,launcher destroy'
grep -Fq '198.18.128/17 via 192.168.64.4' "${output}" || fail "missing subnet-route conflict diagnostic"

run_case post-add-wrong-prefix
expect 1 'launcher run,launcher verify,netstat,route get,route add,route get,route delete,launcher destroy'
grep -Fq 'failed to verify the Apple Container host route' "${output}" || fail "missing post-add verification diagnostic"

# Read-only evaluation commands must neither create nor destroy the session's guest,
# and only the foreground session may own the temporary route.
: > "${event_log}"
rm -f "${route_state_file}"
set +e
env "${base_env[@]}" ROUTE_SCENARIO=default "${subject}" --evaluation-command "${fixture_repo}" status > "${output}" 2>&1
status=$?
set -e
expect 0 'launcher verify,container exec'

: > "${event_log}"
set +e
env "${base_env[@]}" ROUTE_SCENARIO=default "${subject}" --evaluation-session "${fixture_repo}" > "${output}" 2>&1
status=$?
set -e
expect 0 'launcher run,launcher verify,netstat,route get,route add,route get,netstat,container exec,container exec,route delete,launcher destroy'
[[ ! -e "${route_state_file}" ]] || fail "evaluation route survived cleanup"
[[ ! -e "${work_root}/prodigy-evaluation-${UID}-nametag-prodigy.lock" ]] || fail "evaluation host lock survived cleanup"

# A guest that cannot be created runs nothing and leaves no route behind.
: > "${event_log}"
rm -f "${route_state_file}"
set +e
env "${base_env[@]}" ROUTE_SCENARIO=default LAUNCHER_RUN_STATUS=1 "${subject}" "${fixture_repo}/build/prodigy" > "${output}" 2>&1
status=$?
set -e
expect 1 'launcher run'
[[ ! -e "${route_state_file}" ]] || fail "failed guest creation left a route behind"

cp "${instance}" "${instance}.valid"
jq 'del(.environment.PRODIGY_BPF_AUTHORIZATION)' "${instance}.valid" > "${instance}"
run_case default
expect 1 ''
grep -Fq 'does not carry standing guest-only BPF authorization' "${output}" || fail "missing authorization preflight diagnostic"
mv "${instance}.valid" "${instance}"

: > "${event_log}"
rm -f "${route_state_file}"
env "${base_env[@]}" ROUTE_SCENARIO=default "${subject}" --hold-apple-route > "${output}" 2>&1 &
owner_pid=$!
for _ in $(seq 1 200)
do
   grep -q '^APPLE_ROUTE_OWNER:' "${output}" 2>/dev/null && break
   prodigy_test_signal 0 "${owner_pid}" 2>/dev/null || break
   sleep 0.01
done
grep -q '^APPLE_ROUTE_OWNER:' "${output}" || {
   prodigy_test_signal TERM "${owner_pid}" 2>/dev/null || true
   wait "${owner_pid}" 2>/dev/null || true
   cat "${output}" >&2
   fail "route owner did not announce readiness"
}
prodigy_test_signal TERM "${owner_pid}"
set +e
wait "${owner_pid}"
status=$?
set -e
expect 143 'launcher run,launcher verify,netstat,route get,route add,route get,netstat,route delete,launcher destroy'
[[ ! -e "${route_state_file}" ]] || fail "route owner did not remove its route"

# An interrupt reaches the guest command, whose client cannot forward signals, exactly once,
# even when the terminal's INT and the disposable-run owner's TERM both arrive; the launcher
# then removes its route and the run destroys the guest without waiting for the scenario.
for signal_case in run-term terminal-int
do
   : > "${event_log}"
   rm -f "${route_state_file}" "${work_root}/guest-signal"
   env "${base_env[@]}" ROUTE_SCENARIO=default GUEST_BLOCKS=1 "${subject}" "${fixture_repo}/build/prodigy" > "${output}" 2>&1 &
   run_pid=$!
   for _ in $(seq 1 200)
   do
      grep -q '^launcher exec$' "${event_log}" 2>/dev/null && break
      sleep 0.01
   done
   grep -q '^launcher exec$' "${event_log}" || fail "guest command did not start (${signal_case})"
   launcher_pid="$(pgrep -P "${run_pid}" -f prodigy_dev_test_cluster.sh | head -n 1)"
   [[ -n "${launcher_pid}" ]] || fail "re-entered launcher is not running (${signal_case})"
   if [[ "${signal_case}" == terminal-int ]]
   then
      prodigy_test_signal INT "${launcher_pid}"
   fi
   prodigy_test_signal TERM "${run_pid}"
   set +e
   wait "${run_pid}"
   status=$?
   set -e
   if [[ "${signal_case}" == terminal-int ]]
   then
      # Whichever of the two signals the launcher handles first is the only one the guest sees.
      if grep -q '^container interrupt INT$' "${event_log}"
      then
         expect 130 'launcher run,launcher verify,netstat,route get,route add,route get,netstat,launcher exec,container interrupt INT,guest stopped,route delete,launcher destroy'
      else
         expect 143 'launcher run,launcher verify,netstat,route get,route add,route get,netstat,launcher exec,container interrupt TERM,guest stopped,route delete,launcher destroy'
      fi
   else
      expect 143 'launcher run,launcher verify,netstat,route get,route add,route get,netstat,launcher exec,container interrupt TERM,guest stopped,route delete,launcher destroy'
   fi
   [[ ! -e "${route_state_file}" ]] || fail "interrupted launcher left its route behind (${signal_case})"
done

echo "PASS: Darwin route ownership lifecycle"
