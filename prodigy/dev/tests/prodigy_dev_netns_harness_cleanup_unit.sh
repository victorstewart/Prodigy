#!/usr/bin/env bash
set -Eeuo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/prodigy_test_signal.sh"

source_harness="${1:-}"
[[ -r "${source_harness}" ]] || {
   echo "usage: $0 /path/to/prodigy_dev_netns_harness.sh" >&2
   exit 2
}

fail()
{
   echo "FAIL: $*" >&2
   exit 1
}

work_root="$(mktemp -d /tmp/prodigy-netns-harness-cleanup-unit.XXXXXX)"
cleanup()
{
   [[ "${work_root}" == /tmp/prodigy-netns-harness-cleanup-unit.* ]] || return
   rm -rf -- "${work_root}"
}
trap cleanup EXIT

# Exercise the real parser, receipt matcher and exit path without starting a
# cluster. Only the transport and the timeout duration are replaced here.
python3 -IB - "$source_harness" "$work_root" <<'RECEIPT_TEST'
import os, pathlib, select, subprocess, sys, tempfile
source = pathlib.Path(sys.argv[1]).read_text()
def section(start, end):
    i = source.index(start)
    return source[i:source.index(end, i)]
subject = r'''set -Eeuo pipefail
tmpdir=$1; mode=$2; shift 2
resolved_application=Probe; resolved_application_id=7
mothership_bin=mock; cluster_name=fixture
PRODIGY_DEV_CONTAINER_LOG_RECEIPT_ATTEMPTS=1
fail() { echo "$*" >&2; exit 1; }
trap 'echo cleanup' EXIT
timeout() {
   [[ "$*" == "25s mock containerLogs fixture Probe${limit}" ]] || return 2
   [[ "$mode" != absent ]] || return 1
   echo 'COMPLETE ok=1'
   if [[ "$mode" == truncated || "$mode" == legacy ]]; then echo 'containerLogs truncated=1'; fi
   if [[ "$mode" == entry ]]; then echo 'state=running capturedAtMs=1 truncated=1'; fi
}
'''
subject += section('deploy_second_container_log_receipt=', 'deploy_third_plan_json=')
subject += section('while [[ $# -gt 0 ]]', 'if [[ "${runtime_qualification}" == management-endpoint')
subject += section('container_logs()', 'report_healthy_count()')
subject += section('container_log_receipt_until()', '# Serial-upgrade qualification')
subject += 'limit=" 1048576"; if [[ "$mode" == legacy ]]; then limit=; fi\n'
subject += section('if [[ -n "${deploy_second_container_log_receipt}" ]]', 'if [[ -n "${deploy_third_plan_json}"')
subject += 'limit=; container_log_receipt_until fourth "$deploy_second_container_log_receipt"\n'
assert subject.count('time.monotonic() + 60') == 1
for mode in ('legacy','valid','malformed','timeout','stale','symlink','orphan','absent','truncated','entry'):
    with tempfile.TemporaryDirectory(dir=sys.argv[2]) as name:
        ack = pathlib.Path(name).resolve() / 'captured'
        args = [] if mode == 'orphan' else ['--deploy-second-container-log-receipt=Probe|COMPLETE|ok=1']
        if mode != 'legacy': args.append('--deploy-second-receipt-ack-file='+str(ack))
        if mode == 'stale': ack.write_bytes(b'captured\n')
        if mode == 'symlink': ack.symlink_to('missing')
        script = subject.replace('time.monotonic() + 60','time.monotonic() + 0.1') if mode == 'timeout' else subject
        with subprocess.Popen(['bash','-c',script,'receipt',name,mode,*args],stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0) as p:
            try:
                if mode in ('valid','malformed','timeout','legacy'):
                    assert select.select([p.stdout],[],[],4)[0], mode
                    assert p.stdout.readline() == b'CONTAINER_LOG_RECEIPT_ASSERT success label=second application=Probe\n', mode
                    if mode in ('valid','malformed'):
                        assert not select.select([p.stdout],[],[],0.05)[0], mode
                        tmp = ack.with_suffix('.tmp')
                        tmp.write_bytes(b'captured\n' if mode == 'valid' else b'captured')
                        os.replace(tmp,ack)
                tail, error = p.communicate(timeout=4)
            finally:
                if p.poll() is None: p.kill()
            good = mode in ('valid','legacy')
            assert p.returncode == (0 if good else 1), (mode, error)
            if mode in ('entry','truncated'): assert b'receipt was truncated' in error
            if mode == 'absent': assert b'receipt did not arrive' in error
            if mode == 'timeout': assert b'timed out waiting' in error
            assert tail == (b'CONTAINER_LOG_RECEIPT_ASSERT success label=fourth application=Probe\n' if good else b'') + b'cleanup\n', mode
RECEIPT_TEST

fixture_repo="${work_root}/repo"
fixture_tests="${fixture_repo}/prodigy/dev/tests"
mock_bin="${work_root}/bin"
subject="${fixture_tests}/prodigy_dev_netns_harness.sh"
mkdir -p "${fixture_tests}" "${fixture_repo}/.run" "${fixture_repo}/build" "${mock_bin}"

# This is a source fixture: it suppresses the root preflight only.  The mocked
# Mothership never creates a provider or deployment artifact.
expected_preflight=$'[[ "${EUID}" -eq 0 ]] || {\n   echo "SKIP: Mothership test clusters require root" >&2\n   exit 77\n}'
actual_preflight="$(sed -n '19,22p' "${source_harness}")"
[[ "${actual_preflight}" == "${expected_preflight}" ]] ||
   fail "harness root preflight changed; update this source fixture deliberately"
# Mothership derives each test workspace under a root-owned base.  This
# unprivileged fixture relocates only that base into its own work root; the
# harness must still read the workspace back from the createCluster report.
fixture_workspace_base="${work_root}/test-clusters"
grep -Fq '/var/lib/prodigy-test-clusters/prodigy-vdc-0x' "${source_harness}" ||
   fail "harness no longer validates the Mothership-derived workspace; update this source fixture deliberately"
sed -e '19,22c\
: # root preflight suppressed by the unprivileged cleanup fixture' \
   -e "s#/var/lib/prodigy-test-clusters/#${fixture_workspace_base}/#g" "${source_harness}" > "${subject}"
chmod +x "${subject}"

cat > "${fixture_repo}/build/prodigy" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "${fixture_repo}/build/prodigy"

# Mothership installs its sibling bundle, and the harness refuses one whose
# upgrade contract does not name the requested Prodigy, so the fixture bundle
# carries the fixture Prodigy and its digest.
fixture_bundle="${fixture_repo}/build/prodigy.$(uname -m).bundle.tar.zst"
fixture_prodigy_digest="$(sha256sum "${fixture_repo}/build/prodigy" | cut -d' ' -f1)"
write_fixture_bundle()
{
   local digest="$1"
   local staging="${work_root}/bundle"
   rm -rf -- "${staging}"
   mkdir -p "${staging}/containers/plans"
   cp "${fixture_repo}/build/prodigy" "${staging}/prodigy"
   jq -n --arg digest "${digest}" '{prodigySHA256: $digest}' > "${staging}/containers/plans/upgrade-compatibility.json"
   tar --zstd -C "${staging}" -cf "${fixture_bundle}" ./prodigy ./containers/plans/upgrade-compatibility.json
}
write_fixture_bundle "${fixture_prodigy_digest}"

cat > "${fixture_repo}/build/mothership" <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail

operation="${1:-}"
echo "${operation}" >> "${MOCK_EVENTS}"
case "${operation}" in
   createCluster)
      create_name="$(jq -r .name <<< "${2:-}")"
      case "${MOCK_SCENARIO}" in
         partial-create)
            echo "createCluster success=0 created=1 name=${create_name} failure=mocked"
            exit 23
            ;;
         partial-other-name)
            echo "createCluster success=0 created=1 name=other-harness failure=mocked"
            exit 23
            ;;
         partial-not-created)
            echo "createCluster success=0 created=0 name=${create_name} failure=mocked"
            exit 23
            ;;
         interrupted-create)
            # Mothership has begun creating the cluster when the harness is
            # signalled; it never reports a result.
            mkdir -p "${MOCK_WORKSPACE}"
            echo interrupted-create >> "${MOCK_EVENTS}"
            (( PPID > 1 )) && kill -TERM "${PPID}"
            exit 143
            ;;
         hung-create)
            # Mothership has started the provider in a session of its own and
            # then blocks forever on a Brain that never answers.
            mkdir -p "${MOCK_WORKSPACE}"
            setsid bash -c 'echo "$$" > "$1"; exec sleep 300' provider "${MOCK_PROVIDER_PID}" </dev/null >/dev/null 2>&1 &
            echo "$$" > "${MOCK_CREATE_PID}"
            echo hung-create >> "${MOCK_EVENTS}"
            exec sleep 300
            ;;
      esac
      mkdir -p "${MOCK_WORKSPACE}"
      echo "createCluster success=1 created=1"
      echo "    test workspaceRoot=${MOCK_WORKSPACE} machineCount=3 spareMachineCount=0"
      for index in 1 2 3
      do
         echo fixture-ready > "${MOCK_WORKSPACE}/machine${index}.log"
      done
      cat > "${MOCK_WORKSPACE}/test-cluster-manifest.json" <<MANIFEST
{"nodes":[
 {"index":1,"role":"brain","stdoutLog":"${MOCK_WORKSPACE}/machine1.log"},
 {"index":2,"role":"brain","stdoutLog":"${MOCK_WORKSPACE}/machine2.log"},
 {"index":3,"role":"brain","stdoutLog":"${MOCK_WORKSPACE}/machine3.log"}
]}
MANIFEST
      ;;
   clusterReport)
      count_file="${MOCK_WORKSPACE}/cluster-report-count"
      count=0
      [[ -r "${count_file}" ]] && count="$(<"${count_file}")"
      count=$((count + 1))
      printf '%s\n' "${count}" > "${count_file}"
      if [[ "${MOCK_SCENARIO}" == signal && "${count}" -ge 2 ]]
      then
         echo second-cluster-report >> "${MOCK_EVENTS}"
         harness_pid="$(ps -o ppid= -p "${PPID}" | tr -d ' ')"
         [[ "${harness_pid}" =~ ^[0-9]+$ ]] || exit 65
         (( harness_pid > 1 )) || exit 65
         kill -TERM "${harness_pid}"
      fi
      for index in 1 2 3
      do
         echo "Machine: state=healthy role=brain address=10.0.0.$((9 + index))"
         if [[ "${MOCK_SCENARIO}" == original-failure ]]
         then
            echo ' lifecycle controlPlaneReachable=1 runtimeReady=1 currentMaster=0'
         elif [[ "${index}" == 1 ]]
         then
            echo ' lifecycle controlPlaneReachable=1 runtimeReady=1 currentMaster=1'
         else
            echo ' lifecycle controlPlaneReachable=1 runtimeReady=1 currentMaster=0'
         fi
      done
      ;;
   removeCluster)
      case "${MOCK_REMOVE}" in
         success) echo 'removeCluster success=1 removed=1' ;;
         slow-success)
            sleep 3
            echo removeCluster-done >> "${MOCK_EVENTS}"
            echo 'removeCluster success=1 removed=1'
            ;;
         missing-receipt) echo 'removeCluster success=10 removed=1' ;;
         command-failure) echo 'removeCluster success=0 failure=mocked' >&2; exit 42 ;;
         *) exit 64 ;;
      esac
      ;;
   stop)
      [[ "${PRODIGY_MOTHERSHIP_TIDESDB_PATH:-}" == */.run/prodigy-dev-harness.*/mothership.tidesdb ]] || exit 65
      echo 'stop success=1 running=0'
      ;;
   *) exit 64 ;;
esac
EOF
chmod +x "${fixture_repo}/build/mothership"

# The production harness runs in Linux with GNU awk.  The fixture reaches only
# its report-to-master parser, so keep this portability shim narrow, and keep
# it off the PATH of anything but the harness under test.
cat > "${mock_bin}/awk" <<'EOF'
#!/usr/bin/env bash
[[ "${MOCK_SCENARIO}" == original-failure ]] || echo 1
EOF
chmod +x "${mock_bin}/awk"

run_case()
{
   local name="$1"
   local scenario="$2"
   local removal="$3"
   local signal_mode="${4:-0}"
   local keep_tmp="${5:-0}"
   local shared_state="${6:-}"
   local workspace_counter_file="${work_root}/workspace-counter"
   local workspace_counter=1
   [[ -r "${workspace_counter_file}" ]] && workspace_counter="$(( $(<"${workspace_counter_file}") + 1 ))"
   printf '%s\n' "${workspace_counter}" > "${workspace_counter_file}"
   local workspace
   workspace="$(printf '%s/prodigy-vdc-0x%x' "${fixture_workspace_base}" "${workspace_counter}")"
   local output="${work_root}/${name}.output"
   local events="${work_root}/${name}.events"
   local status=0
   : > "${events}"

   local -a environment=(
      "MOCK_EVENTS=${events}"
      "MOCK_WORKSPACE=${workspace}"
      "MOCK_SCENARIO=${scenario}"
      "MOCK_REMOVE=${removal}"
      "PRODIGY_DEV_KEEP_TMP=${keep_tmp}"
      "PATH=${mock_bin}:${PATH}"
   )
   [[ -z "${shared_state}" ]] || environment+=("PRODIGY_MOTHERSHIP_TIDESDB_PATH=${shared_state}")
   [[ "${keep_tmp}" == 0 || "${keep_tmp}" == 1 ]] || fail "${name}: invalid keep-tmp fixture value"
   [[ "${signal_mode}" == 0 || "${signal_mode}" == 1 ]] || fail "${name}: invalid signal fixture value"
   set +e
   env "${environment[@]}" "${subject}" "${fixture_repo}/build/prodigy" \
      --require-brain-log-substring=fixture-ready > "${output}" 2>&1
   status="$?"
   set -e

   case_tmpdir="$(sed -n 's/^DEBUG: preserved tmpdir //p' "${output}" | tail -n 1)"
   [[ -n "${case_tmpdir}" && -d "${case_tmpdir}" ]] || {
      cat "${output}" >&2
      fail "${name}: cleanup did not preserve evidence"
   }
   [[ -r "${case_tmpdir}/create.log" ]] || fail "${name}: create evidence missing"
   printf '%s\t%s\t%s\n' "${status}" "${case_tmpdir}" "${output}"
}

expect_case()
{
   local name="$1"
   local expected_status="$2"
   local expected_text="$3"
   shift 3
   local result
   result="$(run_case "${name}" "$@")"
   IFS=$'\t' read -r status tmpdir output <<< "${result}"
   [[ "${status}" == "${expected_status}" ]] || {
      cat "${output}" >&2
      fail "${name}: expected status ${expected_status}, got ${status}"
   }
   grep -Fq "${expected_text}" "${output}" || {
      cat "${output}" >&2
      fail "${name}: missing '${expected_text}'"
   }
   [[ -s "${tmpdir}/remove.log" ]] || fail "${name}: removal receipt was not retained"
   [[ "$(tail -n 1 "${work_root}/${name}.events")" == stop ]] || {
      cat "${work_root}/${name}.events" >&2
      fail "${name}: the harness did not stop its own Mothership daemon after removal"
   }
}

# A missing or stale sibling bundle is refused before Mothership is asked to
# create anything, so there is no cluster to remove.
expect_bundle_refusal()
{
   local name="$1"
   local expected_text="$2"
   local output="${work_root}/${name}.output"
   local events="${work_root}/${name}.events"
   local status=0
   : > "${events}"
   set +e
   env "MOCK_EVENTS=${events}" "MOCK_WORKSPACE=${fixture_workspace_base}/prodigy-vdc-0xb0" "MOCK_SCENARIO=normal" \
      "MOCK_REMOVE=success" "PRODIGY_DEV_KEEP_TMP=0" "PATH=${mock_bin}:${PATH}" \
      "${subject}" "${fixture_repo}/build/prodigy" --require-brain-log-substring=fixture-ready > "${output}" 2>&1
   status="$?"
   set -e
   [[ "${status}" == 1 ]] && grep -Fq "FAIL: ${expected_text}" "${output}" || {
      cat "${output}" >&2
      fail "${name}: expected the harness to refuse the bundle with '${expected_text}', got status ${status}"
   }
   [[ ! -s "${events}" ]] || fail "${name}: the harness invoked Mothership despite refusing its bundle"
}
rm -f -- "${fixture_bundle}"
expect_bundle_refusal missing_bundle 'Mothership has no sibling Prodigy bundle'
write_fixture_bundle "$(printf '%064d' 0)"
expect_bundle_refusal stale_bundle 'the Prodigy bundle Mothership installs was not built from the requested Prodigy'
write_fixture_bundle "${fixture_prodigy_digest}"

expect_case success 0 'PRODIGY_DEV_HARNESS_PASS' normal success 0 1
expect_case command_failure 1 'removeCluster exited with status 42' normal command-failure 0 0
expect_case missing_receipt 1 'removeCluster did not report exact success receipt' normal missing-receipt 0 0
expect_case original_failure 1 'cluster has no single reported master' original-failure command-failure 0 0
expect_case original_signal 143 'removeCluster exited with status 42' signal command-failure 1 0

# A caller that supplies the Mothership state owns its daemon: the harness
# removes its cluster but leaves that daemon serving the caller.
shared_state="${work_root}/shared-mothership-state"
mkdir -p "${shared_state}"
shared_result="$(run_case shared_state normal success 0 1 "${shared_state}")"
IFS=$'\t' read -r shared_status shared_tmpdir shared_output <<< "${shared_result}"
[[ "${shared_status}" == 0 ]] || { cat "${shared_output}" >&2; fail "shared_state: expected status 0, got ${shared_status}"; }
grep -Fxq removeCluster "${work_root}/shared_state.events" || fail "shared_state: the cluster was not removed"
! grep -Fxq stop "${work_root}/shared_state.events" || fail "shared_state: the harness stopped a daemon it does not own"

expect_partial_create_case()
{
   local name="$1"
   local scenario="$2"
   local expect_remove="$3"
   local result status tmpdir output
   result="$(run_case "${name}" "${scenario}" success 0 0)"
   IFS=$'\t' read -r status tmpdir output <<< "${result}"
   [[ "${status}" == 1 ]] || {
      cat "${output}" >&2
      fail "${name}: expected original create failure status 1, got ${status}"
   }
   grep -Fq 'Mothership could not create the test cluster' "${output}" || fail "${name}: missing create failure"
   if [[ "${expect_remove}" == 1 ]]
   then
      [[ -s "${tmpdir}/remove.log" ]] || fail "${name}: partial create did not retain removal receipt"
      grep -Fxq removeCluster "${work_root}/${name}.events" || fail "${name}: partial create did not invoke removeCluster"
   else
      [[ ! -e "${tmpdir}/remove.log" ]] || fail "${name}: non-owned or uncreated receipt invoked removeCluster"
      ! grep -Fxq removeCluster "${work_root}/${name}.events" || fail "${name}: non-owned or uncreated receipt invoked removeCluster"
   fi
}

expect_partial_create_case partial_create partial-create 1

# An interrupted createCluster leaves no result receipt, but it may already
# own a provider workspace: cleanup must still ask Mothership to remove it.
interrupted_result="$(run_case interrupted_create interrupted-create success 0 0)"
IFS=$'\t' read -r interrupted_status interrupted_tmpdir interrupted_output <<< "${interrupted_result}"
[[ "${interrupted_status}" == 143 ]] || {
   cat "${interrupted_output}" >&2
   fail "interrupted_create: expected signal status 143, got ${interrupted_status}"
}
grep -Fxq interrupted-create "${work_root}/interrupted_create.events" ||
   fail "interrupted_create: fixture did not interrupt createCluster"
grep -Fxq removeCluster "${work_root}/interrupted_create.events" ||
   fail "interrupted_create: interrupted createCluster was not removed"
[[ -s "${interrupted_tmpdir}/remove.log" ]] || fail "interrupted_create: removal receipt was not retained"
expect_partial_create_case partial_other_name partial-other-name 0
expect_partial_create_case partial_not_created partial-not-created 0

# CTest kills a timed-out test with SIGKILL, so the harness traps never run
# and the cluster leaks. Under prodigy_dev_test_deadline.sh, a test whose
# createCluster blocks forever is TERMed at its internal deadline instead.
# A matrix script without a TERM trap runs the harness, as in the master
# failure matrix. The harness traps must still ask Mothership to remove the
# cluster, and the provider Mothership started in its own session is left to
# Mothership.
deadline_runner="$(cd "$(dirname "${source_harness}")" && pwd -P)/prodigy_dev_test_deadline.sh"
[[ -r "${deadline_runner}" ]] || fail "deadline runner is missing: ${deadline_runner}"
hung_events="${work_root}/hung_create.events"
hung_output="${work_root}/hung_create.output"
hung_provider_pid_file="${work_root}/hung_create.provider.pid"
hung_create_pid_file="${work_root}/hung_create.create.pid"
: > "${hung_events}"
hung_started="${SECONDS}"
set +e
env "MOCK_EVENTS=${hung_events}" \
   "MOCK_WORKSPACE=${fixture_workspace_base}/prodigy-vdc-0xdead" \
   "MOCK_SCENARIO=hung-create" \
   "MOCK_REMOVE=success" \
   "MOCK_PROVIDER_PID=${hung_provider_pid_file}" \
   "MOCK_CREATE_PID=${hung_create_pid_file}" \
   "PRODIGY_DEV_KEEP_TMP=0" \
   "PRODIGY_DEV_TEST_DEADLINE_SECONDS=3" \
   timeout -s KILL 40 bash "${deadline_runner}" \
   env "PATH=${mock_bin}:${PATH}" bash -c '"$@"; echo "matrix continued after the harness"' matrix \
   "${subject}" "${fixture_repo}/build/prodigy" --require-brain-log-substring=fixture-ready \
   > "${hung_output}" 2>&1
hung_status="$?"
set -e
hung_elapsed=$((SECONDS - hung_started))
hung_provider_pid="$(cat "${hung_provider_pid_file}" 2>/dev/null || true)"
hung_create_pid="$(cat "${hung_create_pid_file}" 2>/dev/null || true)"
provider_survived=0
if [[ "${hung_provider_pid}" =~ ^[0-9]+$ ]] && prodigy_test_signal 0 "${hung_provider_pid}" 2>/dev/null
then
   provider_survived=1
   prodigy_test_signal TERM "${hung_provider_pid}" 2>/dev/null || true
fi
[[ "${hung_status}" == 124 ]] || {
   cat "${hung_output}" >&2
   fail "hung_create: expected the internal deadline's status 124, got ${hung_status} after ${hung_elapsed}s"
}
(( hung_elapsed < 30 )) || fail "hung_create: the internal deadline took ${hung_elapsed}s"
grep -Fq 'internal deadline of 3s expired' "${hung_output}" || {
   cat "${hung_output}" >&2
   fail "hung_create: the runner did not report its deadline"
}
[[ "$(tr '\n' ' ' < "${hung_events}")" == "createCluster hung-create removeCluster stop " ]] || {
   cat "${hung_events}" >&2
   fail "hung_create: the harness traps did not follow the blocked createCluster with removeCluster"
}
[[ "${hung_create_pid}" =~ ^[0-9]+$ ]] && ! prodigy_test_signal 0 "${hung_create_pid}" 2>/dev/null ||
   fail "hung_create: the blocked createCluster outlived the deadline"
[[ "${provider_survived}" == 1 ]] || fail "hung_create: the runner signalled the provider Mothership owns"
! grep -q '^matrix continued' "${hung_output}" || fail "hung_create: the matrix kept running past the deadline"
hung_tmpdir="$(sed -n 's/^DEBUG: preserved tmpdir //p' "${hung_output}" | tail -n 1)"
[[ -n "${hung_tmpdir}" && -s "${hung_tmpdir}/remove.log" ]] || fail "hung_create: removal receipt was not retained"

# A per-case timeout around the harness may only TERM it.  GNU timeout signals
# its whole process group, so a kill-after SIGKILLs the harness traps and the
# removeCluster they run part way: the provider is stopped, but its workspace,
# its registry record and the run's Mothership daemon all leak.  CTest's
# TIMEOUT, under prodigy_dev_test_deadline.sh, stays the only hard backstop.
# Under such a plain timeout a slow removal still completes.
slow_events="${work_root}/slow_remove.events"
slow_output="${work_root}/slow_remove.output"
: > "${slow_events}"
set +e
env "MOCK_EVENTS=${slow_events}" \
   "MOCK_WORKSPACE=${fixture_workspace_base}/prodigy-vdc-0xbeef" \
   "MOCK_SCENARIO=hung-create" \
   "MOCK_REMOVE=slow-success" \
   "MOCK_PROVIDER_PID=${work_root}/slow_remove.provider.pid" \
   "MOCK_CREATE_PID=${work_root}/slow_remove.create.pid" \
   "PRODIGY_DEV_KEEP_TMP=0" \
   "PATH=${mock_bin}:${PATH}" \
   timeout --preserve-status 2s "${subject}" "${fixture_repo}/build/prodigy" \
   --require-brain-log-substring=fixture-ready > "${slow_output}" 2>&1
slow_status="$?"
set -e
slow_provider_pid="$(cat "${work_root}/slow_remove.provider.pid" 2>/dev/null || true)"
[[ ! "${slow_provider_pid}" =~ ^[0-9]+$ ]] || prodigy_test_signal TERM "${slow_provider_pid}" 2>/dev/null || true
[[ "$(tr '\n' ' ' < "${slow_events}")" == "createCluster hung-create removeCluster removeCluster-done stop " ]] || {
   cat "${slow_events}" "${slow_output}" >&2
   fail "slow_remove: a timed-out harness did not finish its removal and stop its daemon (status ${slow_status})"
}
tests_dir="$(cd "$(dirname "${source_harness}")" && pwd -P)"
python3 - "${tests_dir}" <<'KILL_AFTER_CONTRACT' || fail "a timeout around the harness carries a kill-after"
import pathlib, re, sys
failures = []
for script in sorted(pathlib.Path(sys.argv[1]).glob("prodigy_dev_*.sh")):
    logical, start = "", 0
    for number, line in enumerate(script.read_text().splitlines(), 1):
        if not logical:
            start = number
        logical += line
        if line.rstrip().endswith("\\"):
            logical = logical.rstrip()[:-1] + " "
            continue
        words = logical.split()
        if "timeout" in words and re.search(r'HARNESS|netns_harness', logical) and (
                re.search(r'(^|\s)(-k\s*\S+|--kill-after(=|\s)\S+|-s\s*(KILL|9)\b|--signal(=|\s)(KILL|9)\b)', logical)):
            failures.append(f"{script.name}:{start}: {logical.strip()}")
        logical = ""
for failure in failures:
    print(f"FAIL: kill-after timeout around the harness: {failure}", file=sys.stderr)
sys.exit(1 if failures else 0)
KILL_AFTER_CONTRACT

echo 'PASS: netns harness cleanup receipts preserve primary status and evidence'
