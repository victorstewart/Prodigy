#!/usr/bin/env bash
# The real mothership binary behind its on-demand daemon: each command must
# behave exactly like a plain process (streams, exit codes, cwd-relative
# paths), N concurrent commands must share one daemon, a different binary must
# drain the old daemon and start its own, and `mothership stop` must drain it.
# Unprivileged; everything lives in a private temporary directory.
set -uo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/prodigy_test_signal.sh"

mothership="${1:?usage: $0 /path/to/mothership}"
mothership="$(cd "$(dirname "$mothership")" && pwd)/$(basename "$mothership")"
[ -x "$mothership" ] || { echo "FAIL: $mothership is not executable" >&2; exit 1; }

root="$(mktemp -d /tmp/prodigy-mothership-daemon-cli-XXXXXX)"
chmod 0700 "$root"
export PRODIGY_MOTHERSHIP_TIDESDB_PATH="$root/state"
export PRODIGY_MOTHERSHIP_DAEMON_DIR="$root/daemon"
export PRODIGY_MOTHERSHIP_DAEMON_IDLE_SECONDS=300
daemon_log="$root/daemon/daemon.log"

failures=0
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*" >&2; failures=$((failures + 1)); }
check() { local name="$1"; shift; if "$@"; then pass "$name"; else fail "$name"; fi; }
# grep -c prints 0 and fails when nothing matches; a missing log is 0 too.
starts() { local count; count="$(grep -c '^start pid=' "$daemon_log" 2>/dev/null)"; echo "${count:-0}"; }
daemon_pid() { cat "$root/daemon/daemon.pid" 2>/dev/null || true; }
alive() { [ -n "$1" ] && [ -d "/proc/$1" ] && ! grep -q '^State:[[:space:]]*Z' "/proc/$1/status" 2>/dev/null; }

cleanup() {
  "$mothership" stop > /dev/null 2>&1 || true
  PRODIGY_MOTHERSHIP_TIDESDB_PATH="$root/state" PRODIGY_MOTHERSHIP_DAEMON_DIR="$root/daemon" "$root/mothership-next" stop > /dev/null 2>&1 || true
  local pid
  pid="$(daemon_pid)"
  if alive "$pid"; then prodigy_test_signal KILL "$pid" 2>/dev/null || true; fi
  rm -rf "$root"
}
trap cleanup EXIT

# --- stream and exit-code fidelity -------------------------------------------
# Command substitution returns only when every holder of the pipe has closed it,
# so a daemon that kept the command's stdout would hang here.
started=$(date +%s)
out="$(timeout 60 "$mothership" printClusters 2> "$root/err")"
status=$?
elapsed=$(( $(date +%s) - started ))
err="$(cat "$root/err")"
check "printClusters exits 0 through the daemon" test "$status" -eq 0
check "printClusters reports an empty registry" grep -q 'printClusters success=1 count=0' <<< "$out$err"
check "the command's output pipe closes when the command exits (${elapsed}s)" test "$elapsed" -lt 30
check "the first command started the daemon" test "$(starts)" -eq 1
printf '%s\n' "$out" > "$root/print.out"
printf '%s\n' "$err" > "$root/print.err"

out="$("$mothership" removeCluster missing-cluster 2> "$root/err")"
status=$?
err="$(cat "$root/err")"
check "removeCluster of a missing cluster fails with the command's own exit code" test "$status" -eq 1
check "the failure is reported by the command itself" grep -q 'removeCluster' <<< "$out$err"

"$mothership" printClusters extra > /dev/null 2>&1
check "an argument error exits 1" test "$?" -eq 1

# A relative store path resolves against the command's own working directory.
mkdir -p "$root/cwd"
(cd "$root/cwd" && PRODIGY_MOTHERSHIP_TIDESDB_PATH=relative-state "$mothership" printClusters > /dev/null 2>&1)
check "a relative store path resolves against the command's cwd" test "$?" -eq 0 -a -d "$root/cwd/relative-state/clusters"

# --- concurrency ---------------------------------------------------------------
pids=()
for index in $(seq 1 16); do
  timeout 60 "$mothership" printClusters > "$root/concurrent.$index" 2>&1 &
  pids+=($!)
done
concurrent_failures=0
for pid in "${pids[@]}"; do wait "$pid" || concurrent_failures=$((concurrent_failures + 1)); done
check "16 concurrent commands all succeed" test "$concurrent_failures" -eq 0
check "the concurrent commands shared the one daemon" test "$(starts)" -eq 1

# --- version mismatch ----------------------------------------------------------
cp "$mothership" "$root/mothership-next"
printf '\n' >> "$root/mothership-next"
chmod 0700 "$root/mothership-next"
old_pid="$(daemon_pid)"
"$root/mothership-next" printClusters > "$root/next.out" 2>&1
check "a different binary's command succeeds" test "$?" -eq 0
check "it drained the old daemon" grep -q '^drain requested' "$daemon_log"
for _ in $(seq 1 200); do alive "$old_pid" || break; sleep 0.05; done
check "the old daemon exited" bash -c "! [ -d /proc/$old_pid ] || grep -q '^State:[[:space:]]*Z' /proc/$old_pid/status"
check "a new daemon started for the new binary" test "$(starts)" -eq 2
new_sha="$(sha256sum "$root/mothership-next" | cut -d' ' -f1)"
check "the new daemon runs the new binary" grep -q "sha256=$new_sha" "$daemon_log"

# --- stop ----------------------------------------------------------------------
new_pid="$(daemon_pid)"
stop_out="$("$root/mothership-next" stop)"
status=$?
check "stop drains and reports the running daemon" test "$status" -eq 0
check "stop names the daemon it stopped" grep -q "stop success=1 running=1 pid=$new_pid" <<< "$stop_out"
check "the stopped daemon is gone" bash -c "! [ -d /proc/$new_pid ] || grep -q '^State:[[:space:]]*Z' /proc/$new_pid/status"
check "stop removed the socket" test ! -e "$root/daemon/sock"
stop_out="$("$root/mothership-next" stop)"
check "stop without a daemon reports none running" grep -q 'stop success=1 running=0' <<< "$stop_out"

if [ "$failures" -ne 0 ]; then
  echo "--- daemon.log" >&2
  cat "$daemon_log" >&2 2>/dev/null || echo "(no daemon log)" >&2
  echo "--- last command stderr" >&2
  cat "$root/err" >&2 2>/dev/null || true
  # A full shared /tmp looks like a daemon that never started.
  echo "--- scratch filesystem" >&2
  df -h "$root" >&2 2>/dev/null || true
  echo "FAILURES: $failures" >&2
  exit 1
fi
echo "ALL PASS"
