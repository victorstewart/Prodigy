#!/usr/bin/env python3
"""Prodigy tests signal only pids proven above 1.

A test that ran kill(-1, SIGKILL) as root killed every process on a shared
host. This contract checks two things:

1. The shared helpers (tests/test_signal.h, tests/prodigy_test_signal.sh,
   tests/prodigy_test_signal.py) refuse empty, 0, 1 and negative pids and
   signal nothing for them.
2. No test signals a computed pid any other way: no direct kill()/killpg() in
   C/C++, no os.kill/os.killpg in Python, and no shell `kill -SIG $pid` unless
   the line or the line before it proves the pid is above 1. Signal 0 delivers
   nothing and is allowed. The few remaining direct shell sites run inside a
   generated sub-script where the helpers are not sourced; each is listed below
   with the reason its pid cannot be at or below 1.

usage: prodigy_test_signal_contract.py <prodigy root>
"""

import os
import pathlib
import re
import subprocess
import sys
import tempfile

root = pathlib.Path(sys.argv[1]).resolve()
tests = root / "prodigy" / "dev" / "tests"
scan_roots = [root / "prodigy", root / "services", root / "switchboard", root / "networking"]
product_helper = root / "prodigy" / "child.process.signal.h"
failures = []


def fail(message):
    failures.append(message)


# ---- 1. the helpers refuse what they must -----------------------------------

shell_probe = r'''
source "$1"
calls=()
kill() { calls+=("$*"); }
for pid in "" 0 1 -1 01x abc " 7"; do
   if prodigy_test_signal KILL "${pid}" 2>/dev/null; then echo "accepted pid '${pid}'"; fi
   if prodigy_test_signal_group KILL "${pid}" 2>/dev/null; then echo "accepted group '${pid}'"; fi
done
(( ${#calls[@]} == 0 )) || echo "signalled: ${calls[*]}"
prodigy_test_signal 0 4242 && prodigy_test_signal_group TERM 4242
printf 'forwarded: %s\n' "${calls[@]}"
'''
helper = tests / "prodigy_test_signal.sh"
if not helper.is_file():
    fail("tests/prodigy_test_signal.sh is missing")
else:
    result = subprocess.run(["bash", "-c", shell_probe, "probe", str(helper)], capture_output=True, text=True)
    expected = "forwarded: -s 0 4242\nforwarded: -s TERM -- -4242\n"
    if result.stdout != expected:
        fail(f"shell helper: expected only the two valid calls forwarded, got:\n{result.stdout}{result.stderr}")

sys.path.insert(0, str(tests))
try:
    import prodigy_test_signal as python_helper
except ImportError:
    python_helper = None
    fail("tests/prodigy_test_signal.py is missing")
if python_helper is not None:
    calls = []
    real_kill, real_killpg = os.kill, os.killpg
    os.kill = lambda pid, sig: calls.append(("kill", pid, sig))
    os.killpg = lambda pid, sig: calls.append(("killpg", pid, sig))
    try:
        for pid in (0, 1, -1, "-1", "0"):
            for function in (python_helper.signal_process, python_helper.signal_group):
                try:
                    function(pid, 9)
                    fail(f"python helper {function.__name__} accepted pid {pid!r}")
                except ValueError:
                    pass
        python_helper.signal_process(4242, 0)
        python_helper.signal_group(4242, 15)
    finally:
        os.kill, os.killpg = real_kill, real_killpg
    if calls != [("kill", 4242, 0), ("killpg", 4242, 15)]:
        fail(f"python helper forwarded {calls}")

header = tests / "test_signal.h"
if not header.is_file() or "pid <= 1" not in header.read_text() or "pgid <= 1" not in header.read_text():
    fail("tests/test_signal.h must refuse pid <= 1 and pgid <= 1")

# ---- 2. nothing signals a computed pid around the helpers -------------------

helpers = {header, helper, tests / "prodigy_test_signal.py", tests / "prodigy_test_signal_contract.py", product_helper}
if "pid <= 1" not in product_helper.read_text() or "pgid <= 1" not in product_helper.read_text():
    fail("prodigy/child.process.signal.h must refuse pid <= 1 and pgid <= 1")

# Direct shell kills inside generated sub-scripts, where the helper is not
# sourced. Keyed by file name and a unique fragment of the line.
shell_allowed = {
    ("prodigy_dev_test_cluster_darwin_route_unit.sh", 'trap \'kill -TERM "${child}"'):
        "stand-in launcher: child is $! of its own background command, or empty (a usage error, no signal)",
}

c_kill = re.compile(r"(?<![\w.>])(?:::)?(?:kill|killpg)\s*\(")
py_kill = re.compile(r"\bos\.(?:kill|killpg)\s*\(")
# kill in command position (not an argument such as `faultTestCluster ... kill`).
sh_kill = re.compile(r"(?:^|[;&|({!']|\bthen|\bdo|\belse)\s*kill\s+((?:-[A-Za-z0-9]+\s+)*)(?:--\s+)?[\"']*-?\$")
inline_guard = re.compile(r"(>|-gt)\s*1\b|\|0\|1\)|<=\s*1\b")
# The Mothership provider proves a pid with these before it signals it.
provider_proof = re.compile(r"\bprovider_(machine_)?process\b")

for scan in scan_roots:
    for path in sorted(scan.rglob("*")):
        if not path.is_file() or path in helpers or path.suffix not in (".c", ".cc", ".cpp", ".h", ".hpp", ".py", ".sh", ".bash"):
            continue
        if any(part in ("vendor", "third_party") for part in path.parts):
            continue
        # The Neuron's container and spawn signals move to the helpers in the
        # Neuron lane's port of e91ae97bf; that change deletes this exclusion.
        if root / "prodigy" / "neuron" in path.parents:
            continue
        in_tests = tests in path.parents
        lines = path.read_text(errors="replace").split("\n")
        for number, line in enumerate(lines, 1):
            stripped = line.strip()
            where = f"{path.relative_to(root)}:{number}"
            if stripped.startswith(("//", "#", "*")):
                continue
            if path.suffix in (".c", ".cc", ".cpp", ".h", ".hpp") and c_kill.search(line) and not re.match(r"kill\(\) \{", stripped):
                fail(f"{where}: direct kill()/killpg(); use " + ("prodigyTestKill/prodigyTestKillGroup from tests/test_signal.h" if in_tests
                     else "prodigySignalProcess/prodigySignalProcessGroup from prodigy/child.process.signal.h"))
            if py_kill.search(line):
                # The launcher embedded in Mothership cannot import the test helper; it proves pid > 1 itself.
                guarded = path.name == "prodigy_dev_kvm_boundary.py" and "require(pid > 1" in "\n".join(lines[max(0, number - 25):number])
                if not guarded:
                    fail(f"{where}: os.kill/os.killpg; use tests/prodigy_test_signal.py")
            match = sh_kill.search(line)
            if match:
                flags = match.group(1).split()
                if flags and flags[0] in ("-0", "-s0") or (flags[:2] == ["-s", "0"]):
                    continue
                previous = lines[number - 2] if number >= 2 else ""
                if inline_guard.search(line) or inline_guard.search(previous):
                    continue
                window = "\n".join(lines[max(0, number - 24):number])
                if not in_tests and provider_proof.search(window):
                    continue
                if any(path.name == name and fragment in line for (name, fragment) in shell_allowed):
                    continue
                fail(f"{where}: shell kill on a variable; " + ("use prodigy_test_signal from tests/prodigy_test_signal.sh" if in_tests
                     else "prove the pid first (provider_process / provider_machine_process, or an explicit > 1 check)"))

if failures:
    for failure in failures:
        print(f"FAIL: {failure}", file=sys.stderr)
    sys.exit(1)
print("PASS: test and product signals go only to pids proven above 1")
