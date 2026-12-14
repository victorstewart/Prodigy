"""Exercise the real provider EXIT handler with a competing public-boundary owner."""
import os
import pathlib
import re
import signal
import subprocess
import sys
import tempfile
import time

from prodigy_test_signal import signal_group


def main():
    provider = pathlib.Path(sys.argv[1]).read_text()
    cleanup = re.search(r"^cleanup\(\)\n\{.*?^\}", provider, re.M | re.S).group()
    with tempfile.TemporaryDirectory() as directory:
        root = pathlib.Path(directory)
        lock = root / "boundary.lock"
        lock.mkdir()
        # No privileged command is executed. Record shared operations and
        # allow the release command to act on only this disposable lock.
        harness = r"""
set -e
cd "$1"
verification=$3
boundary_lock="$PWD/boundary.lock"
boundary_owned=$2
fake_boundary=1
machine_count=0
machine_pids=() child_names=() storage_mounts=()
ready_path=unused seed_runtime_path=unused runtime_path=unused cleanup_receipt_path=receipt
control_socket_path=unused/socket cgroup_control= cgroup_root= cgroup_scope=
filesystem_root=unused filesystem_image=unused boundary_bpffs=unused host_edge=unused
parent_ns=unused runtime_identity=123 host_ipv4_forward= host_ipv6_forward= private4_subnet=unused
workspace=unused adopted_mode=0 adoption_committed=0 cleaned=0
ip() { :; }
iptables() { echo ipv4 >> events; }
ip6tables() { echo ipv6 >> events; }
public_ingress_policy() { echo ingress >> events; }
sysctl() { echo forwarding >> events; }
vdc_resolve_owned_boundary() { return 1; }
mountpoint() { return 1; }
sleep() { :; }
kill() { :; }
xargs() { cat > /dev/null; }
find() { :; }
rmdir() { [[ ${!#} != "$boundary_lock" ]] || command rmdir -- "$boundary_lock"; }
rm() {
    for path; do
        if [[ $path == "$boundary_lock" ]]; then command rmdir -- "$boundary_lock"; fi
        if [[ $path == "$boundary_lock/owner" ]]; then command rm -f -- "$path"; fi
    done
    return 0
}
restore_cgroup_scope_if_idle() { :; }
vdc_owned_resources_absent() { echo verified >> events; [[ $verification != fail ]]; }
vdc_cleanup_receipt_text() { echo clean; }
atomic_write() { echo "$2" > "$1"; }
"""
        def exercise(owned, verification):
            (root / "events").write_text("")
            result = subprocess.run(["bash", "-c", harness + "\n" + cleanup + "\ncleanup", "test",
                                     directory, str(owned), verification], capture_output=True, text=True)
            return result.returncode, (root / "events").read_text().splitlines()
        code, events = exercise(0, "ok")
        assert code == 0 and events == ["verified"] and lock.is_dir(), (code, events)
        code, events = exercise(1, "fail")
        assert code != 0 and "ipv6" in events and lock.is_dir(), (code, events)
        code, events = exercise(1, "ok")
        assert code == 0 and "ipv4" in events and events[-1] == "verified" and not lock.exists(), (code, events)
        # The owner record does not change who may release the boundary.
        lock.mkdir()
        (lock / "owner").write_text("runtimeIdentity=123\nworkspace=/unused\n")
        code, events = exercise(0, "ok")
        assert code == 0 and (lock / "owner").is_file(), (code, events)
        code, events = exercise(1, "ok")
        assert code == 0 and not lock.exists(), (code, events)
        print("Competing cleanup preserved the serving lock and rules; owner released it after verified cleanup.")
        owner_summary(provider, root)


def function(provider, name):
    return re.search(r"^" + name + r"\(\)\n\{.*?^\}", provider, re.M | re.S).group()


def owner_summary(provider, root):
    """A provider refused the boundary names its holder, and tells a live one from a stale one."""
    script = "set -uo pipefail\n" + function(provider, "provider_process") + "\n" + \
        function(provider, "vdc_boundary_owner_summary") + '\nvdc_boundary_owner_summary "$1"\n'
    lock = root / "summary.lock"
    lock.mkdir()
    workspace = root / "workspace"
    workspace.mkdir()

    def summary():
        result = subprocess.run(["bash", "-c", script, "summary", str(lock)], capture_output=True, text=True)
        assert result.returncode == 0, result
        return result.stdout

    assert summary() == "owner unrecorded", summary()
    (lock / "owner").write_text("runtimeIdentity=not-a-number\n")
    assert summary() == "owner record unreadable", summary()
    (lock / "owner").write_text(f"runtimeIdentity=4242\nworkspace={workspace}\n")
    assert summary().startswith("stale owner runtime=4242 workspace="), summary()
    if not os.path.exists("/proc/self/cmdline"):
        print("Boundary owner summary named unrecorded, unreadable and stale owners (no /proc for a live one).")
        return
    # A stand-in provider with the real provider's argv shape.
    serve = root / "serve.sh"
    serve.write_text("sleep 30\n")
    stand_in = subprocess.Popen(["bash", "-c", 'exec 3<"$1"; exec -a bash bash /proc/self/fd/3 --serve "$2" '
                                 + " ".join(["x"] * 11), "launcher", str(serve), str(workspace)],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    try:
        (workspace / "virtual-datacenter.pid").write_text(f"{stand_in.pid}\n")
        deadline = time.time() + 10
        while time.time() < deadline and "running" not in summary():
            time.sleep(0.05)
        assert summary() == f"owner runtime=4242 workspace={workspace} provider={stand_in.pid} running", summary()
    finally:
        signal_group(stand_in.pid, signal.SIGKILL)
        stand_in.wait()
    assert summary().startswith("stale owner runtime=4242"), summary()
    print("Boundary owner summary named unrecorded, unreadable, live and stale owners without releasing the lock.")
    assert lock.is_dir() and (lock / "owner").is_file()


if __name__ == "__main__":
    main()
