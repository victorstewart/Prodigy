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
        failed_removal(provider, root)
        stale_masquerade(provider, root)


def function(provider, name):
    return re.search(r"^" + name + r"\(\)\n\{.*?^\}", provider, re.M | re.S).group()


def failed_removal(provider, root):
    """The stopped provider's failure evidence must survive its caller's cleanup."""
    # Exercise the body following the provider's root-only entry check. All
    # paths lie in the temporary directory and there is no live provider.
    stop = function(provider, "stop_datacenter_locked")
    script = 'stop_datacenter_locked() {\n' + stop[stop.index('   local workspace='):] + r"""
set -eu
valid_workspace_control_pair() { [[ "$1" == "$PWD/retired" && "$2" == "$PWD/control/socket" ]]; }
pair_workspace_reset_flagged() { return 1; }
runtime_identity_for_workspace() { echo 123; }
provider_process() { return 1; }
valid_retained_cgroup_root() { [[ "$1" == "$PWD/missing" ]]; }
vdc_cleanup_receipt_exact() { [[ $(<"$1") == complete ]]; }
vdc_resolve_owned_boundary() { return 1; }
restore_cgroup_scope_if_idle() { :; }
ip() { exit 2; }
stop_datacenter_locked "$PWD/retired" "$PWD/control/socket"
"""
    workspace = root / "retired"
    workspace.mkdir()
    (workspace / "virtual-datacenter.pid").write_text("123\n")
    (workspace / "virtual-datacenter.cgroup").write_text(f"{root}/missing\n")
    receipt = workspace / "virtual-datacenter.cleanup"
    receipt.write_text("failed\n")
    result = subprocess.run(["bash", "-c", script], cwd=root, capture_output=True)
    assert result.returncode == 1 and receipt.is_file() and receipt.read_text() == "failed\n", result.stderr
    receipt.write_text("complete\n")
    subprocess.run(["bash", "-c", script], cwd=root, check=True)
    assert not workspace.exists()


def stale_masquerade(provider, root):
    """A released lock does not imply the previous owner's shared NAT rules are gone."""
    begin = provider.index('   mkdir -- "${boundary_lock}"')
    acquire = provider[begin:provider.index("\nfi\n", begin)]
    helpers = provider[provider.index("vdc_owned_resources_absent()\n"):provider.index("\ncleanup()\n")]
    script = helpers + r"""
set -eu
boundary_lock="$PWD/new.lock"
runtime_identity=124 workspace="$PWD/new"
failed() { exit "$1"; }
stale=$1
ip6tables() {
    [[ "$*" == "-t nat -C POSTROUTING -s "*' -j MASQUERADE' ]] || exit 2
    [[ "$stale" != "error" ]] || return 4
    [[ "$6" == "$stale" ]]
}
""" + acquire
    for stale in ("fd00:31::2/128", "2602:fac0:0:12ab:34cd::/88", "error"):
        result = subprocess.run(["bash", "-c", script, "test", stale], cwd=root, capture_output=True)
        assert result.returncode == 1 and not (root / "new.lock").exists(), (stale, result.stderr)
    subprocess.run(["bash", "-c", script, "test", "none"], cwd=root, check=True)
    assert (root / "new.lock" / "owner").is_file()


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
