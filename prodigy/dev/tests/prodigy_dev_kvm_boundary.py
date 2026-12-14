#!/usr/bin/env python3
"""Own one disposable KVM guest and only its overlay, OVMF vars, and QEMU PID."""
from __future__ import annotations

import argparse
import base64
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time
import uuid
from typing import Sequence

MARKER = "/run/prodigy-disposable-linux"
MARKER_CONTENT = "prodigy-disposable-linux-v1"
COLD_REBOOT_HISTORY_LIMIT = 16
PERSISTENT_STATE_MAX_BYTES = 64 * 1024
RECOVERY_STATE_GROWTH_RESERVE_BYTES = 4 * 1024
RECOVERY_STORAGE_RESERVE_BYTES = 4 * 1024 * 1024
RECOVERY_STORAGE_RESERVE_INODES = 8
COLD_REBOOT_MAX_DELAY_MS = 24 * 60 * 60 * 1000
COLD_REBOOT_RELEASE_GRACE_MS = 30 * 1000
QEMU_EXEC_IDENTITY_OBSERVATION_SECONDS = 1.0


class BoundaryError(RuntimeError):
    pass


def require(value: bool, message: str) -> None:
    if not value:
        raise BoundaryError(message)


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def safe_path(path: Path, label: str, readonly: bool = False) -> Path:
    require(not path.is_symlink(), f"{label} must not be a symlink")
    resolved = path.resolve(strict=True)
    mode = resolved.stat().st_mode
    require(stat.S_ISREG(mode), f"{label} must be a regular file")
    require("," not in str(resolved) and "\n" not in str(resolved) and "\r" not in str(resolved), f"{label} path is unsafe for QEMU")
    if readonly:
        require(mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH) == 0, f"{label} must be read-only")
    return resolved


def safe_directory(path: Path, label: str) -> Path:
    require("," not in str(path) and "\n" not in str(path) and "\r" not in str(path), f"{label} path is unsafe for QEMU")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(not path.is_symlink(), f"{label} must not be a symlink")
    resolved = path.resolve(strict=True)
    require(resolved.is_dir(), f"{label} must be a directory")
    require("," not in str(resolved) and "\n" not in str(resolved) and "\r" not in str(resolved), f"{label} path is unsafe for QEMU")
    return resolved


def pinned(path: Path, expected: str, label: str, readonly: bool = False) -> Path:
    require(re.fullmatch(r"[0-9a-fA-F]{64}", expected) is not None, f"{label} SHA-256 must be hex")
    resolved = safe_path(path, label, readonly)
    require(digest(resolved).lower() == expected.lower(), f"{label} SHA-256 mismatch")
    return resolved


def proc_starttime(pid: int) -> str | None:
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()
    except (FileNotFoundError, IndexError):
        return None
    return fields[19] if len(fields) > 19 else None


def process_is_owned(pid: int, starttime: str, overlay: Path) -> bool:
    if proc_starttime(pid) != starttime:
        return False
    try:
        command = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace")
    except FileNotFoundError:
        return False
    return "qemu-system" in command and str(overlay) in command


def check_prerequisites(qemu: str, qemu_img: str) -> None:
    require(platform.system() == "Linux", "the KVM boundary launcher runs on Linux only")
    require(Path("/dev/kvm").is_char_device() and os.access("/dev/kvm", os.R_OK | os.W_OK), "/dev/kvm must be readable and writable")
    require(shutil.which(qemu) is not None and shutil.which(qemu_img) is not None, "QEMU and qemu-img are required")
    probe = subprocess.run([qemu, "-accel", "help"], text=True, capture_output=True, check=False)
    require(probe.returncode == 0 and re.search(r"(^|\s)kvm(\s|$)", probe.stdout) is not None, "QEMU does not advertise KVM")


def check_backing_chain(qemu_img: str, base: Path) -> None:
    result = subprocess.run([qemu_img, "info", "--output=json", str(base)], text=True, capture_output=True, check=False)
    require(result.returncode == 0, "qemu-img could not inspect base image")
    info = json.loads(result.stdout)
    require(not info.get("backing-filename") and not info.get("full-backing-filename"), "base image backing chain is not allowed")


def choose_loopback_port(port: int) -> None:
    require(1024 <= port <= 65535, "--ssh-port must be in 1024..65535")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", port))


def persistent_network(args: argparse.Namespace) -> dict[str, list[str]]:
    net = f"user,id=guestnet,hostfwd=tcp:127.0.0.1:{args.ssh_port}-:22"
    if args.guest_egress == "isolated":
        net = net.replace("user,", "user,restrict=on,")
    network = {"netdevs": [net], "devices": [f"virtio-net-pci,netdev=guestnet,mac={args.wan_mac}"]}
    if args.lan_mcast is not None:
        network["netdevs"].append(f"socket,id=clusterlan,mcast={args.lan_mcast},localaddr={args.lan_local_address}")
        network["devices"].append(f"virtio-net-pci,netdev=clusterlan,mac={args.lan_mac}")
    elif args.lan_udp_link:
        for index, (local, remote) in enumerate(args.lan_udp_link):
            network["netdevs"].append(f"socket,id=clusterlink{index},udp={remote},localaddr={local}")
            network["netdevs"].append(f"hubport,id=clusterhub{index},hubid=0,netdev=clusterlink{index}")
        network["netdevs"].append("hubport,id=clusterlan,hubid=0")
        network["devices"].append(f"virtio-net-pci,netdev=clusterlan,mac={args.lan_mac}")
    return network


def validate_persistent_network(command: list[str], expected: dict[str, object]) -> None:
    expected_netdevs, expected_devices = expected.get("netdevs"), expected.get("devices")
    require(isinstance(expected_netdevs, list) and isinstance(expected_devices, list) and
            all(isinstance(value, str) for value in expected_netdevs + expected_devices),
            "persistent network expectation is invalid")
    netdevs, devices = [], []
    index = 0
    while index < len(command):
        option = command[index]
        require(not (option == "-net" or option.startswith("-net=") or option == "-nic" or option.startswith("-nic=")),
                "legacy or implicit QEMU host networking is forbidden")
        if option in ("-netdev", "-device"):
            require(index + 1 < len(command), f"{option} lacks its value")
            value = command[index + 1]
            if option == "-netdev":
                require(not any(forbidden in value for forbidden in ("tap", "bridge", "vhost", "fd=", "helper=", "script=", "downscript=")),
                        "host-backed QEMU network mode is forbidden")
                netdevs.append(value)
            elif "netdev=" in value:
                devices.append(value)
            index += 2
        else:
            index += 1
    require(sorted(netdevs) == sorted(expected_netdevs), "QEMU netdevs differ from exact boundary network")
    require(sorted(devices) == sorted(expected_devices), "QEMU network devices differ from exact boundary network")


def qemu_command(args: argparse.Namespace, overlay: Path, vars_copy: Path, qmp_socket: Path | None = None) -> list[str]:
    network = persistent_network(args)
    command = [args.qemu, "-accel", "kvm", "-machine", "q35", "-cpu", "host", "-smp", str(args.cpus), "-m", str(args.memory_mb), "-display", "none", "-nodefaults", "-uuid", str(args.guest_uuid), "-smbios", f"type=1,uuid={args.guest_uuid}", "-drive", f"if=pflash,format=raw,readonly=on,file={args.ovmf_code}", "-drive", f"if=pflash,format=raw,file={vars_copy}", "-serial", f"file:{args.evidence_dir / 'serial.log'}", "-drive", f"file={overlay},if=virtio,format=qcow2,cache=none", "-netdev", network["netdevs"][0], "-device", network["devices"][0], "-pidfile", str(args.evidence_dir / "qemu.pid")]
    for netdev in network["netdevs"][1:]:
        command += ["-netdev", netdev]
    for device in network["devices"][1:]:
        command += ["-device", device]
    if qmp_socket is not None: command += ["-qmp", f"unix:{qmp_socket},server=on,wait=off"]
    return command + (["-drive", f"file={args.cidata},if=virtio,media=cdrom,readonly=on,format={args.cidata_format}"] if args.cidata else []) + (["-kernel", str(args.kernel), "-initrd", str(args.initrd), "-append", args.kernel_append] if args.kernel else [])


def safe_state_file(path: Path) -> Path:
    require(path.is_absolute(), "state path must be absolute")
    require(not path.exists() or not path.is_symlink(), "state path must not be a symlink")
    parent = path.parent.resolve(strict=True)
    require(parent.is_dir() and not parent.is_symlink(), "state parent must be a real directory")
    return parent / path.name


def command_matches(pid: int, starttime: str, command: list[str]) -> bool:
    if proc_starttime(pid) != starttime: return False
    try: actual = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")[:-1]
    except FileNotFoundError: return False
    return actual == [item.encode() for item in command]


def fsync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)


def state_bytes(state: dict[str, object]) -> bytes:
    return (json.dumps(state, sort_keys=True) + "\n").encode("utf-8")


def ensure_recovery_capacity(path: Path, state: dict[str, object]) -> None:
    """Refuse admission/release before disrupting a VM when receipts cannot fit."""
    require(len(state_bytes(state)) <= PERSISTENT_STATE_MAX_BYTES - RECOVERY_STATE_GROWTH_RESERVE_BYTES,
            "cold reboot state exceeds query budget including completion reserve")
    require(path.parent.stat().st_mode & 0o022 == 0, "state parent must not be group/other writable")
    capacity = os.statvfs(path.parent)
    available = capacity.f_bavail * capacity.f_frsize
    require(available >= RECOVERY_STORAGE_RESERVE_BYTES and
            (capacity.f_files == 0 or capacity.f_favail >= RECOVERY_STORAGE_RESERVE_INODES),
            f"insufficient recovery storage: availableBytes={available} availableInodes={capacity.f_favail}; "
            f"need {RECOVERY_STORAGE_RESERVE_BYTES} bytes and {RECOVERY_STORAGE_RESERVE_INODES} inodes "
            "before arming or stopping the VM; reclaim staging files or expand the filesystem")


def write_persistent_state(path: Path, state: dict[str, object]) -> None:
    require(path.parent.stat().st_mode & 0o022 == 0, "state parent must not be group/other writable")
    payload = state_bytes(state)
    require(len(payload) <= PERSISTENT_STATE_MAX_BYTES, "persistent state exceeds query budget")
    temporary = path.with_name(path.name + f".{os.getpid()}.tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as output:
            os.fchmod(output.fileno(), 0o600)
            output.write(payload); output.flush(); os.fsync(output.fileno())
        os.replace(temporary, path)
        fsync_directory(path.parent)
    finally:
        temporary.unlink(missing_ok=True)


def load_persistent_state(path: Path, task_id: str) -> dict[str, object]:
    path = safe_state_file(path)
    require(path.is_file() and not path.is_symlink(), "persistent state is absent")
    require(stat.S_IMODE(path.stat().st_mode) == 0o600, "persistent state must be mode 0600")
    state = json.loads(path.read_text())
    required = {"taskID", "qemuPID", "qemuStarttime", "qemuCommand", "overlay", "ovmfVars", "guestUUID", "machineID", "qmpSocket", "network", "boundaryVerification"}
    require(required <= state.keys() and state["taskID"] == task_id, "persistent state task identity mismatch")
    require(isinstance(state["qemuCommand"], list) and all(isinstance(item, str) for item in state["qemuCommand"]), "persistent QEMU command is invalid")
    require(isinstance(state["network"], dict), "persistent network state is invalid")
    validate_persistent_network(state["qemuCommand"], state["network"])
    require(isinstance(state["boundaryVerification"], dict), "persistent guest verification state is invalid")
    return state


def lifecycle_arguments(argv: Sequence[str]) -> tuple[str, Path, str, list[str]]:
    require(len(argv) >= 5 and argv[1:5] == ["--state", argv[2], "--task-id", argv[4]], "lifecycle usage requires OPERATION --state PATH --task-id ID")
    operation, state, task_id = argv[0], safe_state_file(Path(argv[2])), argv[4]
    require(re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", task_id) is not None, "task ID is invalid")
    return operation, state, task_id, list(argv[5:])


@contextlib.contextmanager
def task_state_lock(state_path: Path):
    """Serialize one task state without passing the lock to QEMU or the guest."""
    lock_path = state_path.with_name(state_path.name + ".lock")
    require(not lock_path.exists() or not lock_path.is_symlink(), "persistent state lock must not be a symlink")
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        lock_state = os.fstat(fd)
        require(stat.S_ISREG(lock_state.st_mode) and lock_state.st_uid == os.geteuid() and
                stat.S_IMODE(lock_state.st_mode) == 0o600,
                "persistent state lock must be a private regular file")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise BoundaryError("another lifecycle operation owns this task state") from error
        yield
    finally:
        os.close(fd)


def qmp_quit(socket_path: str) -> None:
    require(Path(socket_path).is_socket(), "QMP socket is absent")
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(5); client.connect(socket_path); client.recv(65536)
        client.sendall(b'{"execute":"qmp_capabilities"}' + bytes((13, 10))); client.recv(65536)
        client.sendall(b'{"execute":"quit"}' + bytes((13, 10)))


def persistent_guest_args(record: dict[str, object]) -> tuple[argparse.Namespace, str]:
    verification = record["boundaryVerification"]
    required = {"knownHosts", "sshPrivateKey", "sshUser", "sshPort", "bootTimeout", "guestUUID", "machineID", "hostMachineID"}
    require(isinstance(verification, dict) and required <= verification.keys(), "persistent guest verification state is incomplete")
    require(isinstance(verification["sshPort"], int) and isinstance(verification["bootTimeout"], int) and
            isinstance(verification["guestUUID"], str) and isinstance(verification["machineID"], str) and
            isinstance(verification["hostMachineID"], str) and
            all(isinstance(verification[key], str) for key in ("knownHosts", "sshPrivateKey", "sshUser")),
            "persistent guest verification state is malformed")
    ssh = verification.get("sshCommand", "ssh"); evidence_dir = verification.get("evidenceDir", ".")
    require(isinstance(ssh, str) and ssh and isinstance(evidence_dir, str) and evidence_dir,
            "persistent guest verification executor state is malformed")
    return argparse.Namespace(known_hosts=Path(verification["knownHosts"]), ssh_private_key=Path(verification["sshPrivateKey"]),
                              ssh_user=verification["sshUser"], ssh_port=verification["sshPort"],
                              boot_timeout=verification["bootTimeout"], guest_uuid=uuid.UUID(verification["guestUUID"]),
                              expected_machine_id=verification["machineID"], ssh=ssh,
                              evidence_dir=Path(evidence_dir)), verification["hostMachineID"]


def cluster_lan_mac_from_persistent_network(record: dict[str, object]) -> str:
    """Return the one LAN MAC admitted by the sealed QEMU network command."""
    network = record.get("network")
    command = record.get("qemuCommand")
    require(isinstance(network, dict) and isinstance(command, list), "persistent LAN network state is invalid")
    validate_persistent_network(command, network)
    devices = network.get("devices")
    netdevs = network.get("netdevs")
    require(isinstance(devices, list) and isinstance(netdevs, list) and
            all(isinstance(value, str) for value in devices + netdevs),
            "persistent LAN network state is invalid")
    lan_devices = [value for value in devices
                   if re.fullmatch(r"virtio-net-pci,netdev=clusterlan,mac=(02(?::[0-9a-f]{2}){5})", value)]
    require(len(lan_devices) == 1 and sum("id=clusterlan" in value.split(",") for value in netdevs) == 1,
            "persistent QEMU network has no exact cluster LAN device")
    return lan_devices[0].rsplit("=", 1)[1]


def derive_cluster_lan_ipv6(task_id: str, lan_mac: str, guest_uuid: str) -> tuple[ipaddress.IPv6Network, ipaddress.IPv6Address]:
    """Derive one task-private RFC4193 /64 and per-guest IID without host state."""
    require(re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", task_id) is not None, "task ID is invalid")
    require(re.fullmatch(r"02(?::[0-9a-f]{2}){5}", lan_mac) is not None, "cluster LAN MAC is invalid")
    try:
        parsed_uuid = uuid.UUID(guest_uuid)
    except ValueError as error:
        raise BoundaryError("guest UUID is invalid") from error
    require(str(parsed_uuid) == guest_uuid, "guest UUID is invalid")
    subnet_digest = hashlib.sha256(b"prodigy-cluster-lan-subnet-v1\0" + task_id.encode()).digest()
    network = ipaddress.IPv6Network((int.from_bytes(b"\xfd" + subnet_digest[:5] + b"\0" * 10, "big"), 64))
    iid = bytearray(hashlib.sha256(b"prodigy-cluster-lan-iid-v1\0" +
                                   bytes.fromhex(lan_mac.replace(":", "")) + parsed_uuid.bytes).digest()[-8:])
    iid[0] = (iid[0] & 0xfd) | 0x02  # locally administered, never multicast
    return network, ipaddress.IPv6Address(int(network.network_address) | int.from_bytes(iid, "big"))


def configure_cluster_lan_ipv6(record: dict[str, object], task_id: str) -> dict[str, str]:
    """Configure only the sealed guest's lan0 through its existing SSH boundary."""
    pid = record.get("qemuPID")
    starttime = record.get("qemuStarttime")
    command = record.get("qemuCommand")
    require(isinstance(pid, int) and isinstance(starttime, str) and isinstance(command, list) and
            command_matches(pid, starttime, command), "exact QEMU process identity mismatch")
    args, _host_machine_id = persistent_guest_args(record)
    verify_persistent_guest(record, pid, starttime)
    lan_mac = cluster_lan_mac_from_persistent_network(record)
    network, address = derive_cluster_lan_ipv6(task_id, lan_mac, str(args.guest_uuid))
    cidr = f"{address}/64"
    dropin = "/etc/systemd/network/10-cloud-init-lan0.network.d/50-prodigy-cluster-lan-ipv6.conf"
    content = "[Network]\nAddress=" + cidr + "\nIPv6AcceptRA=no\n"
    encoded = base64.b64encode(content.encode()).decode()
    # This is a fixed owner command: all variable fields are validated above and
    # shell-quoted; callers cannot select a guest command, file, or interface.
    script = (
        "test \"$(cat " + MARKER + ")\" = " + shlex.quote(MARKER_CONTENT) + "\n"
        "test \"$(cat /sys/class/net/lan0/address)\" = " + shlex.quote(lan_mac) + "\n"
        "test -f /etc/systemd/network/10-cloud-init-lan0.network\n"
        "dropin=" + shlex.quote(dropin) + "\n"
        "content=$(printf %s " + shlex.quote(encoded) + " | base64 -d)\n"
        "if test ! -f \"$dropin\" || test \"$(cat \"$dropin\")\" != \"$content\"; then\n"
        "  install -d -o root -g root -m 0755 /etc/systemd/network/10-cloud-init-lan0.network.d\n"
        "  tmp=$(mktemp /etc/systemd/network/10-cloud-init-lan0.network.d/.50-prodigy-cluster-lan-ipv6.conf.XXXXXX)\n"
        "  trap 'rm -f \"$tmp\"' EXIT\n"
        "  printf '%s' \"$content\" >\"$tmp\"\n"
        "  chown root:root \"$tmp\"; chmod 0644 \"$tmp\"; mv -f \"$tmp\" \"$dropin\"\n"
        "  trap - EXIT\n"
        "fi\n"
        "networkctl reload\nnetworkctl reconfigure lan0\n"
        "ip -j -6 address show dev lan0 | python3 -c " + shlex.quote(
            "import ipaddress,json,sys; expected=ipaddress.IPv6Interface(sys.argv[1]); "
            "found=[ipaddress.IPv6Interface(x['local']+'/'+str(x['prefixlen'])) for x in json.load(sys.stdin)[0]['addr_info'] "
            "if x.get('family') == 'inet6']; assert found.count(expected) == 1") + " " + shlex.quote(cidr) + "\n")
    result = guest_run(args, script, 30)
    require(result.returncode == 0, "guest failed exact cluster LAN IPv6 configuration")
    return {"interface": "lan0", "mac": lan_mac, "subnet": str(network), "address": cidr, "dropIn": dropin}


def query_guest_linux_identity(record: dict[str, object]) -> dict[str, object]:
    """Observe one live guest through its saved, pinned SSH boundary."""
    pid = record.get("qemuPID")
    starttime = record.get("qemuStarttime")
    command = record.get("qemuCommand")
    require(isinstance(pid, int) and isinstance(starttime, str) and isinstance(command, list) and
            command_matches(pid, starttime, command), "exact QEMU process identity mismatch")
    args, _host_machine_id = persistent_guest_args(record)
    verify_persistent_guest(record, pid, starttime)
    script = (
        "test \"$(cat " + MARKER + ")\" = " + shlex.quote(MARKER_CONTENT) + "\n"
        "machine=$(tr -d '\\n' </etc/machine-id)\n"
        "boot=$(tr -d '\\n' </proc/sys/kernel/random/boot_id)\n"
        "printf '%s\\n%s\\n' \"$machine\" \"$boot\"\n")
    result = guest_run(args, script, 30)
    values = result.stdout.splitlines()
    require(result.returncode == 0 and len(values) == 2,
            "guest Linux identity observation failed")
    machine_id, boot_id = values
    require(re.fullmatch(r"[0-9a-f]{32}", machine_id) is not None and
            machine_id == args.expected_machine_id and
            re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", boot_id) is not None,
            "guest Linux identity observation is invalid")
    return {"machineID": machine_id, "bootID": boot_id,
            "qemuPID": pid, "qemuStarttime": starttime}


def stop_persistent_qemu(record: dict[str, object], purpose: str) -> None:
    """Stop only the exact sealed QEMU process, with bounded signal fallback."""
    pid = int(record["qemuPID"])
    # kill(-1/0/1) as root would reach every process, the caller's group or init.
    require(pid > 1, f"refusing to signal recorded QEMU pid {pid}")
    starttime = str(record["qemuStarttime"])
    command = record["qemuCommand"]
    require(command_matches(pid, starttime, command), "exact QEMU process identity mismatch")
    qmp_quit(str(record["qmpSocket"]))
    for _ in range(100):
        if proc_starttime(pid) is None:
            return
        time.sleep(.1)
    require(command_matches(pid, starttime, command),
            f"exact QEMU process identity changed during {purpose}")
    os.kill(pid, signal.SIGTERM)
    for _ in range(100):
        if proc_starttime(pid) is None:
            return
        time.sleep(.1)
    require(command_matches(pid, starttime, command),
            f"exact QEMU process identity changed during {purpose}")
    os.kill(pid, signal.SIGKILL)
    for _ in range(100):
        if proc_starttime(pid) is None:
            return
        time.sleep(.1)
    require(proc_starttime(pid) is None, f"QEMU did not exit during {purpose}")


def qemu_pidfile(command: list[str]) -> Path:
    require("-pidfile" in command, "persistent QEMU command has no pidfile")
    index = command.index("-pidfile")
    require(index + 1 < len(command), "persistent QEMU pidfile argument is incomplete")
    return Path(command[index + 1])


def observe_spawned_qemu_identity(process: subprocess.Popen[str], command: list[str]) -> str:
    """Wait briefly for exec and /proc to expose the exact child we just spawned."""
    deadline = time.monotonic() + QEMU_EXEC_IDENTITY_OBSERVATION_SECONDS
    while True:
        if process.poll() is not None:
            raise BoundaryError(f"replacement QEMU exited during exec observation with status {process.returncode}")
        starttime = proc_starttime(process.pid)
        if starttime is not None and command_matches(process.pid, starttime, command):
            return starttime
        if time.monotonic() >= deadline:
            break
        time.sleep(.02)
    raise BoundaryError("replacement QEMU identity mismatch after bounded exec observation")


def verify_persistent_guest(record: dict[str, object], pid: int, starttime: str) -> None:
    verification = record["boundaryVerification"]
    required = {"knownHosts", "sshPrivateKey", "sshUser", "sshPort", "bootTimeout", "guestUUID", "machineID", "hostMachineID"}
    require(isinstance(verification, dict) and required <= verification.keys(), "persistent guest verification state is incomplete")
    require(isinstance(verification["sshPort"], int) and isinstance(verification["bootTimeout"], int) and
            isinstance(verification["guestUUID"], str) and isinstance(verification["machineID"], str) and
            isinstance(verification["hostMachineID"], str) and
            all(isinstance(verification[key], str) for key in ("knownHosts", "sshPrivateKey", "sshUser")),
            "persistent guest verification state is malformed")
    ssh = verification.get("sshCommand", "ssh")
    evidence_dir = verification.get("evidenceDir", ".")
    require(isinstance(ssh, str) and ssh and isinstance(evidence_dir, str) and evidence_dir,
            "persistent guest verification executor state is malformed")
    args = argparse.Namespace(known_hosts=Path(verification["knownHosts"]), ssh_private_key=Path(verification["sshPrivateKey"]),
                              ssh_user=verification["sshUser"], ssh_port=verification["sshPort"],
                              boot_timeout=verification["bootTimeout"], guest_uuid=uuid.UUID(verification["guestUUID"]),
                              expected_machine_id=verification["machineID"], ssh=ssh,
                              evidence_dir=Path(evidence_dir))
    class PersistentProcess:
        returncode = 1
        def poll(self) -> int | None:
            return None if command_matches(pid, starttime, record["qemuCommand"]) else self.returncode
    wait_for_guest(args, PersistentProcess())
    verify_guest_boundary(args, verification["hostMachineID"])


def canonical_cold_reboot_id(value: object, label: str) -> str:
    require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{32}", value) is not None,
            f"{label} must be canonical 32-hex")
    return value


def canonical_guest_uuid(value: object, label: str) -> str:
    require(isinstance(value, str), f"{label} must be a canonical UUID")
    try:
        parsed = uuid.UUID(value)
    except ValueError as error:
        raise BoundaryError(f"{label} must be a canonical UUID") from error
    require(str(parsed) == value, f"{label} must be a canonical UUID")
    return value


def canonical_sha256(value: object, label: str) -> str:
    require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None,
            f"{label} must be canonical lowercase SHA-256")
    return value


def current_host_machine_id() -> str:
    value = Path("/etc/machine-id").read_text().strip()
    require(re.fullmatch(r"[0-9a-f]{32}", value) is not None, "host machine identity is invalid")
    return value


def validate_stopped_recovery_boundary(record: dict[str, object], expected_guest_uuid: str) -> None:
    """Require a stopped record to remain the exact sealed disk/network boundary."""
    require(record.get("guestUUID") == expected_guest_uuid, "persistent guest UUID differs from recovery request")
    verification = record["boundaryVerification"]
    require(isinstance(verification, dict) and verification.get("guestUUID") == expected_guest_uuid,
            "persistent guest verification UUID differs from recovery request")
    host_machine_id = verification.get("hostMachineID")
    require(isinstance(host_machine_id, str) and re.fullmatch(r"[0-9a-f]{32}", host_machine_id) is not None and
            host_machine_id == current_host_machine_id(), "host machine identity differs from persistent boundary")
    overlay = safe_path(Path(str(record["overlay"])), "persistent overlay")
    vars_copy = safe_path(Path(str(record["ovmfVars"])), "persistent OVMF vars")
    qmp_socket = Path(str(record["qmpSocket"]))
    require(qmp_socket.is_absolute() and not qmp_socket.is_symlink() and qmp_socket.parent.resolve(strict=True).is_dir() and
            (not qmp_socket.exists() or qmp_socket.is_socket()),
            "persistent QMP socket path is unsafe")
    command = record["qemuCommand"]
    def option_value(option: str) -> str | None:
        if not isinstance(command, list) or command.count(option) != 1:
            return None
        index = command.index(option)
        return command[index + 1] if index + 1 < len(command) and isinstance(command[index + 1], str) else None
    pidfile = qemu_pidfile(command)
    require(option_value("-pidfile") == str(pidfile) and pidfile.is_absolute() and not pidfile.is_symlink() and
            pidfile.parent.resolve(strict=True).is_dir() and (not pidfile.exists() or pidfile.is_file()),
            "persistent QEMU pidfile path is unsafe")
    require(option_value("-accel") == "kvm" and option_value("-uuid") == expected_guest_uuid and
            f"file={overlay},if=virtio,format=qcow2,cache=none" in command and
            f"if=pflash,format=raw,file={vars_copy}" in command and
            option_value("-qmp") == f"unix:{qmp_socket},server=on,wait=off",
            "persistent QEMU disk or identity command is unsafe")
    validate_persistent_network(command, record["network"])


def completed_cold_reboot(receipt: dict[str, object], operation_id: str,
                          cohort_id: str | None = None) -> dict[str, object] | None:
    # Keep the original tiny helper interface for existing callers while new
    # callers pass one receipt directly.
    if "operationID" not in receipt and isinstance(receipt.get("lastColdReboot"), dict):
        receipt = receipt["lastColdReboot"]
    if receipt.get("operationID") != operation_id or receipt.get("completed") is not True:
        return None
    if cohort_id is not None and receipt.get("cohortID") != cohort_id:
        return None
    required = {"operationID", "beforePID", "beforeStarttime", "afterPID", "afterStarttime",
                "startedAtMonotonicMs", "completedAtMonotonicMs", "completed"}
    require(required <= receipt.keys(), "persistent cold reboot receipt is malformed")
    require(isinstance(receipt["startedAtMonotonicMs"], int) and isinstance(receipt["completedAtMonotonicMs"], int) and
            receipt["completedAtMonotonicMs"] > receipt["startedAtMonotonicMs"],
            "persistent cold reboot receipt timestamps are not strictly ordered")
    return receipt


def cold_reboot_archive_directory(state_path: Path, create: bool = False) -> Path | None:
    state_path = safe_state_file(state_path)
    require(state_path.parent.stat().st_mode & 0o022 == 0, "state parent must not be group/other writable")
    directory = state_path.with_name(state_path.name + ".completed-cold-reboots")
    if create:
        try:
            directory.mkdir(mode=0o700)
            fsync_directory(directory.parent)
        except FileExistsError:
            pass
    try: metadata = directory.lstat()
    except FileNotFoundError: return None
    require(stat.S_ISDIR(metadata.st_mode) and metadata.st_uid == os.geteuid() and
            stat.S_IMODE(metadata.st_mode) == 0o700,
            "cold reboot archive must be a private owned directory")
    return directory


def cold_reboot_receipt_sha256(receipt: dict[str, object]) -> str:
    return hashlib.sha256(json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def archived_cold_reboot(record: dict[str, object], state_path: Path,
                         operation_id: str) -> dict[str, object] | None:
    canonical_cold_reboot_id(operation_id, "archived operation ID")
    directory = cold_reboot_archive_directory(state_path)
    if directory is None:
        return None
    path = directory / (operation_id + ".json")
    try: fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError: return None
    except OSError as error:
        raise BoundaryError(f"cannot safely open cold reboot archive receipt: {error}") from error
    with os.fdopen(fd, "rb") as source:
        metadata = os.fstat(source.fileno())
        require(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == os.geteuid() and
                metadata.st_nlink == 1 and stat.S_IMODE(metadata.st_mode) == 0o600 and
                metadata.st_size <= PERSISTENT_STATE_MAX_BYTES,
                "cold reboot archive receipt must be a bounded private owned regular file")
        try: envelope = json.load(source)
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            raise BoundaryError("cold reboot archive receipt is corrupt") from error
    require(isinstance(envelope, dict) and
            set(envelope) == {"version", "taskID", "guestUUID", "receipt", "sha256"} and
            envelope["version"] == 1 and envelope["taskID"] == record.get("taskID") and
            envelope["guestUUID"] == record.get("guestUUID"),
            "cold reboot archive boundary identity mismatch")
    receipt = envelope["receipt"]
    require(isinstance(receipt, dict) and
            completed_cold_reboot(receipt, operation_id) is not None and
            envelope["sha256"] == cold_reboot_receipt_sha256(receipt),
            "cold reboot archive receipt is corrupt")
    return receipt


def persist_cold_reboot_archive(record: dict[str, object], state_path: Path,
                                receipt: dict[str, object]) -> None:
    """Publish an immutable receipt before its only inline copy can be evicted.

    The lifecycle lock covers both files. A crash before the state replacement
    leaves an identical archive duplicate; retry accepts that duplicate exactly.
    """
    operation_id = canonical_cold_reboot_id(receipt.get("operationID"), "archived operation ID")
    require(completed_cold_reboot(receipt, operation_id) is not None,
            "cannot archive an unfinished cold reboot")
    existing = archived_cold_reboot(record, state_path, operation_id)
    if existing is not None:
        require(existing == receipt, "cold reboot archive operation ID conflicts with durable receipt")
        return
    require(isinstance(record.get("taskID"), str) and isinstance(record.get("guestUUID"), str),
            "cold reboot archive requires boundary identity")
    envelope = {"version": 1, "taskID": record["taskID"], "guestUUID": record["guestUUID"],
                "receipt": receipt, "sha256": cold_reboot_receipt_sha256(receipt)}
    directory = cold_reboot_archive_directory(state_path, create=True)
    assert directory is not None
    write_persistent_state(directory / (operation_id + ".json"), envelope)


def completed_cold_reboot_for(record: dict[str, object], operation_id: str,
                              cohort_id: str | None = None, *,
                              state_path: Path | None = None) -> dict[str, object] | None:
    """Find exact retries in current, recent, then archived durable receipts."""
    def exact(receipt: dict[str, object]) -> dict[str, object] | None:
        completed = completed_cold_reboot(receipt, operation_id)
        if completed is not None:
            require(cohort_id is None or completed.get("cohortID") == cohort_id,
                    "cold reboot operation cohort differs from durable receipt")
        return completed

    current = record.get("lastColdReboot")
    if isinstance(current, dict):
        completed = exact(current)
        if completed is not None:
            return completed
    history = record.get("completedColdReboots", [])
    require(isinstance(history, list) and len(history) <= COLD_REBOOT_HISTORY_LIMIT,
            "persistent cold reboot history is invalid")
    matches: list[dict[str, object]] = []
    for receipt in history:
        require(isinstance(receipt, dict), "persistent cold reboot history receipt is malformed")
        completed = exact(receipt)
        if completed is not None:
            matches.append(completed)
    require(len(matches) <= 1, "persistent cold reboot history has duplicate operation ID")
    if matches:
        return matches[0]
    archived = archived_cold_reboot(record, state_path, operation_id) if state_path is not None else None
    return exact(archived) if archived is not None else None


def archive_completed_cold_reboot(record: dict[str, object], state_path: Path) -> None:
    """Rotate recent receipts without discarding any exact retry identity."""
    current = record.get("lastColdReboot")
    if current is None:
        return
    require(isinstance(current, dict) and current.get("completed") is True,
            "another cold reboot operation already owns this boundary")
    require(completed_cold_reboot(current, str(current.get("operationID", "")),
                                  current.get("cohortID") if isinstance(current.get("cohortID"), str) else None) is not None,
            "persistent cold reboot receipt is malformed")
    history = record.get("completedColdReboots", [])
    require(isinstance(history, list) and len(history) <= COLD_REBOOT_HISTORY_LIMIT,
            "persistent cold reboot history is invalid")
    seen = {current["operationID"]}
    for receipt in history:
        require(isinstance(receipt, dict), "persistent cold reboot history receipt is malformed")
        operation_id = canonical_cold_reboot_id(receipt.get("operationID"), "archived operation ID")
        require(operation_id not in seen, "persistent cold reboot history has duplicate operation ID")
        require(completed_cold_reboot(receipt, operation_id) is not None,
                "persistent cold reboot history receipt is malformed")
        seen.add(operation_id)
    ensure_recovery_capacity(state_path, record)
    persist_cold_reboot_archive(record, state_path, current)
    if len(history) == COLD_REBOOT_HISTORY_LIMIT:
        # Migrate legacy inline-only histories lazily, before their first eviction.
        persist_cold_reboot_archive(record, state_path, history[0])
    record["completedColdReboots"] = (history + [current])[-COLD_REBOOT_HISTORY_LIMIT:]
    record.pop("lastColdReboot", None)


def cold_reboot_status(record: dict[str, object], operation_id: str | None = None,
                       cohort_id: str | None = None, *,
                       state_path: Path | None = None) -> dict[str, object]:
    """Return one exact operation state without exposing a different operation as a retry."""
    current = record.get("lastColdReboot")
    if isinstance(current, dict) and (operation_id is None or current.get("operationID") == operation_id) and \
            (cohort_id is None or current.get("cohortID") == cohort_id):
        return current
    if operation_id is not None:
        completed = completed_cold_reboot_for(record, operation_id, cohort_id, state_path=state_path)
        require(completed is not None, "cold reboot operation is absent")
        return completed
    return {"phase": "idle", "completed": False}


def resume_cold_reboot(record: dict[str, object], state_path: Path, operation_id: str,
                       cohort_id: str | None = None) -> dict[str, object]:
    """Resume one already durable operation; this is the only stop/start path."""
    completed = completed_cold_reboot_for(record, operation_id, cohort_id, state_path=state_path)
    if completed is not None:
        return completed
    prior = record.get("lastColdReboot")
    require(isinstance(prior, dict) and prior.get("operationID") == operation_id and
            (cohort_id is None or prior.get("cohortID") == cohort_id) and prior.get("completed") is False,
            "another cold reboot operation already owns this boundary")
    ensure_recovery_capacity(state_path, record)
    pid = int(record["qemuPID"]); command = record["qemuCommand"]
    if command_matches(pid, record["qemuStarttime"], command):
        stop_persistent_qemu(record, "cold reboot")
    replacement_pid = None
    replacement_process = None
    pidfile = qemu_pidfile(command)
    if pidfile.is_file():
        try: candidate = int(pidfile.read_text().strip())
        except ValueError: candidate = 0
        if candidate > 0 and command_matches(candidate, proc_starttime(candidate) or "", command): replacement_pid = candidate
    if replacement_pid is None:
        Path(record["qmpSocket"]).unlink(missing_ok=True)
        process = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   start_new_session=True)
        replacement_pid = process.pid
        replacement_process = process
    starttime = observe_spawned_qemu_identity(replacement_process, command) if replacement_process else proc_starttime(replacement_pid)
    require(starttime is not None and command_matches(replacement_pid, starttime, command), "replacement QEMU identity mismatch")
    verify_persistent_guest(record, replacement_pid, starttime)
    completed_at = max(time.monotonic_ns() // 1_000_000, int(prior["startedAtMonotonicMs"]) + 1)
    receipt = dict(prior); receipt.update(beforeIdentity={"pid": prior["beforePID"], "starttime": prior["beforeStarttime"]},
                                          afterIdentity={"pid": replacement_pid, "starttime": starttime},
                                          afterPID=replacement_pid, afterStarttime=starttime,
                                          completedAtMonotonicMs=completed_at, phase="completed",
                                          completed=True)
    record["qemuPID"], record["qemuStarttime"], record["lastColdReboot"] = replacement_pid, starttime, receipt
    write_persistent_state(state_path, record)
    return receipt


def validate_cold_reboot_state_for_executor_upgrade(record: dict[str, object],
                                                    expected_operation_id: str | None = None,
                                                    expected_cohort_id: str | None = None) -> None:
    """Validate, but never advance, the operation which currently owns a live VM."""
    require((expected_operation_id is None) == (expected_cohort_id is None),
            "executor upgrade recovery ownership must be an exact pair")
    current = record.get("lastColdReboot")
    if current is None:
        return
    require(isinstance(current, dict), "persistent cold reboot state is malformed")
    operation_id = canonical_cold_reboot_id(current.get("operationID"), "operation ID")
    if current.get("completed") is True:
        cohort = current.get("cohortID")
        if cohort is not None: cohort = canonical_cold_reboot_id(cohort, "cohort ID")
        require(completed_cold_reboot(current, operation_id, cohort) is not None,
                "completed cold reboot state is malformed")
        return
    legacy_fields = {"operationID", "beforePID", "beforeStarttime", "startedAtMonotonicMs", "completed"}
    cohort_fields = legacy_fields | {"cohortID", "armedAtUnixMs", "notBeforeUnixMs", "phase"}
    if current.get("phase") == "released": cohort_fields |= {"releasedAtUnixMs"}
    require(set(current) in (legacy_fields, cohort_fields) and current.get("completed") is False,
            "incomplete cold reboot state is malformed")
    require(expected_operation_id is not None and set(current) == cohort_fields and
            current.get("operationID") == expected_operation_id and
            current.get("cohortID") == expected_cohort_id,
            "incomplete lifecycle operation is not owned by this recovery cohort")
    require(current.get("beforePID") == record.get("qemuPID") and
            current.get("beforeStarttime") == record.get("qemuStarttime") and
            isinstance(current.get("startedAtMonotonicMs"), int) and current["startedAtMonotonicMs"] > 0,
            "incomplete cold reboot does not bind the live process identity")
    if set(current) == cohort_fields:
        canonical_cold_reboot_id(current.get("cohortID"), "cohort ID")
        require(current.get("phase") in ("armed", "released") and
                isinstance(current.get("armedAtUnixMs"), int) and current["armedAtUnixMs"] > 0 and
                isinstance(current.get("notBeforeUnixMs"), int) and
                current["notBeforeUnixMs"] >= current["armedAtUnixMs"],
                "incomplete cohort cold reboot state is malformed")
        if current["phase"] == "released":
            require(isinstance(current.get("releasedAtUnixMs"), int) and current["releasedAtUnixMs"] > 0 and
                    current["notBeforeUnixMs"] >= current["releasedAtUnixMs"],
                    "released cohort cold reboot state is malformed")


def reconcile_executor_upgrade(record: dict[str, object], state_path: Path,
                               expected_operation_id: str | None = None,
                               expected_cohort_id: str | None = None) -> dict[str, object]:
    """Prove the live boundary or adopt one exact legacy replacement already launched."""
    pid = int(record["qemuPID"]); starttime = str(record["qemuStarttime"]); command = record["qemuCommand"]
    if command_matches(pid, starttime, command):
        validate_cold_reboot_state_for_executor_upgrade(
            record, expected_operation_id, expected_cohort_id)
        verify_persistent_guest(record, pid, starttime)
        return record

    prior = record.get("lastColdReboot")
    legacy_fields = {"operationID", "beforePID", "beforeStarttime", "startedAtMonotonicMs", "completed"}
    require(isinstance(prior, dict) and set(prior) == legacy_fields and prior.get("completed") is False,
            "executor upgrade cannot reconcile a non-legacy lifecycle operation")
    operation_id = canonical_cold_reboot_id(prior.get("operationID"), "legacy operation ID")
    require(prior.get("beforePID") == pid and prior.get("beforeStarttime") == starttime and
            isinstance(prior.get("startedAtMonotonicMs"), int) and prior["startedAtMonotonicMs"] > 0,
            "legacy cold reboot does not bind the stale process identity")
    require(proc_starttime(pid) is None, "recorded QEMU PID is still live with a different identity")
    pidfile = qemu_pidfile(command)
    require(pidfile.is_file(), "legacy cold reboot replacement pidfile is absent")
    try: replacement_pid = int(pidfile.read_text().strip())
    except ValueError as error: raise BoundaryError("legacy cold reboot replacement pidfile is invalid") from error
    replacement_starttime = proc_starttime(replacement_pid)
    require(replacement_pid > 0 and replacement_starttime is not None and
            (replacement_pid != pid or replacement_starttime != starttime) and
            command_matches(replacement_pid, replacement_starttime, command),
            "legacy cold reboot replacement does not match the exact QEMU command")
    verify_persistent_guest(record, replacement_pid, replacement_starttime)
    completed_at = max(time.monotonic_ns() // 1_000_000, int(prior["startedAtMonotonicMs"]) + 1)
    receipt = dict(prior)
    receipt.update(operationID=operation_id,
                   beforeIdentity={"pid": prior["beforePID"], "starttime": prior["beforeStarttime"]},
                   afterIdentity={"pid": replacement_pid, "starttime": replacement_starttime},
                   afterPID=replacement_pid, afterStarttime=replacement_starttime,
                   completedAtMonotonicMs=completed_at, phase="completed", completed=True)
    record["qemuPID"], record["qemuStarttime"], record["lastColdReboot"] = \
        replacement_pid, replacement_starttime, receipt
    write_persistent_state(state_path, record)
    return record


def released_cold_reboot_child(state_path: Path, task_id: str, operation_id: str, cohort_id: str) -> None:
    """Detached owner inherits lifecycle_main's flock and never touches a non-exact VM."""
    os.setsid()
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    null = os.open(os.devnull, os.O_RDWR)
    try:
        for descriptor in (0, 1, 2):
            os.dup2(null, descriptor)
    finally:
        if null > 2: os.close(null)
    record = load_persistent_state(state_path, task_id)
    current = cold_reboot_status(record, operation_id, cohort_id, state_path=state_path)
    require(current.get("phase") == "released" and current.get("completed") is False,
            "cold reboot release is no longer active")
    not_before = current.get("notBeforeUnixMs")
    require(isinstance(not_before, int), "cold reboot release lacks not-before time")
    delay = not_before - time.time_ns() // 1_000_000
    if delay > 0:
        time.sleep(delay / 1000)
    record = load_persistent_state(state_path, task_id)
    resume_cold_reboot(record, state_path, operation_id, cohort_id)


def preserve_cold_reboot_after_session_loss() -> None:
    """Keep the outer-host owner alive when rebooting its SSH caller's VM."""
    require(hasattr(signal, "SIGHUP"), "cold reboot requires POSIX session hangup handling")
    signal.signal(signal.SIGHUP, signal.SIG_IGN)


def recover_stopped_boundary(record: dict[str, object], state_path: Path, operation_id: str,
                             expected_guest_uuid: str, expected_state_sha256: str,
                             observed_state_sha256: str) -> dict[str, object]:
    """Recover one OOM-stopped exact boundary through the existing reboot owner."""
    current = record.get("lastColdReboot")
    completed = completed_cold_reboot_for(record, operation_id, state_path=state_path)
    receipt = current if isinstance(current, dict) and current.get("operationID") == operation_id else completed
    if receipt is None:
        require(observed_state_sha256 == expected_state_sha256,
                "persistent state SHA-256 differs from recovery request")
        validate_stopped_recovery_boundary(record, expected_guest_uuid)
        pid = int(record["qemuPID"]); starttime = str(record["qemuStarttime"])
        require(proc_starttime(pid) is None, "recorded QEMU PID is still live or has been reused")
        if current is not None:
            require(isinstance(current, dict) and current.get("completed") is True,
                    "another unfinished reboot operation already owns this boundary")
            archive_completed_cold_reboot(record, state_path)
        receipt = {"operationID": operation_id, "beforePID": pid, "beforeStarttime": starttime,
                   "startedAtMonotonicMs": time.monotonic_ns() // 1_000_000, "completed": False,
                   "recoveryProtocol": "prodigy-kvm-stopped-recovery-v1",
                   "recoveryExpectedGuestUUID": expected_guest_uuid,
                   "recoveryExpectedStateSHA256": expected_state_sha256,
                   "recoveryPriorIdentity": {"pid": pid, "starttime": starttime}}
        record["lastColdReboot"] = receipt
        ensure_recovery_capacity(state_path, record)
        write_persistent_state(state_path, record)
    else:
        validate_stopped_recovery_boundary(record, expected_guest_uuid)
        require(receipt.get("recoveryProtocol") == "prodigy-kvm-stopped-recovery-v1" and
                receipt.get("recoveryExpectedGuestUUID") == expected_guest_uuid and
                receipt.get("recoveryExpectedStateSHA256") == expected_state_sha256,
                "stopped recovery inputs differ from durable operation")
        prior = receipt.get("recoveryPriorIdentity")
        require(isinstance(prior, dict) and prior.get("pid") == receipt.get("beforePID") and
                prior.get("starttime") == receipt.get("beforeStarttime"),
                "stopped recovery prior identity is malformed")
        if receipt.get("completed") is True:
            require(receipt.get("afterPID") == record.get("qemuPID") and
                    receipt.get("afterStarttime") == record.get("qemuStarttime") and
                    command_matches(int(receipt["afterPID"]), str(receipt["afterStarttime"]), record["qemuCommand"]),
                    "completed stopped recovery no longer owns its exact QEMU process")
            verify_persistent_guest(record, int(receipt["afterPID"]), str(receipt["afterStarttime"]))
            return receipt
        require(proc_starttime(int(prior["pid"])) is None, "stopped recovery prior PID was reused")

    recovered = resume_cold_reboot(record, state_path, operation_id)
    require(recovered.get("afterPID") == record.get("qemuPID") and
            recovered.get("afterStarttime") == record.get("qemuStarttime") and
            command_matches(int(recovered["afterPID"]), str(recovered["afterStarttime"]), record["qemuCommand"]),
            "stopped recovery no longer owns its exact QEMU process")
    verify_persistent_guest(record, int(recovered["afterPID"]), str(recovered["afterStarttime"]))
    return recovered


def _lifecycle_main(argv: Sequence[str]) -> int:
    operation, state_path, task_id, remainder = lifecycle_arguments(argv)
    if operation == "launch":
        require(remainder and remainder[0] == "--", "launch requires normal boundary arguments after --")
        args = parse_args(remainder[1:] + ["--", "true"])
        check_prerequisites(args.qemu, args.qemu_img)
        args.base_image = pinned(args.base_image, args.base_sha256, "base image", True); check_backing_chain(args.qemu_img, args.base_image)
        args.ovmf_code = pinned(args.ovmf_code, args.ovmf_code_sha256, "OVMF code", True); args.ovmf_vars = pinned(args.ovmf_vars, args.ovmf_vars_sha256, "OVMF vars", True)
        args.known_hosts = safe_path(args.known_hosts, "known hosts"); args.ssh_private_key = safe_path(args.ssh_private_key, "SSH private key")
        if args.cidata: args.cidata = safe_path(args.cidata, "cidata", True)
        if args.kernel: args.kernel = pinned(args.kernel, args.kernel_sha256, "kernel", True); args.initrd = pinned(args.initrd, args.initrd_sha256, "initrd", True)
        host_machine_id = Path("/etc/machine-id").read_text().strip(); require(args.expected_machine_id != host_machine_id, "expected machine ID must differ from host")
        choose_loopback_port(args.ssh_port); args.work_dir = safe_directory(args.work_dir, "work directory"); args.evidence_dir = safe_directory(args.evidence_dir, "evidence directory")
        require(not state_path.exists(), "persistent state already exists")
        overlay = args.work_dir / f"prodigy-kvm-{task_id}.qcow2"; vars_copy = args.work_dir / f"prodigy-kvm-vars-{task_id}.fd"; qmp_socket = args.work_dir / f"prodigy-kvm-{task_id}.qmp"
        require(not overlay.exists() and not vars_copy.exists() and not qmp_socket.exists(), "persistent task resource already exists")
        shutil.copyfile(args.ovmf_vars, vars_copy); os.chmod(vars_copy, 0o600); create_overlay(args, overlay)
        qemu_log = (args.evidence_dir / "qemu.log").open("w", encoding="utf-8")
        network = persistent_network(args)
        command = qemu_command(args, overlay, vars_copy, qmp_socket); validate_persistent_network(command, network)
        process = subprocess.Popen(command, text=True, stdout=subprocess.DEVNULL, stderr=qemu_log,
                                   start_new_session=True)
        starttime = proc_starttime(process.pid)
        try:
            require(starttime is not None, "could not record QEMU PID start time"); wait_for_guest(args, process); verify_guest_boundary(args, host_machine_id)
            require(command_matches(process.pid, starttime, command), "QEMU command identity changed before state seal")
            verification = {"knownHosts": str(args.known_hosts), "sshPrivateKey": str(args.ssh_private_key), "sshUser": args.ssh_user, "sshPort": args.ssh_port, "bootTimeout": args.boot_timeout, "guestUUID": str(args.guest_uuid), "machineID": args.expected_machine_id, "hostMachineID": host_machine_id, "sshCommand": args.ssh, "evidenceDir": str(args.evidence_dir)}
            write_persistent_state(state_path, {"taskID": task_id, "qemuPID": process.pid, "qemuStarttime": starttime, "qemuCommand": command, "overlay": str(overlay), "ovmfVars": str(vars_copy), "guestUUID": str(args.guest_uuid), "machineID": args.expected_machine_id, "qmpSocket": str(qmp_socket), "network": network, "boundaryVerification": verification})
        except Exception:
            cleanup_qemu(process, starttime, overlay, vars_copy, {}); raise
        finally: qemu_log.close()
        return 0
    operation_id = cohort_id = None
    expected_guest_uuid = expected_state_sha256 = None
    not_before_unix_ms: int | None = None
    if operation == "recover-stopped":
        require(len(remainder) == 6 and remainder[0::2] == ["--operation-uuid", "--expected-guest-uuid", "--expected-state-sha256"],
                "recover-stopped requires canonical operation, guest UUID, and state SHA-256 arguments")
        operation_id = canonical_cold_reboot_id(remainder[1], "recovery operation UUID")
        expected_guest_uuid = canonical_guest_uuid(remainder[3], "expected guest UUID")
        expected_state_sha256 = canonical_sha256(remainder[5], "expected state SHA-256")
    elif operation in ("cold-reboot", "arm-cold-reboot", "release-cold-reboot"):
        require(len(remainder) in (2, 4, 6) and len(remainder) % 2 == 0,
                f"{operation} requires canonical operation arguments")
        options = dict(zip(remainder[::2], remainder[1::2]))
        require(len(options) * 2 == len(remainder), f"{operation} arguments are duplicated")
        operation_id = canonical_cold_reboot_id(options.get("--operation-id"), "operation ID")
        if operation == "cold-reboot":
            require(set(options) == {"--operation-id"}, "cold-reboot requires one canonical operation ID")
        else:
            require("--cohort-id" in options, f"{operation} requires one canonical cohort ID")
            cohort_id = canonical_cold_reboot_id(options["--cohort-id"], "cohort ID")
            if operation == "arm-cold-reboot":
                require(set(options) == {"--operation-id", "--cohort-id", "--not-before-unix-ms"},
                        "arm-cold-reboot requires operation ID, cohort ID, and not-before Unix ms")
                try: not_before_unix_ms = int(options["--not-before-unix-ms"])
                except ValueError as error: raise BoundaryError("not-before Unix ms is invalid") from error
                now = time.time_ns() // 1_000_000
                require(now < not_before_unix_ms <= now + COLD_REBOOT_MAX_DELAY_MS,
                        "not-before Unix ms must be bounded future time")
            else:
                require(set(options) == {"--operation-id", "--cohort-id"},
                        "release-cold-reboot requires operation ID and cohort ID")
        preserve_cold_reboot_after_session_loss()
    elif operation in ("query", "query-guest-identity", "reconcile-executor"):
        if operation == "reconcile-executor":
            require(not remainder or (len(remainder) == 4 and remainder[0::2] == ["--operation-id", "--cohort-id"]),
                    "reconcile-executor accepts one exact operation ID and cohort ID pair")
            if remainder:
                operation_id = canonical_cold_reboot_id(remainder[1], "operation ID")
                cohort_id = canonical_cold_reboot_id(remainder[3], "cohort ID")
        elif operation == "query":
            require(not remainder or (len(remainder) == 4 and remainder[0::2] == ["--operation-id", "--cohort-id"]),
                    "query accepts one exact operation ID and cohort ID pair")
        else:
            require(not remainder, "query-guest-identity does not accept extra arguments")
        if operation == "query" and remainder:
            operation_id = canonical_cold_reboot_id(remainder[1], "operation ID")
            cohort_id = canonical_cold_reboot_id(remainder[3], "cohort ID")
    else:
        require(not remainder, f"{operation} does not accept extra arguments")
    if operation == "remove" and not state_path.exists():
        return 0
    observed_state_sha256 = digest(state_path) if operation == "recover-stopped" else ""
    record = load_persistent_state(state_path, task_id); pid = int(record["qemuPID"]); command = record["qemuCommand"]
    if operation == "configure-cluster-lan-ipv6":
        print(json.dumps(configure_cluster_lan_ipv6(record, task_id), sort_keys=True)); return 0
    if operation == "recover-stopped":
        assert operation_id is not None and expected_guest_uuid is not None and expected_state_sha256 is not None
        print(json.dumps(recover_stopped_boundary(record, state_path, operation_id, expected_guest_uuid,
                                                  expected_state_sha256, observed_state_sha256), sort_keys=True)); return 0
    if operation == "reconcile-executor":
        print(json.dumps(reconcile_executor_upgrade(record, state_path, operation_id, cohort_id), sort_keys=True)); return 0
    if operation == "query-guest-identity":
        print(json.dumps(query_guest_linux_identity(record), sort_keys=True)); return 0
    if operation == "query":
        require(command_matches(pid, record["qemuStarttime"], command), "exact QEMU process identity mismatch")
        if operation_id is not None:
            print(json.dumps(cold_reboot_status(record, operation_id, cohort_id, state_path=state_path), sort_keys=True)); return 0
        print(json.dumps(record, sort_keys=True)); return 0
    if operation == "cold-reboot":
        assert operation_id is not None
        completed = completed_cold_reboot_for(record, operation_id, state_path=state_path)
        if completed is not None:
            require(command_matches(pid, record["qemuStarttime"], command), "completed cold reboot no longer owns its exact QEMU process")
            verify_persistent_guest(record, pid, record["qemuStarttime"])
            print(json.dumps(completed, sort_keys=True)); return 0
        prior = record.get("lastColdReboot")
        if isinstance(prior, dict) and prior.get("completed") is True:
            archive_completed_cold_reboot(record, state_path); prior = None
        require(prior is None or (isinstance(prior, dict) and prior.get("operationID") == operation_id and
                prior.get("completed") is False), "another cold reboot operation already owns this boundary")
        if prior is None:
            require(command_matches(pid, record["qemuStarttime"], command), "exact QEMU process identity mismatch")
            prior = {"operationID": operation_id, "beforePID": pid, "beforeStarttime": record["qemuStarttime"],
                     "startedAtMonotonicMs": time.monotonic_ns() // 1_000_000, "completed": False}
            record["lastColdReboot"] = prior
            ensure_recovery_capacity(state_path, record)
            write_persistent_state(state_path, record)
        receipt = resume_cold_reboot(record, state_path, operation_id)
        print(json.dumps(receipt, sort_keys=True)); return 0
    if operation == "arm-cold-reboot":
        assert operation_id is not None and cohort_id is not None and not_before_unix_ms is not None
        completed = completed_cold_reboot_for(record, operation_id, cohort_id, state_path=state_path)
        if completed is not None:
            print(json.dumps(completed, sort_keys=True)); return 0
        prior = record.get("lastColdReboot")
        if isinstance(prior, dict) and prior.get("completed") is True:
            archive_completed_cold_reboot(record, state_path); prior = None
        if isinstance(prior, dict) and prior.get("operationID") == operation_id and prior.get("cohortID") == cohort_id:
            require(prior.get("phase") == "armed" and prior.get("completed") is False,
                    "cold reboot operation state is malformed")
            print(json.dumps(prior, sort_keys=True)); return 0
        require(prior is None, "another cold reboot operation already owns this boundary")
        require(command_matches(pid, record["qemuStarttime"], command), "exact QEMU process identity mismatch")
        armed = {"operationID": operation_id, "cohortID": cohort_id, "beforePID": pid,
                 "beforeStarttime": record["qemuStarttime"],
                 "startedAtMonotonicMs": time.monotonic_ns() // 1_000_000,
                 "armedAtUnixMs": time.time_ns() // 1_000_000,
                 "notBeforeUnixMs": not_before_unix_ms, "phase": "armed", "completed": False}
        record["lastColdReboot"] = armed
        ensure_recovery_capacity(state_path, record)
        write_persistent_state(state_path, record)
        print(json.dumps(armed, sort_keys=True)); return 0
    if operation == "release-cold-reboot":
        assert operation_id is not None and cohort_id is not None
        completed = completed_cold_reboot_for(record, operation_id, cohort_id, state_path=state_path)
        if completed is not None:
            print(json.dumps(completed, sort_keys=True)); return 0
        current = cold_reboot_status(record, operation_id, cohort_id, state_path=state_path)
        require(current.get("completed") is False and current.get("phase") in ("armed", "released"),
                "cold reboot operation is not armed")
        released_at = time.time_ns() // 1_000_000
        current["phase"] = "released"; current["releasedAtUnixMs"] = released_at
        # The original arm deadline may have expired while Mothership was
        # resuming a partially armed cohort.  Give every release attempt a
        # fresh bounded interval to persist its receipt.  A second attempt can
        # acquire this lock only after the prior detached child has exited, so
        # refreshing these attempt clocks cannot race a live executor.
        current["notBeforeUnixMs"] = max(int(current["notBeforeUnixMs"]),
                                           released_at + COLD_REBOOT_RELEASE_GRACE_MS)
        current["startedAtMonotonicMs"] = time.monotonic_ns() // 1_000_000
        record["lastColdReboot"] = current
        ensure_recovery_capacity(state_path, record)
        write_persistent_state(state_path, record)
        child = os.fork()
        if child == 0:
            try: released_cold_reboot_child(state_path, task_id, operation_id, cohort_id)
            except BaseException: os._exit(1)
            os._exit(0)
        print(json.dumps(current, sort_keys=True)); return 0
    if operation == "remove":
        if command_matches(pid, record["qemuStarttime"], command):
            stop_persistent_qemu(record, "exact cleanup")
        elif proc_starttime(pid) is not None: raise BoundaryError("exact QEMU process identity mismatch")
        for owned in (Path(record["overlay"]), Path(record["ovmfVars"]), Path(record["qmpSocket"])): owned.unlink(missing_ok=True)
        state_path.unlink(missing_ok=True); return 0
    raise BoundaryError("unknown lifecycle operation")


def lifecycle_main(argv: Sequence[str]) -> int:
    _, state_path, _, _ = lifecycle_arguments(argv)
    with task_state_lock(state_path):
        return _lifecycle_main(argv)


def ssh_base(args: argparse.Namespace) -> list[str]:
    return [args.ssh, "-i", str(args.ssh_private_key), "-p", str(args.ssh_port), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={args.known_hosts}", "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ConnectTimeout=5", f"{args.ssh_user}@127.0.0.1"]


def guest_run(args: argparse.Namespace, script: str, timeout: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(ssh_base(args) + [shlex.join(["sh", "-ceu", script])], text=True, capture_output=True, timeout=timeout, check=False)


def wait_for_guest(args: argparse.Namespace, process: subprocess.Popen[str]) -> None:
    deadline = time.monotonic() + args.boot_timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise BoundaryError(f"QEMU exited during boot with status {process.returncode}; see {args.evidence_dir / 'qemu.log'}")
        try:
            if guest_run(args, "true", 7).returncode == 0:
                return
        except (OSError, subprocess.TimeoutExpired):
            if process.poll() is not None:
                raise BoundaryError(f"QEMU exited during boot with status {process.returncode}; see {args.evidence_dir / 'qemu.log'}")
        time.sleep(1)
    raise BoundaryError("guest SSH did not become ready before --boot-timeout")


def verify_guest_boundary(args: argparse.Namespace, host_machine_id: str) -> None:
    script = "expected_dmi=" + shlex.quote(args.guest_uuid.hex.upper()) + "\nexpected_machine=" + shlex.quote(args.expected_machine_id) + "\nhost_machine=" + shlex.quote(host_machine_id) + "\ntest \"$(id -u)\" = 0\ntest \"$(systemd-detect-virt --vm)\" = kvm\nmachine=$(tr -d '\\n' </etc/machine-id)\ntest \"$machine\" = \"$expected_machine\"\ntest \"$machine\" != \"$host_machine\"\ndmi=$(tr -d '-' </sys/class/dmi/id/product_uuid | tr '[:lower:]' '[:upper:]')\ntest \"$dmi\" = \"$expected_dmi\"\nkernel=$(uname -r); test \"${kernel%%.*}\" -ge 7\ninstall -o root -g root -m 0600 /dev/null " + MARKER + "\nprintf '%s\\n' " + shlex.quote(MARKER_CONTENT) + " >" + MARKER + "\n"
    require(guest_run(args, script, 30).returncode == 0, "guest failed KVM, UUID, machine identity, kernel, or marker verification")


def run_guest_command(args: argparse.Namespace) -> int:
    command = base64.b64encode(json.dumps(args.guest_command).encode()).decode()
    script = "test \"$(cat " + MARKER + ")\" = " + shlex.quote(MARKER_CONTENT) + "\nexec python3 -c 'import base64,json,os,sys;a=json.loads(base64.b64decode(sys.argv[1]));os.execvp(a[0],a)' " + command
    result = guest_run(args, script, args.runtime_timeout)
    sys.stdout.write(result.stdout)
    sys.stderr.write(result.stderr)
    return result.returncode


def cleanup_qemu(process: subprocess.Popen[str] | None, starttime: str | None, overlay: Path, vars_copy: Path, receipt: dict[str, object]) -> bool:
    if process is not None:
        if process.poll() is None:
            if starttime is None or not process_is_owned(process.pid, starttime, overlay):
                receipt.update(cleanupSuccess=False, cleanupFailure="QEMU identity mismatch", qemuExited=False, overlayRemoved=False)
                return False
            process.terminate()
            try:
                process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                if not process_is_owned(process.pid, starttime, overlay):
                    receipt.update(cleanupSuccess=False, cleanupFailure="QEMU identity changed during cleanup", qemuExited=False, overlayRemoved=False)
                    return False
                process.kill()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    receipt.update(cleanupSuccess=False, cleanupFailure="QEMU did not exit", qemuExited=False, overlayRemoved=False)
                    return False
        if process.poll() is None:
            receipt.update(cleanupSuccess=False, cleanupFailure="QEMU remained alive", qemuExited=False, overlayRemoved=False)
            return False
    receipt["qemuExited"] = True
    for owned in (overlay, vars_copy):
        if owned.exists():
            owned.unlink()
    receipt.update(cleanupSuccess=True, overlayRemoved=not overlay.exists(), varsRemoved=not vars_copy.exists())
    return True


def create_overlay(args: argparse.Namespace, overlay: Path) -> None:
    subprocess.run([args.qemu_img, "create", "-f", "qcow2", "-F", "qcow2", "-b", str(args.base_image), str(overlay)],
                   check=True, text=True, capture_output=True)
    if args.disk_size_gb is not None:
        subprocess.run([args.qemu_img, "resize", str(overlay), f"{args.disk_size_gb}G"],
                       check=True, text=True, capture_output=True)


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--base-image", type=Path, required=True); p.add_argument("--base-sha256", required=True)
    p.add_argument("--cidata", type=Path); p.add_argument("--cidata-format", choices=("raw", "qcow2"), default="raw")
    p.add_argument("--kernel", type=Path); p.add_argument("--kernel-sha256"); p.add_argument("--initrd", type=Path); p.add_argument("--initrd-sha256"); p.add_argument("--kernel-append")
    p.add_argument("--ovmf-code", type=Path, required=True); p.add_argument("--ovmf-code-sha256", required=True); p.add_argument("--ovmf-vars", type=Path, required=True); p.add_argument("--ovmf-vars-sha256", required=True)
    p.add_argument("--guest-uuid", required=True); p.add_argument("--expected-machine-id", required=True)
    p.add_argument("--known-hosts", type=Path, required=True); p.add_argument("--ssh-private-key", type=Path, required=True); p.add_argument("--ssh-user", default="root"); p.add_argument("--ssh-port", type=int, required=True)
    p.add_argument("--work-dir", type=Path, required=True); p.add_argument("--evidence-dir", type=Path, required=True); p.add_argument("--guest-egress", choices=("isolated", "wan"), default="isolated")
    p.add_argument("--wan-mac"); p.add_argument("--lan-mcast"); p.add_argument("--lan-local-address"); p.add_argument("--lan-udp-link", action="append", default=[]); p.add_argument("--lan-mac")
    p.add_argument("--disk-size-gb", type=int)
    p.add_argument("--cpus", type=int, default=4); p.add_argument("--memory-mb", type=int, default=8192); p.add_argument("--boot-timeout", type=int, default=180); p.add_argument("--runtime-timeout", type=int, default=3600); p.add_argument("--qemu", default="qemu-system-x86_64"); p.add_argument("--qemu-img", default="qemu-img"); p.add_argument("--ssh", default="ssh"); p.add_argument("guest_command", nargs=argparse.REMAINDER)
    a = p.parse_args(argv); require(a.guest_command and a.guest_command[0] == "--", "supply command after --"); a.guest_command = a.guest_command[1:]; require(a.guest_command, "guest command is required")
    require(a.cpus in range(1, 17) and a.memory_mb in range(1024, 65537), "CPU or memory bound is invalid"); require(a.boot_timeout in range(1, 1801) and a.runtime_timeout in range(1, 14401), "timeout bound is invalid")
    require(a.disk_size_gb is None or a.disk_size_gb in range(2, 129), "--disk-size-gb must be in 2..128")
    require((a.lan_mcast is None) == (a.lan_local_address is None),
            "LAN multicast address and local address are an atomic set")
    require(not (a.lan_mcast is not None and a.lan_udp_link),
            "LAN multicast and UDP-link modes are mutually exclusive")
    require(not a.lan_udp_link or a.lan_mac is not None,
            "LAN UDP links and MAC are an atomic set")
    require(not (a.lan_mcast is not None and a.lan_mac is None),
            "LAN multicast address, local address, and MAC are an atomic set")
    require(not (a.lan_mcast is None and not a.lan_udp_link and a.lan_mac is not None),
            "--lan-mac requires one LAN mode")
    if a.lan_mcast is not None:
        match = re.fullmatch(r"([^:]+):([0-9]{1,5})", a.lan_mcast)
        require(match is not None, "--lan-mcast must be IPv4:port")
        try:
            multicast = ipaddress.IPv4Address(match.group(1))
            local = ipaddress.IPv4Address(a.lan_local_address)
        except ipaddress.AddressValueError as error:
            raise BoundaryError("LAN multicast and local addresses must be canonical IPv4") from error
        require(multicast.is_multicast and 1024 <= int(match.group(2)) <= 65535,
                "--lan-mcast must use an IPv4 multicast address and unprivileged port")
        require(not (local.is_unspecified or local.is_multicast or local.is_loopback or
                     local.is_link_local or local.is_reserved) and int(local) != 0xFFFFFFFF,
                "--lan-local-address must be one exact unicast IPv4 address")
        require(re.fullmatch(r"02(?::[0-9a-f]{2}){5}", a.lan_mac) is not None,
                "--lan-mac must be one lower-case locally administered unicast MAC")
    if a.lan_udp_link:
        require(len(a.lan_udp_link) <= 4, "at most four --lan-udp-link values are allowed")
        links: list[tuple[str, str]] = []
        local_endpoints: set[str] = set()
        remote_endpoints: set[str] = set()
        for value in a.lan_udp_link:
            match = re.fullmatch(r"([^:=]+):([0-9]{1,5})=([^:=]+):([0-9]{1,5})", value)
            require(match is not None, "--lan-udp-link must be LOCAL_IPV4:LOCAL_PORT=REMOTE_IPV4:REMOTE_PORT")
            local_ip, local_port, remote_ip, remote_port = match.groups()
            try:
                local = ipaddress.IPv4Address(local_ip)
                remote = ipaddress.IPv4Address(remote_ip)
            except ipaddress.AddressValueError as error:
                raise BoundaryError("LAN UDP link endpoints must be canonical IPv4") from error
            require(str(local) == local_ip and str(remote) == remote_ip,
                    "LAN UDP link endpoints must be canonical IPv4")
            require(all(not (address.is_unspecified or address.is_multicast or address.is_loopback or
                            address.is_link_local or address.is_reserved or int(address) == 0xFFFFFFFF)
                        for address in (local, remote)),
                    "LAN UDP link endpoints must be safe unicast IPv4")
            require(1024 <= int(local_port) <= 65535 and 1024 <= int(remote_port) <= 65535,
                    "LAN UDP link ports must be unprivileged")
            local_endpoint = f"{local}:{local_port}"
            remote_endpoint = f"{remote}:{remote_port}"
            require(local_endpoint != remote_endpoint, "LAN UDP link local and remote endpoints must differ")
            require(local_endpoint not in local_endpoints and remote_endpoint not in remote_endpoints,
                    "LAN UDP link endpoints must be unique")
            local_endpoints.add(local_endpoint); remote_endpoints.add(remote_endpoint)
            links.append((local_endpoint, remote_endpoint))
        require(re.fullmatch(r"02(?::[0-9a-f]{2}){5}", a.lan_mac) is not None,
                "--lan-mac must be one lower-case locally administered unicast MAC")
        a.lan_udp_link = links
    require((a.kernel is None) == (a.initrd is None) == (a.kernel_append is None) == (a.kernel_sha256 is None) == (a.initrd_sha256 is None), "kernel, initrd, hashes, and --kernel-append are an atomic set")
    a.guest_uuid = uuid.UUID(a.guest_uuid); require(re.fullmatch(r"[0-9a-f]{32}", a.expected_machine_id) is not None, "expected machine ID must be 32 lowercase hex")
    if a.wan_mac is None:
        a.wan_mac = "02:" + ":".join(a.guest_uuid.hex[index:index + 2] for index in range(0, 10, 2))
    require(re.fullmatch(r"02(?::[0-9a-f]{2}){5}", a.wan_mac) is not None,
            "--wan-mac must be one lower-case locally administered unicast MAC")
    require(a.wan_mac != a.lan_mac, "WAN and LAN MAC addresses must differ")
    return a


def main(argv: Sequence[str] | None = None) -> int:
    a = parse_args(sys.argv[1:] if argv is None else argv); check_prerequisites(a.qemu, a.qemu_img)
    a.base_image = pinned(a.base_image, a.base_sha256, "base image", True); check_backing_chain(a.qemu_img, a.base_image)
    a.ovmf_code = pinned(a.ovmf_code, a.ovmf_code_sha256, "OVMF code", True); a.ovmf_vars = pinned(a.ovmf_vars, a.ovmf_vars_sha256, "OVMF vars", True)
    a.known_hosts = safe_path(a.known_hosts, "known hosts"); a.ssh_private_key = safe_path(a.ssh_private_key, "SSH private key")
    if a.cidata: a.cidata = safe_path(a.cidata, "cidata", True)
    if a.kernel: a.kernel = pinned(a.kernel, a.kernel_sha256, "kernel", True); a.initrd = pinned(a.initrd, a.initrd_sha256, "initrd", True)
    host_machine_id = Path("/etc/machine-id").read_text().strip(); require(a.expected_machine_id != host_machine_id, "expected machine ID must differ from host")
    choose_loopback_port(a.ssh_port); a.work_dir = safe_directory(a.work_dir, "work directory"); a.evidence_dir = safe_directory(a.evidence_dir, "evidence directory")
    overlay = a.work_dir / f"prodigy-kvm-{os.getpid()}-{time.monotonic_ns()}.qcow2"; vars_copy = a.work_dir / f"prodigy-kvm-vars-{os.getpid()}-{time.monotonic_ns()}.fd"
    started_at = time.time_ns() // 1_000_000
    receipt: dict[str, object] = {"overlay": str(overlay), "baseSHA256": a.base_sha256.lower(), "ovmfCodeSHA256": a.ovmf_code_sha256.lower(), "ovmfVarsSHA256": a.ovmf_vars_sha256.lower(), "kernelSHA256": a.kernel_sha256.lower() if a.kernel else None, "initrdSHA256": a.initrd_sha256.lower() if a.initrd else None, "guestUUID": str(a.guest_uuid), "machineID": a.expected_machine_id, "confirmedBoundary": False, "startedAtUnixMs": started_at, "qemuStarted": False, "cleanupSuccess": False}
    process = None; starttime = None; result = 1
    old_term, old_int = signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGINT)
    def interrupted(signum: int, _frame: object) -> None: raise BoundaryError(f"interrupted by signal {signum}")
    signal.signal(signal.SIGTERM, interrupted); signal.signal(signal.SIGINT, interrupted)
    try:
        shutil.copyfile(a.ovmf_vars, vars_copy); os.chmod(vars_copy, 0o600); create_overlay(a, overlay)
        with (a.evidence_dir / "qemu.log").open("w", encoding="utf-8") as qemu_log:
            process = subprocess.Popen(qemu_command(a, overlay, vars_copy), text=True, stdout=subprocess.DEVNULL, stderr=qemu_log)
            starttime = proc_starttime(process.pid); require(starttime is not None, "could not record QEMU PID start time")
            receipt.update(qemuStarted=True, qemuPID=process.pid, qemuStarttime=starttime)
            wait_for_guest(a, process); receipt["bootReadyAtUnixMs"] = time.time_ns() // 1_000_000
            verify_guest_boundary(a, host_machine_id); receipt.update(confirmedBoundary=True, boundaryConfirmedAtUnixMs=time.time_ns() // 1_000_000)
            result = run_guest_command(a); return result
    except subprocess.TimeoutExpired as error:
        receipt["failure"] = f"timeout: {error}"; raise BoundaryError("guest command timed out") from error
    except Exception as error:
        receipt["failure"] = str(error); raise
    finally:
        signal.signal(signal.SIGTERM, old_term); signal.signal(signal.SIGINT, old_int); complete = cleanup_qemu(process, starttime, overlay, vars_copy, receipt); receipt.update(result=result, finishedAtUnixMs=time.time_ns() // 1_000_000); receipt["elapsedMs"] = receipt["finishedAtUnixMs"] - started_at; (a.evidence_dir / "kvm-boundary-cleanup.json").write_text(json.dumps(receipt, sort_keys=True) + "\n")
        if not complete: raise BoundaryError("KVM cleanup incomplete; preserved overlay for inspection")


if __name__ == "__main__":
    try:
        operation = sys.argv[1] if len(sys.argv) > 1 else ""
        raise SystemExit(lifecycle_main(sys.argv[1:]) if operation in ("launch", "query", "query-guest-identity", "reconcile-executor", "cold-reboot", "arm-cold-reboot", "release-cold-reboot", "recover-stopped", "configure-cluster-lan-ipv6", "remove") else main())
    except (BoundaryError, subprocess.CalledProcessError, OSError, json.JSONDecodeError) as error:
        print(f"FAIL: {error}", file=sys.stderr); raise SystemExit(1)
