"""The one way a Prodigy Python test signals a process.

A pid parsed from a record or file can be 0, 1 or negative. As root,
os.kill(-1, sig) signals every process on the machine, os.kill(0, sig) the
caller's process group, and pid 1 is init. These helpers refuse any pid at or
below 1 (ValueError, nothing signalled) and otherwise call os.kill/os.killpg.
prodigy_test_signal_contract.py rejects a direct os.kill/os.killpg in the test
tree.
"""

import os


def signal_process(pid, signum):
    pid = int(pid)
    if pid <= 1:
        raise ValueError(f"refusing to signal pid {pid}")
    os.kill(pid, signum)


def signal_group(pgid, signum):
    pgid = int(pgid)
    if pgid <= 1:
        raise ValueError(f"refusing to signal process group {pgid}")
    os.killpg(pgid, signum)
