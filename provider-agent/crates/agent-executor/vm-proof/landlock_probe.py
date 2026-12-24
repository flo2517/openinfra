#!/usr/bin/env python3
"""Landlock proof for the VM backend, run on the boot-proof runner.

Two VMs get two folders. The first VM's VMM is confined with the same kind of rules
the Agent gives it: its own folder read-write, the firmware read-only. The probe then
tries the same operations on its own files and on the second VM's copy, seed and
socket. Run once confined and once with `--unconfined`: the only difference between
the two runs must be the Landlock rules.

Usage: landlock_probe.py (--confined | --unconfined) ROOT FIRMWARE
ROOT holds vm1/ and vm2/, prepared by `landlock_probe.py --prepare ROOT FIRMWARE`.
Prints one JSON line per attempt.
"""

import ctypes
import errno
import json
import os
import socket
import sys

SYS_LANDLOCK_CREATE_RULESET = 444  # same number on x86_64 and aarch64
SYS_LANDLOCK_ADD_RULE = 445
SYS_LANDLOCK_RESTRICT_SELF = 446
PR_SET_NO_NEW_PRIVS = 38
RULE_PATH_BENEATH = 1

FS_EXECUTE = 1 << 0
FS_WRITE_FILE = 1 << 1
FS_READ_FILE = 1 << 2
FS_READ_DIR = 1 << 3
FS_REMOVE_DIR = 1 << 4
FS_REMOVE_FILE = 1 << 5
FS_MAKE_CHAR = 1 << 6
FS_MAKE_DIR = 1 << 7
FS_MAKE_REG = 1 << 8
FS_MAKE_SOCK = 1 << 9
FS_MAKE_FIFO = 1 << 10
FS_MAKE_BLOCK = 1 << 11
FS_MAKE_SYM = 1 << 12
FS_ALL = (1 << 13) - 1
FS_READ = FS_EXECUTE | FS_READ_FILE | FS_READ_DIR

libc = ctypes.CDLL(None, use_errno=True)


class RulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


class PathBeneathAttr(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


def restrict(rules):
    """Apply a Landlock ruleset: rules is a list of (path, access) pairs."""
    attr = RulesetAttr(FS_ALL)
    fd = libc.syscall(SYS_LANDLOCK_CREATE_RULESET, ctypes.byref(attr), ctypes.sizeof(attr), 0)
    if fd < 0:
        raise OSError(ctypes.get_errno(), "landlock_create_ruleset")
    for path, access in rules:
        parent = os.open(path, os.O_PATH | os.O_CLOEXEC)
        try:
            if not os.path.isdir(path):
                # Landlock refuses directory-only bits (READ_DIR, MAKE_*, REMOVE_*) on a file.
                access &= FS_EXECUTE | FS_READ_FILE | FS_WRITE_FILE
            beneath = PathBeneathAttr(access, parent)
            if libc.syscall(SYS_LANDLOCK_ADD_RULE, fd, RULE_PATH_BENEATH,
                            ctypes.byref(beneath), 0) < 0:
                raise OSError(ctypes.get_errno(), f"landlock_add_rule {path}")
        finally:
            os.close(parent)
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "no_new_privs")
    if libc.syscall(SYS_LANDLOCK_RESTRICT_SELF, fd, 0) < 0:
        raise OSError(ctypes.get_errno(), "landlock_restrict_self")
    os.close(fd)


def prepare(root, firmware):
    """Create the two VM folders with a copy, a seed and a socket in each."""
    for name in ("vm1", "vm2"):
        folder = os.path.join(root, name)
        os.makedirs(folder, exist_ok=True)
        with open(os.path.join(folder, "disk.qcow2"), "wb") as f:
            f.write(b"copy of " + name.encode())
        with open(os.path.join(folder, "seed.iso"), "wb") as f:
            f.write(b"seed of " + name.encode())
        sock_path = os.path.join(folder, "vm.sock")
        if os.path.exists(sock_path):
            os.unlink(sock_path)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(sock_path)
        s.close()  # the socket file stays; nothing listens, so connect gives ECONNREFUSED
    print(json.dumps({"prepared": root, "firmware": firmware}))


def attempt(label, fn):
    try:
        fn()
        result = "ok"
    except OSError as error:
        result = errno.errorcode.get(error.errno, str(error.errno))
    print(json.dumps({"attempt": label, "result": result}))


def main():
    if sys.argv[1] == "--prepare":
        prepare(sys.argv[2], sys.argv[3])
        return

    mode, root, firmware = sys.argv[1], sys.argv[2], sys.argv[3]
    own = os.path.join(root, "vm1")
    other = os.path.join(root, "vm2")
    if mode == "--confined":
        restrict([(own, FS_ALL), (firmware, FS_READ)])

    def open_for(path, flags):
        def run():
            os.close(os.open(path, flags))
        return run

    def connect(path):
        def run():
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                s.connect(path)
            finally:
                s.close()
        return run

    def create_in(folder):
        def run():
            path = os.path.join(folder, "probe-created")
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
            os.unlink(path)
        return run

    attempt("own_copy_write", open_for(os.path.join(own, "disk.qcow2"), os.O_WRONLY))
    attempt("own_create_file", create_in(own))
    attempt("firmware_read", open_for(firmware, os.O_RDONLY))
    attempt("firmware_write", open_for(firmware, os.O_WRONLY))
    attempt("other_copy_read", open_for(os.path.join(other, "disk.qcow2"), os.O_RDONLY))
    attempt("other_copy_write", open_for(os.path.join(other, "disk.qcow2"), os.O_WRONLY))
    attempt("other_seed_read", open_for(os.path.join(other, "seed.iso"), os.O_RDONLY))
    attempt("other_socket_open", open_for(os.path.join(other, "vm.sock"), os.O_RDWR))
    attempt("other_socket_connect", connect(os.path.join(other, "vm.sock")))
    attempt("other_folder_create", create_in(other))


if __name__ == "__main__":
    main()
