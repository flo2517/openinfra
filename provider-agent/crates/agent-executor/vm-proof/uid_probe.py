#!/usr/bin/env python3
"""Per-VM uid proof for the VM backend, run on the boot-proof runner.

`victim SOCK` listens on SOCK, as the second VM's VMM would, and waits to be killed.
`attack SOCK PID [--confined]` runs as the first VM's uid and tries to reach the second VM:
connect to its socket, read a file in its folder, and signal its VMM. With --confined the
Landlock rules of the first VM's VMM are applied first, so both layers are in place.
Prints one JSON line per attempt.
"""

import json
import os
import signal
import socket
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def victim(sock_path):
    if os.path.exists(sock_path):
        os.unlink(sock_path)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(sock_path)
    server.listen(4)
    print(json.dumps({"victim": "listening", "pid": os.getpid()}), flush=True)
    while True:
        time.sleep(1)


def attempt(label, fn):
    try:
        fn()
        result = "ok"
    except OSError as error:
        result = errno_name(error.errno)
    print(json.dumps({"attempt": label, "result": result}), flush=True)


def errno_name(number):
    import errno

    return errno.errorcode.get(number, str(number))


def attack(sock_path, pid, confined):
    if confined:
        from landlock_probe import FS_ALL, FS_READ, restrict

        own = os.path.join(os.path.dirname(os.path.dirname(sock_path)), "vm0")
        restrict([(own, FS_ALL), ("/usr", FS_READ), ("/lib", FS_READ), ("/lib64", FS_READ),
                  ("/etc", FS_READ), ("/proc", FS_READ), ("/dev", FS_READ)])

    def connect():
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.connect(sock_path)
        finally:
            s.close()

    def read_folder_file():
        os.close(os.open(os.path.join(os.path.dirname(sock_path), "disk.qcow2"), os.O_RDONLY))

    def signal_vmm():
        os.kill(int(pid), signal.SIGTERM)

    attempt("connect_other_socket", connect)
    attempt("read_other_folder", read_folder_file)
    attempt("signal_other_vmm", signal_vmm)


if __name__ == "__main__":
    if sys.argv[1] == "victim":
        victim(sys.argv[2])
    else:
        attack(sys.argv[2], sys.argv[3], "--confined" in sys.argv[4:])
