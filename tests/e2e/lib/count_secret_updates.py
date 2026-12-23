#!/usr/bin/env python3
"""Counting forwarder for suite 76's "setting off" row (test tooling only).

Listens on 127.0.0.1:<listen>, forwards every request to 127.0.0.1:<upstream>
unchanged, and appends one line to <count-file> for each request whose path
starts with /secret-updates/. The Agent's sync pass is the only caller of that
route, so a count of zero means the pass made no request.

Usage: count_secret_updates.py <listen-port> <upstream-port> <count-file>
"""
import socket
import sys
import threading


def read_request(conn):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(65536)
        if not chunk:
            return data
        data += chunk
    head, _, rest = data.partition(b"\r\n\r\n")
    length = 0
    for line in head.split(b"\r\n")[1:]:
        if line.lower().startswith(b"content-length:"):
            length = int(line.split(b":", 1)[1].strip())
    while len(rest) < length:
        chunk = conn.recv(65536)
        if not chunk:
            break
        rest += chunk
    return head + b"\r\n\r\n" + rest


def handle(conn, upstream_port, count_file):
    try:
        request = read_request(conn)
        line = request.split(b"\r\n", 1)[0].decode("latin-1")
        parts = line.split(" ")
        if len(parts) >= 2 and parts[1].startswith("/secret-updates/"):
            with open(count_file, "a") as f:
                f.write(line + "\n")
        upstream = socket.create_connection(("127.0.0.1", upstream_port))
        upstream.sendall(request)
        upstream.shutdown(socket.SHUT_WR)
        while True:
            chunk = upstream.recv(65536)
            if not chunk:
                break
            conn.sendall(chunk)
        upstream.close()
    except OSError:
        pass
    finally:
        conn.close()


def main():
    listen_port, upstream_port, count_file = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", listen_port))
    server.listen(64)
    while True:
        conn, _ = server.accept()
        threading.Thread(target=handle, args=(conn, upstream_port, count_file), daemon=True).start()


if __name__ == "__main__":
    main()
