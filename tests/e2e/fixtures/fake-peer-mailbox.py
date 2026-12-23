#!/usr/bin/env python3
"""Suite 99: a mailbox that lies (ADR-065 §3: mailboxes are trusted for
delivery only). It serves to one recipient lease the records listed, one in hex
per line, in a file read at each request, takes every PUT and keeps nothing.

usage: fake-peer-mailbox.py <port> <recipient-lease> <records-file>
"""

import http.server
import sys

port, recipient, records_file = int(sys.argv[1]), sys.argv[2], sys.argv[3]


def varint(value):
    out = bytearray()
    while value >= 0x80:
        out.append(value & 0x7F | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


class Handler(http.server.BaseHTTPRequestHandler):
    def reply(self, status, body=b""):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != f"/peer-records/{recipient}":
            self.reply(404)
            return
        with open(records_file, encoding="ascii") as lines:
            records = [bytes.fromhex(line) for line in lines.read().split()]
        # PeerRecordList: field 1, repeated bytes.
        self.reply(200, b"".join(b"\x0a" + varint(len(r)) + r for r in records))
        print(f"served {len(records)} record(s)", flush=True)

    def do_PUT(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.reply(200)


http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
