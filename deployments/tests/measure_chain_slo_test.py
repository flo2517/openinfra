"""Tests for deployments/scripts/measure-chain-slo.py.

Run with: python3 -m unittest discover -s deployments/tests -p '*_test.py'
"""

import contextlib
import http.server
import importlib.util
import io
import json
import pathlib
import threading
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "measure-chain-slo.py"
spec = importlib.util.spec_from_file_location("measure_chain_slo", SCRIPT)
slo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(slo)


class SummarizeTest(unittest.TestCase):
    def test_delays_intervals_and_stall(self):
        samples = [
            (0, 10, 8),
            (3, 11, 8),
            (6, 12, 9),
            (9, 13, 11),
            (12, 14, 11),
            (30, 14, 13),
        ]
        report = slo.summarize(samples)
        self.assertEqual(report["block_interval_seconds"]["count"], 3)
        self.assertEqual(report["block_interval_seconds"]["p99"], 3)
        # Height 11 appeared at 3 and was final at 9; 12 at 6, final at 30;
        # 13 at 9, final at 30. Heights present at the start are not timed.
        self.assertEqual(report["finality_delay_seconds"]["count"], 3)
        self.assertEqual(report["finality_delay_seconds"]["p50"], 21)
        self.assertEqual(report["finality_delay_seconds"]["p99"], 24)
        self.assertEqual(report["longest_finality_stall_seconds"], 21)
        self.assertEqual(report["max_finality_lag_blocks"], 3)

    def test_no_progress_reports_no_delays(self):
        report = slo.summarize([(0, 5, 3), (60, 5, 3)])
        self.assertIsNone(report["finality_delay_seconds"]["p95"])
        self.assertEqual(report["longest_finality_stall_seconds"], 60)

    def test_needs_two_samples(self):
        with self.assertRaises(ValueError):
            slo.summarize([(0, 1, 1)])


class FakeNode(http.server.BaseHTTPRequestHandler):
    best = 0

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["content-length"])))
        if request["method"] == "chain_getFinalizedHead":
            result = "0xfinal"
        elif request["params"]:
            result = {"number": hex(max(0, FakeNode.best - 2))}
        else:
            FakeNode.best += 1
            result = {"number": hex(FakeNode.best)}
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "result": result}).encode()
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class MainTest(unittest.TestCase):
    def test_samples_a_node(self):
        server = http.server.HTTPServer(("127.0.0.1", 0), FakeNode)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = slo.main(
                ["--rpc", f"http://127.0.0.1:{server.server_port}", "--duration", "0.5", "--poll", "0.05"]
            )
        self.assertEqual(status, 0)
        report = json.loads(output.getvalue())
        self.assertEqual(report["failed_samples"], 0)
        self.assertEqual(report["max_finality_lag_blocks"], 2)
        self.assertGreater(report["finality_delay_seconds"]["count"], 0)

    def test_unreachable_node_fails(self):
        with contextlib.redirect_stderr(io.StringIO()):
            status = slo.main(["--rpc", "http://127.0.0.1:1", "--duration", "0.1", "--poll", "0.05"])
        self.assertEqual(status, 1)


if __name__ == "__main__":
    unittest.main()
