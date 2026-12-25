#!/usr/bin/env python3
"""Tests for image_store.py (no network, no Docker)."""
import hashlib
import json
import pathlib
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock

import image_store


def digest_of(data):
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


class ImageStoreTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.store = pathlib.Path(folder.name)
        config, layer = b"config", b"layer"
        manifest = json.dumps({"mediaType": image_store.MANIFEST[0], "config": {"digest": digest_of(config)},
                               "layers": [{"digest": digest_of(layer)}]}).encode()
        platforms = [("amd64", digest_of(manifest)), ("arm64", digest_of(b"another"))]
        index = json.dumps({"mediaType": image_store.INDEX[0], "manifests": [
            {"digest": digest, "platform": {"os": "linux", "architecture": name}} for name, digest in platforms]}).encode()
        self.registry = {digest_of(data): data for data in (config, layer, manifest, index)}
        self.index = digest_of(index)
        self.asked = []

    def fetch(self, answers):
        """`answers` says per registry: True serves, False refuses, bytes is what it sends instead."""
        def download(host, _repository, _kind, digest):
            self.asked.append(host)
            answer = answers.get(host, False)
            if answer is False:
                raise urllib.error.HTTPError(host, 429, "toomanyrequests", {}, None)
            return self.registry[digest] if answer is True else answer
        with mock.patch.object(image_store, "download", download):
            image_store.fetch(self.store, [f"busybox:1@{self.index}"])

    def test_every_part_of_the_amd64_image_is_stored_and_nothing_is_asked_twice(self):
        self.fetch({"mirror.gcr.io": True})
        self.assertEqual({f"sha256:{path.name}" for path in self.store.iterdir()}, set(self.registry))
        self.asked.clear()
        self.fetch({})
        self.assertEqual(self.asked, [])

    def test_a_refusal_or_other_content_moves_on_to_the_next_registry(self):
        self.fetch({"mirror.gcr.io": b"other content", "registry-1.docker.io": True})
        self.assertEqual(self.asked[:3], ["mirror.gcr.io", "public.ecr.aws", "registry-1.docker.io"])
        for path in self.store.iterdir():
            self.assertEqual(digest_of(path.read_bytes()), f"sha256:{path.name}")

    def test_no_registry_is_an_error(self):
        with self.assertRaises(SystemExit):
            self.fetch({})

    def test_the_mirror_serves_what_it_has_by_digest_only(self):
        self.fetch({"mirror.gcr.io": True})
        image_store.Mirror.store = self.store
        with mock.patch.object(image_store.Mirror, "log_message"):
            server = image_store.http.server.ThreadingHTTPServer(("127.0.0.1", 0), image_store.Mirror)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
            base = f"http://127.0.0.1:{server.server_port}/v2/library/busybox/manifests/"
            with urllib.request.urlopen(base + self.index) as answer:
                self.assertEqual(answer.headers["Content-Type"], image_store.INDEX[0])
                self.assertEqual(digest_of(answer.read()), self.index)
            for missing in ("latest", digest_of(b"not stored"), "..%2f..%2fetc%2fpasswd"):
                with self.assertRaises(urllib.error.HTTPError) as error:
                    urllib.request.urlopen(base + missing)
                self.assertEqual(error.exception.code, 404)
                error.exception.close()


if __name__ == "__main__":
    unittest.main()
