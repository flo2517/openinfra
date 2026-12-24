#!/usr/bin/env python3
"""Pulls the E2E runs' small shared images once, and serves them to Docker as a Docker Hub mirror.

  image_store.py fetch <dir> <name@sha256:...>...   for linux/amd64, from the first registry that answers
  image_store.py serve <dir> [port] [address]       on 127.0.0.1 unless another address is given

Some 30 jobs of a run each pulled the same images, until a registry's anonymous limit refused them
(runs 51621686390 and 51644727038). A registry mirror is used rather than `docker load`, which drops
the digest that Compose and the Agent ask for. Every file is named by its sha256 and checked against
it when fetched; Docker checks it again. What the store lacks is a 404, and Docker then asks Docker Hub.
"""
import hashlib
import http.server
import json
import pathlib
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

INDEX = ("application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json")
MANIFEST = ("application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def registries(name):
    """(host, repository) of a Docker Hub image, in the order they are asked."""
    repository = name if "/" in name else f"library/{name}"
    yield "mirror.gcr.io", repository
    if repository.startswith("library/"):
        yield "public.ecr.aws", f"docker/{repository}"
    yield "registry-1.docker.io", repository


def get(url, token=None):
    headers = {"Accept": ", ".join(INDEX + MANIFEST)}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60)


def download(host, repository, kind, digest):
    url = f"https://{host}/v2/{repository}/{kind}/{digest}"
    try:
        with get(url) as answer:
            return answer.read()
    except urllib.error.HTTPError as error:
        if error.code != 401:
            raise
        asked = dict(re.findall(r'(\w+)="([^"]*)"', error.headers.get("WWW-Authenticate", "")))
    query = urllib.parse.urlencode({"service": asked.get("service", ""), "scope": f"repository:{repository}:pull"})
    with get(f"{asked['realm']}?{query}") as answer:
        body = json.load(answer)
    with get(url, body.get("token") or body.get("access_token")) as answer:
        return answer.read()


def fetch_one(store, name, kind, digest):
    path = store / digest.removeprefix("sha256:")
    if not path.exists():
        reasons = []
        for host, repository in registries(name):
            try:
                data = download(host, repository, kind, digest)
            except (OSError, KeyError, ValueError) as error:
                reasons.append(f"{host}: {error}")
                continue
            if f"sha256:{hashlib.sha256(data).hexdigest()}" == digest:
                path.write_bytes(data)
                break
            reasons.append(f"{host}: other content than its digest")
        else:
            raise SystemExit(f"{name} {digest}: {'; '.join(reasons)}")
    return path


def fetch(store, references):
    store.mkdir(parents=True, exist_ok=True)
    for reference in references:
        name, digest = reference.split("@")
        name = name.split(":")[0]
        manifest = json.loads(fetch_one(store, name, "manifests", digest).read_bytes())
        if manifest.get("mediaType") in INDEX or "manifests" in manifest:
            wanted = [m["digest"] for m in manifest["manifests"]
                      if m.get("platform", {}).get("os") == "linux" and m["platform"].get("architecture") == "amd64"]
            if len(wanted) != 1:
                raise SystemExit(f"{reference}: {len(wanted)} linux/amd64 images")
            manifest = json.loads(fetch_one(store, name, "manifests", wanted[0]).read_bytes())
        for blob in [manifest["config"], *manifest["layers"]]:
            fetch_one(store, name, "blobs", blob["digest"])
        print(f"{reference}: stored")


class Mirror(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    store = pathlib.Path()

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/v2/":
            return self.answer(200, "application/json", b"{}")
        digest = path.rsplit("/", 1)[-1]
        file = self.store / digest.removeprefix("sha256:")
        if not DIGEST.fullmatch(digest) or not file.is_file():
            return self.answer(404, "application/json", b'{"errors":[{"code":"MANIFEST_UNKNOWN"}]}')
        data, kind = file.read_bytes(), "application/octet-stream"
        if "/manifests/" in path:
            manifest = json.loads(data)
            kind = manifest.get("mediaType") or (INDEX if "manifests" in manifest else MANIFEST)[0]
        return self.answer(200, kind, data, digest)

    do_HEAD = do_GET

    def answer(self, status, kind, data, digest=None):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        if digest:
            self.send_header("Docker-Content-Digest", digest)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)


def main():
    if len(sys.argv) >= 4 and sys.argv[1] == "fetch":
        fetch(pathlib.Path(sys.argv[2]), sys.argv[3:])
    elif len(sys.argv) in (3, 4, 5) and sys.argv[1] == "serve":
        Mirror.store = pathlib.Path(sys.argv[2])
        port = int(sys.argv[3]) if len(sys.argv) > 3 else 5001
        address = sys.argv[4] if len(sys.argv) > 4 else "127.0.0.1"
        http.server.ThreadingHTTPServer((address, port), Mirror).serve_forever()
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
