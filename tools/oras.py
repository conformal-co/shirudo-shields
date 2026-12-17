# SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
# Copyright (c) 2026 Conformal Shield Registry contributors
"""The registry, through the oras CLI (tools/oci-tools.lock), and a loopback zot.

Every registry operation of the tools is an oras command: tags, manifests
and blobs are pushed and fetched, copies made, signatures attached and
referrers listed by oras, which also does the authentication (a
registry config file of its own login, never the user's). Registries
are spoken to as OCI 1.1 registries with the referrers API
(--distribution-spec v1.1-referrers-api): there is no fallback to the
referrers tag schema, and a registry without the API is refused.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Any

REFERRERS_API = "v1.1-referrers-api"
INDEX_MEDIA = "application/vnd.oci.image.index.v1+json"
MANIFEST_MEDIA = "application/vnd.oci.image.manifest.v1+json"
EMPTY_MEDIA = "application/vnd.oci.empty.v1+json"
EMPTY_BLOB = b"{}"


class OrasError(RuntimeError):
    pass


class NotFound(OrasError):
    pass


def digest_of(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


class Oras:
    """One registry host, as the oras CLI reaches it."""

    def __init__(self, binary: Path, host: str, plain_http: bool = False,
                 username: str | None = None, password: str | None = None,
                 credential_helper: str | None = None) -> None:
        self.binary, self.host, self.plain_http = str(binary), host, plain_http
        self.dir = Path(tempfile.mkdtemp(prefix="shields-oras."))
        self.config = self.dir / "config.json"
        # A credential helper (docker-credential-<name>) hands oras a fresh token for each
        # request; a login keeps one token, which can expire during a long release.
        helpers = {"credHelpers": {host: credential_helper}} if credential_helper else {}
        self.config.write_text(json.dumps(helpers), encoding="utf-8")
        if username and not credential_helper:
            self.run(["login", "--username", username, "--password-stdin", host], input=(password or "").encode())

    def close(self) -> None:
        shutil.rmtree(self.dir, ignore_errors=True)

    def ref(self, repo: str, reference: str = "") -> str:
        sep = "@" if reference.startswith("sha256:") else ":"
        return f"{self.host}/{repo}" + (f"{sep}{reference}" if reference else "")

    def flags(self) -> list[str]:
        return ["--registry-config", str(self.config)] + (["--plain-http"] if self.plain_http else [])

    def run(self, args: list[str], input: bytes | None = None, ok_missing: bool = False) -> bytes:
        cmd = [self.binary, *args, *self.flags()]
        run = subprocess.run(cmd, input=input, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if run.returncode:
            err = run.stderr.decode(errors="replace").strip()
            if ok_missing and ("not found" in err.lower() or "404" in err or "name unknown" in err.lower()):
                raise NotFound(err)
            raise OrasError(f"oras {' '.join(args[:3])}: {err}")
        return run.stdout

    # --------------------------------------------------------- reading

    def tags(self, repo: str) -> list[str]:
        try:
            return self.run(["repo", "tags", self.ref(repo)], ok_missing=True).decode().split()
        except NotFound:
            return []

    def manifest(self, repo: str, reference: str) -> tuple[bytes, str]:
        """(manifest bytes, digest); NotFound when there is none."""
        body = self.run(["manifest", "fetch", self.ref(repo, reference)], ok_missing=True)
        return body, digest_of(body)

    def blob(self, repo: str, digest: str) -> bytes:
        return self.run(["blob", "fetch", "--output", "-", self.ref(repo, digest)])

    def referrers(self, repo: str, digest: str, artifact_type: str) -> list[dict[str, Any]]:
        out = self.run(["discover", "--distribution-spec", REFERRERS_API, "--artifact-type", artifact_type,
                        "--format", "json", self.ref(repo, digest)])
        doc = json.loads(out)
        return doc.get("referrers") or doc.get("manifests") or []

    def check_referrers_api(self, repo: str) -> None:
        """Refuse a registry that does not answer the referrers API (no fallback)."""
        body = json.dumps({"schemaVersion": 2, "mediaType": MANIFEST_MEDIA, "artifactType": EMPTY_MEDIA,
                           "config": self.descriptor(EMPTY_MEDIA, EMPTY_BLOB), "layers": [
                               self.descriptor(EMPTY_MEDIA, EMPTY_BLOB)]}, separators=(",", ":")).encode()
        self.push_blob(repo, EMPTY_BLOB)
        digest = self.push_manifest(repo, body, MANIFEST_MEDIA)
        try:
            self.run(["discover", "--distribution-spec", REFERRERS_API, "--format", "json", self.ref(repo, digest)])
        except OrasError as err:
            raise OrasError(f"{self.host} does not answer the OCI 1.1 referrers API "
                            f"(GET /v2/<name>/referrers/<digest>); registries without it are not supported: {err}")

    # --------------------------------------------------------- writing

    @staticmethod
    def descriptor(media: str, data: bytes, **extra: Any) -> dict[str, Any]:
        return {"mediaType": media, "digest": digest_of(data), "size": len(data), **extra}

    def push_blob(self, repo: str, data: bytes) -> str:
        digest = digest_of(data)
        with tempfile.NamedTemporaryFile(dir=self.dir) as f:
            f.write(data)
            f.flush()
            self.run(["blob", "push", self.ref(repo, digest), f.name])
        return digest

    def push_manifest(self, repo: str, body: bytes, media: str) -> str:
        """Push a manifest or index by its digest (no tag); returns the digest."""
        digest = digest_of(body)
        with tempfile.NamedTemporaryFile(dir=self.dir, suffix=".json") as f:
            f.write(body)
            f.flush()
            self.run(["manifest", "push", "--distribution-spec", REFERRERS_API, "--media-type", media,
                      self.ref(repo, digest), f.name])
        return digest

    def tag(self, repo: str, digest: str, tag: str) -> None:
        self.run(["tag", self.ref(repo, digest), tag])

    def attach(self, repo: str, digest: str, artifact_type: str, data: bytes) -> None:
        """An OCI 1.1 referrer of repo@digest: artifactType and its one layer of that media type."""
        with tempfile.TemporaryDirectory(dir=self.dir) as tmp:
            name = "signature.cms"
            (Path(tmp) / name).write_bytes(data)
            cmd = [self.binary, "attach", "--distribution-spec", REFERRERS_API, "--artifact-type", artifact_type,
                   self.ref(repo, digest), f"{name}:{artifact_type}", *self.flags()]
            run = subprocess.run(cmd, cwd=tmp, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            if run.returncode:
                raise OrasError(f"oras attach {self.ref(repo, digest)}: {run.stderr.decode(errors='replace').strip()}")


def copy(src: Oras, src_repo: str, digest: str, dst: Oras, dst_repo: str, tag: str) -> None:
    """oras cp -r: a manifest and its referrers (the package certificate) from src to dst, tagged."""
    cmd = [dst.binary, "cp", "-r", "--from-distribution-spec", REFERRERS_API, "--to-distribution-spec", REFERRERS_API,
           "--from-registry-config", str(src.config), "--to-registry-config", str(dst.config)]
    cmd += ["--from-plain-http"] if src.plain_http else []
    cmd += ["--to-plain-http"] if dst.plain_http else []
    cmd += [src.ref(src_repo, digest), dst.ref(dst_repo, tag)]
    run = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if run.returncode:
        raise OrasError(f"oras cp {src.ref(src_repo, digest)}: {run.stderr.decode(errors='replace').strip()}")


class Zot:
    """A zot registry on loopback with its storage in a temporary directory."""

    def __init__(self, binary: Path) -> None:
        self.binary = binary
        self.dir = Path(tempfile.mkdtemp(prefix="shields-zot."))
        self.proc: subprocess.Popen | None = None
        self.port = 0

    def __enter__(self) -> "Zot":
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        config = {"distSpecVersion": "1.1.1", "storage": {"rootDirectory": str(self.dir / "storage"), "dedupe": False,
                                                          "gc": False},
                  "http": {"address": "127.0.0.1", "port": str(self.port)}, "log": {"level": "error"}}
        (self.dir / "config.json").write_text(json.dumps(config), encoding="utf-8")
        with (self.dir / "zot.log").open("wb") as log:
            self.proc = subprocess.Popen([str(self.binary), "serve", str(self.dir / "config.json")],
                                         stdout=subprocess.DEVNULL, stderr=log)
        for _ in range(100):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/v2/", timeout=2):
                    return self
            except OSError:
                if self.proc.poll() is not None:
                    break
                time.sleep(0.1)
        self.__exit__()
        raise OrasError(f"zot did not start: {(self.dir / 'zot.log').read_text(errors='replace')[-500:]}")

    def __exit__(self, *exc: object) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        shutil.rmtree(self.dir, ignore_errors=True)

    @property
    def host(self) -> str:
        return f"127.0.0.1:{self.port}"


def tool_paths(directory: Path) -> tuple[Path, Path]:
    oras, zot = directory / "oras", directory / "zot"
    for path in (oras, zot):
        if not os.access(path, os.X_OK):
            raise OrasError(f"{path} missing: run tools/fetch-oci-tools")
    return oras, zot
