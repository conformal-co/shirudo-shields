# SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
# Copyright (c) 2026 Conformal Shield Registry contributors
"""tools/signers/kms-rest-mldsa against a fake KMS on loopback and a fake gcloud.

The signer runs as the release runs it, a command with the message on
standard input, through a wrapper that only points its endpoint at the
fake and records its backoff instead of sleeping. No real KMS is called.

    python3 -m unittest tools/tests/test_kms_rest_signer.py
"""

from __future__ import annotations

import base64
import http.server
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import datasig  # noqa: E402

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import mldsa  # noqa: E402

SIGNER = TOOLS / "signers" / "kms-rest-mldsa"
KEY = "projects/p-1/locations/global/keyRings/ring_1/cryptoKeys/key-1/cryptoKeyVersions/1"
WRAPPER = """import importlib.machinery, importlib.util, sys
loader = importlib.machinery.SourceFileLoader("kms_rest_mldsa", sys.argv[1])
signer = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(signer)
signer.ENDPOINT = sys.argv[2]
signer.time.sleep = lambda s: print(f"test: slept {s:.2f}", file=sys.stderr)
sys.argv = [sys.argv[1], *sys.argv[3:]]
sys.exit(signer.main())
"""
GCLOUD = """#!{python}
import os, sys
from pathlib import Path
assert sys.argv[1:3] == ["auth", "print-access-token"], sys.argv
count = Path(os.environ["FAKE_GCLOUD_COUNT"])
n = (int(count.read_text()) if count.exists() else 0) + 1
count.write_text(str(n))
if os.environ.get("FAKE_GCLOUD_FAIL"):
    print("ERROR: (gcloud) no credentials", file=sys.stderr)
    sys.exit(1)
print(f"token-{{n}}")
"""


class FakeKMS(http.server.ThreadingHTTPServer):
    """asymmetricSign: records each request; answers as respond() says (default: signs)."""

    def __init__(self, key: mldsa.MLDSA87PrivateKey) -> None:
        super().__init__(("127.0.0.1", 0), Handler)
        self.key = key
        self.requests: list[dict] = []
        self.lock = threading.Lock()
        self.respond = lambda request: None   # None: sign; else (status, body)

    @property
    def endpoint(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}/v1/"


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args) -> None:
        pass

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers["Content-Length"]))
        request = {"path": self.path, "authorization": self.headers.get("Authorization"),
                   "content_type": self.headers.get("Content-Type"), "body": body}
        with self.server.lock:
            self.server.requests.append(request)
            answer = self.server.respond(request)
        if answer is None:
            data = base64.b64decode(json.loads(body)["data"])
            status, out = 200, json.dumps({"name": KEY, "signature": base64.b64encode(
                self.server.key.sign(data)).decode()}).encode()
        else:
            status, out = answer
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


class KmsRestSigner(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="shields-kms-rest.")
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.key = mldsa.MLDSA87PrivateKey.generate()
        self.pub = self.tmp / "key.pub.pem"
        self.pub.write_bytes(self.key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        self.kms = FakeKMS(self.key)
        threading.Thread(target=self.kms.serve_forever, daemon=True).start()
        self.addCleanup(self.kms.server_close)
        self.addCleanup(self.kms.shutdown)
        bin_dir = self.tmp / "bin"
        bin_dir.mkdir()
        (bin_dir / "gcloud").write_text(GCLOUD.format(python=sys.executable), encoding="utf-8")
        (bin_dir / "gcloud").chmod(0o755)
        (self.tmp / "wrapper.py").write_text(WRAPPER, encoding="utf-8")
        self.runner_temp = self.tmp / "runner-temp"
        self.runner_temp.mkdir()
        self.count = self.tmp / "gcloud-count"
        self.env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}", "RUNNER_TEMP": str(self.runner_temp),
                    "FAKE_GCLOUD_COUNT": str(self.count)}

    def command(self, *args: str, endpoint: str | None = None) -> list[str]:
        return [sys.executable, str(self.tmp / "wrapper.py"), str(SIGNER), endpoint or self.kms.endpoint,
                *(args or (KEY,))]

    def sign(self, message: bytes, *args: str, endpoint: str | None = None, **env: str) -> subprocess.CompletedProcess:
        run = subprocess.run(self.command(*args, endpoint=endpoint), input=message, capture_output=True,
                             env={**self.env, **env})
        self.assertNotIn(b"token-", run.stderr, "the access token is never printed")
        return run

    def gcloud_runs(self) -> int:
        return int(self.count.read_text()) if self.count.exists() else 0

    def sleeps(self, run: subprocess.CompletedProcess) -> int:
        return run.stderr.count(b"test: slept")

    def test_sends_the_message_itself_and_writes_the_raw_signature(self):
        message = os.urandom(3000)
        run = self.sign(message)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.key.public_key().verify(run.stdout, message)
        [request] = self.kms.requests
        self.assertEqual(request["path"], f"/v1/{KEY}:asymmetricSign")
        self.assertEqual(json.loads(request["body"]), {"data": base64.b64encode(message).decode()})
        self.assertEqual(request["authorization"], "Bearer token-1")
        self.assertEqual(request["content_type"], "application/json")
        self.assertEqual(run.stderr, b"")

    def test_the_caller_verifies_it_as_it_does_gcloud_kms_mldsa(self):
        # datasig runs a signer command and checks the signature under the
        # public key: the contract of tools/signers/gcloud-kms-mldsa.
        command = " ".join(self.command())
        with mock.patch.dict(os.environ, self.env):
            signer = datasig.DataSigner(command, self.pub)
            signer.raw_sign(b"signed attributes")
            signer.verify(b"index", signer.sign(b"index"))
        self.assertEqual(signer.count, 2)

    def test_token_is_kept_in_a_private_directory(self):
        for i in range(3):
            self.assertEqual(self.sign(b"m%d" % i).returncode, 0)
        self.assertEqual(self.gcloud_runs(), 1)
        self.assertEqual({r["authorization"] for r in self.kms.requests}, {"Bearer token-1"})
        directory = self.runner_temp / f"kms-rest-mldsa-{os.getuid()}"
        self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((directory / "token").stat().st_mode), 0o600)
        self.assertEqual(sorted(p.name for p in directory.iterdir()), ["lock", "token"])

    def test_token_older_than_its_age_is_renewed(self):
        self.assertEqual(self.sign(b"m").returncode, 0)
        kept = self.runner_temp / f"kms-rest-mldsa-{os.getuid()}" / "token"
        os.utime(kept, (0, kept.stat().st_mtime - 181))
        self.assertEqual(self.sign(b"m").returncode, 0)
        self.assertEqual(self.gcloud_runs(), 2)
        self.assertEqual(self.kms.requests[-1]["authorization"], "Bearer token-2")

    def test_401_renews_the_token_and_asks_again(self):
        self.kms.respond = lambda r: (401, b"{}") if r["authorization"] == "Bearer token-1" else None
        run = self.sign(b"message")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.key.public_key().verify(run.stdout, b"message")
        self.assertEqual([r["authorization"] for r in self.kms.requests], ["Bearer token-1", "Bearer token-2"])
        self.assertEqual(self.gcloud_runs(), 2)
        self.assertEqual(self.sleeps(run), 0)

    def test_signers_refused_together_renew_once(self):
        self.assertEqual(self.sign(b"first").returncode, 0)  # keeps token-1
        self.kms.respond = lambda r: (401, b"{}") if r["authorization"] == "Bearer token-1" else None
        procs = [subprocess.Popen(self.command(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, env=self.env) for _ in range(6)]
        for i, proc in enumerate(procs):
            out, err = proc.communicate(b"m%d" % i)
            self.assertEqual(proc.returncode, 0, err)
            self.key.public_key().verify(out, b"m%d" % i)
        self.assertEqual(self.gcloud_runs(), 2, "one renewal for all of them")

    def test_429_and_5xx_are_retried_with_backoff(self):
        answers = iter([(429, b"{}"), (503, b"{}"), (500, b"{}")])
        self.kms.respond = lambda r: next(answers, None)
        run = self.sign(b"message")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.key.public_key().verify(run.stdout, b"message")
        self.assertEqual(len(self.kms.requests), 4)
        self.assertEqual(self.sleeps(run), 3)
        self.assertEqual(self.gcloud_runs(), 1)

    def test_gives_up_after_its_attempts(self):
        self.kms.respond = lambda r: (503, b'{"error": {"message": "unavailable"}}')
        run = self.sign(b"message")
        self.assertEqual(run.returncode, 1)
        self.assertEqual(run.stdout, b"")
        self.assertEqual(len(self.kms.requests), 6)
        self.assertEqual(self.sleeps(run), 5, "no wait after the last request")
        self.assertIn(b"gave up after 6 requests", run.stderr)

    def test_network_errors_are_retried(self):
        with socket.socket() as s:  # a port nothing listens on
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        run = self.sign(b"message", endpoint=f"http://127.0.0.1:{port}/v1/")
        self.assertEqual(run.returncode, 1)
        self.assertEqual(run.stdout, b"")
        self.assertEqual(run.stderr.count(b"retrying"), 6)

    def test_other_answers_fail_at_once(self):
        for status in (400, 403, 404):
            with self.subTest(status=status):
                self.kms.requests.clear()
                self.kms.respond = lambda r: (status, b'{"error": {"message": "denied"}}')
                run = self.sign(b"message")
                self.assertEqual(run.returncode, 1)
                self.assertEqual(run.stdout, b"")
                self.assertEqual(len(self.kms.requests), 1)
                self.assertIn(b"HTTP %d" % status, run.stderr)
                self.assertIn(b"denied", run.stderr)

    def test_an_answer_without_a_signature_fails(self):
        self.kms.respond = lambda r: (200, b'{"name": "x"}')
        run = self.sign(b"message")
        self.assertEqual((run.returncode, run.stdout), (1, b""))
        self.assertIn(b"carries no signature", run.stderr)

    def test_messages_up_to_64_kib(self):
        run = self.sign(b"x" * 65536)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.key.public_key().verify(run.stdout, b"x" * 65536)
        self.kms.requests.clear()
        run = self.sign(b"x" * 65537)
        self.assertEqual((run.returncode, run.stdout), (1, b""))
        self.assertIn(b"longer than 65536 bytes", run.stderr)
        self.assertEqual(self.kms.requests, [])

    def test_usage_and_key_names(self):
        self.assertEqual(self.sign(b"m", "a", "b").returncode, 2)
        for name in ("projects/p/locations/l", f"{KEY}?alt=json", f"{KEY}/../../x", f"{KEY}#", ""):
            with self.subTest(name=name):
                run = self.sign(b"m", name)
                self.assertEqual(run.returncode, 2)
                self.assertIn(b"not a key version resource name", run.stderr)
        self.assertEqual(self.kms.requests, [])
        self.assertEqual(self.gcloud_runs(), 0)

    def test_gcloud_failing_fails(self):
        run = self.sign(b"m", FAKE_GCLOUD_FAIL="1")
        self.assertEqual((run.returncode, run.stdout), (1, b""))
        self.assertIn(b"gcloud auth print-access-token failed (exit status 1)", run.stderr)
        self.assertEqual(self.kms.requests, [])

    def test_a_directory_others_can_use_is_refused(self):
        directory = self.runner_temp / f"kms-rest-mldsa-{os.getuid()}"
        directory.mkdir(mode=0o755)
        directory.chmod(0o755)
        run = self.sign(b"m")
        self.assertEqual((run.returncode, run.stdout), (1, b""))
        self.assertIn(b"not a directory of this user's alone", run.stderr)
        self.assertEqual(self.gcloud_runs(), 0)
        directory.rmdir()
        directory.symlink_to(self.tmp)
        run = self.sign(b"m")
        self.assertEqual(run.returncode, 1)
        self.assertEqual(self.gcloud_runs(), 0)


if __name__ == "__main__":
    unittest.main()
