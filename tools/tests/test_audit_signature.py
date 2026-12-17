# SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
# Copyright (c) 2026 Conformal Shield Registry contributors
"""The mode of a runtime patch is signed: an audit build's mode cannot be changed without breaking its signature.

    SHIRUDO_SRC=<shirudo checkout> python3 -m unittest tools/tests/test_audit_signature.py
    SHIRUDO_SRC=... SHIELDS_AUDIT_RUNTIMES="python node" python3 -m unittest ...

For one patch per runtime (Python, Node.js, PHP, the Java agent) it
builds the enforce build and its audit twin with Shirudo's `bpm build`
(tools/bpmbuild.py, a throwaway ML-DSA-87 key in a tmpfs), takes the
.upatch out of each .bee and checks:

- the enforce build's binds_to document is shirudo-binds-to/1 without a
  mode, the audit build's shirudo-binds-to/2 with "mode": "audit", in
  the signed data;
- the signature verifies over the data as built, the way the target
  checks a runtime payload (Documentation/reference/formats/upatch-format.rst:
  payload_sha256 is SHA-256 of data, then a detached CMS signature over
  data, OpenSSL in the build image);
- the data with the audit document turned into an enforce one, of the
  same length (the mode blanked out, /2 made /1), fails both: its digest
  is not the header's (parser_rejected), and with the unsigned header's
  digest made to match, the signature does not verify
  (signature_rejected).

Needs docker, the build image of tools/build.lock and a Shirudo checkout
with a built tools/shirudo-build/shirudo-build (SHIRUDO_SRC); skipped
without them. Containers run one at a time (tools/dlock).
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import bpmbuild as bb  # noqa: E402
import shieldlib as sl  # noqa: E402

# One patch per runtime: its package directory and the variant of its build.
CASES = {
    "python": ("shields/CVE-2026-102268-pyjwt-pem-hmac-confusion", "pyjwt"),
    "node": ("shields/CVE-2026-126210-hono-node-server-backslash", "hono-node-server"),
    "java": ("shields/CVE-2026-90436-java-axis-fault", "axis"),
}
AUDIT_DOC = b'"mode":"audit",'
SRC = os.environ.get("SHIRUDO_SRC")
RUNTIMES = (os.environ.get("SHIELDS_AUDIT_RUNTIMES") or " ".join(CASES)).split()


def upatch_of(bee: Path) -> bytes:
    """The one .upatch of a package."""
    with tarfile.open(bee, mode="r:gz") as tar:
        ups = [m for m in tar.getmembers() if m.isfile() and m.name.endswith(".upatch")
               and not m.name.endswith(".unload.upatch")]
        if len(ups) != 1:
            raise AssertionError(f"{bee}: {len(ups)} load upatches")
        return tar.extractfile(ups[0]).read()


def regions(upatch: bytes) -> tuple[bytes, bytes, bytes, int]:
    """payload_sha256, data, signature of a runtime payload, and data's offset."""
    if upatch[:8] != b"PANUDRHS":
        raise AssertionError("not a .upatch")
    digest = upatch[272:304]
    sig_off, sig_len = struct.unpack_from("<II", upatch, 312)
    data_off, data_len = struct.unpack_from("<II", upatch, 328)
    kind, = struct.unpack_from("<I", upatch, 352)
    if kind not in (2, 3, 4, 5, 6):
        raise AssertionError(f"payload type {kind} is not a Java or runtime payload")
    return digest, upatch[data_off:data_off + data_len], upatch[sig_off:sig_off + sig_len], data_off


def enforce_twin(data: bytes) -> bytes:
    """data with each audit document in it made an enforce one, of the same length."""
    if AUDIT_DOC not in data:
        raise AssertionError("no audit document in the signed data")
    out = data
    while AUDIT_DOC in out:
        at = out.index(AUDIT_DOC)
        out = out[:at] + b" " * len(AUDIT_DOC) + out[at + len(AUDIT_DOC):]
        # The keys are sorted: "package", then "schema" follow the mode.
        schema = out.find(b'"shirudo-binds-to/2"', at, at + 400)
        if schema < 0:
            raise AssertionError("no shirudo-binds-to/2 beside the mode")
        out = out[:schema] + b'"shirudo-binds-to/1"' + out[schema + 20:]
    return out


@unittest.skipUnless(SRC and shutil.which("docker"), "needs SHIRUDO_SRC and docker")
class AuditSignatureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        lock = sl.load_toml(sl.ROOT / "tools" / "build.lock")
        cls.image = os.environ.get("SHIRUDO_BUILD_IMAGE") or lock["image"]
        cls.out = Path(tempfile.mkdtemp(prefix="shields-audit-sig."))
        cls.builder = bb.Builder(Path(SRC), cls.image, test_key=True).__enter__()
        cls.cert = cls.builder.cert_der()
        cls.built = {}
        for runtime in RUNTIMES:
            rel, variant = CASES[runtime]
            directory = sl.ROOT / rel
            shield = sl.load_toml(directory / "shield.toml")
            for b in bb.build_all(cls.builder, [(directory, shield)], cls.out / runtime,
                                  {variant, variant + "-audit"}):
                cls.built[(runtime, b.build.mode)] = b.bee

    @classmethod
    def tearDownClass(cls):
        cls.builder.__exit__(None, None, None)
        shutil.rmtree(cls.out, ignore_errors=True)

    def verifies(self, data: bytes, signature: bytes) -> bool:
        """The detached CMS signature over data, under the build's certificate."""
        with tempfile.TemporaryDirectory(prefix="shields-cms.") as tmp:
            Path(tmp, "data").write_bytes(data)
            Path(tmp, "sig.der").write_bytes(signature)
            Path(tmp, "cert.der").write_bytes(self.cert)
            run = subprocess.run(
                [str(sl.DLOCK), "docker", "run", "--rm", "--cpus=1", "--network", "none", "--read-only",
                 "--tmpfs", "/tmp", "-u", f"{os.getuid()}:{os.getgid()}", "-v", f"{tmp}:/w:ro", self.image,
                 "sh", "-c", "openssl x509 -inform DER -in /w/cert.der -out /tmp/cert.pem && "
                 "openssl cms -verify -binary -inform DER -in /w/sig.der -content /w/data "
                 "-certfile /tmp/cert.pem -noverify -out /dev/null"],
                capture_output=True, text=True)
            return run.returncode == 0

    def check(self, runtime: str) -> None:
        if runtime not in RUNTIMES:
            self.skipTest(f"{runtime} not in SHIELDS_AUDIT_RUNTIMES")
        enforce = regions(upatch_of(self.built[(runtime, "enforce")]))
        digest, data, signature, _ = regions(upatch_of(self.built[(runtime, "audit")]))
        # The mode is in the signed data: the audit twin's, not the enforce build's.
        self.assertIn(AUDIT_DOC, data)
        self.assertIn(b'"schema":"shirudo-binds-to/2"', data)
        self.assertNotIn(b'"mode":', enforce[1])
        self.assertIn(b'"schema":"shirudo-binds-to/1"', enforce[1])
        # As built: the digest and the signature hold.
        self.assertEqual(hashlib.sha256(data).digest(), digest)
        self.assertTrue(self.verifies(data, signature), "the audit build does not verify as built")
        self.assertTrue(self.verifies(enforce[1], enforce[2]), "the enforce build does not verify as built")
        # The audit document made an enforce one: refused on both checks.
        tampered = enforce_twin(data)
        self.assertEqual(len(tampered), len(data))
        self.assertNotEqual(hashlib.sha256(tampered).digest(), digest, "parser_rejected expected")
        self.assertFalse(self.verifies(tampered, signature), "a tampered mode still verifies")

    def test_python(self):
        self.check("python")

    def test_node(self):
        self.check("node")

    def test_java(self):
        self.check("java")


class EnforceTwinTest(unittest.TestCase):
    """The tampering the test above applies turns an audit document into
    a valid enforce one: what a loader would apply if nothing checked the
    signature."""

    def test_audit_document_becomes_enforce(self):
        shield = sl.load_toml(sl.ROOT / CASES["python"][0] / "shield.toml")
        audit = sl.find_build(shield, CASES["python"][1] + "-audit")
        line = ("# shirudo-binds-to: " + sl.binds_json(shield, audit) + "\n").encode()
        doc = json.loads(enforce_twin(line).decode().split(":", 1)[1])
        self.assertEqual(doc["schema"], sl.BINDS_SCHEMA)
        self.assertNotIn("mode", doc)
        self.assertEqual(doc["binds_to"], sl.binds_document(shield, audit)["binds_to"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
