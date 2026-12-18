# SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
# Copyright (c) 2026 Conformal Shield Registry contributors
"""The code signer relay (tools/bpmbuild.py SignerRelay) answers its connections side by side.

Clients speak the relay's protocol as the containers' SHIRUDO_SIGNER
does (the message, end of input, the signature back); the signer
commands are tools/signers/test-key with a throwaway key and a fake
that waits until its peers run.

    python3 -m unittest tools/tests/test_signer_relay.py
"""

from __future__ import annotations

import concurrent.futures as cf
import hashlib
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import bpmbuild as bb  # noqa: E402

from cryptography.exceptions import InvalidSignature  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402

# Signs only once `peers` signers run at the same time (or after 20 s): a
# relay that answers one connection at a time takes 20 s per signature.
BARRIER = """import hashlib, os, sys, time
from pathlib import Path
room, peers = Path(sys.argv[1]), int(sys.argv[2])
message = sys.stdin.buffer.read()
(room / str(os.getpid())).touch()
end = time.monotonic() + 20
while len(list(room.iterdir())) < peers and time.monotonic() < end:
    time.sleep(0.01)
sys.stdout.buffer.write(hashlib.sha512(b"signed:" + message).digest())
"""


def ask(path: Path, message: bytes) -> bytes:
    with socket.socket(socket.AF_UNIX) as s:
        s.connect(str(path))
        s.sendall(message)
        s.shutdown(socket.SHUT_WR)
        return b"".join(iter(lambda: s.recv(65536), b""))


class SignerRelayTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="shields-relay-test.")
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def test_connections_are_answered_side_by_side(self):
        n = 8
        room = self.tmp / "room"
        room.mkdir()
        (self.tmp / "barrier.py").write_text(BARRIER, encoding="utf-8")
        messages = [b"message %d " % i * (i + 1) for i in range(n)]
        start = time.monotonic()
        with bb.SignerRelay(f"{sys.executable} {self.tmp / 'barrier.py'} {room} {n}") as relay, \
                cf.ThreadPoolExecutor(n) as pool:
            got = list(pool.map(lambda m: ask(relay.dir / "sign.sock", m), messages))
            count = relay.count
        self.assertLess(time.monotonic() - start, 15, "the signers ran one after another")
        self.assertEqual(len(list(room.iterdir())), n)
        self.assertEqual(got, [hashlib.sha512(b"signed:" + m).digest() for m in messages])
        self.assertEqual(count, n)

    def test_each_connection_gets_the_signature_of_its_own_message(self):
        keys = self.tmp / "keys"
        keys.mkdir()
        test_key = TOOLS / "signers" / "test-key"
        subprocess.run([sys.executable, str(test_key), "generate", str(keys)], check=True)
        public = serialization.load_pem_public_key((keys / "key.pub.pem").read_bytes())
        messages = [b"package digest %02d" % i for i in range(16)]
        with bb.SignerRelay(f"{sys.executable} {test_key} sign {keys / 'key.pem'}") as relay, \
                cf.ThreadPoolExecutor(16) as pool:
            got = list(pool.map(lambda m: ask(relay.dir / "sign.sock", m), messages))
            count = relay.count
        self.assertEqual(count, 16)
        for i, (message, signature) in enumerate(zip(messages, got)):
            public.verify(signature, message)
            other = messages[(i + 1) % len(messages)]
            with self.assertRaises(InvalidSignature):
                public.verify(signature, other)

    def test_refusals_answer_nothing(self):
        with bb.SignerRelay("cat") as relay:
            sock = relay.dir / "sign.sock"
            self.assertEqual(ask(sock, b"x" * bb.SIGNER_MAX_MESSAGE), b"x" * bb.SIGNER_MAX_MESSAGE)
            self.assertEqual(ask(sock, b"x" * (bb.SIGNER_MAX_MESSAGE + 1)), b"")
            self.assertEqual(ask(sock, b""), b"")
            count = relay.count
        self.assertEqual(count, 1)
        with bb.SignerRelay("cat >/dev/null; exit 3") as relay:
            self.assertEqual(ask(relay.dir / "sign.sock", b"message"), b"")
            self.assertEqual(relay.count, 0)


if __name__ == "__main__":
    unittest.main()
