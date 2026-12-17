# SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
# Copyright (c) 2026 Conformal Shield Registry contributors
"""Detached signatures of the data key over registry manifests.

A signature is a CMS SignedData (RFC 5652) without content: one signer
info, ML-DSA-87 (RFC 9882; pure, empty context), SHA-512 message digest,
signed attributes content type id-data, signing time and message digest,
the signer named by the first 20 bytes of the SHA-256 of its raw public
key (subjectKeyIdentifier). It is what shirudo-agent verifies
(internal/sig). asn1crypto encodes the CMS structures; the signature
itself comes from a signer command, as SHIRUDO_SIGNER does for packages:
the bytes to sign on its standard input, the raw signature on its
standard output. Every signature
is checked against the data key's public key (cryptography's ML-DSA-87)
before it is used.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import subprocess
from pathlib import Path

from asn1crypto import algos, cms
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa

MEDIA_TYPE = "application/vnd.shirudo.signature.v1+cms"
OID_ML_DSA_87 = "2.16.840.1.101.3.4.3.19"
SIGNATURE_SIZE = 4627


class SignError(RuntimeError):
    pass


class DataSigner:
    """Signs with the data key through a signer command; verifies with its public key (PEM)."""

    def __init__(self, command: str, public_key_pem: Path) -> None:
        self.command = command
        key = serialization.load_pem_public_key(public_key_pem.read_bytes())
        if not isinstance(key, mldsa.MLDSA87PublicKey):
            raise SignError(f"{public_key_pem}: not an ML-DSA-87 public key")
        self.public_key = key
        raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.key_id = hashlib.sha256(raw).digest()[:20]
        self.count = 0

    def raw_sign(self, message: bytes) -> bytes:
        run = subprocess.run(["/bin/sh", "-c", self.command], input=message, stdout=subprocess.PIPE)
        if run.returncode:
            raise SignError(f"the data signer failed (exit status {run.returncode})")
        signature = run.stdout
        if len(signature) != SIGNATURE_SIZE:
            raise SignError(f"the data signer gave {len(signature)} bytes, not an ML-DSA-87 signature")
        try:
            self.public_key.verify(signature, message)
        except InvalidSignature:
            raise SignError("the data signer's signature does not verify under the data key") from None
        self.count += 1
        return signature

    def sign(self, content: bytes, now: dt.datetime | None = None) -> bytes:
        """The detached CMS signature over content."""
        now = (now or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
        attrs = cms.CMSAttributes([
            cms.CMSAttribute({"type": "content_type", "values": ["data"]}),
            cms.CMSAttribute({"type": "signing_time", "values": [cms.Time({"utc_time": now})]}),
            cms.CMSAttribute({"type": "message_digest", "values": [hashlib.sha512(content).digest()]}),
        ])
        # DER: a SET OF is ordered by the encodings of its members.
        attrs = cms.CMSAttributes(sorted(attrs, key=lambda a: a.dump()))
        # Signed as the SET OF (tag 0x31), carried as [0] IMPLICIT.
        signature = self.raw_sign(attrs.dump(force=True))
        signer = cms.SignerInfo({
            "version": "v3",
            "sid": cms.SignerIdentifier({"subject_key_identifier": self.key_id}),
            "digest_algorithm": algos.DigestAlgorithm({"algorithm": "sha512"}),
            "signed_attrs": attrs,
            "signature_algorithm": algos.SignedDigestAlgorithm({"algorithm": OID_ML_DSA_87}),
            "signature": signature,
        })
        signed = cms.SignedData({
            "version": "v3",
            "digest_algorithms": [algos.DigestAlgorithm({"algorithm": "sha512"})],
            "encap_content_info": {"content_type": "data"},
            "signer_infos": [signer],
        })
        out = cms.ContentInfo({"content_type": "signed_data", "content": signed}).dump()
        self.verify(content, out)
        return out

    def verify(self, content: bytes, signature: bytes) -> None:
        """Raises SignError unless signature is a detached signature of the data key over content."""
        try:
            info = cms.ContentInfo.load(signature, strict=True)
            if info["content_type"].native != "signed_data":
                raise SignError("not a CMS SignedData")
            signed = info["content"]
            if signed["encap_content_info"]["content"].native is not None:
                raise SignError("the signature carries content: it must be detached")
            for si in signed["signer_infos"]:
                if si["signature_algorithm"]["algorithm"].dotted != OID_ML_DSA_87:
                    continue
                attrs = si["signed_attrs"]
                digest = [a["values"][0].native for a in attrs if a["type"].native == "message_digest"]
                if digest != [hashlib.sha512(content).digest()]:
                    continue
                message = b"\x31" + attrs.dump()[1:]
                try:
                    self.public_key.verify(si["signature"].native, message)
                    return
                except InvalidSignature:
                    continue
        except (ValueError, TypeError, KeyError) as err:
            raise SignError(f"not a CMS signature: {err}") from None
        raise SignError("no signer info verifies under the data key")

