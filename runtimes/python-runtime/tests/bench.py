# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
"""Per-call cost of the four patched calls, run once with and once
without the loader on PYTHONPATH (tests/run-bench.sh does both):
    python bench.py
prints one line per call: name, whether patched, ns per call (best of 5).
"""

import io
import sys
import timeit


def best(stmt, number):
    return min(timeit.repeat(stmt, number=number, repeat=5)) / number * 1e9


def patched(fn):
    return getattr(getattr(fn, "_self_wrapper", None), "__shirudo_patch__", "-")


def bench_pyjwt():
    import jwt
    from jwt.algorithms import HMACAlgorithm

    key = "s" * 32
    tok = jwt.encode({"sub": "x"}, key, algorithm="HS256")
    algo = HMACAlgorithm(HMACAlgorithm.SHA256)
    yield ("pyjwt HMACAlgorithm.prepare_key", patched(jwt.algorithms.is_pem_format),
           best(lambda: algo.prepare_key(key), 20000))
    yield ("pyjwt jwt.decode HS256", patched(jwt.algorithms.is_pem_format),
           best(lambda: jwt.decode(tok, key, algorithms=["HS256"]), 5000))


def bench_authlib():
    import warnings
    warnings.simplefilter("ignore")
    from authlib.jose import JsonWebSignature

    jws = JsonWebSignature()
    obj = jws.serialize_json([{"protected": {"alg": "HS256"}}], b"payload",
                             "secret-key-of-32-bytes-0123456789")
    yield ("authlib deserialize_json", patched(JsonWebSignature.deserialize_json),
           best(lambda: jws.deserialize_json(
               obj, "secret-key-of-32-bytes-0123456789"), 5000))


def bench_drf():
    import django
    from django.conf import settings

    settings.configure()
    django.setup()
    from rest_framework.parsers import JSONParser

    p = JSONParser()
    body = b'{"a": 1, "b": [1, 2, 3], "c": "text"}'
    yield ("drf JSONParser.parse", patched(JSONParser.parse),
           best(lambda: p.parse(io.BytesIO(body),
                                parser_context={"encoding": "utf-8"}), 20000))


def bench_urllib3():
    import http.client
    from urllib3.response import HTTPResponse

    body = b"".join(b"%x\r\n%s\r\n" % (100, b"x" * 100) for _ in range(100))
    body += b"0\r\n\r\n"

    class Sock:
        def __init__(self, data):
            self.data = data

        def makefile(self, *a, **k):
            return io.BytesIO(self.data)

    raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + body

    def once():
        r = http.client.HTTPResponse(Sock(raw), method="GET")
        r.begin()
        resp = HTTPResponse(r, preload_content=False,
                            headers={"transfer-encoding": "chunked"},
                            original_response=r)
        n = 0
        for chunk in resp.read_chunked():
            n += len(chunk)
        assert n == 10000, n

    yield ("urllib3 read_chunked, 100 chunks", patched(HTTPResponse.read_chunked),
           best(once, 2000))


for bench in (bench_pyjwt, bench_authlib, bench_drf, bench_urllib3):
    for name, p, ns in bench():
        print("%-34s %-16s %10.0f ns" % (name, p, ns))
sys.stdout.flush()
