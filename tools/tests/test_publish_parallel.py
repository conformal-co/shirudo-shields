# SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
# Copyright (c) 2026 Conformal Shield Registry contributors
"""tools/publish with --jobs and --copy-jobs: the same registry writes as one at a time, and a failure writes no index.

The registry, the loopback zot, oras cp, the builder, `bpm push` and the
data signer are fakes in memory; the plan, the staging and the checks of
staged builds, the indexes, records and entry point are tools/publish's
own, on packages of this tree. Builds and copies take random times so
that they finish out of order.

    python3 -m unittest tools/tests/test_publish_parallel.py
"""

from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import random
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1]


def load(name: str, path: Path) -> types.ModuleType:
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    sys.modules[name] = module  # dataclasses look their module up
    loader.exec_module(module)
    return module


publish = load("publish", TOOLS / "publish")
stage_builds = load("stage_builds", TOOLS / "stage-builds")
oc, bb, sl = publish.oc, publish.bb, publish.sl

NS = "test/shields"
PACKAGES = ["cve-2026-31431", "cve-2026-98432"]
NOW = dt.datetime(2026, 12, 18, 12, 0, 0, tzinfo=dt.timezone.utc)


class Store:
    """A registry in memory; writes lists what was written, in order."""

    def __init__(self) -> None:
        self.manifests: dict[tuple[str, str], bytes] = {}
        self.tags: dict[tuple[str, str], str] = {}
        self.blobs: dict[tuple[str, str], bytes] = {}
        self.writes: list[tuple] = []
        self.lock = threading.Lock()

    def put(self, repo: str, body: bytes, tag: str | None = None) -> str:
        digest = oc.digest_of(body)
        with self.lock:
            self.manifests[(repo, digest)] = body
            if tag:
                self.tags[(repo, tag)] = digest
        return digest


class Fault:
    """Delays and failures the fakes are told to have."""

    def __init__(self) -> None:
        self.build_fails: set[str] = set()      # tags whose build fails
        self.copy_fails: set[str] = set()       # tags whose copy fails
        self.slow: dict[str, float] = {}        # tag: seconds its build takes
        self.started: list[str] = []            # builds started, in order
        self.built = 0
        self.lock = threading.Lock()

    def wait(self, tag: str) -> None:
        time.sleep(self.slow.get(tag, random.uniform(0, 0.02)))


class World:
    """The fakes of one publish: the live registry, the loopback zot, the builder."""

    def __init__(self, live: Store, fault: Fault) -> None:
        self.stores = {"live.test": live, "zot.test": Store()}
        self.fault = fault
        world = self

        class Oras(oc.Oras):
            def __init__(self, binary, host, plain_http=False, username=None, password=None,
                         credential_helper=None):
                self.binary, self.host, self.plain_http = str(binary), host, plain_http
                self.store, self.config = world.stores[host], Path("/nonexistent")

            def close(self) -> None:
                pass

            def tags(self, repo):
                return sorted(t for r, t in self.store.tags if r == repo)

            def manifest(self, repo, reference):
                with self.store.lock:
                    digest = reference if reference.startswith("sha256:") else self.store.tags.get((repo, reference))
                    body = self.store.manifests.get((repo, digest))
                if body is None:
                    raise oc.NotFound(f"{repo}:{reference}: not found")
                return body, oc.digest_of(body)

            def blob(self, repo, digest):
                return self.store.blobs[(repo, digest)]

            def check_referrers_api(self, repo):
                pass

            def push_blob(self, repo, data):
                with self.store.lock:
                    self.store.blobs[(repo, oc.digest_of(data))] = data
                return oc.digest_of(data)

            def push_manifest(self, repo, body, media):
                self.store.writes.append(("manifest", repo, media, body))
                return self.store.put(repo, body)

            def tag(self, repo, digest, tag):
                self.store.writes.append(("tag", repo, tag, digest))
                with self.store.lock:
                    self.store.tags[(repo, tag)] = digest

            def attach(self, repo, digest, artifact_type, data):
                self.store.writes.append(("attach", repo, digest, artifact_type, data))

        def copy(src, src_repo, digest, dst, dst_repo, tag):
            world.fault.wait(tag)
            if tag in world.fault.copy_fails:
                raise oc.OrasError(f"oras cp {src_repo}@{digest}: injected")
            body = src.store.manifests[(src_repo, digest)]
            with dst.store.lock:
                dst.store.writes.append(("copy", dst_repo, tag, digest))
            dst.store.put(dst_repo, body, tag)

        class Zot:
            host = "zot.test"

            def __init__(self, binary):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                pass

        class Builder:
            """bpm build of a fake: the package names its build, binds_to document and sources."""

            def __init__(self, *args):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                pass

            def build(self, staged, build, version, out, replay=None):
                tag = build.tag(version)
                with world.fault.lock:
                    world.fault.started.append(tag)
                world.fault.wait(tag)
                if tag in world.fault.build_fails:
                    raise bb.BuildError("container failed: injected")
                files = {p.relative_to(staged).as_posix(): sl.sha256_file(p)
                         for p in sorted(staged.rglob("*")) if p.is_file()}
                rodata = json.loads((replay / "index.json").read_text()) if replay else None
                out.mkdir(parents=True, exist_ok=True)
                bee = out / f"{build.package}-{version}.bee"
                bee.write_text(json.dumps({"package": build.package, "version": version, "variant": build.variant,
                                           "binds_to": (staged / "binds_to.json").read_text(), "files": files,
                                           "rodata": rodata}, sort_keys=True))
                with world.fault.lock:
                    world.fault.built += 1
                return bee

        def bpm_push(builder, bee, host, repo):
            body = publish.compact({"bee": json.loads(bee.read_text())})
            return world.stores[host].put(repo, body, json.loads(bee.read_text())["version"])

        class Signer:
            def __init__(self, command, key):
                self.count = 0

            def sign(self, body):
                self.count += 1
                return b"signature of " + hashlib.sha256(body).hexdigest().encode()

        class Frozen(dt.datetime):
            @classmethod
            def now(cls, tz=None):
                return NOW

        self.patches = [
            mock.patch.object(oc, "Oras", Oras), mock.patch.object(oc, "copy", copy),
            mock.patch.object(oc, "Zot", Zot), mock.patch.object(bb, "Builder", Builder),
            mock.patch.object(oc, "tool_paths", lambda d: (Path("oras"), Path("zot"))),
            mock.patch.object(publish, "bpm_push", bpm_push),
            mock.patch.object(publish.datasig, "DataSigner", Signer),
            mock.patch.object(publish, "dt", types.SimpleNamespace(datetime=Frozen, timezone=dt.timezone,
                                                                   timedelta=dt.timedelta)),
            mock.patch.dict("os.environ", {"GITHUB_SHA": "0" * 40}),
        ]

    def publish(self, jobs: int, copy_jobs: int, packages: list[str] = PACKAGES, staged: Path | None = None) -> int:
        args = ["--registry", "live.test", "--namespace", NS, "--skip-validate", "--shirudo-src", "/nonexistent",
                "--test-key", "--data-signer", "unused", "--data-key", "unused", "--expires", "2d",
                "--jobs", str(jobs), "--copy-jobs", str(copy_jobs)]
        args += ["--staged", str(staged)] if staged else []
        for p in packages:
            args += ["--package", p]
        err = io.StringIO()
        with contextlib.ExitStack() as stack:
            for p in self.patches:
                stack.enter_context(p)
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            stack.enter_context(contextlib.redirect_stderr(err))
            code = publish.main(args)
        self.log = err.getvalue()
        return code


def builds_of(packages: list[str]) -> list[tuple[dict, sl.Build]]:
    shields = {s["package"]: s for _, s in sl.load_packages()}
    return [(shields[p], b) for p in packages for b in sl.builds(shields[p]) if not b.withdrawn]


def documents(store: Store) -> list[tuple]:
    """What a publish writes after its builds: indexes, records, the entry point and their signatures."""
    return [w for w in store.writes if w[0] != "copy"]


class ParallelPublish(unittest.TestCase):
    def setUp(self) -> None:
        random.seed(1)
        tmp = tempfile.TemporaryDirectory(prefix="shields-publish-test.")
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def check_indexes(self, store: Store, packages: list[str]) -> None:
        """Each index entry is the build of its own variant: no build under another's name."""
        for shield, build in builds_of(packages):
            version = sl.current_version(shield)["version"]
            repo = f"{NS}/{shield['package']}"
            index = json.loads(store.manifests[(repo, store.tags[(repo, version)])])
            [entry] = [m for m in index["manifests"] if m["annotations"][publish.ANN_VARIANT] == build.variant]
            self.assertEqual(store.tags[(repo, build.tag(version))], entry["digest"])
            bee = json.loads(store.manifests[(repo, entry["digest"])])["bee"]
            self.assertEqual((bee["package"], bee["variant"]), (shield["package"], build.variant))
            self.assertEqual(bee["binds_to"], sl.binds_json(shield, build) + "\n")
            self.assertEqual(entry["size"], len(store.manifests[(repo, entry["digest"])]))

    def test_side_by_side_writes_what_one_at_a_time_writes(self):
        serial, parallel = Store(), Store()
        self.assertEqual(World(serial, Fault()).publish(1, 1), 0)
        self.assertEqual(World(parallel, Fault()).publish(8, 16), 0)
        self.assertEqual(documents(parallel), documents(serial))
        self.assertEqual(parallel.tags, serial.tags)
        self.assertEqual(parallel.manifests, serial.manifests)
        self.assertEqual(sorted(w for w in parallel.writes if w[0] == "copy"),
                         sorted(w for w in serial.writes if w[0] == "copy"))
        self.check_indexes(parallel, PACKAGES)
        self.assertEqual(len([w for w in serial.writes if w[0] == "copy"]), len(builds_of(PACKAGES)))

    def test_a_failed_build_writes_nothing_to_the_registry(self):
        live, fault = Store(), Fault()
        shield, build = builds_of(PACKAGES)[3]
        failing = build.tag(sl.current_version(shield)["version"])
        fault.build_fails.add(failing)
        world = World(live, fault)
        self.assertEqual(world.publish(4, 8), 1)
        self.assertEqual(live.writes, [])
        self.assertEqual(live.tags, {})
        self.assertIn(f"error: {shield['package']}:{failing}: container failed: injected", world.log)
        self.assertLess(len(fault.started), len(builds_of(PACKAGES)), "builds after the failure did not start")

    def test_a_failed_copy_writes_no_index_and_the_next_publish_recovers(self):
        live, fault = Store(), Fault()
        shield, build = builds_of(PACKAGES)[5]
        failing = build.tag(sl.current_version(shield)["version"])
        fault.copy_fails.add(failing)
        world = World(live, fault)
        self.assertEqual(world.publish(4, 3), 1)
        self.assertIn(f"{NS}/{shield['package']}:{failing}: oras cp", world.log)
        self.assertEqual(documents(live), [], "no index, record or entry point")
        copied = [w for w in live.writes if w[0] == "copy"]
        self.assertLess(len(copied), len(builds_of(PACKAGES)), "copies after the failure did not start")
        # Builds copied before the failure are tagged but in no index: the
        # next publish plans from the indexes, so builds them all again.
        live.writes.clear()
        world = World(live, Fault())
        self.assertEqual(world.publish(4, 8), 0)
        self.assertEqual(len([w for w in live.writes if w[0] == "copy"]), len(builds_of(PACKAGES)))
        self.check_indexes(live, PACKAGES)

    def test_a_stale_staged_source_stops_before_any_build(self):
        staged = self.tmp / "staged"
        self.assertEqual(stage_builds.main(["--out", str(staged), "--package", PACKAGES[0]]), 0)
        fault = Fault()
        self.assertEqual(World(Store(), fault).publish(4, 8, PACKAGES[:1], staged), 0)
        self.assertEqual(fault.built, len(builds_of(PACKAGES[:1])))
        # The last build's staged source differs from the tree, consistently
        # with the staged manifest: refused before the code key signs anything.
        manifest = json.loads((staged / "manifest.json").read_text())
        entry = manifest[-1]
        src = staged / entry["package"] / entry["version"] / entry["variant"] / "src"
        name = next(n for n in sorted(entry["files"]) if n.endswith(".c"))
        (src / name).write_text((src / name).read_text() + "\n/* changed */\n")
        entry["files"][name] = sl.sha256_file(src / name)
        (staged / "manifest.json").write_text(json.dumps(manifest))
        live, fault = Store(), Fault()
        world = World(live, fault)
        self.assertEqual(world.publish(4, 8, PACKAGES[:1], staged), 1)
        self.assertIn("the staged sources differ from this tree", world.log)
        self.assertEqual(fault.started, [])
        self.assertEqual(live.writes, [])


class RunAll(unittest.TestCase):
    def test_results_in_order(self):
        def work(i):
            time.sleep(random.uniform(0, 0.01))
            return i * i
        self.assertEqual(publish.run_all(8, work, list(range(50))), [i * i for i in range(50)])

    def test_first_failure_stops_what_has_not_started(self):
        started = []

        def work(i):
            started.append(i)
            if i == 1:
                raise publish.Refused("item 1")
            # Item 0, earlier in order, runs on: the failure stops the rest anyway.
            time.sleep(1 if i == 0 else 0.05)
            return i

        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(publish.Refused, "item 1"):
                publish.run_all(2, work, list(range(40)))
        self.assertLessEqual(len(started), 4)

    def test_the_first_failure_in_order_is_raised(self):
        def work(i):
            time.sleep(0.2 if i == 2 else 0)
            if i in (2, 5):
                raise publish.Refused(f"item {i}")
            return i

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            with self.assertRaisesRegex(publish.Refused, "item 2"):
                publish.run_all(8, work, list(range(8)))
        self.assertIn("also failed: item 5", err.getvalue())


if __name__ == "__main__":
    unittest.main()
