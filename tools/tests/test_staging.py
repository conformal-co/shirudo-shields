# SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
# Copyright (c) 2026 Conformal Shield Registry contributors
"""Release inputs remain intact when a runtime payload is generated."""

from __future__ import annotations

import runpy
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import shieldlib as sl  # noqa: E402


class PreparedSources(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)

    def test_python_loader_keeps_every_input_and_the_original_payload(self):
        directory = sl.ROOT / "runtimes" / "python-runtime"
        shield = sl.load_toml(directory / "shield.toml")
        build = sl.builds(shield)[0]
        inputs = sl.stage(directory, shield, build, self.work / "inputs", run_prepare=False)
        prepared = sl.stage(directory, shield, build, self.work / "prepared")
        for path in inputs.rglob("*"):
            if path.is_file():
                relative = path.relative_to(inputs)
                self.assertEqual(sl.sha256_file(path), sl.sha256_file(prepared / relative), relative)
        # Reproduce the old in-place preparation on a disposable file.
        marker = sl.BINDS_LINE["python"] + sl.binds_json(shield, build)
        template = (directory / "python-runtime.py").read_text(encoding="utf-8")
        original = self.work / "old.py"
        original.write_text(template.rstrip("\n") + "\n" + marker + "\n", encoding="utf-8")
        source = sl.load_toml(prepared / "Beefile")["upatches"][0]["source"]
        loader = (prepared / source).read_bytes()
        expected = runpy.run_path(str(directory / "build_loader.py"))["build"](str(original))
        self.assertEqual(loader, expected.encode("utf-8"))
        self.assertTrue(loader.endswith((marker + "\n").encode("utf-8")))

    def test_missing_generated_source_is_refused(self):
        directory = self.work / "loader"
        directory.mkdir()
        python = sl.ROOT / "runtimes" / "python-runtime"
        (directory / "Beefile").write_bytes((python / "Beefile").read_bytes())
        shield = sl.load_toml(python / "shield.toml")
        shield["prepare"] = [sys.executable, "-c", "pass"]
        with self.assertRaisesRegex(sl.StageError, "missing generated source"):
            sl.stage(directory, shield, sl.builds(shield)[0], self.work / "prepared")

    def test_ignored_java_output_is_not_a_release_input(self):
        directory, shield = next((p, h) for p, h in sl.load_packages() if h["package"] == "cve-2026-90436")
        local = self.work / "local"
        (local / "lib").mkdir(parents=True)
        for file in ("Beefile", ".gitignore"):
            (local / file).write_bytes((directory / file).read_bytes())
        jar = shield["package"] + ".jar"
        (local / jar).write_bytes(b"old local build")
        (local / "lib" / jar).write_bytes(b"dependency")
        build = sl.builds(shield)[0]
        staged = sl.stage(local, shield, build, self.work / "stage", run_prepare=False)
        self.assertFalse((staged / jar).exists())
        self.assertEqual((local / jar).read_bytes(), b"old local build")
        self.assertEqual((staged / "lib" / jar).read_bytes(), b"dependency")
        # A tracked input without the ignore rule still participates.
        (local / ".gitignore").unlink()
        staged = sl.stage(local, shield, build, self.work / "stage", run_prepare=False)
        self.assertTrue((staged / jar).is_file())


if __name__ == "__main__":
    unittest.main()
