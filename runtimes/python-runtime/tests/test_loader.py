# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
"""Tests of the runtime-patch loader with the standard library alone:
    python3 tests/test_loader.py [path/to/python-runtime-package-dir]

The loader is built once with build_loader.py (the vendored wrapt and
packaging embedded) into a temporary directory. Each test builds a
throwaway site directory with a fake distribution ("fakelib", with
dist-info metadata) and a runtime directory with the loader as
sitecustomize.py and a patch, then runs a child interpreter with
PYTHONPATH set as shirudo sets it. A patch gets the binds_to line the
package build appends from binds_line() below; the shipped patches get
theirs from "tools/shieldlib.py binds-doc" (Python 3.11 or later).
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PACKAGE_DIR = os.path.join(HERE, "..")
REPO = os.path.join(HERE, "..", "..", "..")
BUILT = None  # the built loader, from setUpModule()


def setUpModule():
    global BUILT, _build_dir
    _build_dir = tempfile.mkdtemp(prefix="shirudo-loader-build-")
    BUILT = os.path.join(_build_dir, "python-runtime.py")
    subprocess.run([sys.executable, os.path.join(PACKAGE_DIR, "build_loader.py"),
                    os.path.join(PACKAGE_DIR, "python-runtime.py"), BUILT],
                   check=True, cwd=_build_dir)


def tearDownModule():
    shutil.rmtree(_build_dir)


def binds_doc(package_dir):
    """The binds_to document of a package, from tools/shieldlib.py."""
    out = subprocess.run([sys.executable, os.path.join(REPO, "tools", "shieldlib.py"),
                          "binds-doc", package_dir],
                         check=True, capture_output=True, text=True)
    return out.stdout.strip()


def binds_line(*entries, mode=None, schema=None):
    """The last line of a built patch file, for (purl, ranges...) pairs;
    mode "audit" makes it an audit build's (shirudo-binds-to/2)."""
    binds = []
    for purl, ranges in entries:
        entry = {"purl": purl}
        if ranges:
            entry["ranges"] = ranges
        binds.append(entry)
    doc = {"schema": "shirudo-binds-to/1", "package": "test",
           "binds_to": binds}
    if mode is not None:
        doc.update(schema="shirudo-binds-to/2", mode=mode)
    if schema is not None:
        doc["schema"] = schema
    return "# shirudo-binds-to: " + json.dumps(doc, separators=(",", ":")) + "\n"


def below(fixed, introduced="0"):
    return [{"introduced": introduced, "fixed": fixed}]

FAKELIB = {
    "fakelib/__init__.py": "VERSION = 'x'\n",
    "fakelib/data.txt": "resource\n",
    "fakelib/mod.py": textwrap.dedent('''\
        class Error(Exception):
            pass

        def parse(text):
            """Return text upper-cased."""
            return text.upper()

        class Box:
            def get(self, key):
                return "got " + key

            @staticmethod
            def smeth(x):
                return x * 2

            @classmethod
            def cmeth(cls, x):
                return cls.__name__ + x

        def gen(n):
            for i in range(n):
                yield i
        '''),
}

PATCH = textwrap.dedent('''\
    # shirudo-modules: fakelib.mod
    def _parse(wrapped, instance, args, kwargs):
        if args == ("bad",):
            from fakelib.mod import Error
            shirudo_refused("TEST-1", "bad input")
            raise Error("refused")
        return wrapped(*args, **kwargs)

    def _get(wrapped, instance, args, kwargs):
        if args == ("bad",) and instance is not None:
            raise KeyError("bad")
        return wrapped(*args, **kwargs)

    def _smeth(wrapped, instance, args, kwargs):
        if args == (13,):
            raise ValueError(13)
        return wrapped(*args, **kwargs)

    def _cmeth(wrapped, instance, args, kwargs):
        if args == ("bad",):
            raise ValueError("bad")
        return instance.__name__ + "/" + wrapped(*args, **kwargs)

    def _gen(wrapped, instance, args, kwargs):
        for v in wrapped(*args, **kwargs):
            if v == 3:
                raise ValueError(v)
            yield v

    PATCHES = [
        {"id": "TEST-1", "module": "fakelib.mod", "target": "parse", "wrap": _parse},
        {"id": "TEST-1", "module": "fakelib.mod", "target": "Box.get", "wrap": _get},
        {"id": "TEST-1", "module": "fakelib.mod", "target": "Box.smeth", "wrap": _smeth},
        {"id": "TEST-1", "module": "fakelib.mod", "target": "Box.cmeth", "wrap": _cmeth},
        {"id": "TEST-1", "module": "fakelib.mod", "target": "gen", "wrap": _gen},
    ]
    ''')

USE = textwrap.dedent('''\
    import sys
    from fakelib import mod
    out = []
    out.append(mod.parse("ok"))
    try:
        mod.parse("bad"); out.append("parse-not-refused")
    except mod.Error:
        out.append("parse-refused")
    b = mod.Box()
    out.append(b.get("k"))
    try:
        b.get("bad"); out.append("get-not-refused")
    except KeyError:
        out.append("get-refused")
    out.append(str(mod.Box.smeth(2)))
    try:
        mod.Box.smeth(13); out.append("smeth-not-refused")
    except ValueError:
        out.append("smeth-refused")
    out.append(mod.Box.cmeth("!"))
    try:
        list(mod.gen(5)); out.append("gen-not-refused")
    except ValueError:
        out.append("gen-refused")
    out.append(str(list(mod.gen(3))))
    out.append(mod.parse.__doc__ or "")
    print("|".join(out))
    ''')


class LoaderTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="shirudo-loader-test-")
        self.site = os.path.join(self.tmp, "site")
        self.rt = os.path.join(self.tmp, "rt")
        os.makedirs(os.path.join(self.rt, "patches"))
        shutil.copy(BUILT, os.path.join(self.rt, "sitecustomize.py"))
        for rel, text in FAKELIB.items():
            self.write(os.path.join(self.site, rel), text)
        self.set_version("1.2.3")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def write(self, path, text):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)

    def set_version(self, version, name="fakelib"):
        for n in os.listdir(self.site):
            if n.endswith(".dist-info"):
                shutil.rmtree(os.path.join(self.site, n))
        self.write(os.path.join(self.site, "%s-%s.dist-info"
                                % (name.replace("-", "_"), version),
                                "METADATA"),
                   "Metadata-Version: 2.1\nName: %s\nVersion: %s\n"
                   % (name, version))

    def patch(self, name="test.py", text=None, ranges=None,
              purl="pkg:pypi/fakelib", binds=None):
        if text is None:
            text = PATCH
        if binds is None:
            binds = binds_line((purl, below("2.0") if ranges is None
                                else ranges))
        self.write(os.path.join(self.rt, "patches", name), text + binds)

    def run_py(self, code, extra_path=(), env=None, args=()):
        e = dict(os.environ)
        e.pop("SHIRUDO_RUNTIME_DEBUG", None)
        e["PYTHONPATH"] = os.pathsep.join([self.rt] + list(extra_path)
                                          + [self.site])
        e["PYTHONDONTWRITEBYTECODE"] = "1"
        e.update(env or {})
        return subprocess.run([sys.executable] + list(args) + ["-c", code],
                              env=e, capture_output=True, text=True,
                              timeout=60)

    def test_patched_at_import(self):
        self.patch()
        r = self.run_py(USE)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            r.stdout.strip(),
            "OK|parse-refused|got k|get-refused|4|smeth-refused|Box/Box!|"
            "gen-refused|[0, 1, 2]|Return text upper-cased.")
        self.assertEqual(r.stderr.strip(), "shirudo: TEST-1: refused: bad input")

    def test_refusal_reported_once(self):
        self.patch()
        r = self.run_py("from fakelib import mod\n"
                        "for _ in range(3):\n"
                        "    try: mod.parse('bad')\n"
                        "    except mod.Error: pass\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stderr.count("shirudo:"), 1, r.stderr)

    def test_outside_range_not_applied(self):
        self.patch(ranges=below("1.2.3", "1.0"))
        r = self.run_py(USE)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("parse-not-refused", r.stdout)
        self.assertIn("get-not-refused", r.stdout)
        self.assertEqual(r.stderr, "")
        r = self.run_py("import fakelib.mod", env={"SHIRUDO_RUNTIME_DEBUG": "1"})
        self.assertIn("test.py: fakelib 1.2.3 is outside the versions it"
                      " binds to, patch not applied", r.stderr)

    def test_last_affected_is_inclusive(self):
        self.patch(ranges=[{"introduced": "0", "last_affected": "1.2.3"}])
        self.assertIn("parse-refused", self.run_py(USE).stdout)
        self.patch(ranges=[{"introduced": "0", "last_affected": "1.2.2"}])
        self.assertIn("parse-not-refused", self.run_py(USE).stdout)

    def test_no_ranges_is_every_version(self):
        self.patch(ranges=[])
        self.assertIn("parse-refused", self.run_py(USE).stdout)

    def test_any_entry_holds(self):
        self.patch(binds=binds_line(
            ("pkg:npm/fakelib", []),
            ("pkg:pypi/nolib", []),
            ("pkg:pypi/fakelib", below("1.0")),
            ("pkg:pypi/fakelib?extra=x", below("1.3", "1.2"))))
        self.assertIn("parse-refused", self.run_py(USE).stdout)

    def app_file(self):
        """The site's fakelib/mod.py as an application file: its path in
        a purl as the agent's inventory names it, and its SHA-256."""
        import hashlib
        from urllib.parse import quote
        path = os.path.realpath(os.path.join(self.site, "fakelib", "mod.py"))
        with open(path, "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
        return "pkg:generic/mod.py?path=" + quote(path, safe=""), digest

    def file_binds(self, purl, *hashes):
        doc = {"schema": "shirudo-binds-to/1", "package": "app-file-test",
               "binds_to": [{"purl": purl, "properties": {"file_sha256": list(hashes)}}]}
        return "# shirudo-binds-to: " + json.dumps(doc, separators=(",", ":")) + "\n"

    def test_application_file_by_content(self):
        # A patch of application code binds to the file it patches: applied to
        # that file at the hash it lists, and to nothing else.
        purl, digest = self.app_file()
        self.patch(binds=self.file_binds(purl, digest))
        r = self.run_py(USE)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("parse-refused", r.stdout)
        # The code changed: another hash, not applied.
        self.patch(binds=self.file_binds(purl, "0" * 64))
        r = self.run_py(USE)
        self.assertIn("parse-not-refused", r.stdout)
        self.assertEqual(r.stderr, "")
        r = self.run_py("import fakelib.mod", env={"SHIRUDO_RUNTIME_DEBUG": "1"})
        self.assertIn("has another hash", r.stderr)
        # Another file of the same module name: not applied.
        other = "pkg:generic/mod.py?path=%2Fsrv%2Fapp%2Ffakelib%2Fmod.py"
        self.patch(binds=self.file_binds(other, digest))
        self.assertIn("parse-not-refused", self.run_py(USE).stdout)
        # An entry without a hash is a bad document: not applied, said.
        bad = self.file_binds(purl, digest).replace('"properties":{"file_sha256":["%s"]}' % digest, '"properties":{}')
        self.patch(binds=bad)
        r = self.run_py(USE)
        self.assertIn("parse-not-refused", r.stdout)
        self.assertIn("bad binds_to document", r.stderr)

    def test_other_ecosystem_does_not_bind(self):
        self.patch(purl="pkg:npm/fakelib", ranges=[])
        r = self.run_py(USE, env={"SHIRUDO_RUNTIME_DEBUG": "1"})
        self.assertIn("parse-not-refused", r.stdout)
        self.assertIn("test.py: binds to no distribution, patch not applied",
                      r.stderr)

    def test_without_binds_to_not_applied(self):
        self.patch(binds="")
        r = self.run_py(USE)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("parse-not-refused", r.stdout)
        self.assertEqual(r.stderr.strip(), "shirudo: patch test not applied:"
                         " no binds_to document")

    def test_binds_to_must_be_the_last_line(self):
        self.patch(text=binds_line(("pkg:pypi/fakelib", [])) + PATCH,
                   binds="")
        self.assertIn("parse-not-refused", self.run_py(USE).stdout)

    def test_distribution_name_normalized(self):
        self.patch(purl="pkg:pypi/Fake_Lib")
        self.set_version("1.2.3", "fake-lib")
        r = self.run_py(USE)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("parse-refused", r.stdout)

    def test_egg_info_version(self):
        self.patch(ranges=below("1.2.4", "1.2.3"))
        for n in os.listdir(self.site):
            if n.endswith(".dist-info"):
                shutil.rmtree(os.path.join(self.site, n))
        self.write(os.path.join(self.site, "fakelib-1.2.3-py3.egg-info"),
                   "Metadata-Version: 1.1\nName: fakelib\nVersion: 1.2.3\n")
        r = self.run_py(USE)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("parse-refused", r.stdout)

    def test_not_installed_not_applied(self):
        self.patch(purl="pkg:pypi/nolib")
        r = self.run_py(USE)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("parse-not-refused", r.stdout)

    def test_already_imported_patched_at_once(self):
        self.patch()
        code = ("import fakelib.mod, runpy, sys\n"
                "runpy.run_path(%r)\n" % os.path.join(self.rt, "sitecustomize.py")
                + USE)
        r = self.run_py(code, env={"PYTHONPATH": self.site})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("parse-refused", r.stdout)
        self.assertIn("gen-refused", r.stdout)

    def test_reload_is_not_patched_again(self):
        # wrapt's post-import hooks fire once per module: a reload brings
        # the module back unpatched (README, Not covered), and nothing fails.
        self.patch()
        r = self.run_py("import importlib\nfrom fakelib import mod\n"
                        "importlib.reload(mod)\n"
                        "try:\n    mod.parse('bad'); print('no')\n"
                        "except mod.Error:\n    print('yes')\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.split(), ["no"])

    def test_wrapped_once(self):
        # Already imported when the loader starts, then imported again:
        # one wrapper.
        self.patch()
        code = ("import fakelib.mod, runpy, sys\n"
                "runpy.run_path(%r)\n" % os.path.join(self.rt, "sitecustomize.py")
                + "import fakelib.mod as m\n"
                "print(m.parse.__wrapped__.__name__,"
                " hasattr(m.parse.__wrapped__, '__wrapped__'))\n")
        r = self.run_py(code, env={"PYTHONPATH": self.site})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.split(), ["parse", "False"])

    def test_broken_patches_do_not_stop_the_program(self):
        h = "# shirudo-modules: fakelib.mod\n"
        self.patch("a-syntax.py", h + "def (:\n")
        self.patch("b-raises.py", h + "raise RuntimeError('boom')\n")
        self.patch("c-nodecl.py", h + "X = 1\n")
        self.patch("d-badrange.py", ranges=below("~~1"))
        self.patch("e-missing-target.py",
                   PATCH.replace('"target": "parse"', '"target": "nothere"'))
        self.patch("f-badjson.py", binds="# shirudo-binds-to: {\n")
        self.patch("g-schema.py", binds=binds_line(
            ("pkg:pypi/fakelib", [])).replace("binds-to/1", "binds-to/9"))
        r = self.run_py(USE)
        self.assertEqual(r.returncode, 0, r.stderr)
        # The good patches of e- still apply.
        self.assertIn("get-refused", r.stdout)
        lines = [l for l in r.stderr.splitlines() if l]
        for l in lines:
            self.assertTrue(l.startswith("shirudo: "), l)
        text = r.stderr
        for name in ("a-syntax", "b-raises", "c-nodecl"):
            self.assertIn("patch %s not applied: " % name, text)
        for name in ("d-badrange", "f-badjson", "g-schema"):
            self.assertIn("patch %s not applied: bad binds_to document: "
                          % name, text)
        self.assertIn("not applied to fakelib.mod.nothere", text)

    def test_one_bad_declaration_leaves_the_file_out(self):
        self.patch(text=PATCH.replace(
            "PATCHES = [\n", "PATCHES = [\n{'module': 'fakelib.mod'},\n", 1))
        r = self.run_py(USE)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("parse-not-refused", r.stdout)
        self.assertIn("patch test not applied: ValueError: missing 'target'",
                      r.stderr)

    def test_patch_file_that_imports_its_target(self):
        # The file's own import of fakelib.mod comes back into the hook
        # while the runtime part reads the files; the module is patched
        # once they are read.
        self.patch(text=PATCH.replace(
            "# shirudo-modules: fakelib.mod\n",
            "# shirudo-modules: fakelib.mod\nimport fakelib.mod\n", 1))
        r = self.run_py(USE)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("parse-refused", r.stdout, r.stderr)

    def test_other_thread_waits_for_the_patches(self):
        # A patch file that takes its time, and a thread that asks the
        # hook for another target meanwhile: it must not be told that
        # the module has no patch.
        self.write(os.path.join(self.site, "fakelib", "late.py"),
                   "def parse(text):\n    return text\n")
        self.patch(text=PATCH.replace(
            "# shirudo-modules: fakelib.mod\n",
            "# shirudo-modules: fakelib.mod\nimport time\ntime.sleep(1)\n",
            1))
        self.patch("z-late.py", "# shirudo-modules: fakelib.late\n"
                   "PATCH = {'id': 'TEST-2', 'module': 'fakelib.late',\n"
                   "         'target': 'parse', 'wrap': lambda o, t: o(t)}\n")
        r = self.run_py(
            "import sys, threading, time\n"
            "import fakelib\n"
            "def first():\n    import fakelib.mod\n"
            "hook = [f for f in sys.meta_path\n"
            "        if type(f).__name__ == '_ShirudoHook'][0]\n"
            "t = threading.Thread(target=first)\nt.start()\n"
            "time.sleep(0.3)\n"
            "spec = hook.find_spec('fakelib.late', fakelib.__path__)\n"
            "t.join()\n"
            "print(type(spec.loader).__name__ if spec else None)\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "_ImportHookChainedLoader",
                         r.stderr)

    def test_runtime_part_loaded_only_on_target_import(self):
        self.patch()
        r = self.run_py("import sys, json\n"
                        "a = any("
                        "type(f).__name__ == '_ShirudoHook' and f._rt"
                        " for f in sys.meta_path)\n"
                        "import fakelib\n"
                        "b = any(type(f).__name__ == '_ShirudoHook' and"
                        " f._rt for f in sys.meta_path)\n"
                        "import fakelib.mod\n"
                        "c = any(type(f).__name__ == '_ShirudoHook' and"
                        " f._rt for f in sys.meta_path)\n"
                        "print(bool(a), bool(b), bool(c),"
                        " '_shirudo_vendor.wrapt.importer' in sys.modules,"
                        " '_shirudo_vendor.packaging.version' in sys.modules)")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.split(),
                         ["False", "False", "True", "True", "True"])

    def test_vendored_libraries_stay_apart(self):
        # The program's own wrapt and packaging are the ones it imports;
        # the loader's wrapt runs without its C extension.
        self.patch()
        self.write(os.path.join(self.site, "wrapt", "__init__.py"),
                   "OWN = 'wrapt'\n")
        self.write(os.path.join(self.site, "packaging", "__init__.py"),
                   "OWN = 'packaging'\n")
        r = self.run_py(USE + "import sys, wrapt, packaging\n"
                        "print(wrapt.OWN, packaging.OWN)\n"
                        "w = sys.modules['_shirudo_vendor.wrapt.__wrapt__']\n"
                        "print(w._using_c_extension,"
                        " sys.modules['_shirudo_vendor.packaging'].__version__)\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        out = r.stdout.splitlines()
        self.assertIn("parse-refused", out[0])
        self.assertEqual(out[1:], ["wrapt packaging", "False 26.3"])

    def test_property_target_refused(self):
        self.write(os.path.join(self.site, "fakelib", "prop.py"),
                   "class C:\n    @property\n    def p(self):\n"
                   "        return 1\n")
        self.patch(text="# shirudo-modules: fakelib.prop\n"
                   "PATCH = {'id': 'TEST-3', 'module': 'fakelib.prop',\n"
                   "         'target': 'C.p', 'wrap': lambda w, i, a, k: 2}\n")
        r = self.run_py("from fakelib import prop\nprint(prop.C().p)")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "1")
        self.assertIn("TEST-3: not applied to fakelib.prop.C.p: TypeError:"
                      " C.p is a property; patch its fget", r.stderr)

    def test_patch_without_modules_line_runs_at_startup(self):
        self.patch(text=PATCH.replace("# shirudo-modules: fakelib.mod\n", ""))
        r = self.run_py(USE)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("parse-refused", r.stdout)

    def test_unloaded_patch_files_are_ignored(self):
        self.patch("gone.py", "# unloaded by shirudo\n")
        self.patch("empty.py", "")
        r = self.run_py("import sys\nfrom fakelib import mod\n"
                        "print(any(type(f).__name__ == '_ShirudoHook'"
                        " for f in sys.meta_path))")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "False")
        self.assertEqual(r.stderr, "")

    def test_no_patches_no_hook(self):
        r = self.run_py("import sys\n"
                        "print(any(type(f).__name__ == '_ShirudoHook'"
                        " for f in sys.meta_path))")
        self.assertEqual(r.stdout.strip(), "False")
        self.assertEqual(r.stderr, "")

    def test_chains_to_shadowed_sitecustomize(self):
        self.patch()
        other = os.path.join(self.tmp, "other")
        self.write(os.path.join(other, "sitecustomize.py"),
                   "import os\nos.environ['CHAINED'] = "
                   "str(int(os.environ.get('CHAINED', '0')) + 1)\n"
                   "from fakelib import mod\n")
        r = self.run_py("import os, sys\nprint(os.environ.get('CHAINED'))\n"
                        "print(sys.modules['sitecustomize'].__file__)\n"
                        "from fakelib import mod\n"
                        "print(mod.parse._self_wrapper.__shirudo_patch__)",
                        extra_path=[other])
        self.assertEqual(r.returncode, 0, r.stderr)
        out = r.stdout.split()
        self.assertEqual(out[0], "1")
        self.assertEqual(os.path.dirname(out[1]), self.rt)
        # The shadowed sitecustomize imported fakelib after the hook.
        self.assertEqual(out[2], "TEST-1")

    def test_shadowed_sitecustomize_error_reported_as_before(self):
        other = os.path.join(self.tmp, "other")
        self.write(os.path.join(other, "sitecustomize.py"),
                   "raise RuntimeError('theirs')\n")
        r = self.run_py("print('ran')", extra_path=[other])
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stdout.strip(), "ran")
        self.assertIn("Error in sitecustomize", r.stderr)
        self.assertIn("theirs", r.stderr)

    def test_loader_wrapper_is_transparent(self):
        self.patch(text=PATCH.replace('"module": "fakelib.mod"',
                                      '"module": "fakelib"')
                   .replace("shirudo-modules: fakelib.mod",
                            "shirudo-modules: fakelib fakelib.mod")
                   .replace('"target": "parse"', '"target": "VERSION.upper"'))
        r = self.run_py(textwrap.dedent('''\
            import importlib.resources, inspect, pkgutil, fakelib
            try:
                print(importlib.resources.files("fakelib")
                      .joinpath("data.txt").read_text().strip())
            except AttributeError:  # 3.8 API on 3.9
                print(importlib.resources.read_text("fakelib", "data.txt").strip())
            print(inspect.getsource(fakelib).strip())
            print(pkgutil.get_data("fakelib", "data.txt").decode().strip())
            print(fakelib.__spec__.origin.endswith("__init__.py"))
            '''))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.split("\n")[:4],
                         ["resource", "VERSION = 'x'", "resource", "True"])

    def test_isolated_mode_ignores_loader(self):
        self.patch()
        r = self.run_py("import sys; print('sitecustomize' in sys.modules and "
                        "sys.modules['sitecustomize'].__file__)", args=["-I"])
        self.assertNotIn(self.rt, r.stdout)

    def runtime_part(self):
        # The runtime part of the built loader, with its vendored
        # libraries imported (into this process, as the loader does).
        import ast
        with open(BUILT) as f:
            tree = ast.parse(f.read())
        found = {}
        for node in tree.body:
            if isinstance(node, ast.Assign) and \
                    isinstance(node.targets[0], ast.Name) and \
                    node.targets[0].id in ("_RUNTIME", "_VENDORED"):
                found[node.targets[0].id] = ast.literal_eval(node.value)
        ns = {}
        exec(compile(found["_RUNTIME"], BUILT, "exec"), ns)
        ns["use_vendored"](found["_VENDORED"], BUILT)
        return ns

    def test_version_ranges(self):
        r = self.runtime_part()["_in_ranges"]
        cases = [
            ("2.13.0", below("2.14.0"), True),
            ("2.14.0", below("2.14.0"), False),
            ("2.14", below("2.14.0"), False),
            ("2.4.0", below("2.14.0", "2.4.0"), True),
            ("2.3.9", below("2.14.0", "2.4.0"), False),
            ("1.9.0rc1", below("1.9.0"), True),
            ("1.9.0.post1", below("1.9.0"), False),
            ("1.9.0.dev3", below("1.9.0"), True),
            ("2.7.0+deb12u1", below("2.8.0"), True),
            ("1!0.1", below("3"), False),
            ("0.dev1", below("1"), True),
            ("1.26.20", below("2.8.0", "1.10.3"), True),
            ("1.10.2", [{"introduced": "1.10.3"}], False),
            ("9", [{"introduced": "1.10.3"}], True),
            ("1.5", below("0"), False),
            ("1.5", below("1.0") + below("2.0", "1.5"), True),
            ("1.2", below("1.0") + below("2.0", "1.5"), False),
            ("1.4", [{"introduced": "0", "last_affected": "1.4"}], True),
            ("1.4.1", [{"introduced": "0", "last_affected": "1.4"}], False),
            ("1.4", [], True),
            ("1.0", below("1.0.post1"), True),
            ("1.0+local", below("1.0.post1", "1.0"), True),
            ("1.0rc1", [{"introduced": "1.0", "fixed": "2"}], False),
            ("2.0a0", [{"introduced": "0", "last_affected": "2.0.dev5"}], False),
            ("V1.0", below("1.1"), True),
        ]
        for v, ranges, want in cases:
            self.assertEqual(r(v, ranges), want, (v, ranges))
        with self.assertRaises(ValueError):  # InvalidVersion
            r("not-a-version", below("1"))

    def test_unparsable_installed_version_not_applied(self):
        self.patch()
        self.set_version("1.2.3-custom-build")
        r = self.run_py(USE)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("parse-not-refused", r.stdout)
        self.assertIn("TEST-1: not applied to fakelib.mod.parse:"
                      " InvalidVersion:", r.stderr)

    @unittest.skipIf(sys.version_info < (3, 11),
                     "tools/shieldlib.py needs tomllib")
    def test_shipped_patches_load(self):
        # Each python patch of the repository, with the document its
        # build carries, declares patches the loader takes; the libraries
        # are not installed, so it reports nothing and applies nothing.
        shields = os.path.join(REPO, "shields")
        found = 0
        for d in sorted(os.listdir(shields)):
            toml = os.path.join(shields, d, "shield.toml")
            if not os.path.isfile(toml):
                continue
            with open(toml) as f:
                if 'runtime = "python"' not in f.read():
                    continue
            pkg = os.path.join(shields, d)
            name = d.split("-", 3)
            name = ("cve-" + name[1] + "-" + name[2]).lower()
            with open(os.path.join(pkg, name + ".py")) as f:
                text = f.read()
            self.patch(name + ".py", text,
                       binds="# shirudo-binds-to: " + binds_doc(pkg) + "\n")
            found += 1
        self.assertEqual(found, 1)
        r = self.run_py(
            "import sys\n"
            "h = [f for f in sys.meta_path"
            " if type(f).__name__ == '_ShirudoHook'][0]\n"
            "rt = h._runtime()\n"
            "print(sorted((m, p.target) for m, ps in rt._patches.items()"
            " for p in ps))\n", env={"SHIRUDO_RUNTIME_DEBUG": "1"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stderr, "")
        self.assertEqual(eval(r.stdout), [
            ("jwt.algorithms", "is_pem_format"),
        ])


class AuditTest(unittest.TestCase):
    """Audit builds: the hit is counted and reported, the call runs as
    without the patch. The runtime directory is laid out as on a host,
    <tmp>/run/shirudo-runtime/python, so that the counters are in
    <tmp>/run/shirudo-runtime-counters."""

    tearDown = LoaderTest.tearDown
    write = LoaderTest.write
    set_version = LoaderTest.set_version
    patch = LoaderTest.patch
    run_py = LoaderTest.run_py

    def setUp(self):
        LoaderTest.setUp(self)
        run = os.path.join(self.tmp, "run")
        rt = os.path.join(run, "shirudo-runtime", "python")
        shutil.move(self.rt, rt)
        self.rt = rt
        self.counters = os.path.join(run, "shirudo-runtime-counters")
        os.makedirs(self.counters)
        os.chmod(self.counters, 0o1733)

    def audit(self, text=None, mode="audit", **kw):
        self.patch(text=text, binds=binds_line(("pkg:pypi/fakelib", below("2.0")), mode=mode, **kw))

    def counted(self, kind):
        path = os.path.join(self.counters, "test.%d.%s" % (os.geteuid(), kind))
        return os.path.getsize(path) if os.path.exists(path) else None

    def test_audit_lets_the_call_run_and_counts(self):
        self.audit()
        r = self.run_py(USE)
        self.assertEqual(r.returncode, 0, r.stderr)
        # parse("bad") runs: its hit is reported by shirudo_refused(). The
        # other test wrappers raise without it: counted as hits as well.
        self.assertEqual(
            r.stdout.strip(),
            "OK|parse-not-refused|got k|get-not-refused|4|smeth-not-refused|"
            "Box/Box!|gen-refused|[0, 1, 2]|Return text upper-cased.")
        self.assertEqual(r.stderr.splitlines(), [
            "shirudo: TEST-1: audited: bad input",
            "shirudo: TEST-1: audited: KeyError raised by the patch",
            "shirudo: TEST-1: audited: ValueError raised by the patch",
        ])
        self.assertEqual(self.counted("audited"), 3)
        self.assertIsNone(self.counted("refused"))

    def test_audit_benign_not_counted(self):
        self.audit()
        r = self.run_py("from fakelib import mod\n"
                        "print(mod.parse('ok'), mod.Box().get('k'))\n")
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "OK got k\n", ""))
        # The counter exists from the patch's load on, at zero.
        self.assertEqual(self.counted("audited"), 0)

    def test_audit_counts_every_hit_reports_once(self):
        self.audit()
        r = self.run_py("from fakelib import mod\n"
                        "print([mod.parse('bad') for _ in range(5)])\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, "['BAD', 'BAD', 'BAD', 'BAD', 'BAD']\n")
        self.assertEqual(r.stderr, "shirudo: TEST-1: audited: bad input\n")
        self.assertEqual(self.counted("audited"), 5)

    def test_audit_keeps_the_return_value(self):
        # A wrapper that calls the original, then changes its answer on a
        # hit (as the PyJWT patch does): in audit the original's answer
        # stands, and the original ran once.
        self.audit(textwrap.dedent('''\
            # shirudo-modules: fakelib.mod
            CALLS = []
            def _parse(wrapped, instance, args, kwargs):
                v = wrapped(*args, **kwargs)
                CALLS.append(v)
                if v == "BAD":
                    shirudo_refused("TEST-2", "answer changed")
                    return "fixed " + str(len(CALLS))
                return v
            PATCH = {"id": "TEST-2", "module": "fakelib.mod", "target": "parse", "wrap": _parse}
            '''))
        r = self.run_py("from fakelib import mod\n"
                        "print(mod.parse('bad'), mod.parse('bad'), mod.parse('ok'))\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, "BAD BAD OK\n")
        self.assertEqual(r.stderr, "shirudo: TEST-2: audited: answer changed\n")
        self.assertEqual(self.counted("audited"), 2)

    def test_audit_keeps_the_original_exception(self):
        # The original raises on its own: that exception reaches the caller,
        # hit or not, and the original ran once.
        self.audit(textwrap.dedent('''\
            # shirudo-modules: fakelib.mod
            def _parse(wrapped, instance, args, kwargs):
                try:
                    return wrapped(*args, **kwargs)
                finally:
                    shirudo_refused("TEST-3", "hit")
                    raise RuntimeError("the patch's own")
            PATCH = {"id": "TEST-3", "module": "fakelib.mod", "target": "parse", "wrap": _parse}
            '''))
        r = self.run_py("from fakelib import mod\n"
                        "try:\n"
                        "    mod.parse(None)\n"
                        "except AttributeError as e:\n"
                        "    print('original', type(e).__name__)\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, "original AttributeError\n")
        self.assertEqual(self.counted("audited"), 1)

    def test_enforce_counts_refusals(self):
        self.audit(mode="enforce")
        r = self.run_py(USE)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("parse-refused|got k|get-refused", r.stdout)
        self.assertEqual(r.stderr.strip(), "shirudo: TEST-1: refused: bad input")
        self.assertEqual(self.counted("refused"), 1)
        self.assertIsNone(self.counted("audited"))
        # A /1 document (every enforce build) counts the same way.
        self.patch()
        r = self.run_py(USE)
        self.assertEqual(r.stderr.strip(), "shirudo: TEST-1: refused: bad input")
        self.assertEqual(self.counted("refused"), 2)

    def test_mode_only_from_a_valid_document(self):
        for kw in ({"mode": "bogus"},                                # no such mode
                   {"mode": "audit", "schema": "shirudo-binds-to/1"},  # /1 has none
                   {"mode": None, "schema": "shirudo-binds-to/2"}):    # /2 needs one
            mode = kw.pop("mode")
            if mode is None:
                self.patch(binds=binds_line(("pkg:pypi/fakelib", below("2.0")), **kw))
            else:
                self.audit(mode=mode, **kw)
            r = self.run_py("from fakelib import mod\nprint(mod.parse('bad'))\n")
            self.assertEqual(r.stdout, "BAD\n")
            self.assertRegex(r.stderr, r"^shirudo: patch test not applied: bad binds_to document")
        self.assertIsNone(self.counted("audited"))

    def test_mode_is_not_an_environment_switch(self):
        self.audit(mode="enforce")
        r = self.run_py("from fakelib import mod\nmod.parse('bad')\n",
                        env={"SHIRUDO_RUNTIME_MODE": "audit", "SHIRUDO_MODE": "audit"})
        self.assertIn("fakelib.mod.Error: refused", r.stderr)

    def test_request_id_from_asgi_scope_and_wsgi_environ(self):
        self.audit()
        r = self.run_py(textwrap.dedent('''\
            from fakelib import mod
            def asgi(scope):
                return mod.parse("bad")
            def wsgi(environ, start_response):
                return view()
            def view():
                return mod.parse("bad")
            print(asgi({"type": "http", "headers": [(b"x-request-id", b"req-1")]}))
            print(asgi({"type": "http", "headers": [(b"traceparent",
                  b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")]}))
            print(wsgi({"wsgi.version": (1, 0), "HTTP_X_CORRELATION_ID": "corr-2"}, None))
            print(asgi({"type": "http", "headers": [(b"x-request-id", b"bad id\\nshirudo: forged")]}))
            print(mod.parse("bad"))
            '''))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, "BAD\n" * 5)
        self.assertEqual(r.stderr.splitlines(), [
            "shirudo: TEST-1: audited: bad input (request req-1)",
            "shirudo: TEST-1: audited: bad input (request 4bf92f3577b34da6a3ce929d0e0e4736)",
            "shirudo: TEST-1: audited: bad input (request corr-2)",
            "shirudo: TEST-1: audited: bad input",   # no usable id: once
        ])
        self.assertEqual(self.counted("audited"), 5)

    def test_request_lines_are_limited(self):
        self.audit()
        r = self.run_py("from fakelib import mod\n"
                        "def app(scope): return mod.parse('bad')\n"
                        "for i in range(150):\n"
                        "    app({'type': 'http', 'headers': [(b'x-request-id', b'r%d' % i)]})\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(r.stderr.splitlines()), 100)
        self.assertEqual(self.counted("audited"), 150)

    def test_lines_never_on_stdout(self):
        for mode in ("audit", "enforce"):
            self.audit(mode=mode)
            r = self.run_py("from fakelib import mod\n"
                            "try: mod.parse('bad')\n"
                            "except mod.Error: pass\n")
            self.assertEqual(r.stdout, "")
            self.assertIn("shirudo: TEST-1: ", r.stderr)

    def test_counter_owned_by_another_user_not_written(self):
        self.audit()
        path = os.path.join(self.counters, "test.%d.audited" % os.geteuid())
        os.symlink(os.path.join(self.tmp, "elsewhere"), path)
        r = self.run_py("from fakelib import mod\nprint(mod.parse('bad'))\n")
        self.assertEqual(r.stdout, "BAD\n")
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "elsewhere")))

    def test_no_counter_directory_still_runs(self):
        self.audit()
        shutil.rmtree(self.counters)
        r = self.run_py("from fakelib import mod\nprint(mod.parse('bad'))\n")
        self.assertEqual((r.returncode, r.stdout), (0, "BAD\n"))
        self.assertEqual(r.stderr, "shirudo: TEST-1: audited: bad input\n")

    @unittest.skipIf(sys.version_info < (3, 11),
                     "tools/shieldlib.py needs tomllib")
    def test_shipped_patches_have_audit_builds(self):
        # The audit build of each python patch: its document, from
        # tools/shieldlib.py, puts the loader in audit for it.
        shields = os.path.join(REPO, "shields")
        found = 0
        for d in sorted(os.listdir(shields)):
            toml = os.path.join(shields, d, "shield.toml")
            if not os.path.isfile(toml):
                continue
            with open(toml) as f:
                text = f.read()
            if 'runtime = "python"' not in text:
                continue
            variant = text.split('variant = "', 1)[1].split('"', 1)[0]
            doc = subprocess.run([sys.executable, os.path.join(REPO, "tools", "shieldlib.py"),
                                  "binds-doc", os.path.join(shields, d), variant + "-audit"],
                                 check=True, capture_output=True, text=True).stdout.strip()
            self.assertEqual(json.loads(doc)["mode"], "audit")
            name = json.loads(doc)["package"]
            with open(os.path.join(shields, d, name + ".py")) as f:
                self.patch(name + ".py", f.read(), binds="# shirudo-binds-to: " + doc + "\n")
            found += 1
        self.assertEqual(found, 1)
        r = self.run_py(
            "import sys\n"
            "h = [f for f in sys.meta_path if type(f).__name__ == '_ShirudoHook'][0]\n"
            "rt = h._runtime()\n"
            "print(sorted({p.binding.mode for ps in rt._patches.values() for p in ps}))\n")
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        self.assertEqual(r.stdout, "['audit']\n")
        self.assertEqual(sorted(n.split(".")[0] for n in os.listdir(self.counters)),
                         ["cve-2026-102268"])


if __name__ == "__main__":
    if len(sys.argv) > 1 and os.path.isdir(sys.argv[1]):
        PACKAGE_DIR = os.path.abspath(sys.argv.pop(1))
    unittest.main(verbosity=2)
