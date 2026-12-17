# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# shirudo runtime-patch loader (the python-runtime upatch) for CPython
# 3.9 to 3.13, installed as /run/shirudo-runtime/python/sitecustomize.py.
# site.py imports it at startup when PYTHONPATH names its directory.
#
# It uses two vendored libraries: wrapt (pure-Python mode) for the
# post-import hooks and the function wrappers, and packaging.version for
# every version comparison. build_loader.py, the package's prepare step,
# puts their source text in place of the _VENDORED line below; they are
# imported as _shirudo_vendor.<name> from that text, so they never meet
# the program's own wrapt or packaging.
#
# At startup the loader reads the "# shirudo-modules:" line of each
# patches/*.py, puts a finder at the front of sys.meta_path for those
# modules, and imports the sitecustomize it shadows. Only when one of
# those modules is imported (or already is) does it compile its runtime
# part (_RUNTIME below), which imports the vendored libraries, runs the
# patch files, checks each file's binds_to document against the
# installed distribution versions and registers a wrapt post-import hook
# per module, which wraps the targets with wrapt's FunctionWrapper once
# the module has executed, or at once when it already has. A program
# that imports no patched library pays for compiling this file, a
# directory listing and one small read per patch file.
#
# Nothing here may stop the host program: a failure is reported once on
# stderr with a "shirudo: " prefix and the program runs on. A patch file
# the loader cannot read in any part, its binds_to document included, is
# not applied at all, "shirudo: patch <name> not applied: <why>", and the
# files beside it are. SHIRUDO_RUNTIME_DEBUG=1 also reports each patch
# applied, and each left out for the version it finds.
#
# A patch file names the modules it patches on a line of its first 2 KiB
#     # shirudo-modules: jwt.algorithms
# and declares (PATCH may be a list, or PATCHES a list of them)
#     PATCH = {
#         "id": "CVE-2026-102268",        # name in messages
#         "module": "jwt.algorithms",     # module that holds the target
#         "target": "is_pem_format",      # attribute path in that module
#         "wrap": wrapper,                # wrapt: wrapper(wrapped,
#     }                                   #   instance, args, kwargs)
# The wrapper is a wrapt function wrapper: it gets the wrapped callable
# (bound, for a method), the instance it is bound to (None for a plain
# function), and the call's arguments; it returns what the call returns,
# and on the exploit condition calls shirudo_refused(id, detail), which
# the loader puts in the patch's globals, then raises the library's own
# exception (or returns what the fixed code returns). A file without the
# modules line is run at startup, unless it has no "PATCH" at all: an
# unloaded patch upatch leaves an empty file behind.
#
# The mode is the build's: an audit build's binds_to document (below)
# says "mode": "audit", signed with the file like the rest of it, and no
# variable or setting changes it. shirudo_refused() records the hit, the
# same in both modes but for the verb, and returns True in enforce and
# False in audit:
#   - a line on stderr, "shirudo: <id>: refused: <detail>" (enforce) or
#     "shirudo: <id>: audited: <detail>" (audit), with " (request <id>)"
#     when the call is made for a web request that carries an id
#     (X-Request-Id, X-Correlation-Id, a traceparent's trace id, or the
#     current OpenTelemetry span's), found in the WSGI environ or ASGI
#     scope of a caller's frame. A line without a request id is written
#     once per process, one with an id for each hit, at most 100 a
#     minute per patch file;
#   - one byte appended to <counters>/<package>.<euid>.refused or
#     .audited, the counter shirudo-agent reads to decide whether an
#     audit build may be enforced. <counters> is shirudo-runtime-counters
#     beside the runtime directory (/run/shirudo-runtime-counters for
#     /run/shirudo-runtime/python); the loader creates the file, empty,
#     when it reads the patch, and adds nothing to it past 1 MiB. Without
#     that directory, or where it cannot write, nothing is counted.
# In audit the loader then lets the call run as without the patch: a
# wrapper that reported a hit has its exception dropped and its return
# value replaced by the original call's outcome (the outcome of the
# wrapper's own call of the original, when it made it with the call's
# arguments, so the original runs once). An exception the wrapper raises
# itself without a hit is counted as a hit too. A hit must be reported
# while the wrapper runs: a wrapper that is a generator is not audited.
#
# Which distribution versions a patch file applies to is not written in
# it: the package build appends the package's binds_to document as the
# last line of the file,
#     # shirudo-binds-to: {"schema":"shirudo-binds-to/1","package":...,
#       "binds_to":[{"purl":"pkg:pypi/pyjwt","ranges":[{"introduced":
#       "2.4.0","fixed":"2.14.0"}]}]}
# (an enforce build), or "shirudo-binds-to/2" with "mode": "enforce" or
# "audit" (an audit build; a loader before audit mode refuses /2, so it
# leaves an audit build out rather than enforce it),
# and the patches of the file apply when one "pkg:pypi/<name>" entry
# names an installed distribution whose version is in one of the entry's
# ranges (introduced <= version, and version < fixed or version <=
# last_affected; "0" is the first version; no ranges is every version),
# compared by packaging.version.Version. A file without that line is not
# applied.
#
# A patch of an application's own code binds to the file it patches, by
# content:
#     {"purl":"pkg:generic/users.py?path=%2Fsrv%2Fapp%2Froutes%2Fusers.py",
#      "properties":{"file_sha256":["5f0e..."]}}
# Its patches apply to a module only when the module's __file__ is that
# path and the file's SHA-256 is one of the listed ones: a deploy of
# changed code is not patched with what was tested on the old.

import sys

_reported = set()


def _say(msg):
    if msg in _reported:
        return
    _reported.add(msg)
    try:
        sys.stderr.write("shirudo: " + msg + "\n")
        sys.stderr.flush()
    except BaseException:
        pass


class _ShirudoHook(object):
    """Meta path finder for the modules the patch files name: it starts
    the runtime part at the first of them and hands the import to wrapt's
    finder."""

    def __init__(self, here, paths, targets):
        self._here = here
        self._paths = paths
        self._targets = targets
        self._rt = None
        self._activating = False

    def _runtime(self, fullname=None):
        # The runtime part with its patches read, or None while this
        # thread is reading them: a patch file that imports the module it
        # patches gets it unpatched. The runtime is published only once
        # its hooks are registered, so that another thread, which waits
        # for the import lock here, never finds it without its patches
        # and imports a module past them.
        if self._rt is None:
            import _imp
            _imp.acquire_lock()
            try:
                if self._rt is None and not self._activating:
                    self._activating = True
                    rt = type(sys)("_shirudo_rt")
                    rt.__file__ = __file__
                    exec(compile(_RUNTIME, __file__ + " (runtime part)", "exec"),
                         rt.__dict__)
                    rt.activate(self._paths, _say, self._targets, _VENDORED,
                                __file__, fullname)
                    self._rt = rt
            finally:
                _imp.release_lock()
        return self._rt

    def find_spec(self, fullname, path=None, target=None):
        if fullname not in self._targets:
            return None
        try:
            rt = self._runtime(fullname)
            if rt is None:
                return None
            return rt.find_spec(fullname, path, target)
        except Exception as e:
            self._targets.clear()
            _say("loader failed, no patch applied: %s: %s"
                 % (type(e).__name__, e))
            return None

    def invalidate_caches(self):
        pass


def _modules_line(path):
    with open(path, "rb") as f:
        head = f.read(2048)
    for line in head.split(b"\n"):
        if line.startswith(b"# shirudo-modules:"):
            names = line[18:].decode("ascii").replace(",", " ").split()
            return names
    return None


def _boot():
    import os
    here = os.path.dirname(os.path.abspath(__file__))
    pdir = os.path.join(here, "patches")
    try:
        names = sorted(os.listdir(pdir))
    except OSError:
        return
    paths, targets, eager = [], set(), False
    for name in names:
        if not name.endswith(".py"):
            continue
        path = os.path.join(pdir, name)
        try:
            mods = _modules_line(path)
        except Exception as e:
            _say("patch %s not applied: %s: %s"
                 % (name[:-3], type(e).__name__, e))
            continue
        if mods is None:
            try:
                with open(path, "rb") as f:
                    if b"PATCH" not in f.read():
                        continue  # empty: the patch upatch was unloaded
            except OSError:
                continue
            eager = True
        else:
            targets.update(mods)
        paths.append(path)
    if not paths:
        return
    hook = _ShirudoHook(here, paths, targets)
    sys.meta_path.insert(0, hook)
    if eager or any(m in sys.modules for m in targets):
        hook._runtime()


def _find_chained():
    # Find the next sitecustomize on sys.path without importing importlib,
    # which costs more than the rest of the loader: a plain .py file in a
    # directory is run directly; anything else (a package, a .pyc only, an
    # extension, a zip entry) goes through importlib's PathFinder.
    import os
    here = os.path.realpath(os.path.dirname(os.path.abspath(__file__)))
    rest = []
    for p in sys.path:
        try:
            if os.path.realpath(p or os.getcwd()) == here:
                continue
        except Exception:
            pass
        rest.append(p)
    import _imp
    others = [""] + [".pyc"] + list(_imp.extension_suffixes())
    for p in rest:
        d = p or "."
        if os.path.isfile(os.path.join(d, "sitecustomize.py")):
            return os.path.join(d, "sitecustomize.py"), None
        if os.path.isdir(d):
            if not any(os.path.exists(os.path.join(d, "sitecustomize" + x))
                       for x in others):
                continue
        elif not os.path.exists(d):
            continue
        break  # zip, package, .pyc or extension: let importlib decide
    else:
        return None
    from importlib.machinery import PathFinder
    spec = PathFinder.find_spec("sitecustomize", rest)
    if spec is None or spec.loader is None:
        return None
    return None, spec


def _chain():
    """Import the sitecustomize that the PYTHONPATH entry shadows."""
    try:
        found = _find_chained()
        if found is None:
            return None
        path, spec = found
        if spec is None:
            with open(path, "rb") as f:
                code = compile(f.read(), path, "exec")
            mod = type(sys)("sitecustomize")
            mod.__file__ = path
            mod.__cached__ = None
        else:
            import importlib.util
            mod = importlib.util.module_from_spec(spec)
    except Exception as e:
        _say("chained sitecustomize not found: %s: %s" % (type(e).__name__, e))
        return None
    me = sys.modules.get("sitecustomize")
    sys.modules["sitecustomize"] = mod
    try:
        if spec is None:
            exec(code, mod.__dict__)
        else:
            spec.loader.exec_module(mod)
    finally:
        if me is not None:
            sys.modules["sitecustomize"] = me
    return mod


# The runtime part: compiled only when a module a patch names is imported
# (or already is), so a program that imports none of them does not pay
# for compiling it or the vendored libraries. It imports those, runs the
# patch files, checks versions and registers the post-import hooks.
_RUNTIME = r'''
import sys

_say = None  # sitecustomize._say, set by activate()
_VENDOR = "_shirudo_vendor"
Version = None  # packaging.version.Version, set by use_vendored()
_wpatches = None  # wrapt.patches
_wimporter = None  # wrapt.importer


def _debug_enabled():
    import os
    return os.environ.get("SHIRUDO_RUNTIME_DEBUG") == "1"


# --- the vendored libraries -------------------------------------------------

class _VendorFinder(object):
    """Imports the modules build_loader.py embedded ("wrapt/patches.py")
    as _shirudo_vendor.<dotted name> from their source text. A package
    whose __init__.py is not embedded is an empty one; no directory is
    searched for anything under _shirudo_vendor."""

    def __init__(self, sources, origin):
        self._sources = sources
        self._origin = origin

    def find_spec(self, fullname, path=None, target=None):
        if fullname != _VENDOR and not fullname.startswith(_VENDOR + "."):
            return None
        rel = fullname[len(_VENDOR) + 1:].replace(".", "/")
        if rel and rel + ".py" in self._sources:
            key, package = rel + ".py", False
        elif not rel or any(k.startswith(rel + "/") for k in self._sources):
            key, package = (rel + "/__init__.py") if rel else None, True
        else:
            return None
        from importlib.machinery import ModuleSpec
        spec = ModuleSpec(fullname, self, is_package=package)
        spec.loader_state = key
        return spec

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        key = module.__spec__.loader_state
        source = self._sources.get(key) if key else None
        if source is not None:
            code = compile(source, "%s (vendor/%s)" % (self._origin, key),
                           "exec")
            exec(code, module.__dict__)


def use_vendored(sources, origin):
    """Import wrapt and packaging.version from the embedded sources."""
    global Version, _wpatches, _wimporter
    if not sources:
        raise ImportError("built without its vendored libraries")
    if not any(isinstance(f, _VendorFinder) for f in sys.meta_path):
        sys.meta_path.insert(0, _VendorFinder(sources, origin))
    import importlib
    # wrapt's pure-Python wrappers: its C extension is not embedded, so
    # wrapt falls back to them as it does without one.
    _wimporter = importlib.import_module(_VENDOR + ".wrapt.importer")
    _wpatches = importlib.import_module(_VENDOR + ".wrapt.patches")
    Version = importlib.import_module(_VENDOR + ".packaging.version").Version


# --- the binds_to document the package build appends to a patch file -------

_BINDS_MARK = b"# shirudo-binds-to:"
_BINDS_SCHEMA = "shirudo-binds-to/1"      # mode enforce
_BINDS_SCHEMA_MODE = "shirudo-binds-to/2"  # with "mode"
_MODES = ("enforce", "audit")


def _pypi_name(purl):
    # The distribution a purl names, or None for another ecosystem.
    # Qualifiers and a subpath are not a loader's business.
    if not purl.startswith("pkg:"):
        raise ValueError("not a purl: %r" % purl)
    rest = purl[4:].split("#", 1)[0].split("?", 1)[0].strip("/")
    ptype, _, name = rest.partition("/")
    if not name:
        raise ValueError("purl without a name: %r" % purl)
    if ptype.lower() != "pypi":
        return None
    return name.split("@", 1)[0]


def _check_range(r):
    if not isinstance(r, dict) or not isinstance(r.get("introduced"), str):
        raise ValueError("range without 'introduced'")
    if "fixed" in r and "last_affected" in r:
        raise ValueError("range with both 'fixed' and 'last_affected'")
    for key in ("introduced", "fixed", "last_affected"):
        if key in r and r[key] != "0":
            Version(r[key])  # refuse a malformed bound now
    return r


def _file_entry(entry):
    # (path, hashes) of an application-file entry, or None for another.
    purl = entry["purl"]
    rest, _, query = purl[4:].split("#", 1)[0].partition("?")
    if not rest.lower().startswith("generic/"):
        return None
    hashes = (entry.get("properties") or {}).get("file_sha256")
    from urllib.parse import parse_qs
    path = parse_qs(query).get("path", [None])[0]
    if hashes is None and path is None:
        return None
    if not path or not path.startswith("/") or not isinstance(hashes, list) \
            or not hashes or not all(isinstance(h, str) for h in hashes):
        raise ValueError("an application file entry needs a path and "
                         "file_sha256: %r" % purl)
    return path, frozenset(h.lower() for h in hashes)


def _read_binds(source):
    """Return [(distribution, ranges)], [(path, hashes)], the mode and
    the package of the binds_to document that ends a patch file, or None
    when the file has none."""
    lines = source.rstrip().rsplit(b"\n", 1)
    last = lines[-1].strip()
    if not last.startswith(_BINDS_MARK):
        return None
    import json
    doc = json.loads(last[len(_BINDS_MARK):].decode("utf-8"))
    if not isinstance(doc, dict):
        raise ValueError("binds_to document is not an object")
    if doc.get("schema") == _BINDS_SCHEMA and "mode" not in doc:
        mode = "enforce"
    elif doc.get("schema") == _BINDS_SCHEMA_MODE and doc.get("mode") in _MODES:
        mode = doc["mode"]
    else:
        raise ValueError("binds_to document is not %s, or %s with a mode"
                         % (_BINDS_SCHEMA, _BINDS_SCHEMA_MODE))
    package = doc.get("package")
    binds, files = [], []
    for entry in doc["binds_to"]:
        f = _file_entry(entry)
        if f is not None:
            files.append(f)
            continue
        name = _pypi_name(entry["purl"])
        if name is not None:
            binds.append((name, [_check_range(r)
                                 for r in entry.get("ranges", ())]))
    return binds, files, mode, package


def _in_ranges(version, ranges):
    """OSV range semantics over PEP 440 versions."""
    if not ranges:
        return True
    v = Version(version)
    for r in ranges:
        if r["introduced"] != "0" and v < Version(r["introduced"]):
            continue
        if "fixed" in r:
            if v < Version(r["fixed"]):
                return True
        elif "last_affected" in r:
            if v <= Version(r["last_affected"]):
                return True
        else:
            return True
    return False


# --- installed distribution versions ----------------------------------------

def _norm(name):
    out = []
    for c in name.lower():
        out.append("_" if c in "-_." else c)
    return "_".join(p for p in "".join(out).split("_") if p)


_listings = {}  # sys.path directory -> {normalized name: metadata file}


def _scan(d):
    import os
    found = {}
    try:
        names = os.listdir(d)
    except OSError:
        names = ()
    for n in names:
        if n.endswith(".dist-info"):
            meta = "METADATA"
        elif n.endswith(".egg-info"):
            meta = "PKG-INFO"
        else:
            continue
        stem = n.rsplit(".", 1)[0]
        project = _norm(stem.split("-", 1)[0])
        path = os.path.join(d, n)
        if os.path.isdir(path):
            path = os.path.join(path, meta)
        found.setdefault(project, path)
    return found


def _dist_version(dist):
    # What importlib.metadata.version() answers, for the dist-info and
    # egg-info directories on sys.path: the first call of version()
    # imports and runs the email parser, about 20 ms; this reads the
    # Version: header of the first match and costs a listing per entry.
    want = _norm(dist)
    for d in sys.path:
        d = d or "."
        listing = _listings.get(d)
        if listing is None:
            listing = _listings[d] = _scan(d)
        path = listing.get(want)
        if path is None:
            continue
        try:
            with open(path, "rb") as f:
                for line in f:
                    if line.startswith(b"Version:"):
                        return line[8:].decode("utf-8", "replace").strip()
                    if not line.strip():
                        break
        except OSError:
            pass
    try:
        from importlib import metadata
        return metadata.version(dist)
    except Exception:
        return None


# --- hits: the line, the counter and the call in audit ---------------------

_counters = None    # the counter directory, set by activate()
_COUNTER_MAX = 1 << 20
_LINES = 100        # lines with a request id, per patch file and window
_WINDOW = 60.0      # seconds
_ID_HEADERS = ("x-request-id", "x-correlation-id")


def _counter(package, kind, hit):
    """Create <package>.<euid>.<kind> in the counter directory, and add
    one to it (one byte) for a hit. Fails silently: no directory, no
    count."""
    if _counters is None or package is None:
        return
    import os
    try:
        uid = os.geteuid()
        fd = os.open(os.path.join(_counters, "%s.%d.%s" % (package, uid, kind)),
                     os.O_WRONLY | os.O_APPEND | os.O_CREAT
                     | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_CLOEXEC", 0), 0o644)
    except Exception:
        return
    try:
        if hit:
            import stat
            st = os.fstat(fd)
            if stat.S_ISREG(st.st_mode) and st.st_uid == uid \
                    and st.st_size < _COUNTER_MAX:
                os.write(fd, b"\n")
    except Exception:
        pass
    finally:
        os.close(fd)


def _clean_id(value):
    if isinstance(value, bytes):
        value = value.decode("latin-1")
    if not isinstance(value, str):
        return None
    value = value.strip()
    if 0 < len(value) <= 64 and all(
            c.isascii() and (c.isalnum() or c in "._:+=/-") for c in value):
        return value
    return None


def _trace_id(traceparent):
    # W3C traceparent: version-traceid-parentid-flags
    if isinstance(traceparent, bytes):
        traceparent = traceparent.decode("latin-1")
    parts = str(traceparent).strip().split("-")
    if len(parts) >= 4 and len(parts[1]) == 32 and parts[1] != "0" * 32 \
            and all(c in "0123456789abcdef" for c in parts[1]):
        return parts[1]
    return None


def _from_headers(get):
    for name in _ID_HEADERS:
        rid = _clean_id(get(name))
        if rid:
            return rid
    tp = get("traceparent")
    return _trace_id(tp) if tp else None


def _from_scope(scope):
    # An ASGI scope: headers are (lower-case name, value) byte pairs.
    try:
        headers = {}
        for k, v in scope.get("headers") or ():
            headers.setdefault(bytes(k).lower().decode("latin-1"), v)
        return _from_headers(headers.get)
    except Exception:
        return None


def _from_environ(environ):
    return _from_headers(
        lambda n: environ.get("HTTP_" + n.upper().replace("-", "_")))


def _request_id():
    """The id of the web request the current call is made for, from a
    caller's WSGI environ or ASGI scope (or the request object of a
    framework that holds one), else from the current OpenTelemetry span;
    None when there is none. Run only on a hit."""
    try:
        f = sys._getframe(2)
    except Exception:
        f = None
    depth = 0
    while f is not None and depth < 64:
        try:
            for name, v in f.f_locals.items():
                if type(v) is not dict:
                    if name != "request":
                        continue
                    # Starlette's Request, Werkzeug's, Django's HttpRequest
                    v = getattr(v, "scope", None) or getattr(v, "environ", None) \
                        or getattr(v, "META", None)
                    if type(v) is not dict:
                        continue
                if v.get("type") in ("http", "websocket") \
                        and "headers" in v:
                    rid = _from_scope(v)
                elif "wsgi.version" in v:
                    rid = _from_environ(v)
                else:
                    continue
                if rid:
                    return rid
        except Exception:
            pass
        f = f.f_back
        depth += 1
    trace = sys.modules.get("opentelemetry.trace")
    if trace is not None:
        try:
            ctx = trace.get_current_span().get_span_context()
            if ctx.is_valid:
                return "%032x" % ctx.trace_id
        except Exception:
            pass
    return None


def _line(msg):
    try:
        sys.stderr.write("shirudo: " + msg + "\n")
        sys.stderr.flush()
    except BaseException:
        pass


_calls = None  # threading.local(): the audited calls running, innermost last


def _running():
    global _calls
    if _calls is None:
        import threading
        _calls = threading.local()
    stack = getattr(_calls, "stack", None)
    if stack is None:
        stack = _calls.stack = []
    return stack


class _Call(object):
    """One call of an audited patch: what the wrapper gets as the
    wrapped callable. It remembers the original's outcome when the
    wrapper calls it with the call's own arguments, and whether the
    wrapper reported a hit."""
    __slots__ = ("wrapped", "args", "kwargs", "binding", "hit", "done",
                 "value", "error")

    def __init__(self, wrapped, args, kwargs, binding):
        self.wrapped = wrapped
        self.args = args
        self.kwargs = kwargs
        self.binding = binding
        self.hit = self.done = False
        self.value = self.error = None

    def __call__(self, *args, **kwargs):
        if self.done or len(args) != len(self.args) \
                or any(a is not b for a, b in zip(args, self.args)) \
                or kwargs.keys() != self.kwargs.keys() \
                or any(kwargs[k] is not self.kwargs[k] for k in kwargs):
            return self.wrapped(*args, **kwargs)
        self.done = True
        try:
            self.value = self.wrapped(*args, **kwargs)
        except BaseException as e:
            self.error = e
            raise
        return self.value

    def __getattr__(self, name):
        return getattr(self.wrapped, name)


def _audited(wrap, binding, pid):
    """The wrapper an audit build applies in place of the patch's own:
    the patch's wrapper decides, the original call's outcome stands."""
    def audit(wrapped, instance, args, kwargs):
        call = _Call(wrapped, args, kwargs, binding)
        stack = _running()
        stack.append(call)
        try:
            try:
                result = wrap(call, instance, args, kwargs)
            except BaseException as e:
                if call.done and e is call.error:
                    raise  # the original's own exception
                if not call.hit:
                    binding.hit(pid, "%s raised by the patch"
                                % type(e).__name__, call)
            else:
                if not call.hit:
                    return result
        finally:
            stack.pop()
        if call.done:
            if call.error is not None:
                raise call.error
            return call.value
        return wrapped(*args, **kwargs)
    audit.__shirudo_patch__ = pid
    return audit


# --- patches ---------------------------------------------------------------

_hashes = {}  # path -> its SHA-256, read once


def _sha256(path):
    h = _hashes.get(path)
    if h is None:
        import hashlib
        d = hashlib.sha256()
        with open(path, "rb") as f:
            for block in iter(lambda: f.read(1 << 20), b""):
                d.update(block)
        h = _hashes[path] = d.hexdigest()
    return h


class _Binding(object):
    """The binds_to of one patch file, decided once for its patches, and
    the mode and package its hits are reported in."""
    __slots__ = ("source", "binds", "files", "decided", "applies", "modules",
                 "mode", "package", "window", "lines")

    def __init__(self, source, binds, files=(), mode="enforce", package=None):
        self.source = source
        self.binds = binds
        self.files = files
        self.decided = False
        self.applies = False
        self.modules = {}
        self.mode = mode
        # The counter's file name holds it: a name a package can have.
        ok = isinstance(package, str) and 0 < len(package) <= 128 \
            and package[0].isalnum() and package.isascii() \
            and all(c.isalnum() or c in "._+-" for c in package) \
            and package == package.lower()
        self.package = package if ok else None
        self.window = 0.0
        self.lines = 0

    @property
    def verb(self):
        return "audited" if self.mode == "audit" else "refused"

    def created(self):
        _counter(self.package, self.verb, False)

    def hit(self, pid, detail="", call=None):
        """shirudo_refused(): count and report a hit; True when the call
        is to be refused (enforce), False when it runs on (audit)."""
        audit = self.mode == "audit"
        try:
            _counter(self.package, self.verb, True)
            msg = "%s: %s%s" % (pid, self.verb, (": " + str(detail)) if detail else "")
            rid = _request_id()
            if rid is None:
                _say(msg)
            else:
                import time
                now = time.monotonic()
                if now - self.window >= _WINDOW:
                    self.window, self.lines = now, 0
                if self.lines < _LINES:
                    self.lines += 1
                    _line("%s (request %s)" % (msg, rid))
            if audit:
                if call is None:
                    for c in reversed(_running()):
                        if c.binding is self:
                            call = c
                            break
                if call is not None:
                    call.hit = True
        except Exception:
            pass
        return not audit

    def _file_holds(self, module):
        # The module is the file an entry names, at a hash it lists.
        import os
        name = getattr(module, "__name__", "?")
        if name in self.modules:
            return self.modules[name]
        holds, why = False, []
        try:
            where = os.path.realpath(module.__file__)
        except Exception:
            where = None
        for path, hashes in self.files:
            if where is None or where != os.path.realpath(path):
                why.append("%s is not %s" % (name, path))
                continue
            try:
                h = _sha256(path)
            except OSError as e:
                why.append("%s not read: %s" % (path, e))
                continue
            if h in hashes:
                holds = True
                break
            why.append("%s has another hash (%s)" % (path, h[:12]))
        if not holds and _debug_enabled():
            _say("%s: %s, patch not applied" % (self.source, "; ".join(why)))
        self.modules[name] = holds
        return holds

    def _decide(self):
        why = []
        for dist, ranges in self.binds:
            version = _dist_version(dist)
            if version is None:
                why.append("%s is not installed" % dist)
            elif _in_ranges(version, ranges):
                return True
            else:
                why.append("%s %s is outside the versions it binds to"
                           % (dist, version))
        if _debug_enabled():
            _say("%s: %s, patch not applied" % (
                self.source, "; ".join(why) or "binds to no distribution"))
        return False

    def holds(self, module=None):
        if self.files and module is not None and self._file_holds(module):
            return True
        if self.files and not self.binds:
            return False
        if not self.decided:
            self.decided = True
            self.applies = self._decide()
        return self.applies


class _Patch(object):
    __slots__ = ("pid", "module", "target", "wrap", "source", "binding",
                 "applied")

    def __init__(self, decl, source, binding):
        for key in ("module", "target", "wrap"):
            if key not in decl:
                raise ValueError("missing %r" % key)
        if not callable(decl["wrap"]):
            raise ValueError("'wrap' is not callable")
        self.pid = str(decl.get("id") or decl.get("cve") or source)
        self.module = str(decl["module"])
        self.target = str(decl["target"])
        self.wrap = decl["wrap"]
        self.source = source
        self.binding = binding
        try:
            self.wrap.__shirudo_patch__ = self.pid
        except Exception:
            pass
        # What the loader wraps the target with: the patch's wrapper, or
        # in audit the wrapper that lets the call run.
        self.applied = self.wrap if binding.mode != "audit" else \
            _audited(self.wrap, binding, self.pid)

    def matches(self, module=None):
        return self.binding.holds(module)


_patches = {}   # module name -> [_Patch]


def _load_patch_file(path):
    import os
    name = os.path.basename(path)
    try:
        with open(path, "rb") as f:
            source = f.read()
        try:
            read = _read_binds(source)
        except Exception as e:
            why = "bad binds_to document: %s: %s" % (type(e).__name__, e)
            read = None
        else:
            why = "no binds_to document"
        if read is None:
            _say("patch %s not applied: %s" % (name[:-3], why))
            return
        binds, files, mode, package = read
        binding = _Binding(name, binds, files, mode, package)
        ns = {"__name__": "_shirudo_patch_" + name[:-3].replace("-", "_")
              .replace(".", "_"), "__file__": path,
              "__builtins__": __builtins__, "shirudo_refused": binding.hit}
        exec(compile(source, path, "exec"), ns)
        decls = ns.get("PATCHES")
        if decls is None:
            decls = ns.get("PATCH")
        if decls is None:
            raise ValueError("declares no PATCH")
        if isinstance(decls, dict):
            decls = [decls]
        loaded = [_Patch(decl, name, binding) for decl in decls]
        for p in loaded:
            _patches.setdefault(p.module, []).append(p)
        binding.created()
    except Exception as e:
        _say("patch %s not applied: %s: %s"
             % (name[:-3], type(e).__name__, e))


def _apply_one(module, patch):
    _, _, original = _wpatches.resolve_path(module, patch.target)
    if isinstance(original, property):
        raise TypeError("%s is a property; patch its fget" % patch.target)
    if not callable(original) and \
            not isinstance(original, (staticmethod, classmethod)):
        raise TypeError("%s is not callable" % patch.target)
    wrap = patch.applied
    if _wpatches.is_wrapped_by(
            original,
            predicate=lambda w: getattr(w, "_self_wrapper", None) is wrap):
        return
    _wpatches.wrap_function_wrapper(module, patch.target, wrap)
    if _debug_enabled():
        _say("%s: applied to %s.%s%s" % (patch.pid, patch.module, patch.target,
                                          " (audit)" if patch.binding.mode == "audit" else ""))


def _apply_module(module):
    """The post-import hook of every patched module: wrapt calls it once
    the module has executed. It never raises, since wrapt would fail the
    import with it."""
    try:
        name = module.__name__
    except Exception:
        return
    for patch in _patches.get(name, ()):
        try:
            if patch.matches(module):
                _apply_one(module, patch)
        except Exception as e:
            _say("%s: not applied to %s.%s: %s: %s" % (
                patch.pid, patch.module, patch.target, type(e).__name__, e))


def find_spec(fullname, path=None, target=None):
    """The spec wrapt's import hook finder gives for a patched module,
    whose loader runs the post-import hooks after executing it; None when
    wrapt has no hook left for it."""
    if fullname not in _patches:
        return None
    for finder in sys.meta_path:
        if isinstance(finder, _wimporter.ImportHookFinder):
            try:
                return finder.find_spec(fullname, path, target)
            except Exception as e:
                _say("import hook failed for %s: %s: %s" % (
                    fullname, type(e).__name__, e))
                return None
    return None


def activate(paths, say, targets, sources, origin, importing=None):
    """Import the vendored libraries, load the patch files, add the
    modules they target to ``targets`` (the hook's set) and register a
    post-import hook for each: wrapt runs it at once for a module already
    imported."""
    global _say, _counters
    _say = say
    import os
    # shirudo-runtime-counters beside the runtime directory that holds
    # python/sitecustomize.py: /run/shirudo-runtime-counters.
    _counters = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(origin)))), "shirudo-runtime-counters")
    use_vendored(sources, origin)
    before = set(sys.modules)
    for path in paths:
        _load_patch_file(path)
    targets.update(_patches)
    if importing is not None and importing not in before:
        # A patch file imported the module whose import brought the
        # loader here: importlib runs that module again once the finders
        # return, so let it, through the hook, rather than patch a module
        # object it is about to replace.
        sys.modules.pop(importing, None)
    for name in sorted(_patches):
        _wimporter.register_post_import_hook(_apply_module, name)
'''

# build_loader.py replaces the next line with the vendored sources.
_VENDORED = {}

try:
    _boot()
except BaseException as _e:  # never stop the host program
    if isinstance(_e, KeyboardInterrupt):
        raise
    _say("loader failed, no patch applied: %s: %s" % (type(_e).__name__, _e))

# The shadowed sitecustomize runs as it would have without the loader;
# its own errors reach site.py, which reports them as it did before.
_shirudo_chained = _chain()
