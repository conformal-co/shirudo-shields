# SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
# Copyright (c) 2026 Conformal Shield Registry contributors
"""Build each build of the packages with Shirudo's `bpm build`, one signed .bee per build.

Per build (tools/shieldlib.py builds()): the staged sources
(shieldlib.stage()), then `shirudo-build bpm build --version <version>`
in the pinned build image, --network none, one container at a time
(tools/dlock; with SHIELD_DOCKER_PER_WORKER=1, on a machine of its own,
one per worker thread). The code key signs: in a release through --signer, a
SHIRUDO_SIGNER command run on this host that the container reaches
through a Unix socket relay (the container sees neither the command
nor its credentials); in tests with a throwaway key made in a
tmpfs that is removed afterwards.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import shieldlib as sl  # noqa: E402

RESERVED = {"build-environment.json", "cert.der"}


def log(msg: str) -> None:
    # One write per line: builds and the signer relay log side by side.
    sys.stderr.write(f"bpm-build: {msg}\n")
    sys.stderr.flush()


class BuildError(RuntimeError):
    pass


@dataclass
class Built:
    directory: Path
    shield: dict[str, Any]
    version: str
    build: sl.Build
    bee: Path

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.shield["package"], self.version, self.build.variant)


# ------------------------------------------------------------ package content


def bee_members(data: bytes) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        for member in tar.getmembers():
            if not member.isfile():
                continue
            name = member.name.split("/", 1)[1] if "/" in member.name else member.name
            out[name] = tar.extractfile(member).read()
    return out


def bee_content(data: bytes) -> dict[str, Any]:
    """What a package carries apart from its signatures and build time."""
    members = bee_members(data)
    env = json.loads(members.get("build-environment.json", b"{}"))
    files = {n: hashlib.sha256(b).hexdigest() for n, b in members.items()
             if n not in RESERVED and not n.startswith("upatches/")}
    return {
        "name": (env.get("package") or {}).get("name"),
        "version": (env.get("package") or {}).get("version"),
        "files": files,
        "payloads": sorted((u.get("upatch_name"), u.get("payload_sha256")) for u in env.get("upatches") or []),
        "signer": (env.get("shirudo") or {}).get("spki_sha256_fingerprint"),
    }


# ------------------------------------------------------------ signer relay

SIGNER_CLIENT = """import socket, sys
s = socket.socket(socket.AF_UNIX)
s.connect("/signer/sign.sock")
s.sendall(sys.stdin.buffer.read())
s.shutdown(socket.SHUT_WR)
sig = b"".join(iter(lambda: s.recv(65536), b""))
sys.stdout.buffer.write(sig)
sys.exit(0 if sig else 1)
"""
SIGNER_MAX_MESSAGE = 64 * 1024


class SignerRelay:
    """A Unix socket the containers' SHIRUDO_SIGNER talks to; runs the signer command on the host.

    One connection per signature: the message, then the signature back, or
    nothing when the command fails."""

    def __init__(self, command: str) -> None:
        self.command = command
        self.dir = Path(tempfile.mkdtemp(prefix="shirudo-signer."))
        self.count = 0
        self.lock = threading.Lock()
        self.sock = socket.socket(socket.AF_UNIX)

    def __enter__(self) -> "SignerRelay":
        (self.dir / "client.py").write_text(SIGNER_CLIENT, encoding="utf-8")
        self.sock.bind(str(self.dir / "sign.sock"))
        self.sock.listen(64)
        threading.Thread(target=self._serve, daemon=True).start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.sock.close()
        shutil.rmtree(self.dir, ignore_errors=True)
        log(f"code signer: {self.count} signatures")

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve_one, args=(conn,), daemon=True).start()

    def _serve_one(self, conn: socket.socket) -> None:
        with conn:
            self._sign(conn)

    def _sign(self, conn: socket.socket) -> None:
        message = b""
        while len(message) <= SIGNER_MAX_MESSAGE:
            chunk = conn.recv(65536)
            if not chunk:
                break
            message += chunk
        if not message or len(message) > SIGNER_MAX_MESSAGE:
            log("code signer: refused a request of the wrong size")
            return
        run = subprocess.run(["/bin/sh", "-c", self.command], input=message, stdout=subprocess.PIPE)
        if run.returncode or not run.stdout:
            log(f"code signer: the command failed (exit status {run.returncode})")
            return
        with self.lock:
            self.count += 1
        conn.sendall(run.stdout)


# ------------------------------------------------------------ the builder


class Builder:
    """Runs `bpm build` for staged builds. Use as a context manager: the keys live while it is open."""

    def __init__(self, shirudo_src: Path, image: str, vmlinux: Path | None = None,
                 signer: str | None = None, cert: Path | None = None, test_key: bool = False) -> None:
        self.src = shirudo_src.resolve()
        self.tool = self.src / "tools" / "shirudo-build" / "shirudo-build"
        self.vmlinux = (vmlinux or self.src / "vendor" / "linux" / "vmlinux.h").resolve()
        self.libbpf = self.src / "vendor" / "libbpf"
        for path in (self.tool, self.vmlinux, self.libbpf / "bpf" / "bpf_helpers.h"):
            if not path.exists():
                raise BuildError(f"{path} missing (the Shirudo checkout needs a built tools/shirudo-build/"
                                 "shirudo-build and vendor/libbpf; vmlinux.h from --vmlinux or vendor/linux)")
        if bool(signer) == test_key:
            raise BuildError("sign with exactly one of --signer (with --cert) and --test-key")
        if signer and not cert:
            raise BuildError("--signer needs --cert, the certificate of its key")
        self.image, self.signer, self.cert, self.test_key = image, signer, cert, test_key
        self.relay: SignerRelay | None = None
        self.keys: Path | None = None

    def __enter__(self) -> "Builder":
        if self.test_key:
            # A tmpfs, so the throwaway private key never reaches a disk.
            self.keys = Path(tempfile.mkdtemp(prefix="shields-code-key.", dir="/dev/shm"))
            self._docker(["-v", f"{self.keys}:/keys", self.image, "sh", "-ec",
                          "openssl genpkey -algorithm ML-DSA-87 -out /keys/signing_key.pem && "
                          "openssl req -new -x509 -key /keys/signing_key.pem -subj /CN=shields-test-key -days 2 "
                          "-addext basicConstraints=critical,CA:FALSE -addext keyUsage=digitalSignature "
                          "-outform DER -out /keys/cert.der"], network="none")
        else:
            self.keys = Path(tempfile.mkdtemp(prefix="shields-code-cert."))
            shutil.copy(self.cert, self.keys / "cert.der")
            self.relay = SignerRelay(self.signer).__enter__()
        return self

    def __exit__(self, *exc: object) -> None:
        if self.relay:
            self.relay.__exit__(*exc)
        if self.keys:
            shutil.rmtree(self.keys, ignore_errors=True)

    def _docker(self, args: list[str], network: str = "none", capture: bool = False) -> str:
        cmd = [str(sl.DLOCK), "docker", "run", "--rm", "--cpus=2", "--network", network,
               "--ulimit", "memlock=-1:-1", "--read-only", "--tmpfs", "/tmp",
               "-u", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp", "-e", "TMPDIR=/tmp", *args]
        env = None
        if os.environ.get("SHIELD_DOCKER_PER_WORKER") == "1":
            # A machine of its own (a release runner): one container per worker
            # thread at a time instead of one for the whole machine.
            base = os.environ.get("SHIELD_DOCKER_LOCK", "/tmp/shirudo-shields.docker.lock")
            env = {**os.environ, "SHIELD_DOCKER_LOCK": f"{base}.{threading.get_ident()}"}
        run = subprocess.run(cmd, stdout=subprocess.PIPE if capture else None, text=True, env=env)
        if run.returncode:
            raise BuildError(f"container failed: {' '.join(args[-6:])}")
        return run.stdout or ""

    def run_tool(self, docker_args: list[str], tool_args: list[str], network: str = "none") -> str:
        """shirudo-build <tool_args> in the build image; its standard output."""
        return self._docker(["-v", f"{self.tool}:/opt/shirudo-build:ro", *docker_args, self.image,
                             "/opt/shirudo-build", *tool_args], network=network, capture=True)

    def cert_der(self) -> bytes:
        return (self.keys / "cert.der").read_bytes()

    def build(self, staged: Path, build: sl.Build, version: str, out: Path, replay: Path | None = None) -> Path:
        """bpm build of one staged build into out/; returns the .bee.

        With replay, a rodata/ directory of tools/stage-builds, the .rodata
        generators are not run: tools/rodata-replay, as the container's
        python3, writes what they wrote where no signer was."""
        out.mkdir(parents=True, exist_ok=True)
        # bpm build writes the package to the working directory, and
        # compiles in the context directory, where `shirudo build` looks
        # first for libbpf's headers (./vendor/libbpf) and Shirudo's BPF
        # headers (./bpf/lib): those of the checkout, whatever prefix its
        # shirudo-build was built for. Not in the Beefile, so not packaged.
        work = Path(tempfile.mkdtemp(prefix="shields-bpm-out."))
        for mountpoint in ("vendor/libbpf", "bpf/lib"):
            (staged / mountpoint).mkdir(parents=True, exist_ok=True)
        args = ["-v", f"{self.tool}:/opt/shirudo-build:ro",
                "-v", f"{self.vmlinux}:/opt/vmlinux.h:ro",
                "-v", f"{self.keys}:/keys:ro",
                "-v", f"{staged}:/src:ro", "-v", f"{work}:/out",
                "-v", f"{self.libbpf}:/src/vendor/libbpf:ro",
                "-v", f"{self.src / 'bpf' / 'lib'}:/src/bpf/lib:ro", "-w", "/out"]
        if self.relay:
            args += ["-v", f"{self.relay.dir}:/signer:ro", "-e", "SHIRUDO_SIGNER=python3 /signer/client.py"]
        if replay is not None:
            args += ["-v", f"{replay.resolve()}:/replay:ro",
                     "-v", f"{sl.ROOT / 'tools' / 'rodata-replay'}:/opt/replay/python3:ro",
                     "-e", "PATH=/opt/replay:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"]
        cmd = ["/opt/shirudo-build", "bpm", "build", "/src", "--version", version,
               "--keys-dir", "/keys", "--vmlinux", "/opt/vmlinux.h"]
        for name, path in sorted(build.rodata_inputs.items()):
            if not (staged / path).is_file():
                raise BuildError(f"{build.package} {build.variant}: rodata input {path} does not exist")
            # bpm build names an input by its file name up to the first dot.
            cmd += ["--rodata-input", f"{name.rsplit('/', 1)[-1].split('.', 1)[0]}=/src/{path}"]
        try:
            self._docker(args + [self.image] + cmd)
            made = work / f"{build.package}-{version}.bee"
            if not made.is_file():
                raise BuildError(f"bpm build wrote no {made.name}")
            bee = out / made.name
            shutil.move(made, bee)
        finally:
            shutil.rmtree(work, ignore_errors=True)
        content = bee_content(bee.read_bytes())
        if (content["name"], content["version"]) != (build.package, version):
            raise BuildError(f"{bee}: names {content['name']}@{content['version']}")
        return bee


def build_all(builder: Builder, packages: list[tuple[Path, dict[str, Any]]], out: Path,
              variants: set[str] | None = None) -> list[Built]:
    """Every build of each package's published version into out/<package>/<variant>/."""
    done = []
    with tempfile.TemporaryDirectory(prefix="shields-stage.") as tmp:
        for directory, shield in packages:
            version = sl.published_version(shield)
            if version is None:
                log(f"{shield['package']}: nothing published (withdrawn): skipped")
                continue
            for build in sl.builds(shield):
                if build.withdrawn or (variants and build.variant not in variants):
                    continue
                log(f"{shield['package']} {version['version']} {build.variant}: stage")
                staged = sl.stage(directory, shield, build, Path(tmp) / shield["package"])
                log(f"{shield['package']} {version['version']} {build.variant}: bpm build")
                bee = builder.build(staged, build, version["version"], out / shield["package"] / build.variant)
                done.append(Built(directory, shield, version["version"], build, bee))
    return done


def write_manifest(built: list[Built], out: Path) -> Path:
    rows = [{"package": b.shield["package"], "version": b.version, "variant": b.build.variant,
             "mode": b.build.mode, "bee": b.bee.relative_to(out).as_posix(), "sha256": sl.sha256_file(b.bee),
             "payloads": bee_content(b.bee.read_bytes())["payloads"]} for b in built]
    path = out / "builds.json"
    path.write_text(json.dumps(rows, indent=1) + "\n", encoding="utf-8")
    return path
