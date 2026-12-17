# Vendored code

Code that packages carry because the hosts they run on may lack it. Each
directory is the upstream release as it is, with its license; nothing in it
is edited. A package lists what it takes in shield.toml `vendor = [...]`,
and the build copies `vendor/<name>/` into its sources.

| Directory | Upstream | Version | From (sha256) | License |
|---|---|---|---|---|
| `tomli/` | [tomli](https://github.com/hukkin/tomli) `src/tomli/*.py` | 2.5.0 | `tomli-2.5.0.tar.gz` from PyPI (`264507556cd8b8c8e7c6ee037cdf443a463f03f4c958e57195e3d369711b8ff6`) | MIT |

`tomli` is the code of Python's `tomllib` (3.11+). Generators that run on
Python 3.9 (RHEL 9) read TOML with
`try: import tomllib` / `except ModuleNotFoundError: import tomli as tomllib`.

Libraries a single package carries are listed in that package's
VENDOR.md: wrapt and packaging (runtimes/python-runtime), the npm
packages bundled into runtimes/node-runtime, ASM
(shields/CVE-2026-90436-java-axis-fault, fetched by its build.sh).
