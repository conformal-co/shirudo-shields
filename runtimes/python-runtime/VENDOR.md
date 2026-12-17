# Vendored libraries

Copied unchanged from the release sdists into `vendor/<name>/` with
their license files. `build_loader.py` embeds the modules in its `EMBED`
list into the upatch source; the other files of wrapt stay here so that
the directory is the upstream package as released (only the C extension
`_wrappers.c` is left out: the loader runs wrapt's pure-Python mode).

| Name | Version | Upstream | Release artifact (sha256) | Files | License |
|---|---|---|---|---|---|
| wrapt | 2.5.2 | https://github.com/GrahamDumpleton/wrapt | https://files.pythonhosted.org/packages/9c/b0/f752d19e1e83ab8bd64aeccfde32ff086aee3ef08520f7340b69a8d0a4d2/wrapt-2.5.2.tar.gz `551cb49e88b3722faad780303833bc4fa70685fb1773270fb98b40d39d9fddbf` | `src/wrapt/*.py`, `LICENSE` | BSD-2-Clause |
| packaging | 26.3 | https://github.com/pypa/packaging | https://files.pythonhosted.org/packages/7d/fa/3944b40b07da9ce895c0e6303a5ab7d53da063554f534556b134a54d6093/packaging-26.3.tar.gz `94edc256424af38762eb31306eed28beb9f0efc50a8837492c9d6fd6004aed79` | `src/packaging/__init__.py`, `src/packaging/version.py` (it imports nothing else of the package), `LICENSE`, `LICENSE.APACHE`, `LICENSE.BSD` | Apache-2.0 OR BSD-2-Clause |

Both are the last releases that support Python 3.9 (wrapt 2.6 and
packaging 26.4 need 3.10). To update: download the sdist, check its
sha256 against PyPI, replace the files, update this table, and run
`tests/test_loader.py` on python:3.9-slim and the newest Python.
