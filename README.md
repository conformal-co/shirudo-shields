# shirudo-shields

Signed mitigation packages for `shirudo`, published by shirudo.today, an
independent fork of [Shirudo](https://github.com/shirudo-dev/shirudo) that
is not run by the Shirudo maintainers:

- **CVE shields** (`shields/<CVE>-<slug>/`): a small BPF program (an LSM,
  cgroup or uprobe hook) or a runtime patch (Python, Node.js, PHP, a Java
  agent) that refuses the one condition a bug's exploit needs, on hosts
  that do not run the fixed code yet.
- **Runtime loaders** (`runtimes/<lang>-runtime/`): what applies the
  runtime patches inside Python and Node.js processes. Each runtime
  patch also has an audit build, which counts what it would refuse and
  lets the call run (`CONTRIBUTING.md`).
- **Support** (`support/`): packages other packages and shirudo-agent rely on.

A package that breaks legitimate use does not ship. `main` is published
to registry.conformal.co as standard OCI artifacts (below); the packages
are signed with the certificate in [`keys/conformal.der`](keys/conformal.der).

<!-- shields:table:begin -->
| Package | Kind | Bug | Builds | Version | Status |
|---|---|---|---|---|---|
| [`cve-2026-102268`](shields/CVE-2026-102268-pyjwt-pem-hmac-confusion/) | cve (python) | pyjwt-pem-hmac-confusion (CVE-2026-102268) | `pyjwt`, `pyjwt-audit` | 1.0.0 | published |
| [`cve-2026-109618`](shields/CVE-2026-109618-php2shell/) | cve | php2shell (CVE-2026-109618, CVE-2026-109619, CVE-2026-129182) | `d12-8.2.18-1_deb12u1`, `d12-8.2.18-1_deb12u1-audit`, `d12-8.2.20-1_deb12u1`, `d12-8.2.20-1_deb12u1-audit`, `d12-8.2.24-1_deb12u1`, `d12-8.2.24-1_deb12u1-audit`, `d12-8.2.26-1_deb12u1`, `d12-8.2.26-1_deb12u1-audit`, `d12-8.2.28-1_deb12u1`, `d12-8.2.28-1_deb12u1-audit`, `d12-8.2.29-1_deb12u1`, `d12-8.2.29-1_deb12u1-audit`, `d12-8.2.30-1_deb12u1`, `d12-8.2.30-1_deb12u1-audit`, `d12-8.2.31-1_deb12u1`, `d12-8.2.31-1_deb12u1-audit`, `d12-8.2.32-1_deb12u1`, `d12-8.2.32-1_deb12u1-audit`, `d12-8.2.33-1_deb12u1`, `d12-8.2.33-1_deb12u1-audit`, `d12-8.2.34-1_deb12u1`, `d12-8.2.34-1_deb12u1-audit`, `d12-8.2.7-1_deb12u1`, `d12-8.2.7-1_deb12u1-audit`, `d13-8.4.11-1`, `d13-8.4.11-1-audit`, `d13-8.4.16-1_deb13u1`, `d13-8.4.16-1_deb13u1-audit`, `d13-8.4.21-1_deb13u1`, `d13-8.4.21-1_deb13u1-audit`, `d13-8.4.23-1_deb13u1`, `d13-8.4.23-1_deb13u1-audit`, `d13-8.4.24-1_deb13u1`, `d13-8.4.24-1_deb13u1-audit`, `d13-8.4.26-1_deb13u1`, `d13-8.4.26-1_deb13u1-audit`, `dk-8.1.34-apache-8277f906`, `dk-8.1.34-apache-8277f906-audit`, `dk-8.1.34-cli-12154452`, `dk-8.1.34-cli-12154452-audit`, `dk-8.1.34-cli-alpine-5a3201a6`, `dk-8.1.34-cli-alpine-5a3201a6-audit`, `dk-8.1.34-fpm-99290dd9`, `dk-8.1.34-fpm-99290dd9-audit`, `dk-8.1.34-fpm-alpine-e1c21e70`, `dk-8.1.34-fpm-alpine-e1c21e70-audit`, `dk-8.1.34-zts-83a188bd`, `dk-8.1.34-zts-83a188bd-audit`, `dk-8.1.34-zts-alpine-48a73717`, `dk-8.1.34-zts-alpine-48a73717-audit`, `dk-8.2.34-apache-40cb2b25`, `dk-8.2.34-apache-40cb2b25-audit`, `dk-8.2.34-cli-4a3c1621`, `dk-8.2.34-cli-4a3c1621-audit`, `dk-8.2.34-cli-alpine-4203d470`, `dk-8.2.34-cli-alpine-4203d470-audit`, `dk-8.2.34-fpm-alpine-bfc19025`, `dk-8.2.34-fpm-alpine-bfc19025-audit`, `dk-8.2.34-fpm-d4c1d482`, `dk-8.2.34-fpm-d4c1d482-audit`, `dk-8.2.34-zts-alpine-44c52da9`, `dk-8.2.34-zts-alpine-44c52da9-audit`, `dk-8.2.34-zts-f55aee64`, `dk-8.2.34-zts-f55aee64-audit`, `dk-8.3.35-apache-5f984e59`, `dk-8.3.35-apache-5f984e59-audit`, `dk-8.3.35-cli-1acba599`, `dk-8.3.35-cli-1acba599-audit`, `dk-8.3.35-cli-alpine-683cad5c`, `dk-8.3.35-cli-alpine-683cad5c-audit`, `dk-8.3.35-fpm-76ff8673`, `dk-8.3.35-fpm-76ff8673-audit`, `dk-8.3.35-fpm-alpine-c2ae36d3`, `dk-8.3.35-fpm-alpine-c2ae36d3-audit`, `dk-8.3.35-zts-alpine-0c92b0a9`, `dk-8.3.35-zts-alpine-0c92b0a9-audit`, `dk-8.3.35-zts-bca2eff7`, `dk-8.3.35-zts-bca2eff7-audit`, `dk-8.4.26-apache-b0ae0e0d`, `dk-8.4.26-apache-b0ae0e0d-audit`, `dk-8.4.26-cli-alpine-7cbe0a19`, `dk-8.4.26-cli-alpine-7cbe0a19-audit`, `dk-8.4.26-cli-d492e4a6`, `dk-8.4.26-cli-d492e4a6-audit`, `dk-8.4.26-fpm-23e12872`, `dk-8.4.26-fpm-23e12872-audit`, `dk-8.4.26-fpm-alpine-a8091f6d`, `dk-8.4.26-fpm-alpine-a8091f6d-audit`, `dk-8.4.26-zts-alpine-8272f479`, `dk-8.4.26-zts-alpine-8272f479-audit`, `dk-8.4.26-zts-c62a8045`, `dk-8.4.26-zts-c62a8045-audit`, `dk-8.5.11-apache-a6f4edc6`, `dk-8.5.11-apache-a6f4edc6-audit`, `dk-8.5.11-cli-05b28b67`, `dk-8.5.11-cli-05b28b67-audit`, `dk-8.5.11-cli-alpine-6527fa5a`, `dk-8.5.11-cli-alpine-6527fa5a-audit`, `dk-8.5.11-fpm-alpine-aba71689`, `dk-8.5.11-fpm-alpine-aba71689-audit`, `dk-8.5.11-fpm-f9e64cbe`, `dk-8.5.11-fpm-f9e64cbe-audit`, `dk-8.5.11-zts-alpine-699735a4`, `dk-8.5.11-zts-alpine-699735a4-audit`, `dk-8.5.11-zts-c8f38cc5`, `dk-8.5.11-zts-c8f38cc5-audit`, `dk-8.5.12-apache-e52b6f94`, `dk-8.5.12-apache-e52b6f94-audit`, `dk-8.5.12-fpm-128f02f6`, `dk-8.5.12-fpm-128f02f6-audit`, `dk-8.5.12-fpm-alpine-1eb4b0a9`, `dk-8.5.12-fpm-alpine-1eb4b0a9-audit`, `el10-8.3.19-1.el10_0`, `el10-8.3.19-1.el10_0-audit`, `el10-8.3.26-1.el10_1`, `el10-8.3.26-1.el10_1-audit`, `el10-8.3.29-1.el10_1`, `el10-8.3.29-1.el10_1-audit`, `el10-8.3.31-1.el10_2`, `el10-8.3.31-1.el10_2-audit`, `el10-8.3.32-1.el10_2`, `el10-8.3.32-1.el10_2-audit`, `el10-8.3.33-1.el10_2`, `el10-8.3.33-1.el10_2-audit`, `el9-8.0.30-1.el9_2`, `el9-8.0.30-1.el9_2-audit`, `el9-8.0.30-3.el9_6`, `el9-8.0.30-3.el9_6-audit`, `el9-8.0.30-4.el9_7`, `el9-8.0.30-4.el9_7-audit`, `el9-8.0.30-5.el9_7`, `el9-8.0.30-5.el9_7-audit`, `el9-8.0.30-6.el9_8`, `el9-8.0.30-6.el9_8-audit`, `el9-8.0.30-8.el9_8`, `el9-8.0.30-8.el9_8-audit`, `el9-8.1.14-1.el9.2.0`, `el9-8.1.14-1.el9.2.0-audit`, `el9-8.1.27-1.el9.3.0.z`, `el9-8.1.27-1.el9.3.0.z-audit`, `el9-8.1.30-1.el9.5.0`, `el9-8.1.30-1.el9.5.0-audit`, `el9-8.1.32-1.el9.5.0`, `el9-8.1.32-1.el9.5.0-audit`, `el9-8.2.13-1.el9.4.0`, `el9-8.2.13-1.el9.4.0-audit`, `el9-8.2.25-1.el9.5.0`, `el9-8.2.25-1.el9.5.0-audit`, `el9-8.2.28-1.el9.6.0`, `el9-8.2.28-1.el9.6.0-audit`, `el9-8.2.30-1.el9.7.0`, `el9-8.2.30-1.el9.7.0-audit`, `el9-8.2.31-1.el9.8.0`, `el9-8.2.31-1.el9.8.0-audit`, `el9-8.2.32-1.el9.8.0`, `el9-8.2.32-1.el9.8.0-audit`, `el9-8.2.33-1.el9.8.0`, `el9-8.2.33-1.el9.8.0-audit`, `el9-8.3.19-1.el9.6.0`, `el9-8.3.19-1.el9.6.0-audit`, `el9-8.3.26-1.el9.7.0`, `el9-8.3.26-1.el9.7.0-audit`, `el9-8.3.29-1.el9.7.0`, `el9-8.3.29-1.el9.7.0-audit`, `el9-8.3.31-2.el9.8.0`, `el9-8.3.31-2.el9.8.0-audit`, `el9-8.3.32-1.el9.8.0`, `el9-8.3.32-1.el9.8.0-audit`, `el9-8.3.33-1.el9.8.0`, `el9-8.3.33-1.el9.8.0-audit`, `u2404-8.3.6-0maysync1`, `u2404-8.3.6-0maysync1-audit`, `u2404-8.3.6-0ubuntu0.24.04.1`, `u2404-8.3.6-0ubuntu0.24.04.1-audit`, `u2404-8.3.6-0ubuntu0.24.04.10`, `u2404-8.3.6-0ubuntu0.24.04.10-audit`, `u2404-8.3.6-0ubuntu0.24.04.11`, `u2404-8.3.6-0ubuntu0.24.04.11-audit`, `u2404-8.3.6-0ubuntu0.24.04.12`, `u2404-8.3.6-0ubuntu0.24.04.12-audit`, `u2404-8.3.6-0ubuntu0.24.04.2`, `u2404-8.3.6-0ubuntu0.24.04.2-audit`, `u2404-8.3.6-0ubuntu0.24.04.3`, `u2404-8.3.6-0ubuntu0.24.04.3-audit`, `u2404-8.3.6-0ubuntu0.24.04.4`, `u2404-8.3.6-0ubuntu0.24.04.4-audit`, `u2404-8.3.6-0ubuntu0.24.04.5`, `u2404-8.3.6-0ubuntu0.24.04.5-audit`, `u2404-8.3.6-0ubuntu0.24.04.6`, `u2404-8.3.6-0ubuntu0.24.04.6-audit`, `u2404-8.3.6-0ubuntu0.24.04.7`, `u2404-8.3.6-0ubuntu0.24.04.7-audit`, `u2404-8.3.6-0ubuntu0.24.04.8`, `u2404-8.3.6-0ubuntu0.24.04.8-audit`, `u2404-8.3.6-0ubuntu0.24.04.9`, `u2404-8.3.6-0ubuntu0.24.04.9-audit`, `u2604-8.5.4-0ubuntu1`, `u2604-8.5.4-0ubuntu1-audit`, `u2604-8.5.4-0ubuntu1.1`, `u2604-8.5.4-0ubuntu1.1-audit`, `u2604-8.5.4-0ubuntu1.2`, `u2604-8.5.4-0ubuntu1.2-audit`, `u2604-8.5.4-0ubuntu1.3`, `u2604-8.5.4-0ubuntu1.3-audit`, `u2604-8.5.4-0ubuntu1.4`, `u2604-8.5.4-0ubuntu1.4-audit`, `u2604-8.5.4-0ubuntu1.5`, `u2604-8.5.4-0ubuntu1.5-audit` | 1.0.1 | published |
| [`cve-2026-123158`](shields/CVE-2026-123158-sshole/) | cve | sshole (CVE-2026-123158) | `alpine3.20-9.7_p1-r3`, `alpine3.20-9.7_p1-r3-audit`, `alpine3.20-9.7_p1-r4`, `alpine3.20-9.7_p1-r4-audit`, `alpine3.21-9.9_p1-r2`, `alpine3.21-9.9_p1-r2-audit`, `alpine3.23-10.2_p1-r0`, `alpine3.23-10.2_p1-r0-audit`, `alpine3.24-10.3_p1-r1`, `alpine3.24-10.3_p1-r1-audit` | 1.0.1 | published |
| [`cve-2026-126210`](shields/CVE-2026-126210-hono-node-server-backslash/) | cve (node) | hono-node-server-backslash (CVE-2026-126210) | `hono-node-server`, `hono-node-server-audit` | 1.1.0 | published |
| [`cve-2026-143945`](shields/CVE-2026-143945-node-json-parse/) | cve (node) | node-json-parse (CVE-2026-143945) | `node-26`, `node-26-audit` | 1.0.0 | published |
| [`cve-2026-31431`](shields/CVE-2026-31431-copy-fail-af-alg/) | cve | Copy Fail (CVE-2026-31431) | `ubuntu-24.04`, `ubuntu-24.04-audit`, `debian-12`, `debian-12-audit`, `debian-13`, `debian-13-audit`, `rhel-9`, `rhel-9-audit`, `rhel-10`, `rhel-10-audit` | 1.0.0 | published |
| [`cve-2026-90436`](shields/CVE-2026-90436-java-axis-fault/) | cve (java) | java-axis-fault (CVE-2026-90436) | `axis`, `axis-audit`, `org-apache-axis`, `org-apache-axis-audit` | 1.1.0 | published |
| [`cve-2026-98432`](shields/CVE-2026-98432-tcp-ip-options/) | cve | IPv4 TCP IP options (CVE-2026-98432) | `ubuntu-24.04`, `ubuntu-24.04-audit`, `ubuntu-26.04`, `ubuntu-26.04-audit`, `debian-12`, `debian-12-audit`, `debian-13`, `debian-13-audit`, `rhel-9`, `rhel-9-audit`, `rhel-10`, `rhel-10-audit` | 1.0.0 | published |
| [`cve-2026-99567`](shields/CVE-2026-99567-assoc-array/) | cve | assoc_array keyring (CVE-2026-99567) | `ubuntu-24.04`, `ubuntu-24.04-audit`, `ubuntu-26.04`, `ubuntu-26.04-audit`, `debian-12`, `debian-12-audit`, `debian-13`, `debian-13-audit`, `rhel-9`, `rhel-9-audit`, `rhel-10`, `rhel-10-audit` | 1.0.2 | published |
| [`node-runtime`](runtimes/node-runtime/) | runtime-loader (node) | Node.js runtime-patch loader: applies the node patches to the npm package versions they bind to | `any` | 1.3.0 | published |
| [`python-runtime`](runtimes/python-runtime/) | runtime-loader (python) | Python runtime-patch loader: a sitecustomize that wraps the functions the python patches name, in the distribution versions they bind to | `any` | 1.2.1 | published |
| [`inventory-live`](support/inventory-live/) | support | Records each file executed or mapped for execution, per cgroup, for shirudo inventory | `ubuntu-24.04`, `ubuntu-26.04`, `debian-12`, `debian-13`, `rhel-9`, `rhel-10` | 1.0.0 | published |
<!-- shields:table:end -->

shirudo-agent picks the build that fits each host and installs it. By hand:

```
sudo shirudo bpm install oci://<registry>/<namespace>/<package>:<version>-<variant>
```

Each package's README says what it refuses, what breaks, what it does not
cover and which builds it has.

## Registry layout

Everything is OCI 1.1, so mirrors (`oras copy`, `skopeo copy --all`,
Harbor, Artifactory, air-gapped registries) carry it unchanged; a
registry needs the referrers API.

| Repository | Tag | Content |
|---|---|---|
| `<ns>/<package>` | `<version>` | OCI image index: package annotations (`dev.shirudo.package.name` and `.version`, which must equal the repository's package name and the tag, `.kind`, `.mitigates`, `.aliases`, `org.opencontainers.image.*`, `dev.shirudo.expires`), one manifest per build with `platform` and `dev.shirudo.build.variant`, `.mode`, `.binds-to`, `.runtime`, `.requires` |
| `<ns>/<package>` | `<version>-<variant>` | one build: the upstream bpm package artifact as `bpm push` makes it, with its certificate referrer |
| `<ns>/records` | `<cve id>` | the CVE's OSV record (`artifactType: application/vnd.osv+json`) from [`records/`](records/) |
| `<ns>/shield-catalog` | `stable` | the entry point: `generation`, `expires`, the packages and their aliases |

Indexes, records and the entry point carry a detached CMS signature
(ML-DSA-87) of the registry's data key, a separate key from the one that
signs the packages, as an OCI 1.1 referrer
(`artifactType: application/vnd.shirudo.signature.v1+cms`). shirudo-agent
verifies them; a withdrawn build leaves its version's index, a withdrawn
version keeps an index without builds. `tools/publish` writes all of it
with the pinned `oras` (see [CONTRIBUTING.md](CONTRIBUTING.md)).

The registry must offer TLS 1.3 with the hybrid key exchange
`X25519MLKEM768`: shirudo's bpm fetches each build itself and takes a
registry over https only with `X25519MLKEM768` or `SecP256r1MLKEM768`
(shirudo's `Documentation/security/cryptography.rst`, TLS). A registry
whose own TLS listener does not offer it needs a TLS front that does: a
reverse proxy on Go 1.24 or later's crypto/tls, Caddy, or nginx with
OpenSSL 3.5 or later. shirudo-agent's `docs/registry.md` has the
settings and a check with `openssl s_client`.

Contributions are welcome: open a pull request with a new package or a fix;
maintainers review and test it. See [CONTRIBUTING.md](CONTRIBUTING.md), and
[SECURITY.md](SECURITY.md) for embargoed bugs and bypasses.

License: `GPL-2.0 OR BSD-2-Clause` ([LICENSE](LICENSE)); the packages that
came from Shirudo's tree are `BSD-2-Clause`, and vendored code keeps its
own license (the `VENDOR.md` files).
