# Vulnerability records

One OSV record per CVE a package mitigates (`<CVE>.json`), published as
`<namespace>/records:<cve>` and signed by the data key (tools/publish).
shirudo-agent decides from a record whether a host needs the package: a
CVE without a record leaves the need unknown.

The records are built from the public feeds by shirudo-agent's own
builder, from the list in `cves.json`:

- OSV.dev: the CVE's own record, Ubuntu's, Debian's and the language
  advisories they name, the records a CVE's `osv` list names (Alpine's
  `ALPINE-<CVE>`, Drupal's `DRUPAL-CORE-2026-017`), and the AlmaLinux
  and Rocky Linux advisories of the packages its `advisories` list names;
- Red Hat's CSAF VEX for the source packages its `redhat` list names
  (RHEL 9 and 10, per minor release and per release);
- Ubuntu's OpenVEX and Debian's security tracker for what is not
  affected.

```
records/derive.py
shirudo-agent records build --spec records/cves.json -o records
```

Use an agent builder with kernel release line support (`internal/records/kernel.go`).
The older agent pinned for validation can read the generated ranges and
check the release cases. Its builder would merge several AlmaLinux and
Rocky Linux kernel lines starting at zero. The public validator refuses
those conflicting bounds. See the agent's `docs/records.md` for the
release line rules.

A package no feed the builder reads describes gets its `affected`
entries in `cves.json` from `records/derive.py`, which converts them from
the source named in its `SOURCES` table and records that source's URL in
each entry (`database_specific.urls`):

- PHP (`pkg:generic/php`, CVE-2026-109618, CVE-2026-109619 and
  CVE-2026-129182) uses the PHP Group's CVE release lines. Distribution
  packages use vendor data. For the first two IDs the retired PHP 8.1
  stream is an explicit project mapping. The PHP advisories
  [GHSA-w8hw-w9fx-j79w](https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w)
  and [GHSA-6wmf-4rv5-p3rp](https://github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp)
  give a broader range than the CVE branch lists. We include exactly
  8.1.34 and the four UBI 9 package versions in the shield's
  `sources.json`. Each interval ends at that same version with
  `last_affected`. Build IDs still restrict which binaries can be
  selected. This mapping makes no claim about other 8.1 builds.
- Django REST framework on Ubuntu 24.04 and 26.04 uses Canonical's
  `UBUNTU-CVE-2026-114136` ranges for the installed source package.
  Canonical lists the fixed builds under Ubuntu Pro in
  [USN-9421-1](https://ubuntu.com/security/notices/USN-9421-1).
  The inventory identifies the release and package version independently
  of the archive used to install the package.
- WordPress core (`pkg:generic/wordpress`, CVE-2026-119977): Bitnami's
  OSV record, whose `wordpress` is upstream WordPress under upstream's
  versions; the builder does not read the Bitnami ecosystem.
- Apache Axis 1.x (`pkg:maven/axis/axis`, `pkg:maven/org.apache.axis/axis`,
  CVE-2026-90436): the CNA's CVE record, which names the Maven packages;
  no advisory database has them.

`records/derive.py --check` compares `cves.json` with its sources.
Review both diffs together. The full `tools/validate` run checks each
public shield ID against the spec and its generated record. It also
checks that the derived entries are present in the file to be signed.
`tools/publish` reads the required records before publishing any build,
including additional IDs on a shared shield.

`hand-cases.json` holds each derived entry to releases of each branch:
the first release and the last unpatched one, which the entry must call
affected, and the first patched one, which it must not, with releases
before the first branch and after the newest fix. Each is a published
release (WordPress's from api.wordpress.org/core/stable-check/1.0/), on
the side the entry's source puts it: Bitnami's fixed versions for
WordPress. Apache Axis 1.x has no release its CVE record calls
unaffected, 1.4 being the last: its cases list every release on Maven
Central as affected and name that release list in
`every_release_affected`. tools/validate runs
`shirudo-agent records check --spec records/cves.json --cases
records/hand-cases.json`; change the cases with the entries.
