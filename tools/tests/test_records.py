# SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
# Copyright (c) 2026 Conformal Shield Registry contributors
"""Offline regression checks for public records and publishing preflight."""

from __future__ import annotations

import json
import runpy
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import shieldlib as sl  # noqa: E402

publish = runpy.run_path(str(TOOLS / "publish"))
validate = runpy.run_path(str(TOOLS / "validate"))
derive = runpy.run_path(str(TOOLS.parent / "records" / "derive.py"))
PRIMARY = "CVE-2026-119192"
SECONDARY = "CVE-2026-85393"


def record(cve: str) -> dict:
    return {"id": cve, "modified": "2026-12-10T00:00:00Z",
            "affected": [{"package": {"purl": "pkg:npm/node-forge"}}]}


class RecordCoverage(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.records = self.root / "records"
        self.records.mkdir()
        self.plan = publish["VersionPlan"](self.root, {"kind": "cve", "cve_ids": [PRIMARY, SECONDARY]},
                                           "1.0.0", None, True)
        self.first = self.records / f"{PRIMARY}.json"
        self.second = self.records / f"{SECONDARY}.json"
        self.first.write_text(json.dumps(record(PRIMARY)))
        self.second.write_text(json.dumps(record(SECONDARY)))

    def preflight(self):
        needed = publish["records_needed"]
        with patch.dict(needed.__globals__, RECORDS=self.records):
            return needed([self.plan, self.plan])

    def validate(self, *ids):
        (self.records / "cves.json").write_text(json.dumps({"cves": [{"id": cve} for cve in ids]}))
        report = validate["Report"]()
        with patch.object(sl, "ROOT", self.root), patch.dict("os.environ", SHIRUDO_AGENT=""), \
                patch("shutil.which", return_value=None):
            validate["check_records"](report, {PRIMARY, SECONDARY})
        return report

    def test_missing_secondary_refuses_publication(self):
        self.second.unlink()
        with self.assertRaisesRegex(publish["Refused"], SECONDARY):
            self.preflight()
        report = self.validate(PRIMARY)
        self.assertEqual(len(report.errors), 2)
        self.assertTrue(all(SECONDARY in error for error in report.errors))

    def test_generator_coverage_independent_of_file(self):
        self.assertEqual([], self.validate(PRIMARY, SECONDARY).errors)
        self.assertIn("missing generator input", self.validate(PRIMARY).errors[0])
        self.assertIn("unique", self.validate(PRIMARY, SECONDARY, PRIMARY).errors[0])

    def test_stale_derived_record_fails_validation(self):
        doc = record(PRIMARY)
        doc["affected"][0]["database_specific"] = {"source": "shirudo", "urls": ["https://example.org/"]}
        self.first.write_text(json.dumps(doc))
        self.assertIn("derived entries differ", self.validate(PRIMARY, SECONDARY).errors[0])

    def test_exact_bytes_preflighted_once(self):
        expected = {PRIMARY: self.first.read_bytes(), SECONDARY: self.second.read_bytes()}
        got = self.preflight()
        self.first.unlink()
        self.assertEqual(got, expected)

    def test_non_cve_package_does_not_require_a_record(self):
        self.plan.shield["kind"] = "support"
        self.second.unlink()
        self.assertEqual(self.preflight(), {PRIMARY: self.first.read_bytes()})

    def test_refuse_incomplete_public_record(self):
        bad = [[], {"id": PRIMARY}, {"modified": "yesterday"}, {"modified": "2026-12-10T00:00:00"},
               {"affected": []}, {"affected": [None]}, {"affected": [{"package": {"purl": "pkg:"}}]},
               {"affected": [{"package": {"purl": "pkg:npm/sample"}, "ranges": [{"events": [{}]}]}]}]
        for changes in bad:
            with self.subTest(changes=changes):
                value = record(SECONDARY) | changes if isinstance(changes, dict) else changes
                self.second.write_text(json.dumps(value))
                with self.assertRaisesRegex(publish["Refused"], SECONDARY):
                    self.preflight()

    def test_conflicting_rpm_ranges_are_stopped_before_signing(self):
        def rpm(start, end):
            return {"package": {"purl": "pkg:rpm/almalinux/kernel?distro=almalinux-9"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": start}, {"fixed": end}]}]}

        doc = record(PRIMARY)
        doc["affected"] = [rpm("0", "5.14.0-611.49.2.el9_7"), rpm("0", "5.14.0-687.5.3.el9_8")]
        self.first.write_text(json.dumps(doc))
        with self.assertRaisesRegex(publish["Refused"], "conflicting RPM fixes"):
            self.preflight()
        doc["affected"][1] = rpm("5.14.0-687", "5.14.0-687.5.3.el9_8")
        self.first.write_text(json.dumps(doc))
        self.assertEqual(self.preflight()[PRIMARY], self.first.read_bytes())


class PublicData(unittest.TestCase):
    def test_forge_advisories_have_separate_records(self):
        for cve, alias in [(PRIMARY, "GHSA-6qrw-m8cv-hcxf"), (SECONDARY, "GHSA-2g46-22mc-6gwp")]:
            with self.subTest(cve=cve):
                doc = json.loads(sl.record_bytes(sl.ROOT / "records" / f"{cve}.json", cve))
                self.assertIn(alias, doc["aliases"])
                entries = [a for a in doc["affected"] if a["package"]["purl"] == "pkg:npm/node-forge"]
                self.assertEqual(len(entries), 1)
                self.assertEqual(entries[0]["ranges"], [{"type": "ECOSYSTEM",
                                                          "events": [{"introduced": "0"}, {"fixed": "1.4.1"}]}])

    def test_ubuntu_pro_source_requires_the_current_upstream_id(self):
        cve = "CVE-2026-114136"
        src = derive["SOURCES"][cve][0]
        events = [{"introduced": "0"}, {"fixed": "3.14.0-2ubuntu0.1~esm1"}]
        doc = {"id": src["osv"], "upstream": [cve], "modified": "2026-12-01T00:00:00Z",
               "affected": [{"package": {"ecosystem": src["ecosystem"], "name": src["name"]},
                             "ranges": [{"type": "ECOSYSTEM", "events": events}]}]}
        convert = derive["from_osv"]
        with patch.dict(convert.__globals__, fetch=lambda _: doc):
            entries, _ = convert(cve, src)
            self.assertEqual(entries[0]["package"]["purl"], src["purl"])
            self.assertEqual(entries[0]["ranges"][0]["events"], events)
            for change in ({"withdrawn": "2026-12-02T00:00:00Z"}, {"upstream": []}, {"id": PRIMARY}):
                with self.subTest(change=change), patch.dict(doc, change), self.assertRaises(derive["Refused"]):
                    convert(cve, src)

    def test_php_release_lines(self):
        cve = "CVE-2026-129182"
        interval = {"version": "8.5.*", "versionType": "semver", "lessThan": "8.5.13", "status": "affected"}
        source = {"vendor": "PHP Group", "product": "PHP", "defaultStatus": "unaffected", "versions": [interval]}
        doc = {"cveMetadata": {"cveId": cve, "state": "PUBLISHED", "dateUpdated": "2026-12-01T00:00:00Z"},
               "containers": {"cna": {"affected": [source]}}}
        convert = derive["from_php"]
        with patch.dict(convert.__globals__, fetch=lambda _: doc):
            entries, _ = convert(cve, {"php": cve})
            self.assertEqual(entries[0]["ranges"][0]["events"], [{"introduced": "8.5.0"}, {"fixed": "8.5.13"}])
            for bad in [[], [interval, interval], [dict(interval, changes=[])], [dict(interval, lessThan="8.6.1")],
                        [dict(interval, version="8.5.13")], [dict(interval, status="unaffected")]]:
                with self.subTest(versions=bad), self.assertRaises(derive["Refused"]):
                    source["versions"] = bad
                    convert(cve, {"php": cve})

    def test_legacy_php_mapping_only_lists_reviewed_builds(self):
        directory = sl.ROOT / "records"
        spec = json.loads((directory / "cves.json").read_bytes())
        cases = json.loads((directory / "hand-cases.json").read_bytes())
        purl = "pkg:rpm/redhat/php?distro=rhel-9"
        for cve in ("CVE-2026-109618", "CVE-2026-109619"):
            rows = next(e["affected"] for e in spec["cves"] if e["id"] == cve)
            rpm = next(e for e in rows if e["package"]["purl"] == purl)
            self.assertEqual([r["events"] for r in rpm["ranges"]],
                             [[{"introduced": v}, {"last_affected": v}] for v in cases[cve][purl]["affected"]])
            generic = next(e for e in rows if e["package"]["purl"] == "pkg:generic/php")
            self.assertEqual(generic["ranges"][0]["events"][:2],
                             [{"introduced": "8.1.34"}, {"last_affected": "8.1.34"}])


if __name__ == "__main__":
    unittest.main()
