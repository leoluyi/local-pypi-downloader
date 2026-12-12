"""Offline tests for scan.py and report.py. Run: python3 -m unittest test_scan"""

import unittest

from report import render
from scan import classify, cyclonedx, licenses_of, parse_requirements, report_header


class ParseTest(unittest.TestCase):
    def test_strips_comments_markers_extras(self):
        text = "# header\n\nRequests[socks]==2.32.4 ; python_version >= '3.8'  # c\nZope.Interface\n"
        self.assertEqual(
            list(parse_requirements(text)),
            [("requests", "2.32.4"), ("zope-interface", None)],
        )

    def test_rejects_ranges(self):
        with self.assertRaises(ValueError):
            list(parse_requirements("pkg>=1.0\n"))


class LicenseTest(unittest.TestCase):
    def names(self, info):
        return [e.get("expression") or e["license"]["name"] for e in licenses_of(info)]

    def test_expression_wins(self):
        self.assertEqual(self.names({"license_expression": "MIT OR Apache-2.0", "license": "x"}), ["MIT OR Apache-2.0"])

    def test_classifier_full_name_and_abbreviation(self):
        info = {"classifiers": ["License :: OSI Approved", "License :: OSI Approved :: GNU General Public License v3 (GPLv3)"]}
        self.assertEqual(self.names(info), ["GNU General Public License v3 (GPLv3)", "GPLv3"])

    def test_short_license_field_then_unknown(self):
        self.assertEqual(self.names({"license": "MIT"}), ["MIT"])
        self.assertEqual(self.names({"license": "Permission is hereby granted...\n" * 3}), ["UNKNOWN"])

    def test_release_missing_from_pypi(self):
        self.assertEqual(self.names(None), ["UNKNOWN (release not on PyPI)"])


class ClassifyTest(unittest.TestCase):
    reqs = ["a==1", "b==2", "c==3"]

    def test_splits_malicious_from_vulnerabilities(self):
        resp = {"results": [{"vulns": [{"id": "GHSA-x"}]}, {"vulns": [{"id": "MAL-2024-1"}]}, {}]}
        vulns, malicious = classify(self.reqs, resp)
        self.assertEqual(vulns, [("a==1", "GHSA-x")])
        self.assertEqual(malicious, [("b==2", "MAL-2024-1")])

    def test_length_mismatch_fails_closed(self):
        with self.assertRaises(ValueError):
            classify(self.reqs, {"results": [{}]})


class ReportHeaderTest(unittest.TestCase):
    def test_explains_malicious_package(self):
        adv = {"MAL-1": {"summary": "Malicious code in b", "details": "steals tokens"}}
        text = report_header(["deps.txt"], ["a==1", "b==2"], [("b==2", "MAL-1")], adv)
        self.assertIn("## Malicious packages (osv.dev)\n\nTotal: 1", text)
        self.assertIn("### `b==2` - [MAL-1](https://osv.dev/vulnerability/MAL-1)", text)
        self.assertIn("steals tokens", text)

    def test_without_malicious(self):
        self.assertIn("None found.", report_header(["deps.txt"], ["a==1"], [], {}))


class RenderTest(unittest.TestCase):
    def test_vulns_sorted_by_severity_and_escaped(self):
        trivy = {"Results": [{"Vulnerabilities": [
            {"VulnerabilityID": "CVE-1", "PkgName": "a", "Severity": "LOW", "Title": "x | y"},
            {"VulnerabilityID": "CVE-2", "PkgName": "b", "Severity": "CRITICAL", "PrimaryURL": "https://u"},
        ]}]}
        rows = [l for l in render(trivy).splitlines() if l.startswith("| ") and "CVE" in l]
        self.assertTrue(rows[0].startswith("| CRITICAL | b |"))
        self.assertIn("[CVE-2](https://u)", rows[0])
        self.assertIn("x \\| y", rows[1])

    def test_license_one_row_per_package_known_category_wins(self):
        trivy = {"Results": [{"Licenses": [
            {"PkgName": "p", "Name": "GNU GPL v3 (GPLv3)", "Severity": "UNKNOWN", "Category": "unknown"},
            {"PkgName": "p", "Name": "GPLv3", "Severity": "HIGH", "Category": "restricted"},
            {"PkgName": "q", "Name": "MIT", "Severity": "LOW", "Category": "notice"},
            {"PkgName": "r", "Name": "Other/Proprietary License", "Severity": "UNKNOWN", "Category": "unknown"},
        ]}]}
        rows = [l for l in render(trivy).split("## Licenses")[1].splitlines() if l.startswith("| ") and "Severity" not in l]
        self.assertEqual(rows, [
            "| HIGH | restricted | p | GNU GPL v3 (GPLv3), GPLv3 |",
            "| UNKNOWN | unknown | r | Other/Proprietary License |",
            "| LOW | notice | q | MIT |",
        ])

    def test_empty(self):
        text = render({})
        self.assertEqual(text.count("None found."), 2)


class SbomTest(unittest.TestCase):
    def test_components_have_purl_and_licenses(self):
        lic = [{"license": {"name": "ZPL"}}]
        bom = cyclonedx(["zope-interface==6.0"], {"zope-interface==6.0": lic})
        self.assertEqual(bom["bomFormat"], "CycloneDX")
        self.assertEqual(bom["components"][0]["purl"], "pkg:pypi/zope-interface@6.0")
        self.assertEqual(bom["components"][0]["licenses"], lic)


if __name__ == "__main__":
    unittest.main()
