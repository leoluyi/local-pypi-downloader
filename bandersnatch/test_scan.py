"""Offline tests for scan.py, report.py and check_wheels.py. Run: uv run --no-project --with packaging python3 -m unittest test_scan"""

import unittest

from check_wheels import requirement_lines
from report import render
import os
import tempfile

from scan import rules_of, projects_of, classify, cyclonedx, exclude_platform_rules, licenses_of, mirrored_versions, pinned_releases, selected_versions, parse_requirements, report_header


class ParseTest(unittest.TestCase):
    def test_strips_comments_markers_extras(self):
        text = "# header\n\nRequests[socks]==2.32.4 ; python_version >= '3.8'  # c\nZope.Interface\n"
        self.assertEqual(
            list(parse_requirements(text)),
            [("requests", "2.32.4"), ("zope-interface", None)],
        )

    def test_skips_pip_options(self):
        text = "--index-url https://mirror.example/simple\n-r base.txt\nsix==1.0\n"
        self.assertEqual(list(parse_requirements(text)), [("six", "1.0")])

    def test_unpinned_line_keeps_pins_from_other_files(self):
        self.assertEqual(projects_of(["pytz==2023.3\nsix\n", "pytz\nsix==1.0\nsix==1.1\n"]),
                         {"pytz": {"2023.3"}, "six": {"1.0", "1.1"}})

    def test_rejects_ranges(self):
        with self.assertRaises(ValueError):
            list(parse_requirements("pkg>=1.0\n"))


class MirroredVersionsTest(unittest.TestCase):
    def project(self, versions, latest):
        return {"info": {"version": latest}, "releases": {v: ([] if v.endswith("empty") else [{}]) for v in versions}}

    def test_newest_by_version_keeps_prereleases_skips_invalid_and_empty(self):
        p = self.project(["1.0", "1.10", "1.9", "2.0rc1", "not-a-version", "3.0.empty"], "1.10")
        self.assertEqual(mirrored_versions(p, 3), ["2.0rc1", "1.10", "1.9"])

    def test_pypi_latest_takes_last_slot(self):
        p = self.project(["1.0", "2.0a1", "2.0a2", "2.0a3"], "1.0")
        self.assertEqual(mirrored_versions(p, 2), ["2.0a3", "1.0"])
        self.assertEqual(sorted(mirrored_versions(p, 0)), ["1.0", "2.0a1", "2.0a2", "2.0a3"])

    def test_excluded_platform_release_frees_its_slot(self):
        exclude = exclude_platform_rules(["windows", "macos", "py3.6"])
        p = {"info": {"version": "4.0"}, "releases": {
            "4.0": [{"filename": "x-4.0.tar.gz", "packagetype": "sdist"}],
            "3.0": [{"filename": "x-3.0-cp312-cp312-win_amd64.whl", "packagetype": "bdist_wheel"},
                    {"filename": "x-3.0-cp312-cp312-macosx_11_0_arm64.whl", "packagetype": "bdist_wheel"}],
            "2.0": [{"filename": "x-2.0-cp36-cp36m-manylinux1_x86_64.whl", "packagetype": "bdist_wheel"}],
            "1.0": [{"filename": "x-1.0-py3-none-any.whl", "packagetype": "bdist_wheel"}],
        }}
        self.assertEqual(mirrored_versions(p, 2, exclude), ["4.0", "1.0"])
        self.assertEqual(mirrored_versions(p, 2), ["4.0", "3.0"])

    def test_pinned_version_plus_latest(self):
        p = self.project(["0.9", "1.0", "1.1", "2.0", "2.1"], "2.1")
        self.assertEqual(sorted(selected_versions(p, {"1.0"}, 1, ((), ()))), ["1.0", "2.1"])
        self.assertEqual(sorted(selected_versions(p, {"2.1"}, 2, ((), ()))), ["2.0", "2.1"])
        self.assertEqual(selected_versions(p, set(), 1, ((), ())), ["2.1"])

    def test_pin_without_files_is_not_mirrored(self):
        p = {"info": {"name": "x", "version": "2.0"}, "releases": {"1.0": [{}], "1.1": [], "2.0": [{}]}}
        self.assertEqual(selected_versions(p, {"1.1"}, 1, ((), ())), ["2.0"])

    def test_pinned_releases_matches_like_bandersnatch(self):
        self.assertEqual(pinned_releases(["1.0", "1.0.0", "1.0+local", "2.0rc1", "bad"], ["1.0", "2.0rc1"]),
                         ["1.0", "1.0.0", "1.0+local", "2.0rc1"])

    def test_python_version_patterns_match_bandersnatch(self):
        patterns, _ = exclude_platform_rules(["py3.6"])
        for p in ["-cp36-", "-pp36-", "-py3.6-", "-py3.6."]:
            self.assertIn(p, patterns)
        with self.assertRaises(ValueError):
            exclude_platform_rules(["aarch64"])

    def test_rules_from_conf(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "b.conf")
            with open(path, "w") as f:
                f.write("[plugins]\nenabled =\n    exclude_platform\n    latest_release\n"
                        "[blocklist]\nplatforms =\n    windows\n[latest_release]\nkeep = 5\n")
            keep, (patterns, packagetypes) = rules_of(path)
            self.assertEqual(keep, 5)
            self.assertIn("win_amd64", patterns)
            self.assertIn("bdist_msi", packagetypes)
            with open(path, "w") as f:
                f.write("[plugins]\nenabled =\n    project_requirements\n[blocklist]\nplatforms =\n    windows\n"
                        "[latest_release]\nkeep = 5\n")
            self.assertEqual(rules_of(path), (0, ([], [])))


class WheelCheckTest(unittest.TestCase):
    def test_keeps_markers_drops_comments_and_options(self):
        text = "# via uv\n--index-url https://x\n\nnumpy==1.26.4 ; python_full_version < '3.12'  # pin\nsix==1.17.0\n"
        self.assertEqual(list(requirement_lines(text)), ["numpy==1.26.4 ; python_full_version < '3.12'", "six==1.17.0"])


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
        text = report_header(["deps.txt"], ["a==1", "a==2", "b==2"], [("b==2", "MAL-1")], adv)
        self.assertIn("(3 releases of 2 projects, as mirrored by bandersnatch)", text)
        self.assertIn("## Malicious packages (osv.dev)\n\nTotal: 1", text)
        self.assertIn("### `b==2` - [MAL-1](https://osv.dev/vulnerability/MAL-1)", text)
        self.assertIn("steals tokens", text)

    def test_lists_osv_vulnerabilities_with_fixed_version(self):
        adv = {"PYSEC-1": {"aliases": ["CVE-1"], "summary": "bad | parse", "affected": [
            {"package": {"name": "Other"}, "ranges": [{"events": [{"fixed": "9"}]}]},
            {"package": {"name": "My_Pkg"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.1"}]}]}]}}
        text = report_header(["deps.txt"], ["my-pkg==1.0"], [], adv, [("my-pkg==1.0", "PYSEC-1")])
        self.assertIn("## Vulnerabilities (osv.dev)\n\nTotal: 1 advisories in 1 releases", text)
        self.assertIn("| `my-pkg==1.0` | [PYSEC-1](https://osv.dev/vulnerability/PYSEC-1) | CVE-1 | - | 1.1 | bad \\| parse |", text)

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
