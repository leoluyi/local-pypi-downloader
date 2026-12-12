#!/usr/bin/env python3
"""Render Trivy JSON (`trivy sbom --scanners vuln,license --format json`) as the
markdown vulnerability and license sections of the report.

Usage: python3 report.py trivy.json >> vuln-report.md
"""

import json
import sys

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
# Licenses Trivy cannot classify need a human, so they sort above the harmless LOW ones.
LICENSE_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "UNKNOWN", "LOW"]


def cell(text):
    return str(text or "-").replace("|", "\\|").replace("\n", " ")


def render_vulns(vulns):
    vulns = sorted(vulns, key=lambda v: (SEVERITIES.index(v.get("Severity", "UNKNOWN")), v["PkgName"], v["VulnerabilityID"]))
    counts = ", ".join(f"{s}: {sum(v.get('Severity') == s for v in vulns)}" for s in SEVERITIES)
    lines = ["## Vulnerabilities (Trivy)", "", f"Total: {len(vulns)} ({counts})", ""]
    if not vulns:
        return lines + ["None found.", ""]
    lines += ["| Severity | Package | Installed | Fixed | ID | Title |", "|---|---|---|---|---|---|"]
    for v in vulns:
        vid = v["VulnerabilityID"]
        link = f"[{vid}]({v['PrimaryURL']})" if v.get("PrimaryURL") else vid
        lines.append(
            f"| {cell(v.get('Severity'))} | {cell(v['PkgName'])} | {cell(v.get('InstalledVersion'))} "
            f"| {cell(v.get('FixedVersion'))} | {link} | {cell(v.get('Title'))} |"
        )
    return lines + [""]


def render_licenses(licenses):
    by_pkg = {}
    for lic in licenses:
        by_pkg.setdefault(lic["PkgName"], []).append(lic)
    rows = []
    for pkg, lics in by_pkg.items():
        # One license may be sent under several names (see scan.licenses_of); an unclassified name
        # loses to a classified one. shortcut: a real second license Trivy cannot classify is then
        # only visible in the License(s) column, not in Severity; upgrade if dual licensing matters.
        known = [l for l in lics if l.get("Category") != "unknown"] or lics
        worst = min(known, key=lambda l: LICENSE_ORDER.index(l.get("Severity", "UNKNOWN")))
        names = ", ".join(dict.fromkeys(l["Name"] for l in lics))
        rows.append((LICENSE_ORDER.index(worst.get("Severity", "UNKNOWN")), pkg, worst, names))
    rows.sort(key=lambda r: (r[0], r[1]))
    counts = ", ".join(f"{s}: {sum(r[2].get('Severity') == s for r in rows)}" for s in LICENSE_ORDER)
    lines = ["## Licenses (Trivy)", "", f"Packages: {len(rows)} ({counts})", ""]
    if not rows:
        return lines + ["None found.", ""]
    lines += ["| Severity | Category | Package | License(s) |", "|---|---|---|---|"]
    for _, pkg, worst, names in rows:
        lines.append(f"| {cell(worst.get('Severity'))} | {cell(worst.get('Category'))} | {cell(pkg)} | {cell(names)} |")
    return lines + [""]


def render(trivy):
    results = trivy.get("Results") or []
    vulns = [v for r in results for v in r.get("Vulnerabilities") or []]
    licenses = [l for r in results for l in r.get("Licenses") or []]
    return "\n".join(render_vulns(vulns) + render_licenses(licenses))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    with open(sys.argv[1]) as f:
        print(render(json.load(f)), end="")
