#!/usr/bin/env python3
"""Scan requirements files against osv.dev before mirroring.

Exit 1: malicious package (MAL-*) found. Exit 2: scan error (fail closed).
Vulnerabilities are only counted. Writes a CycloneDX SBOM (with licenses from PyPI)
and the markdown report header (scan info + malicious packages);
`make report` appends Trivy's CVE and license sections (report.py).

Usage: python3 scan.py dependencies.txt dependencies-base.txt
"""

import datetime
import json
import re
import sys
import urllib.error
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor

OSV_API = "https://api.osv.dev/v1/querybatch"
VULN_URL = "https://api.osv.dev/v1/vulns/{}"
PYPI_JSON = "https://pypi.org/pypi/{}/json"
PYPI_RELEASE_JSON = "https://pypi.org/pypi/{}/{}/json"
MAX_QUERIES = 1000  # osv.dev querybatch limit
SBOM_PATH = "sbom.cdx.json"
REPORT_PATH = "vuln-report.md"
REQ_RE = re.compile(r"^([A-Za-z0-9._-]+)(?:==([^=]+))?$")
FENCE = "`" * 3
CLASSIFIER_ALIASES = {"Python Software Foundation License": "Python-2.0"}  # Trivy does not know PSF-2.0


def http_json(url, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.load(resp)


def parse_requirements(text):
    """Yield (name, version or None) from requirements text; raise on unsupported specifiers."""
    for raw in text.splitlines():
        line = re.sub(r"\[[^]]*\]", "", raw.split("#", 1)[0].split(";", 1)[0])
        line = re.sub(r"\s+", "", line)
        if not line:
            continue
        m = REQ_RE.match(line)
        if not m:
            raise ValueError(f"unsupported requirement {line!r} (use name or name==version)")
        yield re.sub(r"[-_.]+", "-", m[1]).lower(), m[2]


def release_info(req):
    """PyPI metadata of name==version; None if PyPI no longer has it (removed malicious releases 404)."""
    try:
        return http_json(PYPI_RELEASE_JSON.format(*req.split("==")))["info"]
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise


def licenses_of(info):
    """CycloneDX `licenses` entries from PyPI release metadata; UNKNOWN when none is declared."""
    if info is None:
        return [{"license": {"name": "UNKNOWN (release not on PyPI)"}}]
    if info.get("license_expression"):
        return [{"expression": info["license_expression"]}]
    names = []
    for c in info.get("classifiers") or []:
        if not c.startswith("License :: ") or c == "License :: OSI Approved":
            continue
        name = c.split(" :: ")[-1]
        # Trivy knows some classifiers only by full name (AGPL), others only by the abbreviation
        # in parentheses (GPLv3); send both, the report keeps the worst category per package.
        abbr = re.search(r"\(([^)]+)\)$", name)
        names += [name, CLASSIFIER_ALIASES.get(name)] + ([abbr[1]] if abbr else [])
    names = list(dict.fromkeys(n for n in names if n))
    lic = (info.get("license") or "").strip()
    if not names and lic and "\n" not in lic and len(lic) <= 80:  # the field often holds the full license text
        names = [lic]
    return [{"license": {"name": n}} for n in names or ["UNKNOWN"]]


def classify(reqs, resp):
    """Split osv.dev findings into (vulnerabilities, malicious) lists of (req, advisory_id)."""
    results = resp.get("results")
    if not isinstance(results, list) or len(results) != len(reqs):
        raise ValueError("unexpected osv.dev response")
    findings = [(req, v["id"]) for req, r in zip(reqs, results) for v in r.get("vulns", [])]
    malicious = [f for f in findings if f[1].startswith("MAL-")]
    return [f for f in findings if f not in malicious], malicious


def cyclonedx(reqs, licenses):
    """CycloneDX 1.5 SBOM for the given name==version list; licenses maps req to `licenses` entries."""
    components = []
    for r in reqs:
        name, version = r.split("==")
        purl = f"pkg:pypi/{name}@{version}"
        components.append({
            "type": "library", "bom-ref": purl, "name": name, "version": version, "purl": purl,
            "licenses": licenses[r],
        })
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {"timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")},
        "components": components,
    }


def report_header(paths, reqs, malicious, advisories):
    """Markdown report header: scan info, then each malicious package with its advisory text."""
    scanned = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    lines = [
        "# Vulnerability Report",
        "",
        f"- Scanned at: {scanned}",
        f"- Inputs: {', '.join(f'`{p}`' for p in paths)} ({len(reqs)} packages)",
        f"- SBOM: `{SBOM_PATH}`",
        "",
        "## Malicious packages (osv.dev)",
        "",
        f"Total: {len(malicious)}",
        "",
    ]
    if not malicious:
        lines += ["None found.", ""]
    for req, vid in malicious:
        adv = advisories[vid]
        lines += [
            f"### `{req}` - [{vid}](https://osv.dev/vulnerability/{vid})",
            "",
            f"**Summary:** {adv.get('summary', '-')}",
            "",
            FENCE + "text",
            adv.get("details", "-").strip().replace(FENCE, "'''"),
            FENCE,
            "",
        ]
    return "\n".join(lines) + "\n"


def print_table(title, rows, file=sys.stdout):
    print(title, file=file)
    width = max(len(req) for req, _ in rows)
    for req, vid in rows:
        print(f"  {req:<{width}}  {vid:<20}  https://osv.dev/vulnerability/{vid}", file=file)


def main(paths):
    reqs = []
    for path in paths:
        with open(path) as f:
            for name, version in parse_requirements(f.read()):
                version = version or http_json(PYPI_JSON.format(name))["info"]["version"]
                reqs.append(f"{name}=={version}")
    if not 0 < len(reqs) <= MAX_QUERIES:
        raise ValueError(f"expected 1-{MAX_QUERIES} packages, got {len(reqs)}")

    print(f"Fetching licenses for {len(reqs)} packages from PyPI...")
    with ThreadPoolExecutor(max_workers=8) as pool:
        infos = pool.map(release_info, reqs)
        licenses = {r: licenses_of(info) for r, info in zip(reqs, infos)}
    with open(SBOM_PATH, "w") as f:
        json.dump(cyclonedx(reqs, licenses), f, indent=2)

    print(f"Wrote {SBOM_PATH}. Scanning {len(reqs)} packages against osv.dev...")
    queries = [
        {"package": {"name": r.split("==")[0], "ecosystem": "PyPI"}, "version": r.split("==")[1]}
        for r in reqs
    ]
    # shortcut: ignores next_page_token, so a release with >1000 advisories is truncated; fine for real packages.
    vulns, malicious = classify(reqs, http_json(OSV_API, {"queries": queries}))

    advisories = {vid: http_json(VULN_URL.format(vid)) for _, vid in malicious}
    with open(REPORT_PATH, "w") as f:
        f.write(report_header(paths, reqs, malicious, advisories))

    if vulns:
        pkgs = len({req for req, _ in vulns})
        print(f"Vulnerabilities: {len(vulns)} advisories in {pkgs} packages (details: make report).")
    if malicious:
        print_table("MALICIOUS PACKAGES FOUND - download aborted:", malicious, file=sys.stderr)
        return 1
    print("Scan passed: no malicious packages.")
    return 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception as e:  # fail closed on any scan error
        print(f"scan: {e}", file=sys.stderr)
        sys.exit(2)
