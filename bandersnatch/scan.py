#!/usr/bin/env python3
"""Scan requirements files against osv.dev before mirroring.

Exit 1: malicious package (MAL-*) found. Exit 2: scan error (fail closed).
Vulnerabilities are reported, not blocked. Writes a CycloneDX SBOM (with licenses from PyPI)
and the markdown report header (scan info, malicious packages, osv.dev vulnerabilities);
`make report` appends Trivy's CVE and license sections (report.py).

Decides what bandersnatch mirrors: per project, the pinned version plus the newest `[latest_release] keep`
releases (chosen as the exclude_platform and latest_release plugins would), written as ==pins to
mirror-requirements.txt, which bandersnatch.conf mirrors through project_requirements_pinned.
Exactly those releases are scanned.

Usage: python3 scan.py [--list-only] dependencies.txt dependencies-base.txt mirror_only.in
  --list-only  write mirror-requirements.txt and exit, without scanning (make download SKIP_SCAN=1)
"""

import configparser
import datetime
import json
import re
import sys
import urllib.error
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor

from packaging.specifiers import SpecifierSet
from packaging.tags import INTERPRETER_SHORT_NAMES
from packaging.version import InvalidVersion, Version

from report import cell

OSV_API = "https://api.osv.dev/v1/querybatch"
VULN_URL = "https://api.osv.dev/v1/vulns/{}"
PYPI_JSON = "https://pypi.org/pypi/{}/json"
PYPI_RELEASE_JSON = "https://pypi.org/pypi/{}/{}/json"
MAX_QUERIES = 1000  # osv.dev querybatch limit per request
CONF_PATH = "bandersnatch.conf"
MIRROR_REQS_PATH = "mirror-requirements.txt"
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
        if not line or line.startswith("-"):  # pip options (--index-url, -r): bandersnatch skips them too
            continue
        m = REQ_RE.match(line)
        if not m:
            raise ValueError(f"unsupported requirement {line!r} (use name or name==version)")
        yield re.sub(r"[-_.]+", "-", m[1]).lower(), m[2]


def projects_of(texts):
    """{name: set of pinned versions} over all requirements texts; an unpinned line never drops a pin."""
    projects = {}
    for text in texts:
        for name, version in parse_requirements(text):
            projects.setdefault(name, set()).update([version] if version else [])
    return projects


def rules_of(conf_path):
    """(keep, exclude) from bandersnatch.conf: latest_release `keep` (0 = keep all, as bandersnatch does) and
    exclude_platform's (filename patterns, packagetypes), both empty when the plugin is off."""
    conf = configparser.ConfigParser()
    if not conf.read(conf_path):
        raise FileNotFoundError(conf_path)
    plugins = conf.get("plugins", "enabled", fallback="").split()
    keep = 0
    if "latest_release" in plugins:
        if conf.get("latest_release", "sort_by", fallback="version") != "version":
            raise ValueError("latest_release sort_by other than 'version' is not supported")
        try:
            keep = int(conf.get("latest_release", "keep", fallback="0"))
        except ValueError:
            pass
    tags = conf.get("blocklist", "platforms", fallback="").split() if "exclude_platform" in plugins else []
    return keep, exclude_platform_rules(tags)


def exclude_platform_rules(tags):
    """(filename patterns, packagetypes) bandersnatch 8.3 exclude_platform builds from `platforms` tags
    (bandersnatch_filter_plugins/filename_name.py, utils.parse_version)."""
    patterns, packagetypes = [], []
    for tag in (t.lower() for t in tags):
        if tag in ("windows", "win"):
            patterns += [".win32", "-win32", "win_amd64", "win-amd64", "win_arm64", "win-arm64"]
            packagetypes += ["bdist_msi", "bdist_wininst"]
        elif tag in ("macos", "macosx"):
            patterns += ["macosx_", "macosx-"]
            packagetypes += ["bdist_dmg"]
        elif tag == "freebsd":
            patterns += [".freebsd", "-freebsd"]
        elif re.fullmatch(r"py[23](\.\d+)?", tag):
            dotted = tag[2:]
            interpreters = [i for i in INTERPRETER_SHORT_NAMES.values() if i != "py"]
            patterns += [f"-{i}{dotted.replace('.', '')}-" for i in interpreters] + [f"-py{dotted}-", f"-py{dotted}."]
        else:  # linux, architecture and raw platform-tag rules are not ported: fail closed instead of guessing
            raise ValueError(f"exclude_platform tag {tag!r} is not supported by scan.py")
    return patterns, packagetypes


def excluded(file, exclude):
    """True if exclude_platform drops this release file; sdists are never dropped."""
    patterns, packagetypes = exclude
    if file.get("packagetype") == "sdist":
        return False
    return file.get("packagetype") in packagetypes or any(p in file["filename"] for p in patterns)


def mirrored_versions(project, keep, exclude=((), ())):
    """Versions bandersnatch mirrors (bandersnatch 8.3 mirror.py, latest_name.py with sort_by=version).

    exclude_platform runs first and releases left without files are dropped, so an older release can move up
    into the newest `keep`; pre-releases and yanked releases are kept; non-PEP 440 versions are skipped;
    PyPI's info.version is always kept, taking the last slot when needed.
    """
    releases = [v for v, files in project["releases"].items() if any(not excluded(f, exclude) for f in files)]
    if keep == 0:
        return releases
    parsed = []
    for v in releases:
        try:
            parsed.append((Version(v), v))
        except InvalidVersion:
            pass
    names = [v for _, v in sorted(parsed, reverse=True)[:keep]]
    latest = project["info"]["version"]
    if latest not in names and latest in releases:
        names = names + [latest] if len(names) < keep else names[:-1] + [latest]
    return names


def pinned_releases(releases, pins):
    """Releases bandersnatch's project_requirements_pinned keeps for these ==pins
    (bandersnatch 8.3 allowlist_name.py _check_match: any specifier matches, pre-releases allowed)."""
    specs = [SpecifierSet(f"=={p}") for p in pins]
    kept = []
    for v in releases:
        try:
            version = Version(v)
        except InvalidVersion:
            continue
        if any(s.contains(version, prereleases=True) for s in specs):
            kept.append(v)
    return kept


def selected_versions(project, pins, keep, exclude):
    """Versions mirrored for a project: its pinned ones plus the newest `keep`, among releases that
    still have files after exclude_platform (file filters run before release filters in mirror.py)."""
    available = mirrored_versions(project, 0, exclude)
    versions = pinned_releases(available, mirrored_versions(project, keep, exclude) + sorted(pins))
    for pin in sorted(pins):
        if not pinned_releases(available, [pin]):
            print(f"warning: {project['info']['name']}=={pin} has no mirrorable files; installing it from the mirror will fail",
                  file=sys.stderr)
    return versions


def releases_of(name, pins, keep, exclude):
    """name==version strings bandersnatch mirrors for a project; the pinned versions if PyPI removed it."""
    try:
        project = http_json(PYPI_JSON.format(name))
    except urllib.error.HTTPError as e:
        if e.code == 404 and pins:  # removed (often malicious) projects: still report the pinned releases
            return [f"{name}=={p}" for p in sorted(pins)]
        raise
    return [f"{name}=={v}" for v in selected_versions(project, pins, keep, exclude)]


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


def fixed_versions(adv, name):
    """Versions that fix the advisory for the named project, from its osv `affected` ranges."""
    return [e["fixed"] for a in adv.get("affected", [])
            if re.sub(r"[-_.]+", "-", a.get("package", {}).get("name", "")).lower() == name
            for rng in a.get("ranges", []) for e in rng.get("events", []) if "fixed" in e]


def render_osv_vulns(vulns, advisories):
    """osv.dev vulnerability table; Trivy's database can lag osv.dev, so these are listed on their own."""
    lines = ["## Vulnerabilities (osv.dev)", "", f"Total: {len(vulns)} advisories in {len({r for r, _ in vulns})} releases", ""]
    if not vulns:
        return lines + ["None found.", ""]
    lines += ["| Release | ID | Aliases | Severity | Fixed | Summary |", "|---|---|---|---|---|---|"]
    for req, vid in sorted(vulns):
        adv = advisories[vid]
        lines.append(
            f"| `{req}` | [{vid}](https://osv.dev/vulnerability/{vid}) | {cell(', '.join(adv.get('aliases', [])))} "
            f"| {cell(adv.get('database_specific', {}).get('severity'))} | {cell(', '.join(fixed_versions(adv, req.split('==')[0])))} "
            f"| {cell(adv.get('summary'))} |"
        )
    return lines + [""]


def report_header(paths, reqs, malicious, advisories, vulns=()):
    """Markdown report header: scan info, each malicious package with its advisory text, then osv.dev vulnerabilities."""
    scanned = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    lines = [
        "# Vulnerability Report",
        "",
        f"- Scanned at: {scanned}",
        f"- Inputs: {', '.join(f'`{p}`' for p in paths)} ({len(reqs)} releases"
        f" of {len({r.split('==')[0] for r in reqs})} projects, as mirrored by bandersnatch)",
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
    return "\n".join(lines + render_osv_vulns(vulns, advisories)) + "\n"


def print_table(title, rows, file=sys.stdout):
    print(title, file=file)
    width = max(len(req) for req, _ in rows)
    for req, vid in rows:
        print(f"  {req:<{width}}  {vid:<20}  https://osv.dev/vulnerability/{vid}", file=file)


def main(paths, list_only=False):
    keep, exclude = rules_of(CONF_PATH)
    texts = []
    for path in paths:
        with open(path) as f:
            texts.append(f.read())
    projects = projects_of(texts)
    print(f"Listing releases of {len(projects)} projects from PyPI (pinned + latest_release keep={keep})...")
    with ThreadPoolExecutor(max_workers=8) as pool:
        reqs = [r for rs in pool.map(lambda p: releases_of(*p, keep, exclude), projects.items()) for r in rs]
    if not reqs:
        raise ValueError("no releases to scan")
    with open(MIRROR_REQS_PATH, "w") as f:
        f.write("".join(f"{r}\n" for r in sorted(set(reqs))))
    print(f"Wrote {MIRROR_REQS_PATH} ({len(reqs)} releases of {len(projects)} projects).")
    if list_only:
        return 0

    print(f"Fetching licenses for {len(reqs)} releases from PyPI...")
    with ThreadPoolExecutor(max_workers=8) as pool:
        infos = pool.map(release_info, reqs)
        licenses = {r: licenses_of(info) for r, info in zip(reqs, infos)}
    with open(SBOM_PATH, "w") as f:
        json.dump(cyclonedx(reqs, licenses), f, indent=2)

    print(f"Wrote {SBOM_PATH}. Scanning {len(reqs)} releases against osv.dev...")
    vulns, malicious = [], []
    for i in range(0, len(reqs), MAX_QUERIES):
        chunk = reqs[i:i + MAX_QUERIES]
        queries = [
            {"package": {"name": r.split("==")[0], "ecosystem": "PyPI"}, "version": r.split("==")[1]}
            for r in chunk
        ]
        # shortcut: ignores next_page_token, so a release with >1000 advisories is truncated; fine for real packages.
        v, m = classify(chunk, http_json(OSV_API, {"queries": queries}))
        vulns += v
        malicious += m

    ids = sorted({vid for _, vid in vulns + malicious})
    with ThreadPoolExecutor(max_workers=8) as pool:
        advisories = dict(zip(ids, pool.map(lambda vid: http_json(VULN_URL.format(vid)), ids)))
    with open(REPORT_PATH, "w") as f:
        f.write(report_header(paths, reqs, malicious, advisories, vulns))

    if vulns:
        pkgs = len({req for req, _ in vulns})
        print(f"Vulnerabilities: {len(vulns)} advisories in {pkgs} releases (listed in {REPORT_PATH}).")
    if malicious:
        print_table("MALICIOUS PACKAGES FOUND - download aborted:", malicious, file=sys.stderr)
        return 1
    print("Scan passed: no malicious packages.")
    return 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    try:
        args = sys.argv[1:]
        sys.exit(main([a for a in args if a != "--list-only"], list_only="--list-only" in args))
    except Exception as e:  # fail closed on any scan error
        print(f"scan: {e}", file=sys.stderr)
        sys.exit(2)
