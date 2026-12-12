#!/usr/bin/env python3
"""Check that scan.py scans exactly what bandersnatch mirrors (needs network; rewrites mirror-requirements.txt).

Compares the exclude_platform rules built from bandersnatch.conf, then, per project, the releases
bandersnatch's own Package filtering keeps for mirror-requirements.txt against the ones scan.py scans.
Exit 1 on any mismatch.

Usage (pin bandersnatch to the Makefile BANDERSNATCH_IMAGE tag):
  uv run --no-project --with bandersnatch==8.3.0 python3 check_parity.py dependencies.txt dependencies-base.txt mirror_only.in
"""

import configparser
import contextlib
import io
import sys

import bandersnatch
from bandersnatch.package import Package
from bandersnatch_filter_plugins.allowlist_name import AllowListRequirementsPinned, _parse_package_lines
from bandersnatch_filter_plugins.filename_name import ExcludePlatformFilter
from bandersnatch_filter_plugins.latest_name import LatestReleaseFilter

import scan


def main(paths):
    with contextlib.redirect_stdout(io.StringIO()):
        scan.main(paths, list_only=True)
    with open(scan.MIRROR_REQS_PATH) as f:
        lines = f.read().splitlines()
    conf = configparser.ConfigParser()
    conf.read(scan.CONF_PATH)
    keep, exclude = scan.rules_of(scan.CONF_PATH)

    # build the plugins without bandersnatch's config loader, which reads /etc/bandersnatch.conf
    class Exclude(ExcludePlatformFilter):
        blocklist = conf["blocklist"]

    ex = Exclude.__new__(Exclude)
    ex._patterns, ex._packagetypes, ex._architectures_excluded = [], [], []
    ex.initialize_plugin()
    pinned = AllowListRequirementsPinned.__new__(AllowListRequirementsPinned)
    pinned.allowlist_release_requirements = list(_parse_package_lines(lines))
    latest = LatestReleaseFilter.__new__(LatestReleaseFilter)
    latest.keep, latest.sort_by = keep, "version"

    failed = (ex._patterns, ex._packagetypes) != exclude
    print(f"bandersnatch {bandersnatch.__version__}, keep={keep}, exclude_platform rules match: {not failed}")
    mine = {}
    for line in lines:
        name, version = line.split("==")
        mine.setdefault(name, []).append(version)
    for name, versions in mine.items():
        pkg = Package.from_metadata(scan.http_json(scan.PYPI_JSON.format(name)))
        pkg.filter_all_releases_files([ex])  # mirror.py order: file filters, then release filters
        pkg.filter_all_releases([pinned, latest])
        if sorted(pkg.releases) != sorted(versions):
            failed = True
            print(f"MISMATCH {name}: bandersnatch {sorted(pkg.releases)}, scan.py {sorted(versions)}")
    print(f"{len(mine)} projects, {len(lines)} releases checked: {'FAILED' if failed else 'all match'}")
    return 1 if failed else 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1:]))
