#!/usr/bin/env python3
"""Check that scan.py picks the same releases as bandersnatch's own plugins (needs network).

Compares exclude_platform rules built from bandersnatch.conf, then the mirrored versions of each
project. Exit 1 on any mismatch.

Usage (pin bandersnatch to the version the pypa/bandersnatch image runs):
  uv run --no-project --with bandersnatch==8.3.0 python3 check_parity.py dependencies.txt dependencies-base.txt
"""

import configparser
import sys

import bandersnatch
from bandersnatch_filter_plugins.filename_name import ExcludePlatformFilter
from bandersnatch_filter_plugins.latest_name import LatestReleaseFilter

import scan


def main(paths):
    conf = configparser.ConfigParser()
    conf.read(scan.CONF_PATH)
    keep, exclude = scan.rules_of(scan.CONF_PATH)

    class Exclude(ExcludePlatformFilter):
        blocklist = conf["blocklist"]  # the plugin reads it from a property; skip its config loader

    ex = Exclude.__new__(Exclude)
    ex._patterns, ex._packagetypes, ex._architectures_excluded = [], [], []
    ex.initialize_plugin()
    latest = LatestReleaseFilter.__new__(LatestReleaseFilter)
    latest.keep, latest.sort_by = keep, "version"

    failed = (ex._patterns, ex._packagetypes) != exclude
    print(f"bandersnatch {bandersnatch.__version__}, keep={keep}, exclude_platform rules match: {not failed}")
    names = {}
    for path in paths:
        with open(path) as f:
            names.update(scan.parse_requirements(f.read()))
    for name in names:
        project = scan.http_json(scan.PYPI_JSON.format(name))
        # mirror.py order: release-file filters first, empty releases dropped, then release filters
        rel = {v: [f for f in fs if ex.filter({"release_file": f})] for v, fs in project["releases"].items()}
        rel = {v: fs for v, fs in rel.items() if fs}
        theirs = sorted(v for v in list(rel) if latest.filter({"info": project["info"], "releases": rel, "version": v}))
        mine = sorted(scan.mirrored_versions(project, keep, exclude))
        if theirs != mine:
            failed = True
            print(f"MISMATCH {name}: bandersnatch {theirs}, scan.py {mine}")
    print(f"{len(names)} projects checked: {'FAILED' if failed else 'all match'}")
    return 1 if failed else 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1:]))
