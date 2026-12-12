#!/usr/bin/env python3
"""List pinned packages that have no wheel for a target Python version and platform.

Users on that Python can still install them only by building the sdist (needs a compiler, may fail).
Each requirement line is checked with `uv pip compile --no-deps --only-binary :all:`, so environment
markers are honored. Report only: writes wheel-report.md and exits 0; download is not blocked.

Usage: python3 check_wheels.py PLATFORM "3.11 3.12" dependencies.txt dependencies-base.txt mirror_only.in
  PLATFORM is a uv --python-platform value, e.g. x86_64-manylinux_2_28
"""

import sys
from concurrent.futures import ThreadPoolExecutor
import subprocess

REPORT_PATH = "wheel-report.md"


def requirement_lines(text):
    """Requirement lines as written (markers kept); comments, blanks and pip options dropped."""
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if line and not line.startswith("-"):
            yield line


def uv_reason(line, python, platform):
    """None when wheels cover the requirement, else uv's explanation."""
    cmd = ["uv", "pip", "compile", "--quiet", "--no-header", "--no-deps", "--only-binary", ":all:",
           "--python-version", python, "--python-platform", platform, "-"]
    r = subprocess.run(cmd, input=line, capture_output=True, text=True)
    if r.returncode == 0:
        return None
    lines = [l.strip() for l in r.stderr.splitlines() if l.strip()]
    return next((l.removeprefix("cause: ") for l in lines if l.startswith("cause:")), lines[-1] if lines else "uv failed")


def report(platform, pythons, rows):
    out = ["# Wheel availability", "", f"- Platform: `{platform}`", f"- Python: {', '.join(pythons)}", "",
           f"Releases without a wheel (users must build them from source): {len(rows)}", ""]
    if not rows:
        return "\n".join(out + ["None: every pinned release has a wheel for each target.", ""])
    out += ["| Python | Requirement | uv says |", "|---|---|---|"]
    out += [f"| {py} | `{line}` | {reason.replace('|', '/')} |" for py, line, reason in rows]
    return "\n".join(out + [""])


def main(platform, pythons, paths):
    lines = []
    for path in paths:
        with open(path) as f:
            lines += requirement_lines(f.read())
    jobs = [(py, line) for py in pythons for line in dict.fromkeys(lines)]
    print(f"Checking wheels for {len(jobs)} requirement/Python pairs ({platform})...")
    with ThreadPoolExecutor(max_workers=8) as pool:
        reasons = pool.map(lambda j: uv_reason(j[1], j[0], platform), jobs)
        rows = [(py, line, r) for (py, line), r in zip(jobs, reasons) if r]
    with open(REPORT_PATH, "w") as f:
        f.write(report(platform, pythons, rows))
    for py, line, _ in rows:
        print(f"  no wheel for Python {py}: {line}")
    print(f"Wrote {REPORT_PATH}: {len(rows)} without a wheel.")
    return 0


if __name__ == "__main__":
    if len(sys.argv) < 4 or not sys.argv[2].split():
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1], sys.argv[2].split(), sys.argv[3:]))
