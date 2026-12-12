# Agent notes

## scan.py mirrors bandersnatch's release selection

`bandersnatch/scan.py` reimplements bandersnatch's `exclude_platform` and `latest_release` plugins to write `mirror-requirements.txt` (pinned version plus newest `keep` per project), which bandersnatch mirrors through `project_requirements_pinned`; the scan covers exactly those releases.
The port follows bandersnatch 8.3.0 source; `download.sh` runs the unpinned `pypa/bandersnatch` image, so a new image release can silently change what gets downloaded.

Run the parity check whenever the bandersnatch version changes, `[plugins]` / `[blocklist]` / `[latest_release]` in `bandersnatch.conf` change, or `scan.py`'s selection code changes:

```sh
docker run --rm pypa/bandersnatch bandersnatch --version   # version to pin below
cd bandersnatch && uv run --no-project --with bandersnatch==<that version> python3 check_parity.py dependencies.txt dependencies-base.txt
```

It must print `all match`.
On a mismatch, read that version's `bandersnatch_filter_plugins/latest_name.py`, `filename_name.py`, `allowlist_name.py` and the filter order in `package.py` / `mirror.py`, then update `scan.py`, its tests, and the version named in its docstrings.
