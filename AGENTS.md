# Agent notes

## scan.py mirrors bandersnatch's release selection

`bandersnatch/scan.py` reimplements bandersnatch's `exclude_platform` and `latest_release` plugins so the scan covers exactly the releases `make download` mirrors.
The port follows bandersnatch 8.3.0 source; `download.sh` runs the unpinned `pypa/bandersnatch` image, so a new image release can silently change what gets downloaded.

Run the parity check whenever the bandersnatch version changes, `[plugins]` / `[blocklist]` / `[latest_release]` in `bandersnatch.conf` change, or `scan.py`'s selection code changes:

```sh
docker run --rm pypa/bandersnatch bandersnatch --version   # version to pin below
cd bandersnatch && uv run --no-project --with bandersnatch==<that version> python3 check_parity.py dependencies.txt dependencies-base.txt
```

It must print `all match`.
On a mismatch, read that version's `bandersnatch_filter_plugins/latest_name.py`, `filename_name.py` and the filter order in `mirror.py`, then update `scan.py`, its tests, and the version named in its docstrings.
