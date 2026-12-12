# Local PyPI - using bandersnatch and pip-tools

## 0. Getting Started

Install dependencies:

```bash
# MacOS
brew install pip-tools
# Linux
python3 -m pip install --user pipx
python3 -m pipx ensurepath
pipx install pip-tools

docker pull pypa/bandersnatch
docker pull nginx
```

Edit the allowlist.in file to include the packages you want to mirror. Each package should be listed on a separate line.

```bash
vim ./bandersnatch/allowlist.in
...
```

Run the following command to download packages:

```bash
make build-dependencies
make download
```

`make download` first runs `make scan`, which decides what bandersnatch mirrors and checks exactly those releases against [osv.dev](https://osv.dev).
For every project in `dependencies.txt` and `dependencies-base.txt` it selects the `==version` pinned there plus the newest `keep` releases from `[latest_release]` in `bandersnatch.conf` (currently 1), and writes them as `==` pins to `bandersnatch/mirror-requirements.txt`.
bandersnatch mirrors only that file, through the `project_requirements_pinned` plugin, so every locked version is installable from the mirror and the scan covers exactly what is downloaded.
The newest releases are picked like bandersnatch's `latest_release` plugin: PEP 440 order, pre-releases and yanked releases count, and PyPI's current version is always included.
As in bandersnatch, `exclude_platform` (`[blocklist] platforms`) is applied first: Windows and macOS files are never downloaded, and a release left with no files is skipped (a pinned one is reported as a warning, since installing it from the mirror will fail).
scan.py supports the `windows`, `macos`, `freebsd` and `pyX.Y` platform tags; any other tag stops the scan.
A known malicious package (`MAL-*` advisory) or any scan error stops the download; known vulnerabilities are only counted.
The scan runs with `uv` to get `packaging`; use `make scan PYTHON=python3` if `packaging` is installed in your Python.
To skip the scan, run `make download SKIP_SCAN=1`; it still writes `mirror-requirements.txt` (`make mirror-list`).

The scan also writes `bandersnatch/sbom.cdx.json`, a CycloneDX SBOM of the scanned packages and their licenses, which can be kept for audit or uploaded to an SBOM platform.
To get only the SBOM and a vulnerability report without downloading, run `make report`.
It writes `bandersnatch/vuln-report.md`, a Markdown report in three parts: malicious packages from osv.dev with their advisory text, every CVE with its severity, and each package's license with its risk category (forbidden, restricted, reciprocal, notice, unknown).
CVEs and license categories come from Trivy (in docker; `make report TRIVY=trivy` uses a local Trivy); licenses are read from PyPI metadata into the SBOM.
The report is written even when a malicious package is found, and `make report` then exits non-zero.

Each sync rewrites the package index from `mirror-requirements.txt`, so releases no longer selected stop being installable, but their files stay on disk.
To delete them, run `make prune` after a `make download`: it lists the files `bandersnatch verify --delete` would remove, and `make prune CONFIRM=1` deletes them.
It needs the JSON metadata that `json = true` in `bandersnatch.conf` saves during sync, so the first sync after switching it on must finish before pruning.

If you want to clean downloaded packages, run the following command:

```bash
make clean-packages
```

## 1. Compile package dependencies

1. Create a text file called `allow_list.in` and list the packages you want to resolve the dependencies for. Each package should be listed on a separate line.
2. Open a terminal or command prompt, navigate to the directory containing `allow_list.in`, and run the following command:

```bash
pip-compile --no-annotate --output-file=dependencies.txt allow_list.in
```

This command will perform a dry run of the pip-compile command while specifying the allow_list.in file as input. 

## 2. Mirror packages

Create template config file:

```bash
rm bandersnatch.conf
docker run -it -v ./:/data/ pypa/bandersnatch bandersnatch -c /data/bandersnatch.conf.example mirror
```

Then modify the data directory and update the package allowlist in the `bandersnatch.conf`:

```bash
sed -E -n '/^#/d; s/==.*//p' dependencies.txt | sort -iu

>bandersnatch.conf \
cat<<EOF
$(sed -n -e '/\[plugins\]/,$!p' bandersnatch.conf.example | sed -E 's#^(directory = ).+#\1\/data\/pypi#g')
[plugins]
enabled =
    project_requirements
    exclude_platform
    latest_release
[blocklist]
platforms =
    windows
    macos
    freebsd
    py2.4
    py2.5
    py2.6
    py2.7
    py3.1
    py3.2
    py3.3
    py3.4
    py3.5
    py3.6
    py3.7
    py3.8
    py3.9
    py3.10
    py3.11
[latest_release]
keep = 3
[allowlist]
requirements_path = /data
requirements =
    dependencies*.txt
EOF
```

Download packages:

```bash
docker run -it \
  -v ./bandersnatch.conf:/data/bandersnatch.conf:ro \
  -v ./dependencies.txt:/data/dependencies.txt:ro \
  -v ./pypi:/data/pypi/ \
  pypa/bandersnatch bandersnatch -c /data/bandersnatch.conf mirror
```

## References

- https://github.com/jazzband/pip-tools
- https://bandersnatch.readthedocs.io/en/latest/filtering_configuration.html#allowlist-blocklist-filtering-settings
- https://github.com/benjaminsingleton/bandersnatch-docker
