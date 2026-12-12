# Glossary

**Malicious package（惡意套件）**: A release that an advisory database reports as intentionally harmful, for example a typosquat or a release with injected malware.
Finding one stops the whole download.

**Vulnerability（漏洞）**: A known security flaw in a legitimate release, published as an advisory.
Vulnerabilities are reported, not blocked.

**Security scan（安全掃描）**: Checking every release the mirror will download against advisory databases, before anything is downloaded.
That is each package's locked version plus its newest releases, as listed in `bandersnatch/mirror-requirements.txt`.

**Mirror-only package（只鏡像套件）**: A package listed in `bandersnatch/mirror_only.in`, mirrored and scanned as written but left out of dependency resolution, so its dependencies are neither resolved nor checked.
It is for packages with no wheel for the target Python, which the wheels-only resolution cannot lock.

**Locked version（鎖定版本）**: The `==` version `uv pip compile` chose for a package in `bandersnatch/dependencies.txt`.
It is always mirrored, so installing the resolved set from the mirror works.

**PYTHON_VERSION（目標 Python 最低版本）**: The lowest Python version the mirror's users run, given to `make build-dependencies`.
The resolved `dependencies.txt` works on that version and every newer one; it is required because a wrong value silently resolves to old package versions.
