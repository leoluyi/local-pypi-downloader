# Glossary

**Malicious package（惡意套件）**: A release that an advisory database reports as intentionally harmful, for example a typosquat or a release with injected malware.
Finding one stops the whole download.

**Vulnerability（漏洞）**: A known security flaw in a legitimate release, published as an advisory.
Vulnerabilities are reported, not blocked.

**Security scan（安全掃描）**: Checking every release the mirror will download against advisory databases, before anything is downloaded.
That is each package's locked version plus its newest releases, as listed in `bandersnatch/mirror-requirements.txt`.

**Locked version（鎖定版本）**: The `==` version `uv pip compile` chose for a package in `bandersnatch/dependencies.txt`.
It is always mirrored, so installing the resolved set from the mirror works.
