#!/usr/bin/env bash

set -e

>bandersnatch.conf cat<<EOF
$(sed -n -e '/\[plugins\]/,$!p' bandersnatch.conf.example | sed -E -e 's#^(directory = ).+#\1\/data\/pypi#g' -e 's#^json = false#; bandersnatch verify --delete (make prune) needs the saved JSON metadata\njson = true#')
[plugins]
enabled =
    project_requirements
    project_requirements_pinned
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
; Every project in mirror-requirements.txt is pinned, so latest_release never runs:
; scan.py reads keep and writes the newest releases as ==pins next to the locked version.
[latest_release]
keep = 1
[allowlist]
requirements_path = /data
requirements =
    mirror-requirements.txt
EOF
