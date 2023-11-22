#!/usr/bin/env bash

set -e

>bandersnatch.conf cat<<EOF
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
[latest_release]
keep = 5
[allowlist]
requirements_path = /data
requirements =
    dependencies*.txt
EOF
