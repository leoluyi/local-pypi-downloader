#!/usr/bin/env bash

# https://stackoverflow.com/a/62638388/3744499
read -ra packages <<<"${1}"

docker run -it \
  -v "$(pwd)"/bandersnatch/bandersnatch-all.conf:/data/bandersnatch.conf:ro \
  -v "$(pwd)"/nginx/data/pypi:/data/pypi/ \
  pypa/bandersnatch \
  bandersnatch -c /data/bandersnatch.conf sync "${packages[@]}"
