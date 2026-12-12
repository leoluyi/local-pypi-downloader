docker run -it \
  -v "$(pwd)"/bandersnatch.conf:/data/bandersnatch.conf:ro \
  -v "$(pwd)"/mirror-requirements.txt:/data/mirror-requirements.txt:ro \
  -v "$(dirname "$(pwd)")"/nginx/data/pypi:/data/pypi/ \
  pypa/bandersnatch bandersnatch -c /data/bandersnatch.conf mirror --force-check
