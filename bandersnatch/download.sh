docker run -it \
  -v "$(pwd)"/bandersnatch.conf:/data/bandersnatch.conf:ro \
  -v "$(pwd)"/dependencies-base.txt:/data/dependencies-base.txt:ro \
  -v "$(pwd)"/dependencies.txt:/data/dependencies.txt:ro \
  -v "$(dirname "$(pwd)")"/nginx/data/pypi:/data/pypi/ \
  pypa/bandersnatch bandersnatch -c /data/bandersnatch.conf mirror --force-check
