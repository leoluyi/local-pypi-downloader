docker run -it \
  -v ./bandersnatch.conf:/data/bandersnatch.conf:ro \
  -v ./dependencies-base.txt:/data/dependencies-base.txt:ro \
  -v ./dependencies.txt:/data/dependencies.txt:ro \
  -v "$(dirname "$(pwd)")"/nginx/data/pypi:/data/pypi/ \
  pypa/bandersnatch bandersnatch -c /data/bandersnatch.conf mirror --force-check
