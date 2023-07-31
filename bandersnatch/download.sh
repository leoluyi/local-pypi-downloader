docker run -it \
  -v ./bandersnatch.conf:/data/bandersnatch.conf:ro \
  -v ./dependencies.txt:/data/dependencies.txt:ro \
  -v ./pypi:/data/pypi/ \
  pypa/bandersnatch bandersnatch -c /data/bandersnatch.conf mirror
