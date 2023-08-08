docker run -it \
  -v ./bandersnatch/bandersnatch-all.conf:/data/bandersnatch.conf:ro \
  -v ./nginx/data/pypi:/data/pypi/ \
  pypa/bandersnatch \
  bandersnatch -c /data/bandersnatch.conf
