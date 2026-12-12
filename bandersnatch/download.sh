# -it only when attached to a terminal both ways: agents, CI and `> log &` runs would hang or stop on SIGTTIN
docker run $([ -t 0 ] && [ -t 1 ] && echo -it) \
  -v "$(pwd)"/bandersnatch.conf:/data/bandersnatch.conf:ro \
  -v "$(pwd)"/mirror-requirements.txt:/data/mirror-requirements.txt:ro \
  -v "$(dirname "$(pwd)")"/nginx/data/pypi:/data/pypi/ \
  "${BANDERSNATCH_IMAGE:?run it through make download}" bandersnatch -c /data/bandersnatch.conf mirror --force-check
