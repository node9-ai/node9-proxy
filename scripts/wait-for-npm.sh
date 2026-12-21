#!/usr/bin/env bash
# Wait until npm can install a version that was just published.
#
#   scripts/wait-for-npm.sh @node9/proxy 2.98.0
#
# npm accepts a publish minutes before it serves it: the version is listed
# later, and its file later still (ten minutes for 2.98.0). A package that pins
# that version must not go out before then, or installing it fails for everyone.
set -euo pipefail

NAME=$1
VERSION=$2
REGISTRY=${NPM_REGISTRY_URL:-https://registry.npmjs.org}
MAX_SECONDS=${WAIT_FOR_NPM_SECONDS:-1500}
PAUSE=${WAIT_FOR_NPM_PAUSE:-15}

status() { curl -s -o /dev/null -m 20 -w '%{http_code}' "$1" || true; }

listed=''
file=''
while :; do
  listed=$(status "$REGISTRY/$NAME/$VERSION")
  file=$(status "$REGISTRY/$NAME/-/${NAME##*/}-$VERSION.tgz")
  if [ "$listed" = 200 ] && [ "$file" = 200 ]; then
    echo "$NAME@$VERSION can be installed (after ${SECONDS}s)"
    exit 0
  fi
  if [ "$SECONDS" -ge "$MAX_SECONDS" ]; then
    echo "::error::$NAME@$VERSION is still not on npm after ${SECONDS}s (version: $listed, file: $file)." >&2
    echo "Nothing that depends on it was published. Re-run this job when it is." >&2
    exit 1
  fi
  echo "waiting for $NAME@$VERSION (version: $listed, file: $file)"
  sleep "$PAUSE"
done
