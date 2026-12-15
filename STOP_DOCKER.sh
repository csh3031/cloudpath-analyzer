#!/bin/sh
set -eu
cloudpath_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$cloudpath_dir"
exec docker compose -p cloudpath-r6-public -f compose.release.yaml down
