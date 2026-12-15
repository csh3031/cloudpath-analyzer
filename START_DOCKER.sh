#!/bin/sh
set -eu
cloudpath_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$cloudpath_dir"
exec python3 -B tools/run_docker_release.py start "$@"
