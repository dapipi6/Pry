#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [ ! -x go-client/cmd/pry/pry ]; then
  echo "error: pry binary not built, run tools/build_all.sh first"
  exit 1
fi
go-client/cmd/pry/pry -protocol http2 -version 0.9 -interactions examples/scan/sample_interactions.json
