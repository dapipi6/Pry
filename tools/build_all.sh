#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

mkdir -p build

if command -v cargo >/dev/null 2>&1; then
  (cd crates && cargo build --release)
  for f in libpry_ffi.a pry_ffi.lib; do
    if [ -f "crates/target/release/$f" ]; then
      cp "crates/target/release/$f" build/
    fi
  done
else
  echo "cargo not found; skipping rust build"
fi

if command -v cmake >/dev/null 2>&1; then
  (cd build && cmake .. -DCMAKE_BUILD_TYPE=Release && cmake --build . -j)
else
  echo "cmake not found; skipping c bridge build"
fi

if command -v go >/dev/null 2>&1; then
  CGO_ENABLED=1 go build -o go-client/cmd/pry/pry ./go-client/cmd/pry
  echo "go binary at go-client/cmd/pry/pry"
else
  echo "go not found; skipping go build"
fi
