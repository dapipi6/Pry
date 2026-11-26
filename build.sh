
set -euo pipefail

cd "$(dirname "$0")"

mkdir -p build
cd build

if [ ! -f libpry_ffi.a ]; then
  if ! command -v cmake >/dev/null 2>&1; then
    echo "error: cmake not found"
    exit 1
  fi
  cmake .. -DCMAKE_BUILD_TYPE=Release
  cmake --build . -j
fi

cd ..
mkdir -p build/libs
for f in libpry_bridge.a pry_bridge.lib; do
  if [ -f "build/$f" ]; then
    cp "build/$f" build/libs/
  fi
done

if [ -d crates ]; then
  echo "build: rust crates ready under crates/target/release"
fi

echo "build: c bridge ready under build/libs"
