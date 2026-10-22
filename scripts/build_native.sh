#!/usr/bin/env bash
# Builds the optional C++ acceleration library into src/dft/native/.
# DFT works without it (pure-Python fallbacks); `dft info` shows whether it is loaded.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
build="$here/native/cpp/build"
cmake -S "$here/native/cpp" -B "$build" -DCMAKE_BUILD_TYPE=Release
cmake --build "$build" --config Release
echo "built: $(ls "$here"/src/dft/native/*dft_native* 2>/dev/null)"
