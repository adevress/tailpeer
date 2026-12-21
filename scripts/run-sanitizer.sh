#!/usr/bin/env bash
set -euo pipefail

kind="${1:-address}"
case "${kind}" in
  address)
    option="-DTAILPEER_SANITIZER_ADDRESS=ON -DDOJIO_SANITIZER_ADDRESS=ON"
    build_dir="build-asan"
    ;;
  undefined)
    option="-DTAILPEER_SANITIZER_UNDEFINED=ON -DDOJIO_SANITIZER_UNDEFINED=ON"
    build_dir="build-ubsan"
    ;;
  memory)
    option="-DTAILPEER_SANITIZER_MEMORY=ON -DDOJIO_SANITIZER_MEMORY=ON"
    build_dir="build-msan"
    ;;
  thread)
    option="-DTAILPEER_SANITIZER_THREAD=ON"
    build_dir="build-tsan"
    ;;
  *)
    echo "usage: $0 {address|undefined|memory|thread}" >&2
    exit 2
    ;;
esac

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${root}"

# shellcheck disable=SC2086
cmake -S . -B "${build_dir}" -G Ninja -DCMAKE_BUILD_TYPE=Debug -DTAILPEER_LTO=OFF ${option}
cmake --build "${build_dir}" --parallel
ctest --test-dir "${build_dir}" --output-on-failure
