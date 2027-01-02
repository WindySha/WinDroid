#!/usr/bin/env bash
# Host-only test of the software BC decoder and format mapping. Point VULKAN_HEADERS
# at a Vulkan-Headers checkout or set it to a directory containing vulkan/vulkan.h.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
inc=()
if [[ -n "${VULKAN_HEADERS:-}" ]]; then
    dir="$VULKAN_HEADERS"
    [[ ! -f "$dir/include/vulkan/vulkan.h" ]] || dir="$dir/include"
    inc=(-I"$dir")
fi
"${CXX:-c++}" -std=c++20 -O1 -g -Wall -Wextra "${inc[@]}" ${CXXFLAGS:-} \
    "$HERE/bc_decode_host.cpp" "$HERE/../../driver/gpu/bptc.cpp" -o "$TMP/bc_decode_host"
"$TMP/bc_decode_host"
