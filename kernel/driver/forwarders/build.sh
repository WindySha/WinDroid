#!/usr/bin/env bash
# build.sh OUT: the 17 DLLs of make.py, for Windows\SysArm32\forwarders. In them are the table of forwards, a version, and a
# few functions that return a constant. The same input gives the same files (/Brepro). left-out.txt lists what is not
# there, added.txt what is there and is no forward of the original.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; W="${W:-$(cd "$HERE/../../.." && pwd)}"; ROOT="${ROOT:-$W/work/rootfs/core/c}"
LLVM="${LLVM:-/opt/homebrew/opt/llvm@22/bin}" LLD="${LLD:-/opt/homebrew/opt/lld@22/bin}"
O="$(mktemp -d)"; trap 'rm -rf "$O"' EXIT
mkdir -p "$1"
python3 "$HERE/make.py" "$ROOT/Windows" "$O"
for def in "$O"/*.def; do
    n="${def%.def}"
    "$LLVM/clang" --target=thumbv7-pc-windows-msvc -c "$n.s" -o "$n.obj"
    "$LLVM/llvm-rc" /nologo /fo "$n.res" "$n.rc"
    "$LLD/lld-link" /nologo /machine:arm /dll /noentry /nodefaultlib /Brepro /subsystem:windows,6.02 "/def:$def" "/out:$n.dll" "$n.obj" "$n.res"
done
python3 "$HERE/make.py" "$ROOT/Windows" "$O" check
# These additions preserve the generated compatibility DLLs' original export ordinals.
# The tested output uses the NDK r28c LLVM 19 linker and assembler. The Windows
# baseline DLLs above are still verified against their original exports first.
COMPAT_LLVM="${COMPAT_LLVM:-${ANDROID_NDK_HOME:-}/toolchains/llvm/prebuilt/linux-x86_64/bin}"
[[ -x "$COMPAT_LLVM/clang" && -x "$COMPAT_LLVM/lld-link" ]] || {
  echo "Set COMPAT_LLVM to the NDK r28c LLVM bin directory" >&2
  exit 1
}
python3 "$HERE/patch_gecko_forwarders.py" "$O" "$O/gecko" "$COMPAT_LLVM"
cp "$O/gecko/"*.dll "$O/"
cp "$O"/*.dll "$O/left-out.txt" "$O/added.txt" "$1/"
