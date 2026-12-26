#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compiler=${MINGW_CC:-x86_64-w64-mingw32-gcc}

if [ "$#" -ne 1 ]; then
    echo "usage: $0 <output.exe>" >&2
    exit 2
fi
if ! command -v "$compiler" >/dev/null 2>&1; then
    echo "build-hello-pe: MinGW-w64 compiler not found: $compiler" >&2
    exit 1
fi

"$compiler" -nostdlib -ffreestanding -e entry \
    "$root/tests/pe/hello.c" -lkernel32 -o "$1"
