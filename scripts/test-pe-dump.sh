#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
pe_dump=${1:-"$root/build/pe-dump"}
tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT HUP INT TERM

"$root/scripts/build-hello-pe.sh" "$tmpdir/hello.exe"
output=$("$pe_dump" "$tmpdir/hello.exe")
printf '%s\n' "$output"

printf '%s\n' "$output" | grep -Fqx 'PE32+ AMD64'
printf '%s\n' "$output" | grep -Fq 'GetStdHandle'
printf '%s\n' "$output" | grep -Fq 'WriteFile'
printf '%s\n' "$output" | grep -Fq 'ExitProcess'
