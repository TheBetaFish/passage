#!/usr/bin/env python3
"""Check the repository's 0BSD notice and C source/header SPDX identifiers."""

from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parent.parent
EXPECTED_HEADER = "/* SPDX-License-Identifier: 0BSD */"


def main():
    errors = []
    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    if "SPDX-License-Identifier: 0BSD" not in license_text:
        errors.append("LICENSE is missing the 0BSD SPDX identifier")
    if "Copyright (c)" not in license_text:
        errors.append("LICENSE is missing a copyright line")
    if "Permission to use, copy, modify, and/or distribute this software" not in license_text:
        errors.append("LICENSE is missing the 0BSD permission text")

    source_files = (
        path
        for path in ROOT.rglob("*")
        if path.is_file()
        and path.suffix in {".c", ".h"}
        and ".git" not in path.relative_to(ROOT).parts
    )
    for path in sorted(source_files):
        with path.open("r", encoding="utf-8") as source:
            first_line = source.readline().rstrip("\r\n")
        if first_line != EXPECTED_HEADER:
            errors.append(
                f"{path.relative_to(ROOT)}: first line must be {EXPECTED_HEADER}"
            )

    if errors:
        for error in errors:
            print(f"license check: {error}", file=sys.stderr)
        return 1
    print("license check: LICENSE and all C source/header SPDX tags are valid")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
