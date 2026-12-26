# Project rules

- Implement one milestone at a time; M0 is inspection only and must not execute
  PE files.
- Keep all project code under the 0BSD license. Every C source and header starts
  with `/* SPDX-License-Identifier: 0BSD */`.
- Work from public documentation listed in `docs/clean-room/SOURCES.md`.
  Do not use code or implementation details from Wine, ReactOS, LiberNT,
  Darling, or leaked or proprietary Windows source.
- Define PE structures and constants in this project. Do not include Microsoft
  SDK or WDK headers.
- For each non-trivial function, cite its public documentation basis in a
  source comment and in `docs/clean-room/PROVENANCE.md`.
- Use C11, keep the code simple, and build with `-Wall -Wextra -Werror`.
- Keep operating-system-specific code under `src/platform/<os>/`.
- Keep third-party code out unless its permissive license is recorded in
  `third_party/LICENSES.md`.
