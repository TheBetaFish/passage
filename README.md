# ntcompat

A clean-room Windows compatibility layer for Linux and FreeBSD.

The current milestone is M0: `pe-dump` inspects AMD64 PE32+ files without
loading or executing them. See [the milestone list](docs/milestones.md), the
[M0 design](docs/design/pe-dump.md), and the
[clean-room references](docs/clean-room/SOURCES.md).

## Status and limitations

This project is written mostly by AI. Clean-room provenance is tracked on a
best-effort basis, not guaranteed. The project is early and incomplete; M0 only
inspects PE32+ files and does not run Windows programs.
