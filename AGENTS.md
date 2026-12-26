# Project: ntcompat — a clean-room Windows compatibility layer for Linux and FreeBSD

## Goal
Run unmodified 64-bit Windows programs (console apps first, GUI much later) on
Linux and FreeBSD (x86_64) by loading PE32+ executables and implementing the
Windows API in user space. Linux is the development platform; FreeBSD must keep
building from milestone M1 onward.

## Hard rules (never break these)
1. License: all code is 0BSD. Every source file starts with
   `/* SPDX-License-Identifier: 0BSD */`.
2. Clean room: do NOT use, copy, paraphrase, or recall code from Wine, ReactOS,
   LiberNT, Darling, or any leaked or proprietary Windows source. If what you are
   writing starts to resemble code from those projects, stop and rewrite it from
   the documentation instead.
3. No Microsoft SDK/WDK headers or other proprietary files in the repo. Define all
   Windows types and constants ourselves from public documentation.
4. Allowed references: Microsoft Learn API documentation (for contracts and
   documented behavior), the public PE/COFF specification, the Microsoft x64
   calling convention docs, Linux and FreeBSD man pages and kernel docs, and
   black-box behavior tests using our own test programs.
5. Provenance: for every non-trivial function, add a comment naming the doc page
   or spec section it is based on, and add a line to
   docs/clean-room/PROVENANCE.md.
6. Third-party code only if permissively licensed (MIT/BSD/ISC/Apache-2.0/zlib),
   and only if listed in third_party/LICENSES.md with its SPDX id.
   No GPL or LGPL code, ever.

## Language and style
- C11, no C++. Build with -Wall -Wextra -Werror. Run tests under ASan and UBSan.
- The maintainer is learning C: write simple, readable code, comment the "why",
  avoid clever macros and pointer tricks, and explain anything non-obvious.
- OS-specific code lives only in src/platform/<os>/.

## Architecture
In-process model: a host program (`ntrun`) loads the PE image, builds a minimal
process environment (PEB/TEB-like structures), and resolves the PE's imports to
our own implementations of ntdll/kernel32 functions.

Technical notes:
- Windows x64 uses the Microsoft x64 calling convention: mark every exported API
  function with `__attribute__((ms_abi))`.
- Stack must be 16-byte aligned, with 32 bytes of shadow space before calls.
- Windows code reaches the TEB through the `gs` register, so the loader must set
  the gs base (Linux: arch_prctl; FreeBSD: sysarch). Don't touch fs (libc uses it).
- Keep the object manager (handles, events, mutexes, files, threads) behind a
  clean interface so it can later move into a separate server process.

## Repository layout
```
ntcompat/
├── LICENSE                     # 0BSD
├── README.md
├── AGENTS.md                   # this file
├── CMakeLists.txt
├── docs/
│   ├── design/                 # one design note per subsystem
│   ├── clean-room/
│   │   ├── SOURCES.md          # approved references
│   │   └── PROVENANCE.md       # which doc each function came from
│   └── milestones.md
├── include/ntcompat/           # OUR OWN type/constant definitions
│   ├── nt_types.h
│   ├── nt_status.h
│   └── pe_format.h
├── src/
│   ├── loader/                 # pe_parse.c, pe_map.c, pe_reloc.c, pe_imports.c
│   ├── ntdll/                  # Nt* API: memory, files, sync, threads
│   ├── kernel32/               # kernel32/kernelbase subset built on ntdll
│   ├── objects/                # handle table, object manager
│   ├── fs/                     # path translation (C:\ -> host dirs)
│   ├── registry/               # minimal registry
│   ├── platform/
│   │   ├── common/
│   │   ├── linux/
│   │   └── freebsd/
│   └── host/                   # ntrun main(), environment setup
├── tools/                      # pe-dump, stub-gen
├── tests/
│   ├── unit/
│   ├── pe/                     # test program SOURCE only (built with a cross compiler)
│   └── integration/
├── scripts/                    # SPDX header check, build helpers
└── third_party/
    └── LICENSES.md             # empty by default
```

## Milestones (work on ONE at a time; do not start the next until I say so)
- M0: `tools/pe-dump` parses a PE32+ file and prints headers, sections, and the
  import table. No execution. Unit tests with tiny sample files.
- M1: Loader. Map sections, apply base relocations, resolve imports to a stub
  table that prints "[STUB] name called" and aborts.
- M2: Run a tiny console `hello.exe` that uses only GetStdHandle, WriteFile, and
  ExitProcess, with real implementations on the platform layer.
- M3: Object manager and handles; events, mutexes, threads, TLS.
- M4: Virtual memory and file APIs; path translation; environment and command line.
- M5: Minimal registry and more console-app APIs.
- Later (out of scope for now): windowing, graphics, services, drivers.

## How to work with me
1. Before coding a milestone, propose a short plan and update docs/design/.
2. Make small changes, each with tests and a short plain-English explanation.
3. If a behavior is not documented, say so and ask me. Do not guess from memory of
   other implementations.
4. If you are unsure about the license or origin of anything, stop and ask.
