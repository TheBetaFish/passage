# M0 PE inspection tool

`pe-dump` is a read-only command-line tool for inspecting AMD64 PE32+ images.
It reads the DOS header, PE signature, COFF header, optional header, section
table, and import directory from a file and prints their documented fields.
It does not map an image, relocate it, resolve imports, or execute code.

Parsing is kept independent of the host operating system. All reads are checked
against the input length, and an RVA is translated to a file offset only when
the requested bytes are present in headers or a section's raw data. The import
directory and thunk arrays must have terminating entries within their declared
file-backed data. Malformed or unsupported images produce an error and a
nonzero exit status.

The parser accepts only AMD64 PE32+ images. Import entries are reported by
name or ordinal; no Windows APIs or external PE libraries are used.

Build and run the unit tests with:

```sh
cmake -S . -B /tmp/ntcompat-build -DNTCOMPAT_ENABLE_SANITIZERS=ON
cmake --build /tmp/ntcompat-build
ctest --test-dir /tmp/ntcompat-build --output-on-failure
```

Reference: Microsoft Learn, “PE Format,” sections “The MS-DOS Stub,”
“COFF File Header (Object and Image),” “Optional Header (Image Only),”
“Section Table (Section Headers),” and “The .idata Section.”
