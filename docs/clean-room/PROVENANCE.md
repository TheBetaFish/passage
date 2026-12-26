# Provenance

| Function or component | Public documentation basis |
| --- | --- |
| `nt_pe_parse_image`, `nt_pe_get_section` | Microsoft Learn, “PE Format”: “The MS-DOS Stub,” “COFF File Header (Object and Image),” “Optional Header (Image Only),” and “Section Table (Section Headers).” |
| `map_rva`, `nt_pe_visit_imports` | Microsoft Learn, “PE Format”: “RVA,” “The `.idata` Section,” and “Import Lookup Table.” |
| `pe-dump` file input and command-line output | `docs/design/pe-dump.md`, M0 tool contract; no Windows behavior is inferred. |
| Unit-test PE fixture | Microsoft Learn, “PE Format”: “COFF File Header (Object and Image),” “Optional Header (Image Only),” “Section Table (Section Headers),” and “The `.idata` Section.” |
| M0 Windows import sample | Microsoft Learn, `GetStdHandle`, `WriteFile`, and `ExitProcess` API documentation; used only to declare and call those APIs in a test executable. |
