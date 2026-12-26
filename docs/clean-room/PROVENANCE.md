# Provenance

| Function or component | Public documentation basis |
| --- | --- |
| M0 PE header, optional header, and section parsing | Microsoft Learn, “PE Format”: “The MS-DOS Stub,” “COFF File Header (Object and Image),” “Optional Header (Image Only),” and “Section Table (Section Headers).” |
| M0 RVA-to-file translation and import enumeration | Microsoft Learn, “PE Format”: “RVA,” “The `.idata` Section,” and “Import Lookup Table.” |
| `pe-dump` command-line output | `docs/design/pe-dump.md`, M0 tool contract; no Windows behavior is inferred. |
