/* SPDX-License-Identifier: 0BSD */
#ifndef NTCOMPAT_PE_PARSE_H
#define NTCOMPAT_PE_PARSE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct nt_pe_image {
    const uint8_t *bytes;
    size_t size;
    uint16_t number_of_sections;
    uint16_t optional_header_size;
    uint16_t coff_characteristics;
    uint32_t section_table_offset;
    uint32_t entry_point_rva;
    uint64_t image_base;
    uint32_t section_alignment;
    uint32_t file_alignment;
    uint32_t size_of_image;
    uint32_t size_of_headers;
    uint32_t number_of_data_directories;
    uint32_t import_rva;
    uint32_t import_size;
};

struct nt_pe_section {
    char name[9];
    uint32_t virtual_size;
    uint32_t virtual_address;
    uint32_t raw_size;
    uint32_t raw_offset;
    uint32_t characteristics;
};

struct nt_pe_import {
    const char *dll_name;
    size_t dll_name_length;
    const char *name;
    size_t name_length;
    uint16_t ordinal;
    bool by_ordinal;
};

typedef void (*nt_pe_import_callback)(const struct nt_pe_import *entry,
                                     void *context);

bool nt_pe_parse_image(const uint8_t *bytes, size_t size,
                       struct nt_pe_image *image, char *error,
                       size_t error_size);
bool nt_pe_get_section(const struct nt_pe_image *image, uint16_t index,
                       struct nt_pe_section *section);
bool nt_pe_visit_imports(const struct nt_pe_image *image,
                         nt_pe_import_callback callback, void *context,
                         char *error, size_t error_size);

#endif
