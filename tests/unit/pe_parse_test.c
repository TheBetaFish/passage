/* SPDX-License-Identifier: 0BSD */
#include "ntcompat/pe_format.h"
#include "ntcompat/pe_parse.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FILE_SIZE 0x600U
#define PE_OFFSET 0x80U
#define OPTIONAL_OFFSET (PE_OFFSET + 4U + NT_PE_COFF_HEADER_SIZE)
#define SECTION_OFFSET (OPTIONAL_OFFSET + 240U)

static uint8_t file_bytes[FILE_SIZE];
static unsigned int imports_seen;
static bool saw_name;
static bool saw_ordinal;

static void write_u16(size_t offset, uint16_t value)
{
    file_bytes[offset] = (uint8_t)value;
    file_bytes[offset + 1U] = (uint8_t)(value >> 8);
}

static void write_u32(size_t offset, uint32_t value)
{
    file_bytes[offset] = (uint8_t)value;
    file_bytes[offset + 1U] = (uint8_t)(value >> 8);
    file_bytes[offset + 2U] = (uint8_t)(value >> 16);
    file_bytes[offset + 3U] = (uint8_t)(value >> 24);
}

static void write_u64(size_t offset, uint64_t value)
{
    write_u32(offset, (uint32_t)value);
    write_u32(offset + 4U, (uint32_t)(value >> 32));
}

/* The PE Format header and import-directory sections define this test image. */
static void make_test_image(void)
{
    memset(file_bytes, 0, sizeof(file_bytes));
    write_u16(0, UINT16_C(0x5a4d));
    write_u32(0x3c, PE_OFFSET);
    write_u32(PE_OFFSET, NT_PE_SIGNATURE);
    write_u16(PE_OFFSET + 4U, NT_PE_MACHINE_AMD64);
    write_u16(PE_OFFSET + 6U, 1U);
    write_u16(PE_OFFSET + 20U, 240U);
    write_u16(OPTIONAL_OFFSET, NT_PE_OPTIONAL_MAGIC_PE32_PLUS);
    write_u32(OPTIONAL_OFFSET + 16U, 0x1000U);
    write_u64(OPTIONAL_OFFSET + 24U, UINT64_C(0x140000000));
    write_u32(OPTIONAL_OFFSET + 32U, 0x1000U);
    write_u32(OPTIONAL_OFFSET + 36U, 0x200U);
    write_u32(OPTIONAL_OFFSET + 60U, 0x200U);
    write_u32(OPTIONAL_OFFSET + 108U, 16U);
    write_u32(OPTIONAL_OFFSET + NT_PE_DATA_DIRECTORY_OFFSET + 8U,
              0x1000U);
    write_u32(OPTIONAL_OFFSET + NT_PE_DATA_DIRECTORY_OFFSET + 12U, 40U);

    memcpy(file_bytes + SECTION_OFFSET, ".rdata", 6U);
    write_u32(SECTION_OFFSET + 8U, 0x400U);
    write_u32(SECTION_OFFSET + 12U, 0x1000U);
    write_u32(SECTION_OFFSET + 16U, 0x400U);
    write_u32(SECTION_OFFSET + 20U, 0x200U);
    write_u32(SECTION_OFFSET + 36U, UINT32_C(0x40000040));

    write_u32(0x200U, 0x1050U);
    write_u32(0x20cU, 0x1040U);
    write_u32(0x210U, 0x1050U);
    memcpy(file_bytes + 0x240U, "KERNEL32.dll", 13U);
    write_u64(0x250U, 0x1080U);
    write_u64(0x258U, NT_PE_ORDINAL_FLAG64 | 7U);
    write_u64(0x260U, 0U);
    write_u16(0x280U, 3U);
    memcpy(file_bytes + 0x282U, "ExitProcess", 12U);
}

static void record_import(const struct nt_pe_import *entry, void *context)
{
    (void)context;
    ++imports_seen;
    if (entry->dll_name_length == 12U &&
        memcmp(entry->dll_name, "KERNEL32.dll", 12U) == 0 &&
        !entry->by_ordinal && entry->name_length == 11U &&
        memcmp(entry->name, "ExitProcess", 11U) == 0) {
        saw_name = true;
    }
    if (entry->by_ordinal && entry->ordinal == 7U) {
        saw_ordinal = true;
    }
}

static int fail(const char *message)
{
    (void)fprintf(stderr, "pe-parse-tests: %s\n", message);
    return EXIT_FAILURE;
}

/* The PE Format “PE Signature” and optional-header validation define rejects. */
int main(void)
{
    struct nt_pe_image image;
    struct nt_pe_section section;
    char error[128];

    make_test_image();
    if (!nt_pe_parse_image(file_bytes, sizeof(file_bytes), &image, error,
                           sizeof(error))) {
        return fail(error);
    }
    if (image.entry_point_rva != 0x1000U ||
        image.image_base != UINT64_C(0x140000000) ||
        image.number_of_sections != 1U) {
        return fail("parsed header fields do not match fixture");
    }
    if (!nt_pe_get_section(&image, 0U, &section) ||
        strcmp(section.name, ".rdata") != 0 ||
        section.virtual_address != 0x1000U ||
        section.raw_offset != 0x200U) {
        return fail("parsed section fields do not match fixture");
    }
    imports_seen = 0;
    saw_name = false;
    saw_ordinal = false;
    if (!nt_pe_visit_imports(&image, record_import, NULL, error,
                             sizeof(error))) {
        return fail(error);
    }
    if (imports_seen != 2U || !saw_name || !saw_ordinal) {
        return fail("named and ordinal imports were not parsed");
    }

    make_test_image();
    write_u16(OPTIONAL_OFFSET, UINT16_C(0x010b));
    if (nt_pe_parse_image(file_bytes, sizeof(file_bytes), &image, error,
                          sizeof(error))) {
        return fail("accepted PE32 instead of PE32+");
    }
    make_test_image();
    write_u32(OPTIONAL_OFFSET + 108U, 17U);
    if (nt_pe_parse_image(file_bytes, sizeof(file_bytes), &image, error,
                          sizeof(error))) {
        return fail("accepted a data-directory count beyond the optional header");
    }
    make_test_image();
    if (nt_pe_parse_image(file_bytes, SECTION_OFFSET + 1U, &image, error,
                          sizeof(error))) {
        return fail("accepted a truncated section table");
    }
    make_test_image();
    write_u32(SECTION_OFFSET + 20U, 0x5f0U);
    if (nt_pe_parse_image(file_bytes, sizeof(file_bytes), &image, error,
                          sizeof(error))) {
        return fail("accepted section data beyond end of file");
    }
    make_test_image();
    if (!nt_pe_parse_image(file_bytes, sizeof(file_bytes), &image, error,
                           sizeof(error))) {
        return fail(error);
    }
    image.import_rva = 0x7000U;
    if (nt_pe_visit_imports(&image, record_import, NULL, error,
                            sizeof(error))) {
        return fail("accepted an import directory outside file-backed sections");
    }
    make_test_image();
    if (!nt_pe_parse_image(file_bytes, sizeof(file_bytes), &image, error,
                           sizeof(error))) {
        return fail(error);
    }
    image.import_size = 19U;
    if (nt_pe_visit_imports(&image, record_import, NULL, error,
                            sizeof(error))) {
        return fail("accepted an import directory smaller than one descriptor");
    }
    make_test_image();
    if (!nt_pe_parse_image(file_bytes, sizeof(file_bytes), &image, error,
                           sizeof(error))) {
        return fail(error);
    }
    write_u64(0x258U, NT_PE_ORDINAL_FLAG64 | UINT64_C(0x10007));
    if (nt_pe_visit_imports(&image, record_import, NULL, error,
                            sizeof(error))) {
        return fail("accepted reserved bits in an import ordinal");
    }
    return EXIT_SUCCESS;
}
