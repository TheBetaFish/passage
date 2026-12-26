/* SPDX-License-Identifier: 0BSD */
#include "ntcompat/pe_format.h"
#include "ntcompat/pe_parse.h"

#include <stdio.h>
#include <stdlib.h>

/* File input follows the command contract in docs/design/pe-dump.md. */
static bool read_file(const char *path, uint8_t **bytes, size_t *size)
{
    FILE *file = fopen(path, "rb");
    long file_size;
    uint8_t *buffer;

    if (file == NULL) {
        (void)fprintf(stderr, "pe-dump: cannot open '%s'\n", path);
        return false;
    }
    if (fseek(file, 0, SEEK_END) != 0 || (file_size = ftell(file)) < 0 ||
        fseek(file, 0, SEEK_SET) != 0) {
        (void)fprintf(stderr, "pe-dump: cannot determine file size\n");
        (void)fclose(file);
        return false;
    }
    buffer = malloc(file_size == 0 ? 1U : (size_t)file_size);
    if (buffer == NULL) {
        (void)fprintf(stderr, "pe-dump: out of memory\n");
        (void)fclose(file);
        return false;
    }
    if (fread(buffer, 1U, (size_t)file_size, file) != (size_t)file_size) {
        (void)fprintf(stderr, "pe-dump: failed to read file\n");
        free(buffer);
        (void)fclose(file);
        return false;
    }
    if (fclose(file) != 0) {
        (void)fprintf(stderr, "pe-dump: failed to close file\n");
        free(buffer);
        return false;
    }
    *bytes = buffer;
    *size = (size_t)file_size;
    return true;
}

static void print_text(const char *text, size_t length)
{
    size_t i;

    for (i = 0; i < length; ++i) {
        unsigned char character = (unsigned char)text[i];
        if (character >= 0x20U && character <= 0x7eU &&
            character != (unsigned char)'\\') {
            (void)putchar(character);
        } else {
            (void)printf("\\x%02x", (unsigned int)character);
        }
    }
}

static void print_import(const struct nt_pe_import *entry, void *context)
{
    (void)context;
    (void)printf("  ");
    print_text(entry->dll_name, entry->dll_name_length);
    (void)printf("! ");
    if (entry->by_ordinal) {
        (void)printf("#%u\n", (unsigned int)entry->ordinal);
    } else {
        print_text(entry->name, entry->name_length);
        (void)putchar('\n');
    }
}

/* Output follows the M0 contract in docs/design/pe-dump.md. */
int main(int argc, char **argv)
{
    uint8_t *bytes;
    size_t size;
    struct nt_pe_image image;
    char error[128];
    uint16_t i;

    if (argc != 2) {
        (void)fprintf(stderr, "usage: pe-dump <pe32+-file>\n");
        return EXIT_FAILURE;
    }
    if (!read_file(argv[1], &bytes, &size)) {
        return EXIT_FAILURE;
    }
    if (!nt_pe_parse_image(bytes, size, &image, error, sizeof(error))) {
        (void)fprintf(stderr, "pe-dump: %s\n", error);
        free(bytes);
        return EXIT_FAILURE;
    }

    (void)printf("PE32+ AMD64\n");
    (void)printf("COFF characteristics: 0x%04x\n",
                 (unsigned int)image.coff_characteristics);
    (void)printf("Sections: %u\n", (unsigned int)image.number_of_sections);
    (void)printf("Entry point RVA: 0x%08x\n", image.entry_point_rva);
    (void)printf("Image base: 0x%016llx\n",
                 (unsigned long long)image.image_base);
    (void)printf("Section alignment: 0x%x\n", image.section_alignment);
    (void)printf("File alignment: 0x%x\n", image.file_alignment);
    (void)printf("Image size: 0x%x\n", image.size_of_image);
    (void)printf("Headers size: 0x%x\n", image.size_of_headers);
    (void)printf("Data directories: %u\n", image.number_of_data_directories);
    (void)printf("Sections:\n");
    for (i = 0; i < image.number_of_sections; ++i) {
        struct nt_pe_section section;
        (void)nt_pe_get_section(&image, i, &section);
        (void)printf("  %-8s RVA=0x%08x virtual-size=0x%08x "
                     "raw-offset=0x%08x raw-size=0x%08x "
                     "characteristics=0x%08x\n",
                     section.name, section.virtual_address,
                     section.virtual_size, section.raw_offset,
                     section.raw_size, section.characteristics);
    }

    (void)printf("Imports:\n");
    if (!nt_pe_visit_imports(&image, print_import, NULL, error, sizeof(error))) {
        (void)fprintf(stderr, "pe-dump: %s\n", error);
        free(bytes);
        return EXIT_FAILURE;
    }
    free(bytes);
    return EXIT_SUCCESS;
}
