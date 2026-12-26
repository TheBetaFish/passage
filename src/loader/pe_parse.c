/* SPDX-License-Identifier: 0BSD */
#include "ntcompat/pe_parse.h"

#include "ntcompat/pe_format.h"

#include <stdio.h>
#include <string.h>

static bool range_fits(size_t total, size_t offset, size_t length)
{
    return offset <= total && length <= total - offset;
}

static uint16_t read_u16(const uint8_t *bytes)
{
    return (uint16_t)bytes[0] | (uint16_t)((uint16_t)bytes[1] << 8);
}

static uint32_t read_u32(const uint8_t *bytes)
{
    return (uint32_t)bytes[0] | ((uint32_t)bytes[1] << 8) |
           ((uint32_t)bytes[2] << 16) | ((uint32_t)bytes[3] << 24);
}

static uint64_t read_u64(const uint8_t *bytes)
{
    return (uint64_t)read_u32(bytes) |
           ((uint64_t)read_u32(bytes + 4) << 32);
}

static void set_error(char *error, size_t error_size, const char *message)
{
    if (error != NULL && error_size > 0) {
        (void)snprintf(error, error_size, "%s", message);
    }
}

/* The PE Format “MS-DOS Stub” and “COFF File Header” define this layout. */
bool nt_pe_parse_image(const uint8_t *bytes, size_t size,
                       struct nt_pe_image *image, char *error,
                       size_t error_size)
{
    uint32_t pe_offset;
    size_t coff_offset;
    size_t optional_offset;
    size_t section_offset;
    uint16_t optional_size;
    uint32_t directory_count;
    struct nt_pe_image parsed;
    uint16_t i;

    if (bytes == NULL || image == NULL) {
        set_error(error, error_size, "invalid parser argument");
        return false;
    }
    if (!range_fits(size, 0, 64) || read_u16(bytes) != UINT16_C(0x5a4d)) {
        set_error(error, error_size, "missing or truncated DOS header");
        return false;
    }

    pe_offset = read_u32(bytes + 0x3c);
    coff_offset = (size_t)pe_offset + 4U;
    if (!range_fits(size, pe_offset, 4U) ||
        read_u32(bytes + pe_offset) != NT_PE_SIGNATURE ||
        !range_fits(size, coff_offset, NT_PE_COFF_HEADER_SIZE)) {
        set_error(error, error_size, "missing or truncated PE/COFF header");
        return false;
    }
    if (read_u16(bytes + coff_offset) != NT_PE_MACHINE_AMD64) {
        set_error(error, error_size, "image is not AMD64");
        return false;
    }

    memset(&parsed, 0, sizeof(parsed));
    parsed.bytes = bytes;
    parsed.size = size;
    parsed.number_of_sections = read_u16(bytes + coff_offset + 2U);
    parsed.coff_characteristics = read_u16(bytes + coff_offset + 18U);
    optional_size = read_u16(bytes + coff_offset + 16U);
    parsed.optional_header_size = optional_size;
    optional_offset = coff_offset + NT_PE_COFF_HEADER_SIZE;
    if (!range_fits(size, optional_offset, optional_size) ||
        optional_size < NT_PE_OPTIONAL_HEADER_MIN_SIZE) {
        set_error(error, error_size, "truncated PE32+ optional header");
        return false;
    }
    if (read_u16(bytes + optional_offset) != NT_PE_OPTIONAL_MAGIC_PE32_PLUS) {
        set_error(error, error_size, "image is not PE32+");
        return false;
    }

    parsed.entry_point_rva = read_u32(bytes + optional_offset + 16U);
    parsed.image_base = read_u64(bytes + optional_offset + 24U);
    parsed.section_alignment = read_u32(bytes + optional_offset + 32U);
    parsed.file_alignment = read_u32(bytes + optional_offset + 36U);
    parsed.size_of_image = read_u32(bytes + optional_offset + 56U);
    parsed.size_of_headers = read_u32(bytes + optional_offset + 60U);
    directory_count = read_u32(bytes + optional_offset + 108U);
    parsed.number_of_data_directories = directory_count;
    if (directory_count >
        (optional_size - NT_PE_OPTIONAL_HEADER_MIN_SIZE) / 8U) {
        set_error(error, error_size, "data directory count exceeds optional header");
        return false;
    }
    if (directory_count > NT_PE_DIRECTORY_IMPORT) {
        const size_t import_directory_end =
            NT_PE_DATA_DIRECTORY_OFFSET + 8U * (NT_PE_DIRECTORY_IMPORT + 1U);
        if (optional_size < import_directory_end) {
            set_error(error, error_size, "truncated import data directory");
            return false;
        }
        parsed.import_rva =
            read_u32(bytes + optional_offset + NT_PE_DATA_DIRECTORY_OFFSET +
                     8U * NT_PE_DIRECTORY_IMPORT);
        parsed.import_size =
            read_u32(bytes + optional_offset + NT_PE_DATA_DIRECTORY_OFFSET +
                     8U * NT_PE_DIRECTORY_IMPORT + 4U);
        if ((parsed.import_rva == 0) != (parsed.import_size == 0)) {
            set_error(error, error_size, "invalid import data directory");
            return false;
        }
    }

    section_offset = optional_offset + optional_size;
    if (section_offset > UINT32_MAX ||
        !range_fits(size, section_offset,
                    (size_t)parsed.number_of_sections *
                        NT_PE_SECTION_HEADER_SIZE)) {
        set_error(error, error_size, "truncated section table");
        return false;
    }
    parsed.section_table_offset = (uint32_t)section_offset;

    for (i = 0; i < parsed.number_of_sections; ++i) {
        struct nt_pe_section section;
        if (!nt_pe_get_section(&parsed, i, &section) ||
            !range_fits(size, section.raw_offset, section.raw_size)) {
            set_error(error, error_size, "section data extends past end of file");
            return false;
        }
    }

    *image = parsed;
    return true;
}

/* The PE Format “Section Table (Section Headers)” defines these fields. */
bool nt_pe_get_section(const struct nt_pe_image *image, uint16_t index,
                       struct nt_pe_section *section)
{
    size_t offset;
    const uint8_t *raw;
    size_t i;

    if (image == NULL || image->bytes == NULL || section == NULL ||
        index >= image->number_of_sections) {
        return false;
    }
    offset = (size_t)image->section_table_offset +
             (size_t)index * NT_PE_SECTION_HEADER_SIZE;
    if (!range_fits(image->size, offset, NT_PE_SECTION_HEADER_SIZE)) {
        return false;
    }

    raw = image->bytes + offset;
    memset(section, 0, sizeof(*section));
    for (i = 0; i < 8U && raw[i] != 0; ++i) {
        section->name[i] = (char)raw[i];
    }
    section->virtual_size = read_u32(raw + 8U);
    section->virtual_address = read_u32(raw + 12U);
    section->raw_size = read_u32(raw + 16U);
    section->raw_offset = read_u32(raw + 20U);
    section->characteristics = read_u32(raw + 36U);
    return true;
}

/* The PE Format “RVA” section describes mapping image addresses to file data. */
static bool map_rva(const struct nt_pe_image *image, uint32_t rva,
                    size_t minimum, size_t *offset, size_t *available)
{
    uint16_t i;

    if (image == NULL || image->bytes == NULL || offset == NULL ||
        available == NULL) {
        return false;
    }
    if ((uint64_t)rva < image->size_of_headers &&
        range_fits(image->size, rva, minimum)) {
        size_t header_available = (size_t)image->size_of_headers - rva;
        size_t file_available = image->size - rva;
        *offset = rva;
        *available =
            header_available < file_available ? header_available : file_available;
        return *available >= minimum;
    }

    for (i = 0; i < image->number_of_sections; ++i) {
        struct nt_pe_section section;
        uint32_t virtual_size;
        uint64_t delta;
        size_t raw_available;
        size_t virtual_available;

        if (!nt_pe_get_section(image, i, &section) ||
            rva < section.virtual_address) {
            continue;
        }
        delta = (uint64_t)rva - section.virtual_address;
        virtual_size = section.virtual_size == 0 ? section.raw_size
                                                 : section.virtual_size;
        if (delta >= section.raw_size || delta >= virtual_size ||
            delta > SIZE_MAX ||
            !range_fits(image->size, section.raw_offset + (size_t)delta,
                        minimum)) {
            continue;
        }
        raw_available = (size_t)section.raw_size - (size_t)delta;
        virtual_available = (size_t)virtual_size - (size_t)delta;
        *available = raw_available < virtual_available ? raw_available
                                                        : virtual_available;
        if (*available < minimum) {
            continue;
        }
        *offset = (size_t)section.raw_offset + (size_t)delta;
        return true;
    }
    return false;
}

/* The PE Format “The .idata Section” and “Import Lookup Table” define imports. */
bool nt_pe_visit_imports(const struct nt_pe_image *image,
                         nt_pe_import_callback callback, void *context,
                         char *error, size_t error_size)
{
    size_t directory_offset;
    size_t directory_available;
    size_t descriptor_count;
    size_t descriptor_index;
    bool terminated = false;

    if (image == NULL || callback == NULL) {
        set_error(error, error_size, "invalid import parser argument");
        return false;
    }
    if (image->import_rva == 0 && image->import_size == 0) {
        return true;
    }
    if (image->import_size < NT_PE_IMPORT_DESCRIPTOR_SIZE ||
        image->import_size % NT_PE_IMPORT_DESCRIPTOR_SIZE != 0) {
        set_error(error, error_size, "invalid import directory size");
        return false;
    }
    if (!map_rva(image, image->import_rva, image->import_size,
                 &directory_offset, &directory_available)) {
        set_error(error, error_size, "import directory is not file-backed");
        return false;
    }
    (void)directory_available;
    descriptor_count = image->import_size / NT_PE_IMPORT_DESCRIPTOR_SIZE;

    for (descriptor_index = 0; descriptor_index < descriptor_count;
         ++descriptor_index) {
        size_t descriptor_offset =
            directory_offset + descriptor_index * NT_PE_IMPORT_DESCRIPTOR_SIZE;
        const uint8_t *descriptor = image->bytes + descriptor_offset;
        uint32_t lookup_rva = read_u32(descriptor);
        uint32_t name_rva = read_u32(descriptor + 12U);
        uint32_t first_thunk = read_u32(descriptor + 16U);
        uint32_t thunk_rva;
        size_t dll_offset;
        size_t dll_available;
        size_t dll_length;
        size_t thunk_index;
        bool thunk_terminated = false;

        if (lookup_rva == 0 && read_u32(descriptor + 4U) == 0 &&
            read_u32(descriptor + 8U) == 0 && name_rva == 0 &&
            first_thunk == 0) {
            terminated = true;
            break;
        }
        if (name_rva == 0 || first_thunk == 0) {
            set_error(error, error_size, "invalid import descriptor");
            return false;
        }
        if (!map_rva(image, name_rva, 1U, &dll_offset, &dll_available)) {
            set_error(error, error_size, "import module name is not file-backed");
            return false;
        }
        for (dll_length = 0; dll_length < dll_available; ++dll_length) {
            if (image->bytes[dll_offset + dll_length] == 0) {
                break;
            }
        }
        if (dll_length == dll_available) {
            set_error(error, error_size, "unterminated import module name");
            return false;
        }

        thunk_rva = lookup_rva == 0 ? first_thunk : lookup_rva;
        for (thunk_index = 0; ; ++thunk_index) {
            uint64_t current_rva =
                (uint64_t)thunk_rva + thunk_index * NT_PE_THUNK_SIZE;
            size_t thunk_offset;
            size_t thunk_available;
            uint64_t thunk;

            if (current_rva > UINT32_MAX ||
                !map_rva(image, (uint32_t)current_rva, NT_PE_THUNK_SIZE,
                         &thunk_offset, &thunk_available)) {
                set_error(error, error_size, "import thunk table is not file-backed");
                return false;
            }
            thunk = read_u64(image->bytes + thunk_offset);
            if (thunk == 0) {
                thunk_terminated = true;
                break;
            }
            if ((thunk & NT_PE_ORDINAL_FLAG64) != 0) {
                if ((thunk & ~(NT_PE_ORDINAL_FLAG64 | UINT16_MAX)) != 0) {
                    set_error(error, error_size, "invalid import ordinal");
                    return false;
                }
                struct nt_pe_import entry = {
                    (const char *)(image->bytes + dll_offset), dll_length,
                    NULL, 0, (uint16_t)(thunk & UINT16_MAX), true
                };
                callback(&entry, context);
            } else {
                size_t import_name_offset;
                size_t import_name_available;
                size_t name_length;
                uint32_t import_name_rva;
                struct nt_pe_import entry;

                if (thunk > UINT32_MAX) {
                    set_error(error, error_size, "invalid import name RVA");
                    return false;
                }
                import_name_rva = (uint32_t)thunk;
                if (!map_rva(image, import_name_rva, 3U, &import_name_offset,
                             &import_name_available)) {
                    set_error(error, error_size, "import name is not file-backed");
                    return false;
                }
                for (name_length = 2U; name_length < import_name_available;
                     ++name_length) {
                    if (image->bytes[import_name_offset + name_length] == 0) {
                        break;
                    }
                }
                if (name_length == import_name_available) {
                    set_error(error, error_size, "unterminated import name");
                    return false;
                }
                entry.dll_name = (const char *)(image->bytes + dll_offset);
                entry.dll_name_length = dll_length;
                entry.name =
                    (const char *)(image->bytes + import_name_offset + 2U);
                entry.name_length = name_length - 2U;
                entry.ordinal = 0;
                entry.by_ordinal = false;
                callback(&entry, context);
            }
            (void)thunk_available;
        }
        if (!thunk_terminated) {
            set_error(error, error_size, "unterminated import thunk table");
            return false;
        }
    }
    if (!terminated) {
        set_error(error, error_size, "unterminated import directory");
        return false;
    }
    return true;
}
