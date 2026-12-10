//
// Copyright (C) 2017 Tavis Ormandy
//
// Portions of this code are based on ndiswrapper, which included this
// notice:
//
// Copyright (C) 2003-2005 Pontus Fuchs, Giridhar Pemmasani
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//

#include <sys/types.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <asm/unistd.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <limits.h>
#include <errno.h>
#include <string.h>
#include <search.h>
#include <stdlib.h>
#include <assert.h>
#include <err.h>
#include <asm/prctl.h>

#include "winnt_types.h"
#include "pe_linker.h"
#include "ntoskernel.h"
#include "util.h"
#include "log.h"
#include "hook.h"

struct pe_exports {
        char *dll;
        char *name;
        generic_func addr;
};

static struct pe_exports *pe_exports;
static int num_pe_exports;
static struct pe_image linked_image;
static bool image_is_linked;
PKUSER_SHARED_DATA SharedUserData;

#define DRIVER_NAME "pelinker"
#define RVA2VA(image, rva, type) \
    (type)(ULONG_PTR)((char *)(image) + (ULONG_PTR)(rva))

//#define DBGLINKER(fmt, ...) printf("%s (%s:%d): " fmt "\n",     \
//                                   DRIVER_NAME, __func__,               \
//                                   __LINE__ , ## __VA_ARGS__);

#define DBGLINKER(fmt, ...)

#ifndef NDEBUG
#define ERROR(fmt, ...) printf("%s (%s:%d): " fmt "\n", \
                                   DRIVER_NAME, __func__,               \
                                   __LINE__ , ## __VA_ARGS__);
#else
# define ERROR(fmt, ...)
#endif
#define TRACE1(fmt, ...) printf("%s (%s:%d): " fmt "\n",        \
                                   DRIVER_NAME, __func__,               \
                                   __LINE__ , ## __VA_ARGS__);

static const char *image_directory_name[] = {
    "EXPORT",
    "IMPORT",
    "RESOURCE",
    "EXCEPTION",
    "SECURITY",
    "BASERELOC",
    "DEBUG",
    "COPYRIGHT",
    "GLOBALPTR",
    "TLS",
    "LOAD_CONFIG",
    "BOUND_IMPORT",
    "IAT",
    "DELAY_IMPORT",
    "COM_DESCRIPTOR"
};

extern struct wrap_export crt_exports[];

uintptr_t LocalStorage[1024] = {0};
PFLS_CALLBACK_FUNCTION FlsCallbacks[1024] = {0};

static ULONG TlsBitmapData[32];
static RTL_BITMAP TlsBitmap = {
    .SizeOfBitMap = sizeof(TlsBitmapData) * CHAR_BIT,
    .Buffer = (PVOID) &TlsBitmapData[0],
};

struct hsearch_data extraexports;
struct hsearch_data crtexports;

/* True when len bytes starting at ptr lie inside the image of image_size
 * bytes starting at image. All inputs come from the untrusted PE file, so
 * the arithmetic is done in wide types. */
static bool image_contains(const void *image, size_t image_size,
                           const void *ptr, size_t len)
{
        uintptr_t base = (uintptr_t) image;
        uintptr_t offset = (uintptr_t) ptr - base;

        if ((uintptr_t) ptr < base)
                return false;
        return offset <= image_size && len <= image_size - offset;
}

/* Length of a NUL terminated string that must terminate inside the image,
 * or -1 when it does not. memchr never scans past the end of the mapping. */
static long image_string_length(const void *image, size_t image_size,
                                const char *s)
{
        uintptr_t base = (uintptr_t) image;
        uintptr_t offset = (uintptr_t) s - base;
        const char *end;

        if ((uintptr_t) s < base || offset >= image_size)
                return -1;
        end = memchr(s, 0, image_size - offset);
        if (!end)
                return -1;
        return end - s;
}

void __destructor clearexports(void)
{
    hdestroy_r(&crtexports);
}

int get_data_export(char *name, uint32_t base, void *result)
{
    uint32_t *hack = result;

    get_export(name, result);

    *hack += base - 0x3000;

    ERROR("THIS WAS A TEMPORARY HACK DO NOT CALL WITHOUT FIXING");
}

void * get_export_address(const char *name)
{
    void *address;
    if (get_export(name, &address) != -1)
        return address;
    return NULL;
}

int get_export(const char *name, void *result)
{
        ENTRY key = { (char *)(name) }, *item;
        int i, j;
        void **func = result;

        if (crtexports.size) {
            if (hsearch_r(key, FIND, &item, &crtexports)) {
                *func = item->data;
                return 0;
            }
        }

        if (extraexports.size) {
            if (hsearch_r(key, FIND, &item, &extraexports)) {
                *func = item->data;
                return 0;
            }
        }

        // Search the ndiswrapper crt
        for (i = 0; crt_exports[i].name != NULL; i++) {
                if (strcmp(crt_exports[i].name, name) == 0) {
                        *func = crt_exports[i].func;
                        return 0;
                }
        }

        // Search PE exports
        for (i = 0; i < num_pe_exports; i++)
                if (strcmp(pe_exports[i].name, name) == 0) {
                        *func = pe_exports[i].addr;
                        return 0;
                }

        return -1;
}

static void *get_dll_init(char *name)
{
        int i;
        for (i = 0; i < num_pe_exports; i++)
                if ((strcmp(pe_exports[i].dll, name) == 0) &&
                    (strcmp(pe_exports[i].name, "DllInitialize") == 0))
                        return (void *)pe_exports[i].addr;
        return NULL;
}

/*
 * Find and validate the coff header
 *
 */
int check_nt_hdr(IMAGE_NT_HEADERS *nt_hdr)
{
        int i;
        WORD attr;
        PIMAGE_OPTIONAL_HEADER opt_hdr;

        /* Validate the "PE\0\0" signature */
        if (nt_hdr->Signature != IMAGE_NT_SIGNATURE) {
                ERROR("is this driver file? bad signature %08x",
                      nt_hdr->Signature);
                return -EINVAL;
        }

        opt_hdr = &nt_hdr->OptionalHeader;

        if (opt_hdr->Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC &&
        opt_hdr->Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
                ERROR("bad magic: %04X", opt_hdr->Magic);
                return -EINVAL;
        }

        /* Validate the image for the current architecture. */
        if (nt_hdr->FileHeader.Machine != IMAGE_FILE_MACHINE_I386 &&
        nt_hdr->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) {
                ERROR(" (PE signature %04X not supported)", nt_hdr->FileHeader.Machine);
                return -EINVAL;
        }

        /* Must have attributes */
        attr = IMAGE_FILE_EXECUTABLE_IMAGE;

        if ((nt_hdr->FileHeader.Characteristics & attr) != attr)
                return -EINVAL;

        /* Must be relocatable */
        attr = IMAGE_FILE_RELOCS_STRIPPED;
        if ((nt_hdr->FileHeader.Characteristics & attr))
                return -EINVAL;

        /* Make sure we have at least one section */
        if (nt_hdr->FileHeader.NumberOfSections == 0)
                return -EINVAL;

        if (opt_hdr->SectionAlignment < opt_hdr->FileAlignment) {
                ERROR("alignment mismatch: section: 0x%x, file: 0x%x",
                      opt_hdr->SectionAlignment, opt_hdr->FileAlignment);
                return -EINVAL;
        }

#if 0
        DBGLINKER("number of datadictionary entries %d",
                  opt_hdr->NumberOfRvaAndSizes);
        for (i = 0; i < opt_hdr->NumberOfRvaAndSizes; i++) {
                DBGLINKER("datadirectory %s RVA:%X Size:%d",
                          (i <= IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR) ?
                          image_directory_name[i] : "unknown",
                          opt_hdr->DataDirectory[i].VirtualAddress,
                          opt_hdr->DataDirectory[i].Size);
        }
#endif

        if ((nt_hdr->FileHeader.Characteristics & IMAGE_FILE_EXECUTABLE_IMAGE))
                return IMAGE_FILE_EXECUTABLE_IMAGE;
        if ((nt_hdr->FileHeader.Characteristics & IMAGE_FILE_DLL))
                return IMAGE_FILE_DLL;
        return -EINVAL;
}

static void WINAPI ordinal_import_stub(void)
{
        warnx("function at %p attempted to call a symbol imported by ordinal", __builtin_return_address(0));
        __debugbreak();
        abort();
}

static void WINAPI unknown_symbol_stub(void)
{
        warnx("function at %p attempted to call an unknown symbol", __builtin_return_address(0));
        __debugbreak();
        abort();
}

int import(void *image, size_t image_size, IMAGE_IMPORT_DESCRIPTOR *dirent, char *dll)
{
        ULONG_PTR *lookup_tbl, *address_tbl;
        char *symname = NULL;
        int i;
        int ret = 0;
        generic_func adr;

        /* Some linkers leave OriginalFirstThunk zero; the loader must use
         * FirstThunk (which initially holds the same thunk data) instead. */
        lookup_tbl = RVA2VA(image,
                            dirent->u.OriginalFirstThunk
                                    ? dirent->u.OriginalFirstThunk
                                    : dirent->FirstThunk,
                            ULONG_PTR *);
        address_tbl = RVA2VA(image, dirent->FirstThunk, ULONG_PTR *);

        /* The thunk tables are scanned until a zero entry, so every single
         * read and write must be kept inside the image; a corrupt table
         * would otherwise walk the loader across the whole address space. */
        for (i = 0; ; i++) {
                if (!image_contains(image, image_size, &lookup_tbl[i],
                                    sizeof(ULONG_PTR)) ||
                    !image_contains(image, image_size, &address_tbl[i],
                                    sizeof(ULONG_PTR))) {
                        ERROR("import thunk table outside image");
                        return -EINVAL;
                }
                if (!lookup_tbl[i])
                        break;
                if (IMAGE_SNAP_BY_ORDINAL(lookup_tbl[i])) {
                        ERROR("ordinal import not supported: %llu", (uint64_t)lookup_tbl[i]);
                        address_tbl[i] = (ULONG_PTR) ordinal_import_stub;
                        continue;
                }
                else {
                        symname = RVA2VA(image, ((lookup_tbl[i] & ~IMAGE_ORDINAL_FLAG) + 2), char *);
                }
                if (image_string_length(image, image_size, symname) < 0) {
                        ERROR("import name outside image");
                        return -EINVAL;
                }
                if (get_export(symname, &adr) < 0) {
                        ERROR("unknown symbol: %s:%s", dll, symname);
                        address_tbl[i] = (ULONG_PTR) unknown_symbol_stub;
                        continue;
                } else {
                        //DBGLINKER("found symbol: %s:%s: addr: %p, rva = %llu",
                        //          dll, symname, adr, (uint64_t)address_tbl[i]);
                        address_tbl[i] = (ULONG_PTR)adr;
                }
        }

        return 0;
}

int read_exports(struct pe_image *pe)
{
        IMAGE_EXPORT_DIRECTORY *export_dir_table;
        int i;
        uint32_t *name_table;
        uint16_t *ordinal_table;
        PIMAGE_OPTIONAL_HEADER opt_hdr;
        IMAGE_DATA_DIRECTORY *export_data_dir;
        uint64_t image_size = pe->size;
        uint64_t dir_end;

        opt_hdr = &pe->nt_hdr->OptionalHeader;
        export_data_dir =
                &opt_hdr->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];

        if (export_data_dir->Size == 0) {
                DBGLINKER("no exports");
                return 0;
        }

        /* The export directory, the tables it points to and the strings
         * behind those tables are all read from the image, so every one of
         * them has to be inside it before the first access. */
        dir_end = (uint64_t) export_data_dir->VirtualAddress +
                  export_data_dir->Size;
        if (dir_end > image_size ||
            dir_end < export_data_dir->VirtualAddress ||
            export_data_dir->Size < sizeof(IMAGE_EXPORT_DIRECTORY)) {
                ERROR("export directory outside image");
                return -EINVAL;
        }

        export_dir_table =
                RVA2VA(pe->image, export_data_dir->VirtualAddress,
                       IMAGE_EXPORT_DIRECTORY *);

        /* Validate the three table extents with wide arithmetic; the counts
         * are attacker controlled and the multiplication could overflow. */
        if ((uint64_t) export_dir_table->AddressOfNames +
            (uint64_t) export_dir_table->NumberOfNames * sizeof(uint32_t) >
                image_size ||
            (uint64_t) export_dir_table->AddressOfNameOrdinals +
            (uint64_t) export_dir_table->NumberOfNames * sizeof(uint16_t) >
                image_size ||
            (uint64_t) export_dir_table->AddressOfFunctions +
            (uint64_t) export_dir_table->NumberOfFunctions * sizeof(uint32_t) >
                image_size) {
                ERROR("export tables outside image");
                return -EINVAL;
        }

        name_table = (unsigned int *)(pe->image +
                                      export_dir_table->AddressOfNames);
        ordinal_table = (uint16_t *)(pe->image +
                                      export_dir_table->AddressOfNameOrdinals);

        pe_exports = calloc(export_dir_table->NumberOfNames, sizeof(struct pe_exports));
        num_pe_exports = 0;

        for (i = 0; i < export_dir_table->NumberOfNames; i++) {
                uint32_t address;
                uint32_t name_rva = *name_table;

                /* The ordinal indexes the function table, so it must be in
                 * range before it is used. */
                if (*ordinal_table >= export_dir_table->NumberOfFunctions) {
                        ERROR("export ordinal outside function table");
                        goto error;
                }
                address = ((uint32_t *) (pe->image + export_dir_table->AddressOfFunctions))[*ordinal_table];

                if (image_string_length(pe->image, image_size,
                                        pe->image + name_rva) < 0) {
                        ERROR("export name outside image");
                        goto error;
                }
                if (address >= image_size) {
                        ERROR("export address outside image");
                        goto error;
                }

                if (export_data_dir->VirtualAddress <= address ||
                    address >= (export_data_dir->VirtualAddress +
                                           export_data_dir->Size)) {
                        //DBGLINKER("forwarder rva");
                }

                //DBGLINKER("export symbol: %s, at %p",
                //          (char *)(pe->image + *name_table),
                //          pe->image + address);

                pe_exports[num_pe_exports].dll = pe->name;
                pe_exports[num_pe_exports].name = pe->image + *name_table;
                pe_exports[num_pe_exports].addr = pe->image + address;

                num_pe_exports++;
                name_table++;
                ordinal_table++;
        }
        return 0;

error:
        free(pe_exports);
        pe_exports = NULL;
        num_pe_exports = 0;
        return -EINVAL;
}

int fixup_imports(void *image, IMAGE_NT_HEADERS *nt_hdr)
{
        int i;
        char *name;
        int ret = 0;
        IMAGE_IMPORT_DESCRIPTOR *dirent;
        IMAGE_DATA_DIRECTORY *import_data_dir;
        PIMAGE_OPTIONAL_HEADER opt_hdr;
        size_t image_size;
        uint64_t imports_end;

        opt_hdr = &nt_hdr->OptionalHeader;
        image_size = opt_hdr->SizeOfImage;
        import_data_dir =
                &opt_hdr->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];

        if (import_data_dir->VirtualAddress == 0)
                return 0;

        /* The descriptor array is terminated by a zeroed entry, so every
         * descriptor read must stay inside the image. */
        imports_end = (uint64_t) import_data_dir->VirtualAddress +
                      import_data_dir->Size;
        if (imports_end > image_size ||
            imports_end < import_data_dir->VirtualAddress) {
                ERROR("import directory outside image");
                return -EINVAL;
        }

        dirent = RVA2VA(image, import_data_dir->VirtualAddress,
                        IMAGE_IMPORT_DESCRIPTOR *);

        for (i = 0; ; i++) {
                uint32_t name_rva;

                if (!image_contains(image, image_size, &dirent[i],
                                    sizeof(IMAGE_IMPORT_DESCRIPTOR))) {
                        ERROR("import descriptor table outside image");
                        return -EINVAL;
                }
                if (!dirent[i].Name)
                        break;
                name_rva = dirent[i].Name;
                name = RVA2VA(image, name_rva, char*);
                if (image_string_length(image, image_size, name) < 0) {
                        ERROR("import dll name outside image");
                        return -EINVAL;
                }

                DBGLINKER("imports from dll: %s", name);
                ret = import(image, image_size, &dirent[i], name);
                if (ret)
                        return ret;
        }
        return ret;
}

static int fixup_reloc(void *image, IMAGE_NT_HEADERS *nt_hdr)
{
        ULONG_PTR base;
        ULONG_PTR size;
        IMAGE_BASE_RELOCATION *fixup_block;
        IMAGE_DATA_DIRECTORY *base_reloc_data_dir;
        PIMAGE_OPTIONAL_HEADER opt_hdr;
        uint64_t image_size;
        uint64_t reloc_end;
        uintptr_t remaining;

        opt_hdr = &nt_hdr->OptionalHeader;
        base = opt_hdr->ImageBase;
        image_size = opt_hdr->SizeOfImage;
        base_reloc_data_dir =
                &opt_hdr->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
        if (base_reloc_data_dir->Size == 0)
                return 0;

        /* The relocation directory itself must be inside the image before
         * any block header is read. */
        reloc_end = (uint64_t) base_reloc_data_dir->VirtualAddress +
                    base_reloc_data_dir->Size;
        if (reloc_end > image_size ||
            reloc_end < base_reloc_data_dir->VirtualAddress) {
                ERROR("relocation directory outside image");
                return -EINVAL;
        }

        fixup_block = RVA2VA(image, base_reloc_data_dir->VirtualAddress,
                             IMAGE_BASE_RELOCATION *);
        DBGLINKER("fixup_block=%p, image=%p", fixup_block, image);
        DBGLINKER("fixup_block info: %x %d",
                  fixup_block->VirtualAddress, fixup_block->SizeOfBlock);

        remaining = base_reloc_data_dir->Size;

        while (remaining >= sizeof(IMAGE_BASE_RELOCATION) &&
               fixup_block->SizeOfBlock) {
                int i;
                WORD fixup, offset;

                /* Every block must fit into the remaining directory before
                 * its entries are read. */
                if (fixup_block->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) ||
                    fixup_block->SizeOfBlock > remaining) {
                        ERROR("relocation block outside directory");
                        return -EINVAL;
                }

                size = (fixup_block->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);

                for (i = 0; i < size; i++) {
                        fixup = fixup_block->TypeOffset[i];
                        offset = fixup & 0xfff;
                        switch ((fixup >> 12) & 0x0f) {
                        case IMAGE_REL_BASED_ABSOLUTE:
                                break;

                        case IMAGE_REL_BASED_HIGHLOW: {
                                uint32_t addr;
                                uint32_t *loc =
                                        RVA2VA(image,
                                               fixup_block->VirtualAddress +
                                               offset, uint32_t *);

                                /* The relocation target is written, so it
                                 * must lie inside the image. */
                                if (!image_contains(image, image_size, loc,
                                                    sizeof(uint32_t))) {
                                        ERROR("relocation target outside image");
                                        return -EINVAL;
                                }
                                addr = RVA2VA(image, (*loc - base), uint32_t);
                                *loc = addr;
                        }
                                break;

                        case IMAGE_REL_BASED_DIR64: {
                                uint64_t addr;
                                uint64_t *loc =
                                        RVA2VA(image,
                                               fixup_block->VirtualAddress +
                                               offset, uint64_t *);

                                if (!image_contains(image, image_size, loc,
                                                    sizeof(uint64_t))) {
                                        ERROR("relocation target outside image");
                                        return -EINVAL;
                                }
                                addr = RVA2VA(image, (*loc - base), uint64_t);
                                DBGLINKER("relocation: *%p (Val:%llX)= %llx",
                                          loc, *loc, addr);
                                *loc = addr;
                        }
                                break;

                        default:
                                ERROR("unknown fixup: %08X",
                                      (fixup >> 12) & 0x0f);
                                return -EOPNOTSUPP;
                                break;
                        }
                }

                remaining -= fixup_block->SizeOfBlock;
                fixup_block = (IMAGE_BASE_RELOCATION *)
                        ((void *)fixup_block + fixup_block->SizeOfBlock);
        };

        return 0;
}

/* Expand the image in memory if necessary. The image on disk does not
 * necessarily maps the image of the driver in memory, so we have to
 * re-write it in order to fulfill the sections alignments. The
 * advantage to do that is that rva_to_va becomes a simple
 * addition. */
#define ROUND_UP(N, S) ((((N) + (S) - 1) / (S)) * (S))

static int fix_pe_image(struct pe_image *pe)
{
        void *image;
        IMAGE_SECTION_HEADER *sect_hdr;
        int i, sections;
        int image_size;

        if (pe->size == pe->opt_hdr->SizeOfImage) {
                /* Nothing to do */
                return 0;
        }

        image_size = pe->opt_hdr->SizeOfImage;

        // TODO: If image does not have DYNAMIC_BASE, add MAP_FIXED.

        image      = mmap((PVOID)(pe->opt_hdr->ImageBase),
                          image_size + getpagesize(),
                          PROT_READ | PROT_WRITE | PROT_EXEC,
                          MAP_ANONYMOUS | MAP_PRIVATE,
                          -1,
                          0);

        if (image == MAP_FAILED) {
                ERROR("failed to mmap desired space for image: %d bytes, image base %#x, %m",
                    image_size, pe->opt_hdr->ImageBase);
                return -ENOMEM;
        }

        memset(image, 0, image_size);

        /* Copy all the headers, ie everything before the first section. */

        sections = pe->nt_hdr->FileHeader.NumberOfSections;
        sect_hdr = IMAGE_FIRST_SECTION(pe->nt_hdr);

        /* The section table itself is read from the file mapping, so it
         * must fit into the file before any of its contents are trusted. */
        if ((uint64_t)((char *) sect_hdr - (char *) pe->image) +
            (uint64_t) sections * sizeof(IMAGE_SECTION_HEADER) > pe->size) {
                ERROR("section table outside file");
                munmap(image, image_size + getpagesize());
                return -EINVAL;
        }

        /* The header copy size is the start of the first section; both its
         * source in the file and its destination in the image must fit. */
        if ((uint64_t) sect_hdr->PointerToRawData > pe->size ||
            sect_hdr->PointerToRawData > (uint32_t) image_size) {
                ERROR("header size outside file or image");
                munmap(image, image_size + getpagesize());
                return -EINVAL;
        }

        DBGLINKER("copying headers: %u bytes", sect_hdr->PointerToRawData);

        memcpy(image, pe->image, sect_hdr->PointerToRawData);

        /* Copy all the sections */
        for (i = 0; i < sections; i++) {
                DBGLINKER("Copy section %s from %x to %x",
                          sect_hdr->Name, sect_hdr->PointerToRawData,
                          sect_hdr->VirtualAddress);
                if ((uint64_t) sect_hdr->VirtualAddress +
                    sect_hdr->SizeOfRawData > (uint32_t) image_size) {
                        ERROR("Invalid section %s in driver", sect_hdr->Name);
                        munmap(image, image_size + getpagesize());
                        return -EINVAL;
                }

                /* The raw bytes are read from the file mapping; a corrupt
                 * or truncated file must not be read past its end. */
                if ((uint64_t) sect_hdr->PointerToRawData +
                    sect_hdr->SizeOfRawData > pe->size) {
                        ERROR("section %s raw data outside file", sect_hdr->Name);
                        munmap(image, image_size + getpagesize());
                        return -EINVAL;
                }

                memcpy(image+sect_hdr->VirtualAddress,
                       pe->image + sect_hdr->PointerToRawData,
                       sect_hdr->SizeOfRawData);
                sect_hdr++;
        }

        // If the original is still there, clean it up.
        munmap(pe->image, pe->map_size ? pe->map_size : pe->size);

        pe->image = image;
        pe->size = image_size;
        pe->map_size = image_size + getpagesize();

        /* Update our internal pointers */
        pe->nt_hdr = (IMAGE_NT_HEADERS *)
                (pe->image + ((IMAGE_DOS_HEADER *)pe->image)->e_lfanew);
        pe->opt_hdr = &pe->nt_hdr->OptionalHeader;

        DBGLINKER("set nt headers: nt_hdr=%p, opt_hdr=%p, image=%p",
                  pe->nt_hdr, pe->opt_hdr, pe->image);

        return 0;
}

const struct pe_image *pe_find_image_by_address(const void *address)
{
        uintptr_t pc = (uintptr_t) address;
        uintptr_t base = (uintptr_t) linked_image.image;

        if (!image_is_linked || pc < base || pc - base >= linked_image.size)
                return NULL;

        return &linked_image;
}

int link_pe_images(struct pe_image *pe_image, unsigned short n)
{
        int i;
        struct pe_image *pe;

        /* The loader's exports, TLS and exception state describe one image. */
        if (!pe_image || n != 1)
                return -EINVAL;
        if (image_is_linked)
                return -EBUSY;

        for (i = 0; i < n; i++) {
                IMAGE_DOS_HEADER *dos_hdr;
                pe = &pe_image[i];
                dos_hdr = pe->image;

                if (pe->size < sizeof(IMAGE_DOS_HEADER)) {
                        TRACE1("image too small: %zu", pe->size);
                        return -EINVAL;
                }

                /* The initial mapping is the raw file contents. */
                if (!pe->map_size)
                        pe->map_size = pe->size;

                /* e_lfanew comes from the file, so the whole NT header
                 * structure must be inside the mapping before any of its
                 * fields are read. The optional header size is part of the
                 * image format and exact for every linker produced image;
                 * the section table location depends on it, so anything
                 * else is rejected rather than parsed at a guessed offset. */
                if (dos_hdr->e_magic != IMAGE_DOS_SIGNATURE ||
                    (uint64_t) dos_hdr->e_lfanew + sizeof(IMAGE_NT_HEADERS) >
                        pe->size) {
                        TRACE1("NT headers outside image");
                        return -EINVAL;
                }

                pe->nt_hdr =
                        (IMAGE_NT_HEADERS *)(pe->image + dos_hdr->e_lfanew);

                if (pe->nt_hdr->FileHeader.SizeOfOptionalHeader !=
                    sizeof(pe->nt_hdr->OptionalHeader)) {
                        TRACE1("unexpected optional header size: %u",
                               pe->nt_hdr->FileHeader.SizeOfOptionalHeader);
                        return -EINVAL;
                }

                pe->opt_hdr = &pe->nt_hdr->OptionalHeader;

                pe->type = check_nt_hdr(pe->nt_hdr);
                if (pe->type <= 0) {
                        TRACE1("type <= 0");
                        return -EINVAL;
                }

                if (fix_pe_image(pe)) {
                        TRACE1("bad PE image");
                        return -EINVAL;
                }

                if (read_exports(pe)) {
                        TRACE1("read exports failed");
                        return -EINVAL;
                }
        }

        for (i = 0; i < n; i++) {
                pe = &pe_image[i];

                if (fixup_reloc(pe->image, pe->nt_hdr)) {
                        TRACE1("fixup reloc failed");
                        return -EINVAL;
                }
                if (fixup_imports(pe->image, pe->nt_hdr)) {
                        TRACE1("fixup imports failed");
                        return -EINVAL;
                }
                pe->entry =
                        RVA2VA(pe->image,
                               pe->opt_hdr->AddressOfEntryPoint, void *);
                //TRACE1("entry is at %p, rva at %08X", pe->entry,
                //       pe->opt_hdr->AddressOfEntryPoint);

                // Check if there were enough data directories for a TLS section.
                // Entry TLS is index 9, so it only exists when there are more
                // than 9 entries, and images without TLS leave it zeroed.
                if (pe->opt_hdr->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_TLS &&
                    pe->opt_hdr->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress) {
                    // Normally, we would be expected to allocate a TLS slot,
                    // place the number into *TlsData->AddressOfIndex, and make
                    // it a pointer to RawData, and then process the callbacks.
                    //
                    // We don't support threads, so it seems safe to just
                    // pre-allocate a slot and point it straight to the
                    // template data.
                    //
                    // FIXME: Verify callbacks list is empty and SizeOfZeroFill is zero.
                    //
                    PIMAGE_TLS_DIRECTORY TlsData = RVA2VA(pe->image,
                                                          pe->opt_hdr->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress,
                                                          IMAGE_TLS_DIRECTORY *);

                    // This means that slot 0 is reserved.
                    LocalStorage[0] = (uintptr_t) TlsData->RawDataStart;
                }
        }

        linked_image = pe_image[0];
        image_is_linked = true;
        return 0;
}


// Map (but do not link) the DLL specified in filename, return an image pointer
// and size in the appropriate parameters.
bool pe_load_library(const char *filename, void **image, size_t *size)
{
    struct stat buf;
    int fd;

    assert(image);
    assert(size);

    *image  = MAP_FAILED;
    *size   = 0;
    fd      = -1;

    if (image_is_linked) {
        errno = EBUSY;
        l_error("an image is already linked");
        return false;
    }

    if ((fd = open(filename, O_RDONLY)) < 0) {
        l_error("failed to open pe library %s, %m", filename);
        goto error;
    }

    // Stat the file descriptor to determine filesize.
    if (fstat(fd, &buf) < 0) {
        l_error("failed to stat the specified pe library %s, %m", filename);
        goto error;
    }

    // Attempt to map the file PROT_READ | PROT_WRITE, it doesn't need to be
    // executable yet because I haven't applied the relocations.
    *size  = buf.st_size;
    *image = mmap(NULL, *size, PROT_READ, MAP_SHARED, fd, 0);

    if (*image == MAP_FAILED) {
        l_error("failed to map library %s, %m", filename);
        goto error;
    }

    // If that succeeded, we can proceed.
    l_debug("successfully mapped %s@%p", filename, *image);

    // File descriptor no longer required.
    close(fd);

    // Install a minimal thread information block (TIB), this is required for
    // code that uses SEH as it accesses it via fs selector.
    setup_nt_threadinfo(NULL);

    // Install a minimal KUSER_SHARED_DATA structure.
    setup_kuser_shared_data();

    return true;

error:
    if (fd >= 0)
        close(fd);

    /* *image is the mapping, image is only the address of the caller's
     * output variable; unmapping the latter corrupts the caller's stack.
     * *size is zero unless the mapping succeeded, so this is a no-op on
     * early failures. */
    if (*image != MAP_FAILED)
        munmap(*image, *size);

    return false;
}

// Unmap and unlink a dll
bool pe_unload_library(struct pe_image pe)
{
    const struct pe_image *mapped = image_is_linked ? &linked_image : &pe;

    if (image_is_linked && pe.image != linked_image.image)
        return false;

    if (munmap(mapped->image,
               mapped->map_size ? mapped->map_size : mapped->size) != 0)
        return false;

    if (image_is_linked) {
        image_is_linked = false;
        memset(&linked_image, 0, sizeof linked_image);
    }

    // Search PE exports
    free(pe_exports);
    pe_exports = NULL;
    num_pe_exports = 0;

    return true;
}

bool setup_nt_threadinfo(PEXCEPTION_HANDLER ExceptionHandler)
{
    static EXCEPTION_FRAME ExceptionFrame;
    // RTL_USER_PROCESS_PARAMETERS, the CRT reads flags from it. An empty one
    // is fine, but it must exist.
    static uint8_t ProcessParameters[0x400];
    static PEB ProcessEnvironmentBlock = {
        .TlsBitmap          = &TlsBitmap,
        .ProcessParameters  = ProcessParameters,
    };
    static TEB ThreadEnvironment = {
        .Tib.Self                   = &ThreadEnvironment.Tib,
        .ThreadLocalStoragePointer  = LocalStorage, // https://github.com/taviso/loadlibrary/issues/65
        .ProcessEnvironmentBlock    = &ProcessEnvironmentBlock,
    };
    struct user_desc pebdescriptor = {
        .entry_number       = -1,
        .base_addr          = (uintptr_t) &ThreadEnvironment,
        .limit              = sizeof ThreadEnvironment,
        .seg_32bit          = 1,
        .contents           = 0,
        .read_exec_only     = 0,
        .limit_in_pages     = 0,
        .seg_not_present    = 0,
        .useable            = 1,
#ifdef __x86_64__
        .lm                 = 1,
#endif
    };

    if (ExceptionHandler) {
        if (ThreadEnvironment.Tib.ExceptionList) {
            DebugLog("Resetting ThreadInfo.ExceptionList");
        }
        ExceptionFrame.handler              = ExceptionHandler;
        ExceptionFrame.prev                 = NULL;
        ThreadEnvironment.Tib.ExceptionList = &ExceptionFrame;
    }

#ifdef __x86_64__
    long set_tib_syscall_result = syscall(__NR_arch_prctl, ARCH_SET_GS, &ThreadEnvironment);
#else
    long set_tib_syscall_result = syscall(__NR_set_thread_area, &pebdescriptor);
#endif
    if (set_tib_syscall_result != 0) {
        int error = errno;
        l_error("Failed to set the thread area. Error: %u", error);
        return false;
    }
#ifndef __x86_64__
    // Install descriptor
    asm("mov %[segment], %%fs" :: [segment] "r"(pebdescriptor.entry_number*8+3));
#endif

    return true;
}

// Minimal KUSER_SHARED_DATA structure, for those applications that require it.
bool setup_kuser_shared_data(void)
{
    SharedUserData = mmap((PVOID)(MM_SHARED_USER_DATA_VA),
                          sizeof(KUSER_SHARED_DATA),
                          PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                          -1,
                          0);

    if (SharedUserData == MAP_FAILED) {
        DebugLog("failed to map KUSER_SHARED_DATA, %m");
        return false;
    }

    return true;
}
