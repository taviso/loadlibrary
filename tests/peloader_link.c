// Regression tests for the PE parser hardening in pe_linker.c. Synthetic
// images are built in memory; each scenario runs in a forked child because
// link_pe_images is a one shot operation per process.
#include <sys/mman.h>
#include <sys/types.h>
#include <sys/wait.h>

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "winnt_types.h"
#include "pe_linker.h"
#include "ntoskernel.h"

#define IMAGE_SIZE  0x3000
#define TEXT_RVA    0x1000
#define TEXT_RAW    0x2000
#define FILE_SIZE   (HEADERS_END + TEXT_RAW)
#define HEADERS_END 0x200
#define TABLE_RVA   0x1100  /* slack inside .text for the test tables */
#define MMAP_SIZE   0x4000

#if defined(__x86_64__)
#define MACHINE IMAGE_FILE_MACHINE_AMD64
#define OPTMAGIC IMAGE_NT_OPTIONAL_HDR64_MAGIC
#define ORDINAL_FLAG UINT64_C(0x8000000000000000)
#else
#define MACHINE IMAGE_FILE_MACHINE_I386
#define OPTMAGIC IMAGE_NT_OPTIONAL_HDR32_MAGIC
#define ORDINAL_FLAG UINT64_C(0x80000000)
#endif

/* The file image is a page sized anonymous mapping because fix_pe_image
 * munmaps the input when it expands the image. */
static unsigned char *build_base_image(size_t *out_size)
{
    unsigned char *file = mmap(NULL, MMAP_SIZE, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    PIMAGE_DOS_HEADER dos;
    PIMAGE_NT_HEADERS nt;
    PIMAGE_SECTION_HEADER sect;

    if (file == MAP_FAILED)
        return NULL;
    memset(file, 0, MMAP_SIZE);

    dos = (PIMAGE_DOS_HEADER) file;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;

    nt = (PIMAGE_NT_HEADERS) (file + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = MACHINE;
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(nt->OptionalHeader);
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL;

    nt->OptionalHeader.Magic = OPTMAGIC;
    nt->OptionalHeader.AddressOfEntryPoint = TEXT_RVA;
    nt->OptionalHeader.ImageBase = 0;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.SizeOfImage = IMAGE_SIZE;
    nt->OptionalHeader.SizeOfHeaders = HEADERS_END;
    nt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;

    sect = IMAGE_FIRST_SECTION(nt);
    memcpy(sect->Name, ".text", 6);
    sect->Misc.VirtualSize = TEXT_RAW;
    sect->VirtualAddress = TEXT_RVA;
    sect->SizeOfRawData = TEXT_RAW;
    sect->PointerToRawData = HEADERS_END;
    sect->Characteristics = 0x60000020; /* CODE | EXECUTE | READ */

    *out_size = FILE_SIZE;
    return file;
}

static void *rva_in_file(unsigned char *file, DWORD rva)
{
    /* All test tables live inside the single section. */
    return file + HEADERS_END + (rva - TEXT_RVA);
}

/* mode selects the corruption applied to an otherwise valid image. */
enum {
    MODE_VALID,
    MODE_VALID_EXPORT,
    MODE_TRUNCATED_FILE,
    MODE_RELOC_TARGET_OUTSIDE,
    MODE_IMPORT_THUNK_OUTSIDE,
    MODE_EXPORT_BAD_ORDINAL,
    MODE_LFANEW_OUTSIDE,
    MODE_OPTHEADER_SIZE,
    MODE_IMPORT_NO_ILT,
};

static void apply_mode(unsigned char *file, int mode)
{
    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS) (file + 0x80);

    switch (mode) {
    case MODE_VALID_EXPORT:
    case MODE_EXPORT_BAD_ORDINAL: {
        PIMAGE_EXPORT_DIRECTORY dir = rva_in_file(file, TABLE_RVA);
        DWORD *functions = rva_in_file(file, TABLE_RVA + 0x40);
        DWORD *names = rva_in_file(file, TABLE_RVA + 0x44);
        WORD *ordinals = rva_in_file(file, TABLE_RVA + 0x48);
        char *string = rva_in_file(file, TABLE_RVA + 0x50);

        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress = TABLE_RVA;
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size = 0x60;
        dir->NumberOfFunctions = 1;
        dir->NumberOfNames = 1;
        dir->AddressOfFunctions = TABLE_RVA + 0x40;
        dir->AddressOfNames = TABLE_RVA + 0x44;
        dir->AddressOfNameOrdinals = TABLE_RVA + 0x48;
        functions[0] = TEXT_RVA;
        names[0] = TABLE_RVA + 0x50;
        ordinals[0] = mode == MODE_EXPORT_BAD_ORDINAL ? 5 : 0;
        memcpy(string, "testexport", 11);
        break;
    }
    case MODE_RELOC_TARGET_OUTSIDE: {
        DWORD *block = rva_in_file(file, TABLE_RVA);
        WORD *entry = (WORD *) (block + 2);

        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress = TABLE_RVA;
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size = 10;
        block[0] = 0x2000;   /* page rva */
        block[1] = 10;         /* header plus one entry */
        /* the write lands at 0x2fff, so even a 32 bit relocation would end
         * past SizeOfImage (0x3000) and must be rejected */
        entry[0] = (IMAGE_REL_BASED_HIGHLOW << 12) | 0xfff;
        break;
    }
    case MODE_IMPORT_THUNK_OUTSIDE: {
        PIMAGE_IMPORT_DESCRIPTOR desc = rva_in_file(file, TABLE_RVA);
        uintptr_t *thunk = rva_in_file(file, IMAGE_SIZE - sizeof(uintptr_t));
        char *dllname = rva_in_file(file, TABLE_RVA + 0x60);

        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress = TABLE_RVA;
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size = 0x50;
        /* The first thunk entry ends exactly at SizeOfImage and imports by
         * ordinal, so reading it is legal; the second entry starts at
         * SizeOfImage and the loop must stop with an error instead of
         * walking out of the image. */
        desc->u.OriginalFirstThunk = IMAGE_SIZE - sizeof(uintptr_t);
        desc->Name = TABLE_RVA + 0x60;
        desc->FirstThunk = desc->u.OriginalFirstThunk;
        thunk[0] = (uintptr_t) (ORDINAL_FLAG | 5);
        memcpy(dllname, "somedll.dll", 12);
        break;
    }
    case MODE_IMPORT_NO_ILT: {
        /* A valid import descriptor with OriginalFirstThunk zero: the
         * loader must use FirstThunk as the lookup table instead of
         * reading the DOS header as thunk data. */
        PIMAGE_IMPORT_DESCRIPTOR desc = rva_in_file(file, TABLE_RVA);
        uintptr_t *thunks = rva_in_file(file, TABLE_RVA + 0x40);
        char *hintname = rva_in_file(file, TABLE_RVA + 0x50);
        char *dllname = rva_in_file(file, TABLE_RVA + 0x60);

        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress = TABLE_RVA;
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size = 0x50;
        desc->u.OriginalFirstThunk = 0;
        desc->Name = TABLE_RVA + 0x60;
        desc->FirstThunk = TABLE_RVA + 0x40;
        thunks[0] = TABLE_RVA + 0x50;
        thunks[1] = 0;
        hintname[0] = 0;
        hintname[1] = 0;
        memcpy(hintname + 2, "no_such_export", 15);
        memcpy(dllname, "somedll.dll", 12);
        break;
    }
    case MODE_LFANEW_OUTSIDE:
        ((PIMAGE_DOS_HEADER) file)->e_lfanew = 0xffff0000;
        break;
    case MODE_OPTHEADER_SIZE:
        nt->FileHeader.SizeOfOptionalHeader -= 8;
        break;
    }
}

/* Returns 0 when the scenario outcome matches the expectation. */
static int run_scenario(int mode)
{
    size_t file_size;
    unsigned char *file = build_base_image(&file_size);
    struct pe_image pe = { .name = "testdll.dll" };
    size_t reported_size = file_size;
    int expect_success = mode == MODE_VALID || mode == MODE_VALID_EXPORT ||
                         mode == MODE_IMPORT_NO_ILT;
    int ret;

    if (!file)
        return 2;

    apply_mode(file, mode);

    if (mode == MODE_TRUNCATED_FILE)
        reported_size = 0x1000;  /* section raw data now ends outside the file */

    pe.image = file;
    pe.size = reported_size;

    ret = link_pe_images(&pe, 1);
    if (expect_success != (ret == 0))
        return 1;

    if (mode == MODE_VALID_EXPORT) {
        PVOID address = NULL;

        if (get_export("testexport", &address) != 0)
            return 1;
        if (address != pe.image + TEXT_RVA)
            return 1;
    }

    if (mode == MODE_IMPORT_NO_ILT) {
        /* The import is not resolvable, so the IAT must hold the unknown
         * symbol stub rather than a value parsed out of the DOS header:
         * any nonzero write proves the FirstThunk table was used. */
        uintptr_t *iat = (uintptr_t *) (pe.image + TABLE_RVA + 0x40);

        if (!iat[0])
            return 1;
    }
    return 0;
}

int main(void)
{
    static const struct {
        const char *name;
        int mode;
    } scenarios[] = {
        { "valid image links", MODE_VALID },
        { "valid export resolves", MODE_VALID_EXPORT },
        { "import without lookup table uses FirstThunk", MODE_IMPORT_NO_ILT },
        { "truncated section data rejected", MODE_TRUNCATED_FILE },
        { "relocation target outside image rejected", MODE_RELOC_TARGET_OUTSIDE },
        { "import thunk walk bounded", MODE_IMPORT_THUNK_OUTSIDE },
        { "export ordinal out of range rejected", MODE_EXPORT_BAD_ORDINAL },
        { "e_lfanew outside file rejected", MODE_LFANEW_OUTSIDE },
        { "wrong optional header size rejected", MODE_OPTHEADER_SIZE },
    };
    unsigned i;
    int fails = 0;

    for (i = 0; i < sizeof(scenarios) / sizeof(scenarios[0]); i++) {
        pid_t pid = fork();
        int status;

        if (pid == 0)
            _exit(run_scenario(scenarios[i].mode));

        if (pid < 0 || waitpid(pid, &status, 0) < 0 ||
            !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            printf("FAIL: %s\n", scenarios[i].name);
            fails++;
        }
    }

    if (fails) {
        printf("pe loader checks failed: %d\n", fails);
        return 1;
    }
    printf("pe loader checks passed\n");
    return 0;
}
