// Regression tests for the Win32 API emulation fixes. Host side test:
// links the objects implementing the APIs directly and checks the
// handle, sizing and truncation contracts.
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <stdbool.h>
#include <search.h>

#include "winnt_types.h"
#include "pe_linker.h"
#include "ntoskernel.h"

static int fails;

#define CHECK(cond) do {                                                \
        if (!(cond)) {                                                  \
                printf("FAIL %s:%d: %s\n", __func__, __LINE__, #cond);  \
                fails++;                                                \
        }                                                               \
} while (0)

/* The CRT export registration constructors reference these tables, which
 * normally live in pe_linker.c; this test links only a few objects. */
struct hsearch_data crtexports = {0};
struct hsearch_data extraexports = {0};

typedef BOOL (WINAPI *duphandle_t)(HANDLE, HANDLE, HANDLE, PHANDLE, DWORD, BOOL, DWORD);
typedef LONG WINAPI (*regcreate_t)(HANDLE, PVOID, DWORD, PVOID, DWORD, PVOID, PVOID, PVOID, PDWORD);
typedef DWORD WINAPI (*reggetvalue_t)(PVOID, LPCSTR, LPCSTR, DWORD, LPDWORD, PVOID, LPDWORD);
typedef VOID (WINAPI *getsysinfo_t)(PVOID);
typedef DWORD (WINAPI *getmodfilename_t)(HANDLE, PCHAR, DWORD);

static void *lookup(const char *name)
{
    ENTRY key = { .key = (char *) name }, *item = NULL;

    if (!crtexports.size)
        return NULL;
    if (!hsearch_r(key, FIND, &item, &crtexports))
        return NULL;
    return item ? item->data : NULL;
}

static void test_duplicate_handle(void)
{
    duphandle_t DuplicateHandle = lookup("DuplicateHandle");
    HANDLE out = NULL;

    CHECK(DuplicateHandle);
    if (!DuplicateHandle)
        return;

    /* The duplicate must refer to the object being duplicated, not to
     * the process pseudo-handle. */
    CHECK(DuplicateHandle((HANDLE) -1, (HANDLE) 0x1234, (HANDLE) -1,
                          &out, 0, FALSE, 2) == TRUE);
    CHECK(out == (HANDLE) 0x1234);
}

static void test_registry_create(void)
{
    regcreate_t RegCreateKeyExW = lookup("RegCreateKeyExW");
    static const uint16_t subkey[] = L"Software\\Test";
    HANDLE key = NULL;
    DWORD disposition = 0;
    LONG result;

    CHECK(RegCreateKeyExW);
    if (!RegCreateKeyExW)
        return;

    /* Success must yield a valid handle and a creation disposition;
     * previously the output was never written at all. */
    result = RegCreateKeyExW((HANDLE) 0x80000001, subkey, 0, NULL, 0,
                             NULL, NULL, &key, &disposition);
    CHECK(result == 0);
    CHECK(key != NULL);
    CHECK(disposition == 1);
}

static void test_registry_value_sizes(void)
{
    reggetvalue_t RegGetValueA = lookup("RegGetValueA");
    char buffer[32];
    DWORD size;
    DWORD result;

    CHECK(RegGetValueA);
    if (!RegGetValueA)
        return;

    /* "Windows Server 2022 Standard" is 28 characters; the reported size
     * counts the terminating null, and an exactly sized buffer must fit
     * the copy including that null. */
    size = 0;
    result = RegGetValueA(NULL, NULL, "ProductName", 0, NULL, NULL, &size);
    CHECK(result == 0);
    CHECK(size == 29);

    size = 28;
    memset(buffer, 0xAA, sizeof buffer);
    result = RegGetValueA(NULL, NULL, "ProductName", 0, NULL, buffer, &size);
    CHECK(result != 0 || buffer[28] != 0);

    size = sizeof buffer;
    memset(buffer, 0, sizeof buffer);
    result = RegGetValueA(NULL, NULL, "ProductName", 0, NULL, buffer, &size);
    CHECK(result == 0);
    CHECK(size == 29);
    CHECK(strcmp(buffer, "Windows Server 2022 Standard") == 0);
    CHECK(buffer[28] == 0);
}

static void test_system_info(void)
{
    getsysinfo_t GetSystemInfo = lookup("GetSystemInfo");
    struct {
        DWORD dwOemId;
        DWORD dwPageSize;
        PVOID lpMinimumApplicationAddress;
        PVOID lpMaximumApplicationAddress;
        ULONG_PTR dwActiveProcessorMask;
        DWORD dwNumberOfProcessors;
        DWORD dwProcessorsType;
        DWORD dwAllocationGranularity;
        WORD wProcessorLevel;
        WORD wProcessorRevision;
    } info;

    CHECK(GetSystemInfo);
    if (!GetSystemInfo)
        return;

    memset(&info, 0xAA, sizeof info);
    GetSystemInfo(&info);

    /* The structure must be fully initialized and the architecture must
     * match the build. */
    CHECK(info.dwPageSize == 0x1000);
#if defined(__x86_64__)
    CHECK((info.dwOemId & 0xffff) == 9);
#else
    CHECK((info.dwOemId & 0xffff) == 0);
#endif
    CHECK(info.dwNumberOfProcessors != 0xAAAAAAAA);
}

static void test_module_file_name(void)
{
    getmodfilename_t GetModuleFileNameA = lookup("GetModuleFileNameA");
    char buffer[64];
    DWORD result;

    CHECK(GetModuleFileNameA);
    if (!GetModuleFileNameA)
        return;

    /* nSize zero must not touch the buffer at all. */
    memset(buffer, 0xAA, sizeof buffer);
    result = GetModuleFileNameA(NULL, buffer, 0);
    CHECK(result == 0);
    CHECK(buffer[0] == (char) 0xAA);

    /* "C:\dummy\fakename.exe" is 21 characters. */
    memset(buffer, 0, sizeof buffer);
    result = GetModuleFileNameA(NULL, buffer, sizeof buffer);
    CHECK(result == 21);
    CHECK(strcmp(buffer, "C:\\dummy\\fakename.exe") == 0);

    /* Truncation terminates at the end of the buffer. */
    memset(buffer, 0xAA, sizeof buffer);
    result = GetModuleFileNameA(NULL, buffer, 8);
    CHECK(result == 8);
    CHECK(buffer[7] == 0);
    CHECK(buffer[8] == (char) 0xAA);
}

int main(void)
{
    test_duplicate_handle();
    test_registry_create();
    test_registry_value_sizes();
    test_system_info();
    test_module_file_name();

    if (fails) {
        printf("win32 api checks failed: %d\n", fails);
        return 1;
    }
    printf("win32 api checks passed\n");
    return 0;
}
