// Regression tests for the Win32 API emulation fixes. Host side test:
// links the objects implementing the APIs directly and checks the copy
// and size semantics against the documented contracts.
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

/* TLS storage is owned by pe_linker.c in the real binary. */
uintptr_t LocalStorage[1024] = {0};
PFLS_CALLBACK_FUNCTION FlsCallbacks[1024] = {0};

typedef DWORD (WINAPI *getlongpatha_t)(LPCSTR, LPSTR, DWORD);
typedef DWORD (WINAPI *getlongpathw_t)(LPCWSTR, PWCHAR, DWORD);
typedef DWORD (WINAPI *getcurdirw_t)(DWORD, PVOID);
typedef DWORD (WINAPI *getenvvar_t)(PWCHAR, PVOID, DWORD);
typedef VOID (WINAPI *rtlinitunicode_t)(PUNICODE_STRING, PWCHAR);
typedef BOOL (WINAPI *flsfree_t)(DWORD);

static void *lookup(const char *name)
{
    ENTRY key = { .key = (char *) name }, *item = NULL;

    if (!crtexports.size)
        return NULL;
    if (!hsearch_r(key, FIND, &item, &crtexports))
        return NULL;
    return item ? item->data : NULL;
}

static void test_long_path_names(void)
{
    getlongpatha_t GetLongPathNameA = lookup("GetLongPathNameA");
    getlongpathw_t GetLongPathNameW = lookup("GetLongPathNameW");
    char ansi[32];
    uint16_t wide[32];
    static const uint16_t inputw[] = L"C:\\TEST.TXT";
    DWORD result;

    CHECK(GetLongPathNameA && GetLongPathNameW);
    if (!GetLongPathNameA || !GetLongPathNameW)
        return;

    /* "C:\TEST.TXT" is 11 characters; a smaller buffer must report the
     * required size including the NUL and copy nothing, a sufficient
     * buffer gets the terminated string and the length without NUL. */
    memset(ansi, 0xAA, sizeof ansi);
    result = GetLongPathNameA("C:\\TEST.TXT", ansi, 5);
    CHECK(result == 12);
    CHECK(ansi[0] == (char) 0xAA);

    memset(ansi, 0xAA, sizeof ansi);
    result = GetLongPathNameA("C:\\TEST.TXT", ansi, sizeof ansi);
    CHECK(result == 11);
    CHECK(memcmp(ansi, "C:\\TEST.TXT", 12) == 0);

    memset(wide, 0xAA, sizeof wide);
    result = GetLongPathNameW(inputw, wide, 5);
    CHECK(result == 12);
    CHECK(wide[0] == 0xAAAA);

    memset(wide, 0xAA, sizeof wide);
    result = GetLongPathNameW(inputw, wide, 32);
    CHECK(result == 11);
    CHECK(wide[11] == 0);
}

static void test_current_directory(void)
{
    getcurdirw_t GetCurrentDirectoryW = lookup("GetCurrentDirectoryW");
    uint16_t buffer[32];
    DWORD result;

    CHECK(GetCurrentDirectoryW);
    if (!GetCurrentDirectoryW)
        return;

    /* C:\Windows\System32 is 19 characters. */
    memset(buffer, 0xAA, sizeof buffer);
    result = GetCurrentDirectoryW(32, buffer);
    CHECK(result == 19);
    CHECK(buffer[0] == 'C');
    CHECK(buffer[19] == 0);

    memset(buffer, 0xAA, sizeof buffer);
    result = GetCurrentDirectoryW(10, buffer);
    CHECK(result == 20);
    CHECK(buffer[0] == 0xAAAA);
}

static void test_environment_variable(void)
{
    getenvvar_t GetEnvironmentVariableW = lookup("GetEnvironmentVariableW");
    static const uint16_t known[] = L"MP_METASTORE_DISABLE";
    static const uint16_t unknown[] = L"NO_SUCH_VARIABLE_ANYWHERE";
    uint16_t buffer[8];
    DWORD result;

    CHECK(GetEnvironmentVariableW);
    if (!GetEnvironmentVariableW)
        return;

    /* The emulated variables have the value "1": exactly one character
     * plus terminator. A one character buffer must not be overflowed. */
    memset(buffer, 0xAA, sizeof buffer);
    result = GetEnvironmentVariableW(known, buffer, 8);
    CHECK(result == 1);
    CHECK(buffer[0] == '1');
    CHECK(buffer[1] == 0);

    memset(buffer, 0xAA, sizeof buffer);
    result = GetEnvironmentVariableW(known, buffer, 1);
    CHECK(result == 2);
    CHECK(buffer[0] == 0xAAAA);
    CHECK(buffer[1] == 0xAAAA);

    memset(buffer, 0xAA, sizeof buffer);
    result = GetEnvironmentVariableW(unknown, buffer, 8);
    CHECK(result == 0);
    CHECK(buffer[0] == 0xAAAA);
}

static void test_unicode_string(void)
{
    rtlinitunicode_t RtlInitUnicodeString = lookup("RtlInitUnicodeString");
    static const uint16_t input[] = L"abcde";
    UNICODE_STRING ustr;

    CHECK(RtlInitUnicodeString);
    if (!RtlInitUnicodeString)
        return;

    memset(&ustr, 0, sizeof ustr);
    RtlInitUnicodeString(&ustr, input);

    /* Length excludes the terminator, MaximumLength includes it. */
    CHECK(ustr.Length == 10);
    CHECK(ustr.MaximumLength == 12);
    CHECK(ustr.Buffer == input);

    memset(&ustr, 0xAA, sizeof ustr);
    RtlInitUnicodeString(&ustr, NULL);
    CHECK(ustr.Length == 0);
    CHECK(ustr.MaximumLength == 0);
    CHECK(ustr.Buffer == NULL);
}

static void test_flsfree_invalid_index(void)
{
    flsfree_t FlsFree = lookup("FlsFree");

    CHECK(FlsFree);
    if (!FlsFree)
        return;

    /* The index is caller controlled; probing the callback table with an
     * out of range index must not happen. This used to read past the end
     * of the table. */
    FlsFree(0);
    FlsFree(0xffff0000);
}

int main(void)
{
    test_long_path_names();
    test_current_directory();
    test_environment_variable();
    test_unicode_string();
    test_flsfree_invalid_index();

    if (fails) {
        printf("win32 api checks failed: %d\n", fails);
        return 1;
    }
    printf("win32 api checks passed\n");
    return 0;
}
