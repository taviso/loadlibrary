// Regression tests for the bounded UTF-8/UTF-16 conversion in
// MultiByteToWideChar and WideCharToMultiByte.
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

typedef int (WINAPI *mb2wc_t)(UINT, DWORD, PCHAR, int, PUSHORT, int);
typedef int (WINAPI *wc2mb_t)(UINT, DWORD, PVOID, int, PVOID, int, PVOID, PVOID);

static void *lookup(const char *name)
{
    ENTRY key = { .key = (char *) name }, *item = NULL;

    if (!crtexports.size)
        return NULL;
    if (!hsearch_r(key, FIND, &item, &crtexports))
        return NULL;
    return item ? item->data : NULL;
}

static void test_ascii_roundtrip(mb2wc_t mb2wc, wc2mb_t wc2mb)
{
    uint16_t wide[16];
    char ansi[16];
    int result;

    /* Plain ASCII converts one to one in both directions. */
    memset(wide, 0, sizeof wide);
    result = mb2wc(65001, 0, "hello", -1, wide, 16);
    CHECK(result == 6);
    CHECK(wide[0] == 'h');
    CHECK(wide[4] == 'o');
    CHECK(wide[5] == 0);

    memset(ansi, 0, sizeof ansi);
    result = wc2mb(65001, 0, wide, -1, ansi, 16, NULL, NULL);
    CHECK(result == 6);
    CHECK(strcmp(ansi, "hello") == 0);
}

static void test_size_queries(mb2wc_t mb2wc, wc2mb_t wc2mb)
{
    int result;

    /* A NULL output or zero capacity is a size query. */
    result = mb2wc(65001, 0, "hello", -1, NULL, 0);
    CHECK(result == 6);

    /* U+00E9 is one UTF-16 element but two UTF-8 bytes, so the query
     * size counts decoded elements, not input bytes. */
    result = mb2wc(65001, 0, "\xc3\xa9", 2, NULL, 0);
    CHECK(result == 1);
}

static void test_utf8_decoding(mb2wc_t mb2wc)
{
    uint16_t wide[8];
    int result;

    /* U+00E9 e-acute: 2 UTF-8 bytes, 1 UTF-16 element. */
    memset(wide, 0, sizeof wide);
    result = mb2wc(65001, 0, "\xc3\xa9", 2, wide, 8);
    CHECK(result == 1);
    CHECK(wide[0] == 0xe9);

    /* U+20AC euro sign: 3 UTF-8 bytes, 1 UTF-16 element. */
    memset(wide, 0, sizeof wide);
    result = mb2wc(65001, 0, "\xe2\x82\xac", 3, wide, 8);
    CHECK(result == 1);
    CHECK(wide[0] == 0x20ac);

    /* U+1F600 emoji: 4 UTF-8 bytes, surrogate pair in UTF-16. */
    memset(wide, 0, sizeof wide);
    result = mb2wc(65001, 0, "\xf0\x9f\x98\x80", 4, wide, 8);
    CHECK(result == 2);
    CHECK(wide[0] == 0xd83d);
    CHECK(wide[1] == 0xde00);
}

static void test_utf8_encoding(wc2mb_t wc2mb)
{
    char ansi[16];
    static const uint16_t pair[3] = { 0xd83d, 0xde00, 0 };
    static const uint16_t euro[2] = { 0x20ac, 0 };
    int result;

    /* The surrogate pair encodes back to the 4 byte UTF-8 sequence. */
    memset(ansi, 0, sizeof ansi);
    result = wc2mb(65001, 0, (PVOID) pair, 2, ansi, 16, NULL, NULL);
    CHECK(result == 4);
    CHECK((unsigned char) ansi[0] == 0xf0);
    CHECK((unsigned char) ansi[1] == 0x9f);
    CHECK((unsigned char) ansi[2] == 0x98);
    CHECK((unsigned char) ansi[3] == 0x80);

    memset(ansi, 0, sizeof ansi);
    result = wc2mb(65001, 0, (PVOID) euro, 1, ansi, 16, NULL, NULL);
    CHECK(result == 3);
    CHECK((unsigned char) ansi[0] == 0xe2);
    CHECK((unsigned char) ansi[1] == 0x82);
    CHECK((unsigned char) ansi[2] == 0xac);
}

static void test_embedded_nul(mb2wc_t mb2wc, wc2mb_t wc2mb)
{
    static const char input[] = { 'a', 0, 'b', 0 };
    uint16_t wide[8];
    char ansi[8];
    int result;

    /* Explicit lengths convert embedded NULs instead of stopping at the
     * first one; the CRT environment block depends on this. */
    memset(wide, 0xAA, sizeof wide);
    result = mb2wc(65001, 0, (PCHAR) input, 4, wide, 8);
    CHECK(result == 4);
    CHECK(wide[0] == 'a');
    CHECK(wide[1] == 0);
    CHECK(wide[2] == 'b');
    CHECK(wide[3] == 0);

    memset(ansi, 0xAA, sizeof ansi);
    result = wc2mb(65001, 0, wide, 4, ansi, 8, NULL, NULL);
    CHECK(result == 4);
    CHECK(memcmp(ansi, input, 4) == 0);
}

static void test_insufficient_buffer(mb2wc_t mb2wc, wc2mb_t wc2mb)
{
    uint16_t wide[4];
    char ansi[4];
    int result;

    /* An undersized output fails the call instead of truncating. */
    memset(wide, 0xAA, sizeof wide);
    result = mb2wc(65001, 0, "hello", -1, wide, 3);
    CHECK(result == 0);

    memset(ansi, 0xAA, sizeof ansi);
    {
        static const uint16_t input[6] = { 'h', 'e', 'l', 'l', 'o', 0 };
        result = wc2mb(65001, 0, (PVOID) input, -1, ansi, 3, NULL, NULL);
    }
    CHECK(result == 0);
}

static void test_unpaired_surrogate(wc2mb_t wc2mb)
{
    char ansi[8];
    static const uint16_t input[2] = { 0xd800, 0 };
    int result;

    /* An unpaired surrogate cannot be represented; it must become the
     * replacement character rather than invalid output. */
    memset(ansi, 0, sizeof ansi);
    result = wc2mb(65001, 0, (PVOID) input, 1, ansi, 8, NULL, NULL);
    CHECK(result == 3);
    CHECK((unsigned char) ansi[0] == 0xef);
    CHECK((unsigned char) ansi[1] == 0xbf);
    CHECK((unsigned char) ansi[2] == 0xbd);
}

int main(void)
{
    mb2wc_t mb2wc = lookup("MultiByteToWideChar");
    wc2mb_t wc2mb = lookup("WideCharToMultiByte");

    CHECK(mb2wc && wc2mb);
    if (!mb2wc || !wc2mb)
        return 1;

    test_ascii_roundtrip(mb2wc, wc2mb);
    test_size_queries(mb2wc, wc2mb);
    test_utf8_decoding(mb2wc);
    test_utf8_encoding(wc2mb);
    test_embedded_nul(mb2wc, wc2mb);
    test_insufficient_buffer(mb2wc, wc2mb);
    test_unpaired_surrogate(wc2mb);

    if (fails) {
        printf("win32 api checks failed: %d\n", fails);
        return 1;
    }
    printf("win32 api checks passed\n");
    return 0;
}
