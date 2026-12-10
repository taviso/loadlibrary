// Host-side tests for the SystemTime/FileTime conversions.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.

#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdbool.h>
#include <search.h>
#include <string.h>
#include <wchar.h>

#include "winnt_types.h"
#include "winapi_abi.h"

/* crtexports is owned by pe_linker.c in the real binary; only a few
 * objects are linked here. */
struct hsearch_data crtexports = {0};

typedef struct _SYSTEMTIME {
    WORD wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds;
} SYSTEMTIME, *PSYSTEMTIME;

typedef BOOL (WINAPI *stft_t)(SYSTEMTIME *, FILETIME *);
typedef BOOL (WINAPI *ftst_t)(FILETIME *, SYSTEMTIME *);

static void *lookup(const char *name)
{
    ENTRY e = { (char *)name, NULL }, *ep = NULL;
    hsearch_r(e, FIND, &ep, &crtexports);
    return ep ? ep->data : NULL;
}

#define CHECK(x) do { if (!(x)) { printf("FAIL %d: %s\n", __LINE__, #x); fails++; } } while (0)

int main(void)
{
    int fails = 0;
    stft_t SystemTimeToFileTime = lookup("SystemTimeToFileTime");
    ftst_t FileTimeToSystemTime = lookup("FileTimeToSystemTime");
    CHECK(SystemTimeToFileTime && FileTimeToSystemTime);
    if (!SystemTimeToFileTime || !FileTimeToSystemTime)
        return 1;

    /* FILETIME epoch: 1601-01-01 00:00:00 UTC == zero */
    SYSTEMTIME st = { 1601, 1, 0, 1, 0, 0, 0, 0 };
    FILETIME ft = {0, 0};
    CHECK(SystemTimeToFileTime(&st, &ft));
    CHECK(ft.dwLowDateTime == 0 && ft.dwHighDateTime == 0);

    /* round trip the epoch */
    SYSTEMTIME out = {0};
    CHECK(FileTimeToSystemTime(&ft, &out));
    CHECK(out.wYear == 1601 && out.wMonth == 1 && out.wDay == 1);
    CHECK(out.wDayOfWeek == 1); /* Monday */
    CHECK(out.wHour == 0 && out.wMinute == 0 && out.wSecond == 0);

    /* pre-1970 date must work: 1900-01-01 12:30:45 */
    SYSTEMTIME st2 = { 1900, 1, 0, 1, 12, 30, 45, 123 };
    FILETIME ft2;
    CHECK(SystemTimeToFileTime(&st2, &ft2));
    memset(&out, 0, sizeof out);
    CHECK(FileTimeToSystemTime(&ft2, &out));
    CHECK(out.wYear == 1900 && out.wMonth == 1 && out.wDay == 1);
    CHECK(out.wHour == 12 && out.wMinute == 30 && out.wSecond == 45);
    CHECK(out.wMilliseconds == 123);

    /* unix epoch: 1970-01-01 == 116444736000000000 */
    SYSTEMTIME st3 = { 1970, 1, 0, 1, 0, 0, 0, 0 };
    FILETIME ft3;
    CHECK(SystemTimeToFileTime(&st3, &ft3));
    CHECK(((uint64_t)ft3.dwHighDateTime << 32 | ft3.dwLowDateTime) == 116444736000000000ULL);

    /* modern round trip: 2024-02-29 (leap) */
    SYSTEMTIME st4 = { 2024, 2, 0, 29, 23, 59, 58, 999 };
    FILETIME ft4;
    CHECK(SystemTimeToFileTime(&st4, &ft4));
    memset(&out, 0, sizeof out);
    CHECK(FileTimeToSystemTime(&ft4, &out));
    CHECK(out.wYear == 2024 && out.wMonth == 2 && out.wDay == 29);
    CHECK(out.wDayOfWeek == 4); /* Thursday */
    CHECK(out.wHour == 23 && out.wMinute == 59 && out.wSecond == 58 && out.wMilliseconds == 999);

    /* invalid dates must be rejected, not normalized */
    SYSTEMTIME bad1 = { 2023, 2, 0, 30, 0, 0, 0, 0 };  /* Feb 30 */
    SYSTEMTIME bad2 = { 2023, 13, 0, 1, 0, 0, 0, 0 };  /* month 13 */
    SYSTEMTIME bad3 = { 2023, 2, 0, 29, 0, 0, 0, 0 };  /* Feb 29 non-leap */
    SYSTEMTIME bad4 = { 2023, 1, 0, 1, 24, 0, 0, 0 };  /* hour 24 */
    SYSTEMTIME bad5 = { 1600, 1, 0, 1, 0, 0, 0, 0 };   /* before FILETIME epoch */
    FILETIME ftbad;
    CHECK(!SystemTimeToFileTime(&bad1, &ftbad));
    CHECK(!SystemTimeToFileTime(&bad2, &ftbad));
    CHECK(!SystemTimeToFileTime(&bad3, &ftbad));
    CHECK(!SystemTimeToFileTime(&bad4, &ftbad));
    CHECK(!SystemTimeToFileTime(&bad5, &ftbad));
    /* but 2024-02-29 leap is fine (covered above), and 2000-02-29 (century leap) */
    SYSTEMTIME leap = { 2000, 2, 0, 29, 0, 0, 0, 0 };
    CHECK(SystemTimeToFileTime(&leap, &ftbad));

    if (!fails) printf("win32 time conversion checks passed\n");
    return fails ? 1 : 0;
}
