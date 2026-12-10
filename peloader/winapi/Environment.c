#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdbool.h>
#include <stdlib.h>
#include <search.h>
#include <assert.h>

#include "winnt_types.h"
#include "pe_linker.h"
#include "ntoskernel.h"
#include "log.h"
#include "winexports.h"
#include "util.h"
#include "winstrings.h"

#define ERROR_ENVVAR_NOT_FOUND 203

extern void WINAPI SetLastError(DWORD dwErrCode);

WCHAR EnvironmentStrings[] =
        L"ALLUSERSPROFILE=AllUsersProfile\0"
        L"ALLUSERSAPPDATA=AllUsersAppdata\0";

STATIC PVOID WINAPI GetEnvironmentStringsW(void) {
    DebugLog("");

    return EnvironmentStrings;
}

STATIC BOOL WINAPI FreeEnvironmentStringsW(PVOID lpszEnvironmentBlock) {
    DebugLog("%p", lpszEnvironmentBlock);

    return TRUE;
}

STATIC DWORD WINAPI GetEnvironmentVariableW(PWCHAR lpName, PVOID lpBuffer, DWORD nSize) {
    static const uint16_t kOne[] = L"1";
    char *AnsiName = CreateAnsiFromWide(lpName);
    const uint16_t *value = NULL;
    size_t length;

    DebugLog("%p [%s], %p, %u", lpName, AnsiName, lpBuffer, nSize);

    if (strcmp(AnsiName, "MpAsyncWorkMaxThreads") == 0) {
        value = kOne;
    } else if (strcmp(AnsiName, "MP_FOLDERSCAN_THREAD_COUNT") == 0) {
        value = kOne;
    } else if (strcmp(AnsiName, "MP_PERSISTEDSTORE_DISABLE") == 0) {
        value = kOne;
    } else if (strcmp(AnsiName, "MP_METASTORE_DISABLE") == 0) {
        value = kOne;
    }

    free(AnsiName);

    /* The old code memset the buffer with the character count as a byte
     * count, copied the value regardless of nSize (a one character buffer
     * still got four bytes written into it) and derived the return value
     * by scanning the partially zeroed buffer back. Unknown variables
     * must leave the caller's buffer untouched. */
    if (!value) {
        SetLastError(ERROR_ENVVAR_NOT_FOUND);
        return 0;
    }

    length = CountWideChars(value);

    if (nSize < length + 1)
        return length + 1;

    memcpy(lpBuffer, value, (length + 1) * sizeof(uint16_t));
    return length;
}

// MPENGINE is very fussy about what ExpandEnvironmentStringsW returns.
STATIC DWORD WINAPI ExpandEnvironmentStringsW(PWCHAR lpSrc, PWCHAR lpDst, DWORD nSize) {
    PCHAR AnsiString = CreateAnsiFromWide(lpSrc);
    DWORD Result;
    struct {
        PCHAR Src;
        PWCHAR Dst;
    } KnownPaths[] = {
            {"%ProgramFiles%",              L"C:\\Program Files"},
            {"%AllUsersProfile%",           L"C:\\ProgramData"},
            {"%PATH%",                      L"C:\\Path"},
            {"%windir%",                    L"C:\\Windows"},
            {"%WINDIR%",                    L"C:\\Windows"},
            {"%systemroot%",                    L"C:\\Windows"},
            {"%SYSTEMROOT%",                    L"C:\\Windows"},
            {"%ProgramFiles(x86)%",         L"C:\\Program Files"},
            {"%WINDIR%\\system32\\drivers", L"C:\\WINDOWS\\system32\\drivers"},
            {"%windir%\\temp",              L"C:\\WINDOWS\\temp"},
            {"%CommonProgramFiles%",        L"C:\\CommonProgramFiles"},
            {"%ProgramData%",        L"C:\\ProgramData"},
            {NULL},
    };

    DebugLog("%p [%s], %p, %u", lpSrc, AnsiString, lpDst, nSize);

    for (int i = 0; KnownPaths[i].Src; i++) {
        if (strncmp(AnsiString, KnownPaths[i].Src, strlen(KnownPaths[i].Src)) == 0) {
            Result = CountWideChars(KnownPaths[i].Dst) + 1;
            if (nSize < Result) {
                goto finish;
            }
            memcpy(lpDst, KnownPaths[i].Dst, Result * 2);
            goto finish;
        }
    }

    free(AnsiString);

    if (nSize < CountWideChars(lpSrc) + 1) {
        return CountWideChars(lpSrc) + 1;
    }

    memcpy(lpDst, lpSrc, (1 + CountWideChars(lpSrc)) * 2);

    return CountWideChars(lpSrc) + 1;

    finish:
    free(AnsiString);
    return Result;
}

static DWORD WINAPI GetEnvironmentVariableA(PCHAR lpName, PVOID lpBuffer, DWORD nSize) {
    DebugLog("%s, %p, %u", lpName, lpBuffer, nSize);
    return 0;
}

DECLARE_CRT_EXPORT("GetEnvironmentStringsW", GetEnvironmentStringsW);

DECLARE_CRT_EXPORT("FreeEnvironmentStringsW", FreeEnvironmentStringsW);

DECLARE_CRT_EXPORT("GetEnvironmentVariableW", GetEnvironmentVariableW);

DECLARE_CRT_EXPORT("ExpandEnvironmentStringsW", ExpandEnvironmentStringsW);

DECLARE_CRT_EXPORT("GetEnvironmentVariableA", GetEnvironmentVariableA);
