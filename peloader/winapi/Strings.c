#include <stdint.h>
#include <stdlib.h>
#include <stddef.h>
#include <string.h>
#include <stdbool.h>
#include <search.h>
#include <assert.h>
#include <ctype.h>
#include <limits.h>

#include "winnt_types.h"
#include "pe_linker.h"
#include "ntoskernel.h"
#include "log.h"
#include "winexports.h"
#include "util.h"
#include "winstrings.h"

#define MB_ERR_INVALID_CHARS 8
#define MB_PRECOMPOSED 1
#define WC_ERR_INVALID_CHARS 0x80
#define ERROR_INVALID_PARAMETER 87
#define ERROR_INSUFFICIENT_BUFFER 122
#define ERROR_NO_UNICODE_TRANSLATION 1113

extern VOID WINAPI SetLastError(DWORD dwErrCode);

STATIC int WINAPI MultiByteToWideChar(UINT CodePage,
                                      DWORD dwFlags,
                                      PCHAR lpMultiByteStr,
                                      int cbMultiByte,
                                      PUSHORT lpWideCharStr,
                                      int cchWideChar)
{
    size_t i;

    DebugLog("%u, %#x, %p, %u, %p, %u", CodePage,
                                        dwFlags,
                                        lpMultiByteStr,
                                        cbMultiByte,
                                        lpWideCharStr,
                                        cchWideChar);

    if ((dwFlags & ~(MB_ERR_INVALID_CHARS | MB_PRECOMPOSED)) != 0) {
        LogMessage("Unsupported Conversion Flags %#x", dwFlags);
    }

    if (CodePage != 0 && CodePage != 65001) {
        DebugLog("Unsupported CodePage %u", CodePage);
    }

    if (cbMultiByte == 0)
        return 0;

    if (cbMultiByte == -1)
        cbMultiByte = strlen(lpMultiByteStr) + 1;

    if (cchWideChar == 0)
        return cbMultiByte;

    // cbMultibyte is the number of *bytes* to process.
    // cchWideChar is the number of output *chars* expected.
    if (cbMultiByte > cchWideChar) {
        return 0;
    }

    for (i = 0; i < cbMultiByte; i++) {
        lpWideCharStr[i] = (uint8_t) lpMultiByteStr[i];
        if (dwFlags & MB_ERR_INVALID_CHARS) {
            if (!isascii(lpMultiByteStr[i]) || iscntrl(lpMultiByteStr[i])) {
                lpWideCharStr[i] = '?';
            }
        }
    }

    return i;
}

STATIC int WINAPI
WideCharToMultiByte(UINT CodePage, DWORD dwFlags, PVOID lpWideCharStr, int cchWideChar, PVOID lpMultiByteStr,
                    int cbMultiByte, PVOID lpDefaultChar, PVOID lpUsedDefaultChar) {
    const WCHAR *source = lpWideCharStr;
    uint8_t *destination = lpMultiByteStr;
    size_t count;
    size_t required = 0;
    bool used_default = false;
    int pass;

    DebugLog("%u, %#x, %p, %d, %p, %d, %p, %p", CodePage, dwFlags, lpWideCharStr, cchWideChar, lpMultiByteStr, cbMultiByte, lpDefaultChar, lpUsedDefaultChar);

    if (!source || cchWideChar == 0 || cchWideChar < -1 || cbMultiByte < 0 ||
        (cbMultiByte != 0 && !destination) ||
        (CodePage == 65001 &&
         ((dwFlags & ~WC_ERR_INVALID_CHARS) != 0 || lpDefaultChar || lpUsedDefaultChar))) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }

    if (cchWideChar == -1) {
        count = CountWideChars(source);
        if (count >= INT_MAX) {
            SetLastError(ERROR_INVALID_PARAMETER);
            return 0;
        }
        count++;
    } else {
        count = (size_t)cchWideChar;
    }

    if (CodePage != 0 && CodePage != 65001)
        DebugLog("Unsupported CodePage %u", CodePage);

    // Measure first, then write only if the whole conversion fits. A positive
    // cchWideChar includes embedded NULs and does not imply an extra terminator.
    for (pass = 0; pass < (cbMultiByte == 0 ? 1 : 2); pass++) {
        size_t output = 0;
        size_t i;

        for (i = 0; i < count; i++) {
            uint32_t codepoint = source[i];
            uint8_t bytes[4];
            size_t byte_count;

            if (codepoint >= 0xd800 && codepoint <= 0xdbff &&
                i + 1 < count && source[i + 1] >= 0xdc00 &&
                source[i + 1] <= 0xdfff) {
                codepoint = 0x10000 + ((codepoint - 0xd800) << 10) +
                            (source[++i] - 0xdc00);
            } else if (codepoint >= 0xd800 && codepoint <= 0xdfff) {
                if (CodePage == 65001 && (dwFlags & WC_ERR_INVALID_CHARS)) {
                    SetLastError(ERROR_NO_UNICODE_TRANSLATION);
                    return 0;
                }
                codepoint = 0xfffd;
            }

            if (CodePage == 65001) {
                if (codepoint < 0x80) {
                    bytes[0] = (uint8_t)codepoint;
                    byte_count = 1;
                } else if (codepoint < 0x800) {
                    bytes[0] = 0xc0 | (codepoint >> 6);
                    bytes[1] = 0x80 | (codepoint & 0x3f);
                    byte_count = 2;
                } else if (codepoint < 0x10000) {
                    bytes[0] = 0xe0 | (codepoint >> 12);
                    bytes[1] = 0x80 | ((codepoint >> 6) & 0x3f);
                    bytes[2] = 0x80 | (codepoint & 0x3f);
                    byte_count = 3;
                } else {
                    bytes[0] = 0xf0 | (codepoint >> 18);
                    bytes[1] = 0x80 | ((codepoint >> 12) & 0x3f);
                    bytes[2] = 0x80 | ((codepoint >> 6) & 0x3f);
                    bytes[3] = 0x80 | (codepoint & 0x3f);
                    byte_count = 4;
                }
            } else {
                // Preserve the loader's single-byte approximation for ACP
                // and other code pages until those mappings are implemented.
                if (codepoint > 0xff) {
                    bytes[0] = lpDefaultChar ? *(const uint8_t *)lpDefaultChar : '?';
                    used_default = true;
                } else {
                    bytes[0] = (uint8_t)codepoint;
                }
                byte_count = 1;
            }

            if (output > INT_MAX - byte_count) {
                SetLastError(ERROR_INSUFFICIENT_BUFFER);
                return 0;
            }
            if (pass != 0)
                memcpy(destination + output, bytes, byte_count);
            output += byte_count;
        }

        if (pass == 0) {
            required = output;
            if (cbMultiByte != 0 && required > (size_t)cbMultiByte) {
                SetLastError(ERROR_INSUFFICIENT_BUFFER);
                return 0;
            }
        }
    }

    if (lpUsedDefaultChar)
        *(DWORD *)lpUsedDefaultChar = used_default;
    return (int)required;
}

STATIC BOOL WINAPI GetStringTypeA(DWORD locale, DWORD dwInfoType, PUSHORT lpSrcStr, int cchSrc, PUSHORT lpCharType) {
    DebugLog("%u, %u, %p, %d, %p", locale, dwInfoType, lpSrcStr, cchSrc, lpCharType);

    if (cchSrc>0) 
	    memset(lpCharType, 1, cchSrc * sizeof(USHORT));
    else exit(1);

    return FALSE;
}

STATIC BOOL WINAPI GetStringTypeExA(DWORD locale, DWORD dwInfoType, PUSHORT lpSrcStr, int cchSrc, PUSHORT lpCharType)
{
    DebugLog("%u, %u, %p, %d, %p", locale, dwInfoType, lpSrcStr, cchSrc, lpCharType);

    if (cchSrc>0) 
    	memset(lpCharType, 1, cchSrc * sizeof(USHORT));
    else exit(1);

    return TRUE;
}


STATIC BOOL WINAPI GetStringTypeW(DWORD dwInfoType, PUSHORT lpSrcStr, int cchSrc, PUSHORT lpCharType) {
    DebugLog("%u, %p, %d, %p", dwInfoType, lpSrcStr, cchSrc, lpCharType);

    if (cchSrc>0) 
    	memset(lpCharType, 1, cchSrc * sizeof(USHORT));
    else exit(1);

    return FALSE;
}

STATIC BOOL WINAPI GetStringTypeExW(DWORD locale, DWORD dwInfoType, PUSHORT lpSrcStr, int cchSrc, PUSHORT lpCharType)
{
    DebugLog("%u, %p, %d, %p", dwInfoType, lpSrcStr, cchSrc, lpCharType);

    if (cchSrc>0) 
    	memset(lpCharType, 1, cchSrc * sizeof(USHORT));
    else exit(1);

    return TRUE;
}

STATIC VOID WINAPI RtlInitUnicodeString(PUNICODE_STRING DestinationString, PWCHAR SourceString)
{
    DestinationString->Length = CountWideChars(SourceString) * 2;
    DestinationString->MaximumLength = DestinationString->Length;
    DestinationString->Buffer = SourceString;
}

STATIC PVOID WINAPI UuidFromStringW(PUSHORT StringUuid, PBYTE Uuid) {
    int i;

    DebugLog("%S, %p", StringUuid, Uuid);

    for (i = 0; i < 16; i++) {
        Uuid[i] = 0x41;
    }

    return 0;
}

STATIC INT WINAPI UuidCreate(PBYTE Uuid) {
    int i;

    DebugLog("%p", Uuid);

    for (i = 0; i < 16; i++) {
        Uuid[i] = 0x41;
    }

    return 0;
}

STATIC INT WINAPI CompareStringOrdinal(PVOID lpString1,
                                       INT cchCount1,
                                       PVOID lpString2,
                                       INT cchCount2,
                                       BOOL bIgnoreCase)
{
    int Result;
    int Length;
    PVOID lpt1;
    PVOID lpt2;

    DebugLog("%p, %d, %p, %d, %d", lpString1,
                                   cchCount1,
                                   lpString2,
                                   cchCount2,
                                   bIgnoreCase);

    if (cchCount1 == -1)
        cchCount1 = CountWideChars(lpString1);

    if (cchCount2 == -1)
        cchCount2 = CountWideChars(lpString2);

    lpt1 = calloc(cchCount1 + 1, 2);
    lpt2 = calloc(cchCount2 + 1, 2);

    if (!lpt1 || !lpt2) {
        // "The function returns 0 if it does not succeed."
        free(lpt1);
        free(lpt2);
        return 0;
    }

    memcpy(lpt1, lpString1, cchCount1 * 2);
    memcpy(lpt2, lpString2, cchCount2 * 2);

    Result = bIgnoreCase
        ? wcsicmp(lpt1, lpt2)
        : wcscmp(lpt1, lpt2);

    free(lpt1);
    free(lpt2);

    // I am not sure if this logic is correct, I just read the msdn page and
    // wrote it blindly.

    if (Result < 0)
        return CSTR_LESS_THAN;
    if (Result == 0)
        return CSTR_EQUAL;

    return CSTR_GREATER_THAN;
}

static BOOL WINAPI ConvertStringSecurityDescriptorToSecurityDescriptorW(PUSHORT StringSecurityDescriptor, DWORD StringSDRevision, PVOID *SecurityDescriptor, PULONG SecurityDescriptorSize)
{
    //The SECURITY_DESCRIPTOR struct is not well documented and is a mess to construct. 
    //Could implement the actual conversion but reading React OS source suggests this would be a massive pain.
    //This is just the raw struct data returned from feeding the requested SD string through the same API on a Windows system.
    //S:P(TL;;FRFX;;;S-1-19-512-1536)
    BYTE psd[52] = {0x01, 0x00, 0x10, 0xa0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 
                    0x20, 0x00, 0x01, 0x00, 0x00, 0x00, 0x14, 0x00, 0x18, 0x00, 0xa9,
                    0x00, 0x12, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x13,
                    0x00, 0x02, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00};

    SecurityDescriptor = (PVOID)psd;

    DebugLog("%p", SecurityDescriptor);
    return TRUE;
}

DECLARE_CRT_EXPORT("MultiByteToWideChar", MultiByteToWideChar);

DECLARE_CRT_EXPORT("WideCharToMultiByte", WideCharToMultiByte);

DECLARE_CRT_EXPORT("GetStringTypeA", GetStringTypeA);

DECLARE_CRT_EXPORT("GetStringTypeExA", GetStringTypeExA);

DECLARE_CRT_EXPORT("GetStringTypeW", GetStringTypeW);

DECLARE_CRT_EXPORT("GetStringTypeExW", GetStringTypeExW);

DECLARE_CRT_EXPORT("RtlInitUnicodeString", RtlInitUnicodeString);

DECLARE_CRT_EXPORT("UuidFromStringW", UuidFromStringW);

DECLARE_CRT_EXPORT("UuidCreate", UuidCreate);

DECLARE_CRT_EXPORT("CompareStringOrdinal", CompareStringOrdinal);

DECLARE_CRT_EXPORT("ConvertStringSecurityDescriptorToSecurityDescriptorW", ConvertStringSecurityDescriptorToSecurityDescriptorW);

