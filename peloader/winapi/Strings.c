#include <stdint.h>
#include <stdlib.h>
#include <stddef.h>
#include <string.h>
#include <stdbool.h>
#include <search.h>
#include <assert.h>
#include <ctype.h>

#include "winnt_types.h"
#include "pe_linker.h"
#include "ntoskernel.h"
#include "log.h"
#include "winexports.h"
#include "util.h"
#include "winstrings.h"

#define MB_ERR_INVALID_CHARS 8
#define MB_PRECOMPOSED 1

#define ERROR_INSUFFICIENT_BUFFER 122

extern void WINAPI SetLastError(DWORD dwErrCode);

static bool utf8_is_continuation(unsigned char ch)
{
    return (ch & 0xc0) == 0x80;
}

static size_t utf8_decode_one(const unsigned char *input, size_t remaining,
                              uint32_t *codepoint, size_t *consumed)
{
    unsigned char first;
    uint32_t value;
    size_t length;
    size_t i;

    if (!remaining)
        return 0;
    first = input[0];
    if (first < 0x80) {
        *codepoint = first;
        *consumed = 1;
        return 1;
    }
    if (first >= 0xc2 && first <= 0xdf) {
        value = first & 0x1f;
        length = 2;
    } else if (first >= 0xe0 && first <= 0xef) {
        value = first & 0x0f;
        length = 3;
    } else if (first >= 0xf0 && first <= 0xf4) {
        value = first & 0x07;
        length = 4;
    } else {
        *codepoint = 0xfffd;
        *consumed = 1;
        return 1;
    }

    if (remaining < length) {
        *codepoint = 0xfffd;
        *consumed = 1;
        return 1;
    }
    for (i = 1; i < length; ++i) {
        if (!utf8_is_continuation(input[i])) {
            *codepoint = 0xfffd;
            *consumed = i;
            return 1;
        }
        value = (value << 6) | (input[i] & 0x3f);
    }

    if ((length == 3 && value < 0x800) ||
        (length == 4 && value < 0x10000) ||
        value > 0x10ffff ||
        (value >= 0xd800 && value <= 0xdfff)) {
        *codepoint = 0xfffd;
        *consumed = length;
        return 1;
    }

    *codepoint = value;
    *consumed = length;
    return 1;
}

static size_t utf8_to_utf16_length(const char *input, size_t byte_count)
{
    size_t position = 0;
    size_t count = 0;

    while (position < byte_count) {
        uint32_t codepoint;
        size_t consumed;
        utf8_decode_one((const unsigned char *)input + position,
                        byte_count - position, &codepoint, &consumed);
        position += consumed;
        count += codepoint > 0xffff ? 2 : 1;
    }
    return count;
}

static size_t utf8_to_utf16_convert(const char *input, size_t byte_count,
                                    WCHAR *output, size_t capacity)
{
    size_t position = 0;
    size_t count = 0;

    while (position < byte_count) {
        uint32_t codepoint;
        size_t consumed;
        utf8_decode_one((const unsigned char *)input + position,
                        byte_count - position, &codepoint, &consumed);
        position += consumed;
        if (output) {
            if (codepoint > 0xffff) {
                if (count + 2 > capacity)
                    break;
                codepoint -= 0x10000;
                output[count++] = (WCHAR)(0xd800 + (codepoint >> 10));
                output[count++] = (WCHAR)(0xdc00 + (codepoint & 0x3ff));
            } else {
                if (count + 1 > capacity)
                    break;
                output[count++] = (WCHAR)codepoint;
            }
        } else {
            count += codepoint > 0xffff ? 2 : 1;
        }
    }
    return count;
}

static size_t utf16_to_utf8_length(const WCHAR *input, size_t char_count)
{
    size_t position;
    size_t count = 0;

    for (position = 0; position < char_count; ++position) {
        uint32_t codepoint = input[position];
        if (codepoint >= 0xd800 && codepoint <= 0xdbff &&
            position + 1 < char_count &&
            input[position + 1] >= 0xdc00 && input[position + 1] <= 0xdfff) {
            codepoint = 0x10000 + ((codepoint - 0xd800) << 10) +
                        (input[++position] - 0xdc00);
        } else if (codepoint >= 0xd800 && codepoint <= 0xdfff) {
            codepoint = 0xfffd;
        }

        if (codepoint < 0x80)
            count += 1;
        else if (codepoint < 0x800)
            count += 2;
        else if (codepoint < 0x10000)
            count += 3;
        else
            count += 4;
    }
    return count;
}

static size_t utf16_to_utf8_convert(const WCHAR *input, size_t char_count,
                                    char *output, size_t capacity)
{
    size_t position;
    size_t count = 0;

    for (position = 0; position < char_count; ++position) {
        uint32_t codepoint = input[position];
        size_t need;

        if (codepoint >= 0xd800 && codepoint <= 0xdbff &&
            position + 1 < char_count &&
            input[position + 1] >= 0xdc00 && input[position + 1] <= 0xdfff) {
            codepoint = 0x10000 + ((codepoint - 0xd800) << 10) +
                        (input[++position] - 0xdc00);
        } else if (codepoint >= 0xd800 && codepoint <= 0xdfff) {
            codepoint = 0xfffd;
        }

        if (codepoint < 0x80)
            need = 1;
        else if (codepoint < 0x800)
            need = 2;
        else if (codepoint < 0x10000)
            need = 3;
        else
            need = 4;

        if (output) {
            if (count + need > capacity)
                break;
            if (need == 1) {
                output[count++] = (char)codepoint;
            } else if (need == 2) {
                output[count++] = (char)(0xc0 | (codepoint >> 6));
                output[count++] = (char)(0x80 | (codepoint & 0x3f));
            } else if (need == 3) {
                output[count++] = (char)(0xe0 | (codepoint >> 12));
                output[count++] = (char)(0x80 | ((codepoint >> 6) & 0x3f));
                output[count++] = (char)(0x80 | (codepoint & 0x3f));
            } else {
                output[count++] = (char)(0xf0 | (codepoint >> 18));
                output[count++] = (char)(0x80 | ((codepoint >> 12) & 0x3f));
                output[count++] = (char)(0x80 | ((codepoint >> 6) & 0x3f));
                output[count++] = (char)(0x80 | (codepoint & 0x3f));
            }
        } else {
            count += need;
        }
    }
    return count;
}


STATIC int WINAPI MultiByteToWideChar(UINT CodePage,
                                      DWORD dwFlags,
                                      PCHAR lpMultiByteStr,
                                      int cbMultiByte,
                                      PUSHORT lpWideCharStr,
                                      int cchWideChar)
{
    size_t byte_count;
    size_t required;
    size_t i;
    bool utf8;

    DebugLog("%u, %#x, %p, %u, %p, %u", CodePage,
                                        dwFlags,
                                        lpMultiByteStr,
                                        cbMultiByte,
                                        lpWideCharStr,
                                        cchWideChar);

    if (!lpMultiByteStr || cbMultiByte == 0)
        return 0;
    if (cbMultiByte < 0)
        byte_count = strlen(lpMultiByteStr) + 1;
    else
        byte_count = (size_t)cbMultiByte;

    utf8 = CodePage == 0 || CodePage == 65001;
    if (utf8)
        required = utf8_to_utf16_length(lpMultiByteStr, byte_count);
    else
        required = byte_count;

    if (!lpWideCharStr || cchWideChar == 0)
        return (int)required;
    if ((size_t)cchWideChar < required) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }

    if (utf8)
        return (int)utf8_to_utf16_convert(lpMultiByteStr, byte_count,
                                          lpWideCharStr, required);
    for (i = 0; i < byte_count; ++i)
        lpWideCharStr[i] = (uint8_t)lpMultiByteStr[i];
    return (int)byte_count;
}

STATIC int WINAPI
WideCharToMultiByte(UINT CodePage, DWORD dwFlags, PVOID lpWideCharStr, int cchWideChar, PVOID lpMultiByteStr,
                    int cbMultiByte, PVOID lpDefaultChar, PVOID lpUsedDefaultChar) {
    const WCHAR *input = lpWideCharStr;
    size_t char_count;
    size_t required;
    size_t i;
    bool utf8;

    (void)dwFlags;
    (void)lpDefaultChar;
    DebugLog("%u, %#x, %p, %d, %p, %d, %p, %p", CodePage, dwFlags, lpWideCharStr, cchWideChar, lpMultiByteStr, cbMultiByte, lpDefaultChar, lpUsedDefaultChar);

    if (!input || cchWideChar == 0)
        return 0;
    if (cchWideChar < 0)
        char_count = CountWideChars(input) + 1;
    else
        char_count = (size_t)cchWideChar;

    utf8 = CodePage == 0 || CodePage == 65001;
    if (utf8)
        required = utf16_to_utf8_length(input, char_count);
    else
        required = char_count;

    if (!lpMultiByteStr || cbMultiByte == 0)
        return (int)required;
    if ((size_t)cbMultiByte < required) {
        if (lpUsedDefaultChar)
            *(BOOL *)lpUsedDefaultChar = TRUE;
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }

    if (lpUsedDefaultChar)
        *(BOOL *)lpUsedDefaultChar = FALSE;
    if (utf8)
        return (int)utf16_to_utf8_convert(input, char_count,
                                          lpMultiByteStr, required);
    for (i = 0; i < char_count; ++i)
        ((char *)lpMultiByteStr)[i] = input[i] <= 0xff ? (char)input[i] : '?';
    return (int)char_count;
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

