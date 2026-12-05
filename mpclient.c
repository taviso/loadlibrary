//
// Copyright (C) 2017 Tavis Ormandy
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

#ifndef _GNU_SOURCE
# define _GNU_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <ctype.h>
#include <stdarg.h>
#include <assert.h>
#include <string.h>
#include <time.h>
#include <sys/resource.h>
#include <sys/unistd.h>
#include <asm/unistd.h>
#include <sys/types.h>
#include <sys/time.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <signal.h>
#include <fcntl.h>
#include <unistd.h>
#include <mcheck.h>
#include <err.h>

#include "winnt_types.h"
#include "pe_linker.h"
#include "ntoskernel.h"
#include "util.h"
#include "hook.h"
#include "log.h"
#include "rsignal.h"
#include "engineboot.h"
#include "scanreply.h"
#include "streambuffer.h"
#include "openscan.h"

#ifdef __x86_64__
#define ENGINE_DLL "engine/x64/mpengine.dll"
#define ENGINE_MAP "engine/x64/mpengine.map"
#define SIGNATURE_DIR L"engine\\x64"
#define MAP_SYMBOL_ARCH "--64"
#else
#define ENGINE_DLL "engine/mpengine.dll"
#define ENGINE_MAP "engine/mpengine.map"
#define SIGNATURE_DIR L"engine"
#define MAP_SYMBOL_ARCH "--32"
#endif

// Any usage limits to prevent bugs disrupting system.
const struct rlimit kUsageLimits[] = {
    [RLIMIT_FSIZE]  = { .rlim_cur = 0x20000000, .rlim_max = 0x20000000 },
    [RLIMIT_CPU]    = { .rlim_cur = 3600,       .rlim_max = RLIM_INFINITY },
    [RLIMIT_CORE]   = { .rlim_cur = 0,          .rlim_max = 0 },
    [RLIMIT_NOFILE] = { .rlim_cur = 32,         .rlim_max = 32 },
};

DWORD (MPENGINE_CALL * __rsignal)(PHANDLE KernelHandle, DWORD Code, PVOID Params, DWORD Size);

static DWORD MPENGINE_CALL EngineScanCallback(PSCANSTRUCT Scan)
{
    if (Scan->Flags & SCAN_MEMBERNAME) {
        LogMessage("Scanning archive member %s", Scan->VirusName);
    }
    if (Scan->Flags & SCAN_FILENAME) {
        LogMessage("Scanning %s", Scan->FileName);
    }
    if (Scan->Flags & SCAN_PACKERSTART) {
        LogMessage("Packer %s identified.", Scan->VirusName);
    }
    if (Scan->Flags & SCAN_ENCRYPTED) {
        LogMessage("File is encrypted.");
    }
    if (Scan->Flags & SCAN_CORRUPT) {
        LogMessage("File may be corrupt.");
    }
    if (Scan->Flags & SCAN_FILETYPE) {
        LogMessage("File %s is identified as %s", Scan->FileName, Scan->VirusName);
    }
    if (Scan->Flags & 0x08000022) {
        LogMessage("Threat %s identified.", Scan->VirusName);
    }
    // This may indicate PUA.
    if ((Scan->Flags & 0x40010000) == 0x40010000) {
        LogMessage("Threat %s identified.", Scan->VirusName);
    }
    return 0;
}

static DWORD MPENGINE_CALL ReadStream(PVOID this, ULONGLONG Offset, PVOID Buffer, DWORD Size, PDWORD SizeRead)
{
    fseek(this, Offset, SEEK_SET);
    *SizeRead = fread(Buffer, 1, Size, this);
    return TRUE;
}

static DWORD MPENGINE_CALL GetStreamSize(PVOID this, PULONGLONG FileSize)
{
    fseek(this, 0, SEEK_END);
    *FileSize = ftell(this);
    return TRUE;
}

static PWCHAR MPENGINE_CALL GetStreamName(PVOID this)
{
    return L"input";
}

// These markers are used by the coverage pintool.
BOOL __noinline InstrumentationRegisterImage(PVOID ImageStart, SIZE_T ImageSize)
{
    asm volatile ("nop");
    return TRUE;
}

BOOL __noinline InstrumentationCallback(PVOID ImageStart, SIZE_T ImageSize)
{
    // Prevent the call from being optimized away.
    asm volatile ("");
    return TRUE;
}

int main(int argc, char **argv, char **envp)
{
    bool EnablePua = false;
    bool DisableAntispyware = false;
    int FirstFile = 1;

    for (; FirstFile < argc; ++FirstFile) {
        if (strcmp(argv[FirstFile], "--enable-pua") == 0) {
            EnablePua = true;
        } else if (strcmp(argv[FirstFile], "--disable-antispyware") == 0) {
            DisableAntispyware = true;
        } else if (strcmp(argv[FirstFile], "--help") == 0) {
            fprintf(stdout, "usage: %s [--enable-pua] [--disable-antispyware] [--] filenames...\n", argv[0]);
            return 0;
        } else if (strcmp(argv[FirstFile], "--") == 0) {
            ++FirstFile;
            break;
        } else if (argv[FirstFile][0] == '-') {
            fprintf(stderr, "unknown option: %s\n", argv[FirstFile]);
            return 1;
        } else {
            break;
        }
    }

    if (EnablePua && DisableAntispyware) {
        fprintf(stderr, "--enable-pua requires antispyware scanning\n");
        return 1;
    }
    if (FirstFile == argc) {
        fprintf(stderr, "usage: %s [--enable-pua] [--disable-antispyware] [--] filenames...\n", argv[0]);
        return 1;
    }

    struct pe_image image = { .name = ENGINE_DLL };
    PIMAGE_DOS_HEADER DosHeader;
    PIMAGE_NT_HEADERS PeHeader;
    HANDLE KernelHandle;
    SCAN_REPLY ScanReply;
    BOOTENGINE_PARAMS BootParams;
    SCANSTREAM_PARAMS ScanParams;
    STREAMBUFFER_DESCRIPTOR ScanDescriptor;
    ENGINE_INFO EngineInfo;
    DWORD Result;
    ENGINE_CONFIG EngineConfig;

    // Load the mpengine module.
    if (pe_load_library(image.name, &image.image, &image.size) == false) {
        LogMessage("You must add the dll and vdm files to the engine directory");
        return 1;
    }

    // Handle relocations, imports, etc.
    int LinkResult = link_pe_images(&image, 1);
    if (LinkResult != 0) {
        LogMessage("Failed to link %s: %d", image.name, LinkResult);
        pe_unload_library(image);
        return 1;
    }

    // Let Pin instrument engine code before DllMain and engine boot execute it.
    InstrumentationRegisterImage(image.image, image.size);

    // Fetch the headers to get base offsets.
    DosHeader   = (PIMAGE_DOS_HEADER) image.image;
    PeHeader    = (PIMAGE_NT_HEADERS)(image.image + DosHeader->e_lfanew);

    // Load any additional exports.
    if (!process_extra_exports(image.image, PeHeader->OptionalHeader.BaseOfCode, ENGINE_MAP)) {
#ifndef NDEBUG
        LogMessage("The map file wasn't found, symbols wont be available");
#endif
    } else {
        // Calculate the commands needed to get export and map symbols visible in gdb.
        if (IsGdbPresent()) {
            LogMessage("GDB: add-symbol-file %s %p+%#x",
                       image.name,
                       (void *)image.image,
                       PeHeader->OptionalHeader.BaseOfCode);
            LogMessage("GDB: shell bash genmapsym.sh %p+%#x symbols_%d.o %s < %s",
                       (void *)image.image,
                       PeHeader->OptionalHeader.BaseOfCode,
                       getpid(),
                       MAP_SYMBOL_ARCH,
                       ENGINE_MAP);
#ifdef __x86_64__
            LogMessage("GDB: add-symbol-file symbols_%d.o %p+%#x",
                       getpid(),
                       (void *)image.image,
                       PeHeader->OptionalHeader.BaseOfCode);
#else
            LogMessage("GDB: add-symbol-file symbols_%d.o 0", getpid());
#endif
            __debugbreak();
        }
    }

    if (get_export("__rsignal", &__rsignal) == -1) {
        errx(EXIT_FAILURE, "Failed to resolve mpengine entrypoint");
    }

#ifndef __x86_64__
    EXCEPTION_DISPOSITION ExceptionHandler(struct _EXCEPTION_RECORD *ExceptionRecord,
            struct _EXCEPTION_FRAME *EstablisherFrame,
            struct _CONTEXT *ContextRecord,
            struct _EXCEPTION_FRAME **DispatcherContext)
    {
        LogMessage("Toplevel Exception Handler Caught Exception");
        abort();
    }
#endif

    VOID ResourceExhaustedHandler(int Signal)
    {
        errx(EXIT_FAILURE, "Resource Limits Exhausted, Signal %s", strsignal(Signal));
    }

#ifndef __x86_64__
    setup_nt_threadinfo(ExceptionHandler);
#endif

    // Call DllMain()
    image.entry((PVOID) 'MPEN', DLL_PROCESS_ATTACH, NULL);

    // Install usage limits to prevent system crash.
    setrlimit(RLIMIT_CORE, &kUsageLimits[RLIMIT_CORE]);
    setrlimit(RLIMIT_CPU, &kUsageLimits[RLIMIT_CPU]);
    setrlimit(RLIMIT_FSIZE, &kUsageLimits[RLIMIT_FSIZE]);
    setrlimit(RLIMIT_NOFILE, &kUsageLimits[RLIMIT_NOFILE]);

    signal(SIGXCPU, ResourceExhaustedHandler);
    signal(SIGXFSZ, ResourceExhaustedHandler);

# ifndef NDEBUG
    // Enable Maximum heap checking.
    mcheck_pedantic(NULL);
# endif

    ZeroMemory(&BootParams, sizeof BootParams);
    ZeroMemory(&EngineInfo, sizeof EngineInfo);
    ZeroMemory(&EngineConfig, sizeof EngineConfig);

    BootParams.ClientVersion = BOOTENGINE_PARAMS_VERSION;
    BootParams.Attributes    = BOOT_ATTR_NORMAL;
    BootParams.PUAProtection = EnablePua ? 1 : 0;
    BootParams.SignatureLocation = SIGNATURE_DIR;
    BootParams.ProductName = L"Legitimate Antivirus";
    EngineConfig.QuarantineLocation = L"quarantine";
    EngineConfig.Inclusions = L"*.*";
    EngineConfig.EngineFlags = ENGINE_UNPACK | (DisableAntispyware ? 0 : ENGINE_ENABLEANTISPYWARE);
    BootParams.EngineInfo = &EngineInfo;
    BootParams.EngineConfig = &EngineConfig;
    KernelHandle = NULL;

    if ((Result = __rsignal(&KernelHandle, RSIG_BOOTENGINE, &BootParams, sizeof BootParams)) != 0) {
        LogMessage("__rsignal(RSIG_BOOTENGINE) returned failure %#x, missing definitions?", Result);
        LogMessage("Make sure the VDM files and mpengine.dll are in the engine directory");
        return 1;
    }

    ZeroMemory(&ScanParams, sizeof ScanParams);
    ZeroMemory(&ScanDescriptor, sizeof ScanDescriptor);
    ZeroMemory(&ScanReply, sizeof ScanReply);

    ScanParams.Descriptor        = &ScanDescriptor;
    ScanParams.ScanReply         = &ScanReply;
    ScanReply.EngineScanCallback = EngineScanCallback;
    ScanReply.field_C            = 0x7fffffff;
    ScanDescriptor.Read          = ReadStream;
    ScanDescriptor.GetSize       = GetStreamSize;
    ScanDescriptor.GetName       = GetStreamName;

    // Record coverage only for scans, after boot has finished.
    InstrumentationCallback(image.image, image.size);

    for (int i = FirstFile; i < argc; ++i) {
        char *filename = argv[i];
        ScanDescriptor.UserPtr = fopen(filename, "r");

        if (ScanDescriptor.UserPtr == NULL) {
            LogMessage("failed to open file %s", filename);
            return 1;
        }

        LogMessage("Scanning %s...", filename);

        if (__rsignal(&KernelHandle, RSIG_SCAN_STREAMBUFFER, &ScanParams, sizeof ScanParams) != 0) {
            LogMessage("__rsignal(RSIG_SCAN_STREAMBUFFER) returned failure, file unreadable?");
            return 1;
        }

        fclose(ScanDescriptor.UserPtr);
    }

    return 0;
}
