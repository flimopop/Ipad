#import "TCCSBlob.h"
#import "TCExecProbe.h"
#import "TCKernel.h"
#import "TCProcess.h"
#import "TCWatcher.h"
#import "krw.h"
#import "offsets_24a94425.h"
#import <errno.h>
#import <fcntl.h>
#import <mach/machine.h>
#import <mach-o/fat.h>
#import <mach-o/loader.h>
#import <stdlib.h>
#import <string.h>
#import <sys/mman.h>
#import <sys/stat.h>
#import <unistd.h>

#ifndef F_ADDFILESIGS_RETURN
#define F_ADDFILESIGS_RETURN 97
#endif

/*
 * XNU 24A446 / iPad14,6 layout. Each value was cross-checked against the
 * compiled com.apple.kernel code that accesses the field:
 *
 *   proc.p_fd (inline filedesc) + filedesc.fd_ofiles -> proc + 0xf8
 *       autda modifier address x0+0xf8, movk 0xac9d
 *   fileproc.fp_glob                                 -> fileproc + 0x10
 *       autda modifier address x0+0x10, movk 0x0c75
 *   fileglob.fg_data                                 -> fileglob + 0x38 (signed)
 *   vnode.vu_ubcinfo                                 -> vnode + 0x78
 *       autda modifier address x0+0x78, movk 0x22de
 *   ubc_info.cs_blobs                                -> ubc_info + 0x50
 *       autda modifier address x0+0x50, movk 0x9627
 *   cs_blob flags/signer/mem/platform/category       -> +0x20/+0x24/+0x40/+0x50/+0xdc/+0xe0
 * struct cs_blob is 0x100 bytes (ZONE_ID_CS_BLOB size in __BOOTDATA).
 *
 * EL0 and EL1 have separate PAC keys, so userland cannot forge or verify
 * kernel-signed fields. We never call autda/pacda here: every signed pointer
 * is only canonicalized (mask low 42 bits + sign-extend bit 41), which is
 * enough to recover the address. The cs_blob itself is patched through its
 * writable physical aperture alias (the same physical page that zalloc_ro_mut
 * writes via phystokv), found by walking the kernel page tables and the
 * lara-f2 ptov table from the signed iPad14,6 / 24A446 profile.
 */
enum {
    TCSProcPfdOfilesOffset = 0xF8,
    TCSFileprocFpGlobOffset = 0x10,
    TCSFileglobFgDataOffset = 0x38,
    TCSVnodeTypeOffset = 0x71,
    TCSVnodeVuUbcinfoOffset = 0x78,
    TCSUbcInfoCsBlobsOffset = 0x50,
    TCSProcRoOffset = 0x18,
    TCSProcRoTaskOffset = 0x8,
    TCSTaskMapOffset = 0x28,
    TCSVmMapPmapOffset = 0x58,
    TCSPmapTteOffset = 0x0,
    TCSPmapTtepOffset = 0x8,
    TCSCsBlobFlagsOffset = 0x20,
    TCSCsBlobSignerTypeOffset = 0x24,
    TCSCsBlobMemSizeOffset = 0x40,
    TCSCsBlobMemKaddrOffset = 0x50,
    TCSCsBlobPlatformFlagsOffset = 0xDC,
    TCSCsBlobValidationCategoryOffset = 0xE0,
    TCSFakeBlobBytes = 0x100,
};

/* lara-f2 signed iPad14,6 / 24A446 profile carrier offsets (physmap table). */
static const uint64_t kTCSPtovEnabledVA = 0xfffffe0007e9b4d8ULL;
static const uint64_t kTCSPtovCountPtrVA = 0xfffffe0007e9b4e0ULL;
static const uint64_t kTCSPtovTablePtrVA = 0xfffffe0007e9b4e8ULL;

static NSError *TCSError(NSInteger code, NSString *message) {
    return [NSError errorWithDomain:@"TweakCore.CSBlob" code:code
                           userInfo:@{NSLocalizedDescriptionKey:
                               message ?: @"cs_blob setup failed"}];
}

static void TCSLog(NSString *format, ...) {
    va_list args;
    va_start(args, format);
    NSString *line = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    TCTweakCoreWatcherLog(line);
}

/* Signed kernel pointers carry their PAC in bits 48..63 and any tag in
 * bits 42..47. Mask to the 42-bit VA and sign-extend from bit 41. */
static uint64_t TCSCanonicalize(uint64_t value) {
    uint64_t x = value & 0x3ffffffffffULL;
    if (x & 0x20000000000ULL) x |= ~0x3ffffffffffULL;
    return x;
}

/* Kernel data pointers come in two forms on this build:
 *   - 0xfffffe... 42-bit sign-extended kernel VAs (possibly PAC-signed)
 *   - 0xfffffdf0... 56-bit physmap/aperture VAs (top byte 0xff, bit 47 sign)
 * Normalize either form; PAC-signed 42-bit pointers lose their signature. */
static uint64_t TCSNormalizePointer(uint64_t raw) {
    if (!raw) return 0;
    uint64_t c42 = TCSCanonicalize(raw);
    if (c42 >= 0xfffffe0000000000ULL && c42 != ~0ULL) return c42;
    uint64_t v = raw & 0x00ffffffffffffffULL;
    if (v & 0x0000800000000000ULL) v |= 0xff00000000000000ULL;
    if (v >= 0xfffff00000000000ULL && v != ~0ULL) return v;
    return c42;
}

static BOOL TCSKernelPointer(uint64_t value) {
    return value >= 0xfffff00000000000ULL && value != ~0ULL;
}

/* Address is used verbatim: callers pass already-normalized pointers or
 * physmap aperture VAs returned by TCSPtovLookup(). */
static BOOL TCSRead(TCKernel *kernel, uint64_t address, void *buffer,
                    size_t size, NSString *label) {
    if ([kernel readAddress:address buffer:buffer size:size]) return YES;
    usleep(5000);
    if ([kernel readAddress:address buffer:buffer size:size]) return YES;
    TCSLog(@"CSBLOB read failed %@ addr=0x%llx size=%zu err=%@",
           label, (unsigned long long)address, size,
           krw_last_error() ?: @"unknown");
    return NO;
}

static BOOL TCSRead64(TCKernel *kernel, uint64_t address, uint64_t *value,
                      NSString *label) {
    return TCSRead(kernel, address, value, sizeof(*value), label);
}

static BOOL TCSReadPtr(TCKernel *kernel, uint64_t address, uint64_t *value,
                       NSString *label) {
    uint64_t raw = 0;
    if (!TCSRead64(kernel, address, &raw, label)) return NO;
    uint64_t normalized = TCSNormalizePointer(raw);
    if (!TCSKernelPointer(normalized)) {
        TCSLog(@"CSBLOB %@ bad pointer raw=0x%llx norm=0x%llx",
               label, (unsigned long long)raw, (unsigned long long)normalized);
        return NO;
    }
    *value = normalized;
    return YES;
}

/* ------------------------------------------------------------------ */
/* Mach-O code signature locator                                       */
/* ------------------------------------------------------------------ */

static uint32_t TCSReadBE32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t TCSReadBE64(const uint8_t *p) {
    return ((uint64_t)TCSReadBE32(p) << 32) | TCSReadBE32(p + 4);
}

static BOOL TCSLocateCodeSignature(int fd, off_t *sliceOut,
                                   uint32_t *dataOffOut, uint32_t *dataSizeOut) {
    uint8_t head[8] = {0};
    if (pread(fd, head, sizeof(head), 0) != (ssize_t)sizeof(head)) return NO;
    uint64_t sliceOffset = 0;
    if (head[0] == 0xcf && head[1] == 0xfa && head[2] == 0xed && head[3] == 0xfe) {
        sliceOffset = 0;
    } else if (head[0] == 0xca && head[1] == 0xfe && head[2] == 0xba &&
               (head[3] == 0xbe || head[3] == 0xbf)) {
        BOOL is64 = head[3] == 0xbf;
        uint32_t nfat = TCSReadBE32(head + 4);
        if (nfat == 0 || nfat > 32) return NO;
        size_t entrySize = is64 ? 32 : 20;
        uint8_t table[32 * 32] = {0};
        if (pread(fd, table, (off_t)(nfat * entrySize), 8) != (ssize_t)(nfat * entrySize))
            return NO;
        BOOL found = NO;
        for (uint32_t i = 0; i < nfat; i++) {
            const uint8_t *e = table + i * entrySize;
            uint32_t cputype = TCSReadBE32(e);
            uint64_t offset = is64 ? TCSReadBE64(e + 8) : TCSReadBE32(e + 8);
            if (cputype == CPU_TYPE_ARM64) {
                sliceOffset = offset;
                found = YES;
                break;
            }
        }
        if (!found) return NO;
    } else {
        return NO;
    }

    uint8_t mh[32] = {0};
    if (pread(fd, mh, sizeof(mh), (off_t)sliceOffset) != (ssize_t)sizeof(mh))
        return NO;
    if (mh[0] != 0xcf || mh[1] != 0xfa || mh[2] != 0xed || mh[3] != 0xfe)
        return NO;
    uint32_t ncmds = 0, sizeofcmds = 0;
    memcpy(&ncmds, mh + 16, 4);
    memcpy(&sizeofcmds, mh + 20, 4);
    if (ncmds == 0 || ncmds > 4096 || sizeofcmds == 0 || sizeofcmds > 0x100000)
        return NO;
    uint8_t *cmds = calloc(1, sizeofcmds);
    if (!cmds) return NO;
    if (pread(fd, cmds, sizeofcmds, (off_t)sliceOffset + 32) != (ssize_t)sizeofcmds) {
        free(cmds);
        return NO;
    }
    BOOL found = NO;
    uint32_t offset = 0;
    for (uint32_t i = 0; i < ncmds && offset + 8 <= sizeofcmds; i++) {
        uint32_t cmd = 0, cmdsize = 0;
        memcpy(&cmd, cmds + offset, 4);
        memcpy(&cmdsize, cmds + offset + 4, 4);
        if (cmdsize < 8 || offset + cmdsize > sizeofcmds) break;
        if (cmd == LC_CODE_SIGNATURE && cmdsize >= sizeof(struct linkedit_data_command)) {
            struct linkedit_data_command lc = {0};
            memcpy(&lc, cmds + offset, sizeof(lc));
            *sliceOut = (off_t)sliceOffset;
            *dataOffOut = lc.dataoff;
            *dataSizeOut = lc.datasize;
            found = YES;
            break;
        }
        offset += cmdsize;
    }
    free(cmds);
    return found;
}

/* ------------------------------------------------------------------ */
/* Kernel object chain                                                 */
/* ------------------------------------------------------------------ */

typedef struct {
    uint64_t ofiles;
    uint64_t fileproc;
    uint64_t fileglob;
    uint64_t data;
} TCFdChain;

static BOOL TCSReadFdChain(TCKernel *kernel, uint64_t proc, int fd,
                           TCFdChain *out, NSString *tag) {
    memset(out, 0, sizeof(*out));
    uint64_t ofiles = 0;
    if (!TCSReadPtr(kernel, proc + TCSProcPfdOfilesOffset,
                    &ofiles, [tag stringByAppendingString:@" fd_ofiles"]))
        return NO;
    out->ofiles = ofiles;

    uint64_t fileproc = 0;
    if (!TCSReadPtr(kernel, ofiles + (uint64_t)fd * 8, &fileproc,
                    [tag stringByAppendingString:@" ofiles[fd]"])) return NO;
    out->fileproc = fileproc;

    uint64_t fg = 0;
    if (!TCSReadPtr(kernel, fileproc + TCSFileprocFpGlobOffset, &fg,
                    [tag stringByAppendingString:@" fp_glob"])) return NO;
    out->fileglob = fg;

    uint64_t data = 0;
    if (!TCSReadPtr(kernel, fg + TCSFileglobFgDataOffset, &data,
                    [tag stringByAppendingString:@" fg_data"])) return NO;
    out->data = data;
    return YES;
}

/* ------------------------------------------------------------------ */
/* Page tables + physical aperture (ptov)                              */
/* ------------------------------------------------------------------ */

typedef struct {
    uint64_t pa;
    uint64_t va;
    uint32_t pages;
} TCSPtovEntry;

typedef struct {
    BOOL loaded;
    int count;
    TCSPtovEntry entries[16];
} TCSPtovTable;

static TCSPtovTable gTCSPtov;

static BOOL TCSPtovLoad(TCKernel *kernel, uint64_t slide, NSString **detail) {
    memset(&gTCSPtov, 0, sizeof(gTCSPtov));
    uint8_t enabled = 0;
    uint64_t countPtrRaw = 0, tablePtrRaw = 0;
    if (!TCSRead(kernel, kTCSPtovEnabledVA + slide, &enabled, 1, @"ptov enabled") ||
        !TCSRead64(kernel, kTCSPtovCountPtrVA + slide, &countPtrRaw, @"ptov count ptr") ||
        !TCSRead64(kernel, kTCSPtovTablePtrVA + slide, &tablePtrRaw, @"ptov table ptr")) {
        if (detail) *detail = @"ptov globals unreadable";
        return NO;
    }
    uint64_t countPtr = TCSNormalizePointer(countPtrRaw);
    uint64_t tablePtr = TCSNormalizePointer(tablePtrRaw);
    if (!enabled || !TCSKernelPointer(countPtr) || !TCSKernelPointer(tablePtr)) {
        if (detail) *detail = [NSString stringWithFormat:
            @"ptov header invalid enabled=%u countPtr=0x%llx tablePtr=0x%llx",
            (unsigned)enabled, (unsigned long long)countPtr,
            (unsigned long long)tablePtr];
        return NO;
    }
    uint32_t count = 0;
    if (!TCSRead(kernel, countPtr, &count, 4, @"ptov count")) {
        if (detail) *detail = @"ptov count unreadable";
        return NO;
    }
    if (count == 0 || count > 16) {
        if (detail) *detail = [NSString stringWithFormat:@"ptov count=%u", count];
        return NO;
    }
    NSMutableString *dump = [NSMutableString string];
    for (uint32_t i = 0; i < count; i++) {
        uint8_t raw[0x18] = {0};
        if (!TCSRead(kernel, tablePtr + (uint64_t)i * 0x18, raw, sizeof(raw),
                     @"ptov entry")) {
            if (detail) *detail = @"ptov entry unreadable";
            return NO;
        }
        uint64_t pa = 0, va = 0;
        uint32_t pages = 0;
        memcpy(&pa, raw, 8);
        memcpy(&va, raw + 8, 8);
        memcpy(&pages, raw + 16, 4);
        gTCSPtov.entries[i].pa = pa;
        gTCSPtov.entries[i].va = va;
        gTCSPtov.entries[i].pages = pages;
        [dump appendFormat:@" %u:[pa=0x%llx va=0x%llx pages=%u]",
            i, (unsigned long long)pa, (unsigned long long)va, pages];
    }
    gTCSPtov.count = (int)count;
    gTCSPtov.loaded = YES;
    if (detail) *detail = dump;
    return YES;
}

/* Physical address -> writable kernel VA (physical aperture). */
static uint64_t TCSPtovLookup(uint64_t pa) {
    for (int i = 0; i < gTCSPtov.count; i++) {
        const TCSPtovEntry *e = &gTCSPtov.entries[i];
        uint64_t span = (uint64_t)e->pages << 14;
        if (pa >= e->pa && pa < e->pa + span) {
            return e->va + (pa - e->pa);
        }
    }
    return 0;
}

/*
 * Kernel TTBR1 root. Per-task pmaps only own the user (TTBR0) root; the
 * kernel half lives in kernel_pmap whose tte/ttep are cpu_tte/cpu_ttep.
 *   kernel_pmap           = 0xfffffe000b694b90 (pmap_bootstrap writes .tte)
 *   cpu_tte  global      = 0xfffffe0007d95a20 (phystokv(cpu_ttep))
 *   cpu_ttep global      = 0xfffffe0007d95a18
 */
static const uint64_t kTCSKernelPmapVA = 0xfffffe000b694b90ULL;
static const uint64_t kTCSCpuTteGlobalVA = 0xfffffe0007d95a20ULL;
static const uint64_t kTCSCpuTtepGlobalVA = 0xfffffe0007d95a18ULL;

static uint64_t TCSKernelRoot(TCKernel *kernel, uint64_t slide,
                              NSString **detail) {
    uint64_t rootRaw = 0, rootPA = 0;
    if (TCSRead64(kernel, kTCSCpuTteGlobalVA + slide, &rootRaw,
                  @"cpu_tte") &&
        TCSRead64(kernel, kTCSCpuTtepGlobalVA + slide, &rootPA,
                  @"cpu_ttep")) {
        uint64_t rootVA = TCSNormalizePointer(rootRaw);
        if (TCSKernelPointer(rootVA)) return rootVA;
        uint64_t viaPtov = TCSPtovLookup(rootPA & 0x0000fffffffff000ULL);
        if (viaPtov) return viaPtov;
    }
    uint64_t pmapRootRaw = 0, pmapRootPA = 0;
    if (TCSRead64(kernel, kTCSKernelPmapVA + slide + TCSPmapTteOffset,
                  &pmapRootRaw, @"kernel_pmap.tte") &&
        TCSRead64(kernel, kTCSKernelPmapVA + slide + TCSPmapTtepOffset,
                  &pmapRootPA, @"kernel_pmap.ttep")) {
        uint64_t rootVA = TCSNormalizePointer(pmapRootRaw);
        if (TCSKernelPointer(rootVA)) return rootVA;
        uint64_t viaPtov = TCSPtovLookup(pmapRootPA & 0x0000fffffffff000ULL);
        if (viaPtov) return viaPtov;
    }
    if (detail) *detail = [NSString stringWithFormat:
        @"kernel root unavailable cpu_tte=0x%llx cpu_ttep=0x%llx",
        (unsigned long long)rootRaw, (unsigned long long)rootPA];
    return 0;
}

/* Walk the 16 KiB 3-level page tables from the kernel root.
 * This build uses the 42-bit wide VA layout: the kernel root L1 index is
 * bits 36..41 (6 bits). Try that first, then the classic 47-bit 11-bit
 * index (bits 36..46) if the entry is not a valid block/table descriptor. */
static BOOL TCSVAToPA(TCKernel *kernel, uint64_t rootVA, uint64_t va,
                      uint64_t *paOut, NSString **detail) {
    uint64_t l2 = (va >> 25) & 0x7ffULL;
    uint64_t l3 = (va >> 14) & 0x7ffULL;
    uint64_t e1 = 0, e2 = 0, e3 = 0;
    uint64_t idx6 = (va >> 36) & 0x3fULL;
    uint64_t idx11 = (va >> 36) & 0x7ffULL;
    uint64_t candidates[2] = { idx6, idx11 };
    uint64_t e1First = 0, idxFirst = 0;
    BOOL haveL1 = NO;
    for (int i = 0; i < 2; ++i) {
        if (i == 1 && candidates[1] == candidates[0]) break;
        uint64_t entry = 0;
        if (!TCSRead64(kernel, rootVA + candidates[i] * 8, &entry,
                       @"pte l1")) continue;
        if (i == 0) { e1First = entry; idxFirst = candidates[i]; }
        if ((entry & 3) == 1 || (entry & 3) == 3) {
            e1 = entry;
            haveL1 = YES;
            break;
        }
    }
    if (!haveL1) {
        if (detail) *detail = [NSString stringWithFormat:
            @"l1 invalid e1=0x%llx root=0x%llx idx6=0x%llx idx11=0x%llx",
            (unsigned long long)e1First, (unsigned long long)rootVA,
            (unsigned long long)idx6, (unsigned long long)idx11];
        return NO;
    }
    if ((e1 & 3) == 1) { /* L1 block */
        *paOut = (e1 & 0x0000fff000000000ULL) | (va & ((1ULL << 36) - 1));
        return YES;
    }
    uint64_t t2 = TCSPtovLookup(e1 & 0x0000fffffffff000ULL);
    if (!t2 || !TCSRead64(kernel, t2 + l2 * 8, &e2, @"pte l2")) {
        if (detail) *detail = [NSString stringWithFormat:
            @"l2 table unavailable e1=0x%llx t2=0x%llx",
            (unsigned long long)e1, (unsigned long long)t2];
        return NO;
    }
    if ((e2 & 3) == 1) { /* L2 block (32 MiB) */
        *paOut = (e2 & 0x0000fffffe000000ULL) | (va & ((1ULL << 25) - 1));
        return YES;
    }
    if ((e2 & 3) != 3) {
        if (detail) *detail = [NSString stringWithFormat:
            @"l2 invalid e2=0x%llx", (unsigned long long)e2];
        return NO;
    }
    uint64_t t3 = TCSPtovLookup(e2 & 0x0000fffffffff000ULL);
    if (!t3 || !TCSRead64(kernel, t3 + l3 * 8, &e3, @"pte l3")) {
        if (detail) *detail = [NSString stringWithFormat:
            @"l3 table unavailable e2=0x%llx t3=0x%llx",
            (unsigned long long)e2, (unsigned long long)t3];
        return NO;
    }
    if ((e3 & 3) != 3) {
        if (detail) *detail = [NSString stringWithFormat:
            @"l3 invalid e3=0x%llx", (unsigned long long)e3];
        return NO;
    }
    *paOut = (e3 & 0x0000ffffffffc000ULL) | (va & 0x3fffULL);
    return YES;
}

/* ------------------------------------------------------------------ */
/* Install / restore state                                             */
/* ------------------------------------------------------------------ */

typedef struct {
    BOOL installed;
    int dylibFd;
    void *mapping;
    size_t mappingSize;
    uint64_t proc;
    uint64_t vnode;
    uint64_t ubcInfo;
    uint64_t realBlob;
    uint64_t blobPa;
    uint64_t apertureBlob;     /* writable VA of the cs_blob through physmap */
    uint64_t patchAlignedVA;   /* 8-aligned word containing cs_blob+0xdc */
    uint64_t oldWord;
    uint64_t newWord;
    uint8_t oldPlatformByte;
} TCCSBlobState;

static TCCSBlobState gCSBlob;

static void TCSCloseDescriptors(void) {
    if (gCSBlob.mapping && gCSBlob.mapping != MAP_FAILED) {
        munmap(gCSBlob.mapping, gCSBlob.mappingSize);
    }
    gCSBlob.mapping = NULL;
    gCSBlob.mappingSize = 0;
    if (gCSBlob.dylibFd >= 0) close(gCSBlob.dylibFd);
    gCSBlob.dylibFd = -1;
}

void TCCSBlobRestore(void) {
    if (!gCSBlob.installed) {
        TCSCloseDescriptors();
        memset(&gCSBlob, 0, sizeof(gCSBlob));
        gCSBlob.dylibFd = -1;
        return;
    }
    TCKernel *kernel = TCKernel.shared;
    BOOL restored = NO;
    BOOL stillPatched = NO;
    if (kernel.ready && gCSBlob.patchAlignedVA) {
        uint64_t current = 0;
        if (TCSRead64(kernel, gCSBlob.patchAlignedVA, &current,
                      @"cs_blob restore read")) {
            if (current == gCSBlob.newWord) {
                BOOL wrote = [kernel write64:gCSBlob.patchAlignedVA
                                       value:gCSBlob.oldWord observed:NO];
                uint64_t verify = 0;
                BOOL readBack = TCSRead64(kernel, gCSBlob.patchAlignedVA, &verify,
                                          @"cs_blob restore verify");
                restored = wrote && readBack && verify == gCSBlob.oldWord;
                stillPatched = !restored;
            } else if (current == gCSBlob.oldWord) {
                restored = YES;
            } else {
                TCSLog(@"CSBLOB restore unexpected word=0x%llx old=0x%llx new=0x%llx",
                       (unsigned long long)current,
                       (unsigned long long)gCSBlob.oldWord,
                       (unsigned long long)gCSBlob.newWord);
            }
        } else {
            stillPatched = YES;
        }
    }
    TCSLog(@"CSBLOB restore %@ aperture=0x%llx word=0x%llx -> 0x%llx",
           restored ? @"OK" : @"FAILED",
           (unsigned long long)gCSBlob.patchAlignedVA,
           (unsigned long long)gCSBlob.newWord,
           (unsigned long long)gCSBlob.oldWord);
    gCSBlob.installed = NO;
    TCSCloseDescriptors();
    memset(&gCSBlob, 0, sizeof(gCSBlob));
    gCSBlob.dylibFd = -1;
    (void)stillPatched;
}

static BOOL TCSFail(NSError **error, NSInteger code, NSString *message) {
    TCSLog(@"CSBLOB FAILED: %@", message);
    if (error) *error = TCSError(code, message);
    TCSCloseDescriptors();
    memset(&gCSBlob, 0, sizeof(gCSBlob));
    gCSBlob.dylibFd = -1;
    return NO;
}

BOOL TCCSBlobPrepareFakePlatformForDylib(NSString *path,
                                         NSString **summaryOut,
                                         NSError **error) {
    if (gCSBlob.installed) TCCSBlobRestore();
    memset(&gCSBlob, 0, sizeof(gCSBlob));
    gCSBlob.dylibFd = -1;

    TCKernel *kernel = TCKernel.shared;
    if (!kernel.ready) return TCSFail(error, 1, @"KRW is not ready");
    if (!path.length) return TCSFail(error, 2, @"empty dylib path");

    int fd = open(path.fileSystemRepresentation, O_RDONLY);
    if (fd < 0) {
        return TCSFail(error, 3, [NSString stringWithFormat:
            @"open %@ failed: %s", path, strerror(errno)]);
    }
    gCSBlob.dylibFd = fd;
    struct stat st = {0};
    if (fstat(fd, &st) != 0) {
        return TCSFail(error, 4, [NSString stringWithFormat:
            @"fstat failed: %s", strerror(errno)]);
    }

    off_t sliceOffset = 0;
    uint32_t sigDataOff = 0, sigDataSize = 0;
    if (!TCSLocateCodeSignature(fd, &sliceOffset, &sigDataOff, &sigDataSize)) {
        return TCSFail(error, 5, @"could not locate LC_CODE_SIGNATURE");
    }
    TCSLog(@"CSBLOB dylib=%@ size=%lld slice=0x%llx sig=0x%x+0x%x",
           path.lastPathComponent, (long long)st.st_size,
           (long long)sliceOffset, sigDataOff, sigDataSize);

    size_t mapLen = (size_t)((st.st_size < 0x4000) ? st.st_size : 0x4000);
    if (mapLen > 0) {
        void *mapping = mmap(NULL, mapLen, PROT_READ, MAP_PRIVATE, fd, 0);
        if (mapping == MAP_FAILED) {
            TCSLog(@"CSBLOB mmap failed errno=%d (%s)", errno, strerror(errno));
        } else {
            gCSBlob.mapping = mapping;
            gCSBlob.mappingSize = mapLen;
        }
    }
    usleep(20000);

    struct {
        off_t fs_file_start;
        uint64_t fs_blob_start;
        size_t fs_blob_size;
        uint64_t pad[5];
    } fsig;
    memset(&fsig, 0, sizeof(fsig));
    fsig.fs_file_start = sliceOffset;
    fsig.fs_blob_start = (uint64_t)sigDataOff;
    fsig.fs_blob_size = sigDataSize;
    errno = 0;
    int addRet = fcntl(fd, F_ADDFILESIGS_RETURN, &fsig);
    int addErrno = errno;
    TCSLog(@"CSBLOB F_ADDFILESIGS_RETURN rc=%d errno=%d end_offset=0x%llx",
           addRet, addErrno, (unsigned long long)fsig.fs_file_start);
    if (addRet != 0) {
        return TCSFail(error, 6, [NSString stringWithFormat:
            @"F_ADDFILESIGS_RETURN failed rc=%d errno=%d (%s)",
            addRet, addErrno, strerror(addErrno)]);
    }

    TCProcessInfo *selfInfo = [TCProcess.shared processForPID:getpid()];
    if (!selfInfo || !selfInfo.procAddress) {
        return TCSFail(error, 7, @"could not resolve own proc");
    }
    uint64_t proc = TCSNormalizePointer(selfInfo.procAddress);
    if (!TCSKernelPointer(proc)) {
        return TCSFail(error, 8, [NSString stringWithFormat:
            @"own proc address invalid 0x%llx", (unsigned long long)proc]);
    }
    gCSBlob.proc = proc;

    TCFdChain dylibChain = {0};
    if (!TCSReadFdChain(kernel, proc, fd, &dylibChain, @"dylib")) {
        return TCSFail(error, 9, @"dylib fd chain walk failed");
    }
    uint64_t vnode = dylibChain.data;
    uint8_t vtype = 0;
    if (!TCSRead(kernel, vnode + TCSVnodeTypeOffset, &vtype, 1, @"v_type")) {
        return TCSFail(error, 10, @"vnode v_type read failed");
    }
    if (vtype != 1) { /* VREG */
        return TCSFail(error, 11, [NSString stringWithFormat:
            @"dylib vnode has type %u (expected VREG)", vtype]);
    }
    gCSBlob.vnode = vnode;

    uint64_t ubcInfo = 0;
    if (!TCSReadPtr(kernel, vnode + TCSVnodeVuUbcinfoOffset, &ubcInfo,
                    @"vnode.vu_ubcinfo")) {
        return TCSFail(error, 12, @"vnode v_ubcinfo unavailable");
    }
    gCSBlob.ubcInfo = ubcInfo;

    uint64_t realBlob = 0;
    if (!TCSReadPtr(kernel, ubcInfo + TCSUbcInfoCsBlobsOffset, &realBlob,
                    @"ubc_info.cs_blobs")) {
        return TCSFail(error, 13, @"ubc_info cs_blobs unavailable");
    }
    gCSBlob.realBlob = realBlob;

    uint8_t real[TCSFakeBlobBytes];
    memset(real, 0, sizeof(real));
    if (!TCSRead(kernel, realBlob, real, sizeof(real), @"real cs_blob")) {
        return TCSFail(error, 14, @"real cs_blob read failed");
    }
    uint32_t blobFlags = 0, signerType = 0, category = 0;
    uint64_t memSize = 0, memKaddr = 0;
    memcpy(&blobFlags, real + TCSCsBlobFlagsOffset, 4);
    memcpy(&signerType, real + TCSCsBlobSignerTypeOffset, 4);
    memcpy(&memSize, real + TCSCsBlobMemSizeOffset, 8);
    memcpy(&memKaddr, real + TCSCsBlobMemKaddrOffset, 8);
    memcpy(&category, real + TCSCsBlobValidationCategoryOffset, 4);
    uint8_t platformByte = real[TCSCsBlobPlatformFlagsOffset];
    TCSLog(@"CSBLOB real blob=0x%llx flags=0x%x signer=%u mem=0x%llx/0x%llx "
           @"platformByte=0x%x category=%u",
           (unsigned long long)realBlob, blobFlags, signerType,
           (unsigned long long)memSize, (unsigned long long)memKaddr,
           (unsigned)platformByte, category);

    NSString *ptovDetail = nil;
    if (!TCSPtovLoad(kernel, kernel.kernelSlide, &ptovDetail)) {
        return TCSFail(error, 15, [NSString stringWithFormat:
            @"ptov table load failed: %@", ptovDetail ?: @"unknown"]);
    }
    TCSLog(@"CSBLOB ptov count=%d entries:%@", gTCSPtov.count,
           ptovDetail ?: @"");

    uint64_t kernelRoot = TCSKernelRoot(kernel, kernel.kernelSlide, &ptovDetail);
    if (!kernelRoot) {
        return TCSFail(error, 16, [NSString stringWithFormat:
            @"could not resolve kernel root: %@", ptovDetail ?: @"unknown"]);
    }
    uint64_t blobPa = 0;
    if (!TCSVAToPA(kernel, kernelRoot, realBlob, &blobPa, &ptovDetail)) {
        return TCSFail(error, 17, [NSString stringWithFormat:
            @"page table walk failed for cs_blob: %@", ptovDetail ?: @"unknown"]);
    }
    uint64_t aperture = TCSPtovLookup(blobPa);
    TCSLog(@"CSBLOB root=0x%llx blobPa=0x%llx aperture=0x%llx",
           (unsigned long long)kernelRoot, (unsigned long long)blobPa,
           (unsigned long long)aperture);
    if (!aperture || !TCSKernelPointer(aperture)) {
        return TCSFail(error, 18, [NSString stringWithFormat:
            @"no physical aperture mapping for pa 0x%llx", (unsigned long long)blobPa]);
    }
    gCSBlob.blobPa = blobPa;
    gCSBlob.apertureBlob = aperture;

    /* Confirm the alias really is the same physical page as the RO blob. */
    uint8_t check[32] = {0};
    if (!TCSRead(kernel, aperture, check, sizeof(check), @"aperture verify")) {
        return TCSFail(error, 19, @"aperture read failed");
    }
    if (memcmp(check, real, sizeof(check)) != 0) {
        TCSLog(@"CSBLOB aperture mismatch real=%02x%02x%02x%02x alias=%02x%02x%02x%02x",
               real[0], real[1], real[2], real[3],
               check[0], check[1], check[2], check[3]);
        return TCSFail(error, 20, @"aperture content mismatch");
    }

    /* Safety gate: confirm the physmap aperture PTE for the RO-zone page is
     * actually EL1-writable (AP[2] clear). Writing a read-only aperture alias
     * panics the kernel ("Unexpected fault in kernel physical aperture"). */
    {
        uint64_t aliasPTE = 0;
        BOOL aliasPTEOK = EPKernelLeafInfoPublic(
            kernel, aperture & ~0x3fffULL, &aliasPTE);
        BOOL aliasWritable = aliasPTEOK && ((aliasPTE >> 7) & 1) == 0;
        TCSLog(@"CSBLOB alias PTE=0x%llx ok=%d writable=%d aperture=0x%llx",
               (unsigned long long)aliasPTE, aliasPTEOK, aliasWritable,
               (unsigned long long)aperture);
        if (!aliasWritable) {
            return TCSFail(error, 23, [NSString stringWithFormat:
                @"cs_blob aperture PTE is read-only (pte=0x%llx ok=%d)",
                (unsigned long long)aliasPTE, aliasPTEOK]);
        }
    }

    uint64_t platformAddr = aperture + TCSCsBlobPlatformFlagsOffset;
    uint64_t alignedVA = platformAddr & ~7ULL;
    unsigned shift = (unsigned)((platformAddr & 7ULL) * 8);
    uint64_t oldWord = 0;
    if (!TCSRead64(kernel, alignedVA, &oldWord, @"platform word")) {
        return TCSFail(error, 21, @"platform word read failed");
    }
    uint64_t newWord = oldWord | (1ULL << shift);
    BOOL wrote = [kernel write64:alignedVA value:newWord observed:NO];
    uint64_t verify = 0;
    BOOL readBack = TCSRead64(kernel, alignedVA, &verify, @"platform word verify");
    if (!wrote || !readBack || verify != newWord) {
        return TCSFail(error, 22, [NSString stringWithFormat:
            @"aperture write failed wrote=%d readBack=%d verify=0x%llx want=0x%llx",
            wrote, readBack, (unsigned long long)verify,
            (unsigned long long)newWord]);
    }
    /* Also confirm the RO mapping itself now observes the change. */
    uint8_t rebound = 0;
    if (TCSRead(kernel, realBlob + TCSCsBlobPlatformFlagsOffset, &rebound, 1,
                @"ro readback")) {
        TCSLog(@"CSBLOB platform byte ro-view=0x%x (was 0x%x)",
               (unsigned)rebound, (unsigned)platformByte);
    }

    gCSBlob.patchAlignedVA = alignedVA;
    gCSBlob.oldWord = oldWord;
    gCSBlob.newWord = newWord;
    gCSBlob.oldPlatformByte = platformByte;
    gCSBlob.installed = YES;

    NSString *summary = [NSString stringWithFormat:
        @"vnode=0x%llx ubi=0x%llx blob=0x%llx pa=0x%llx aperture=0x%llx "
        @"platform 0x%x->0x%x category=%u",
        (unsigned long long)vnode, (unsigned long long)ubcInfo,
        (unsigned long long)realBlob, (unsigned long long)blobPa,
        (unsigned long long)aperture, (unsigned)platformByte,
        (unsigned)(platformByte | 1), category];
    if (summaryOut) *summaryOut = summary;
    TCSLog(@"CSBLOB installed %@", summary);
    if (error) *error = nil;
    return YES;
}
