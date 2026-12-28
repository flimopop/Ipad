#import "TCProcess.h"
#import "TCKernel.h"
#import "TCWatcher.h"
#import "krw.h"
#import "offsets_24a94425.h"
#import <stdlib.h>
#import <string.h>
#import <unistd.h>

static pid_t gTCSpringBoardPID = 0;

// Per-device offsets come from the same KRWDuoRemoteCallOffsets table that
// drives the Duo executor (Terminus/TweakCore profile). No machine-specific
// addresses live in this file.
enum { TCProcPIDTBSDINFO = 3 };
extern int proc_pidinfo(int, int, uint64_t, void *, int);

typedef struct {
    uint32_t flags;
    uint32_t status;
    uint32_t xstatus;
    uint32_t pid;
    uint32_t ppid;
    uid_t uid;
    gid_t gid;
    uid_t ruid;
    gid_t rgid;
    uid_t svuid;
    gid_t svgid;
    uint32_t reserved;
    char command[16];
    char name[32];
    uint32_t nfiles;
    uint32_t pgid;
    uint32_t pjobc;
    uint32_t tdev;
    uint32_t tpgid;
    int32_t nice;
    uint64_t startSeconds;
    uint64_t startMicroseconds;
} TCProcBSDInfo;

// A bulk-route read can transiently fail right after the session opens; a
// failure used to surface as a silent zero (process walk truncated, then
// "SpringBoard is not running"). Retry once, then try one clean read with
// the bulk session temporarily closed and reopened.
static BOOL TCProcRead(TCKernel *kernel, uint64_t address, void *buffer,
                       size_t size) {
    if ([kernel readAddress:address buffer:buffer size:size]) return YES;
    usleep(20000);
    if ([kernel readAddress:address buffer:buffer size:size]) return YES;
    if (krw_bulk_session_active()) {
        if (krw_kread_bulk_session_end() == KRWStatusOK) {
            BOOL ok = [kernel readAddress:address buffer:buffer size:size];
            NSString *readError = krw_last_error();
            int begin = krw_kread_bulk_session_begin();
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"TCProcess clean-read fallback addr=0x%llx size=%zu ok=%d err=%@ bulk_rebegin=%d",
                address, size, ok, readError ?: @"none", begin]);
            if (ok) return YES;
        }
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"TCProcess read failed addr=0x%llx size=%zu err=%@",
        address, size, krw_last_error() ?: @"unknown"]);
    return NO;
}

/* 42-bit sign-extended kernel VA (PAC/tag stripped) or verbatim 56-bit
 * physmap VA. Process hash links live in the 0xfffffe... kernel heap. */
static uint64_t TCProcNormalizeKernelPointer(uint64_t raw) {
    if (!raw) return 0;
    uint64_t masked = raw & 0x3ffffffffffULL;
    if (masked & 0x20000000000ULL) masked |= ~0x3ffffffffffULL;
    return masked;
}

/* Same normalization order as TCExecProbe: 42-bit, then 47-bit, then legacy
 * top-byte-tag. proc_ro/cred pointers are PAC-signed in the kernel image. */
static uint64_t TCProcNormalizePointer(uint64_t raw) {
    if (!raw) return 0;
    uint64_t c42 = raw & 0x3ffffffffffULL;
    if (c42 & 0x20000000000ULL) c42 |= ~0x3ffffffffffULL;
    if (c42 >= 0xffff800000000000ULL && c42 != ~0ULL) return c42;
    uint64_t c47 = raw & 0x7fffffffffffULL;
    if (c47 & 0x400000000000ULL) c47 |= ~0x7fffffffffffULL;
    if (c47 >= 0xffff800000000000ULL && c47 != ~0ULL) return c47;
    uint64_t v = raw & 0x00ffffffffffffffULL;
    if (v & 0x0000800000000000ULL) v |= 0xff00000000000000ULL;
    if (v >= 0xfffff00000000000ULL && v != ~0ULL) return v;
    return c42;
}

/* Exact SMR pid hash used by proc_find on this kernel (siphash-match):
 * pid ^= pid >> 16; * 0x7feb352d; ^= >> 15; * 0x846ca68b; ^= >> 16. */
static uint32_t TCProcPIDHash(uint32_t pid) {
    pid ^= pid >> 16;
    pid *= UINT32_C(0x7feb352d);
    pid ^= pid >> 15;
    pid *= UINT32_C(0x846ca68b);
    pid ^= pid >> 16;
    return pid;
}

@implementation TCProcessInfo
@end

@implementation TCProcess

+ (instancetype)shared {
    static TCProcess *process;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ process = [TCProcess new]; });
    return process;
}

- (const KRWDuoRemoteCallOffsets *)offsets {
    return KRWDuoRemoteCallOffsetsForCurrentTarget();
}

- (uint64_t)allprocAddress {
    TCKernel *kernel = TCKernel.shared;
    const KRWDuoRemoteCallOffsets *o = [self offsets];
    if (!kernel.ready || !o || !o->allproc) return 0;
    return o->allproc + kernel.kernelSlide;
}

- (NSString *)nameAtProc:(uint64_t)proc {
    const KRWDuoRemoteCallOffsets *o = [self offsets];
    if (!o) return @"";
    char name[17] = {0};
    if (!TCProcRead(TCKernel.shared, proc + o->proc_name,
                    name, sizeof(name) - 1))
        return @"";
    return [NSString stringWithUTF8String:name] ?: @"";
}

/* Read the real uid from the kernel cred instead of proc_pidinfo (the app
 * sandbox denies process-info-pidinfo for other processes). */
- (uid_t)kernelRuidForProc:(uint64_t)proc {
    TCKernel *kernel = TCKernel.shared;
    uint64_t procRO = 0, cred = 0;
    if (!proc || !kernel.ready) return (uid_t)-1;
    if (!TCProcRead(kernel, proc + 0x18, &procRO, 8)) return (uid_t)-1;
    procRO = TCProcNormalizePointer(procRO);
    if (procRO < 0xffff800000000000ULL || procRO == ~0ULL)
        return (uid_t)-1;
    if (!TCProcRead(kernel, procRO + 0x30, &cred, 8)) return (uid_t)-1;
    cred = TCProcNormalizePointer(cred);
    if (cred < 0xffff800000000000ULL || cred == ~0ULL) return (uid_t)-1;
    uint32_t ruid = 0;
    if (!TCProcRead(kernel, cred + 0x1c, &ruid, 4)) return (uid_t)-1;
    return (uid_t)ruid;
}

- (uid_t)uidForPID:(pid_t)pid {
    TCProcBSDInfo info = {0};
    int copied = proc_pidinfo(pid, TCProcPIDTBSDINFO, 0, &info,
                              (int)sizeof(info));
    if (copied == (int)sizeof(info) && info.pid == (uint32_t)pid)
        return info.uid;
    return (uid_t)-1;
}

- (NSArray<TCProcessInfo *> *)mobileProcesses {
    return [self walkProcessesAllowedOnly:YES];
}

- (NSArray<TCProcessInfo *> *)allProcesses {
    return [self walkProcessesAllowedOnly:NO];
}

- (NSArray<TCProcessInfo *> *)walkProcessesAllowedOnly:(BOOL)allowedOnly {
    NSMutableArray<TCProcessInfo *> *out = [NSMutableArray array];
    TCKernel *kernel = TCKernel.shared;
    const KRWDuoRemoteCallOffsets *o = [self offsets];
    uint64_t head = self.allprocAddress;
    if (!kernel.ready || !head || !o) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"TCProcess walk skipped ready=%d head=0x%llx offsets=%d",
            kernel.ready, head, o != NULL]);
        return out;
    }
    uint64_t proc = 0;
    if (!TCProcRead(kernel, head, &proc, sizeof(proc))) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"TCProcess allproc read failed head=0x%llx", head]);
        return out;
    }
    unsigned seen = 0;
    for (unsigned i = 0; proc && i < 4096; ++i) {
        seen++;
        uint32_t pid = 0;
        if (TCProcRead(kernel, proc + o->proc_pid, &pid, sizeof(pid)) &&
            pid > 1) {
            TCProcessInfo *info = [TCProcessInfo new];
            info.pid = (pid_t)pid;
            info.procAddress = proc;
            info.taskAddress = proc + o->proc_task;
            info.name = [self nameAtProc:proc];
            uid_t kruid = [self kernelRuidForProc:proc];
            info.uid = (kruid != (uid_t)-1) ? kruid : [self uidForPID:(pid_t)pid];
            BOOL allowed = [self isAllowedTarget:info];
            if ([info.name isEqualToString:@"SpringBoard"]) {
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"TCProcess SpringBoard pid=%u proc=0x%llx uid=%u allowed=%d",
                    pid, proc, (unsigned)info.uid, allowed]);
            }
            if (allowedOnly) {
                if (allowed) [out addObject:info];
            } else {
                [out addObject:info];
            }
        }
        uint64_t next = 0;
        if (!TCProcRead(kernel, proc + o->proc_list_next,
                        &next, sizeof(next))) {
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"TCProcess next read failed proc=0x%llx", proc]);
            break;
        }
        if (!next || next == proc) break;
        proc = next;
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"TCProcess walk done head=0x%llx first=0x%llx seen=%u allowed=%lu",
        head, out.count ? ((TCProcessInfo *)out.firstObject).procAddress : 0,
        seen, (unsigned long)out.count]);
    return out;
}

- (TCProcessInfo *)infoForProc:(uint64_t)proc pid:(pid_t)pid {
    const KRWDuoRemoteCallOffsets *o = [self offsets];
    if (!proc || !o) return nil;
    TCProcessInfo *info = [TCProcessInfo new];
    info.pid = pid;
    info.procAddress = proc;
    info.taskAddress = proc + o->proc_task;
    info.name = [self nameAtProc:proc];
    uid_t kruid = [self kernelRuidForProc:proc];
    info.uid = (kruid != (uid_t)-1) ? kruid : [self uidForPID:pid];
    return info;
}

/* SMR hash header: bits 48..55 hold the bucket-order shift, bits 0..47 the
 * table pointer low bits. Kernel VAs restore bits 48..63 with 0x00ff... */
- (BOOL)pidHashHead:(uint64_t *)tableOut mask:(uint64_t *)maskOut {
    TCKernel *kernel = TCKernel.shared;
    const KRWDuoRemoteCallOffsets *o = [self offsets];
    if (!kernel.ready || !o || !o->pid_hash_descriptor) return NO;
    uint64_t desc = 0;
    if (!TCProcRead(kernel, o->pid_hash_descriptor + kernel.kernelSlide,
                    &desc, sizeof(desc))) return NO;
    unsigned shift = (unsigned)((desc >> 48) & 0xff);
    if (shift < 32 || shift > 63) return NO;
    uint64_t mask = UINT64_MAX >> shift;
    if (mask == 0 || mask > 0xfffffULL || (mask & (mask + 1)) != 0) return NO;
    uint64_t table = desc | 0x00ff000000000000ULL;
    if (table < 0xfffff00000000000ULL || table == ~0ULL || (table & 7))
        return NO;
    if (tableOut) *tableOut = table;
    if (maskOut) *maskOut = mask;
    return YES;
}

- (nullable TCProcessInfo *)hashProcessForPID:(pid_t)pid {
    TCKernel *kernel = TCKernel.shared;
    const KRWDuoRemoteCallOffsets *o = [self offsets];
    uint64_t table = 0, mask = 0;
    if (!o || o->proc_pid_hash_link <= o->proc_pid) return nil;
    if (![self pidHashHead:&table mask:&mask]) return nil;
    uint64_t index = TCProcPIDHash((uint32_t)pid) & mask;
    uint64_t rawLink = 0;
    if (!TCProcRead(kernel, table + index * 8, &rawLink, sizeof(rawLink)))
        return nil;
    uint64_t linkOffset = o->proc_pid_hash_link;
    uint64_t pidDelta = linkOffset - o->proc_pid;
    for (unsigned depth = 0; depth < 16 && rawLink; ++depth) {
        uint64_t link = TCProcNormalizeKernelPointer(rawLink);
        if ((link & 7) || link < linkOffset ||
            link < 0xfffff00000000000ULL || link == ~0ULL) break;
        uint32_t pidWord = 0;
        if (!TCProcRead(kernel, link - pidDelta, &pidWord, sizeof(pidWord)))
            break;
        if ((pid_t)pidWord == pid) {
            return [self infoForProc:link - linkOffset pid:pid];
        }
        uint64_t next = 0;
        if (!TCProcRead(kernel, link, &next, sizeof(next))) break;
        rawLink = next;
    }
    return nil;
}

/* Level-sorted fallback: the bucket array is read contiguously, then each
 * level is sorted and read in ascending address order so the bulk-read
 * pointer only moves upward (monotonic write64_max, no zero-redirect). */
- (nullable TCProcessInfo *)hashScanForName:(NSString *)name {
    TCKernel *kernel = TCKernel.shared;
    const KRWDuoRemoteCallOffsets *o = [self offsets];
    uint64_t table = 0, mask = 0;
    if (!o || o->proc_pid_hash_link <= o->proc_pid) return nil;
    if (![self pidHashHead:&table mask:&mask]) return nil;
    uint64_t bucketCount = mask + 1;
    if (bucketCount == 0 || bucketCount > 8192) return nil;
    size_t tableBytes = (size_t)bucketCount * sizeof(uint64_t);
    NSMutableData *bucketData = [NSMutableData dataWithLength:tableBytes];
    if (!bucketData) return nil;
    if (!TCProcRead(kernel, table, bucketData.mutableBytes, tableBytes))
        return nil;
    NSMutableArray<NSNumber *> *frontier = [NSMutableArray array];
    const uint64_t *buckets = bucketData.bytes;
    for (uint64_t i = 0; i < bucketCount; ++i) {
        if (buckets[i]) [frontier addObject:@(buckets[i])];
    }
    uint64_t linkOffset = o->proc_pid_hash_link;
    NSUInteger seen = 0;
    const char *wanted = name.UTF8String;
    for (unsigned depth = 0; depth < 4 && frontier.count; ++depth) {
        NSMutableArray<NSNumber *> *links =
            [NSMutableArray arrayWithCapacity:frontier.count];
        for (NSNumber *number in frontier) {
            uint64_t link = TCProcNormalizeKernelPointer(
                number.unsignedLongLongValue);
            if ((link & 7) || link < linkOffset ||
                link < 0xfffff00000000000ULL || link == ~0ULL) continue;
            [links addObject:@(link)];
        }
        [links sortUsingSelector:@selector(compare:)];
        for (NSNumber *number in links) {
            uint64_t proc = number.unsignedLongLongValue - linkOffset;
            char procName[17] = {0};
            if (!TCProcRead(kernel, proc + o->proc_name, procName,
                            sizeof(procName) - 1)) continue;
            seen++;
            if (strcmp(procName, wanted) != 0) continue;
            uint32_t pidWord = 0;
            if (!TCProcRead(kernel, proc + o->proc_pid, &pidWord,
                            sizeof(pidWord))) continue;
            TCProcessInfo *info = [self infoForProc:proc
                                               pid:(pid_t)pidWord];
            if (!info || ![self isAllowedTarget:info]) continue;
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"TCProcess hash scan name=%@ pid=%u proc=0x%llx seen=%lu depth=%u",
                name, info.pid, (unsigned long long)proc,
                (unsigned long)seen, depth]);
            return info;
        }
        NSMutableArray<NSNumber *> *nextFrontier = [NSMutableArray array];
        for (NSNumber *number in links) {
            uint64_t next = 0;
            if (TCProcRead(kernel, number.unsignedLongLongValue, &next,
                           sizeof(next)) && next)
                [nextFrontier addObject:@(next)];
        }
        frontier = nextFrontier;
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"TCProcess hash scan name=%@ not found seen=%lu buckets=%llu",
        name, (unsigned long)seen, bucketCount]);
    return nil;
}

- (nullable TCProcessInfo *)walkProcessForPID:(pid_t)pid {
    TCKernel *kernel = TCKernel.shared;
    const KRWDuoRemoteCallOffsets *o = [self offsets];
    uint64_t head = self.allprocAddress;
    if (!kernel.ready || !head || !o || pid <= 1) return nil;
    uint64_t proc = 0;
    if (!TCProcRead(kernel, head, &proc, sizeof(proc))) return nil;
    for (unsigned i = 0; proc && i < 4096; ++i) {
        uint32_t found = 0;
        if (TCProcRead(kernel, proc + o->proc_pid, &found, sizeof(found)) &&
            (pid_t)found == pid) {
            return [self infoForProc:proc pid:pid];
        }
        uint64_t next = 0;
        if (!TCProcRead(kernel, proc + o->proc_list_next,
                        &next, sizeof(next)))
            break;
        if (!next || next == proc) break;
        proc = next;
    }
    return nil;
}

- (nullable TCProcessInfo *)processForPID:(pid_t)pid {
    TCKernel *kernel = TCKernel.shared;
    const KRWDuoRemoteCallOffsets *o = [self offsets];
    if (!kernel.ready || !o || pid <= 1) return nil;
    if (o->pid_hash_descriptor) {
        TCProcessInfo *info = [self hashProcessForPID:pid];
        if (info) return info;
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"TCProcess hash lookup missed pid=%d; falling back to allproc",
            pid]);
    }
    return [self walkProcessForPID:pid];
}

- (nullable TCProcessInfo *)processNamed:(NSString *)name {
    if ([name isEqualToString:@"SpringBoard"]) {
        pid_t candidates[2] = {gTCSpringBoardPID, 37};
        for (int i = 0; i < 2; ++i) {
            if (i == 1 && candidates[1] == candidates[0]) continue;
            if (candidates[i] <= 1) continue;
            TCProcessInfo *info = [self processForPID:candidates[i]];
            if ([info.name isEqualToString:name]) {
                gTCSpringBoardPID = info.pid;
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"TCProcess SpringBoard pid=%u proc=0x%llx uid=%u allowed=%d",
                    info.pid, (unsigned long long)info.procAddress,
                    (unsigned)info.uid, [self isAllowedTarget:info]]);
                return info;
            }
        }
        TCProcessInfo *scanned = [self hashScanForName:name];
        if (scanned) {
            gTCSpringBoardPID = scanned.pid;
            return scanned;
        }
    }
    NSArray<TCProcessInfo *> *all = [self mobileProcesses];
    for (TCProcessInfo *info in all) {
        if ([info.name isEqualToString:name]) return info;
    }
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"TCProcess name lookup failed name=%@ allowed=%lu",
        name, (unsigned long)all.count]);
    return nil;
}

- (BOOL)isAllowedTarget:(TCProcessInfo *)process {
    if (!process || process.pid <= 1) return NO;
    static NSSet<NSString *> *forbidden;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        forbidden = [NSSet setWithArray:@[
            @"launchd", @"kernel_task", @"thermalmonitord", @"watchdogd",
            @"amfid", @"securityd", @"installd", @"backboardd"
        ]];
    });
    if ([forbidden containsObject:process.name]) return NO;
    // SpringBoard is always the mobile UI host; never drop it because
    // proc_pidinfo returned an unexpected uid on a new build.
    if ([process.name isEqualToString:@"SpringBoard"]) return YES;
    // Root daemons are never TweakCore targets.
    if (process.uid != (uid_t)-1) return process.uid == 501;
    // If proc_pidinfo could not describe the process, only known mobile
    // front-end processes are admitted.
    return [process.name isEqualToString:@"Preferences"];
}

@end
