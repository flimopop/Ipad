#import "TCProcess.h"
#import "TCKernel.h"
#import "TCWatcher.h"
#import "krw.h"
#import "offsets_24a94425.h"
#import <unistd.h>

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

- (uid_t)uidForPID:(pid_t)pid {
    TCProcBSDInfo info = {0};
    int copied = proc_pidinfo(pid, TCProcPIDTBSDINFO, 0, &info,
                              (int)sizeof(info));
    if (copied == (int)sizeof(info) && info.pid == (uint32_t)pid)
        return info.uid;
    return (uid_t)-1;
}

- (NSArray<TCProcessInfo *> *)mobileProcesses {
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
            info.uid = [self uidForPID:(pid_t)pid];
            BOOL allowed = [self isAllowedTarget:info];
            if ([info.name isEqualToString:@"SpringBoard"]) {
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"TCProcess SpringBoard pid=%u proc=0x%llx uid=%u allowed=%d",
                    pid, proc, (unsigned)info.uid, allowed]);
            }
            if (allowed) [out addObject:info];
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

- (nullable TCProcessInfo *)processForPID:(pid_t)pid {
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
            TCProcessInfo *info = [TCProcessInfo new];
            info.pid = pid;
            info.procAddress = proc;
            info.taskAddress = proc + o->proc_task;
            info.name = [self nameAtProc:proc];
            info.uid = [self uidForPID:pid];
            return info;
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

- (nullable TCProcessInfo *)processNamed:(NSString *)name {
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
