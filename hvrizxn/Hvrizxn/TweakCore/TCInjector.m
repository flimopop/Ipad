#import "TCInjector.h"
#import "TCKernel.h"
#import "TCProcess.h"
#import "TCVirtualFS.h"
#import "TCDeb.h"
#import "TCWatcher.h"
#import "duo_milestone.h"
#import "duo_worker_io.h"
#import "TCCSBlob.h"
#import "TCExecProbe.h"
#import "krw.h"
#import <dlfcn.h>
#import <signal.h>
#import <dispatch/dispatch.h>
#import <limits.h>
#import <errno.h>
#import <string.h>
#import <unistd.h>

extern int proc_pidpath(int, void *, uint32_t);

static NSError *TCInjectError(NSInteger code, NSString *message) {
    return [NSError errorWithDomain:@"TweakCore.Inject" code:code
        userInfo:@{NSLocalizedDescriptionKey: message ?: @"injection failed"}];
}

static void TCRestoreKernelBulkSession(BOOL handedBulkToDuo) {
    if (!handedBulkToDuo) return;
    // The worker's TRO script opens and closes the same gContext session.
    // Wait briefly for a failed/aborted worker to release it, then give the
    // session back to TCKernel for its fast process reads.
    for (int i = 0; i < 20 && krw_bulk_session_active(); ++i) {
        usleep(10000);
    }
    if (!krw_bulk_session_active()) {
        int status = krw_kread_bulk_session_begin();
        if (status != KRWStatusOK) {
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"Bulk session restore failed: %@",
                krw_last_error() ?: @"unknown"]);
        }
    }
}

@implementation TCInjector

+ (instancetype)shared {
    static TCInjector *injector;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ injector = [TCInjector new]; });
    return injector;
}

- (nullable NSString *)bundleIDForExecutablePath:(NSString *)execPath {
    NSString *infoPath = [[execPath stringByDeletingLastPathComponent]
        stringByAppendingPathComponent:@"Info.plist"];
    NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:infoPath];
    return [info[@"CFBundleIdentifier"] isKindOfClass:NSString.class]
        ? info[@"CFBundleIdentifier"] : nil;
}

- (BOOL)filter:(NSDictionary *)filter allowsProcess:(TCProcessInfo *)proc {
    if (![filter isKindOfClass:NSDictionary.class] || filter.count == 0)
        return YES;
    NSArray *executables = filter[@"Executables"];
    if ([executables isKindOfClass:NSArray.class] &&
        [executables containsObject:proc.name]) return YES;
    NSArray *bundles = filter[@"Bundles"];
    if ([bundles isKindOfClass:NSArray.class]) {
        char pathBuf[PATH_MAX] = {0};
        if (proc_pidpath(proc.pid, pathBuf, sizeof(pathBuf)) > 0) {
            NSString *bundleID = [self bundleIDForExecutablePath:
                [NSString stringWithUTF8String:pathBuf]];
            if (bundleID && [bundles containsObject:bundleID]) return YES;
        }
    }
    if (filter[@"Bundles"] || filter[@"Executables"]) return NO;
    return YES;
}

- (NSString *)shimPathNamed:(NSString *)name {
    // Use the signed copy inside Hvrizxn.app directly. SpringBoard can read
    // app bundles, while another app's Documents container is typically
    // blocked by the sandbox.
    NSString *inBundle = [NSBundle.mainBundle.resourcePath
        stringByAppendingPathComponent:
            [NSString stringWithFormat:@"TweakCoreShims/%@", name]];
    if ([NSFileManager.defaultManager fileExistsAtPath:inBundle])
        return inBundle;
    NSString *rootShims = [TCVirtualFS.shared.rootPath
        stringByAppendingPathComponent:@"Shims"];
    [NSFileManager.defaultManager createDirectoryAtPath:rootShims
                                withIntermediateDirectories:YES
                                                 attributes:nil error:nil];
    return [rootShims stringByAppendingPathComponent:name];
}

- (BOOL)injectDylibAtPath:(NSString *)path
                   intoPID:(pid_t)pid
                 logBlock:(void (^ _Nullable)(NSString *line))logBlock
                    error:(NSError **)error {
    TCKernel *kernel = TCKernel.shared;
    if (!kernel.ready) {
        if (error) *error = TCInjectError(1, @"KRW is not ready");
        return NO;
    }
    TCProcessInfo *proc = [TCProcess.shared processForPID:pid];
    if (!proc || ![TCProcess.shared isAllowedTarget:proc]) {
        if (error) *error = TCInjectError(2, @"target is not an allowed mobile process");
        return NO;
    }
    if (![NSFileManager.defaultManager fileExistsAtPath:path]) {
        if (error) *error = TCInjectError(3, [NSString stringWithFormat:
            @"dylib not found: %@", path]);
        return NO;
    }
    {
        // Diagnostic: same-team dev-signed dylib should load into our own
        // process even without any kernel patch.
        dlerror();
        void *selfHandle = dlopen(path.UTF8String, RTLD_NOW);
        const char *selfDlErr = dlerror();
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"SELF dlopen %@ handle=%p err=%@",
            path.lastPathComponent, selfHandle,
            selfDlErr ? [NSString stringWithUTF8String:selfDlErr] : @"none"]);
    }
    TCSetDuoInjectionTarget(pid, proc.name.UTF8String);
    if (!krw_duo_remotecall_milestone_is_supported()) {
        if (error) *error = TCInjectError(4, @"target has no valid TweakCore executor profile");
        return NO;
    }
    NSError *pacError = nil;
    if (!krw_duo_pac_self_test(NULL, &pacError)) {
        if (error) *error = pacError;
        return NO;
    }

    // AMFI LV bypass: flip the dylib cs_blob's platform flag through its
    // physmap alias so the platform target accepts the dev-signed dylib.
    // TCCSBlobPrepareFakePlatformForDylib refuses to write if the aperture PTE
    // is read-only. Restored after the remote dlopen attempt.
    NSString *csSummary = nil;
    NSError *csError = nil;
    BOOL csPrepared = TCCSBlobPrepareFakePlatformForDylib(path, &csSummary,
                                                          &csError);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"CSBLOB prepare %@: %@", csPrepared ? @"OK" : @"FAILED",
        csPrepared ? (csSummary ?: @"") :
            (csError.localizedDescription ?: @"unknown")]);

    // The worker server is one-shot by design; give each injection its own
    // authenticated foreground worker thread.
    RCDuoWorkerIOPrepareLocalToken();
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        RCDuoWorkerIOServer();
    });
    usleep(150000);

    RCDuoWorkerIO io = {.fd = -1};
    NSError *operationError = nil;
    if (!RCDuoWorkerIOConnect(&io, NULL, &operationError)) {
        if (csPrepared) TCCSBlobRestore();
        if (error) *error = operationError;
        return NO;
    }
    if (!krw_duo_attach_worker_io(&io, &operationError)) {
        RCDuoWorkerIOClose(&io);
        if (csPrepared) TCCSBlobRestore();
        if (error) *error = operationError;
        return NO;
    }
    // Duo's worker and its TRO script own the process-wide bulk read session
    // for the lifetime of the remote-call session. Hand TCKernel's session
    // over before the first worker op or the TRO script's begin fails with
    // "a bulk kernel read session is already open".
    BOOL handedBulkToDuo = NO;
    if (krw_bulk_session_active()) {
        int handoffStatus = krw_kread_bulk_session_end();
        if (handoffStatus != KRWStatusOK) {
            NSString *handoffError = krw_last_error() ?: @"unknown";
            krw_duo_detach_worker_io();
            RCDuoWorkerIOClose(&io);
            if (csPrepared) TCCSBlobRestore();
            if (error) *error = TCInjectError(8, [NSString stringWithFormat:
                @"could not hand the bulk session to the Duo worker: %@",
                handoffError]);
            return NO;
        }
        handedBulkToDuo = YES;
        TCTweakCoreWatcherLog(@"Bulk session handed to the Duo worker");
    }
    __block BOOL started = NO;
    // Keep the Duo session on a dedicated thread so its exception loop can
    // stay decoupled from the caller and be stopped cleanly afterwards.
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block NSError *startError = nil;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        started = krw_duo_general_session_start(
            ^(NSString *line) {
                TCTweakCoreWatcherLog(line);
                if (logBlock) logBlock(line);
            }, &startError);
        dispatch_semaphore_signal(sem);
    });
    dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
    if (!started) {
        krw_duo_detach_worker_io();
        RCDuoWorkerIOClose(&io);
        TCRestoreKernelBulkSession(handedBulkToDuo);
        if (csPrepared) TCCSBlobRestore();
        if (error) *error = startError ?: TCInjectError(5, @"target executor session failed");
        return NO;
    }

    BOOL ok = NO;
    {
    size_t length = strlen(path.UTF8String) + 1;
    uint64_t mallocArgs[8] = {length, 0, 0, 0, 0, 0, 0, 0};
    uint64_t remoteString = 0;
    TCTweakCoreWatcherLog([NSString stringWithFormat:@"Injection path: %@", path]);
    if (krw_duo_general_call_name("malloc", mallocArgs, &remoteString,
                                  &operationError) && remoteString) {
        if (krw_duo_general_write(remoteString, path.UTF8String, length,
                                  &operationError)) {
            // Probe the target's view of the path (sandbox read check).
            uint64_t accessArgs[8] = {remoteString, 0 /* F_OK */, 0, 0, 0, 0, 0, 0};
            uint64_t accessRet = 0;
            NSError *probeError = nil;
            if (krw_duo_general_call_name("access", accessArgs, &accessRet,
                                          &probeError)) {
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"Target access(path, F_OK) returned %lld",
                    (long long)accessRet]);
            } else {
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"Target access probe failed: %@",
                    probeError.localizedDescription ?: @"unknown"]);
            }
            uint64_t dlArgs[8] = {remoteString, 2 /* RTLD_NOW */, 0, 0, 0, 0, 0, 0};
            uint64_t handle = 0;
            ok = krw_duo_general_call_name("dlopen", dlArgs, &handle,
                                           &operationError) && handle != 0;
            if (!ok) {
                NSString *detail = @"dlopen returned NULL";
                uint64_t zeroArgs[8] = {0, 0, 0, 0, 0, 0, 0, 0};
                uint64_t errString = 0;
                NSError *dlerrorFailure = nil;
                if (krw_duo_general_call_name("dlerror", zeroArgs, &errString,
                                              &dlerrorFailure) && errString) {
                    // dlerror starts with the long dylib path; read only the
                    // tail where the actual reason sits (fewer remote calls
                    // while the target thread is parked).
                    uint64_t strLen = 0;
                    uint64_t strlenArgs[8] = {errString, 0, 0, 0, 0, 0, 0, 0};
                    if (krw_duo_general_call_name("strlen", strlenArgs, &strLen,
                                                  &dlerrorFailure) && strLen > 0) {
                        size_t want = strLen > 72 ? 72 : (size_t)strLen;
                        uint64_t start = strLen - want;
                        char msg[73] = {0};
                        if (krw_duo_general_read(errString + start, msg, want,
                                                 &dlerrorFailure) && msg[0]) {
                            detail = [NSString stringWithFormat:@"…%s", msg];
                        }
                    }
                }
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"Target dlopen NULL: %@", detail]);
                if (!operationError)
                    operationError = TCInjectError(6, detail);
            }
            if (ok) {
                const char *flagName = "TCHookLoadedFlag";
                uint64_t nameLen = strlen(flagName) + 1;
                uint64_t nameArgs[8] = {nameLen, 0, 0, 0, 0, 0, 0, 0};
                uint64_t namePtr = 0;
                NSError *markerError = nil;
                if (krw_duo_general_call_name("malloc", nameArgs, &namePtr,
                                              &markerError) && namePtr &&
                    krw_duo_general_write(namePtr, flagName, nameLen,
                                          &markerError)) {
                    uint64_t dlsymArgs[8] = {handle, namePtr, 0, 0, 0, 0, 0, 0};
                    uint64_t sym = 0;
                    if (krw_duo_general_call_name("dlsym", dlsymArgs, &sym,
                                                  &markerError) && sym) {
                        int32_t flagVal = -1;
                        BOOL flagRead = krw_duo_general_read(sym, &flagVal,
                            sizeof(flagVal), &markerError);
                        TCTweakCoreWatcherLog([NSString stringWithFormat:
                            @"HOOK TCHookLoadedFlag=0x%x read=%d addr=0x%llx",
                            flagVal, flagRead, (unsigned long long)sym]);
                    } else {
                        TCTweakCoreWatcherLog([NSString stringWithFormat:
                            @"HOOK dlsym(flag) failed err=%@",
                            markerError.localizedDescription ?: @"none"]);
                    }
                    const char *markerName = "TCHookProbeMarker";
                    uint64_t markerLen = strlen(markerName) + 1;
                    uint64_t markerPtr = 0;
                    uint64_t markerAlloc[8] = {markerLen, 0, 0, 0, 0, 0, 0, 0};
                    if (krw_duo_general_call_name("malloc", markerAlloc,
                                                  &markerPtr, &markerError) &&
                        markerPtr &&
                        krw_duo_general_write(markerPtr, markerName, markerLen,
                                              &markerError)) {
                        uint64_t dlsymArgs2[8] = {handle, markerPtr, 0, 0, 0, 0, 0, 0};
                        uint64_t fnAddr = 0;
                        if (krw_duo_general_call_name("dlsym", dlsymArgs2,
                                                      &fnAddr, &markerError) &&
                            fnAddr) {
                            uint64_t callAddr = fnAddr & 0x0000ffffffffffffULL;
                            uint64_t markerRet = 0;
                            if (krw_duo_general_call_address(callAddr, NULL,
                                                             &markerRet,
                                                             &markerError)) {
                                TCTweakCoreWatcherLog([NSString stringWithFormat:
                                    @"HOOK marker call addr=0x%llx raw=0x%llx result=0x%llx",
                                    (unsigned long long)callAddr,
                                    (unsigned long long)fnAddr,
                                    (unsigned long long)markerRet]);
                            } else {
                                TCTweakCoreWatcherLog([NSString stringWithFormat:
                                    @"HOOK marker call failed err=%@",
                                    markerError.localizedDescription ?: @"none"]);
                            }
                        } else {
                            TCTweakCoreWatcherLog([NSString stringWithFormat:
                                @"HOOK dlsym(marker) failed err=%@",
                                markerError.localizedDescription ?: @"none"]);
                        }
                    }
                } else {
                    TCTweakCoreWatcherLog([NSString stringWithFormat:
                        @"HOOK marker name setup failed err=%@",
                        markerError.localizedDescription ?: @"none"]);
                }
            }
        }
    }
    }

    krw_duo_general_session_stop();
    krw_duo_detach_worker_io();
    if (io.fd >= 0) {
        RCDuoWorkerIOQuiesce(&io, NULL);
        RCDuoWorkerIOClose(&io);
    }
    TCRestoreKernelBulkSession(handedBulkToDuo);
    if (csPrepared) TCCSBlobRestore();
    if (!ok) {
        NSString *failure = operationError.localizedDescription ?: @"injection failed";
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"Injection FAILED %@ into %@ (%d): %@",
            path.lastPathComponent, proc.name, pid, failure]);
        if (error) *error = operationError ?: TCInjectError(7, @"injection failed");
        return NO;
    }
    NSString *done = [NSString stringWithFormat:@"Injected %@ into %@ (%d)",
        path.lastPathComponent, proc.name, pid];
    TCTweakCoreWatcherLog(done);
    if (logBlock) logBlock(done);
    return YES;
}

- (BOOL)runPtraceProbeFromTracerNamed:(NSString *)name
                             logBlock:(void (^ _Nullable)(NSString *line))logBlock
                                error:(NSError **)error {
    TCProcessInfo *proc = [TCProcess.shared processNamed:name];
    if (!proc || ![TCProcess.shared isAllowedTarget:proc]) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"TRACEPROBE candidate %@ unavailable", name]);
        if (error) *error = TCInjectError(2, [NSString stringWithFormat:
            @"tracer %@ is not an allowed mobile process", name]);
        return NO;
    }
    return [self runPtraceProbeWithProc:proc logBlock:logBlock error:error];
}

- (BOOL)runPtraceProbeWithProc:(TCProcessInfo *)proc
                      logBlock:(void (^ _Nullable)(NSString *line))logBlock
                         error:(NSError **)error {
    TCKernel *kernel = TCKernel.shared;
    if (!kernel.ready) {
        if (error) *error = TCInjectError(1, @"KRW is not ready");
        return NO;
    }
    if (!proc || !proc.procAddress || proc.pid <= 1) {
        if (error) *error = TCInjectError(2, @"tracer process unavailable");
        return NO;
    }
    NSString *name = proc.name;
    pid_t pid = proc.pid;
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"TRACEPROBE candidate %@ pid=%d uid=%u proc=0x%llx",
        proc.name, pid, (unsigned)proc.uid,
        (unsigned long long)proc.procAddress]);
    {
        typedef int (*sandbox_check_fn)(pid_t, const char *, int, ...);
        sandbox_check_fn sc = (sandbox_check_fn)dlsym(RTLD_DEFAULT,
                                                      "sandbox_check");
        if (sc) {
            errno = 0;
            int sd = sc(pid, "system-debug", 0);
            int sdErr = errno;
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"TRACEPROBE candidate %@ sandbox_check system-debug=%d errno=%d",
                name, sd, sdErr]);
        }
    }
    TCSetDuoInjectionTarget(pid, proc.name.UTF8String);
    if (!krw_duo_remotecall_milestone_is_supported()) {
        if (error) *error = TCInjectError(4, @"tracer has no valid TweakCore executor profile");
        return NO;
    }
    NSError *pacError = nil;
    if (!krw_duo_pac_self_test(NULL, &pacError)) {
        if (error) *error = pacError;
        return NO;
    }
    RCDuoWorkerIOPrepareLocalToken();
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        RCDuoWorkerIOServer();
    });
    usleep(150000);
    RCDuoWorkerIO io = {.fd = -1};
    NSError *operationError = nil;
    if (!RCDuoWorkerIOConnect(&io, NULL, &operationError)) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"TRACEPROBE worker connect failed: %@",
            operationError.localizedDescription ?: @"unknown"]);
        if (error) *error = operationError ?: TCInjectError(6, @"worker connect failed");
        return NO;
    }
    if (!krw_duo_attach_worker_io(&io, &operationError)) {
        RCDuoWorkerIOClose(&io);
        if (error) *error = operationError ?: TCInjectError(7, @"worker attach failed");
        return NO;
    }
    BOOL handedBulkToDuo = NO;
    if (krw_bulk_session_active()) {
        int handoffStatus = krw_kread_bulk_session_end();
        if (handoffStatus != KRWStatusOK) {
            NSString *handoffError = krw_last_error() ?: @"unknown";
            krw_duo_detach_worker_io();
            RCDuoWorkerIOClose(&io);
            if (error) *error = TCInjectError(8, [NSString stringWithFormat:
                @"could not hand the bulk session to the Duo worker: %@",
                handoffError]);
            return NO;
        }
        handedBulkToDuo = YES;
        TCTweakCoreWatcherLog(@"Bulk session handed to the Duo worker");
    }
    __block BOOL started = NO;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block NSError *startError = nil;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        started = krw_duo_general_session_start(
            ^(NSString *line) {
                TCTweakCoreWatcherLog(line);
                if (logBlock) logBlock(line);
            }, &startError);
        dispatch_semaphore_signal(sem);
    });
    dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
    if (!started) {
        krw_duo_detach_worker_io();
        RCDuoWorkerIOClose(&io);
        TCRestoreKernelBulkSession(handedBulkToDuo);
        if (error) *error = startError ?: TCInjectError(5, @"tracer executor session failed");
        return NO;
    }
    NSString *vmProbeSummary = nil;
    NSError *vmProbeError = nil;
    BOOL vmProbeOK = TCExecProbeRemote(proc.procAddress, getpid(),
                                       &vmProbeSummary, &vmProbeError);
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"TRACEPROBE REMOTE %@: %@", vmProbeOK ? @"PASS" : @"FAIL",
        vmProbeOK ? (vmProbeSummary ?: @"") :
            (vmProbeError.localizedDescription ?: @"unknown")]);
    krw_duo_general_session_stop();
    krw_duo_detach_worker_io();
    if (io.fd >= 0) {
        RCDuoWorkerIOQuiesce(&io, NULL);
        RCDuoWorkerIOClose(&io);
    }
    TCRestoreKernelBulkSession(handedBulkToDuo);
    if (!vmProbeOK && error) {
        *error = vmProbeError ?: TCInjectError(9, @"tracer probe failed");
    }
    return vmProbeOK;
}

- (BOOL)injectRegisteredTweaksIntoPID:(pid_t)pid
                             logBlock:(void (^ _Nullable)(NSString *line))logBlock
                                error:(NSError **)error {
    TCProcessInfo *proc = [TCProcess.shared processForPID:pid];
    if (!proc || ![TCProcess.shared isAllowedTarget:proc]) {
        if (error) *error = TCInjectError(10, @"target is not an allowed mobile process");
        return NO;
    }
    BOOL any = NO;
    NSString *pathShim = [self shimPathNamed:@"TweakCorePathShim.dylib"];
    if ([NSFileManager.defaultManager fileExistsAtPath:pathShim]) {
        [self injectDylibAtPath:pathShim intoPID:pid logBlock:logBlock error:nil];
    }
    NSString *compat = [self shimPathNamed:@"TweakCoreCompat.dylib"];
    if ([NSFileManager.defaultManager fileExistsAtPath:compat]) {
        [self injectDylibAtPath:compat intoPID:pid logBlock:logBlock error:nil];
    }
    for (NSDictionary *entry in [TCDeb.shared registeredTweaks]) {
        if (![entry[@"enabled"] boolValue]) continue;
        if (![self filter:entry[@"filter"] allowsProcess:proc]) continue;
        NSString *dylib = entry[@"path"];
        if (![dylib isKindOfClass:NSString.class] || !dylib.length) continue;
        if ([self injectDylibAtPath:dylib intoPID:pid logBlock:logBlock error:nil])
            any = YES;
    }
    if (!any && logBlock)
        logBlock([NSString stringWithFormat:@"No matching tweaks for %@", proc.name]);
    return any;
}

- (BOOL)ensureSpringBoardHook:(NSError **)error {
    TCProcessInfo *sb = [TCProcess.shared processNamed:@"SpringBoard"];
    if (!sb) {
        if (error) *error = TCInjectError(20, @"SpringBoard is not running");
        return NO;
    }
    NSString *hook = [self shimPathNamed:@"TweakCoreHook.dylib"];
    if (![NSFileManager.defaultManager fileExistsAtPath:hook]) {
        if (error) *error = TCInjectError(21, @"SpringBoard hook dylib is missing");
        return NO;
    }
    BOOL ok = [self injectDylibAtPath:hook intoPID:sb.pid logBlock:nil error:error];
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"SpringBoard hook %@ pid=%d%@%@", ok ? @"OK" : @"FAILED", sb.pid,
        ok ? @"" : @" error=",
        ok ? @"" : ((error && *error) ? (*error).localizedDescription : @"unknown")]);
    return ok;
}

- (BOOL)tcRespring {
    return [self respringSpringBoard:nil];
}

- (BOOL)respringSpringBoard:(NSError **)error {
    TCProcessInfo *sb = [TCProcess.shared processNamed:@"SpringBoard"];
    if (!sb) {
        if (error) *error = TCInjectError(30, @"SpringBoard is not running");
        return NO;
    }
    if (kill(sb.pid, SIGKILL) != 0) {
        if (error) *error = TCInjectError(31, [NSString stringWithFormat:
            @"could not restart SpringBoard: %s", strerror(errno)]);
        return NO;
    }
    return YES;
}

@end
