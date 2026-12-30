#import "TCWatcher.h"
#import "TCKernel.h"
#import "TCProcess.h"
#import "TCVirtualFS.h"
#import "TCInjector.h"
#import "TCDeb.h"
#import "TCExecProbe.h"
#import "TCSandbox.h"
#import <arpa/inet.h>
#import <netinet/in.h>
#import <sys/socket.h>
#import <sys/time.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <signal.h>
#import <unistd.h>
#import <spawn.h>
#import <stdlib.h>
#import <string.h>
#import <fcntl.h>
#import <limits.h>
#import <dispatch/dispatch.h>
#import <stdatomic.h>
#import <pthread.h>
#import <time.h>
#import <sys/types.h>

extern char **environ;

static const uint16_t kTCWatcherPort = 47211;
static const char *kTCWatcherEnd = ".\n__TC_END__\n";
static pthread_once_t gTCWatcherLogOnce = PTHREAD_ONCE_INIT;
static pthread_mutex_t gTCWatcherLogLock = PTHREAD_MUTEX_INITIALIZER;
static NSString *gTCWatcherLogPath;
static NSMutableData *gTCWatcherLogDeferData;
static NSInteger gTCWatcherLogDeferDepth = 0;
static _Atomic BOOL gTCWatcherStarted = NO;

static void TCLogInit(void) {
    gTCWatcherLogPath = [TCVirtualFS.shared.rootPath
        stringByAppendingPathComponent:@"Logs/watcher.log"];
    [NSFileManager.defaultManager createDirectoryAtPath:
        [gTCWatcherLogPath stringByDeletingLastPathComponent]
        withIntermediateDirectories:YES attributes:nil error:nil];
}

void TCTweakCoreWatcherLogDeferBegin(void) {
    pthread_once(&gTCWatcherLogOnce, TCLogInit);
    pthread_mutex_lock(&gTCWatcherLogLock);
    if (!gTCWatcherLogDeferData) {
        gTCWatcherLogDeferData = [NSMutableData data];
    }
    if (gTCWatcherLogDeferDepth == 0) {
        [gTCWatcherLogDeferData setLength:0];
    }
    gTCWatcherLogDeferDepth++;
    pthread_mutex_unlock(&gTCWatcherLogLock);
}

void TCTweakCoreWatcherLogDeferEndAndFlush(void) {
    pthread_once(&gTCWatcherLogOnce, TCLogInit);
    pthread_mutex_lock(&gTCWatcherLogLock);
    if (gTCWatcherLogDeferDepth > 0) gTCWatcherLogDeferDepth--;
    if (gTCWatcherLogDeferDepth == 0 && gTCWatcherLogDeferData.length > 0) {
        int fd = open(gTCWatcherLogPath.fileSystemRepresentation,
                      O_WRONLY | O_CREAT | O_APPEND, 0644);
        if (fd >= 0) {
            (void)write(fd, gTCWatcherLogDeferData.bytes,
                        gTCWatcherLogDeferData.length);
            (void)fcntl(fd, F_FULLFSYNC);
            close(fd);
        }
        [gTCWatcherLogDeferData setLength:0];
    }
    pthread_mutex_unlock(&gTCWatcherLogLock);
}

void TCTweakCoreWatcherLog(NSString *line) {
    if (!line.length) return;
    pthread_once(&gTCWatcherLogOnce, TCLogInit);
    pthread_mutex_lock(&gTCWatcherLogLock);
    NSString *entry = [NSString stringWithFormat:@"[%ld] %@\n",
        (long)time(NULL), line];
    NSData *data = [entry dataUsingEncoding:NSUTF8StringEncoding];
    if (gTCWatcherLogDeferDepth > 0 && gTCWatcherLogDeferData) {
        [gTCWatcherLogDeferData appendData:data];
        pthread_mutex_unlock(&gTCWatcherLogLock);
        return;
    }
    int fd = open(gTCWatcherLogPath.fileSystemRepresentation,
                  O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd >= 0) {
        (void)write(fd, data.bytes, data.length);
        (void)fcntl(fd, F_FULLFSYNC);
        close(fd);
    }
    pthread_mutex_unlock(&gTCWatcherLogLock);
}

BOOL TCTweakCoreIsWatcherInvocation(void) {
    return [NSProcessInfo.processInfo.arguments containsObject:@"--tc-watcher"];
}

static BOOL TCWatcherListen(int *listenerOut, NSError **error) {
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0) {
        if (error) *error = [NSError errorWithDomain:@"TweakCore.Watcher"
            code:1 userInfo:@{NSLocalizedDescriptionKey: @"watcher socket failed"}];
        return NO;
    }
    int reuse = 1;
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    struct sockaddr_in addr = {0};
    addr.sin_len = sizeof(addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons(kTCWatcherPort);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(listener, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(listener, 4) != 0) {
        close(listener);
        if (error) *error = [NSError errorWithDomain:@"TweakCore.Watcher"
            code:2 userInfo:@{NSLocalizedDescriptionKey:
                @"watcher port unavailable (another watcher may be running)"}];
        return NO;
    }
    *listenerOut = listener;
    return YES;
}

static int TCWatcherConnect(NSError **error) {
    for (int attempt = 0; attempt < 80; ++attempt) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) break;
        struct sockaddr_in addr = {0};
        addr.sin_len = sizeof(addr);
        addr.sin_family = AF_INET;
        addr.sin_port = htons(kTCWatcherPort);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0)
            return fd;
        close(fd);
        usleep(50000);
    }
    if (error) *error = [NSError errorWithDomain:@"TweakCore.Watcher"
        code:3 userInfo:@{NSLocalizedDescriptionKey: @"TweakCore watcher is not reachable"}];
    return -1;
}

static BOOL TCWatcherSendAll(int fd, const void *data, size_t len) {
    const uint8_t *p = data;
    while (len) {
        ssize_t n = send(fd, p, len, MSG_NOSIGNAL);
        if (n <= 0) return NO;
        p += n; len -= (size_t)n;
    }
    return YES;
}

static BOOL TCWatcherRecvAll(int fd, void *data, size_t len) {
    uint8_t *p = data;
    while (len) {
        ssize_t n = recv(fd, p, len, 0);
        if (n <= 0) return NO;
        p += n; len -= (size_t)n;
    }
    return YES;
}

static NSString *TCWatcherReadResponse(int fd, NSError **error) {
    NSMutableData *data = [NSMutableData data];
    const char *end = kTCWatcherEnd;
    size_t endLen = strlen(end);
    uint8_t buf[4096];
    while (data.length < 4 * 1024 * 1024) {
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) break;
        [data appendBytes:buf length:(NSUInteger)n];
        const uint8_t *bytes = data.bytes;
        if (data.length >= endLen &&
            memcmp(bytes + data.length - endLen, end, endLen) == 0) {
            NSUInteger textLen = data.length - endLen;
            return [[NSString alloc] initWithBytes:bytes length:textLen
                                           encoding:NSUTF8StringEncoding] ?: @"";
        }
    }
    if (error) *error = [NSError errorWithDomain:@"TweakCore.Watcher"
        code:4 userInfo:@{NSLocalizedDescriptionKey: @"incomplete watcher response"}];
    return nil;
}

static void *TCReconAgentThread(void *arg) {
    (void)arg;
    TCKernel *kernel = TCKernel.shared;
    NSString *docs = [NSHomeDirectory()
        stringByAppendingPathComponent:@"Documents"];
    NSString *cmdPath = [docs stringByAppendingPathComponent:@"recon_cmd.txt"];
    NSString *outPath = [docs stringByAppendingPathComponent:@"recon_out.txt"];
    NSString *busyPath = [docs stringByAppendingPathComponent:@"recon_busy.txt"];
    NSFileManager *fm = NSFileManager.defaultManager;
    for (;;) {
        usleep(400000);
        if (!kernel.ready) {
            if (![fm fileExistsAtPath:cmdPath]) continue;
            NSError *startErr = nil;
            TCTweakCoreWatcherLog(@"RECON auto-start KRW");
            kernel.logger = ^(NSString *line) { TCTweakCoreWatcherLog(line); };
            BOOL started = [kernel start:&startErr];
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"RECON auto-start ok=%d err=%@", started,
                startErr.localizedDescription ?: @"none"]);
            if (!started) {
                usleep(3000000);
                continue;
            }
            BOOL sbxOK = TCSandboxGrantWideReadWrite(kernel);
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"RECON auto-start TCSBX=%d", sbxOK]);
            continue;
        }
        if (![fm fileExistsAtPath:cmdPath]) continue;
        NSString *cmd = [NSString stringWithContentsOfFile:cmdPath
                                                  encoding:NSUTF8StringEncoding
                                                     error:nil];
        if (!cmd) continue;
        [fm removeItemAtPath:cmdPath error:nil];
        [@"running" writeToFile:busyPath atomically:YES
                       encoding:NSUTF8StringEncoding error:nil];
        NSString *out = TCReconRunBatch(kernel, cmd, docs);
        [out writeToFile:outPath atomically:YES
                encoding:NSUTF8StringEncoding error:nil];
        [fm removeItemAtPath:busyPath error:nil];
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"RECON batch done bytes=%lu", (unsigned long)out.length]);
    }
    return NULL;
}

static void TCStartReconAgent(void) {
    static _Atomic BOOL started = NO;
    if (atomic_exchange(&started, YES)) return;
    pthread_t th;
    int pr = pthread_create(&th, NULL, TCReconAgentThread, NULL);
    if (pr == 0) {
        pthread_detach(th);
        TCTweakCoreWatcherLog(@"RECON agent started");
    } else {
        atomic_store(&started, NO);
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"RECON agent pthread_create=%d", pr]);
    }
}

static NSString *TCWatcherDispatchCommand(NSString *command) {
    NSString *trimmed = [command stringByTrimmingCharactersInSet:
        NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if ([trimmed isEqualToString:@"PING"]) return @"PONG";
    if ([trimmed isEqualToString:@"STATUS"]) {
        TCKernel *k = TCKernel.shared;
        return [NSString stringWithFormat:@"OK ready=%d slide=0x%llx base=0x%llx profile=%@",
            k.ready, k.kernelSlide, k.kernelBase, k.profileIdentifier ?: @"none"];
    }
    if ([trimmed isEqualToString:@"LOGS"]) {
        NSData *data = [NSData dataWithContentsOfFile:gTCWatcherLogPath];
        return data ? [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding]
                    : @"";
    }
    if ([trimmed isEqualToString:@"EXPLOIT"]) {
        TCKernel *k = TCKernel.shared;
        k.logger = ^(NSString *line) { TCTweakCoreWatcherLog(line); };
        NSError *error = nil;
        if (![k start:&error]) return [NSString stringWithFormat:@"ERR %@",
            error.localizedDescription ?: @"exploit failed"];
        {
            BOOL sbxOK = TCSandboxGrantWideReadWrite(k);
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"TCSBX grant result=%d", sbxOK]);
        }
        BOOL selfProbeOK = NO;
        {
            NSString *selfProbeSummary = nil;
            NSError *selfProbeError = nil;
            selfProbeOK = TCExecProbeSelfTest(&selfProbeSummary,
                                              &selfProbeError);
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"TCVMPROBE SELF %@: %@", selfProbeOK ? @"PASS" : @"FAIL",
                selfProbeOK ? (selfProbeSummary ?: @"") :
                    (selfProbeError.localizedDescription ?: @"unknown")]);
        }
        static const BOOL kRunTracerProbesDiagnostic = NO;
        if (!selfProbeOK && kRunTracerProbesDiagnostic) {
            NSArray<TCProcessInfo *> *tracers =
                EPCollectAllMaskTracerCandidates(k);
            NSUInteger attempts = 0;
            for (TCProcessInfo *cand in tracers) {
                if (attempts >= 16) break;
                attempts++;
                NSError *tracerError = nil;
                BOOL ok = [TCInjector.shared
                    runPtraceProbeWithProc:cand
                                  logBlock:^(NSString *line) {
                        TCTweakCoreWatcherLog(line);
                    } error:&tracerError];
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"TRACEPROBE %@ pid=%d done ok=%d err=%@",
                    cand.name, cand.pid, ok,
                    tracerError.localizedDescription ?: @"none"]);
                TCProcessInfo *selfInfo = [TCProcess.shared
                    processForPID:getpid()];
                if (selfInfo.procAddress) {
                    uint32_t lf = [k read32OrZero:
                        selfInfo.procAddress + 0x448];
                    uint32_t fixed = lf & ~(0x400u | 0x800u);
                    if (fixed != lf) {
                        BOOL wrote = [k writeBuffer:
                            selfInfo.procAddress + 0x448
                                              input:&fixed size:4];
                        TCTweakCoreWatcherLog([NSString stringWithFormat:
                            @"TRACEPROBE cleared self lflag 0x%x -> 0x%x wrote=%d",
                            lf, fixed, wrote]);
                    }
                }
                uint64_t allows = 0;
                BOOL allowsRead = selfInfo.procAddress &&
                    EPReadProcTXMAllows(k, selfInfo.procAddress, &allows);
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"TRACEPROBE %@ self txm allowsOK=%d allows=0x%llx bit0=%llu",
                    cand.name, allowsRead, (unsigned long long)allows,
                    (unsigned long long)(allows & 1)]);
                if (!(allowsRead && (allows & 1))) continue;
                NSString *afterSummary = nil;
                NSError *afterError = nil;
                BOOL afterOK = TCExecProbeSelfTest(&afterSummary,
                                                   &afterError);
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"TCVMPROBE SELF-AFTER-TRACER %@: %@",
                    afterOK ? @"PASS" : @"FAIL",
                    afterOK ? (afterSummary ?: @"") :
                        (afterError.localizedDescription ?: @"unknown")]);
                if (afterOK) break;
            }
        }
        {
            /* Steer cs_allow_invalid()'s TXM AllowInvalidCode selector into
             * SpringBoard's address space: a hijacked tracer process calls
             * ptrace(PT_ATTACHEXC, our pid) while our task->map temporarily
             * aliases SpringBoard's vm_map. AMFI permits it because our
             * process has get-task-allow. */
            TCProcessInfo *sbInfo =
                [TCProcess.shared processNamed:@"SpringBoard"];
            uint64_t sbAllows = 0;
            BOOL sbReady = sbInfo.procAddress &&
                EPReadProcTXMAllows(k, sbInfo.procAddress, &sbAllows) &&
                (sbAllows & 1);
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"TRACERATTACH SpringBoard allows pre=0x%llx bit0=%llu",
                (unsigned long long)sbAllows,
                (unsigned long long)(sbAllows & 1)]);
            for (int round = 1; round <= 2 && !sbReady; ++round) {
                NSArray<TCProcessInfo *> *tracers =
                    EPCollectAllMaskTracerCandidates(k);
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"TRACERATTACH round=%d candidates=%lu", round,
                    (unsigned long)tracers.count]);
                NSUInteger tried = 0;
                for (TCProcessInfo *cand in tracers) {
                    if (tried >= 12) break;
                    tried++;
                    if (sbInfo.procAddress &&
                        EPReadProcTXMAllows(k, sbInfo.procAddress,
                                            &sbAllows) &&
                        (sbAllows & 1)) {
                        sbReady = YES;
                        break;
                    }
                    NSError *taErr = nil;
                    BOOL taOK = [TCInjector.shared
                        runTracerAttachProbeWithProc:cand
                                           logBlock:^(NSString *line) {
                        TCTweakCoreWatcherLog(line);
                    } error:&taErr];
                    TCTweakCoreWatcherLog([NSString stringWithFormat:
                        @"TRACERATTACH round=%d %@ pid=%d ok=%d err=%@",
                        round, cand.name, cand.pid, taOK,
                        taErr.localizedDescription ?: @"none"]);
                    if (taOK) {
                        sbReady = YES;
                        break;
                    }
                    usleep(200000);
                }
            }
            sbAllows = 0;
            if (sbInfo.procAddress)
                (void)EPReadProcTXMAllows(k, sbInfo.procAddress, &sbAllows);
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"TRACERATTACH SpringBoard allows post=0x%llx bit0=%llu ready=%d",
                (unsigned long long)sbAllows,
                (unsigned long long)(sbAllows & 1), sbReady]);
        }
        NSError *hookError = nil;
        BOOL hooked = NO;
        for (int attempt = 1; attempt <= 4; ++attempt) {
            hookError = nil;
            if ([TCInjector.shared ensureSpringBoardHook:&hookError]) {
                hooked = YES;
                break;
            }
            if (hookError.code != 20 || attempt == 4) break;
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"SpringBoard lookup attempt %d missed; retrying", attempt]);
            usleep(500000);
        }
        if (!hooked) {
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"SpringBoard hook deferred: %@", hookError.localizedDescription]);
        }
        EPRestoreSpringBoardProcRO(k);
        {
            TCProcessInfo *selfInfo = [TCProcess.shared
                processForPID:getpid()];
            if (selfInfo.procAddress) {
                uint32_t lf = [k read32OrZero:selfInfo.procAddress + 0x448];
                uint32_t fixed = lf & ~(0x400u | 0x800u);
                if (fixed != lf) {
                    BOOL wrote = [k writeBuffer:selfInfo.procAddress + 0x448
                                          input:&fixed size:4];
                    TCTweakCoreWatcherLog([NSString stringWithFormat:
                        @"Cleared self traced bits lflag 0x%x -> 0x%x wrote=%d",
                        lf, fixed, wrote]);
                }
            }
        }
        {
            NSString *selfProbe2Summary = nil;
            NSError *selfProbe2Error = nil;
            BOOL selfProbe2OK = TCExecProbeSelfTest(&selfProbe2Summary,
                                                    &selfProbe2Error);
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"TCVMPROBE SELF2 %@: %@", selfProbe2OK ? @"PASS" : @"FAIL",
                selfProbe2OK ? (selfProbe2Summary ?: @"") :
                    (selfProbe2Error.localizedDescription ?: @"unknown")]);
        }
        TCStartReconAgent();
        return [NSString stringWithFormat:@"OK slide=0x%llx base=0x%llx",
            k.kernelSlide, k.kernelBase];
    }
    if ([trimmed hasPrefix:@"INSTALL "]) {
        NSString *path = [[trimmed substringFromIndex:8]
            stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        NSError *error = nil;
        BOOL ok = [TCDeb.shared installDebAtPath:path
            logBlock:^(NSString *line) { TCTweakCoreWatcherLog(line); }
            error:&error];
        if (!ok) return [NSString stringWithFormat:@"ERR %@",
            error.localizedDescription ?: @"install failed"];
        TCProcessInfo *sb = [TCProcess.shared processNamed:@"SpringBoard"];
        if (sb) [TCInjector.shared injectRegisteredTweaksIntoPID:sb.pid
            logBlock:^(NSString *line) { TCTweakCoreWatcherLog(line); } error:nil];
        return @"OK installed";
    }
    if ([trimmed hasPrefix:@"INSPECT "]) {
        NSString *path = [[trimmed substringFromIndex:8]
            stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        NSError *error = nil;
        TCDebPackage *pkg = [TCDeb.shared inspectDebAtPath:path error:&error];
        if (!pkg) return [NSString stringWithFormat:@"ERR %@",
            error.localizedDescription ?: @"inspect failed"];
        return [NSString stringWithFormat:@"OK id=%@\nname=%@\nversion=%@\narch=%@\ndesc=%@\nnative=%d",
            pkg.packageID, pkg.name, pkg.version, pkg.architecture,
            pkg.packageDescription, pkg.nativeTweakCore];
    }
    if ([trimmed hasPrefix:@"INJECT "]) {
        pid_t pid = (pid_t)atoi([[trimmed substringFromIndex:7]
            stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet].UTF8String);
        NSError *error = nil;
        if (![TCInjector.shared injectRegisteredTweaksIntoPID:pid
            logBlock:^(NSString *line) { TCTweakCoreWatcherLog(line); }
            error:&error])
            return [NSString stringWithFormat:@"ERR %@",
                error.localizedDescription ?: @"inject failed"];
        return @"OK injected";
    }
    if ([trimmed isEqualToString:@"RESPRING"]) {
        NSError *error = nil;
        if (![TCInjector.shared respringSpringBoard:&error])
            return [NSString stringWithFormat:@"ERR %@",
                error.localizedDescription ?: @"respring failed"];
        return @"OK respring";
    }
    if ([trimmed isEqualToString:@"SHUTDOWN"]) return @"OK shutdown";
    return @"ERR unknown command";
}

static void TCWatcherHandleClient(int client) {
    struct timeval tv = {.tv_sec = 30, .tv_usec = 0};
    setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    char line[4096] = {0};
    size_t used = 0;
    while (used + 1 < sizeof(line)) {
        ssize_t n = recv(client, line + used, sizeof(line) - 1 - used, 0);
        if (n <= 0) break;
        used += (size_t)n;
        char *nl = memchr(line, '\n', used);
        if (nl) { *nl = 0; break; }
    }
    if (!used) { close(client); return; }
    NSString *command = [NSString stringWithUTF8String:line] ?: @"";
    NSString *response = TCWatcherDispatchCommand(command);
    NSData *data = [response dataUsingEncoding:NSUTF8StringEncoding];
    TCWatcherSendAll(client, data.bytes, data.length);
    TCWatcherSendAll(client, kTCWatcherEnd, strlen(kTCWatcherEnd));
    if ([command isEqualToString:@"SHUTDOWN"]) exit(0);
    close(client);
}

@implementation TCWatcher

+ (instancetype)shared {
    static TCWatcher *watcher;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ watcher = [TCWatcher new]; });
    return watcher;
}

+ (void)runServerForever {
    [TCVirtualFS.shared prepareDirectories:nil];
    TCKernel.shared.logger = ^(NSString *line) { TCTweakCoreWatcherLog(line); };
    [NSProcessInfo.processInfo beginActivityWithOptions:
        NSActivityUserInitiatedAllowingIdleSystemSleep
        reason:@"TweakCore KRW watcher"];
    int listener = -1;
    NSError *error = nil;
    if (!TCWatcherListen(&listener, &error)) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"Watcher listen failed: %@", error.localizedDescription]);
        return;
    }
    TCTweakCoreWatcherLog(@"Watcher listening on 127.0.0.1:47211");
    int client = accept(listener, NULL, NULL);
    if (client >= 0) TCWatcherHandleClient(client);
    while (YES) {
        client = accept(listener, NULL, NULL);
        if (client >= 0) TCWatcherHandleClient(client);
    }
}

- (BOOL)ensureRunning:(NSError **)error {
    [TCVirtualFS.shared prepareDirectories:nil];
    if ([self sendCommand:@"PING" error:nil] != nil) return YES;
    if (!atomic_exchange_explicit(&gTCWatcherStarted, YES,
                                  memory_order_acq_rel)) {
        char exe[PATH_MAX] = {0};
        uint32_t size = sizeof(exe);
        if (_NSGetExecutablePath(exe, &size) == 0) {
            pid_t pid = 0;
            const char *argv[] = {exe, "--tc-watcher", NULL};
            posix_spawnattr_t attr;
            posix_spawnattr_init(&attr);
            posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSID);
            int rc = posix_spawn(&pid, exe, NULL, &attr,
                                 (char *const *)argv, environ);
            posix_spawnattr_destroy(&attr);
            if (rc == 0) TCTweakCoreWatcherLog(
                [NSString stringWithFormat:@"Spawned detached watcher pid=%d", pid]);
        }
        if ([self sendCommand:@"PING" error:nil] == nil) {
            dispatch_async(dispatch_get_global_queue(
                QOS_CLASS_USER_INITIATED, 0), ^{
                [TCWatcher runServerForever];
            });
            for (int i = 0; i < 20; ++i) {
                if ([self sendCommand:@"PING" error:nil]) break;
                usleep(50000);
            }
        }
    }
    if ([self sendCommand:@"PING" error:nil]) return YES;
    if (error) *error = [NSError errorWithDomain:@"TweakCore.Watcher"
        code:5 userInfo:@{NSLocalizedDescriptionKey: @"watcher failed to start"}];
    return NO;
}

- (nullable NSString *)sendCommand:(NSString *)command error:(NSError **)error {
    int fd = TCWatcherConnect(error);
    if (fd < 0) return nil;
    NSString *line = [command stringByAppendingString:@"\n"];
    NSData *data = [line dataUsingEncoding:NSUTF8StringEncoding];
    if (!TCWatcherSendAll(fd, data.bytes, data.length)) {
        close(fd);
        return nil;
    }
    NSString *response = TCWatcherReadResponse(fd, error);
    close(fd);
    return response;
}

- (BOOL)tcEnsureRunning {
    return [self ensureRunning:nil];
}

- (nullable NSString *)tcSend:(NSString *)command {
    return [self sendCommand:command error:nil];
}

- (NSString *)tailLogs:(NSUInteger)lines {
    NSString *logs = [self sendCommand:@"LOGS" error:nil];
    if (logs.length == 0) {
        NSData *data = [NSData dataWithContentsOfFile:
            [TCVirtualFS.shared.rootPath stringByAppendingPathComponent:@"Logs/watcher.log"]];
        logs = data ? [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] : @"";
    }
    NSArray<NSString *> *all = [logs componentsSeparatedByString:@"\n"];
    if (all.count <= lines) return logs ?: @"";
    return [[all subarrayWithRange:NSMakeRange(all.count - lines, lines)]
        componentsJoinedByString:@"\n"];
}

@end

void TCTweakCoreRunWatcherIfRequested(void) {
    if (!TCTweakCoreIsWatcherInvocation()) return;
    [TCWatcher runServerForever];
}

BOOL TCTweakCoreIsRequestedWatcher(void) {
    return TCTweakCoreIsWatcherInvocation();
}
