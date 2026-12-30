#import <Foundation/Foundation.h>
#import "TCProcess.h"

NS_ASSUME_NONNULL_BEGIN

/// TweakCore injects dylibs into mobile processes using Terminus KRW via the
/// guarded exception-port executor. No ucred, SPTM, launchd or root-daemon
/// memory is modified.
@interface TCInjector : NSObject
+ (instancetype)shared;
- (BOOL)injectDylibAtPath:(NSString *)path
                   intoPID:(pid_t)pid
                 logBlock:(void (^ _Nullable)(NSString *line))logBlock
                    error:(NSError **)error;
- (BOOL)injectRegisteredTweaksIntoPID:(pid_t)pid
                             logBlock:(void (^ _Nullable)(NSString *line))logBlock
                                error:(NSError **)error;
- (BOOL)ensureSpringBoardHook:(NSError **)error;
/// Run TCExecProbeRemote with the Duo session hijacking the named tracer
/// process, so ptrace(PT_ATTACHEXC, our pid) executes with its credentials.
- (BOOL)runPtraceProbeFromTracerNamed:(NSString *)name
                             logBlock:(void (^ _Nullable)(NSString *line))logBlock
                                error:(NSError **)error;
/// Same, but for any process (including root daemons) resolved by the caller.
- (BOOL)runPtraceProbeWithProc:(TCProcessInfo *)proc
                      logBlock:(void (^ _Nullable)(NSString *line))logBlock
                         error:(NSError **)error;
/// Run TCExecTracerAttachProbe with the Duo session hijacking the given tracer
/// process: ptrace(PT_ATTACHEXC, our pid) runs from the tracer and flips
/// SpringBoard's TXM allowsInvalidCode via our temporarily redirected map.
- (BOOL)runTracerAttachProbeWithProc:(TCProcessInfo *)proc
                            logBlock:(void (^ _Nullable)(NSString *line))logBlock
                               error:(NSError **)error;
- (BOOL)respringSpringBoard:(NSError **)error;
- (BOOL)tcRespring;
@end

/// Low-level override consumed by the TweakCore Duo executor.
FOUNDATION_EXPORT void TCSetDuoInjectionTarget(pid_t pid, const char *name);

NS_ASSUME_NONNULL_END
