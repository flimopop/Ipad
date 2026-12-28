#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Decoupled TweakCore watcher/KRW owner. The app tries to start a detached
/// copy of itself with --tc-watcher; if spawning is denied by the sandbox it
/// falls back to an in-process watcher thread.
@interface TCWatcher : NSObject
+ (instancetype)shared;
- (BOOL)ensureRunning:(NSError **)error;
- (nullable NSString *)sendCommand:(NSString *)command error:(NSError **)error;
- (NSString *)tailLogs:(NSUInteger)lines;
+ (void)runServerForever;
- (BOOL)tcEnsureRunning;
- (nullable NSString *)tcSend:(NSString *)command;
@end

FOUNDATION_EXPORT BOOL TCTweakCoreIsWatcherInvocation(void);
FOUNDATION_EXPORT void TCTweakCoreRunWatcherIfRequested(void);
FOUNDATION_EXPORT void TCTweakCoreWatcherLog(NSString *line);
/// Holds watcher.log lines in memory (no open/fsync per line) until the
/// matching end call flushes them in one write. Used around the bulk-session
/// open and the first probe reads so no slow log flush stalls the ANE stack
/// between the KBULK prelude and the next ANE request.
FOUNDATION_EXPORT void TCTweakCoreWatcherLogDeferBegin(void);
FOUNDATION_EXPORT void TCTweakCoreWatcherLogDeferEndAndFlush(void);

NS_ASSUME_NONNULL_END
