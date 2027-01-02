#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface SBOResidentEngine : NSObject

@property (nonatomic, readonly) BOOL isReady;
@property (nonatomic, readonly) uint64_t remoteMemAddr;
@property (nonatomic, readonly) uint64_t localMemAddr;

/// Bootstraps JavaScriptCore + TouchML inside SpringBoard, creates a 16 KB shared
/// mmap page, maps it into our IPA via vm_map_remote_page, starts the 60fps
/// overlay render timer inside SpringBoard, and detaches RemoteCall.
- (BOOL)installInSpringBoardWithError:(NSError * _Nullable * _Nullable)error;

/// Unmaps the local VMShmem view and marks the shared page inactive.
- (void)teardown;

@end

NS_ASSUME_NONNULL_END
