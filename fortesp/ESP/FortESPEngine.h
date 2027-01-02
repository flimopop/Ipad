// FortESPEngine.h — external Fortnite ESP loop for FortESP.

#import <Foundation/Foundation.h>
#import <stdint.h>

NS_ASSUME_NONNULL_BEGIN

@interface FortESPEngine : NSObject

+ (instancetype)sharedEngine;

@property (nonatomic, readonly, getter=isRunning) BOOL running;
@property (atomic, readonly) NSString *statusText;
@property (atomic, readonly) int targetPID;
@property (atomic, readonly) int playerCount;
@property (atomic, readonly) int drawnCount;
@property (atomic, readonly) double fps;
@property (atomic, readonly) uint64_t worldAddress;
@property (atomic, readonly) uint64_t baseAddress;
@property (atomic, readonly) NSUInteger mappedPages;
@property (atomic, readonly) uint64_t mapOperations;
@property (atomic, readonly) double lastFrameMs;
@property (atomic, readonly, getter=isTargetAttached) BOOL targetAttached;

// Options (written from the UI thread, read by the ESP thread).
@property (nonatomic, assign) BOOL drawBoxes;
@property (nonatomic, assign) BOOL drawNames;
@property (nonatomic, assign) BOOL drawHealth;
@property (nonatomic, assign) BOOL drawLines;
@property (nonatomic, assign) BOOL drawHeader;
@property (nonatomic, assign) float canvasWidth;
@property (nonatomic, assign) float canvasHeight;

- (BOOL)startWithError:(NSError * _Nullable * _Nullable)error;
- (void)stop;
- (void)requestTargetRefresh;

@end

NS_ASSUME_NONNULL_END
