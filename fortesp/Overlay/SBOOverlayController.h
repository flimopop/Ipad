#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import "SBOSharedMemory.h"

NS_ASSUME_NONNULL_BEGIN

@interface SBOOverlayController : NSObject

+ (instancetype)sharedController;

@property (nonatomic, readonly) BOOL isActive;
@property (nonatomic, readonly) uint64_t windowAddr;
@property (nonatomic, readonly) uint64_t rootLayerAddr;
@property (nonatomic, readonly) NSUInteger layerCount;
@property (nonatomic, assign) SBOOrientation orientation;
@property (nonatomic, readonly) CGSize activeScreenSize;

/// Initializes Terminus KRW, enables background keepalive, attaches RemoteCall
/// to SpringBoard, and creates a transparent pass-through overlay UIWindow.
- (BOOL)startSessionWithError:(NSError * _Nullable * _Nullable)error;

/// Draws an unfilled rectangle (box) on the SpringBoard overlay.
- (BOOL)drawBoxAtRect:(CGRect)rect
          strokeColor:(UIColor *)color
            lineWidth:(CGFloat)lineWidth
                error:(NSError * _Nullable * _Nullable)error;

/// Draws a filled rectangle (e.g. progress bar or background) on the SpringBoard overlay.
- (BOOL)drawFillRect:(CGRect)rect
               color:(UIColor *)color
               error:(NSError * _Nullable * _Nullable)error;

/// Draws a straight line between two screen-space points on SpringBoard.
- (BOOL)drawLineFrom:(CGPoint)p1
                  to:(CGPoint)p2
               color:(UIColor *)color
           lineWidth:(CGFloat)lineWidth
               error:(NSError * _Nullable * _Nullable)error;

/// Draws a text label on the SpringBoard overlay.
- (BOOL)drawText:(NSString *)text
         atPoint:(CGPoint)point
        fontSize:(CGFloat)fontSize
           color:(UIColor *)color
           error:(NSError * _Nullable * _Nullable)error;

/// Removes all drawn boxes, lines, and text layers from the overlay window.
- (void)clearAll;

/// Replaces the entire frame atomically (one seq increment) for 60fps render loops.
- (BOOL)replaceFrameWithBoxes:(NSArray<NSValue *> * _Nullable)boxes
                   boxColors:(NSArray<UIColor *> * _Nullable)boxColors
                       lines:(NSArray<NSValue *> * _Nullable)lines
                  lineColors:(NSArray<UIColor *> * _Nullable)lineColors
                       error:(NSError * _Nullable * _Nullable)error;

/// Copies a prebuilt array of SBODrawCmd structs into shared memory atomically (1 seq bump).
- (BOOL)submitCommands:(const void *)cmds
                 count:(NSUInteger)count
                 error:(NSError * _Nullable * _Nullable)error;

/// Removes the overlay window and tears down RemoteCall cleanly.
- (void)stopSession;

@end

NS_ASSUME_NONNULL_END
