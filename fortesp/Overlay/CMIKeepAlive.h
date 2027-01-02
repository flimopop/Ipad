#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface CMIKeepAlive : NSObject

+ (BOOL)setEnabled:(BOOL)enabled;
+ (BOOL)isRunning;

@end

NS_ASSUME_NONNULL_END
