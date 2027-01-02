#import <Foundation/Foundation.h>
#import "CMITaskPort.h"

NS_ASSUME_NONNULL_BEGIN

@interface CMIImageInfo : NSObject
@property (nonatomic, assign) uint64_t loadAddress;
@property (nonatomic, copy) NSString *path;
@property (nonatomic, readonly) NSString *name;
@property (nonatomic, assign) uint64_t textSize;
@property (nonatomic, assign) uint32_t filetype;
@end

@interface CMIDylibEnumerator : NSObject

/// Enumerates loaded Mach-O images in `handle`.
/// Uses `TASK_DYLD_INFO` for self, and scans executable `vm_map` regions for
/// `MH_MAGIC_64` headers + `LC_ID_DYLIB` / `LC_SEGMENT_64` for remote tasks.
+ (nullable NSArray<CMIImageInfo *> *)loadedImagesInTarget:(const CMITaskPortHandle *)handle
                                                     error:(NSError * _Nullable * _Nullable)error;

/// Finds the first loaded image whose path or filename contains `query` (case-insensitive).
+ (nullable CMIImageInfo *)findImageNamed:(NSString *)query
                                 inTarget:(const CMITaskPortHandle *)handle
                                    error:(NSError * _Nullable * _Nullable)error;

/// Parses `LC_SEGMENT_64` load commands from a Mach-O header at `imageBase`.
+ (nullable NSString *)describeMachOAtAddress:(uint64_t)imageBase
                                     inTarget:(const CMITaskPortHandle *)handle
                                        error:(NSError * _Nullable * _Nullable)error;

@end

NS_ASSUME_NONNULL_END
