// ESPMemory.h — fast remote process memory reader for FortESP.
// Maps target VM pages once through TaskRop vm_map_remote_page and serves
// subsequent reads from the local mapping. Single-threaded use only.

#import <Foundation/Foundation.h>
#import <stdint.h>

NS_ASSUME_NONNULL_BEGIN

@interface ESPMemory : NSObject

- (instancetype)initWithVMMap:(uint64_t)vmMap NS_DESIGNATED_INITIALIZER;
- (instancetype)init NS_UNAVAILABLE;

@property (nonatomic, readonly) uint64_t vmMap;
@property (nonatomic, readonly) NSUInteger mappedPages;
@property (nonatomic, readonly) uint64_t mapOperations;

- (void)clearCache;

/// Returns YES when every byte was served from a mapped target page.
- (BOOL)readAt:(uint64_t)address into:(void *)dst size:(size_t)size;

- (BOOL)readU8At:(uint64_t)address value:(uint8_t *)out;
- (BOOL)readU32At:(uint64_t)address value:(uint32_t *)out;
- (BOOL)readU64At:(uint64_t)address value:(uint64_t *)out;
- (BOOL)readF32At:(uint64_t)address value:(float *)out;

- (uint64_t)u64At:(uint64_t)address;
- (uint32_t)u32At:(uint64_t)address;
- (uint8_t)u8At:(uint64_t)address;
- (float)f32At:(uint64_t)address;

@end

NS_ASSUME_NONNULL_END
