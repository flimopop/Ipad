#import <Foundation/Foundation.h>
#import <mach/mach.h>
#import "CMITaskPort.h"

NS_ASSUME_NONNULL_BEGIN

@interface CMIVMRegionInfo : NSObject
@property (nonatomic, assign) uint64_t startAddress;
@property (nonatomic, assign) uint64_t size;
@property (nonatomic, assign) vm_prot_t protection;
@property (nonatomic, assign) vm_prot_t maxProtection;
@property (nonatomic, assign) uint32_t userTag;
@property (nonatomic, assign) uint32_t shareMode;
@property (nonatomic, assign) natural_t depth;
@property (nonatomic, assign) BOOL isSubmap;
@property (nonatomic, assign) uint64_t vmObject;
@property (nonatomic, readonly) uint64_t endAddress;
@property (nonatomic, readonly) NSString *protectionString;
@end

@interface CMIVMWrapper : NSObject

/// Reads `size` bytes from `address` in `handle` (via `mach_vm_read_overwrite` for self,
/// or `vm_map_remote_page` shared-memory mapping for remote tasks).
+ (nullable NSData *)readMemoryInTarget:(const CMITaskPortHandle *)handle
                                address:(uint64_t)address
                                   size:(mach_vm_size_t)size
                                  error:(NSError * _Nullable * _Nullable)error;

/// Writes `data` to `address` in `handle` (via `mach_vm_write` for self,
/// or `vm_map_remote_page` shared-memory mapping for remote tasks).
+ (BOOL)writeMemoryInTarget:(const CMITaskPortHandle *)handle
                    address:(uint64_t)address
                       data:(NSData *)data
                      error:(NSError * _Nullable * _Nullable)error;

/// Enumerates VM regions in `handle` (`mach_vm_region_recurse` for self,
/// `vm_map_iterate_entries` for remote tasks).
+ (nullable NSArray<CMIVMRegionInfo *> *)regionsInTarget:(const CMITaskPortHandle *)handle
                                                   limit:(NSUInteger)maxRegions
                                                   error:(NSError * _Nullable * _Nullable)error;

/// Releases all cached remote page mappings (or all mappings for a specific vm_map).
+ (void)clearPageCache;
+ (void)clearPageCacheForVMMap:(uint64_t)vmMapAddr;

/// Formats `data` as a hex + ASCII dump starting at `baseAddress`.
+ (NSString *)hexDumpData:(NSData *)data baseAddress:(uint64_t)baseAddress;

/// Parses a hex string like "90 90 90 90" or "0x1f2003d5" into raw bytes.
+ (nullable NSData *)dataFromHexString:(NSString *)hexString error:(NSError * _Nullable * _Nullable)error;

@end

NS_ASSUME_NONNULL_END
