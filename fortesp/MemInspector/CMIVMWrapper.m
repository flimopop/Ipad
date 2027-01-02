#import "CMIVMWrapper.h"
#import "../TaskRop/VM.h"
#import <mach/vm_map.h>

@interface CMICachedPage : NSObject
@property (nonatomic, assign) uint64_t vmMapAddr;
@property (nonatomic, assign) uint64_t pageBase;
@property (nonatomic, assign) struct VMShmem shmem;
@end

@implementation CMICachedPage
@end

static NSMutableDictionary<NSString *, CMICachedPage *> *gPageCache = nil;
static NSMutableArray<NSString *> *gPageCacheOrder = nil;
static const NSUInteger kMaxCachedPages = 256;

extern kern_return_t mach_vm_read_overwrite(vm_map_t target_task,
                                            mach_vm_address_t address,
                                            mach_vm_size_t size,
                                            mach_vm_address_t data,
                                            mach_vm_size_t *outsize);

extern kern_return_t mach_vm_write(vm_map_t target_task,
                                   mach_vm_address_t address,
                                   vm_offset_t data,
                                   mach_msg_type_number_t dataCnt);

extern kern_return_t mach_vm_region_recurse(vm_map_t target_task,
                                            mach_vm_address_t *address,
                                            mach_vm_size_t *size,
                                            natural_t *nesting_depth,
                                            vm_region_recurse_info_t info,
                                            mach_msg_type_number_t *infoCnt);

static NSString * const kCMIVMErrorDomain = @"com.cyanide.meminspector.vm";

static NSError *CMIMakeVMError(kern_return_t kr, NSString *op, uint64_t addr) {
    NSString *msg = [NSString stringWithFormat:@"%@ at 0x%llx failed: %s (%d)",
                     op, addr, mach_error_string(kr), kr];
    return [NSError errorWithDomain:kCMIVMErrorDomain
                               code:kr
                           userInfo:@{NSLocalizedDescriptionKey: msg}];
}

@implementation CMIVMRegionInfo

- (uint64_t)endAddress {
    return self.startAddress + self.size;
}

- (NSString *)protectionString {
    return [NSString stringWithFormat:@"%c%c%c/%c%c%c",
            (self.protection & VM_PROT_READ) ? 'r' : '-',
            (self.protection & VM_PROT_WRITE) ? 'w' : '-',
            (self.protection & VM_PROT_EXECUTE) ? 'x' : '-',
            (self.maxProtection & VM_PROT_READ) ? 'r' : '-',
            (self.maxProtection & VM_PROT_WRITE) ? 'w' : '-',
            (self.maxProtection & VM_PROT_EXECUTE) ? 'x' : '-'];
}

@end

@implementation CMIVMWrapper

+ (NSString *)cacheKeyForVMMap:(uint64_t)vmMap pageBase:(uint64_t)pageBase {
    return [NSString stringWithFormat:@"%llx:%llx", vmMap, pageBase];
}

+ (BOOL)getOrMapPage:(uint64_t)pageBase
             inVMMap:(uint64_t)vmMapAddr
           outShmem:(struct VMShmem *)outShmem {
    if (!vmMapAddr || !outShmem) return NO;
    NSString *key = [self cacheKeyForVMMap:vmMapAddr pageBase:pageBase];

    @synchronized (self) {
        if (!gPageCache) {
            gPageCache = [NSMutableDictionary dictionary];
            gPageCacheOrder = [NSMutableArray array];
        }
        CMICachedPage *cached = gPageCache[key];
        if (cached && cached.shmem.used && cached.shmem.localAddress) {
            *outShmem = cached.shmem;
            return YES;
        }
    }

    struct VMShmem mapped = vm_map_remote_page(vmMapAddr, pageBase);
    if (!mapped.used || !mapped.localAddress) {
        return NO;
    }

    @synchronized (self) {
        if (gPageCacheOrder.count >= kMaxCachedPages) {
            NSString *evictKey = gPageCacheOrder.firstObject;
            if (evictKey) {
                CMICachedPage *evicted = gPageCache[evictKey];
                if (evicted) {
                    struct VMShmem s = evicted.shmem;
                    vm_shmem_release(&s, PAGE_SIZE);
                }
                [gPageCache removeObjectForKey:evictKey];
                [gPageCacheOrder removeObjectAtIndex:0];
            }
        }
        CMICachedPage *entry = [[CMICachedPage alloc] init];
        entry.vmMapAddr = vmMapAddr;
        entry.pageBase = pageBase;
        entry.shmem = mapped;
        gPageCache[key] = entry;
        [gPageCacheOrder addObject:key];
    }

    *outShmem = mapped;
    return YES;
}

+ (void)clearPageCache {
    @synchronized (self) {
        for (CMICachedPage *entry in gPageCache.allValues) {
            struct VMShmem s = entry.shmem;
            vm_shmem_release(&s, PAGE_SIZE);
        }
        [gPageCache removeAllObjects];
        [gPageCacheOrder removeAllObjects];
    }
}

+ (void)clearPageCacheForVMMap:(uint64_t)vmMapAddr {
    if (!vmMapAddr) return;
    @synchronized (self) {
        NSMutableArray<NSString *> *toRemove = [NSMutableArray array];
        for (NSString *key in gPageCache) {
            CMICachedPage *entry = gPageCache[key];
            if (entry.vmMapAddr == vmMapAddr) {
                struct VMShmem s = entry.shmem;
                vm_shmem_release(&s, PAGE_SIZE);
                [toRemove addObject:key];
            }
        }
        [gPageCache removeObjectsForKeys:toRemove];
        [gPageCacheOrder removeObjectsInArray:toRemove];
    }
}

+ (nullable NSData *)readMemoryInTarget:(const CMITaskPortHandle *)handle
                                address:(uint64_t)address
                                   size:(mach_vm_size_t)size
                                  error:(NSError * _Nullable * _Nullable)error {
    if (!handle || size == 0) {
        if (error) *error = CMIMakeVMError(KERN_INVALID_ARGUMENT, @"read", address);
        return nil;
    }

    if (handle->isOwnTask && handle->taskPort != MACH_PORT_NULL) {
        NSMutableData *buf = [NSMutableData dataWithLength:(NSUInteger)size];
        mach_vm_size_t outSize = 0;
        kern_return_t kr = mach_vm_read_overwrite(handle->taskPort,
                                                  (mach_vm_address_t)address,
                                                  size,
                                                  (mach_vm_address_t)buf.mutableBytes,
                                                  &outSize);
        if (kr != KERN_SUCCESS) {
            if (error) *error = CMIMakeVMError(kr, @"mach_vm_read_overwrite", address);
            return nil;
        }
        if (outSize < size) [buf setLength:(NSUInteger)outSize];
        return [buf copy];
    }

    if (!handle->vmMapAddr) {
        if (error) *error = CMIMakeVMError(KERN_INVALID_ARGUMENT, @"vm_map_remote_page", address);
        return nil;
    }

    NSMutableData *result = [NSMutableData dataWithCapacity:(NSUInteger)size];
    uint64_t cursor = address;
    uint64_t remaining = size;
    const uint64_t pageSize = PAGE_SIZE;

    while (remaining > 0) {
        uint64_t pageBase = cursor & ~(pageSize - 1ULL);
        uint64_t pageOffset = cursor - pageBase;
        uint64_t chunk = MIN(remaining, pageSize - pageOffset);

        struct VMShmem shmem = {0};
        if (![self getOrMapPage:pageBase inVMMap:handle->vmMapAddr outShmem:&shmem]) {
            if (error) *error = CMIMakeVMError(KERN_INVALID_ADDRESS, @"vm_map_remote_page", pageBase);
            return nil;
        }

        const uint8_t *src = (const uint8_t *)shmem.localAddress + pageOffset;
        [result appendBytes:src length:(NSUInteger)chunk];

        cursor += chunk;
        remaining -= chunk;
    }

    return [result copy];
}

+ (BOOL)writeMemoryInTarget:(const CMITaskPortHandle *)handle
                    address:(uint64_t)address
                       data:(NSData *)data
                      error:(NSError * _Nullable * _Nullable)error {
    if (!handle || data.length == 0) {
        if (error) *error = CMIMakeVMError(KERN_INVALID_ARGUMENT, @"write", address);
        return NO;
    }

    if (handle->isOwnTask && handle->taskPort != MACH_PORT_NULL) {
        kern_return_t kr = mach_vm_write(handle->taskPort,
                                         (mach_vm_address_t)address,
                                         (vm_offset_t)data.bytes,
                                         (mach_msg_type_number_t)data.length);
        if (kr != KERN_SUCCESS) {
            if (error) *error = CMIMakeVMError(kr, @"mach_vm_write", address);
            return NO;
        }
        return YES;
    }

    if (!handle->vmMapAddr) {
        if (error) *error = CMIMakeVMError(KERN_INVALID_ARGUMENT, @"vm_map_remote_page", address);
        return NO;
    }

    const uint8_t *bytes = (const uint8_t *)data.bytes;
    uint64_t cursor = address;
    uint64_t remaining = data.length;
    uint64_t written = 0;
    const uint64_t pageSize = PAGE_SIZE;

    while (remaining > 0) {
        uint64_t pageBase = cursor & ~(pageSize - 1ULL);
        uint64_t pageOffset = cursor - pageBase;
        uint64_t chunk = MIN(remaining, pageSize - pageOffset);

        struct VMShmem shmem = {0};
        if (![self getOrMapPage:pageBase inVMMap:handle->vmMapAddr outShmem:&shmem]) {
            if (error) *error = CMIMakeVMError(KERN_INVALID_ADDRESS, @"vm_map_remote_page", pageBase);
            return NO;
        }

        uint8_t *dst = (uint8_t *)shmem.localAddress + pageOffset;
        memcpy(dst, bytes + written, (size_t)chunk);

        cursor += chunk;
        written += chunk;
        remaining -= chunk;
    }

    return YES;
}

+ (nullable NSArray<CMIVMRegionInfo *> *)regionsInTarget:(const CMITaskPortHandle *)handle
                                                   limit:(NSUInteger)maxRegions
                                                   error:(NSError * _Nullable * _Nullable)error {
    if (!handle) {
        if (error) *error = CMIMakeVMError(KERN_INVALID_ARGUMENT, @"regions", 0);
        return nil;
    }

    if (handle->isOwnTask && handle->taskPort != MACH_PORT_NULL) {
        NSMutableArray<CMIVMRegionInfo *> *regions = [NSMutableArray array];
        mach_vm_address_t addr = 0;
        mach_vm_size_t size = 0;
        natural_t depth = 0;

        NSUInteger count = 0;
        while (maxRegions == 0 || count < maxRegions) {
            vm_region_submap_info_data_64_t info;
            mach_msg_type_number_t infoCnt = VM_REGION_SUBMAP_INFO_COUNT_64;
            kern_return_t kr = mach_vm_region_recurse(handle->taskPort,
                                                      &addr,
                                                      &size,
                                                      &depth,
                                                      (vm_region_recurse_info_t)&info,
                                                      &infoCnt);
            if (kr != KERN_SUCCESS) {
                if (kr == KERN_INVALID_ADDRESS && regions.count > 0) break;
                if (regions.count == 0 && error) {
                    *error = CMIMakeVMError(kr, @"mach_vm_region_recurse", addr);
                    return nil;
                }
                break;
            }
            if (info.is_submap) {
                depth++;
                continue;
            }
            CMIVMRegionInfo *entry = [[CMIVMRegionInfo alloc] init];
            entry.startAddress = addr;
            entry.size = size;
            entry.protection = info.protection;
            entry.maxProtection = info.max_protection;
            entry.userTag = info.user_tag;
            entry.shareMode = info.share_mode;
            entry.depth = depth;
            [regions addObject:entry];

            count++;
            if (addr > UINT64_MAX - size) break;
            addr += size;
        }
        return [regions copy];
    }

    if (!handle->vmMapAddr) {
        if (error) *error = CMIMakeVMError(KERN_INVALID_ARGUMENT, @"vm_map_iterate_entries", 0);
        return nil;
    }

    NSMutableArray<CMIVMRegionInfo *> *regions = [NSMutableArray array];
    __block NSUInteger count = 0;
    vm_map_iterate_entries(handle->vmMapAddr, ^(uint64_t start, uint64_t end, uint64_t entryAddr, BOOL *stop) {
        struct VMEntryInfo info = {0};
        CMIVMRegionInfo *r = [[CMIVMRegionInfo alloc] init];
        if (vm_map_entry_info(entryAddr, &info)) {
            r.startAddress = info.start;
            r.size = (info.end > info.start) ? (info.end - info.start) : 0;
            r.protection = (vm_prot_t)info.protection;
            r.maxProtection = (vm_prot_t)info.protection;
            r.isSubmap = info.isSubmap;
            r.vmObject = info.object;
        } else {
            r.startAddress = start;
            r.size = (end > start) ? (end - start) : 0;
        }
        [regions addObject:r];
        count++;
        if (maxRegions > 0 && count >= maxRegions) {
            *stop = YES;
        }
    });

    return [regions copy];
}

+ (NSString *)hexDumpData:(NSData *)data baseAddress:(uint64_t)baseAddress {
    const uint8_t *bytes = (const uint8_t *)data.bytes;
    NSUInteger len = data.length;
    NSMutableString *out = [NSMutableString string];

    for (NSUInteger i = 0; i < len; i += 16) {
        [out appendFormat:@"0x%012llx: ", baseAddress + i];
        NSMutableString *ascii = [NSMutableString stringWithCapacity:16];
        for (NSUInteger j = 0; j < 16; j++) {
            if (i + j < len) {
                uint8_t b = bytes[i + j];
                [out appendFormat:@"%02x ", b];
                [ascii appendFormat:@"%c", (b >= 0x20 && b <= 0x7e) ? b : '.'];
            } else {
                [out appendString:@"   "];
                [ascii appendString:@" "];
            }
            if (j == 7) [out appendString:@" "];
        }
        [out appendFormat:@" |%@|\n", ascii];
    }
    return [out copy];
}

+ (nullable NSData *)dataFromHexString:(NSString *)hexString error:(NSError * _Nullable * _Nullable)error {
    NSString *cleaned = [[hexString stringByReplacingOccurrencesOfString:@"0x" withString:@""]
                         stringByReplacingOccurrencesOfString:@"0X" withString:@""];
    NSCharacterSet *ws = [NSCharacterSet whitespaceAndNewlineCharacterSet];
    cleaned = [[cleaned componentsSeparatedByCharactersInSet:ws] componentsJoinedByString:@""];

    if (cleaned.length == 0 || (cleaned.length % 2) != 0) {
        if (error) {
            *error = [NSError errorWithDomain:kCMIVMErrorDomain
                                         code:-10
                                     userInfo:@{NSLocalizedDescriptionKey: @"Hex byte string must be non-empty and even-length"}];
        }
        return nil;
    }

    NSMutableData *out = [NSMutableData dataWithCapacity:cleaned.length / 2];
    for (NSUInteger i = 0; i < cleaned.length; i += 2) {
        NSString *byteStr = [cleaned substringWithRange:NSMakeRange(i, 2)];
        unsigned int val = 0;
        NSScanner *scanner = [NSScanner scannerWithString:byteStr];
        if (![scanner scanHexInt:&val] || !scanner.isAtEnd) {
            if (error) {
                *error = [NSError errorWithDomain:kCMIVMErrorDomain
                                             code:-11
                                         userInfo:@{NSLocalizedDescriptionKey: [NSString stringWithFormat:@"Invalid hex byte '%@'", byteStr]}];
            }
            return nil;
        }
        uint8_t b = (uint8_t)val;
        [out appendBytes:&b length:1];
    }
    return [out copy];
}

@end
