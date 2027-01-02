// ESPMemory.m — fast remote process memory reader for FortESP.

#import "ESPMemory.h"
#import "../TaskRop/VM.h"
#import <mach/mach.h>
#import <stdlib.h>
#import <string.h>
#import <math.h>

#define ESP_PAGE_SIZE  0x4000ULL
#define ESP_BUCKETS    8192u
#define ESP_WAYS       4u

typedef struct {
    uint64_t page;
    struct VMShmem shmem;
    uint8_t used;
    uint8_t pad[7];
} ESPPageSlot;

typedef struct {
    ESPPageSlot slot[ESP_WAYS];
    uint32_t nextVictim;
} ESPPageBucket;

@interface ESPMemory () {
    ESPPageBucket *_buckets;
    NSUInteger _mappedPages;
    uint64_t _mapOperations;
}
@end

@implementation ESPMemory

- (instancetype)initWithVMMap:(uint64_t)vmMap {
    self = [super init];
    if (self) {
        _vmMap = vmMap;
        _buckets = (ESPPageBucket *)calloc(ESP_BUCKETS, sizeof(ESPPageBucket));
        if (!_buckets) return nil;
    }
    return self;
}

- (void)dealloc {
    [self clearCache];
    free(_buckets);
}

- (NSUInteger)mappedPages { return _mappedPages; }
- (uint64_t)mapOperations { return _mapOperations; }

- (void)clearCache {
    if (!_buckets) return;
    for (NSUInteger b = 0; b < ESP_BUCKETS; b++) {
        for (NSUInteger w = 0; w < ESP_WAYS; w++) {
            ESPPageSlot *s = &_buckets[b].slot[w];
            if (s->used) {
                struct VMShmem sh = s->shmem;
                vm_shmem_release(&sh, ESP_PAGE_SIZE);
                s->used = 0;
                s->page = 0;
                memset(&s->shmem, 0, sizeof(s->shmem));
            }
        }
    }
    _mappedPages = 0;
}

static inline NSUInteger ESPBucketIndex(uint64_t page) {
    uint64_t h = (page >> 14) * 0x9E3779B97F4A7C15ULL;
    return (NSUInteger)(h >> (64 - 13)) & (ESP_BUCKETS - 1);
}

// Returns local address for the target page, or 0 when the page cannot be mapped.
- (uint64_t)localAddressForPage:(uint64_t)page {
    if (!_vmMap || !_buckets) return 0;
    ESPPageBucket *bucket = &_buckets[ESPBucketIndex(page)];
    for (NSUInteger w = 0; w < ESP_WAYS; w++) {
        ESPPageSlot *s = &bucket->slot[w];
        if (s->used && s->page == page) {
            return s->shmem.localAddress;
        }
    }
    struct VMShmem mapped = vm_map_remote_page(_vmMap, page);
    if (!mapped.used || !mapped.localAddress) {
        return 0;
    }
    ESPPageSlot *victim = &bucket->slot[bucket->nextVictim & (ESP_WAYS - 1)];
    bucket->nextVictim++;
    if (victim->used) {
        struct VMShmem old = victim->shmem;
        vm_shmem_release(&old, ESP_PAGE_SIZE);
        _mappedPages--;
    }
    victim->page = page;
    victim->shmem = mapped;
    victim->used = 1;
    _mappedPages++;
    _mapOperations++;
    return mapped.localAddress;
}

- (BOOL)readAt:(uint64_t)address into:(void *)dst size:(size_t)size {
    if (!dst && size) return NO;
    uint8_t *out = (uint8_t *)dst;
    uint64_t cursor = address;
    size_t remaining = size;
    BOOL allOK = YES;
    while (remaining > 0) {
        uint64_t page = cursor & ~(ESP_PAGE_SIZE - 1ULL);
        size_t off = (size_t)(cursor - page);
        size_t chunk = (size_t)(ESP_PAGE_SIZE - off);
        if (chunk > remaining) chunk = remaining;
        uint64_t local = [self localAddressForPage:page];
        if (!local) {
            memset(out, 0, chunk);
            allOK = NO;
        } else {
            memcpy(out, (const uint8_t *)local + off, chunk);
        }
        cursor += chunk;
        out += chunk;
        remaining -= chunk;
    }
    return allOK;
}

- (BOOL)readU8At:(uint64_t)address value:(uint8_t *)out {
    return [self readAt:address into:out size:1];
}
- (BOOL)readU32At:(uint64_t)address value:(uint32_t *)out {
    uint8_t b[4]; BOOL ok = [self readAt:address into:b size:4];
    memcpy(out, b, 4); return ok;
}
- (BOOL)readU64At:(uint64_t)address value:(uint64_t *)out {
    uint8_t b[8]; BOOL ok = [self readAt:address into:b size:8];
    memcpy(out, b, 8); return ok;
}
- (BOOL)readF32At:(uint64_t)address value:(float *)out {
    uint8_t b[4]; BOOL ok = [self readAt:address into:b size:4];
    memcpy(out, b, 4); return ok;
}

- (uint64_t)u64At:(uint64_t)address {
    uint64_t v = 0;
    if (![self readAt:address into:&v size:8]) return 0;
    return v;
}
- (uint32_t)u32At:(uint64_t)address {
    uint32_t v = 0;
    if (![self readAt:address into:&v size:4]) return 0;
    return v;
}
- (uint8_t)u8At:(uint64_t)address {
    uint8_t v = 0;
    if (![self readAt:address into:&v size:1]) return 0;
    return v;
}
- (float)f32At:(uint64_t)address {
    float v = 0;
    if (![self readAt:address into:&v size:4]) return 0;
    return v;
}

@end
