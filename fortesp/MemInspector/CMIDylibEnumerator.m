#import "CMIDylibEnumerator.h"
#import "CMIVMWrapper.h"
#import "../kexploit/kutils.h"
#import <mach-o/dyld_images.h>
#import <mach-o/loader.h>
#import <mach/task_info.h>

static NSString * const kCMIDylibErrorDomain = @"com.cyanide.meminspector.dyld";

@implementation CMIImageInfo

- (NSString *)name {
    return self.path.lastPathComponent ?: self.path;
}

@end

@implementation CMIDylibEnumerator

+ (nullable CMIImageInfo *)parseMachOHeaderAt:(uint64_t)loadAddr
                                     inTarget:(const CMITaskPortHandle *)handle
                                  fallbackName:(NSString *)fallbackName {
    NSData *hdrData = [CMIVMWrapper readMemoryInTarget:handle
                                               address:loadAddr
                                                  size:sizeof(struct mach_header_64)
                                                 error:nil];
    if (hdrData.length < sizeof(struct mach_header_64)) return nil;

    const struct mach_header_64 *mh = (const struct mach_header_64 *)hdrData.bytes;
    if (mh->magic != MH_MAGIC_64) return nil;

    CMIImageInfo *img = [[CMIImageInfo alloc] init];
    img.loadAddress = loadAddr;
    img.filetype = mh->filetype;
    img.path = fallbackName;

    if (mh->sizeofcmds > 0 && mh->sizeofcmds <= 0x10000) {
        NSData *cmdsData = [CMIVMWrapper readMemoryInTarget:handle
                                                    address:loadAddr + sizeof(struct mach_header_64)
                                                       size:mh->sizeofcmds
                                                      error:nil];
        if (cmdsData.length >= mh->sizeofcmds) {
            const uint8_t *ptr = (const uint8_t *)cmdsData.bytes;
            const uint8_t *end = ptr + cmdsData.length;
            for (uint32_t c = 0; c < mh->ncmds && ptr + sizeof(struct load_command) <= end; c++) {
                const struct load_command *lc = (const struct load_command *)ptr;
                if (lc->cmdsize < sizeof(struct load_command) || ptr + lc->cmdsize > end) break;
                if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
                    const struct segment_command_64 *seg = (const struct segment_command_64 *)ptr;
                    if (strncmp(seg->segname, "__TEXT", 16) == 0) {
                        img.textSize = seg->vmsize;
                    }
                } else if (lc->cmd == LC_ID_DYLIB && lc->cmdsize >= sizeof(struct dylib_command)) {
                    const struct dylib_command *dc = (const struct dylib_command *)ptr;
                    uint32_t strOff = dc->dylib.name.offset;
                    if (strOff < lc->cmdsize) {
                        size_t maxLen = lc->cmdsize - strOff;
                        char buf[512];
                        size_t copyLen = MIN(maxLen, sizeof(buf) - 1);
                        memcpy(buf, ptr + strOff, copyLen);
                        buf[copyLen] = '\0';
                        NSString *dylibPath = [NSString stringWithUTF8String:buf];
                        if (dylibPath.length > 0) img.path = dylibPath;
                    }
                }
                ptr += lc->cmdsize;
            }
        }
    }
    return img;
}

+ (nullable NSArray<CMIImageInfo *> *)loadedImagesInTarget:(const CMITaskPortHandle *)handle
                                                     error:(NSError * _Nullable * _Nullable)error {
    if (!handle) {
        if (error) {
            *error = [NSError errorWithDomain:kCMIDylibErrorDomain
                                         code:-1
                                     userInfo:@{NSLocalizedDescriptionKey: @"Invalid target handle"}];
        }
        return nil;
    }

    if (handle->isOwnTask && handle->taskPort != MACH_PORT_NULL) {
        task_dyld_info_data_t dyldInfo;
        mach_msg_type_number_t count = TASK_DYLD_INFO_COUNT;
        kern_return_t kr = task_info(handle->taskPort, TASK_DYLD_INFO, (task_info_t)&dyldInfo, &count);
        if (kr == KERN_SUCCESS && dyldInfo.all_image_info_addr != 0) {
            NSData *allInfosData = [CMIVMWrapper readMemoryInTarget:handle
                                                         address:dyldInfo.all_image_info_addr
                                                            size:sizeof(struct dyld_all_image_infos)
                                                           error:nil];
            if (allInfosData.length >= offsetof(struct dyld_all_image_infos, infoArray) + sizeof(uint64_t)) {
                const struct dyld_all_image_infos *allInfos = (const struct dyld_all_image_infos *)allInfosData.bytes;
                uint32_t imageCount = allInfos->infoArrayCount;
                uint64_t infoArrayAddr = (uint64_t)allInfos->infoArray;
                if (imageCount > 0 && imageCount <= 4096 && infoArrayAddr != 0) {
                    NSData *arrayData = [CMIVMWrapper readMemoryInTarget:handle
                                                               address:infoArrayAddr
                                                                  size:(size_t)imageCount * sizeof(struct dyld_image_info)
                                                                 error:nil];
                    if (arrayData) {
                        const struct dyld_image_info *entries = (const struct dyld_image_info *)arrayData.bytes;
                        NSUInteger actualCount = arrayData.length / sizeof(struct dyld_image_info);
                        NSMutableArray<CMIImageInfo *> *results = [NSMutableArray arrayWithCapacity:actualCount];
                        for (NSUInteger i = 0; i < actualCount; i++) {
                            uint64_t loadAddr = (uint64_t)entries[i].imageLoadAddress;
                            uint64_t pathAddr = (uint64_t)entries[i].imageFilePath;
                            NSString *path = @"<unknown>";
                            if (pathAddr) {
                                NSData *pathData = [CMIVMWrapper readMemoryInTarget:handle address:pathAddr size:256 error:nil];
                                if (pathData.length > 0) {
                                    char buf[257];
                                    size_t copyLen = MIN(pathData.length, (NSUInteger)256);
                                    memcpy(buf, pathData.bytes, copyLen);
                                    buf[copyLen] = '\0';
                                    NSString *decoded = [NSString stringWithUTF8String:buf];
                                    if (decoded.length > 0) path = decoded;
                                }
                            }
                            CMIImageInfo *img = [self parseMachOHeaderAt:loadAddr inTarget:handle fallbackName:path];
                            if (!img) {
                                img = [[CMIImageInfo alloc] init];
                                img.loadAddress = loadAddr;
                                img.path = path;
                            }
                            [results addObject:img];
                        }
                        return [results copy];
                    }
                }
            }
        }
    }

    // Remote task path: walk executable vm_map entries and parse MH_MAGIC_64 headers.
    NSArray<CMIVMRegionInfo *> *regions = [CMIVMWrapper regionsInTarget:handle limit:0 error:error];
    if (!regions) return nil;

    NSString *procFallback = @"<main_executable>";
    if (handle->procAddr) {
        char *pname = proc_get_p_name(handle->procAddr);
        if (pname && pname[0] != '\0') {
            procFallback = [NSString stringWithUTF8String:pname];
        }
    }

    NSMutableArray<CMIImageInfo *> *results = [NSMutableArray array];
    for (CMIVMRegionInfo *r in regions) {
        if (r.isSubmap || r.size < sizeof(struct mach_header_64)) continue;
        if ((r.protection & VM_PROT_EXECUTE) == 0 || (r.protection & VM_PROT_READ) == 0) continue;

        CMIImageInfo *img = [self parseMachOHeaderAt:r.startAddress
                                            inTarget:handle
                                         fallbackName:[NSString stringWithFormat:@"%@@0x%llx", procFallback, r.startAddress]];
        if (img) {
            if (img.filetype == MH_EXECUTE) {
                img.path = procFallback;
            }
            [results addObject:img];
        }
    }

    return [results copy];
}

+ (nullable CMIImageInfo *)findImageNamed:(NSString *)query
                                 inTarget:(const CMITaskPortHandle *)handle
                                    error:(NSError * _Nullable * _Nullable)error {
    NSArray<CMIImageInfo *> *images = [self loadedImagesInTarget:handle error:error];
    if (!images) return nil;

    for (CMIImageInfo *img in images) {
        if ([img.name.lowercaseString isEqualToString:query.lowercaseString]) {
            return img;
        }
    }
    for (CMIImageInfo *img in images) {
        if ([img.path.lowercaseString containsString:query.lowercaseString]) {
            return img;
        }
    }
    return nil;
}

+ (nullable NSString *)describeMachOAtAddress:(uint64_t)imageBase
                                     inTarget:(const CMITaskPortHandle *)handle
                                        error:(NSError * _Nullable * _Nullable)error {
    NSData *hdrData = [CMIVMWrapper readMemoryInTarget:handle
                                              address:imageBase
                                                 size:sizeof(struct mach_header_64)
                                                error:error];
    if (hdrData.length < sizeof(struct mach_header_64)) return nil;

    const struct mach_header_64 *mh = (const struct mach_header_64 *)hdrData.bytes;
    if (mh->magic != MH_MAGIC_64) {
        if (error) {
            *error = [NSError errorWithDomain:kCMIDylibErrorDomain
                                         code:-3
                                     userInfo:@{NSLocalizedDescriptionKey: [NSString stringWithFormat:@"Not MH_MAGIC_64 at 0x%llx (got 0x%x)", imageBase, mh->magic]}];
        }
        return nil;
    }

    NSMutableString *out = [NSMutableString stringWithFormat:@"Mach-O 64 @ 0x%llx | filetype=%u ncmds=%u sizeofcmds=%u\n",
                            imageBase, mh->filetype, mh->ncmds, mh->sizeofcmds];
    if (mh->sizeofcmds == 0 || mh->sizeofcmds > 0x20000) return out;

    NSData *cmdsData = [CMIVMWrapper readMemoryInTarget:handle
                                               address:imageBase + sizeof(struct mach_header_64)
                                                  size:mh->sizeofcmds
                                                 error:error];
    if (!cmdsData) return out;

    const uint8_t *ptr = (const uint8_t *)cmdsData.bytes;
    const uint8_t *end = ptr + cmdsData.length;
    for (uint32_t c = 0; c < mh->ncmds && ptr + sizeof(struct load_command) <= end; c++) {
        const struct load_command *lc = (const struct load_command *)ptr;
        if (lc->cmdsize < sizeof(struct load_command) || ptr + lc->cmdsize > end) break;
        if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)ptr;
            [out appendFormat:@"  SEG %-16.16s vm=0x%012llx..0x%012llx size=0x%llx\n",
             seg->segname, seg->vmaddr, seg->vmaddr + seg->vmsize, seg->vmsize];
        }
        ptr += lc->cmdsize;
    }
    return out;
}

@end
