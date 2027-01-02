#import "SBOOverlayController.h"
#import "SBOResidentEngine.h"
#import "SBOSharedMemory.h"
#import "CMIKeepAlive.h"
#import "../kexploit/kernel_session.h"
#import "../kexploit/terminus_duo_selftest.h"
#import "../TaskRop/RemoteCall.h"
#import "../tweaks/remote_objc.h"
#import <stdatomic.h>

static NSString * const kSBOErrorDomain = @"com.werse.terminus.sbo";

static NSError *SBOMakeError(NSInteger code, NSString *msg) {
    return [NSError errorWithDomain:kSBOErrorDomain
                               code:code
                           userInfo:@{NSLocalizedDescriptionKey: msg ?: @"Unknown overlay error"}];
}

static uint32_t SBOPackRGBA(UIColor *color) {
    CGFloat r = 1.0, g = 0.0, b = 0.0, a = 1.0;
    if (![color getRed:&r green:&g blue:&b alpha:&a]) {
        CGFloat white = 1.0;
        if ([color getWhite:&white alpha:&a]) {
            r = g = b = white;
        }
    }
    uint32_t rb = (uint32_t)MIN(255, MAX(0, lround(r * 255.0)));
    uint32_t gb = (uint32_t)MIN(255, MAX(0, lround(g * 255.0)));
    uint32_t bb = (uint32_t)MIN(255, MAX(0, lround(b * 255.0)));
    uint32_t ab = (uint32_t)MIN(255, MAX(0, lround(a * 255.0)));
    return (rb << 24) | (gb << 16) | (bb << 8) | ab;
}

@interface SBOOverlayController ()
@property (nonatomic, assign, readwrite) BOOL isActive;
@property (nonatomic, assign, readwrite) uint64_t windowAddr;
@property (nonatomic, assign, readwrite) uint64_t rootLayerAddr;
@property (nonatomic, strong) SBOResidentEngine *resident;
@property (nonatomic, strong) NSLock *bufferLock;
@end

@implementation SBOOverlayController

+ (instancetype)sharedController {
    static SBOOverlayController *shared = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        shared = [[SBOOverlayController alloc] init];
    });
    return shared;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _resident = [[SBOResidentEngine alloc] init];
        _bufferLock = [[NSLock alloc] init];
    }
    return self;
}

- (NSUInteger)layerCount {
    if (!self.isActive || !self.resident.localMemAddr) return 0;
    SBOSharedPage *page = (SBOSharedPage *)self.resident.localMemAddr;
    return page->count;
}

- (void)setOrientation:(SBOOrientation)orientation {
    _orientation = orientation;
    if (!self.isActive || !self.resident.localMemAddr) return;
    [self.bufferLock lock];
    SBOSharedPage *page = (SBOSharedPage *)self.resident.localMemAddr;
    page->orientation = (uint32_t)orientation;
    atomic_thread_fence(memory_order_release);
    page->seq += 1;
    [self.bufferLock unlock];
}

- (CGSize)activeScreenSize {
    CGSize sz = [UIScreen mainScreen].bounds.size;
    if (self.isActive && self.resident.localMemAddr) {
        SBOSharedPage *page = (SBOSharedPage *)self.resident.localMemAddr;
        if (page->screenW > 0 && page->screenH > 0) {
            sz = CGSizeMake(page->screenW, page->screenH);
        }
    }
    if (_orientation == SBOOrientationLandscapeLeft || _orientation == SBOOrientationLandscapeRight) {
        return CGSizeMake(sz.height, sz.width);
    }
    return sz;
}

- (void)dealloc {
    [self stopSession];
}

- (BOOL)openRemoteCall:(NSError * _Nullable * _Nullable)error {
    if (!kernel_session_ready() || !kernel_session_active()) {
        int krwRc = kernel_session_start();
        if (krwRc != 0 || !kernel_session_ready()) {
            if (error) *error = SBOMakeError(krwRc, [NSString stringWithFormat:@"kernel_session_start failed (%d)", krwRc]);
            return NO;
        }
    }

    [CMIKeepAlive setEnabled:YES];

    if (TerminusDuoRemoteCallSupported()) {
        if (TerminusDuoGeneralSessionActive()) return YES;
        NSString *duoError = nil;
        if (!TerminusDuoGeneralSessionStart(&duoError)) {
            if (error) *error = SBOMakeError(-2, [NSString stringWithFormat:@"TerminusDuoGeneralSessionStart failed: %@", duoError ?: @"unknown error"]);
            return NO;
        }
        r_settle_set_mode(2);
        return YES;
    }

    int rc = -1;
    for (int attempt = 1; attempt <= 2; attempt++) {
        remote_call_set_next_init_target_threads("SpringBoard", 3);
        rc = init_remote_call_with_first_exception_timeout("SpringBoard", false, 8000);
        if (rc == 0) break;
        if (attempt < 2) usleep(500000);
    }
    if (rc != 0) {
        if (error) *error = SBOMakeError(rc, [NSString stringWithFormat:@"init_remote_call(\"SpringBoard\", false) failed (%d)", rc]);
        return NO;
    }
    r_settle_set_mode(2);
    return YES;
}

- (void)closeRemoteCall {
    if (TerminusDuoRemoteCallSupported()) {
        if (TerminusDuoGeneralSessionActive()) {
            TerminusDuoGeneralSessionStop();
        }
    } else {
        destroy_remote_call();
    }
}

- (BOOL)startSessionWithError:(NSError * _Nullable * _Nullable)error {
    if (self.isActive && self.resident.isReady) {
        return YES;
    }

    if (![self openRemoteCall:error]) {
        return NO;
    }

    BOOL ok = [self.resident installInSpringBoardWithError:error];
    // Close RemoteCall immediately once JSContext + VMShmem + NSTimer are running
    // inside SpringBoard. All per-frame drawing happens over shared RAM with zero lag.
    [self closeRemoteCall];

    if (!ok) {
        return NO;
    }

    self.windowAddr = self.resident.remoteMemAddr;
    self.rootLayerAddr = self.resident.localMemAddr;
    self.isActive = YES;
    return YES;
}

- (BOOL)appendCommand:(SBODrawCmd)cmd error:(NSError * _Nullable * _Nullable)error {
    if (!self.isActive || !self.resident.localMemAddr) {
        if (error) *error = SBOMakeError(-20, @"Overlay is not active. Run 'start' first.");
        return NO;
    }

    [self.bufferLock lock];
    SBOSharedPage *page = (SBOSharedPage *)self.resident.localMemAddr;
    if (page->count >= SBO_MAX_COMMANDS) {
        [self.bufferLock unlock];
        if (error) *error = SBOMakeError(-21, [NSString stringWithFormat:@"Shared draw buffer full (max %u commands); run 'clear'.", SBO_MAX_COMMANDS]);
        return NO;
    }
    page->cmds[page->count] = cmd;
    page->count += 1;
    atomic_thread_fence(memory_order_release);
    page->seq += 1;
    [self.bufferLock unlock];
    return YES;
}

- (BOOL)drawBoxAtRect:(CGRect)rect
          strokeColor:(UIColor *)color
            lineWidth:(CGFloat)lineWidth
                error:(NSError * _Nullable * _Nullable)error {
    SBODrawCmd cmd = {0};
    cmd.type = SBOCmdTypeBox;
    cmd.rgba = SBOPackRGBA(color);
    cmd.x1 = (float)rect.origin.x;
    cmd.y1 = (float)rect.origin.y;
    cmd.x2 = (float)rect.size.width;
    cmd.y2 = (float)rect.size.height;
    cmd.lineWidth = (float)lineWidth;
    return [self appendCommand:cmd error:error];
}

- (BOOL)drawFillRect:(CGRect)rect
               color:(UIColor *)color
               error:(NSError * _Nullable * _Nullable)error {
    SBODrawCmd cmd = {0};
    cmd.type = SBOCmdTypeFillRect;
    cmd.rgba = SBOPackRGBA(color);
    cmd.x1 = (float)rect.origin.x;
    cmd.y1 = (float)rect.origin.y;
    cmd.x2 = (float)rect.size.width;
    cmd.y2 = (float)rect.size.height;
    return [self appendCommand:cmd error:error];
}

- (BOOL)drawLineFrom:(CGPoint)p1
                  to:(CGPoint)p2
               color:(UIColor *)color
           lineWidth:(CGFloat)lineWidth
               error:(NSError * _Nullable * _Nullable)error {
    SBODrawCmd cmd = {0};
    cmd.type = SBOCmdTypeLine;
    cmd.rgba = SBOPackRGBA(color);
    cmd.x1 = (float)p1.x;
    cmd.y1 = (float)p1.y;
    cmd.x2 = (float)p2.x;
    cmd.y2 = (float)p2.y;
    cmd.lineWidth = (float)lineWidth;
    return [self appendCommand:cmd error:error];
}

- (BOOL)drawText:(NSString *)text
         atPoint:(CGPoint)point
        fontSize:(CGFloat)fontSize
           color:(UIColor *)color
           error:(NSError * _Nullable * _Nullable)error {
    if (text.length == 0) return YES;
    SBODrawCmd cmd = {0};
    cmd.type = SBOCmdTypeText;
    cmd.rgba = SBOPackRGBA(color);
    cmd.x1 = (float)point.x;
    cmd.y1 = (float)point.y;
    cmd.x2 = (float)fontSize;
    NSData *utf8 = [text dataUsingEncoding:NSUTF8StringEncoding];
    uint32_t copyLen = (uint32_t)MIN(utf8.length, (NSUInteger)(SBO_TEXT_MAX_BYTES - 1));
    if (copyLen > 0) {
        memcpy(cmd.text, utf8.bytes, copyLen);
    }
    cmd.text[copyLen] = '\0';
    cmd.textLen = copyLen;
    return [self appendCommand:cmd error:error];
}

- (void)clearAll {
    if (!self.isActive || !self.resident.localMemAddr) return;
    [self.bufferLock lock];
    SBOSharedPage *page = (SBOSharedPage *)self.resident.localMemAddr;
    page->count = 0;
    atomic_thread_fence(memory_order_release);
    page->seq += 1;
    [self.bufferLock unlock];
}

- (BOOL)replaceFrameWithBoxes:(NSArray<NSValue *> *)boxes
                   boxColors:(NSArray<UIColor *> *)boxColors
                       lines:(NSArray<NSValue *> *)lines
                  lineColors:(NSArray<UIColor *> *)lineColors
                       error:(NSError * _Nullable * _Nullable)error {
    if (!self.isActive || !self.resident.localMemAddr) {
        if (error) *error = SBOMakeError(-20, @"Overlay is not active. Run 'start' first.");
        return NO;
    }

    [self.bufferLock lock];
    SBOSharedPage *page = (SBOSharedPage *)self.resident.localMemAddr;
    uint32_t idx = 0;
    for (NSUInteger i = 0; i < boxes.count && idx < SBO_MAX_COMMANDS; i++) {
        CGRect r = boxes[i].CGRectValue;
        UIColor *c = (i < boxColors.count) ? boxColors[i] : [UIColor greenColor];
        page->cmds[idx++] = (SBODrawCmd){
            .type = SBOCmdTypeBox,
            .rgba = SBOPackRGBA(c),
            .x1 = (float)r.origin.x,
            .y1 = (float)r.origin.y,
            .x2 = (float)r.size.width,
            .y2 = (float)r.size.height,
            .lineWidth = 1.5f,
        };
    }
    for (NSUInteger i = 0; i < lines.count && idx < SBO_MAX_COMMANDS; i++) {
        CGRect seg = lines[i].CGRectValue; // (x1, y1, x2, y2)
        UIColor *c = (i < lineColors.count) ? lineColors[i] : [UIColor cyanColor];
        page->cmds[idx++] = (SBODrawCmd){
            .type = SBOCmdTypeLine,
            .rgba = SBOPackRGBA(c),
            .x1 = (float)seg.origin.x,
            .y1 = (float)seg.origin.y,
            .x2 = (float)seg.size.width,
            .y2 = (float)seg.size.height,
            .lineWidth = 1.2f,
        };
    }
    page->count = idx;
    atomic_thread_fence(memory_order_release);
    page->seq += 1;
    [self.bufferLock unlock];
    return YES;
}

- (BOOL)submitCommands:(const void *)cmds
                 count:(NSUInteger)count
                 error:(NSError * _Nullable * _Nullable)error {
    if (!self.isActive || !self.resident.localMemAddr) {
        if (error) *error = SBOMakeError(-20, @"Overlay is not active. Run 'start' first.");
        return NO;
    }
    uint32_t clamped = (uint32_t)MIN(count, (NSUInteger)SBO_MAX_COMMANDS);
    [self.bufferLock lock];
    SBOSharedPage *page = (SBOSharedPage *)self.resident.localMemAddr;
    if (clamped > 0 && cmds != NULL) {
        memcpy(page->cmds, cmds, (size_t)clamped * sizeof(SBODrawCmd));
    }
    page->count = clamped;
    atomic_thread_fence(memory_order_release);
    page->seq += 1;
    [self.bufferLock unlock];
    return YES;
}

- (void)stopSession {
    if (!self.isActive) return;
    [self.bufferLock lock];
    [self.resident teardown];
    self.windowAddr = 0;
    self.rootLayerAddr = 0;
    self.isActive = NO;
    [self.bufferLock unlock];
}

@end
