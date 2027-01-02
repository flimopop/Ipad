// ESPViewController.m — control surface for FortESP.
// Buttons for on-device use; a Documents/esp_cmd.txt polling loop for remote
// bench control and Documents/esp_status.txt status snapshots.

#import "ESPViewController.h"
#import "FortESPEngine.h"
#import "FortOffsets.h"
#import "../Overlay/SBOOverlayController.h"
#import "../Overlay/SBOSharedMemory.h"
#import "../Overlay/CMIKeepAlive.h"
#import "../kexploit/kernel_session.h"
#import "../kexploit/terminus_duo_selftest.h"
#import <objc/runtime.h>

@interface ESPViewController () <UITextFieldDelegate>
@property (nonatomic, strong) FortESPEngine *engine;
@property (nonatomic, strong) SBOOverlayController *overlay;
@property (nonatomic, strong) UILabel *statusLabel;
@property (nonatomic, strong) UITextView *logView;
@property (nonatomic, strong) UIButton *startButton;
@property (nonatomic, strong) UIButton *stopButton;
@property (nonatomic, strong) UIButton *orientButton;
@property (nonatomic, strong) UIButton *demoButton;
@property (nonatomic, strong) UISwitch *boxesSwitch;
@property (nonatomic, strong) UISwitch *namesSwitch;
@property (nonatomic, strong) UISwitch *healthSwitch;
@property (nonatomic, strong) UISwitch *linesSwitch;
@property (nonatomic, strong) UISwitch *headerSwitch;
@property (nonatomic, strong) NSTimer *uiTimer;
@property (nonatomic, strong) dispatch_queue_t workQueue;
@property (nonatomic, assign) SBOOrientation espOrientation;
@property (nonatomic, assign) BOOL busy;
@property (nonatomic, assign) BOOL overlayOnly;
@end

@implementation ESPViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"FortESP";
    self.view.backgroundColor = [UIColor systemBackgroundColor];
    self.engine = [FortESPEngine sharedEngine];
    self.overlay = [SBOOverlayController sharedController];
    self.workQueue = dispatch_queue_create("com.smith.fortesp.work", DISPATCH_QUEUE_SERIAL);
    self.espOrientation = SBOOrientationLandscapeLeft;
    [self setupUI];
    [self updateCanvasForOrientation:self.espOrientation];
    [self appendLog:@"ready. Start = KRW + SpringBoard overlay + Fortnite attach."];
    self.uiTimer = [NSTimer scheduledTimerWithTimeInterval:0.25 target:self selector:@selector(onTimer) userInfo:nil repeats:YES];
    [self onTimer];
}

- (void)viewDidAppear:(BOOL)animated {
    [super viewDidAppear:animated];
    [UIApplication sharedApplication].idleTimerDisabled = YES;
}

- (void)dealloc {
    [self.uiTimer invalidate];
}

#pragma mark - UI

- (void)setupUI {
    self.statusLabel = [[UILabel alloc] init];
    self.statusLabel.font = [UIFont monospacedSystemFontOfSize:11.5 weight:UIFontWeightMedium];
    self.statusLabel.textColor = [UIColor labelColor];
    self.statusLabel.numberOfLines = 0;
    self.statusLabel.translatesAutoresizingMaskIntoConstraints = NO;

    self.startButton = [self buttonWithTitle:@"Start" action:@selector(onStart)];
    self.stopButton = [self buttonWithTitle:@"Stop" action:@selector(onStop)];
    self.orientButton = [self buttonWithTitle:@"Flip Orient" action:@selector(onFlipOrient)];
    self.demoButton = [self buttonWithTitle:@"Demo" action:@selector(onDemo)];
    UIStackView *btnRow = [[UIStackView alloc] initWithArrangedSubviews:@[self.startButton, self.stopButton, self.orientButton, self.demoButton]];
    btnRow.axis = UILayoutConstraintAxisHorizontal;
    btnRow.distribution = UIStackViewDistributionFillEqually;
    btnRow.spacing = 6;
    btnRow.translatesAutoresizingMaskIntoConstraints = NO;

    self.boxesSwitch = [self switchWithLabel:@"Boxes" on:self.engine.drawBoxes action:@selector(onToggle)];
    self.namesSwitch = [self switchWithLabel:@"Names" on:self.engine.drawNames action:@selector(onToggle)];
    self.healthSwitch = [self switchWithLabel:@"Health" on:self.engine.drawHealth action:@selector(onToggle)];
    self.linesSwitch = [self switchWithLabel:@"Snaplines" on:self.engine.drawLines action:@selector(onToggle)];
    self.headerSwitch = [self switchWithLabel:@"Header" on:self.engine.drawHeader action:@selector(onToggle)];
    UIStackView *swRow = [[UIStackView alloc] initWithArrangedSubviews:[self switchRows]];
    swRow.axis = UILayoutConstraintAxisHorizontal;
    swRow.distribution = UIStackViewDistributionFillEqually;
    swRow.spacing = 4;
    swRow.translatesAutoresizingMaskIntoConstraints = NO;

    self.logView = [[UITextView alloc] init];
    self.logView.editable = NO;
    self.logView.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
    self.logView.backgroundColor = [UIColor secondarySystemBackgroundColor];
    self.logView.layer.cornerRadius = 8;
    self.logView.translatesAutoresizingMaskIntoConstraints = NO;

    [self.view addSubview:self.statusLabel];
    [self.view addSubview:btnRow];
    [self.view addSubview:swRow];
    [self.view addSubview:self.logView];

    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [self.statusLabel.topAnchor constraintEqualToAnchor:safe.topAnchor constant:8],
        [self.statusLabel.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:12],
        [self.statusLabel.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-12],
        [btnRow.topAnchor constraintEqualToAnchor:self.statusLabel.bottomAnchor constant:8],
        [btnRow.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:12],
        [btnRow.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-12],
        [swRow.topAnchor constraintEqualToAnchor:btnRow.bottomAnchor constant:8],
        [swRow.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:12],
        [swRow.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-12],
        [self.logView.topAnchor constraintEqualToAnchor:swRow.bottomAnchor constant:8],
        [self.logView.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:12],
        [self.logView.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-12],
        [self.logView.bottomAnchor constraintEqualToAnchor:safe.bottomAnchor constant:-8],
    ]];
}

- (UIButton *)buttonWithTitle:(NSString *)title action:(SEL)action {
    UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
    [b setTitle:title forState:UIControlStateNormal];
    b.titleLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightSemibold];
    b.backgroundColor = [UIColor secondarySystemBackgroundColor];
    b.layer.cornerRadius = 8;
    b.contentEdgeInsets = UIEdgeInsetsMake(10, 6, 10, 6);
    [b addTarget:self action:action forControlEvents:UIControlEventTouchUpInside];
    return b;
}

- (UISwitch *)switchWithLabel:(NSString *)label on:(BOOL)on action:(SEL)action {
    UISwitch *sw = [[UISwitch alloc] init];
    sw.on = on;
    sw.transform = CGAffineTransformMakeScale(0.72, 0.72);
    [sw addTarget:self action:action forControlEvents:UIControlEventValueChanged];
    UILabel *l = [[UILabel alloc] init];
    l.text = label;
    l.font = [UIFont systemFontOfSize:11 weight:UIFontWeightMedium];
    l.textAlignment = NSTextAlignmentCenter;
    UIStackView *v = [[UIStackView alloc] initWithArrangedSubviews:@[sw, l]];
    v.axis = UILayoutConstraintAxisVertical;
    v.alignment = UIStackViewAlignmentCenter;
    v.spacing = 2;
    // Return the switch wrapped: caller stores only the switch, but we need the
    // wrapper in the row. Tag the wrapper via accessibilityIdentifier.
    v.accessibilityIdentifier = label;
    objc_setAssociatedObject(sw, "wrapper", v, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    return sw;
}

- (NSArray<UIView *> *)switchRows {
    NSMutableArray<UIView *> *rows = [NSMutableArray array];
    for (UISwitch *sw in @[self.boxesSwitch, self.namesSwitch, self.healthSwitch, self.linesSwitch, self.headerSwitch]) {
        UIView *w = objc_getAssociatedObject(sw, "wrapper");
        if (w) [rows addObject:w];
    }
    return rows;
}

#pragma mark - Actions

- (void)appendLog:(NSString *)line {
    if (line.length == 0) return;
    NSDateFormatter *df = [[NSDateFormatter alloc] init];
    df.dateFormat = @"HH:mm:ss";
    NSString *stamped = [NSString stringWithFormat:@"[%@] %@", [df stringFromDate:[NSDate date]], line];
    @synchronized (self) {
        NSString *path = [self docsPath:@"esp_steps.log"];
        NSString *old = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil] ?: @"";
        if (old.length > 64000) old = [old substringFromIndex:old.length - 32000];
        NSString *next = old.length ? [NSString stringWithFormat:@"%@\n%@", old, stamped] : stamped;
        [next writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
    }
    dispatch_async(dispatch_get_main_queue(), ^{
        NSString *existing = self.logView.text ?: @"";
        NSString *merged = existing.length ? [NSString stringWithFormat:@"%@\n%@", existing, stamped] : stamped;
        if (merged.length > 8000) merged = [merged substringFromIndex:merged.length - 8000];
        self.logView.text = merged;
        if (self.logView.text.length > 0) {
            [self.logView scrollRangeToVisible:NSMakeRange(self.logView.text.length - 1, 1)];
        }
    });
}

- (void)onStart {
    if (self.busy) return;
    self.busy = YES;
    self.overlayOnly = NO;
    SBOOrientation orient = self.espOrientation;
    [self appendLog:@"starting KRW + SpringBoard overlay..."];
    dispatch_async(self.workQueue, ^{
        NSError *err = nil;
        BOOL ok = [self.overlay startSessionWithError:&err];
        if (!ok) {
            [self appendLog:[NSString stringWithFormat:@"overlay start failed: %@", err.localizedDescription]];
            self.busy = NO;
            return;
        }
        [self applyOrientationInternal:orient];
        [self appendLog:[NSString stringWithFormat:@"overlay ready win=0x%llx layer=0x%llx",
                         self.overlay.windowAddr, self.overlay.rootLayerAddr]];
        err = nil;
        if (![self.engine startWithError:&err]) {
            [self appendLog:[NSString stringWithFormat:@"engine start failed: %@", err.localizedDescription]];
        } else {
            [self appendLog:@"ESP engine started; waiting for Fortnite"];
        }
        self.busy = NO;
    });
}

- (void)onOverlayOnly {
    if (self.busy) return;
    self.busy = YES;
    self.overlayOnly = YES;
    SBOOrientation orient = self.espOrientation;
    [self appendLog:@"starting overlay only..."];
    dispatch_async(self.workQueue, ^{
        NSError *err = nil;
        BOOL ok = [self.overlay startSessionWithError:&err];
        if (!ok) {
            [self appendLog:[NSString stringWithFormat:@"overlay start failed: %@", err.localizedDescription]];
            self.busy = NO;
            return;
        }
        [self applyOrientationInternal:orient];
        [self appendLog:[NSString stringWithFormat:@"overlay ready win=0x%llx layer=0x%llx",
                         self.overlay.windowAddr, self.overlay.rootLayerAddr]];
        self.busy = NO;
    });
}

- (void)teardownAll {
    [self.engine stop];
    [self.overlay stopSession];
    if (TerminusDuoRemoteCallSupported()) {
        if (TerminusDuoGeneralSessionActive()) {
            TerminusDuoGeneralSessionStop();
        }
    }
    [CMIKeepAlive setEnabled:NO];
    if (kernel_session_ready() || kernel_session_active()) {
        kernel_session_shutdown();
    }
    self.overlayOnly = NO;
}

- (void)onStop {
    if (self.busy) return;
    self.busy = YES;
    [self appendLog:@"stopping..."];
    dispatch_async(self.workQueue, ^{
        [self teardownAll];
        [self appendLog:@"stopped; KRW shut down"];
        self.busy = NO;
    });
}

- (void)onFlipOrient {
    SBOOrientation next = (self.espOrientation == SBOOrientationLandscapeLeft)
        ? SBOOrientationLandscapeRight
        : (self.espOrientation == SBOOrientationLandscapeRight ? SBOOrientationPortrait : SBOOrientationLandscapeLeft);
    [self setOrientation:next];
}

- (void)setOrientation:(SBOOrientation)o {
    self.espOrientation = o;
    [self applyOrientationInternal:o];
    [self appendLog:[NSString stringWithFormat:@"orientation=%u canvas=%.0fx%.0f", (unsigned)o,
                     self.engine.canvasWidth, self.engine.canvasHeight]];
}

- (void)applyOrientationInternal:(SBOOrientation)o {
    self.overlay.orientation = o;
    [self updateCanvasForOrientation:o];
}

- (void)updateCanvasForOrientation:(SBOOrientation)o {
    CGSize b = UIScreen.mainScreen.bounds.size;
    float w = (float)MIN(b.width, b.height);
    float h = (float)MAX(b.width, b.height);
    if (o == SBOOrientationLandscapeLeft || o == SBOOrientationLandscapeRight) {
        self.engine.canvasWidth = h;
        self.engine.canvasHeight = w;
    } else {
        self.engine.canvasWidth = w;
        self.engine.canvasHeight = h;
    }
}

- (void)onToggle {
    self.engine.drawBoxes = self.boxesSwitch.on;
    self.engine.drawNames = self.namesSwitch.on;
    self.engine.drawHealth = self.healthSwitch.on;
    self.engine.drawLines = self.linesSwitch.on;
    self.engine.drawHeader = self.headerSwitch.on;
    [self appendLog:[NSString stringWithFormat:@"opts box=%d name=%d hp=%d line=%d hdr=%d",
                     self.engine.drawBoxes, self.engine.drawNames, self.engine.drawHealth,
                     self.engine.drawLines, self.engine.drawHeader]];
}

- (void)onDemo {
    [self demoDraw];
}

- (void)demoDraw {
    if (!self.overlay.isActive) {
        [self appendLog:@"overlay not active"];
        return;
    }
    SBODrawCmd cmds[8];
    uint32_t idx = 0;
    CGSize sz = self.overlay.activeScreenSize;
    float W = (float)sz.width, H = (float)sz.height;
    SBOPushBox(cmds, &idx, 20.0f, 20.0f, 220.0f, 120.0f, 0x32D74BFFu, 2.0f);
    SBOPushText(cmds, &idx, 30.0f, 30.0f, 16.0f, 0xFFFFFFFFu, "DEMO TOP-LEFT");
    SBOPushBox(cmds, &idx, W * 0.5f - 60.0f, H * 0.5f - 60.0f, 120.0f, 120.0f, 0xFF453AFFu, 2.0f);
    SBOPushText(cmds, &idx, W * 0.5f - 55.0f, H * 0.5f - 82.0f, 14.0f, 0xFFFFFFFFu, "CENTER");
    SBOPushLine(cmds, &idx, 20.0f, 160.0f, 260.0f, 160.0f, 0xFFD60AFFu, 2.0f);
    [self.overlay submitCommands:cmds count:idx error:nil];
    [self appendLog:[NSString stringWithFormat:@"demo drawn canvas=%.0fx%.0f orient=%u", W, H, (unsigned)self.overlay.orientation]];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        if (!self.engine.running) [self.overlay clearAll];
    });
}

#pragma mark - Remote control / status files

- (NSString *)docsPath:(NSString *)name {
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    return [docs stringByAppendingPathComponent:name];
}

- (void)onTimer {
    [self processCommandFile];
    [self writeStatusFile];
    [self refreshStatusLabel];
}

- (void)processCommandFile {
    NSString *path = [self docsPath:@"esp_cmd.txt"];
    if (![[NSFileManager defaultManager] fileExistsAtPath:path]) return;
    NSString *text = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil];
    [[NSFileManager defaultManager] removeItemAtPath:path error:nil];
    if (!text.length) return;
    for (NSString *raw in [text componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]]) {
        NSString *line = [raw stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        if (!line.length) continue;
        [self handleRemoteCommand:line];
    }
}

- (void)handleRemoteCommand:(NSString *)line {
    NSArray<NSString *> *parts = [line componentsSeparatedByCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
    NSMutableArray<NSString *> *args = [NSMutableArray array];
    for (NSString *p in parts) if (p.length) [args addObject:p];
    if (!args.count) return;
    NSString *cmd = args[0].lowercaseString;
    [self appendLog:[NSString stringWithFormat:@"cmd: %@", line]];
    if ([cmd isEqualToString:@"start"]) {
        [self onStart];
    } else if ([cmd isEqualToString:@"overlay"]) {
        [self onOverlayOnly];
    } else if ([cmd isEqualToString:@"stop"]) {
        [self onStop];
    } else if ([cmd isEqualToString:@"orient"] && args.count >= 2) {
        int v = [args[1] intValue];
        if (v < 0) v = 0;
        if (v > 3) v = 3;
        [self setOrientation:(SBOOrientation)v];
    } else if ([cmd isEqualToString:@"demo"]) {
        [self demoDraw];
    } else if ([cmd isEqualToString:@"refresh"]) {
        [self.engine requestTargetRefresh];
    } else if (args.count >= 2) {
        BOOL on = [args[1] boolValue];
        if ([cmd isEqualToString:@"boxes"]) { self.boxesSwitch.on = on; [self onToggle]; }
        else if ([cmd isEqualToString:@"names"]) { self.namesSwitch.on = on; [self onToggle]; }
        else if ([cmd isEqualToString:@"health"]) { self.healthSwitch.on = on; [self onToggle]; }
        else if ([cmd isEqualToString:@"lines"]) { self.linesSwitch.on = on; [self onToggle]; }
        else if ([cmd isEqualToString:@"header"]) { self.headerSwitch.on = on; [self onToggle]; }
    }
}

- (void)refreshStatusLabel {
    self.statusLabel.text = [NSString stringWithFormat:
        @"overlay=%@ orient=%u canvas=%.0fx%.0f keepalive=%@\n"
         "engine=%@ pid=%d attached=%@\n"
         "world=0x%llx players=%d drawn=%d fps=%.1f\n"
         "pages=%lu maps=%llu frame=%.2fms\n"
         "%@",
        self.overlay.isActive ? @"ON" : @"off", (unsigned)self.espOrientation,
        self.engine.canvasWidth, self.engine.canvasHeight,
        [CMIKeepAlive isRunning] ? @"ON" : @"off",
        self.engine.running ? @"ON" : @"off", self.engine.targetPID,
        self.engine.targetAttached ? @"YES" : @"no",
        self.engine.worldAddress, self.engine.playerCount, self.engine.drawnCount,
        self.engine.fps, (unsigned long)self.engine.mappedPages,
        (unsigned long long)self.engine.mapOperations, self.engine.lastFrameMs,
        self.engine.statusText ?: @""];
}

- (void)writeStatusFile {
    NSString *engineStatus = self.engine.statusText ?: @"";
    NSString *status = [NSString stringWithFormat:
        @"overlay=%d\nwin=0x%llx\nlayer=0x%llx\norient=%u\ncanvas=%.0fx%.0f\nkeepalive=%d\n"
         "krw_ready=%d\nkrw_active=%d\nengine=%d\nbusy=%d\npid=%d\nattached=%d\n"
         "base=0x%llx\nworld=0x%llx\nplayers=%d\ndrawn=%d\nfps=%.2f\npages=%lu\nmaps=%llu\nframe_ms=%.2f\n"
         "draw_boxes=%d\ndraw_names=%d\ndraw_health=%d\ndraw_lines=%d\ndraw_header=%d\nstatus=%s\n",
        self.overlay.isActive ? 1 : 0,
        self.overlay.windowAddr, self.overlay.rootLayerAddr,
        (unsigned)self.espOrientation,
        self.engine.canvasWidth, self.engine.canvasHeight,
        [CMIKeepAlive isRunning] ? 1 : 0,
        kernel_session_ready() ? 1 : 0, kernel_session_active() ? 1 : 0,
        self.engine.running ? 1 : 0, self.busy ? 1 : 0,
        self.engine.targetPID, self.engine.targetAttached ? 1 : 0,
        self.engine.baseAddress, self.engine.worldAddress,
        self.engine.playerCount, self.engine.drawnCount, self.engine.fps,
        (unsigned long)self.engine.mappedPages, (unsigned long long)self.engine.mapOperations,
        self.engine.lastFrameMs,
        self.engine.drawBoxes ? 1 : 0, self.engine.drawNames ? 1 : 0,
        self.engine.drawHealth ? 1 : 0, self.engine.drawLines ? 1 : 0,
        self.engine.drawHeader ? 1 : 0,
        engineStatus.UTF8String];
    NSError *err = nil;
    [status writeToFile:[self docsPath:@"esp_status.txt"] atomically:YES encoding:NSUTF8StringEncoding error:&err];
}

@end
