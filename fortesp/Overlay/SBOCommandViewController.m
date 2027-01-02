#import "SBOCommandViewController.h"
#import "SBOOverlayController.h"
#import "SBOSharedMemory.h"
#import <math.h>

@interface SBOCommandViewController () <UITextFieldDelegate>
@property (nonatomic, strong) SBOOverlayController *overlay;
@property (nonatomic, strong) UILabel *statusLabel;
@property (nonatomic, strong) UITextView *consoleView;
@property (nonatomic, strong) UITextField *cmdField;
@property (nonatomic, strong) NSTimer *stressTimer;
@property (nonatomic, assign) double stressPhase;
@property (nonatomic, assign) CGRect stressBounds;
@property (nonatomic, assign) int stressCount;
@end

@implementation SBOCommandViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"SpringBoard Overlay";
    self.view.backgroundColor = [UIColor systemBackgroundColor];
    self.overlay = [SBOOverlayController sharedController];

    [self setupUI];
    [self appendOutput:[self helpText]];
    [self refreshStatus];
}

- (void)setupUI {
    self.statusLabel = [[UILabel alloc] init];
    self.statusLabel.font = [UIFont monospacedSystemFontOfSize:12 weight:UIFontWeightSemibold];
    self.statusLabel.textColor = [UIColor secondaryLabelColor];
    self.statusLabel.translatesAutoresizingMaskIntoConstraints = NO;

    UIButton *startBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [startBtn setTitle:@"Start" forState:UIControlStateNormal];
    [startBtn addTarget:self action:@selector(onStart) forControlEvents:UIControlEventTouchUpInside];

    UIButton *demoBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [demoBtn setTitle:@"Demo Draw" forState:UIControlStateNormal];
    [demoBtn addTarget:self action:@selector(onDemo) forControlEvents:UIControlEventTouchUpInside];

    UIButton *clearBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [clearBtn setTitle:@"Clear" forState:UIControlStateNormal];
    [clearBtn addTarget:self action:@selector(onClear) forControlEvents:UIControlEventTouchUpInside];

    UIButton *stopBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [stopBtn setTitle:@"Stop" forState:UIControlStateNormal];
    [stopBtn addTarget:self action:@selector(onStop) forControlEvents:UIControlEventTouchUpInside];

    UIStackView *btnRow = [[UIStackView alloc] initWithArrangedSubviews:@[startBtn, demoBtn, clearBtn, stopBtn]];
    btnRow.axis = UILayoutConstraintAxisHorizontal;
    btnRow.distribution = UIStackViewDistributionFillEqually;
    btnRow.spacing = 6;
    btnRow.translatesAutoresizingMaskIntoConstraints = NO;

    self.consoleView = [[UITextView alloc] init];
    self.consoleView.editable = NO;
    self.consoleView.font = [UIFont monospacedSystemFontOfSize:11.5 weight:UIFontWeightRegular];
    self.consoleView.backgroundColor = [UIColor secondarySystemBackgroundColor];
    self.consoleView.layer.cornerRadius = 8;
    self.consoleView.translatesAutoresizingMaskIntoConstraints = NO;

    self.cmdField = [[UITextField alloc] init];
    self.cmdField.placeholder = @"start | demo | box x y w h | line x1 y1 x2 y2 | text x y sz msg | clear";
    self.cmdField.borderStyle = UITextBorderStyleRoundedRect;
    self.cmdField.autocapitalizationType = UITextAutocapitalizationTypeNone;
    self.cmdField.autocorrectionType = UITextAutocorrectionTypeNo;
    self.cmdField.returnKeyType = UIReturnKeySend;
    self.cmdField.delegate = self;
    self.cmdField.font = [UIFont monospacedSystemFontOfSize:13 weight:UIFontWeightRegular];
    self.cmdField.translatesAutoresizingMaskIntoConstraints = NO;

    UIButton *runBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [runBtn setTitle:@"Run" forState:UIControlStateNormal];
    [runBtn addTarget:self action:@selector(onRunCommand) forControlEvents:UIControlEventTouchUpInside];
    [runBtn setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];

    UIStackView *cmdRow = [[UIStackView alloc] initWithArrangedSubviews:@[self.cmdField, runBtn]];
    cmdRow.axis = UILayoutConstraintAxisHorizontal;
    cmdRow.spacing = 8;
    cmdRow.translatesAutoresizingMaskIntoConstraints = NO;

    [self.view addSubview:self.statusLabel];
    [self.view addSubview:btnRow];
    [self.view addSubview:self.consoleView];
    [self.view addSubview:cmdRow];

    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [self.statusLabel.topAnchor constraintEqualToAnchor:safe.topAnchor constant:8],
        [self.statusLabel.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:12],
        [self.statusLabel.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-12],

        [btnRow.topAnchor constraintEqualToAnchor:self.statusLabel.bottomAnchor constant:6],
        [btnRow.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:12],
        [btnRow.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-12],

        [cmdRow.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:12],
        [cmdRow.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-12],
        [cmdRow.bottomAnchor constraintEqualToAnchor:self.view.keyboardLayoutGuide.topAnchor constant:-8],

        [self.consoleView.topAnchor constraintEqualToAnchor:btnRow.bottomAnchor constant:8],
        [self.consoleView.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:12],
        [self.consoleView.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-12],
        [self.consoleView.bottomAnchor constraintEqualToAnchor:cmdRow.topAnchor constant:-8],
    ]];
}

- (void)refreshStatus {
    self.statusLabel.text = self.overlay.isActive
        ? [NSString stringWithFormat:@"Overlay ACTIVE | win=0x%llx | layers=%lu",
           self.overlay.windowAddr, (unsigned long)self.overlay.layerCount]
        : @"Overlay INACTIVE";
}

- (void)appendOutput:(NSString *)text {
    if (text.length == 0) return;
    NSString *existing = self.consoleView.text ?: @"";
    self.consoleView.text = existing.length > 0
        ? [NSString stringWithFormat:@"%@\n%@", existing, text]
        : text;
    if (self.consoleView.text.length > 0) {
        [self.consoleView scrollRangeToVisible:NSMakeRange(self.consoleView.text.length - 1, 1)];
    }
}

- (NSString *)helpText {
    return @"Commands:\n"
           @"  start                          Init KRW + attach SpringBoard overlay\n"
           @"  demo                           Draw sample box, line, and text\n"
           @"  box <x> <y> <w> <h>            Draw green box\n"
           @"  rect <x> <y> <w> <h>           Draw filled red rect\n"
           @"  line <x1> <y1> <x2> <y2>       Draw cyan line\n"
           @"  text <x> <y> <size> <msg...>   Draw yellow text label\n"
           @"  stress [n]                     Animate n HUD nodes at 60fps (default 25, max 50)\n"
           @"  rot <0|1|2|3|portrait|left|right> Rotate overlay for portrait/landscape\n"
           @"  clear                          Remove all drawn layers\n"
           @"  stop                           Tear down overlay & RemoteCall\n";
}

- (NSString *)executeCommand:(NSString *)commandLine {
    NSString *trimmed = [commandLine stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (trimmed.length == 0) return @"";

    NSArray<NSString *> *rawParts = [trimmed componentsSeparatedByCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
    NSMutableArray<NSString *> *args = [NSMutableArray array];
    for (NSString *p in rawParts) {
        if (p.length > 0) [args addObject:p];
    }
    if (args.count == 0) return @"";

    NSString *cmd = args[0].lowercaseString;
    NSError *err = nil;

    if ([cmd isEqualToString:@"help"] || [cmd isEqualToString:@"?"]) {
        return [self helpText];
    }

    if ([cmd isEqualToString:@"start"]) {
        if (![self.overlay startSessionWithError:&err]) {
            return [NSString stringWithFormat:@"[!] start failed: %@", err.localizedDescription];
        }
        return [NSString stringWithFormat:@"[+] SpringBoard overlay ready (win=0x%llx, layer=0x%llx)",
                self.overlay.windowAddr, self.overlay.rootLayerAddr];
    }

    if ([cmd isEqualToString:@"stop"]) {
        [self stopStressLoop];
        [self.overlay stopSession];
        return @"[+] Overlay stopped & RemoteCall destroyed";
    }

    if ([cmd isEqualToString:@"clear"]) {
        [self stopStressLoop];
        [self.overlay clearAll];
        return @"[+] Cleared all overlay layers";
    }

    if ([cmd isEqualToString:@"rot"]) {
        if (args.count < 2) return @"[!] Usage: rot <0|1|2|3|portrait|left|right>";
        NSString *arg = args[1].lowercaseString;
        SBOOrientation o = SBOOrientationPortrait;
        if ([arg isEqualToString:@"left"] || [arg isEqualToString:@"1"]) o = SBOOrientationLandscapeLeft;
        else if ([arg isEqualToString:@"right"] || [arg isEqualToString:@"2"]) o = SBOOrientationLandscapeRight;
        else if ([arg isEqualToString:@"upside"] || [arg isEqualToString:@"3"]) o = SBOOrientationUpsideDown;
        self.overlay.orientation = o;
        if (self.stressTimer) {
            self.stressBounds = (CGRect){CGPointZero, self.overlay.activeScreenSize};
        }
        CGSize sz = self.overlay.activeScreenSize;
        return [NSString stringWithFormat:@"[+] Orientation=%u (canvas %.0fx%.0f)", o, sz.width, sz.height];
    }

    if ([cmd isEqualToString:@"demo"]) {
        CGSize sz = self.overlay.activeScreenSize;
        CGFloat cx = sz.width * 0.5;
        CGFloat cy = sz.height * 0.45;
        BOOL ok = [self.overlay drawBoxAtRect:CGRectMake(cx - 70, cy - 90, 140, 180)
                                  strokeColor:[UIColor greenColor]
                                    lineWidth:2.5
                                        error:&err];
        if (ok) {
            ok = [self.overlay drawLineFrom:CGPointMake(cx, 0)
                                         to:CGPointMake(cx, cy - 90)
                                      color:[UIColor cyanColor]
                                  lineWidth:1.5
                                      error:&err];
        }
        if (ok) {
            ok = [self.overlay drawText:@"Terminus SBO [ACTIVE]"
                                atPoint:CGPointMake(cx - 85, cy - 118)
                               fontSize:16.0
                                  color:[UIColor yellowColor]
                                  error:&err];
        }
        return ok ? @"[+] Drew demo box + line + text on SpringBoard"
                  : [NSString stringWithFormat:@"[!] demo failed: %@", err.localizedDescription];
    }

    if ([cmd isEqualToString:@"box"]) {
        if (args.count < 5) return @"[!] Usage: box <x> <y> <w> <h>";
        CGRect rect = CGRectMake([args[1] doubleValue], [args[2] doubleValue],
                                 [args[3] doubleValue], [args[4] doubleValue]);
        BOOL ok = [self.overlay drawBoxAtRect:rect strokeColor:[UIColor greenColor] lineWidth:2.0 error:&err];
        return ok ? [NSString stringWithFormat:@"[+] Box @ (%.0f, %.0f, %.0f, %.0f)", rect.origin.x, rect.origin.y, rect.size.width, rect.size.height]
                  : [NSString stringWithFormat:@"[!] box failed: %@", err.localizedDescription];
    }

    if ([cmd isEqualToString:@"rect"]) {
        if (args.count < 5) return @"[!] Usage: rect <x> <y> <w> <h>";
        CGRect rect = CGRectMake([args[1] doubleValue], [args[2] doubleValue],
                                 [args[3] doubleValue], [args[4] doubleValue]);
        BOOL ok = [self.overlay drawFillRect:rect color:[UIColor colorWithRed:1 green:0.2 blue:0.2 alpha:0.65] error:&err];
        return ok ? [NSString stringWithFormat:@"[+] FillRect @ (%.0f, %.0f, %.0f, %.0f)", rect.origin.x, rect.origin.y, rect.size.width, rect.size.height]
                  : [NSString stringWithFormat:@"[!] rect failed: %@", err.localizedDescription];
    }

    if ([cmd isEqualToString:@"stress"]) {
        if (!self.overlay.isActive) {
            return @"[!] stress failed: Overlay is not active. Run 'start' first.";
        }
        if (self.stressTimer && args.count == 1) {
            [self stopStressLoop];
            [self.overlay clearAll];
            return @"[+] Stopped animated stress loop";
        }
        int n = (args.count >= 2) ? [args[1] intValue] : 25;
        if (n < 1) n = 1;
        if (n > 50) n = 50;
        self.stressCount = n;
        [self startStressLoop];
        return [NSString stringWithFormat:@"[+] Started 60fps animated %d-node stress loop (%d cmds/frame; run 'stress' or 'clear' to stop)", n, n * 5];
    }

    if ([cmd isEqualToString:@"line"]) {
        if (args.count < 5) return @"[!] Usage: line <x1> <y1> <x2> <y2>";
        CGPoint p1 = CGPointMake([args[1] doubleValue], [args[2] doubleValue]);
        CGPoint p2 = CGPointMake([args[3] doubleValue], [args[4] doubleValue]);
        BOOL ok = [self.overlay drawLineFrom:p1 to:p2 color:[UIColor cyanColor] lineWidth:2.0 error:&err];
        return ok ? [NSString stringWithFormat:@"[+] Line (%.0f, %.0f) -> (%.0f, %.0f)", p1.x, p1.y, p2.x, p2.y]
                  : [NSString stringWithFormat:@"[!] line failed: %@", err.localizedDescription];
    }

    if ([cmd isEqualToString:@"text"]) {
        if (args.count < 5) return @"[!] Usage: text <x> <y> <size> <message...>";
        CGPoint pt = CGPointMake([args[1] doubleValue], [args[2] doubleValue]);
        CGFloat sz = [args[3] doubleValue];
        NSString *msg = [[args subarrayWithRange:NSMakeRange(4, args.count - 4)] componentsJoinedByString:@" "];
        BOOL ok = [self.overlay drawText:msg atPoint:pt fontSize:sz color:[UIColor yellowColor] error:&err];
        return ok ? [NSString stringWithFormat:@"[+] Text '%@' @ (%.0f, %.0f)", msg, pt.x, pt.y]
                  : [NSString stringWithFormat:@"[!] text failed: %@", err.localizedDescription];
    }

    return [NSString stringWithFormat:@"[!] Unknown command '%@'. Type 'help'.", cmd];
}

- (void)startStressLoop {
    dispatch_async(dispatch_get_main_queue(), ^{
        [self.stressTimer invalidate];
        self.stressPhase = 0.0;
        self.stressBounds = (CGRect){CGPointZero, self.overlay.activeScreenSize};
        self.stressTimer = [NSTimer scheduledTimerWithTimeInterval:(1.0 / 60.0)
                                                            target:self
                                                          selector:@selector(onStressTick)
                                                          userInfo:nil
                                                           repeats:YES];
        [[NSRunLoop mainRunLoop] addTimer:self.stressTimer forMode:NSRunLoopCommonModes];
    });
}

- (void)stopStressLoop {
    if ([NSThread isMainThread]) {
        [self.stressTimer invalidate];
        self.stressTimer = nil;
    } else {
        dispatch_sync(dispatch_get_main_queue(), ^{
            [self.stressTimer invalidate];
            self.stressTimer = nil;
        });
    }
}

- (void)onStressTick {
    if (!self.overlay.isActive) {
        [self stopStressLoop];
        return;
    }
    self.stressPhase += 0.04;
    float scrW = (float)self.stressBounds.size.width;
    float scrH = (float)self.stressBounds.size.height;
    float w = 30.0f, h = 30.0f;
    SBODrawCmd cmds[250];
    uint32_t idx = 0;

    int total = self.stressCount > 0 ? self.stressCount : 25;
    for (int i = 0; i < total; i++) {
        int col = i % 10;
        int row = i / 10;
        double a = self.stressPhase + i * 0.37;
        float baseX = 20.0f + col * ((scrW - 60.0f) / 9.0f);
        float baseY = 95.0f + row * ((scrH - 220.0f) / 4.5f);
        float x = baseX + (float)(sin(a) * 18.0);
        float y = baseY + (float)(cos(a * 1.3) * 24.0);
        float ratio = 0.2f + 0.8f * (float)(0.5 + 0.5 * sin(a * 0.7));

        uint32_t boxColor = (i % 2 == 0) ? 0xFF9500FFu : 0x34C759FFu;
        SBOPushBox(cmds, &idx, x, y, w, h, boxColor, 1.5f);
        SBOPushLine(cmds, &idx, baseX + w * 0.5f, baseY + h * 0.5f, x + w * 0.5f, y + h * 0.5f, 0x00FFFFFFu, 1.0f);
        SBOPushFillRect(cmds, &idx, x, y + h + 3.0f, w, 3.0f, 0x000000B3u);
        SBOPushFillRect(cmds, &idx, x, y + h + 3.0f, w * ratio, 3.0f, 0x34C759FFu);

        char label[16];
        snprintf(label, sizeof(label), "N%02d", i + 1);
        SBOPushText(cmds, &idx, x, y - 13.0f, 10.0f, 0xFFD60AFFu, label);
    }

    [self.overlay submitCommands:cmds count:idx error:nil];
}

- (void)runAsyncCommand:(NSString *)cmd {
    [self appendOutput:[NSString stringWithFormat:@"> %@", cmd]];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSString *res = [self executeCommand:cmd];
        dispatch_async(dispatch_get_main_queue(), ^{
            [self appendOutput:res];
            [self refreshStatus];
        });
    });
}

- (void)onStart { [self runAsyncCommand:@"start"]; }
- (void)onDemo  { [self runAsyncCommand:@"demo"]; }
- (void)onClear { [self runAsyncCommand:@"clear"]; }
- (void)onStop  { [self runAsyncCommand:@"stop"]; }

- (void)onRunCommand {
    NSString *cmd = self.cmdField.text;
    if (cmd.length == 0) return;
    self.cmdField.text = @"";
    [self runAsyncCommand:cmd];
}

- (BOOL)textFieldShouldReturn:(UITextField *)textField {
    [self onRunCommand];
    return YES;
}

@end
