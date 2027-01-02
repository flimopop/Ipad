#import "CMIKeepAlive.h"
#import <AVFoundation/AVFoundation.h>
#import <UIKit/UIKit.h>

static AVAudioPlayer *gKeepAlivePlayer = nil;
static BOOL gKeepAliveEnabled = NO;
static BOOL gKeepAliveObserversInstalled = NO;

@implementation CMIKeepAlive

+ (NSObject *)lockObject {
    static NSObject *lock = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        lock = [NSObject new];
    });
    return lock;
}

+ (void)appendU16:(NSMutableData *)data value:(uint16_t)value {
    uint16_t le = CFSwapInt16HostToLittle(value);
    [data appendBytes:&le length:sizeof(le)];
}

+ (void)appendU32:(NSMutableData *)data value:(uint32_t)value {
    uint32_t le = CFSwapInt32HostToLittle(value);
    [data appendBytes:&le length:sizeof(le)];
}

+ (NSURL *)silentWavURL {
    NSArray<NSURL *> *caches = [[NSFileManager defaultManager] URLsForDirectory:NSCachesDirectory
                                                                      inDomains:NSUserDomainMask];
    NSURL *dir = caches.firstObject ?: [NSURL fileURLWithPath:NSTemporaryDirectory() isDirectory:YES];
    return [dir URLByAppendingPathComponent:@"cmi_keepalive_silence.wav"];
}

+ (BOOL)ensureSilentWavAtURL:(NSURL *)url {
    if ([[NSFileManager defaultManager] fileExistsAtPath:url.path]) return YES;

    const uint32_t sampleRate = 44100;
    const uint16_t channels = 1;
    const uint16_t bitsPerSample = 16;
    const uint16_t blockAlign = channels * (bitsPerSample / 8);
    const uint32_t durationSeconds = 1;
    const uint32_t dataSize = sampleRate * durationSeconds * blockAlign;
    const uint32_t byteRate = sampleRate * blockAlign;

    NSMutableData *wav = [NSMutableData dataWithCapacity:44 + dataSize];
    [wav appendBytes:"RIFF" length:4];
    [self appendU32:wav value:36 + dataSize];
    [wav appendBytes:"WAVE" length:4];
    [wav appendBytes:"fmt " length:4];
    [self appendU32:wav value:16];
    [self appendU16:wav value:1];
    [self appendU16:wav value:channels];
    [self appendU32:wav value:sampleRate];
    [self appendU32:wav value:byteRate];
    [self appendU16:wav value:blockAlign];
    [self appendU16:wav value:bitsPerSample];
    [wav appendBytes:"data" length:4];
    [self appendU32:wav value:dataSize];
    [wav appendData:[NSMutableData dataWithLength:dataSize]];

    return [wav writeToURL:url options:NSDataWritingAtomic error:nil];
}

+ (void)installObserversIfNeeded {
    if (gKeepAliveObserversInstalled) return;
    gKeepAliveObserversInstalled = YES;
    NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
    [nc addObserverForName:AVAudioSessionInterruptionNotification
                    object:nil
                     queue:[NSOperationQueue mainQueue]
                usingBlock:^(NSNotification *note) {
        NSNumber *type = note.userInfo[AVAudioSessionInterruptionTypeKey];
        if (type.unsignedIntegerValue == AVAudioSessionInterruptionTypeEnded && gKeepAliveEnabled) {
            [self setEnabled:YES];
        }
    }];
    [nc addObserverForName:AVAudioSessionMediaServicesWereResetNotification
                    object:nil
                     queue:[NSOperationQueue mainQueue]
                usingBlock:^(NSNotification *note) {
        if (gKeepAliveEnabled) {
            @synchronized ([self lockObject]) {
                [gKeepAlivePlayer stop];
                gKeepAlivePlayer = nil;
            }
            [self setEnabled:YES];
        }
    }];
}

+ (BOOL)setEnabled:(BOOL)enabled {
    @synchronized ([self lockObject]) {
        gKeepAliveEnabled = enabled;
        if (!enabled) {
            if (gKeepAlivePlayer) {
                [gKeepAlivePlayer stop];
                gKeepAlivePlayer = nil;
            }
            [[AVAudioSession sharedInstance] setActive:NO
                                           withOptions:AVAudioSessionSetActiveOptionNotifyOthersOnDeactivation
                                                 error:nil];
            return YES;
        }

        [self installObserversIfNeeded];

        NSError *error = nil;
        AVAudioSession *session = [AVAudioSession sharedInstance];
        if (![session setCategory:AVAudioSessionCategoryPlayback
                      withOptions:AVAudioSessionCategoryOptionMixWithOthers
                            error:&error]) {
            return NO;
        }
        if (![session setActive:YES error:&error]) {
            return NO;
        }

        if (!gKeepAlivePlayer) {
            NSURL *url = [self silentWavURL];
            if (![self ensureSilentWavAtURL:url]) {
                [session setActive:NO withOptions:AVAudioSessionSetActiveOptionNotifyOthersOnDeactivation error:nil];
                return NO;
            }
            AVAudioPlayer *player = [[AVAudioPlayer alloc] initWithContentsOfURL:url error:&error];
            if (!player) {
                [session setActive:NO withOptions:AVAudioSessionSetActiveOptionNotifyOthersOnDeactivation error:nil];
                return NO;
            }
            player.numberOfLoops = -1;
            player.volume = 0.0f;
            [player prepareToPlay];
            gKeepAlivePlayer = player;
        }

        if (!gKeepAlivePlayer.isPlaying) {
            return [gKeepAlivePlayer play];
        }
        return YES;
    }
}

+ (BOOL)isRunning {
    @synchronized ([self lockObject]) {
        return gKeepAliveEnabled && gKeepAlivePlayer != nil && gKeepAlivePlayer.isPlaying;
    }
}

@end
