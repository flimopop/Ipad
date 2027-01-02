#import "AppDelegate.h"
#import "../ESP/FortESPEngine.h"
#import "../Overlay/CMIKeepAlive.h"
#import "../Overlay/SBOOverlayController.h"
#import "../TaskRop/RemoteCall.h"
#import "../kexploit/kernel_session.h"
#import "../kexploit/terminus_duo_selftest.h"

int procmgr_task_thread_count_offset(void) {
    return -1;
}

static void sbo_teardown_safely(void) {
    [[FortESPEngine sharedEngine] stop];
    [CMIKeepAlive setEnabled:NO];
    [[SBOOverlayController sharedController] stopSession];
    if (TerminusDuoRemoteCallSupported()) {
        if (TerminusDuoGeneralSessionActive()) {
            TerminusDuoGeneralSessionStop();
        }
    } else {
        destroy_remote_call();
    }
    if (kernel_session_ready() || kernel_session_active()) {
        kernel_session_shutdown();
    }
}

@implementation AppDelegate

- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
    // iPad14,6 / 24A446 is allowlisted in this fork; keep the experimental flag
    // set as a fallback for builds that route through TerminusExperimentalEntry.
    [[NSUserDefaults standardUserDefaults] setBool:YES forKey:@"CyanideTerminusExperimental"];
    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(onTerminateNotification:)
                                                 name:UIApplicationWillTerminateNotification
                                               object:nil];
    return YES;
}

- (void)onTerminateNotification:(NSNotification *)note {
    sbo_teardown_safely();
}

- (void)applicationDidEnterBackground:(UIApplication *)application {
    if (![CMIKeepAlive isRunning]) {
        sbo_teardown_safely();
    }
}

- (void)applicationWillTerminate:(UIApplication *)application {
    sbo_teardown_safely();
}

- (UISceneConfiguration *)application:(UIApplication *)application
configurationForConnectingSceneSession:(UISceneSession *)connectingSceneSession
                              options:(UISceneConnectionOptions *)options {
    UISceneConfiguration *config = [[UISceneConfiguration alloc] initWithName:@"Default Configuration"
                                                                   sessionRole:connectingSceneSession.role];
    config.delegateClass = NSClassFromString(@"SceneDelegate");
    return config;
}

@end
