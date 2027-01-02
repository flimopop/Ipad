#import "SceneDelegate.h"
#import "../ESP/ESPViewController.h"
#import "../ESP/FortESPEngine.h"
#import "../Overlay/SBOOverlayController.h"
#import "../Overlay/CMIKeepAlive.h"
#import "../TaskRop/RemoteCall.h"
#import "../kexploit/kernel_session.h"
#import "../kexploit/terminus_duo_selftest.h"

@implementation SceneDelegate

- (void)scene:(UIScene *)scene
willConnectToSession:(UISceneSession *)session
      options:(UISceneConnectionOptions *)options {
    if (![scene isKindOfClass:[UIWindowScene class]]) return;
    UIWindowScene *windowScene = (UIWindowScene *)scene;

    self.window = [[UIWindow alloc] initWithWindowScene:windowScene];
    ESPViewController *root = [[ESPViewController alloc] init];
    UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:root];
    self.window.rootViewController = nav;
    [self.window makeKeyAndVisible];
}

static void sbo_scene_stop_remote_call(void) {
    if (TerminusDuoRemoteCallSupported()) {
        if (TerminusDuoGeneralSessionActive()) {
            TerminusDuoGeneralSessionStop();
        }
    } else {
        destroy_remote_call();
    }
}

- (void)sceneDidEnterBackground:(UIScene *)scene {
    if (![CMIKeepAlive isRunning]) {
        [[FortESPEngine sharedEngine] stop];
        [[SBOOverlayController sharedController] stopSession];
        sbo_scene_stop_remote_call();
        if (kernel_session_ready() || kernel_session_active()) {
            kernel_session_shutdown();
        }
    }
}

- (void)sceneDidDisconnect:(UIScene *)scene {
    [[FortESPEngine sharedEngine] stop];
    [CMIKeepAlive setEnabled:NO];
    [[SBOOverlayController sharedController] stopSession];
    sbo_scene_stop_remote_call();
    if (kernel_session_ready() || kernel_session_active()) {
        kernel_session_shutdown();
    }
}

@end
