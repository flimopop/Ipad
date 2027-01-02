#import <UIKit/UIKit.h>
#import "AppDelegate.h"
#import <stdio.h>
#import <unistd.h>

int main(int argc, char *argv[]) {
    @autoreleasepool {
        // Capture Terminus/SBO printf diagnostics in Documents/esp_stdout.log
        // so a failed KRW bring-up can be inspected after a panic/reboot.
        NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
        if (docs.length) {
            NSString *logPath = [docs stringByAppendingPathComponent:@"esp_stdout.log"];
            FILE *fp = freopen(logPath.fileSystemRepresentation, "a", stdout);
            if (fp) {
                setvbuf(stdout, NULL, _IONBF, 0);
                dup2(fileno(stdout), STDERR_FILENO);
            }
        }
        return UIApplicationMain(argc, argv, nil, NSStringFromClass([AppDelegate class]));
    }
}
