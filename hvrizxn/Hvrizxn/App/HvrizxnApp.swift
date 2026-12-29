import SwiftUI
import UIKit

@main
struct HvrizxnApp: App {
    @StateObject private var model = AppModel()

    init() {
        // A detached watcher invocation runs the same binary with --tc-watcher.
        // Keep it alive without telemetry or a UI.
        if ProcessInfo.processInfo.arguments.contains("--tc-watcher") {
            TCTweakCoreRunWatcherIfRequested()
            exit(0)
        }
    }

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(model)
                .preferredColorScheme(.dark)
                .onOpenURL { url in
                    model.handleIncomingURL(url)
                }
        }
    }
}

struct RootView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        ZStack {
            if model.phase == .exploit {
                ExploitView()
                    .transition(.opacity)
            } else {
                PackageManagerView()
                    .transition(.move(edge: .trailing).combined(with: .opacity))
            }
        }
        .animation(.easeInOut(duration: 0.35), value: model.phase == .exploit)
        .onAppear {
            UIApplication.shared.isIdleTimerDisabled = true
        }
        .onChange(of: scenePhase) { _, phase in
            if phase == .background {
                // Tear down the socket carrier before iOS suspends/terminates
                // the app: closing fds with the patched sockbuf still linked to
                // our page panics sbflush() in the kernel.
                if TCKernel.shared().isReady {
                    TCKernel.shared().stop()
                }
            }
        }
    }
}
