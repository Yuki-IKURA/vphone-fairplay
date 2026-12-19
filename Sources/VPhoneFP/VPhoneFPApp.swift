import AppKit
import SwiftUI

@main
struct VPhoneFPApp: App {
    @StateObject private var model = AppModel()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(model)
        }
        .windowStyle(.hiddenTitleBar)
        .windowResizability(.contentMinSize)
        .defaultSize(width: 1080, height: 780)
        .commands {
            CommandGroup(replacing: .newItem) {}
            CommandGroup(replacing: .appInfo) {
                Button("关于 VPhone FairPlay") {
                    NSApp.orderFrontStandardAboutPanel(options: [
                        .applicationName: "VPhone FairPlay",
                        .applicationVersion: "vfp 0.1.0",
                        .credits: NSAttributedString(
                            string: "Mac 本地 FairPlay 授权模型离线解密\n恢复内核：UnfairPlay (MIT)，commit ff1743a2983a",
                            attributes: [.font: NSFont.systemFont(ofSize: 11)]
                        ),
                    ])
                }
            }
        }
    }
}
