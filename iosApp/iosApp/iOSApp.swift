import SwiftUI

@main
struct iOSApp: App {
    init() {
        DeadboltIosBootstrap.registerAllBridges()
        #if DEBUG
        IosCryptoBridgeSelfTest.runIfRequested()
        #endif
    }

    var body: some Scene {
        WindowGroup {
            ContentView()
        }
    }
}
