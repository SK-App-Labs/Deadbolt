import Foundation
import Shared

/// Registers all native iOS cryptographic, QuickType, and platform bridges before Compose / KMP DI starts.
enum DeadboltIosBootstrap {
    private static let lock = NSLock()
    private static var registered = false

    private static let cryptoDelegate = IosNativeCryptoDelegate()
    private static let biometricDelegate = IosSecureEnclaveBiometricDelegate()
    private static let documentDelegate = IosDocumentPickerDelegateImpl()
    private static let emergencyPdfDelegate = IosEmergencyKitPdfDelegateImpl()
    private static let quickTypeDelegate = DeadboltQuickTypeSyncDelegateImpl()

    static func registerAllBridges() {
        lock.lock()
        defer { lock.unlock() }
        guard !registered else { return }

        DeadboltIosBridgeRegistry.shared.register(
            crypto: cryptoDelegate,
            biometrics: biometricDelegate,
            documents: documentDelegate,
            emergencyPdf: emergencyPdfDelegate
        )
        DeadboltQuickTypeBridgeRegistry.shared.register(delegate: quickTypeDelegate)
        registered = true
    }
}
