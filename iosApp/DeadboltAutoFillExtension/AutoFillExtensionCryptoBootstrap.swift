import DeadboltAutoFillCore
import Foundation

/// Registers native Swift CryptoKit / libargon2 / Monocypher bridges directly onto
/// `IosCryptoBridge` inside the headless `DeadboltAutoFillCore` framework.
enum AutoFillExtensionCryptoBootstrap {
    private static let lock = NSLock()
    private static var registered = false
    private static let cryptoDelegate = IosNativeCryptoDelegate()

    static func registerIfNeeded() {
        lock.lock()
        defer { lock.unlock() }
        guard !registered else { return }
        IosCryptoBridge.shared.registerCrypto(crypto: cryptoDelegate)
        registered = true
    }
}
