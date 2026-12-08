import AuthenticationServices
import Foundation
import Shared
import UIKit

/// Synchronizes strictly non-secret `(entryUuidHex, domain, username)` metadata with iOS
/// `ASCredentialIdentityStore` so Safari and native apps show QuickType password suggestions.
///
/// Security invariants:
/// - Passwords, notes, and TOTP secrets are NEVER stored in `ASCredentialIdentityStore`.
/// - Recycle Bin entries are excluded before reaching this delegate.
final class DeadboltQuickTypeSyncDelegateImpl: NSObject, SwiftQuickTypeDelegate {

    private let lock = NSLock()
    private var enabledCache = false

    func isAutoFillEnabled() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return enabledCache
    }

    func refreshAutoFillEnabled(completion: @escaping (KotlinBoolean) -> Void) {
        ASCredentialIdentityStore.shared.getState { [weak self] state in
            self?.lock.lock()
            self?.enabledCache = state.isEnabled
            self?.lock.unlock()
            completion(KotlinBoolean(bool: state.isEnabled))
        }
    }

    func openAutoFillSettings(completion: @escaping (KotlinBoolean) -> Void) {
        if #available(iOS 17.0, *) {
            Task { @MainActor in
                do {
                    try await ASSettingsHelper.openCredentialProviderAppSettings()
                    completion(KotlinBoolean(bool: true))
                } catch {
                    self.openAppSettingsFallback(completion: completion)
                }
            }
        } else {
            openAppSettingsFallback(completion: completion)
        }
    }

    func syncIdentities(
        identities: [SwiftQuickTypeIdentity],
        completion: @escaping (KotlinBoolean) -> Void
    ) {
        ASCredentialIdentityStore.shared.getState { [weak self] state in
            self?.lock.lock()
            self?.enabledCache = state.isEnabled
            self?.lock.unlock()

            guard state.isEnabled else {
                completion(KotlinBoolean(bool: false))
                return
            }

            let credentialIdentities: [ASPasswordCredentialIdentity] = identities.map { item in
                let serviceId = ASCredentialServiceIdentifier(
                    identifier: item.domain,
                    type: .domain
                )
                return ASPasswordCredentialIdentity(
                    serviceIdentifier: serviceId,
                    user: item.username,
                    recordIdentifier: item.entryUuidHex
                )
            }

            ASCredentialIdentityStore.shared.replaceCredentialIdentities(with: credentialIdentities) { success, _ in
                completion(KotlinBoolean(bool: success))
            }
        }
    }

    func clearIdentities(completion: @escaping (KotlinBoolean) -> Void) {
        ASCredentialIdentityStore.shared.removeAllCredentialIdentities { success, _ in
            completion(KotlinBoolean(bool: success))
        }
    }

    private func openAppSettingsFallback(completion: @escaping (KotlinBoolean) -> Void) {
        DispatchQueue.main.async {
            guard let url = URL(string: UIApplication.openSettingsURLString) else {
                completion(KotlinBoolean(bool: false))
                return
            }
            UIApplication.shared.open(url, options: [:]) { opened in
                completion(KotlinBoolean(bool: opened))
            }
        }
    }
}
