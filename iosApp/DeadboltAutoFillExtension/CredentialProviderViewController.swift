import AuthenticationServices
import DeadboltAutoFillCore
import SwiftUI
import UIKit

/// Fail-closed iOS AutoFill Credential Provider (`ASCredentialProviderViewController`).
///
/// Security invariants:
/// - `provideCredentialWithoutUserInteraction(for:)` ALWAYS cancels with
///   `ASExtensionError.userInteractionRequired`.
/// - Decrypted `IosAutoFillSession` is wiped immediately on fill, cancel, backgrounding,
///   protected data unavailability, and `deinit`.
final class CredentialProviderViewController: ASCredentialProviderViewController {

    private var sessionModel: AutoFillExtensionSessionModel?
    private var lifecycleObservers: [NSObjectProtocol] = []

    override func viewDidLoad() {
        super.viewDidLoad()
        AutoFillExtensionCryptoBootstrap.registerIfNeeded()
        registerLifecycleObservers()
    }

    deinit {
        for observer in lifecycleObservers {
            NotificationCenter.default.removeObserver(observer)
        }
        sessionModel?.closeSession()
    }

    override func provideCredentialWithoutUserInteraction(for credentialIdentity: ASPasswordCredentialIdentity) {
        // Strict fail-closed policy: never release credentials silently without interactive auth.
        extensionContext.cancelRequest(
            withError: NSError(
                domain: ASExtensionErrorDomain,
                code: ASExtensionError.userInteractionRequired.rawValue
            )
        )
    }

    @available(iOSApplicationExtension 17.0, *)
    override func provideCredentialWithoutUserInteraction(for credentialRequest: ASCredentialRequest) {
        // Strict fail-closed policy: never release credentials silently without interactive auth.
        extensionContext.cancelRequest(
            withError: NSError(
                domain: ASExtensionErrorDomain,
                code: ASExtensionError.userInteractionRequired.rawValue
            )
        )
    }

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        let domain = extractPrimaryDomain(from: serviceIdentifiers)
        presentAutoFillUi(serviceDomain: domain, preselectedEntryUuidHex: nil)
    }

    override func prepareInterfaceToProvideCredential(for credentialIdentity: ASPasswordCredentialIdentity) {
        let domain = extractPrimaryDomain(from: [credentialIdentity.serviceIdentifier])
        presentAutoFillUi(serviceDomain: domain, preselectedEntryUuidHex: credentialIdentity.recordIdentifier)
    }

    @available(iOSApplicationExtension 17.0, *)
    override func prepareInterfaceToProvideCredential(for credentialRequest: ASCredentialRequest) {
        let identity = credentialRequest.credentialIdentity
        let domain = extractPrimaryDomain(from: [identity.serviceIdentifier])
        presentAutoFillUi(serviceDomain: domain, preselectedEntryUuidHex: identity.recordIdentifier)
    }

    private func presentAutoFillUi(serviceDomain: String?, preselectedEntryUuidHex: String?) {
        AutoFillExtensionCryptoBootstrap.registerIfNeeded()
        sessionModel?.closeSession()
        children.forEach { child in
            child.willMove(toParent: nil)
            child.view.removeFromSuperview()
            child.removeFromParent()
        }

        let model = AutoFillExtensionSessionModel(
            serviceDomain: serviceDomain,
            preselectedEntryUuidHex: preselectedEntryUuidHex,
            onCompleteCredential: { [weak self] username, password in
                let credential = ASPasswordCredential(user: username, password: password)
                self?.extensionContext.completeRequest(
                    withSelectedCredential: credential,
                    completionHandler: nil
                )
            },
            onCancel: { [weak self] in
                self?.extensionContext.cancelRequest(
                    withError: NSError(
                        domain: ASExtensionErrorDomain,
                        code: ASExtensionError.userCanceled.rawValue
                    )
                )
            }
        )
        self.sessionModel = model

        let host = UIHostingController(
            rootView: AutoFillExtensionView(model: model, serviceDomain: serviceDomain)
        )
        addChild(host)
        host.view.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(host.view)
        NSLayoutConstraint.activate([
            host.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            host.view.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            host.view.topAnchor.constraint(equalTo: view.topAnchor),
            host.view.bottomAnchor.constraint(equalTo: view.bottomAnchor)
        ])
        host.didMove(toParent: self)
    }

    private func extractPrimaryDomain(from serviceIdentifiers: [ASCredentialServiceIdentifier]) -> String? {
        for service in serviceIdentifiers {
            if let host = IosAutoFillVaultEngine.shared.extractHost(rawUrlOrDomain: service.identifier) {
                return host
            }
        }
        return serviceIdentifiers.first?.identifier
    }

    private func registerLifecycleObservers() {
        let nc = NotificationCenter.default
        let names: [Notification.Name] = [
            UIApplication.willResignActiveNotification,
            UIApplication.didEnterBackgroundNotification,
            UIApplication.protectedDataWillBecomeUnavailableNotification
        ]
        lifecycleObservers = names.map { name in
            nc.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                self?.sessionModel?.closeSession()
            }
        }
    }
}
