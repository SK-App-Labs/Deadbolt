import AuthenticationServices
import DeadboltAutoFillCore
import Foundation
import SwiftUI
import UIKit

enum AutoFillStoragePaths {
    static let appGroupId = "group.com.skal.deadbolt"
    static let vaultFileName = "deadbolt.kdbx"
    static let biometricDekFileName = "biometric_dek.bin"

    static var sharedDeadboltDirectory: URL? {
        FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: appGroupId)?
            .appendingPathComponent("Deadbolt", isDirectory: true)
    }

    static var vaultFileUrl: URL? {
        sharedDeadboltDirectory?.appendingPathComponent(vaultFileName, isDirectory: false)
    }

    static var biometricDekUrl: URL? {
        sharedDeadboltDirectory?.appendingPathComponent(biometricDekFileName, isDirectory: false)
    }
}

final class AutoFillExtensionSessionModel: ObservableObject {
    @Published var isUnlocked = false
    @Published var isBusy = false
    @Published var errorMessage: String?
    @Published var kdfMemoryErrorMessage: String?
    @Published var vaultExists = false
    @Published var biometricAvailable = false
    @Published var searchQuery = ""
    @Published var suggestedCandidates: [IosAutoFillCandidate] = []
    @Published var allCandidates: [IosAutoFillCandidate] = []

    private var session: IosAutoFillSession?
    private var sessionGeneration: UInt64 = 0
    private let serviceDomain: String?
    private let preselectedEntryUuidHex: String?
    private let onCompleteCredential: (String, String) -> Void
    private let onCancel: () -> Void
    private var didAutoPromptBiometrics = false

    init(
        serviceDomain: String?,
        preselectedEntryUuidHex: String?,
        onCompleteCredential: @escaping (String, String) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.serviceDomain = serviceDomain
        self.preselectedEntryUuidHex = preselectedEntryUuidHex
        self.onCompleteCredential = onCompleteCredential
        self.onCancel = onCancel
        inspectStorageAndKdf()
    }

    deinit {
        closeSession()
    }

    func inspectStorageAndKdf() {
        guard let vaultUrl = AutoFillStoragePaths.vaultFileUrl,
              FileManager.default.fileExists(atPath: vaultUrl.path),
              let kdbxData = try? Data(contentsOf: vaultUrl, options: [.mappedIfSafe]) else {
            vaultExists = false
            biometricAvailable = false
            return
        }

        vaultExists = true
        let memoryKiB = Int(IosAutoFillVaultEngine.shared.inspectKdfMemoryKiB(kdbxData: kdbxData))
        let maxKiB = Int(IosAutoFillVaultEngine.shared.MAX_EXTENSION_KDF_MEMORY_KIB)
        if memoryKiB < 0 {
            kdfMemoryErrorMessage = "Vault file in shared container could not be parsed as KDBX 4."
        } else if memoryKiB > maxKiB {
            let reqMiB = (memoryKiB + 1023) / 1024
            let maxMiB = maxKiB / 1024
            kdfMemoryErrorMessage =
                "Vault Argon2id memory (\(reqMiB) MiB) exceeds the iOS AutoFill Extension limit (\(maxMiB) MiB). " +
                "Lower Argon2 RAM to \(maxMiB) MiB or less in Deadbolt Settings -> Encryption & KDF Settings."
        } else {
            kdfMemoryErrorMessage = nil
        }

        if let bioUrl = AutoFillStoragePaths.biometricDekUrl,
           FileManager.default.fileExists(atPath: bioUrl.path),
           DeadboltExtensionBiometricUnwrapper.canEvaluateBiometrics(),
           kdfMemoryErrorMessage == nil {
            biometricAvailable = true
        } else {
            biometricAvailable = false
        }
    }

    func triggerInitialBiometricIfEligible() {
        guard !didAutoPromptBiometrics, biometricAvailable, !isUnlocked, !isBusy else { return }
        didAutoPromptBiometrics = true
        unlockWithBiometrics()
    }

    func unlockWithBiometrics() {
        guard !isBusy, kdfMemoryErrorMessage == nil else { return }
        guard let vaultUrl = AutoFillStoragePaths.vaultFileUrl,
              let bioUrl = AutoFillStoragePaths.biometricDekUrl,
              let kdbxData = try? Data(contentsOf: vaultUrl, options: [.mappedIfSafe]),
              let blobData = try? Data(contentsOf: bioUrl) else {
            errorMessage = "Biometric unlock data is unavailable."
            return
        }

        isBusy = true
        errorMessage = nil
        let expectedGen = sessionGeneration

        DeadboltExtensionBiometricUnwrapper.unwrapCompositeKey(
            blobData: blobData,
            reason: "Authenticate to unlock Deadbolt AutoFill"
        ) { [weak self] outcome in
            DispatchQueue.main.async {
                guard let self else {
                    if case .success(let compositeKeyData) = outcome {
                        crypto_wipe(compositeKeyData.mutableBytes, compositeKeyData.length)
                    }
                    return
                }
                guard self.sessionGeneration == expectedGen else {
                    if case .success(let compositeKeyData) = outcome {
                        crypto_wipe(compositeKeyData.mutableBytes, compositeKeyData.length)
                    }
                    self.isBusy = false
                    return
                }
                switch outcome {
                case .success(let compositeKeyData):
                    DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                        defer {
                            crypto_wipe(compositeKeyData.mutableBytes, compositeKeyData.length)
                        }
                        let res = IosAutoFillVaultEngine.shared.openWithBiometricCompositeKey(
                            kdbxData: kdbxData,
                            compositeKeyData: compositeKeyData
                        )
                        DispatchQueue.main.async {
                            guard let self else {
                                (res as? IosAutoFillOpenResult.Success)?.session.close()
                                return
                            }
                            self.handleOpenResult(res, expectedGeneration: expectedGen)
                        }
                    }
                case .cancelled:
                    self.isBusy = false
                case .keyInvalidated:
                    self.isBusy = false
                    self.biometricAvailable = false
                    self.errorMessage = "Biometric key changed or invalidated. Unlock with Master Password."
                case .lockout:
                    self.isBusy = false
                    self.errorMessage = "Biometry locked out. Unlock with Master Password."
                case .unavailable(let reason):
                    self.isBusy = false
                    self.biometricAvailable = false
                    self.errorMessage = reason
                case .corruptBlob:
                    self.isBusy = false
                    self.biometricAvailable = false
                    self.errorMessage = "Biometric key blob is corrupted. Unlock with Master Password."
                case .error(let message):
                    self.isBusy = false
                    self.errorMessage = message
                }
            }
        }
    }

    func unlockWithMasterPassword(_ passwordInput: String) {
        guard !isBusy, kdfMemoryErrorMessage == nil else { return }
        guard let vaultUrl = AutoFillStoragePaths.vaultFileUrl,
              let kdbxData = try? Data(contentsOf: vaultUrl, options: [.mappedIfSafe]) else {
            errorMessage = "Encrypted vault file not found."
            return
        }

        isBusy = true
        errorMessage = nil
        let expectedGen = sessionGeneration

        var utf8 = Array(passwordInput.utf8)
        let pwData = NSMutableData(bytes: &utf8, length: utf8.count)
        utf8.withUnsafeMutableBytes { buf in
            if let base = buf.baseAddress { crypto_wipe(base, buf.count) }
        }

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            defer {
                crypto_wipe(pwData.mutableBytes, pwData.length)
            }
            let res = IosAutoFillVaultEngine.shared.openWithMasterPassword(
                kdbxData: kdbxData,
                masterPasswordData: pwData,
                keyFileData: nil
            )
            DispatchQueue.main.async {
                guard let self else {
                    (res as? IosAutoFillOpenResult.Success)?.session.close()
                    return
                }
                self.handleOpenResult(res, expectedGeneration: expectedGen)
            }
        }
    }

    func selectCandidate(_ candidate: IosAutoFillCandidate) {
        guard let session, !session.isClosed else { return }
        let nowEpoch = Int64(Date().timeIntervalSince1970)
        guard let payload = session.readCredentialPayload(
            entryUuidHex: candidate.entryUuidHex,
            nowEpochSeconds: nowEpoch
        ) else {
            errorMessage = "Unable to read credential from unlocked vault."
            return
        }
        defer {
            payload.wipe()
            closeSession()
        }

        if let totpData = payload.totpCodeUtf8,
           totpData.length > 0,
           let totpString = String(data: totpData as Data, encoding: .utf8) {
            let expiration = Date().addingTimeInterval(30)
            UIPasteboard.general.setItems(
                [["public.utf8-plain-text": totpString]],
                options: [
                    .expirationDate: expiration,
                    .localOnly: true
                ]
            )
        }

        let passwordString = String(data: payload.passwordUtf8 as Data, encoding: .utf8) ?? ""
        onCompleteCredential(payload.username, passwordString)
    }

    func closeSession() {
        sessionGeneration &+= 1
        session?.close()
        session = nil
        isBusy = false
        isUnlocked = false
        suggestedCandidates = []
        allCandidates = []
    }

    func cancel() {
        closeSession()
        onCancel()
    }

    var filteredSuggested: [IosAutoFillCandidate] {
        filterList(suggestedCandidates)
    }

    var filteredAll: [IosAutoFillCandidate] {
        let suggestedIds = Set(suggestedCandidates.map(\.entryUuidHex))
        return filterList(allCandidates.filter { !suggestedIds.contains($0.entryUuidHex) })
    }

    private func filterList(_ items: [IosAutoFillCandidate]) -> [IosAutoFillCandidate] {
        let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return items }
        return items.filter {
            $0.title.lowercased().contains(q) ||
                $0.username.lowercased().contains(q) ||
                $0.url.lowercased().contains(q)
        }
    }

    private func handleOpenResult(_ result: IosAutoFillOpenResult, expectedGeneration: UInt64) {
        guard sessionGeneration == expectedGeneration else {
            (result as? IosAutoFillOpenResult.Success)?.session.close()
            return
        }
        isBusy = false
        switch result {
        case let success as IosAutoFillOpenResult.Success:
            let opened = success.session
            self.session = opened
            self.suggestedCandidates = opened.findCandidates(serviceDomain: serviceDomain)
            self.allCandidates = opened.listAllActiveEntries()
            self.isUnlocked = true
            self.errorMessage = nil

            if let targetId = preselectedEntryUuidHex,
               let preselected = (suggestedCandidates + allCandidates).first(where: { $0.entryUuidHex == targetId }) {
                selectCandidate(preselected)
            }

        case is IosAutoFillOpenResult.WrongCredentials:
            errorMessage = "Incorrect Master Password."

        case let kdfTooHigh as IosAutoFillOpenResult.KdfMemoryTooHigh:
            kdfMemoryErrorMessage =
                "Vault Argon2id memory (\(kdfTooHigh.requiredMemoryMiB) MiB) exceeds the \(kdfTooHigh.maxSupportedMiB) MiB AutoFill Extension limit."

        case let corrupted as IosAutoFillOpenResult.CorruptedVault:
            errorMessage = corrupted.message

        default:
            errorMessage = "Unable to unlock vault."
        }
    }
}

struct AutoFillExtensionView: View {
    @ObservedObject var model: AutoFillExtensionSessionModel
    let serviceDomain: String?

    @State private var passwordInput = ""

    var body: some View {
        NavigationView {
            Group {
                if model.isUnlocked {
                    unlockedListView
                } else {
                    lockedUnlockView
                }
            }
            .navigationTitle(model.isUnlocked ? "Select Login" : "Deadbolt AutoFill")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") {
                        passwordInput = ""
                        model.cancel()
                    }
                }
                if model.isUnlocked {
                    ToolbarItem(placement: .primaryAction) {
                        Button("Lock") {
                            model.closeSession()
                        }
                    }
                }
            }
        }
        .onAppear {
            model.triggerInitialBiometricIfEligible()
        }
    }

    private var lockedUnlockView: some View {
        ScrollView {
            VStack(spacing: 20) {
                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 48, weight: .semibold))
                    .foregroundStyle(.tint)
                    .padding(.top, 16)

                if let domain = serviceDomain, !domain.isEmpty {
                    Text("Fill credentials for \(domain)")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }

                if !model.vaultExists {
                    Text("No encrypted vault found. Open Deadbolt to create or import a vault first.")
                        .font(.callout)
                        .multilineTextAlignment(.center)
                        .foregroundStyle(.secondary)
                        .padding()
                } else if let kdfError = model.kdfMemoryErrorMessage {
                    Text(kdfError)
                        .font(.callout)
                        .multilineTextAlignment(.center)
                        .foregroundStyle(.orange)
                        .padding()
                        .background(Color.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 12))
                } else {
                    if model.biometricAvailable {
                        Button {
                            model.unlockWithBiometrics()
                        } label: {
                            Label("Unlock with Face ID / Touch ID", systemImage: "faceid")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(model.isBusy)
                    }

                    VStack(alignment: .leading, spacing: 10) {
                        SecureField("Master Password", text: $passwordInput)
                            .textFieldStyle(.roundedBorder)
                            .textContentType(.password)
                            .submitLabel(.go)
                            .onSubmit {
                                submitPassword()
                            }

                        Button {
                            submitPassword()
                        } label: {
                            if model.isBusy {
                                ProgressView()
                                    .frame(maxWidth: .infinity)
                            } else {
                                Text("Unlock Vault")
                                    .frame(maxWidth: .infinity)
                            }
                        }
                        .buttonStyle(.bordered)
                        .disabled(passwordInput.isEmpty || model.isBusy)
                    }
                }

                if let err = model.errorMessage {
                    Text(err)
                        .font(.footnote)
                        .foregroundStyle(.red)
                        .multilineTextAlignment(.center)
                }
            }
            .padding()
        }
    }

    private var unlockedListView: some View {
        List {
            if !model.filteredSuggested.isEmpty {
                Section(header: Text(serviceDomain.map { "Matches for \($0)" } ?? "Suggested")) {
                    ForEach(model.filteredSuggested, id: \.entryUuidHex) { candidate in
                        candidateRow(candidate)
                    }
                }
            }

            Section(header: Text("All Vault Entries")) {
                if model.filteredAll.isEmpty && model.filteredSuggested.isEmpty {
                    Text("No matching entries found.")
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(model.filteredAll, id: \.entryUuidHex) { candidate in
                        candidateRow(candidate)
                    }
                }
            }
        }
        .searchable(text: $model.searchQuery, prompt: "Search entries")
    }

    private func candidateRow(_ candidate: IosAutoFillCandidate) -> some View {
        Button {
            model.selectCandidate(candidate)
        } label: {
            HStack {
                VStack(alignment: .leading, spacing: 3) {
                    Text(candidate.title)
                        .font(.headline)
                        .foregroundStyle(.primary)
                    if !candidate.username.isEmpty {
                        Text(candidate.username)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                }
                Spacer()
                if candidate.hasTotp {
                    Text("2FA")
                        .font(.caption2.weight(.semibold))
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.accentColor.opacity(0.15), in: Capsule())
                }
            }
        }
    }

    private func submitPassword() {
        guard !passwordInput.isEmpty, !model.isBusy else { return }
        let captured = passwordInput
        passwordInput = ""
        model.unlockWithMasterPassword(captured)
    }
}
