import Foundation
import LocalAuthentication
import Security
#if !AUTOFILL_EXTENSION
import Shared
#endif

/// Shared Secure Enclave Keychain access helpers used by both the main `iosApp` and
/// `DeadboltAutoFillExtension` (via `$(AppIdentifierPrefix)com.skal.deadbolt.shared`).
enum DeadboltSecureEnclaveKeychain {

    static let eciesAlgorithm: SecKeyAlgorithm = .eciesEncryptionCofactorVariableIVX963SHA256AESGCM

    private static let sharedAccessGroupSuffix = "com.skal.deadbolt.shared"

    static let sharedKeychainAccessGroup: String? = {
        if let infoPrefix = Bundle.main.object(forInfoDictionaryKey: "AppIdentifierPrefix") as? String,
           !infoPrefix.isEmpty,
           !infoPrefix.contains("$(") {
            return "\(infoPrefix)\(sharedAccessGroupSuffix)"
        }
        // Probe the real Team/AppIdentifierPrefix from the process's Keychain entitlements.
        let probeAccount = "com.skal.deadbolt.prefix.probe"
        let baseQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: probeAccount,
            kSecAttrService as String: probeAccount,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]
        var addQuery = baseQuery
        addQuery[kSecReturnAttributes as String] = true
        var result: CFTypeRef?
        var status = SecItemAdd(addQuery as CFDictionary, &result)
        if status == errSecDuplicateItem {
            var copyQuery = baseQuery
            copyQuery[kSecReturnAttributes as String] = true
            status = SecItemCopyMatching(copyQuery as CFDictionary, &result)
        }
        defer { SecItemDelete(baseQuery as CFDictionary) }

        guard status == errSecSuccess,
              let attrs = result as? [String: Any],
              let fullGroup = attrs[kSecAttrAccessGroup as String] as? String,
              let dotIdx = fullGroup.firstIndex(of: ".") else {
            return nil
        }
        let teamPrefix = String(fullGroup[...dotIdx]) // includes trailing '.'
        return "\(teamPrefix)\(sharedAccessGroupSuffix)"
    }()

    static func applicationTag(for keyAlias: String) -> Data {
        Data("com.skal.deadbolt.biometric.\(keyAlias)".utf8)
    }

    static func loadPrivateKey(tag: Data, authContext: LAContext?) -> SecKey? {
        if let accessGroup = sharedKeychainAccessGroup,
           let sharedKey = queryPrivateKey(tag: tag, authContext: authContext, accessGroup: accessGroup) {
            return sharedKey
        }
        return queryPrivateKey(tag: tag, authContext: authContext, accessGroup: nil)
    }

    static func queryPrivateKey(
        tag: Data,
        authContext: LAContext?,
        accessGroup: String?
    ) -> SecKey? {
        var query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrApplicationTag as String: tag,
            kSecReturnRef as String: true
        ]
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        if let authContext {
            query[kSecUseAuthenticationContext as String] = authContext
        }
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let keyRef = item else {
            return nil
        }
        // swiftlint:disable:next force_cast
        return (keyRef as! SecKey)
    }

    static func deletePrivateKey(keyAlias: String) {
        let tag = applicationTag(for: keyAlias)
        if let accessGroup = sharedKeychainAccessGroup {
            let sharedQuery: [String: Any] = [
                kSecClass as String: kSecClassKey,
                kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
                kSecAttrApplicationTag as String: tag,
                kSecAttrAccessGroup as String: accessGroup
            ]
            SecItemDelete(sharedQuery as CFDictionary)
        }
        let legacyQuery: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrApplicationTag as String: tag
        ]
        SecItemDelete(legacyQuery as CFDictionary)
    }
}

/// Parses `BiometricWrappedDek` (`biometric_dek.bin`) and unwraps the 32-byte composite key
/// inside `DeadboltAutoFillExtension` without pulling in `:shared` or `:core:platform`.
enum DeadboltExtensionBiometricUnwrapper {

    enum UnwrapOutcome {
        case success(NSMutableData)
        case cancelled
        case keyInvalidated
        case lockout(permanent: Bool)
        case unavailable(String)
        case corruptBlob
        case error(String)
    }

    struct ParsedBlob {
        let keyAlias: String
        let iv: Data
        let ciphertextWithTag: Data
    }

    private static let magic: [UInt8] = [0x44, 0x42, 0x42, 0x4B] // "DBBK"

    static func parseWrappedDekBlob(_ data: Data) -> ParsedBlob? {
        let minLen = 4 + 1 + 1 + 2 + 1 + 1 + 12 + 2 + 16
        guard data.count >= minLen else { return nil }
        let bytes = [UInt8](data)
        for idx in 0..<4 {
            guard bytes[idx] == magic[idx] else { return nil }
        }
        var pos = 4
        let version = bytes[pos]
        pos += 1
        guard version == 1 else { return nil }

        let tierId = bytes[pos]
        pos += 1
        guard tierId != 0 else { return nil }

        let aliasLen = (Int(bytes[pos]) << 8) | Int(bytes[pos + 1])
        pos += 2
        guard aliasLen >= 1, aliasLen <= 1024, pos + aliasLen + 1 <= bytes.count else { return nil }
        guard let keyAlias = String(bytes: bytes[pos..<(pos + aliasLen)], encoding: .utf8),
              !keyAlias.isEmpty else {
            return nil
        }
        pos += aliasLen

        let ivLen = Int(bytes[pos])
        pos += 1
        guard ivLen >= 12, ivLen <= 32, pos + ivLen + 2 <= bytes.count else { return nil }
        let iv = Data(bytes[pos..<(pos + ivLen)])
        pos += ivLen

        let ctLen = (Int(bytes[pos]) << 8) | Int(bytes[pos + 1])
        pos += 2
        guard ctLen >= 16, pos + ctLen == bytes.count else { return nil }
        let ciphertextWithTag = Data(bytes[pos..<(pos + ctLen)])

        return ParsedBlob(keyAlias: keyAlias, iv: iv, ciphertextWithTag: ciphertextWithTag)
    }

    static func canEvaluateBiometrics() -> Bool {
        let context = LAContext()
        var error: NSError?
        return context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
    }

    static func unwrapCompositeKey(
        blobData: Data,
        reason: String,
        completion: @escaping (UnwrapOutcome) -> Void
    ) {
        guard let parsed = parseWrappedDekBlob(blobData) else {
            completion(.corruptBlob)
            return
        }

        let tag = DeadboltSecureEnclaveKeychain.applicationTag(for: parsed.keyAlias)
        guard DeadboltSecureEnclaveKeychain.loadPrivateKey(tag: tag, authContext: nil) != nil else {
            completion(.keyInvalidated)
            return
        }

        let context = LAContext()
        context.localizedFallbackTitle = ""
        context.localizedReason = reason

        context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { success, evalError in
            if !success {
                if let nsError = evalError as NSError?,
                   nsError.domain == LAError.errorDomain,
                   let laCode = LAError.Code(rawValue: nsError.code) {
                    switch laCode {
                    case .userCancel, .appCancel, .systemCancel:
                        completion(.cancelled)
                    case .biometryLockout:
                        completion(.lockout(permanent: true))
                    case .biometryNotAvailable, .biometryNotEnrolled, .passcodeNotSet:
                        completion(.unavailable(nsError.localizedDescription))
                    case .invalidContext:
                        completion(.keyInvalidated)
                    default:
                        completion(.error(nsError.localizedDescription))
                    }
                } else {
                    completion(.error(evalError?.localizedDescription ?? "Biometric authentication failed."))
                }
                return
            }

            DispatchQueue.global(qos: .userInitiated).async {
                guard let privateKey = DeadboltSecureEnclaveKeychain.loadPrivateKey(tag: tag, authContext: context) else {
                    completion(.keyInvalidated)
                    return
                }

                var decError: Unmanaged<CFError>?
                guard var plainData = SecKeyCreateDecryptedData(
                    privateKey,
                    DeadboltSecureEnclaveKeychain.eciesAlgorithm,
                    parsed.ciphertextWithTag as CFData,
                    &decError
                ) as Data? else {
                    let nsErr = decError?.takeRetainedValue() as NSError?
                    if let nsErr {
                        switch OSStatus(nsErr.code) {
                        case errSecUserCanceled:
                            completion(.cancelled)
                        case errSecAuthFailed, errSecItemNotFound:
                            completion(.keyInvalidated)
                        default:
                            completion(.error(nsErr.localizedDescription))
                        }
                    } else {
                        completion(.error("Secure Enclave decryption failed."))
                    }
                    return
                }

                defer {
                    plainData.withUnsafeMutableBytes { raw in
                        if let base = raw.baseAddress { crypto_wipe(base, raw.count) }
                    }
                }

                completion(.success(NSMutableData(data: plainData)))
            }
        }
    }
}

#if !AUTOFILL_EXTENSION
/// Apple Secure Enclave + `LocalAuthentication` implementation of [SwiftBiometricDelegate].
///
/// Security invariants:
/// - P-256 EC private key generated in `kSecAttrTokenIDSecureEnclave` with
///   `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, `.biometryCurrentSet`, and shared
///   Keychain access group `$(AppIdentifierPrefix)com.skal.deadbolt.shared`.
/// - Biometry-only `LAContext` (`localizedFallbackTitle = ""`) — device passcode fallback disabled.
/// - Plaintext DEK buffers are wiped in `defer` using `crypto_wipe`.
final class IosSecureEnclaveBiometricDelegate: NSObject, SwiftBiometricDelegate {

    func checkAvailability() -> BiometricAvailability {
        let context = LAContext()
        var error: NSError?
        if context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) {
            return .ready
        }
        guard let nsError = error, nsError.domain == LAError.errorDomain,
              let code = LAError.Code(rawValue: nsError.code) else {
            return .unsupported
        }
        switch code {
        case .biometryNotAvailable:
            return .noHardware
        case .biometryNotEnrolled, .passcodeNotSet:
            return .noneEnrolled
        case .biometryLockout:
            return .hardwareUnavailable
        default:
            return .unsupported
        }
    }

    func ensureKey(keyAlias: String, preferStrongBox: Bool) -> SwiftEnsureKeyResult {
        _ = preferStrongBox // iOS uses Secure Enclave whenever hardware is available.
        let tag = DeadboltSecureEnclaveKeychain.applicationTag(for: keyAlias)

        if let sharedGroup = DeadboltSecureEnclaveKeychain.sharedKeychainAccessGroup {
            if let existingShared = DeadboltSecureEnclaveKeychain.queryPrivateKey(
                tag: tag,
                authContext: nil,
                accessGroup: sharedGroup
            ), SecKeyCopyPublicKey(existingShared) != nil {
                return SwiftEnsureKeyResult(tier: .secureEnclave, errorMessage: nil)
            }
            // Remove any legacy pre-Phase-6 key outside the shared group so extension & app share one key.
            deleteKey(keyAlias: keyAlias)
        } else if let existing = DeadboltSecureEnclaveKeychain.loadPrivateKey(tag: tag, authContext: nil),
                  SecKeyCopyPublicKey(existing) != nil {
            return SwiftEnsureKeyResult(tier: .secureEnclave, errorMessage: nil)
        }

        var aclError: Unmanaged<CFError>?
        guard let accessControl = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .biometryCurrentSet],
            &aclError
        ) else {
            let msg = (aclError?.takeRetainedValue() as Error?)?.localizedDescription
                ?? "Failed to create Secure Enclave access control."
            return SwiftEnsureKeyResult(tier: nil, errorMessage: msg)
        }

        var privateKeyAttrs: [String: Any] = [
            kSecAttrIsPermanent as String: true,
            kSecAttrApplicationTag as String: tag,
            kSecAttrAccessControl as String: accessControl
        ]
        if let accessGroup = DeadboltSecureEnclaveKeychain.sharedKeychainAccessGroup {
            privateKeyAttrs[kSecAttrAccessGroup as String] = accessGroup
        }

        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: privateKeyAttrs
        ]

        var keyError: Unmanaged<CFError>?
        guard SecKeyCreateRandomKey(attributes as CFDictionary, &keyError) != nil else {
            let msg = (keyError?.takeRetainedValue() as Error?)?.localizedDescription
                ?? "Secure Enclave key generation failed."
            return SwiftEnsureKeyResult(tier: nil, errorMessage: msg)
        }

        return SwiftEnsureKeyResult(tier: .secureEnclave, errorMessage: nil)
    }

    func promptAndEncrypt(
        keyAlias: String,
        tier: HardwareSecurityTier,
        plaintext: NSMutableData,
        title: String,
        subtitle: String?,
        negativeButtonText: String,
        completion: @escaping (SwiftBiometricOpResult) -> Void
    ) {
        _ = tier
        _ = negativeButtonText
        let reason = subtitle?.isEmpty == false ? subtitle! : title
        let context = LAContext()
        context.localizedFallbackTitle = ""

        context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { [weak self] success, evalError in
            guard let self else {
                crypto_wipe(plaintext.mutableBytes, plaintext.length)
                completion(
                    SwiftBiometricOpResult(
                        status: .error,
                        iv: nil,
                        data: nil,
                        errorCode: -1,
                        message: "Biometric delegate deallocated."
                    )
                )
                return
            }

            if !success {
                crypto_wipe(plaintext.mutableBytes, plaintext.length)
                completion(self.mapAuthFailure(evalError))
                return
            }

            DispatchQueue.global(qos: .userInitiated).async {
                defer {
                    crypto_wipe(plaintext.mutableBytes, plaintext.length)
                }

                let tag = DeadboltSecureEnclaveKeychain.applicationTag(for: keyAlias)
                guard let privateKey = DeadboltSecureEnclaveKeychain.loadPrivateKey(tag: tag, authContext: nil),
                      let publicKey = SecKeyCopyPublicKey(privateKey) else {
                    completion(
                        SwiftBiometricOpResult(
                            status: .keyPermanentlyInvalidated,
                            iv: nil,
                            data: nil,
                            errorCode: Int32(errSecItemNotFound),
                            message: "Secure Enclave biometric key not found."
                        )
                    )
                    return
                }

                guard SecKeyIsAlgorithmSupported(publicKey, .encrypt, DeadboltSecureEnclaveKeychain.eciesAlgorithm) else {
                    completion(
                        SwiftBiometricOpResult(
                            status: .hardwareUnavailable,
                            iv: nil,
                            data: nil,
                            errorCode: Int32(errSecUnimplemented),
                            message: "Secure Enclave ECIES algorithm unsupported."
                        )
                    )
                    return
                }

                let ptData = Data(bytesNoCopy: plaintext.mutableBytes, count: plaintext.length, deallocator: .none)
                var encError: Unmanaged<CFError>?
                guard let cipherCfData = SecKeyCreateEncryptedData(
                    publicKey,
                    DeadboltSecureEnclaveKeychain.eciesAlgorithm,
                    ptData as CFData,
                    &encError
                ) as Data? else {
                    let msg = (encError?.takeRetainedValue() as Error?)?.localizedDescription
                        ?? "Secure Enclave encryption failed."
                    completion(
                        SwiftBiometricOpResult(
                            status: .error,
                            iv: nil,
                            data: nil,
                            errorCode: -1,
                            message: msg
                        )
                    )
                    return
                }

                // BiometricWrappedDek requires a 12..32 byte IV; ECIES embeds ephemeral key + IV inside cipherCfData.
                guard let ivData = NSMutableData(length: 12) else {
                    completion(
                        SwiftBiometricOpResult(
                            status: .error,
                            iv: nil,
                            data: nil,
                            errorCode: -1,
                            message: "Failed to allocate IV buffer."
                        )
                    )
                    return
                }
                let randStatus = SecRandomCopyBytes(kSecRandomDefault, 12, ivData.mutableBytes)
                if randStatus != errSecSuccess {
                    completion(
                        SwiftBiometricOpResult(
                            status: .error,
                            iv: nil,
                            data: nil,
                            errorCode: randStatus,
                            message: "SecRandomCopyBytes failed."
                        )
                    )
                    return
                }

                completion(
                    SwiftBiometricOpResult(
                        status: .success,
                        iv: ivData,
                        data: NSMutableData(data: cipherCfData),
                        errorCode: 0,
                        message: nil
                    )
                )
            }
        }
    }

    func promptAndDecrypt(
        keyAlias: String,
        iv: Data,
        ciphertextWithTag: Data,
        title: String,
        subtitle: String?,
        negativeButtonText: String,
        completion: @escaping (SwiftBiometricOpResult) -> Void
    ) {
        _ = iv
        _ = negativeButtonText
        let tag = DeadboltSecureEnclaveKeychain.applicationTag(for: keyAlias)

        let context = LAContext()
        context.localizedFallbackTitle = ""
        let reason = subtitle?.isEmpty == false ? subtitle! : title
        context.localizedReason = reason

        // Verify the Secure Enclave key still exists before prompting.
        guard DeadboltSecureEnclaveKeychain.loadPrivateKey(tag: tag, authContext: nil) != nil else {
            completion(
                SwiftBiometricOpResult(
                    status: .keyPermanentlyInvalidated,
                    iv: nil,
                    data: nil,
                    errorCode: Int32(errSecItemNotFound),
                    message: "Secure Enclave key no longer exists."
                )
            )
            return
        }

        context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { [weak self] success, evalError in
            guard let self else {
                completion(
                    SwiftBiometricOpResult(
                        status: .error,
                        iv: nil,
                        data: nil,
                        errorCode: -1,
                        message: "Biometric delegate deallocated."
                    )
                )
                return
            }

            if !success {
                completion(self.mapAuthFailure(evalError))
                return
            }

            DispatchQueue.global(qos: .userInitiated).async {
                guard let privateKey = DeadboltSecureEnclaveKeychain.loadPrivateKey(tag: tag, authContext: context) else {
                    completion(
                        SwiftBiometricOpResult(
                            status: .keyPermanentlyInvalidated,
                            iv: nil,
                            data: nil,
                            errorCode: Int32(errSecItemNotFound),
                            message: "Secure Enclave key was invalidated."
                        )
                    )
                    return
                }

                var decError: Unmanaged<CFError>?
                guard var plainData = SecKeyCreateDecryptedData(
                    privateKey,
                    DeadboltSecureEnclaveKeychain.eciesAlgorithm,
                    ciphertextWithTag as CFData,
                    &decError
                ) as Data? else {
                    let err = decError?.takeRetainedValue() as NSError?
                    completion(self.mapSecKeyDecryptError(err))
                    return
                }

                defer {
                    plainData.withUnsafeMutableBytes { raw in
                        if let base = raw.baseAddress { crypto_wipe(base, raw.count) }
                    }
                }

                completion(
                    SwiftBiometricOpResult(
                        status: .success,
                        iv: nil,
                        data: NSMutableData(data: plainData),
                        errorCode: 0,
                        message: nil
                    )
                )
            }
        }
    }

    func deleteKey(keyAlias: String) {
        DeadboltSecureEnclaveKeychain.deletePrivateKey(keyAlias: keyAlias)
    }

    // MARK: - Helpers

    private func mapAuthFailure(_ error: Error?) -> SwiftBiometricOpResult {
        guard let nsError = error as NSError? else {
            return SwiftBiometricOpResult(
                status: .error,
                iv: nil,
                data: nil,
                errorCode: -1,
                message: "Biometric authentication failed."
            )
        }
        let code = Int32(nsError.code)
        if nsError.domain == LAError.errorDomain, let laCode = LAError.Code(rawValue: nsError.code) {
            switch laCode {
            case .userCancel, .appCancel, .systemCancel:
                return SwiftBiometricOpResult(status: .cancelled, iv: nil, data: nil, errorCode: code, message: nil)
            case .biometryLockout:
                return SwiftBiometricOpResult(
                    status: .lockoutPermanent,
                    iv: nil,
                    data: nil,
                    errorCode: code,
                    message: nsError.localizedDescription
                )
            case .biometryNotAvailable, .biometryNotEnrolled, .passcodeNotSet:
                return SwiftBiometricOpResult(
                    status: .hardwareUnavailable,
                    iv: nil,
                    data: nil,
                    errorCode: code,
                    message: nsError.localizedDescription
                )
            case .invalidContext:
                return SwiftBiometricOpResult(
                    status: .keyPermanentlyInvalidated,
                    iv: nil,
                    data: nil,
                    errorCode: code,
                    message: nsError.localizedDescription
                )
            default:
                break
            }
        }
        return SwiftBiometricOpResult(
            status: .error,
            iv: nil,
            data: nil,
            errorCode: code,
            message: nsError.localizedDescription
        )
    }

    private func mapSecKeyDecryptError(_ nsError: NSError?) -> SwiftBiometricOpResult {
        guard let nsError else {
            return SwiftBiometricOpResult(
                status: .error,
                iv: nil,
                data: nil,
                errorCode: -1,
                message: "Secure Enclave decryption failed."
            )
        }
        let code = Int32(nsError.code)
        switch OSStatus(nsError.code) {
        case errSecUserCanceled:
            return SwiftBiometricOpResult(status: .cancelled, iv: nil, data: nil, errorCode: code, message: nil)
        case errSecAuthFailed, errSecItemNotFound:
            // When .biometryCurrentSet fails after biometric re-enrollment or key removal, report invalidation.
            return SwiftBiometricOpResult(
                status: .keyPermanentlyInvalidated,
                iv: nil,
                data: nil,
                errorCode: code,
                message: nsError.localizedDescription
            )
        default:
            return SwiftBiometricOpResult(
                status: .error,
                iv: nil,
                data: nil,
                errorCode: code,
                message: nsError.localizedDescription
            )
        }
    }
}
#endif
