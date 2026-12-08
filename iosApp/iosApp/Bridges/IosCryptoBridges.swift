import CryptoKit
import Foundation
#if AUTOFILL_EXTENSION
import DeadboltAutoFillCore
#else
import Shared
#endif

/// Native iOS implementation of [SwiftCryptoDelegate] backed strictly by:
/// - Apple `CryptoKit` (`AES.GCM`, `ChaChaPoly`)
/// - Vendored official `phc-winner-argon2` (20190702) reference C (`argon2_ctx`)
/// - Vendored Cure53-audited `Monocypher` (4.0.2) (`crypto_aead_lock`/`unlock`, `crypto_chacha20_ietf`, `crypto_wipe`)
final class IosNativeCryptoDelegate: NSObject, SwiftCryptoDelegate {

    private enum VariantId {
        static let argon2id: Int8 = 1
        static let argon2d: Int8 = 2
    }

    private enum AeadAlgorithmId {
        static let aes256Gcm: Int8 = 1
        static let xChaCha20Poly1305: Int8 = 2
        static let chaCha20Poly1305: Int8 = 3
    }

    func deriveArgon2(
        variantId: Int8,
        memoryKiB: Int32,
        iterations: Int32,
        parallelism: Int32,
        outputLengthBytes: Int32,
        version: Int32,
        secret: NSMutableData,
        salt: Data,
        pepper: NSMutableData,
        associatedData: Data
    ) -> SwiftCryptoResult {
        let argon2Type: argon2_type
        switch variantId {
        case VariantId.argon2id:
            argon2Type = Argon2_id
        case VariantId.argon2d:
            argon2Type = Argon2_d
        default:
            return SwiftCryptoResult(
                data: nil,
                isAuthFailure: false,
                errorMessage: "Unsupported Argon2 variant id: \(variantId)"
            )
        }

        let argon2Version: UInt32
        switch version {
        case 0x10:
            argon2Version = UInt32(ARGON2_VERSION_10.rawValue)
        case 0x13:
            argon2Version = UInt32(ARGON2_VERSION_13.rawValue)
        default:
            return SwiftCryptoResult(
                data: nil,
                isAuthFailure: false,
                errorMessage: "Unsupported Argon2 version: 0x\(String(version, radix: 16))"
            )
        }

        guard memoryKiB >= 8, iterations >= 1, parallelism >= 1, outputLengthBytes >= 4 else {
            return SwiftCryptoResult(
                data: nil,
                isAuthFailure: false,
                errorMessage: "Invalid Argon2 parameters."
            )
        }

        guard let outData = NSMutableData(length: Int(outputLengthBytes)) else {
            return SwiftCryptoResult(
                data: nil,
                isAuthFailure: false,
                errorMessage: "Unable to allocate Argon2 output buffer."
            )
        }

        let pwdPtr: UnsafeMutablePointer<UInt8>? =
            secret.length > 0 ? secret.mutableBytes.assumingMemoryBound(to: UInt8.self) : nil
        let pepperPtr: UnsafeMutablePointer<UInt8>? =
            pepper.length > 0 ? pepper.mutableBytes.assumingMemoryBound(to: UInt8.self) : nil

        // Copy salt and AD into short-lived mutable byte buffers because argon2_context takes non-const pointers.
        var saltCopy = [UInt8](salt)
        var adCopy = [UInt8](associatedData)
        defer {
            if !saltCopy.isEmpty {
                saltCopy.withUnsafeMutableBytes { buf in
                    if let base = buf.baseAddress { crypto_wipe(base, buf.count) }
                }
            }
            if !adCopy.isEmpty {
                adCopy.withUnsafeMutableBytes { buf in
                    if let base = buf.baseAddress { crypto_wipe(base, buf.count) }
                }
            }
        }

        let rc: Int32 = saltCopy.withUnsafeMutableBufferPointer { saltBuf in
            adCopy.withUnsafeMutableBufferPointer { adBuf in
                let outPtr = outData.mutableBytes.assumingMemoryBound(to: UInt8.self)
                var context = argon2_context(
                    out: outPtr,
                    outlen: UInt32(outputLengthBytes),
                    pwd: pwdPtr,
                    pwdlen: UInt32(secret.length),
                    salt: saltBuf.count > 0 ? saltBuf.baseAddress : nil,
                    saltlen: UInt32(saltBuf.count),
                    secret: pepperPtr,
                    secretlen: UInt32(pepper.length),
                    ad: adBuf.count > 0 ? adBuf.baseAddress : nil,
                    adlen: UInt32(adBuf.count),
                    t_cost: UInt32(iterations),
                    m_cost: UInt32(memoryKiB),
                    lanes: UInt32(parallelism),
                    threads: UInt32(parallelism),
                    version: argon2Version,
                    allocate_cbk: nil,
                    free_cbk: nil,
                    flags: UInt32(ARGON2_DEFAULT_FLAGS)
                )
                return argon2_ctx(&context, argon2Type)
            }
        }

        if rc != Int32(ARGON2_OK.rawValue) {
            crypto_wipe(outData.mutableBytes, outData.length)
            let message = String(cString: argon2_error_message(rc))
            return SwiftCryptoResult(
                data: nil,
                isAuthFailure: false,
                errorMessage: "Argon2 failed (\(rc)): \(message)"
            )
        }

        return SwiftCryptoResult(data: outData, isAuthFailure: false, errorMessage: nil)
    }

    func aeadEncrypt(
        algorithmId: Int8,
        key: NSMutableData,
        nonce: Data,
        plaintext: NSMutableData,
        associatedData: Data
    ) -> SwiftCryptoResult {
        guard key.length == 32 else {
            return SwiftCryptoResult(
                data: nil,
                isAuthFailure: false,
                errorMessage: "AEAD requires a 32-byte key, got \(key.length)"
            )
        }

        switch algorithmId {
        case AeadAlgorithmId.aes256Gcm:
            return encryptAesGcm(key: key, nonce: nonce, plaintext: plaintext, associatedData: associatedData)
        case AeadAlgorithmId.chaCha20Poly1305:
            return encryptChaChaPoly(key: key, nonce: nonce, plaintext: plaintext, associatedData: associatedData)
        case AeadAlgorithmId.xChaCha20Poly1305:
            return encryptXChaChaPoly(key: key, nonce: nonce, plaintext: plaintext, associatedData: associatedData)
        default:
            return SwiftCryptoResult(
                data: nil,
                isAuthFailure: false,
                errorMessage: "Unsupported AEAD algorithm id: \(algorithmId)"
            )
        }
    }

    func aeadDecrypt(
        algorithmId: Int8,
        key: NSMutableData,
        nonce: Data,
        ciphertextWithTag: Data,
        associatedData: Data
    ) -> SwiftCryptoResult {
        guard key.length == 32 else {
            return SwiftCryptoResult(
                data: nil,
                isAuthFailure: false,
                errorMessage: "AEAD requires a 32-byte key, got \(key.length)"
            )
        }

        switch algorithmId {
        case AeadAlgorithmId.aes256Gcm:
            return decryptAesGcm(
                key: key,
                nonce: nonce,
                ciphertextWithTag: ciphertextWithTag,
                associatedData: associatedData
            )
        case AeadAlgorithmId.chaCha20Poly1305:
            return decryptChaChaPoly(
                key: key,
                nonce: nonce,
                ciphertextWithTag: ciphertextWithTag,
                associatedData: associatedData
            )
        case AeadAlgorithmId.xChaCha20Poly1305:
            return decryptXChaChaPoly(
                key: key,
                nonce: nonce,
                ciphertextWithTag: ciphertextWithTag,
                associatedData: associatedData
            )
        default:
            return SwiftCryptoResult(
                data: nil,
                isAuthFailure: false,
                errorMessage: "Unsupported AEAD algorithm id: \(algorithmId)"
            )
        }
    }

    func xorChaCha20(
        key: NSMutableData,
        nonce: Data,
        input: NSMutableData,
        initialCounter: Int32
    ) -> SwiftCryptoResult {
        guard key.length == 32 else {
            return SwiftCryptoResult(
                data: nil,
                isAuthFailure: false,
                errorMessage: "ChaCha20 requires a 32-byte key, got \(key.length)"
            )
        }
        guard nonce.count == 12 else {
            return SwiftCryptoResult(
                data: nil,
                isAuthFailure: false,
                errorMessage: "ChaCha20 requires a 12-byte nonce, got \(nonce.count)"
            )
        }
        guard initialCounter >= 0 else {
            return SwiftCryptoResult(
                data: nil,
                isAuthFailure: false,
                errorMessage: "ChaCha20 initialCounter must be non-negative, got \(initialCounter)"
            )
        }
        if input.length == 0 {
            return SwiftCryptoResult(data: NSMutableData(), isAuthFailure: false, errorMessage: nil)
        }
        guard let outData = NSMutableData(length: input.length) else {
            return SwiftCryptoResult(
                data: nil,
                isAuthFailure: false,
                errorMessage: "Unable to allocate ChaCha20 output buffer."
            )
        }

        let keyPtr = key.bytes.assumingMemoryBound(to: UInt8.self)
        let inPtr = input.bytes.assumingMemoryBound(to: UInt8.self)
        let outPtr = outData.mutableBytes.assumingMemoryBound(to: UInt8.self)

        nonce.withUnsafeBytes { nonceRaw in
            let noncePtr = nonceRaw.baseAddress!.assumingMemoryBound(to: UInt8.self)
            _ = crypto_chacha20_ietf(
                outPtr,
                inPtr,
                input.length,
                keyPtr,
                noncePtr,
                UInt32(initialCounter)
            )
        }

        return SwiftCryptoResult(data: outData, isAuthFailure: false, errorMessage: nil)
    }

    // MARK: - CryptoKit AES-256-GCM

    private func encryptAesGcm(
        key: NSMutableData,
        nonce: Data,
        plaintext: NSMutableData,
        associatedData: Data
    ) -> SwiftCryptoResult {
        guard nonce.count == 12 else {
            return SwiftCryptoResult(
                data: nil,
                isAuthFailure: false,
                errorMessage: "AES-256-GCM requires a 12-byte nonce, got \(nonce.count)"
            )
        }
        do {
            let symKey = SymmetricKey(data: Data(bytesNoCopy: key.mutableBytes, count: key.length, deallocator: .none))
            let gcmNonce = try AES.GCM.Nonce(data: nonce)
            let ptData = plaintext.length > 0
                ? Data(bytesNoCopy: plaintext.mutableBytes, count: plaintext.length, deallocator: .none)
                : Data()
            let sealed = try AES.GCM.seal(ptData, using: symKey, nonce: gcmNonce, authenticating: associatedData)
            guard let outData = NSMutableData(capacity: sealed.ciphertext.count + sealed.tag.count) else {
                return SwiftCryptoResult(data: nil, isAuthFailure: false, errorMessage: "Allocation failed.")
            }
            outData.append(sealed.ciphertext)
            outData.append(sealed.tag)
            return SwiftCryptoResult(data: outData, isAuthFailure: false, errorMessage: nil)
        } catch {
            return SwiftCryptoResult(data: nil, isAuthFailure: false, errorMessage: error.localizedDescription)
        }
    }

    private func decryptAesGcm(
        key: NSMutableData,
        nonce: Data,
        ciphertextWithTag: Data,
        associatedData: Data
    ) -> SwiftCryptoResult {
        guard nonce.count == 12 else {
            return SwiftCryptoResult(
                data: nil,
                isAuthFailure: false,
                errorMessage: "AES-256-GCM requires a 12-byte nonce, got \(nonce.count)"
            )
        }
        guard ciphertextWithTag.count >= 16 else {
            return SwiftCryptoResult(
                data: nil,
                isAuthFailure: true,
                errorMessage: "Ciphertext shorter than AES-256-GCM tag length."
            )
        }
        do {
            let symKey = SymmetricKey(data: Data(bytesNoCopy: key.mutableBytes, count: key.length, deallocator: .none))
            let gcmNonce = try AES.GCM.Nonce(data: nonce)
            let ctLen = ciphertextWithTag.count - 16
            let ct = ciphertextWithTag.prefix(ctLen)
            let tag = ciphertextWithTag.suffix(16)
            let box = try AES.GCM.SealedBox(nonce: gcmNonce, ciphertext: ct, tag: tag)
            var opened = try AES.GCM.open(box, using: symKey, authenticating: associatedData)
            defer {
                opened.withUnsafeMutableBytes { raw in
                    if let base = raw.baseAddress { crypto_wipe(base, raw.count) }
                }
            }
            return SwiftCryptoResult(data: NSMutableData(data: opened), isAuthFailure: false, errorMessage: nil)
        } catch CryptoKitError.authenticationFailure {
            return SwiftCryptoResult(
                data: nil,
                isAuthFailure: true,
                errorMessage: "AES-256-GCM authentication failed."
            )
        } catch {
            return SwiftCryptoResult(
                data: nil,
                isAuthFailure: false,
                errorMessage: error.localizedDescription
            )
        }
    }

    // MARK: - CryptoKit ChaCha20-Poly1305

    private func encryptChaChaPoly(
        key: NSMutableData,
        nonce: Data,
        plaintext: NSMutableData,
        associatedData: Data
    ) -> SwiftCryptoResult {
        guard nonce.count == 12 else {
            return SwiftCryptoResult(
                data: nil,
                isAuthFailure: false,
                errorMessage: "ChaCha20-Poly1305 requires a 12-byte nonce, got \(nonce.count)"
            )
        }
        do {
            let symKey = SymmetricKey(data: Data(bytesNoCopy: key.mutableBytes, count: key.length, deallocator: .none))
            let cpNonce = try ChaChaPoly.Nonce(data: nonce)
            let ptData = plaintext.length > 0
                ? Data(bytesNoCopy: plaintext.mutableBytes, count: plaintext.length, deallocator: .none)
                : Data()
            let sealed = try ChaChaPoly.seal(ptData, using: symKey, nonce: cpNonce, authenticating: associatedData)
            guard let outData = NSMutableData(capacity: sealed.ciphertext.count + sealed.tag.count) else {
                return SwiftCryptoResult(data: nil, isAuthFailure: false, errorMessage: "Allocation failed.")
            }
            outData.append(sealed.ciphertext)
            outData.append(sealed.tag)
            return SwiftCryptoResult(data: outData, isAuthFailure: false, errorMessage: nil)
        } catch {
            return SwiftCryptoResult(data: nil, isAuthFailure: false, errorMessage: error.localizedDescription)
        }
    }

    private func decryptChaChaPoly(
        key: NSMutableData,
        nonce: Data,
        ciphertextWithTag: Data,
        associatedData: Data
    ) -> SwiftCryptoResult {
        guard nonce.count == 12 else {
            return SwiftCryptoResult(
                data: nil,
                isAuthFailure: false,
                errorMessage: "ChaCha20-Poly1305 requires a 12-byte nonce, got \(nonce.count)"
            )
        }
        guard ciphertextWithTag.count >= 16 else {
            return SwiftCryptoResult(
                data: nil,
                isAuthFailure: true,
                errorMessage: "Ciphertext shorter than ChaCha20-Poly1305 tag length."
            )
        }
        do {
            let symKey = SymmetricKey(data: Data(bytesNoCopy: key.mutableBytes, count: key.length, deallocator: .none))
            let cpNonce = try ChaChaPoly.Nonce(data: nonce)
            let ctLen = ciphertextWithTag.count - 16
            let ct = ciphertextWithTag.prefix(ctLen)
            let tag = ciphertextWithTag.suffix(16)
            let box = try ChaChaPoly.SealedBox(nonce: cpNonce, ciphertext: ct, tag: tag)
            var opened = try ChaChaPoly.open(box, using: symKey, authenticating: associatedData)
            defer {
                opened.withUnsafeMutableBytes { raw in
                    if let base = raw.baseAddress { crypto_wipe(base, raw.count) }
                }
            }
            return SwiftCryptoResult(data: NSMutableData(data: opened), isAuthFailure: false, errorMessage: nil)
        } catch CryptoKitError.authenticationFailure {
            return SwiftCryptoResult(
                data: nil,
                isAuthFailure: true,
                errorMessage: "ChaCha20-Poly1305 authentication failed."
            )
        } catch {
            return SwiftCryptoResult(
                data: nil,
                isAuthFailure: false,
                errorMessage: error.localizedDescription
            )
        }
    }

    // MARK: - Monocypher XChaCha20-Poly1305

    private func encryptXChaChaPoly(
        key: NSMutableData,
        nonce: Data,
        plaintext: NSMutableData,
        associatedData: Data
    ) -> SwiftCryptoResult {
        guard nonce.count == 24 else {
            return SwiftCryptoResult(
                data: nil,
                isAuthFailure: false,
                errorMessage: "XChaCha20-Poly1305 requires a 24-byte nonce, got \(nonce.count)"
            )
        }
        let ptLen = plaintext.length
        guard let outData = NSMutableData(length: ptLen + 16) else {
            return SwiftCryptoResult(data: nil, isAuthFailure: false, errorMessage: "Allocation failed.")
        }

        let keyPtr = key.bytes.assumingMemoryBound(to: UInt8.self)
        let ptPtr: UnsafePointer<UInt8>? =
            ptLen > 0 ? UnsafePointer(plaintext.bytes.assumingMemoryBound(to: UInt8.self)) : nil
        let outPtr = outData.mutableBytes.assumingMemoryBound(to: UInt8.self)
        let macPtr = outPtr.advanced(by: ptLen)

        nonce.withUnsafeBytes { nonceRaw in
            let noncePtr = nonceRaw.baseAddress!.assumingMemoryBound(to: UInt8.self)
            associatedData.withUnsafeBytes { adRaw in
                let adPtr = adRaw.count > 0 ? adRaw.baseAddress!.assumingMemoryBound(to: UInt8.self) : nil
                crypto_aead_lock(
                    outPtr,
                    macPtr,
                    keyPtr,
                    noncePtr,
                    adPtr,
                    associatedData.count,
                    ptPtr,
                    ptLen
                )
            }
        }

        return SwiftCryptoResult(data: outData, isAuthFailure: false, errorMessage: nil)
    }

    private func decryptXChaChaPoly(
        key: NSMutableData,
        nonce: Data,
        ciphertextWithTag: Data,
        associatedData: Data
    ) -> SwiftCryptoResult {
        guard nonce.count == 24 else {
            return SwiftCryptoResult(
                data: nil,
                isAuthFailure: false,
                errorMessage: "XChaCha20-Poly1305 requires a 24-byte nonce, got \(nonce.count)"
            )
        }
        guard ciphertextWithTag.count >= 16 else {
            return SwiftCryptoResult(
                data: nil,
                isAuthFailure: true,
                errorMessage: "Ciphertext shorter than XChaCha20-Poly1305 tag length."
            )
        }

        let ctLen = ciphertextWithTag.count - 16
        guard let outData = NSMutableData(length: ctLen) else {
            return SwiftCryptoResult(data: nil, isAuthFailure: false, errorMessage: "Allocation failed.")
        }

        let keyPtr = key.bytes.assumingMemoryBound(to: UInt8.self)
        let outPtr = outData.mutableBytes.assumingMemoryBound(to: UInt8.self)

        let rc: Int32 = nonce.withUnsafeBytes { nonceRaw in
            let noncePtr = nonceRaw.baseAddress!.assumingMemoryBound(to: UInt8.self)
            return ciphertextWithTag.withUnsafeBytes { ctRaw in
                let ctBase = ctRaw.baseAddress!.assumingMemoryBound(to: UInt8.self)
                let ctPtr: UnsafePointer<UInt8>? = ctLen > 0 ? ctBase : nil
                let macPtr = ctBase.advanced(by: ctLen)
                return associatedData.withUnsafeBytes { adRaw in
                    let adPtr = adRaw.count > 0 ? adRaw.baseAddress!.assumingMemoryBound(to: UInt8.self) : nil
                    return crypto_aead_unlock(
                        outPtr,
                        macPtr,
                        keyPtr,
                        noncePtr,
                        adPtr,
                        associatedData.count,
                        ctPtr,
                        ctLen
                    )
                }
            }
        }

        if rc != 0 {
            crypto_wipe(outData.mutableBytes, outData.length)
            return SwiftCryptoResult(
                data: nil,
                isAuthFailure: true,
                errorMessage: "XChaCha20-Poly1305 authentication failed."
            )
        }

        return SwiftCryptoResult(data: outData, isAuthFailure: false, errorMessage: nil)
    }
}
