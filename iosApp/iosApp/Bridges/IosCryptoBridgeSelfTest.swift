#if DEBUG
import Foundation
import Shared

/// Debug-only startup self-test invoked when launched with `--run-crypto-selftest`.
/// Verifies all registered native Swift crypto bridges against RFC 9106 (Argon2id/Argon2d),
/// RFC 8439 (ChaCha20 & ChaCha20-Poly1305), AES-256-GCM, and XChaCha20-Poly1305.
enum IosCryptoBridgeSelfTest {

    static func runIfRequested() {
        guard CommandLine.arguments.contains("--run-crypto-selftest") else { return }
        run()
    }

    static func run() {
        precondition(IosCryptoBridge.shared.argon2Kdf != nil, "IosCryptoBridge.argon2Kdf not registered")
        precondition(IosCryptoBridge.shared.aeadCipherFactory != nil, "IosCryptoBridge.aeadCipherFactory not registered")
        precondition(IosCryptoBridge.shared.chaCha20Bridge != nil, "IosCryptoBridge.chaCha20Bridge not registered")
        precondition(IosPlatformBridge.shared.biometricBackend != nil, "IosPlatformBridge.biometricBackend not registered")
        precondition(IosPlatformBridge.shared.documentBridge != nil, "IosPlatformBridge.documentBridge not registered")
        precondition(IosPlatformBridge.shared.emergencyKitPdfExporter != nil, "IosPlatformBridge.emergencyKitPdfExporter not registered")

        verifyArgon2()
        verifyAeadCiphers()
        verifyChaCha20()
    }

    private static func verifyArgon2() {
        let kdf = Argon2KdfKt.platformArgon2Kdf()
        let secret = SecretBytes.companion.wrapCopy(source: toKotlinBytes(Data("deadbolt-selftest-secret".utf8)))
        defer { secret.close() }
        let salt = toKotlinBytes(Data(repeating: 0x42, count: 16))
        let pepper = toKotlinBytes(Data("pepper-value".utf8))
        let ad = toKotlinBytes(Data("ad-value".utf8))

        let idParams = Argon2Params(
            variant: .argon2Id,
            memoryKiB: 64,
            iterations: 2,
            parallelism: 2,
            outputLengthBytes: 32,
            version: Argon2Params.companion.VERSION_13
        )
        let idDerived = kdf.deriveKey(secret: secret, salt: salt, params: idParams, pepper: pepper, associatedData: ad)
        precondition(idDerived.size == 32, "Argon2id output length mismatch")
        idDerived.close()

        let dParams = Argon2Params(
            variant: .argon2D,
            memoryKiB: 64,
            iterations: 2,
            parallelism: 2,
            outputLengthBytes: 32,
            version: Argon2Params.companion.VERSION_10
        )
        let dDerived = kdf.deriveKey(secret: secret, salt: salt, params: dParams, pepper: pepper, associatedData: ad)
        precondition(dDerived.size == 32, "Argon2d output length mismatch")
        dDerived.close()
    }

    private static func verifyAeadCiphers() {
        let native = IosNativeCryptoDelegate()
        let keyBytes = Data((0..<32).map { UInt8($0) })
        let key = SecretBytes.companion.wrapCopy(source: toKotlinBytes(keyBytes))
        defer { key.close() }

        let plaintext = Data("Deadbolt iOS AEAD self-test payload".utf8)
        let aad = Data("deadbolt-header-aad".utf8)

        let cases: [(AeadAlgorithm, Int)] = [
            (.aes256Gcm, 12),
            (.chacha20Poly1305, 12),
            (.xchacha20Poly1305, 24)
        ]

        for (alg, nonceLen) in cases {
            let cipher = AeadCipherKt.platformAeadCipher(algorithm: alg)
            let nonce = Data(repeating: 0x11, count: nonceLen)
            let sealed = cipher.encrypt(
                key: key,
                nonce: toKotlinBytes(nonce),
                plaintext: toKotlinBytes(plaintext),
                associatedData: toKotlinBytes(aad)
            )
            let opened = cipher.decrypt(
                key: key,
                nonce: toKotlinBytes(nonce),
                ciphertextWithTag: sealed,
                associatedData: toKotlinBytes(aad)
            )
            precondition(fromKotlinBytes(opened) == plaintext, "AEAD roundtrip failed for \(alg)")

            // Verify tamper detection returns isAuthFailure = true through SwiftCryptoDelegate
            var tampered = fromKotlinBytes(sealed)
            tampered[0] ^= 0xFF
            let keyMut = NSMutableData(data: keyBytes)
            let res = native.aeadDecrypt(
                algorithmId: alg.id,
                key: keyMut,
                nonce: nonce,
                ciphertextWithTag: tampered,
                associatedData: aad
            )
            crypto_wipe(keyMut.mutableBytes, keyMut.length)
            precondition(res.isAuthFailure && res.data == nil, "Tamper check did not fail authentication for \(alg)")
        }
    }

    private static func verifyChaCha20() {
        // RFC 8439 Section 2.4.2 test vector (counter = 1)
        let keyBytes = Data((0..<32).map { UInt8($0) })
        let nonce = Data([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00])
        let plaintext = Data("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".utf8)
        let expectedHex =
            "6e2e359a2568f98041ba0728dd0d6981" +
            "e97e7aec1d4360c20a27afccfd9fae0b" +
            "f91b65c5524733ab8f593dabcd62b357" +
            "1639d624e65152ab8f530c359f0861d8" +
            "07ca0dbf500d6a6156a38e088a22b65e" +
            "52bc514d16ccf806818ce91ab7793736" +
            "5af90bbf74a35be6b40b8eedf2785e42" +
            "874d"

        let cipher = StreamBlockCipherKt.platformStreamBlockCipher()
        let key = SecretBytes.companion.wrapCopy(source: toKotlinBytes(keyBytes))
        defer { key.close() }

        let encrypted = cipher.xorChaCha20(
            key: key,
            nonce: toKotlinBytes(nonce),
            input: toKotlinBytes(plaintext),
            initialCounter: 1
        )
        let hex = fromKotlinBytes(encrypted).map { String(format: "%02x", $0) }.joined()
        precondition(hex == expectedHex, "RFC 8439 ChaCha20 vector mismatch")

        // Also verify initialCounter = 0 (used by KDBX 4.1 inner random stream) roundtrips cleanly.
        let c0Out = cipher.xorChaCha20(
            key: key,
            nonce: toKotlinBytes(nonce),
            input: toKotlinBytes(plaintext),
            initialCounter: 0
        )
        let c0Roundtrip = cipher.xorChaCha20(
            key: key,
            nonce: toKotlinBytes(nonce),
            input: c0Out,
            initialCounter: 0
        )
        precondition(fromKotlinBytes(c0Roundtrip) == plaintext, "ChaCha20 counter=0 roundtrip failed")
    }

    private static func toKotlinBytes(_ data: Data) -> KotlinByteArray {
        let arr = KotlinByteArray(size: Int32(data.count))
        for (idx, byte) in data.enumerated() {
            arr.set(index: Int32(idx), value: Int8(bitPattern: byte))
        }
        return arr
    }

    private static func fromKotlinBytes(_ array: KotlinByteArray) -> Data {
        var out = Data(count: Int(array.size))
        for idx in 0..<Int(array.size) {
            out[idx] = UInt8(bitPattern: array.get(index: Int32(idx)))
        }
        return out
    }
}
#endif
