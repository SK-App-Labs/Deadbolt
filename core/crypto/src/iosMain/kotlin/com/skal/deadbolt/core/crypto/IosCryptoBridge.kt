package com.skal.deadbolt.core.crypto

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.primitives.AeadAlgorithm
import com.skal.deadbolt.core.crypto.primitives.AeadCipher
import com.skal.deadbolt.core.crypto.primitives.Argon2Kdf
import kotlin.concurrent.Volatile

/**
 * Bridge registry allowing `iosApp` (Swift) to register vetted Apple `CryptoKit` AEAD / ChaCha20
 * and C `libargon2` implementations for primitives not exposed in C `CommonCrypto`.
 *
 * Security invariants:
 * - CSPRNG (`SecRandomCopyBytes`), SHA-256, SHA-512, HMAC-SHA-256, and AES-256-CBC are natively
 *   implemented via `platform.Security` and `platform.CoreCrypto` without requiring this bridge.
 * - Unregistered bridged primitives fail closed with [UnsupportedOperationException] and never
 *   fall back to unencrypted or custom implementations.
 */
object IosCryptoBridge {

    interface ChaCha20Bridge {
        fun xorChaCha20(
            key: SecretBytes,
            nonce: ByteArray,
            input: ByteArray,
            initialCounter: Int
        ): ByteArray
    }

    @Volatile
    var argon2Kdf: Argon2Kdf? = null

    @Volatile
    var aeadCipherFactory: ((AeadAlgorithm) -> AeadCipher)? = null

    @Volatile
    var chaCha20Bridge: ChaCha20Bridge? = null
}
