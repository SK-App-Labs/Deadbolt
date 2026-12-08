@file:OptIn(ExperimentalForeignApi::class, BetaInteropApi::class)

package com.skal.deadbolt.core.crypto

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.primitives.AeadAlgorithm
import com.skal.deadbolt.core.crypto.primitives.AeadCipher
import com.skal.deadbolt.core.crypto.primitives.Argon2Kdf
import com.skal.deadbolt.core.crypto.primitives.Argon2Params
import com.skal.deadbolt.core.crypto.primitives.CryptoAuthenticationException
import com.skal.deadbolt.core.crypto.primitives.CryptoException
import kotlinx.cinterop.BetaInteropApi
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.usePinned
import platform.Foundation.NSData
import platform.Foundation.NSMutableData
import platform.Foundation.appendBytes
import platform.Foundation.create
import platform.posix.memcpy
import platform.posix.memset
import kotlin.concurrent.Volatile

class SwiftCryptoResult(
    val data: NSMutableData?,
    val isAuthFailure: Boolean = false,
    val errorMessage: String? = null
)

interface SwiftCryptoDelegate {
    fun deriveArgon2(
        variantId: Byte,
        memoryKiB: Int,
        iterations: Int,
        parallelism: Int,
        outputLengthBytes: Int,
        version: Int,
        secret: NSMutableData,
        salt: NSData,
        pepper: NSMutableData,
        associatedData: NSData
    ): SwiftCryptoResult

    fun aeadEncrypt(
        algorithmId: Byte,
        key: NSMutableData,
        nonce: NSData,
        plaintext: NSMutableData,
        associatedData: NSData
    ): SwiftCryptoResult

    fun aeadDecrypt(
        algorithmId: Byte,
        key: NSMutableData,
        nonce: NSData,
        ciphertextWithTag: NSData,
        associatedData: NSData
    ): SwiftCryptoResult

    fun xorChaCha20(
        key: NSMutableData,
        nonce: NSData,
        input: NSMutableData,
        initialCounter: Int
    ): SwiftCryptoResult
}

/**
 * Bridge registry allowing `iosApp` and `DeadboltAutoFillExtension` (Swift) to register vetted
 * Apple `CryptoKit` AEAD / ChaCha20 and C `libargon2` / `Monocypher` implementations.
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

    fun registerCrypto(crypto: SwiftCryptoDelegate) {
        argon2Kdf = Argon2KdfAdapter(crypto)
        aeadCipherFactory = { algorithm -> AeadCipherAdapter(algorithm, crypto) }
        chaCha20Bridge = ChaCha20Adapter(crypto)
    }

    private class Argon2KdfAdapter(
        private val delegate: SwiftCryptoDelegate
    ) : Argon2Kdf {
        override fun deriveKey(
            secret: SecretBytes,
            salt: ByteArray,
            params: Argon2Params,
            pepper: ByteArray,
            associatedData: ByteArray
        ): SecretBytes {
            val secretData = secret.useBytes { toMutableNsData(it) }
            val pepperData = toMutableNsData(pepper)
            val saltData = toNsData(salt)
            val adData = toNsData(associatedData)
            var resultData: NSMutableData? = null
            try {
                val result = delegate.deriveArgon2(
                    variantId = params.variant.id,
                    memoryKiB = params.memoryKiB,
                    iterations = params.iterations,
                    parallelism = params.parallelism,
                    outputLengthBytes = params.outputLengthBytes,
                    version = params.version,
                    secret = secretData,
                    salt = saltData,
                    pepper = pepperData,
                    associatedData = adData
                )
                resultData = result.data
                if (result.errorMessage != null || resultData == null) {
                    throw CryptoException(result.errorMessage ?: "iOS Argon2 key derivation failed.")
                }
                val outBytes = copyToByteArray(resultData)
                return SecretBytes.adopt(outBytes)
            } finally {
                wipeMutableNsData(secretData)
                wipeMutableNsData(pepperData)
                wipeMutableNsData(resultData)
            }
        }
    }

    private class AeadCipherAdapter(
        override val algorithm: AeadAlgorithm,
        private val delegate: SwiftCryptoDelegate
    ) : AeadCipher {
        override fun encrypt(
            key: SecretBytes,
            nonce: ByteArray,
            plaintext: ByteArray,
            associatedData: ByteArray
        ): ByteArray {
            val keyData = key.useBytes { toMutableNsData(it) }
            val plaintextData = toMutableNsData(plaintext)
            val nonceData = toNsData(nonce)
            val adData = toNsData(associatedData)
            var resultData: NSMutableData? = null
            try {
                val result = delegate.aeadEncrypt(
                    algorithmId = algorithm.id,
                    key = keyData,
                    nonce = nonceData,
                    plaintext = plaintextData,
                    associatedData = adData
                )
                resultData = result.data
                if (result.errorMessage != null || resultData == null) {
                    throw CryptoException(result.errorMessage ?: "iOS AEAD encryption failed.")
                }
                return copyToByteArray(resultData)
            } finally {
                wipeMutableNsData(keyData)
                wipeMutableNsData(plaintextData)
                wipeMutableNsData(resultData)
            }
        }

        override fun decrypt(
            key: SecretBytes,
            nonce: ByteArray,
            ciphertextWithTag: ByteArray,
            associatedData: ByteArray
        ): ByteArray {
            val keyData = key.useBytes { toMutableNsData(it) }
            val nonceData = toNsData(nonce)
            val ctData = toNsData(ciphertextWithTag)
            val adData = toNsData(associatedData)
            var resultData: NSMutableData? = null
            try {
                val result = delegate.aeadDecrypt(
                    algorithmId = algorithm.id,
                    key = keyData,
                    nonce = nonceData,
                    ciphertextWithTag = ctData,
                    associatedData = adData
                )
                resultData = result.data
                if (result.isAuthFailure) {
                    throw CryptoAuthenticationException(
                        result.errorMessage ?: "Authenticated decryption failed."
                    )
                }
                if (result.errorMessage != null || resultData == null) {
                    throw CryptoException(result.errorMessage ?: "iOS AEAD decryption failed.")
                }
                return copyToByteArray(resultData)
            } finally {
                wipeMutableNsData(keyData)
                wipeMutableNsData(resultData)
            }
        }
    }

    private class ChaCha20Adapter(
        private val delegate: SwiftCryptoDelegate
    ) : ChaCha20Bridge {
        override fun xorChaCha20(
            key: SecretBytes,
            nonce: ByteArray,
            input: ByteArray,
            initialCounter: Int
        ): ByteArray {
            val keyData = key.useBytes { toMutableNsData(it) }
            val inputData = toMutableNsData(input)
            val nonceData = toNsData(nonce)
            var resultData: NSMutableData? = null
            try {
                val result = delegate.xorChaCha20(
                    key = keyData,
                    nonce = nonceData,
                    input = inputData,
                    initialCounter = initialCounter
                )
                resultData = result.data
                if (result.errorMessage != null || resultData == null) {
                    throw CryptoException(result.errorMessage ?: "iOS ChaCha20 failed.")
                }
                return copyToByteArray(resultData)
            } finally {
                wipeMutableNsData(keyData)
                wipeMutableNsData(inputData)
                wipeMutableNsData(resultData)
            }
        }
    }
}

private fun toNsData(bytes: ByteArray): NSData =
    if (bytes.isEmpty()) {
        NSData()
    } else {
        bytes.usePinned { pinned ->
            NSData.create(bytes = pinned.addressOf(0), length = bytes.size.toULong())
        }
    }

private fun toMutableNsData(bytes: ByteArray): NSMutableData {
    val out = NSMutableData()
    if (bytes.isNotEmpty()) {
        bytes.usePinned { pinned ->
            out.appendBytes(bytes = pinned.addressOf(0), length = bytes.size.toULong())
        }
    }
    return out
}

private fun copyToByteArray(data: NSData): ByteArray {
    val len = data.length.toInt()
    if (len == 0) return ByteArray(0)
    val ptr = data.bytes ?: return ByteArray(0)
    val out = ByteArray(len)
    out.usePinned { pinned ->
        memcpy(pinned.addressOf(0), ptr, data.length)
    }
    return out
}

private fun wipeMutableNsData(data: NSMutableData?) {
    if (data == null) return
    val len = data.length
    val ptr = data.mutableBytes
    if (ptr != null && len > 0uL) {
        memset(ptr, 0, len)
    }
}
