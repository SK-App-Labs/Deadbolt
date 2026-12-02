@file:OptIn(ExperimentalForeignApi::class)

package com.skal.deadbolt.core.crypto.primitives

import com.skal.deadbolt.core.crypto.IosCryptoBridge
import com.skal.deadbolt.core.crypto.memory.SecretBytes
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.convert
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.usePinned
import kotlinx.cinterop.value
import platform.CoreCrypto.CCCrypt
import platform.CoreCrypto.kCCAlgorithmAES
import platform.CoreCrypto.kCCBlockSizeAES128
import platform.CoreCrypto.kCCDecrypt
import platform.CoreCrypto.kCCEncrypt
import platform.CoreCrypto.kCCOptionPKCS7Padding
import platform.CoreCrypto.kCCSuccess
import platform.posix.size_tVar

private object IosStreamBlockCipher : StreamBlockCipher {

    private const val AES_256_KEY_BYTES = 32
    private const val AES_CBC_IV_BYTES = 16
    private const val CHACHA20_KEY_BYTES = 32
    private const val CHACHA20_NONCE_BYTES = 12

    override fun encryptAes256Cbc(
        key: SecretBytes,
        iv: ByteArray,
        plaintext: ByteArray
    ): ByteArray {
        require(key.size == AES_256_KEY_BYTES) {
            "AES-256-CBC requires a 32-byte key, got ${key.size}"
        }
        require(iv.size == AES_CBC_IV_BYTES) {
            "AES-256-CBC requires a 16-byte IV, got ${iv.size}"
        }
        return runCommonCryptoAesCbc(encrypt = true, key = key, iv = iv, input = plaintext)
    }

    override fun decryptAes256Cbc(
        key: SecretBytes,
        iv: ByteArray,
        ciphertext: ByteArray
    ): ByteArray {
        require(key.size == AES_256_KEY_BYTES) {
            "AES-256-CBC requires a 32-byte key, got ${key.size}"
        }
        require(iv.size == AES_CBC_IV_BYTES) {
            "AES-256-CBC requires a 16-byte IV, got ${iv.size}"
        }
        if (ciphertext.isEmpty() || ciphertext.size % kCCBlockSizeAES128.toInt() != 0) {
            throw CryptoAuthenticationException("Invalid AES-256-CBC ciphertext block length.")
        }
        return runCommonCryptoAesCbc(encrypt = false, key = key, iv = iv, input = ciphertext)
    }

    override fun xorChaCha20(
        key: SecretBytes,
        nonce: ByteArray,
        input: ByteArray,
        initialCounter: Int
    ): ByteArray {
        require(key.size == CHACHA20_KEY_BYTES) {
            "ChaCha20 requires a 32-byte key, got ${key.size}"
        }
        require(nonce.size == CHACHA20_NONCE_BYTES) {
            "ChaCha20 (RFC 7539/8439) requires a 12-byte nonce, got ${nonce.size}"
        }
        require(initialCounter >= 0) {
            "ChaCha20 initialCounter must be non-negative, got $initialCounter"
        }
        if (input.isEmpty()) return ByteArray(0)
        val bridge = IosCryptoBridge.chaCha20Bridge
            ?: throw UnsupportedOperationException(
                "iOS ChaCha20 bridge is not registered. Register a vetted implementation on " +
                    "IosCryptoBridge.chaCha20Bridge at iOS app startup."
            )
        return bridge.xorChaCha20(key, nonce, input, initialCounter)
    }

    override fun encryptChaCha20Poly1305(
        key: SecretBytes,
        nonce: ByteArray,
        plaintext: ByteArray,
        associatedData: ByteArray
    ): ByteArray = platformAeadCipher(AeadAlgorithm.CHACHA20_POLY1305)
        .encrypt(key, nonce, plaintext, associatedData)

    override fun decryptChaCha20Poly1305(
        key: SecretBytes,
        nonce: ByteArray,
        ciphertextWithTag: ByteArray,
        associatedData: ByteArray
    ): ByteArray = platformAeadCipher(AeadAlgorithm.CHACHA20_POLY1305)
        .decrypt(key, nonce, ciphertextWithTag, associatedData)

    private fun runCommonCryptoAesCbc(
        encrypt: Boolean,
        key: SecretBytes,
        iv: ByteArray,
        input: ByteArray
    ): ByteArray = memScoped {
        val maxOutputSize = input.size + kCCBlockSizeAES128.toInt()
        val output = ByteArray(maxOutputSize)
        val dataOutMoved = alloc<size_tVar>()
        val operation = if (encrypt) kCCEncrypt else kCCDecrypt

        val status = key.useBytes { keyBytes ->
            keyBytes.usePinned { keyPinned ->
                iv.usePinned { ivPinned ->
                    output.usePinned { outPinned ->
                        if (input.isEmpty()) {
                            CCCrypt(
                                op = operation.convert(),
                                alg = kCCAlgorithmAES.convert(),
                                options = kCCOptionPKCS7Padding.convert(),
                                key = keyPinned.addressOf(0),
                                keyLength = keyBytes.size.convert(),
                                iv = ivPinned.addressOf(0),
                                dataIn = null,
                                dataInLength = 0u,
                                dataOut = outPinned.addressOf(0),
                                dataOutAvailable = output.size.convert(),
                                dataOutMoved = dataOutMoved.ptr
                            )
                        } else {
                            input.usePinned { inPinned ->
                                CCCrypt(
                                    op = operation.convert(),
                                    alg = kCCAlgorithmAES.convert(),
                                    options = kCCOptionPKCS7Padding.convert(),
                                    key = keyPinned.addressOf(0),
                                    keyLength = keyBytes.size.convert(),
                                    iv = ivPinned.addressOf(0),
                                    dataIn = inPinned.addressOf(0),
                                    dataInLength = input.size.convert(),
                                    dataOut = outPinned.addressOf(0),
                                    dataOutAvailable = output.size.convert(),
                                    dataOutMoved = dataOutMoved.ptr
                                )
                            }
                        }
                    }
                }
            }
        }

        if (status != kCCSuccess) {
            output.fill(0)
            if (encrypt) {
                throw CryptoException("iOS CommonCrypto AES-256-CBC encryption failed: status=$status")
            } else {
                throw CryptoAuthenticationException("iOS CommonCrypto AES-256-CBC decryption failed: status=$status")
            }
        }

        val actualLen = dataOutMoved.value.toInt()
        val result = output.copyOf(actualLen)
        output.fill(0)
        result
    }
}

actual fun platformStreamBlockCipher(): StreamBlockCipher = IosStreamBlockCipher
