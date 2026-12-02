package com.skal.deadbolt.core.vault.kdbx

import com.skal.deadbolt.core.crypto.envelope.MasterKeyComposer
import com.skal.deadbolt.core.crypto.envelope.SecretKey128
import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.crypto.primitives.DigestProvider
import com.skal.deadbolt.core.crypto.primitives.platformDigestProvider

/**
 * Memory-safe credentials for locking/unlocking a KDBX 4.1 vault.
 *
 * Combines:
 * - Master Password ([SecretChars])
 * - Optional external Key File ([SecretBytes] raw file content, parsed via [KeyFileParser])
 * - Optional 128-bit Emergency Kit Secret Key ([SecretBytes] 16-byte key, validated via [SecretKey128])
 *
 * When [secretKey128] is null, produces the exact standard KDBX 4 composite key via
 * [MasterKeyComposer.composeKdbxCompositeKey] for full interoperability with KeePass / KeePassXC.
 */
class VaultCredentials(
    val masterPassword: SecretChars,
    val keyFileRawBytes: SecretBytes? = null,
    val secretKey128: SecretBytes? = null
) : AutoCloseable {

    init {
        if (secretKey128 != null) {
            require(secretKey128.size == SecretKey128.KEY_SIZE_BYTES) {
                "SecretKey128 must be ${SecretKey128.KEY_SIZE_BYTES} bytes, got ${secretKey128.size}"
            }
        }
    }

    fun composeCompositeKey(digestProvider: DigestProvider = platformDigestProvider()): SecretBytes {
        val composer = MasterKeyComposer(digestProvider)
        val keyFileHash32 = keyFileRawBytes?.useBytes { raw ->
            KeyFileParser.parseToKeyHash32(raw, digestProvider)
        }

        return try {
            val kdbxBase = composer.composeKdbxCompositeKey(
                masterPassword = masterPassword,
                keyFileHash32 = keyFileHash32
            )
            if (secretKey128 == null) {
                kdbxBase
            } else {
                kdbxBase.use { base ->
                    base.useBytes { baseBytes ->
                        secretKey128.useBytes { skBytes ->
                            SecretBytes.adopt(
                                digestProvider.sha256(baseBytes, DOMAIN_SECRET_KEY_V1, skBytes)
                            )
                        }
                    }
                }
            }
        } finally {
            keyFileHash32?.close()
        }
    }

    override fun close() {
        masterPassword.close()
        keyFileRawBytes?.close()
        secretKey128?.close()
    }

    override fun toString(): String =
        "VaultCredentials(hasKeyFile=${keyFileRawBytes != null}, hasSecretKey128=${secretKey128 != null}, password=REDACTED)"

    companion object {
        private val DOMAIN_SECRET_KEY_V1: ByteArray = "deadbolt:kdbx-sk128:v1".encodeToByteArray()
    }
}
