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
 * - Optional Master Password ([SecretChars])
 * - Optional external Key File ([SecretBytes] raw file content, parsed via [KeyFileParser])
 * - Optional 128-bit Emergency Kit Secret Key ([SecretBytes] 16-byte key, validated via [SecretKey128])
 * - Or a pre-derived 32-byte KDBX composite key via [fromCompositeKey] (used by hardware-backed
 *   biometric unlock so StrongBox/TEE never stores raw Master Passwords or Key Files).
 *
 * When [secretKey128] is null, produces the exact standard KDBX 4 composite key via
 * [MasterKeyComposer.composeKdbxCompositeKey] for full interoperability with KeePass / KeePassXC.
 */
class VaultCredentials private constructor(
    val masterPassword: SecretChars?,
    val keyFileRawBytes: SecretBytes?,
    val secretKey128: SecretBytes?,
    private val precomposedCompositeKey: SecretBytes?
) : AutoCloseable {

    constructor(
        masterPassword: SecretChars? = null,
        keyFileRawBytes: SecretBytes? = null,
        secretKey128: SecretBytes? = null
    ) : this(
        masterPassword = masterPassword,
        keyFileRawBytes = keyFileRawBytes,
        secretKey128 = secretKey128,
        precomposedCompositeKey = null
    )

    init {
        if (precomposedCompositeKey != null) {
            require(masterPassword == null && keyFileRawBytes == null && secretKey128 == null) {
                "Precomposed composite key cannot be mixed with raw credentials."
            }
            require(precomposedCompositeKey.size == COMPOSITE_KEY_BYTES) {
                "Precomposed KDBX composite key must be exactly $COMPOSITE_KEY_BYTES bytes, got ${precomposedCompositeKey.size}"
            }
        } else {
            require(masterPassword != null || keyFileRawBytes != null || secretKey128 != null) {
                "At least one credential (masterPassword, keyFileRawBytes, or secretKey128) is required."
            }
            if (secretKey128 != null) {
                require(secretKey128.size == SecretKey128.KEY_SIZE_BYTES) {
                    "SecretKey128 must be ${SecretKey128.KEY_SIZE_BYTES} bytes, got ${secretKey128.size}"
                }
            }
        }
    }

    fun composeCompositeKey(digestProvider: DigestProvider = platformDigestProvider()): SecretBytes {
        if (precomposedCompositeKey != null) {
            return SecretBytes.adopt(precomposedCompositeKey.copyBytes())
        }

        val composer = MasterKeyComposer(digestProvider)
        val keyFileHash32 = keyFileRawBytes?.useBytes { raw ->
            KeyFileParser.parseToKeyHash32(raw, digestProvider)
        }

        return try {
            val kdbxBase = if (masterPassword != null) {
                composer.composeKdbxCompositeKey(
                    masterPassword = masterPassword,
                    keyFileHash32 = keyFileHash32
                )
            } else if (keyFileHash32 != null) {
                keyFileHash32.useBytes { kf32 ->
                    SecretBytes.adopt(digestProvider.sha256(kf32))
                }
            } else {
                null
            }

            if (secretKey128 == null) {
                requireNotNull(kdbxBase) { "Cannot compose key with all null credentials." }
            } else if (kdbxBase == null) {
                secretKey128.useBytes { skBytes ->
                    SecretBytes.adopt(digestProvider.sha256(DOMAIN_SECRET_KEY_V1, skBytes))
                }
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
        masterPassword?.close()
        keyFileRawBytes?.close()
        secretKey128?.close()
        precomposedCompositeKey?.close()
    }

    override fun toString(): String =
        "VaultCredentials(precomposed=${precomposedCompositeKey != null}, hasPassword=${masterPassword != null}, " +
            "hasKeyFile=${keyFileRawBytes != null}, hasSecretKey128=${secretKey128 != null}, password=REDACTED)"

    companion object {
        const val COMPOSITE_KEY_BYTES: Int = 32
        private val DOMAIN_SECRET_KEY_V1: ByteArray = "deadbolt:kdbx-sk128:v1".encodeToByteArray()

        fun fromPassword(password: SecretChars): VaultCredentials =
            VaultCredentials(masterPassword = password)

        /**
         * Wraps a defensive copy of a 32-byte derived KDBX composite key so biometric unlock can
         * read and re-save a vault without ever retaining the raw Master Password or Key File.
         */
        fun fromCompositeKey(compositeKey: SecretBytes): VaultCredentials {
            require(compositeKey.size == COMPOSITE_KEY_BYTES) {
                "Composite key must be exactly $COMPOSITE_KEY_BYTES bytes, got ${compositeKey.size}"
            }
            return VaultCredentials(
                masterPassword = null,
                keyFileRawBytes = null,
                secretKey128 = null,
                precomposedCompositeKey = SecretBytes.adopt(compositeKey.copyBytes())
            )
        }
    }
}
