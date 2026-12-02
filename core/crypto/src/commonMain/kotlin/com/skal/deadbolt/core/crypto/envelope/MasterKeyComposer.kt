package com.skal.deadbolt.core.crypto.envelope

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.crypto.primitives.DigestProvider
import com.skal.deadbolt.core.crypto.primitives.platformDigestProvider

/**
 * Composes a Master Password ([SecretChars]) plus optional 128-bit [SecretKey128] and optional
 * external Key File bytes into a deterministic 32-byte composite seed using domain-separated
 * SHA-256 hashing.
 *
 * Every intermediate buffer is explicitly zero-filled inside `try / finally` blocks.
 */
class MasterKeyComposer(
    private val digestProvider: DigestProvider = platformDigestProvider()
) {

    /**
     * Produces a 32-byte domain-separated composite seed for Deadbolt envelope encryption:
     *
     * ```
     * pwHash = SHA-256(UTF8(masterPassword))
     * skHash = SHA-256("deadbolt:sk128:v1" || secretKey128)        // if present
     * kfHash = SHA-256("deadbolt:keyfile:v1" || keyFileBytes)      // if present
     * seed   = SHA-256("deadbolt:composite:v1" || flags || pwHash [|| skHash] [|| kfHash])
     * ```
     */
    fun compose(
        masterPassword: SecretChars,
        secretKey128: SecretBytes? = null,
        keyFileBytes: SecretBytes? = null
    ): SecretBytes {
        if (secretKey128 != null) {
            require(secretKey128.size == SecretKey128.KEY_SIZE_BYTES) {
                "SecretKey128 must be ${SecretKey128.KEY_SIZE_BYTES} bytes, got ${secretKey128.size}"
            }
        }

        var pwHash: ByteArray? = null
        var skHash: ByteArray? = null
        var kfHash: ByteArray? = null
        val flags = ByteArray(1)

        try {
            masterPassword.toUtf8SecretBytes().use { pwUtf8 ->
                pwHash = pwUtf8.useBytes { pwBytes ->
                    digestProvider.sha256(pwBytes)
                }
            }

            var flagBits = 0
            if (secretKey128 != null) {
                flagBits = flagBits or FLAG_HAS_SECRET_KEY
                skHash = secretKey128.useBytes { skBytes ->
                    digestProvider.sha256(DOMAIN_SECRET_KEY, skBytes)
                }
            }
            if (keyFileBytes != null) {
                flagBits = flagBits or FLAG_HAS_KEY_FILE
                kfHash = keyFileBytes.useBytes { kfBytes ->
                    digestProvider.sha256(DOMAIN_KEY_FILE, kfBytes)
                }
            }
            flags[0] = flagBits.toByte()

            val chunks = buildList {
                add(DOMAIN_COMPOSITE_V1)
                add(flags)
                add(requireNotNull(pwHash))
                skHash?.let { add(it) }
                kfHash?.let { add(it) }
            }.toTypedArray()

            val compositeSeed = digestProvider.sha256(*chunks)
            return SecretBytes.adopt(compositeSeed)
        } finally {
            pwHash?.fill(0)
            skHash?.fill(0)
            kfHash?.fill(0)
            flags.fill(0)
        }
    }

    /**
     * Produces a standard KDBX 4 composite key (`SHA-256(SHA-256(UTF8(pw)) [|| keyFileHash32])`)
     * for interoperability with external KDBX 4.x vaults in Step 2.
     */
    fun composeKdbxCompositeKey(
        masterPassword: SecretChars,
        keyFileHash32: SecretBytes? = null
    ): SecretBytes {
        if (keyFileHash32 != null) {
            require(keyFileHash32.size == COMPOSITE_SEED_SIZE_BYTES) {
                "Pre-hashed KDBX key file component must be 32 bytes, got ${keyFileHash32.size}"
            }
        }

        var pwHash: ByteArray? = null
        try {
            masterPassword.toUtf8SecretBytes().use { pwUtf8 ->
                pwHash = pwUtf8.useBytes { pwBytes ->
                    digestProvider.sha256(pwBytes)
                }
            }
            val result = if (keyFileHash32 != null) {
                keyFileHash32.useBytes { kf32 ->
                    digestProvider.sha256(requireNotNull(pwHash), kf32)
                }
            } else {
                digestProvider.sha256(requireNotNull(pwHash))
            }
            return SecretBytes.adopt(result)
        } finally {
            pwHash?.fill(0)
        }
    }

    companion object {
        const val COMPOSITE_SEED_SIZE_BYTES: Int = 32

        private const val FLAG_HAS_SECRET_KEY: Int = 0x01
        private const val FLAG_HAS_KEY_FILE: Int = 0x02

        private val DOMAIN_COMPOSITE_V1: ByteArray = "deadbolt:composite:v1".encodeToByteArray()
        private val DOMAIN_SECRET_KEY: ByteArray = "deadbolt:sk128:v1".encodeToByteArray()
        private val DOMAIN_KEY_FILE: ByteArray = "deadbolt:keyfile:v1".encodeToByteArray()
    }
}
