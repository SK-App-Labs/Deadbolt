package com.skal.deadbolt.core.crypto.primitives

import com.skal.deadbolt.core.crypto.IosCryptoBridge
import com.skal.deadbolt.core.crypto.memory.SecretBytes

private object IosArgon2Kdf : Argon2Kdf {

    override fun deriveKey(
        secret: SecretBytes,
        salt: ByteArray,
        params: Argon2Params,
        pepper: ByteArray,
        associatedData: ByteArray
    ): SecretBytes {
        require(salt.size >= Argon2Params.MIN_SALT_LENGTH_BYTES) {
            "Argon2 salt must be at least ${Argon2Params.MIN_SALT_LENGTH_BYTES} bytes, got ${salt.size}"
        }
        val delegate = IosCryptoBridge.argon2Kdf
            ?: throw UnsupportedOperationException(
                "iOS Argon2Kdf bridge is not registered. Register a vetted libargon2 implementation " +
                    "on IosCryptoBridge.argon2Kdf at iOS app startup."
            )
        return delegate.deriveKey(secret, salt, params, pepper, associatedData)
    }
}

actual fun platformArgon2Kdf(): Argon2Kdf = IosArgon2Kdf
