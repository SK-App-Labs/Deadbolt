package com.skal.deadbolt.core.crypto.primitives

/**
 * Base exception for cryptographic configuration or execution failures.
 * Error messages MUST NEVER include secret key material, passwords, or plaintext bytes.
 */
open class CryptoException(
    message: String,
    cause: Throwable? = null
) : RuntimeException(message, cause)

/**
 * Thrown whenever AEAD tag verification, AAD binding, ciphertext integrity, or block padding
 * verification fails during decryption or key unwrapping.
 */
class CryptoAuthenticationException(
    message: String = "Authenticated decryption failed.",
    cause: Throwable? = null
) : CryptoException(message, cause)
