package com.skal.deadbolt.core.vault

/**
 * Base exception for all `:core:vault` failures.
 * Messages MUST NEVER include secret key material, passwords, TOTP seeds, or decrypted entry fields.
 */
open class VaultException(
    message: String,
    cause: Throwable? = null
) : RuntimeException(message, cause)

/**
 * Thrown when a vault file or key file violates structural format rules:
 * invalid magic bytes, unsupported KDBX version, malformed TLV/VariantDictionary,
 * header SHA-256 mismatch, unsupported cipher/KDF/inner stream, or forbidden XML DOCTYPE/ENTITY.
 */
class VaultFormatException(
    message: String,
    cause: Throwable? = null
) : VaultException(message, cause)

/**
 * Thrown when credentials fail cryptographic verification (e.g., Header HMAC-SHA-256 mismatch
 * due to wrong Master Password, wrong Key File, or wrong SecretKey128).
 */
class VaultAuthenticationException(
    message: String = "Vault authentication failed: invalid credentials or modified header.",
    cause: Throwable? = null
) : VaultException(message, cause)

/**
 * Thrown when authenticated payload decryption, HMAC-block verification, PKCS#7 unpadding,
 * GZip decompression (including zip-bomb limit violation), or inner XML parsing fails.
 */
class VaultCorruptionException(
    message: String,
    cause: Throwable? = null
) : VaultException(message, cause)

/**
 * Thrown when atomic disk read/write persistence fails.
 */
class VaultStorageException(
    message: String,
    cause: Throwable? = null
) : VaultException(message, cause)
