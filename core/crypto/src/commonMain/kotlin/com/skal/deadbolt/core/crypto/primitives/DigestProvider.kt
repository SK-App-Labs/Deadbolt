package com.skal.deadbolt.core.crypto.primitives

import com.skal.deadbolt.core.crypto.memory.SecretBytes

/**
 * Cryptographic hash and MAC primitives used across envelope key derivation,
 * KDBX 4.1 integrity, and RFC 6238 TOTP code generation.
 */
interface DigestProvider {
    fun sha256(vararg chunks: ByteArray): ByteArray
    fun sha512(vararg chunks: ByteArray): ByteArray
    fun hmacSha1(key: SecretBytes, vararg chunks: ByteArray): ByteArray
    fun hmacSha256(key: SecretBytes, vararg chunks: ByteArray): ByteArray
    fun hmacSha512(key: SecretBytes, vararg chunks: ByteArray): ByteArray
}

expect fun platformDigestProvider(): DigestProvider
