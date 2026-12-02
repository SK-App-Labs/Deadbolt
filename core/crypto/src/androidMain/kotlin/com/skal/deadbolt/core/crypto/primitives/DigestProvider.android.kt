package com.skal.deadbolt.core.crypto.primitives

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

private object AndroidDigestProvider : DigestProvider {

    override fun sha256(vararg chunks: ByteArray): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256")
        for (chunk in chunks) {
            if (chunk.isNotEmpty()) {
                digest.update(chunk)
            }
        }
        return digest.digest()
    }

    override fun sha512(vararg chunks: ByteArray): ByteArray {
        val digest = MessageDigest.getInstance("SHA-512")
        for (chunk in chunks) {
            if (chunk.isNotEmpty()) {
                digest.update(chunk)
            }
        }
        return digest.digest()
    }

    override fun hmacSha256(key: SecretBytes, vararg chunks: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        key.useBytes { keyBytes ->
            // JCA SecretKeySpec rejects 0-length keys; RFC 2104 pads keys < 64 bytes with zeros,
            // so a 1-byte zero key is cryptographically identical to a 0-length key.
            val effectiveKey = if (keyBytes.isEmpty()) ByteArray(1) else keyBytes
            mac.init(SecretKeySpec(effectiveKey, "HmacSHA256"))
        }
        for (chunk in chunks) {
            if (chunk.isNotEmpty()) {
                mac.update(chunk)
            }
        }
        return mac.doFinal()
    }
}

actual fun platformDigestProvider(): DigestProvider = AndroidDigestProvider
