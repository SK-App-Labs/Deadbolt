package com.skal.deadbolt.core.crypto

import com.skal.deadbolt.core.crypto.envelope.EnvelopeHeader
import com.skal.deadbolt.core.crypto.envelope.MasterKeyComposer
import com.skal.deadbolt.core.crypto.envelope.SecretKey128
import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.crypto.primitives.AeadAlgorithm
import com.skal.deadbolt.core.crypto.primitives.Argon2Params
import com.skal.deadbolt.core.crypto.primitives.Argon2Variant
import com.skal.deadbolt.core.crypto.primitives.platformDigestProvider
import com.skal.deadbolt.core.crypto.primitives.platformStreamBlockCipher
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class SecretKeyAndDigestTest {

    private val digest = platformDigestProvider()
    private val streamBlockCipher = platformStreamBlockCipher()

    @Test
    fun nistSha256AndSha512KnownAnswerVectors() {
        val abc = "abc".encodeToByteArray()

        assertEquals(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            digest.sha256(abc).toHexLower()
        )
        // Chunked hashing must match single-buffer hashing
        assertEquals(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            digest.sha256("a".encodeToByteArray(), "bc".encodeToByteArray()).toHexLower()
        )
        assertEquals(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a" +
                "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            digest.sha512(abc).toHexLower()
        )
    }

    @Test
    fun rfc4231HmacSha256KnownAnswerVectors() {
        // Test Case 1
        SecretBytes.wrapCopy("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b".hexToBytes()).use { key1 ->
            val mac1 = digest.hmacSha256(key1, "Hi There".encodeToByteArray())
            assertEquals(
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
                mac1.toHexLower()
            )
        }

        // Test Case 2
        SecretBytes.wrapCopy("Jefe".encodeToByteArray()).use { key2 ->
            val mac2 = digest.hmacSha256(
                key2,
                "what do ya want ".encodeToByteArray(),
                "for nothing?".encodeToByteArray()
            )
            assertEquals(
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
                mac2.toHexLower()
            )
        }
    }

    @Test
    fun aes256CbcPkcs7KnownAnswerVectorAndRoundTrip() {
        val keyBytes = "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4".hexToBytes()
        val iv = "000102030405060708090a0b0c0d0e0f".hexToBytes()
        val plaintext = "6bc1bee22e409f96e93d7e117393172a".hexToBytes()
        val expectedCiphertext =
            "f58c4c04d6e5f1ba779eabfb5f7bfbd6485a5c81519cf378fa36d42b8547edc0".hexToBytes()

        SecretBytes.wrapCopy(keyBytes).use { key ->
            val ciphertext = streamBlockCipher.encryptAes256Cbc(key, iv, plaintext)
            assertContentEquals(expectedCiphertext, ciphertext)

            val decrypted = streamBlockCipher.decryptAes256Cbc(key, iv, ciphertext)
            assertContentEquals(plaintext, decrypted)
        }
    }

    @Test
    fun secretKey128GenerateFormatParseRoundTripAndValidation() {
        SecretKey128.generate().use { original ->
            assertEquals(16, original.size)

            SecretKey128.format(original).use { formatted ->
                val rawChars = formatted.copyChars()
                try {
                    // Format: DB1-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX (38 chars)
                    assertEquals(38, rawChars.size)
                    assertEquals('D', rawChars[0])
                    assertEquals('B', rawChars[1])
                    assertEquals('1', rawChars[2])
                    assertEquals('-', rawChars[3])

                    // Exact round-trip
                    SecretKey128.parse(formatted).use { parsed ->
                        assertEquals(original, parsed)
                    }

                    // Lowercase, extra whitespace, and missing hyphens accepted
                    val messy = buildString {
                        append("  ")
                        for (c in rawChars) {
                            if (c != '-') append(c.lowercaseChar())
                        }
                        append("\n ")
                    }
                    SecretChars.wrapCopy(messy.toCharArray()).use { messyChars ->
                        SecretKey128.parse(messyChars).use { parsedMessy ->
                            assertEquals(original, parsedMessy)
                        }
                    }

                    // Single-character flip must fail checksum
                    val corrupted = rawChars.copyOf()
                    corrupted[4] = if (corrupted[4] == '0') '1' else '0'
                    SecretChars.wrapCopy(corrupted).use { badChecksum ->
                        assertFailsWith<IllegalArgumentException> { SecretKey128.parse(badChecksum) }
                    }

                    // Ambiguous Crockford characters ('I', 'L', 'O', 'U') must be rejected
                    for (forbidden in charArrayOf('I', 'L', 'O', 'U')) {
                        val withForbidden = rawChars.copyOf()
                        withForbidden[5] = forbidden
                        SecretChars.wrapCopy(withForbidden).use { badChar ->
                            assertFailsWith<IllegalArgumentException> { SecretKey128.parse(badChar) }
                        }
                    }

                    // Wrong prefix must be rejected
                    val wrongPrefix = rawChars.copyOf().also { it[2] = '2' }
                    SecretChars.wrapCopy(wrongPrefix).use { badPrefix ->
                        assertFailsWith<IllegalArgumentException> { SecretKey128.parse(badPrefix) }
                    }
                } finally {
                    rawChars.fill('\u0000')
                }
            }
        }
    }

    @Test
    fun masterKeyComposerProvidesDomainSeparationAndDeterminism() {
        val composer = MasterKeyComposer(digest)
        SecretChars.wrapCopy("correct-horse-battery-staple".toCharArray()).use { pw ->
            SecretKey128.generate().use { sk ->
                SecretBytes.wrapCopy("external-keyfile-bytes".encodeToByteArray()).use { kf ->
                    val seedPwOnly1 = composer.compose(pw)
                    val seedPwOnly2 = composer.compose(pw)
                    val seedWithSk = composer.compose(pw, secretKey128 = sk)
                    val seedWithKf = composer.compose(pw, keyFileBytes = kf)
                    val seedAll = composer.compose(pw, secretKey128 = sk, keyFileBytes = kf)

                    try {
                        assertEquals(32, seedPwOnly1.size)
                        assertEquals(seedPwOnly1, seedPwOnly2)
                        assertNotEquals(seedPwOnly1, seedWithSk)
                        assertNotEquals(seedPwOnly1, seedWithKf)
                        assertNotEquals(seedWithSk, seedAll)
                    } finally {
                        seedPwOnly1.close()
                        seedPwOnly2.close()
                        seedWithSk.close()
                        seedWithKf.close()
                        seedAll.close()
                    }
                }
            }
        }
    }

    @Test
    fun argon2ParamsAndEnvelopeHeaderValidation() {
        assertEquals(Argon2Variant.ARGON2_ID, Argon2Params.DEFAULT_MOBILE.variant)
        assertEquals(32_768, Argon2Params.DEFAULT_MOBILE.memoryKiB)
        assertEquals(3, Argon2Params.DEFAULT_MOBILE.iterations)
        assertEquals(1, Argon2Params.DEFAULT_MOBILE.parallelism)
        assertEquals(32, Argon2Params.DEFAULT_MOBILE.outputLengthBytes)

        assertFailsWith<IllegalArgumentException> {
            Argon2Params(Argon2Variant.ARGON2_ID, memoryKiB = 4, iterations = 1, parallelism = 1)
        }
        assertFailsWith<IllegalArgumentException> {
            Argon2Params(Argon2Variant.ARGON2_ID, memoryKiB = 32, iterations = 0, parallelism = 1)
        }
        assertFailsWith<IllegalArgumentException> {
            Argon2Params(Argon2Variant.ARGON2_ID, memoryKiB = 32, iterations = 1, parallelism = 0)
        }
        assertFailsWith<IllegalArgumentException> {
            Argon2Params(Argon2Variant.ARGON2_ID, memoryKiB = 16, iterations = 1, parallelism = 4)
        }

        val header = EnvelopeHeader(
            algorithm = AeadAlgorithm.XCHACHA20_POLY1305,
            argon2Params = Argon2Params.DEFAULT_MOBILE,
            salt = ByteArray(32) { it.toByte() },
            nonce = ByteArray(24) { (it + 100).toByte() }
        )
        val serialized = header.toBytes()
        assertTrue(serialized.size == 81)
        assertEquals(header, EnvelopeHeader.fromBytes(serialized))
        assertFalse(header.toString().contains("64"))
    }
}
