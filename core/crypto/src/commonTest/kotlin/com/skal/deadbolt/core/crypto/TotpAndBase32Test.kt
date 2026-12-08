package com.skal.deadbolt.core.crypto

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.crypto.totp.Base32Codec
import com.skal.deadbolt.core.crypto.totp.TotpAlgorithm
import com.skal.deadbolt.core.crypto.totp.TotpGenerator
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class TotpAndBase32Test {

    @Test
    fun rfc6238OfficialTestVectorsSha1Sha256Sha512() {
        // RFC 6238 Appendix B test seeds ("12345678901234567890" extended per hash block size)
        val seedSha1 = "12345678901234567890".encodeToByteArray()
        val seedSha256 = "12345678901234567890123456789012".encodeToByteArray()
        val seedSha512 = "1234567890123456789012345678901234567890123456789012345678901234".encodeToByteArray()

        val vectors = listOf(
            Triple(59L, TotpAlgorithm.SHA1, "94287082"),
            Triple(59L, TotpAlgorithm.SHA256, "46119246"),
            Triple(59L, TotpAlgorithm.SHA512, "90693936"),
            Triple(1111111109L, TotpAlgorithm.SHA1, "07081804"),
            Triple(1111111109L, TotpAlgorithm.SHA256, "68084774"),
            Triple(1111111109L, TotpAlgorithm.SHA512, "25091201"),
            Triple(1111111111L, TotpAlgorithm.SHA1, "14050471"),
            Triple(1111111111L, TotpAlgorithm.SHA256, "67062674"),
            Triple(1111111111L, TotpAlgorithm.SHA512, "99943326"),
            Triple(1234567890L, TotpAlgorithm.SHA1, "89005924"),
            Triple(1234567890L, TotpAlgorithm.SHA256, "91819424"),
            Triple(1234567890L, TotpAlgorithm.SHA512, "93441116"),
            Triple(2000000000L, TotpAlgorithm.SHA1, "69279037"),
            Triple(2000000000L, TotpAlgorithm.SHA256, "90698825"),
            Triple(2000000000L, TotpAlgorithm.SHA512, "38618901"),
            Triple(20000000000L, TotpAlgorithm.SHA1, "65353130"),
            Triple(20000000000L, TotpAlgorithm.SHA256, "77737706"),
            Triple(20000000000L, TotpAlgorithm.SHA512, "47863826")
        )

        SecretBytes.wrapCopy(seedSha1).use { k1 ->
            SecretBytes.wrapCopy(seedSha256).use { k256 ->
                SecretBytes.wrapCopy(seedSha512).use { k512 ->
                    for ((time, algo, expected) in vectors) {
                        val key = when (algo) {
                            TotpAlgorithm.SHA1 -> k1
                            TotpAlgorithm.SHA256 -> k256
                            TotpAlgorithm.SHA512 -> k512
                        }
                        TotpGenerator.generate(
                            secret = key,
                            epochSeconds = time,
                            periodSeconds = 30,
                            digits = 8,
                            algorithm = algo
                        ).use { totp ->
                            assertEquals(expected, totp.code.useChars { it.concatToString() }, "Mismatch for $algo @ $time")
                            assertFalse(totp.toString().contains(expected))
                        }
                    }
                }
            }
        }
    }

    @Test
    fun rfc4226OfficialHotpVectorsAndRemainingSecondsWindow() {
        val expected = listOf(
            "755224", "287082", "359152", "969429", "338314",
            "254676", "287922", "162583", "399871", "520489"
        )
        SecretBytes.wrapCopy("12345678901234567890".encodeToByteArray()).use { key ->
            expected.forEachIndexed { counter, code ->
                TotpGenerator.generateHotp(key, counter.toLong(), digits = 6).use { generated ->
                    assertEquals(code, generated.useChars { it.concatToString() })
                }
            }

            TotpGenerator.generate(key, epochSeconds = 60L, periodSeconds = 30, digits = 6).use { t0 ->
                assertEquals(30, t0.remainingSeconds)
                assertEquals(2L, t0.counter)
            }
            TotpGenerator.generate(key, epochSeconds = 89L, periodSeconds = 30, digits = 6).use { t29 ->
                assertEquals(1, t29.remainingSeconds)
                assertEquals(2L, t29.counter)
            }
        }
    }

    @Test
    fun base32DecoderHandlesFormattingAndRejectsMalformedInput() {
        SecretChars.wrapCopy("jbsw-y3dp ehpk 3pxp====".toCharArray()).use { input ->
            Base32Codec.decode(input).use { decoded ->
                assertContentEquals(
                    byteArrayOf(0x48, 0x65, 0x6C, 0x6C, 0x6F, 0x21, 0xDE.toByte(), 0xAD.toByte(), 0xBE.toByte(), 0xEF.toByte()),
                    decoded.copyBytes()
                )
            }
        }

        for (bad in listOf("", "   ", "1890", "JBSW=Y3DP", "A")) {
            SecretChars.wrapCopy(bad.toCharArray()).use { badChars ->
                assertFailsWith<IllegalArgumentException> { Base32Codec.decode(badChars) }
            }
        }

        val live = Base32Codec.decode("JBSWY3DPEHPK3PXP".toCharArray())
        live.close()
        assertTrue(live.isDestroyed)
    }
}
