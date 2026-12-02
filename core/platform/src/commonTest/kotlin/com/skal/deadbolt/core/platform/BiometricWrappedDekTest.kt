package com.skal.deadbolt.core.platform

import com.skal.deadbolt.core.platform.biometrics.BiometricWrappedDek
import com.skal.deadbolt.core.platform.biometrics.HardwareSecurityTier
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse

class BiometricWrappedDekTest {

    @Test
    fun binaryRoundTripPreservesStrongBoxAndTeeMetadata() {
        val iv = ByteArray(12) { (it + 1).toByte() }
        val ct = ByteArray(48) { (0xA0 + it).toByte() }

        for (tier in listOf(HardwareSecurityTier.STRONGBOX, HardwareSecurityTier.TEE, HardwareSecurityTier.SECURE_ENCLAVE)) {
            val original = BiometricWrappedDek(
                keyAlias = "deadbolt_dek_alias",
                tier = tier,
                iv = iv,
                ciphertextWithTag = ct
            )
            val serialized = original.toBytes()
            val restored = BiometricWrappedDek.fromBytes(serialized)

            assertEquals(original, restored)
            assertEquals(tier, restored.tier)
            assertEquals("deadbolt_dek_alias", restored.keyAlias)
            assertContentEquals(iv, restored.iv)
            assertContentEquals(ct, restored.ciphertextWithTag)
            assertFalse(restored.toString().contains("a0a1"))
        }
    }

    @Test
    fun corruptedMagicVersionTruncatedAndTrailingGarbageAreRejected() {
        val valid = BiometricWrappedDek(
            keyAlias = "alias",
            tier = HardwareSecurityTier.STRONGBOX,
            iv = ByteArray(12) { 0x01 },
            ciphertextWithTag = ByteArray(48) { 0x02 }
        ).toBytes()

        // Bad magic
        val badMagic = valid.copyOf().also { it[0] = 0x00 }
        assertFailsWith<IllegalArgumentException> { BiometricWrappedDek.fromBytes(badMagic) }

        // Bad version
        val badVersion = valid.copyOf().also { it[4] = 99 }
        assertFailsWith<IllegalArgumentException> { BiometricWrappedDek.fromBytes(badVersion) }

        // Bad tier
        val badTier = valid.copyOf().also { it[5] = 0 } // UNAVAILABLE
        assertFailsWith<IllegalArgumentException> { BiometricWrappedDek.fromBytes(badTier) }

        // Truncated
        assertFailsWith<IllegalArgumentException> {
            BiometricWrappedDek.fromBytes(valid.copyOf(valid.size - 5))
        }

        // Trailing garbage
        val withTrailing = valid + byteArrayOf(0x7F)
        assertFailsWith<IllegalArgumentException> { BiometricWrappedDek.fromBytes(withTrailing) }
    }
}
