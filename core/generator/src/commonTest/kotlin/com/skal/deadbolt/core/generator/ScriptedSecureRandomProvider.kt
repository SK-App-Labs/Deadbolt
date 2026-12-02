package com.skal.deadbolt.core.generator

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.random.SecureRandomProvider

/**
 * Deterministic test double for [SecureRandomProvider] allowing exact verification of
 * selection and Fisher–Yates shuffle sequences without weakening production CSPRNG usage.
 */
internal class ScriptedSecureRandomProvider(
    private val scriptedInts: IntArray
) : SecureRandomProvider {

    private var cursor = 0

    override fun nextBytes(size: Int): ByteArray = ByteArray(size) { it.toByte() }

    override fun nextSecretBytes(size: Int): SecretBytes = SecretBytes.adopt(nextBytes(size))

    override fun nextInt(bound: Int): Int {
        require(bound > 0) { "bound must be positive, got $bound" }
        check(cursor < scriptedInts.size) {
            "ScriptedSecureRandomProvider exhausted after $cursor calls (requested bound=$bound)."
        }
        val value = scriptedInts[cursor++]
        require(value in 0 until bound) {
            "Scripted value $value out of range [0, $bound) at call index ${cursor - 1}."
        }
        return value
    }
}
