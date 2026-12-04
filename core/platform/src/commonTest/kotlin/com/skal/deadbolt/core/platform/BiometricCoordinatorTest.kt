package com.skal.deadbolt.core.platform

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.platform.biometrics.AtomicBiometricBlobStore
import com.skal.deadbolt.core.platform.biometrics.BiometricAvailability
import com.skal.deadbolt.core.platform.biometrics.BiometricDekCoordinator
import com.skal.deadbolt.core.platform.biometrics.BiometricPromptSpec
import com.skal.deadbolt.core.platform.biometrics.BiometricResult
import com.skal.deadbolt.core.platform.biometrics.BiometricWrappedDek
import com.skal.deadbolt.core.platform.biometrics.HardwareBiometricBackend
import com.skal.deadbolt.core.platform.biometrics.HardwareSecurityTier
import com.skal.deadbolt.core.platform.biometrics.StrongBoxUnavailableSignal
import com.skal.deadbolt.core.platform.storage.AtomicByteStore
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest

class BiometricCoordinatorTest {

    private val prompt = BiometricPromptSpec(title = "Unlock Deadbolt")

    @Test
    fun strongBoxSuccessAndTeeFallbackPersistCorrectSecurityTier() = runTest {
        val store = AtomicBiometricBlobStore(InMemoryAtomicByteStore())
        val dek = SecretBytes.wrapCopy(ByteArray(32) { (it + 10).toByte() })

        try {
            // 1. StrongBox available -> records STRONGBOX
            val strongBoxBackend = FakeHardwareBiometricBackend(failStrongBox = false)
            val strongBoxCoord = BiometricDekCoordinator(strongBoxBackend, store)
            val wrappedStrongBox = assertIs<BiometricResult.Success<BiometricWrappedDek>>(
                strongBoxCoord.wrapDekWithBiometrics(dek, prompt)
            )
            assertEquals(HardwareSecurityTier.STRONGBOX, store.load()!!.tier)
            assertTrue(strongBoxCoord.hasStoredBiometricDek())
            // Verify plaintext buffer passed to backend was zeroed after wrap
            assertTrue(strongBoxBackend.lastPlaintextRef!!.all { it == 0.toByte() })

            // Unwrap returns exact DEK
            val unwrapped = assertIs<BiometricResult.Success<SecretBytes>>(
                strongBoxCoord.unwrapStoredDek(prompt)
            )
            unwrapped.value.use { recovered ->
                assertContentEquals(dek.copyBytes(), recovered.copyBytes())
            }

            // 2. StrongBox throws unavailability -> automatic fallback to TEE
            val teeBackend = FakeHardwareBiometricBackend(failStrongBox = true)
            val teeCoord = BiometricDekCoordinator(teeBackend, store)
            assertIs<BiometricResult.Success<*>>(teeCoord.wrapDekWithBiometrics(dek, prompt))
            assertEquals(HardwareSecurityTier.TEE, store.load()!!.tier)
            assertEquals(listOf(true, false), teeBackend.ensureKeyCalls)
            assertEquals(HardwareSecurityTier.STRONGBOX, wrappedStrongBox.value.tier)
        } finally {
            dek.close()
        }
    }

    @Test
    fun keyPermanentlyInvalidatedWipesStoredBlobAndDeletesHardwareKey() = runTest {
        val store = AtomicBiometricBlobStore(InMemoryAtomicByteStore())
        val backend = FakeHardwareBiometricBackend(failStrongBox = false)
        val coordinator = BiometricDekCoordinator(backend, store)
        val dek = SecretBytes.wrapCopy(ByteArray(32) { 0x5A })

        try {
            val wrapped = assertIs<BiometricResult.Success<BiometricWrappedDek>>(
                coordinator.wrapDekWithBiometrics(dek, prompt)
            )
            assertTrue(coordinator.hasStoredBiometricDek())

            // Simulate user adding a new fingerprint -> KeyPermanentlyInvalidated
            backend.simulateInvalidatedOnDecrypt = true
            val result = coordinator.unwrapStoredDek(prompt)
            assertEquals(BiometricResult.KeyPermanentlyInvalidated, result)
            assertFalse(coordinator.hasStoredBiometricDek())
            assertNull(store.load())
            assertTrue(wrapped.value.keyAlias in backend.deletedAliases)
        } finally {
            dek.close()
        }
    }

    @Test
    fun wrapFailureStillWipesTemporaryPlaintextBuffer() = runTest {
        val store = AtomicBiometricBlobStore(InMemoryAtomicByteStore())
        val backend = FakeHardwareBiometricBackend(failEncrypt = true)
        val coordinator = BiometricDekCoordinator(backend, store)
        val dek = SecretBytes.wrapCopy(ByteArray(32) { 0x77 })

        try {
            val result = coordinator.wrapDekWithBiometrics(dek, prompt)
            assertIs<BiometricResult.Cancelled>(result)
            assertTrue(backend.lastPlaintextRef!!.all { it == 0.toByte() })
            assertNull(store.load())
        } finally {
            dek.close()
        }
    }

    private class InMemoryAtomicByteStore : AtomicByteStore {
        private var data: ByteArray? = null
        override fun readAllBytes(): ByteArray? = data?.copyOf()
        override fun writeAtomic(bytes: ByteArray, verifyBeforeCommit: (ByteArray) -> Unit) {
            val copy = bytes.copyOf()
            try {
                verifyBeforeCommit(copy)
            } finally {
                copy.fill(0)
            }
            data = bytes.copyOf()
        }
        override fun delete() { data = null }
        override fun exists(): Boolean = data != null
    }

    private class FakeHardwareBiometricBackend(
        private val failStrongBox: Boolean = false,
        private val failEncrypt: Boolean = false
    ) : HardwareBiometricBackend {

        val ensureKeyCalls = mutableListOf<Boolean>()
        val deletedAliases = mutableListOf<String>()
        var lastPlaintextRef: ByteArray? = null
        var simulateInvalidatedOnDecrypt: Boolean = false

        override fun checkAvailability(): BiometricAvailability = BiometricAvailability.READY

        override fun ensureKey(keyAlias: String, preferStrongBox: Boolean): HardwareSecurityTier {
            ensureKeyCalls.add(preferStrongBox)
            if (preferStrongBox && failStrongBox) {
                throw StrongBoxUnavailableSignal()
            }
            return if (preferStrongBox) HardwareSecurityTier.STRONGBOX else HardwareSecurityTier.TEE
        }

        override suspend fun promptAndEncrypt(
            keyAlias: String,
            tier: HardwareSecurityTier,
            plaintext: ByteArray,
            promptInfo: BiometricPromptSpec
        ): BiometricResult<Pair<ByteArray, ByteArray>> {
            lastPlaintextRef = plaintext
            if (failEncrypt) return BiometricResult.Cancelled
            val iv = ByteArray(12) { 0x11 }
            // Deterministic XOR mask + 16-byte synthetic tag for test verification
            val ct = ByteArray(plaintext.size + 16) { idx ->
                if (idx < plaintext.size) (plaintext[idx].toInt() xor 0x3C).toByte() else 0xEE.toByte()
            }
            return BiometricResult.Success(iv to ct)
        }

        override suspend fun promptAndDecrypt(
            keyAlias: String,
            iv: ByteArray,
            ciphertextWithTag: ByteArray,
            promptInfo: BiometricPromptSpec
        ): BiometricResult<ByteArray> {
            if (simulateInvalidatedOnDecrypt) {
                return BiometricResult.KeyPermanentlyInvalidated
            }
            val plainLen = ciphertextWithTag.size - 16
            val plain = ByteArray(plainLen) { idx ->
                (ciphertextWithTag[idx].toInt() xor 0x3C).toByte()
            }
            return BiometricResult.Success(plain)
        }

        override fun deleteKey(keyAlias: String) {
            deletedAliases.add(keyAlias)
        }
    }
}
