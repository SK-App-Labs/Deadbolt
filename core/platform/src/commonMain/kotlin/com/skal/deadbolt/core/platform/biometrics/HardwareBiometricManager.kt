package com.skal.deadbolt.core.platform.biometrics

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.random.platformSecureRandom
import com.skal.deadbolt.core.platform.PlatformSecurityContract
import com.skal.deadbolt.core.platform.storage.AtomicByteStore

interface HardwareBiometricManager : PlatformSecurityContract {
    fun checkAvailability(): BiometricAvailability

    suspend fun wrapDekWithBiometrics(
        dek: SecretBytes,
        promptInfo: BiometricPromptSpec
    ): BiometricResult<BiometricWrappedDek>

    suspend fun unwrapDekWithBiometrics(
        wrapped: BiometricWrappedDek,
        promptInfo: BiometricPromptSpec
    ): BiometricResult<SecretBytes>

    fun deleteHardwareKey(keyAlias: String)
}

/**
 * Persists the hardware-wrapped DEK blob inside non-backed-up private storage.
 */
interface BiometricBlobStore {
    fun load(): BiometricWrappedDek?
    fun save(wrapped: BiometricWrappedDek)
    fun clear()
}

class AtomicBiometricBlobStore(
    private val byteStore: AtomicByteStore
) : BiometricBlobStore {

    override fun load(): BiometricWrappedDek? {
        val raw = byteStore.readAllBytes() ?: return null
        return try {
            BiometricWrappedDek.fromBytes(raw)
        } catch (_: IllegalArgumentException) {
            // Corrupt blob: fail closed and clear stale file
            byteStore.delete()
            null
        }
    }

    override fun save(wrapped: BiometricWrappedDek) {
        byteStore.writeAtomic(wrapped.toBytes())
    }

    override fun clear() {
        byteStore.delete()
    }
}

/**
 * Low-level hardware keystore/crypto seam enabling pure-KMP unit testing of StrongBox -> TEE
 * fallback, biometric enrollment invalidation cleanup, and plaintext buffer zeroing.
 */
interface HardwareBiometricBackend {
    fun checkAvailability(): BiometricAvailability

    /**
     * Generates or loads a hardware-backed wrapping key. When [preferStrongBox] is true and the
     * device lacks StrongBox, implementations throw [StrongBoxUnavailableSignal].
     */
    fun ensureKey(keyAlias: String, preferStrongBox: Boolean): HardwareSecurityTier

    /**
     * Prompts the user with a hardware-bound `CryptoObject` and encrypts [plaintext].
     * Implementations MUST wipe any temporary copies they allocate.
     */
    suspend fun promptAndEncrypt(
        keyAlias: String,
        tier: HardwareSecurityTier,
        plaintext: ByteArray,
        promptInfo: BiometricPromptSpec
    ): BiometricResult<Pair<ByteArray, ByteArray>> // (iv, ciphertextWithTag)

    /**
     * Prompts the user with a hardware-bound `CryptoObject` and decrypts [ciphertextWithTag].
     */
    suspend fun promptAndDecrypt(
        keyAlias: String,
        iv: ByteArray,
        ciphertextWithTag: ByteArray,
        promptInfo: BiometricPromptSpec
    ): BiometricResult<ByteArray>

    fun deleteKey(keyAlias: String)
}

class StrongBoxUnavailableSignal(message: String = "StrongBox hardware is unavailable.") :
    Exception(message)

/**
 * Coordinates hardware key provisioning (StrongBox with automatic TEE fallback), biometric
 * DEK wrapping/unwrapping, automatic cleanup on [BiometricResult.KeyPermanentlyInvalidated],
 * and strict zero-filling of temporary DEK byte buffers.
 */
class BiometricDekCoordinator(
    private val backend: HardwareBiometricBackend,
    private val blobStore: BiometricBlobStore
) : HardwareBiometricManager {

    override fun checkAvailability(): BiometricAvailability = backend.checkAvailability()

    fun hasStoredBiometricDek(): Boolean = blobStore.load() != null

    fun clearStoredBiometricDek(keyAlias: String = BiometricPromptSpec.DEFAULT_KEY_ALIAS) {
        val storedAlias = blobStore.load()?.keyAlias
        blobStore.clear()
        if (storedAlias != null) {
            backend.deleteKey(storedAlias)
        }
        if (storedAlias != keyAlias) {
            backend.deleteKey(keyAlias)
        }
    }

    override suspend fun wrapDekWithBiometrics(
        dek: SecretBytes,
        promptInfo: BiometricPromptSpec
    ): BiometricResult<BiometricWrappedDek> {
        val availability = backend.checkAvailability()
        if (availability != BiometricAvailability.READY) {
            return BiometricResult.HardwareUnavailable("Biometrics unavailable: $availability")
        }

        val previousAlias = blobStore.load()?.keyAlias
        val suffix = platformSecureRandom().nextBytes(8).joinToString("") { b ->
            ((b.toInt() and 0xFF) + 0x100).toString(16).substring(1)
        }
        val stagedAlias = "${promptInfo.keyAlias}_$suffix"

        val tier = try {
            backend.ensureKey(stagedAlias, preferStrongBox = true)
        } catch (_: StrongBoxUnavailableSignal) {
            try {
                backend.ensureKey(stagedAlias, preferStrongBox = false)
            } catch (e: Throwable) {
                return BiometricResult.HardwareUnavailable(e.message ?: "Hardware keystore unavailable.")
            }
        } catch (e: Throwable) {
            return BiometricResult.HardwareUnavailable(e.message ?: "Hardware key provisioning failed.")
        }

        val plainCopy = dek.copyBytes()
        return try {
            when (val enc = backend.promptAndEncrypt(stagedAlias, tier, plainCopy, promptInfo)) {
                is BiometricResult.Success -> {
                    val (iv, ctWithTag) = enc.value
                    val wrapped = BiometricWrappedDek(
                        keyAlias = stagedAlias,
                        tier = tier,
                        iv = iv,
                        ciphertextWithTag = ctWithTag
                    )
                    blobStore.save(wrapped)
                    if (previousAlias != null && previousAlias != stagedAlias) {
                        runCatching { backend.deleteKey(previousAlias) }
                    }
                    BiometricResult.Success(wrapped)
                }
                is BiometricResult.KeyPermanentlyInvalidated -> {
                    runCatching { backend.deleteKey(stagedAlias) }
                    BiometricResult.KeyPermanentlyInvalidated
                }
                is BiometricResult.Cancelled -> {
                    runCatching { backend.deleteKey(stagedAlias) }
                    BiometricResult.Cancelled
                }
                is BiometricResult.HardwareUnavailable -> {
                    runCatching { backend.deleteKey(stagedAlias) }
                    enc
                }
                is BiometricResult.Lockout -> {
                    runCatching { backend.deleteKey(stagedAlias) }
                    enc
                }
                is BiometricResult.Error -> {
                    runCatching { backend.deleteKey(stagedAlias) }
                    enc
                }
            }
        } finally {
            plainCopy.fill(0)
        }
    }

    override suspend fun unwrapDekWithBiometrics(
        wrapped: BiometricWrappedDek,
        promptInfo: BiometricPromptSpec
    ): BiometricResult<SecretBytes> {
        val availability = backend.checkAvailability()
        if (availability != BiometricAvailability.READY) {
            return BiometricResult.HardwareUnavailable("Biometrics unavailable: $availability")
        }

        val result = backend.promptAndDecrypt(
            keyAlias = wrapped.keyAlias,
            iv = wrapped.iv,
            ciphertextWithTag = wrapped.ciphertextWithTag,
            promptInfo = promptInfo
        )

        return when (result) {
            is BiometricResult.Success -> BiometricResult.Success(SecretBytes.adopt(result.value))
            is BiometricResult.KeyPermanentlyInvalidated -> {
                handleInvalidation(wrapped.keyAlias)
                BiometricResult.KeyPermanentlyInvalidated
            }
            is BiometricResult.Cancelled -> BiometricResult.Cancelled
            is BiometricResult.HardwareUnavailable -> result
            is BiometricResult.Lockout -> result
            is BiometricResult.Error -> result
        }
    }

    suspend fun unwrapStoredDek(promptInfo: BiometricPromptSpec): BiometricResult<SecretBytes> {
        val stored = blobStore.load()
            ?: return BiometricResult.HardwareUnavailable("No biometric-wrapped DEK enrolled.")
        return unwrapDekWithBiometrics(stored, promptInfo)
    }

    override fun deleteHardwareKey(keyAlias: String) {
        backend.deleteKey(keyAlias)
    }

    private fun handleInvalidation(keyAlias: String) {
        blobStore.clear()
        backend.deleteKey(keyAlias)
    }
}
