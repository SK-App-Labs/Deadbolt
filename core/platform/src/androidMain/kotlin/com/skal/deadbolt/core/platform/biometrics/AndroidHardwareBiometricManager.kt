package com.skal.deadbolt.core.platform.biometrics

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import com.skal.deadbolt.core.platform.AndroidActivityHost
import com.skal.deadbolt.core.platform.security.AutoLockController
import java.security.KeyStore
import java.security.ProviderException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume

/**
 * Android Keystore (StrongBox with TEE fallback) + `BiometricPrompt.CryptoObject` implementation
 * of [HardwareBiometricBackend].
 *
 * Security invariants:
 * - Strictly enforces `BIOMETRIC_STRONG` (never `BIOMETRIC_WEAK` or device PIN fallback).
 * - Requires per-use cryptographic authentication and biometric enrollment invalidation.
 * - Never logs key material or plaintext DEK bytes.
 */
class AndroidHardwareBiometricBackend(
    private val appContext: Context,
    private val activityHost: AndroidActivityHost,
    private val autoLockController: AutoLockController? = null
) : HardwareBiometricBackend {

    override fun checkAvailability(): BiometricAvailability {
        val manager = BiometricManager.from(appContext)
        return when (manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)) {
            BiometricManager.BIOMETRIC_SUCCESS -> BiometricAvailability.READY
            BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE -> BiometricAvailability.NO_HARDWARE
            BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE -> BiometricAvailability.HARDWARE_UNAVAILABLE
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> BiometricAvailability.NONE_ENROLLED
            BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED -> BiometricAvailability.SECURITY_UPDATE_REQUIRED
            else -> BiometricAvailability.UNSUPPORTED
        }
    }

    override fun ensureKey(keyAlias: String, preferStrongBox: Boolean): HardwareSecurityTier {
        val ks = loadKeyStore()
        if (ks.containsAlias(keyAlias)) {
            ks.deleteEntry(keyAlias)
        }

        val specBuilder = KeyGenParameterSpec.Builder(
            keyAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            specBuilder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        } else {
            @Suppress("DEPRECATION")
            specBuilder.setUserAuthenticationValidityDurationSeconds(-1)
        }

        if (preferStrongBox) {
            specBuilder.setIsStrongBoxBacked(true)
        }

        return try {
            val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
            keyGenerator.init(specBuilder.build())
            keyGenerator.generateKey()
            if (preferStrongBox) HardwareSecurityTier.STRONGBOX else HardwareSecurityTier.TEE
        } catch (e: StrongBoxUnavailableException) {
            if (preferStrongBox) throw StrongBoxUnavailableSignal("StrongBox unavailable on device.")
            throw e
        } catch (e: ProviderException) {
            if (preferStrongBox) {
                throw StrongBoxUnavailableSignal("StrongBox key generation unavailable: ${e.message}")
            }
            throw e
        }
    }

    override suspend fun promptAndEncrypt(
        keyAlias: String,
        tier: HardwareSecurityTier,
        plaintext: ByteArray,
        promptInfo: BiometricPromptSpec
    ): BiometricResult<Pair<ByteArray, ByteArray>> {
        val secretKey = getSecretKey(keyAlias)
            ?: return BiometricResult.KeyPermanentlyInvalidated

        val cipher = try {
            Cipher.getInstance(AES_GCM_TRANSFORMATION).apply {
                init(Cipher.ENCRYPT_MODE, secretKey)
            }
        } catch (_: KeyPermanentlyInvalidatedException) {
            deleteKey(keyAlias)
            return BiometricResult.KeyPermanentlyInvalidated
        } catch (e: Throwable) {
            return BiometricResult.Error(-1, e.message ?: "Failed to initialize hardware encryption cipher.")
        }

        val runPrompt: suspend () -> BiometricResult<Pair<ByteArray, ByteArray>> = {
            authenticateWithCipher(cipher, keyAlias, promptInfo) { authenticatedCipher ->
                val encrypted = authenticatedCipher.doFinal(plaintext)
                val iv = authenticatedCipher.iv.copyOf()
                iv to encrypted
            }
        }
        return if (autoLockController != null) {
            autoLockController.withSystemDialogExemption { runPrompt() }
        } else {
            runPrompt()
        }
    }

    override suspend fun promptAndDecrypt(
        keyAlias: String,
        iv: ByteArray,
        ciphertextWithTag: ByteArray,
        promptInfo: BiometricPromptSpec
    ): BiometricResult<ByteArray> {
        val secretKey = getSecretKey(keyAlias)
            ?: return BiometricResult.KeyPermanentlyInvalidated

        val cipher = try {
            Cipher.getInstance(AES_GCM_TRANSFORMATION).apply {
                init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, iv))
            }
        } catch (_: KeyPermanentlyInvalidatedException) {
            deleteKey(keyAlias)
            return BiometricResult.KeyPermanentlyInvalidated
        } catch (e: Throwable) {
            return BiometricResult.Error(-1, e.message ?: "Failed to initialize hardware decryption cipher.")
        }

        val runPrompt: suspend () -> BiometricResult<ByteArray> = {
            authenticateWithCipher(cipher, keyAlias, promptInfo) { authenticatedCipher ->
                authenticatedCipher.doFinal(ciphertextWithTag)
            }
        }
        return if (autoLockController != null) {
            autoLockController.withSystemDialogExemption { runPrompt() }
        } else {
            runPrompt()
        }
    }

    override fun deleteKey(keyAlias: String) {
        try {
            val ks = loadKeyStore()
            if (ks.containsAlias(keyAlias)) {
                ks.deleteEntry(keyAlias)
            }
        } catch (_: Throwable) {
            // Best-effort cleanup
        }
    }

    private suspend fun <T> authenticateWithCipher(
        cipher: Cipher,
        keyAlias: String,
        spec: BiometricPromptSpec,
        onCipherUnlocked: (Cipher) -> T
    ): BiometricResult<T> {
        val activity = activityHost.currentActivity()
            ?: return BiometricResult.HardwareUnavailable("No active FragmentActivity attached for BiometricPrompt.")

        return suspendCancellableCoroutine { cont ->
            val executor = ContextCompat.getMainExecutor(activity)
            val callback = object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    if (!cont.isActive) return
                    val unlockedCipher = result.cryptoObject?.cipher
                    if (unlockedCipher == null) {
                        cont.resume(BiometricResult.Error(-2, "BiometricPrompt returned null CryptoObject."))
                        return
                    }
                    try {
                        cont.resume(BiometricResult.Success(onCipherUnlocked(unlockedCipher)))
                    } catch (_: KeyPermanentlyInvalidatedException) {
                        deleteKey(keyAlias)
                        cont.resume(BiometricResult.KeyPermanentlyInvalidated)
                    } catch (e: Throwable) {
                        cont.resume(BiometricResult.Error(-3, e.message ?: "Hardware cryptographic operation failed."))
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    if (!cont.isActive) return
                    val mapped: BiometricResult<T> = when (errorCode) {
                        BiometricPrompt.ERROR_USER_CANCELED,
                        BiometricPrompt.ERROR_NEGATIVE_BUTTON,
                        BiometricPrompt.ERROR_CANCELED -> BiometricResult.Cancelled

                        BiometricPrompt.ERROR_LOCKOUT -> BiometricResult.Lockout(permanent = false)
                        BiometricPrompt.ERROR_LOCKOUT_PERMANENT -> BiometricResult.Lockout(permanent = true)

                        BiometricPrompt.ERROR_HW_UNAVAILABLE,
                        BiometricPrompt.ERROR_HW_NOT_PRESENT,
                        BiometricPrompt.ERROR_NO_BIOMETRICS ->
                            BiometricResult.HardwareUnavailable(errString.toString())

                        else -> BiometricResult.Error(errorCode, errString.toString())
                    }
                    cont.resume(mapped)
                }
            }

            val prompt = BiometricPrompt(activity, executor, callback)
            val promptBuilder = BiometricPrompt.PromptInfo.Builder()
                .setTitle(spec.title)
                .setNegativeButtonText(spec.negativeButtonText)
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .setConfirmationRequired(false)

            if (!spec.subtitle.isNullOrBlank()) {
                promptBuilder.setSubtitle(spec.subtitle)
            }

            cont.invokeOnCancellation {
                executor.execute { prompt.cancelAuthentication() }
            }

            executor.execute {
                try {
                    prompt.authenticate(promptBuilder.build(), BiometricPrompt.CryptoObject(cipher))
                } catch (e: Throwable) {
                    if (cont.isActive) {
                        cont.resume(BiometricResult.Error(-4, e.message ?: "Failed to launch BiometricPrompt."))
                    }
                }
            }
        }
    }

    private fun loadKeyStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    private fun getSecretKey(keyAlias: String): SecretKey? {
        val ks = loadKeyStore()
        return ks.getKey(keyAlias, null) as? SecretKey
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_TAG_BITS = 128
    }
}
