package com.skal.deadbolt.core.platform.biometrics

import com.skal.deadbolt.core.platform.IosPlatformBridge
import com.skal.deadbolt.core.platform.security.AutoLockController

/**
 * Fail-closed iOS [HardwareBiometricBackend] delegating to Swift's Secure Enclave / LocalAuthentication
 * implementation registered on [IosPlatformBridge.biometricBackend].
 */
class IosHardwareBiometricBackend(
    private val autoLockController: AutoLockController? = null
) : HardwareBiometricBackend {

    override fun checkAvailability(): BiometricAvailability =
        IosPlatformBridge.biometricBackend?.checkAvailability() ?: BiometricAvailability.UNSUPPORTED

    override fun ensureKey(keyAlias: String, preferStrongBox: Boolean): HardwareSecurityTier {
        val delegate = IosPlatformBridge.biometricBackend
            ?: throw UnsupportedOperationException("iOS Secure Enclave biometric bridge is not registered.")
        return delegate.ensureKey(keyAlias, preferStrongBox)
    }

    override suspend fun promptAndEncrypt(
        keyAlias: String,
        tier: HardwareSecurityTier,
        plaintext: ByteArray,
        promptInfo: BiometricPromptSpec
    ): BiometricResult<Pair<ByteArray, ByteArray>> {
        val delegate = IosPlatformBridge.biometricBackend
            ?: return BiometricResult.HardwareUnavailable("iOS Secure Enclave biometric bridge is not registered.")
        return if (autoLockController != null) {
            autoLockController.withSystemDialogExemption {
                delegate.promptAndEncrypt(keyAlias, tier, plaintext, promptInfo)
            }
        } else {
            delegate.promptAndEncrypt(keyAlias, tier, plaintext, promptInfo)
        }
    }

    override suspend fun promptAndDecrypt(
        keyAlias: String,
        iv: ByteArray,
        ciphertextWithTag: ByteArray,
        promptInfo: BiometricPromptSpec
    ): BiometricResult<ByteArray> {
        val delegate = IosPlatformBridge.biometricBackend
            ?: return BiometricResult.HardwareUnavailable("iOS Secure Enclave biometric bridge is not registered.")
        return if (autoLockController != null) {
            autoLockController.withSystemDialogExemption {
                delegate.promptAndDecrypt(keyAlias, iv, ciphertextWithTag, promptInfo)
            }
        } else {
            delegate.promptAndDecrypt(keyAlias, iv, ciphertextWithTag, promptInfo)
        }
    }

    override fun deleteKey(keyAlias: String) {
        IosPlatformBridge.biometricBackend?.deleteKey(keyAlias)
    }
}
