@file:OptIn(ExperimentalForeignApi::class)

package com.skal.deadbolt.core.crypto.random

import com.skal.deadbolt.core.crypto.primitives.CryptoException
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.convert
import kotlinx.cinterop.usePinned
import platform.Security.SecRandomCopyBytes
import platform.Security.errSecSuccess
import platform.Security.kSecRandomDefault

private object IosSecureRandomProvider : BaseSecureRandomProvider() {

    override fun fillPlatformBytes(destination: ByteArray) {
        if (destination.isEmpty()) return
        val status = destination.usePinned { pinned ->
            SecRandomCopyBytes(
                kSecRandomDefault,
                destination.size.convert(),
                pinned.addressOf(0)
            )
        }
        if (status != errSecSuccess) {
            destination.fill(0)
            throw CryptoException("iOS SecRandomCopyBytes failed with OSStatus=$status")
        }
    }
}

actual fun platformSecureRandom(): SecureRandomProvider = IosSecureRandomProvider
