package com.skal.deadbolt.core.crypto.random

import java.security.SecureRandom

private object AndroidSecureRandomProvider : BaseSecureRandomProvider() {
    // OS-seeded JCA SecureRandom; never manually seeded.
    private val secureRandom = SecureRandom()

    override fun fillPlatformBytes(destination: ByteArray) {
        secureRandom.nextBytes(destination)
    }
}

actual fun platformSecureRandom(): SecureRandomProvider = AndroidSecureRandomProvider
