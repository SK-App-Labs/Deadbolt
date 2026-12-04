package com.skal.deadbolt.core.crypto.primitives

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters

private object AndroidArgon2Kdf : Argon2Kdf {

    override fun deriveKey(
        secret: SecretBytes,
        salt: ByteArray,
        params: Argon2Params,
        pepper: ByteArray,
        associatedData: ByteArray
    ): SecretBytes {
        require(salt.size >= Argon2Params.MIN_SALT_LENGTH_BYTES) {
            "Argon2 salt must be at least ${Argon2Params.MIN_SALT_LENGTH_BYTES} bytes, got ${salt.size}"
        }

        val bcType = when (params.variant) {
            Argon2Variant.ARGON2_ID -> Argon2Parameters.ARGON2_id
            Argon2Variant.ARGON2_D -> Argon2Parameters.ARGON2_d
        }

        val bcVersion = when (params.version) {
            Argon2Params.VERSION_10 -> Argon2Parameters.ARGON2_VERSION_10
            else -> Argon2Parameters.ARGON2_VERSION_13
        }

        val builder = Argon2Parameters.Builder(bcType)
            .withVersion(bcVersion)
            .withSalt(salt)
            .withMemoryAsKB(params.memoryKiB)
            .withIterations(params.iterations)
            .withParallelism(params.parallelism)

        if (pepper.isNotEmpty()) {
            builder.withSecret(pepper)
        }
        if (associatedData.isNotEmpty()) {
            builder.withAdditional(associatedData)
        }

        val bcParams = builder.build()
        val generator = Argon2BytesGenerator()
        generator.init(bcParams)

        val output = ByteArray(params.outputLengthBytes)
        try {
            secret.useBytes { secretBytes ->
                generator.generateBytes(secretBytes, output, 0, output.size)
            }
            return SecretBytes.adopt(output)
        } catch (t: Throwable) {
            output.fill(0)
            throw CryptoException("Argon2 key derivation failed", t)
        }
    }
}

actual fun platformArgon2Kdf(): Argon2Kdf = AndroidArgon2Kdf
