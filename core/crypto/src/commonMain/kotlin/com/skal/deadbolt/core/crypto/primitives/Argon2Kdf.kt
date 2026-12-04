package com.skal.deadbolt.core.crypto.primitives

import com.skal.deadbolt.core.crypto.memory.SecretBytes

enum class Argon2Variant(val id: Byte) {
    /** Hybrid Argon2id (RFC 9106) — default for all new Deadbolt vaults. */
    ARGON2_ID(1),

    /** Data-dependent Argon2d (RFC 9106) — supported for reading external KDBX 4.x vaults. */
    ARGON2_D(2);

    companion object {
        fun fromId(id: Byte): Argon2Variant =
            entries.firstOrNull { it.id == id }
                ?: throw IllegalArgumentException("Unsupported Argon2Variant id: $id")
    }
}

data class Argon2Params(
    val variant: Argon2Variant,
    val memoryKiB: Int,
    val iterations: Int,
    val parallelism: Int,
    val outputLengthBytes: Int = DEFAULT_OUTPUT_LENGTH_BYTES,
    val version: Int = VERSION_13
) {
    init {
        require(memoryKiB >= MIN_MEMORY_KIB) {
            "Argon2 memoryKiB must be >= $MIN_MEMORY_KIB, got $memoryKiB"
        }
        require(iterations >= MIN_ITERATIONS) {
            "Argon2 iterations must be >= $MIN_ITERATIONS, got $iterations"
        }
        require(parallelism >= MIN_PARALLELISM) {
            "Argon2 parallelism must be >= $MIN_PARALLELISM, got $parallelism"
        }
        require(memoryKiB >= 8 * parallelism) {
            "Argon2 memoryKiB ($memoryKiB) must be >= 8 * parallelism (${8 * parallelism})"
        }
        require(outputLengthBytes >= MIN_OUTPUT_LENGTH_BYTES) {
            "Argon2 outputLengthBytes must be >= $MIN_OUTPUT_LENGTH_BYTES, got $outputLengthBytes"
        }
        require(version == VERSION_13 || version == VERSION_10) {
            "Unsupported Argon2 version: 0x${version.toString(16)}"
        }
    }

    companion object {
        const val MIN_MEMORY_KIB: Int = 8
        const val MIN_ITERATIONS: Int = 1
        const val MIN_PARALLELISM: Int = 1
        const val MIN_SALT_LENGTH_BYTES: Int = 16
        const val MIN_OUTPUT_LENGTH_BYTES: Int = 4
        const val DEFAULT_OUTPUT_LENGTH_BYTES: Int = 32
        const val VERSION_10: Int = 0x10
        const val VERSION_13: Int = 0x13

        /**
         * Default mobile-tuned Argon2id profile: 32 MiB memory (safe for iOS AutoFill extension
         * RAM budgets), 3 iterations, 1 lane, 256-bit output.
         */
        val DEFAULT_MOBILE: Argon2Params = Argon2Params(
            variant = Argon2Variant.ARGON2_ID,
            memoryKiB = 32_768,
            iterations = 3,
            parallelism = 1,
            outputLengthBytes = DEFAULT_OUTPUT_LENGTH_BYTES,
            version = VERSION_13
        )
    }
}

interface Argon2Kdf {

    /**
     * Derives a key of length [Argon2Params.outputLengthBytes] using RFC 9106 Argon2 v1.3.
     *
     * @param secret Input secret material (Master Password or composite seed).
     * @param salt Random salt; MUST be at least [Argon2Params.MIN_SALT_LENGTH_BYTES] (16) bytes.
     * @param params Validated [Argon2Params].
     * @param pepper Optional Argon2 secret key parameter `K` (empty by default).
     * @param associatedData Optional Argon2 associated data `X` (empty by default).
     */
    fun deriveKey(
        secret: SecretBytes,
        salt: ByteArray,
        params: Argon2Params,
        pepper: ByteArray = ByteArray(0),
        associatedData: ByteArray = ByteArray(0)
    ): SecretBytes
}

expect fun platformArgon2Kdf(): Argon2Kdf
