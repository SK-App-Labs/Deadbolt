package com.skal.deadbolt.core.vault.kdbx

import com.skal.deadbolt.core.vault.model.VaultUuid

enum class KdbxCipher {
    CHACHA20,
    AES_256_CBC
}

enum class KdbxCompression {
    NONE,
    GZIP
}

object KdbxConstants {

    // KDBX 4.x magic signatures and version (little-endian uint32)
    const val SIG1: UInt = 0x9AA2D903u
    const val SIG2: UInt = 0xB54BFB67u
    const val VERSION_4_0: UInt = 0x00040000u
    const val VERSION_4_1: UInt = 0x00040001u
    const val VERSION_MAJOR_4: Int = 4

    // Outer header TLV field IDs
    const val HEADER_END: Byte = 0
    const val HEADER_COMMENT: Byte = 1
    const val HEADER_CIPHER_ID: Byte = 2
    const val HEADER_COMPRESSION_FLAGS: Byte = 3
    const val HEADER_MASTER_SEED: Byte = 4
    const val HEADER_ENCRYPTION_IV: Byte = 7
    const val HEADER_KDF_PARAMETERS: Byte = 11
    const val HEADER_PUBLIC_CUSTOM_DATA: Byte = 12

    // Compression flags
    const val COMPRESSION_NONE: UInt = 0u
    const val COMPRESSION_GZIP: UInt = 1u

    // Inner header TLV field IDs
    const val INNER_END: Byte = 0x00
    const val INNER_RANDOM_STREAM_ID: Byte = 0x01
    const val INNER_RANDOM_STREAM_KEY: Byte = 0x02
    const val INNER_BINARY: Byte = 0x03

    // Inner random stream algorithms
    const val IRS_NONE: Int = 0
    const val IRS_ARC4_VARIANT: Int = 1
    const val IRS_SALSA20: Int = 2
    const val IRS_CHACHA20: Int = 3

    // Standard KDBX 4 cipher UUIDs
    val CIPHER_AES_256_CBC_UUID: VaultUuid =
        VaultUuid.fromHex("31c1f2e6bf714350be5805216afc5aff")
    val CIPHER_CHACHA20_UUID: VaultUuid =
        VaultUuid.fromHex("d6038a2b8b6f4cb5a524339a31dbb59a")

    // Standard KDBX 4 KDF UUIDs
    val KDF_ARGON2D_UUID: VaultUuid =
        VaultUuid.fromHex("ef636ddf8c29444b91f7a9a403e30a0c")
    val KDF_ARGON2ID_UUID: VaultUuid =
        VaultUuid.fromHex("9e298b1956db4773b23dfc3ec6f0a1e6")
    val KDF_AES_UUID: VaultUuid =
        VaultUuid.fromHex("c9d9f39a628a4460bf740d08c18a4fea")

    // Argon2 KDF parameter dictionary keys and version
    const val KDF_KEY_UUID: String = "\$UUID"
    const val KDF_KEY_SALT: String = "S"
    const val KDF_KEY_PARALLELISM: String = "P"
    const val KDF_KEY_MEMORY_BYTES: String = "M"
    const val KDF_KEY_ITERATIONS: String = "I"
    const val KDF_KEY_VERSION: String = "V"
    const val KDF_KEY_SECRET: String = "K"
    const val KDF_KEY_ASSOC_DATA: String = "A"

    const val ARGON2_VERSION_10: UInt = 0x10u
    const val ARGON2_VERSION_13: UInt = 0x13u

    // Standard entry string field keys
    const val FIELD_TITLE: String = "Title"
    const val FIELD_USERNAME: String = "UserName"
    const val FIELD_PASSWORD: String = "Password"
    const val FIELD_URL: String = "URL"
    const val FIELD_NOTES: String = "Notes"
    const val FIELD_OTP: String = "otp"

    // Deadbolt CustomData keys (stored inside standard KDBX 4 <CustomData>)
    const val CD_ENTRY_CATEGORY: String = "Deadbolt.Category"
    const val CD_ANDROID_BINDINGS: String = "Deadbolt.AndroidBindings"
    const val CD_CONFLICT_ORIGIN: String = "Deadbolt.ConflictOrigin"
    const val CD_GENERATOR_HISTORY: String = "Deadbolt.GeneratorHistory"

    const val DEFAULT_HMAC_BLOCK_SIZE: Int = 1024 * 1024 // 1 MiB
    const val MASTER_SEED_SIZE: Int = 32
    const val KDF_SALT_SIZE: Int = 32
    const val INNER_STREAM_KEY_SIZE: Int = 64
    const val AES_CBC_IV_SIZE: Int = 16
    const val CHACHA20_IV_SIZE: Int = 12
}
