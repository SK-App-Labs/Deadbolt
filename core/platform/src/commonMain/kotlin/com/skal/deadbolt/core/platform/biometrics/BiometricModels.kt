package com.skal.deadbolt.core.platform.biometrics

enum class HardwareSecurityTier(val id: Byte) {
    STRONGBOX(1),
    TEE(2),
    SECURE_ENCLAVE(3),
    UNAVAILABLE(0);

    companion object {
        fun fromId(id: Byte): HardwareSecurityTier =
            entries.firstOrNull { it.id == id }
                ?: throw IllegalArgumentException("Unknown HardwareSecurityTier id: $id")
    }
}

enum class BiometricAvailability {
    READY,
    NO_HARDWARE,
    HARDWARE_UNAVAILABLE,
    NONE_ENROLLED,
    SECURITY_UPDATE_REQUIRED,
    UNSUPPORTED
}

data class BiometricPromptSpec(
    val title: String,
    val subtitle: String? = null,
    val negativeButtonText: String = "Use Master Password",
    val keyAlias: String = DEFAULT_KEY_ALIAS
) {
    init {
        require(title.isNotBlank()) { "BiometricPromptSpec title must not be blank." }
        require(negativeButtonText.isNotBlank()) { "BiometricPromptSpec negativeButtonText must not be blank." }
        require(keyAlias.isNotBlank()) { "BiometricPromptSpec keyAlias must not be blank." }
    }

    companion object {
        const val DEFAULT_KEY_ALIAS: String = "deadbolt_vault_dek_wrap_v1"
    }
}

sealed interface BiometricResult<out T> {
    data class Success<T>(val value: T) : BiometricResult<T>
    data object Cancelled : BiometricResult<Nothing>
    data object KeyPermanentlyInvalidated : BiometricResult<Nothing>
    data class HardwareUnavailable(val reason: String) : BiometricResult<Nothing>
    data class Lockout(val permanent: Boolean) : BiometricResult<Nothing>
    data class Error(val code: Int, val message: String) : BiometricResult<Nothing>
}

/**
 * Hardware-wrapped DEK blob persisted in non-backed-up private app storage.
 *
 * Canonical binary format (big-endian):
 * - `[0..3]` Magic `"DBBK"` (`0x44, 0x42, 0x42, 0x4B`)
 * - `[4]`    Format version (`1`)
 * - `[5]`    [HardwareSecurityTier.id]
 * - `[6..7]` `keyAlias` UTF-8 byte length (uint16 BE)
 * - `[..]`   `keyAlias` UTF-8 bytes
 * - `[1B]`   `iv` length (12..32)
 * - `[..]`   `iv` bytes
 * - `[2B]`   `ciphertextWithTag` length (uint16 BE, >= 16)
 * - `[..]`   `ciphertextWithTag` bytes
 */
class BiometricWrappedDek(
    val version: Int = FORMAT_VERSION,
    val keyAlias: String,
    val tier: HardwareSecurityTier,
    iv: ByteArray,
    ciphertextWithTag: ByteArray
) {
    private val _iv: ByteArray = iv.copyOf()
    private val _ciphertextWithTag: ByteArray = ciphertextWithTag.copyOf()

    val iv: ByteArray
        get() = _iv.copyOf()

    val ciphertextWithTag: ByteArray
        get() = _ciphertextWithTag.copyOf()

    init {
        require(version == FORMAT_VERSION) {
            "Unsupported BiometricWrappedDek version: $version"
        }
        require(keyAlias.isNotBlank()) {
            "BiometricWrappedDek keyAlias must not be blank."
        }
        require(tier != HardwareSecurityTier.UNAVAILABLE) {
            "BiometricWrappedDek tier cannot be UNAVAILABLE."
        }
        require(_iv.size in MIN_IV_BYTES..MAX_IV_BYTES) {
            "Invalid IV size: ${_iv.size}"
        }
        require(_ciphertextWithTag.size >= MIN_CIPHERTEXT_WITH_TAG_BYTES) {
            "Invalid ciphertext+tag size: ${_ciphertextWithTag.size}"
        }
    }

    fun toBytes(): ByteArray {
        val aliasBytes = keyAlias.encodeToByteArray()
        require(aliasBytes.size <= 1024) { "keyAlias too long." }
        require(_ciphertextWithTag.size <= 4096) { "ciphertextWithTag too long." }

        val totalLen = 4 + 1 + 1 + 2 + aliasBytes.size + 1 + _iv.size + 2 + _ciphertextWithTag.size
        val out = ByteArray(totalLen)
        var pos = 0

        MAGIC.copyInto(out, pos); pos += 4
        out[pos++] = version.toByte()
        out[pos++] = tier.id
        pos = writeUInt16BE(out, pos, aliasBytes.size)
        aliasBytes.copyInto(out, pos); pos += aliasBytes.size
        out[pos++] = _iv.size.toByte()
        _iv.copyInto(out, pos); pos += _iv.size
        pos = writeUInt16BE(out, pos, _ciphertextWithTag.size)
        _ciphertextWithTag.copyInto(out, pos)

        return out
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is BiometricWrappedDek) return false
        return version == other.version &&
            keyAlias == other.keyAlias &&
            tier == other.tier &&
            _iv.contentEquals(other._iv) &&
            _ciphertextWithTag.contentEquals(other._ciphertextWithTag)
    }

    override fun hashCode(): Int {
        var result = version
        result = 31 * result + keyAlias.hashCode()
        result = 31 * result + tier.hashCode()
        result = 31 * result + _iv.contentHashCode()
        result = 31 * result + _ciphertextWithTag.contentHashCode()
        return result
    }

    override fun toString(): String =
        "BiometricWrappedDek(version=$version, keyAlias=$keyAlias, tier=$tier, ivBytes=${_iv.size}, ctBytes=${_ciphertextWithTag.size})"

    companion object {
        const val FORMAT_VERSION: Int = 1
        const val MIN_IV_BYTES: Int = 12
        const val MAX_IV_BYTES: Int = 32
        const val MIN_CIPHERTEXT_WITH_TAG_BYTES: Int = 16
        private val MAGIC: ByteArray = byteArrayOf(0x44, 0x42, 0x42, 0x4B) // "DBBK"

        fun fromBytes(bytes: ByteArray): BiometricWrappedDek {
            require(bytes.size >= 4 + 1 + 1 + 2 + 1 + 1 + MIN_IV_BYTES + 2 + MIN_CIPHERTEXT_WITH_TAG_BYTES) {
                "Truncated BiometricWrappedDek payload (${bytes.size} bytes)."
            }
            for (i in MAGIC.indices) {
                require(bytes[i] == MAGIC[i]) { "Invalid BiometricWrappedDek magic bytes." }
            }
            var pos = 4
            val version = bytes[pos++].toInt() and 0xFF
            require(version == FORMAT_VERSION) { "Unsupported BiometricWrappedDek version: $version" }

            val tier = HardwareSecurityTier.fromId(bytes[pos++])
            val aliasLen = readUInt16BE(bytes, pos); pos += 2
            require(aliasLen in 1..1024 && pos + aliasLen + 1 <= bytes.size) {
                "Invalid BiometricWrappedDek keyAlias length: $aliasLen"
            }
            val keyAlias = bytes.copyOfRange(pos, pos + aliasLen).decodeToString()
            pos += aliasLen

            val ivLen = bytes[pos++].toInt() and 0xFF
            require(ivLen in MIN_IV_BYTES..MAX_IV_BYTES && pos + ivLen + 2 <= bytes.size) {
                "Invalid BiometricWrappedDek IV length: $ivLen"
            }
            val iv = bytes.copyOfRange(pos, pos + ivLen)
            pos += ivLen

            val ctLen = readUInt16BE(bytes, pos); pos += 2
            require(ctLen >= MIN_CIPHERTEXT_WITH_TAG_BYTES && pos + ctLen == bytes.size) {
                "Invalid BiometricWrappedDek ciphertext length ($ctLen) or unexpected trailing bytes."
            }
            val ct = bytes.copyOfRange(pos, pos + ctLen)

            return BiometricWrappedDek(
                version = version,
                keyAlias = keyAlias,
                tier = tier,
                iv = iv,
                ciphertextWithTag = ct
            )
        }

        private fun writeUInt16BE(dest: ByteArray, offset: Int, value: Int): Int {
            dest[offset] = ((value ushr 8) and 0xFF).toByte()
            dest[offset + 1] = (value and 0xFF).toByte()
            return offset + 2
        }

        private fun readUInt16BE(src: ByteArray, offset: Int): Int =
            ((src[offset].toInt() and 0xFF) shl 8) or (src[offset + 1].toInt() and 0xFF)
    }
}
