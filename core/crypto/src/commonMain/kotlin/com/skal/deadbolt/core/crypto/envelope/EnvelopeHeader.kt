package com.skal.deadbolt.core.crypto.envelope

import com.skal.deadbolt.core.crypto.primitives.AeadAlgorithm
import com.skal.deadbolt.core.crypto.primitives.Argon2Params
import com.skal.deadbolt.core.crypto.primitives.Argon2Variant

/**
 * Deterministic binary header bound as Associated Authenticated Data (AAD) when wrapping a vault DEK.
 *
 * Binary layout (big-endian):
 * - `[0..3]`   Magic ASCII `"DBEK"` (`0x44, 0x42, 0x45, 0x4B`)
 * - `[4]`      Format version (`1`)
 * - `[5]`      AEAD cipher ID (`AeadAlgorithm.id`)
 * - `[6]`      Argon2 variant ID (`Argon2Variant.id`)
 * - `[7..10]`  Argon2 `memoryKiB` (int32 BE)
 * - `[11..14]` Argon2 `iterations` (int32 BE)
 * - `[15..18]` Argon2 `parallelism` (int32 BE)
 * - `[19..22]` Argon2 `outputLengthBytes` (int32 BE)
 * - `[23]`     Salt length (`32`)
 * - `[24..55]` Salt bytes (`32` bytes)
 * - `[56]`     Nonce length (`algorithm.nonceSizeBytes`)
 * - `[57..]`   Nonce bytes (`12` or `24` bytes)
 */
class EnvelopeHeader(
    val version: Byte = FORMAT_VERSION,
    val algorithm: AeadAlgorithm,
    val argon2Params: Argon2Params,
    salt: ByteArray,
    nonce: ByteArray
) {
    private val _salt: ByteArray = salt.copyOf()
    private val _nonce: ByteArray = nonce.copyOf()

    val salt: ByteArray
        get() = _salt.copyOf()

    val nonce: ByteArray
        get() = _nonce.copyOf()

    init {
        require(version == FORMAT_VERSION) {
            "Unsupported envelope format version: $version"
        }
        require(algorithm == AeadAlgorithm.AES_256_GCM || algorithm == AeadAlgorithm.XCHACHA20_POLY1305) {
            "Envelope header requires AES_256_GCM or XCHACHA20_POLY1305, got $algorithm"
        }
        require(_salt.size == SALT_SIZE_BYTES) {
            "Envelope salt must be $SALT_SIZE_BYTES bytes, got ${_salt.size}"
        }
        require(_nonce.size == algorithm.nonceSizeBytes) {
            "Envelope nonce for $algorithm must be ${algorithm.nonceSizeBytes} bytes, got ${_nonce.size}"
        }
        require(argon2Params.outputLengthBytes == algorithm.keySizeBytes) {
            "Argon2 output length must match KEK length (${algorithm.keySizeBytes}), got ${argon2Params.outputLengthBytes}"
        }
    }

    /**
     * Serializes this header into its canonical deterministic byte representation,
     * which is passed verbatim as AEAD Associated Authenticated Data (AAD).
     */
    fun toBytes(): ByteArray {
        val totalSize = FIXED_PREFIX_BYTES + _salt.size + 1 + _nonce.size
        val out = ByteArray(totalSize)
        var offset = 0

        MAGIC.copyInto(out, offset)
        offset += MAGIC.size

        out[offset++] = version
        out[offset++] = algorithm.id
        out[offset++] = argon2Params.variant.id

        offset = writeInt32BE(out, offset, argon2Params.memoryKiB)
        offset = writeInt32BE(out, offset, argon2Params.iterations)
        offset = writeInt32BE(out, offset, argon2Params.parallelism)
        offset = writeInt32BE(out, offset, argon2Params.outputLengthBytes)

        out[offset++] = _salt.size.toByte()
        _salt.copyInto(out, offset)
        offset += _salt.size

        out[offset++] = _nonce.size.toByte()
        _nonce.copyInto(out, offset)

        return out
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is EnvelopeHeader) return false
        return version == other.version &&
            algorithm == other.algorithm &&
            argon2Params == other.argon2Params &&
            _salt.contentEquals(other._salt) &&
            _nonce.contentEquals(other._nonce)
    }

    override fun hashCode(): Int {
        var result = version.toInt()
        result = 31 * result + algorithm.hashCode()
        result = 31 * result + argon2Params.hashCode()
        result = 31 * result + _salt.contentHashCode()
        result = 31 * result + _nonce.contentHashCode()
        return result
    }

    override fun toString(): String =
        "EnvelopeHeader(version=$version, algorithm=$algorithm, argon2Params=$argon2Params, " +
            "saltBytes=${_salt.size}, nonceBytes=${_nonce.size})"

    companion object {
        val MAGIC: ByteArray = byteArrayOf(0x44, 0x42, 0x45, 0x4B) // "DBEK"
        const val FORMAT_VERSION: Byte = 1
        const val SALT_SIZE_BYTES: Int = 32
        private const val FIXED_PREFIX_BYTES: Int = 4 + 1 + 1 + 1 + 16 + 1 // 24 bytes before salt

        fun fromBytes(bytes: ByteArray): EnvelopeHeader {
            val (header, consumed) = parsePrefix(bytes)
            require(consumed == bytes.size) {
                "Unexpected trailing bytes after EnvelopeHeader: expected $consumed, got ${bytes.size}"
            }
            return header
        }

        internal fun parsePrefix(bytes: ByteArray): Pair<EnvelopeHeader, Int> {
            require(bytes.size >= FIXED_PREFIX_BYTES + SALT_SIZE_BYTES + 1) {
                "Truncated EnvelopeHeader: only ${bytes.size} bytes."
            }
            for (i in MAGIC.indices) {
                require(bytes[i] == MAGIC[i]) { "Invalid EnvelopeHeader magic bytes." }
            }
            var offset = MAGIC.size

            val version = bytes[offset++]
            require(version == FORMAT_VERSION) {
                "Unsupported EnvelopeHeader version: $version"
            }

            val algorithm = AeadAlgorithm.fromId(bytes[offset++])
            val argon2Variant = Argon2Variant.fromId(bytes[offset++])

            val memoryKiB = readInt32BE(bytes, offset); offset += 4
            val iterations = readInt32BE(bytes, offset); offset += 4
            val parallelism = readInt32BE(bytes, offset); offset += 4
            val outputLengthBytes = readInt32BE(bytes, offset); offset += 4

            val saltLen = bytes[offset++].toInt() and 0xFF
            require(saltLen == SALT_SIZE_BYTES) {
                "Invalid EnvelopeHeader salt length: $saltLen"
            }
            require(bytes.size >= offset + saltLen + 1) {
                "Truncated EnvelopeHeader salt."
            }
            val salt = bytes.copyOfRange(offset, offset + saltLen)
            offset += saltLen

            val nonceLen = bytes[offset++].toInt() and 0xFF
            require(nonceLen == algorithm.nonceSizeBytes) {
                "Invalid EnvelopeHeader nonce length $nonceLen for $algorithm."
            }
            require(bytes.size >= offset + nonceLen) {
                "Truncated EnvelopeHeader nonce."
            }
            val nonce = bytes.copyOfRange(offset, offset + nonceLen)
            offset += nonceLen

            val params = Argon2Params(
                variant = argon2Variant,
                memoryKiB = memoryKiB,
                iterations = iterations,
                parallelism = parallelism,
                outputLengthBytes = outputLengthBytes
            )
            return EnvelopeHeader(
                version = version,
                algorithm = algorithm,
                argon2Params = params,
                salt = salt,
                nonce = nonce
            ) to offset
        }

        private fun writeInt32BE(dest: ByteArray, offset: Int, value: Int): Int {
            dest[offset] = ((value ushr 24) and 0xFF).toByte()
            dest[offset + 1] = ((value ushr 16) and 0xFF).toByte()
            dest[offset + 2] = ((value ushr 8) and 0xFF).toByte()
            dest[offset + 3] = (value and 0xFF).toByte()
            return offset + 4
        }

        private fun readInt32BE(src: ByteArray, offset: Int): Int =
            ((src[offset].toInt() and 0xFF) shl 24) or
                ((src[offset + 1].toInt() and 0xFF) shl 16) or
                ((src[offset + 2].toInt() and 0xFF) shl 8) or
                (src[offset + 3].toInt() and 0xFF)
    }
}

/**
 * Container holding an authenticated [EnvelopeHeader] alongside the AEAD-wrapped DEK ciphertext+tag.
 */
class WrappedDekEnvelope(
    val header: EnvelopeHeader,
    encryptedDekWithTag: ByteArray
) {
    private val _encryptedDekWithTag: ByteArray = encryptedDekWithTag.copyOf()

    val encryptedDekWithTag: ByteArray
        get() = _encryptedDekWithTag.copyOf()

    init {
        require(_encryptedDekWithTag.size == EXPECTED_CIPHERTEXT_WITH_TAG_BYTES) {
            "Wrapped DEK ciphertext+tag must be $EXPECTED_CIPHERTEXT_WITH_TAG_BYTES bytes, got ${_encryptedDekWithTag.size}"
        }
    }

    /**
     * Serializes `headerBytes || encryptedDekWithTag` for durable storage.
     */
    fun toBytes(): ByteArray {
        val headerBytes = header.toBytes()
        val out = ByteArray(headerBytes.size + _encryptedDekWithTag.size)
        headerBytes.copyInto(out, 0)
        _encryptedDekWithTag.copyInto(out, headerBytes.size)
        return out
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is WrappedDekEnvelope) return false
        return header == other.header &&
            _encryptedDekWithTag.contentEquals(other._encryptedDekWithTag)
    }

    override fun hashCode(): Int {
        var result = header.hashCode()
        result = 31 * result + _encryptedDekWithTag.contentHashCode()
        return result
    }

    override fun toString(): String =
        "WrappedDekEnvelope(header=$header, ciphertextBytes=${_encryptedDekWithTag.size})"

    companion object {
        const val DEK_SIZE_BYTES: Int = 32
        const val EXPECTED_CIPHERTEXT_WITH_TAG_BYTES: Int = DEK_SIZE_BYTES + 16 // 48 bytes

        fun fromBytes(bytes: ByteArray): WrappedDekEnvelope {
            val (header, headerLen) = EnvelopeHeader.parsePrefix(bytes)
            val remaining = bytes.size - headerLen
            require(remaining == EXPECTED_CIPHERTEXT_WITH_TAG_BYTES) {
                "Invalid wrapped DEK payload length: expected $EXPECTED_CIPHERTEXT_WITH_TAG_BYTES, got $remaining"
            }
            val ciphertextWithTag = bytes.copyOfRange(headerLen, bytes.size)
            return WrappedDekEnvelope(header, ciphertextWithTag)
        }
    }
}
