package com.skal.deadbolt.shared.session

import com.skal.deadbolt.core.platform.security.AutoLockConfig
import com.skal.deadbolt.core.platform.storage.AtomicByteStore

/**
 * Persists [AutoLockConfig] in non-backed-up private storage using a compact, zero-dependency
 * binary format (`DBAL` magic + version + flags + big-endian ints).
 */
class AutoLockConfigStore(
    private val store: AtomicByteStore
) {
    fun load(): AutoLockConfig {
        val raw = store.readAllBytes() ?: return AutoLockConfig()
        return decode(raw) ?: AutoLockConfig()
    }

    fun save(config: AutoLockConfig) {
        store.writeAtomic(encode(config))
    }

    fun clear() {
        store.delete()
    }

    companion object {
        private val MAGIC: ByteArray = byteArrayOf(0x44, 0x42, 0x41, 0x4C) // "DBAL"
        private const val FORMAT_VERSION: Byte = 1
        private const val TOTAL_LEN: Int = 4 + 1 + 1 + 1 + 4 + 4 // 15 bytes

        const val CONFIG_FILE_NAME: String = "autolock_config.bin"

        fun deriveSiblingPath(existingPath: String, fileName: String = CONFIG_FILE_NAME): String {
            val lastSep = maxOf(existingPath.lastIndexOf('/'), existingPath.lastIndexOf('\\'))
            return if (lastSep >= 0) {
                "${existingPath.substring(0, lastSep + 1)}$fileName"
            } else {
                fileName
            }
        }

        internal fun encode(config: AutoLockConfig): ByteArray {
            val out = ByteArray(TOTAL_LEN)
            var pos = 0
            MAGIC.copyInto(out, pos); pos += 4
            out[pos++] = FORMAT_VERSION
            out[pos++] = if (config.lockOnBackground) 1 else 0
            out[pos++] = if (config.lockOnScreenOff) 1 else 0
            pos = writeIntBE(out, pos, config.idleTimeoutSeconds)
            writeIntBE(out, pos, config.backgroundGraceSeconds)
            return out
        }

        internal fun decode(bytes: ByteArray): AutoLockConfig? {
            if (bytes.size != TOTAL_LEN) return null
            for (i in MAGIC.indices) {
                if (bytes[i] != MAGIC[i]) return null
            }
            var pos = 4
            if (bytes[pos++] != FORMAT_VERSION) return null
            val lockOnBackground = bytes[pos++] != 0.toByte()
            val lockOnScreenOff = bytes[pos++] != 0.toByte()
            val idleTimeout = readIntBE(bytes, pos); pos += 4
            val graceSeconds = readIntBE(bytes, pos)
            if (idleTimeout < 0 || graceSeconds < 0) return null
            return AutoLockConfig(
                lockOnBackground = lockOnBackground,
                lockOnScreenOff = lockOnScreenOff,
                idleTimeoutSeconds = idleTimeout,
                backgroundGraceSeconds = graceSeconds
            )
        }

        private fun writeIntBE(dest: ByteArray, offset: Int, v: Int): Int {
            dest[offset] = ((v ushr 24) and 0xFF).toByte()
            dest[offset + 1] = ((v ushr 16) and 0xFF).toByte()
            dest[offset + 2] = ((v ushr 8) and 0xFF).toByte()
            dest[offset + 3] = (v and 0xFF).toByte()
            return offset + 4
        }

        private fun readIntBE(src: ByteArray, offset: Int): Int =
            ((src[offset].toInt() and 0xFF) shl 24) or
                ((src[offset + 1].toInt() and 0xFF) shl 16) or
                ((src[offset + 2].toInt() and 0xFF) shl 8) or
                (src[offset + 3].toInt() and 0xFF)
    }
}
