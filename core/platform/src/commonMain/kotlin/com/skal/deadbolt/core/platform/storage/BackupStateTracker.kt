package com.skal.deadbolt.core.platform.storage

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

data class BackupState(
    val changesSinceLastExport: Int = 0,
    val lastExportEpochSeconds: Long? = null,
    val lastExportFileName: String? = null
)

/**
 * Tracks unsaved vault mutations since the last encrypted SAF/Document export and persists
 * state atomically in non-backed-up private storage using a compact zero-dependency binary format.
 */
class BackupStateTracker(
    private val store: AtomicByteStore
) {
    private val _state = MutableStateFlow(loadInitial())
    val state: StateFlow<BackupState> = _state.asStateFlow()

    fun recordVaultMutation() {
        val current = _state.value
        val updated = current.copy(changesSinceLastExport = current.changesSinceLastExport + 1)
        persist(updated)
        _state.value = updated
    }

    fun recordExportSuccess(epochSeconds: Long, fileName: String) {
        val updated = BackupState(
            changesSinceLastExport = 0,
            lastExportEpochSeconds = epochSeconds,
            lastExportFileName = fileName
        )
        persist(updated)
        _state.value = updated
    }

    fun reset() {
        store.delete()
        _state.value = BackupState()
    }

    private fun loadInitial(): BackupState {
        val raw = store.readAllBytes() ?: return BackupState()
        return decode(raw) ?: BackupState()
    }

    private fun persist(value: BackupState) {
        store.writeAtomic(encode(value))
    }

    companion object {
        private val MAGIC: ByteArray = byteArrayOf(0x44, 0x42, 0x42, 0x53) // "DBBS"
        private const val FORMAT_VERSION: Byte = 1

        internal fun encode(state: BackupState): ByteArray {
            val nameBytes = state.lastExportFileName?.encodeToByteArray() ?: ByteArray(0)
            val totalLen = 4 + 1 + 4 + 1 + 8 + 4 + nameBytes.size
            val out = ByteArray(totalLen)
            var pos = 0

            MAGIC.copyInto(out, pos); pos += 4
            out[pos++] = FORMAT_VERSION
            pos = writeIntBE(out, pos, state.changesSinceLastExport)
            out[pos++] = if (state.lastExportEpochSeconds != null) 1 else 0
            pos = writeLongBE(out, pos, state.lastExportEpochSeconds ?: 0L)
            pos = writeIntBE(out, pos, nameBytes.size)
            nameBytes.copyInto(out, pos)
            return out
        }

        internal fun decode(bytes: ByteArray): BackupState? {
            if (bytes.size < 22) return null
            for (i in MAGIC.indices) {
                if (bytes[i] != MAGIC[i]) return null
            }
            var pos = 4
            if (bytes[pos++] != FORMAT_VERSION) return null
            val changes = readIntBE(bytes, pos); pos += 4
            if (changes < 0) return null
            val hasExport = bytes[pos++] != 0.toByte()
            val epoch = readLongBE(bytes, pos); pos += 8
            val nameLen = readIntBE(bytes, pos); pos += 4
            if (nameLen < 0 || pos + nameLen != bytes.size) return null
            val fileName = if (nameLen == 0) null else bytes.copyOfRange(pos, pos + nameLen).decodeToString()

            return BackupState(
                changesSinceLastExport = changes,
                lastExportEpochSeconds = if (hasExport) epoch else null,
                lastExportFileName = fileName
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

        private fun writeLongBE(dest: ByteArray, offset: Int, v: Long): Int {
            for (i in 0 until 8) {
                dest[offset + i] = ((v ushr (56 - i * 8)) and 0xFFL).toByte()
            }
            return offset + 8
        }

        private fun readLongBE(src: ByteArray, offset: Int): Long {
            var res = 0L
            for (i in 0 until 8) {
                res = (res shl 8) or (src[offset + i].toLong() and 0xFFL)
            }
            return res
        }
    }
}
