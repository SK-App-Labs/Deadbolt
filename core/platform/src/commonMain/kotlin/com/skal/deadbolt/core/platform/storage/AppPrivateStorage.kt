package com.skal.deadbolt.core.platform.storage

/**
 * Canonical non-backed-up private storage paths (`noBackupFilesDir` on Android,
 * `NSURLIsExcludedFromBackupKey` Application Support on iOS).
 */
interface AppPrivateStorage {
    val vaultFilePath: String
    val biometricDekBlobPath: String
    val backupStatePath: String

    fun createByteStore(filePath: String): AtomicByteStore

    companion object {
        const val VAULT_FILE_NAME: String = "deadbolt.kdbx"
        const val BIOMETRIC_DEK_FILE_NAME: String = "biometric_dek.bin"
        const val BACKUP_STATE_FILE_NAME: String = "backup_state.bin"
    }
}

/**
 * Minimal crash-safe atomic single-file byte store
 * (temp write -> flush + fsync -> pre-commit verification -> atomic rename -> dir fsync).
 */
interface AtomicByteStore {
    fun readAllBytes(): ByteArray?
    fun writeAtomic(
        bytes: ByteArray,
        verifyBeforeCommit: (ByteArray) -> Unit = {}
    )
    fun delete()
    fun exists(): Boolean
}
