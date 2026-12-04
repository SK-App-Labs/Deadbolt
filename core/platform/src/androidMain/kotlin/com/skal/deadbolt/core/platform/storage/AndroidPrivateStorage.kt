package com.skal.deadbolt.core.platform.storage

import android.content.Context
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/**
 * Resolves all Deadbolt private files strictly inside `context.noBackupFilesDir`.
 */
class AndroidPrivateStorage(context: Context) : AppPrivateStorage {

    private val baseDir: File = context.applicationContext.noBackupFilesDir

    override val vaultFilePath: String
        get() = File(baseDir, AppPrivateStorage.VAULT_FILE_NAME).absolutePath

    override val biometricDekBlobPath: String
        get() = File(baseDir, AppPrivateStorage.BIOMETRIC_DEK_FILE_NAME).absolutePath

    override val backupStatePath: String
        get() = File(baseDir, AppPrivateStorage.BACKUP_STATE_FILE_NAME).absolutePath

    override fun createByteStore(filePath: String): AtomicByteStore =
        AndroidFileAtomicByteStore(File(filePath))
}

/**
 * Crash-safe atomic single-file store:
 * `*.tmp` write -> flush + `fd.sync()` -> read-back byte equality + `verifyBeforeCommit` -> atomic move -> dir `fsync`.
 */
class AndroidFileAtomicByteStore(
    private val targetFile: File
) : AtomicByteStore {

    override fun exists(): Boolean = targetFile.exists() && targetFile.isFile

    override fun readAllBytes(): ByteArray? {
        if (!targetFile.exists()) return null
        return targetFile.readBytes()
    }

    override fun writeAtomic(
        bytes: ByteArray,
        verifyBeforeCommit: (ByteArray) -> Unit
    ) {
        val parent = targetFile.absoluteFile.parentFile
            ?: throw IOException("Target file has no parent directory.")
        if (!parent.exists() && !parent.mkdirs()) {
            throw IOException("Failed to create parent directory.")
        }

        val tempFile = File(parent, "${targetFile.name}.${System.nanoTime()}.tmp")
        var moved = false
        try {
            FileOutputStream(tempFile).use { fos ->
                fos.write(bytes)
                fos.flush()
                fos.fd.sync()
            }

            // Read back flushed temp file and verify BEFORE replacing the live file.
            val readBack = tempFile.readBytes()
            try {
                if (!readBack.contentEquals(bytes)) {
                    throw IOException("Atomic write pre-commit check failed: flushed temp bytes mismatch.")
                }
                verifyBeforeCommit(readBack)
            } finally {
                readBack.fill(0)
            }

            try {
                Files.move(
                    tempFile.toPath(),
                    targetFile.toPath(),
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING
                )
                moved = true
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(
                    tempFile.toPath(),
                    targetFile.toPath(),
                    StandardCopyOption.REPLACE_EXISTING
                )
                moved = true
            }

            // Best-effort parent directory fsync to make rename durable across sudden power loss.
            runCatching {
                java.nio.channels.FileChannel.open(
                    parent.toPath(),
                    java.nio.file.StandardOpenOption.READ
                ).use { dirChannel ->
                    dirChannel.force(true)
                }
            }
        } finally {
            if (!moved && tempFile.exists()) {
                tempFile.delete()
            }
        }
    }

    override fun delete() {
        if (targetFile.exists()) {
            targetFile.delete()
        }
    }
}
