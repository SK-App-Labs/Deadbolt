package com.skal.deadbolt.core.vault.storage

import com.skal.deadbolt.core.vault.VaultStorageException
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption

/**
 * Hardened JVM/Android implementation of [AtomicFileStorage].
 *
 * Never truncates or overwrites the target vault file in place. All failures (I/O or
 * [verifyWritten] verification errors) leave any pre-existing target file completely untouched
 * and clean up the temporary file.
 */
class JvmAtomicFileStorage(
    private val targetPath: Path
) : AtomicFileStorage {

    constructor(targetFile: File) : this(targetFile.toPath())

    override fun exists(): Boolean = Files.exists(targetPath)

    override fun readBytes(): ByteArray {
        if (!Files.exists(targetPath)) {
            throw VaultStorageException("Vault file does not exist: $targetPath")
        }
        return try {
            Files.readAllBytes(targetPath)
        } catch (e: IOException) {
            throw VaultStorageException("Failed to read vault file: ${e.message}", e)
        }
    }

    override fun writeAtomically(
        bytes: ByteArray,
        verifyWritten: (ByteArray) -> Unit
    ) {
        val parentDir = targetPath.toAbsolutePath().parent
            ?: throw VaultStorageException("Target vault path has no parent directory: $targetPath")

        var tempPath: Path? = null
        var readBack: ByteArray? = null

        try {
            Files.createDirectories(parentDir)
            val prefix = ".${targetPath.fileName}.tmp."
            tempPath = Files.createTempFile(parentDir, prefix, ".part")

            // 1. Write complete payload to sibling temp file, flush, and fsync descriptor
            FileOutputStream(tempPath.toFile()).use { fos ->
                fos.write(bytes)
                fos.flush()
                fos.fd.sync()
            }

            // 2. Re-read written temp file and verify byte equality + caller integrity callback
            readBack = Files.readAllBytes(tempPath)
            if (!readBack.contentEquals(bytes)) {
                throw VaultStorageException("Written temporary vault file failed byte-for-byte verification.")
            }
            verifyWritten(readBack)

            // 3. Atomically move verified temp file over target path
            try {
                Files.move(
                    tempPath,
                    targetPath,
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING
                )
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(
                    tempPath,
                    targetPath,
                    StandardCopyOption.REPLACE_EXISTING
                )
            }

            // 4. Best-effort parent directory fsync (supported on Linux/Android ext4/f2fs; ignored on Windows)
            try {
                FileChannel.open(parentDir, StandardOpenOption.READ).use { dirChannel ->
                    dirChannel.force(true)
                }
            } catch (_: IOException) {
                // Directory fsync is not supported on all host filesystems
            }
        } catch (e: VaultStorageException) {
            throw e
        } catch (e: IOException) {
            throw VaultStorageException("Atomic vault write failed: ${e.message}", e)
        } catch (e: Throwable) {
            throw VaultStorageException("Vault verification before atomic commit failed: ${e.message}", e)
        } finally {
            readBack?.fill(0)
            if (tempPath != null) {
                try {
                    Files.deleteIfExists(tempPath)
                } catch (_: IOException) {
                    // Best-effort cleanup
                }
            }
        }
    }

    override fun deleteIfExists(): Boolean = try {
        Files.deleteIfExists(targetPath)
    } catch (e: IOException) {
        throw VaultStorageException("Failed to delete vault file: ${e.message}", e)
    }
}
