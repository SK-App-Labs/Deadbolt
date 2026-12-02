@file:OptIn(ExperimentalForeignApi::class, BetaInteropApi::class)

package com.skal.deadbolt.core.platform.storage

import kotlinx.cinterop.BetaInteropApi
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.usePinned
import platform.Foundation.NSApplicationSupportDirectory
import platform.Foundation.NSData
import platform.Foundation.NSDataWritingAtomic
import platform.Foundation.NSFileManager
import platform.Foundation.NSURL
import platform.Foundation.NSURLIsExcludedFromBackupKey
import platform.Foundation.NSUserDomainMask
import platform.Foundation.create
import platform.Foundation.dataWithContentsOfFile
import platform.Foundation.writeToFile
import platform.posix.memcpy

/**
 * iOS backup-excluded Application Support storage (`NSURLIsExcludedFromBackupKey = true`).
 */
class IosPrivateStorage : AppPrivateStorage {

    private val baseDirPath: String by lazy {
        val fm = NSFileManager.defaultManager
        val appSupportUrl = fm.URLForDirectory(
            directory = NSApplicationSupportDirectory,
            inDomain = NSUserDomainMask,
            appropriateForURL = null,
            create = true,
            error = null
        )
        val deadboltDirUrl = appSupportUrl?.URLByAppendingPathComponent("Deadbolt", isDirectory = true)
            ?: NSURL.fileURLWithPath("/tmp/Deadbolt")
        val path = deadboltDirUrl.path ?: "/tmp/Deadbolt"
        fm.createDirectoryAtPath(path, withIntermediateDirectories = true, attributes = null, error = null)
        deadboltDirUrl.setResourceValue(true, forKey = NSURLIsExcludedFromBackupKey, error = null)
        path
    }

    override val vaultFilePath: String
        get() = "$baseDirPath/${AppPrivateStorage.VAULT_FILE_NAME}"

    override val biometricDekBlobPath: String
        get() = "$baseDirPath/${AppPrivateStorage.BIOMETRIC_DEK_FILE_NAME}"

    override val backupStatePath: String
        get() = "$baseDirPath/${AppPrivateStorage.BACKUP_STATE_FILE_NAME}"

    override fun createByteStore(filePath: String): AtomicByteStore = IosFileAtomicByteStore(filePath)
}

class IosFileAtomicByteStore(
    private val filePath: String
) : AtomicByteStore {

    override fun exists(): Boolean = NSFileManager.defaultManager.fileExistsAtPath(filePath)

    override fun readAllBytes(): ByteArray? {
        val data = NSData.dataWithContentsOfFile(filePath) ?: return null
        val len = data.length.toInt()
        if (len == 0) return ByteArray(0)
        val out = ByteArray(len)
        out.usePinned { pinned ->
            memcpy(pinned.addressOf(0), data.bytes, data.length)
        }
        return out
    }

    override fun writeAtomic(bytes: ByteArray) {
        val nsData = if (bytes.isEmpty()) {
            NSData()
        } else {
            bytes.usePinned { pinned ->
                NSData.create(bytes = pinned.addressOf(0), length = bytes.size.toULong())
            }
        }
        nsData.writeToFile(filePath, options = NSDataWritingAtomic, error = null)
        NSURL.fileURLWithPath(filePath)
            .setResourceValue(true, forKey = NSURLIsExcludedFromBackupKey, error = null)
    }

    override fun delete() {
        NSFileManager.defaultManager.removeItemAtPath(filePath, error = null)
    }
}
