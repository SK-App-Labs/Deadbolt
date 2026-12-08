@file:OptIn(ExperimentalForeignApi::class, BetaInteropApi::class)

package com.skal.deadbolt.core.platform.storage

import kotlinx.cinterop.BetaInteropApi
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.usePinned
import platform.Foundation.NSApplicationSupportDirectory
import platform.Foundation.NSData
import platform.Foundation.NSDataWritingAtomic
import platform.Foundation.NSDataWritingFileProtectionComplete
import platform.Foundation.NSFileManager
import platform.Foundation.NSFileProtectionComplete
import platform.Foundation.NSFileProtectionKey
import platform.Foundation.NSURL
import platform.Foundation.NSURLIsExcludedFromBackupKey
import platform.Foundation.NSUUID
import platform.Foundation.NSUserDomainMask
import platform.Foundation.create
import platform.Foundation.dataWithContentsOfFile
import platform.Foundation.writeToFile
import platform.posix.memcpy

/**
 * iOS shared App Group storage (`group.com.skal.deadbolt`) with `NSFileProtectionComplete`,
 * `NSURLIsExcludedFromBackupKey = true`, and atomic verified one-time migration from legacy
 * per-app `Application Support/Deadbolt/`.
 */
class IosPrivateStorage(
    private val appGroupId: String = APP_GROUP_IDENTIFIER
) : AppPrivateStorage {

    private val baseDirPath: String by lazy {
        resolveAndMigrateBaseDirectory()
    }

    override val vaultFilePath: String
        get() = "$baseDirPath/${AppPrivateStorage.VAULT_FILE_NAME}"

    override val biometricDekBlobPath: String
        get() = "$baseDirPath/${AppPrivateStorage.BIOMETRIC_DEK_FILE_NAME}"

    override val backupStatePath: String
        get() = "$baseDirPath/${AppPrivateStorage.BACKUP_STATE_FILE_NAME}"

    override fun createByteStore(filePath: String): AtomicByteStore = IosFileAtomicByteStore(filePath)

    private fun resolveAndMigrateBaseDirectory(): String {
        val fm = NSFileManager.defaultManager
        val legacyDirPath = resolveLegacyAppSupportDirPath(fm)
        val groupRootUrl = fm.containerURLForSecurityApplicationGroupIdentifier(appGroupId)

        val targetDirUrl = if (groupRootUrl != null) {
            groupRootUrl.URLByAppendingPathComponent("Deadbolt", isDirectory = true)
                ?: throw IllegalStateException("Unable to construct App Group Deadbolt storage URL.")
        } else {
            val legacyPath = legacyDirPath ?: throw IllegalStateException(
                "Unable to resolve iOS App Group or Application Support directory for Deadbolt."
            )
            NSURL.fileURLWithPath(legacyPath, isDirectory = true)
        }

        val targetPath = targetDirUrl.path
            ?: throw IllegalStateException("Resolved Deadbolt storage URL has no filesystem path.")

        ensureProtectedDirectory(fm, targetDirUrl, targetPath)

        if (groupRootUrl != null && legacyDirPath != null && legacyDirPath != targetPath) {
            migrateLegacyFilesAtomically(fm, legacyDirPath, targetPath)
        }

        return targetPath
    }

    private fun resolveLegacyAppSupportDirPath(fm: NSFileManager): String? {
        val appSupportUrl = fm.URLForDirectory(
            directory = NSApplicationSupportDirectory,
            inDomain = NSUserDomainMask,
            appropriateForURL = null,
            create = false,
            error = null
        ) ?: return null
        return appSupportUrl.URLByAppendingPathComponent("Deadbolt", isDirectory = true)?.path
    }

    private fun ensureProtectedDirectory(
        fm: NSFileManager,
        dirUrl: NSURL,
        dirPath: String
    ) {
        val attrs: Map<Any?, Any?> = mapOf(
            NSFileProtectionKey to NSFileProtectionComplete
        )
        val created = fm.createDirectoryAtPath(
            dirPath,
            withIntermediateDirectories = true,
            attributes = attrs,
            error = null
        )
        if (!created && !fm.fileExistsAtPath(dirPath)) {
            throw IllegalStateException("Unable to create Deadbolt private storage directory.")
        }
        fm.setAttributes(attrs, ofItemAtPath = dirPath, error = null)
        dirUrl.setResourceValue(true, forKey = NSURLIsExcludedFromBackupKey, error = null)
    }

    private fun migrateLegacyFilesAtomically(
        fm: NSFileManager,
        legacyDirPath: String,
        targetDirPath: String
    ) {
        if (!fm.fileExistsAtPath(legacyDirPath)) return

        for (fileName in MIGRATABLE_FILES) {
            val legacyFilePath = "$legacyDirPath/$fileName"
            val targetFilePath = "$targetDirPath/$fileName"
            if (!fm.fileExistsAtPath(legacyFilePath)) continue

            if (fm.fileExistsAtPath(targetFilePath)) {
                // Target already exists in App Group; do not overwrite newer shared data.
                continue
            }

            val legacyStore = IosFileAtomicByteStore(legacyFilePath)
            val targetStore = IosFileAtomicByteStore(targetFilePath)
            val bytes = legacyStore.readAllBytes() ?: continue
            try {
                targetStore.writeAtomic(bytes)
                fm.removeItemAtPath(legacyFilePath, error = null)
            } finally {
                bytes.fill(0)
            }
        }
    }

    companion object {
        const val APP_GROUP_IDENTIFIER: String = "group.com.skal.deadbolt"
        private const val AUTOLOCK_CONFIG_FILE_NAME: String = "autolock_config.bin"
        private val MIGRATABLE_FILES: List<String> = listOf(
            AppPrivateStorage.VAULT_FILE_NAME,
            AppPrivateStorage.BIOMETRIC_DEK_FILE_NAME,
            AppPrivateStorage.BACKUP_STATE_FILE_NAME,
            AUTOLOCK_CONFIG_FILE_NAME
        )
    }
}

class IosFileAtomicByteStore(
    private val filePath: String
) : AtomicByteStore {

    override fun exists(): Boolean = NSFileManager.defaultManager.fileExistsAtPath(filePath)

    override fun readAllBytes(): ByteArray? = readBytesFromPath(filePath)

    override fun writeAtomic(
        bytes: ByteArray,
        verifyBeforeCommit: (ByteArray) -> Unit
    ) {
        val fm = NSFileManager.defaultManager
        val tempPath = "$filePath.${NSUUID().UUIDString}.tmp"
        val tempUrl = NSURL.fileURLWithPath(tempPath)
        var committed = false
        try {
            val nsData = if (bytes.isEmpty()) {
                NSData()
            } else {
                bytes.usePinned { pinned ->
                    NSData.create(bytes = pinned.addressOf(0), length = bytes.size.toULong())
                }
            }
            val writeOptions = NSDataWritingAtomic or NSDataWritingFileProtectionComplete
            val wroteTemp = nsData.writeToFile(tempPath, options = writeOptions, error = null)
            if (!wroteTemp) {
                throw IllegalStateException("Failed to write temporary file atomically on iOS.")
            }
            tempUrl.setResourceValue(true, forKey = NSURLIsExcludedFromBackupKey, error = null)

            val readBack = readBytesFromPath(tempPath)
                ?: throw IllegalStateException("Failed to read back temporary file before commit.")
            try {
                if (!readBack.contentEquals(bytes)) {
                    throw IllegalStateException("Temporary file byte verification failed before commit.")
                }
                verifyBeforeCommit(readBack)
            } finally {
                readBack.fill(0)
            }

            val targetUrl = NSURL.fileURLWithPath(filePath)
            if (fm.fileExistsAtPath(filePath)) {
                val replaced = fm.replaceItemAtURL(
                    originalItemURL = targetUrl,
                    withItemAtURL = tempUrl,
                    backupItemName = null,
                    options = 0u,
                    resultingItemURL = null,
                    error = null
                )
                if (!replaced) {
                    throw IllegalStateException("Atomic replaceItemAtURL failed on iOS.")
                }
            } else {
                val moved = fm.moveItemAtURL(tempUrl, toURL = targetUrl, error = null)
                if (!moved) {
                    throw IllegalStateException("Atomic moveItemAtURL failed on iOS.")
                }
            }
            committed = true
            targetUrl.setResourceValue(true, forKey = NSURLIsExcludedFromBackupKey, error = null)
        } finally {
            if (!committed && fm.fileExistsAtPath(tempPath)) {
                fm.removeItemAtPath(tempPath, error = null)
            }
        }
    }

    override fun delete() {
        NSFileManager.defaultManager.removeItemAtPath(filePath, error = null)
    }

    private fun readBytesFromPath(path: String): ByteArray? {
        val data = NSData.dataWithContentsOfFile(path) ?: return null
        val len = data.length.toInt()
        if (len == 0) return ByteArray(0)
        val out = ByteArray(len)
        out.usePinned { pinned ->
            memcpy(pinned.addressOf(0), data.bytes, data.length)
        }
        return out
    }
}
