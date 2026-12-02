package com.skal.deadbolt.core.vault.storage

/**
 * Hardened vault persistence contract enforcing the mandatory atomic write protocol:
 * 1. Write complete encrypted bytes to a sibling temporary file.
 * 2. Flush and `fsync` the file descriptor to stable storage.
 * 3. Re-read and run [verifyWritten] on the temporary file before replacing any live vault.
 * 4. Atomically rename the verified temporary file over the target path.
 */
interface AtomicFileStorage {
    fun exists(): Boolean
    fun readBytes(): ByteArray
    fun writeAtomically(
        bytes: ByteArray,
        verifyWritten: (ByteArray) -> Unit = {}
    )
    fun deleteIfExists(): Boolean
}
