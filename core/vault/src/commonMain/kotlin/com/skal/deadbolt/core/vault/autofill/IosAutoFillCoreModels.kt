package com.skal.deadbolt.core.vault.autofill

import com.skal.deadbolt.core.vault.kdbx.KdbxCodec
import com.skal.deadbolt.core.vault.kdbx.KdbxReadMetadata
import com.skal.deadbolt.core.vault.model.Vault

/**
 * Strictly non-secret QuickType credential identity metadata for iOS `ASCredentialIdentityStore`.
 * NEVER contains passwords, notes, or TOTP secrets.
 */
data class QuickTypeIdentityRecord(
    val entryUuidHex: String,
    val domain: String,
    val username: String
)

/**
 * Extracts non-secret domain/username QuickType identities from an unlocked [Vault],
 * strictly excluding entries inside the Recycle Bin subtree and entries missing credentials.
 */
object QuickTypeIdentityExtractor {

    fun extract(vault: Vault): List<QuickTypeIdentityRecord> {
        vault.ensureOpen()
        val recycleBinUuids = vault.collectRecycleBinGroupUuids()
        val seen = HashSet<QuickTypeIdentityRecord>()
        val result = mutableListOf<QuickTypeIdentityRecord>()

        for ((parentUuid, entry) in vault.rootGroup.allEntriesWithParent()) {
            if (parentUuid in recycleBinUuids) continue
            if (entry.password.size == 0) continue
            val cleanUser = entry.username.trim()
            if (cleanUser.isEmpty()) continue
            val domain = AutofillMatcher.extractHost(entry.url) ?: continue

            val record = QuickTypeIdentityRecord(
                entryUuidHex = entry.uuid.toHyphenatedString(),
                domain = domain,
                username = cleanUser
            )
            if (seen.add(record)) {
                result.add(record)
            }
        }

        return result.sortedWith(
            compareBy<QuickTypeIdentityRecord> { it.domain }
                .thenBy { it.username.lowercase() }
                .thenBy { it.entryUuidHex }
        )
    }
}

sealed class ExtensionKdfCheck {
    data class Allowed(val metadata: KdbxReadMetadata) : ExtensionKdfCheck()
    data class MemoryTooHigh(val requiredMemoryKiB: Int, val maxSupportedKiB: Int) : ExtensionKdfCheck()
    data class InvalidHeader(val reason: String) : ExtensionKdfCheck()
}

/**
 * Pre-decryption header guardrail for memory-constrained iOS AutoFill Extension processes.
 * Rejects KDBX containers whose Argon2 memory cost exceeds 48 MiB before KDF allocation occurs.
 */
object VaultExtensionGuard {
    const val MAX_EXTENSION_KDF_MEMORY_KIB: Int = 49_152

    fun inspectHeaderForExtension(
        kdbxBytes: ByteArray,
        codec: KdbxCodec = KdbxCodec()
    ): ExtensionKdfCheck {
        return try {
            val metadata = codec.inspectHeader(kdbxBytes)
            if (metadata.kdfParams.memoryKiB > MAX_EXTENSION_KDF_MEMORY_KIB) {
                ExtensionKdfCheck.MemoryTooHigh(
                    requiredMemoryKiB = metadata.kdfParams.memoryKiB,
                    maxSupportedKiB = MAX_EXTENSION_KDF_MEMORY_KIB
                )
            } else {
                ExtensionKdfCheck.Allowed(metadata)
            }
        } catch (t: Throwable) {
            ExtensionKdfCheck.InvalidHeader(t.message ?: "Malformed or unsupported KDBX 4 header.")
        }
    }
}
