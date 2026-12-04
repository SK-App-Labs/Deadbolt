package com.skal.deadbolt.shared.session

import com.skal.deadbolt.core.platform.biometrics.BiometricAvailability
import com.skal.deadbolt.core.platform.biometrics.HardwareSecurityTier
import com.skal.deadbolt.core.platform.security.AutoLockConfig
import com.skal.deadbolt.core.platform.security.LockReason
import com.skal.deadbolt.core.platform.storage.BackupState
import com.skal.deadbolt.core.vault.model.EntryCategory
import com.skal.deadbolt.core.vault.model.Vault
import com.skal.deadbolt.core.vault.model.VaultGroup
import com.skal.deadbolt.core.vault.model.VaultUuid

/**
 * Redacted, UI-safe metadata summary of a vault entry.
 * NEVER contains passwords, TOTP URIs, protected custom fields, notes, or binary attachment bytes.
 */
data class EntryListItem(
    val uuid: VaultUuid,
    val title: String,
    val username: String,
    val url: String,
    val category: EntryCategory?,
    val tags: List<String>,
    val hasOtp: Boolean,
    val lastModifiedEpochSeconds: Long,
    val inRecycleBin: Boolean,
    val hasNotes: Boolean = false,
    val hasPassword: Boolean = false,
    val historyCount: Int = 0,
    val customFieldCount: Int = 0,
    val createdEpochSeconds: Long = lastModifiedEpochSeconds
)

typealias VaultEntryCardItem = EntryListItem

/**
 * Redacted, UI-safe metadata summary of the currently unlocked vault.
 */
data class VaultUiSummary(
    val databaseName: String,
    val databaseDescription: String,
    val entryCount: Int,
    val recycleBinCount: Int,
    val groupCount: Int,
    val entries: List<EntryListItem>
) {
    fun filterEntries(
        query: String,
        filter: VaultFilterChip
    ): List<EntryListItem> {
        val cleanQuery = query.trim()
        val targetCategory = filter.toCategoryOrNull()

        return entries
            .asSequence()
            .filter { item ->
                if (filter == VaultFilterChip.RECYCLE_BIN) {
                    item.inRecycleBin
                } else {
                    !item.inRecycleBin && (targetCategory == null || item.category == targetCategory)
                }
            }
            .filter { item ->
                if (cleanQuery.isEmpty()) {
                    true
                } else {
                    item.title.contains(cleanQuery, ignoreCase = true) ||
                        item.username.contains(cleanQuery, ignoreCase = true) ||
                        item.url.contains(cleanQuery, ignoreCase = true) ||
                        item.tags.any { tag -> tag.contains(cleanQuery, ignoreCase = true) }
                }
            }
            .sortedWith(
                compareBy<EntryListItem> { it.title.lowercase() }
                    .thenByDescending { it.lastModifiedEpochSeconds }
            )
            .toList()
    }

    companion object {
        fun fromVault(vault: Vault): VaultUiSummary {
            val recycleBinUuid = vault.meta.recycleBinUuid
            var groupCount = 0
            fun countGroups(group: VaultGroup) {
                groupCount++
                group.groups.forEach { countGroups(it) }
            }
            countGroups(vault.rootGroup)

            val allPairs = vault.rootGroup.allEntriesWithParent()
            var recycleCount = 0
            val items = allPairs.map { (parentUuid, entry) ->
                val inBin = recycleBinUuid != null && parentUuid == recycleBinUuid
                if (inBin) recycleCount++
                EntryListItem(
                    uuid = entry.uuid,
                    title = entry.title,
                    username = entry.username,
                    url = entry.url,
                    category = entry.category,
                    tags = entry.tags,
                    hasOtp = entry.otpUri != null,
                    lastModifiedEpochSeconds = entry.times.lastModificationTime,
                    inRecycleBin = inBin,
                    hasNotes = entry.notes.isNotBlank(),
                    hasPassword = entry.password.size > 0,
                    historyCount = entry.history.size,
                    customFieldCount = entry.customFields.size,
                    createdEpochSeconds = entry.times.creationTime
                )
            }

            return VaultUiSummary(
                databaseName = vault.meta.databaseName,
                databaseDescription = vault.meta.databaseDescription,
                entryCount = items.size - recycleCount,
                recycleBinCount = recycleCount,
                groupCount = groupCount,
                entries = items
            )
        }
    }
}

sealed interface VaultSessionState {
    data object Initializing : VaultSessionState

    data object NeedsOnboarding : VaultSessionState

    data class Locked(
        val hasBiometricBlob: Boolean,
        val biometricAvailability: BiometricAvailability,
        val lastLockReason: LockReason? = null,
        val biometricInvalidatedNotice: Boolean = false,
        val hardwareTier: HardwareSecurityTier? = null,
        val vaultName: String? = null
    ) : VaultSessionState

    data class Unlocked(
        val vaultSnapshot: VaultUiSummary,
        val backupState: BackupState,
        val hardwareTier: HardwareSecurityTier?,
        val autoLockConfig: AutoLockConfig = AutoLockConfig(),
        val generatorHistory: List<GeneratorHistoryItemSummary> = emptyList(),
        val pendingImport: PendingImportUiState? = null,
        val vaultRevision: Long = 0L
    ) : VaultSessionState
}

sealed interface UnlockOutcome {
    data object Success : UnlockOutcome
    data object Cancelled : UnlockOutcome
    data object WrongCredentials : UnlockOutcome
    data class CorruptedVault(val message: String) : UnlockOutcome
    data object BiometricInvalidated : UnlockOutcome
    data class BiometricLockout(val permanent: Boolean) : UnlockOutcome
    data class UnexpectedError(val message: String) : UnlockOutcome
}
