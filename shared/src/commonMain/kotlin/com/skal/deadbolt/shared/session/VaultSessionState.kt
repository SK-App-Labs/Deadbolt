package com.skal.deadbolt.shared.session

import com.skal.deadbolt.core.platform.biometrics.BiometricAvailability
import com.skal.deadbolt.core.platform.biometrics.HardwareSecurityTier
import com.skal.deadbolt.core.platform.security.AutoLockConfig
import com.skal.deadbolt.core.platform.security.LockReason
import com.skal.deadbolt.core.platform.storage.BackupState
import com.skal.deadbolt.core.vault.kdbx.KdbxWriteOptions
import com.skal.deadbolt.core.vault.model.EntryCategory
import com.skal.deadbolt.core.vault.model.Vault
import com.skal.deadbolt.core.vault.model.VaultGroup
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.core.vault.totp.OtpAuthUriParser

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
    val createdEpochSeconds: Long = lastModifiedEpochSeconds,
    val groupUuid: VaultUuid? = null,
    val attachmentCount: Int = 0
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
    val entries: List<EntryListItem>,
    val rootGroupUuid: VaultUuid? = null,
    val groups: List<VaultGroupItem> = emptyList()
) {
    fun descendantGroupUuids(groupUuid: VaultUuid): Set<VaultUuid> {
        if (groups.none { it.uuid == groupUuid }) return setOf(groupUuid)
        val childrenByParent = groups.groupBy { it.parentUuid }
        val result = linkedSetOf<VaultUuid>()
        val queue = ArrayDeque<VaultUuid>()
        queue.addLast(groupUuid)
        while (queue.isNotEmpty()) {
            val current = queue.removeFirst()
            if (result.add(current)) {
                childrenByParent[current]?.forEach { child ->
                    queue.addLast(child.uuid)
                }
            }
        }
        return result
    }

    fun filterEntries(
        query: String,
        filter: VaultFilterChip,
        selectedGroupUuid: VaultUuid? = null,
        includeSubfolders: Boolean = true
    ): List<EntryListItem> {
        val cleanQuery = query.trim()
        val targetCategory = filter.toCategoryOrNull()
        val allowedGroupUuids = if (filter != VaultFilterChip.RECYCLE_BIN && selectedGroupUuid != null) {
            if (selectedGroupUuid == rootGroupUuid && includeSubfolders) {
                null
            } else if (includeSubfolders) {
                descendantGroupUuids(selectedGroupUuid)
            } else {
                setOf(selectedGroupUuid)
            }
        } else {
            null
        }

        return entries
            .asSequence()
            .filter { item ->
                if (filter == VaultFilterChip.RECYCLE_BIN) {
                    item.inRecycleBin
                } else {
                    !item.inRecycleBin &&
                        (targetCategory == null || item.category == targetCategory) &&
                        (allowedGroupUuids == null || item.groupUuid in allowedGroupUuids)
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
            val recycleBinGroupUuids = vault.collectRecycleBinGroupUuids()
            var groupCount = 0
            fun countGroups(group: VaultGroup) {
                groupCount++
                group.groups.forEach { countGroups(it) }
            }
            countGroups(vault.rootGroup)

            val groupItems = mutableListOf<VaultGroupItem>()
            fun collectActiveGroups(
                group: VaultGroup,
                parentUuid: VaultUuid?,
                depth: Int,
                pathSegments: List<String>
            ): Int {
                if (group.uuid in recycleBinGroupUuids) return 0
                val isRoot = (parentUuid == null)
                val displayName = if (isRoot) {
                    group.name.ifBlank { vault.meta.databaseName.ifBlank { "Root" } }
                } else {
                    group.name.ifBlank { "Untitled Folder" }
                }
                val nextSegments = if (isRoot) emptyList() else pathSegments + displayName
                val pathLabel = if (isRoot) "Root" else nextSegments.joinToString(" / ")
                val insertIndex = groupItems.size
                groupItems.add(
                    VaultGroupItem(
                        uuid = group.uuid,
                        parentUuid = parentUuid,
                        name = displayName,
                        pathLabel = pathLabel,
                        depth = depth,
                        isRoot = isRoot,
                        isRecycleBin = false,
                        directEntryCount = group.entries.size,
                        totalActiveEntryCount = 0
                    )
                )
                var totalCount = group.entries.size
                for (sub in group.groups) {
                    totalCount += collectActiveGroups(
                        group = sub,
                        parentUuid = group.uuid,
                        depth = depth + 1,
                        pathSegments = nextSegments
                    )
                }
                groupItems[insertIndex] = groupItems[insertIndex].copy(totalActiveEntryCount = totalCount)
                return totalCount
            }
            collectActiveGroups(
                group = vault.rootGroup,
                parentUuid = null,
                depth = 0,
                pathSegments = emptyList()
            )

            val allPairs = vault.rootGroup.allEntriesWithParent()
            var recycleCount = 0
            val items = allPairs.map { (parentUuid, entry) ->
                val inBin = parentUuid in recycleBinGroupUuids
                if (inBin) recycleCount++
                EntryListItem(
                    uuid = entry.uuid,
                    title = entry.title,
                    username = entry.username,
                    url = entry.url,
                    category = entry.category,
                    tags = entry.tags,
                    hasOtp = OtpAuthUriParser.hasTotpConfigured(entry),
                    lastModifiedEpochSeconds = entry.times.lastModificationTime,
                    inRecycleBin = inBin,
                    hasNotes = entry.notes.isNotBlank(),
                    hasPassword = entry.password.size > 0,
                    historyCount = entry.history.size,
                    customFieldCount = entry.customFields.size,
                    createdEpochSeconds = entry.times.creationTime,
                    groupUuid = parentUuid,
                    attachmentCount = entry.attachmentRefs.size
                )
            }

            return VaultUiSummary(
                databaseName = vault.meta.databaseName,
                databaseDescription = vault.meta.databaseDescription,
                entryCount = items.size - recycleCount,
                recycleBinCount = recycleCount,
                groupCount = groupCount,
                entries = items,
                rootGroupUuid = vault.rootGroup.uuid,
                groups = groupItems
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
        val vaultRevision: Long = 0L,
        val writeOptions: KdbxWriteOptions = KdbxWriteOptions(),
        val pendingCsvImport: CsvImportPreviewUiState? = null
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
