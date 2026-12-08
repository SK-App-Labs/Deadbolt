package com.skal.deadbolt.core.vault.merge

import com.skal.deadbolt.core.vault.kdbx.KdbxConstants
import com.skal.deadbolt.core.vault.model.DeletedObject
import com.skal.deadbolt.core.vault.model.Vault
import com.skal.deadbolt.core.vault.model.VaultAttachment
import com.skal.deadbolt.core.vault.model.VaultEntry
import com.skal.deadbolt.core.vault.model.VaultEntrySnapshot
import com.skal.deadbolt.core.vault.model.VaultGroup
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.core.vault.ops.VaultMutator

enum class ConflictResolution {
    KEEP_NEWER_ARCHIVE_OLDER,
    KEEP_LOCAL_ARCHIVE_REMOTE,
    KEEP_REMOTE_ARCHIVE_LOCAL,
    KEEP_BOTH_AS_DUPLICATE
}

data class EntryConflict(
    val uuid: VaultUuid,
    val localTitle: String,
    val remoteTitle: String,
    val localLastModified: Long,
    val remoteLastModified: Long,
    val changedFields: Set<String>
)

data class VaultDiff(
    val entriesOnlyInLocal: List<VaultUuid>,
    val entriesOnlyInRemote: List<VaultUuid>,
    val fastForwardUpdates: List<VaultUuid>,
    val entriesDeletedRemotely: List<VaultUuid>,
    val entriesResurrectedLocally: List<VaultUuid>,
    val conflicts: List<EntryConflict>
) {
    val hasChanges: Boolean
        get() = entriesOnlyInRemote.isNotEmpty() ||
            fastForwardUpdates.isNotEmpty() ||
            entriesDeletedRemotely.isNotEmpty() ||
            conflicts.isNotEmpty()
}

class MergeResult(
    val mergedVault: Vault,
    val diff: VaultDiff,
    val addedCount: Int,
    val fastForwardedCount: Int,
    val deletedCount: Int,
    val resurrectedCount: Int,
    val resolvedConflictsCount: Int,
    val createdDuplicates: List<VaultUuid>
)

/**
 * Deterministic, entry-level conflict-free merge engine for Deadbolt vaults.
 *
 * Rules:
 * - [diff] is pure and never mutates [local] or [remote].
 * - Tombstones ([DeletedObject]) propagate deletions only when `deletionTime >= lastModificationTime`.
 * - Edit-after-delete (`lastModificationTime > deletionTime`) resurrects the modified entry.
 * - True divergent edits produce [EntryConflict] entries resolved according to [ConflictResolution],
 *   archiving overwritten versions into [VaultEntry.history] or creating tagged conflict copies
 *   so repeated merges remain idempotent.
 */
object VaultMerger {

    fun diff(local: Vault, remote: Vault): VaultDiff {
        local.ensureOpen()
        remote.ensureOpen()

        val localEntries = local.rootGroup.allEntriesWithParent()
            .associate { (parent, entry) -> entry.uuid to (parent to entry) }
        val remoteEntries = remote.rootGroup.allEntriesWithParent()
            .associate { (parent, entry) -> entry.uuid to (parent to entry) }

        val localDeleted = local.deletedObjects
            .groupBy { it.uuid }
            .mapValues { (_, list) -> list.maxOf { it.deletionTimeEpochSeconds } }
        val remoteDeleted = remote.deletedObjects
            .groupBy { it.uuid }
            .mapValues { (_, list) -> list.maxOf { it.deletionTimeEpochSeconds } }

        val existingConflictCopiesByOrigin = localEntries.values
            .map { it.second }
            .filter { it.customData.containsKey(KdbxConstants.CD_CONFLICT_ORIGIN) }
            .groupBy { it.customData.getValue(KdbxConstants.CD_CONFLICT_ORIGIN) }

        val entriesOnlyInLocal = mutableListOf<VaultUuid>()
        val entriesOnlyInRemote = mutableListOf<VaultUuid>()
        val fastForwardUpdates = mutableListOf<VaultUuid>()
        val entriesDeletedRemotely = mutableListOf<VaultUuid>()
        val entriesResurrectedLocally = mutableListOf<VaultUuid>()
        val conflicts = mutableListOf<EntryConflict>()

        val allUuids = linkedSetOf<VaultUuid>().apply {
            addAll(localEntries.keys)
            addAll(remoteEntries.keys)
        }

        for (uuid in allUuids) {
            val localEntry = localEntries[uuid]?.second
            val remoteEntry = remoteEntries[uuid]?.second

            when {
                localEntry != null && remoteEntry == null -> {
                    val remoteDelTime = remoteDeleted[uuid]
                    if (remoteDelTime != null) {
                        if (localEntry.times.lastModificationTime > remoteDelTime) {
                            entriesResurrectedLocally.add(uuid)
                        } else {
                            entriesDeletedRemotely.add(uuid)
                        }
                    } else {
                        entriesOnlyInLocal.add(uuid)
                    }
                }

                localEntry == null && remoteEntry != null -> {
                    val localDelTime = localDeleted[uuid]
                    if (localDelTime != null) {
                        if (remoteEntry.times.lastModificationTime > localDelTime) {
                            entriesOnlyInRemote.add(uuid)
                        }
                        // else local deletion wins and remote copy is not re-added
                    } else {
                        entriesOnlyInRemote.add(uuid)
                    }
                }

                localEntry != null && remoteEntry != null -> {
                    val localInTrash = isEntryInRecycleBin(local, localEntries.getValue(uuid).first)
                    val remoteInTrash = isEntryInRecycleBin(remote, remoteEntries.getValue(uuid).first)
                    val locationDiffers = localInTrash != remoteInTrash
                    val contentEquivalent = entriesEquivalent(local, localEntry, remote, remoteEntry)

                    if (contentEquivalent && !locationDiffers) {
                        continue
                    }

                    if (contentEquivalent && locationDiffers) {
                        val localLocTime = maxOf(
                            localEntry.times.locationChanged,
                            localEntry.times.lastModificationTime
                        )
                        val remoteLocTime = maxOf(
                            remoteEntry.times.locationChanged,
                            remoteEntry.times.lastModificationTime
                        )
                        when {
                            remoteLocTime > localLocTime -> fastForwardUpdates.add(uuid)
                            localLocTime > remoteLocTime -> Unit // Local move is newer
                            else -> conflicts.add(
                                EntryConflict(
                                    uuid = uuid,
                                    localTitle = localEntry.title,
                                    remoteTitle = remoteEntry.title,
                                    localLastModified = localLocTime,
                                    remoteLastModified = remoteLocTime,
                                    changedFields = setOf("Location")
                                )
                            )
                        }
                        continue
                    }

                    val remoteHasLocalAncestor = isAncestorOf(localEntry, remoteEntry)
                    val localHasRemoteAncestor = isAncestorOf(remoteEntry, localEntry)

                    when {
                        remoteHasLocalAncestor && !localHasRemoteAncestor &&
                            remoteEntry.times.lastModificationTime >= localEntry.times.lastModificationTime -> {
                            fastForwardUpdates.add(uuid)
                        }
                        localHasRemoteAncestor -> {
                            // Local has strictly newer content edits than remote.
                            // If remote concurrently moved the entry to/from Recycle Bin more recently,
                            // surface a conflict instead of fast-forwarding so local edits are NEVER lost.
                            if (locationDiffers &&
                                remoteEntry.times.locationChanged > localEntry.times.locationChanged
                            ) {
                                val alreadyDuplicated = existingConflictCopiesByOrigin[uuid.toHexString()]
                                    ?.any { copy -> conflictCopyMatchesRemote(local, copy, remote, remoteEntry) } == true
                                if (!alreadyDuplicated) {
                                    val fields = computeChangedFields(local, localEntry, remote, remoteEntry) + "Location"
                                    conflicts.add(
                                        EntryConflict(
                                            uuid = uuid,
                                            localTitle = localEntry.title,
                                            remoteTitle = remoteEntry.title,
                                            localLastModified = maxOf(
                                                localEntry.times.lastModificationTime,
                                                localEntry.times.locationChanged
                                            ),
                                            remoteLastModified = maxOf(
                                                remoteEntry.times.lastModificationTime,
                                                remoteEntry.times.locationChanged
                                            ),
                                            changedFields = fields
                                        )
                                    )
                                }
                            }
                        }
                        else -> {
                            val alreadyDuplicated = existingConflictCopiesByOrigin[uuid.toHexString()]
                                ?.any { copy -> conflictCopyMatchesRemote(local, copy, remote, remoteEntry) } == true
                            if (!alreadyDuplicated) {
                                val fields = computeChangedFields(local, localEntry, remote, remoteEntry).let { base ->
                                    if (locationDiffers) base + "Location" else base
                                }
                                conflicts.add(
                                    EntryConflict(
                                        uuid = uuid,
                                        localTitle = localEntry.title,
                                        remoteTitle = remoteEntry.title,
                                        localLastModified = localEntry.times.lastModificationTime,
                                        remoteLastModified = remoteEntry.times.lastModificationTime,
                                        changedFields = fields
                                    )
                                )
                            }
                        }
                    }
                }
            }
        }

        return VaultDiff(
            entriesOnlyInLocal = entriesOnlyInLocal,
            entriesOnlyInRemote = entriesOnlyInRemote,
            fastForwardUpdates = fastForwardUpdates,
            entriesDeletedRemotely = entriesDeletedRemotely,
            entriesResurrectedLocally = entriesResurrectedLocally,
            conflicts = conflicts
        )
    }

    fun applyMerge(
        local: Vault,
        remote: Vault,
        resolutions: Map<VaultUuid, ConflictResolution> = emptyMap(),
        nowEpochSeconds: Long? = null
    ): MergeResult {
        local.ensureOpen()
        remote.ensureOpen()

        val diffResult = diff(local, remote)
        val maxHistory = local.meta.historyMaxItems.coerceAtLeast(0)

        val localEntries = local.rootGroup.allEntriesWithParent()
            .associate { (parent, entry) -> entry.uuid to (parent to entry) }
        val remoteEntries = remote.rootGroup.allEntriesWithParent()
            .associate { (parent, entry) -> entry.uuid to (parent to entry) }

        // Prepare attachment pool starting from local attachments
        val mergedAttachments = linkedMapOf<String, VaultAttachment>()
        for ((k, att) in local.attachments) {
            mergedAttachments[k] = att.deepCopy()
        }
        var nextAttachmentIdx = (mergedAttachments.keys.mapNotNull { it.toIntOrNull() }.maxOrNull() ?: -1) + 1

        fun mapRemoteAttachmentRef(remoteRef: String): String {
            val remoteAtt = remote.attachments[remoteRef] ?: return remoteRef
            val existingKey = mergedAttachments.entries.firstOrNull { (_, existing) ->
                existing == remoteAtt
            }?.key
            if (existingKey != null) return existingKey

            while (mergedAttachments.containsKey(nextAttachmentIdx.toString())) {
                nextAttachmentIdx++
            }
            val newKey = (nextAttachmentIdx++).toString()
            mergedAttachments[newKey] = remoteAtt.deepCopy()
            return newKey
        }

        fun remapEntryAttachments(entry: VaultEntry): VaultEntry {
            val remappedRefs = entry.attachmentRefs.mapValues { (_, r) -> mapRemoteAttachmentRef(r) }
            val remappedHistory = entry.history.map { snap ->
                val snapRefs = snap.attachmentRefs.mapValues { (_, r) -> mapRemoteAttachmentRef(r) }
                VaultEntrySnapshot(
                    uuid = snap.uuid,
                    iconId = snap.iconId,
                    tags = snap.tags.toList(),
                    times = snap.times,
                    title = snap.title,
                    username = snap.username,
                    password = com.skal.deadbolt.core.crypto.memory.SecretChars.adopt(snap.password.copyChars()),
                    url = snap.url,
                    notes = snap.notes,
                    otpUri = snap.otpUri?.let {
                        com.skal.deadbolt.core.crypto.memory.SecretChars.adopt(it.copyChars())
                    },
                    category = snap.category,
                    androidBindings = snap.androidBindings.toList(),
                    customFields = snap.customFields.mapValues { (_, v) -> v.deepCopyValue() },
                    attachmentRefs = snapRefs,
                    customData = snap.customData.toMap(),
                    preservedXmlChildren = snap.preservedXmlChildren.toList()
                )
            }
            return entry.deepCopy(
                attachmentRefs = remappedRefs,
                history = remappedHistory
            )
        }

        val localRecycleBinUuid = local.meta.recycleBinUuid
        val remoteRecycleBinUuid = remote.meta.recycleBinUuid
        fun mapRemoteParentUuid(remoteParentUuid: VaultUuid): VaultUuid = when {
            remoteParentUuid == remote.rootGroup.uuid -> local.rootGroup.uuid
            remoteRecycleBinUuid != null &&
                remoteParentUuid == remoteRecycleBinUuid &&
                localRecycleBinUuid != null -> localRecycleBinUuid
            else -> remoteParentUuid
        }

        val resolvedEntries = linkedMapOf<VaultUuid, Pair<VaultUuid, VaultEntry>>()
        val deletedSet = diffResult.entriesDeletedRemotely.toSet()

        // 1. Seed with all surviving local entries
        for ((uuid, pair) in localEntries) {
            if (uuid !in deletedSet) {
                resolvedEntries[uuid] = pair.first to pair.second.deepCopy()
            }
        }

        // 2. Add remote-only (and remotely-resurrected) entries
        var addedCount = 0
        for (uuid in diffResult.entriesOnlyInRemote) {
            val (remoteParent, remoteEntry) = remoteEntries.getValue(uuid)
            val remapped = remapEntryAttachments(remoteEntry)
            resolvedEntries.put(uuid, mapRemoteParentUuid(remoteParent) to remapped)?.second?.close()
            addedCount++
        }

        // 3. Apply fast-forward updates
        var fastForwardedCount = 0
        for (uuid in diffResult.fastForwardUpdates) {
            val (localParent, localEntry) = localEntries.getValue(uuid)
            val (remoteParent, remoteEntry) = remoteEntries.getValue(uuid)
            val remapped = remapEntryAttachments(remoteEntry)
            val mergedHistory = mergeHistories(
                localHistory = localEntry.history,
                remoteHistory = remapped.history,
                extraSnapshot = null,
                maxHistory = maxHistory
            )
            val remoteLocTime = maxOf(remoteEntry.times.locationChanged, remoteEntry.times.lastModificationTime)
            val localLocTime = maxOf(localEntry.times.locationChanged, localEntry.times.lastModificationTime)
            val targetParent = if (remote.rootGroup.findGroup(remoteParent) != null &&
                remoteLocTime >= localLocTime
            ) {
                mapRemoteParentUuid(remoteParent)
            } else {
                localParent
            }
            val updated = remapped.deepCopy(history = mergedHistory)
            remapped.close()
            resolvedEntries.put(uuid, targetParent to updated)?.second?.close()
            fastForwardedCount++
        }

        // 4. Resolve conflicts
        val createdDuplicates = mutableListOf<VaultUuid>()
        var resolvedConflictsCount = 0
        for (conflict in diffResult.conflicts) {
            val mode = resolutions[conflict.uuid] ?: ConflictResolution.KEEP_NEWER_ARCHIVE_OLDER
            val (localParent, localEntry) = localEntries.getValue(conflict.uuid)
            val (remoteParent, remoteEntry) = remoteEntries.getValue(conflict.uuid)
            val remappedRemote = remapEntryAttachments(remoteEntry)
            val remoteWinningParent = if (remote.rootGroup.findGroup(remoteParent) != null &&
                maxOf(remappedRemote.times.locationChanged, remappedRemote.times.lastModificationTime) >=
                maxOf(localEntry.times.locationChanged, localEntry.times.lastModificationTime)
            ) {
                mapRemoteParentUuid(remoteParent)
            } else {
                localParent
            }

            when (mode) {
                ConflictResolution.KEEP_NEWER_ARCHIVE_OLDER -> {
                    val remoteWins = remappedRemote.times.lastModificationTime > localEntry.times.lastModificationTime
                    if (remoteWins) {
                        val loserSnap = localEntry.toSnapshot()
                        val mergedHistory = mergeHistories(
                            localHistory = localEntry.history,
                            remoteHistory = remappedRemote.history,
                            extraSnapshot = loserSnap,
                            maxHistory = maxHistory
                        )
                        val winning = remappedRemote.deepCopy(history = mergedHistory)
                        remappedRemote.close()
                        resolvedEntries.put(conflict.uuid, remoteWinningParent to winning)?.second?.close()
                    } else {
                        val loserSnap = remappedRemote.toSnapshot()
                        val mergedHistory = mergeHistories(
                            localHistory = localEntry.history,
                            remoteHistory = remappedRemote.history,
                            extraSnapshot = loserSnap,
                            maxHistory = maxHistory
                        )
                        val winning = localEntry.deepCopy(history = mergedHistory)
                        remappedRemote.close()
                        resolvedEntries.put(conflict.uuid, localParent to winning)?.second?.close()
                    }
                }

                ConflictResolution.KEEP_LOCAL_ARCHIVE_REMOTE -> {
                    val loserSnap = remappedRemote.toSnapshot()
                    val mergedHistory = mergeHistories(
                        localHistory = localEntry.history,
                        remoteHistory = remappedRemote.history,
                        extraSnapshot = loserSnap,
                        maxHistory = maxHistory
                    )
                    val winning = localEntry.deepCopy(history = mergedHistory)
                    remappedRemote.close()
                    resolvedEntries.put(conflict.uuid, localParent to winning)?.second?.close()
                }

                ConflictResolution.KEEP_REMOTE_ARCHIVE_LOCAL -> {
                    val loserSnap = localEntry.toSnapshot()
                    val mergedHistory = mergeHistories(
                        localHistory = localEntry.history,
                        remoteHistory = remappedRemote.history,
                        extraSnapshot = loserSnap,
                        maxHistory = maxHistory
                    )
                    val winning = remappedRemote.deepCopy(history = mergedHistory)
                    remappedRemote.close()
                    resolvedEntries.put(conflict.uuid, remoteWinningParent to winning)?.second?.close()
                }

                ConflictResolution.KEEP_BOTH_AS_DUPLICATE -> {
                    val dupUuid = VaultUuid.random()
                    val updatedCustomData = remappedRemote.customData.toMutableMap().apply {
                        put(KdbxConstants.CD_CONFLICT_ORIGIN, conflict.uuid.toHexString())
                    }
                    val duplicate = remappedRemote.deepCopy(
                        uuid = dupUuid,
                        title = "${remappedRemote.title} (Conflict Copy)",
                        customData = updatedCustomData
                    )
                    remappedRemote.close()
                    resolvedEntries[dupUuid] = localParent to duplicate
                    createdDuplicates.add(dupUuid)
                }
            }
            resolvedConflictsCount++
        }

        // 5. Reconstruct group hierarchy (local structure + missing remote groups) and place entries
        val entriesByGroup = linkedMapOf<VaultUuid, MutableList<VaultEntry>>()
        val knownGroups = collectAllGroupUuids(local.rootGroup) + collectMappedRemoteGroupUuids(
            remote.rootGroup,
            ::mapRemoteParentUuid
        )
        for ((parentUuid, entry) in resolvedEntries.values) {
            val targetGroup = if (parentUuid in knownGroups) parentUuid else local.rootGroup.uuid
            entriesByGroup.getOrPut(targetGroup) { mutableListOf() }.add(entry)
        }

        val localDeletedByUuid = local.deletedObjects.associate { it.uuid to it.deletionTimeEpochSeconds }
        val remoteDeletedByUuid = remote.deletedObjects.associate { it.uuid to it.deletionTimeEpochSeconds }
        val protectedGroupUuids = buildSet {
            add(local.rootGroup.uuid)
            localRecycleBinUuid?.let { add(it) }
        }

        val mergedRoot = rebuildMergedGroupTree(
            localGroup = local.rootGroup,
            remoteEquivalentGroup = remote.rootGroup,
            entriesByGroup = entriesByGroup,
            mapRemoteUuid = ::mapRemoteParentUuid,
            localDeletedByUuid = localDeletedByUuid,
            remoteDeletedByUuid = remoteDeletedByUuid,
            protectedGroupUuids = protectedGroupUuids
        )

        // 6. Merge DeletedObjects tombstones (keep latest deletion time; exclude active/resurrected entries and groups)
        val mergedTombstones = linkedMapOf<VaultUuid, Long>()
        for (del in local.deletedObjects) {
            mergedTombstones[del.uuid] = maxOf(mergedTombstones[del.uuid] ?: Long.MIN_VALUE, del.deletionTimeEpochSeconds)
        }
        for (del in remote.deletedObjects) {
            mergedTombstones[del.uuid] = maxOf(mergedTombstones[del.uuid] ?: Long.MIN_VALUE, del.deletionTimeEpochSeconds)
        }
        val activeUuids = resolvedEntries.keys + collectAllGroupUuids(mergedRoot)
        val finalDeletedObjects = mergedTombstones
            .filterKeys { it !in activeUuids }
            .map { (uuid, ts) -> DeletedObject(uuid, ts) }

        // 7. Merge and prune generator history (max 20 items, max 30 days)
        val combinedGenHistory = (local.generatorHistory.map { it.deepCopy() } +
            remote.generatorHistory.map { it.deepCopy() })
        val effectiveNow = nowEpochSeconds ?: maxOf(
            combinedGenHistory.maxOfOrNull { it.createdAtEpochSeconds } ?: 0L,
            0L
        )
        val prunedGenHistory = VaultMutator.pruneGeneratorHistory(
            records = combinedGenHistory,
            nowEpochSeconds = effectiveNow
        )

        val resolvedMeta = if (localRecycleBinUuid == null &&
            remoteRecycleBinUuid != null &&
            mergedRoot.findGroup(remoteRecycleBinUuid) != null
        ) {
            local.meta.copy(
                recycleBinEnabled = true,
                recycleBinUuid = remoteRecycleBinUuid
            )
        } else {
            local.meta
        }

        val mergedVault = Vault(
            meta = resolvedMeta,
            rootGroup = mergedRoot,
            deletedObjects = finalDeletedObjects,
            attachments = mergedAttachments,
            generatorHistory = prunedGenHistory,
            publicCustomDataValues = local.publicCustomDataValues
        )

        return MergeResult(
            mergedVault = mergedVault,
            diff = diffResult,
            addedCount = addedCount,
            fastForwardedCount = fastForwardedCount,
            deletedCount = diffResult.entriesDeletedRemotely.size,
            resurrectedCount = diffResult.entriesResurrectedLocally.size,
            resolvedConflictsCount = resolvedConflictsCount,
            createdDuplicates = createdDuplicates
        )
    }

    private fun isEntryInRecycleBin(vault: Vault, parentUuid: VaultUuid): Boolean =
        vault.isGroupInRecycleBin(parentUuid)

    private fun isAncestorOf(ancestor: VaultEntry, descendant: VaultEntry): Boolean {
        val ancestorSnap = ancestor.toSnapshot()
        return ancestorSnap.use { snap ->
            descendant.history.any { hist ->
                hist.times.lastModificationTime == snap.times.lastModificationTime &&
                    hist.contentEquals(snap)
            }
        }
    }

    private fun entriesEquivalent(
        vaultA: Vault,
        entryA: VaultEntry,
        vaultB: Vault,
        entryB: VaultEntry
    ): Boolean {
        if (entryA.iconId != entryB.iconId ||
            entryA.tags != entryB.tags ||
            entryA.title != entryB.title ||
            entryA.username != entryB.username ||
            entryA.password != entryB.password ||
            entryA.url != entryB.url ||
            entryA.notes != entryB.notes ||
            entryA.otpUri != entryB.otpUri ||
            entryA.category != entryB.category ||
            entryA.androidBindings != entryB.androidBindings ||
            entryA.customFields != entryB.customFields
        ) {
            return false
        }
        return attachmentsEquivalent(vaultA, entryA.attachmentRefs, vaultB, entryB.attachmentRefs)
    }

    private fun conflictCopyMatchesRemote(
        localVault: Vault,
        conflictCopy: VaultEntry,
        remoteVault: Vault,
        remoteEntry: VaultEntry
    ): Boolean {
        val expectedDupTitle = "${remoteEntry.title} (Conflict Copy)"
        if (conflictCopy.title != remoteEntry.title && conflictCopy.title != expectedDupTitle) {
            return false
        }
        if (conflictCopy.iconId != remoteEntry.iconId ||
            conflictCopy.tags != remoteEntry.tags ||
            conflictCopy.username != remoteEntry.username ||
            conflictCopy.password != remoteEntry.password ||
            conflictCopy.url != remoteEntry.url ||
            conflictCopy.notes != remoteEntry.notes ||
            conflictCopy.otpUri != remoteEntry.otpUri ||
            conflictCopy.category != remoteEntry.category ||
            conflictCopy.androidBindings != remoteEntry.androidBindings ||
            conflictCopy.customFields != remoteEntry.customFields
        ) {
            return false
        }
        return attachmentsEquivalent(
            localVault,
            conflictCopy.attachmentRefs,
            remoteVault,
            remoteEntry.attachmentRefs
        )
    }

    private fun attachmentsEquivalent(
        vaultA: Vault,
        refsA: Map<String, String>,
        vaultB: Vault,
        refsB: Map<String, String>
    ): Boolean {
        if (refsA.keys != refsB.keys) return false
        for ((name, refA) in refsA) {
            val refB = refsB[name] ?: return false
            val attA = vaultA.attachments[refA]
            val attB = vaultB.attachments[refB]
            if (attA != null && attB != null) {
                if (attA != attB) return false
            } else if (refA != refB) {
                return false
            }
        }
        return true
    }

    private fun computeChangedFields(
        localVault: Vault,
        local: VaultEntry,
        remoteVault: Vault,
        remote: VaultEntry
    ): Set<String> {
        val changed = linkedSetOf<String>()
        if (local.title != remote.title) changed.add("Title")
        if (local.username != remote.username) changed.add("UserName")
        if (local.password != remote.password) changed.add("Password")
        if (local.url != remote.url) changed.add("URL")
        if (local.notes != remote.notes) changed.add("Notes")
        if (local.otpUri != remote.otpUri) changed.add("OTP")
        if (local.tags != remote.tags) changed.add("Tags")
        if (local.category != remote.category) changed.add("Category")
        if (local.androidBindings != remote.androidBindings) changed.add("AndroidBindings")
        if (local.customFields != remote.customFields) changed.add("CustomFields")
        if (!attachmentsEquivalent(localVault, local.attachmentRefs, remoteVault, remote.attachmentRefs)) {
            changed.add("Attachments")
        }
        if (local.iconId != remote.iconId) changed.add("IconID")
        if (changed.isEmpty()) changed.add("Metadata")
        return changed
    }

    private fun mergeHistories(
        localHistory: List<VaultEntrySnapshot>,
        remoteHistory: List<VaultEntrySnapshot>,
        extraSnapshot: VaultEntrySnapshot?,
        maxHistory: Int
    ): List<VaultEntrySnapshot> {
        val combined = mutableListOf<VaultEntrySnapshot>()
        localHistory.forEach { combined.add(it.deepCopy()) }
        remoteHistory.forEach { combined.add(it.deepCopy()) }
        if (extraSnapshot != null) {
            combined.add(extraSnapshot)
        }

        if (maxHistory == 0) {
            combined.forEach { it.close() }
            return emptyList()
        }

        val sorted = combined.sortedBy { it.times.lastModificationTime }
        val deduplicated = mutableListOf<VaultEntrySnapshot>()
        for (snap in sorted) {
            val isDuplicate = deduplicated.any { existing ->
                existing.times.lastModificationTime == snap.times.lastModificationTime &&
                    existing.contentEquals(snap)
            }
            if (isDuplicate) {
                snap.close()
            } else {
                deduplicated.add(snap)
            }
        }

        return if (deduplicated.size > maxHistory) {
            val dropCount = deduplicated.size - maxHistory
            deduplicated.take(dropCount).forEach { it.close() }
            deduplicated.drop(dropCount)
        } else {
            deduplicated
        }
    }

    private fun collectAllGroupUuids(group: VaultGroup): Set<VaultUuid> {
        val set = linkedSetOf(group.uuid)
        for (sub in group.groups) {
            set.addAll(collectAllGroupUuids(sub))
        }
        return set
    }

    private fun collectMappedRemoteGroupUuids(
        group: VaultGroup,
        mapRemoteUuid: (VaultUuid) -> VaultUuid
    ): Set<VaultUuid> {
        val set = linkedSetOf(mapRemoteUuid(group.uuid))
        for (sub in group.groups) {
            set.addAll(collectMappedRemoteGroupUuids(sub, mapRemoteUuid))
        }
        return set
    }

    private fun rebuildMergedGroupTree(
        localGroup: VaultGroup,
        remoteEquivalentGroup: VaultGroup?,
        entriesByGroup: Map<VaultUuid, List<VaultEntry>>,
        mapRemoteUuid: (VaultUuid) -> VaultUuid,
        localDeletedByUuid: Map<VaultUuid, Long>,
        remoteDeletedByUuid: Map<VaultUuid, Long>,
        protectedGroupUuids: Set<VaultUuid>
    ): VaultGroup {
        val remoteSubsByMappedUuid = remoteEquivalentGroup?.groups
            ?.associateBy { mapRemoteUuid(it.uuid) }
            .orEmpty()

        val mergedSubGroups = mutableListOf<VaultGroup>()
        val seenSubUuids = linkedSetOf<VaultUuid>()

        for (localSub in localGroup.groups) {
            seenSubUuids.add(localSub.uuid)
            val remoteSub = remoteSubsByMappedUuid[localSub.uuid]
            val mergedSub = rebuildMergedGroupTree(
                localGroup = localSub,
                remoteEquivalentGroup = remoteSub,
                entriesByGroup = entriesByGroup,
                mapRemoteUuid = mapRemoteUuid,
                localDeletedByUuid = localDeletedByUuid,
                remoteDeletedByUuid = remoteDeletedByUuid,
                protectedGroupUuids = protectedGroupUuids
            )
            val remoteDelTime = if (remoteSub == null) remoteDeletedByUuid[localSub.uuid] else null
            val deletedRemotelyAndEmpty = localSub.uuid !in protectedGroupUuids &&
                remoteDelTime != null &&
                localSub.times.lastModificationTime <= remoteDelTime &&
                mergedSub.entries.isEmpty() &&
                mergedSub.groups.isEmpty()
            if (deletedRemotelyAndEmpty) {
                mergedSub.close()
            } else {
                mergedSubGroups.add(mergedSub)
            }
        }

        for ((mappedRemoteUuid, remoteSub) in remoteSubsByMappedUuid) {
            if (mappedRemoteUuid !in seenSubUuids) {
                val copied = copyRemoteGroupSkeleton(
                    remoteGroup = remoteSub,
                    entriesByGroup = entriesByGroup,
                    mapRemoteUuid = mapRemoteUuid,
                    localDeletedByUuid = localDeletedByUuid,
                    protectedGroupUuids = protectedGroupUuids
                )
                val localDelTime = localDeletedByUuid[mappedRemoteUuid]
                val deletedLocallyAndEmpty = mappedRemoteUuid !in protectedGroupUuids &&
                    localDelTime != null &&
                    remoteSub.times.lastModificationTime <= localDelTime &&
                    copied.entries.isEmpty() &&
                    copied.groups.isEmpty()
                if (deletedLocallyAndEmpty) {
                    copied.close()
                } else {
                    mergedSubGroups.add(copied)
                }
            }
        }

        return VaultGroup(
            uuid = localGroup.uuid,
            name = localGroup.name,
            iconId = localGroup.iconId,
            notes = localGroup.notes,
            groups = mergedSubGroups,
            entries = entriesByGroup[localGroup.uuid].orEmpty(),
            times = localGroup.times,
            customData = localGroup.customData.toMap(),
            preservedXmlChildren = localGroup.preservedXmlChildren.toList()
        )
    }

    private fun copyRemoteGroupSkeleton(
        remoteGroup: VaultGroup,
        entriesByGroup: Map<VaultUuid, List<VaultEntry>>,
        mapRemoteUuid: (VaultUuid) -> VaultUuid,
        localDeletedByUuid: Map<VaultUuid, Long>,
        protectedGroupUuids: Set<VaultUuid>
    ): VaultGroup {
        val mappedUuid = mapRemoteUuid(remoteGroup.uuid)
        val subGroups = mutableListOf<VaultGroup>()
        for (sub in remoteGroup.groups) {
            val subMappedUuid = mapRemoteUuid(sub.uuid)
            val copiedSub = copyRemoteGroupSkeleton(
                remoteGroup = sub,
                entriesByGroup = entriesByGroup,
                mapRemoteUuid = mapRemoteUuid,
                localDeletedByUuid = localDeletedByUuid,
                protectedGroupUuids = protectedGroupUuids
            )
            val localDelTime = localDeletedByUuid[subMappedUuid]
            val deletedLocallyAndEmpty = subMappedUuid !in protectedGroupUuids &&
                localDelTime != null &&
                sub.times.lastModificationTime <= localDelTime &&
                copiedSub.entries.isEmpty() &&
                copiedSub.groups.isEmpty()
            if (deletedLocallyAndEmpty) {
                copiedSub.close()
            } else {
                subGroups.add(copiedSub)
            }
        }
        return VaultGroup(
            uuid = mappedUuid,
            name = remoteGroup.name,
            iconId = remoteGroup.iconId,
            notes = remoteGroup.notes,
            groups = subGroups,
            entries = entriesByGroup[mappedUuid].orEmpty(),
            times = remoteGroup.times,
            customData = remoteGroup.customData.toMap(),
            preservedXmlChildren = remoteGroup.preservedXmlChildren.toList()
        )
    }
}
