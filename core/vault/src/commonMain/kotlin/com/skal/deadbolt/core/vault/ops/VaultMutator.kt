package com.skal.deadbolt.core.vault.ops

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.vault.model.DeletedObject
import com.skal.deadbolt.core.vault.model.GeneratorHistoryRecord
import com.skal.deadbolt.core.vault.model.Vault
import com.skal.deadbolt.core.vault.model.VaultAttachment
import com.skal.deadbolt.core.vault.model.VaultEntry
import com.skal.deadbolt.core.vault.model.VaultGroup
import com.skal.deadbolt.core.vault.model.VaultTimes
import com.skal.deadbolt.core.vault.model.VaultUuid

/**
 * Pure, memory-safe mutation helpers returning updated [Vault] instances with independent secret copies
 * so callers can close superseded [Vault] instances without corrupting active state.
 */
object VaultMutator {

    const val GENERATOR_HISTORY_MAX_ITEMS: Int = 20
    const val GENERATOR_HISTORY_MAX_AGE_SECONDS: Long = 30L * 24L * 60L * 60L // 30 days
    const val MAX_ATTACHMENT_BYTES: Int = 10 * 1024 * 1024 // 10 MiB per attachment
    const val MAX_TOTAL_ATTACHMENTS_BYTES: Long = 50L * 1024L * 1024L // 50 MiB total per vault
    const val MAX_GROUP_NAME_LENGTH: Int = 128

    fun addEntry(
        vault: Vault,
        entry: VaultEntry,
        targetGroupUuid: VaultUuid = vault.rootGroup.uuid,
        nowEpochSeconds: Long
    ): Vault {
        vault.ensureOpen()
        var inserted = false
        fun insertInGroup(group: VaultGroup): VaultGroup {
            val subGroups = group.groups.map { insertInGroup(it) }
            val entries = group.entries.map { it.deepCopy() }.toMutableList()
            if (group.uuid == targetGroupUuid) {
                entries.add(entry.deepCopy())
                inserted = true
            }
            return group.deepCopy(
                groups = subGroups,
                entries = entries,
                times = if (group.uuid == targetGroupUuid) {
                    group.times.copy(lastModificationTime = nowEpochSeconds)
                } else {
                    group.times
                }
            )
        }

        val updatedRoot = insertInGroup(vault.rootGroup)
        try {
            require(inserted) { "Target group $targetGroupUuid not found in vault." }
        } catch (t: Throwable) {
            updatedRoot.close()
            throw t
        }

        // Remove any prior deletion tombstone if this UUID is being re-added
        val cleanedDeleted = vault.deletedObjects.filterNot { it.uuid == entry.uuid }
        return Vault(
            meta = vault.meta,
            rootGroup = updatedRoot,
            deletedObjects = cleanedDeleted,
            attachments = vault.attachments.mapValues { (_, v) -> v.deepCopy() },
            generatorHistory = vault.generatorHistory.map { it.deepCopy() },
            publicCustomDataValues = vault.publicCustomDataValues
        )
    }

    /**
     * Updates an existing entry, automatically archiving its previous state into [VaultEntry.history],
     * capping history by [VaultMeta.historyMaxItems], and updating [VaultTimes.lastModificationTime].
     */
    fun updateEntry(
        vault: Vault,
        entryUuid: VaultUuid,
        nowEpochSeconds: Long,
        transform: (VaultEntry) -> VaultEntry
    ): Vault {
        vault.ensureOpen()
        val maxHistory = vault.meta.historyMaxItems.coerceAtLeast(0)
        var updated = false

        fun updateInGroup(group: VaultGroup): VaultGroup {
            val newEntries = group.entries.map { existing ->
                if (existing.uuid != entryUuid) {
                    existing.deepCopy()
                } else {
                    updated = true
                    val archivedSnapshot = existing.toSnapshot()
                    val combinedHistory = (existing.history.map { it.deepCopy() } + archivedSnapshot)
                        .let { list ->
                            if (maxHistory == 0) {
                                list.forEach { it.close() }
                                emptyList()
                            } else if (list.size > maxHistory) {
                                val dropCount = list.size - maxHistory
                                list.take(dropCount).forEach { it.close() }
                                list.drop(dropCount)
                            } else {
                                list
                            }
                        }

                    val transformed = transform(existing.deepCopy())
                    val finalEntry = transformed.deepCopy(
                        uuid = existing.uuid,
                        times = transformed.times.copy(
                            creationTime = existing.times.creationTime,
                            lastModificationTime = nowEpochSeconds,
                            lastAccessTime = nowEpochSeconds
                        ),
                        history = combinedHistory
                    )
                    transformed.close()
                    finalEntry
                }
            }
            return group.deepCopy(
                groups = group.groups.map { updateInGroup(it) },
                entries = newEntries
            )
        }

        val updatedRoot = updateInGroup(vault.rootGroup)
        try {
            require(updated) { "Entry $entryUuid not found in vault." }
        } catch (t: Throwable) {
            updatedRoot.close()
            throw t
        }

        return Vault(
            meta = vault.meta,
            rootGroup = updatedRoot,
            deletedObjects = vault.deletedObjects.toList(),
            attachments = gcUnreferencedAttachments(updatedRoot, vault.attachments),
            generatorHistory = vault.generatorHistory.map { it.deepCopy() },
            publicCustomDataValues = vault.publicCustomDataValues
        )
    }

    /**
     * Soft-deletes an entry by moving it into the vault's Recycle Bin group (creating one if absent).
     */
    fun moveToRecycleBin(
        vault: Vault,
        entryUuid: VaultUuid,
        nowEpochSeconds: Long
    ): Vault {
        vault.ensureOpen()
        val existingEntry = vault.rootGroup.findEntry(entryUuid)
            ?: throw IllegalArgumentException("Entry $entryUuid not found in vault.")

        val existingBinUuid = vault.meta.recycleBinUuid?.takeIf { !it.isZero() }
        val binExists = existingBinUuid != null && vault.rootGroup.findGroup(existingBinUuid) != null
        val targetBinUuid = if (binExists) existingBinUuid else VaultUuid.random()

        val movedEntry = existingEntry.deepCopy(
            times = existingEntry.times.copy(
                lastModificationTime = nowEpochSeconds,
                locationChanged = nowEpochSeconds
            )
        )

        fun removeEntry(group: VaultGroup): VaultGroup = group.deepCopy(
            groups = group.groups.map { removeEntry(it) },
            entries = group.entries.filterNot { it.uuid == entryUuid }.map { it.deepCopy() }
        )

        val rootWithoutEntry = removeEntry(vault.rootGroup)

        val updatedRoot = if (binExists) {
            fun addToBin(group: VaultGroup): VaultGroup {
                val entries = group.entries.map { it.deepCopy() }.toMutableList()
                if (group.uuid == targetBinUuid) {
                    entries.add(movedEntry.deepCopy())
                }
                return group.deepCopy(
                    groups = group.groups.map { addToBin(it) },
                    entries = entries
                )
            }
            addToBin(rootWithoutEntry)
        } else {
            val newBin = VaultGroup(
                uuid = targetBinUuid,
                name = "Recycle Bin",
                iconId = VaultGroup.RECYCLE_BIN_ICON_ID,
                entries = listOf(movedEntry.deepCopy()),
                times = VaultTimes.now(nowEpochSeconds)
            )
            rootWithoutEntry.deepCopy(
                groups = rootWithoutEntry.groups.map { it.deepCopy() } + newBin
            )
        }

        movedEntry.close()
        rootWithoutEntry.close()

        return Vault(
            meta = vault.meta.copy(
                recycleBinEnabled = true,
                recycleBinUuid = targetBinUuid
            ),
            rootGroup = updatedRoot,
            deletedObjects = vault.deletedObjects.toList(),
            attachments = vault.attachments.mapValues { (_, v) -> v.deepCopy() },
            generatorHistory = vault.generatorHistory.map { it.deepCopy() },
            publicCustomDataValues = vault.publicCustomDataValues
        )
    }

    /**
     * Restores an entry from the Recycle Bin into [destinationGroupUuid] (defaults to root group).
     */
    fun restoreFromRecycleBin(
        vault: Vault,
        entryUuid: VaultUuid,
        destinationGroupUuid: VaultUuid = vault.rootGroup.uuid,
        nowEpochSeconds: Long
    ): Vault {
        vault.ensureOpen()
        val existingEntry = vault.rootGroup.findEntry(entryUuid)
            ?: throw IllegalArgumentException("Entry $entryUuid not found in vault.")
        require(vault.rootGroup.findGroup(destinationGroupUuid) != null) {
            "Destination group $destinationGroupUuid not found."
        }

        val restoredEntry = existingEntry.deepCopy(
            times = existingEntry.times.copy(
                lastModificationTime = nowEpochSeconds,
                locationChanged = nowEpochSeconds
            )
        )

        fun move(group: VaultGroup): VaultGroup {
            val filtered = group.entries.filterNot { it.uuid == entryUuid }.map { it.deepCopy() }.toMutableList()
            if (group.uuid == destinationGroupUuid) {
                filtered.add(restoredEntry.deepCopy())
            }
            return group.deepCopy(
                groups = group.groups.map { move(it) },
                entries = filtered
            )
        }

        val updatedRoot = move(vault.rootGroup)
        restoredEntry.close()

        return Vault(
            meta = vault.meta,
            rootGroup = updatedRoot,
            deletedObjects = vault.deletedObjects.toList(),
            attachments = vault.attachments.mapValues { (_, v) -> v.deepCopy() },
            generatorHistory = vault.generatorHistory.map { it.deepCopy() },
            publicCustomDataValues = vault.publicCustomDataValues
        )
    }

    /**
     * Permanently purges an entry from the vault and records a [DeletedObject] tombstone so future
     * merges propagate the deletion cleanly.
     */
    fun permanentlyDelete(
        vault: Vault,
        entryUuid: VaultUuid,
        nowEpochSeconds: Long
    ): Vault {
        vault.ensureOpen()
        var found = false
        fun remove(group: VaultGroup): VaultGroup {
            val remaining = mutableListOf<VaultEntry>()
            for (e in group.entries) {
                if (e.uuid == entryUuid) {
                    found = true
                } else {
                    remaining.add(e.deepCopy())
                }
            }
            return group.deepCopy(
                groups = group.groups.map { remove(it) },
                entries = remaining
            )
        }

        val updatedRoot = remove(vault.rootGroup)
        try {
            require(found) { "Entry $entryUuid not found in vault." }
        } catch (t: Throwable) {
            updatedRoot.close()
            throw t
        }

        val updatedTombstones = vault.deletedObjects
            .filterNot { it.uuid == entryUuid } + DeletedObject(entryUuid, nowEpochSeconds)

        return Vault(
            meta = vault.meta,
            rootGroup = updatedRoot,
            deletedObjects = updatedTombstones,
            attachments = gcUnreferencedAttachments(updatedRoot, vault.attachments),
            generatorHistory = vault.generatorHistory.map { it.deepCopy() },
            publicCustomDataValues = vault.publicCustomDataValues
        )
    }

    /**
     * Permanently purges every entry and nested subgroup inside the vault's Recycle Bin,
     * recording [DeletedObject] tombstones for every purged entry and subgroup UUID so future
     * 3-way merges propagate deletions cleanly.
     *
     * Returns the updated [Vault] and the number of purged entries.
     */
    fun emptyRecycleBin(
        vault: Vault,
        nowEpochSeconds: Long
    ): Pair<Vault, Int> {
        vault.ensureOpen()
        val rbUuid = vault.meta.recycleBinUuid?.takeIf { !it.isZero() }
            ?: return vault.deepCopy() to 0
        val rbGroup = vault.rootGroup.findGroup(rbUuid)
            ?: return vault.deepCopy() to 0

        val purgedEntryUuids = mutableListOf<VaultUuid>()
        val purgedSubgroupUuids = mutableListOf<VaultUuid>()

        fun collectPurged(group: VaultGroup, isBinRoot: Boolean) {
            if (!isBinRoot) {
                purgedSubgroupUuids.add(group.uuid)
            }
            for (entry in group.entries) {
                purgedEntryUuids.add(entry.uuid)
            }
            for (sub in group.groups) {
                collectPurged(sub, isBinRoot = false)
            }
        }
        collectPurged(rbGroup, isBinRoot = true)

        if (purgedEntryUuids.isEmpty() && purgedSubgroupUuids.isEmpty()) {
            return vault.deepCopy() to 0
        }

        fun clearBin(group: VaultGroup): VaultGroup {
            if (group.uuid == rbUuid) {
                return group.deepCopy(
                    groups = emptyList(),
                    entries = emptyList(),
                    times = group.times.copy(lastModificationTime = nowEpochSeconds)
                )
            }
            return group.deepCopy(
                groups = group.groups.map { clearBin(it) },
                entries = group.entries.map { it.deepCopy() }
            )
        }

        val updatedRoot = clearBin(vault.rootGroup)
        val purgedAllSet = (purgedEntryUuids + purgedSubgroupUuids).toSet()
        val updatedTombstones = vault.deletedObjects.filterNot { it.uuid in purgedAllSet } +
            purgedAllSet.map { uuid -> DeletedObject(uuid, nowEpochSeconds) }

        val updatedVault = Vault(
            meta = vault.meta,
            rootGroup = updatedRoot,
            deletedObjects = updatedTombstones,
            attachments = gcUnreferencedAttachments(updatedRoot, vault.attachments),
            generatorHistory = vault.generatorHistory.map { it.deepCopy() },
            publicCustomDataValues = vault.publicCustomDataValues
        )
        return updatedVault to purgedEntryUuids.size
    }

    // -------------------------------------------------------------------------
    // Folder / Group CRUD & Entry Move
    // -------------------------------------------------------------------------

    fun createGroup(
        vault: Vault,
        name: String,
        parentGroupUuid: VaultUuid = vault.rootGroup.uuid,
        iconId: Int = VaultGroup.DEFAULT_GROUP_ICON_ID,
        groupUuid: VaultUuid = VaultUuid.random(),
        nowEpochSeconds: Long
    ): Vault {
        vault.ensureOpen()
        val cleanName = name.trim()
        require(cleanName.isNotEmpty()) { "Folder name cannot be empty." }
        require(cleanName.length <= MAX_GROUP_NAME_LENGTH) {
            "Folder name cannot exceed $MAX_GROUP_NAME_LENGTH characters."
        }
        require(vault.rootGroup.findGroup(parentGroupUuid) != null) {
            "Parent folder $parentGroupUuid not found in vault."
        }
        require(!vault.isGroupInRecycleBin(parentGroupUuid)) {
            "Cannot create a folder inside Trash."
        }
        require(vault.rootGroup.findGroup(groupUuid) == null) {
            "Folder UUID $groupUuid already exists in vault."
        }

        val newGroup = VaultGroup(
            uuid = groupUuid,
            name = cleanName,
            iconId = iconId,
            times = VaultTimes.now(nowEpochSeconds)
        )
        val updatedRoot = insertSubgroupIntoGroup(
            root = vault.rootGroup,
            parentGroupUuid = parentGroupUuid,
            subgroup = newGroup,
            nowEpochSeconds = nowEpochSeconds
        )
        newGroup.close()

        val cleanedDeleted = vault.deletedObjects.filterNot { it.uuid == groupUuid }
        return copyVaultReplacingRoot(
            vault = vault,
            newRoot = updatedRoot,
            deletedObjects = cleanedDeleted
        )
    }

    fun renameGroup(
        vault: Vault,
        groupUuid: VaultUuid,
        newName: String,
        nowEpochSeconds: Long
    ): Vault {
        vault.ensureOpen()
        val cleanName = newName.trim()
        require(cleanName.isNotEmpty()) { "Folder name cannot be empty." }
        require(cleanName.length <= MAX_GROUP_NAME_LENGTH) {
            "Folder name cannot exceed $MAX_GROUP_NAME_LENGTH characters."
        }
        require(vault.rootGroup.findGroup(groupUuid) != null) {
            "Folder $groupUuid not found in vault."
        }
        require(!vault.isGroupInRecycleBin(groupUuid)) {
            "Cannot rename Trash or folders inside Trash."
        }

        val updatedRoot = transformGroup(vault.rootGroup, groupUuid) { existing ->
            existing.deepCopy(
                name = cleanName,
                times = existing.times.copy(lastModificationTime = nowEpochSeconds)
            )
        }
        val updatedMeta = if (groupUuid == vault.rootGroup.uuid) {
            vault.meta.copy(databaseName = cleanName)
        } else {
            vault.meta
        }
        return copyVaultReplacingRoot(
            vault = vault,
            newRoot = updatedRoot,
            meta = updatedMeta
        )
    }

    fun moveGroup(
        vault: Vault,
        groupUuid: VaultUuid,
        newParentGroupUuid: VaultUuid,
        nowEpochSeconds: Long
    ): Vault {
        vault.ensureOpen()
        require(groupUuid != vault.rootGroup.uuid) { "Cannot move the root folder." }
        require(groupUuid != vault.meta.recycleBinUuid) { "Cannot move Trash." }
        require(!vault.isGroupInRecycleBin(groupUuid)) { "Cannot move a folder inside Trash." }
        require(!vault.isGroupInRecycleBin(newParentGroupUuid)) {
            "Cannot move a folder into Trash; delete it instead."
        }

        val targetGroup = vault.rootGroup.findGroup(groupUuid)
            ?: throw IllegalArgumentException("Folder $groupUuid not found in vault.")
        require(vault.rootGroup.findGroup(newParentGroupUuid) != null) {
            "Destination folder $newParentGroupUuid not found in vault."
        }
        require(targetGroup.findGroup(newParentGroupUuid) == null) {
            "Cannot move a folder into itself or one of its subfolders."
        }

        val movedCopy = targetGroup.deepCopy(
            times = targetGroup.times.copy(
                lastModificationTime = nowEpochSeconds,
                locationChanged = nowEpochSeconds
            )
        )
        val withoutGroup = removeSubgroupFromTree(vault.rootGroup, groupUuid)
        val updatedRoot = try {
            insertSubgroupIntoGroup(
                root = withoutGroup,
                parentGroupUuid = newParentGroupUuid,
                subgroup = movedCopy,
                nowEpochSeconds = nowEpochSeconds
            )
        } finally {
            movedCopy.close()
            withoutGroup.close()
        }

        return copyVaultReplacingRoot(vault = vault, newRoot = updatedRoot)
    }

    fun deleteGroup(
        vault: Vault,
        groupUuid: VaultUuid,
        permanent: Boolean = false,
        nowEpochSeconds: Long
    ): Vault {
        vault.ensureOpen()
        require(groupUuid != vault.rootGroup.uuid) { "Cannot delete the root folder." }
        require(groupUuid != vault.meta.recycleBinUuid) { "Cannot delete Trash." }

        val targetGroup = vault.rootGroup.findGroup(groupUuid)
            ?: throw IllegalArgumentException("Folder $groupUuid not found in vault.")

        val alreadyInBin = vault.isGroupInRecycleBin(groupUuid)
        return if (!permanent && vault.meta.recycleBinEnabled && !alreadyInBin) {
            val (rootWithBin, binUuid) = ensureRecycleBin(vault, nowEpochSeconds)
            val withoutTarget = removeSubgroupFromTree(rootWithBin, groupUuid)
            val movedGroup = targetGroup.deepCopy(
                times = targetGroup.times.copy(
                    lastModificationTime = nowEpochSeconds,
                    locationChanged = nowEpochSeconds
                )
            )
            val updatedRoot = try {
                insertSubgroupIntoGroup(
                    root = withoutTarget,
                    parentGroupUuid = binUuid,
                    subgroup = movedGroup,
                    nowEpochSeconds = nowEpochSeconds
                )
            } finally {
                movedGroup.close()
                withoutTarget.close()
                rootWithBin.close()
            }
            copyVaultReplacingRoot(
                vault = vault,
                newRoot = updatedRoot,
                meta = vault.meta.copy(recycleBinEnabled = true, recycleBinUuid = binUuid)
            )
        } else {
            val purgedGroupUuids = targetGroup.collectSubtreeGroupUuids()
            val purgedEntryUuids = targetGroup.collectSubtreeEntryUuids()
            val purgedAll = purgedGroupUuids + purgedEntryUuids
            val updatedRoot = removeSubgroupFromTree(vault.rootGroup, groupUuid)
            val updatedTombstones = vault.deletedObjects.filterNot { it.uuid in purgedAll } +
                purgedAll.map { uuid -> DeletedObject(uuid, nowEpochSeconds) }
            copyVaultReplacingRoot(
                vault = vault,
                newRoot = updatedRoot,
                deletedObjects = updatedTombstones,
                attachments = gcUnreferencedAttachments(updatedRoot, vault.attachments)
            )
        }
    }

    fun moveEntryToGroup(
        vault: Vault,
        entryUuid: VaultUuid,
        targetGroupUuid: VaultUuid,
        nowEpochSeconds: Long
    ): Vault {
        vault.ensureOpen()
        val existingEntry = vault.rootGroup.findEntry(entryUuid)
            ?: throw IllegalArgumentException("Entry $entryUuid not found in vault.")
        require(vault.rootGroup.findGroup(targetGroupUuid) != null) {
            "Target folder $targetGroupUuid not found in vault."
        }
        require(!vault.isGroupInRecycleBin(targetGroupUuid)) {
            "Use moveToRecycleBin to move an entry into Trash."
        }

        val movedEntry = existingEntry.deepCopy(
            times = existingEntry.times.copy(
                lastModificationTime = nowEpochSeconds,
                locationChanged = nowEpochSeconds
            )
        )
        val withoutEntry = removeEntryFromTree(vault.rootGroup, entryUuid)
        val updatedRoot = try {
            insertEntryIntoGroup(
                root = withoutEntry,
                targetGroupUuid = targetGroupUuid,
                entry = movedEntry,
                nowEpochSeconds = nowEpochSeconds
            )
        } finally {
            movedEntry.close()
            withoutEntry.close()
        }

        return copyVaultReplacingRoot(vault = vault, newRoot = updatedRoot)
    }

    // -------------------------------------------------------------------------
    // Binary Attachments & History-Safe Garbage Collection
    // -------------------------------------------------------------------------

    fun attachBinaryToEntry(
        vault: Vault,
        entryUuid: VaultUuid,
        fileName: String,
        data: SecretBytes,
        isProtected: Boolean = true,
        nowEpochSeconds: Long
    ): Vault {
        vault.ensureOpen()
        require(!data.isDestroyed) { "Attachment data has already been wiped." }
        require(data.size > 0) { "Attachment file cannot be empty." }
        require(data.size <= MAX_ATTACHMENT_BYTES) {
            "Attachment exceeds ${MAX_ATTACHMENT_BYTES / (1024 * 1024)} MiB per-file limit."
        }

        val currentTotalBytes = vault.attachments.values.sumOf { it.data.size.toLong() }
        require(currentTotalBytes + data.size.toLong() <= MAX_TOTAL_ATTACHMENTS_BYTES) {
            "Vault attachments exceed ${MAX_TOTAL_ATTACHMENTS_BYTES / (1024 * 1024)} MiB total limit."
        }

        val existingEntry = vault.rootGroup.findEntry(entryUuid)
            ?: throw IllegalArgumentException("Entry $entryUuid not found in vault.")

        val cleanName = sanitizeAttachmentFileName(fileName)
        val uniqueName = resolveUniqueAttachmentName(cleanName, existingEntry.attachmentRefs.keys)
        val nextRefId = allocateNextAttachmentRefId(vault.attachments)

        val updatedRefs = existingEntry.attachmentRefs.toMutableMap().apply {
            put(uniqueName, nextRefId)
        }
        val updatedEntry = existingEntry.deepCopy(
            attachmentRefs = updatedRefs,
            times = existingEntry.times.copy(
                lastModificationTime = nowEpochSeconds,
                lastAccessTime = nowEpochSeconds
            )
        )
        val updatedRoot = try {
            replaceEntryInTree(vault.rootGroup, updatedEntry)
        } finally {
            updatedEntry.close()
        }

        val updatedAttachments = linkedMapOf<String, VaultAttachment>().apply {
            for ((k, v) in vault.attachments) {
                put(k, v.deepCopy())
            }
            put(
                nextRefId,
                VaultAttachment(
                    data = SecretBytes.adopt(data.copyBytes()),
                    isProtected = isProtected
                )
            )
        }

        return copyVaultReplacingRoot(
            vault = vault,
            newRoot = updatedRoot,
            attachments = updatedAttachments
        )
    }

    fun removeAttachmentFromEntry(
        vault: Vault,
        entryUuid: VaultUuid,
        fileName: String,
        nowEpochSeconds: Long
    ): Vault {
        vault.ensureOpen()
        val existingEntry = vault.rootGroup.findEntry(entryUuid)
            ?: throw IllegalArgumentException("Entry $entryUuid not found in vault.")
        require(fileName in existingEntry.attachmentRefs) {
            "Attachment \"$fileName\" not found on entry."
        }

        val updatedRefs = existingEntry.attachmentRefs.toMutableMap().apply {
            remove(fileName)
        }
        val updatedEntry = existingEntry.deepCopy(
            attachmentRefs = updatedRefs,
            times = existingEntry.times.copy(
                lastModificationTime = nowEpochSeconds,
                lastAccessTime = nowEpochSeconds
            )
        )
        val updatedRoot = try {
            replaceEntryInTree(vault.rootGroup, updatedEntry)
        } finally {
            updatedEntry.close()
        }

        return copyVaultReplacingRoot(
            vault = vault,
            newRoot = updatedRoot,
            attachments = gcUnreferencedAttachments(updatedRoot, vault.attachments)
        )
    }

    /**
     * Appends a [GeneratorHistoryRecord] and prunes records older than 30 days or exceeding 20 items.
     */
    fun appendGeneratorHistory(
        vault: Vault,
        record: GeneratorHistoryRecord,
        nowEpochSeconds: Long
    ): Vault {
        vault.ensureOpen()
        val combined = vault.generatorHistory.map { it.deepCopy() } + record.deepCopy()
        val pruned = pruneGeneratorHistory(combined, nowEpochSeconds)
        return Vault(
            meta = vault.meta,
            rootGroup = vault.rootGroup.deepCopy(),
            deletedObjects = vault.deletedObjects.toList(),
            attachments = vault.attachments.mapValues { (_, v) -> v.deepCopy() },
            generatorHistory = pruned,
            publicCustomDataValues = vault.publicCustomDataValues
        )
    }

    fun pruneGeneratorHistory(
        records: List<GeneratorHistoryRecord>,
        nowEpochSeconds: Long,
        maxItems: Int = GENERATOR_HISTORY_MAX_ITEMS,
        maxAgeSeconds: Long = GENERATOR_HISTORY_MAX_AGE_SECONDS
    ): List<GeneratorHistoryRecord> {
        val minTimestamp = nowEpochSeconds - maxAgeSeconds
        val deduplicated = linkedMapOf<VaultUuid, GeneratorHistoryRecord>()
        for (record in records.sortedByDescending { it.createdAtEpochSeconds }) {
            if (record.createdAtEpochSeconds < minTimestamp) {
                record.close()
                continue
            }
            if (deduplicated.containsKey(record.id)) {
                record.close()
                continue
            }
            if (deduplicated.size < maxItems) {
                deduplicated[record.id] = record
            } else {
                record.close()
            }
        }
        return deduplicated.values.toList()
    }

    // -------------------------------------------------------------------------
    // Internal Tree, Attachment GC & Naming Helpers
    // -------------------------------------------------------------------------

    private fun copyVaultReplacingRoot(
        vault: Vault,
        newRoot: VaultGroup,
        meta: com.skal.deadbolt.core.vault.model.VaultMeta = vault.meta,
        deletedObjects: List<DeletedObject> = vault.deletedObjects.toList(),
        attachments: Map<String, VaultAttachment> = vault.attachments.mapValues { (_, v) -> v.deepCopy() }
    ): Vault = Vault(
        meta = meta,
        rootGroup = newRoot,
        deletedObjects = deletedObjects,
        attachments = attachments,
        generatorHistory = vault.generatorHistory.map { it.deepCopy() },
        publicCustomDataValues = vault.publicCustomDataValues
    )

    private fun insertSubgroupIntoGroup(
        root: VaultGroup,
        parentGroupUuid: VaultUuid,
        subgroup: VaultGroup,
        nowEpochSeconds: Long
    ): VaultGroup {
        val updatedSubs = root.groups.map {
            insertSubgroupIntoGroup(it, parentGroupUuid, subgroup, nowEpochSeconds)
        }.toMutableList()
        if (root.uuid == parentGroupUuid) {
            updatedSubs.add(subgroup.deepCopy())
        }
        return root.deepCopy(
            groups = updatedSubs,
            entries = root.entries.map { it.deepCopy() },
            times = if (root.uuid == parentGroupUuid) {
                root.times.copy(lastModificationTime = nowEpochSeconds)
            } else {
                root.times
            }
        )
    }

    private fun transformGroup(
        group: VaultGroup,
        targetGroupUuid: VaultUuid,
        transform: (VaultGroup) -> VaultGroup
    ): VaultGroup {
        val mappedSubs = group.groups.map { transformGroup(it, targetGroupUuid, transform) }
        return if (group.uuid == targetGroupUuid) {
            val base = group.deepCopy(groups = mappedSubs)
            try {
                transform(base)
            } finally {
                base.close()
            }
        } else {
            group.deepCopy(
                groups = mappedSubs,
                entries = group.entries.map { it.deepCopy() }
            )
        }
    }

    private fun removeSubgroupFromTree(
        group: VaultGroup,
        targetGroupUuid: VaultUuid
    ): VaultGroup = group.deepCopy(
        groups = group.groups
            .filterNot { it.uuid == targetGroupUuid }
            .map { removeSubgroupFromTree(it, targetGroupUuid) },
        entries = group.entries.map { it.deepCopy() }
    )

    private fun removeEntryFromTree(
        group: VaultGroup,
        entryUuid: VaultUuid
    ): VaultGroup = group.deepCopy(
        groups = group.groups.map { removeEntryFromTree(it, entryUuid) },
        entries = group.entries.filterNot { it.uuid == entryUuid }.map { it.deepCopy() }
    )

    private fun insertEntryIntoGroup(
        root: VaultGroup,
        targetGroupUuid: VaultUuid,
        entry: VaultEntry,
        nowEpochSeconds: Long
    ): VaultGroup {
        val subGroups = root.groups.map {
            insertEntryIntoGroup(it, targetGroupUuid, entry, nowEpochSeconds)
        }
        val entries = root.entries.map { it.deepCopy() }.toMutableList()
        if (root.uuid == targetGroupUuid) {
            entries.add(entry.deepCopy())
        }
        return root.deepCopy(
            groups = subGroups,
            entries = entries,
            times = if (root.uuid == targetGroupUuid) {
                root.times.copy(lastModificationTime = nowEpochSeconds)
            } else {
                root.times
            }
        )
    }

    private fun replaceEntryInTree(
        group: VaultGroup,
        updatedEntry: VaultEntry
    ): VaultGroup = group.deepCopy(
        groups = group.groups.map { replaceEntryInTree(it, updatedEntry) },
        entries = group.entries.map { existing ->
            if (existing.uuid == updatedEntry.uuid) {
                updatedEntry.deepCopy()
            } else {
                existing.deepCopy()
            }
        }
    )

    private fun ensureRecycleBin(
        vault: Vault,
        nowEpochSeconds: Long
    ): Pair<VaultGroup, VaultUuid> {
        val existingBinUuid = vault.meta.recycleBinUuid?.takeIf { !it.isZero() }
        if (existingBinUuid != null && vault.rootGroup.findGroup(existingBinUuid) != null) {
            return vault.rootGroup.deepCopy() to existingBinUuid
        }
        val newBinUuid = VaultUuid.random()
        val newBin = VaultGroup(
            uuid = newBinUuid,
            name = "Recycle Bin",
            iconId = VaultGroup.RECYCLE_BIN_ICON_ID,
            times = VaultTimes.now(nowEpochSeconds)
        )
        val rootWithBin = vault.rootGroup.deepCopy(
            groups = vault.rootGroup.groups.map { it.deepCopy() } + newBin
        )
        return rootWithBin to newBinUuid
    }

    /**
     * Retains ONLY attachments referenced by at least one active entry OR at least one
     * historical snapshot ([VaultEntry.history]). Orphaned binaries are omitted (and thus
     * wiped when the caller closes the superseded [Vault]).
     */
    private fun gcUnreferencedAttachments(
        root: VaultGroup,
        sourceAttachments: Map<String, VaultAttachment>
    ): Map<String, VaultAttachment> {
        if (sourceAttachments.isEmpty()) return emptyMap()
        val referencedIds = hashSetOf<String>()
        for ((_, entry) in root.allEntriesWithParent()) {
            referencedIds.addAll(entry.attachmentRefs.values)
            for (snapshot in entry.history) {
                referencedIds.addAll(snapshot.attachmentRefs.values)
            }
        }
        if (referencedIds.isEmpty()) return emptyMap()
        val retained = linkedMapOf<String, VaultAttachment>()
        for ((refId, attachment) in sourceAttachments) {
            if (refId in referencedIds) {
                retained[refId] = attachment.deepCopy()
            }
        }
        return retained
    }

    private fun allocateNextAttachmentRefId(attachments: Map<String, VaultAttachment>): String {
        var nextIdx = (attachments.keys.mapNotNull { it.toIntOrNull() }.maxOrNull() ?: -1) + 1
        while (attachments.containsKey(nextIdx.toString())) {
            nextIdx++
        }
        return nextIdx.toString()
    }

    private fun sanitizeAttachmentFileName(rawName: String): String {
        val baseName = rawName
            .substringAfterLast('/')
            .substringAfterLast('\\')
            .trim()
            .filter { ch -> ch.code >= 32 && ch != '\u007F' }
        val safe = if (baseName.isEmpty() || baseName == "." || baseName == "..") {
            "attachment.bin"
        } else {
            baseName
        }
        if (safe.length <= 128) return safe
        val dotIdx = safe.lastIndexOf('.')
        return if (dotIdx > 0 && safe.length - dotIdx <= 16) {
            val ext = safe.substring(dotIdx)
            safe.take(128 - ext.length) + ext
        } else {
            safe.take(128)
        }
    }

    private fun resolveUniqueAttachmentName(
        desiredName: String,
        existingNames: Set<String>
    ): String {
        if (desiredName !in existingNames) return desiredName
        val dotIdx = desiredName.lastIndexOf('.')
        val (stem, ext) = if (dotIdx > 0) {
            desiredName.substring(0, dotIdx) to desiredName.substring(dotIdx)
        } else {
            desiredName to ""
        }
        var counter = 1
        while (true) {
            val candidate = "$stem ($counter)$ext"
            if (candidate !in existingNames) return candidate
            counter++
        }
    }
}
