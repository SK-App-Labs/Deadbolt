package com.skal.deadbolt.core.vault.ops

import com.skal.deadbolt.core.vault.model.DeletedObject
import com.skal.deadbolt.core.vault.model.GeneratorHistoryRecord
import com.skal.deadbolt.core.vault.model.Vault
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
            publicCustomData = vault.publicCustomData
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
            attachments = vault.attachments.mapValues { (_, v) -> v.deepCopy() },
            generatorHistory = vault.generatorHistory.map { it.deepCopy() },
            publicCustomData = vault.publicCustomData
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
            publicCustomData = vault.publicCustomData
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
            publicCustomData = vault.publicCustomData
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
            attachments = vault.attachments.mapValues { (_, v) -> v.deepCopy() },
            generatorHistory = vault.generatorHistory.map { it.deepCopy() },
            publicCustomData = vault.publicCustomData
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
            publicCustomData = vault.publicCustomData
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
}
