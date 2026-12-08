package com.skal.deadbolt.core.vault.model

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.vault.codec.XmlElement
import com.skal.deadbolt.core.vault.kdbx.VariantDictionary
import kotlin.concurrent.Volatile

enum class EntryCategory {
    LOGIN,
    CARD,
    SECURE_NOTE,
    IDENTITY,
    PASSKEY;

    companion object {
        fun fromNameOrNull(raw: String?): EntryCategory? =
            raw?.let { name -> entries.firstOrNull { it.name.equals(name, ignoreCase = true) } }
    }
}

/**
 * Links a vault entry to an Android application package and optional SHA-256 signing certificate
 * fingerprint for future V1.5 Android Autofill verification.
 */
data class AndroidAppBinding(
    val packageName: String,
    val certSha256Fingerprint: String? = null
) {
    init {
        require(packageName.isNotBlank() && !packageName.contains('|') && !packageName.contains('\n')) {
            "Invalid Android packageName."
        }
        if (certSha256Fingerprint != null) {
            require(
                certSha256Fingerprint.isNotBlank() &&
                    !certSha256Fingerprint.contains('|') &&
                    !certSha256Fingerprint.contains('\n')
            ) {
                "Invalid certSha256Fingerprint."
            }
        }
    }
}

sealed class FieldValue : AutoCloseable {
    data class Plain(val value: String) : FieldValue() {
        override fun close() = Unit
        fun deepCopy(): Plain = Plain(value)
    }

    class Protected(val value: SecretChars) : FieldValue() {
        override fun close() = value.close()
        fun deepCopy(): Protected = Protected(SecretChars.adopt(value.copyChars()))

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Protected) return false
            return value == other.value
        }

        override fun hashCode(): Int = 0
        override fun toString(): String = "FieldValue.Protected(REDACTED)"
    }

    fun deepCopyValue(): FieldValue = when (this) {
        is Plain -> deepCopy()
        is Protected -> deepCopy()
    }
}

data class VaultTimes(
    val creationTime: Long,
    val lastModificationTime: Long,
    val lastAccessTime: Long = lastModificationTime,
    val expiryTime: Long = 0L,
    val expires: Boolean = false,
    val usageCount: Long = 0L,
    val locationChanged: Long = creationTime
) {
    companion object {
        fun now(epochSeconds: Long): VaultTimes = VaultTimes(
            creationTime = epochSeconds,
            lastModificationTime = epochSeconds,
            lastAccessTime = epochSeconds,
            expiryTime = epochSeconds,
            expires = false,
            usageCount = 0L,
            locationChanged = epochSeconds
        )
    }
}

data class DeletedObject(
    val uuid: VaultUuid,
    val deletionTimeEpochSeconds: Long
)

class VaultAttachment(
    val data: SecretBytes,
    val isProtected: Boolean = true
) : AutoCloseable {
    override fun close() {
        data.close()
    }

    fun deepCopy(): VaultAttachment = VaultAttachment(
        data = SecretBytes.adopt(data.copyBytes()),
        isProtected = isProtected
    )

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is VaultAttachment) return false
        return isProtected == other.isProtected && data == other.data
    }

    override fun hashCode(): Int = isProtected.hashCode()

    override fun toString(): String = "VaultAttachment(isProtected=$isProtected, data=REDACTED)"
}

class GeneratorHistoryRecord(
    val id: VaultUuid,
    val createdAtEpochSeconds: Long,
    val secret: SecretChars,
    val mode: String,
    val entropyBits: Double
) : AutoCloseable {
    override fun close() {
        secret.close()
    }

    fun deepCopy(): GeneratorHistoryRecord = GeneratorHistoryRecord(
        id = id,
        createdAtEpochSeconds = createdAtEpochSeconds,
        secret = SecretChars.adopt(secret.copyChars()),
        mode = mode,
        entropyBits = entropyBits
    )

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is GeneratorHistoryRecord) return false
        return id == other.id &&
            createdAtEpochSeconds == other.createdAtEpochSeconds &&
            mode == other.mode &&
            entropyBits == other.entropyBits &&
            secret == other.secret
    }

    override fun hashCode(): Int = id.hashCode()

    override fun toString(): String =
        "GeneratorHistoryRecord(id=$id, createdAt=$createdAtEpochSeconds, mode=$mode, entropyBits=$entropyBits, secret=REDACTED)"
}

class VaultEntrySnapshot(
    val uuid: VaultUuid,
    val iconId: Int = 0,
    val tags: List<String> = emptyList(),
    val times: VaultTimes,
    val title: String = "",
    val username: String = "",
    val password: SecretChars = SecretChars.empty(),
    val url: String = "",
    val notes: String = "",
    val otpUri: SecretChars? = null,
    val category: EntryCategory? = null,
    val androidBindings: List<AndroidAppBinding> = emptyList(),
    val customFields: Map<String, FieldValue> = emptyMap(),
    val attachmentRefs: Map<String, String> = emptyMap(),
    val customData: Map<String, String> = emptyMap(),
    val preservedXmlChildren: List<XmlElement> = emptyList()
) : AutoCloseable {

    override fun close() {
        password.close()
        otpUri?.close()
        customFields.values.forEach { it.close() }
    }

    fun deepCopy(): VaultEntrySnapshot = VaultEntrySnapshot(
        uuid = uuid,
        iconId = iconId,
        tags = tags.toList(),
        times = times,
        title = title,
        username = username,
        password = SecretChars.adopt(password.copyChars()),
        url = url,
        notes = notes,
        otpUri = otpUri?.let { SecretChars.adopt(it.copyChars()) },
        category = category,
        androidBindings = androidBindings.toList(),
        customFields = customFields.mapValues { (_, v) -> v.deepCopyValue() },
        attachmentRefs = attachmentRefs.toMap(),
        customData = customData.toMap(),
        preservedXmlChildren = preservedXmlChildren.toList()
    )

    fun contentEquals(other: VaultEntrySnapshot): Boolean =
        iconId == other.iconId &&
            tags == other.tags &&
            title == other.title &&
            username == other.username &&
            password == other.password &&
            url == other.url &&
            notes == other.notes &&
            otpUri == other.otpUri &&
            category == other.category &&
            androidBindings == other.androidBindings &&
            customFields == other.customFields &&
            attachmentRefs == other.attachmentRefs

    override fun toString(): String =
        "VaultEntrySnapshot(uuid=$uuid, title=$title, modified=${times.lastModificationTime}, password=REDACTED)"
}

class VaultEntry(
    val uuid: VaultUuid,
    val iconId: Int = 0,
    val tags: List<String> = emptyList(),
    val times: VaultTimes,
    val title: String = "",
    val username: String = "",
    val password: SecretChars = SecretChars.empty(),
    val url: String = "",
    val notes: String = "",
    val otpUri: SecretChars? = null,
    val category: EntryCategory? = null,
    val androidBindings: List<AndroidAppBinding> = emptyList(),
    val customFields: Map<String, FieldValue> = emptyMap(),
    val attachmentRefs: Map<String, String> = emptyMap(),
    val history: List<VaultEntrySnapshot> = emptyList(),
    val customData: Map<String, String> = emptyMap(),
    val preservedXmlChildren: List<XmlElement> = emptyList()
) : AutoCloseable {

    fun toSnapshot(): VaultEntrySnapshot = VaultEntrySnapshot(
        uuid = uuid,
        iconId = iconId,
        tags = tags.toList(),
        times = times,
        title = title,
        username = username,
        password = SecretChars.adopt(password.copyChars()),
        url = url,
        notes = notes,
        otpUri = otpUri?.let { SecretChars.adopt(it.copyChars()) },
        category = category,
        androidBindings = androidBindings.toList(),
        customFields = customFields.mapValues { (_, v) -> v.deepCopyValue() },
        attachmentRefs = attachmentRefs.toMap(),
        customData = customData.toMap(),
        preservedXmlChildren = preservedXmlChildren.toList()
    )

    fun deepCopy(
        uuid: VaultUuid = this.uuid,
        iconId: Int = this.iconId,
        tags: List<String> = this.tags.toList(),
        times: VaultTimes = this.times,
        title: String = this.title,
        username: String = this.username,
        password: SecretChars = SecretChars.adopt(this.password.copyChars()),
        url: String = this.url,
        notes: String = this.notes,
        otpUri: SecretChars? = this.otpUri?.let { SecretChars.adopt(it.copyChars()) },
        category: EntryCategory? = this.category,
        androidBindings: List<AndroidAppBinding> = this.androidBindings.toList(),
        customFields: Map<String, FieldValue> = this.customFields.mapValues { (_, v) -> v.deepCopyValue() },
        attachmentRefs: Map<String, String> = this.attachmentRefs.toMap(),
        history: List<VaultEntrySnapshot> = this.history.map { it.deepCopy() },
        customData: Map<String, String> = this.customData.toMap(),
        preservedXmlChildren: List<XmlElement> = this.preservedXmlChildren.toList()
    ): VaultEntry = VaultEntry(
        uuid = uuid,
        iconId = iconId,
        tags = tags,
        times = times,
        title = title,
        username = username,
        password = password,
        url = url,
        notes = notes,
        otpUri = otpUri,
        category = category,
        androidBindings = androidBindings,
        customFields = customFields,
        attachmentRefs = attachmentRefs,
        history = history,
        customData = customData,
        preservedXmlChildren = preservedXmlChildren
    )

    fun contentEquals(other: VaultEntry): Boolean =
        iconId == other.iconId &&
            tags == other.tags &&
            title == other.title &&
            username == other.username &&
            password == other.password &&
            url == other.url &&
            notes == other.notes &&
            otpUri == other.otpUri &&
            category == other.category &&
            androidBindings == other.androidBindings &&
            customFields == other.customFields &&
            attachmentRefs == other.attachmentRefs

    override fun close() {
        password.close()
        otpUri?.close()
        customFields.values.forEach { it.close() }
        history.forEach { it.close() }
    }

    override fun toString(): String =
        "VaultEntry(uuid=$uuid, title=$title, modified=${times.lastModificationTime}, password=REDACTED)"
}

class VaultGroup(
    val uuid: VaultUuid,
    val name: String,
    val iconId: Int = DEFAULT_GROUP_ICON_ID,
    val notes: String = "",
    val groups: List<VaultGroup> = emptyList(),
    val entries: List<VaultEntry> = emptyList(),
    val times: VaultTimes,
    val customData: Map<String, String> = emptyMap(),
    val preservedXmlChildren: List<XmlElement> = emptyList()
) : AutoCloseable {

    fun deepCopy(
        uuid: VaultUuid = this.uuid,
        name: String = this.name,
        iconId: Int = this.iconId,
        notes: String = this.notes,
        groups: List<VaultGroup> = this.groups.map { it.deepCopy() },
        entries: List<VaultEntry> = this.entries.map { it.deepCopy() },
        times: VaultTimes = this.times,
        customData: Map<String, String> = this.customData.toMap(),
        preservedXmlChildren: List<XmlElement> = this.preservedXmlChildren.toList()
    ): VaultGroup = VaultGroup(
        uuid = uuid,
        name = name,
        iconId = iconId,
        notes = notes,
        groups = groups,
        entries = entries,
        times = times,
        customData = customData,
        preservedXmlChildren = preservedXmlChildren
    )

    fun allEntriesWithParent(): List<Pair<VaultUuid, VaultEntry>> {
        val result = mutableListOf<Pair<VaultUuid, VaultEntry>>()
        fun traverse(group: VaultGroup) {
            for (entry in group.entries) {
                result.add(group.uuid to entry)
            }
            for (sub in group.groups) {
                traverse(sub)
            }
        }
        traverse(this)
        return result
    }

    fun findEntry(entryUuid: VaultUuid): VaultEntry? {
        entries.firstOrNull { it.uuid == entryUuid }?.let { return it }
        for (sub in groups) {
            sub.findEntry(entryUuid)?.let { return it }
        }
        return null
    }

    fun findGroup(groupUuid: VaultUuid): VaultGroup? {
        if (uuid == groupUuid) return this
        for (sub in groups) {
            sub.findGroup(groupUuid)?.let { return it }
        }
        return null
    }

    fun findParentGroupUuid(entryUuid: VaultUuid): VaultUuid? {
        if (entries.any { it.uuid == entryUuid }) return uuid
        for (sub in groups) {
            sub.findParentGroupUuid(entryUuid)?.let { return it }
        }
        return null
    }

    fun findGroupParentUuid(targetGroupUuid: VaultUuid): VaultUuid? {
        if (uuid == targetGroupUuid) return null
        for (sub in groups) {
            if (sub.uuid == targetGroupUuid) return uuid
            sub.findGroupParentUuid(targetGroupUuid)?.let { return it }
        }
        return null
    }

    fun findGroupPath(targetGroupUuid: VaultUuid): List<String>? {
        if (uuid == targetGroupUuid) return listOf(name)
        for (sub in groups) {
            val childPath = sub.findGroupPath(targetGroupUuid)
            if (childPath != null) return listOf(name) + childPath
        }
        return null
    }

    fun collectSubtreeGroupUuids(): Set<VaultUuid> {
        val ids = linkedSetOf<VaultUuid>()
        fun visit(group: VaultGroup) {
            ids.add(group.uuid)
            for (sub in group.groups) {
                visit(sub)
            }
        }
        visit(this)
        return ids
    }

    fun collectSubtreeEntryUuids(): Set<VaultUuid> {
        val ids = linkedSetOf<VaultUuid>()
        fun visit(group: VaultGroup) {
            for (entry in group.entries) {
                ids.add(entry.uuid)
            }
            for (sub in group.groups) {
                visit(sub)
            }
        }
        visit(this)
        return ids
    }

    override fun close() {
        entries.forEach { it.close() }
        groups.forEach { it.close() }
    }

    companion object {
        const val DEFAULT_GROUP_ICON_ID: Int = 48
        const val RECYCLE_BIN_ICON_ID: Int = 43
    }
}

data class VaultMeta(
    val databaseName: String = "Deadbolt Vault",
    val databaseDescription: String = "",
    val recycleBinEnabled: Boolean = true,
    val recycleBinUuid: VaultUuid? = null,
    val historyMaxItems: Int = DEFAULT_HISTORY_MAX_ITEMS,
    val historyMaxSizeBytes: Long = DEFAULT_HISTORY_MAX_SIZE_BYTES,
    val generator: String = GENERATOR_NAME,
    val customData: Map<String, String> = emptyMap(),
    val preservedXmlChildren: List<XmlElement> = emptyList()
) {
    companion object {
        const val GENERATOR_NAME: String = "Deadbolt"
        const val DEFAULT_HISTORY_MAX_ITEMS: Int = 20
        const val DEFAULT_HISTORY_MAX_SIZE_BYTES: Long = 6L * 1024L * 1024L
    }
}

/**
 * Top-level decrypted Vault container.
 *
 * Implements [AutoCloseable]: calling [close] / [wipe] recursively zero-fills every [SecretChars]
 * and [SecretBytes] across all entries, history snapshots, protected custom fields, binary
 * attachments, and generator history records, then marks the vault closed so subsequent access fails fast.
 */
class Vault(
    meta: VaultMeta,
    rootGroup: VaultGroup,
    deletedObjects: List<DeletedObject> = emptyList(),
    attachments: Map<String, VaultAttachment> = emptyMap(),
    generatorHistory: List<GeneratorHistoryRecord> = emptyList(),
    publicCustomData: Map<String, ByteArray> = emptyMap(),
    publicCustomDataValues: Map<String, VariantDictionary.VariantValue> = emptyMap()
) : AutoCloseable {

    @Volatile
    private var closed: Boolean = false

    private val _meta: VaultMeta = meta
    private val _rootGroup: VaultGroup = rootGroup
    private val _deletedObjects: List<DeletedObject> = deletedObjects
    private val _attachments: Map<String, VaultAttachment> = attachments
    private val _generatorHistory: List<GeneratorHistoryRecord> = generatorHistory
    private val _publicCustomDataValues: Map<String, VariantDictionary.VariantValue> = buildMap {
        for ((k, v) in publicCustomDataValues) {
            put(k, v.deepCopy())
        }
        for ((k, v) in publicCustomData) {
            put(k, VariantDictionary.VariantValue.Bytes(v.copyOf()))
        }
    }

    val isClosed: Boolean
        get() = closed

    val meta: VaultMeta
        get() {
            ensureOpen()
            return _meta
        }

    val rootGroup: VaultGroup
        get() {
            ensureOpen()
            return _rootGroup
        }

    val deletedObjects: List<DeletedObject>
        get() {
            ensureOpen()
            return _deletedObjects
        }

    val attachments: Map<String, VaultAttachment>
        get() {
            ensureOpen()
            return _attachments
        }

    val generatorHistory: List<GeneratorHistoryRecord>
        get() {
            ensureOpen()
            return _generatorHistory
        }

    val publicCustomDataValues: Map<String, VariantDictionary.VariantValue>
        get() {
            ensureOpen()
            return _publicCustomDataValues.mapValues { (_, v) -> v.deepCopy() }
        }

    val publicCustomData: Map<String, ByteArray>
        get() {
            ensureOpen()
            val out = linkedMapOf<String, ByteArray>()
            for ((k, v) in _publicCustomDataValues) {
                if (v is VariantDictionary.VariantValue.Bytes) {
                    out[k] = v.value.copyOf()
                }
            }
            return out
        }

    /**
     * Returns all group UUIDs belonging to the Recycle Bin subtree (the Recycle Bin itself
     * plus any nested deleted folders created in KeePassXC / KeePassDX).
     */
    fun collectRecycleBinGroupUuids(): Set<VaultUuid> {
        ensureOpen()
        val rbUuid = _meta.recycleBinUuid?.takeIf { !it.isZero() } ?: return emptySet()
        val rbGroup = _rootGroup.findGroup(rbUuid) ?: return setOf(rbUuid)
        val ids = linkedSetOf<VaultUuid>()
        fun visit(group: VaultGroup) {
            ids.add(group.uuid)
            for (sub in group.groups) {
                visit(sub)
            }
        }
        visit(rbGroup)
        return ids
    }

    fun isGroupInRecycleBin(groupUuid: VaultUuid): Boolean {
        ensureOpen()
        val rbUuid = _meta.recycleBinUuid?.takeIf { !it.isZero() } ?: return false
        if (groupUuid == rbUuid) return true
        val rbGroup = _rootGroup.findGroup(rbUuid) ?: return false
        return rbGroup.findGroup(groupUuid) != null
    }

    fun ensureOpen() {
        if (closed) {
            throw IllegalStateException("Vault has been closed and wiped from memory.")
        }
    }

    fun deepCopy(): Vault {
        ensureOpen()
        return Vault(
            meta = _meta,
            rootGroup = _rootGroup.deepCopy(),
            deletedObjects = _deletedObjects.toList(),
            attachments = _attachments.mapValues { (_, v) -> v.deepCopy() },
            generatorHistory = _generatorHistory.map { it.deepCopy() },
            publicCustomDataValues = _publicCustomDataValues.mapValues { (_, v) -> v.deepCopy() }
        )
    }

    fun wipe() {
        _rootGroup.close()
        _attachments.values.forEach { it.close() }
        _generatorHistory.forEach { it.close() }
        closed = true
    }

    override fun close() {
        wipe()
    }

    override fun toString(): String =
        "Vault(closed=$closed, databaseName=${if (closed) "WIPED" else _meta.databaseName})"

    companion object {
        fun createEmpty(
            databaseName: String = "Deadbolt Vault",
            databaseDescription: String = "",
            nowEpochSeconds: Long
        ): Vault {
            val rootUuid = VaultUuid.random()
            val recycleBinUuid = VaultUuid.random()
            val times = VaultTimes.now(nowEpochSeconds)
            val recycleBin = VaultGroup(
                uuid = recycleBinUuid,
                name = "Recycle Bin",
                iconId = VaultGroup.RECYCLE_BIN_ICON_ID,
                times = times
            )
            val root = VaultGroup(
                uuid = rootUuid,
                name = databaseName,
                groups = listOf(recycleBin),
                times = times
            )
            val meta = VaultMeta(
                databaseName = databaseName,
                databaseDescription = databaseDescription,
                recycleBinEnabled = true,
                recycleBinUuid = recycleBinUuid
            )
            return Vault(meta = meta, rootGroup = root)
        }
    }
}
