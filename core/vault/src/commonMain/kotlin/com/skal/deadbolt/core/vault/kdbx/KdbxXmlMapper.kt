package com.skal.deadbolt.core.vault.kdbx

import com.skal.deadbolt.core.crypto.memory.ConstantTime
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.crypto.primitives.platformDigestProvider
import com.skal.deadbolt.core.vault.VaultCorruptionException
import com.skal.deadbolt.core.vault.VaultFormatException
import com.skal.deadbolt.core.vault.codec.StrictXmlCodec
import com.skal.deadbolt.core.vault.codec.Utf8SecretDecoder
import com.skal.deadbolt.core.vault.codec.VaultBase64
import com.skal.deadbolt.core.vault.codec.XmlElement
import com.skal.deadbolt.core.vault.model.AndroidAppBinding
import com.skal.deadbolt.core.vault.model.DeletedObject
import com.skal.deadbolt.core.vault.model.EntryCategory
import com.skal.deadbolt.core.vault.model.FieldValue
import com.skal.deadbolt.core.vault.model.GeneratorHistoryRecord
import com.skal.deadbolt.core.vault.model.Vault
import com.skal.deadbolt.core.vault.model.VaultAttachment
import com.skal.deadbolt.core.vault.model.VaultEntry
import com.skal.deadbolt.core.vault.model.VaultEntrySnapshot
import com.skal.deadbolt.core.vault.model.VaultGroup
import com.skal.deadbolt.core.vault.model.VaultMeta
import com.skal.deadbolt.core.vault.model.VaultTimes
import com.skal.deadbolt.core.vault.model.VaultUuid

/**
 * Maps between Deadbolt's memory-safe [Vault] domain model and KDBX 4 XML (`<KeePassFile>`).
 *
 * Protected values (`<Value Protected="True">`) are encrypted/decrypted in exact document order
 * using [ChaCha20InnerStream] and decoded into [SecretChars] via [Utf8SecretDecoder] without
 * allocating immutable [String] instances for decrypted protected secrets.
 */
internal object KdbxXmlMapper {

    private val KNOWN_META_TAGS = setOf(
        "Generator",
        "DatabaseName",
        "DatabaseDescription",
        "RecycleBinEnabled",
        "RecycleBinUUID",
        "HistoryMaxItems",
        "HistoryMaxSize",
        "CustomData"
    )

    private val KNOWN_GROUP_TAGS = setOf(
        "UUID",
        "Name",
        "Notes",
        "IconID",
        "Times",
        "CustomData",
        "Entry",
        "Group"
    )

    private val KNOWN_ENTRY_TAGS = setOf(
        "UUID",
        "IconID",
        "Tags",
        "Times",
        "String",
        "Binary",
        "CustomData",
        "History"
    )

    fun serialize(
        vault: Vault,
        innerStream: ChaCha20InnerStream,
        attachmentRefRemap: Map<String, String> = emptyMap()
    ): ByteArray {
        vault.ensureOpen()

        // KDBX 4.1 INTEROP INVARIANT:
        // Serialize <Root> BEFORE encrypting Deadbolt's <Meta><CustomData> generator history so
        // ChaCha20InnerStream offsets for all standard <Value Protected="True"> fields match
        // KeePassXC / KeePassDX byte-for-byte starting at counter 0.
        val rootChildren = mutableListOf<XmlElement>()
        rootChildren.add(serializeGroup(vault.rootGroup, innerStream, attachmentRefRemap))
        if (vault.deletedObjects.isNotEmpty()) {
            val deletedElements = vault.deletedObjects.map { del ->
                XmlElement(
                    name = "DeletedObject",
                    children = listOf(
                        XmlElement("UUID", text = del.uuid.toBase64()),
                        XmlElement("DeletionTime", text = KdbxTimestamp.encodeKdbx4(del.deletionTimeEpochSeconds))
                    )
                )
            }
            rootChildren.add(XmlElement("DeletedObjects", children = deletedElements))
        }

        val metaChildren = mutableListOf<XmlElement>()
        val meta = vault.meta
        metaChildren.add(XmlElement("Generator", text = meta.generator))
        metaChildren.add(XmlElement("DatabaseName", text = meta.databaseName))
        metaChildren.add(XmlElement("DatabaseDescription", text = meta.databaseDescription))
        metaChildren.add(XmlElement("RecycleBinEnabled", text = if (meta.recycleBinEnabled) "True" else "False"))
        meta.recycleBinUuid?.let {
            metaChildren.add(XmlElement("RecycleBinUUID", text = it.toBase64()))
        }
        metaChildren.add(XmlElement("HistoryMaxItems", text = meta.historyMaxItems.toString()))
        metaChildren.add(XmlElement("HistoryMaxSize", text = meta.historyMaxSizeBytes.toString()))

        val metaCustomData = linkedMapOf<String, String>()
        metaCustomData.putAll(meta.customData)
        if (vault.generatorHistory.isNotEmpty()) {
            metaCustomData[KdbxConstants.CD_GENERATOR_HISTORY] =
                encodeGeneratorHistory(vault.generatorHistory, innerStream)
        }
        if (metaCustomData.isNotEmpty()) {
            metaChildren.add(buildCustomDataElement(metaCustomData))
        }
        metaChildren.addAll(meta.preservedXmlChildren)

        val rootElement = XmlElement(
            name = "KeePassFile",
            children = listOf(
                XmlElement("Meta", children = metaChildren),
                XmlElement("Root", children = rootChildren)
            )
        )
        return StrictXmlCodec.serialize(rootElement, includeXmlDeclaration = true).encodeToByteArray()
    }

    fun deserialize(
        xmlText: String,
        innerStream: ChaCha20InnerStream,
        attachments: Map<String, VaultAttachment>,
        publicCustomDataValues: Map<String, VariantDictionary.VariantValue>
    ): Vault {
        val root = try {
            StrictXmlCodec.parse(xmlText)
        } catch (e: VaultFormatException) {
            throw VaultCorruptionException("Malformed inner KDBX XML payload: ${e.message}", e)
        }

        if (root.name != "KeePassFile") {
            throw VaultCorruptionException("Expected <KeePassFile> root element, got <${root.name}>.")
        }

        val metaElement = root.child("Meta")
        val rawMetaCustomData = parseCustomDataElement(metaElement?.child("CustomData"))
        val generatorHistoryEncoded = rawMetaCustomData.remove(KdbxConstants.CD_GENERATOR_HISTORY)

        val meta = if (metaElement != null) {
            VaultMeta(
                databaseName = metaElement.childText("DatabaseName") ?: "Deadbolt Vault",
                databaseDescription = metaElement.childText("DatabaseDescription") ?: "",
                recycleBinEnabled = parseBoolText(metaElement.childText("RecycleBinEnabled"), defaultValue = true),
                recycleBinUuid = metaElement.childText("RecycleBinUUID")
                    ?.takeIf { it.isNotBlank() }
                    ?.let { VaultUuid.fromBase64(it) },
                historyMaxItems = metaElement.childText("HistoryMaxItems")?.toIntOrNull()
                    ?: VaultMeta.DEFAULT_HISTORY_MAX_ITEMS,
                historyMaxSizeBytes = metaElement.childText("HistoryMaxSize")?.toLongOrNull()
                    ?: VaultMeta.DEFAULT_HISTORY_MAX_SIZE_BYTES,
                generator = metaElement.childText("Generator") ?: VaultMeta.GENERATOR_NAME,
                customData = rawMetaCustomData,
                preservedXmlChildren = metaElement.children.filter { it.name !in KNOWN_META_TAGS }
            )
        } else {
            VaultMeta()
        }

        val rootContainer = root.child("Root")
            ?: throw VaultCorruptionException("KDBX XML is missing <Root> element.")
        val rootGroupElement = rootContainer.child("Group")
            ?: throw VaultCorruptionException("KDBX XML <Root> is missing top-level <Group> element.")

        // KDBX 4.1 INTEROP INVARIANT:
        // Deserialize <Root> first so ChaCha20InnerStream aligns with standard KDBX clients.
        val rootGroup = deserializeGroup(rootGroupElement, innerStream)
        val generatorHistory = try {
            if (generatorHistoryEncoded != null) {
                decodeGeneratorHistory(generatorHistoryEncoded, innerStream)
            } else {
                emptyList()
            }
        } catch (t: Throwable) {
            rootGroup.close()
            throw t
        }

        val deletedObjects = try {
            rootContainer.child("DeletedObjects")
                ?.childrenNamed("DeletedObject")
                ?.mapNotNull { delEl ->
                    val uuidText = delEl.childText("UUID")?.trim() ?: return@mapNotNull null
                    val delTime = KdbxTimestamp.decode(delEl.childText("DeletionTime"))
                    DeletedObject(VaultUuid.fromBase64(uuidText), delTime)
                }
                ?: emptyList()
        } catch (t: Throwable) {
            generatorHistory.forEach { it.close() }
            rootGroup.close()
            throw t
        }

        return Vault(
            meta = meta,
            rootGroup = rootGroup,
            deletedObjects = deletedObjects,
            attachments = attachments,
            generatorHistory = generatorHistory,
            publicCustomDataValues = publicCustomDataValues
        )
    }

    private fun serializeGroup(
        group: VaultGroup,
        innerStream: ChaCha20InnerStream,
        attachmentRefRemap: Map<String, String>
    ): XmlElement {
        val children = mutableListOf<XmlElement>()
        children.add(XmlElement("UUID", text = group.uuid.toBase64()))
        children.add(XmlElement("Name", text = group.name))
        if (group.notes.isNotEmpty()) {
            children.add(XmlElement("Notes", text = group.notes))
        }
        children.add(XmlElement("IconID", text = group.iconId.toString()))
        children.add(serializeTimes(group.times))
        if (group.customData.isNotEmpty()) {
            children.add(buildCustomDataElement(group.customData))
        }
        children.addAll(group.preservedXmlChildren)
        for (entry in group.entries) {
            children.add(serializeEntry(entry, innerStream, attachmentRefRemap))
        }
        for (sub in group.groups) {
            children.add(serializeGroup(sub, innerStream, attachmentRefRemap))
        }
        return XmlElement("Group", children = children)
    }

    private fun deserializeGroup(element: XmlElement, innerStream: ChaCha20InnerStream): VaultGroup {
        val uuid = element.childText("UUID")?.takeIf { it.isNotBlank() }
            ?.let { VaultUuid.fromBase64(it) }
            ?: VaultUuid.random()
        val name = element.childText("Name") ?: ""
        val notes = element.childText("Notes") ?: ""
        val iconId = element.childText("IconID")?.toIntOrNull() ?: VaultGroup.DEFAULT_GROUP_ICON_ID
        val times = deserializeTimes(element.child("Times"))
        val customData = parseCustomDataElement(element.child("CustomData"))
        val entries = mutableListOf<VaultEntry>()
        val subGroups = mutableListOf<VaultGroup>()
        try {
            for (entryEl in element.childrenNamed("Entry")) {
                entries.add(deserializeEntry(entryEl, innerStream))
            }
            for (subEl in element.childrenNamed("Group")) {
                subGroups.add(deserializeGroup(subEl, innerStream))
            }
            val preserved = element.children.filter { it.name !in KNOWN_GROUP_TAGS }

            return VaultGroup(
                uuid = uuid,
                name = name,
                iconId = iconId,
                notes = notes,
                groups = subGroups,
                entries = entries,
                times = times,
                customData = customData,
                preservedXmlChildren = preserved
            )
        } catch (t: Throwable) {
            entries.forEach { it.close() }
            subGroups.forEach { it.close() }
            throw t
        }
    }

    private fun serializeEntry(
        entry: VaultEntry,
        innerStream: ChaCha20InnerStream,
        attachmentRefRemap: Map<String, String>
    ): XmlElement {
        val children = mutableListOf<XmlElement>()
        children.add(XmlElement("UUID", text = entry.uuid.toBase64()))
        children.add(XmlElement("IconID", text = entry.iconId.toString()))
        if (entry.tags.isNotEmpty()) {
            children.add(XmlElement("Tags", text = entry.tags.joinToString(",")))
        }
        children.add(serializeTimes(entry.times))

        // Standard string fields
        children.add(plainStringElement(KdbxConstants.FIELD_TITLE, entry.title))
        children.add(plainStringElement(KdbxConstants.FIELD_USERNAME, entry.username))
        children.add(protectedStringElement(KdbxConstants.FIELD_PASSWORD, entry.password, innerStream))
        children.add(plainStringElement(KdbxConstants.FIELD_URL, entry.url))
        children.add(plainStringElement(KdbxConstants.FIELD_NOTES, entry.notes))
        entry.otpUri?.let { otp ->
            children.add(protectedStringElement(KdbxConstants.FIELD_OTP, otp, innerStream))
        }

        // Custom fields
        for ((key, fieldValue) in entry.customFields) {
            when (fieldValue) {
                is FieldValue.Plain -> children.add(plainStringElement(key, fieldValue.value))
                is FieldValue.Protected -> children.add(protectedStringElement(key, fieldValue.value, innerStream))
            }
        }

        // Binary attachment references
        for ((name, ref) in entry.attachmentRefs) {
            val mappedRef = attachmentRefRemap[ref] ?: ref
            children.add(
                XmlElement(
                    name = "Binary",
                    children = listOf(
                        XmlElement("Key", text = name),
                        XmlElement("Value", attributes = mapOf("Ref" to mappedRef))
                    )
                )
            )
        }

        // CustomData (Deadbolt category + Android bindings + any extra custom data)
        val cd = linkedMapOf<String, String>()
        cd.putAll(entry.customData)
        entry.category?.let { cd[KdbxConstants.CD_ENTRY_CATEGORY] = it.name }
        if (entry.androidBindings.isNotEmpty()) {
            cd[KdbxConstants.CD_ANDROID_BINDINGS] = encodeAndroidBindings(entry.androidBindings)
        }
        if (cd.isNotEmpty()) {
            children.add(buildCustomDataElement(cd))
        }

        children.addAll(entry.preservedXmlChildren)

        if (entry.history.isNotEmpty()) {
            val historyElements = entry.history.map { snap ->
                serializeSnapshot(snap, innerStream, attachmentRefRemap)
            }
            children.add(XmlElement("History", children = historyElements))
        }

        return XmlElement("Entry", children = children)
    }

    private fun serializeSnapshot(
        snap: VaultEntrySnapshot,
        innerStream: ChaCha20InnerStream,
        attachmentRefRemap: Map<String, String>
    ): XmlElement {
        val children = mutableListOf<XmlElement>()
        children.add(XmlElement("UUID", text = snap.uuid.toBase64()))
        children.add(XmlElement("IconID", text = snap.iconId.toString()))
        if (snap.tags.isNotEmpty()) {
            children.add(XmlElement("Tags", text = snap.tags.joinToString(",")))
        }
        children.add(serializeTimes(snap.times))

        children.add(plainStringElement(KdbxConstants.FIELD_TITLE, snap.title))
        children.add(plainStringElement(KdbxConstants.FIELD_USERNAME, snap.username))
        children.add(protectedStringElement(KdbxConstants.FIELD_PASSWORD, snap.password, innerStream))
        children.add(plainStringElement(KdbxConstants.FIELD_URL, snap.url))
        children.add(plainStringElement(KdbxConstants.FIELD_NOTES, snap.notes))
        snap.otpUri?.let { otp ->
            children.add(protectedStringElement(KdbxConstants.FIELD_OTP, otp, innerStream))
        }

        for ((key, fieldValue) in snap.customFields) {
            when (fieldValue) {
                is FieldValue.Plain -> children.add(plainStringElement(key, fieldValue.value))
                is FieldValue.Protected -> children.add(protectedStringElement(key, fieldValue.value, innerStream))
            }
        }

        for ((name, ref) in snap.attachmentRefs) {
            val mappedRef = attachmentRefRemap[ref] ?: ref
            children.add(
                XmlElement(
                    name = "Binary",
                    children = listOf(
                        XmlElement("Key", text = name),
                        XmlElement("Value", attributes = mapOf("Ref" to mappedRef))
                    )
                )
            )
        }

        val cd = linkedMapOf<String, String>()
        cd.putAll(snap.customData)
        snap.category?.let { cd[KdbxConstants.CD_ENTRY_CATEGORY] = it.name }
        if (snap.androidBindings.isNotEmpty()) {
            cd[KdbxConstants.CD_ANDROID_BINDINGS] = encodeAndroidBindings(snap.androidBindings)
        }
        if (cd.isNotEmpty()) {
            children.add(buildCustomDataElement(cd))
        }
        children.addAll(snap.preservedXmlChildren)
        return XmlElement("Entry", children = children)
    }

    private fun deserializeEntry(element: XmlElement, innerStream: ChaCha20InnerStream): VaultEntry {
        val parsed = deserializeEntryFields(element, innerStream)
        val historyEntries = mutableListOf<VaultEntrySnapshot>()
        try {
            for (histEl in element.child("History")?.childrenNamed("Entry").orEmpty()) {
                val h = deserializeEntryFields(histEl, innerStream)
                historyEntries.add(
                    VaultEntrySnapshot(
                        uuid = h.uuid,
                        iconId = h.iconId,
                        tags = h.tags,
                        times = h.times,
                        title = h.title,
                        username = h.username,
                        password = h.password,
                        url = h.url,
                        notes = h.notes,
                        otpUri = h.otpUri,
                        category = h.category,
                        androidBindings = h.androidBindings,
                        customFields = h.customFields,
                        attachmentRefs = h.attachmentRefs,
                        customData = h.customData,
                        preservedXmlChildren = h.preservedXmlChildren
                    )
                )
            }

            return VaultEntry(
                uuid = parsed.uuid,
                iconId = parsed.iconId,
                tags = parsed.tags,
                times = parsed.times,
                title = parsed.title,
                username = parsed.username,
                password = parsed.password,
                url = parsed.url,
                notes = parsed.notes,
                otpUri = parsed.otpUri,
                category = parsed.category,
                androidBindings = parsed.androidBindings,
                customFields = parsed.customFields,
                attachmentRefs = parsed.attachmentRefs,
                history = historyEntries,
                customData = parsed.customData,
                preservedXmlChildren = parsed.preservedXmlChildren
            )
        } catch (t: Throwable) {
            parsed.password.close()
            parsed.otpUri?.close()
            parsed.customFields.values.forEach { it.close() }
            historyEntries.forEach { it.close() }
            throw t
        }
    }

    private class ParsedEntryFields(
        val uuid: VaultUuid,
        val iconId: Int,
        val tags: List<String>,
        val times: VaultTimes,
        val title: String,
        val username: String,
        val password: SecretChars,
        val url: String,
        val notes: String,
        val otpUri: SecretChars?,
        val category: EntryCategory?,
        val androidBindings: List<AndroidAppBinding>,
        val customFields: Map<String, FieldValue>,
        val attachmentRefs: Map<String, String>,
        val customData: Map<String, String>,
        val preservedXmlChildren: List<XmlElement>
    )

    private fun deserializeEntryFields(
        element: XmlElement,
        innerStream: ChaCha20InnerStream
    ): ParsedEntryFields {
        val uuid = element.childText("UUID")?.takeIf { it.isNotBlank() }
            ?.let { VaultUuid.fromBase64(it) }
            ?: VaultUuid.random()
        val iconId = element.childText("IconID")?.toIntOrNull() ?: 0
        val tags = element.childText("Tags")
            ?.split(',', ';')
            ?.map { it.trim() }
            ?.filter { it.isNotEmpty() }
            ?: emptyList()
        val times = deserializeTimes(element.child("Times"))

        var title = ""
        var username = ""
        var password: SecretChars? = null
        var url = ""
        var notes = ""
        var otpUri: SecretChars? = null
        val customFields = linkedMapOf<String, FieldValue>()

        try {
            for (strEl in element.childrenNamed("String")) {
                val key = strEl.childText("Key") ?: continue
                val valEl = strEl.child("Value")
                val isProtected = valEl?.attributes?.get("Protected")?.equals("True", ignoreCase = true) == true
                val rawText = valEl?.text ?: ""

                if (isProtected) {
                    val decoded = decryptProtectedValue(rawText, innerStream)
                    when (key) {
                        KdbxConstants.FIELD_PASSWORD -> {
                            password?.close()
                            password = decoded
                        }
                        KdbxConstants.FIELD_OTP -> {
                            otpUri?.close()
                            otpUri = decoded
                        }
                        else -> {
                            customFields.put(key, FieldValue.Protected(decoded))?.close()
                        }
                    }
                } else {
                    when (key) {
                        KdbxConstants.FIELD_TITLE -> title = rawText
                        KdbxConstants.FIELD_USERNAME -> username = rawText
                        KdbxConstants.FIELD_PASSWORD -> {
                            password?.close()
                            password = SecretChars.adopt(rawText.toCharArray())
                        }
                        KdbxConstants.FIELD_URL -> url = rawText
                        KdbxConstants.FIELD_NOTES -> notes = rawText
                        KdbxConstants.FIELD_OTP -> {
                            otpUri?.close()
                            otpUri = SecretChars.adopt(rawText.toCharArray())
                        }
                        else -> {
                            customFields.put(key, FieldValue.Plain(rawText))?.close()
                        }
                    }
                }
            }

            val attachmentRefs = linkedMapOf<String, String>()
            for (binEl in element.childrenNamed("Binary")) {
                val key = binEl.childText("Key") ?: continue
                val ref = binEl.child("Value")?.attributes?.get("Ref") ?: continue
                attachmentRefs[key] = ref
            }

            val customData = parseCustomDataElement(element.child("CustomData"))
            val category = EntryCategory.fromNameOrNull(customData.remove(KdbxConstants.CD_ENTRY_CATEGORY))
            val androidBindings = customData.remove(KdbxConstants.CD_ANDROID_BINDINGS)
                ?.let { decodeAndroidBindings(it) }
                ?: emptyList()
            val preserved = element.children.filter { it.name !in KNOWN_ENTRY_TAGS }

            return ParsedEntryFields(
                uuid = uuid,
                iconId = iconId,
                tags = tags,
                times = times,
                title = title,
                username = username,
                password = password ?: SecretChars.empty(),
                url = url,
                notes = notes,
                otpUri = otpUri,
                category = category,
                androidBindings = androidBindings,
                customFields = customFields,
                attachmentRefs = attachmentRefs,
                customData = customData,
                preservedXmlChildren = preserved
            )
        } catch (t: Throwable) {
            password?.close()
            otpUri?.close()
            customFields.values.forEach { it.close() }
            throw t
        }
    }

    private fun plainStringElement(key: String, value: String): XmlElement =
        XmlElement(
            name = "String",
            children = listOf(
                XmlElement("Key", text = key),
                XmlElement("Value", text = value)
            )
        )

    private fun protectedStringElement(
        key: String,
        secret: SecretChars,
        innerStream: ChaCha20InnerStream
    ): XmlElement {
        val encoded = secret.toUtf8SecretBytes().use { utf8 ->
            utf8.useBytes { plainBytes ->
                val cipherBytes = innerStream.process(plainBytes)
                try {
                    VaultBase64.encode(cipherBytes)
                } finally {
                    cipherBytes.fill(0)
                }
            }
        }
        return XmlElement(
            name = "String",
            children = listOf(
                XmlElement("Key", text = key),
                XmlElement("Value", attributes = mapOf("Protected" to "True"), text = encoded)
            )
        )
    }

    private fun decryptProtectedValue(
        base64Text: String,
        innerStream: ChaCha20InnerStream
    ): SecretChars {
        if (base64Text.isEmpty()) return SecretChars.empty()
        val cipherBytes = VaultBase64.decode(base64Text)
        val plainBytes = try {
            innerStream.process(cipherBytes)
        } finally {
            cipherBytes.fill(0)
        }
        return try {
            Utf8SecretDecoder.decodeToSecretChars(plainBytes)
        } finally {
            plainBytes.fill(0)
        }
    }

    private fun serializeTimes(times: VaultTimes): XmlElement =
        XmlElement(
            name = "Times",
            children = listOf(
                XmlElement("CreationTime", text = KdbxTimestamp.encodeKdbx4(times.creationTime)),
                XmlElement("LastModificationTime", text = KdbxTimestamp.encodeKdbx4(times.lastModificationTime)),
                XmlElement("LastAccessTime", text = KdbxTimestamp.encodeKdbx4(times.lastAccessTime)),
                XmlElement("ExpiryTime", text = KdbxTimestamp.encodeKdbx4(times.expiryTime)),
                XmlElement("Expires", text = if (times.expires) "True" else "False"),
                XmlElement("UsageCount", text = times.usageCount.toString()),
                XmlElement("LocationChanged", text = KdbxTimestamp.encodeKdbx4(times.locationChanged))
            )
        )

    private fun deserializeTimes(element: XmlElement?): VaultTimes {
        if (element == null) return VaultTimes.now(0L)
        val creation = KdbxTimestamp.decode(element.childText("CreationTime"))
        val modified = KdbxTimestamp.decode(element.childText("LastModificationTime"))
        val accessed = KdbxTimestamp.decode(element.childText("LastAccessTime"))
        val expiry = KdbxTimestamp.decode(element.childText("ExpiryTime"))
        val expires = parseBoolText(element.childText("Expires"), defaultValue = false)
        val usageCount = element.childText("UsageCount")?.toLongOrNull() ?: 0L
        val locationChanged = element.childText("LocationChanged")
            ?.takeIf { it.isNotBlank() }
            ?.let { KdbxTimestamp.decode(it) }
            ?: creation

        return VaultTimes(
            creationTime = creation,
            lastModificationTime = modified,
            lastAccessTime = accessed,
            expiryTime = expiry,
            expires = expires,
            usageCount = usageCount,
            locationChanged = locationChanged
        )
    }

    private fun buildCustomDataElement(map: Map<String, String>): XmlElement {
        val items = map.entries.map { (k, v) ->
            XmlElement(
                name = "Item",
                children = listOf(
                    XmlElement("Key", text = k),
                    XmlElement("Value", text = v)
                )
            )
        }
        return XmlElement("CustomData", children = items)
    }

    private fun parseCustomDataElement(element: XmlElement?): LinkedHashMap<String, String> {
        val map = linkedMapOf<String, String>()
        if (element == null) return map
        for (item in element.childrenNamed("Item")) {
            val k = item.childText("Key") ?: continue
            val v = item.childText("Value") ?: ""
            map[k] = v
        }
        return map
    }

    private fun encodeAndroidBindings(bindings: List<AndroidAppBinding>): String =
        bindings.joinToString("\n") { b ->
            if (b.certSha256Fingerprint != null) {
                "${b.packageName}|${b.certSha256Fingerprint}"
            } else {
                b.packageName
            }
        }

    private fun decodeAndroidBindings(raw: String): List<AndroidAppBinding> {
        if (raw.isBlank()) return emptyList()
        return raw.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .map { line ->
                val idx = line.indexOf('|')
                if (idx < 0) {
                    AndroidAppBinding(packageName = line)
                } else {
                    val pkg = line.substring(0, idx)
                    val cert = line.substring(idx + 1).takeIf { it.isNotBlank() }
                    AndroidAppBinding(packageName = pkg, certSha256Fingerprint = cert)
                }
            }
            .toList()
    }

    private const val GENERATOR_HISTORY_TAG_BYTES: Int = 4

    private fun encodeGeneratorHistory(
        records: List<GeneratorHistoryRecord>,
        innerStream: ChaCha20InnerStream
    ): String {
        val digest = platformDigestProvider()
        return records.joinToString("\n") { rec ->
            val modeB64 = VaultBase64.encode(rec.mode.encodeToByteArray())
            val cipherB64 = rec.secret.toUtf8SecretBytes().use { utf8 ->
                utf8.useBytes { plainBytes ->
                    val sha = digest.sha256(plainBytes)
                    val tagged = ByteArray(GENERATOR_HISTORY_TAG_BYTES + plainBytes.size)
                    try {
                        sha.copyInto(
                            destination = tagged,
                            destinationOffset = 0,
                            startIndex = 0,
                            endIndex = GENERATOR_HISTORY_TAG_BYTES
                        )
                        plainBytes.copyInto(tagged, destinationOffset = GENERATOR_HISTORY_TAG_BYTES)
                        val cipherBytes = innerStream.process(tagged)
                        try {
                            VaultBase64.encode(cipherBytes)
                        } finally {
                            cipherBytes.fill(0)
                        }
                    } finally {
                        sha.fill(0)
                        tagged.fill(0)
                    }
                }
            }
            "v3|${rec.id.toHexString()}|${rec.createdAtEpochSeconds}|$modeB64|${rec.entropyBits}|$cipherB64"
        }
    }

    private fun decodeGeneratorHistory(
        raw: String,
        innerStream: ChaCha20InnerStream
    ): List<GeneratorHistoryRecord> {
        if (raw.isBlank()) return emptyList()
        val digest = platformDigestProvider()
        val records = mutableListOf<GeneratorHistoryRecord>()
        try {
            for (line in raw.lineSequence()) {
                val trimmed = line.trim()
                if (trimmed.isEmpty()) continue
                val parts = trimmed.split('|')
                val version = when {
                    parts.size == 6 && parts[0] == "v3" -> 3
                    parts.size == 6 && parts[0] == "v2" -> 2
                    parts.size == 5 -> 1
                    else -> continue
                }
                val offset = if (version >= 2) 1 else 0

                val id = runCatching { VaultUuid.fromHex(parts[offset]) }.getOrNull() ?: continue
                val createdAt = parts[offset + 1].toLongOrNull() ?: continue
                val mode = runCatching { VaultBase64.decode(parts[offset + 2]).decodeToString() }.getOrNull() ?: continue
                val entropyBits = parts[offset + 3].toDoubleOrNull() ?: continue

                val secretPart = parts[offset + 4]
                val chars = CharArray(secretPart.length) { secretPart[it] }
                val secret: SecretChars? = try {
                    val decoded = runCatching { VaultBase64.decodeChars(chars) }.getOrNull() ?: continue
                    when (version) {
                        3 -> {
                            val tagged = try {
                                innerStream.process(decoded)
                            } finally {
                                decoded.fill(0)
                            }
                            try {
                                if (tagged.size < GENERATOR_HISTORY_TAG_BYTES) {
                                    null
                                } else {
                                    val expectedTag = tagged.copyOfRange(0, GENERATOR_HISTORY_TAG_BYTES)
                                    val plain = tagged.copyOfRange(GENERATOR_HISTORY_TAG_BYTES, tagged.size)
                                    val actualSha = digest.sha256(plain)
                                    val actualTag = actualSha.copyOfRange(0, GENERATOR_HISTORY_TAG_BYTES)
                                    try {
                                        if (ConstantTime.constantTimeEquals(expectedTag, actualTag)) {
                                            Utf8SecretDecoder.decodeToSecretChars(plain)
                                        } else {
                                            // External KDBX client re-saved with a new InnerRandomStreamKey;
                                            // skip stale encrypted history instead of failing vault unlock.
                                            null
                                        }
                                    } finally {
                                        expectedTag.fill(0)
                                        plain.fill(0)
                                        actualSha.fill(0)
                                        actualTag.fill(0)
                                    }
                                }
                            } finally {
                                tagged.fill(0)
                            }
                        }
                        2 -> {
                            val plain = try {
                                innerStream.process(decoded)
                            } finally {
                                decoded.fill(0)
                            }
                            try {
                                runCatching { Utf8SecretDecoder.decodeToSecretChars(plain) }.getOrNull()
                            } finally {
                                plain.fill(0)
                            }
                        }
                        else -> {
                            try {
                                runCatching { Utf8SecretDecoder.decodeToSecretChars(decoded) }.getOrNull()
                            } finally {
                                decoded.fill(0)
                            }
                        }
                    }
                } finally {
                    chars.fill('\u0000')
                }

                if (secret != null) {
                    records.add(
                        GeneratorHistoryRecord(
                            id = id,
                            createdAtEpochSeconds = createdAt,
                            secret = secret,
                            mode = mode,
                            entropyBits = entropyBits
                        )
                    )
                }
            }
            return records
        } catch (t: Throwable) {
            records.forEach { it.close() }
            throw t
        }
    }

    private fun parseBoolText(raw: String?, defaultValue: Boolean): Boolean {
        val v = raw?.trim() ?: return defaultValue
        return when {
            v.equals("True", ignoreCase = true) || v == "1" -> true
            v.equals("False", ignoreCase = true) || v == "0" -> false
            else -> defaultValue
        }
    }
}
