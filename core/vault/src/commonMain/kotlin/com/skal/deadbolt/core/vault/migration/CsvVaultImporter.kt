package com.skal.deadbolt.core.vault.migration

import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.vault.VaultFormatException
import com.skal.deadbolt.core.vault.codec.Utf8SecretDecoder
import com.skal.deadbolt.core.vault.model.EntryCategory
import com.skal.deadbolt.core.vault.model.Vault
import com.skal.deadbolt.core.vault.model.VaultEntry
import com.skal.deadbolt.core.vault.model.VaultGroup
import com.skal.deadbolt.core.vault.model.VaultTimes
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.core.vault.ops.VaultMutator

enum class CsvImportFormat(val displayName: String) {
    KEEPASS_XC("KeePassXC"),
    BITWARDEN("Bitwarden"),
    ONE_PASSWORD("1Password"),
    CHROME_EDGE("Chrome / Edge"),
    FIREFOX("Firefox"),
    APPLE_PASSWORDS("Apple Passwords"),
    GENERIC("Generic CSV")
}

class ParsedCsvEntry(
    val title: String,
    val username: String,
    val password: SecretChars,
    val url: String,
    val notes: String,
    val otpUri: SecretChars? = null,
    val folderPath: String? = null,
    val tags: List<String> = emptyList(),
    val category: EntryCategory = EntryCategory.LOGIN
) : AutoCloseable {

    override fun close() {
        password.close()
        otpUri?.close()
    }

    override fun toString(): String =
        "ParsedCsvEntry(title=$title, username=$username, folderPath=$folderPath, category=$category, password=REDACTED)"
}

class ParsedCsvBatch(
    val format: CsvImportFormat,
    val entries: List<ParsedCsvEntry>,
    val skippedRows: Int,
    val detectedFolderPaths: Set<String>
) : AutoCloseable {

    override fun close() {
        entries.forEach { it.close() }
    }

    override fun toString(): String =
        "ParsedCsvBatch(format=$format, entries=${entries.size}, skippedRows=$skippedRows, folders=${detectedFolderPaths.size})"
}

data class CsvCommitResult(
    val importedCount: Int,
    val createdFoldersCount: Int,
    val skippedRows: Int
)

/**
 * 100% offline RFC 4180 CSV parser and vault importer supporting KeePassXC, Bitwarden,
 * 1Password, Chrome/Edge, Firefox, Apple Passwords, and generic password CSV exports.
 *
 * Security invariant: raw CSV UTF-8 bytes are decoded into a zeroizable [SecretChars] buffer
 * and secret fields (`password`, `totp`) are sliced directly into [SecretChars] without
 * allocating immutable plaintext [String] objects.
 */
object CsvVaultImporter {

    const val MAX_CSV_IMPORT_BYTES: Int = 10 * 1024 * 1024 // 10 MiB
    const val MAX_CSV_ROWS: Int = 10_000

    fun parse(rawCsvBytes: ByteArray): ParsedCsvBatch {
        if (rawCsvBytes.isEmpty()) {
            throw VaultFormatException("CSV file is empty.")
        }
        if (rawCsvBytes.size > MAX_CSV_IMPORT_BYTES) {
            throw VaultFormatException("CSV file exceeds ${MAX_CSV_IMPORT_BYTES / (1024 * 1024)} MiB import limit.")
        }

        val secretChars = Utf8SecretDecoder.decodeToSecretChars(rawCsvBytes)
        return secretChars.use { sc ->
            sc.useChars { chars ->
                parseCharArray(chars)
            }
        }
    }

    fun applyToVault(
        vault: Vault,
        batch: ParsedCsvBatch,
        targetParentGroupUuid: VaultUuid = vault.rootGroup.uuid,
        nowEpochSeconds: Long
    ): Pair<Vault, CsvCommitResult> {
        vault.ensureOpen()
        require(vault.rootGroup.findGroup(targetParentGroupUuid) != null) {
            "Target parent folder $targetParentGroupUuid not found in vault."
        }
        require(!vault.isGroupInRecycleBin(targetParentGroupUuid)) {
            "Cannot import CSV entries into Trash."
        }

        var working = vault.deepCopy()
        var createdFolders = 0
        var importedCount = 0

        try {
            val folderCache = hashMapOf<Pair<VaultUuid, String>, VaultUuid>()
            val recycleBinUuids = working.collectRecycleBinGroupUuids()

            fun indexExistingChildren(group: VaultGroup) {
                for (sub in group.groups) {
                    if (sub.uuid in recycleBinUuids) continue
                    folderCache[group.uuid to sub.name.trim().lowercase()] = sub.uuid
                    indexExistingChildren(sub)
                }
            }
            working.rootGroup.findGroup(targetParentGroupUuid)?.let { indexExistingChildren(it) }

            fun resolveOrCreateFolder(rawFolderPath: String?): VaultUuid {
                if (rawFolderPath.isNullOrBlank()) return targetParentGroupUuid
                val segments = splitFolderSegments(rawFolderPath, working.rootGroup.name, targetParentGroupUuid == working.rootGroup.uuid)
                if (segments.isEmpty()) return targetParentGroupUuid

                var currentParent = targetParentGroupUuid
                for (segment in segments) {
                    val key = currentParent to segment.lowercase()
                    val existing = folderCache[key]
                    if (existing != null) {
                        currentParent = existing
                    } else {
                        val newFolderUuid = VaultUuid.random()
                        val nextVault = VaultMutator.createGroup(
                            vault = working,
                            name = segment.take(VaultMutator.MAX_GROUP_NAME_LENGTH),
                            parentGroupUuid = currentParent,
                            groupUuid = newFolderUuid,
                            nowEpochSeconds = nowEpochSeconds
                        )
                        working.close()
                        working = nextVault
                        folderCache[key] = newFolderUuid
                        createdFolders++
                        currentParent = newFolderUuid
                    }
                }
                return currentParent
            }

            for (item in batch.entries) {
                val destGroup = resolveOrCreateFolder(item.folderPath)
                val entry = VaultEntry(
                    uuid = VaultUuid.random(),
                    tags = item.tags,
                    times = VaultTimes.now(nowEpochSeconds),
                    title = item.title,
                    username = item.username,
                    password = SecretChars.adopt(item.password.copyChars()),
                    url = item.url,
                    notes = item.notes,
                    otpUri = item.otpUri?.takeIf { !it.isDestroyed && it.size > 0 }
                        ?.let { SecretChars.adopt(it.copyChars()) },
                    category = item.category
                )
                try {
                    val nextVault = VaultMutator.addEntry(
                        vault = working,
                        entry = entry,
                        targetGroupUuid = destGroup,
                        nowEpochSeconds = nowEpochSeconds
                    )
                    working.close()
                    working = nextVault
                    importedCount++
                } finally {
                    entry.close()
                }
            }

            val result = working to CsvCommitResult(
                importedCount = importedCount,
                createdFoldersCount = createdFolders,
                skippedRows = batch.skippedRows
            )
            return result
        } catch (t: Throwable) {
            working.close()
            throw t
        }
    }

    private fun parseCharArray(chars: CharArray): ParsedCsvBatch {
        var cursor = 0
        if (chars.isNotEmpty() && chars[0] == '\uFEFF') {
            cursor = 1
        }
        while (cursor < chars.size && (chars[cursor] == '\r' || chars[cursor] == '\n')) {
            cursor++
        }
        if (cursor >= chars.size) {
            throw VaultFormatException("CSV file has no header row.")
        }

        val headerSlices = readNextRecord(chars, cursor)
            ?: throw VaultFormatException("CSV file has no header row.")
        cursor = headerSlices.nextOffset

        val headers = headerSlices.fields.map { slice ->
            decodeSliceAsPlainString(chars, slice).trim()
        }
        if (headers.all { it.isBlank() }) {
            throw VaultFormatException("CSV header row is empty.")
        }

        val headerLookup = headers.mapIndexed { idx, name -> normalizeHeader(name) to idx }.toMap()
        val format = detectFormat(headers, headerLookup)
        val colMap = resolveColumnMapping(headerLookup)

        if (colMap.passwordIdx == null && colMap.titleIdx == null && colMap.urlIdx == null && colMap.usernameIdx == null) {
            throw VaultFormatException("Unrecognized CSV columns. Expected at least Title, URL, Username, or Password headers.")
        }

        val parsedEntries = mutableListOf<ParsedCsvEntry>()
        val detectedFolders = linkedSetOf<String>()
        var skippedRows = 0
        var rowCount = 0

        try {
            while (cursor < chars.size) {
                while (cursor < chars.size && (chars[cursor] == '\r' || chars[cursor] == '\n')) {
                    cursor++
                }
                if (cursor >= chars.size) break

                rowCount++
                if (rowCount > MAX_CSV_ROWS) {
                    throw VaultFormatException("CSV exceeds maximum $MAX_CSV_ROWS rows per import.")
                }

                val record = readNextRecord(chars, cursor) ?: break
                cursor = record.nextOffset
                val fields = record.fields

                // Skip completely empty lines
                if (fields.all { isSliceBlank(chars, it) }) {
                    continue
                }

                fun plainAt(idx: Int?): String =
                    if (idx != null && idx in fields.indices) {
                        decodeSliceAsPlainString(chars, fields[idx]).trim()
                    } else {
                        ""
                    }

                val rawTitle = plainAt(colMap.titleIdx)
                val username = plainAt(colMap.usernameIdx)
                val url = plainAt(colMap.urlIdx)
                val notes = if (colMap.notesIdx != null && colMap.notesIdx in fields.indices) {
                    decodeSliceAsPlainString(chars, fields[colMap.notesIdx])
                } else {
                    ""
                }
                val folderPath = plainAt(colMap.folderIdx).takeIf { it.isNotBlank() }
                val tags = plainAt(colMap.tagsIdx)
                    .split(',', ';')
                    .map { it.trim() }
                    .filter { it.isNotEmpty() }
                    .distinct()
                val category = mapCategory(plainAt(colMap.typeIdx))

                val password = if (colMap.passwordIdx != null && colMap.passwordIdx in fields.indices) {
                    decodeSliceAsSecretChars(chars, fields[colMap.passwordIdx], trimWhitespace = false)
                } else {
                    SecretChars.empty()
                }
                val otpUri = if (colMap.totpIdx != null && colMap.totpIdx in fields.indices) {
                    val otpChars = decodeSliceAsSecretChars(chars, fields[colMap.totpIdx], trimWhitespace = true)
                    if (otpChars.size == 0) {
                        otpChars.close()
                        null
                    } else {
                        otpChars
                    }
                } else {
                    null
                }

                val hasMeaningfulData = rawTitle.isNotEmpty() ||
                    username.isNotEmpty() ||
                    url.isNotEmpty() ||
                    notes.isNotBlank() ||
                    password.size > 0 ||
                    otpUri != null

                if (!hasMeaningfulData) {
                    password.close()
                    otpUri?.close()
                    skippedRows++
                    continue
                }

                val resolvedTitle = rawTitle.ifEmpty {
                    extractHostFromUrl(url)
                        ?: username.takeIf { it.isNotEmpty() }
                        ?: "Imported Entry"
                }

                if (folderPath != null) {
                    val cleanedSegments = splitFolderSegments(folderPath, rootName = "", stripLeadingRoot = true)
                    if (cleanedSegments.isNotEmpty()) {
                        detectedFolders.add(cleanedSegments.joinToString(" / "))
                    }
                }

                parsedEntries.add(
                    ParsedCsvEntry(
                        title = resolvedTitle,
                        username = username,
                        password = password,
                        url = url,
                        notes = notes,
                        otpUri = otpUri,
                        folderPath = folderPath,
                        tags = tags,
                        category = category
                    )
                )
            }

            if (parsedEntries.isEmpty()) {
                throw VaultFormatException("CSV contained no importable entries.")
            }

            return ParsedCsvBatch(
                format = format,
                entries = parsedEntries,
                skippedRows = skippedRows,
                detectedFolderPaths = detectedFolders
            )
        } catch (t: Throwable) {
            parsedEntries.forEach { it.close() }
            throw t
        }
    }

    private data class FieldSlice(
        val start: Int,
        val end: Int,
        val hadEscapedQuotes: Boolean
    )

    private data class CsvRecord(
        val fields: List<FieldSlice>,
        val nextOffset: Int
    )

    private fun readNextRecord(chars: CharArray, startOffset: Int): CsvRecord? {
        if (startOffset >= chars.size) return null
        val fields = mutableListOf<FieldSlice>()
        var i = startOffset

        while (true) {
            if (i >= chars.size) {
                fields.add(FieldSlice(i, i, hadEscapedQuotes = false))
                return CsvRecord(fields, i)
            }

            if (chars[i] == '"') {
                // Quoted field
                i++ // consume opening quote
                val contentStart = i
                var hadEscaped = false
                var closed = false
                while (i < chars.size) {
                    if (chars[i] == '"') {
                        if (i + 1 < chars.size && chars[i + 1] == '"') {
                            hadEscaped = true
                            i += 2
                        } else {
                            val contentEnd = i
                            i++ // consume closing quote
                            while (i < chars.size && (chars[i] == ' ' || chars[i] == '\t')) {
                                i++
                            }
                            fields.add(FieldSlice(contentStart, contentEnd, hadEscaped))
                            closed = true
                            break
                        }
                    } else {
                        i++
                    }
                }
                if (!closed) {
                    throw VaultFormatException("Malformed CSV: unclosed quoted field.")
                }
                if (i >= chars.size) {
                    return CsvRecord(fields, i)
                }
                when (chars[i]) {
                    ',' -> {
                        i++
                        continue
                    }
                    '\r' -> {
                        i++
                        if (i < chars.size && chars[i] == '\n') i++
                        return CsvRecord(fields, i)
                    }
                    '\n' -> {
                        i++
                        return CsvRecord(fields, i)
                    }
                    else -> throw VaultFormatException("Malformed CSV: unexpected character after closing quote.")
                }
            } else {
                // Unquoted field
                val contentStart = i
                while (i < chars.size && chars[i] != ',' && chars[i] != '\r' && chars[i] != '\n') {
                    i++
                }
                fields.add(FieldSlice(contentStart, i, hadEscapedQuotes = false))
                if (i >= chars.size) {
                    return CsvRecord(fields, i)
                }
                when (chars[i]) {
                    ',' -> {
                        i++
                        continue
                    }
                    '\r' -> {
                        i++
                        if (i < chars.size && chars[i] == '\n') i++
                        return CsvRecord(fields, i)
                    }
                    '\n' -> {
                        i++
                        return CsvRecord(fields, i)
                    }
                }
            }
        }
    }

    private fun isSliceBlank(chars: CharArray, slice: FieldSlice): Boolean {
        for (i in slice.start until slice.end) {
            if (!chars[i].isWhitespace()) return false
        }
        return true
    }

    private fun decodeSliceAsPlainString(chars: CharArray, slice: FieldSlice): String {
        if (slice.start >= slice.end) return ""
        if (!slice.hadEscapedQuotes) {
            return chars.concatToString(slice.start, slice.end)
        }
        val sb = StringBuilder(slice.end - slice.start)
        var i = slice.start
        while (i < slice.end) {
            val c = chars[i]
            if (c == '"' && i + 1 < slice.end && chars[i + 1] == '"') {
                sb.append('"')
                i += 2
            } else {
                sb.append(c)
                i++
            }
        }
        return sb.toString()
    }

    private fun decodeSliceAsSecretChars(
        chars: CharArray,
        slice: FieldSlice,
        trimWhitespace: Boolean
    ): SecretChars {
        var s = slice.start
        var e = slice.end
        if (trimWhitespace) {
            while (s < e && chars[s].isWhitespace()) s++
            while (e > s && chars[e - 1].isWhitespace()) e--
        }
        if (s >= e) return SecretChars.empty()
        if (!slice.hadEscapedQuotes) {
            return SecretChars.adopt(chars.copyOfRange(s, e))
        }
        val temp = CharArray(e - s)
        var outLen = 0
        var i = s
        return try {
            while (i < e) {
                val c = chars[i]
                if (c == '"' && i + 1 < e && chars[i + 1] == '"') {
                    temp[outLen++] = '"'
                    i += 2
                } else {
                    temp[outLen++] = c
                    i++
                }
            }
            SecretChars.adopt(temp.copyOf(outLen))
        } finally {
            temp.fill('\u0000')
        }
    }

    private data class ColumnMapping(
        val titleIdx: Int?,
        val usernameIdx: Int?,
        val passwordIdx: Int?,
        val urlIdx: Int?,
        val notesIdx: Int?,
        val totpIdx: Int?,
        val folderIdx: Int?,
        val tagsIdx: Int?,
        val typeIdx: Int?
    )

    private fun resolveColumnMapping(lookup: Map<String, Int>): ColumnMapping {
        fun firstIndex(vararg names: String): Int? {
            for (n in names) {
                lookup[n]?.let { return it }
            }
            return null
        }

        return ColumnMapping(
            titleIdx = firstIndex("title", "name", "account", "service", "label"),
            usernameIdx = firstIndex("username", "login_username", "user", "login", "email", "user_name"),
            passwordIdx = firstIndex("password", "login_password", "pass", "passcode"),
            urlIdx = firstIndex("url", "login_uri", "uri", "website", "web_site", "origin", "formactionorigin"),
            notesIdx = firstIndex("notes", "note", "comment", "comments", "extra"),
            totpIdx = firstIndex("totp", "otpauth", "login_totp", "otp", "totp_uri", "2fa"),
            folderIdx = firstIndex("group", "folder", "vault", "category", "grouping"),
            tagsIdx = firstIndex("tags", "tag"),
            typeIdx = firstIndex("type")
        )
    }

    private fun detectFormat(rawHeaders: List<String>, lookup: Map<String, Int>): CsvImportFormat {
        val rawSet = rawHeaders.map { it.trim() }.toSet()
        return when {
            "login_password" in lookup && "login_username" in lookup -> CsvImportFormat.BITWARDEN
            "Group" in rawSet && "Title" in rawSet && "Password" in rawSet -> CsvImportFormat.KEEPASS_XC
            "httpRealm" in rawSet && "formActionOrigin" in rawSet -> CsvImportFormat.FIREFOX
            "Title" in rawSet && "URL" in rawSet && "OTPAuth" in rawSet -> CsvImportFormat.APPLE_PASSWORDS
            "OTPAuth" in rawSet || "otpauth" in lookup -> CsvImportFormat.ONE_PASSWORD
            "name" in rawSet && "url" in rawSet && "username" in rawSet && "password" in rawSet ->
                CsvImportFormat.CHROME_EDGE
            else -> CsvImportFormat.GENERIC
        }
    }

    private fun normalizeHeader(raw: String): String =
        raw.trim().lowercase().replace(' ', '_').replace('-', '_')

    private fun mapCategory(rawType: String): EntryCategory = when (rawType.trim().lowercase()) {
        "note", "secure_note", "securenote" -> EntryCategory.SECURE_NOTE
        "card", "credit_card", "creditcard" -> EntryCategory.CARD
        "identity" -> EntryCategory.IDENTITY
        "passkey" -> EntryCategory.PASSKEY
        else -> EntryCategory.LOGIN
    }

    private fun splitFolderSegments(
        rawPath: String,
        rootName: String,
        stripLeadingRoot: Boolean
    ): List<String> {
        val segments = rawPath.split('/', '\\')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
        if (segments.isEmpty()) return emptyList()
        if (stripLeadingRoot && segments.size > 1) {
            val first = segments[0]
            if (first.equals("Root", ignoreCase = true) ||
                (rootName.isNotBlank() && first.equals(rootName, ignoreCase = true))
            ) {
                return segments.drop(1)
            }
        }
        return if (stripLeadingRoot && segments.size == 1 &&
            (segments[0].equals("Root", ignoreCase = true) ||
                (rootName.isNotBlank() && segments[0].equals(rootName, ignoreCase = true)))
        ) {
            emptyList()
        } else {
            segments
        }
    }

    private fun extractHostFromUrl(url: String): String? {
        val trimmed = url.trim()
        if (trimmed.isEmpty()) return null
        val afterScheme = trimmed.substringAfter("://", trimmed)
        val hostPort = afterScheme.substringBefore('/').substringBefore('?').substringBefore('#')
        val host = hostPort.substringBefore(':').removePrefix("www.")
        return host.takeIf { it.isNotBlank() }
    }
}
