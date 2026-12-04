package com.skal.deadbolt.shared.session

import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.generator.strength.PasswordStrengthReport
import com.skal.deadbolt.core.vault.merge.EntryConflict
import com.skal.deadbolt.core.vault.model.EntryCategory
import com.skal.deadbolt.core.vault.model.VaultUuid

enum class VaultFilterChip {
    ALL,
    LOGINS,
    CARDS,
    NOTES,
    IDENTITIES,
    PASSKEYS,
    RECYCLE_BIN;

    fun toCategoryOrNull(): EntryCategory? = when (this) {
        LOGINS -> EntryCategory.LOGIN
        CARDS -> EntryCategory.CARD
        NOTES -> EntryCategory.SECURE_NOTE
        IDENTITIES -> EntryCategory.IDENTITY
        PASSKEYS -> EntryCategory.PASSKEY
        ALL, RECYCLE_BIN -> null
    }
}

sealed class CustomFieldDraft(val name: String) : AutoCloseable {
    class Plain(name: String, val value: String) : CustomFieldDraft(name) {
        override fun close() = Unit
        override fun toString(): String = "CustomFieldDraft.Plain(name=$name)"
    }

    class Protected(name: String, val value: SecretChars) : CustomFieldDraft(name) {
        override fun close() = value.close()
        override fun toString(): String = "CustomFieldDraft.Protected(name=$name, value=REDACTED)"
    }
}

class EntryDraft(
    val title: String,
    val username: String,
    val password: SecretChars,
    val url: String = "",
    val notes: String = "",
    val otpUri: SecretChars? = null,
    val category: EntryCategory = EntryCategory.LOGIN,
    val tags: List<String> = emptyList(),
    val customFields: List<CustomFieldDraft> = emptyList()
) : AutoCloseable {

    override fun close() {
        password.close()
        otpUri?.close()
        customFields.forEach { it.close() }
    }

    override fun toString(): String =
        "EntryDraft(title=$title, username=$username, category=$category, password=REDACTED)"
}

data class CustomFieldMetadata(
    val name: String,
    val isProtected: Boolean,
    val plainValue: String? = null
) {
    init {
        if (isProtected) {
            require(plainValue == null) { "Protected custom field metadata must never carry plaintext." }
        }
    }
}

data class EntryHistoryItemMetadata(
    val index: Int,
    val modifiedEpochSeconds: Long,
    val title: String,
    val username: String,
    val hasPassword: Boolean
)

data class EntryDetailMetadata(
    val uuid: VaultUuid,
    val title: String,
    val username: String,
    val url: String,
    val notes: String,
    val category: EntryCategory?,
    val tags: List<String>,
    val inRecycleBin: Boolean,
    val hasPassword: Boolean,
    val hasOtp: Boolean,
    val createdEpochSeconds: Long,
    val lastModifiedEpochSeconds: Long,
    val customFields: List<CustomFieldMetadata>,
    val history: List<EntryHistoryItemMetadata>
) {
    override fun toString(): String =
        "EntryDetailMetadata(uuid=$uuid, title=$title, category=$category, inRecycleBin=$inRecycleBin, " +
            "customFields=${customFields.size}, history=${history.size})"
}

class EntrySecretBundle(
    val entryUuid: VaultUuid,
    val password: SecretChars,
    val passwordStrength: PasswordStrengthReport,
    val otpUri: SecretChars?,
    val protectedCustomFields: Map<String, SecretChars>,
    val historyPasswords: Map<Int, SecretChars>
) : AutoCloseable {

    override fun close() {
        password.close()
        otpUri?.close()
        protectedCustomFields.values.forEach { it.close() }
        historyPasswords.values.forEach { it.close() }
    }

    override fun toString(): String =
        "EntrySecretBundle(entryUuid=$entryUuid, protectedFields=${protectedCustomFields.size}, " +
            "historyPasswords=${historyPasswords.size}, secrets=REDACTED)"
}

data class GeneratorHistoryItemSummary(
    val id: VaultUuid,
    val createdAtEpochSeconds: Long,
    val mode: String,
    val entropyBits: Double
) {
    override fun toString(): String =
        "GeneratorHistoryItemSummary(id=$id, createdAt=$createdAtEpochSeconds, mode=$mode, entropyBits=$entropyBits)"
}

data class DiffEntryItem(
    val uuid: VaultUuid,
    val title: String,
    val username: String,
    val lastModifiedEpochSeconds: Long
)

data class VaultDiffSummary(
    val remoteDatabaseName: String,
    val addedEntries: List<DiffEntryItem>,
    val updatedEntries: List<DiffEntryItem>,
    val deletedEntries: List<DiffEntryItem>,
    val resurrectedEntries: List<DiffEntryItem>,
    val conflicts: List<EntryConflict>
) {
    val hasChanges: Boolean
        get() = addedEntries.isNotEmpty() ||
            updatedEntries.isNotEmpty() ||
            deletedEntries.isNotEmpty() ||
            conflicts.isNotEmpty()
}

sealed interface ImportPreviewResult {
    data class Ready(val summary: VaultDiffSummary) : ImportPreviewResult
    data object WrongCredentials : ImportPreviewResult
    data class CorruptedVault(val message: String) : ImportPreviewResult
    data object VaultLocked : ImportPreviewResult
    data class UnexpectedError(val message: String) : ImportPreviewResult
}

data class MergeSummary(
    val addedCount: Int,
    val updatedCount: Int,
    val deletedCount: Int,
    val resurrectedCount: Int,
    val resolvedConflictsCount: Int,
    val createdDuplicatesCount: Int
)

sealed interface PendingImportUiState {
    data class AwaitingCredentials(
        val displayName: String,
        val sizeBytes: Int
    ) : PendingImportUiState

    data class ReadyToMerge(
        val displayName: String,
        val diffSummary: VaultDiffSummary
    ) : PendingImportUiState
}

data class ChangeCredentialsResult(
    val biometricsRewrapped: Boolean,
    val biometricWarning: String? = null
)
