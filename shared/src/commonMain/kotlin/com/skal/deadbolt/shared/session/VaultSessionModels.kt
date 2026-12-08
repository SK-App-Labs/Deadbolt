package com.skal.deadbolt.shared.session

import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.crypto.primitives.Argon2Params
import com.skal.deadbolt.core.crypto.primitives.Argon2Variant
import com.skal.deadbolt.core.crypto.totp.TotpAlgorithm
import com.skal.deadbolt.core.generator.strength.PasswordStrengthReport
import com.skal.deadbolt.core.vault.merge.EntryConflict
import com.skal.deadbolt.core.vault.migration.CsvImportFormat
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
    val customFields: List<CustomFieldDraft> = emptyList(),
    val targetGroupUuid: VaultUuid? = null
) : AutoCloseable {

    override fun close() {
        password.close()
        otpUri?.close()
        customFields.forEach { it.close() }
    }

    override fun toString(): String =
        "EntryDraft(title=$title, username=$username, category=$category, targetGroupUuid=$targetGroupUuid, password=REDACTED)"
}

/**
 * Strictly non-secret metadata for a vault folder/group.
 */
data class VaultGroupItem(
    val uuid: VaultUuid,
    val parentUuid: VaultUuid?,
    val name: String,
    val pathLabel: String,
    val depth: Int,
    val isRoot: Boolean,
    val isRecycleBin: Boolean = false,
    val directEntryCount: Int,
    val totalActiveEntryCount: Int
)

/**
 * Strictly non-secret metadata for an entry attachment. NEVER holds attachment bytes.
 */
data class AttachmentSummary(
    val fileName: String,
    val refId: String,
    val sizeBytes: Long,
    val isProtected: Boolean
) {
    override fun toString(): String =
        "AttachmentSummary(fileName=$fileName, refId=$refId, sizeBytes=$sizeBytes, isProtected=$isProtected)"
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

enum class TotpConfigStatus {
    VALID,
    UNSUPPORTED_HOTP,
    INVALID
}

/**
 * Strictly non-secret TOTP configuration metadata for UI display.
 * NEVER contains the Base32 seed, otpauth URI, or generated code.
 */
data class TotpMetadata(
    val status: TotpConfigStatus,
    val digits: Int = 6,
    val periodSeconds: Int = 30,
    val algorithm: TotpAlgorithm = TotpAlgorithm.SHA1,
    val errorReason: String? = null
)

/**
 * Ephemeral live TOTP code snapshot. MUST be closed when superseded or when leaving the screen.
 */
class LiveTotpSnapshot(
    val code: SecretChars,
    val digits: Int,
    val periodSeconds: Int,
    val remainingSeconds: Int,
    val algorithm: TotpAlgorithm
) : AutoCloseable {

    override fun close() {
        code.close()
    }

    override fun toString(): String =
        "LiveTotpSnapshot(code=REDACTED, digits=$digits, periodSeconds=$periodSeconds, remainingSeconds=$remainingSeconds)"
}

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
    val history: List<EntryHistoryItemMetadata>,
    val totpMetadata: TotpMetadata? = null,
    val groupUuid: VaultUuid? = null,
    val groupPath: String = "",
    val attachments: List<AttachmentSummary> = emptyList()
) {
    override fun toString(): String =
        "EntryDetailMetadata(uuid=$uuid, title=$title, category=$category, inRecycleBin=$inRecycleBin, " +
            "groupPath=$groupPath, customFields=${customFields.size}, history=${history.size}, attachments=${attachments.size})"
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

enum class KdfPreset(
    val label: String,
    val memoryKiB: Int,
    val iterations: Int,
    val parallelism: Int,
    val iosAutoFillSafe: Boolean,
    val description: String
) {
    BALANCED_MOBILE(
        label = "Balanced (Recommended)",
        memoryKiB = 32 * 1024,
        iterations = 3,
        parallelism = 1,
        iosAutoFillSafe = true,
        description = "32 MiB \u2022 3 iterations \u2022 1 lane \u2022 Safe for iOS AutoFill extension RAM limits"
    ),
    STRONG_48_MIB(
        label = "Strong (48 MiB)",
        memoryKiB = 48 * 1024,
        iterations = 4,
        parallelism = 1,
        iosAutoFillSafe = false,
        description = "48 MiB \u2022 4 iterations \u2022 1 lane \u2022 May exceed iOS AutoFill extension RAM limit"
    ),
    MAXIMUM_64_MIB(
        label = "Maximum (64 MiB)",
        memoryKiB = 64 * 1024,
        iterations = 4,
        parallelism = 2,
        iosAutoFillSafe = false,
        description = "64 MiB \u2022 4 iterations \u2022 2 lanes \u2022 Desktop-grade; exceeds iOS AutoFill RAM limit"
    );

    fun toArgon2Params(): Argon2Params = Argon2Params(
        variant = Argon2Variant.ARGON2_ID,
        memoryKiB = memoryKiB,
        iterations = iterations,
        parallelism = parallelism,
        outputLengthBytes = Argon2Params.DEFAULT_OUTPUT_LENGTH_BYTES,
        version = Argon2Params.VERSION_13
    )

    companion object {
        fun fromParams(params: Argon2Params): KdfPreset? = entries.firstOrNull {
            it.memoryKiB == params.memoryKiB &&
                it.iterations == params.iterations &&
                it.parallelism == params.parallelism &&
                params.variant == Argon2Variant.ARGON2_ID
        }
    }
}

/**
 * Strictly non-secret preview state for an offline CSV migration import.
 * Raw [ParsedCsvBatch] secrets stay strictly inside [VaultSessionManager] behind `sessionMutex`.
 */
data class CsvImportPreviewUiState(
    val displayName: String,
    val detectedFormat: CsvImportFormat,
    val entryCount: Int,
    val folderCount: Int,
    val skippedRows: Int,
    val sampleTitles: List<String>
)

enum class AutofillCertStatus {
    VERIFIED_PINNED,
    UNPINNED_PACKAGE,
    NOT_APPLICABLE,
    MISMATCH_BLOCKED
}

/**
 * Strictly non-secret autofill candidate summary safe to pass across `:shared` -> `:androidApp`
 * UI layers. NEVER holds passwords, TOTP secrets, or [SecretChars].
 */
data class AutofillCandidateSummary(
    val entryUuidHex: String,
    val title: String,
    val username: String,
    val url: String,
    val hasPassword: Boolean,
    val hasTotp: Boolean,
    val certStatus: AutofillCertStatus,
    val matchedPackageName: String? = null,
    val expectedCertFingerprint: String? = null,
    val actualCertFingerprint: String? = null
) {
    val isBlocked: Boolean
        get() = certStatus == AutofillCertStatus.MISMATCH_BLOCKED
}

data class AutofillQueryResult(
    val candidates: List<AutofillCandidateSummary>,
    val blockedCandidates: List<AutofillCandidateSummary> = emptyList(),
    val allActiveEntries: List<AutofillCandidateSummary> = emptyList()
) {
    val hasBlockedSignatureMismatch: Boolean
        get() = blockedCandidates.isNotEmpty()
}

/**
 * Ephemeral single-entry autofill credential bundle retrieved ONLY after explicit user selection.
 * Callers MUST close immediately after populating the Android `Dataset`.
 */
class AutofillFillPayload(
    val entryUuidHex: String,
    val title: String,
    val username: String,
    val password: SecretChars,
    val totpCopiedToClipboard: Boolean = false
) : AutoCloseable {
    override fun close() {
        password.close()
    }

    override fun toString(): String =
        "AutofillFillPayload(entryUuidHex=$entryUuidHex, title=$title, username=$username, " +
            "totpCopiedToClipboard=$totpCopiedToClipboard, password=REDACTED)"
}


