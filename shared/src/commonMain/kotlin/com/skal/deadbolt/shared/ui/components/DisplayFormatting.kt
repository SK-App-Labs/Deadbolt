package com.skal.deadbolt.shared.ui.components

import com.skal.deadbolt.core.platform.biometrics.HardwareSecurityTier
import com.skal.deadbolt.shared.currentEpochSeconds

expect fun formatLocalBackupTimestamp(
    epochSeconds: Long,
    nowEpochSeconds: Long = currentEpochSeconds()
): String

object DisplayFormatting {
    fun pluralize(count: Int, singular: String, plural: String = "${singular}s"): String =
        if (count == 1) "$count $singular" else "$count $plural"

    fun formatEntries(count: Int): String = pluralize(count, "entry", "entries")
    fun formatChanges(count: Int): String = pluralize(count, "change", "changes")
    fun formatLanes(count: Int): String = pluralize(count, "lane", "lanes")
    fun formatItems(count: Int): String = pluralize(count, "item", "items")
    fun formatWords(count: Int): String = pluralize(count, "word", "words")
    fun formatConflicts(count: Int): String = pluralize(count, "conflict")

    fun formatByteSize(bytes: Long): String = when {
        bytes < 1024L -> "$bytes B"
        bytes < 1024L * 1024L -> "${((bytes + 512L) / 1024L).coerceAtLeast(1L)} KiB"
        else -> "${TimestampFormatter.formatOneDecimal(bytes / (1024.0 * 1024.0))} MiB"
    }

    fun formatHardwareTierLabel(tier: HardwareSecurityTier?): String = when (tier) {
        HardwareSecurityTier.STRONGBOX -> "StrongBox"
        HardwareSecurityTier.TEE -> "Hardware TEE"
        HardwareSecurityTier.SECURE_ENCLAVE -> "Secure Enclave"
        HardwareSecurityTier.UNAVAILABLE, null -> "Disabled"
    }

    fun formatOfflineCaption(tier: HardwareSecurityTier?): String =
        if (tier != null && tier != HardwareSecurityTier.UNAVAILABLE) {
            "Offline vault \u2022 ${formatHardwareTierLabel(tier)}"
        } else {
            "Offline vault"
        }

    fun formatBackupStatusSubtitle(
        changesSinceLastExport: Int,
        lastExportEpochSeconds: Long?,
        nowEpochSeconds: Long = currentEpochSeconds()
    ): String {
        val last = lastExportEpochSeconds?.takeIf { it > 0L }?.let { formatLocalBackupTimestamp(it, nowEpochSeconds) }
        return when {
            changesSinceLastExport > 0 && last != null -> "${formatChanges(changesSinceLastExport)} since last backup \u2022 Last: $last"
            changesSinceLastExport > 0 -> "${formatChanges(changesSinceLastExport)} not yet backed up"
            last != null -> "Up to date \u2022 Last: $last"
            else -> "No backup exported yet"
        }
    }

    fun extractMonogramInitials(title: String): String {
        val words = title.trim().split(' ', '-', '_', '.', '/').filter { it.isNotBlank() }
        return when {
            words.isEmpty() -> "?"
            words.size == 1 -> words[0].take(2).uppercase()
            else -> "${words[0].first()}${words[1].first()}".uppercase()
        }
    }
}
