package com.skal.deadbolt.shared.ui

import com.skal.deadbolt.core.platform.biometrics.HardwareSecurityTier
import com.skal.deadbolt.shared.ui.components.DisplayFormatting
import com.skal.deadbolt.shared.ui.components.formatLocalBackupTimestamp
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class DisplayFormattingTest {

    @Test
    fun pluralizationHandlesZeroSingularAndPluralCleanly() {
        assertEquals("0 entries", DisplayFormatting.formatEntries(0))
        assertEquals("1 entry", DisplayFormatting.formatEntries(1))
        assertEquals("4 entries", DisplayFormatting.formatEntries(4))

        assertEquals("0 changes", DisplayFormatting.formatChanges(0))
        assertEquals("1 change", DisplayFormatting.formatChanges(1))
        assertEquals("3 changes", DisplayFormatting.formatChanges(3))

        assertEquals("1 lane", DisplayFormatting.formatLanes(1))
        assertEquals("2 lanes", DisplayFormatting.formatLanes(2))

        assertEquals("1 item", DisplayFormatting.formatItems(1))
        assertEquals("5 items", DisplayFormatting.formatItems(5))

        assertEquals("1 conflict", DisplayFormatting.formatConflicts(1))
        assertEquals("3 conflicts", DisplayFormatting.formatConflicts(3))
    }

    @Test
    fun formatByteSizeHandlesBytesKibAndMib() {
        assertEquals("512 B", DisplayFormatting.formatByteSize(512L))
        assertEquals("1 KiB", DisplayFormatting.formatByteSize(1024L))
        assertEquals("2.5 MiB", DisplayFormatting.formatByteSize((2.5 * 1024 * 1024).toLong()))
    }

    @Test
    fun monogramInitialsExtractUpToTwoUppercaseLetters() {
        assertEquals("IB", DisplayFormatting.extractMonogramInitials("Indian Bank"))
        assertEquals("GI", DisplayFormatting.extractMonogramInitials("GitHub"))
        assertEquals("?", DisplayFormatting.extractMonogramInitials("   "))
    }

    @Test
    fun localBackupTimestampFormatsTodayYesterdayOlderAndNever() {
        // 2026-01-15 12:00:00 UTC (mid-winter non-DST boundary across all timezones)
        val nowEpoch = 1_768_478_400L

        assertEquals("Never", formatLocalBackupTimestamp(0L, nowEpoch))

        val todayLabel = formatLocalBackupTimestamp(nowEpoch, nowEpoch)
        assertTrue(todayLabel.startsWith("Today, "), "Expected 'Today, ...' but got: $todayLabel")

        val yesterdayLabel = formatLocalBackupTimestamp(nowEpoch - 86_400L, nowEpoch)
        assertTrue(yesterdayLabel.startsWith("Yesterday, "), "Expected 'Yesterday, ...' but got: $yesterdayLabel")

        val olderLabel = formatLocalBackupTimestamp(nowEpoch - 40L * 86_400L, nowEpoch)
        assertFalse(olderLabel.startsWith("Today"), "Older timestamp should not be Today: $olderLabel")
        assertFalse(olderLabel.startsWith("Yesterday"), "Older timestamp should not be Yesterday: $olderLabel")
        assertTrue(olderLabel.contains("2025"), "Expected year 2025 in older date: $olderLabel")
    }

    @Test
    fun backupStatusSubtitleAndOfflineCaptionArePlainEnglish() {
        val nowEpoch = 1_768_478_400L
        assertEquals(
            "No backup exported yet",
            DisplayFormatting.formatBackupStatusSubtitle(0, null, nowEpoch)
        )
        assertEquals(
            "1 change not yet backed up",
            DisplayFormatting.formatBackupStatusSubtitle(1, null, nowEpoch)
        )
        val withDate = DisplayFormatting.formatBackupStatusSubtitle(2, nowEpoch, nowEpoch)
        assertTrue(withDate.startsWith("2 changes since last backup \u2022 Last: Today, "))

        assertEquals("Offline vault \u2022 StrongBox", DisplayFormatting.formatOfflineCaption(HardwareSecurityTier.STRONGBOX))
        assertEquals("Offline vault", DisplayFormatting.formatOfflineCaption(null))
    }
}
