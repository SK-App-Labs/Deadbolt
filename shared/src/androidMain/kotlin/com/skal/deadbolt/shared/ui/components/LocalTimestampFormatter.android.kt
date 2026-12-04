package com.skal.deadbolt.shared.ui.components

import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

private val TimeFmt: DateTimeFormatter = DateTimeFormatter.ofPattern("h:mm a", Locale.US)
private val DateFmt: DateTimeFormatter = DateTimeFormatter.ofPattern("MMM d, yyyy", Locale.US)

actual fun formatLocalBackupTimestamp(epochSeconds: Long, nowEpochSeconds: Long): String {
    if (epochSeconds <= 0L) return "Never"
    val zone = ZoneId.systemDefault()
    val targetZdt = Instant.ofEpochSecond(epochSeconds).atZone(zone)
    val nowZdt = Instant.ofEpochSecond(nowEpochSeconds).atZone(zone)
    return when (targetZdt.toLocalDate()) {
        nowZdt.toLocalDate() -> "Today, ${targetZdt.format(TimeFmt)}"
        nowZdt.toLocalDate().minusDays(1) -> "Yesterday, ${targetZdt.format(TimeFmt)}"
        else -> targetZdt.format(DateFmt)
    }
}
