package com.skal.deadbolt.shared.ui.components

/**
 * Pure-Kotlin UTC timestamp formatter (zero external date/time library dependencies).
 */
object TimestampFormatter {

    fun formatDateTimeUtc(epochSeconds: Long): String {
        if (epochSeconds <= 0L) return "Unknown"
        val dt = utcDateTimeFromEpochSeconds(epochSeconds)
        return "${pad4(dt.year)}-${pad2(dt.month)}-${pad2(dt.day)} ${pad2(dt.hour)}:${pad2(dt.minute)} UTC"
    }

    fun formatDateUtc(epochSeconds: Long): String {
        if (epochSeconds <= 0L) return "Unknown"
        val dt = utcDateTimeFromEpochSeconds(epochSeconds)
        return "${pad4(dt.year)}-${pad2(dt.month)}-${pad2(dt.day)}"
    }

    fun formatOneDecimal(value: Double): String {
        val scaled = kotlin.math.round(value * 10.0).toLong()
        val whole = scaled / 10L
        val frac = kotlin.math.abs(scaled % 10L)
        return "$whole.$frac"
    }

    private data class UtcDateTime(
        val year: Int,
        val month: Int,
        val day: Int,
        val hour: Int,
        val minute: Int
    )

    private fun utcDateTimeFromEpochSeconds(epochSeconds: Long): UtcDateTime {
        val days = floorDiv(epochSeconds, 86_400L)
        val secOfDay = floorMod(epochSeconds, 86_400L)
        val hour = (secOfDay / 3_600L).toInt()
        val minute = ((secOfDay % 3_600L) / 60L).toInt()

        val z = days + 719_468L
        val era = (if (z >= 0L) z else z - 146_096L) / 146_097L
        val doe = z - era * 146_097L
        val yoe = (doe - doe / 1_460L + doe / 36_524L - doe / 146_096L) / 365L
        val y = yoe + era * 400L
        val doy = doe - (365L * yoe + yoe / 4L - yoe / 100L)
        val mp = (5L * doy + 2L) / 153L
        val d = doy - (153L * mp + 2L) / 5L + 1L
        val m = mp + (if (mp < 10L) 3L else -9L)
        val year = y + (if (m <= 2L) 1L else 0L)

        return UtcDateTime(year.toInt(), m.toInt(), d.toInt(), hour, minute)
    }

    private fun floorDiv(a: Long, b: Long): Long {
        var q = a / b
        if ((a xor b) < 0L && q * b != a) q--
        return q
    }

    private fun floorMod(a: Long, b: Long): Long = a - floorDiv(a, b) * b

    private fun pad2(v: Int): String = if (v < 10) "0$v" else v.toString()

    private fun pad4(v: Int): String = v.toString().padStart(4, '0')
}
