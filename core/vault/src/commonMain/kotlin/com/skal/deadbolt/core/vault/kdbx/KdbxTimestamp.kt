package com.skal.deadbolt.core.vault.kdbx

import com.skal.deadbolt.core.vault.VaultFormatException
import com.skal.deadbolt.core.vault.codec.VaultBase64
import com.skal.deadbolt.core.vault.codec.readLongLEAt
import com.skal.deadbolt.core.vault.codec.toLittleEndianBytes

/**
 * KDBX 4 timestamp codec.
 *
 * KDBX 4 encodes timestamps in XML as Base64-encoded 8-byte little-endian `Int64` seconds
 * elapsed since `0001-01-01T00:00:00Z`. Also supports decoding legacy KDBX 3 ISO-8601 UTC strings.
 */
object KdbxTimestamp {

    /**
     * Seconds between `0001-01-01T00:00:00Z` and Unix epoch `1970-01-01T00:00:00Z`
     * in the proleptic Gregorian calendar (`719162 * 86400`).
     */
    const val KDBX_EPOCH_TO_UNIX_SECONDS: Long = 62_135_596_800L

    fun encodeKdbx4(unixEpochSeconds: Long): String {
        val kdbxSeconds = unixEpochSeconds + KDBX_EPOCH_TO_UNIX_SECONDS
        return VaultBase64.encode(kdbxSeconds.toLittleEndianBytes())
    }

    fun decode(raw: String?): Long {
        val trimmed = raw?.trim().orEmpty()
        if (trimmed.isEmpty()) return 0L

        if (trimmed.contains('-') && trimmed.contains(':')) {
            return parseIso8601Utc(trimmed)
        }

        val bytes = VaultBase64.decode(trimmed)
        if (bytes.size != 8) {
            throw VaultFormatException("Invalid KDBX 4 timestamp byte length: ${bytes.size}")
        }
        val kdbxSeconds = bytes.readLongLEAt(0)
        return kdbxSeconds - KDBX_EPOCH_TO_UNIX_SECONDS
    }

    fun encodeIso8601Utc(unixEpochSeconds: Long): String {
        val days = floorDiv(unixEpochSeconds, 86_400L)
        val secOfDay = floorMod(unixEpochSeconds, 86_400L)
        val (year, month, day) = civilFromDays(days)
        val hour = (secOfDay / 3_600L).toInt()
        val minute = ((secOfDay % 3_600L) / 60L).toInt()
        val second = (secOfDay % 60L).toInt()
        return buildString(20) {
            appendPad(year, 4)
            append('-')
            appendPad(month, 2)
            append('-')
            appendPad(day, 2)
            append('T')
            appendPad(hour, 2)
            append(':')
            appendPad(minute, 2)
            append(':')
            appendPad(second, 2)
            append('Z')
        }
    }

    fun parseIso8601Utc(iso: String): Long {
        // Expected: YYYY-MM-DDTHH:MM:SS[Z|.fffZ|+HH:MM|-HH:MM]
        if (iso.length < 19 || iso[4] != '-' || iso[7] != '-' || (iso[10] != 'T' && iso[10] != 't') ||
            iso[13] != ':' || iso[16] != ':'
        ) {
            throw VaultFormatException("Malformed ISO-8601 timestamp.")
        }
        val year = iso.substring(0, 4).toIntOrNull()
            ?: throw VaultFormatException("Malformed ISO-8601 year.")
        val month = iso.substring(5, 7).toIntOrNull()
            ?: throw VaultFormatException("Malformed ISO-8601 month.")
        val day = iso.substring(8, 10).toIntOrNull()
            ?: throw VaultFormatException("Malformed ISO-8601 day.")
        val hour = iso.substring(11, 13).toIntOrNull()
            ?: throw VaultFormatException("Malformed ISO-8601 hour.")
        val minute = iso.substring(14, 16).toIntOrNull()
            ?: throw VaultFormatException("Malformed ISO-8601 minute.")
        val second = iso.substring(17, 19).toIntOrNull()
            ?: throw VaultFormatException("Malformed ISO-8601 second.")

        if (month !in 1..12 || day !in 1..31 || hour !in 0..23 || minute !in 0..59 || second !in 0..59) {
            throw VaultFormatException("Out-of-range ISO-8601 timestamp component.")
        }

        var idx = 19
        if (idx < iso.length && iso[idx] == '.') {
            idx++
            while (idx < iso.length && iso[idx].isDigit()) idx++
        }

        val tzOffsetSeconds = when {
            idx >= iso.length -> 0L
            iso[idx] == 'Z' || iso[idx] == 'z' -> {
                if (idx + 1 != iso.length) throw VaultFormatException("Unexpected trailing characters in ISO-8601 timestamp.")
                0L
            }
            iso[idx] == '+' || iso[idx] == '-' -> {
                val sign = if (iso[idx] == '-') -1L else 1L
                val rest = iso.substring(idx + 1)
                val parts = rest.split(':')
                if (parts.size != 2) throw VaultFormatException("Malformed ISO-8601 timezone offset.")
                val offH = parts[0].toLongOrNull() ?: throw VaultFormatException("Malformed ISO-8601 offset hour.")
                val offM = parts[1].toLongOrNull() ?: throw VaultFormatException("Malformed ISO-8601 offset minute.")
                sign * (offH * 3600L + offM * 60L)
            }
            else -> throw VaultFormatException("Invalid ISO-8601 timezone designator.")
        }

        val days = daysFromCivil(year, month, day)
        val localSeconds = days * 86_400L + hour * 3_600L + minute * 60L + second
        return localSeconds - tzOffsetSeconds
    }

    private fun StringBuilder.appendPad(value: Int, width: Int) {
        val str = value.toString()
        repeat((width - str.length).coerceAtLeast(0)) { append('0') }
        append(str)
    }

    private fun floorDiv(a: Long, b: Long): Long {
        var r = a / b
        if ((a xor b) < 0L && r * b != a) r--
        return r
    }

    private fun floorMod(a: Long, b: Long): Long = a - floorDiv(a, b) * b

    // Howard Hinnant's civil/days algorithms (epoch 1970-01-01)
    private fun daysFromCivil(yIn: Int, m: Int, d: Int): Long {
        val y = (yIn - if (m <= 2) 1 else 0).toLong()
        val era = (if (y >= 0) y else y - 399) / 400
        val yoe = y - era * 400
        val doy = (153 * (m + if (m > 2) -3 else 9) + 2) / 5 + d - 1
        val doe = yoe * 365 + yoe / 4 - yoe / 100 + doy
        return era * 146097 + doe - 719468
    }

    private fun civilFromDays(zIn: Long): Triple<Int, Int, Int> {
        val z = zIn + 719468
        val era = (if (z >= 0) z else z - 146096) / 146097
        val doe = z - era * 146097
        val yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365
        val y = yoe + era * 400
        val doy = doe - (365 * yoe + yoe / 4 - yoe / 100)
        val mp = (5 * doy + 2) / 153
        val d = (doy - (153 * mp + 2) / 5 + 1).toInt()
        val m = (mp + if (mp < 10) 3 else -9).toInt()
        val year = (y + if (m <= 2) 1 else 0).toInt()
        return Triple(year, m, d)
    }
}
