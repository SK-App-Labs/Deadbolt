package com.skal.deadbolt.core.vault.totp

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.crypto.totp.Base32Codec
import com.skal.deadbolt.core.crypto.totp.TotpAlgorithm
import com.skal.deadbolt.core.crypto.totp.TotpGenerator
import com.skal.deadbolt.core.vault.model.FieldValue
import com.skal.deadbolt.core.vault.model.VaultEntry

/**
 * Memory-safe parsed TOTP configuration.
 * Always close after generating a code so [secret] is immediately zero-filled.
 */
class ParsedTotpConfig(
    val secret: SecretBytes,
    val algorithm: TotpAlgorithm = TotpAlgorithm.SHA1,
    val digits: Int = TotpGenerator.DEFAULT_DIGITS,
    val periodSeconds: Int = TotpGenerator.DEFAULT_PERIOD_SECONDS,
    val issuer: String? = null,
    val accountName: String? = null
) : AutoCloseable {

    override fun close() {
        secret.close()
    }

    override fun toString(): String =
        "ParsedTotpConfig(secret=REDACTED, algorithm=$algorithm, digits=$digits, periodSeconds=$periodSeconds)"
}

sealed class OtpParseResult : AutoCloseable {
    class Valid(val config: ParsedTotpConfig) : OtpParseResult() {
        override fun close() = config.close()
        override fun toString(): String = "OtpParseResult.Valid($config)"
    }

    data object UnsupportedHotp : OtpParseResult() {
        override fun close() = Unit
    }

    data class Invalid(val reason: String) : OtpParseResult() {
        override fun close() = Unit
    }
}

/**
 * Parses `otpauth://totp/...` URIs, raw Base32 setup keys, and legacy KeePassXC / KeePass 2
 * custom TOTP fields without allocating immutable [String] instances for the secret seed.
 */
object OtpAuthUriParser {

    internal var onDecodedSecretClosedOnFailureForTest: (() -> Unit)? = null

    private const val KEEPASSXC_TOTP_SEED = "TOTP Seed"
    private const val KEEPASSXC_TOTP_SETTINGS = "TOTP Settings"
    private const val KEEPASS2_TIMEOTP_SECRET_BASE32 = "TimeOtp-Secret-Base32"
    private const val KEEPASS2_TIMEOTP_LENGTH = "TimeOtp-Length"
    private const val KEEPASS2_TIMEOTP_PERIOD = "TimeOtp-Period"
    private const val KEEPASS2_TIMEOTP_ALGORITHM = "TimeOtp-Algorithm"

    fun hasTotpConfigured(entry: VaultEntry): Boolean {
        if (entry.otpUri != null && entry.otpUri.size > 0) return true
        val xcSeed = entry.customFields[KEEPASSXC_TOTP_SEED]
        if (xcSeed != null && !isFieldEmpty(xcSeed)) return true
        val kp2Seed = entry.customFields[KEEPASS2_TIMEOTP_SECRET_BASE32]
        if (kp2Seed != null && !isFieldEmpty(kp2Seed)) return true
        return false
    }

    fun parseFromEntry(entry: VaultEntry): OtpParseResult? {
        val primaryOtp = entry.otpUri
        if (primaryOtp != null && primaryOtp.size > 0) {
            return parse(primaryOtp)
        }

        // KeePassXC legacy format: TOTP Seed + optional TOTP Settings ("30;6")
        entry.customFields[KEEPASSXC_TOTP_SEED]?.let { seedField ->
            if (!isFieldEmpty(seedField)) {
                val settings = extractPlainFieldValue(entry.customFields[KEEPASSXC_TOTP_SETTINGS])
                var period = TotpGenerator.DEFAULT_PERIOD_SECONDS
                var digits = TotpGenerator.DEFAULT_DIGITS
                if (settings != null) {
                    val parts = settings.split(';')
                    if (parts.isNotEmpty()) {
                        parts[0].trim().toIntOrNull()?.let { period = it }
                    }
                    if (parts.size >= 2) {
                        parts[1].trim().toIntOrNull()?.let { digits = it }
                    }
                }
                return parseFieldAsBase32(
                    field = seedField,
                    algorithm = TotpAlgorithm.SHA1,
                    digits = digits,
                    periodSeconds = period
                )
            }
        }

        // KeePass 2.x native format: TimeOtp-Secret-Base32 + TimeOtp-Length/Period/Algorithm
        entry.customFields[KEEPASS2_TIMEOTP_SECRET_BASE32]?.let { seedField ->
            if (!isFieldEmpty(seedField)) {
                val period = extractPlainFieldValue(entry.customFields[KEEPASS2_TIMEOTP_PERIOD])
                    ?.trim()?.toIntOrNull() ?: TotpGenerator.DEFAULT_PERIOD_SECONDS
                val digits = extractPlainFieldValue(entry.customFields[KEEPASS2_TIMEOTP_LENGTH])
                    ?.trim()?.toIntOrNull() ?: TotpGenerator.DEFAULT_DIGITS
                val algoRaw = extractPlainFieldValue(entry.customFields[KEEPASS2_TIMEOTP_ALGORITHM])
                val algorithm = if (algoRaw.isNullOrBlank()) {
                    TotpAlgorithm.SHA1
                } else {
                    TotpAlgorithm.fromLabelOrNull(algoRaw)
                        ?: return OtpParseResult.Invalid("Unsupported TOTP algorithm.")
                }
                return parseFieldAsBase32(
                    field = seedField,
                    algorithm = algorithm,
                    digits = digits,
                    periodSeconds = period
                )
            }
        }

        return null
    }

    fun parse(input: SecretChars): OtpParseResult {
        if (input.isDestroyed || input.size == 0) {
            return OtpParseResult.Invalid("2FA setup key is empty.")
        }
        return input.useChars { rawChars ->
            val bounds = trimmedBounds(rawChars)
            val start = bounds.first
            val end = bounds.second
            if (start >= end) {
                return@useChars OtpParseResult.Invalid("2FA setup key is empty.")
            }

            if (startsWithIgnoreCase(rawChars, start, end, "otpauth://")) {
                parseOtpAuthUri(rawChars, start, end)
            } else {
                parseRawBase32(
                    chars = rawChars,
                    start = start,
                    end = end,
                    algorithm = TotpAlgorithm.SHA1,
                    digits = TotpGenerator.DEFAULT_DIGITS,
                    periodSeconds = TotpGenerator.DEFAULT_PERIOD_SECONDS
                )
            }
        }
    }

    private fun parseFieldAsBase32(
        field: FieldValue,
        algorithm: TotpAlgorithm,
        digits: Int,
        periodSeconds: Int
    ): OtpParseResult {
        if (digits !in TotpGenerator.MIN_DIGITS..TotpGenerator.MAX_DIGITS) {
            return OtpParseResult.Invalid("TOTP digits must be between 6 and 8.")
        }
        if (periodSeconds !in TotpGenerator.MIN_PERIOD_SECONDS..TotpGenerator.MAX_PERIOD_SECONDS) {
            return OtpParseResult.Invalid("TOTP period must be between 15 and 300 seconds.")
        }
        return when (field) {
            is FieldValue.Protected -> field.value.useChars { chars ->
                val (s, e) = trimmedBounds(chars)
                parseRawBase32(chars, s, e, algorithm, digits, periodSeconds)
            }
            is FieldValue.Plain -> {
                val chars = field.value.toCharArray()
                try {
                    val (s, e) = trimmedBounds(chars)
                    parseRawBase32(chars, s, e, algorithm, digits, periodSeconds)
                } finally {
                    chars.fill('\u0000')
                }
            }
        }
    }

    private fun parseRawBase32(
        chars: CharArray,
        start: Int,
        end: Int,
        algorithm: TotpAlgorithm,
        digits: Int,
        periodSeconds: Int
    ): OtpParseResult {
        return try {
            val secret = Base32Codec.decode(chars, start, end)
            OtpParseResult.Valid(
                ParsedTotpConfig(
                    secret = secret,
                    algorithm = algorithm,
                    digits = digits,
                    periodSeconds = periodSeconds
                )
            )
        } catch (_: IllegalArgumentException) {
            OtpParseResult.Invalid("Invalid Base32 2FA setup key.")
        }
    }

    private fun parseOtpAuthUri(chars: CharArray, start: Int, end: Int): OtpParseResult {
        val afterScheme = start + "otpauth://".length
        val slashIdx = indexOfChar(chars, '/', afterScheme, end)
        val queryIdx = indexOfChar(chars, '?', afterScheme, end)
        val typeEnd = when {
            slashIdx >= 0 && (queryIdx < 0 || slashIdx < queryIdx) -> slashIdx
            queryIdx >= 0 -> queryIdx
            else -> end
        }

        if (equalsSliceIgnoreCase(chars, afterScheme, typeEnd, "hotp")) {
            return OtpParseResult.UnsupportedHotp
        }
        if (!equalsSliceIgnoreCase(chars, afterScheme, typeEnd, "totp")) {
            return OtpParseResult.Invalid("Unsupported otpauth URI type (only totp is supported).")
        }
        if (queryIdx < 0 || queryIdx + 1 >= end) {
            return OtpParseResult.Invalid("otpauth URI is missing query parameters.")
        }

        // Optional non-secret label between '/' and '?'
        var labelIssuer: String? = null
        var accountName: String? = null
        if (slashIdx >= 0 && slashIdx + 1 < queryIdx) {
            val decodedLabel = decodePercentToString(chars, slashIdx + 1, queryIdx)
            val colonIdx = decodedLabel.indexOf(':')
            if (colonIdx >= 0) {
                labelIssuer = decodedLabel.substring(0, colonIdx).trim().ifBlank { null }
                accountName = decodedLabel.substring(colonIdx + 1).trim().ifBlank { null }
            } else {
                accountName = decodedLabel.trim().ifBlank { null }
            }
        }

        var secretBytes: SecretBytes? = null
        var ownershipTransferred = false
        var algorithm = TotpAlgorithm.SHA1
        var digits = TotpGenerator.DEFAULT_DIGITS
        var period = TotpGenerator.DEFAULT_PERIOD_SECONDS
        var queryIssuer: String? = null

        try {
            var pos = queryIdx + 1
            while (pos < end) {
                val ampIdx = indexOfChar(chars, '&', pos, end).let { if (it < 0) end else it }
                val eqIdx = indexOfChar(chars, '=', pos, ampIdx)
                if (eqIdx > pos) {
                    val valStart = eqIdx + 1
                    val valEnd = ampIdx
                    when {
                        equalsSliceIgnoreCase(chars, pos, eqIdx, "secret") -> {
                            val decodedChars = decodePercentToCharArray(chars, valStart, valEnd)
                            try {
                                secretBytes?.close()
                                secretBytes = Base32Codec.decode(decodedChars)
                            } finally {
                                decodedChars.fill('\u0000')
                            }
                        }
                        equalsSliceIgnoreCase(chars, pos, eqIdx, "algorithm") -> {
                            val algoText = decodePercentToString(chars, valStart, valEnd)
                            algorithm = TotpAlgorithm.fromLabelOrNull(algoText)
                                ?: return OtpParseResult.Invalid("Unsupported TOTP algorithm.")
                        }
                        equalsSliceIgnoreCase(chars, pos, eqIdx, "digits") -> {
                            val parsedDigits = decodePercentToString(chars, valStart, valEnd).trim().toIntOrNull()
                                ?: return OtpParseResult.Invalid("Invalid TOTP digits parameter.")
                            if (parsedDigits !in TotpGenerator.MIN_DIGITS..TotpGenerator.MAX_DIGITS) {
                                return OtpParseResult.Invalid("TOTP digits must be between 6 and 8.")
                            }
                            digits = parsedDigits
                        }
                        equalsSliceIgnoreCase(chars, pos, eqIdx, "period") -> {
                            val parsedPeriod = decodePercentToString(chars, valStart, valEnd).trim().toIntOrNull()
                                ?: return OtpParseResult.Invalid("Invalid TOTP period parameter.")
                            if (parsedPeriod !in TotpGenerator.MIN_PERIOD_SECONDS..TotpGenerator.MAX_PERIOD_SECONDS) {
                                return OtpParseResult.Invalid("TOTP period must be between 15 and 300 seconds.")
                            }
                            period = parsedPeriod
                        }
                        equalsSliceIgnoreCase(chars, pos, eqIdx, "issuer") -> {
                            queryIssuer = decodePercentToString(chars, valStart, valEnd).trim().ifBlank { null }
                        }
                    }
                }
                pos = ampIdx + 1
            }

            val resolvedSecret = secretBytes
                ?: return OtpParseResult.Invalid("otpauth URI is missing required 'secret' parameter.")

            ownershipTransferred = true
            return OtpParseResult.Valid(
                ParsedTotpConfig(
                    secret = resolvedSecret,
                    algorithm = algorithm,
                    digits = digits,
                    periodSeconds = period,
                    issuer = queryIssuer ?: labelIssuer,
                    accountName = accountName
                )
            )
        } catch (_: IllegalArgumentException) {
            return OtpParseResult.Invalid("Invalid Base32 secret inside otpauth URI.")
        } finally {
            if (!ownershipTransferred) {
                secretBytes?.let {
                    it.close()
                    onDecodedSecretClosedOnFailureForTest?.invoke()
                }
            }
        }
    }

    private fun isFieldEmpty(field: FieldValue): Boolean = when (field) {
        is FieldValue.Plain -> field.value.isBlank()
        is FieldValue.Protected -> field.value.isDestroyed || field.value.size == 0
    }

    private fun extractPlainFieldValue(field: FieldValue?): String? = when (field) {
        is FieldValue.Plain -> field.value
        else -> null
    }

    private fun trimmedBounds(chars: CharArray): Pair<Int, Int> {
        var s = 0
        var e = chars.size
        while (s < e && chars[s].isWhitespace()) s++
        while (e > s && chars[e - 1].isWhitespace()) e--
        return s to e
    }

    private fun indexOfChar(chars: CharArray, target: Char, start: Int, end: Int): Int {
        for (i in start until end) {
            if (chars[i] == target) return i
        }
        return -1
    }

    private fun startsWithIgnoreCase(chars: CharArray, start: Int, end: Int, prefix: String): Boolean {
        if (end - start < prefix.length) return false
        for (i in prefix.indices) {
            if (chars[start + i].lowercaseChar() != prefix[i].lowercaseChar()) return false
        }
        return true
    }

    private fun equalsSliceIgnoreCase(chars: CharArray, start: Int, end: Int, expected: String): Boolean {
        if (end - start != expected.length) return false
        for (i in expected.indices) {
            if (chars[start + i].lowercaseChar() != expected[i].lowercaseChar()) return false
        }
        return true
    }

    private fun decodePercentToCharArray(chars: CharArray, start: Int, end: Int): CharArray {
        val temp = CharArray(end - start)
        var outLen = 0
        var i = start
        try {
            while (i < end) {
                val ch = chars[i]
                if (ch == '%' && i + 2 < end) {
                    val hi = hexNibble(chars[i + 1])
                    val lo = hexNibble(chars[i + 2])
                    if (hi >= 0 && lo >= 0) {
                        temp[outLen++] = ((hi shl 4) or lo).toChar()
                        i += 3
                        continue
                    }
                }
                temp[outLen++] = ch
                i++
            }
            return temp.copyOf(outLen)
        } finally {
            temp.fill('\u0000')
        }
    }

    private fun decodePercentToString(chars: CharArray, start: Int, end: Int): String {
        val bytes = ByteArray(end - start)
        var outLen = 0
        var i = start
        while (i < end) {
            val ch = chars[i]
            if (ch == '%' && i + 2 < end) {
                val hi = hexNibble(chars[i + 1])
                val lo = hexNibble(chars[i + 2])
                if (hi >= 0 && lo >= 0) {
                    bytes[outLen++] = ((hi shl 4) or lo).toByte()
                    i += 3
                    continue
                }
            }
            val code = ch.code
            if (code <= 0x7F) {
                bytes[outLen++] = code.toByte()
            } else {
                // Non-ASCII characters in non-secret labels (issuer/account)
                return chars.concatToString(start, end)
            }
            i++
        }
        return bytes.decodeToString(0, outLen)
    }

    private fun hexNibble(ch: Char): Int = when (ch) {
        in '0'..'9' -> ch.code - '0'.code
        in 'a'..'f' -> 10 + (ch.code - 'a'.code)
        in 'A'..'F' -> 10 + (ch.code - 'A'.code)
        else -> -1
    }
}
