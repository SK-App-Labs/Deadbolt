package com.skal.deadbolt.core.crypto.totp

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.crypto.primitives.DigestProvider
import com.skal.deadbolt.core.crypto.primitives.platformDigestProvider

enum class TotpAlgorithm {
    SHA1,
    SHA256,
    SHA512;

    companion object {
        fun fromLabelOrNull(label: String): TotpAlgorithm? = when (label.trim().uppercase()) {
            "SHA1", "SHA-1", "HMAC-SHA-1", "HMACSHA1" -> SHA1
            "SHA256", "SHA-256", "HMAC-SHA-256", "HMACSHA256" -> SHA256
            "SHA512", "SHA-512", "HMAC-SHA-512", "HMACSHA512" -> SHA512
            else -> null
        }
    }
}

/**
 * Ephemeral RFC 6238 TOTP code container.
 * Callers MUST close [TotpCode] promptly to zero-fill the generated digit buffer.
 */
class TotpCode(
    val code: SecretChars,
    val periodSeconds: Int,
    val remainingSeconds: Int,
    val counter: Long,
    val algorithm: TotpAlgorithm
) : AutoCloseable {

    override fun close() {
        code.close()
    }

    override fun toString(): String =
        "TotpCode(code=REDACTED, periodSeconds=$periodSeconds, remainingSeconds=$remainingSeconds, algorithm=$algorithm)"
}

/**
 * RFC 6238 (TOTP) and RFC 4226 (HOTP) generator.
 *
 * Security invariants:
 * - Zero immutable [String] allocations for keys, MAC digests, or generated digits.
 * - Immediately zero-fills counter byte buffers and HMAC output digests in `finally`.
 */
object TotpGenerator {

    const val DEFAULT_DIGITS: Int = 6
    const val MIN_DIGITS: Int = 6
    const val MAX_DIGITS: Int = 8

    const val DEFAULT_PERIOD_SECONDS: Int = 30
    const val MIN_PERIOD_SECONDS: Int = 15
    const val MAX_PERIOD_SECONDS: Int = 300

    private val POW10 = intArrayOf(
        1,
        10,
        100,
        1_000,
        10_000,
        100_000,
        1_000_000,
        10_000_000,
        100_000_000
    )

    fun generate(
        secret: SecretBytes,
        epochSeconds: Long,
        periodSeconds: Int = DEFAULT_PERIOD_SECONDS,
        digits: Int = DEFAULT_DIGITS,
        algorithm: TotpAlgorithm = TotpAlgorithm.SHA1,
        digestProvider: DigestProvider = platformDigestProvider()
    ): TotpCode {
        require(periodSeconds in MIN_PERIOD_SECONDS..MAX_PERIOD_SECONDS) {
            "TOTP period must be in $MIN_PERIOD_SECONDS..$MAX_PERIOD_SECONDS seconds, got $periodSeconds."
        }
        require(digits in MIN_DIGITS..MAX_DIGITS) {
            "TOTP digits must be in $MIN_DIGITS..$MAX_DIGITS, got $digits."
        }
        require(!secret.isDestroyed && secret.size > 0) {
            "TOTP secret must be non-empty and active."
        }

        val counter = Math.floorDivCompat(epochSeconds, periodSeconds.toLong())
        val elapsedInWindow = Math.floorModCompat(epochSeconds, periodSeconds.toLong()).toInt()
        val remaining = (periodSeconds - elapsedInWindow).coerceIn(1, periodSeconds)

        val digitsChars = generateHotp(
            secret = secret,
            counter = counter,
            digits = digits,
            algorithm = algorithm,
            digestProvider = digestProvider
        )
        return TotpCode(
            code = digitsChars,
            periodSeconds = periodSeconds,
            remainingSeconds = remaining,
            counter = counter,
            algorithm = algorithm
        )
    }

    fun generateHotp(
        secret: SecretBytes,
        counter: Long,
        digits: Int = DEFAULT_DIGITS,
        algorithm: TotpAlgorithm = TotpAlgorithm.SHA1,
        digestProvider: DigestProvider = platformDigestProvider()
    ): SecretChars {
        require(digits in MIN_DIGITS..MAX_DIGITS) {
            "HOTP/TOTP digits must be in $MIN_DIGITS..$MAX_DIGITS, got $digits."
        }
        require(!secret.isDestroyed && secret.size > 0) {
            "HOTP/TOTP secret must be non-empty and active."
        }

        val counterBytes = ByteArray(8)
        var mac: ByteArray? = null
        val digitChars = CharArray(digits)
        try {
            var c = counter
            for (i in 7 downTo 0) {
                counterBytes[i] = (c and 0xFFL).toByte()
                c = c ushr 8
            }

            mac = when (algorithm) {
                TotpAlgorithm.SHA1 -> digestProvider.hmacSha1(secret, counterBytes)
                TotpAlgorithm.SHA256 -> digestProvider.hmacSha256(secret, counterBytes)
                TotpAlgorithm.SHA512 -> digestProvider.hmacSha512(secret, counterBytes)
            }

            val offset = mac[mac.size - 1].toInt() and 0x0F
            val binary =
                ((mac[offset].toInt() and 0x7F) shl 24) or
                    ((mac[offset + 1].toInt() and 0xFF) shl 16) or
                    ((mac[offset + 2].toInt() and 0xFF) shl 8) or
                    (mac[offset + 3].toInt() and 0xFF)

            var value = binary % POW10[digits]
            for (i in digits - 1 downTo 0) {
                digitChars[i] = ('0'.code + (value % 10)).toChar()
                value /= 10
            }
            return SecretChars.adopt(digitChars)
        } catch (t: Throwable) {
            digitChars.fill('\u0000')
            throw t
        } finally {
            counterBytes.fill(0)
            mac?.fill(0)
        }
    }

    private object Math {
        fun floorDivCompat(x: Long, y: Long): Long {
            var q = x / y
            if ((x xor y) < 0L && (q * y != x)) {
                q -= 1L
            }
            return q
        }

        fun floorModCompat(x: Long, y: Long): Long = x - floorDivCompat(x, y) * y
    }
}
