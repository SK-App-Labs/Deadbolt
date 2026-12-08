package com.skal.deadbolt.autofill

import android.os.SystemClock
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.crypto.random.platformSecureRandom

/**
 * Process-local, auto-expiring memory store for `onSaveRequest` credentials.
 *
 * Security invariants:
 * - Plaintext passwords are NEVER passed through Android `Intent` extras.
 * - Each entry is keyed by a single-use 128-bit CSPRNG token (`platformSecureRandom()`).
 * - Entries expire automatically after 60 seconds and are zero-filled on consumption,
 *   expiry, or explicit wipe.
 */
object AutofillSaveStore {

    private const val TTL_MS: Long = 60_000L
    private const val TOKEN_BYTES: Int = 16

    class PendingAutofillSave(
        val token: String,
        val username: String,
        val password: SecretChars,
        val packageName: String?,
        val packageCertSha256: String?,
        val webDomain: String?,
        internal val createdAtElapsedMs: Long
    ) : AutoCloseable {
        override fun close() {
            password.close()
        }

        override fun toString(): String =
            "PendingAutofillSave(token=${token.take(6)}..., packageName=$packageName, webDomain=$webDomain, password=REDACTED)"
    }

    private val lock = Any()
    private val entries = linkedMapOf<String, PendingAutofillSave>()

    fun put(
        username: String,
        password: SecretChars,
        packageName: String?,
        packageCertSha256: String?,
        webDomain: String?
    ): String {
        val now = SystemClock.elapsedRealtime()
        val tokenBytes = platformSecureRandom().nextBytes(TOKEN_BYTES)
        val token = try {
            encodeHex(tokenBytes)
        } finally {
            tokenBytes.fill(0)
        }

        val entry = PendingAutofillSave(
            token = token,
            username = username,
            password = password,
            packageName = packageName,
            packageCertSha256 = packageCertSha256,
            webDomain = webDomain,
            createdAtElapsedMs = now
        )

        synchronized(lock) {
            purgeExpiredLocked(now)
            entries.put(token, entry)?.close()
        }
        return token
    }

    fun consume(token: String): PendingAutofillSave? {
        val now = SystemClock.elapsedRealtime()
        synchronized(lock) {
            purgeExpiredLocked(now)
            return entries.remove(token)
        }
    }

    fun clearAll() {
        synchronized(lock) {
            entries.values.forEach { it.close() }
            entries.clear()
        }
    }

    private fun purgeExpiredLocked(nowElapsedMs: Long) {
        val iter = entries.entries.iterator()
        while (iter.hasNext()) {
            val item = iter.next().value
            if (nowElapsedMs - item.createdAtElapsedMs >= TTL_MS) {
                item.close()
                iter.remove()
            }
        }
    }

    private fun encodeHex(bytes: ByteArray): String {
        val hex = "0123456789abcdef"
        val out = CharArray(bytes.size * 2)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            out[i * 2] = hex[v ushr 4]
            out[i * 2 + 1] = hex[v and 0x0F]
        }
        return out.concatToString()
    }
}
