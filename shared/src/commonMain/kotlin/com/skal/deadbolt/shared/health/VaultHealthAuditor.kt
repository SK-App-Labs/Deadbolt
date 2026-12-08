package com.skal.deadbolt.shared.health

import com.skal.deadbolt.core.crypto.memory.ConstantTime
import com.skal.deadbolt.core.crypto.primitives.DigestProvider
import com.skal.deadbolt.core.crypto.primitives.platformDigestProvider
import com.skal.deadbolt.core.crypto.random.SecureRandomProvider
import com.skal.deadbolt.core.crypto.random.platformSecureRandom
import com.skal.deadbolt.core.generator.strength.PasswordStrengthEvaluator
import com.skal.deadbolt.core.generator.strength.StrengthTier
import com.skal.deadbolt.core.generator.strength.StrengthWarning
import com.skal.deadbolt.core.vault.model.EntryCategory
import com.skal.deadbolt.core.vault.model.Vault
import com.skal.deadbolt.core.vault.model.VaultGroup
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.core.vault.totp.OtpAuthUriParser
import com.skal.deadbolt.shared.currentEpochSeconds
import kotlin.math.roundToInt

/**
 * Strictly non-secret metadata for a flagged vault entry in a health audit report.
 * NEVER carries passwords, TOTP secrets, or keyed password digests.
 */
data class HealthEntryFinding(
    val uuid: VaultUuid,
    val title: String,
    val username: String,
    val url: String,
    val groupPath: String,
    val strengthTier: StrengthTier?,
    val estimatedEntropyBits: Double?,
    val warnings: Set<StrengthWarning>,
    val lastModifiedEpochSeconds: Long,
    val expiryEpochSeconds: Long?
) {
    override fun toString(): String =
        "HealthEntryFinding(uuid=$uuid, title=$title, groupPath=$groupPath, strengthTier=$strengthTier)"
}

data class ReusedPasswordGroup(
    val entries: List<HealthEntryFinding>
) {
    val count: Int get() = entries.size

    override fun toString(): String =
        "ReusedPasswordGroup(count=$count, titles=${entries.map { it.title }})"
}

data class VaultHealthReport(
    val generatedAtEpochSeconds: Long,
    val totalActiveEntries: Int,
    val analyzedPasswordEntries: Int,
    val strongCount: Int,
    val scorePercent: Int,
    val weakEntries: List<HealthEntryFinding>,
    val reusedGroups: List<ReusedPasswordGroup>,
    val staleEntries: List<HealthEntryFinding>,
    val expiredEntries: List<HealthEntryFinding>,
    val missingTwoFactorEntries: List<HealthEntryFinding>
) {
    val reusedEntryCount: Int
        get() = reusedGroups.sumOf { it.count }

    val totalIssueCount: Int
        get() = weakEntries.size +
            reusedGroups.size +
            staleEntries.size +
            expiredEntries.size +
            missingTwoFactorEntries.size
}

/**
 * 100% offline vault health auditor.
 *
 * Security invariants:
 * - Never makes network calls (no HIBP/cloud lookups).
 * - Never converts passwords to immutable [String] or uses plaintext passwords as `Map` keys.
 * - Duplicate detection generates an ephemeral 32-byte CSPRNG salt per audit, computes
 *   `SHA-256(ephemeralSalt || utf8PasswordBytes)` into wipeable buffers, groups entries by
 *   keyed digest, and zero-fills the salt and every digest buffer in `finally`.
 * - Recycle Bin entries are excluded from all findings.
 */
object VaultHealthAuditor {

    const val DEFAULT_STALE_DAYS: Int = 365
    private const val SECONDS_PER_DAY: Long = 86_400L

    fun audit(
        vault: Vault,
        staleDays: Int = DEFAULT_STALE_DAYS,
        nowEpochSeconds: Long = currentEpochSeconds(),
        random: SecureRandomProvider = platformSecureRandom(),
        digestProvider: DigestProvider = platformDigestProvider()
    ): VaultHealthReport {
        vault.ensureOpen()
        val cleanStaleDays = staleDays.coerceAtLeast(1)
        val staleThresholdSeconds = cleanStaleDays.toLong() * SECONDS_PER_DAY
        val recycleBinUuids = vault.collectRecycleBinGroupUuids()

        val weakEntries = mutableListOf<HealthEntryFinding>()
        val staleEntries = mutableListOf<HealthEntryFinding>()
        val expiredEntries = mutableListOf<HealthEntryFinding>()
        val missingTwoFactorEntries = mutableListOf<HealthEntryFinding>()
        val duplicateBuckets = linkedMapOf<DigestKey, MutableList<HealthEntryFinding>>()

        var totalActiveEntries = 0
        var analyzedPasswordEntries = 0
        var strongCount = 0

        val ephemeralSalt = random.nextBytes(32)
        try {
            fun visitGroup(group: VaultGroup, pathSegments: List<String>, isRoot: Boolean) {
                if (group.uuid in recycleBinUuids) return
                val nextSegments = if (isRoot) {
                    emptyList()
                } else {
                    pathSegments + group.name.ifBlank { "Untitled Folder" }
                }
                val groupPath = if (nextSegments.isEmpty()) "Root" else nextSegments.joinToString(" / ")

                for (entry in group.entries) {
                    totalActiveEntries++
                    val hasPassword = entry.password.size > 0
                    val hasOtp = OtpAuthUriParser.hasTotpConfigured(entry)
                    val isExpired = entry.times.expires &&
                        entry.times.expiryTime > 0L &&
                        entry.times.expiryTime <= nowEpochSeconds
                    val isLoginLike = entry.category == EntryCategory.LOGIN ||
                        (entry.category == null && (hasPassword || entry.username.isNotBlank() || entry.url.isNotBlank()))

                    val strength = if (hasPassword) {
                        PasswordStrengthEvaluator.evaluate(entry.password)
                    } else {
                        null
                    }

                    val finding = HealthEntryFinding(
                        uuid = entry.uuid,
                        title = entry.title.ifBlank { "Untitled Entry" },
                        username = entry.username,
                        url = entry.url,
                        groupPath = groupPath,
                        strengthTier = strength?.tier ?: if (isLoginLike) StrengthTier.VERY_WEAK else null,
                        estimatedEntropyBits = strength?.estimatedEntropyBits ?: if (isLoginLike) 0.0 else null,
                        warnings = strength?.warnings ?: if (isLoginLike) setOf(StrengthWarning.EMPTY) else emptySet(),
                        lastModifiedEpochSeconds = entry.times.lastModificationTime,
                        expiryEpochSeconds = if (entry.times.expires && entry.times.expiryTime > 0L) {
                            entry.times.expiryTime
                        } else {
                            null
                        }
                    )

                    if (isExpired) {
                        expiredEntries.add(finding)
                    }

                    if (hasPassword && strength != null) {
                        analyzedPasswordEntries++
                        if (strength.tier == StrengthTier.STRONG || strength.tier == StrengthTier.VERY_STRONG) {
                            strongCount++
                        }
                        if (strength.tier == StrengthTier.VERY_WEAK || strength.tier == StrengthTier.WEAK) {
                            weakEntries.add(finding)
                        }
                        if (entry.times.lastModificationTime > 0L &&
                            (nowEpochSeconds - entry.times.lastModificationTime) >= staleThresholdSeconds
                        ) {
                            staleEntries.add(finding)
                        }
                        if ((entry.category == null || entry.category == EntryCategory.LOGIN) && !hasOtp) {
                            missingTwoFactorEntries.add(finding)
                        }

                        val keyedDigest = entry.password.toUtf8SecretBytes().use { pwUtf8 ->
                            pwUtf8.useBytes { raw ->
                                digestProvider.sha256(ephemeralSalt, raw)
                            }
                        }
                        val key = DigestKey(keyedDigest)
                        val existingBucket = duplicateBuckets[key]
                        if (existingBucket != null) {
                            key.wipe()
                            existingBucket.add(finding)
                        } else {
                            duplicateBuckets[key] = mutableListOf(finding)
                        }
                    } else if (isLoginLike) {
                        analyzedPasswordEntries++
                        weakEntries.add(finding)
                        if (!hasOtp) {
                            missingTwoFactorEntries.add(finding)
                        }
                    }
                }

                for (sub in group.groups) {
                    visitGroup(sub, nextSegments, isRoot = false)
                }
            }

            visitGroup(vault.rootGroup, emptyList(), isRoot = true)

            val reusedGroups = duplicateBuckets.values
                .filter { it.size >= 2 }
                .map { bucket ->
                    ReusedPasswordGroup(
                        entries = bucket.sortedBy { it.title.lowercase() }
                    )
                }
                .sortedWith(
                    compareByDescending<ReusedPasswordGroup> { it.count }
                        .thenBy { it.entries.firstOrNull()?.title?.lowercase().orEmpty() }
                )

            val scorePercent = computeScore(
                totalActiveEntries = totalActiveEntries,
                analyzedPasswordEntries = analyzedPasswordEntries,
                weakCount = weakEntries.size,
                reusedEntryCount = reusedGroups.sumOf { it.count },
                staleCount = staleEntries.size,
                expiredCount = expiredEntries.size,
                missingTwoFactorCount = missingTwoFactorEntries.size
            )

            return VaultHealthReport(
                generatedAtEpochSeconds = nowEpochSeconds,
                totalActiveEntries = totalActiveEntries,
                analyzedPasswordEntries = analyzedPasswordEntries,
                strongCount = strongCount,
                scorePercent = scorePercent,
                weakEntries = weakEntries.sortedBy { it.estimatedEntropyBits ?: 0.0 },
                reusedGroups = reusedGroups,
                staleEntries = staleEntries.sortedBy { it.lastModifiedEpochSeconds },
                expiredEntries = expiredEntries.sortedBy { it.expiryEpochSeconds ?: 0L },
                missingTwoFactorEntries = missingTwoFactorEntries.sortedBy { it.title.lowercase() }
            )
        } finally {
            ephemeralSalt.fill(0)
            duplicateBuckets.keys.forEach { it.wipe() }
            duplicateBuckets.clear()
        }
    }

    private fun computeScore(
        totalActiveEntries: Int,
        analyzedPasswordEntries: Int,
        weakCount: Int,
        reusedEntryCount: Int,
        staleCount: Int,
        expiredCount: Int,
        missingTwoFactorCount: Int
    ): Int {
        if (totalActiveEntries == 0) return 100
        if (analyzedPasswordEntries == 0 && expiredCount == 0) return 100

        val pwDenom = maxOf(1, analyzedPasswordEntries).toDouble()
        val totalDenom = maxOf(1, totalActiveEntries).toDouble()

        val weakPenalty = 45.0 * (weakCount / pwDenom).coerceIn(0.0, 1.0)
        val reusePenalty = 30.0 * (reusedEntryCount / pwDenom).coerceIn(0.0, 1.0)
        val stalePenalty = 10.0 * (staleCount / pwDenom).coerceIn(0.0, 1.0)
        val expiredPenalty = 10.0 * (expiredCount / totalDenom).coerceIn(0.0, 1.0)
        val twoFactorPenalty = 5.0 * (missingTwoFactorCount / pwDenom).coerceIn(0.0, 1.0)

        val raw = 100.0 - weakPenalty - reusePenalty - stalePenalty - expiredPenalty - twoFactorPenalty
        return raw.roundToInt().coerceIn(0, 100)
    }

    private class DigestKey(private val bytes: ByteArray) {
        private val cachedHash: Int =
            ((bytes[0].toInt() and 0xFF) shl 24) or
                ((bytes[1].toInt() and 0xFF) shl 16) or
                ((bytes[2].toInt() and 0xFF) shl 8) or
                (bytes[3].toInt() and 0xFF)

        fun wipe() {
            bytes.fill(0)
        }

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is DigestKey) return false
            return ConstantTime.constantTimeEquals(this.bytes, other.bytes)
        }

        override fun hashCode(): Int = cachedHash
    }
}
