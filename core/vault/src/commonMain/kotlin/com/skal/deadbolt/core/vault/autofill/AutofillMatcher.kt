package com.skal.deadbolt.core.vault.autofill

import com.skal.deadbolt.core.vault.model.AndroidAppBinding
import com.skal.deadbolt.core.vault.model.Vault
import com.skal.deadbolt.core.vault.model.VaultEntry
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.core.vault.totp.OtpAuthUriParser

enum class CertVerificationStatus {
    VERIFIED_PINNED,
    UNPINNED_PACKAGE,
    NOT_APPLICABLE,
    MISMATCH_BLOCKED
}

enum class AutofillMatchReason {
    ANDROID_PACKAGE_PINNED,
    ANDROID_PACKAGE_UNPINNED,
    ANDROID_PACKAGE_PIN_MISMATCH,
    EXACT_WEB_DOMAIN,
    REGISTRABLE_WEB_DOMAIN
}

data class AutofillQuery(
    val packageName: String? = null,
    val packageCertSha256: String? = null,
    val webDomain: String? = null
)

/**
 * Strictly non-secret autofill match metadata.
 * NEVER holds passwords, TOTP secrets, or [com.skal.deadbolt.core.crypto.memory.SecretChars].
 */
data class AutofillCandidate(
    val entryUuid: VaultUuid,
    val title: String,
    val username: String,
    val url: String,
    val hasPassword: Boolean,
    val hasTotp: Boolean,
    val matchReason: AutofillMatchReason,
    val certStatus: CertVerificationStatus,
    val matchedPackageName: String? = null,
    val expectedCertFingerprint: String? = null,
    val actualCertFingerprint: String? = null,
    val score: Int = 0
) {
    val isBlocked: Boolean
        get() = certStatus == CertVerificationStatus.MISMATCH_BLOCKED
}

data class AutofillMatchResult(
    val candidates: List<AutofillCandidate>,
    val blockedCandidates: List<AutofillCandidate> = emptyList()
) {
    val hasBlockedSignatureMismatch: Boolean
        get() = blockedCandidates.isNotEmpty()
}

/**
 * Pure-Kotlin headless autofill matcher shared across Android AutofillService and future iOS AutoFill.
 *
 * Security invariants:
 * - Recycle Bin entries are never returned.
 * - Pinned [AndroidAppBinding.certSha256Fingerprint] mismatches force the entry into
 *   [AutofillMatchResult.blockedCandidates] with [CertVerificationStatus.MISMATCH_BLOCKED],
 *   even if the entry's web domain would otherwise match.
 * - IPv4/IPv6 literal hosts only match on exact host equality, never by parent suffix.
 */
object AutofillMatcher {

    private const val SCORE_PACKAGE_PINNED = 1000
    private const val SCORE_EXACT_WEB_DOMAIN = 850
    private const val SCORE_PACKAGE_UNPINNED = 750
    private const val SCORE_REGISTRABLE_WEB_DOMAIN = 600

    private val MULTI_LABEL_PUBLIC_SUFFIXES = setOf(
        "co.uk", "org.uk", "ac.uk", "gov.uk", "net.uk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au",
        "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
        "com.br", "org.br", "net.br", "gov.br",
        "co.in", "net.in", "org.in", "gov.in",
        "co.nz", "org.nz", "govt.nz",
        "co.za", "org.za", "gov.za",
        "com.mx", "com.sg", "com.hk", "com.tw", "com.tr",
        "co.kr", "or.kr", "com.cn", "org.cn"
    )

    fun match(vault: Vault, query: AutofillQuery): AutofillMatchResult {
        vault.ensureOpen()

        val cleanPkg = query.packageName?.trim()?.takeIf { it.isNotEmpty() }
        val normalizedQueryCert = query.packageCertSha256
            ?.let(::normalizeCertFingerprint)
            ?.takeIf { it.isNotEmpty() }
        val queryHost = query.webDomain?.let(::extractHost)

        if (cleanPkg == null && queryHost == null) {
            return AutofillMatchResult(candidates = emptyList(), blockedCandidates = emptyList())
        }

        val recycleBinGroupUuids = vault.collectRecycleBinGroupUuids()
        val usable = mutableListOf<AutofillCandidate>()
        val blocked = mutableListOf<AutofillCandidate>()

        for ((parentGroupUuid, entry) in vault.rootGroup.allEntriesWithParent()) {
            if (parentGroupUuid in recycleBinGroupUuids) continue
            val hasPassword = entry.password.size > 0
            val hasTotp = OtpAuthUriParser.hasTotpConfigured(entry)
            if (!hasPassword && entry.username.isBlank() && !hasTotp) continue

            val evaluation = evaluateEntry(
                entry = entry,
                hasPassword = hasPassword,
                hasTotp = hasTotp,
                queryPackage = cleanPkg,
                normalizedQueryCert = normalizedQueryCert,
                queryHost = queryHost
            ) ?: continue

            if (evaluation.isBlocked) {
                blocked.add(evaluation)
            } else {
                usable.add(evaluation)
            }
        }

        val comparator = compareByDescending<AutofillCandidate> { it.score }
            .thenBy { it.title.lowercase() }
            .thenBy { it.username.lowercase() }

        return AutofillMatchResult(
            candidates = usable.sortedWith(comparator),
            blockedCandidates = blocked.sortedWith(compareBy<AutofillCandidate> { it.title.lowercase() })
        )
    }

    private fun evaluateEntry(
        entry: VaultEntry,
        hasPassword: Boolean,
        hasTotp: Boolean,
        queryPackage: String?,
        normalizedQueryCert: String?,
        queryHost: String?
    ): AutofillCandidate? {
        var bestPackageCandidate: AutofillCandidate? = null

        if (queryPackage != null) {
            val matchingBindings = entry.androidBindings.filter { it.packageName == queryPackage }
            if (matchingBindings.isNotEmpty()) {
                var verifiedMatch: AndroidAppBinding? = null
                var unpinnedMatch: AndroidAppBinding? = null
                var mismatchMatch: AndroidAppBinding? = null

                for (binding in matchingBindings) {
                    val pinned = binding.certSha256Fingerprint
                        ?.let(::normalizeCertFingerprint)
                        ?.takeIf { it.isNotEmpty() }
                    if (pinned == null) {
                        if (unpinnedMatch == null) unpinnedMatch = binding
                    } else if (normalizedQueryCert != null && pinned == normalizedQueryCert) {
                        verifiedMatch = binding
                        break
                    } else {
                        if (mismatchMatch == null) mismatchMatch = binding
                    }
                }

                bestPackageCandidate = when {
                    verifiedMatch != null -> AutofillCandidate(
                        entryUuid = entry.uuid,
                        title = entry.title,
                        username = entry.username,
                        url = entry.url,
                        hasPassword = hasPassword,
                        hasTotp = hasTotp,
                        matchReason = AutofillMatchReason.ANDROID_PACKAGE_PINNED,
                        certStatus = CertVerificationStatus.VERIFIED_PINNED,
                        matchedPackageName = queryPackage,
                        expectedCertFingerprint = normalizeCertFingerprint(verifiedMatch.certSha256Fingerprint!!),
                        actualCertFingerprint = normalizedQueryCert,
                        score = SCORE_PACKAGE_PINNED
                    )

                    mismatchMatch != null -> return AutofillCandidate(
                        entryUuid = entry.uuid,
                        title = entry.title,
                        username = entry.username,
                        url = entry.url,
                        hasPassword = hasPassword,
                        hasTotp = hasTotp,
                        matchReason = AutofillMatchReason.ANDROID_PACKAGE_PIN_MISMATCH,
                        certStatus = CertVerificationStatus.MISMATCH_BLOCKED,
                        matchedPackageName = queryPackage,
                        expectedCertFingerprint = normalizeCertFingerprint(mismatchMatch.certSha256Fingerprint!!),
                        actualCertFingerprint = normalizedQueryCert,
                        score = -1
                    )

                    unpinnedMatch != null -> AutofillCandidate(
                        entryUuid = entry.uuid,
                        title = entry.title,
                        username = entry.username,
                        url = entry.url,
                        hasPassword = hasPassword,
                        hasTotp = hasTotp,
                        matchReason = AutofillMatchReason.ANDROID_PACKAGE_UNPINNED,
                        certStatus = CertVerificationStatus.UNPINNED_PACKAGE,
                        matchedPackageName = queryPackage,
                        expectedCertFingerprint = null,
                        actualCertFingerprint = normalizedQueryCert,
                        score = SCORE_PACKAGE_UNPINNED
                    )

                    else -> null
                }
            } else {
                val urlAndroidPkg = extractAndroidAppPackage(entry.url)
                if (urlAndroidPkg != null && urlAndroidPkg == queryPackage) {
                    bestPackageCandidate = AutofillCandidate(
                        entryUuid = entry.uuid,
                        title = entry.title,
                        username = entry.username,
                        url = entry.url,
                        hasPassword = hasPassword,
                        hasTotp = hasTotp,
                        matchReason = AutofillMatchReason.ANDROID_PACKAGE_UNPINNED,
                        certStatus = CertVerificationStatus.UNPINNED_PACKAGE,
                        matchedPackageName = queryPackage,
                        expectedCertFingerprint = null,
                        actualCertFingerprint = normalizedQueryCert,
                        score = SCORE_PACKAGE_UNPINNED
                    )
                }
            }
        }

        val bestDomainCandidate = if (queryHost != null) {
            val entryHost = extractHost(entry.url)
            if (entryHost != null) {
                when {
                    entryHost == queryHost -> AutofillCandidate(
                        entryUuid = entry.uuid,
                        title = entry.title,
                        username = entry.username,
                        url = entry.url,
                        hasPassword = hasPassword,
                        hasTotp = hasTotp,
                        matchReason = AutofillMatchReason.EXACT_WEB_DOMAIN,
                        certStatus = CertVerificationStatus.NOT_APPLICABLE,
                        matchedPackageName = null,
                        score = SCORE_EXACT_WEB_DOMAIN
                    )

                    !isIpLiteral(entryHost) && !isIpLiteral(queryHost) &&
                        registrableDomain(entryHost) == registrableDomain(queryHost) -> AutofillCandidate(
                        entryUuid = entry.uuid,
                        title = entry.title,
                        username = entry.username,
                        url = entry.url,
                        hasPassword = hasPassword,
                        hasTotp = hasTotp,
                        matchReason = AutofillMatchReason.REGISTRABLE_WEB_DOMAIN,
                        certStatus = CertVerificationStatus.NOT_APPLICABLE,
                        matchedPackageName = null,
                        score = SCORE_REGISTRABLE_WEB_DOMAIN
                    )

                    else -> null
                }
            } else {
                null
            }
        } else {
            null
        }

        return when {
            bestPackageCandidate != null && bestDomainCandidate != null ->
                if (bestPackageCandidate.score >= bestDomainCandidate.score) bestPackageCandidate else bestDomainCandidate
            bestPackageCandidate != null -> bestPackageCandidate
            else -> bestDomainCandidate
        }
    }

    fun normalizeCertFingerprint(raw: String): String {
        val sb = StringBuilder(raw.length)
        for (ch in raw) {
            val upper = when (ch) {
                in '0'..'9' -> ch
                in 'a'..'f' -> ch.uppercaseChar()
                in 'A'..'F' -> ch
                ':', '-', ' ', '\t', '\n', '\r' -> continue
                else -> return ""
            }
            sb.append(upper)
        }
        return sb.toString()
    }

    fun formatCertFingerprintColonHex(raw: String): String {
        val hex = normalizeCertFingerprint(raw)
        if (hex.isEmpty()) return raw.trim()
        return hex.chunked(2).joinToString(":")
    }

    fun extractHost(rawUrlOrDomain: String): String? {
        val trimmed = rawUrlOrDomain.trim()
        if (trimmed.isEmpty()) return null
        if (trimmed.startsWith("androidapp://", ignoreCase = true) ||
            trimmed.startsWith("android://", ignoreCase = true)
        ) {
            return null
        }

        val schemeIdx = trimmed.indexOf("://")
        val afterScheme = if (schemeIdx >= 0) {
            val scheme = trimmed.substring(0, schemeIdx).lowercase()
            if (scheme != "http" && scheme != "https") return null
            trimmed.substring(schemeIdx + 3)
        } else {
            trimmed
        }

        val authorityEnd = afterScheme.indexOfAny(charArrayOf('/', '?', '#'))
        val authority = if (authorityEnd >= 0) afterScheme.substring(0, authorityEnd) else afterScheme
        val withoutUserInfo = authority.substringAfterLast('@')
        if (withoutUserInfo.isEmpty()) return null

        val host = if (withoutUserInfo.startsWith("[")) {
            val closeIdx = withoutUserInfo.indexOf(']')
            if (closeIdx <= 1) return null
            withoutUserInfo.substring(1, closeIdx)
        } else {
            withoutUserInfo.substringBefore(':')
        }

        val normalized = host.trim().trimEnd('.').lowercase()
        if (normalized.isEmpty() || normalized.any { it.isWhitespace() }) return null
        return normalized
    }

    private fun extractAndroidAppPackage(rawUrl: String): String? {
        val trimmed = rawUrl.trim()
        if (!trimmed.startsWith("androidapp://", ignoreCase = true)) return null
        val pkg = trimmed.substring("androidapp://".length)
            .substringBefore('/')
            .substringBefore('?')
            .trim()
        return pkg.takeIf { it.isNotEmpty() && !it.contains('|') && !it.contains('\n') }
    }

    fun registrableDomain(host: String): String {
        val clean = host.trim().trimEnd('.').lowercase()
        if (isIpLiteral(clean)) return clean
        val labels = clean.split('.').filter { it.isNotEmpty() }
        if (labels.size <= 2) return clean
        val lastTwo = "${labels[labels.size - 2]}.${labels[labels.size - 1]}"
        return if (lastTwo in MULTI_LABEL_PUBLIC_SUFFIXES && labels.size >= 3) {
            "${labels[labels.size - 3]}.$lastTwo"
        } else {
            lastTwo
        }
    }

    private fun isIpLiteral(host: String): Boolean {
        if (host.contains(':')) return true // IPv6
        val parts = host.split('.')
        return parts.size == 4 && parts.all { part ->
            val num = part.toIntOrNull()
            num != null && num in 0..255
        }
    }
}
