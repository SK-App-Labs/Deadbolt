package com.skal.deadbolt.core.vault

import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.vault.autofill.AutofillMatchReason
import com.skal.deadbolt.core.vault.autofill.AutofillMatcher
import com.skal.deadbolt.core.vault.autofill.AutofillQuery
import com.skal.deadbolt.core.vault.autofill.CertVerificationStatus
import com.skal.deadbolt.core.vault.model.AndroidAppBinding
import com.skal.deadbolt.core.vault.model.EntryCategory
import com.skal.deadbolt.core.vault.model.Vault
import com.skal.deadbolt.core.vault.model.VaultEntry
import com.skal.deadbolt.core.vault.model.VaultTimes
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.core.vault.ops.VaultMutator
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class Phase5AutofillMatcherTest {

    private val now = 1_750_000_000L
    private val validFingerprintA = "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"
    private val validFingerprintB = "11:22:33:44:55:66:77:88:99:00:AA:BB:CC:DD:EE:FF:11:22:33:44:55:66:77:88:99:00:AA:BB:CC:DD:EE:FF"

    private fun makeEntry(
        title: String,
        username: String = "alice@example.com",
        password: String = "correct-horse-battery",
        url: String = "",
        androidBindings: List<AndroidAppBinding> = emptyList(),
        otpUri: String? = null
    ): VaultEntry = VaultEntry(
        uuid = VaultUuid.random(),
        times = VaultTimes.now(now),
        title = title,
        username = username,
        password = SecretChars.wrapCopy(password.toCharArray()),
        url = url,
        otpUri = otpUri?.let { SecretChars.wrapCopy(it.toCharArray()) },
        category = EntryCategory.LOGIN,
        androidBindings = androidBindings
    )

    @Test
    fun matchesExactHostAndSubdomainRegistrableDomainAndExcludesRecycleBin() {
        var vault = Vault.createEmpty(databaseName = "Test", nowEpochSeconds = now)
        val exact = makeEntry(title = "GitHub Auth", url = "https://auth.github.com/login")
        val sub = makeEntry(title = "GitHub Root", url = "https://github.com")
        val coUk = makeEntry(title = "BBC", url = "https://account.bbc.co.uk/signin")
        val otherCoUk = makeEntry(title = "Other UK", url = "https://evil.co.uk/signin")
        val deleted = makeEntry(title = "Trashed GitHub", url = "https://github.com")

        vault = VaultMutator.addEntry(vault, exact, nowEpochSeconds = now).also { vault.close() }
        vault = VaultMutator.addEntry(vault, sub, nowEpochSeconds = now).also { vault.close() }
        vault = VaultMutator.addEntry(vault, coUk, nowEpochSeconds = now).also { vault.close() }
        vault = VaultMutator.addEntry(vault, otherCoUk, nowEpochSeconds = now).also { vault.close() }
        vault = VaultMutator.addEntry(vault, deleted, nowEpochSeconds = now).also { vault.close() }
        vault = VaultMutator.moveToRecycleBin(vault, deleted.uuid, nowEpochSeconds = now).also { vault.close() }

        exact.close()
        sub.close()
        coUk.close()
        otherCoUk.close()
        deleted.close()

        vault.use { v ->
            val githubRes = AutofillMatcher.match(
                v,
                AutofillQuery(webDomain = "https://auth.github.com:8443/session")
            )
            assertFalse(githubRes.hasBlockedSignatureMismatch)
            assertEquals(2, githubRes.candidates.size)
            assertEquals("GitHub Auth", githubRes.candidates[0].title)
            assertEquals(AutofillMatchReason.EXACT_WEB_DOMAIN, githubRes.candidates[0].matchReason)
            assertEquals("GitHub Root", githubRes.candidates[1].title)
            assertEquals(AutofillMatchReason.REGISTRABLE_WEB_DOMAIN, githubRes.candidates[1].matchReason)

            val ukRes = AutofillMatcher.match(
                v,
                AutofillQuery(webDomain = "bbc.co.uk")
            )
            assertEquals(listOf("BBC"), ukRes.candidates.map { it.title })
        }
    }

    @Test
    fun pinnedCertificateMatchVerifiesAndMismatchBlocksEvenWithMatchingDomain() {
        var vault = Vault.createEmpty(databaseName = "Test", nowEpochSeconds = now)
        val banking = makeEntry(
            title = "Acme Bank",
            url = "https://acmebank.example.com",
            androidBindings = listOf(
                AndroidAppBinding(
                    packageName = "com.acme.bank",
                    certSha256Fingerprint = validFingerprintA
                )
            )
        )
        val unpinned = makeEntry(
            title = "Notes App",
            androidBindings = listOf(AndroidAppBinding(packageName = "com.example.notes", certSha256Fingerprint = null))
        )

        vault = VaultMutator.addEntry(vault, banking, nowEpochSeconds = now).also { vault.close() }
        vault = VaultMutator.addEntry(vault, unpinned, nowEpochSeconds = now).also { vault.close() }
        banking.close()
        unpinned.close()

        vault.use { v ->
            // Verified pinned cert (different colon/case formatting still matches)
            val normalizedInput = validFingerprintA.replace(":", "").lowercase()
            val ok = AutofillMatcher.match(
                v,
                AutofillQuery(
                    packageName = "com.acme.bank",
                    packageCertSha256 = normalizedInput,
                    webDomain = "acmebank.example.com"
                )
            )
            assertFalse(ok.hasBlockedSignatureMismatch)
            assertEquals(1, ok.candidates.size)
            assertEquals(CertVerificationStatus.VERIFIED_PINNED, ok.candidates[0].certStatus)
            assertEquals(AutofillMatchReason.ANDROID_PACKAGE_PINNED, ok.candidates[0].matchReason)

            // Spoofed/re-signed APK with wrong cert MUST be blocked even if webDomain matches!
            val spoofed = AutofillMatcher.match(
                v,
                AutofillQuery(
                    packageName = "com.acme.bank",
                    packageCertSha256 = validFingerprintB,
                    webDomain = "acmebank.example.com"
                )
            )
            assertTrue(spoofed.hasBlockedSignatureMismatch)
            assertTrue(spoofed.candidates.isEmpty())
            assertEquals(1, spoofed.blockedCandidates.size)
            assertEquals(CertVerificationStatus.MISMATCH_BLOCKED, spoofed.blockedCandidates[0].certStatus)

            // Unpinned binding
            val unpinnedRes = AutofillMatcher.match(
                v,
                AutofillQuery(packageName = "com.example.notes", packageCertSha256 = validFingerprintB)
            )
            assertFalse(unpinnedRes.hasBlockedSignatureMismatch)
            assertEquals(1, unpinnedRes.candidates.size)
            assertEquals(CertVerificationStatus.UNPINNED_PACKAGE, unpinnedRes.candidates[0].certStatus)
        }
    }

    @Test
    fun ipLiteralDoesNotMatchDifferentIpBySuffix() {
        var vault = Vault.createEmpty(databaseName = "Test", nowEpochSeconds = now)
        val router = makeEntry(title = "Router", url = "http://192.168.1.1/admin")
        vault = VaultMutator.addEntry(vault, router, nowEpochSeconds = now).also { vault.close() }
        router.close()

        vault.use { v ->
            assertEquals(1, AutofillMatcher.match(v, AutofillQuery(webDomain = "192.168.1.1")).candidates.size)
            assertEquals(0, AutofillMatcher.match(v, AutofillQuery(webDomain = "10.0.1.1")).candidates.size)
        }
    }
}
