package com.skal.deadbolt.core.vault

import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.vault.autofill.ExtensionKdfCheck
import com.skal.deadbolt.core.vault.autofill.QuickTypeIdentityExtractor
import com.skal.deadbolt.core.vault.autofill.VaultExtensionGuard
import com.skal.deadbolt.core.vault.model.EntryCategory
import com.skal.deadbolt.core.vault.model.Vault
import com.skal.deadbolt.core.vault.model.VaultEntry
import com.skal.deadbolt.core.vault.model.VaultTimes
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.core.vault.ops.VaultMutator
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs

class Phase6AutoFillMetadataTest {

    private val now = 1_700_000_000L

    private fun makeEntry(
        title: String,
        username: String,
        password: String,
        url: String
    ): VaultEntry = VaultEntry(
        uuid = VaultUuid.random(),
        times = VaultTimes.now(now),
        title = title,
        username = username,
        password = SecretChars.wrapCopy(password.toCharArray()),
        url = url,
        category = EntryCategory.LOGIN
    )

    @Test
    fun quickTypeExtractorExtractsOnlyActiveDomainAndUsernameWithoutSecrets() {
        var vault = Vault.createEmpty("AutoFillTest", nowEpochSeconds = now)
        val github = makeEntry("GitHub", "alice@example.com", "s3cr3t-gh!", "https://github.com/login")
        val noPass = makeEntry("NoPass", "bob@example.com", "", "https://example.org")
        val trashed = makeEntry("TrashedBank", "carol@bank.example", "bank-secret", "https://bank.example/signin")

        vault = VaultMutator.addEntry(vault, github, nowEpochSeconds = now).also { vault.close() }
        vault = VaultMutator.addEntry(vault, noPass, nowEpochSeconds = now + 10).also { vault.close() }
        vault = VaultMutator.addEntry(vault, trashed, nowEpochSeconds = now + 20).also { vault.close() }
        vault = VaultMutator.moveToRecycleBin(vault, trashed.uuid, nowEpochSeconds = now + 30).also { vault.close() }

        github.close()
        noPass.close()
        trashed.close()

        vault.use { v ->
            val identities = QuickTypeIdentityExtractor.extract(v)
            assertEquals(1, identities.size)
            assertEquals("github.com", identities.single().domain)
            assertEquals("alice@example.com", identities.single().username)
            assertFalse(identities.toString().contains("s3cr3t-gh!"))
            assertFalse(identities.toString().contains("bank-secret"))
        }
    }

    @Test
    fun extensionKdfGuardrailRejectsMalformedHeader() {
        val invalid = VaultExtensionGuard.inspectHeaderForExtension("not-a-kdbx-file".encodeToByteArray())
        assertIs<ExtensionKdfCheck.InvalidHeader>(invalid)
    }
}
