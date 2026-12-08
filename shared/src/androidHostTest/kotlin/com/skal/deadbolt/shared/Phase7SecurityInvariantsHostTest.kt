package com.skal.deadbolt.shared

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.crypto.primitives.Argon2Params
import com.skal.deadbolt.core.crypto.primitives.Argon2Variant
import com.skal.deadbolt.core.crypto.totp.TotpAlgorithm
import com.skal.deadbolt.core.generator.strength.PasswordStrengthEvaluator
import com.skal.deadbolt.core.vault.kdbx.KdbxCodec
import com.skal.deadbolt.core.vault.kdbx.KdbxWriteOptions
import com.skal.deadbolt.core.vault.kdbx.VaultCredentials
import com.skal.deadbolt.core.vault.model.FieldValue
import com.skal.deadbolt.core.vault.model.Vault
import com.skal.deadbolt.core.vault.model.VaultAttachment
import com.skal.deadbolt.core.vault.model.VaultEntry
import com.skal.deadbolt.core.vault.model.VaultTimes
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.core.vault.ops.VaultMutator
import com.skal.deadbolt.shared.session.AutofillFillPayload
import com.skal.deadbolt.shared.session.CustomFieldDraft
import com.skal.deadbolt.shared.session.EntryDraft
import com.skal.deadbolt.shared.session.EntrySecretBundle
import com.skal.deadbolt.shared.session.LiveTotpSnapshot
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Release-freeze contract test ensuring no domain or session model ever exposes secret
 * material in `toString()`, that closing a `Vault` wipes every nested secret buffer, and
 * that KDBX 4.1 round-trip crypto remains intact under hardened release rules.
 */
class Phase7SecurityInvariantsHostTest {

    @Test
    fun toStringNeverLeaksSecretMaterialAcrossModelsAndCloseWipesAllBuffers() {
        val canaryPw = "CANARY_SECRET_PASSWORD_991122"
        val canaryOtp = "otpauth://totp/Canary?secret=JBSWY3DPEHPK3PXP"
        val canaryField = "CANARY_PROTECTED_CUSTOM_FIELD_7788"
        val canaryBin = "CANARY_BINARY_ATTACHMENT_BYTES"
        val canaryTotp = "482910"

        val pw = SecretChars.wrapCopy(canaryPw.toCharArray())
        val otp = SecretChars.wrapCopy(canaryOtp.toCharArray())
        val pf = FieldValue.Protected(SecretChars.wrapCopy(canaryField.toCharArray()))
        val att = VaultAttachment(SecretBytes.adopt(canaryBin.encodeToByteArray()))
        val entry = VaultEntry(
            uuid = VaultUuid.random(),
            times = VaultTimes.now(10_000L),
            title = "Canary Entry",
            username = "canary@user",
            password = pw,
            otpUri = otp,
            customFields = mapOf("Pin" to pf)
        )
        val draft = EntryDraft(
            title = "Canary Draft",
            username = "canary@user",
            password = SecretChars.wrapCopy(canaryPw.toCharArray()),
            otpUri = SecretChars.wrapCopy(canaryOtp.toCharArray()),
            customFields = listOf(
                CustomFieldDraft.Protected("Pin", SecretChars.wrapCopy(canaryField.toCharArray()))
            )
        )
        val secretBundle = EntrySecretBundle(
            entryUuid = entry.uuid,
            password = SecretChars.wrapCopy(canaryPw.toCharArray()),
            passwordStrength = PasswordStrengthEvaluator.evaluate(SecretChars.wrapCopy(canaryPw.toCharArray())),
            otpUri = SecretChars.wrapCopy(canaryOtp.toCharArray()),
            protectedCustomFields = mapOf("Pin" to SecretChars.wrapCopy(canaryField.toCharArray())),
            historyPasswords = mapOf(0 to SecretChars.wrapCopy(canaryPw.toCharArray()))
        )
        val liveTotp = LiveTotpSnapshot(
            code = SecretChars.wrapCopy(canaryTotp.toCharArray()),
            digits = 6,
            periodSeconds = 30,
            remainingSeconds = 20,
            algorithm = TotpAlgorithm.SHA1
        )
        val fillPayload = AutofillFillPayload(
            entryUuidHex = entry.uuid.toHyphenatedString(),
            title = "Canary Entry",
            username = "canary@user",
            password = SecretChars.wrapCopy(canaryPw.toCharArray()),
            totpCopiedToClipboard = true
        )

        try {
            val allStrings = listOf(
                pw.toString(),
                otp.toString(),
                pf.toString(),
                att.toString(),
                entry.toString(),
                draft.toString(),
                secretBundle.toString(),
                liveTotp.toString(),
                fillPayload.toString()
            ).joinToString("\n")

            assertFalse(allStrings.contains(canaryPw))
            assertFalse(allStrings.contains(canaryOtp))
            assertFalse(allStrings.contains(canaryField))
            assertFalse(allStrings.contains(canaryBin))
            assertFalse(allStrings.contains(canaryTotp))
        } finally {
            fillPayload.close()
            liveTotp.close()
            secretBundle.close()
            draft.close()
            entry.close()
            att.close()
            assertTrue(pw.isDestroyed)
            assertTrue(otp.isDestroyed)
            assertTrue(att.data.isDestroyed)
        }
    }

    @Test
    fun kdbxRoundTripWithLightweightCryptoPreservesSecretsAndWipesClosedVault() {
        val now = 1_760_000_000L
        val codec = KdbxCodec()
        val fastArgon2 = Argon2Params(
            variant = Argon2Variant.ARGON2_ID,
            memoryKiB = 64,
            iterations = 2,
            parallelism = 1
        )

        var vault = Vault.createEmpty("ReleaseGateVault", nowEpochSeconds = now)
        val entry = VaultEntry(
            uuid = VaultUuid.random(),
            times = VaultTimes.now(now),
            title = "Bank",
            username = "release@deadbolt.local",
            password = SecretChars.wrapCopy("R8_Release_Roundtrip!99".toCharArray()),
            url = "https://bank.example"
        )
        vault = VaultMutator.addEntry(vault, entry, nowEpochSeconds = now).also { vault.close() }
        entry.close()

        val kdbxBytes = VaultCredentials(
            masterPassword = SecretChars.wrapCopy("Master_Passphrase_123!".toCharArray())
        ).use { creds ->
            codec.write(vault, creds, KdbxWriteOptions(kdfParams = fastArgon2))
        }
        vault.close()

        val reopened = VaultCredentials(
            masterPassword = SecretChars.wrapCopy("Master_Passphrase_123!".toCharArray())
        ).use { creds ->
            codec.read(kdbxBytes, creds)
        }

        val reopenedEntry = reopened.rootGroup.findEntry(entry.uuid)!!
        assertEquals("Bank", reopenedEntry.title)
        assertTrue(reopenedEntry.password.useChars { it.concatToString() == "R8_Release_Roundtrip!99" })

        reopened.close()
        assertTrue(reopened.isClosed)
        assertTrue(reopenedEntry.password.isDestroyed)
    }
}
