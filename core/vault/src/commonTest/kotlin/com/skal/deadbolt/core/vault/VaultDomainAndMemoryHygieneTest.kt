package com.skal.deadbolt.core.vault

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.vault.codec.Utf8SecretDecoder
import com.skal.deadbolt.core.vault.codec.VaultBase64
import com.skal.deadbolt.core.vault.model.AndroidAppBinding
import com.skal.deadbolt.core.vault.model.EntryCategory
import com.skal.deadbolt.core.vault.model.FieldValue
import com.skal.deadbolt.core.vault.model.GeneratorHistoryRecord
import com.skal.deadbolt.core.vault.model.Vault
import com.skal.deadbolt.core.vault.model.VaultAttachment
import com.skal.deadbolt.core.vault.model.VaultEntry
import com.skal.deadbolt.core.vault.model.VaultTimes
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.core.vault.ops.VaultMutator
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class VaultDomainAndMemoryHygieneTest {

    @Test
    fun vaultCloseRecursivelyWipesAllSecretsAndBlocksAccess() {
        val rawPassword = charArrayOf('S', 'u', 'p', 'e', 'r', '!', '9')
        val rawOtp = "otpauth://totp/Deadbolt?secret=JBSWY3DPEHPK3PXP".toCharArray()
        val rawCustom = "pin-8821".toCharArray()
        val rawAttachment = byteArrayOf(0x11, 0x22, 0x33, 0x44)
        val rawGenSecret = "gen-secret-xyz".toCharArray()

        val password = SecretChars.adopt(rawPassword)
        val otp = SecretChars.adopt(rawOtp)
        val customProtected = FieldValue.Protected(SecretChars.adopt(rawCustom))
        val attachmentBytes = SecretBytes.adopt(rawAttachment)
        val genSecret = SecretChars.adopt(rawGenSecret)

        val baseVault = Vault.createEmpty(nowEpochSeconds = 1_700_000_000L)
        val entryUuid = VaultUuid.random()
        val entry = VaultEntry(
            uuid = entryUuid,
            times = VaultTimes.now(1_700_000_010L),
            title = "GitHub",
            username = "alice",
            password = password,
            otpUri = otp,
            category = EntryCategory.LOGIN,
            androidBindings = listOf(AndroidAppBinding("com.github.android", "AB:CD:EF")),
            customFields = mapOf("RecoveryPIN" to customProtected, "PublicNote" to FieldValue.Plain("hello")),
            attachmentRefs = mapOf("key.pem" to "0")
        )

        val withEntry = VaultMutator.addEntry(baseVault, entry, nowEpochSeconds = 1_700_000_010L)
        baseVault.close()
        entry.close()

        // Update once to ensure history snapshot also holds independent secret copy
        val updated = VaultMutator.updateEntry(withEntry, entryUuid, nowEpochSeconds = 1_700_000_020L) { cur ->
            cur.deepCopy(password = SecretChars.adopt("NewPass#2".toCharArray()))
        }
        withEntry.close()

        val vaultWithExtras = Vault(
            meta = updated.meta,
            rootGroup = updated.rootGroup.deepCopy(),
            deletedObjects = updated.deletedObjects,
            attachments = mapOf("0" to VaultAttachment(attachmentBytes, isProtected = true)),
            generatorHistory = listOf(
                GeneratorHistoryRecord(
                    id = VaultUuid.random(),
                    createdAtEpochSeconds = 1_700_000_030L,
                    secret = genSecret,
                    mode = "random",
                    entropyBits = 92.5
                )
            )
        )
        updated.close()

        val liveEntry = vaultWithExtras.rootGroup.findEntry(entryUuid)!!
        val livePassword = liveEntry.password
        val liveOtp = liveEntry.otpUri!!
        val liveCustom = liveEntry.customFields["RecoveryPIN"] as FieldValue.Protected
        val liveHistoryPassword = liveEntry.history.single().password

        vaultWithExtras.close()

        assertTrue(vaultWithExtras.isClosed)
        assertFailsWith<IllegalStateException> { vaultWithExtras.rootGroup }
        assertTrue(livePassword.isDestroyed)
        assertTrue(liveOtp.isDestroyed)
        assertTrue(liveCustom.value.isDestroyed)
        assertTrue(liveHistoryPassword.isDestroyed)
        assertTrue(attachmentBytes.isDestroyed)
        assertTrue(genSecret.isDestroyed)

        assertTrue(rawAttachment.all { it == 0.toByte() })
        assertTrue(rawGenSecret.all { it == '\u0000' })
    }

    @Test
    fun mutatorUpdatesHistoryCapRecycleBinRestoreAndPurge() {
        val v0 = Vault.createEmpty(nowEpochSeconds = 1000L)
        val eUuid = VaultUuid.random()
        val e0 = VaultEntry(
            uuid = eUuid,
            times = VaultTimes.now(1000L),
            title = "Bank",
            password = SecretChars.adopt("p0".toCharArray())
        )
        val v1 = VaultMutator.addEntry(v0, e0, nowEpochSeconds = 1000L)
        v0.close()
        e0.close()

        // Perform 25 updates to exceed DEFAULT_HISTORY_MAX_ITEMS (20)
        var current = v1
        for (i in 1..25) {
            val next = VaultMutator.updateEntry(current, eUuid, nowEpochSeconds = 1000L + i) { cur ->
                cur.deepCopy(password = SecretChars.adopt("p$i".toCharArray()))
            }
            current.close()
            current = next
        }

        val afterUpdates = current.rootGroup.findEntry(eUuid)!!
        assertEquals(20, afterUpdates.history.size)
        assertEquals(1025L, afterUpdates.times.lastModificationTime)
        assertEquals("p25", afterUpdates.password.useChars { it.concatToString() })
        // Oldest retained snapshot in 20-item history should be p5 (timestamps 1005..1024)
        assertEquals("p5", afterUpdates.history.first().password.useChars { it.concatToString() })

        // Move to Recycle Bin
        val inBin = VaultMutator.moveToRecycleBin(current, eUuid, nowEpochSeconds = 2000L)
        current.close()
        val binGroup = inBin.rootGroup.findGroup(inBin.meta.recycleBinUuid!!)!!
        assertNotNull(binGroup.entries.firstOrNull { it.uuid == eUuid })
        assertNull(inBin.rootGroup.entries.firstOrNull { it.uuid == eUuid })

        // Restore to root group
        val restored = VaultMutator.restoreFromRecycleBin(inBin, eUuid, nowEpochSeconds = 3000L)
        inBin.close()
        assertNotNull(restored.rootGroup.entries.firstOrNull { it.uuid == eUuid })

        // Permanently delete -> creates tombstone
        val purged = VaultMutator.permanentlyDelete(restored, eUuid, nowEpochSeconds = 4000L)
        restored.close()
        assertNull(purged.rootGroup.findEntry(eUuid))
        assertEquals(1, purged.deletedObjects.size)
        assertEquals(eUuid, purged.deletedObjects.single().uuid)
        assertEquals(4000L, purged.deletedObjects.single().deletionTimeEpochSeconds)
        purged.close()
    }

    @Test
    fun mutatorPrunesGeneratorHistoryByAgeAndCount() {
        var vault = Vault.createEmpty(nowEpochSeconds = 10_000_000L)
        val now = 10_000_000L
        val tooOldTs = now - VaultMutator.GENERATOR_HISTORY_MAX_AGE_SECONDS - 10L

        val oldRecord = GeneratorHistoryRecord(
            id = VaultUuid.random(),
            createdAtEpochSeconds = tooOldTs,
            secret = SecretChars.adopt("stale-secret".toCharArray()),
            mode = "random",
            entropyBits = 80.0
        )
        val afterOldPrune = VaultMutator.appendGeneratorHistory(vault, oldRecord, now)
        oldRecord.close()
        vault.close()
        vault = afterOldPrune
        assertTrue(vault.generatorHistory.isEmpty())

        for (i in 1..25) {
            val rec = GeneratorHistoryRecord(
                id = VaultUuid.random(),
                createdAtEpochSeconds = now - 100L + i,
                secret = SecretChars.adopt("sec-$i".toCharArray()),
                mode = "passphrase",
                entropyBits = 75.0
            )
            val next = VaultMutator.appendGeneratorHistory(vault, rec, now)
            rec.close()
            vault.close()
            vault = next
        }

        assertEquals(VaultMutator.GENERATOR_HISTORY_MAX_ITEMS, vault.generatorHistory.size)
        assertEquals("sec-25", vault.generatorHistory.first().secret.useChars { it.concatToString() })
        assertEquals("sec-6", vault.generatorHistory.last().secret.useChars { it.concatToString() })
        vault.close()
    }

    @Test
    fun base64AndUtf8SecretDecoderRoundTripUnicodeAndSurrogatePairs() {
        val sample = "Abc123!@#éñ—தமிழ்🔐🚀"
        val chars = sample.toCharArray()
        SecretChars.adopt(chars).use { secret ->
            secret.toUtf8SecretBytes().use { utf8 ->
                utf8.useBytes { raw ->
                    val b64 = VaultBase64.encode(raw)
                    val decodedBytes = VaultBase64.decode(b64)
                    assertContentEquals(raw, decodedBytes)
                    Utf8SecretDecoder.decodeToSecretChars(decodedBytes).use { restored ->
                        assertEquals(secret, restored)
                        assertEquals(sample, restored.useChars { it.concatToString() })
                    }
                    decodedBytes.fill(0)
                }
            }
        }

        // Invalid UTF-8 sequences should be replaced with U+FFFD cleanly without throwing
        val malformed = byteArrayOf(0xFF.toByte(), 0x41, 0xC3.toByte(), 0x28)
        Utf8SecretDecoder.decodeToSecretChars(malformed).use { decoded ->
            assertEquals("\uFFFDA\uFFFD(", decoded.useChars { it.concatToString() })
        }
    }

    @Test
    fun vaultUuidIsUniqueAndRoundTripsFormats() {
        val a = VaultUuid.random()
        val b = VaultUuid.random()
        assertNotEquals(a, b)
        assertFalse(a.isZero())
        assertTrue(VaultUuid.ZERO.isZero())
        assertEquals(a, VaultUuid.fromBase64(a.toBase64()))
        assertEquals(a, VaultUuid.fromHex(a.toHexString()))
        assertEquals(a, VaultUuid.fromHex(a.toHyphenatedString()))
    }
}
