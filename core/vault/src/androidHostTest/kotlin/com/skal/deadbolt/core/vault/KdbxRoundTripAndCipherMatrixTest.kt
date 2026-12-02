package com.skal.deadbolt.core.vault

import com.skal.deadbolt.core.crypto.envelope.SecretKey128
import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.crypto.primitives.Argon2Params
import com.skal.deadbolt.core.crypto.primitives.Argon2Variant
import com.skal.deadbolt.core.crypto.primitives.platformDigestProvider
import com.skal.deadbolt.core.vault.codec.XmlElement
import com.skal.deadbolt.core.vault.kdbx.KdbxCipher
import com.skal.deadbolt.core.vault.kdbx.KdbxCodec
import com.skal.deadbolt.core.vault.kdbx.KdbxCompression
import com.skal.deadbolt.core.vault.kdbx.KdbxWriteOptions
import com.skal.deadbolt.core.vault.kdbx.VaultCredentials
import com.skal.deadbolt.core.vault.model.AndroidAppBinding
import com.skal.deadbolt.core.vault.model.DeletedObject
import com.skal.deadbolt.core.vault.model.EntryCategory
import com.skal.deadbolt.core.vault.model.FieldValue
import com.skal.deadbolt.core.vault.model.GeneratorHistoryRecord
import com.skal.deadbolt.core.vault.model.Vault
import com.skal.deadbolt.core.vault.model.VaultAttachment
import com.skal.deadbolt.core.vault.model.VaultEntry
import com.skal.deadbolt.core.vault.model.VaultGroup
import com.skal.deadbolt.core.vault.model.VaultMeta
import com.skal.deadbolt.core.vault.model.VaultTimes
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.core.vault.ops.VaultMutator
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class KdbxRoundTripAndCipherMatrixTest {

    private val codec = KdbxCodec()

    private fun buildRichVault(): Vault {
        val now = 1_772_345_678L
        val rootUuid = VaultUuid.random()
        val subGroupUuid = VaultUuid.random()
        val binUuid = VaultUuid.random()
        val entry1Uuid = VaultUuid.random()
        val entry2Uuid = VaultUuid.random()
        val delUuid = VaultUuid.random()
        val genId = VaultUuid.random()

        val entry1 = VaultEntry(
            uuid = entry1Uuid,
            iconId = 12,
            tags = listOf("work", "ssh"),
            times = VaultTimes.now(now),
            title = "Corp SSH & Portal",
            username = "alice@corp.local",
            password = SecretChars.adopt("Tr0ub4dor&3-தமிழ்🔐".toCharArray()),
            url = "https://portal.corp.local/login?a=1&b=2",
            notes = "Line 1 <xml> & \"quotes\"\nLine 2",
            otpUri = SecretChars.adopt("otpauth://totp/Corp:alice?secret=JBSWY3DPEHPK3PXP".toCharArray()),
            category = EntryCategory.LOGIN,
            androidBindings = listOf(
                AndroidAppBinding("com.corp.portal", "AA:BB:CC:DD"),
                AndroidAppBinding("com.corp.vpn")
            ),
            customFields = mapOf(
                "PIN" to FieldValue.Protected(SecretChars.adopt("994411".toCharArray())),
                "Region" to FieldValue.Plain("eu-west-1")
            ),
            attachmentRefs = mapOf("id_ed25519.pub" to "0"),
            customData = mapOf("CustomPluginKey" to "plugin-val"),
            preservedXmlChildren = listOf(XmlElement("AutoType", children = listOf(XmlElement("Enabled", text = "True"))))
        )

        val entry2 = VaultEntry(
            uuid = entry2Uuid,
            times = VaultTimes.now(now + 5),
            title = "Backup Card",
            username = "Alice",
            password = SecretChars.adopt("4111-xxxx-9999".toCharArray()),
            category = EntryCategory.CARD
        )

        val subGroup = VaultGroup(
            uuid = subGroupUuid,
            name = "Engineering",
            notes = "Team credentials",
            entries = listOf(entry1),
            times = VaultTimes.now(now),
            preservedXmlChildren = listOf(XmlElement("IsExpanded", text = "True"))
        )
        val binGroup = VaultGroup(
            uuid = binUuid,
            name = "Recycle Bin",
            iconId = VaultGroup.RECYCLE_BIN_ICON_ID,
            times = VaultTimes.now(now)
        )
        val rootGroup = VaultGroup(
            uuid = rootUuid,
            name = "Deadbolt Test Vault",
            groups = listOf(subGroup, binGroup),
            entries = listOf(entry2),
            times = VaultTimes.now(now)
        )

        val meta = VaultMeta(
            databaseName = "Deadbolt Test Vault",
            databaseDescription = "Full KDBX 4.1 matrix",
            recycleBinEnabled = true,
            recycleBinUuid = binUuid,
            customData = mapOf("MetaFlag" to "enabled"),
            preservedXmlChildren = listOf(XmlElement("DefaultUserName", text = "alice"))
        )

        val base = Vault(
            meta = meta,
            rootGroup = rootGroup,
            deletedObjects = listOf(DeletedObject(delUuid, now - 100L)),
            attachments = mapOf(
                "0" to VaultAttachment(
                    data = SecretBytes.adopt("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5".encodeToByteArray()),
                    isProtected = true
                )
            ),
            generatorHistory = listOf(
                GeneratorHistoryRecord(
                    id = genId,
                    createdAtEpochSeconds = now,
                    secret = SecretChars.adopt("gen-pass-!99".toCharArray()),
                    mode = "random",
                    entropyBits = 88.4
                )
            ),
            publicCustomData = mapOf("Deadbolt.Profile" to byteArrayOf(1, 2, 3, 4))
        )

        // Add one entry update to exercise <History><Entry> protected stream encryption/decryption
        val withHistory = VaultMutator.updateEntry(base, entry1Uuid, nowEpochSeconds = now + 20L) { cur ->
            cur.deepCopy(password = SecretChars.adopt("Updated-Tr0ub4dor&4-🔐".toCharArray()))
        }
        base.close()
        return withHistory
    }

    private fun makeXmlV2KeyFile(rawKey: ByteArray): ByteArray {
        val hex = rawKey.joinToString("") { b ->
            val v = b.toInt() and 0xFF
            "${"0123456789abcdef"[v ushr 4]}${"0123456789abcdef"[v and 0x0F]}"
        }
        val hashPrefix = platformDigestProvider().sha256(rawKey).copyOf(4).joinToString("") { b ->
            val v = b.toInt() and 0xFF
            "${"0123456789abcdef"[v ushr 4]}${"0123456789abcdef"[v and 0x0F]}"
        }
        return """
            <?xml version="1.0" encoding="utf-8"?>
            <KeyFile>
              <Meta><Version>2.0</Version></Meta>
              <Key><Data Hash="$hashPrefix">$hex</Data></Key>
            </KeyFile>
        """.trimIndent().encodeToByteArray()
    }

    @Test
    fun roundTripMatrixAcrossCiphersCompressionArgon2VariantsAndCredentialCombos() {
        val ciphers = listOf(KdbxCipher.CHACHA20, KdbxCipher.AES_256_CBC)
        val compressions = listOf(KdbxCompression.GZIP, KdbxCompression.NONE)
        val variants = listOf(Argon2Variant.ARGON2_ID, Argon2Variant.ARGON2_D)

        val keyFileBytes = makeXmlV2KeyFile(ByteArray(32) { (it + 10).toByte() })
        val secretKey128 = SecretKey128.generate()

        try {
            for (cipher in ciphers) {
                for (compression in compressions) {
                    for (variant in variants) {
                        val creds = VaultCredentials(
                            masterPassword = SecretChars.adopt("MasterPass#2026!".toCharArray()),
                            keyFileRawBytes = if (cipher == KdbxCipher.CHACHA20) SecretBytes.wrapCopy(keyFileBytes) else null,
                            secretKey128 = if (variant == Argon2Variant.ARGON2_ID) SecretBytes.adopt(secretKey128.copyBytes()) else null
                        )
                        val kdfParams = Argon2Params(
                            variant = variant,
                            memoryKiB = 64,
                            iterations = 1,
                            parallelism = 1
                        )
                        val source = buildRichVault()
                        try {
                            val kdbxBytes = codec.write(
                                vault = source,
                                credentials = creds,
                                options = KdbxWriteOptions(
                                    cipher = cipher,
                                    compression = compression,
                                    kdfParams = kdfParams
                                )
                            )

                            val metaOnly = codec.verifyContainerIntegrity(kdbxBytes, creds)
                            assertEquals(4, metaOnly.formatVersionMajor)
                            assertEquals(1, metaOnly.formatVersionMinor)
                            assertEquals(cipher, metaOnly.cipher)
                            assertEquals(compression, metaOnly.compression)
                            assertEquals(kdfParams, metaOnly.kdfParams)

                            val readResult = codec.readWithMetadata(kdbxBytes, creds)
                            readResult.vault.use { restored ->
                                assertEquals(source.meta.databaseName, restored.meta.databaseName)
                                assertEquals(source.meta.databaseDescription, restored.meta.databaseDescription)
                                assertEquals(source.meta.recycleBinUuid, restored.meta.recycleBinUuid)
                                assertEquals(source.meta.customData, restored.meta.customData)
                                assertEquals(source.meta.preservedXmlChildren, restored.meta.preservedXmlChildren)
                                assertEquals(source.deletedObjects, restored.deletedObjects)
                                assertContentEquals(
                                    source.publicCustomData["Deadbolt.Profile"],
                                    restored.publicCustomData["Deadbolt.Profile"]
                                )

                                val srcEntries = source.rootGroup.allEntriesWithParent().associate { it.second.uuid to it.second }
                                val dstEntries = restored.rootGroup.allEntriesWithParent().associate { it.second.uuid to it.second }
                                assertEquals(srcEntries.keys, dstEntries.keys)

                                for ((uuid, srcEntry) in srcEntries) {
                                    val dstEntry = dstEntries[uuid]!!
                                    assertTrue(srcEntry.contentEquals(dstEntry))
                                    assertEquals(srcEntry.customData, dstEntry.customData)
                                    assertEquals(srcEntry.preservedXmlChildren, dstEntry.preservedXmlChildren)
                                    assertEquals(srcEntry.history.size, dstEntry.history.size)
                                    srcEntry.history.zip(dstEntry.history).forEach { (sh, dh) ->
                                        assertTrue(sh.contentEquals(dh))
                                    }
                                }

                                assertEquals(source.attachments.size, restored.attachments.size)
                                assertEquals(source.attachments["0"], restored.attachments["0"])
                                assertEquals(source.generatorHistory, restored.generatorHistory)

                                val subGroup = restored.rootGroup.groups.first { it.name == "Engineering" }
                                assertNotNull(subGroup.preservedXmlChildren.firstOrNull { it.name == "IsExpanded" })
                            }
                        } finally {
                            source.close()
                            creds.close()
                        }
                    }
                }
            }
        } finally {
            secretKey128.close()
            keyFileBytes.fill(0)
        }
    }
}
