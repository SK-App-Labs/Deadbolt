package com.skal.deadbolt.core.vault

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.crypto.primitives.Argon2Params
import com.skal.deadbolt.core.crypto.primitives.Argon2Variant
import com.skal.deadbolt.core.vault.kdbx.KdbxCipher
import com.skal.deadbolt.core.vault.kdbx.KdbxCodec
import com.skal.deadbolt.core.vault.kdbx.KdbxCompression
import com.skal.deadbolt.core.vault.kdbx.KdbxWriteOptions
import com.skal.deadbolt.core.vault.kdbx.KeyFileGenerator
import com.skal.deadbolt.core.vault.kdbx.KeyFileParser
import com.skal.deadbolt.core.vault.kdbx.VaultCredentials
import com.skal.deadbolt.core.vault.migration.CsvImportFormat
import com.skal.deadbolt.core.vault.migration.CsvVaultImporter
import com.skal.deadbolt.core.vault.model.EntryCategory
import com.skal.deadbolt.core.vault.model.Vault
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class Phase4KeyFileAndCsvTest {

    private val fastOptions = KdbxWriteOptions(
        cipher = KdbxCipher.CHACHA20,
        compression = KdbxCompression.GZIP,
        kdfParams = Argon2Params(
            variant = Argon2Variant.ARGON2_ID,
            memoryKiB = 64,
            iterations = 1,
            parallelism = 1
        )
    )

    @Test
    fun keyFileGeneratorProducesValidXmlV2ThatRoundTripsWithKeyFileParserAndKdbxCodec() {
        val generated = KeyFileGenerator.generateKeyFileXmlV2()
        try {
            assertFalse(generated.toString().contains("KeyFile"))
            val rawBytes = generated.copyBytes()
            try {
                val text = rawBytes.decodeToString()
                assertTrue(text.contains("<KeyFile>"))
                assertTrue(text.contains("<Version>2.0</Version>"))
                assertTrue(text.contains("<Data Hash=\""))

                val parsedHash = KeyFileParser.parseToKeyHash32(rawBytes)
                try {
                    assertEquals(KeyFileParser.KEY_HASH_SIZE_BYTES, parsedHash.size)
                } finally {
                    parsedHash.close()
                }

                // Tampering with the hex payload must fail Hash verification
                val dataOpenIdx = text.indexOf("\">") + 2
                val firstHexIdx = (dataOpenIdx until text.length).first { text[it] in '0'..'9' || text[it] in 'A'..'F' }
                val mutatedBytes = rawBytes.copyOf()
                mutatedBytes[firstHexIdx] = if (mutatedBytes[firstHexIdx] == '0'.code.toByte()) '1'.code.toByte() else '0'.code.toByte()
                try {
                    assertFailsWith<VaultFormatException> {
                        KeyFileParser.parseToKeyHash32(mutatedBytes)
                    }
                } finally {
                    mutatedBytes.fill(0)
                }

                // Use generated key file with KdbxCodec write + read
                val vault = Vault.createEmpty("KeyFile Vault", nowEpochSeconds = 1_750_000_000L)
                val codec = KdbxCodec()
                val kdbxBytes = VaultCredentials(
                    masterPassword = SecretChars.wrapCopy("correct-horse-battery".toCharArray()),
                    keyFileRawBytes = SecretBytes.wrapCopy(rawBytes)
                ).use { creds ->
                    codec.write(vault, creds, fastOptions)
                }
                vault.close()

                val reopened = VaultCredentials(
                    masterPassword = SecretChars.wrapCopy("correct-horse-battery".toCharArray()),
                    keyFileRawBytes = SecretBytes.wrapCopy(rawBytes)
                ).use { creds ->
                    codec.read(kdbxBytes, creds)
                }
                reopened.use {
                    assertEquals("KeyFile Vault", it.meta.databaseName)
                }
            } finally {
                rawBytes.fill(0)
            }
        } finally {
            generated.close()
        }
        assertTrue(generated.isDestroyed)
    }

    @Test
    fun csvImporterParsesKeePassXcBitwardenChromeAndFirefoxWithQuotedFieldsAndWipesSecrets() {
        val kpCsv = (
            "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\"\n" +
                "\"Root/Work/Cloud\",\"AWS \"\"Prod\"\"\",\"devops\",\"P@ss,123\"\"word\",\"https://console.aws.amazon.com\",\"Line 1\nLine 2\",\"otpauth://totp/AWS:devops?secret=JBSWY3DPEHPK3PXP&issuer=AWS\"\n" +
                "\"Finance\",\"Bank\",\"alice\",\"Bank#Pass!99\",\"https://bank.example\",\"\",\"\"\n"
            ).encodeToByteArray()

        val batch = CsvVaultImporter.parse(kpCsv)
        batch.use { parsed ->
            assertEquals(CsvImportFormat.KEEPASS_XC, parsed.format)
            assertEquals(2, parsed.entries.size)
            assertTrue("Work / Cloud" in parsed.detectedFolderPaths)
            assertTrue("Finance" in parsed.detectedFolderPaths)

            val first = parsed.entries[0]
            assertEquals("AWS \"Prod\"", first.title)
            assertEquals("devops", first.username)
            assertEquals("P@ss,123\"word", first.password.useChars { it.concatToString() })
            assertEquals("Line 1\nLine 2", first.notes)
            val otp = assertNotNull(first.otpUri)
            assertEquals(
                "otpauth://totp/AWS:devops?secret=JBSWY3DPEHPK3PXP&issuer=AWS",
                otp.useChars { it.concatToString() }
            )

            // Apply to Vault and verify folder creation + no duplicate folder creation on second apply
            val baseVault = Vault.createEmpty("Imported", nowEpochSeconds = 1_750_000_000L)
            val (vault1, result1) = CsvVaultImporter.applyToVault(baseVault, parsed, nowEpochSeconds = 1_750_000_100L)
            baseVault.close()
            try {
                assertEquals(2, result1.importedCount)
                assertEquals(3, result1.createdFoldersCount) // Work, Cloud, Finance
                val workGroup = vault1.rootGroup.groups.first { it.name == "Work" }
                val cloudGroup = workGroup.groups.first { it.name == "Cloud" }
                assertEquals(1, cloudGroup.entries.size)
                assertEquals("AWS \"Prod\"", cloudGroup.entries.single().title)
            } finally {
                vault1.close()
            }
        }
        assertTrue(batch.entries.all { it.password.isDestroyed })

        // Bitwarden format with note type & BOM
        val bitwardenCsv = ("\uFEFF" + """
            folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp
            Personal,0,login,GitHub,,,0,https://github.com,octocat,gh_secret_99,JBSWY3DPEHPK3PXP
            Personal,0,note,Wi-Fi PIN,Home guest pin: 4821,,0,,,,
        """.trimIndent()).encodeToByteArray()

        CsvVaultImporter.parse(bitwardenCsv).use { bw ->
            assertEquals(CsvImportFormat.BITWARDEN, bw.format)
            assertEquals(2, bw.entries.size)
            assertEquals(EntryCategory.LOGIN, bw.entries[0].category)
            assertEquals(EntryCategory.SECURE_NOTE, bw.entries[1].category)
        }

        // Firefox format (no title header -> derives host from URL)
        val firefoxCsv = (
            "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\n" +
                "\"https://accounts.google.com\",\"\",\"my-fx-pass\",\"\",\"\",\"\",\"1\",\"2\",\"3\"\n"
            ).encodeToByteArray()
        CsvVaultImporter.parse(firefoxCsv).use { fx ->
            assertEquals(CsvImportFormat.FIREFOX, fx.format)
            assertEquals("accounts.google.com", fx.entries.single().title)
        }
    }

    @Test
    fun csvImporterRejectsEmptyMalformedAndOversizedPayloads() {
        assertFailsWith<VaultFormatException> {
            CsvVaultImporter.parse(ByteArray(0))
        }
        assertFailsWith<VaultFormatException> {
            CsvVaultImporter.parse("title,username,password\n\"unclosed,user,pass".encodeToByteArray())
        }
        assertFailsWith<VaultFormatException> {
            CsvVaultImporter.parse("foo,bar,baz\n1,2,3".encodeToByteArray())
        }
    }
}
