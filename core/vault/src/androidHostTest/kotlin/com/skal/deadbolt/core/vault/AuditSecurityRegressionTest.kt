package com.skal.deadbolt.core.vault

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.crypto.primitives.Argon2Params
import com.skal.deadbolt.core.crypto.primitives.Argon2Variant
import com.skal.deadbolt.core.crypto.primitives.platformDigestProvider
import com.skal.deadbolt.core.vault.codec.LittleEndianWriter
import com.skal.deadbolt.core.vault.codec.VaultBase64
import com.skal.deadbolt.core.vault.kdbx.ChaCha20InnerStream
import com.skal.deadbolt.core.vault.kdbx.KdbxCipher
import com.skal.deadbolt.core.vault.kdbx.KdbxCodec
import com.skal.deadbolt.core.vault.kdbx.KdbxCompression
import com.skal.deadbolt.core.vault.kdbx.KdbxConstants
import com.skal.deadbolt.core.vault.kdbx.KdbxWriteOptions
import com.skal.deadbolt.core.vault.kdbx.KdbxXmlMapper
import com.skal.deadbolt.core.vault.kdbx.KeyFileParser
import com.skal.deadbolt.core.vault.kdbx.VariantDictionary
import com.skal.deadbolt.core.vault.kdbx.VaultCredentials
import com.skal.deadbolt.core.vault.merge.VaultMerger
import com.skal.deadbolt.core.vault.model.EntryCategory
import com.skal.deadbolt.core.vault.model.GeneratorHistoryRecord
import com.skal.deadbolt.core.vault.model.Vault
import com.skal.deadbolt.core.vault.model.VaultEntry
import com.skal.deadbolt.core.vault.model.VaultTimes
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.core.vault.ops.VaultMutator
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class AuditSecurityRegressionTest {

    private val codec = KdbxCodec()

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
    fun kdbxRejectsExcessiveArgon2ParametersToPreventOomDos() {
        val vault = Vault.createEmpty("Test", nowEpochSeconds = 1_750_000_000L)
        val validBytes = VaultCredentials(masterPassword = SecretChars.wrapCopy("pw".toCharArray())).use { creds ->
            codec.write(vault, creds, fastOptions)
        }
        vault.close()
        assertTrue(validBytes.isNotEmpty())

        // 1 GiB memory > 256 MiB limit must be rejected by inspectHeader
        val memDict = VariantDictionary().apply {
            putBytes(KdbxConstants.KDF_KEY_UUID, KdbxConstants.KDF_ARGON2ID_UUID.toByteArray())
            putBytes(KdbxConstants.KDF_KEY_SALT, ByteArray(32) { 0x42 })
            putUInt32(KdbxConstants.KDF_KEY_PARALLELISM, 1u)
            putUInt64(KdbxConstants.KDF_KEY_MEMORY_BYTES, 1_073_741_824UL)
            putUInt64(KdbxConstants.KDF_KEY_ITERATIONS, 3UL)
            putUInt32(KdbxConstants.KDF_KEY_VERSION, KdbxConstants.ARGON2_VERSION_13)
        }
        assertFailsWith<VaultFormatException> {
            codec.inspectHeader(buildMinimalHeaderWithKdf(memDict.serialize()))
        }

        // Excessive iterations > MAX_ARGON2_ITERATIONS must be rejected
        val iterDict = VariantDictionary().apply {
            putBytes(KdbxConstants.KDF_KEY_UUID, KdbxConstants.KDF_ARGON2ID_UUID.toByteArray())
            putBytes(KdbxConstants.KDF_KEY_SALT, ByteArray(32) { 0x42 })
            putUInt32(KdbxConstants.KDF_KEY_PARALLELISM, 1u)
            putUInt64(KdbxConstants.KDF_KEY_MEMORY_BYTES, 64UL * 1024UL)
            putUInt64(KdbxConstants.KDF_KEY_ITERATIONS, (KdbxCodec.MAX_ARGON2_ITERATIONS + 1).toULong())
            putUInt32(KdbxConstants.KDF_KEY_VERSION, KdbxConstants.ARGON2_VERSION_13)
        }
        assertFailsWith<VaultFormatException> {
            codec.inspectHeader(buildMinimalHeaderWithKdf(iterDict.serialize()))
        }

        // Excessive parallelism > MAX_ARGON2_PARALLELISM must be rejected
        val parDict = VariantDictionary().apply {
            putBytes(KdbxConstants.KDF_KEY_UUID, KdbxConstants.KDF_ARGON2ID_UUID.toByteArray())
            putBytes(KdbxConstants.KDF_KEY_SALT, ByteArray(32) { 0x42 })
            putUInt32(KdbxConstants.KDF_KEY_PARALLELISM, (KdbxCodec.MAX_ARGON2_PARALLELISM + 1).toUInt())
            putUInt64(KdbxConstants.KDF_KEY_MEMORY_BYTES, 64UL * 1024UL)
            putUInt64(KdbxConstants.KDF_KEY_ITERATIONS, 1UL)
            putUInt32(KdbxConstants.KDF_KEY_VERSION, KdbxConstants.ARGON2_VERSION_13)
        }
        assertFailsWith<VaultFormatException> {
            codec.inspectHeader(buildMinimalHeaderWithKdf(parDict.serialize()))
        }
    }

    @Test
    fun argon2Version10RoundTripsAccurately() {
        val v10Options = fastOptions.copy(
            kdfParams = Argon2Params(
                variant = Argon2Variant.ARGON2_ID,
                memoryKiB = 64,
                iterations = 1,
                parallelism = 1,
                version = Argon2Params.VERSION_10
            )
        )
        val vault = Vault.createEmpty("LegacyV10", nowEpochSeconds = 1_750_000_000L)
        val bytes = VaultCredentials(masterPassword = SecretChars.wrapCopy("v10-pass".toCharArray())).use { creds ->
            codec.write(vault, creds, v10Options)
        }
        vault.close()

        val result = VaultCredentials(masterPassword = SecretChars.wrapCopy("v10-pass".toCharArray())).use { creds ->
            codec.readWithMetadata(bytes, creds)
        }
        try {
            assertEquals(Argon2Params.VERSION_10, result.metadata.kdfParams.version)
            assertEquals("LegacyV10", result.vault.meta.databaseName)
        } finally {
            result.vault.close()
        }
    }

    @Test
    fun generatorHistorySecretsAreEncryptedByInnerStreamNotPlaintextInXml() {
        val rawSecretText = "UltraSecretGeneratedPass#9988"
        val rec = GeneratorHistoryRecord(
            id = VaultUuid.random(),
            createdAtEpochSeconds = 1_750_000_000L,
            secret = SecretChars.wrapCopy(rawSecretText.toCharArray()),
            mode = "RANDOM_PASSWORD",
            entropyBits = 128.0
        )
        val base = Vault.createEmpty("HistTest", nowEpochSeconds = 1_750_000_000L)
        val withHist = VaultMutator.appendGeneratorHistory(base, rec, nowEpochSeconds = 1_750_000_000L)
        base.close()
        rec.close()

        val streamKey = SecretBytes.wrapCopy(ByteArray(64) { (it + 7).toByte() })
        val xmlBytes = ChaCha20InnerStream.fromStreamKey(streamKey).use { inner ->
            KdbxXmlMapper.serialize(withHist, inner)
        }
        val xmlString = xmlBytes.decodeToString()
        val rawB64 = VaultBase64.encode(rawSecretText.encodeToByteArray())
        assertFalse(xmlString.contains(rawSecretText), "Plaintext generated secret must never appear in XML")
        assertFalse(xmlString.contains(rawB64), "Unencrypted Base64 generated secret must never appear in XML")

        val decoded = ChaCha20InnerStream.fromStreamKey(streamKey).use { inner ->
            KdbxXmlMapper.deserialize(xmlString, inner, emptyMap(), emptyMap())
        }
        try {
            assertEquals(1, decoded.generatorHistory.size)
            val roundTripped = decoded.generatorHistory.single().secret.useChars { it.concatToString() }
            assertEquals(rawSecretText, roundTripped)
        } finally {
            decoded.close()
            withHist.close()
            streamKey.close()
        }
    }

    @Test
    fun vaultMergerPropagatesRecycleBinSoftDeleteWhenEntryContentUnchanged() {
        val entryId = VaultUuid.random()
        val initial = Vault.createEmpty("SyncVault", nowEpochSeconds = 1_000L)
        val entry = VaultEntry(
            uuid = entryId,
            times = VaultTimes.now(1_000L),
            title = "Email",
            username = "alice@example.com",
            password = SecretChars.wrapCopy("Pass123!".toCharArray()),
            category = EntryCategory.LOGIN
        )
        val local = VaultMutator.addEntry(initial, entry, nowEpochSeconds = 1_000L)
        initial.close()
        entry.close()

        // Device B moves the entry to Recycle Bin at t=2_000 without editing fields
        val remote = VaultMutator.moveToRecycleBin(local, entryId, nowEpochSeconds = 2_000L)
        try {
            val diff = VaultMerger.diff(local, remote)
            assertTrue(
                entryId in diff.fastForwardUpdates,
                "Recycle Bin soft-delete with newer timestamp must be detected as a fast-forward update"
            )
            val mergeResult = VaultMerger.applyMerge(local, remote, nowEpochSeconds = 2_100L)
            try {
                val rbUuid = mergeResult.mergedVault.meta.recycleBinUuid
                val rbGroup = rbUuid?.let { mergeResult.mergedVault.rootGroup.findGroup(it) }
                assertTrue(
                    rbGroup?.findEntry(entryId) != null,
                    "Merged vault must place soft-deleted entry inside Recycle Bin"
                )
            } finally {
                mergeResult.mergedVault.close()
            }
        } finally {
            local.close()
            remote.close()
        }
    }

    @Test
    fun generatorHistoryDoesNotShiftRootInnerStreamKeystreamForKeePassXcInterop() {
        val entryId = VaultUuid.random()
        val entryPassword = "RootEntrySecret#42"
        val base = Vault.createEmpty("InteropVault", nowEpochSeconds = 1_750_000_000L)
        val entry = VaultEntry(
            uuid = entryId,
            times = VaultTimes.now(1_750_000_000L),
            title = "InteropEntry",
            username = "user@example.com",
            password = SecretChars.wrapCopy(entryPassword.toCharArray()),
            category = EntryCategory.LOGIN
        )
        val withEntry = VaultMutator.addEntry(base, entry, nowEpochSeconds = 1_750_000_000L)
        base.close()
        entry.close()

        val rec = GeneratorHistoryRecord(
            id = VaultUuid.random(),
            createdAtEpochSeconds = 1_750_000_100L,
            secret = SecretChars.wrapCopy("HistoryItem#99".toCharArray()),
            mode = "RANDOM_PASSWORD",
            entropyBits = 128.0
        )
        val withHist = VaultMutator.appendGeneratorHistory(withEntry, rec, nowEpochSeconds = 1_750_000_100L)
        withEntry.close()
        rec.close()

        val streamKey = SecretBytes.wrapCopy(ByteArray(64) { (it + 11).toByte() })
        val xmlBytes = ChaCha20InnerStream.fromStreamKey(streamKey).use { inner ->
            KdbxXmlMapper.serialize(withHist, inner)
        }
        val xmlString = xmlBytes.decodeToString()

        // Simulate a standard KDBX 4.1 client (KeePassXC / KeePassDX) that consumes ChaCha20
        // keystream starting at offset 0 on <Root> and ignores <Meta><CustomData>.
        val valueTagMatch = Regex("""<Key>Password</Key>\s*<Value Protected="True">([^<]+)</Value>""")
            .find(xmlString)
        assertTrue(valueTagMatch != null, "Expected protected Password element in XML")
        val cipherBytes = VaultBase64.decode(valueTagMatch.groupValues[1])
        val plainFromOffsetZero = ChaCha20InnerStream.fromStreamKey(streamKey).use { rootOnlyInner ->
            rootOnlyInner.process(cipherBytes).decodeToString()
        }
        assertEquals(
            entryPassword,
            plainFromOffsetZero,
            "Protected <Root> fields must decrypt at ChaCha20 offset 0 even when generator history is present"
        )

        // Simulate an external KDBX client re-saving the file with a new InnerRandomStreamKey while
        // preserving <Meta><CustomData> verbatim: Deadbolt must still unlock and skip stale history.
        val newStreamKey = SecretBytes.wrapCopy(ByteArray(64) { (it + 99).toByte() })
        val reencryptedRootXml = run {
            val freshRootBytes = ChaCha20InnerStream.fromStreamKey(newStreamKey).use { newInner ->
                newInner.process(entryPassword.encodeToByteArray())
            }
            val newB64 = VaultBase64.encode(freshRootBytes)
            xmlString.replace(valueTagMatch.groupValues[1], newB64)
        }
        val reopened = ChaCha20InnerStream.fromStreamKey(newStreamKey).use { newInner ->
            KdbxXmlMapper.deserialize(reencryptedRootXml, newInner, emptyMap(), emptyMap())
        }
        try {
            val decodedEntry = reopened.rootGroup.findEntry(entryId)
            assertTrue(decodedEntry != null)
            assertEquals(entryPassword, decodedEntry.password.useChars { it.concatToString() })
            assertTrue(
                reopened.generatorHistory.isEmpty(),
                "Stale generator history encrypted with a different keystream must be skipped cleanly"
            )
        } finally {
            reopened.close()
            withHist.close()
            streamKey.close()
            newStreamKey.close()
        }
    }

    @Test
    fun vaultMergerSurfacesConflictInsteadOfLosingLocalEditWhenRemoteMovesToRecycleBin() {
        val entryId = VaultUuid.random()
        val initial = Vault.createEmpty("ConflictVault", nowEpochSeconds = 1_000L)
        val entry = VaultEntry(
            uuid = entryId,
            times = VaultTimes.now(1_000L),
            title = "Bank",
            username = "alice",
            password = SecretChars.wrapCopy("OldPass!".toCharArray()),
            category = EntryCategory.LOGIN
        )
        val base = VaultMutator.addEntry(initial, entry, nowEpochSeconds = 1_000L)
        initial.close()
        entry.close()

        // Local edits password at t=2_000
        val local = VaultMutator.updateEntry(base, entryId, nowEpochSeconds = 2_000L) { copy ->
            copy.deepCopy(password = SecretChars.wrapCopy("LocalUpdatedPass!".toCharArray()))
        }
        // Remote moves entry to Recycle Bin at t=3_000 without editing fields
        val remote = VaultMutator.moveToRecycleBin(base, entryId, nowEpochSeconds = 3_000L)
        base.close()

        try {
            val diff = VaultMerger.diff(local, remote)
            assertFalse(
                entryId in diff.fastForwardUpdates,
                "Moving a locally modified entry to Recycle Bin must not silently fast-forward"
            )
            val conflict = diff.conflicts.firstOrNull { it.uuid == entryId }
            assertTrue(conflict != null, "Expected EntryConflict when remote moved locally edited entry")
            assertTrue("Location" in conflict.changedFields)
        } finally {
            local.close()
            remote.close()
        }
    }

    @Test
    fun xmlKeyFileParserSkipsCommentsContainingFakeDataTag() {
        val rawKey = ByteArray(32) { (it * 3 + 5).toByte() }
        val shaPrefixHex = platformDigestProvider().sha256(rawKey)
            .take(4)
            .joinToString("") { byte ->
                val v = byte.toInt() and 0xFF
                v.toString(16).padStart(2, '0').uppercase()
            }
        val keyHex = rawKey.joinToString("") { byte ->
            val v = byte.toInt() and 0xFF
            v.toString(16).padStart(2, '0').uppercase()
        }
        val xml = """
            <?xml version="1.0" encoding="utf-8"?>
            <!-- <Key><Data>00000000000000000000000000000000</Data></Key> -->
            <KeyFile>
                <Meta>
                    <Version>2.0</Version>
                </Meta>
                <Key>
                    <Data Hash="$shaPrefixHex">$keyHex</Data>
                </Key>
            </KeyFile>
        """.trimIndent().encodeToByteArray()

        KeyFileParser.parseToKeyHash32(xml).use { parsed ->
            assertTrue(parsed.useBytes { it.contentEquals(rawKey) })
        }
    }

    private fun buildMinimalHeaderWithKdf(kdfBytes: ByteArray): ByteArray {
        val w = LittleEndianWriter(256)
        try {
            w.writeUIntLE(KdbxConstants.SIG1)
            w.writeUIntLE(KdbxConstants.SIG2)
            w.writeUIntLE(KdbxConstants.VERSION_4_1)
            // Cipher ID
            w.writeByte(KdbxConstants.HEADER_CIPHER_ID)
            w.writeIntLE(16)
            w.writeBytes(KdbxConstants.CIPHER_CHACHA20_UUID.toByteArray())
            // Compression
            w.writeByte(KdbxConstants.HEADER_COMPRESSION_FLAGS)
            w.writeIntLE(4)
            w.writeUIntLE(1u)
            // MasterSeed
            w.writeByte(KdbxConstants.HEADER_MASTER_SEED)
            w.writeIntLE(32)
            w.writeBytes(ByteArray(32) { 1 })
            // EncryptionIV
            w.writeByte(KdbxConstants.HEADER_ENCRYPTION_IV)
            w.writeIntLE(12)
            w.writeBytes(ByteArray(12) { 2 })
            // KDF Parameters
            w.writeByte(KdbxConstants.HEADER_KDF_PARAMETERS)
            w.writeIntLE(kdfBytes.size)
            w.writeBytes(kdfBytes)
            // End of header
            w.writeByte(KdbxConstants.HEADER_END)
            w.writeIntLE(4)
            w.writeBytes(byteArrayOf(0x0D, 0x0A, 0x0D, 0x0A))

            val headerBytes = w.toByteArray()
            val headerSha256 = platformDigestProvider().sha256(headerBytes)
            val full = LittleEndianWriter(headerBytes.size + 64)
            try {
                full.writeBytes(headerBytes)
                full.writeBytes(headerSha256)
                full.writeBytes(ByteArray(32))
                return full.toByteArray()
            } finally {
                full.close()
            }
        } finally {
            w.close()
        }
    }
}
