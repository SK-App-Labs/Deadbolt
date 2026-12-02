package com.skal.deadbolt.core.vault

import com.skal.deadbolt.core.crypto.envelope.SecretKey128
import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.crypto.primitives.Argon2Params
import com.skal.deadbolt.core.crypto.primitives.Argon2Variant
import com.skal.deadbolt.core.vault.codec.LittleEndianWriter
import com.skal.deadbolt.core.vault.kdbx.KdbxCipher
import com.skal.deadbolt.core.vault.kdbx.KdbxCodec
import com.skal.deadbolt.core.vault.kdbx.KdbxCompression
import com.skal.deadbolt.core.vault.kdbx.KdbxConstants
import com.skal.deadbolt.core.vault.kdbx.KdbxWriteOptions
import com.skal.deadbolt.core.vault.kdbx.VariantDictionary
import com.skal.deadbolt.core.vault.kdbx.VaultCredentials
import com.skal.deadbolt.core.vault.model.Vault
import com.skal.deadbolt.core.vault.model.VaultEntry
import com.skal.deadbolt.core.vault.model.VaultTimes
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.core.vault.ops.VaultMutator
import kotlin.test.Test
import kotlin.test.assertFailsWith

class KdbxTamperAndAuthTest {

    private val codec = KdbxCodec()
    private val fastKdf = Argon2Params(Argon2Variant.ARGON2_ID, memoryKiB = 64, iterations = 1, parallelism = 1)

    private fun sampleVaultAndBytes(
        cipher: KdbxCipher = KdbxCipher.CHACHA20,
        withKeyFile: Boolean = false,
        withSecretKey: Boolean = false
    ): Triple<ByteArray, ByteArray, SecretBytes?> {
        val v0 = Vault.createEmpty(nowEpochSeconds = 1_700_000_000L)
        val e = VaultEntry(
            uuid = VaultUuid.random(),
            times = VaultTimes.now(1_700_000_000L),
            title = "Secret",
            password = SecretChars.adopt("TopSecret#1".toCharArray())
        )
        val v1 = VaultMutator.addEntry(v0, e, nowEpochSeconds = 1_700_000_000L)
        v0.close()
        e.close()

        val rawKeyFile = ByteArray(32) { (it + 1).toByte() }
        val sk128 = if (withSecretKey) SecretKey128.generate() else null
        val creds = VaultCredentials(
            masterPassword = SecretChars.adopt("CorrectHorse".toCharArray()),
            keyFileRawBytes = if (withKeyFile) SecretBytes.wrapCopy(rawKeyFile) else null,
            secretKey128 = sk128?.let { SecretBytes.adopt(it.copyBytes()) }
        )

        return try {
            val kdbx = codec.write(
                v1,
                creds,
                KdbxWriteOptions(cipher = cipher, compression = KdbxCompression.GZIP, kdfParams = fastKdf)
            )
            Triple(kdbx, rawKeyFile, sk128)
        } finally {
            v1.close()
            creds.close()
        }
    }

    @Test
    fun wrongMasterPasswordWrongKeyFileOrWrongSecretKeyFailsAuth() {
        val (kdbx, _, sk128) = sampleVaultAndBytes(withKeyFile = true, withSecretKey = true)
        try {
            // Wrong password
            VaultCredentials(
                masterPassword = SecretChars.adopt("WrongHorse".toCharArray()),
                keyFileRawBytes = SecretBytes.adopt(ByteArray(32) { (it + 1).toByte() }),
                secretKey128 = SecretBytes.adopt(sk128!!.copyBytes())
            ).use { badPw ->
                assertFailsWith<VaultAuthenticationException> { codec.read(kdbx, badPw) }
            }

            // Wrong key file
            VaultCredentials(
                masterPassword = SecretChars.adopt("CorrectHorse".toCharArray()),
                keyFileRawBytes = SecretBytes.adopt(ByteArray(32) { 0x55 }),
                secretKey128 = SecretBytes.adopt(sk128.copyBytes())
            ).use { badKf ->
                assertFailsWith<VaultAuthenticationException> { codec.read(kdbx, badKf) }
            }

            // Missing or wrong SecretKey128
            VaultCredentials(
                masterPassword = SecretChars.adopt("CorrectHorse".toCharArray()),
                keyFileRawBytes = SecretBytes.adopt(ByteArray(32) { (it + 1).toByte() }),
                secretKey128 = null
            ).use { missingSk ->
                assertFailsWith<VaultAuthenticationException> { codec.read(kdbx, missingSk) }
            }
        } finally {
            sk128?.close()
        }
    }

    @Test
    fun tamperedHeaderOrMagicOrVersionFailsWithFormatException() {
        val (kdbx, _, _) = sampleVaultAndBytes()
        VaultCredentials(SecretChars.adopt("CorrectHorse".toCharArray())).use { creds ->
            // Tamper magic byte
            val badMagic = kdbx.copyOf().apply { this[0] = (this[0].toInt() xor 0xFF).toByte() }
            assertFailsWith<VaultFormatException> { codec.read(badMagic, creds) }

            // Tamper KDBX version to KDBX 3 (0x00030001)
            val kdbx3Version = kdbx.copyOf().apply {
                this[8] = 0x01
                this[9] = 0x00
                this[10] = 0x03
                this[11] = 0x00
            }
            assertFailsWith<VaultFormatException> { codec.read(kdbx3Version, creds) }

            // Tamper byte inside outer header -> Header SHA-256 mismatch
            val badHeaderByte = kdbx.copyOf().apply {
                this[20] = (this[20].toInt() xor 0x01).toByte()
            }
            assertFailsWith<VaultFormatException> { codec.read(badHeaderByte, creds) }
        }
    }

    @Test
    fun tamperedHeaderHmacAndPayloadHmacOrCiphertextFailVerification() {
        val (kdbx, _, _) = sampleVaultAndBytes(cipher = KdbxCipher.AES_256_CBC)
        VaultCredentials(SecretChars.adopt("CorrectHorse".toCharArray())).use { creds ->
            // Locate end of outer header to find header SHA-256 + header HMAC + payload offsets
            val headerEndOffset = locateOuterHeaderEnd(kdbx)
            val headerHmacOffset = headerEndOffset + 32

            // Tamper Header HMAC -> VaultAuthenticationException
            val badHeaderHmac = kdbx.copyOf().apply {
                this[headerHmacOffset] = (this[headerHmacOffset].toInt() xor 0x80).toByte()
            }
            assertFailsWith<VaultAuthenticationException> { codec.read(badHeaderHmac, creds) }

            // Tamper payload ciphertext near end -> HmacBlockStream failure -> VaultCorruptionException
            val badPayload = kdbx.copyOf().apply {
                val targetIdx = kdbx.size - 40
                this[targetIdx] = (this[targetIdx].toInt() xor 0x01).toByte()
            }
            assertFailsWith<VaultCorruptionException> { codec.read(badPayload, creds) }
            assertFailsWith<VaultCorruptionException> { codec.verifyContainerIntegrity(badPayload, creds) }

            // Truncated payload -> VaultCorruptionException
            val truncated = kdbx.copyOf(kdbx.size - 10)
            assertFailsWith<VaultCorruptionException> { codec.read(truncated, creds) }
        }
    }

    @Test
    fun unsupportedKdfUuidIsRejected() {
        val writer = LittleEndianWriter(128)
        try {
            writer.writeUIntLE(KdbxConstants.SIG1)
            writer.writeUIntLE(KdbxConstants.SIG2)
            writer.writeUIntLE(KdbxConstants.VERSION_4_1)

            // Cipher ID
            writer.writeByte(KdbxConstants.HEADER_CIPHER_ID)
            writer.writeIntLE(16)
            writer.writeBytes(KdbxConstants.CIPHER_CHACHA20_UUID.toByteArray())

            // Compression
            writer.writeByte(KdbxConstants.HEADER_COMPRESSION_FLAGS)
            writer.writeIntLE(4)
            writer.writeUIntLE(KdbxConstants.COMPRESSION_NONE)

            // Master Seed
            writer.writeByte(KdbxConstants.HEADER_MASTER_SEED)
            writer.writeIntLE(32)
            writer.writeBytes(ByteArray(32))

            // IV
            writer.writeByte(KdbxConstants.HEADER_ENCRYPTION_IV)
            writer.writeIntLE(12)
            writer.writeBytes(ByteArray(12))

            // Unsupported KDF UUID (AES-KDF legacy)
            val kdfDict = VariantDictionary().apply {
                putBytes(KdbxConstants.KDF_KEY_UUID, VaultUuid.random().toByteArray())
            }.serialize()
            writer.writeByte(KdbxConstants.HEADER_KDF_PARAMETERS)
            writer.writeIntLE(kdfDict.size)
            writer.writeBytes(kdfDict)

            writer.writeByte(KdbxConstants.HEADER_END)
            writer.writeIntLE(0)

            val headerBytes = writer.toByteArray()
            val full = headerBytes + ByteArray(64) // placeholder sha256 + hmac
            VaultCredentials(SecretChars.adopt("pw".toCharArray())).use { creds ->
                assertFailsWith<VaultFormatException> { codec.read(full, creds) }
            }
        } finally {
            writer.close()
        }
    }

    private fun locateOuterHeaderEnd(kdbx: ByteArray): Int {
        var pos = 12
        while (pos < kdbx.size) {
            val id = kdbx[pos++]
            val len = (kdbx[pos].toInt() and 0xFF) or
                ((kdbx[pos + 1].toInt() and 0xFF) shl 8) or
                ((kdbx[pos + 2].toInt() and 0xFF) shl 16) or
                ((kdbx[pos + 3].toInt() and 0xFF) shl 24)
            pos += 4 + len
            if (id == KdbxConstants.HEADER_END) return pos
        }
        error("HEADER_END not found")
    }
}
