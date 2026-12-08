package com.skal.deadbolt.core.vault.kdbx

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.primitives.DigestProvider
import com.skal.deadbolt.core.crypto.primitives.platformDigestProvider
import com.skal.deadbolt.core.crypto.random.SecureRandomProvider
import com.skal.deadbolt.core.crypto.random.platformSecureRandom
import com.skal.deadbolt.core.vault.codec.LittleEndianWriter

/**
 * Generates KeePass 2.x XML v2.0 (`.keyx`) key files locally using OS CSPRNG bytes.
 *
 * Security invariant: key hex bytes and the 4-byte SHA-256 verification prefix are written
 * directly into a zeroizable [LittleEndianWriter] and wrapped in [SecretBytes.adopt] without
 * ever allocating an immutable Kotlin [String] containing key material.
 */
object KeyFileGenerator {

    private val UPPER_HEX_BYTES: ByteArray = "0123456789ABCDEF".encodeToByteArray()

    private val XML_PREFIX: ByteArray = (
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n" +
            "<KeyFile>\n" +
            "\t<Meta>\n" +
            "\t\t<Version>2.0</Version>\n" +
            "\t</Meta>\n" +
            "\t<Key>\n" +
            "\t\t<Data Hash=\""
        ).encodeToByteArray()

    private val DATA_OPEN_END: ByteArray = "\">\n".encodeToByteArray()

    private val XML_SUFFIX: ByteArray = (
        "\t\t</Data>\n" +
            "\t</Key>\n" +
            "</KeyFile>\n"
        ).encodeToByteArray()

    fun generateKeyFileXmlV2(
        random: SecureRandomProvider = platformSecureRandom(),
        digestProvider: DigestProvider = platformDigestProvider()
    ): SecretBytes {
        val keyBytes = random.nextBytes(KeyFileParser.KEY_HASH_SIZE_BYTES)
        var fullSha: ByteArray? = null
        val writer = LittleEndianWriter(256)
        try {
            fullSha = digestProvider.sha256(keyBytes)
            writer.writeBytes(XML_PREFIX)
            writeUpperHex(writer, fullSha, startIndex = 0, endIndex = 4)
            writer.writeBytes(DATA_OPEN_END)

            // Format 32 bytes as 2 rows of 4 space-separated 4-byte hex groups (standard KeePass 2.x .keyx)
            for (row in 0 until 2) {
                writer.writeByte('\t'.code.toByte())
                writer.writeByte('\t'.code.toByte())
                writer.writeByte('\t'.code.toByte())
                val rowStart = row * 16
                for (group in 0 until 4) {
                    if (group > 0) {
                        writer.writeByte(' '.code.toByte())
                    }
                    val gStart = rowStart + group * 4
                    writeUpperHex(writer, keyBytes, startIndex = gStart, endIndex = gStart + 4)
                }
                writer.writeByte('\n'.code.toByte())
            }

            writer.writeBytes(XML_SUFFIX)
            return SecretBytes.adopt(writer.toByteArray())
        } finally {
            keyBytes.fill(0)
            fullSha?.fill(0)
            writer.close()
        }
    }

    private fun writeUpperHex(
        writer: LittleEndianWriter,
        bytes: ByteArray,
        startIndex: Int,
        endIndex: Int
    ) {
        for (i in startIndex until endIndex) {
            val b = bytes[i].toInt() and 0xFF
            writer.writeByte(UPPER_HEX_BYTES[b ushr 4])
            writer.writeByte(UPPER_HEX_BYTES[b and 0x0F])
        }
    }
}
