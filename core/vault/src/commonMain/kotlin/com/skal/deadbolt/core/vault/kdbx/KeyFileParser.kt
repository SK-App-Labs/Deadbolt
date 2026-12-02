package com.skal.deadbolt.core.vault.kdbx

import com.skal.deadbolt.core.crypto.memory.ConstantTime
import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.primitives.DigestProvider
import com.skal.deadbolt.core.crypto.primitives.platformDigestProvider
import com.skal.deadbolt.core.vault.VaultFormatException
import com.skal.deadbolt.core.vault.codec.StrictXmlCodec
import com.skal.deadbolt.core.vault.codec.VaultBase64

/**
 * Parses KeePass Key Files (XML v2.0 with integrity hash, XML v1.0 Base64, raw 32-byte,
 * 64-char ASCII hex, or arbitrary binary SHA-256 fallback) into a 32-byte [SecretBytes].
 */
object KeyFileParser {

    const val KEY_HASH_SIZE_BYTES: Int = 32

    fun parseToKeyHash32(
        rawBytes: ByteArray,
        digestProvider: DigestProvider = platformDigestProvider()
    ): SecretBytes {
        if (rawBytes.isEmpty()) {
            throw VaultFormatException("Key file cannot be empty.")
        }

        // Try XML Key File (v1.0 or v2.0) first if payload looks like XML
        val xmlCandidate = tryDecodeAsciiOrUtf8IfXml(rawBytes)
        if (xmlCandidate != null) {
            return parseXmlKeyFile(xmlCandidate, digestProvider)
        }

        // Raw 32-byte binary key file
        if (rawBytes.size == KEY_HASH_SIZE_BYTES) {
            return SecretBytes.wrapCopy(rawBytes)
        }

        // 64-char ASCII hex key file (ignoring whitespace)
        val hexBytes = tryParse64HexKey(rawBytes)
        if (hexBytes != null) {
            return SecretBytes.adopt(hexBytes)
        }

        // Arbitrary file -> SHA-256 hash
        val hashed = digestProvider.sha256(rawBytes)
        return SecretBytes.adopt(hashed)
    }

    private fun parseXmlKeyFile(xml: String, digestProvider: DigestProvider): SecretBytes {
        val root = StrictXmlCodec.parse(xml)
        if (root.name != "KeyFile") {
            throw VaultFormatException("XML key file root element must be <KeyFile>, got <${root.name}>.")
        }
        val version = root.child("Meta")?.childText("Version")?.trim()
        val dataNode = root.child("Key")?.child("Data")
            ?: throw VaultFormatException("XML key file is missing <Key><Data>.")
        val rawDataText = dataNode.text?.trim()
            ?: throw VaultFormatException("XML key file <Data> is empty.")

        val decoded: ByteArray = when {
            version != null && version.startsWith("2.") -> {
                val cleanHex = rawDataText.filterNot { it.isWhitespace() }
                if (cleanHex.isEmpty() || cleanHex.length % 2 != 0) {
                    throw VaultFormatException("Invalid hex data in XML v2.0 key file.")
                }
                val keyBytes = decodeHex(cleanHex)
                val expectedHashAttr = dataNode.attributes["Hash"]?.trim()
                if (expectedHashAttr != null) {
                    val expectedPrefix = decodeHex(expectedHashAttr.filterNot { it.isWhitespace() })
                    val fullSha = digestProvider.sha256(keyBytes)
                    try {
                        val actualPrefix = fullSha.copyOf(expectedPrefix.size)
                        if (expectedPrefix.size != 4 || !ConstantTime.constantTimeEquals(actualPrefix, expectedPrefix)) {
                            keyBytes.fill(0)
                            throw VaultFormatException("XML v2.0 key file Hash verification failed.")
                        }
                    } finally {
                        fullSha.fill(0)
                    }
                }
                keyBytes
            }
            else -> {
                // XML v1.0 Base64
                VaultBase64.decode(rawDataText)
            }
        }

        return try {
            if (decoded.size == KEY_HASH_SIZE_BYTES) {
                SecretBytes.wrapCopy(decoded)
            } else {
                SecretBytes.adopt(digestProvider.sha256(decoded))
            }
        } finally {
            decoded.fill(0)
        }
    }

    private fun tryDecodeAsciiOrUtf8IfXml(rawBytes: ByteArray): String? {
        var idx = 0
        // Skip UTF-8 BOM if present
        if (rawBytes.size >= 3 &&
            rawBytes[0] == 0xEF.toByte() &&
            rawBytes[1] == 0xBB.toByte() &&
            rawBytes[2] == 0xBF.toByte()
        ) {
            idx = 3
        }
        while (idx < rawBytes.size && isAsciiWhitespace(rawBytes[idx])) {
            idx++
        }
        if (idx >= rawBytes.size || rawBytes[idx] != '<'.code.toByte()) {
            return null
        }
        val text = rawBytes.decodeToString()
        val trimmed = text.trimStart('\uFEFF', ' ', '\t', '\r', '\n')
        return if (trimmed.startsWith("<?xml", ignoreCase = true) ||
            trimmed.startsWith("<KeyFile", ignoreCase = false) ||
            trimmed.startsWith("<!DOCTYPE", ignoreCase = true)
        ) {
            text
        } else {
            null
        }
    }

    private fun tryParse64HexKey(rawBytes: ByteArray): ByteArray? {
        if (rawBytes.size > 256) return null
        val hexChars = CharArray(64)
        var count = 0
        for (b in rawBytes) {
            if (isAsciiWhitespace(b)) continue
            val ch = (b.toInt() and 0xFF).toChar()
            if (!isHexDigit(ch)) {
                hexChars.fill('\u0000')
                return null
            }
            if (count >= 64) {
                hexChars.fill('\u0000')
                return null
            }
            hexChars[count++] = ch
        }
        if (count != 64) {
            hexChars.fill('\u0000')
            return null
        }
        return try {
            val out = ByteArray(32)
            for (i in 0 until 32) {
                out[i] = ((hexVal(hexChars[i * 2]) shl 4) or hexVal(hexChars[i * 2 + 1])).toByte()
            }
            out
        } finally {
            hexChars.fill('\u0000')
        }
    }

    private fun decodeHex(hex: String): ByteArray {
        if (hex.length % 2 != 0) {
            throw VaultFormatException("Invalid odd-length hex string in key file.")
        }
        val out = ByteArray(hex.length / 2)
        for (i in out.indices) {
            out[i] = ((hexVal(hex[i * 2]) shl 4) or hexVal(hex[i * 2 + 1])).toByte()
        }
        return out
    }

    private fun isHexDigit(ch: Char): Boolean =
        ch in '0'..'9' || ch in 'a'..'f' || ch in 'A'..'F'

    private fun hexVal(ch: Char): Int = when (ch) {
        in '0'..'9' -> ch.code - '0'.code
        in 'a'..'f' -> 10 + (ch.code - 'a'.code)
        in 'A'..'F' -> 10 + (ch.code - 'A'.code)
        else -> throw VaultFormatException("Invalid hex digit in key file.")
    }

    private fun isAsciiWhitespace(b: Byte): Boolean {
        val v = b.toInt() and 0xFF
        return v == ' '.code || v == '\t'.code || v == '\r'.code || v == '\n'.code
    }
}
