package com.skal.deadbolt.core.vault.kdbx

import com.skal.deadbolt.core.crypto.memory.ConstantTime
import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.primitives.DigestProvider
import com.skal.deadbolt.core.crypto.primitives.platformDigestProvider
import com.skal.deadbolt.core.vault.VaultFormatException
import com.skal.deadbolt.core.vault.codec.StrictXmlCodec
import com.skal.deadbolt.core.vault.codec.Utf8SecretDecoder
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

        // Try XML Key File (v1.0 or v2.0) first if payload looks like XML, decoding into wipeable CharArray
        if (looksLikeXml(rawBytes)) {
            return parseXmlKeyFile(rawBytes, digestProvider)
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

    private fun parseXmlKeyFile(rawBytes: ByteArray, digestProvider: DigestProvider): SecretBytes {
        val secretXmlChars = Utf8SecretDecoder.decodeToSecretChars(rawBytes)
        return secretXmlChars.use {
            secretXmlChars.useChars { xmlChars ->
                if (containsAsciiIgnoreCase(xmlChars, "<!DOCTYPE") ||
                    containsAsciiIgnoreCase(xmlChars, "<!ENTITY")
                ) {
                    throw VaultFormatException("XML key file must not contain DOCTYPE or ENTITY declarations.")
                }

                val dataBounds = findDataElementContentBounds(xmlChars)
                    ?: throw VaultFormatException("XML key file is missing <Key><Data>.")

                val (start, end) = dataBounds
                val dataSlice = extractDataSlice(xmlChars, start, end)
                val sanitizedXml: String = run {
                    val sanitizedChars = xmlChars.copyOf()
                    try {
                        for (i in start until end) {
                            sanitizedChars[i] = ' '
                        }
                        sanitizedChars.concatToString()
                    } finally {
                        sanitizedChars.fill('\u0000')
                    }
                }

                try {
                    val root = StrictXmlCodec.parse(sanitizedXml)
                    if (root.name != "KeyFile") {
                        throw VaultFormatException(
                            "XML key file root element must be <KeyFile>, got <${root.name}>."
                        )
                    }
                    val version = root.child("Meta")?.childText("Version")?.trim()
                    val dataNode = root.child("Key")?.child("Data")
                        ?: throw VaultFormatException("XML key file is missing <Key><Data>.")
                    if (dataSlice.isEmpty()) {
                        throw VaultFormatException("XML key file <Data> is empty.")
                    }

                    val decoded: ByteArray = when {
                        version != null && version.startsWith("2.") -> {
                            val keyBytes = decodeHexChars(dataSlice)
                            val expectedHashAttr = dataNode.attributes["Hash"]?.trim()
                            if (expectedHashAttr != null) {
                                val hashChars = expectedHashAttr.toCharArray()
                                val expectedPrefix = try {
                                    decodeHexChars(hashChars)
                                } catch (t: Throwable) {
                                    keyBytes.fill(0)
                                    throw t
                                } finally {
                                    hashChars.fill('\u0000')
                                }
                                val fullSha = digestProvider.sha256(keyBytes)
                                val actualPrefix = fullSha.copyOf(expectedPrefix.size.coerceAtMost(fullSha.size))
                                try {
                                    if (expectedPrefix.size != 4 ||
                                        !ConstantTime.constantTimeEquals(actualPrefix, expectedPrefix)
                                    ) {
                                        keyBytes.fill(0)
                                        throw VaultFormatException("XML v2.0 key file Hash verification failed.")
                                    }
                                } finally {
                                    fullSha.fill(0)
                                    actualPrefix.fill(0)
                                    expectedPrefix.fill(0)
                                }
                            }
                            keyBytes
                        }
                        else -> {
                            // XML v1.0 Base64
                            VaultBase64.decodeChars(dataSlice)
                        }
                    }

                    try {
                        if (decoded.size == KEY_HASH_SIZE_BYTES) {
                            SecretBytes.wrapCopy(decoded)
                        } else {
                            SecretBytes.adopt(digestProvider.sha256(decoded))
                        }
                    } finally {
                        decoded.fill(0)
                    }
                } finally {
                    dataSlice.fill('\u0000')
                }
            }
        }
    }

    private fun looksLikeXml(rawBytes: ByteArray): Boolean {
        var idx = 0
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
            return false
        }
        return startsWithAscii(rawBytes, idx, "<?xml", ignoreCase = true) ||
            startsWithAscii(rawBytes, idx, "<KeyFile", ignoreCase = false) ||
            startsWithAscii(rawBytes, idx, "<!DOCTYPE", ignoreCase = true)
    }

    private fun startsWithAscii(bytes: ByteArray, offset: Int, prefix: String, ignoreCase: Boolean): Boolean {
        if (offset + prefix.length > bytes.size) return false
        for (i in prefix.indices) {
            val bChar = (bytes[offset + i].toInt() and 0xFF).toChar()
            val pChar = prefix[i]
            if (ignoreCase) {
                if (!bChar.equals(pChar, ignoreCase = true)) return false
            } else if (bChar != pChar) {
                return false
            }
        }
        return true
    }

    /**
     * Locates the character range `(contentStart, contentEnd)` inside `<Data ...>...</Data>`
     * while skipping XML comments (`<!-- ... -->`) and processing instructions (`<? ... ?>`).
     */
    private fun findDataElementContentBounds(chars: CharArray): Pair<Int, Int>? {
        val openTag = "<Data"
        var i = 0
        while (i < chars.size) {
            if (matchesAt(chars, i, "<!--")) {
                i += 4
                while (i <= chars.size - 3 && !matchesAt(chars, i, "-->")) {
                    i++
                }
                i += 3
                continue
            }
            if (matchesAt(chars, i, "<?")) {
                i += 2
                while (i <= chars.size - 2 && !matchesAt(chars, i, "?>")) {
                    i++
                }
                i += 2
                continue
            }
            if (matchesAt(chars, i, openTag)) {
                val afterTag = i + openTag.length
                if (afterTag < chars.size &&
                    (chars[afterTag] == '>' || chars[afterTag].isWhitespace() || chars[afterTag] == '/')
                ) {
                    var j = afterTag
                    var quote: Char? = null
                    while (j < chars.size) {
                        val c = chars[j]
                        if (quote != null) {
                            if (c == quote) quote = null
                        } else {
                            if (c == '"' || c == '\'') {
                                quote = c
                            } else if (c == '>') {
                                if (j > afterTag && chars[j - 1] == '/') {
                                    return null // Self-closing <Data />
                                }
                                break
                            }
                        }
                        j++
                    }
                    if (j >= chars.size) return null
                    val contentStart = j + 1
                    var k = contentStart
                    while (k <= chars.size - 7) {
                        if (matchesAt(chars, k, "</Data")) {
                            var m = k + 6
                            while (m < chars.size && chars[m].isWhitespace()) m++
                            if (m < chars.size && chars[m] == '>') {
                                return contentStart to k
                            }
                        }
                        k++
                    }
                    return null
                }
            }
            i++
        }
        return null
    }

    private fun containsAsciiIgnoreCase(chars: CharArray, target: String): Boolean {
        if (target.isEmpty() || chars.size < target.length) return false
        outer@ for (i in 0..chars.size - target.length) {
            for (j in target.indices) {
                if (!chars[i + j].equals(target[j], ignoreCase = true)) {
                    continue@outer
                }
            }
            return true
        }
        return false
    }

    private fun extractDataSlice(chars: CharArray, start: Int, end: Int): CharArray {
        var s = start
        var e = end
        while (s < e && chars[s].isWhitespace()) s++
        while (e > s && chars[e - 1].isWhitespace()) e--
        val cdataStart = "<![CDATA["
        val cdataEnd = "]]>"
        if (e - s >= cdataStart.length + cdataEnd.length &&
            matchesAt(chars, s, cdataStart) &&
            matchesAt(chars, e - cdataEnd.length, cdataEnd)
        ) {
            s += cdataStart.length
            e -= cdataEnd.length
            while (s < e && chars[s].isWhitespace()) s++
            while (e > s && chars[e - 1].isWhitespace()) e--
        }
        return chars.copyOfRange(s, e)
    }

    private fun matchesAt(chars: CharArray, offset: Int, target: String): Boolean {
        if (offset < 0 || offset + target.length > chars.size) return false
        for (i in target.indices) {
            if (chars[offset + i] != target[i]) return false
        }
        return true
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

    private fun decodeHexChars(chars: CharArray): ByteArray {
        var cleanCount = 0
        for (ch in chars) {
            if (!ch.isWhitespace()) cleanCount++
        }
        if (cleanCount == 0 || cleanCount % 2 != 0) {
            throw VaultFormatException("Invalid hex data in key file.")
        }
        val out = ByteArray(cleanCount / 2)
        var outIdx = 0
        var highNibble = -1
        try {
            for (ch in chars) {
                if (ch.isWhitespace()) continue
                val v = hexVal(ch)
                if (highNibble < 0) {
                    highNibble = v
                } else {
                    out[outIdx++] = ((highNibble shl 4) or v).toByte()
                    highNibble = -1
                }
            }
            return out
        } catch (t: Throwable) {
            out.fill(0)
            throw t
        }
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
