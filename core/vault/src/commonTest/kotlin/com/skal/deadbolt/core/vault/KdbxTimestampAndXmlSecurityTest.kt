package com.skal.deadbolt.core.vault

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.primitives.platformDigestProvider
import com.skal.deadbolt.core.vault.codec.GzipCodec
import com.skal.deadbolt.core.vault.codec.StrictXmlCodec
import com.skal.deadbolt.core.vault.kdbx.KdbxTimestamp
import com.skal.deadbolt.core.vault.kdbx.KeyFileParser
import com.skal.deadbolt.core.vault.kdbx.VariantDictionary
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class KdbxTimestampAndXmlSecurityTest {

    @Test
    fun timestampEncodesAndDecodesKdbx4AndIso8601() {
        // Unix epoch 0 -> 62_135_596_800L LE = 00 F7 91 77 0E 00 00 00 -> "APeRdw4AAAA="
        assertEquals("APeRdw4AAAA=", KdbxTimestamp.encodeKdbx4(0L))
        assertEquals(0L, KdbxTimestamp.decode("APeRdw4AAAA="))

        val ts = 1_772_345_678L // 2026-03-01...
        val kdbx4Encoded = KdbxTimestamp.encodeKdbx4(ts)
        assertEquals(ts, KdbxTimestamp.decode(kdbx4Encoded))

        val iso = KdbxTimestamp.encodeIso8601Utc(0L)
        assertEquals("1970-01-01T00:00:00Z", iso)
        assertEquals(0L, KdbxTimestamp.decode(iso))

        val sampleIso = "2026-06-15T12:30:45Z"
        val decoded = KdbxTimestamp.decode(sampleIso)
        assertEquals(sampleIso, KdbxTimestamp.encodeIso8601Utc(decoded))
        assertEquals(decoded, KdbxTimestamp.decode("2026-06-15T14:30:45+02:00"))
    }

    @Test
    fun variantDictionaryRoundTripsAllSupportedTypes() {
        val dict = VariantDictionary().apply {
            putUInt32("u32", 0x13u)
            putUInt64("u64", 33_554_432UL)
            putBool("flag", true)
            putInt32("i32", -42)
            putInt64("i64", -9_000_000_000L)
            putString("str", "Deadbolt-KDF")
            putBytes("bytes", byteArrayOf(1, 2, 3, 4, 5))
        }

        val serialized = dict.serialize()
        val parsed = VariantDictionary.parse(serialized)
        assertEquals(0x13u, parsed.getUInt32("u32"))
        assertEquals(33_554_432UL, parsed.getUInt64("u64"))
        assertEquals(true, parsed.getBool("flag"))
        assertEquals(-42, parsed.getInt32("i32"))
        assertEquals(-9_000_000_000L, parsed.getInt64("i64"))
        assertEquals("Deadbolt-KDF", parsed.getString("str"))
        assertContentEquals(byteArrayOf(1, 2, 3, 4, 5), parsed.getBytes("bytes"))
    }

    @Test
    fun strictXmlCodecRejectsXxeDoctypeEntityAndDeepNesting() {
        val xxeDoctype = """
            <?xml version="1.0" encoding="utf-8"?>
            <!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
            <KeePassFile>&xxe;</KeePassFile>
        """.trimIndent()
        assertFailsWith<VaultFormatException> { StrictXmlCodec.parse(xxeDoctype) }

        val nestedEntity = """<Root><!ENTITY boom "aaaaaaaa"></Root>"""
        assertFailsWith<VaultFormatException> { StrictXmlCodec.parse(nestedEntity) }

        val tooDeep = buildString {
            repeat(StrictXmlCodec.MAX_DEPTH + 2) { append("<a>") }
            append("x")
            repeat(StrictXmlCodec.MAX_DEPTH + 2) { append("</a>") }
        }
        assertFailsWith<VaultFormatException> { StrictXmlCodec.parse(tooDeep) }
    }

    @Test
    fun strictXmlCodecEscapesAndUnescapesEntities() {
        val raw = "a & b < c > d \"e\" 'f'"
        val xml = "<Root attr=\"${StrictXmlCodec.escapeText(raw)}\">${StrictXmlCodec.escapeText(raw)}</Root>"
        val parsed = StrictXmlCodec.parse(xml)
        assertEquals(raw, parsed.attributes["attr"])
        assertEquals(raw, parsed.text)
    }

    @Test
    fun keyFileParserSupportsV2V1Raw32Hex64AndArbitraryFallback() {
        val digest = platformDigestProvider()
        val rawKey = ByteArray(32) { (it * 7 + 3).toByte() }
        val hexKey = rawKey.joinToString("") { b ->
            val v = b.toInt() and 0xFF
            "${"0123456789ABCDEF"[v ushr 4]}${"0123456789ABCDEF"[v and 0x0F]}"
        }
        val hashPrefix = digest.sha256(rawKey).copyOf(4).joinToString("") { b ->
            val v = b.toInt() and 0xFF
            "${"0123456789ABCDEF"[v ushr 4]}${"0123456789ABCDEF"[v and 0x0F]}"
        }

        // XML v2.0 valid hash
        val xmlV2 = """
            <?xml version="1.0" encoding="utf-8"?>
            <KeyFile>
              <Meta><Version>2.0</Version></Meta>
              <Key><Data Hash="$hashPrefix">$hexKey</Data></Key>
            </KeyFile>
        """.trimIndent().encodeToByteArray()

        KeyFileParser.parseToKeyHash32(xmlV2, digest).use { parsed ->
            SecretBytes.wrapCopy(rawKey).use { expected ->
                assertEquals(expected, parsed)
            }
        }

        // XML v2.0 tampered hash -> rejected
        val badXmlV2 = """
            <?xml version="1.0" encoding="utf-8"?>
            <KeyFile>
              <Meta><Version>2.0</Version></Meta>
              <Key><Data Hash="DEADBEEF">$hexKey</Data></Key>
            </KeyFile>
        """.trimIndent().encodeToByteArray()
        assertFailsWith<VaultFormatException> { KeyFileParser.parseToKeyHash32(badXmlV2, digest) }

        // XML v2.0 with XXE DOCTYPE -> rejected
        val xxeKeyFile = """
            <?xml version="1.0"?>
            <!DOCTYPE KeyFile [<!ENTITY x SYSTEM "file:///etc/hosts">]>
            <KeyFile><Meta><Version>2.0</Version></Meta><Key><Data>$hexKey</Data></Key></KeyFile>
        """.trimIndent().encodeToByteArray()
        assertFailsWith<VaultFormatException> { KeyFileParser.parseToKeyHash32(xxeKeyFile, digest) }

        // Raw 32 bytes
        KeyFileParser.parseToKeyHash32(rawKey, digest).use { parsed ->
            assertContentEquals(rawKey, parsed.copyBytes())
        }

        // 64-char hex
        KeyFileParser.parseToKeyHash32("$hexKey\n".encodeToByteArray(), digest).use { parsed ->
            assertContentEquals(rawKey, parsed.copyBytes())
        }

        // Arbitrary binary file -> SHA-256
        val arbitrary = "arbitrary-photo-or-pdf-bytes-1234567890".encodeToByteArray()
        KeyFileParser.parseToKeyHash32(arbitrary, digest).use { parsed ->
            assertContentEquals(digest.sha256(arbitrary), parsed.copyBytes())
        }
    }

    @Test
    fun gzipCodecRoundTripsAndEnforcesZipBombLimit() {
        val bigZeros = ByteArray(128 * 1024) { 0x41 }
        val compressed = GzipCodec.gzip(bigZeros)
        assertTrue(compressed.size < bigZeros.size / 10)

        val decompressed = GzipCodec.gunzip(compressed, maxDecompressedBytes = 256 * 1024)
        assertContentEquals(bigZeros, decompressed)

        // Exceeding maxDecompressedBytes must fail with VaultCorruptionException
        assertFailsWith<VaultCorruptionException> {
            GzipCodec.gunzip(compressed, maxDecompressedBytes = 32 * 1024)
        }
    }
}
