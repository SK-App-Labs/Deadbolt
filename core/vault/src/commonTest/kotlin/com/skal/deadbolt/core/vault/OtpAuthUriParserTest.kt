package com.skal.deadbolt.core.vault

import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.crypto.totp.TotpAlgorithm
import com.skal.deadbolt.core.crypto.totp.TotpGenerator
import com.skal.deadbolt.core.vault.model.FieldValue
import com.skal.deadbolt.core.vault.model.VaultEntry
import com.skal.deadbolt.core.vault.model.VaultTimes
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.core.vault.totp.OtpAuthUriParser
import com.skal.deadbolt.core.vault.totp.OtpParseResult
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class OtpAuthUriParserTest {

    @Test
    fun parsesStandardOtpAuthUriRawBase32AndLegacyKeePassFormats() {
        // 1. Full otpauth://totp URI with custom algorithm/digits/period & percent-encoded label
        SecretChars.wrapCopy(
            "otpauth://totp/Example%3Aalice%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example&algorithm=SHA256&digits=8&period=30"
                .toCharArray()
        ).use { uri ->
            OtpAuthUriParser.parse(uri).use { res ->
                val valid = assertIs<OtpParseResult.Valid>(res)
                assertEquals(TotpAlgorithm.SHA256, valid.config.algorithm)
                assertEquals(8, valid.config.digits)
                assertEquals(30, valid.config.periodSeconds)
                assertEquals("Example", valid.config.issuer)
                assertEquals("alice@example.com", valid.config.accountName)
                assertFalse(valid.toString().contains("GEZDGNBV"))
            }
        }

        // 2. Raw Base32 setup key with whitespace & hyphens
        SecretChars.wrapCopy("GEZD GNBV-GY3T QOJQ GEZD GNBV GY3T QOJQ".toCharArray()).use { raw ->
            OtpAuthUriParser.parse(raw).use { res ->
                val valid = assertIs<OtpParseResult.Valid>(res)
                assertEquals(TotpAlgorithm.SHA1, valid.config.algorithm)
                assertEquals(6, valid.config.digits)
                assertEquals(30, valid.config.periodSeconds)
                TotpGenerator.generate(valid.config.secret, epochSeconds = 59L, digits = 8).use { code ->
                    assertEquals("94287082", code.code.useChars { it.concatToString() })
                }
            }
        }

        // 3. HOTP rejected cleanly
        SecretChars.wrapCopy("otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP&counter=1".toCharArray()).use { hotp ->
            OtpAuthUriParser.parse(hotp).use { res ->
                assertIs<OtpParseResult.UnsupportedHotp>(res)
            }
        }

        // 4. KeePassXC legacy TOTP Seed + TOTP Settings custom fields
        val xcEntry = VaultEntry(
            uuid = VaultUuid.random(),
            times = VaultTimes.now(1_700_000_000L),
            title = "Legacy XC",
            customFields = mapOf(
                "TOTP Seed" to FieldValue.Protected(SecretChars.wrapCopy("JBSWY3DPEHPK3PXP".toCharArray())),
                "TOTP Settings" to FieldValue.Plain("60;8")
            )
        )
        xcEntry.use { entry ->
            assertTrue(OtpAuthUriParser.hasTotpConfigured(entry))
            OtpAuthUriParser.parseFromEntry(entry)!!.use { res ->
                val valid = assertIs<OtpParseResult.Valid>(res)
                assertEquals(60, valid.config.periodSeconds)
                assertEquals(8, valid.config.digits)
            }
        }

        // 5. KeePass 2.x TimeOtp-Secret-Base32 fields
        val kp2Entry = VaultEntry(
            uuid = VaultUuid.random(),
            times = VaultTimes.now(1_700_000_000L),
            title = "Legacy KP2",
            customFields = mapOf(
                "TimeOtp-Secret-Base32" to FieldValue.Protected(SecretChars.wrapCopy("JBSWY3DPEHPK3PXP".toCharArray())),
                "TimeOtp-Period" to FieldValue.Plain("30"),
                "TimeOtp-Length" to FieldValue.Plain("6"),
                "TimeOtp-Algorithm" to FieldValue.Plain("HMAC-SHA-512")
            )
        )
        kp2Entry.use { entry ->
            assertTrue(OtpAuthUriParser.hasTotpConfigured(entry))
            OtpAuthUriParser.parseFromEntry(entry)!!.use { res ->
                val valid = assertIs<OtpParseResult.Valid>(res)
                assertEquals(TotpAlgorithm.SHA512, valid.config.algorithm)
            }
        }
    }

    @Test
    fun invalidParametersAfterSecretAlwaysWipeDecodedSecretBytes() {
        var wipedCount = 0
        OtpAuthUriParser.onDecodedSecretClosedOnFailureForTest = { wipedCount++ }
        try {
            val invalidUris = listOf(
                "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP&digits=9",
                "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",
                "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP&period=5"
            )
            invalidUris.forEach { rawUri ->
                SecretChars.wrapCopy(rawUri.toCharArray()).use { uriChars ->
                    OtpAuthUriParser.parse(uriChars).use { res ->
                        assertIs<OtpParseResult.Invalid>(res)
                    }
                }
            }
            assertEquals(invalidUris.size, wipedCount)
        } finally {
            OtpAuthUriParser.onDecodedSecretClosedOnFailureForTest = null
        }
    }
}
