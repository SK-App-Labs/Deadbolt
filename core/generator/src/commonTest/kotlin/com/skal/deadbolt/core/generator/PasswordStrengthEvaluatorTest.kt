package com.skal.deadbolt.core.generator

import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.generator.strength.PasswordStrengthEvaluator
import com.skal.deadbolt.core.generator.strength.StrengthTier
import com.skal.deadbolt.core.generator.strength.StrengthWarning
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class PasswordStrengthEvaluatorTest {

    @Test
    fun weakPasswordsScoreLowWithExpectedWarnings() {
        SecretChars.empty().use { empty ->
            val r = PasswordStrengthEvaluator.evaluate(empty)
            assertEquals(StrengthTier.VERY_WEAK, r.tier)
            assertEquals(0.0, r.estimatedEntropyBits)
            assertTrue(StrengthWarning.EMPTY in r.warnings)
        }

        SecretChars.wrapCopy("12345678".toCharArray()).use { seq ->
            val r = PasswordStrengthEvaluator.evaluate(seq)
            assertTrue(r.tier == StrengthTier.VERY_WEAK || r.tier == StrengthTier.WEAK)
            assertTrue(StrengthWarning.TOO_SHORT in r.warnings)
            assertTrue(StrengthWarning.ALPHABETICAL_OR_NUMERIC_SEQUENCE in r.warnings)
            assertTrue(StrengthWarning.SINGLE_CHARACTER_CLASS in r.warnings)
            assertTrue(StrengthWarning.COMMON_WEAK_PATTERN in r.warnings)
        }

        SecretChars.wrapCopy("aaaaaaaaaaaa".toCharArray()).use { rep ->
            val r = PasswordStrengthEvaluator.evaluate(rep)
            assertEquals(StrengthTier.VERY_WEAK, r.tier)
            assertTrue(StrengthWarning.REPEATED_SEQUENCE in r.warnings)
            assertTrue(StrengthWarning.LOW_UNIQUE_CHARACTERS in r.warnings)
            assertTrue(StrengthWarning.SINGLE_CHARACTER_CLASS in r.warnings)
        }

        SecretChars.wrapCopy("qwertyuiop12".toCharArray()).use { walk ->
            val r = PasswordStrengthEvaluator.evaluate(walk)
            assertTrue(r.tier == StrengthTier.VERY_WEAK || r.tier == StrengthTier.WEAK)
            assertTrue(StrengthWarning.KEYBOARD_WALK in r.warnings)
            assertTrue(StrengthWarning.COMMON_WEAK_PATTERN in r.warnings)
        }

        SecretChars.wrapCopy("password123".toCharArray()).use { common ->
            val r = PasswordStrengthEvaluator.evaluate(common)
            assertTrue(r.tier == StrengthTier.VERY_WEAK || r.tier == StrengthTier.WEAK)
            assertTrue(StrengthWarning.COMMON_WEAK_PATTERN in r.warnings)
            assertTrue(StrengthWarning.TOO_SHORT in r.warnings)
        }
    }

    @Test
    fun generatedPasswordsAndDicewarePassphrasesScoreStrongWithZeroWarnings() {
        val secretGen = SecretGenerator()

        SecretChars.wrapCopy("k9#Xm!4pQ2@vR7\$wN8&z".toCharArray()).use { sampleRandom ->
            val report = PasswordStrengthEvaluator.evaluate(sampleRandom)
            assertEquals(StrengthTier.VERY_STRONG, report.tier)
            assertTrue(report.warnings.isEmpty(), "Expected zero warnings, got ${report.warnings}")
        }

        secretGen.generatePassword(GeneratorPresets.STANDARD_LOGIN).use { generated ->
            val report = PasswordStrengthEvaluator.evaluate(generated.secret)
            assertTrue(
                report.tier == StrengthTier.STRONG || report.tier == StrengthTier.VERY_STRONG,
                "Expected STRONG/VERY_STRONG for 20-char random password, got $report"
            )
        }

        // Fixed 6-word & 7-word authentic EFF Diceware passphrases
        SecretChars.wrapCopy("abacus-chisel-dolphin-jasmine-lantern-velvet".toCharArray()).use { sixWord ->
            val report = PasswordStrengthEvaluator.evaluate(sixWord)
            assertTrue(
                report.tier == StrengthTier.STRONG || report.tier == StrengthTier.VERY_STRONG,
                "Expected STRONG/VERY_STRONG for 6-word Diceware, got $report"
            )
            assertTrue(report.warnings.isEmpty(), "Expected zero warnings, got ${report.warnings}")
        }

        SecretChars.wrapCopy("abacus-chisel-dolphin-jasmine-lantern-velvet-quartz".toCharArray()).use { sevenWord ->
            val report = PasswordStrengthEvaluator.evaluate(sevenWord)
            assertEquals(StrengthTier.VERY_STRONG, report.tier)
            assertTrue(report.warnings.isEmpty(), "Expected zero warnings, got ${report.warnings}")
        }
    }

    @Test
    fun unicodeAndTamilCharactersEvaluateCleanly() {
        SecretChars.wrapCopy("வணக்கம்!2026#தமிழ்🔑".toCharArray()).use { tamil ->
            val report = PasswordStrengthEvaluator.evaluate(tamil)
            assertTrue(report.length > 0)
            assertTrue(report.estimatedEntropyBits > 60.0)
        }
    }
}
