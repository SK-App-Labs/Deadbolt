package com.skal.deadbolt.core.generator

import com.skal.deadbolt.core.generator.strength.StrengthTier
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class GeneratorMemoryHygieneTest {

    @Test
    fun generatedSecretCloseWipesBackingSecretAndToStringRedactsPlaintext() {
        val fixedClock = 1_780_000_000L
        val generator = SecretGenerator(clockEpochSeconds = { fixedClock })

        val generated = generator.generatePassword(GeneratorPresets.STANDARD_LOGIN)
        assertEquals(GeneratorMode.RANDOM_PASSWORD, generated.mode)
        assertEquals(fixedClock, generated.createdAtEpochSeconds)
        assertEquals(StrengthTier.VERY_STRONG, generated.strengthTier)

        val leakedCopy = generated.secret.copyChars().concatToString()
        val rendered = generated.toString()
        assertFalse(rendered.contains(leakedCopy), "GeneratedSecret.toString() leaked plaintext secret!")
        assertTrue(rendered.contains("REDACTED"))

        generated.close()
        assertTrue(generated.secret.isDestroyed)
        assertFailsWith<IllegalStateException> {
            generated.secret.copyChars()
        }
    }

    @Test
    fun secretCharClassifierAccuratelyClassifiesAllCharacterTypes() {
        assertEquals(SecretCharClass.LETTER, SecretCharClassifier.classify('A'))
        assertEquals(SecretCharClass.LETTER, SecretCharClassifier.classify('z'))
        assertEquals(SecretCharClass.LETTER, SecretCharClassifier.classify('அ'))
        assertEquals(SecretCharClass.DIGIT, SecretCharClassifier.classify('7'))
        assertEquals(SecretCharClass.SYMBOL, SecretCharClassifier.classify('!'))
        assertEquals(SecretCharClass.SYMBOL, SecretCharClassifier.classify('-'))
        assertEquals(SecretCharClass.SEPARATOR, SecretCharClassifier.classify(' '))
        assertEquals(SecretCharClass.SEPARATOR, SecretCharClassifier.classify('-', separator = '-'))
        assertEquals(SecretCharClass.SEPARATOR, SecretCharClassifier.classify('_', separator = '_'))
    }
}
