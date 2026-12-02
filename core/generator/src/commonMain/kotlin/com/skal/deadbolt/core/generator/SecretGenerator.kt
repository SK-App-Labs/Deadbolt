package com.skal.deadbolt.core.generator

import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.crypto.random.SecureRandomProvider
import com.skal.deadbolt.core.crypto.random.platformSecureRandom
import com.skal.deadbolt.core.generator.passphrase.EffLargeWordlist
import com.skal.deadbolt.core.generator.passphrase.PassphraseCasing
import com.skal.deadbolt.core.generator.passphrase.PassphraseGenerator
import com.skal.deadbolt.core.generator.passphrase.PassphraseSpec
import com.skal.deadbolt.core.generator.passphrase.Wordlist
import com.skal.deadbolt.core.generator.random.PasswordSpec
import com.skal.deadbolt.core.generator.random.RandomPasswordGenerator
import com.skal.deadbolt.core.generator.strength.StrengthTier

enum class GeneratorMode {
    RANDOM_PASSWORD,
    PASSPHRASE
}

enum class SecretCharClass {
    LETTER,
    DIGIT,
    SYMBOL,
    SEPARATOR
}

/**
 * Classifies individual characters for monospace color-coding in Compose UI while iterating
 * [SecretChars.useChars] (zero plaintext [String] creation).
 */
object SecretCharClassifier {

    fun classify(ch: Char, separator: Char? = null): SecretCharClass = when {
        separator != null && ch == separator -> SecretCharClass.SEPARATOR
        ch.isWhitespace() -> SecretCharClass.SEPARATOR
        ch.isLetter() -> SecretCharClass.LETTER
        ch.isDigit() -> SecretCharClass.DIGIT
        else -> SecretCharClass.SYMBOL
    }
}

/**
 * Memory-safe generator output container. Maps cleanly onto `:core:vault`'s `GeneratorHistoryRecord`
 * inside `:shared` without coupling `:core:generator` to `:core:vault`.
 */
class GeneratedSecret(
    val secret: SecretChars,
    val mode: GeneratorMode,
    val entropyBits: Double,
    val strengthTier: StrengthTier,
    val createdAtEpochSeconds: Long
) : AutoCloseable {

    override fun close() {
        secret.close()
    }

    override fun toString(): String =
        "GeneratedSecret(mode=$mode, entropyBits=$entropyBits, tier=$strengthTier, secret=REDACTED)"
}

object GeneratorPresets {
    val STANDARD_LOGIN: PasswordSpec = PasswordSpec(
        length = 20,
        includeUppercase = true,
        includeLowercase = true,
        includeDigits = true,
        includeSymbols = true,
        excludeAmbiguous = false,
        requireEachSelectedClass = true
    )

    val MAX_STRENGTH: PasswordSpec = PasswordSpec(
        length = 32,
        includeUppercase = true,
        includeLowercase = true,
        includeDigits = true,
        includeSymbols = true,
        excludeAmbiguous = false,
        requireEachSelectedClass = true
    )

    val MEMORABLE_PASSPHRASE: PassphraseSpec = PassphraseSpec(
        wordCount = 6,
        separator = '-',
        casing = PassphraseCasing.LOWERCASE,
        includeNumber = false
    )

    val MASTER_PASSWORD: PassphraseSpec = PassphraseSpec(
        wordCount = 7,
        separator = '-',
        casing = PassphraseCasing.LOWERCASE,
        includeNumber = false
    )
}

/**
 * Unified entry point for generating random passwords, EFF Diceware passphrases,
 * and live entropy previews for UI sliders.
 */
class SecretGenerator(
    random: SecureRandomProvider = platformSecureRandom(),
    wordlist: Wordlist = EffLargeWordlist,
    private val clockEpochSeconds: () -> Long = { 0L }
) : SecretGeneratorContract {

    private val passwordGenerator = RandomPasswordGenerator(random)
    private val passphraseGenerator = PassphraseGenerator(random, wordlist)

    fun generatePassword(
        spec: PasswordSpec = GeneratorPresets.STANDARD_LOGIN
    ): GeneratedSecret {
        val secret = passwordGenerator.generate(spec)
        val entropyBits = passwordGenerator.calculateEntropyBits(spec)
        return GeneratedSecret(
            secret = secret,
            mode = GeneratorMode.RANDOM_PASSWORD,
            entropyBits = entropyBits,
            strengthTier = StrengthTier.fromEntropyBits(entropyBits),
            createdAtEpochSeconds = clockEpochSeconds()
        )
    }

    fun generatePassphrase(
        spec: PassphraseSpec = GeneratorPresets.MEMORABLE_PASSPHRASE
    ): GeneratedSecret {
        val secret = passphraseGenerator.generate(spec)
        val entropyBits = passphraseGenerator.calculateEntropyBits(spec)
        return GeneratedSecret(
            secret = secret,
            mode = GeneratorMode.PASSPHRASE,
            entropyBits = entropyBits,
            strengthTier = StrengthTier.fromEntropyBits(entropyBits),
            createdAtEpochSeconds = clockEpochSeconds()
        )
    }

    fun calculatePasswordEntropy(spec: PasswordSpec): Double =
        passwordGenerator.calculateEntropyBits(spec)

    fun calculatePassphraseEntropy(spec: PassphraseSpec): Double =
        passphraseGenerator.calculateEntropyBits(spec)
}
