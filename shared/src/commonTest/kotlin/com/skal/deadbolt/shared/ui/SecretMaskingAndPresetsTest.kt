package com.skal.deadbolt.shared.ui

import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.generator.GeneratorMode
import com.skal.deadbolt.core.vault.model.EntryCategory
import com.skal.deadbolt.shared.ui.components.EntryCategoryUiRules
import com.skal.deadbolt.shared.ui.components.GeneratorPresetId
import com.skal.deadbolt.shared.ui.components.SecretMasking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class SecretMaskingAndPresetsTest {

    @Test
    fun secretMaskAlwaysReturnsFixedLengthBulletsIndependentOfSecretLength() {
        val pin = SecretChars.wrapCopy("1234".toCharArray())
        val longPw = SecretChars.wrapCopy("correct-horse-battery-staple-99!#".toCharArray())
        try {
            val maskedPin = SecretMasking.mask(pin)
            val maskedLong = SecretMasking.mask(longPw)
            val maskedNull = SecretMasking.mask(null)

            assertEquals(10, maskedPin.length)
            assertEquals(SecretMasking.FIXED_SECRET_MASK, maskedPin)
            assertEquals(SecretMasking.FIXED_SECRET_MASK, maskedLong)
            assertEquals(SecretMasking.FIXED_SECRET_MASK, maskedNull)
            assertEquals(SecretMasking.FIXED_SECRET_MASK, SecretMasking.maskForLength(4))
            assertEquals(SecretMasking.FIXED_SECRET_MASK, SecretMasking.maskForLength(64))
        } finally {
            pin.close()
            longPw.close()
        }
    }

    @Test
    fun generatorPresetsFilterStrictlyByActiveMode() {
        val passwordPresets = GeneratorPresetId.presetsFor(GeneratorMode.RANDOM_PASSWORD)
        assertEquals(2, passwordPresets.size)
        assertTrue(passwordPresets.all { it.mode == GeneratorMode.RANDOM_PASSWORD })

        val passphrasePresets = GeneratorPresetId.presetsFor(GeneratorMode.PASSPHRASE)
        assertEquals(2, passphrasePresets.size)
        assertTrue(passphrasePresets.all { it.mode == GeneratorMode.PASSPHRASE })
    }

    @Test
    fun manualEntryCategoriesExcludePasskeyAndIncludeCoreFour() {
        val categories = EntryCategoryUiRules.manualCreationCategories
        assertEquals(4, categories.size)
        assertFalse(categories.contains(EntryCategory.PASSKEY))
        assertTrue(categories.contains(EntryCategory.LOGIN))
        assertTrue(categories.contains(EntryCategory.CARD))
        assertTrue(categories.contains(EntryCategory.SECURE_NOTE))
        assertTrue(categories.contains(EntryCategory.IDENTITY))
    }
}
