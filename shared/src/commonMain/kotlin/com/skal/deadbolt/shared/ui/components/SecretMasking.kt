package com.skal.deadbolt.shared.ui.components

import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.generator.GeneratorMode
import com.skal.deadbolt.core.vault.model.EntryCategory

object SecretMasking {
    const val FIXED_SECRET_MASK: String = "\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022" // 10 fixed bullets
    fun mask(secret: SecretChars?): String = FIXED_SECRET_MASK
    fun maskForLength(secretLength: Int): String = FIXED_SECRET_MASK
}

object EntryCategoryUiRules {
    val manualCreationCategories: List<EntryCategory> = listOf(
        EntryCategory.LOGIN,
        EntryCategory.CARD,
        EntryCategory.SECURE_NOTE,
        EntryCategory.IDENTITY
    )
}

enum class GeneratorPresetId(val mode: GeneratorMode, val label: String) {
    PASSWORD_STANDARD(GeneratorMode.RANDOM_PASSWORD, "Standard (20)"),
    PASSWORD_MAX(GeneratorMode.RANDOM_PASSWORD, "Max (32)"),
    PASSPHRASE_MEMORABLE(GeneratorMode.PASSPHRASE, "6 Words"),
    PASSPHRASE_MASTER(GeneratorMode.PASSPHRASE, "7 Words (Master)");

    companion object {
        fun presetsFor(mode: GeneratorMode): List<GeneratorPresetId> =
            entries.filter { it.mode == mode }
    }
}
