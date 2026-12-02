package com.skal.deadbolt.core.platform

import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.platform.emergency.EmergencyKitData
import com.skal.deadbolt.core.platform.storage.BackupFileNaming
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class BackupFileNamingAndEmergencyKitTest {

    @Test
    fun backupAndEmergencyKitFilenamesFormatUtcAccuratelyAndSanitizeSegments() {
        // 2026-06-15T12:30:45Z == 1_781_526_645L
        assertEquals(
            "deadbolt-backup-2026-06-15-1230.kdbx",
            BackupFileNaming.formatBackupFileName(1_781_526_645L)
        )
        assertEquals(
            "deadbolt-emergency-kit-2026-06-15.pdf",
            BackupFileNaming.formatEmergencyKitFileName(1_781_526_645L)
        )
        assertEquals(
            "My-Vault-2026",
            BackupFileNaming.sanitizeFileNameSegment("  My/Vault: 2026*?  ")
        )
    }

    @Test
    fun emergencyKitDataRedactsSecretKeyAndWipesOnClose() {
        val rawKey = "DB1-ABCD-EFGH-JKLM-NPQR-STVW-XYZ2-3456"
        val secretKey = SecretChars.wrapCopy(rawKey.toCharArray())
        val kit = EmergencyKitData(
            vaultName = "Personal Vault",
            generatedDateIso = "2026-06-15",
            kdfSummary = "Argon2id (32 MiB, 3 iterations, 1 lane) • KDBX 4.1",
            secretKeyFormatted = secretKey
        )

        val rendered = kit.toString()
        assertFalse(rendered.contains(rawKey), "EmergencyKitData.toString() must never leak secretKeyFormatted")
        assertTrue(rendered.contains("REDACTED"))

        kit.close()
        assertTrue(secretKey.isDestroyed)
        assertFailsWith<IllegalStateException> { secretKey.copyChars() }
    }
}
