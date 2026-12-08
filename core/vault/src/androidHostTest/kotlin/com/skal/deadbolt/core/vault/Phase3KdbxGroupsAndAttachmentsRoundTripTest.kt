package com.skal.deadbolt.core.vault

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.crypto.primitives.Argon2Params
import com.skal.deadbolt.core.crypto.primitives.Argon2Variant
import com.skal.deadbolt.core.vault.kdbx.KdbxCodec
import com.skal.deadbolt.core.vault.kdbx.KdbxWriteOptions
import com.skal.deadbolt.core.vault.kdbx.VaultCredentials
import com.skal.deadbolt.core.vault.model.Vault
import com.skal.deadbolt.core.vault.model.VaultEntry
import com.skal.deadbolt.core.vault.model.VaultTimes
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.core.vault.ops.VaultMutator
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class Phase3KdbxGroupsAndAttachmentsRoundTripTest {

    @Test
    fun nestedFoldersAndAttachmentsRoundTripThroughKdbx41() {
        val now = 1_750_000_000L
        val workId = VaultUuid.random()
        val devOpsId = VaultUuid.random()
        val entryId = VaultUuid.random()
        val payload = ByteArray(4096) { idx -> ((idx * 17) and 0xFF).toByte() }
        val secretPayload = SecretBytes.wrapCopy(payload)
        val entry = VaultEntry(
            uuid = entryId,
            times = VaultTimes.now(now),
            title = "Prod Bastion",
            username = "ops",
            password = SecretChars.wrapCopy("Bastion#Key!99".toCharArray())
        )
        val creds = VaultCredentials(masterPassword = SecretChars.wrapCopy("master-pass-phase3".toCharArray()))
        val fastOpts = KdbxWriteOptions(
            kdfParams = Argon2Params(Argon2Variant.ARGON2_ID, memoryKiB = 64, iterations = 1, parallelism = 1)
        )

        val v0 = Vault.createEmpty(databaseName = "RoundTrip Vault", nowEpochSeconds = now)
        var v1: Vault? = null
        var v2: Vault? = null
        var v3: Vault? = null
        var v4: Vault? = null
        try {
            v1 = VaultMutator.createGroup(v0, "Work", groupUuid = workId, nowEpochSeconds = now + 1)
            v2 = VaultMutator.createGroup(v1, "DevOps", parentGroupUuid = workId, groupUuid = devOpsId, nowEpochSeconds = now + 2)
            v3 = VaultMutator.addEntry(v2, entry, targetGroupUuid = devOpsId, nowEpochSeconds = now + 3)
            v4 = VaultMutator.attachBinaryToEntry(
                v3,
                entryId,
                "bastion.key",
                secretPayload,
                isProtected = true,
                nowEpochSeconds = now + 4
            )

            val encoded = KdbxCodec().write(v4, creds, fastOpts)
            KdbxCodec().read(encoded, creds).use { decoded ->
                assertEquals(listOf("RoundTrip Vault", "Work", "DevOps"), decoded.rootGroup.findGroupPath(devOpsId))
                assertEquals(devOpsId, decoded.rootGroup.findParentGroupUuid(entryId))
                val restoredEntry = assertNotNull(decoded.rootGroup.findEntry(entryId))
                val refId = assertNotNull(restoredEntry.attachmentRefs["bastion.key"])
                val restoredAttachment = assertNotNull(decoded.attachments[refId])
                assertTrue(restoredAttachment.isProtected)
                restoredAttachment.data.useBytes { actual ->
                    assertContentEquals(payload, actual)
                }
            }
        } finally {
            payload.fill(0)
            secretPayload.close()
            entry.close()
            creds.close()
            listOf(v4, v3, v2, v1, v0).forEach { it?.close() }
        }
    }
}
