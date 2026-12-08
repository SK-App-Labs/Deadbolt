@file:OptIn(ExperimentalForeignApi::class, BetaInteropApi::class)

package com.skal.deadbolt.core.vault

import com.skal.deadbolt.core.crypto.memory.SecretBytes
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.crypto.totp.TotpGenerator
import com.skal.deadbolt.core.vault.autofill.AutofillCandidate
import com.skal.deadbolt.core.vault.autofill.AutofillMatcher
import com.skal.deadbolt.core.vault.autofill.AutofillQuery
import com.skal.deadbolt.core.vault.autofill.ExtensionKdfCheck
import com.skal.deadbolt.core.vault.autofill.QuickTypeIdentityExtractor
import com.skal.deadbolt.core.vault.autofill.QuickTypeIdentityRecord
import com.skal.deadbolt.core.vault.autofill.VaultExtensionGuard
import com.skal.deadbolt.core.vault.codec.Utf8SecretDecoder
import com.skal.deadbolt.core.vault.kdbx.KdbxCodec
import com.skal.deadbolt.core.vault.kdbx.VaultCredentials
import com.skal.deadbolt.core.vault.model.Vault
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.core.vault.totp.OtpAuthUriParser
import com.skal.deadbolt.core.vault.totp.OtpParseResult
import kotlinx.cinterop.BetaInteropApi
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.usePinned
import platform.Foundation.NSData
import platform.Foundation.NSMutableData
import platform.Foundation.appendBytes
import platform.posix.memcpy
import platform.posix.memset

data class IosAutoFillCandidate(
    val entryUuidHex: String,
    val title: String,
    val username: String,
    val url: String,
    val hasPassword: Boolean,
    val hasTotp: Boolean
)

class IosAutoFillCredentialPayload(
    val entryUuidHex: String,
    val title: String,
    val username: String,
    val passwordUtf8: NSMutableData,
    val totpCodeUtf8: NSMutableData?,
    val totpRemainingSeconds: Int
) {
    fun wipe() {
        wipeMutableNsData(passwordUtf8)
        wipeMutableNsData(totpCodeUtf8)
    }
}

sealed class IosAutoFillOpenResult {
    class Success(val session: IosAutoFillSession) : IosAutoFillOpenResult()
    data object WrongCredentials : IosAutoFillOpenResult()
    class KdfMemoryTooHigh(
        val requiredMemoryKiB: Int,
        val maxSupportedKiB: Int
    ) : IosAutoFillOpenResult() {
        val requiredMemoryMiB: Int get() = (requiredMemoryKiB + 1023) / 1024
        val maxSupportedMiB: Int get() = maxSupportedKiB / 1024
    }
    class CorruptedVault(val message: String) : IosAutoFillOpenResult()
}

/**
 * Ephemeral decrypted vault session confined to a single iOS AutoFill Extension request.
 * Callers MUST invoke [close] on completion, cancellation, backgrounding, or deinit.
 */
class IosAutoFillSession internal constructor(
    private var vault: Vault?
) : AutoCloseable {

    val isClosed: Boolean
        get() = vault?.isClosed ?: true

    fun findCandidates(serviceDomain: String?): List<IosAutoFillCandidate> {
        val v = vault ?: return emptyList()
        if (v.isClosed) return emptyList()
        val host = serviceDomain?.let { AutofillMatcher.extractHost(it) } ?: return emptyList()
        val matchResult = AutofillMatcher.match(
            vault = v,
            query = AutofillQuery(webDomain = host)
        )
        return matchResult.candidates.map(::toIosCandidate)
    }

    fun listAllActiveEntries(): List<IosAutoFillCandidate> {
        val v = vault ?: return emptyList()
        if (v.isClosed) return emptyList()
        val recycleBinUuids = v.collectRecycleBinGroupUuids()
        return v.rootGroup.allEntriesWithParent()
            .asSequence()
            .filter { (parentUuid, entry) ->
                parentUuid !in recycleBinUuids &&
                    (entry.password.size > 0 || entry.username.isNotBlank() || OtpAuthUriParser.hasTotpConfigured(entry))
            }
            .map { (_, entry) ->
                IosAutoFillCandidate(
                    entryUuidHex = entry.uuid.toHyphenatedString(),
                    title = entry.title.ifBlank { "Untitled Entry" },
                    username = entry.username,
                    url = entry.url,
                    hasPassword = entry.password.size > 0,
                    hasTotp = OtpAuthUriParser.hasTotpConfigured(entry)
                )
            }
            .sortedWith(
                compareBy<IosAutoFillCandidate> { it.title.lowercase() }
                    .thenBy { it.username.lowercase() }
            )
            .toList()
    }

    fun extractQuickTypeIdentities(): List<QuickTypeIdentityRecord> {
        val v = vault ?: return emptyList()
        if (v.isClosed) return emptyList()
        return QuickTypeIdentityExtractor.extract(v)
    }

    fun readCredentialPayload(
        entryUuidHex: String,
        nowEpochSeconds: Long
    ): IosAutoFillCredentialPayload? {
        val v = vault ?: return null
        if (v.isClosed) return null
        val uuid = runCatching { VaultUuid.fromHex(entryUuidHex) }.getOrNull() ?: return null
        val entry = v.rootGroup.findEntry(uuid) ?: return null
        val parentGroupUuid = v.rootGroup.findParentGroupUuid(uuid)
        if (parentGroupUuid != null && v.isGroupInRecycleBin(parentGroupUuid)) {
            return null
        }

        val passwordData = entry.password.toUtf8SecretBytes().use { utf8 ->
            utf8.useBytes { bytes -> toMutableNsData(bytes) }
        }

        var totpData: NSMutableData? = null
        var totpRemaining = 0
        try {
            if (OtpAuthUriParser.hasTotpConfigured(entry)) {
                runCatching {
                    OtpAuthUriParser.parseFromEntry(entry)?.use { parsed ->
                        if (parsed is OtpParseResult.Valid) {
                            val cfg = parsed.config
                            TotpGenerator.generate(
                                secret = cfg.secret,
                                epochSeconds = nowEpochSeconds,
                                periodSeconds = cfg.periodSeconds,
                                digits = cfg.digits,
                                algorithm = cfg.algorithm
                            ).use { code ->
                                totpRemaining = code.remainingSeconds
                                totpData = code.code.toUtf8SecretBytes().use { utf8 ->
                                    utf8.useBytes { bytes -> toMutableNsData(bytes) }
                                }
                            }
                        }
                    }
                }
            }
            return IosAutoFillCredentialPayload(
                entryUuidHex = entry.uuid.toHyphenatedString(),
                title = entry.title.ifBlank { "Untitled Entry" },
                username = entry.username,
                passwordUtf8 = passwordData,
                totpCodeUtf8 = totpData,
                totpRemainingSeconds = totpRemaining
            )
        } catch (t: Throwable) {
            wipeMutableNsData(passwordData)
            wipeMutableNsData(totpData)
            throw t
        }
    }

    override fun close() {
        vault?.close()
        vault = null
    }

    private fun toIosCandidate(candidate: AutofillCandidate): IosAutoFillCandidate =
        IosAutoFillCandidate(
            entryUuidHex = candidate.entryUuid.toHyphenatedString(),
            title = candidate.title.ifBlank { "Untitled Entry" },
            username = candidate.username,
            url = candidate.url,
            hasPassword = candidate.hasPassword,
            hasTotp = candidate.hasTotp
        )
}

/**
 * Headless entry point for the iOS AutoFill Credential Provider Extension (`DeadboltAutoFillCore.framework`).
 *
 * Security & memory invariants:
 * - Zero Compose UI, Skiko, or `:shared` dependencies.
 * - Rejects KDBX containers requiring > 48 MiB Argon2 RAM before allocating KDF buffers.
 * - Immediately zero-fills Swift-provided `NSMutableData` secret inputs and intermediate Kotlin arrays.
 */
object IosAutoFillVaultEngine {

    const val MAX_EXTENSION_KDF_MEMORY_KIB: Int = VaultExtensionGuard.MAX_EXTENSION_KDF_MEMORY_KIB

    fun extractHost(rawUrlOrDomain: String): String? =
        AutofillMatcher.extractHost(rawUrlOrDomain)

    fun inspectKdfMemoryKiB(kdbxData: NSData): Int {
        val kdbxBytes = copyToByteArray(kdbxData)
        return when (val check = VaultExtensionGuard.inspectHeaderForExtension(kdbxBytes)) {
            is ExtensionKdfCheck.Allowed -> check.metadata.kdfParams.memoryKiB
            is ExtensionKdfCheck.MemoryTooHigh -> check.requiredMemoryKiB
            is ExtensionKdfCheck.InvalidHeader -> -1
        }
    }

    fun openWithMasterPassword(
        kdbxData: NSData,
        masterPasswordData: NSMutableData,
        keyFileData: NSMutableData? = null
    ): IosAutoFillOpenResult {
        val kdbxBytes = copyToByteArray(kdbxData)
        var passwordBytes: ByteArray? = null
        var passwordChars: SecretChars? = null
        var keyFileBytes: SecretBytes? = null

        try {
            val codec = KdbxCodec()
            when (val check = VaultExtensionGuard.inspectHeaderForExtension(kdbxBytes, codec)) {
                is ExtensionKdfCheck.MemoryTooHigh ->
                    return IosAutoFillOpenResult.KdfMemoryTooHigh(
                        requiredMemoryKiB = check.requiredMemoryKiB,
                        maxSupportedKiB = check.maxSupportedKiB
                    )
                is ExtensionKdfCheck.InvalidHeader ->
                    return IosAutoFillOpenResult.CorruptedVault(check.reason)
                is ExtensionKdfCheck.Allowed -> Unit
            }

            val rawPwBytes = copyToByteArray(masterPasswordData)
            passwordBytes = rawPwBytes
            passwordChars = Utf8SecretDecoder.decodeToSecretChars(rawPwBytes)

            keyFileBytes = keyFileData?.takeIf { it.length > 0uL }?.let { data ->
                SecretBytes.adopt(copyToByteArray(data))
            }

            return VaultCredentials(
                masterPassword = passwordChars,
                keyFileRawBytes = keyFileBytes
            ).use { creds ->
                val vault = codec.read(kdbxBytes, creds)
                IosAutoFillOpenResult.Success(IosAutoFillSession(vault))
            }
        } catch (_: VaultAuthenticationException) {
            return IosAutoFillOpenResult.WrongCredentials
        } catch (e: VaultCorruptionException) {
            return IosAutoFillOpenResult.CorruptedVault(e.message ?: "Vault file is corrupted.")
        } catch (e: VaultFormatException) {
            return IosAutoFillOpenResult.CorruptedVault(e.message ?: "Malformed or unsupported KDBX 4 vault.")
        } catch (t: Throwable) {
            return IosAutoFillOpenResult.CorruptedVault(t.message ?: "Failed to open vault.")
        } finally {
            wipeMutableNsData(masterPasswordData)
            wipeMutableNsData(keyFileData)
            passwordBytes?.fill(0)
            passwordChars?.close()
            keyFileBytes?.close()
        }
    }

    fun openWithBiometricCompositeKey(
        kdbxData: NSData,
        compositeKeyData: NSMutableData
    ): IosAutoFillOpenResult {
        val kdbxBytes = copyToByteArray(kdbxData)
        var secretKey: SecretBytes? = null

        try {
            val codec = KdbxCodec()
            when (val check = VaultExtensionGuard.inspectHeaderForExtension(kdbxBytes, codec)) {
                is ExtensionKdfCheck.MemoryTooHigh ->
                    return IosAutoFillOpenResult.KdfMemoryTooHigh(
                        requiredMemoryKiB = check.requiredMemoryKiB,
                        maxSupportedKiB = check.maxSupportedKiB
                    )
                is ExtensionKdfCheck.InvalidHeader ->
                    return IosAutoFillOpenResult.CorruptedVault(check.reason)
                is ExtensionKdfCheck.Allowed -> Unit
            }

            secretKey = SecretBytes.adopt(copyToByteArray(compositeKeyData))
            return VaultCredentials.fromCompositeKey(secretKey).use { creds ->
                val vault = codec.read(kdbxBytes, creds)
                IosAutoFillOpenResult.Success(IosAutoFillSession(vault))
            }
        } catch (_: VaultAuthenticationException) {
            return IosAutoFillOpenResult.WrongCredentials
        } catch (e: VaultCorruptionException) {
            return IosAutoFillOpenResult.CorruptedVault(e.message ?: "Vault file is corrupted.")
        } catch (e: VaultFormatException) {
            return IosAutoFillOpenResult.CorruptedVault(e.message ?: "Malformed or unsupported KDBX 4 vault.")
        } catch (t: Throwable) {
            return IosAutoFillOpenResult.CorruptedVault(t.message ?: "Failed to unlock vault with biometric key.")
        } finally {
            wipeMutableNsData(compositeKeyData)
            secretKey?.close()
        }
    }
}

private fun toMutableNsData(bytes: ByteArray): NSMutableData {
    val out = NSMutableData()
    if (bytes.isNotEmpty()) {
        bytes.usePinned { pinned ->
            out.appendBytes(bytes = pinned.addressOf(0), length = bytes.size.toULong())
        }
    }
    return out
}

private fun copyToByteArray(data: NSData): ByteArray {
    val len = data.length.toInt()
    if (len == 0) return ByteArray(0)
    val ptr = data.bytes ?: return ByteArray(0)
    val out = ByteArray(len)
    out.usePinned { pinned ->
        memcpy(pinned.addressOf(0), ptr, data.length)
    }
    return out
}

private fun wipeMutableNsData(data: NSMutableData?) {
    if (data == null) return
    val len = data.length
    val ptr = data.mutableBytes
    if (ptr != null && len > 0uL) {
        memset(ptr, 0, len)
    }
}
