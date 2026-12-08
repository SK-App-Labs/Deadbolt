package com.skal.deadbolt.autofill

import android.content.Context
import android.content.pm.PackageManager
import android.content.pm.Signature
import java.security.MessageDigest

/**
 * Extracts SHA-256 signing certificate fingerprints from installed Android packages via
 * `PackageManager.GET_SIGNING_CERTIFICATES` (API 29+) for APK certificate pinning checks.
 */
object AndroidApkSignatureVerifier {

    fun getPrimarySigningCertSha256(context: Context, packageName: String): String? =
        getSigningCertSha256Fingerprints(context, packageName).firstOrNull()

    fun getSigningCertSha256Fingerprints(context: Context, packageName: String): List<String> {
        if (packageName.isBlank()) return emptyList()
        return runCatching {
            val pm = context.packageManager
            @Suppress("DEPRECATION")
            val pkgInfo = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(
                    packageName,
                    PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong())
                )
            } else {
                pm.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
            }

            val signingInfo = pkgInfo.signingInfo ?: return emptyList()
            val signatures: Array<Signature> = if (signingInfo.hasMultipleSigners()) {
                signingInfo.apkContentsSigners ?: emptyArray()
            } else {
                signingInfo.signingCertificateHistory ?: emptyArray()
            }

            val digest = MessageDigest.getInstance("SHA-256")
            signatures.map { sig ->
                val hash = digest.digest(sig.toByteArray())
                formatColonHex(hash)
            }.distinct()
        }.getOrDefault(emptyList())
    }

    private fun formatColonHex(bytes: ByteArray): String {
        val hex = "0123456789ABCDEF"
        val sb = StringBuilder(bytes.size * 3)
        for (i in bytes.indices) {
            if (i > 0) sb.append(':')
            val v = bytes[i].toInt() and 0xFF
            sb.append(hex[v ushr 4])
            sb.append(hex[v and 0x0F])
        }
        return sb.toString()
    }
}
