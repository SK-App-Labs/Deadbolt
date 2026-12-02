package com.skal.deadbolt.core.platform.clipboard

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import java.nio.CharBuffer

/**
 * Android [PlatformClipboardBackend] attaching `EXTRA_IS_SENSITIVE = true` across API 29–37
 * and clearing via `clearPrimaryClip()` with safe OEM fallback.
 */
class AndroidClipboardBackend(
    context: Context
) : PlatformClipboardBackend {

    private val clipboardManager: ClipboardManager =
        context.applicationContext.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager

    override fun writeSensitive(label: String, chars: CharArray, ttlSeconds: Int) {
        val copy = chars.copyOf()
        try {
            val clip = ClipData.newPlainText(label, CharBuffer.wrap(copy))
            clip.description.extras = PersistableBundle().apply {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                } else {
                    putBoolean(LEGACY_EXTRA_IS_SENSITIVE, true)
                }
            }
            clipboardManager.setPrimaryClip(clip)
        } finally {
            copy.fill('\u0000')
        }
    }

    override fun writePlainText(label: String, text: String, ttlSeconds: Int) {
        val clip = ClipData.newPlainText(label, text)
        clipboardManager.setPrimaryClip(clip)
    }

    override fun clear() {
        try {
            clipboardManager.clearPrimaryClip()
        } catch (_: Throwable) {
            // Safe fallback on OEM ROMs where clearPrimaryClip may throw
            try {
                clipboardManager.setPrimaryClip(ClipData.newPlainText("", ""))
            } catch (_: Throwable) {
                // Best-effort clear
            }
        }
    }

    companion object {
        private const val LEGACY_EXTRA_IS_SENSITIVE = "android.content.extra.IS_SENSITIVE"
    }
}
