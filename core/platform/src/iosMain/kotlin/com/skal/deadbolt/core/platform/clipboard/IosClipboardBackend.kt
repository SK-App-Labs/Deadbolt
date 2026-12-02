package com.skal.deadbolt.core.platform.clipboard

import platform.Foundation.NSDate
import platform.Foundation.dateWithTimeIntervalSinceNow
import platform.UIKit.UIPasteboard
import platform.UIKit.UIPasteboardOptionExpirationDate
import platform.UIKit.UIPasteboardOptionLocalOnly

/**
 * Native iOS `UIPasteboard` backend setting `localOnly = true` (blocks Universal Clipboard sync)
 * and `expirationDate = now + ttlSeconds`.
 */
class IosClipboardBackend : PlatformClipboardBackend {

    override fun writeSensitive(label: String, chars: CharArray, ttlSeconds: Int) {
        val value = chars.concatToString()
        setPasteboardValue(value, ttlSeconds)
    }

    override fun writePlainText(label: String, text: String, ttlSeconds: Int) {
        setPasteboardValue(text, ttlSeconds)
    }

    override fun clear() {
        UIPasteboard.generalPasteboard.items = emptyList<Any>()
    }

    private fun setPasteboardValue(value: String, ttlSeconds: Int) {
        val expiration = NSDate.dateWithTimeIntervalSinceNow(ttlSeconds.toDouble())
        val item: Map<Any?, Any> = mapOf("public.utf8-plain-text" to value)
        val options: Map<Any?, Any> = mapOf(
            UIPasteboardOptionLocalOnly to true,
            UIPasteboardOptionExpirationDate to expiration
        )
        UIPasteboard.generalPasteboard.setItems(listOf(item), options = options)
    }
}
