package com.skal.deadbolt.core.platform.security

import android.app.Activity
import android.app.Dialog
import android.view.Window
import android.view.WindowManager

/**
 * Enforces `WindowManager.LayoutParams.FLAG_SECURE` on every Activity, Dialog, and BottomSheet
 * window to prevent screenshots, screen recording, and Recents thumbnail leaks.
 */
fun Window.applyFlagSecure() {
    setFlags(
        WindowManager.LayoutParams.FLAG_SECURE,
        WindowManager.LayoutParams.FLAG_SECURE
    )
}

fun Activity.applyFlagSecure() {
    window?.applyFlagSecure()
}

fun Dialog.applyFlagSecure() {
    window?.applyFlagSecure()
}
