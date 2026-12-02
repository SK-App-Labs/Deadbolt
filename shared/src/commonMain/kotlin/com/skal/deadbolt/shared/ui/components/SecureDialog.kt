package com.skal.deadbolt.shared.ui.components

import androidx.compose.runtime.Composable

/**
 * Cross-platform Compose Dialog wrapper that enforces `SecureFlagPolicy.SecureOn` and
 * `WindowManager.LayoutParams.FLAG_SECURE` on Android to prevent screenshots and screen recordings.
 */
@Composable
expect fun SecureDialog(
    onDismissRequest: () -> Unit,
    dismissOnBackPress: Boolean = true,
    dismissOnClickOutside: Boolean = true,
    content: @Composable () -> Unit
)
