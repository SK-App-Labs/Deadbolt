package com.skal.deadbolt.shared.ui.components

import androidx.compose.runtime.Composable

/**
 * Cross-platform Compose Dialog wrapper that enforces `WindowManager.LayoutParams.FLAG_SECURE`
 * on the Android dialog window to prevent screenshots and screen recordings.
 */
@Composable
expect fun SecureDialog(
    onDismissRequest: () -> Unit,
    content: @Composable () -> Unit
)
