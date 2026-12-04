package com.skal.deadbolt.shared.ui.components

import androidx.compose.runtime.Composable

@Composable
actual fun PlatformBackHandler(
    enabled: Boolean,
    onBack: () -> Unit
) {
    // iOS navigation uses interactive edge-swipe / top-bar back controls.
}
