package com.skal.deadbolt.shared.ui.components

import androidx.compose.runtime.Composable
import androidx.compose.ui.window.Dialog

@Composable
actual fun SecureDialog(
    onDismissRequest: () -> Unit,
    content: @Composable () -> Unit
) {
    Dialog(onDismissRequest = onDismissRequest) {
        content()
    }
}
