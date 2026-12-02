package com.skal.deadbolt

import androidx.compose.ui.window.ComposeUIViewController
import com.skal.deadbolt.shared.IosDeadboltContainerFactory

fun MainViewController() = ComposeUIViewController {
    val container = IosDeadboltContainerFactory.getOrCreate()
    DeadboltApp(container = container)
}
