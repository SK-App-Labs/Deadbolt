package com.skal.deadbolt.core.platform.security

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import androidx.core.content.ContextCompat
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner

/**
 * Hooks [AutoLockController] into Android's [ProcessLifecycleOwner] (`ON_STOP` / `ON_START`)
 * and `Intent.ACTION_SCREEN_OFF` (registered with `RECEIVER_NOT_EXPORTED`).
 */
class AndroidAutoLockObserver(
    context: Context,
    private val controller: AutoLockController
) {
    private val appContext: Context = context.applicationContext
    private var started: Boolean = false

    private val lifecycleObserver = object : DefaultLifecycleObserver {
        override fun onStart(owner: LifecycleOwner) {
            controller.onAppForegrounded()
        }

        override fun onStop(owner: LifecycleOwner) {
            controller.onAppBackgrounded()
        }
    }

    private val screenOffReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action == Intent.ACTION_SCREEN_OFF) {
                controller.onScreenOff()
            }
        }
    }

    fun start() {
        if (started) return
        started = true
        ProcessLifecycleOwner.get().lifecycle.addObserver(lifecycleObserver)
        ContextCompat.registerReceiver(
            appContext,
            screenOffReceiver,
            IntentFilter(Intent.ACTION_SCREEN_OFF),
            ContextCompat.RECEIVER_NOT_EXPORTED
        )
    }

    fun stop() {
        if (!started) return
        started = false
        ProcessLifecycleOwner.get().lifecycle.removeObserver(lifecycleObserver)
        try {
            appContext.unregisterReceiver(screenOffReceiver)
        } catch (_: IllegalArgumentException) {
            // Receiver already unregistered
        }
    }
}
