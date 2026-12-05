package com.skal.deadbolt.core.platform

import android.content.Intent
import androidx.activity.result.ActivityResult
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.lang.ref.WeakReference
import kotlinx.coroutines.CancellableContinuation
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.coroutines.resume

/**
 * Lifecycle-safe bridge attaching a single [FragmentActivity] and its pre-registered
 * [ActivityResultLauncher] so `:core:platform` can invoke `BiometricPrompt` and Android SAF
 * pickers without deprecated `startActivityForResult` or leaking Activity references.
 *
 * Step 5's Android setup calls `host.attach(this)` inside `MainActivity.onCreate()` before `STARTED`.
 */
class AndroidActivityHost {

    private val mutex = Mutex()
    private var activityRef: WeakReference<FragmentActivity>? = null
    private var safLauncher: ActivityResultLauncher<Intent>? = null
    private var pendingContinuation: CancellableContinuation<ActivityResult>? = null

    fun attach(activity: FragmentActivity) {
        activityRef = WeakReference(activity)
        safLauncher?.unregister()
        safLauncher = activity.activityResultRegistry.register(
            SAF_REGISTRY_KEY,
            ActivityResultContracts.StartActivityForResult()
        ) { result ->
            val cont = pendingContinuation
            pendingContinuation = null
            if (cont != null && cont.isActive) {
                cont.resume(result)
            }
        }
    }

    fun detach(activity: FragmentActivity) {
        if (activityRef?.get() === activity) {
            activityRef = null
            safLauncher?.unregister()
            safLauncher = null
            if (!activity.isChangingConfigurations) {
                pendingContinuation?.cancel()
                pendingContinuation = null
            }
        }
    }

    companion object {
        private const val SAF_REGISTRY_KEY = "deadbolt_saf_picker"
    }

    fun currentActivity(): FragmentActivity? {
        val act = activityRef?.get() ?: return null
        return if (act.isFinishing || act.isDestroyed) null else act
    }

    suspend fun launchActivityForResult(intent: Intent): ActivityResult? = mutex.withLock {
        val activity = currentActivity() ?: return@withLock null
        val launcher = safLauncher ?: return@withLock null

        suspendCancellableCoroutine { cont ->
            pendingContinuation = cont
            cont.invokeOnCancellation {
                if (pendingContinuation === cont) {
                    pendingContinuation = null
                }
            }
            ContextCompat.getMainExecutor(activity).execute {
                try {
                    launcher.launch(intent)
                } catch (_: Throwable) {
                    if (pendingContinuation === cont) {
                        pendingContinuation = null
                    }
                    if (cont.isActive) {
                        cont.resume(ActivityResult(android.app.Activity.RESULT_CANCELED, null))
                    }
                }
            }
        }
    }
}
