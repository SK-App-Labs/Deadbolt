package com.skal.deadbolt.core.platform

import android.content.Intent
import androidx.activity.result.ActivityResult
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.lang.ref.WeakReference
import java.util.WeakHashMap
import kotlinx.coroutines.CancellableContinuation
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.coroutines.resume

/**
 * Lifecycle-safe bridge maintaining an Activity stack and per-activity pre-registered
 * [ActivityResultLauncher] instances so `:core:platform` can invoke `BiometricPrompt` from the
 * topmost active [FragmentActivity] (including `MainActivity`, `AutofillAuthActivity`, and
 * `AutofillSaveActivity`) without overwriting or unregistering `MainActivity`'s SAF launcher.
 */
class AndroidActivityHost {

    private val mutex = Mutex()
    private val hostLock = Any()
    private val activityStack = ArrayDeque<WeakReference<FragmentActivity>>()
    private val safLaunchers = WeakHashMap<FragmentActivity, ActivityResultLauncher<Intent>>()
    private var pendingContinuation: CancellableContinuation<ActivityResult>? = null
    private var pendingLauncherActivity: WeakReference<FragmentActivity>? = null

    fun attach(activity: FragmentActivity, registerSafLauncher: Boolean = true) {
        synchronized(hostLock) {
            pruneDeadLocked()
            activityStack.removeAll { it.get() === activity }
            activityStack.addLast(WeakReference(activity))

            if (registerSafLauncher) {
                safLaunchers.remove(activity)?.unregister()
                val launcher = activity.activityResultRegistry.register(
                    SAF_REGISTRY_KEY,
                    ActivityResultContracts.StartActivityForResult()
                ) { result ->
                    val cont = synchronized(hostLock) {
                        val c = pendingContinuation
                        pendingContinuation = null
                        pendingLauncherActivity = null
                        c
                    }
                    if (cont != null && cont.isActive) {
                        cont.resume(result)
                    }
                }
                safLaunchers[activity] = launcher
            }
        }
    }

    fun detach(activity: FragmentActivity) {
        val toCancel: CancellableContinuation<ActivityResult>? = synchronized(hostLock) {
            activityStack.removeAll {
                val ref = it.get()
                ref == null || ref === activity
            }
            safLaunchers.remove(activity)?.unregister()

            val activePendingOwner = pendingLauncherActivity?.get()
            if (!activity.isChangingConfigurations && activePendingOwner === activity) {
                val c = pendingContinuation
                pendingContinuation = null
                pendingLauncherActivity = null
                c
            } else {
                null
            }
        }
        toCancel?.cancel()
    }

    fun currentActivity(): FragmentActivity? = synchronized(hostLock) {
        pruneDeadLocked()
        for (idx in activityStack.lastIndex downTo 0) {
            val act = activityStack[idx].get()
            if (act != null && !act.isFinishing && !act.isDestroyed) {
                return@synchronized act
            }
        }
        null
    }

    suspend fun launchActivityForResult(intent: Intent): ActivityResult? = mutex.withLock {
        val (activity, launcher) = synchronized(hostLock) {
            pruneDeadLocked()
            var selectedActivity: FragmentActivity? = null
            var selectedLauncher: ActivityResultLauncher<Intent>? = null
            for (idx in activityStack.lastIndex downTo 0) {
                val act = activityStack[idx].get() ?: continue
                if (act.isFinishing || act.isDestroyed) continue
                val reg = safLaunchers[act]
                if (reg != null) {
                    selectedActivity = act
                    selectedLauncher = reg
                    break
                }
            }
            selectedActivity to selectedLauncher
        }

        if (activity == null || launcher == null) return@withLock null

        suspendCancellableCoroutine { cont ->
            synchronized(hostLock) {
                pendingContinuation = cont
                pendingLauncherActivity = WeakReference(activity)
            }
            cont.invokeOnCancellation {
                synchronized(hostLock) {
                    if (pendingContinuation === cont) {
                        pendingContinuation = null
                        pendingLauncherActivity = null
                    }
                }
            }
            ContextCompat.getMainExecutor(activity).execute {
                try {
                    launcher.launch(intent)
                } catch (_: Throwable) {
                    val shouldResume = synchronized(hostLock) {
                        if (pendingContinuation === cont) {
                            pendingContinuation = null
                            pendingLauncherActivity = null
                            true
                        } else {
                            false
                        }
                    }
                    if (shouldResume && cont.isActive) {
                        cont.resume(ActivityResult(android.app.Activity.RESULT_CANCELED, null))
                    }
                }
            }
        }
    }

    private fun pruneDeadLocked() {
        val iter = activityStack.iterator()
        while (iter.hasNext()) {
            val act = iter.next().get()
            if (act == null || act.isFinishing || act.isDestroyed) {
                iter.remove()
            }
        }
    }

    companion object {
        private const val SAF_REGISTRY_KEY = "deadbolt_saf_picker"
    }
}
