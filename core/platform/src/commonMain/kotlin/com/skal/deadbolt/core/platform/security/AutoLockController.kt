package com.skal.deadbolt.core.platform.security

import kotlin.concurrent.Volatile
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.launch

data class AutoLockConfig(
    val lockOnBackground: Boolean = true,
    val lockOnScreenOff: Boolean = true,
    val idleTimeoutSeconds: Int = 60,
    val backgroundGraceSeconds: Int = 0
) {
    init {
        require(idleTimeoutSeconds >= 0) { "idleTimeoutSeconds must be >= 0" }
        require(backgroundGraceSeconds >= 0) { "backgroundGraceSeconds must be >= 0" }
    }
}

enum class LockReason {
    USER_MANUAL,
    BACKGROUNDED,
    SCREEN_OFF,
    IDLE_TIMEOUT,
    BIOMETRIC_INVALIDATED
}

/**
 * Pure-KMP lifecycle and idle auto-lock state machine.
 *
 * Security invariants:
 * - [onScreenOff] ALWAYS locks immediately when `lockOnScreenOff == true`, even while inside
 *   [withSystemDialogExemption].
 * - [withSystemDialogExemption] temporarily suppresses background auto-lock while Android SAF
 *   (`ACTION_CREATE_DOCUMENT` / `ACTION_OPEN_DOCUMENT`) or `BiometricPrompt` is foregrounded,
 *   restoring normal background protection in `finally` even if the block throws.
 */
class AutoLockController(
    private val scope: CoroutineScope,
    initialConfig: AutoLockConfig = AutoLockConfig()
) {
    private val _lockEvents = MutableSharedFlow<LockReason>(extraBufferCapacity = 8)
    val lockEvents: SharedFlow<LockReason> = _lockEvents.asSharedFlow()

    @Volatile
    var config: AutoLockConfig = initialConfig
        private set

    @Volatile
    private var vaultUnlocked: Boolean = false

    @Volatile
    private var systemDialogExemptionDepth: Int = 0

    @Volatile
    private var _securityEpoch: Long = 0L

    @Volatile
    private var _isInBackground: Boolean = false

    @Volatile
    private var _lastEpochReason: LockReason? = null

    private var idleJob: Job? = null
    private var backgroundGraceJob: Job? = null

    val isVaultUnlocked: Boolean
        get() = vaultUnlocked

    val isSystemDialogExempt: Boolean
        get() = systemDialogExemptionDepth > 0

    /** Monotonic counter incremented on every screen-off, background lock, or explicit lock — even while locked. */
    val securityEpoch: Long
        get() = _securityEpoch

    val isInBackground: Boolean
        get() = _isInBackground

    val lastEpochReason: LockReason?
        get() = _lastEpochReason

    fun updateConfig(newConfig: AutoLockConfig) {
        config = newConfig
        if (vaultUnlocked) {
            restartIdleTimer()
        }
    }

    fun setVaultUnlocked(unlocked: Boolean) {
        vaultUnlocked = unlocked
        if (unlocked) {
            backgroundGraceJob?.cancel()
            backgroundGraceJob = null
            restartIdleTimer()
        } else {
            cancelTimers()
        }
    }

    fun onUserInteraction() {
        if (!vaultUnlocked) return
        restartIdleTimer()
    }

    fun onAppBackgrounded() {
        // System overlays (SAF picker, BiometricPrompt) must NOT mark the app as backgrounded.
        // Screen-off still bypasses this exemption via onScreenOff().
        if (systemDialogExemptionDepth > 0) return
        _isInBackground = true
        if (!config.lockOnBackground) return

        val grace = config.backgroundGraceSeconds
        if (grace <= 0) {
            if (vaultUnlocked) {
                lockNow(LockReason.BACKGROUNDED)
            } else {
                _lastEpochReason = LockReason.BACKGROUNDED
                _securityEpoch++
            }
        } else {
            backgroundGraceJob?.cancel()
            backgroundGraceJob = scope.launch {
                delay(grace * 1_000L)
                if (systemDialogExemptionDepth == 0 && _isInBackground) {
                    if (vaultUnlocked) {
                        lockNow(LockReason.BACKGROUNDED)
                    } else {
                        _lastEpochReason = LockReason.BACKGROUNDED
                        _securityEpoch++
                    }
                }
            }
        }
    }

    fun onAppForegrounded() {
        _isInBackground = false
        backgroundGraceJob?.cancel()
        backgroundGraceJob = null
        if (vaultUnlocked) {
            restartIdleTimer()
        }
    }

    fun onScreenOff() {
        if (!config.lockOnScreenOff) return
        // Screen-off ALWAYS bumps epoch & overrides system dialog exemptions, even during in-flight unlock!
        if (vaultUnlocked) {
            lockNow(LockReason.SCREEN_OFF)
        } else {
            _lastEpochReason = LockReason.SCREEN_OFF
            _securityEpoch++
        }
    }

    fun lockNow(reason: LockReason) {
        _lastEpochReason = reason
        _securityEpoch++
        val wasUnlocked = vaultUnlocked
        vaultUnlocked = false
        cancelTimers()
        if (wasUnlocked || reason == LockReason.USER_MANUAL || reason == LockReason.BIOMETRIC_INVALIDATED) {
            _lockEvents.tryEmit(reason)
        }
    }

    suspend fun <T> withSystemDialogExemption(block: suspend () -> T): T {
        systemDialogExemptionDepth++
        return try {
            block()
        } finally {
            systemDialogExemptionDepth = (systemDialogExemptionDepth - 1).coerceAtLeast(0)
        }
    }

    private fun restartIdleTimer() {
        idleJob?.cancel()
        val timeoutSeconds = config.idleTimeoutSeconds
        if (timeoutSeconds <= 0) {
            idleJob = null
            return
        }
        idleJob = scope.launch {
            delay(timeoutSeconds * 1_000L)
            if (vaultUnlocked) {
                lockNow(LockReason.IDLE_TIMEOUT)
            }
        }
    }

    private fun cancelTimers() {
        idleJob?.cancel()
        idleJob = null
        backgroundGraceJob?.cancel()
        backgroundGraceJob = null
    }
}
