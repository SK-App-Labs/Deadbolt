package com.skal.deadbolt.core.platform.clipboard

import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.platform.PlatformModuleMetadata
import kotlin.concurrent.Volatile
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/**
 * Observable clipboard countdown state. NEVER contains secret content.
 */
sealed interface ClipboardState {
    data object Idle : ClipboardState
    data class Active(
        val label: String,
        val remainingSeconds: Int,
        val totalSeconds: Int,
        val copyToken: Long
    ) : ClipboardState
}

interface PlatformClipboardBackend {
    /**
     * Copies sensitive [chars] to the OS clipboard marked sensitive/local-only.
     * Implementations MUST NOT retain [chars] beyond this call.
     */
    fun writeSensitive(label: String, chars: CharArray, ttlSeconds: Int)

    fun writePlainText(label: String, text: String, ttlSeconds: Int)

    fun clear()
}

/**
 * Race-safe sensitive clipboard coordinator with live auto-wipe countdown.
 *
 * Every copy increments a monotonic [copyToken] and cancels the previous countdown job so an
 * earlier timer can never wipe a freshly copied secret.
 */
class SecureClipboard(
    private val backend: PlatformClipboardBackend,
    private val scope: CoroutineScope
) {
    private val _state = MutableStateFlow<ClipboardState>(ClipboardState.Idle)
    val state: StateFlow<ClipboardState> = _state.asStateFlow()

    @Volatile
    private var activeToken: Long = 0L

    private var countdownJob: Job? = null

    fun copySecret(
        label: String,
        secret: SecretChars,
        ttlSeconds: Int = PlatformModuleMetadata.CLIPBOARD_AUTO_WIPE_SECONDS
    ) {
        require(ttlSeconds > 0) { "Clipboard ttlSeconds must be positive, got $ttlSeconds" }
        val chars = secret.copyChars()
        try {
            backend.writeSensitive(label, chars, ttlSeconds)
        } finally {
            chars.fill('\u0000')
        }
        startCountdown(label, ttlSeconds)
    }

    fun copyPlainText(
        label: String,
        text: String,
        ttlSeconds: Int = PlatformModuleMetadata.CLIPBOARD_AUTO_WIPE_SECONDS
    ) {
        require(ttlSeconds > 0) { "Clipboard ttlSeconds must be positive, got $ttlSeconds" }
        backend.writePlainText(label, text, ttlSeconds)
        startCountdown(label, ttlSeconds)
    }

    /**
     * Immediately wipes the OS clipboard, cancels any pending countdown, and returns to [ClipboardState.Idle].
     * MUST be invoked whenever the vault locks.
     */
    fun clearNow() {
        activeToken++
        countdownJob?.cancel()
        countdownJob = null
        backend.clear()
        _state.value = ClipboardState.Idle
    }

    private fun startCountdown(label: String, ttlSeconds: Int) {
        val myToken = ++activeToken
        countdownJob?.cancel()
        _state.value = ClipboardState.Active(
            label = label,
            remainingSeconds = ttlSeconds,
            totalSeconds = ttlSeconds,
            copyToken = myToken
        )

        countdownJob = scope.launch {
            var remaining = ttlSeconds
            while (remaining > 0) {
                delay(1_000L)
                if (activeToken != myToken) return@launch
                remaining--
                if (remaining > 0) {
                    _state.value = ClipboardState.Active(
                        label = label,
                        remainingSeconds = remaining,
                        totalSeconds = ttlSeconds,
                        copyToken = myToken
                    )
                }
            }
            if (activeToken == myToken) {
                backend.clear()
                _state.value = ClipboardState.Idle
            }
        }
    }
}
