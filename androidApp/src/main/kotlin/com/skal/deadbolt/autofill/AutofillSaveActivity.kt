package com.skal.deadbolt.autofill

import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.fragment.app.FragmentActivity
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.shared.AndroidDeadboltHost
import com.skal.deadbolt.shared.ui.autofill.AutofillSaveHostScreen

/**
 * Confirmation Activity for Android Autofill `onSaveRequest`.
 *
 * Security invariants:
 * - Enforces `FLAG_SECURE` via `attachActivity(this, registerSafLauncher = false)`.
 * - Consumes pending credentials from [AutofillSaveStore] using a single-use 128-bit CSPRNG token;
 *   never receives plaintext passwords in `Intent` extras.
 * - Immediately wipes the consumed [AutofillSaveStore.PendingAutofillSave] on completion or [onDestroy].
 */
class AutofillSaveActivity : FragmentActivity() {

    private lateinit var deadboltHost: AndroidDeadboltHost
    private var pendingSave: AutofillSaveStore.PendingAutofillSave? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)

        deadboltHost = AndroidDeadboltHost.getOrCreate(applicationContext)
        deadboltHost.attachActivity(this, registerSafLauncher = false)

        val token = intent.getStringExtra(EXTRA_SAVE_TOKEN)
        pendingSave = token?.let { AutofillSaveStore.consume(it) }

        setContent {
            val saveData = pendingSave
            AutofillSaveHostScreen(
                container = deadboltHost.container,
                hasPendingSave = saveData != null && !saveData.password.isDestroyed,
                initialUsername = saveData?.username.orEmpty(),
                passwordLength = saveData?.password?.takeIf { !it.isDestroyed }?.size ?: 0,
                targetPackage = saveData?.packageName,
                targetCertSha256 = saveData?.packageCertSha256,
                targetWebDomain = saveData?.webDomain,
                onSaveConfirmed = { title, username, url, pinCert ->
                    val current = pendingSave
                    if (current == null || current.password.isDestroyed) {
                        return@AutofillSaveHostScreen Result.failure(
                            IllegalStateException("Save request expired.")
                        )
                    }
                    val pwCopy = SecretChars.adopt(current.password.copyChars())
                    val res = deadboltHost.container.sessionManager.saveEntryFromAutofill(
                        title = title,
                        username = username,
                        password = pwCopy,
                        url = url,
                        androidPackageName = current.packageName,
                        androidCertSha256 = if (pinCert) current.packageCertSha256 else null
                    )
                    res.onSuccess {
                        pendingSave?.close()
                        pendingSave = null
                        setResult(RESULT_OK)
                        finish()
                    }
                    res.map { }
                },
                onCancel = { cancelAndFinish() }
            )
        }
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        if (::deadboltHost.isInitialized) {
            deadboltHost.onUserInteraction()
        }
    }

    override fun onDestroy() {
        val current = pendingSave
        pendingSave = null
        if (current != null) {
            if (isChangingConfigurations && !isFinishing) {
                if (!AutofillSaveStore.reinsertIfUnexpired(current)) {
                    current.close()
                }
            } else {
                current.close()
            }
        }
        if (::deadboltHost.isInitialized) {
            deadboltHost.detachActivity(this)
        }
        super.onDestroy()
    }

    private fun cancelAndFinish() {
        pendingSave?.close()
        pendingSave = null
        setResult(RESULT_CANCELED)
        finish()
    }

    companion object {
        const val EXTRA_SAVE_TOKEN = "com.skal.deadbolt.autofill.EXTRA_SAVE_TOKEN"
    }
}
