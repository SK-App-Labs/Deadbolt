package com.skal.deadbolt.autofill

import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.service.autofill.Dataset
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.fragment.app.FragmentActivity
import com.skal.deadbolt.shared.AndroidDeadboltHost
import com.skal.deadbolt.shared.session.AutofillFillPayload
import com.skal.deadbolt.shared.ui.autofill.AutofillAuthHostScreen
import java.nio.CharBuffer

/**
 * Explicit-tap authentication & credential picker Activity for Android Autofill.
 *
 * Security invariants:
 * - Enforces `FLAG_SECURE` via `attachActivity(this, registerSafLauncher = false)`.
 * - Does not overwrite `MainActivity`'s SAF `ActivityResultLauncher`.
 * - Refuses to auto-fill entries flagged with `MISMATCH_BLOCKED`.
 * - Populates ONLY the single user-selected `Dataset` and wipes `SecretChars` in `finally`.
 */
class AutofillAuthActivity : FragmentActivity() {

    private lateinit var deadboltHost: AndroidDeadboltHost

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)

        deadboltHost = AndroidDeadboltHost.getOrCreate(applicationContext)
        deadboltHost.attachActivity(this, registerSafLauncher = false)

        val targetPackage = intent.getStringExtra(EXTRA_PACKAGE_NAME)
        val targetCertSha256 = intent.getStringExtra(EXTRA_CERT_SHA256)
        val targetWebDomain = intent.getStringExtra(EXTRA_WEB_DOMAIN)
        val preselectedEntryUuid = intent.getStringExtra(EXTRA_ENTRY_UUID)
        val usernameIds = getParcelableAutofillIdList(EXTRA_USERNAME_IDS)
        val passwordIds = getParcelableAutofillIdList(EXTRA_PASSWORD_IDS)

        setContent {
            AutofillAuthHostScreen(
                container = deadboltHost.container,
                targetPackage = targetPackage,
                targetCertSha256 = targetCertSha256,
                targetWebDomain = targetWebDomain,
                preselectedEntryUuid = preselectedEntryUuid,
                onPopulateDataset = { payload ->
                    populateDatasetAndFinish(
                        payload = payload,
                        usernameIds = usernameIds,
                        passwordIds = passwordIds
                    )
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
        if (::deadboltHost.isInitialized) {
            deadboltHost.detachActivity(this)
        }
        super.onDestroy()
    }

    @Suppress("DEPRECATION")
    private fun populateDatasetAndFinish(
        payload: AutofillFillPayload,
        usernameIds: List<AutofillId>,
        passwordIds: List<AutofillId>
    ): String? {
        val datasetBuilder = Dataset.Builder()
        var populatedAny = false

        if (payload.username.isNotEmpty()) {
            for (id in usernameIds) {
                datasetBuilder.setValue(id, AutofillValue.forText(payload.username))
                populatedAny = true
            }
        }

        payload.password.useChars { pwChars ->
            if (pwChars.isNotEmpty()) {
                val pwSeq = CharBuffer.wrap(pwChars)
                for (id in passwordIds) {
                    datasetBuilder.setValue(id, AutofillValue.forText(pwSeq))
                    populatedAny = true
                }
            }
        }

        if (!populatedAny) {
            return "Selected entry has no matching username or password to fill."
        }

        val resultIntent = Intent().apply {
            putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, datasetBuilder.build())
        }
        setResult(RESULT_OK, resultIntent)
        finish()
        return null
    }

    private fun cancelAndFinish() {
        setResult(RESULT_CANCELED)
        finish()
    }

    @Suppress("DEPRECATION")
    private fun getParcelableAutofillIdList(key: String): ArrayList<AutofillId> {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableArrayListExtra(key, AutofillId::class.java) ?: arrayListOf()
        } else {
            intent.getParcelableArrayListExtra<AutofillId>(key) ?: arrayListOf()
        }
    }

    companion object {
        const val EXTRA_PACKAGE_NAME = "com.skal.deadbolt.autofill.EXTRA_PACKAGE_NAME"
        const val EXTRA_CERT_SHA256 = "com.skal.deadbolt.autofill.EXTRA_CERT_SHA256"
        const val EXTRA_WEB_DOMAIN = "com.skal.deadbolt.autofill.EXTRA_WEB_DOMAIN"
        const val EXTRA_ENTRY_UUID = "com.skal.deadbolt.autofill.EXTRA_ENTRY_UUID"
        const val EXTRA_USERNAME_IDS = "com.skal.deadbolt.autofill.EXTRA_USERNAME_IDS"
        const val EXTRA_PASSWORD_IDS = "com.skal.deadbolt.autofill.EXTRA_PASSWORD_IDS"
    }
}
