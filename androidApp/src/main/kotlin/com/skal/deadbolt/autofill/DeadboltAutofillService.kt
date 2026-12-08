package com.skal.deadbolt.autofill

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.app.slice.Slice
import android.content.Intent
import android.graphics.drawable.Icon
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.InlinePresentation
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.view.autofill.AutofillId
import android.view.inputmethod.InlineSuggestionsRequest
import android.widget.RemoteViews
import android.widget.inline.InlinePresentationSpec
import androidx.annotation.RequiresApi
import androidx.autofill.inline.UiVersions
import androidx.autofill.inline.v1.InlineSuggestionUi
import com.skal.deadbolt.R
import com.skal.deadbolt.shared.AndroidDeadboltHost
import com.skal.deadbolt.shared.session.AutofillCandidateSummary
import com.skal.deadbolt.shared.session.AutofillCertStatus
import com.skal.deadbolt.shared.session.VaultSessionState
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Deadbolt Android [AutofillService].
 *
 * Security invariants:
 * - Plaintext passwords are NEVER written into `FillResponse` datasets (not even when unlocked).
 * - Every suggestion uses an explicit-tap [PendingIntent] pointing to [AutofillAuthActivity].
 * - `onSaveRequest` stores captured credentials in process-local [AutofillSaveStore] keyed by
 *   a single-use 128-bit CSPRNG token — never in `Intent` extras.
 */
class DeadboltAutofillService : AutofillService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    override fun onDestroy() {
        AutofillSaveStore.clearAll()
        serviceScope.cancel()
        super.onDestroy()
    }

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback
    ) {
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onSuccess(null)
            return
        }

        val clientPackage = structure.activityComponent?.packageName
        if (clientPackage == packageName) {
            callback.onSuccess(null)
            return
        }

        val parsed = AutofillStructureParser.parseForFill(structure, clientPackage)
        if (parsed.allFillableIds.isEmpty()) {
            callback.onSuccess(null)
            return
        }

        val certSha256 = clientPackage?.let {
            AndroidApkSignatureVerifier.getPrimarySigningCertSha256(this, it)
        }
        val inlineRequest = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            request.inlineSuggestionsRequest
        } else {
            null
        }

        val job = serviceScope.launch {
            try {
                val host = AndroidDeadboltHost.getOrCreate(applicationContext)
                val sessionState = host.container.sessionManager.state.value
                if (sessionState is VaultSessionState.NeedsOnboarding) {
                    callback.onSuccess(null)
                    return@launch
                }

                val responseBuilder = FillResponse.Builder()
                var datasetCount = 0

                if (sessionState is VaultSessionState.Unlocked) {
                    val queryResult = host.container.sessionManager.queryAutofillCandidates(
                        packageName = parsed.packageName,
                        packageCertSha256 = certSha256,
                        webDomain = parsed.webDomain
                    ).getOrNull()

                    if (queryResult != null && queryResult.candidates.isNotEmpty()) {
                        val maxInline = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                            (inlineRequest?.maxSuggestionCount ?: 5).coerceIn(1, 5)
                        } else {
                            5
                        }
                        val shown = queryResult.candidates.take(maxInline)
                        shown.forEachIndexed { idx, candidate ->
                            val subtitle = buildCandidateSubtitle(candidate)
                            val dataset = buildAuthenticatedDataset(
                                parsed = parsed,
                                certSha256 = certSha256,
                                title = candidate.title,
                                subtitle = subtitle,
                                entryUuidHex = candidate.entryUuidHex,
                                inlineRequest = inlineRequest,
                                inlineIndex = idx
                            )
                            if (dataset != null) {
                                responseBuilder.addDataset(dataset)
                                datasetCount++
                            }
                        }
                    } else if (queryResult != null && queryResult.hasBlockedSignatureMismatch) {
                        val blocked = queryResult.blockedCandidates.first()
                        val dataset = buildAuthenticatedDataset(
                            parsed = parsed,
                            certSha256 = certSha256,
                            title = "Security Warning: ${blocked.title}",
                            subtitle = "App signature mismatch \u2022 Tap to inspect",
                            entryUuidHex = null,
                            inlineRequest = inlineRequest,
                            inlineIndex = 0
                        )
                        if (dataset != null) {
                            responseBuilder.addDataset(dataset)
                            datasetCount++
                        }
                    } else {
                        val dataset = buildAuthenticatedDataset(
                            parsed = parsed,
                            certSha256 = certSha256,
                            title = "Search Deadbolt Vault",
                            subtitle = "Tap to choose a login",
                            entryUuidHex = null,
                            inlineRequest = inlineRequest,
                            inlineIndex = 0
                        )
                        if (dataset != null) {
                            responseBuilder.addDataset(dataset)
                            datasetCount++
                        }
                    }
                } else {
                    val dataset = buildAuthenticatedDataset(
                        parsed = parsed,
                        certSha256 = certSha256,
                        title = "Unlock Deadbolt Vault",
                        subtitle = "Tap to authenticate & autofill",
                        entryUuidHex = null,
                        inlineRequest = inlineRequest,
                        inlineIndex = 0
                    )
                    if (dataset != null) {
                        responseBuilder.addDataset(dataset)
                        datasetCount++
                    }
                }

                if (parsed.passwordIds.isNotEmpty()) {
                    var saveTypes = SaveInfo.SAVE_DATA_TYPE_PASSWORD
                    if (parsed.usernameIds.isNotEmpty()) {
                        saveTypes = saveTypes or SaveInfo.SAVE_DATA_TYPE_USERNAME
                    }
                    val saveBuilder = SaveInfo.Builder(saveTypes, parsed.passwordIds.toTypedArray())
                    if (parsed.usernameIds.isNotEmpty()) {
                        saveBuilder.setOptionalIds(parsed.usernameIds.toTypedArray())
                    }
                    responseBuilder.setSaveInfo(saveBuilder.build())
                }

                if (datasetCount > 0) {
                    callback.onSuccess(responseBuilder.build())
                } else {
                    callback.onSuccess(null)
                }
            } catch (t: Throwable) {
                callback.onFailure(t.message ?: "Autofill error")
            }
        }

        cancellationSignal.setOnCancelListener {
            job.cancel()
        }
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onSuccess()
            return
        }

        val clientPackage = structure.activityComponent?.packageName
        if (clientPackage == packageName) {
            callback.onSuccess()
            return
        }

        val parsedSave = AutofillStructureParser.parseForSave(structure, clientPackage)
        try {
            val pw = parsedSave.password
            if (pw == null || pw.isDestroyed || pw.size == 0) {
                callback.onSuccess()
                return
            }

            val certSha256 = clientPackage?.let {
                AndroidApkSignatureVerifier.getPrimarySigningCertSha256(this, it)
            }
            val passwordCopy = com.skal.deadbolt.core.crypto.memory.SecretChars.adopt(pw.copyChars())
            val token = AutofillSaveStore.put(
                username = parsedSave.username,
                password = passwordCopy,
                packageName = parsedSave.packageName,
                packageCertSha256 = certSha256,
                webDomain = parsedSave.webDomain
            )

            val saveIntent = Intent(this, AutofillSaveActivity::class.java).apply {
                putExtra(AutofillSaveActivity.EXTRA_SAVE_TOKEN, token)
            }
            val pendingIntent = PendingIntent.getActivity(
                this,
                nextRequestCode(),
                saveIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            callback.onSuccess(pendingIntent.intentSender)
        } finally {
            parsedSave.close()
        }
    }

    private fun buildCandidateSubtitle(candidate: AutofillCandidateSummary): String {
        val base = candidate.username.ifBlank { candidate.url.ifBlank { "Tap to autofill" } }
        return buildString {
            append(base)
            if (candidate.hasTotp) append(" \u2022 2FA")
            if (candidate.certStatus == AutofillCertStatus.VERIFIED_PINNED) {
                append(" \u2022 Verified")
            }
        }
    }

    private fun buildAuthenticatedDataset(
        parsed: ParsedAutofillFillForm,
        certSha256: String?,
        title: String,
        subtitle: String,
        entryUuidHex: String?,
        inlineRequest: InlineSuggestionsRequest?,
        inlineIndex: Int
    ): Dataset? {
        if (parsed.allFillableIds.isEmpty()) return null

        val authIntent = Intent(this, AutofillAuthActivity::class.java).apply {
            putExtra(AutofillAuthActivity.EXTRA_PACKAGE_NAME, parsed.packageName)
            putExtra(AutofillAuthActivity.EXTRA_CERT_SHA256, certSha256)
            putExtra(AutofillAuthActivity.EXTRA_WEB_DOMAIN, parsed.webDomain)
            putExtra(AutofillAuthActivity.EXTRA_ENTRY_UUID, entryUuidHex)
            putParcelableArrayListExtra(
                AutofillAuthActivity.EXTRA_USERNAME_IDS,
                ArrayList<AutofillId>(parsed.usernameIds)
            )
            putParcelableArrayListExtra(
                AutofillAuthActivity.EXTRA_PASSWORD_IDS,
                ArrayList<AutofillId>(parsed.passwordIds)
            )
        }

        val pendingIntent = PendingIntent.getActivity(
            this,
            nextRequestCode(),
            authIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val remoteViews = RemoteViews(packageName, R.layout.autofill_suggestion_item).apply {
            setTextViewText(R.id.autofill_item_title, title)
            setTextViewText(R.id.autofill_item_subtitle, subtitle)
        }

        val inlinePresentation = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && inlineRequest != null) {
            buildInlinePresentation(
                inlineRequest = inlineRequest,
                index = inlineIndex,
                pendingIntent = pendingIntent,
                title = title,
                subtitle = subtitle
            )
        } else {
            null
        }

        val datasetBuilder = Dataset.Builder()
        var addedAnyField = false
        for (id in parsed.allFillableIds) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && inlinePresentation != null) {
                datasetBuilder.setValue(id, null, remoteViews, inlinePresentation)
            } else {
                datasetBuilder.setValue(id, null, remoteViews)
            }
            addedAnyField = true
        }
        if (!addedAnyField) return null

        datasetBuilder.setAuthentication(pendingIntent.intentSender)
        return datasetBuilder.build()
    }

    @RequiresApi(Build.VERSION_CODES.R)
    @SuppressLint("RestrictedApi")
    private fun buildInlinePresentation(
        inlineRequest: InlineSuggestionsRequest,
        index: Int,
        pendingIntent: PendingIntent,
        title: String,
        subtitle: String
    ): InlinePresentation? {
        val specs: List<InlinePresentationSpec> = inlineRequest.inlinePresentationSpecs
        if (specs.isEmpty() || index >= inlineRequest.maxSuggestionCount) return null
        val spec = specs[index.coerceAtMost(specs.lastIndex)]
        val supportedVersions = UiVersions.getVersions(spec.style)
        if (UiVersions.INLINE_UI_VERSION_1 !in supportedVersions) return null

        val slice: Slice = runCatching {
            val builder = InlineSuggestionUi.newContentBuilder(pendingIntent)
                .setTitle(title)
                .setStartIcon(Icon.createWithResource(this, R.mipmap.ic_launcher_round))
            if (subtitle.isNotBlank()) {
                builder.setSubtitle(subtitle)
            }
            builder.build().slice
        }.getOrNull() ?: return null

        return InlinePresentation(slice, spec, false)
    }

    companion object {
        private val nextReqCode = AtomicInteger(10_000)

        private fun nextRequestCode(): Int = nextReqCode.getAndIncrement()
    }
}
