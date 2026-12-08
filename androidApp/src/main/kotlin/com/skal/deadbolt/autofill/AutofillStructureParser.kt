package com.skal.deadbolt.autofill

import android.app.assist.AssistStructure
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import com.skal.deadbolt.core.crypto.memory.SecretChars

data class ParsedAutofillFillForm(
    val packageName: String?,
    val webDomain: String?,
    val usernameIds: List<AutofillId>,
    val passwordIds: List<AutofillId>
) {
    val allFillableIds: List<AutofillId> = (usernameIds + passwordIds).distinct()
}

class ParsedAutofillSaveData(
    val packageName: String?,
    val webDomain: String?,
    val username: String,
    val password: SecretChars?
) : AutoCloseable {
    override fun close() {
        password?.close()
    }

    override fun toString(): String =
        "ParsedAutofillSaveData(packageName=$packageName, webDomain=$webDomain, username=$username, password=REDACTED)"
}

/**
 * Inspects [AssistStructure] view hierarchies for fill and save requests.
 *
 * Security invariants:
 * - [parseForFill] NEVER reads or retains field values.
 * - `ViewNode.webDomain` is ONLY honored when `clientPackageName` is in [TrustedBrowsers].
 * - [parseForSave] copies password text directly into a mutable [CharArray] / [SecretChars]
 *   without calling `.toString()`.
 */
object AutofillStructureParser {

    private enum class FieldRole {
        USERNAME,
        PASSWORD
    }

    fun parseForFill(
        structure: AssistStructure,
        clientPackageName: String?
    ): ParsedAutofillFillForm {
        val trustWebDomain = TrustedBrowsers.isTrustedBrowser(clientPackageName)
        val usernameIds = linkedSetOf<AutofillId>()
        val passwordIds = linkedSetOf<AutofillId>()
        var detectedWebDomain: String? = null

        fun visit(node: AssistStructure.ViewNode) {
            if (trustWebDomain && detectedWebDomain == null) {
                val rawDomain = node.webDomain?.trim()?.takeIf { it.isNotEmpty() }
                if (rawDomain != null) {
                    val scheme = node.webScheme?.trim()?.takeIf { it.isNotEmpty() } ?: "https"
                    detectedWebDomain = "$scheme://$rawDomain"
                }
            }

            val autofillId = node.autofillId
            if (autofillId != null && node.autofillType == View.AUTOFILL_TYPE_TEXT) {
                when (classifyNode(node)) {
                    FieldRole.USERNAME -> usernameIds.add(autofillId)
                    FieldRole.PASSWORD -> passwordIds.add(autofillId)
                    null -> Unit
                }
            }

            for (i in 0 until node.childCount) {
                visit(node.getChildAt(i))
            }
        }

        for (w in 0 until structure.windowNodeCount) {
            val root = structure.getWindowNodeAt(w).rootViewNode ?: continue
            visit(root)
        }

        return ParsedAutofillFillForm(
            packageName = clientPackageName,
            webDomain = detectedWebDomain,
            usernameIds = usernameIds.toList(),
            passwordIds = passwordIds.toList()
        )
    }

    fun parseForSave(
        structure: AssistStructure,
        clientPackageName: String?
    ): ParsedAutofillSaveData {
        val trustWebDomain = TrustedBrowsers.isTrustedBrowser(clientPackageName)
        var detectedWebDomain: String? = null
        var capturedUsername = ""
        var capturedPassword: SecretChars? = null

        fun visit(node: AssistStructure.ViewNode) {
            if (trustWebDomain && detectedWebDomain == null) {
                val rawDomain = node.webDomain?.trim()?.takeIf { it.isNotEmpty() }
                if (rawDomain != null) {
                    val scheme = node.webScheme?.trim()?.takeIf { it.isNotEmpty() } ?: "https"
                    detectedWebDomain = "$scheme://$rawDomain"
                }
            }

            val role = classifyNode(node)
            val textSeq = node.autofillValue?.takeIf { it.isText }?.textValue ?: node.text
            if (role != null && textSeq != null && textSeq.isNotEmpty()) {
                when (role) {
                    FieldRole.USERNAME -> {
                        if (capturedUsername.isEmpty()) {
                            capturedUsername = textSeq.toString().trim()
                        }
                    }

                    FieldRole.PASSWORD -> {
                        if (capturedPassword == null) {
                            val chars = CharArray(textSeq.length) { idx -> textSeq[idx] }
                            capturedPassword = SecretChars.adopt(chars)
                        }
                    }
                }
            }

            for (i in 0 until node.childCount) {
                visit(node.getChildAt(i))
            }
        }

        for (w in 0 until structure.windowNodeCount) {
            val root = structure.getWindowNodeAt(w).rootViewNode ?: continue
            visit(root)
        }

        return ParsedAutofillSaveData(
            packageName = clientPackageName,
            webDomain = detectedWebDomain,
            username = capturedUsername,
            password = capturedPassword
        )
    }

    private fun classifyNode(node: AssistStructure.ViewNode): FieldRole? {
        // 1. Explicit Android autofill hints
        val hints = node.autofillHints
        if (!hints.isNullOrEmpty()) {
            for (hint in hints) {
                val normalized = hint.trim().lowercase()
                when {
                    normalized == View.AUTOFILL_HINT_PASSWORD ||
                        normalized == "newpassword" ||
                        normalized == "current-password" ||
                        normalized == "new-password" ||
                        normalized.contains("password") -> return FieldRole.PASSWORD

                    normalized == View.AUTOFILL_HINT_USERNAME ||
                        normalized == View.AUTOFILL_HINT_EMAIL_ADDRESS ||
                        normalized == "newusername" ||
                        normalized == "email" ||
                        normalized == "username" -> return FieldRole.USERNAME
                }
            }
        }

        // 2. HTML attributes (WebViews / Browsers)
        val htmlAttrs = node.htmlInfo?.attributes
        if (!htmlAttrs.isNullOrEmpty()) {
            for (pair in htmlAttrs) {
                val attrName = pair.first?.trim()?.lowercase() ?: continue
                val attrVal = pair.second?.trim()?.lowercase() ?: continue
                if (attrName == "type") {
                    when (attrVal) {
                        "password" -> return FieldRole.PASSWORD
                        "email" -> return FieldRole.USERNAME
                    }
                } else if (attrName == "autocomplete") {
                    when {
                        attrVal.contains("password") -> return FieldRole.PASSWORD
                        attrVal == "username" || attrVal == "email" -> return FieldRole.USERNAME
                    }
                }
            }
        }

        // 3. InputType password / email variations
        val inputType = node.inputType
        val inputClass = inputType and InputType.TYPE_MASK_CLASS
        val variation = inputType and InputType.TYPE_MASK_VARIATION
        if (inputClass == InputType.TYPE_CLASS_TEXT) {
            when (variation) {
                InputType.TYPE_TEXT_VARIATION_PASSWORD,
                InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD,
                InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD -> return FieldRole.PASSWORD

                InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS,
                InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS -> return FieldRole.USERNAME
            }
        } else if (inputClass == InputType.TYPE_CLASS_NUMBER) {
            if (variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD) {
                return FieldRole.PASSWORD
            }
        }

        // 4. Fallback heuristic on view id / hint text ONLY for editable text inputs
        if (node.autofillType == View.AUTOFILL_TYPE_TEXT) {
            val idAndHint = buildString {
                node.idEntry?.let { append(it.lowercase()).append(' ') }
                node.hint?.let { append(it.lowercase()) }
            }
            if (idAndHint.isNotBlank()) {
                if ("password" in idAndHint || "passcode" in idAndHint || "passwd" in idAndHint) {
                    return FieldRole.PASSWORD
                }
                if ("username" in idAndHint || "email" in idAndHint || "e-mail" in idAndHint || "user_id" in idAndHint) {
                    return FieldRole.USERNAME
                }
            }
        }

        return null
    }
}
