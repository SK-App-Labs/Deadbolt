package com.skal.deadbolt.shared.ui.vault

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.generator.strength.PasswordStrengthEvaluator
import com.skal.deadbolt.core.generator.strength.PasswordStrengthReport
import com.skal.deadbolt.core.vault.model.EntryCategory
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.core.vault.totp.OtpAuthUriParser
import com.skal.deadbolt.core.vault.totp.OtpParseResult
import com.skal.deadbolt.shared.di.DeadboltAppContainer
import com.skal.deadbolt.shared.session.CustomFieldDraft
import com.skal.deadbolt.shared.session.EntryDraft
import com.skal.deadbolt.shared.session.VaultGroupItem
import com.skal.deadbolt.shared.ui.components.DeadboltTextField
import com.skal.deadbolt.shared.ui.components.EntryCategoryUiRules
import com.skal.deadbolt.shared.ui.components.ExpandableOptionRow
import com.skal.deadbolt.shared.ui.components.PasswordStrengthPill
import com.skal.deadbolt.shared.ui.components.PlatformBackHandler
import com.skal.deadbolt.shared.ui.components.SecretPasswordField
import com.skal.deadbolt.shared.ui.components.SecureDialog
import com.skal.deadbolt.shared.ui.components.extractSecretChars
import com.skal.deadbolt.shared.ui.components.replaceFromCharArray
import com.skal.deadbolt.shared.ui.components.wipeAndClear
import com.skal.deadbolt.shared.ui.generator.InlineGeneratorSheet
import com.skal.deadbolt.shared.ui.theme.DeadboltIcons
import com.skal.deadbolt.shared.ui.theme.deadboltPrimaryButtonColors
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch

private class EditableCustomField(
    val id: Int,
    initialName: String,
    initialProtected: Boolean,
    initialPlainValue: String = ""
) {
    var name by mutableStateOf(initialName)
    var isProtected by mutableStateOf(initialProtected)
    var plainValue by mutableStateOf(initialPlainValue)
    val secretState: TextFieldState = TextFieldState()

    fun wipeSecrets() {
        secretState.wipeAndClear()
    }
}

private data class CustomFieldSignature(
    val id: Int,
    val name: String,
    val isProtected: Boolean,
    val plainValue: String
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun EntryEditorScreen(
    container: DeadboltAppContainer,
    entryUuid: VaultUuid?,
    groups: List<VaultGroupItem> = emptyList(),
    initialGroupUuid: VaultUuid? = null,
    prefillPassword: SecretChars? = null,
    onConsumedPrefillPassword: () -> Unit = {},
    onCancel: () -> Unit,
    onSaved: (VaultUuid) -> Unit,
    modifier: Modifier = Modifier
) {
    val scope = rememberCoroutineScope()
    val isEditing = entryUuid != null

    var isLoading by remember(entryUuid) { mutableStateOf(isEditing) }
    var isSaving by remember(entryUuid) { mutableStateOf(false) }
    var errorMessage by remember(entryUuid) { mutableStateOf<String?>(null) }

    val defaultCreateGroupUuid = remember(groups, initialGroupUuid) {
        initialGroupUuid?.takeIf { target -> groups.any { it.uuid == target && !it.isRecycleBin } }
            ?: groups.firstOrNull { it.isRoot }?.uuid
    }

    var category by remember(entryUuid) { mutableStateOf(EntryCategory.LOGIN) }
    var selectedGroupUuid by remember(entryUuid, defaultCreateGroupUuid) {
        mutableStateOf(if (isEditing) null else defaultCreateGroupUuid)
    }
    var showFolderPicker by remember(entryUuid) { mutableStateOf(false) }
    var title by remember(entryUuid) { mutableStateOf("") }
    var username by remember(entryUuid) { mutableStateOf("") }
    val passwordState = remember(entryUuid) { TextFieldState() }
    var url by remember(entryUuid) { mutableStateOf("") }
    val otpState = remember(entryUuid) { TextFieldState() }
    var tagsText by remember(entryUuid) { mutableStateOf("") }
    var notes by remember(entryUuid) { mutableStateOf("") }

    var showAdditionalDetails by remember(entryUuid) { mutableStateOf(false) }
    var nextFieldId by remember(entryUuid) { mutableIntStateOf(1) }
    val customFields = remember(entryUuid) { mutableStateListOf<EditableCustomField>() }

    var strengthReport by remember(entryUuid) { mutableStateOf<PasswordStrengthReport?>(null) }
    var showInlineGenerator by remember(entryUuid) { mutableStateOf(false) }

    var baselineHydrated by remember(entryUuid) { mutableStateOf(!isEditing) }
    var initialCategory by remember(entryUuid) { mutableStateOf(EntryCategory.LOGIN) }
    var initialLoadedGroupUuid by remember(entryUuid, defaultCreateGroupUuid) {
        mutableStateOf(if (isEditing) null else defaultCreateGroupUuid)
    }
    var initialTitle by remember(entryUuid) { mutableStateOf("") }
    var initialUsername by remember(entryUuid) { mutableStateOf("") }
    var initialUrl by remember(entryUuid) { mutableStateOf("") }
    var initialNotes by remember(entryUuid) { mutableStateOf("") }
    var initialTagsText by remember(entryUuid) { mutableStateOf("") }
    var initialCustomFieldSignatures by remember(entryUuid) {
        mutableStateOf<List<CustomFieldSignature>>(emptyList())
    }
    var hasSecretEdits by remember(entryUuid) { mutableStateOf(false) }
    var showDiscardConfirm by remember(entryUuid) { mutableStateOf(false) }

    // Hydrate existing entry in Edit mode, or prefill generated password in Create mode.
    LaunchedEffect(entryUuid) {
        if (entryUuid != null) {
            baselineHydrated = false
            isLoading = true
            val meta = container.sessionManager.readEntryDetail(entryUuid)
            val bundle = container.sessionManager.readEntrySecrets(entryUuid)
            try {
                if (meta != null && bundle != null) {
                    val loadedCategory = meta.category ?: EntryCategory.LOGIN
                    val loadedTagsText = meta.tags.joinToString(", ")

                    category = loadedCategory
                    selectedGroupUuid = meta.groupUuid
                    title = meta.title
                    username = meta.username
                    url = meta.url
                    notes = meta.notes
                    tagsText = loadedTagsText

                    initialCategory = loadedCategory
                    initialLoadedGroupUuid = meta.groupUuid
                    initialTitle = meta.title
                    initialUsername = meta.username
                    initialUrl = meta.url
                    initialNotes = meta.notes
                    initialTagsText = loadedTagsText

                    bundle.password.useChars { chars -> passwordState.replaceFromCharArray(chars) }
                    bundle.otpUri?.useChars { chars -> otpState.replaceFromCharArray(chars) }

                    customFields.forEach { it.wipeSecrets() }
                    customFields.clear()
                    meta.customFields.forEach { cf ->
                        val editable = EditableCustomField(
                            id = nextFieldId++,
                            initialName = cf.name,
                            initialProtected = cf.isProtected,
                            initialPlainValue = cf.plainValue.orEmpty()
                        )
                        if (cf.isProtected) {
                            bundle.protectedCustomFields[cf.name]?.useChars { chars ->
                                editable.secretState.replaceFromCharArray(chars)
                            }
                        }
                        customFields.add(editable)
                    }
                    initialCustomFieldSignatures = customFields.map {
                        CustomFieldSignature(
                            id = it.id,
                            name = it.name,
                            isProtected = it.isProtected,
                            plainValue = if (it.isProtected) "" else it.plainValue
                        )
                    }

                    showAdditionalDetails = (bundle.otpUri != null && !bundle.otpUri.isDestroyed && bundle.otpUri.size > 0) ||
                        meta.tags.isNotEmpty() ||
                        (category != EntryCategory.SECURE_NOTE && meta.notes.isNotBlank()) ||
                        meta.customFields.isNotEmpty()
                }
            } finally {
                bundle?.close()
                isLoading = false
                hasSecretEdits = false
                baselineHydrated = true
            }
        } else if (prefillPassword != null && !prefillPassword.isDestroyed) {
            prefillPassword.useChars { chars -> passwordState.replaceFromCharArray(chars) }
            onConsumedPrefillPassword()
            hasSecretEdits = true
            baselineHydrated = true
        } else {
            baselineHydrated = true
        }
    }

    LaunchedEffect(entryUuid, baselineHydrated) {
        if (!baselineHydrated) return@LaunchedEffect
        var baselineFingerprint: List<Long>? = null
        snapshotFlow {
            buildList {
                add(passwordState.text.secretFingerprint())
                add(otpState.text.secretFingerprint())
                customFields.forEach { cf ->
                    if (cf.isProtected) {
                        add(cf.id.toLong())
                        add(cf.secretState.text.secretFingerprint())
                    }
                }
            }
        }.collectLatest { fp ->
            if (baselineFingerprint == null) {
                baselineFingerprint = fp
            } else {
                hasSecretEdits = (fp != baselineFingerprint)
            }
        }
    }

    val hasUnsavedChanges = baselineHydrated && (
        category != initialCategory ||
            selectedGroupUuid != initialLoadedGroupUuid ||
            title != initialTitle ||
            username != initialUsername ||
            url != initialUrl ||
            notes != initialNotes ||
            tagsText != initialTagsText ||
            customFields.map {
                CustomFieldSignature(
                    id = it.id,
                    name = it.name,
                    isProtected = it.isProtected,
                    plainValue = if (it.isProtected) "" else it.plainValue
                )
            } != initialCustomFieldSignatures ||
            hasSecretEdits ||
            (!isEditing && (passwordState.text.isNotEmpty() || otpState.text.isNotEmpty()))
        )

    fun requestCancel() {
        if (isSaving) return
        if (hasUnsavedChanges) {
            showDiscardConfirm = true
        } else {
            onCancel()
        }
    }

    PlatformBackHandler(enabled = !isSaving && !showDiscardConfirm) {
        requestCancel()
    }

    // Evaluate password strength dynamically without retaining String copies.
    LaunchedEffect(passwordState) {
        snapshotFlow {
            val seq = passwordState.text
            if (seq.isEmpty()) {
                null
            } else {
                val chars = CharArray(seq.length) { idx -> seq[idx] }
                SecretChars.adopt(chars).use { PasswordStrengthEvaluator.evaluate(it) }
            }
        }.collectLatest { report ->
            strengthReport = report
        }
    }

    // CRITICAL MEMORY HYGIENE: Wipe all secure TextFieldStates when leaving the editor.
    DisposableEffect(entryUuid) {
        onDispose {
            passwordState.wipeAndClear()
            otpState.wipeAndClear()
            customFields.forEach { it.wipeSecrets() }
        }
    }

    fun submitSave() {
        if (isSaving) return
        val cleanTitle = title.trim()
        if (cleanTitle.isEmpty()) {
            errorMessage = "Title is required."
            return
        }
        val seenFieldNames = HashSet<String>()
        for (cf in customFields) {
            val trimmed = cf.name.trim()
            if (trimmed.isNotEmpty() && !seenFieldNames.add(trimmed)) {
                errorMessage = "Duplicate custom field name: \"$trimmed\"."
                return
            }
        }
        isSaving = true
        errorMessage = null

        scope.launch {
            var draft: EntryDraft? = null
            try {
                val passwordSecret = passwordState.extractSecretChars(clearAfter = false)
                val otpSecret = if (otpState.text.isNotEmpty()) {
                    otpState.extractSecretChars(clearAfter = false)
                } else {
                    null
                }
                if (otpSecret != null) {
                    val otpError = OtpAuthUriParser.parse(otpSecret).use { parsed ->
                        when (parsed) {
                            is OtpParseResult.Valid -> null
                            OtpParseResult.UnsupportedHotp ->
                                "Counter-based HOTP links are not supported. Use a time-based TOTP key or otpauth://totp/ link."
                            is OtpParseResult.Invalid ->
                                "Invalid 2FA setup key: ${parsed.reason}"
                        }
                    }
                    if (otpError != null) {
                        passwordSecret.close()
                        otpSecret.close()
                        errorMessage = otpError
                        return@launch
                    }
                }
                val parsedTags = tagsText
                    .split(',', ';')
                    .map { it.trim().removePrefix("#") }
                    .filter { it.isNotEmpty() }
                    .distinct()

                val fieldDrafts = customFields
                    .filter { it.name.trim().isNotEmpty() }
                    .map { cf ->
                        if (cf.isProtected) {
                            CustomFieldDraft.Protected(
                                name = cf.name.trim(),
                                value = cf.secretState.extractSecretChars(clearAfter = false)
                            )
                        } else {
                            CustomFieldDraft.Plain(
                                name = cf.name.trim(),
                                value = cf.plainValue
                            )
                        }
                    }

                draft = EntryDraft(
                    title = cleanTitle,
                    username = username.trim(),
                    password = passwordSecret,
                    url = url.trim(),
                    notes = notes,
                    otpUri = otpSecret,
                    category = category,
                    tags = parsedTags,
                    customFields = fieldDrafts,
                    targetGroupUuid = selectedGroupUuid
                )

                if (entryUuid == null) {
                    val res = container.sessionManager.createEntry(draft)
                    res.onSuccess { newId ->
                        passwordState.wipeAndClear()
                        otpState.wipeAndClear()
                        customFields.forEach { it.wipeSecrets() }
                        onSaved(newId)
                    }.onFailure { err ->
                        errorMessage = err.message ?: "Failed to create entry."
                    }
                } else {
                    val res = container.sessionManager.updateEntry(entryUuid, draft)
                    res.onSuccess {
                        passwordState.wipeAndClear()
                        otpState.wipeAndClear()
                        customFields.forEach { it.wipeSecrets() }
                        onSaved(entryUuid)
                    }.onFailure { err ->
                        errorMessage = err.message ?: "Failed to update entry."
                    }
                }
            } finally {
                draft?.close()
                isSaving = false
            }
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                navigationIcon = {
                    IconButton(onClick = ::requestCancel, enabled = !isSaving) {
                        Icon(DeadboltIcons.Close, contentDescription = "Cancel")
                    }
                },
                title = {
                    Text(
                        text = if (isEditing) "Edit Entry" else "New Entry",
                        style = MaterialTheme.typography.titleMedium
                    )
                },
                actions = {
                    Button(
                        onClick = ::submitSave,
                        enabled = !isSaving && !isLoading,
                        colors = deadboltPrimaryButtonColors(),
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.padding(end = 8.dp)
                    ) {
                        if (isSaving) {
                            CircularProgressIndicator(
                                strokeWidth = 2.dp,
                                color = MaterialTheme.colorScheme.onPrimary,
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(Modifier.width(8.dp))
                        }
                        Text(if (isSaving) "Saving..." else "Save")
                    }
                }
            )
        },
        modifier = modifier.fillMaxSize()
    ) { innerPadding ->
        if (isLoading) {
            Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier.fillMaxSize().padding(innerPadding)
            ) {
                CircularProgressIndicator()
            }
            return@Scaffold
        }

        val categories = EntryCategoryUiRules.manualCreationCategories

        Column(
            verticalArrangement = Arrangement.spacedBy(14.dp),
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 12.dp)
        ) {
            if (errorMessage != null) {
                Surface(
                    color = MaterialTheme.colorScheme.errorContainer,
                    contentColor = MaterialTheme.colorScheme.onErrorContainer,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = errorMessage.orEmpty(),
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(12.dp)
                    )
                }
            }

            // Evenly Distributed Category Selector
            SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                categories.forEachIndexed { idx, cat ->
                    SegmentedButton(
                        selected = category == cat,
                        onClick = {
                            container.autoLockController.onUserInteraction()
                            category = cat
                        },
                        shape = SegmentedButtonDefaults.itemShape(index = idx, count = categories.size),
                        icon = {},
                        enabled = !isSaving,
                        label = {
                            Text(
                                text = categoryDisplayLabel(cat),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    )
                }
            }

            if (groups.isNotEmpty()) {
                val activeFolderItem = remember(groups, selectedGroupUuid) {
                    groups.firstOrNull { it.uuid == selectedGroupUuid }
                        ?: groups.firstOrNull { it.isRoot }
                }
                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable(enabled = !isSaving) {
                            container.autoLockController.onUserInteraction()
                            showFolderPicker = true
                        }
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 12.dp)
                    ) {
                        Icon(
                            imageVector = DeadboltIcons.Folder,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(20.dp)
                        )
                        Spacer(Modifier.width(12.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Folder",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Text(
                                text = activeFolderItem?.pathLabel ?: "Root",
                                style = MaterialTheme.typography.bodyMedium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        Icon(
                            imageVector = DeadboltIcons.ChevronRight,
                            contentDescription = "Choose folder",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(18.dp)
                        )
                    }
                }
            }

            // Category-Aware Primary Card
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                    modifier = Modifier.padding(16.dp)
                ) {
                    when (category) {
                        EntryCategory.SECURE_NOTE -> {
                            DeadboltTextField(
                                value = title,
                                onValueChange = {
                                    title = it
                                    errorMessage = null
                                },
                                label = "Title *",
                                placeholder = "e.g., Wi-Fi Recovery, Passport Backup",
                                enabled = !isSaving
                            )
                            DeadboltTextField(
                                value = notes,
                                onValueChange = { notes = it },
                                label = "Secure Note",
                                placeholder = "Write private encrypted notes",
                                singleLine = false,
                                minLines = 5,
                                maxLines = 10,
                                enabled = !isSaving,
                                imeAction = ImeAction.Default
                            )
                        }

                        EntryCategory.CARD -> {
                            DeadboltTextField(
                                value = title,
                                onValueChange = {
                                    title = it
                                    errorMessage = null
                                },
                                label = "Card Name *",
                                placeholder = "e.g., Travel Visa, Corporate Debit",
                                enabled = !isSaving
                            )
                            DeadboltTextField(
                                value = username,
                                onValueChange = { username = it },
                                label = "Cardholder or Number",
                                placeholder = "Name or card digits",
                                enabled = !isSaving
                            )
                            SecretPasswordField(
                                state = passwordState,
                                label = "CVV / PIN",
                                placeholder = "Enter PIN or security code",
                                enabled = !isSaving,
                                imeAction = ImeAction.Next,
                                wipeOnDispose = false
                            )
                            DeadboltTextField(
                                value = url,
                                onValueChange = { url = it },
                                label = "Issuer Website",
                                placeholder = "https://bank.example.com",
                                enabled = !isSaving,
                                imeAction = ImeAction.Done
                            )
                        }

                        EntryCategory.IDENTITY -> {
                            DeadboltTextField(
                                value = title,
                                onValueChange = {
                                    title = it
                                    errorMessage = null
                                },
                                label = "Full Name / Label *",
                                placeholder = "e.g., Personal Identity, Tax Profile",
                                enabled = !isSaving
                            )
                            DeadboltTextField(
                                value = username,
                                onValueChange = { username = it },
                                label = "Email or ID Number",
                                placeholder = "Email, license, or ID reference",
                                enabled = !isSaving
                            )
                            SecretPasswordField(
                                state = passwordState,
                                label = "Personal Code / PIN",
                                placeholder = "Enter confidential code",
                                enabled = !isSaving,
                                imeAction = ImeAction.Next,
                                wipeOnDispose = false
                            )
                            DeadboltTextField(
                                value = url,
                                onValueChange = { url = it },
                                label = "Website",
                                placeholder = "https://example.com",
                                enabled = !isSaving,
                                imeAction = ImeAction.Done
                            )
                        }

                        EntryCategory.LOGIN, EntryCategory.PASSKEY -> {
                            DeadboltTextField(
                                value = title,
                                onValueChange = {
                                    title = it
                                    errorMessage = null
                                },
                                label = "Title *",
                                placeholder = "e.g., GitHub, Primary Bank",
                                enabled = !isSaving
                            )
                            DeadboltTextField(
                                value = username,
                                onValueChange = { username = it },
                                label = "Username or Email",
                                placeholder = "name@example.com",
                                enabled = !isSaving
                            )
                            SecretPasswordField(
                                state = passwordState,
                                label = "Password",
                                placeholder = "Enter or generate password",
                                enabled = !isSaving,
                                imeAction = ImeAction.Next,
                                wipeOnDispose = false,
                                trailingActions = {
                                    IconButton(
                                        onClick = {
                                            container.autoLockController.onUserInteraction()
                                            showInlineGenerator = true
                                        },
                                        enabled = !isSaving
                                    ) {
                                        Icon(
                                            imageVector = DeadboltIcons.AutoAwesome,
                                            contentDescription = "Generate strong password",
                                            tint = MaterialTheme.colorScheme.primary
                                        )
                                    }
                                }
                            )
                            PasswordStrengthPill(report = strengthReport)
                            DeadboltTextField(
                                value = url,
                                onValueChange = { url = it },
                                label = "Website or App",
                                placeholder = "https://example.com",
                                enabled = !isSaving,
                                imeAction = ImeAction.Done
                            )
                        }
                    }
                }
            }

            // Collapsible Additional Details Section
            ExpandableOptionRow(
                title = "Additional Details",
                subtitle = if (!showAdditionalDetails) "2FA, tags, notes, and custom fields" else null,
                expanded = showAdditionalDetails,
                onToggle = { showAdditionalDetails = !showAdditionalDetails },
                enabled = !isSaving
            )

            AnimatedVisibility(visible = showAdditionalDetails) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                        modifier = Modifier.padding(16.dp)
                    ) {
                        SecretPasswordField(
                            state = otpState,
                            label = "Two-Factor Code (2FA)",
                            placeholder = "Paste otpauth:// link or Base32 setup key",
                            enabled = !isSaving,
                            imeAction = ImeAction.Next,
                            wipeOnDispose = false
                        )

                        DeadboltTextField(
                            value = tagsText,
                            onValueChange = { tagsText = it },
                            label = "Tags",
                            placeholder = "Banking, Work, Personal",
                            enabled = !isSaving
                        )

                        if (category != EntryCategory.SECURE_NOTE) {
                            DeadboltTextField(
                                value = notes,
                                onValueChange = { notes = it },
                                label = "Notes",
                                placeholder = "Optional encrypted notes",
                                singleLine = false,
                                minLines = 3,
                                maxLines = 8,
                                enabled = !isSaving,
                                imeAction = ImeAction.Default
                            )
                        }

                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text = "Custom Fields",
                                style = MaterialTheme.typography.titleSmall
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                TextButton(
                                    onClick = {
                                        customFields.add(
                                            EditableCustomField(
                                                id = nextFieldId++,
                                                initialName = "",
                                                initialProtected = false
                                            )
                                        )
                                    },
                                    enabled = !isSaving
                                ) {
                                    Text("+ Text Field")
                                }
                                TextButton(
                                    onClick = {
                                        customFields.add(
                                            EditableCustomField(
                                                id = nextFieldId++,
                                                initialName = "",
                                                initialProtected = true
                                            )
                                        )
                                    },
                                    enabled = !isSaving
                                ) {
                                    Text("+ Hidden Field")
                                }
                            }
                        }

                        if (customFields.isEmpty()) {
                            Text(
                                text = "Add PINs, recovery codes, or security questions.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }

                        customFields.forEachIndexed { idx, cf ->
                            key(cf.id) {
                                if (idx > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Row(
                                        verticalAlignment = Alignment.Bottom,
                                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        DeadboltTextField(
                                            value = cf.name,
                                            onValueChange = { cf.name = it },
                                            label = "Field Name",
                                            placeholder = "e.g., Recovery PIN",
                                            enabled = !isSaving,
                                            modifier = Modifier.weight(1f)
                                        )
                                        IconButton(
                                            onClick = {
                                                cf.wipeSecrets()
                                                customFields.remove(cf)
                                            },
                                            enabled = !isSaving
                                        ) {
                                            Icon(
                                                imageVector = DeadboltIcons.Delete,
                                                contentDescription = "Remove custom field",
                                                tint = MaterialTheme.colorScheme.error
                                            )
                                        }
                                    }

                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Text(
                                            text = "Hide value",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                        Switch(
                                            checked = cf.isProtected,
                                            onCheckedChange = { checked ->
                                                if (!checked && cf.isProtected) {
                                                    cf.wipeSecrets()
                                                } else if (checked && !cf.isProtected) {
                                                    cf.plainValue = ""
                                                }
                                                cf.isProtected = checked
                                            },
                                            enabled = !isSaving
                                        )
                                    }

                                    if (cf.isProtected) {
                                        SecretPasswordField(
                                            state = cf.secretState,
                                            label = "Hidden Value",
                                            placeholder = "Enter secret value",
                                            enabled = !isSaving,
                                            wipeOnDispose = false
                                        )
                                    } else {
                                        DeadboltTextField(
                                            value = cf.plainValue,
                                            onValueChange = { cf.plainValue = it },
                                            label = "Value",
                                            placeholder = "Enter value",
                                            enabled = !isSaving
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }

            Spacer(Modifier.height(84.dp))
        }
    }

    if (showInlineGenerator) {
        InlineGeneratorSheet(
            container = container,
            onDismiss = { showInlineGenerator = false },
            onUseSecret = { generated ->
                generated.secret.useChars { chars ->
                    passwordState.replaceFromCharArray(chars)
                }
                val job = container.appScope.launch {
                    try {
                        container.sessionManager.recordGeneratedSecret(generated)
                    } finally {
                        generated.close()
                    }
                }
                if (job.isCancelled) {
                    generated.close()
                }
                showInlineGenerator = false
            }
        )
    }

    if (showFolderPicker) {
        FolderPickerSheet(
            groups = groups,
            selectedGroupUuid = selectedGroupUuid,
            title = "Select Folder",
            onSelect = { chosenUuid ->
                container.autoLockController.onUserInteraction()
                selectedGroupUuid = chosenUuid
            },
            onDismiss = { showFolderPicker = false }
        )
    }

    if (showDiscardConfirm) {
        SecureDialog(onDismissRequest = { showDiscardConfirm = false }) {
            Surface(
                shape = RoundedCornerShape(20.dp),
                color = MaterialTheme.colorScheme.surfaceContainer,
                tonalElevation = 6.dp,
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                    modifier = Modifier.padding(20.dp)
                ) {
                    Text(
                        text = "Discard unsaved changes?",
                        style = MaterialTheme.typography.titleLarge
                    )
                    Text(
                        text = "Your edits to this entry have not been saved yet.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Row(
                        horizontalArrangement = Arrangement.End,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        TextButton(onClick = { showDiscardConfirm = false }) {
                            Text("Keep Editing")
                        }
                        Spacer(Modifier.width(8.dp))
                        Button(
                            onClick = {
                                showDiscardConfirm = false
                                onCancel()
                            }
                        ) {
                            Text("Discard")
                        }
                    }
                }
            }
        }
    }
}

private fun CharSequence.secretFingerprint(): Long {
    var h = 1125899906842597L
    for (i in 0 until length) {
        h = 31L * h + this[i].code
    }
    return h xor (length.toLong() shl 32)
}
