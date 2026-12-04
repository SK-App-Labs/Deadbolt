package com.skal.deadbolt.shared.ui.vault

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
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
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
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
import androidx.compose.ui.unit.dp
import com.skal.deadbolt.core.crypto.memory.SecretChars
import com.skal.deadbolt.core.generator.strength.PasswordStrengthEvaluator
import com.skal.deadbolt.core.generator.strength.PasswordStrengthReport
import com.skal.deadbolt.core.vault.model.EntryCategory
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.shared.di.DeadboltAppContainer
import com.skal.deadbolt.shared.session.CustomFieldDraft
import com.skal.deadbolt.shared.session.EntryDraft
import com.skal.deadbolt.shared.ui.components.PasswordStrengthMeter
import com.skal.deadbolt.shared.ui.components.SecretPasswordField
import com.skal.deadbolt.shared.ui.components.extractSecretChars
import com.skal.deadbolt.shared.ui.components.replaceFromCharArray
import com.skal.deadbolt.shared.ui.components.wipeAndClear
import com.skal.deadbolt.shared.ui.generator.InlineGeneratorDialog
import com.skal.deadbolt.shared.ui.theme.DeadboltIcons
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

@Composable
fun EntryEditorScreen(
    container: DeadboltAppContainer,
    entryUuid: VaultUuid?,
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

    var category by remember(entryUuid) { mutableStateOf(EntryCategory.LOGIN) }
    var title by remember(entryUuid) { mutableStateOf("") }
    var username by remember(entryUuid) { mutableStateOf("") }
    val passwordState = remember(entryUuid) { TextFieldState() }
    var url by remember(entryUuid) { mutableStateOf("") }
    val otpState = remember(entryUuid) { TextFieldState() }
    var tagsText by remember(entryUuid) { mutableStateOf("") }
    var notes by remember(entryUuid) { mutableStateOf("") }

    var nextFieldId by remember(entryUuid) { mutableIntStateOf(1) }
    val customFields = remember(entryUuid) { mutableStateListOf<EditableCustomField>() }

    var strengthReport by remember(entryUuid) { mutableStateOf<PasswordStrengthReport?>(null) }
    var showInlineGenerator by remember(entryUuid) { mutableStateOf(false) }

    // Hydrate existing entry in Edit mode, or prefill generated password in Create mode.
    LaunchedEffect(entryUuid) {
        if (entryUuid != null) {
            isLoading = true
            val meta = container.sessionManager.readEntryDetail(entryUuid)
            val bundle = container.sessionManager.readEntrySecrets(entryUuid)
            try {
                if (meta != null && bundle != null) {
                    category = meta.category ?: EntryCategory.LOGIN
                    title = meta.title
                    username = meta.username
                    url = meta.url
                    notes = meta.notes
                    tagsText = meta.tags.joinToString(", ")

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
                }
            } finally {
                bundle?.close()
                isLoading = false
            }
        } else if (prefillPassword != null && !prefillPassword.isDestroyed) {
            prefillPassword.useChars { chars -> passwordState.replaceFromCharArray(chars) }
            onConsumedPrefillPassword()
        }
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

    if (isLoading) {
        Box(
            contentAlignment = Alignment.Center,
            modifier = modifier.fillMaxSize()
        ) {
            CircularProgressIndicator()
        }
        return
    }

    fun submitSave() {
        if (isSaving) return
        val cleanTitle = title.trim()
        if (cleanTitle.isEmpty()) {
            errorMessage = "Title is required."
            return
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
                    customFields = fieldDrafts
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

    Column(
        verticalArrangement = Arrangement.spacedBy(14.dp),
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp)
    ) {
        // Editor Header
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
            modifier = Modifier.fillMaxWidth()
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                IconButton(onClick = onCancel, enabled = !isSaving) {
                    Icon(DeadboltIcons.Close, contentDescription = "Cancel")
                }
                Text(
                    text = if (isEditing) "Edit Entry" else "New Entry",
                    style = MaterialTheme.typography.titleLarge
                )
            }
            Button(
                onClick = ::submitSave,
                enabled = !isSaving
            ) {
                if (isSaving) {
                    CircularProgressIndicator(
                        strokeWidth = 2.dp,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(Modifier.width(8.dp))
                }
                Text(if (isSaving) "Saving..." else "Save")
            }
        }

        if (errorMessage != null) {
            Surface(
                color = MaterialTheme.colorScheme.errorContainer,
                contentColor = MaterialTheme.colorScheme.onErrorContainer,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = errorMessage.orEmpty(),
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.padding(12.dp)
                )
            }
        }

        // Category Selector
        Row(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
        ) {
            EntryCategory.entries.forEach { cat ->
                FilterChip(
                    selected = category == cat,
                    onClick = {
                        container.autoLockController.onUserInteraction()
                        category = cat
                    },
                    label = { Text(categoryDisplayLabel(cat)) }
                )
            }
        }

        // Core Credential Fields
        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                verticalArrangement = Arrangement.spacedBy(12.dp),
                modifier = Modifier.padding(16.dp)
            ) {
                OutlinedTextField(
                    value = title,
                    onValueChange = {
                        title = it
                        errorMessage = null
                    },
                    label = { Text("Title *") },
                    placeholder = { Text("e.g., GitHub, Primary Bank, SSH Key") },
                    singleLine = true,
                    enabled = !isSaving,
                    modifier = Modifier.fillMaxWidth()
                )

                OutlinedTextField(
                    value = username,
                    onValueChange = { username = it },
                    label = { Text("Username / Email") },
                    singleLine = true,
                    enabled = !isSaving,
                    modifier = Modifier.fillMaxWidth()
                )

                SecretPasswordField(
                    state = passwordState,
                    label = "Password",
                    placeholder = "Enter or generate a strong password",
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

                PasswordStrengthMeter(report = strengthReport)

                OutlinedTextField(
                    value = url,
                    onValueChange = { url = it },
                    label = { Text("Website / App URL") },
                    placeholder = { Text("https://example.com") },
                    singleLine = true,
                    enabled = !isSaving,
                    modifier = Modifier.fillMaxWidth()
                )

                SecretPasswordField(
                    state = otpState,
                    label = "TOTP URI / Seed (Optional)",
                    placeholder = "otpauth://totp/... or Base32 secret",
                    enabled = !isSaving,
                    imeAction = ImeAction.Next,
                    wipeOnDispose = false
                )

                OutlinedTextField(
                    value = tagsText,
                    onValueChange = { tagsText = it },
                    label = { Text("Tags (comma-separated)") },
                    placeholder = { Text("work, finance, recovery") },
                    singleLine = true,
                    enabled = !isSaving,
                    modifier = Modifier.fillMaxWidth()
                )

                OutlinedTextField(
                    value = notes,
                    onValueChange = { notes = it },
                    label = { Text("Notes") },
                    minLines = 3,
                    maxLines = 8,
                    enabled = !isSaving,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        }

        // Dynamic Custom Fields Card
        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                verticalArrangement = Arrangement.spacedBy(12.dp),
                modifier = Modifier.padding(16.dp)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = "Custom Fields",
                        style = MaterialTheme.typography.titleMedium
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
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
                            Text("+ Plain")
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
                            Text("+ Protected")
                        }
                    }
                }

                if (customFields.isEmpty()) {
                    Text(
                        text = "Add PINs, recovery codes, security questions, or account numbers. Protected fields are memory-protected inside KDBX.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }

                customFields.forEachIndexed { idx, cf ->
                    if (idx > 0) HorizontalDivider()
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            OutlinedTextField(
                                value = cf.name,
                                onValueChange = { cf.name = it },
                                label = { Text("Field Name") },
                                singleLine = true,
                                enabled = !isSaving,
                                modifier = Modifier.weight(1f)
                            )
                            IconButton(
                                onClick = {
                                    cf.wipeSecrets()
                                    customFields.removeAt(idx)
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
                                text = "Protect value in memory (encrypted XML)",
                                style = MaterialTheme.typography.labelMedium,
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
                                label = "Protected Value",
                                enabled = !isSaving,
                                wipeOnDispose = false
                            )
                        } else {
                            OutlinedTextField(
                                value = cf.plainValue,
                                onValueChange = { cf.plainValue = it },
                                label = { Text("Value") },
                                singleLine = true,
                                enabled = !isSaving,
                                modifier = Modifier.fillMaxWidth()
                            )
                        }
                    }
                }
            }
        }

        Row(
            horizontalArrangement = Arrangement.spacedBy(10.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            OutlinedButton(
                onClick = onCancel,
                enabled = !isSaving,
                modifier = Modifier.weight(1f)
            ) {
                Text("Cancel")
            }
            Button(
                onClick = ::submitSave,
                enabled = !isSaving,
                modifier = Modifier.weight(1f)
            ) {
                Text(if (isEditing) "Save Changes" else "Create Entry")
            }
        }

        Spacer(Modifier.height(16.dp))
    }

    if (showInlineGenerator) {
        InlineGeneratorDialog(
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
}
