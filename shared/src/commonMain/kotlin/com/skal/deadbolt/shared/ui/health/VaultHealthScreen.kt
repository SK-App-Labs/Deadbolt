package com.skal.deadbolt.shared.ui.health

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.skal.deadbolt.core.vault.model.VaultUuid
import com.skal.deadbolt.shared.di.DeadboltAppContainer
import com.skal.deadbolt.shared.health.HealthEntryFinding
import com.skal.deadbolt.shared.health.ReusedPasswordGroup
import com.skal.deadbolt.shared.health.VaultHealthReport
import com.skal.deadbolt.shared.session.VaultSessionState
import com.skal.deadbolt.shared.ui.components.DisplayFormatting
import com.skal.deadbolt.shared.ui.components.PlatformBackHandler
import com.skal.deadbolt.shared.ui.components.TimestampFormatter
import com.skal.deadbolt.shared.ui.theme.DeadboltIcons
import com.skal.deadbolt.shared.ui.theme.DeadboltThemeTokens
import kotlinx.coroutines.launch

private enum class HealthCategoryFilter(val label: String) {
    ALL("All Issues"),
    WEAK("Weak"),
    REUSED("Reused"),
    STALE("Old (>1y)"),
    EXPIRED("Expired"),
    MISSING_2FA("No 2FA")
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun VaultHealthScreen(
    container: DeadboltAppContainer,
    unlockedState: VaultSessionState.Unlocked,
    onBack: () -> Unit,
    onOpenEntry: (VaultUuid) -> Unit,
    onShowMessage: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val scope = rememberCoroutineScope()
    var report by remember { mutableStateOf<VaultHealthReport?>(null) }
    var isAuditing by remember { mutableStateOf(true) }
    var selectedFilter by remember { mutableStateOf(HealthCategoryFilter.ALL) }

    fun refreshAudit() {
        isAuditing = true
        scope.launch {
            val res = container.sessionManager.runVaultHealthAudit()
            isAuditing = false
            res.onSuccess { report = it }
                .onFailure { err -> onShowMessage(err.message ?: "Failed to audit vault health.") }
        }
    }

    LaunchedEffect(unlockedState.vaultRevision) {
        refreshAudit()
    }

    PlatformBackHandler(onBack = onBack)

    val secColors = DeadboltThemeTokens.securityColors

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Vault Health Audit") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(DeadboltIcons.ArrowBack, contentDescription = "Back")
                    }
                },
                actions = {
                    IconButton(
                        enabled = !isAuditing,
                        onClick = { refreshAudit() }
                    ) {
                        Icon(DeadboltIcons.Refresh, contentDescription = "Re-run Audit")
                    }
                }
            )
        },
        modifier = modifier.fillMaxSize()
    ) { innerPadding ->
        val currentReport = report
        if (isAuditing && currentReport == null) {
            Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            ) {
                Column(
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    CircularProgressIndicator()
                    Text(
                        text = "Analyzing vault offline...",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
            return@Scaffold
        }

        if (currentReport == null) {
            Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            ) {
                Text(
                    text = "Unable to generate health report.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            return@Scaffold
        }

        LazyColumn(
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
        ) {
            item {
                HealthOverviewCard(report = currentReport)
            }

            item {
                LazyRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    items(HealthCategoryFilter.entries) { filter ->
                        val count = when (filter) {
                            HealthCategoryFilter.ALL -> currentReport.totalIssueCount
                            HealthCategoryFilter.WEAK -> currentReport.weakEntries.size
                            HealthCategoryFilter.REUSED -> currentReport.reusedGroups.size
                            HealthCategoryFilter.STALE -> currentReport.staleEntries.size
                            HealthCategoryFilter.EXPIRED -> currentReport.expiredEntries.size
                            HealthCategoryFilter.MISSING_2FA -> currentReport.missingTwoFactorEntries.size
                        }
                        FilterChip(
                            selected = selectedFilter == filter,
                            onClick = { selectedFilter = filter },
                            label = { Text("${filter.label} ($count)") }
                        )
                    }
                }
            }

            if (currentReport.totalIssueCount == 0) {
                item {
                    Surface(
                        color = secColors.verifiedContainer,
                        contentColor = secColors.onVerifiedContainer,
                        shape = RoundedCornerShape(16.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                            modifier = Modifier.padding(16.dp)
                        ) {
                            Icon(
                                imageVector = DeadboltIcons.Shield,
                                contentDescription = null,
                                modifier = Modifier.size(22.dp)
                            )
                            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(
                                    text = "All active entries look healthy",
                                    style = MaterialTheme.typography.titleSmall
                                )
                                Text(
                                    text = "No weak, reused, stale, or expired passwords detected.",
                                    style = MaterialTheme.typography.bodySmall
                                )
                            }
                        }
                    }
                }
            }

            val showWeak = selectedFilter == HealthCategoryFilter.ALL || selectedFilter == HealthCategoryFilter.WEAK
            if (showWeak && currentReport.weakEntries.isNotEmpty()) {
                item {
                    HealthSectionCard(
                        title = "Weak Passwords (${currentReport.weakEntries.size})",
                        accentColor = MaterialTheme.colorScheme.error,
                        findings = currentReport.weakEntries,
                        subtitleFor = { finding ->
                            val bits = finding.estimatedEntropyBits?.let { "${it.toInt()} bits" } ?: "Empty"
                            "${finding.groupPath} \u2022 $bits"
                        },
                        onOpenEntry = onOpenEntry
                    )
                }
            }

            val showReused = selectedFilter == HealthCategoryFilter.ALL || selectedFilter == HealthCategoryFilter.REUSED
            if (showReused && currentReport.reusedGroups.isNotEmpty()) {
                item {
                    ReusedPasswordsCard(
                        groups = currentReport.reusedGroups,
                        accentColor = secColors.warningAccent,
                        onOpenEntry = onOpenEntry
                    )
                }
            }

            val showExpired = selectedFilter == HealthCategoryFilter.ALL || selectedFilter == HealthCategoryFilter.EXPIRED
            if (showExpired && currentReport.expiredEntries.isNotEmpty()) {
                item {
                    HealthSectionCard(
                        title = "Expired Entries (${currentReport.expiredEntries.size})",
                        accentColor = MaterialTheme.colorScheme.error,
                        findings = currentReport.expiredEntries,
                        subtitleFor = { finding ->
                            val exp = finding.expiryEpochSeconds?.let { TimestampFormatter.formatDateUtc(it) } ?: "Expired"
                            "${finding.groupPath} \u2022 Expired $exp"
                        },
                        onOpenEntry = onOpenEntry
                    )
                }
            }

            val showStale = selectedFilter == HealthCategoryFilter.ALL || selectedFilter == HealthCategoryFilter.STALE
            if (showStale && currentReport.staleEntries.isNotEmpty()) {
                item {
                    HealthSectionCard(
                        title = "Old Passwords (>1 Year) (${currentReport.staleEntries.size})",
                        accentColor = secColors.warningAccent,
                        findings = currentReport.staleEntries,
                        subtitleFor = { finding ->
                            "${finding.groupPath} \u2022 Updated ${TimestampFormatter.formatDateUtc(finding.lastModifiedEpochSeconds)}"
                        },
                        onOpenEntry = onOpenEntry
                    )
                }
            }

            val showTwoFa = selectedFilter == HealthCategoryFilter.ALL || selectedFilter == HealthCategoryFilter.MISSING_2FA
            if (showTwoFa && currentReport.missingTwoFactorEntries.isNotEmpty()) {
                item {
                    HealthSectionCard(
                        title = "Missing 2FA / TOTP (${currentReport.missingTwoFactorEntries.size})",
                        accentColor = MaterialTheme.colorScheme.primary,
                        findings = currentReport.missingTwoFactorEntries,
                        subtitleFor = { finding ->
                            "${finding.groupPath} \u2022 ${finding.username.ifBlank { "No username" }}"
                        },
                        onOpenEntry = onOpenEntry
                    )
                }
            }

            item { Spacer(Modifier.height(24.dp)) }
        }
    }
}

@Composable
private fun HealthOverviewCard(report: VaultHealthReport) {
    val secColors = DeadboltThemeTokens.securityColors
    val scoreColor = when {
        report.scorePercent >= 80 -> secColors.onVerifiedContainer
        report.scorePercent >= 55 -> secColors.warningAccent
        else -> MaterialTheme.colorScheme.error
    }

    Surface(
        shape = RoundedCornerShape(16.dp),
        color = MaterialTheme.colorScheme.surfaceContainerLow,
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            verticalArrangement = Arrangement.spacedBy(10.dp),
            modifier = Modifier.padding(16.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        text = "Vault Health Score",
                        style = MaterialTheme.typography.titleMedium
                    )
                    Text(
                        text = "100% offline audit \u2022 ${DisplayFormatting.formatEntries(report.totalActiveEntries)} analyzed",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Text(
                    text = "${report.scorePercent}%",
                    style = MaterialTheme.typography.headlineMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = scoreColor
                )
            }

            LinearProgressIndicator(
                progress = { (report.scorePercent / 100f).coerceIn(0f, 1f) },
                color = scoreColor,
                trackColor = MaterialTheme.colorScheme.surfaceContainerHighest,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(6.dp)
            )

            Text(
                text = "${report.strongCount} of ${report.analyzedPasswordEntries} password entries rated Strong or Very Strong.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
private fun HealthSectionCard(
    title: String,
    accentColor: Color,
    findings: List<HealthEntryFinding>,
    subtitleFor: (HealthEntryFinding) -> String,
    onOpenEntry: (VaultUuid) -> Unit
) {
    Surface(
        shape = RoundedCornerShape(16.dp),
        color = MaterialTheme.colorScheme.surfaceContainerLow,
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.fillMaxWidth()) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                color = accentColor,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp)
            )
            findings.forEachIndexed { idx, finding ->
                if (idx > 0) {
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                }
                HealthFindingRow(
                    finding = finding,
                    subtitle = subtitleFor(finding),
                    onClick = { onOpenEntry(finding.uuid) }
                )
            }
        }
    }
}

@Composable
private fun ReusedPasswordsCard(
    groups: List<ReusedPasswordGroup>,
    accentColor: Color,
    onOpenEntry: (VaultUuid) -> Unit
) {
    Surface(
        shape = RoundedCornerShape(16.dp),
        color = MaterialTheme.colorScheme.surfaceContainerLow,
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.fillMaxWidth()) {
            Text(
                text = "Reused Passwords (${groups.size} groups)",
                style = MaterialTheme.typography.titleSmall,
                color = accentColor,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp)
            )
            groups.forEachIndexed { groupIdx, group ->
                if (groupIdx > 0) {
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                }
                Text(
                    text = "${group.count} entries share the same password",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 10.dp, bottom = 4.dp)
                )
                group.entries.forEach { finding ->
                    HealthFindingRow(
                        finding = finding,
                        subtitle = "${finding.groupPath} \u2022 ${finding.username.ifBlank { "No username" }}",
                        onClick = { onOpenEntry(finding.uuid) }
                    )
                }
            }
        }
    }
}

@Composable
private fun HealthFindingRow(
    finding: HealthEntryFinding,
    subtitle: String,
    onClick: () -> Unit
) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 12.dp)
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = finding.title,
                style = MaterialTheme.typography.bodyLarge,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        Icon(
            imageVector = DeadboltIcons.ChevronRight,
            contentDescription = "Open entry",
            tint = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.size(18.dp)
        )
    }
}
