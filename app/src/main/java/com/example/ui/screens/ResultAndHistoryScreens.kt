package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.Restore
import androidx.compose.material.icons.filled.ThumbDown
import androidx.compose.material.icons.filled.ThumbUp
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.domain.model.AssessmentResult
import com.example.domain.model.DetectionModule
import com.example.domain.model.RiskCategory
import com.example.ui.ShieldGuardUiState
import com.example.ui.components.AssessmentSummaryCard
import com.example.ui.components.MetricProgressRow
import com.example.ui.components.RiskBadge
import com.example.ui.components.ShieldTopBar
import com.example.ui.components.formatTimestamp
import com.example.ui.components.riskColor
import com.example.ui.theme.CyanAccent
import com.example.ui.theme.RiskConfirmed
import com.example.ui.theme.RiskHigh
import com.example.ui.theme.RiskSafe
import com.example.ui.theme.RiskUncertain

@Composable
fun DetectionResultScreen(
    scanId: Long,
    activeResult: AssessmentResult?,
    onLoadById: (Long) -> Unit,
    onRestoreQuarantined: (Long) -> Unit,
    onSubmitFeedback: (Long, String) -> Unit,
    onDelete: (Long) -> Unit,
    onBack: () -> Unit
) {
    LaunchedEffect(scanId) {
        if (activeResult == null || activeResult.id != scanId) {
            onLoadById(scanId)
        }
    }

    val result = activeResult
    Column(modifier = Modifier.fillMaxSize()) {
        ShieldTopBar(
            title = "Detection Report",
            subtitle = result?.modelVersion ?: "Loading assessment",
            onBack = onBack
        )

        if (result == null) {
            Column(
                modifier = Modifier.fillMaxSize().padding(24.dp),
                verticalArrangement = Arrangement.Center,
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Text("Assessment record not found or deleted.", style = MaterialTheme.typography.titleMedium)
            }
        } else {
            val accent = riskColor(result.riskCategory)
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                item {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                        border = BorderStroke(1.5.dp, accent.copy(alpha = 0.6f))
                    ) {
                        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(result.module.displayName, style = MaterialTheme.typography.labelMedium, color = CyanAccent)
                                RiskBadge(result.riskCategory)
                            }
                            Text(result.predictionLabel, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
                            Text("Source: ${result.sourceLabel}", style = MaterialTheme.typography.bodyMedium)
                            LinearProgressIndicator(
                                progress = { result.calibratedScore.toFloat().coerceIn(0f, 1f) },
                                modifier = Modifier.fillMaxWidth().height(8.dp),
                                color = accent,
                                trackColor = MaterialTheme.colorScheme.surfaceVariant
                            )
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(
                                    "Calibrated Risk Score: ${(result.calibratedScore * 100).toInt()}%",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = accent
                                )
                                Text(
                                    "Action: ${result.protectionAction.label}",
                                    style = MaterialTheme.typography.labelMedium
                                )
                            }
                            Text(
                                "Model: ${result.modelAlgorithm} (${result.modelVersion})",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }

                item {
                    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text("Analyzed Content (Privacy-Redacted)", style = MaterialTheme.typography.titleMedium)
                            Text(result.analyzedPreview, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Text("Scanned: ${formatTimestamp(result.timestampMillis)}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }

                item {
                    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text("Important Detection Indicators", style = MaterialTheme.typography.titleMedium)
                            result.indicators.forEach { ind ->
                                Text("• $ind", style = MaterialTheme.typography.bodyMedium)
                            }
                        }
                    }
                }

                item {
                    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text("Recommended Safety Actions", style = MaterialTheme.typography.titleMedium)
                            result.recommendations.forEach { rec ->
                                Text("• $rec", style = MaterialTheme.typography.bodyMedium)
                            }
                        }
                    }
                }

                item {
                    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            Text("Safeguard & User Feedback", style = MaterialTheme.typography.titleMedium)
                            Text(
                                "Note: No ML model guarantees 100% fraud detection. Mark false positives to restore safely.",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            result.userFeedback?.let {
                                Text("Recorded Feedback: $it", style = MaterialTheme.typography.labelMedium, color = RiskSafe)
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                if (result.isQuarantined) {
                                    Button(
                                        onClick = { onRestoreQuarantined(result.id) },
                                        modifier = Modifier.testTag("result_restore_btn")
                                    ) {
                                        Icon(Icons.Filled.Restore, contentDescription = null)
                                        Spacer(Modifier.width(4.dp))
                                        Text("Restore")
                                    }
                                }
                                OutlinedButton(
                                    onClick = { onSubmitFeedback(result.id, "Confirmed Accurate") },
                                    modifier = Modifier.testTag("feedback_accurate_btn")
                                ) {
                                    Icon(Icons.Filled.ThumbUp, contentDescription = null)
                                    Spacer(Modifier.width(4.dp))
                                    Text("Accurate")
                                }
                                OutlinedButton(
                                    onClick = { onSubmitFeedback(result.id, "False Positive Reported") },
                                    modifier = Modifier.testTag("feedback_fp_btn")
                                ) {
                                    Icon(Icons.Filled.ThumbDown, contentDescription = null)
                                    Spacer(Modifier.width(4.dp))
                                    Text("False Positive")
                                }
                            }
                            TextButton(onClick = {
                                onDelete(result.id)
                                onBack()
                            }) {
                                Icon(Icons.Filled.Delete, contentDescription = null, tint = RiskConfirmed)
                                Spacer(Modifier.width(4.dp))
                                Text("Delete This Scan Record", color = RiskConfirmed)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun ScanHistoryScreen(
    uiState: ShieldGuardUiState,
    onSelectResult: (AssessmentResult) -> Unit,
    onOpenResult: (Long) -> Unit,
    onDeleteItem: (Long) -> Unit,
    onClearAll: () -> Unit
) {
    var selectedModule by remember { mutableStateOf<DetectionModule?>(null) }
    var showClearDialog by remember { mutableStateOf(false) }

    val filtered = remember(uiState.history, selectedModule) {
        if (selectedModule == null) uiState.history else uiState.history.filter { it.module == selectedModule }
    }

    if (showClearDialog) {
        AlertDialog(
            onDismissRequest = { showClearDialog = false },
            title = { Text("Clear All Scan History?") },
            text = { Text("This permanently deletes all local scan logs and SMS quarantine entries stored on this device.") },
            confirmButton = {
                Button(onClick = {
                    onClearAll()
                    showClearDialog = false
                }) { Text("Clear All") }
            },
            dismissButton = {
                TextButton(onClick = { showClearDialog = false }) { Text("Cancel") }
            }
        )
    }

    Column(modifier = Modifier.fillMaxSize()) {
        ShieldTopBar(
            title = "Scan History",
            subtitle = "${filtered.size} records",
            actions = {
                if (uiState.history.isNotEmpty()) {
                    IconButton(
                        onClick = { showClearDialog = true },
                        modifier = Modifier.testTag("clear_history_btn")
                    ) {
                        Icon(Icons.Filled.DeleteSweep, contentDescription = "Clear all scan history")
                    }
                }
            }
        )

        LazyRow(
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 6.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            item {
                FilterChip(
                    selected = selectedModule == null,
                    onClick = { selectedModule = null },
                    label = { Text("All") }
                )
            }
            items(DetectionModule.entries) { mod ->
                FilterChip(
                    selected = selectedModule == mod,
                    onClick = { selectedModule = if (selectedModule == mod) null else mod },
                    label = { Text(mod.displayName) }
                )
            }
        }

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            if (filtered.isEmpty()) {
                item {
                    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                        Column(
                            modifier = Modifier.fillMaxWidth().padding(24.dp),
                            horizontalAlignment = Alignment.CenterHorizontally
                        ) {
                            Icon(Icons.Filled.VerifiedUser, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                            Spacer(Modifier.height(8.dp))
                            Text("No matching scan history", style = MaterialTheme.typography.titleMedium)
                        }
                    }
                }
            } else {
                items(filtered, key = { it.id }) { item ->
                    Column {
                        AssessmentSummaryCard(
                            result = item,
                            onClick = {
                                onSelectResult(item)
                                onOpenResult(item.id)
                            }
                        )
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                            TextButton(onClick = { onDeleteItem(item.id) }) {
                                Text("Remove", color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun SecurityStatisticsScreen(
    uiState: ShieldGuardUiState,
    onBack: () -> Unit
) {
    val total = uiState.history.size.coerceAtLeast(1)
    val safeCount = uiState.history.count { it.riskCategory == RiskCategory.LOWER_RISK }
    val uncertainCount = uiState.history.count { it.riskCategory == RiskCategory.UNCERTAIN }
    val highCount = uiState.history.count { it.riskCategory == RiskCategory.HIGH_RISK }
    val confirmedCount = uiState.history.count { it.riskCategory == RiskCategory.CONFIRMED_THREAT }

    Column(modifier = Modifier.fillMaxSize()) {
        ShieldTopBar(
            title = "Security Statistics",
            subtitle = "Live Telemetry & Held-Out ML Benchmarks",
            onBack = onBack
        )

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            item {
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text("Device Scan Risk Distribution (${uiState.history.size} total)", style = MaterialTheme.typography.titleMedium)
                        if (uiState.history.isEmpty()) {
                            Text("Run scans in any module to populate local telemetry.", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        } else {
                            MetricProgressRow("Lower Risk ($safeCount)", safeCount.toDouble() / total, RiskSafe)
                            MetricProgressRow("Uncertain ($uncertainCount)", uncertainCount.toDouble() / total, RiskUncertain)
                            MetricProgressRow("High Risk ($highCount)", highCount.toDouble() / total, RiskHigh)
                            MetricProgressRow("Confirmed Threat ($confirmedCount)", confirmedCount.toDouble() / total, RiskConfirmed)
                        }
                    }
                }
            }

            item {
                Text("Trained ML Model Benchmarks (Held-Out Test Split)", style = MaterialTheme.typography.titleLarge)
            }

            items(uiState.modelMetrics, key = { it.moduleKey }) { m ->
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("${m.moduleKey.uppercase()} • ${m.algorithm}", style = MaterialTheme.typography.titleMedium)
                        Text(
                            "Dataset: ${m.datasetCount} deduplicated records • Test Split: ${m.testSamples} samples",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        MetricProgressRow("Test Accuracy", m.accuracy, CyanAccent)
                        MetricProgressRow("Precision", m.precision, RiskSafe)
                        MetricProgressRow("Recall", m.recall, RiskUncertain)
                        MetricProgressRow("F1-Score", m.f1Score, MaterialTheme.colorScheme.primary)
                        HorizontalDivider()
                        Text(
                            "Confusion Matrix: TP=${m.tp}  FP=${m.fp}  TN=${m.tn}  FN=${m.fn}  |  FPR=${"%.1f".format(m.falsePositiveRate * 100)}%  FNR=${"%.1f".format(m.falseNegativeRate * 100)}%",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }
    }
}

@Composable
fun QuarantineScreen(
    uiState: ShieldGuardUiState,
    onRestore: (Long) -> Unit,
    onDelete: (Long) -> Unit,
    onOpenResult: (Long) -> Unit,
    onBack: () -> Unit
) {
    Column(modifier = Modifier.fillMaxSize()) {
        ShieldTopBar(
            title = "Quarantined & Blocked",
            subtitle = "${uiState.quarantined.size} isolated items",
            onBack = onBack
        )

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            if (uiState.quarantined.isEmpty()) {
                item {
                    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                        Column(
                            modifier = Modifier.fillMaxWidth().padding(24.dp),
                            horizontalAlignment = Alignment.CenterHorizontally
                        ) {
                            Icon(Icons.Filled.CheckCircle, contentDescription = null, tint = RiskSafe, modifier = Modifier.size(36.dp))
                            Spacer(Modifier.height(8.dp))
                            Text("Quarantine is empty", style = MaterialTheme.typography.titleMedium)
                            Text(
                                "High-confidence SMS threats and user-blocked callers appear here for safe review.",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            } else {
                items(uiState.quarantined, key = { it.id }) { item ->
                    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text("${item.module.displayName}: ${item.sourceLabel}", style = MaterialTheme.typography.titleMedium)
                                RiskBadge(item.riskCategory)
                            }
                            Text(item.analyzedPreview, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                OutlinedButton(onClick = { onRestore(item.id) }) {
                                    Icon(Icons.Filled.Restore, contentDescription = null)
                                    Spacer(Modifier.width(4.dp))
                                    Text("Restore")
                                }
                                OutlinedButton(onClick = { onOpenResult(item.id) }) {
                                    Text("Details")
                                }
                                IconButton(onClick = { onDelete(item.id) }) {
                                    Icon(Icons.Filled.Delete, contentDescription = "Delete quarantined item", tint = RiskConfirmed)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
