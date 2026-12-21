package com.example.ui.screens

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.MediaStore
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.IntentSenderRequest
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import java.io.File
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.HelpOutline
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.CameraAlt
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Error
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.ImageSearch
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PhotoLibrary
import androidx.compose.material.icons.filled.Restore
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.imagethreat.ImageCheckFinding
import com.example.imagethreat.ImageCheckSeverity
import com.example.imagethreat.ImageRiskLevel
import com.example.imagethreat.ImageScanSourceMode
import com.example.imagethreat.ImageThreatMonitorWorker
import com.example.imagethreat.ImageThreatReport
import com.example.ui.ImageThreatViewModel
import com.example.ui.components.ShieldTopBar
import com.example.ui.components.formatTimestamp
import com.example.ui.theme.CyanAccent
import com.example.ui.theme.NavyPrimary
import com.example.ui.theme.RiskConfirmed
import com.example.ui.theme.RiskHigh
import com.example.ui.theme.RiskSafe
import com.example.ui.theme.RiskUncertain

@Composable
fun ImageThreatScannerScreen(
    viewModel: ImageThreatViewModel,
    initialSharedImageUris: List<Uri>,
    openReportId: Long?,
    onConsumeSharedUris: () -> Unit,
    onConsumeReportId: () -> Unit,
    onOpenPermissions: () -> Unit,
    onOpenQuarantine: () -> Unit,
    onBack: () -> Unit
) {
    val context = LocalContext.current
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val hasMediaPerm = remember(context, state.autoScanEnabled) {
        ImageThreatMonitorWorker.hasAnyMediaReadPermission(context)
    }

    var selectedFilter by remember { mutableStateOf<ImageRiskLevel?>(null) }
    var deleteDialogTarget by remember { mutableStateOf<ImageThreatReport?>(null) }
    var pendingSystemDeleteReport by remember { mutableStateOf<ImageThreatReport?>(null) }

    val photoPicker = rememberLauncherForActivityResult(
        ActivityResultContracts.PickVisualMedia()
    ) { uri ->
        if (uri != null) {
            viewModel.scanUri(uri, ImageScanSourceMode.MANUAL_DEEP_SCAN)
        }
    }

    // SAF OpenDocument allows selecting unusual or double-extension files (e.g. .jpg.exe) with zero permissions
    val safPicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            viewModel.scanUri(uri, ImageScanSourceMode.MANUAL_DEEP_SCAN)
        }
    }

    var pendingCameraFile by remember { mutableStateOf<File?>(null) }
    var pendingCameraUri by remember { mutableStateOf<Uri?>(null) }

    val cameraLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.TakePicture()
    ) { success ->
        val file = pendingCameraFile
        val uri = pendingCameraUri
        pendingCameraFile = null
        pendingCameraUri = null
        if (success && file != null && uri != null) {
            viewModel.scanCameraCapture(uri, file)
        } else {
            file?.let { runCatching { if (it.exists()) it.delete() } }
        }
    }

    val launchCameraCapture = {
        runCatching {
            val dir = File(context.cacheDir, "camera_scans").apply { mkdirs() }
            val tempFile = File(dir, "capture_${System.currentTimeMillis()}.jpg")
            val uri = FileProvider.getUriForFile(
                context,
                "${context.packageName}.fileprovider",
                tempFile
            )
            pendingCameraFile = tempFile
            pendingCameraUri = uri
            cameraLauncher.launch(uri)
        }.onFailure { err ->
            pendingCameraFile?.let { runCatching { if (it.exists()) it.delete() } }
            pendingCameraFile = null
            pendingCameraUri = null
            viewModel.showScanError("Unable to open camera: ${err.localizedMessage ?: "unavailable"}")
        }
    }

    val cameraPermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        if (granted) {
            launchCameraCapture()
        } else {
            viewModel.showScanError("Camera permission is required to capture and scan an image directly.")
        }
    }

    val deleteRequestLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartIntentSenderForResult()
    ) { res ->
        val target = pendingSystemDeleteReport
        pendingSystemDeleteReport = null
        if (target != null && res.resultCode == Activity.RESULT_OK) {
            viewModel.deleteReportRecord(target.id, fileAlsoDeleted = true)
        }
    }

    LaunchedEffect(initialSharedImageUris) {
        val first = initialSharedImageUris.firstOrNull()
        if (first != null) {
            viewModel.scanUri(first, ImageScanSourceMode.SHARE_INTENT)
            onConsumeSharedUris()
        }
    }

    LaunchedEffect(openReportId) {
        if (openReportId != null && openReportId > 0L) {
            viewModel.loadReportById(openReportId)
            onConsumeReportId()
        }
    }

    val activeReport = state.selectedReport
    BackHandler(enabled = activeReport != null) {
        viewModel.selectReport(null)
    }

    deleteDialogTarget?.let { target ->
        AlertDialog(
            onDismissRequest = { deleteDialogTarget = null },
            title = { Text("Delete Options for ${target.fileName}") },
            text = {
                Text(
                    "ShieldGuard never silently deletes personal files. Choose whether to remove only this local scan report, or request Android's system confirmation to delete the original MediaStore image."
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        deleteDialogTarget = null
                        val uri = runCatching { Uri.parse(target.contentUri) }.getOrNull()
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
                            uri != null &&
                            target.contentUri.startsWith("content://media/")
                        ) {
                            runCatching {
                                val pi = MediaStore.createDeleteRequest(context.contentResolver, listOf(uri))
                                pendingSystemDeleteReport = target
                                deleteRequestLauncher.launch(IntentSenderRequest.Builder(pi.intentSender).build())
                            }.onFailure {
                                viewModel.deleteReportRecord(target.id, fileAlsoDeleted = false)
                            }
                        } else {
                            viewModel.deleteReportRecord(target.id, fileAlsoDeleted = false)
                        }
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = RiskConfirmed)
                ) {
                    Text(
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
                            target.contentUri.startsWith("content://media/")
                        ) "Request Safe File Delete" else "Remove Report Only"
                    )
                }
            },
            dismissButton = {
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    TextButton(onClick = {
                        deleteDialogTarget = null
                        viewModel.deleteReportRecord(target.id, fileAlsoDeleted = false)
                    }) { Text("Report Only") }
                    TextButton(onClick = { deleteDialogTarget = null }) { Text("Cancel") }
                }
            }
        )
    }

    Column(modifier = Modifier.fillMaxSize()) {
        ShieldTopBar(
            title = if (activeReport != null) "Image Threat Report" else "Image Threat Scanner",
            subtitle = if (activeReport != null) activeReport.sourceMode.label else "Steganography & Binary Security (Module 5)",
            onBack = {
                if (activeReport != null) viewModel.selectReport(null) else onBack()
            }
        )

        if (activeReport != null) {
            ImageThreatDetailView(
                report = activeReport,
                onAcknowledgeWarning = { viewModel.acknowledgeWarning(activeReport.id) },
                onToggleQuarantine = { viewModel.toggleQuarantine(activeReport) },
                onRequestDelete = { deleteDialogTarget = activeReport },
                onBackToList = { viewModel.selectReport(null) }
            )
        } else {
            val filteredReports = remember(state.reports, selectedFilter) {
                if (selectedFilter == null) state.reports else state.reports.filter { it.riskLevel == selectedFilter }
            }

            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                // Hero Status & KPI Banner
                item {
                    val autoStatusLabel = when {
                        state.autoScanEnabled && hasMediaPerm -> "Auto Protection ON (Post-Download)"
                        state.autoScanEnabled && !hasMediaPerm -> "Partial (Share + Browser Only)"
                        else -> "Manual + Share + Pre-Download Browser"
                    }
                    val autoColor = when {
                        state.autoScanEnabled && hasMediaPerm -> RiskSafe
                        state.autoScanEnabled -> RiskUncertain
                        else -> CyanAccent
                    }

                    Card(
                        colors = CardDefaults.cardColors(containerColor = NavyPrimary),
                        border = BorderStroke(1.dp, CyanAccent.copy(alpha = 0.4f))
                    ) {
                        Column(
                            modifier = Modifier.padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(12.dp)
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Box(
                                    modifier = Modifier
                                        .size(46.dp)
                                        .clip(CircleShape)
                                        .background(autoColor.copy(alpha = 0.18f)),
                                    contentAlignment = Alignment.Center
                                ) {
                                    Icon(Icons.Filled.ImageSearch, contentDescription = null, tint = autoColor)
                                }
                                Spacer(Modifier.width(12.dp))
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        "Image Threat & Steganography Engine",
                                        style = MaterialTheme.typography.titleMedium,
                                        color = Color.White,
                                        fontWeight = FontWeight.Bold
                                    )
                                    Text(
                                        autoStatusLabel,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = autoColor
                                    )
                                }
                            }

                            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                MiniStatTile(
                                    label = "Scanned Images",
                                    value = state.scannedCount.toString(),
                                    accent = CyanAccent,
                                    modifier = Modifier.weight(1f)
                                )
                                MiniStatTile(
                                    label = "Threats / Unverified",
                                    value = state.threatsDetectedCount.toString(),
                                    accent = if (state.highRiskCount > 0) RiskConfirmed else RiskHigh,
                                    modifier = Modifier.weight(1f)
                                )
                                MiniStatTile(
                                    label = "Quarantined",
                                    value = state.quarantinedCount.toString(),
                                    accent = RiskUncertain,
                                    modifier = Modifier.weight(1f),
                                    onClick = onOpenQuarantine
                                )
                            }
                        }
                    }
                }

                // Live 8-Stage Scan Progress
                item {
                    AnimatedVisibility(visible = state.isScanning) {
                        val p = state.scanProgress
                        Card(
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                            border = BorderStroke(1.dp, CyanAccent.copy(alpha = 0.55f))
                        ) {
                            Column(
                                modifier = Modifier.padding(14.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Text(
                                    "Scanning Stage ${p?.stageIndex ?: 1}/${p?.totalStages ?: 8}",
                                    style = MaterialTheme.typography.titleMedium,
                                    color = CyanAccent
                                )
                                LinearProgressIndicator(
                                    progress = { p?.fraction ?: 0.1f },
                                    modifier = Modifier.fillMaxWidth().height(8.dp).clip(RoundedCornerShape(4.dp)),
                                    color = CyanAccent
                                )
                                Text(
                                    p?.stageTitle ?: "Preparing isolated non-executing buffer…",
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }
                }

                state.errorMessage?.let { err ->
                    item {
                        Card(
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer)
                        ) {
                            Text(
                                text = err,
                                style = MaterialTheme.typography.bodyMedium,
                                modifier = Modifier.padding(14.dp)
                            )
                        }
                    }
                }

                // Manual Deep Scan Card
                item {
                    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                        Column(
                            modifier = Modifier.padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Text("Manual Deep Scan", style = MaterialTheme.typography.titleMedium)
                            Text(
                                "Inspect any image or suspicious attachment in an isolated 8-stage sandbox. Never executes embedded content or uploads personal photos.",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Button(
                                    onClick = {
                                        val hasCamera = ContextCompat.checkSelfPermission(
                                            context,
                                            Manifest.permission.CAMERA
                                        ) == PackageManager.PERMISSION_GRANTED
                                        if (hasCamera) {
                                            launchCameraCapture()
                                        } else {
                                            cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
                                        }
                                    },
                                    enabled = !state.isScanning,
                                    modifier = Modifier.weight(1f).testTag("image_threat_camera_btn")
                                ) {
                                    Icon(Icons.Filled.CameraAlt, contentDescription = null)
                                    Spacer(Modifier.width(6.dp))
                                    Text("Scan Camera")
                                }
                                OutlinedButton(
                                    onClick = {
                                        photoPicker.launch(
                                            PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)
                                        )
                                    },
                                    enabled = !state.isScanning,
                                    modifier = Modifier.weight(1f).testTag("image_threat_pick_photo_btn")
                                ) {
                                    Icon(Icons.Filled.PhotoLibrary, contentDescription = null)
                                    Spacer(Modifier.width(6.dp))
                                    Text("Pick Image")
                                }
                            }
                            OutlinedButton(
                                onClick = { safPicker.launch(arrayOf("*/*")) },
                                enabled = !state.isScanning,
                                modifier = Modifier.fillMaxWidth().testTag("image_threat_saf_btn")
                            ) {
                                Icon(Icons.Filled.FolderOpen, contentDescription = null)
                                Spacer(Modifier.width(6.dp))
                                Text("Scan Any File (SAF)")
                            }
                            Text(
                                "Capture directly with your camera or scan disguised files (e.g. .jpg.exe) via SAF. Captured temp photos are deleted right after analysis.",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }

                // Automatic Protection Controls & Honest Android Limitations
                item {
                    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                        Column(
                            modifier = Modifier.padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text("Automatic MediaStore Monitoring", style = MaterialTheme.typography.titleMedium)
                                    Text(
                                        "Post-download background scan of accessible gallery images",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                                Switch(
                                    checked = state.autoScanEnabled,
                                    onCheckedChange = { enabled ->
                                        viewModel.setAutoMonitoring(context, enabled)
                                    },
                                    modifier = Modifier.testTag("image_threat_auto_switch")
                                )
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                OutlinedButton(
                                    onClick = { viewModel.scanAccessibleMediaNow() },
                                    enabled = !state.isScanning && hasMediaPerm,
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Text("Scan Gallery Now")
                                }
                                OutlinedButton(
                                    onClick = onOpenPermissions,
                                    modifier = Modifier.weight(1f).testTag("image_threat_permissions_btn")
                                ) {
                                    Text("Permissions")
                                }
                            }
                            HorizontalDivider()
                            Text(
                                "Android Boundaries: Pre-download scanning runs inside ShieldGuard's Secure Browser only. Third-party app downloads (Chrome, WhatsApp, Telegram) cannot be intercepted before saving—use Share Intent, SAF, or post-download MediaStore scanning.",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }

                // Filter chips for Recent Scan History
                item {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text("Recent Image Scans (${filteredReports.size})", style = MaterialTheme.typography.titleMedium)
                        TextButton(onClick = onOpenQuarantine) {
                            Text("Quarantine")
                        }
                    }
                    LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        item {
                            FilterChip(
                                selected = selectedFilter == null,
                                onClick = { selectedFilter = null },
                                label = { Text("All") }
                            )
                        }
                        items(ImageRiskLevel.entries) { lvl ->
                            FilterChip(
                                selected = selectedFilter == lvl,
                                onClick = { selectedFilter = if (selectedFilter == lvl) null else lvl },
                                label = { Text(lvl.label.substringBefore(" /")) }
                            )
                        }
                    }
                }

                if (filteredReports.isEmpty()) {
                    item {
                        Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                            Column(
                                modifier = Modifier.fillMaxWidth().padding(24.dp),
                                horizontalAlignment = Alignment.CenterHorizontally,
                                verticalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                Icon(Icons.Filled.Shield, contentDescription = null, tint = CyanAccent, modifier = Modifier.size(36.dp))
                                Text("No image scans yet", style = MaterialTheme.typography.titleMedium)
                                Text(
                                    "Pick an image, share one from WhatsApp/Telegram, or download inside ShieldGuard's Secure Browser to run an 8-stage inspection.",
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }
                } else {
                    items(filteredReports, key = { it.id }) { report ->
                        ImageThreatSummaryCard(
                            report = report,
                            onClick = { viewModel.selectReport(report) }
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ImageThreatDetailView(
    report: ImageThreatReport,
    onAcknowledgeWarning: () -> Unit,
    onToggleQuarantine: () -> Unit,
    onRequestDelete: () -> Unit,
    onBackToList: () -> Unit
) {
    val accent = imageRiskColor(report.riskLevel)

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Summary Card
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                border = BorderStroke(1.5.dp, accent.copy(alpha = 0.65f))
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Surface(
                            shape = RoundedCornerShape(6.dp),
                            color = CyanAccent.copy(alpha = 0.14f)
                        ) {
                            Text(
                                text = report.sourceMode.badge,
                                style = MaterialTheme.typography.labelSmall,
                                color = CyanAccent,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
                            )
                        }
                        ImageRiskBadge(report.riskLevel)
                    }

                    Text(report.fileName, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                    Text(report.summary, style = MaterialTheme.typography.bodyMedium)

                    LinearProgressIndicator(
                        progress = { report.calibratedScore.toFloat().coerceIn(0f, 1f) },
                        modifier = Modifier.fillMaxWidth().height(8.dp).clip(RoundedCornerShape(4.dp)),
                        color = accent,
                        trackColor = MaterialTheme.colorScheme.surfaceVariant
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(
                            "Risk Score: ${(report.calibratedScore * 100).toInt()}% (ML: ${(report.mlProbability * 100).toInt()}%)",
                            style = MaterialTheme.typography.labelSmall,
                            color = accent
                        )
                        Text(
                            if (report.isQuarantined) "QUARANTINED" else "NOT QUARANTINED",
                            style = MaterialTheme.typography.labelSmall,
                            color = if (report.isQuarantined) RiskConfirmed else MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Text(
                        "SHA-256: ${report.sha256Hash.take(24)}… • ${report.sizeBytes} bytes",
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }

        // High-Risk Safety Gate (blocks inspecting full details until acknowledged)
        if (report.isHighRiskGated) {
            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
                    border = BorderStroke(1.5.dp, RiskConfirmed)
                ) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                        horizontalAlignment = Alignment.CenterHorizontally
                    ) {
                        Icon(Icons.Filled.Lock, contentDescription = null, tint = RiskConfirmed, modifier = Modifier.size(40.dp))
                        Text(
                            "High-Risk Warning Gate",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            "Do NOT open this file in external apps. ShieldGuard has locked detailed inspection inside this screen until you review the risk.",
                            style = MaterialTheme.typography.bodyMedium
                        )
                        Button(
                            onClick = onAcknowledgeWarning,
                            colors = ButtonDefaults.buttonColors(containerColor = RiskConfirmed),
                            modifier = Modifier.fillMaxWidth().testTag("image_threat_ack_warning_btn")
                        ) {
                            Text("I Understand — Unlock Full Report")
                        }
                    }
                }
            }
        } else {
            // Actions Row
            item {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = onToggleQuarantine,
                        colors = if (report.isQuarantined) ButtonDefaults.buttonColors() else ButtonDefaults.buttonColors(containerColor = RiskHigh),
                        modifier = Modifier.weight(1f).testTag("image_threat_quarantine_btn")
                    ) {
                        Icon(
                            if (report.isQuarantined) Icons.Filled.Restore else Icons.Filled.Block,
                            contentDescription = null
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(if (report.isQuarantined) "Restore" else "Quarantine")
                    }
                    OutlinedButton(
                        onClick = onRequestDelete,
                        modifier = Modifier.weight(1f).testTag("image_threat_delete_btn")
                    ) {
                        Icon(Icons.Filled.Delete, contentDescription = null, tint = RiskConfirmed)
                        Spacer(Modifier.width(6.dp))
                        Text("Safe Delete", color = RiskConfirmed)
                    }
                }
            }

            // Technical Metrics Card
            item {
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Forensic & Steganography Metrics", style = MaterialTheme.typography.titleMedium)
                        Text("Declared MIME: ${report.declaredMime}  |  Magic Header: ${report.detectedMagicMime}", style = MaterialTheme.typography.labelSmall, fontFamily = FontFamily.Monospace)
                        Text("Global Entropy: ${"%.2f".format(report.metrics.globalEntropyBits)} bits/B  |  Tail Entropy: ${"%.2f".format(report.metrics.tailEntropyBits)} bits/B", style = MaterialTheme.typography.labelSmall, fontFamily = FontFamily.Monospace)
                        Text("Trailing Bytes: ${report.metrics.trailingBytes} B  |  LSB Uniformity: ${"%.2f".format(report.metrics.lsbChiSquareScore)} (1s=${"%.1f".format(report.metrics.lsbOneRatio * 100)}%)", style = MaterialTheme.typography.labelSmall, fontFamily = FontFamily.Monospace)
                        Text("Metadata Anomaly: ${"%.2f".format(report.metrics.metadataAnomalyScore)}  |  Embedded Payloads: ${report.metrics.embeddedPayloadHits}", style = MaterialTheme.typography.labelSmall, fontFamily = FontFamily.Monospace)
                        Text("Model: ${report.modelAlgorithm} (${report.modelVersion})", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }

            // 8-Stage Breakdown
            item {
                Text("8-Stage Analysis Findings", style = MaterialTheme.typography.titleMedium)
            }
            items(report.findings, key = { it.stageIndex }) { finding ->
                FindingRowCard(finding)
            }

            // Recommendations
            item {
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Recommended Actions", style = MaterialTheme.typography.titleMedium)
                        report.recommendations.forEach { rec ->
                            Text("• $rec", style = MaterialTheme.typography.bodyMedium)
                        }
                    }
                }
            }

            item {
                Text(
                    "Honest Limitation Notice: No automated scanner can prove an image is 100% safe or confirm that hidden/anomalous data is malware. Personal image bytes are never stored or uploaded by ShieldGuard.",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            item {
                OutlinedButton(
                    onClick = onBackToList,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Back to Image Threat Scanner")
                }
            }
        }
    }
}

@Composable
private fun FindingRowCard(finding: ImageCheckFinding) {
    val (color, icon) = when (finding.severity) {
        ImageCheckSeverity.PASS -> RiskSafe to Icons.Filled.CheckCircle
        ImageCheckSeverity.INFO -> CyanAccent to Icons.Filled.Info
        ImageCheckSeverity.WARNING -> RiskHigh to Icons.Filled.Warning
        ImageCheckSeverity.CRITICAL -> RiskConfirmed to Icons.Filled.Error
        ImageCheckSeverity.INCONCLUSIVE -> RiskUncertain to Icons.AutoMirrored.Filled.HelpOutline
    }
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, color.copy(alpha = 0.4f))
    ) {
        Row(
            modifier = Modifier.padding(12.dp),
            verticalAlignment = Alignment.Top
        ) {
            Icon(icon, contentDescription = finding.severity.name, tint = color, modifier = Modifier.size(20.dp))
            Spacer(Modifier.width(10.dp))
            Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Text("${finding.stageIndex}. ${finding.stageName}", style = MaterialTheme.typography.labelLarge, color = color)
                Text(finding.summary, style = MaterialTheme.typography.bodyMedium)
                if (finding.evidenceDetail.isNotBlank()) {
                    Text(
                        finding.evidenceDetail,
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
    }
}

@Composable
private fun ImageThreatSummaryCard(
    report: ImageThreatReport,
    onClick: () -> Unit
) {
    val accent = imageRiskColor(report.riskLevel)
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .testTag("image_threat_card_${report.id}"),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, accent.copy(alpha = 0.45f))
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    report.fileName,
                    style = MaterialTheme.typography.titleMedium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                Spacer(Modifier.width(8.dp))
                ImageRiskBadge(report.riskLevel)
            }
            Text(
                report.summary,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    "${report.sourceMode.badge} • ${formatTimestamp(report.scannedAtMillis)}",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Text(
                    if (report.isQuarantined) "Quarantined" else "Risk ${(report.calibratedScore * 100).toInt()}%",
                    style = MaterialTheme.typography.labelSmall,
                    color = if (report.isQuarantined) RiskConfirmed else accent
                )
            }
        }
    }
}

@Composable
fun ImageRiskBadge(level: ImageRiskLevel, modifier: Modifier = Modifier) {
    val color = imageRiskColor(level)
    val icon: ImageVector = when (level) {
        ImageRiskLevel.LOW_RISK -> Icons.Filled.CheckCircle
        ImageRiskLevel.INCONCLUSIVE -> Icons.AutoMirrored.Filled.HelpOutline
        ImageRiskLevel.MEDIUM_RISK -> Icons.Filled.Warning
        ImageRiskLevel.HIGH_RISK -> Icons.Filled.Error
    }
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(8.dp),
        color = color.copy(alpha = 0.16f),
        border = BorderStroke(1.dp, color.copy(alpha = 0.5f))
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Icon(icon, contentDescription = null, tint = color, modifier = Modifier.size(14.dp))
            Text(
                text = level.label,
                style = MaterialTheme.typography.labelSmall,
                color = color,
                fontWeight = FontWeight.Bold
            )
        }
    }
}

@Composable
private fun MiniStatTile(
    label: String,
    value: String,
    accent: Color,
    modifier: Modifier = Modifier,
    onClick: (() -> Unit)? = null
) {
    Surface(
        modifier = modifier.let { m -> if (onClick != null) m.clickable(onClick = onClick) else m },
        shape = RoundedCornerShape(10.dp),
        color = Color.White.copy(alpha = 0.08f),
        border = BorderStroke(1.dp, accent.copy(alpha = 0.35f))
    ) {
        Column(modifier = Modifier.padding(10.dp)) {
            Text(value, style = MaterialTheme.typography.titleLarge, color = accent, fontWeight = FontWeight.Bold)
            Text(label, style = MaterialTheme.typography.labelSmall, color = Color(0xFFCBD5E1), maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
    }
}

fun imageRiskColor(level: ImageRiskLevel): Color = when (level) {
    ImageRiskLevel.LOW_RISK -> RiskSafe
    ImageRiskLevel.INCONCLUSIVE -> RiskUncertain
    ImageRiskLevel.MEDIUM_RISK -> RiskHigh
    ImageRiskLevel.HIGH_RISK -> RiskConfirmed
}
