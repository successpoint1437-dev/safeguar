package com.example.ui.screens

import android.app.Activity
import android.net.Uri
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.IntentSenderRequest
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Error
import androidx.compose.material.icons.filled.HelpOutline
import androidx.compose.material.icons.filled.Pause
import androidx.compose.material.icons.filled.PhotoLibrary
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Screenshot
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.domain.model.MediaAssessmentResult
import com.example.domain.model.MediaReviewStatus
import com.example.domain.model.MediaRiskClassification
import com.example.domain.model.MediaSourceType
import com.example.media.GalleryAccessLevel
import com.example.media.GalleryMediaStoreHelper
import com.example.ui.MediaSecurityViewModel
import com.example.ui.components.MediaClassificationBadge
import com.example.ui.components.MediaResultDetailCard
import com.example.ui.components.MediaThumbnail
import com.example.ui.components.ShieldTopBar
import com.example.ui.components.formatTimestamp
import com.example.ui.theme.CyanAccent
import com.example.ui.theme.RiskConfirmed
import com.example.ui.theme.RiskHigh
import com.example.ui.theme.RiskSafe
import com.example.ui.theme.RiskUncertain

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun GallerySecurityScreen(
    viewModel: MediaSecurityViewModel,
    onInspectUrlInBrowser: (String) -> Unit,
    onBack: () -> Unit
) {
    val context = LocalContext.current
    val findings by viewModel.findings.collectAsStateWithLifecycle()
    val stats by viewModel.dashboardStats.collectAsStateWithLifecycle()
    val progress by viewModel.scanProgress.collectAsStateWithLifecycle()
    val selectedResult by viewModel.selectedResult.collectAsStateWithLifecycle()
    val autoMediaScan by viewModel.autoMediaScanEnabled.collectAsStateWithLifecycle()
    val pendingQueueCount by viewModel.pendingQueueCount.collectAsStateWithLifecycle()

    var accessLevel by remember { mutableStateOf(GalleryMediaStoreHelper.checkGalleryAccessLevel(context)) }
    var activeFilter by remember { mutableStateOf<MediaRiskClassification?>(null) }
    var previewUri by remember { mutableStateOf<String?>(null) }
    var confirmDeleteTarget by remember { mutableStateOf<MediaAssessmentResult?>(null) }
    var pendingDeleteUri by remember { mutableStateOf<String?>(null) }

    val refreshAccess = {
        accessLevel = GalleryMediaStoreHelper.checkGalleryAccessLevel(context)
        if (accessLevel != GalleryAccessLevel.NONE) {
            viewModel.refreshGallery(context)
        }
    }

    LaunchedEffect(Unit) {
        refreshAccess()
    }

    val permissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestMultiplePermissions()
    ) {
        refreshAccess()
    }

    val photoPickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.PickMultipleVisualMedia(maxItems = 20)
    ) { uris ->
        if (uris.isNotEmpty()) {
            viewModel.analyzeMultipleUris(uris, sourceHint = MediaSourceType.GALLERY)
        }
    }

    val deleteRequestLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartIntentSenderForResult()
    ) { res ->
        val uriStr = pendingDeleteUri
        pendingDeleteUri = null
        if (res.resultCode == Activity.RESULT_OK && uriStr != null) {
            viewModel.onGalleryImageDeleted(context, uriStr)
        }
    }

    val filteredFindings = remember(findings, activeFilter) {
        if (activeFilter == null) findings
        else findings.filter { it.classification == activeFilter }
    }

    Column(modifier = Modifier.fillMaxSize()) {
        ShieldTopBar(
            title = "Gallery Security Scanner",
            subtitle = "Screenshots, WhatsApp media & gallery OCR",
            onBack = onBack
        )

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            // Permission / Access Banner
            item {
                val (bannerTitle, bannerBody, bannerAccent) = when (accessLevel) {
                    GalleryAccessLevel.FULL_ACCESS -> Triple(
                        "Gallery Access Active",
                        "ShieldGuard can inspect accessible MediaStore images and screenshots locally. Private app storage remains isolated by Android.",
                        RiskSafe
                    )
                    GalleryAccessLevel.PARTIAL_SELECTED_ONLY -> Triple(
                        "Partial Photo Access Enabled (Android 14+)",
                        "Only photos you explicitly selected are visible to MediaStore. Grant more photos or use Photo Picker anytime.",
                        RiskUncertain
                    )
                    GalleryAccessLevel.NONE -> Triple(
                        "Media Permission Required for Full Gallery Scan",
                        "Grant photo access for MediaStore scanning, or use the zero-permission Android Photo Picker below to scan specific images.",
                        CyanAccent
                    )
                }
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    border = BorderStroke(1.dp, bannerAccent.copy(alpha = 0.45f))
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(bannerTitle, style = MaterialTheme.typography.titleSmall, color = bannerAccent, fontWeight = FontWeight.Bold)
                        Text(bannerBody, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            if (accessLevel != GalleryAccessLevel.FULL_ACCESS) {
                                Button(
                                    onClick = {
                                        permissionLauncher.launch(GalleryMediaStoreHelper.requiredPermissionsForCurrentOs())
                                    },
                                    modifier = Modifier.testTag("gallery_grant_permission_btn")
                                ) {
                                    Text(if (accessLevel == GalleryAccessLevel.PARTIAL_SELECTED_ONLY) "Manage Access" else "Grant Access")
                                }
                            }
                            OutlinedButton(
                                onClick = {
                                    photoPickerLauncher.launch(
                                        PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)
                                    )
                                },
                                modifier = Modifier.testTag("gallery_photo_picker_btn")
                            ) {
                                Icon(Icons.Filled.PhotoLibrary, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Pick Selected")
                            }
                        }
                    }
                }
            }

            // KPI Dashboard Grid
            item {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        GalleryKpiTile("Accessible", stats.totalAccessible.toString(), CyanAccent, Modifier.weight(1f))
                        GalleryKpiTile("Scanned", stats.totalScanned.toString(), MaterialTheme.colorScheme.primary, Modifier.weight(1f))
                        GalleryKpiTile("Pending", stats.pending.toString(), RiskUncertain, Modifier.weight(1f))
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        GalleryKpiTile("Safe", stats.safeCount.toString(), RiskSafe, Modifier.weight(1f))
                        GalleryKpiTile("Suspicious", stats.suspiciousCount.toString(), RiskHigh, Modifier.weight(1f))
                        GalleryKpiTile("Dangerous", stats.dangerousCount.toString(), RiskConfirmed, Modifier.weight(1f))
                    }
                    if (stats.unknownCount > 0 || stats.lastScanMillis > 0L) {
                        val lastLabel = if (stats.lastScanMillis > 0L) formatTimestamp(stats.lastScanMillis) else "Never"
                        Text(
                            text = "Unknown/Unverified: ${stats.unknownCount} • Last scan: $lastLabel • Queued: $pendingQueueCount",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }

            // Scan Controls Card
            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.5f))
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Text("Scan Controls", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Button(
                                onClick = { viewModel.startGalleryScan(context, screenshotsOnly = false, newOnly = false, forceRescan = false) },
                                enabled = !progress.isScanning && accessLevel != GalleryAccessLevel.NONE,
                                modifier = Modifier.testTag("gallery_scan_all_btn")
                            ) {
                                Icon(Icons.Filled.Security, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Scan All")
                            }
                            OutlinedButton(
                                onClick = { viewModel.startGalleryScan(context, screenshotsOnly = true, newOnly = false, forceRescan = false) },
                                enabled = !progress.isScanning && accessLevel != GalleryAccessLevel.NONE,
                                modifier = Modifier.testTag("gallery_scan_screenshots_btn")
                            ) {
                                Icon(Icons.Filled.Screenshot, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Screenshots")
                            }
                            OutlinedButton(
                                onClick = { viewModel.startGalleryScan(context, screenshotsOnly = false, newOnly = true, forceRescan = false) },
                                enabled = !progress.isScanning && accessLevel != GalleryAccessLevel.NONE,
                                modifier = Modifier.testTag("gallery_scan_new_btn")
                            ) {
                                Text("New Only")
                            }
                            OutlinedButton(
                                onClick = { viewModel.startGalleryScan(context, screenshotsOnly = false, newOnly = false, forceRescan = true) },
                                enabled = !progress.isScanning && accessLevel != GalleryAccessLevel.NONE,
                                modifier = Modifier.testTag("gallery_rescan_all_btn")
                            ) {
                                Icon(Icons.Filled.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Rescan All")
                            }
                        }

                        if (progress.isScanning) {
                            val ratio = if (progress.totalCount > 0) {
                                progress.scannedCount.toFloat() / progress.totalCount.toFloat()
                            } else 0f
                            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                Text(
                                    text = "${if (progress.isPaused) "Paused" else "Scanning"} ${progress.scannedCount}/${progress.totalCount}: ${progress.currentFileName}",
                                    style = MaterialTheme.typography.labelMedium,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                LinearProgressIndicator(
                                    progress = { ratio.coerceIn(0f, 1f) },
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .height(8.dp)
                                        .clip(RoundedCornerShape(4.dp)),
                                    color = CyanAccent
                                )
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    if (progress.isPaused) {
                                        Button(onClick = viewModel::resumeScan, modifier = Modifier.testTag("gallery_resume_btn")) {
                                            Icon(Icons.Filled.PlayArrow, contentDescription = null, modifier = Modifier.size(16.dp))
                                            Spacer(Modifier.width(4.dp))
                                            Text("Resume")
                                        }
                                    } else {
                                        OutlinedButton(onClick = viewModel::pauseScan, modifier = Modifier.testTag("gallery_pause_btn")) {
                                            Icon(Icons.Filled.Pause, contentDescription = null, modifier = Modifier.size(16.dp))
                                            Spacer(Modifier.width(4.dp))
                                            Text("Pause")
                                        }
                                    }
                                    OutlinedButton(onClick = viewModel::stopScan, modifier = Modifier.testTag("gallery_stop_btn")) {
                                        Icon(Icons.Filled.Stop, contentDescription = null, modifier = Modifier.size(16.dp))
                                        Spacer(Modifier.width(4.dp))
                                        Text("Stop")
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // WorkManager Background Monitoring Toggle
            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.4f))
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Background New-Media Monitoring", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                            Text(
                                "Uses battery-constrained WorkManager (~every 6h). Android defers background tasks during Doze; duplicates are skipped via SHA-256.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        Switch(
                            checked = autoMediaScan,
                            onCheckedChange = { viewModel.setAutoMediaScan(context, it) },
                            modifier = Modifier.testTag("gallery_auto_scan_switch")
                        )
                    }
                }
            }

            // Active detail card
            selectedResult?.let { current ->
                item {
                    MediaResultDetailCard(
                        result = current,
                        onViewOriginal = if (current.contentUri.isNotBlank() && current.mimeType.startsWith("image/")) {
                            { previewUri = current.contentUri }
                        } else null,
                        onRescan = if (current.contentUri.isNotBlank()) {
                            {
                                viewModel.analyzeUri(
                                    uri = Uri.parse(current.contentUri),
                                    sourceHint = current.sourceType,
                                    isScreenshotHint = current.isScreenshot,
                                    forceRescan = true
                                )
                            }
                        } else null,
                        onMarkReviewed = { viewModel.updateReviewStatus(current.id, MediaReviewStatus.REVIEWED) },
                        onIgnoreFalsePositive = { viewModel.updateReviewStatus(current.id, MediaReviewStatus.FALSE_POSITIVE_IGNORED) },
                        onDeleteRequest = { confirmDeleteTarget = current },
                        onInspectUrlManually = onInspectUrlInBrowser
                    )
                }
            }

            // Filter Chips
            item {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    FilterChip(
                        selected = activeFilter == null,
                        onClick = { activeFilter = null },
                        label = { Text("All (${findings.size})") }
                    )
                    MediaRiskClassification.entries.forEach { cls ->
                        val count = findings.count { it.classification == cls }
                        FilterChip(
                            selected = activeFilter == cls,
                            onClick = { activeFilter = cls },
                            label = { Text("${cls.label} ($count)") }
                        )
                    }
                }
            }

            if (filteredFindings.isEmpty()) {
                item {
                    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(20.dp),
                            horizontalAlignment = Alignment.CenterHorizontally
                        ) {
                            Icon(Icons.Filled.PhotoLibrary, contentDescription = null, modifier = Modifier.size(32.dp), tint = MaterialTheme.colorScheme.primary)
                            Spacer(Modifier.height(6.dp))
                            Text("No matching findings", style = MaterialTheme.typography.titleMedium)
                            Text(
                                "Run a scan or pick selected images to detect fake payment screenshots, suspicious QR codes, and scam patterns.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            } else {
                items(filteredFindings, key = { it.id }) { item ->
                    Card(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { viewModel.selectResult(item) }
                            .testTag("gallery_finding_${item.id}"),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.45f))
                    ) {
                        Row(
                            modifier = Modifier.padding(12.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            MediaThumbnail(
                                uriString = item.contentUri,
                                mimeType = item.mimeType,
                                modifier = Modifier.size(52.dp)
                            )
                            Spacer(Modifier.width(12.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = item.fileName,
                                    style = MaterialTheme.typography.titleSmall,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    text = "${item.category.displayName} • ${(item.riskScore * 100).toInt()}%",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                Text(
                                    text = "${item.reviewStatus.label} • ${formatTimestamp(item.scannedAtMillis)}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            Spacer(Modifier.width(6.dp))
                            MediaClassificationBadge(item.classification)
                        }
                    }
                }
            }
        }
    }

    previewUri?.let { uriStr ->
        OriginalMediaPreviewDialog(uriString = uriStr, onDismiss = { previewUri = null })
    }

    confirmDeleteTarget?.let { target ->
        val hasMediaUri = target.contentUri.startsWith("content://")
        AlertDialog(
            onDismissRequest = { confirmDeleteTarget = null },
            title = { Text("Delete Image or Record?") },
            text = {
                Text(
                    if (hasMediaUri) {
                        "Choose whether to remove only the scan record or ask Android to permanently delete \"${target.fileName}\" from your gallery. ShieldGuard never deletes files silently."
                    } else {
                        "Remove the local scan record for \"${target.fileName}\"?"
                    }
                )
            },
            confirmButton = {
                if (hasMediaUri) {
                    TextButton(
                        onClick = {
                            val uri = Uri.parse(target.contentUri)
                            confirmDeleteTarget = null
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                                val sender = GalleryMediaStoreHelper.createDeleteRequestIntentSender(context, uri)
                                if (sender != null) {
                                    pendingDeleteUri = target.contentUri
                                    deleteRequestLauncher.launch(IntentSenderRequest.Builder(sender).build())
                                } else {
                                    viewModel.deleteFindingOnly(target.id)
                                }
                            } else {
                                val deleted = GalleryMediaStoreHelper.deleteDirectlyIfAllowedLegacy(context, uri)
                                if (deleted) viewModel.onGalleryImageDeleted(context, target.contentUri)
                                else viewModel.deleteFindingOnly(target.id)
                            }
                        }
                    ) {
                        Text("Delete Original", color = RiskConfirmed)
                    }
                } else {
                    TextButton(
                        onClick = {
                            viewModel.deleteFindingOnly(target.id)
                            confirmDeleteTarget = null
                        }
                    ) {
                        Text("Remove Record")
                    }
                }
            },
            dismissButton = {
                Row {
                    if (hasMediaUri) {
                        TextButton(
                            onClick = {
                                viewModel.deleteFindingOnly(target.id)
                                confirmDeleteTarget = null
                            }
                        ) {
                            Text("Record Only")
                        }
                    }
                    TextButton(onClick = { confirmDeleteTarget = null }) { Text("Cancel") }
                }
            }
        )
    }
}

@Composable
private fun GalleryKpiTile(
    label: String,
    value: String,
    accent: Color,
    modifier: Modifier = Modifier
) {
    Card(
        modifier = modifier,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.45f))
    ) {
        Column(modifier = Modifier.padding(10.dp)) {
            Text(value, style = MaterialTheme.typography.titleLarge, color = accent, fontWeight = FontWeight.Bold)
            Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}
