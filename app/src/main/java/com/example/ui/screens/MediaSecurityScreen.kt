package com.example.ui.screens

import android.graphics.Bitmap
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Android
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.Image
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PhotoLibrary
import androidx.compose.material.icons.filled.PictureAsPdf
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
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
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.domain.model.MediaAssessmentResult
import com.example.domain.model.MediaReviewStatus
import com.example.domain.model.MediaSourceType
import com.example.media.MediaOcrEngine
import com.example.ui.MediaSecurityViewModel
import com.example.ui.components.MediaClassificationBadge
import com.example.ui.components.MediaResultDetailCard
import com.example.ui.components.MediaThumbnail
import com.example.ui.components.ShieldTopBar
import com.example.ui.components.formatTimestamp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@Composable
fun MediaSecurityScreen(
    viewModel: MediaSecurityViewModel,
    initialSharedUris: List<Uri> = emptyList(),
    onConsumeSharedUris: () -> Unit = {},
    onOpenGalleryScanner: () -> Unit,
    onInspectUrlInBrowser: (String) -> Unit,
    onOpenImageThreatScan: ((Uri?) -> Unit)? = null,
    onBack: () -> Unit
) {
    val context = LocalContext.current
    val findings by viewModel.findings.collectAsStateWithLifecycle()
    val selectedResult by viewModel.selectedResult.collectAsStateWithLifecycle()
    val isAnalyzing by viewModel.isAnalyzing.collectAsStateWithLifecycle()
    val externalAiConsent by viewModel.externalAiConsent.collectAsStateWithLifecycle()

    var manualPayload by remember { mutableStateOf("") }
    var previewUri by remember { mutableStateOf<String?>(null) }
    var confirmClearHistory by remember { mutableStateOf(false) }
    var pendingDeleteFinding by remember { mutableStateOf<MediaAssessmentResult?>(null) }

    LaunchedEffect(initialSharedUris) {
        if (initialSharedUris.isNotEmpty()) {
            if (initialSharedUris.size == 1) {
                viewModel.analyzeUri(
                    uri = initialSharedUris.first(),
                    sourceHint = MediaSourceType.WHATSAPP_SHARED
                )
            } else {
                viewModel.analyzeMultipleUris(
                    uris = initialSharedUris,
                    sourceHint = MediaSourceType.WHATSAPP_SHARED
                )
            }
            onConsumeSharedUris()
        }
    }

    val photoPickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.PickMultipleVisualMedia(maxItems = 10)
    ) { uris ->
        if (uris.size == 1) {
            viewModel.analyzeUri(uris.first(), sourceHint = MediaSourceType.GALLERY)
        } else if (uris.size > 1) {
            viewModel.analyzeMultipleUris(uris, sourceHint = MediaSourceType.GALLERY)
        }
    }

    val docPickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            val mime = context.contentResolver.getType(uri).orEmpty()
            val hint = when {
                mime.contains("pdf", true) -> MediaSourceType.PDF_DOCUMENT
                mime.contains("package-archive", true) -> MediaSourceType.APK_FILE
                else -> MediaSourceType.SHARED_DOCUMENT
            }
            viewModel.analyzeUri(uri, sourceHint = hint)
        }
    }

    Column(modifier = Modifier.fillMaxSize()) {
        ShieldTopBar(
            title = "Universal Media Security",
            subtitle = "On-device OCR, QR, PDF & Static APK",
            onBack = onBack,
            actions = {
                if (findings.isNotEmpty()) {
                    IconButton(
                        onClick = { confirmClearHistory = true },
                        modifier = Modifier.testTag("media_clear_history_btn")
                    ) {
                        Icon(Icons.Filled.DeleteSweep, contentDescription = "Clear media history")
                    }
                }
            }
        )

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            // Privacy & Scope Banner
            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.35f))
                ) {
                    Row(
                        modifier = Modifier.padding(14.dp),
                        verticalAlignment = Alignment.Top
                    ) {
                        Icon(
                            Icons.Filled.Lock,
                            contentDescription = "Local privacy protection",
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(20.dp)
                        )
                        Spacer(Modifier.width(10.dp))
                        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(
                                text = "100% On-Device & Scoped-Storage Safe",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = "Inspects shared WhatsApp images/documents, screenshots, gallery items, PDFs, and static APKs (never executed) using bundled ML Kit OCR & QR models. Never accesses private app storage or auto-opens extracted links/payments.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            }

            // Pickers Card
            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.5f))
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Text(
                            text = "Select Media to Inspect",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Button(
                                onClick = {
                                    photoPickerLauncher.launch(
                                        PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)
                                    )
                                },
                                modifier = Modifier
                                    .weight(1f)
                                    .testTag("media_pick_images_btn")
                            ) {
                                Icon(Icons.Filled.Image, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Images / QR")
                            }
                            OutlinedButton(
                                onClick = {
                                    docPickerLauncher.launch(
                                        arrayOf(
                                            "application/pdf",
                                            "application/vnd.android.package-archive",
                                            "text/plain",
                                            "text/html",
                                            "message/rfc822"
                                        )
                                    )
                                },
                                modifier = Modifier
                                    .weight(1f)
                                    .testTag("media_pick_doc_btn")
                            ) {
                                Icon(Icons.Filled.PictureAsPdf, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("PDF / APK")
                            }
                        }

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            OutlinedButton(
                                onClick = {
                                    docPickerLauncher.launch(arrayOf("application/vnd.android.package-archive"))
                                },
                                modifier = Modifier
                                    .weight(1f)
                                    .testTag("media_pick_apk_btn")
                            ) {
                                Icon(Icons.Filled.Android, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Static APK")
                            }
                            OutlinedButton(
                                onClick = onOpenGalleryScanner,
                                modifier = Modifier
                                    .weight(1f)
                                    .testTag("media_open_gallery_btn")
                            ) {
                                Icon(Icons.Filled.PhotoLibrary, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Gallery Scan")
                            }
                        }

                        if (onOpenImageThreatScan != null) {
                            OutlinedButton(
                                onClick = {
                                    val candidateUri = selectedResult?.contentUri
                                        ?.takeIf { it.isNotBlank() }
                                        ?.let { runCatching { Uri.parse(it) }.getOrNull() }
                                    onOpenImageThreatScan(candidateUri)
                                },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("media_open_stego_btn")
                            ) {
                                Text("Run Module 5 Steganography & Payload Scan")
                            }
                        }

                        if (isAnalyzing) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(top = 4.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.Center
                            ) {
                                CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
                                Spacer(Modifier.width(10.dp))
                                Text("Running local OCR / QR / static inspection…", style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                }
            }

            // Manual QR / UPI / URL payload analyzer
            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.5f))
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Icon(Icons.Filled.QrCodeScanner, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                            Text("Manual QR / UPI / Text Analyzer", style = MaterialTheme.typography.titleMedium)
                        }
                        OutlinedTextField(
                            value = manualPayload,
                            onValueChange = { manualPayload = it },
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("media_manual_input"),
                            placeholder = { Text("Paste upi://pay?..., URL, cashback message, or KYC text") },
                            minLines = 2,
                            maxLines = 4
                        )
                        Button(
                            onClick = { viewModel.analyzeManualPayload(manualPayload) },
                            enabled = !isAnalyzing,
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("media_analyze_manual_btn")
                        ) {
                            Text("Analyze Safely (Offline)")
                        }
                    }
                }
            }

            // Optional External AI Redaction Consent Toggle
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
                            Text("Allow Redacted Cloud Analysis (Optional)", style = MaterialTheme.typography.titleSmall)
                            Text(
                                "Default OFF. When enabled, only redacted text would be eligible—raw gallery photos are never uploaded.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        Switch(
                            checked = externalAiConsent,
                            onCheckedChange = { viewModel.setExternalAiConsent(it) },
                            modifier = Modifier.testTag("media_external_consent_switch")
                        )
                    }
                }
            }

            // Selected detailed result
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
                        onDeleteRequest = { pendingDeleteFinding = current },
                        onInspectUrlManually = onInspectUrlInBrowser
                    )
                }
            }

            // Recent Media Findings History
            item {
                Text(
                    text = "Recent Media Findings (${findings.size})",
                    style = MaterialTheme.typography.titleLarge
                )
            }

            if (findings.isEmpty()) {
                item {
                    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(20.dp),
                            horizontalAlignment = Alignment.CenterHorizontally
                        ) {
                            Icon(Icons.Filled.Description, contentDescription = null, modifier = Modifier.size(34.dp), tint = MaterialTheme.colorScheme.primary)
                            Spacer(Modifier.height(6.dp))
                            Text("No media scanned yet", style = MaterialTheme.typography.titleMedium)
                            Text(
                                "Pick an image, PDF, APK, or share from WhatsApp directly into ShieldGuard.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            } else {
                items(findings, key = { it.id }) { item ->
                    Card(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { viewModel.selectResult(item) }
                            .testTag("media_finding_row_${item.id}"),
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
                                modifier = Modifier.size(48.dp)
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
                                    text = "${item.category.displayName} • ${formatTimestamp(item.scannedAtMillis)}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                if (item.reviewStatus != MediaReviewStatus.PENDING_REVIEW) {
                                    Text(
                                        text = item.reviewStatus.label,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.primary
                                    )
                                }
                            }
                            Spacer(Modifier.width(6.dp))
                            MediaClassificationBadge(item.classification)
                        }
                    }
                }
            }
        }
    }

    previewUri?.let { uriString ->
        OriginalMediaPreviewDialog(
            uriString = uriString,
            onDismiss = { previewUri = null }
        )
    }

    pendingDeleteFinding?.let { target ->
        AlertDialog(
            onDismissRequest = { pendingDeleteFinding = null },
            title = { Text("Remove Finding Record?") },
            text = { Text("This removes only ShieldGuard's local scan record for \"${target.fileName}\". The original file stays untouched on your device.") },
            confirmButton = {
                TextButton(
                    onClick = {
                        viewModel.deleteFindingOnly(target.id)
                        pendingDeleteFinding = null
                    }
                ) {
                    Text("Remove Record")
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingDeleteFinding = null }) { Text("Cancel") }
            }
        )
    }

    if (confirmClearHistory) {
        AlertDialog(
            onDismissRequest = { confirmClearHistory = false },
            title = { Text("Clear Local Media History?") },
            text = { Text("All locally saved media scan findings and pending queue items will be deleted. No original photos or documents are affected.") },
            confirmButton = {
                TextButton(
                    onClick = {
                        viewModel.clearMediaHistory()
                        confirmClearHistory = false
                    }
                ) {
                    Text("Clear All")
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmClearHistory = false }) { Text("Cancel") }
            }
        )
    }
}

@Composable
fun OriginalMediaPreviewDialog(
    uriString: String,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    var fullBitmap by remember(uriString) { mutableStateOf<Bitmap?>(null) }
    LaunchedEffect(uriString) {
        fullBitmap = withContext(Dispatchers.IO) {
            MediaOcrEngine.decodeSampledBitmap(
                context.contentResolver,
                Uri.parse(uriString),
                maxDimension = 1280
            )
        }
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Original Image Preview") },
        text = {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(280.dp),
                contentAlignment = Alignment.Center
            ) {
                val bmp = fullBitmap
                if (bmp != null && !bmp.isRecycled) {
                    Image(
                        bitmap = bmp.asImageBitmap(),
                        contentDescription = "Original media image",
                        contentScale = ContentScale.Fit,
                        modifier = Modifier.fillMaxSize()
                    )
                } else {
                    Surface(shape = RoundedCornerShape(12.dp)) {
                        Text(
                            "Preview unavailable or permission revoked.",
                            modifier = Modifier.padding(16.dp),
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text("Close") }
        }
    )
}
