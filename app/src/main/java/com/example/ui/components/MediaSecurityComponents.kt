package com.example.ui.components

import android.graphics.Bitmap
import android.net.Uri
import android.os.Build
import android.util.LruCache
import android.util.Size
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.HelpOutline
import androidx.compose.material.icons.filled.Android
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.Error
import androidx.compose.material.icons.filled.Image
import androidx.compose.material.icons.filled.OpenInBrowser
import androidx.compose.material.icons.filled.PictureAsPdf
import androidx.compose.material.icons.filled.QrCode2
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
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
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.domain.model.MediaAssessmentResult
import com.example.domain.model.MediaReviewStatus
import com.example.domain.model.MediaRiskClassification
import com.example.media.MediaOcrEngine
import com.example.ui.theme.RiskConfirmed
import com.example.ui.theme.RiskHigh
import com.example.ui.theme.RiskSafe
import com.example.ui.theme.RiskUncertain
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private object MediaThumbCache {
    private val cache = object : LruCache<String, Bitmap>(4 * 1024 * 1024) {
        override fun sizeOf(key: String, value: Bitmap): Int = value.byteCount
    }

    fun get(key: String): Bitmap? = cache.get(key)
    fun put(key: String, bmp: Bitmap) {
        cache.put(key, bmp)
    }
}

fun mediaRiskColor(classification: MediaRiskClassification): Color = when (classification) {
    MediaRiskClassification.SAFE -> RiskSafe
    MediaRiskClassification.SUSPICIOUS -> RiskHigh
    MediaRiskClassification.DANGEROUS -> RiskConfirmed
    MediaRiskClassification.UNKNOWN -> RiskUncertain
}

fun mediaRiskIcon(classification: MediaRiskClassification): ImageVector = when (classification) {
    MediaRiskClassification.SAFE -> Icons.Filled.CheckCircle
    MediaRiskClassification.SUSPICIOUS -> Icons.Filled.Warning
    MediaRiskClassification.DANGEROUS -> Icons.Filled.Error
    MediaRiskClassification.UNKNOWN -> Icons.AutoMirrored.Filled.HelpOutline
}

@Composable
fun MediaClassificationBadge(
    classification: MediaRiskClassification,
    modifier: Modifier = Modifier
) {
    val color = mediaRiskColor(classification)
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(8.dp),
        color = color.copy(alpha = 0.16f),
        border = BorderStroke(1.dp, color.copy(alpha = 0.45f))
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Icon(
                imageVector = mediaRiskIcon(classification),
                contentDescription = classification.label,
                tint = color,
                modifier = Modifier.size(14.dp)
            )
            Text(
                text = classification.label,
                style = MaterialTheme.typography.labelSmall,
                color = color,
                fontWeight = FontWeight.Bold
            )
        }
    }
}

@Composable
fun MediaThumbnail(
    uriString: String,
    mimeType: String,
    modifier: Modifier = Modifier,
    requestedSizePx: Int = 240,
    contentDescription: String = "Scanned image preview"
) {
    val context = LocalContext.current
    val isImage = mimeType.startsWith("image/", ignoreCase = true) && uriString.isNotBlank()
    val cacheKey = "${uriString}@${requestedSizePx}"
    var bitmap by remember(cacheKey, isImage) {
        mutableStateOf(if (isImage) MediaThumbCache.get(cacheKey) else null)
    }

    LaunchedEffect(cacheKey, isImage) {
        if (isImage && bitmap == null) {
            val loaded = withContext(Dispatchers.IO) {
                runCatching {
                    val uri = Uri.parse(uriString)
                    val bmp = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                        context.contentResolver.loadThumbnail(uri, Size(requestedSizePx, requestedSizePx), null)
                    } else {
                        MediaOcrEngine.decodeSampledBitmap(context.contentResolver, uri, maxDimension = requestedSizePx)
                    }
                    bmp?.also { MediaThumbCache.put(cacheKey, it) }
                }.getOrNull()
            }
            bitmap = loaded
        }
    }

    Box(
        modifier = modifier
            .clip(RoundedCornerShape(10.dp))
            .background(MaterialTheme.colorScheme.surfaceVariant),
        contentAlignment = Alignment.Center
    ) {
        val currentBitmap = bitmap
        if (currentBitmap != null && !currentBitmap.isRecycled) {
            Image(
                bitmap = currentBitmap.asImageBitmap(),
                contentDescription = contentDescription,
                contentScale = ContentScale.Crop,
                modifier = Modifier.fillMaxSize()
            )
        } else {
            val fallbackIcon = when {
                mimeType.contains("pdf", ignoreCase = true) -> Icons.Filled.PictureAsPdf
                mimeType.contains("package-archive", ignoreCase = true) -> Icons.Filled.Android
                mimeType.startsWith("image/", ignoreCase = true) -> Icons.Filled.Image
                else -> Icons.Filled.Description
            }
            Icon(
                imageVector = fallbackIcon,
                contentDescription = "File icon",
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(28.dp)
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun MediaResultDetailCard(
    result: MediaAssessmentResult,
    onViewOriginal: (() -> Unit)? = null,
    onRescan: (() -> Unit)? = null,
    onMarkReviewed: (() -> Unit)? = null,
    onIgnoreFalsePositive: (() -> Unit)? = null,
    onDeleteRequest: (() -> Unit)? = null,
    onInspectUrlManually: ((String) -> Unit)? = null,
    showFileName: Boolean = true,
    modifier: Modifier = Modifier
) {
    val accent = mediaRiskColor(result.classification)
    Card(
        modifier = modifier
            .fillMaxWidth()
            .testTag("media_result_detail_card"),
        shape = MaterialTheme.shapes.large,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, accent.copy(alpha = 0.55f))
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                MediaThumbnail(
                    uriString = result.contentUri,
                    mimeType = result.mimeType,
                    modifier = Modifier.size(64.dp),
                    requestedSizePx = 320
                )
                Spacer(Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = if (showFileName) result.fileName else result.category.displayName,
                        style = MaterialTheme.typography.titleMedium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = "${result.sourceType.displayName} • ${formatTimestamp(result.scannedAtMillis)}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    if (result.fromCache) {
                        Text(
                            text = "Deduplicated via SHA-256 cache",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }
                }
                Spacer(Modifier.width(6.dp))
                MediaClassificationBadge(result.classification)
            }

            // Risk Score Bar
            Column {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = result.category.displayName,
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "Risk ${(result.riskScore * 100).toInt()}%",
                        style = MaterialTheme.typography.labelLarge,
                        color = accent,
                        fontWeight = FontWeight.Bold
                    )
                }
                Spacer(Modifier.height(4.dp))
                LinearProgressIndicator(
                    progress = { result.riskScore.toFloat().coerceIn(0f, 1f) },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(8.dp)
                        .clip(RoundedCornerShape(4.dp)),
                    color = accent,
                    trackColor = MaterialTheme.colorScheme.surfaceVariant
                )
            }

            Text(
                text = result.explanation,
                style = MaterialTheme.typography.bodyMedium
            )

            Surface(
                color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.35f),
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(10.dp)) {
                    Text(
                        text = "Recommended Action",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.primary,
                        fontWeight = FontWeight.Bold
                    )
                    Spacer(Modifier.height(2.dp))
                    Text(
                        text = result.recommendedAction,
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            }

            if (result.indicators.isNotEmpty()) {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(
                        text = "Detected Indicators",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                    result.indicators.forEach { ind ->
                        Text(
                            text = "• $ind",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }

            if (result.apkSummary != null) {
                Surface(
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f),
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.padding(10.dp)) {
                        Text(
                            text = "Static APK Report (Never Executed)",
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.Bold
                        )
                        Spacer(Modifier.height(2.dp))
                        Text(text = result.apkSummary, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }

            if (result.qrSummaryLines.isNotEmpty()) {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Icon(
                            Icons.Filled.QrCode2,
                            contentDescription = "QR findings",
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(16.dp)
                        )
                        Text(
                            text = "QR / Barcode Findings (Never Auto-Opened)",
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                    result.qrSummaryLines.forEach { line ->
                        Text(
                            text = "• $line",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }

            if (result.detectedUrls.isNotEmpty()) {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(
                        text = "Extracted URLs (Manual Inspection Only)",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                    result.detectedUrls.take(5).forEach { url ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = url,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.primary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f)
                            )
                            if (onInspectUrlManually != null) {
                                TextButton(onClick = { onInspectUrlManually(url) }) {
                                    Icon(
                                        Icons.Filled.OpenInBrowser,
                                        contentDescription = "Check URL in Secure Browser",
                                        modifier = Modifier.size(16.dp)
                                    )
                                    Spacer(Modifier.width(4.dp))
                                    Text("Inspect")
                                }
                            }
                        }
                    }
                }
            }

            if (result.detectedUpiIds.isNotEmpty() || result.detectedPhoneNumbers.isNotEmpty()) {
                val meta = buildString {
                    if (result.detectedUpiIds.isNotEmpty()) append("UPI IDs: ${result.detectedUpiIds.joinToString(", ")}")
                    if (result.detectedUpiIds.isNotEmpty() && result.detectedPhoneNumbers.isNotEmpty()) append("\n")
                    if (result.detectedPhoneNumbers.isNotEmpty()) append("Phones: ${result.detectedPhoneNumbers.joinToString(", ")}")
                }
                Text(
                    text = meta,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            if (result.redactedPreview.isNotBlank()) {
                HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.3f))
                Text(
                    text = "Redacted Content Preview",
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.SemiBold
                )
                Text(
                    text = result.redactedPreview,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            Text(
                text = "Review status: ${result.reviewStatus.label}",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                if (onViewOriginal != null && result.contentUri.isNotBlank()) {
                    OutlinedButton(
                        onClick = onViewOriginal,
                        modifier = Modifier.testTag("media_view_original_btn")
                    ) {
                        Icon(Icons.Filled.Visibility, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("View")
                    }
                }
                if (onRescan != null && result.contentUri.isNotBlank()) {
                    OutlinedButton(
                        onClick = onRescan,
                        modifier = Modifier.testTag("media_rescan_btn")
                    ) {
                        Icon(Icons.Filled.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Rescan")
                    }
                }
                if (onMarkReviewed != null && result.reviewStatus != MediaReviewStatus.REVIEWED) {
                    Button(
                        onClick = onMarkReviewed,
                        modifier = Modifier.testTag("media_mark_reviewed_btn")
                    ) {
                        Text("Mark Reviewed")
                    }
                }
                if (onIgnoreFalsePositive != null && result.reviewStatus != MediaReviewStatus.FALSE_POSITIVE_IGNORED) {
                    OutlinedButton(
                        onClick = onIgnoreFalsePositive,
                        modifier = Modifier.testTag("media_ignore_fp_btn")
                    ) {
                        Text("Ignore (False +)")
                    }
                }
                if (onDeleteRequest != null) {
                    OutlinedButton(
                        onClick = onDeleteRequest,
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = RiskConfirmed),
                        border = BorderStroke(1.dp, RiskConfirmed.copy(alpha = 0.6f)),
                        modifier = Modifier.testTag("media_delete_btn")
                    ) {
                        Icon(Icons.Filled.Delete, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Delete")
                    }
                }
            }
        }
    }
}
