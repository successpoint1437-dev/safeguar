package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Analytics
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.Email
import androidx.compose.material.icons.filled.GppBad
import androidx.compose.material.icons.filled.GppGood
import androidx.compose.material.icons.filled.ImageSearch
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Link
import androidx.compose.material.icons.filled.PermMedia
import androidx.compose.material.icons.filled.PhotoLibrary
import androidx.compose.material.icons.filled.RecordVoiceOver
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Sms
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.domain.model.AssessmentResult
import com.example.domain.model.ProtectionAction
import com.example.domain.model.RiskCategory
import com.example.ui.ImageThreatUiState
import com.example.ui.ShieldGuardUiState
import com.example.ui.components.AssessmentSummaryCard
import com.example.ui.components.ShieldTopBar
import com.example.ui.navigation.Routes
import com.example.ui.theme.CyanAccent
import com.example.ui.theme.NavyContainer
import com.example.ui.theme.NavyPrimary
import com.example.ui.theme.RiskConfirmed
import com.example.ui.theme.RiskHigh
import com.example.ui.theme.RiskSafe
import com.example.ui.theme.RiskUncertain

@Composable
fun HomeDashboardScreen(
    uiState: ShieldGuardUiState,
    imageThreatState: ImageThreatUiState = ImageThreatUiState(),
    onNavigate: (String) -> Unit,
    onSelectResult: (AssessmentResult) -> Unit
) {
    val settings = uiState.settings
    val activeModulesCount = listOf(
        settings.smsGuardEnabled,
        settings.urlGuardEnabled,
        settings.emailGuardEnabled,
        settings.callGuardEnabled
    ).count { it }

    val totalScans = uiState.history.size
    val suspiciousCount = uiState.history.count {
        it.riskCategory == RiskCategory.UNCERTAIN ||
            it.riskCategory == RiskCategory.HIGH_RISK ||
            it.riskCategory == RiskCategory.CONFIRMED_THREAT
    }
    val blockedOrQuarantined = uiState.history.count {
        it.protectionAction == ProtectionAction.BLOCKED ||
            it.protectionAction == ProtectionAction.QUARANTINED ||
            it.isQuarantined
    }

    val statusColor = when {
        activeModulesCount == 4 -> RiskSafe
        activeModulesCount >= 1 -> RiskUncertain
        else -> RiskConfirmed
    }
    val statusTitle = when {
        activeModulesCount == 4 -> "All 4 Protection Modules Active"
        activeModulesCount >= 1 -> "$activeModulesCount of 4 Modules Active"
        else -> "Protection Paused"
    }

    Column(modifier = Modifier.fillMaxSize()) {
        ShieldTopBar(
            title = "ShieldGuard",
            subtitle = "Real-Time ML Scam Protection",
            actions = {
                IconButton(
                    onClick = { onNavigate(Routes.SECURITY_STATISTICS) },
                    modifier = Modifier.testTag("dash_stats_btn")
                ) {
                    Icon(Icons.Filled.Analytics, contentDescription = "Security Statistics")
                }
                IconButton(
                    onClick = { onNavigate(Routes.ABOUT) },
                    modifier = Modifier.testTag("dash_about_btn")
                ) {
                    Icon(Icons.Filled.Info, contentDescription = "About ShieldGuard")
                }
            }
        )

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            // Hero Protection Status Card
            item {
                Card(
                    shape = MaterialTheme.shapes.large,
                    border = BorderStroke(1.dp, CyanAccent.copy(alpha = 0.35f)),
                    colors = CardDefaults.cardColors(containerColor = NavyPrimary)
                ) {
                    Box(modifier = Modifier.fillMaxWidth()) {
                        Image(
                            painter = painterResource(id = R.drawable.img_cyber_hero),
                            contentDescription = null,
                            contentScale = ContentScale.Crop,
                            modifier = Modifier
                                .matchParentSize()
                                .alpha(0.24f)
                        )
                        Box(
                            modifier = Modifier
                                .matchParentSize()
                                .background(
                                    Brush.horizontalGradient(
                                        listOf(NavyPrimary.copy(alpha = 0.92f), NavyContainer.copy(alpha = 0.72f))
                                    )
                                )
                        )
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(18.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(60.dp)
                                    .clip(CircleShape)
                                    .background(statusColor.copy(alpha = 0.18f)),
                                contentAlignment = Alignment.Center
                            ) {
                                Icon(
                                    imageVector = if (activeModulesCount > 0) Icons.Filled.GppGood else Icons.Filled.GppBad,
                                    contentDescription = statusTitle,
                                    tint = statusColor,
                                    modifier = Modifier.size(34.dp)
                                )
                            }
                            Spacer(Modifier.width(14.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = statusTitle,
                                    style = MaterialTheme.typography.titleLarge,
                                    color = Color.White,
                                    fontWeight = FontWeight.Bold
                                )
                                Spacer(Modifier.height(4.dp))
                                Text(
                                    text = "Mode: ${settings.sensitivityMode.label} • On-device ML Ready",
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = Color(0xFFCBD5E1)
                                )
                            }
                        }
                    }
                }
            }

            // Telemetry Summary Row
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    DashboardKpiCard(
                        title = "Total Scans",
                        value = totalScans.toString(),
                        accent = CyanAccent,
                        icon = Icons.Filled.Security,
                        modifier = Modifier.weight(1f),
                        onClick = { onNavigate(Routes.SCAN_HISTORY) }
                    )
                    DashboardKpiCard(
                        title = "Suspicious",
                        value = suspiciousCount.toString(),
                        accent = RiskHigh,
                        icon = Icons.Filled.Warning,
                        modifier = Modifier.weight(1f),
                        onClick = { onNavigate(Routes.SCAN_HISTORY) }
                    )
                    DashboardKpiCard(
                        title = "Quarantined",
                        value = blockedOrQuarantined.toString(),
                        accent = RiskConfirmed,
                        icon = Icons.Filled.Block,
                        modifier = Modifier.weight(1f),
                        onClick = { onNavigate(Routes.QUARANTINE) }
                    )
                }
            }

            // Active Protection Modules
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Detection Modules", style = MaterialTheme.typography.titleLarge)
                    TextButton(onClick = { onNavigate(Routes.PERMISSION_MANAGEMENT) }) {
                        Text("Permissions")
                    }
                }
                Spacer(Modifier.height(6.dp))
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        ModuleQuickTile(
                            title = "SMS Guard",
                            subtitle = "TF-IDF + LogReg",
                            enabled = settings.smsGuardEnabled,
                            icon = Icons.Filled.Sms,
                            modifier = Modifier.weight(1f),
                            testTag = "tile_sms",
                            onClick = { onNavigate(Routes.SMS_PROTECTION) }
                        )
                        ModuleQuickTile(
                            title = "URL Guard",
                            subtitle = "Random Forest",
                            enabled = settings.urlGuardEnabled,
                            icon = Icons.Filled.Link,
                            modifier = Modifier.weight(1f),
                            testTag = "tile_url",
                            onClick = { onNavigate(Routes.URL_PROTECTION) }
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        ModuleQuickTile(
                            title = "Email Guard",
                            subtitle = "Naive Bayes",
                            enabled = settings.emailGuardEnabled,
                            icon = Icons.Filled.Email,
                            modifier = Modifier.weight(1f),
                            testTag = "tile_email",
                            onClick = { onNavigate(Routes.EMAIL_PROTECTION) }
                        )
                        ModuleQuickTile(
                            title = "Call & Transcript",
                            subtitle = "Screening + ML",
                            enabled = settings.callGuardEnabled,
                            icon = Icons.Filled.Call,
                            modifier = Modifier.weight(1f),
                            testTag = "tile_call",
                            onClick = { onNavigate(Routes.CALL_PROTECTION) }
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        ModuleQuickTile(
                            title = "Media Security",
                            subtitle = "OCR • QR • PDF • APK",
                            enabled = true,
                            icon = Icons.Filled.PermMedia,
                            modifier = Modifier.weight(1f),
                            testTag = "tile_media_security",
                            onClick = { onNavigate(Routes.MEDIA_SECURITY) }
                        )
                        ModuleQuickTile(
                            title = "Gallery Scanner",
                            subtitle = "Photos & Screenshots",
                            enabled = settings.autoMediaScanEnabled,
                            icon = Icons.Filled.PhotoLibrary,
                            modifier = Modifier.weight(1f),
                            testTag = "tile_gallery_security",
                            onClick = { onNavigate(Routes.GALLERY_SECURITY) }
                        )
                    }
                    // Module 5: AI-Powered Real-Time Image Threat Detection & Steganography Scanner
                    ImageThreatDashboardCard(
                        autoEnabled = imageThreatState.autoScanEnabled,
                        scannedCount = imageThreatState.scannedCount,
                        threatsDetected = imageThreatState.threatsDetectedCount,
                        onOpenScanner = { onNavigate(Routes.IMAGE_THREAT_SCANNER) },
                        onOpenPermissions = { onNavigate(Routes.PERMISSION_MANAGEMENT) }
                    )
                }
            }

            // Recent Security Events
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Recent Security Events", style = MaterialTheme.typography.titleLarge)
                    TextButton(onClick = { onNavigate(Routes.SCAN_HISTORY) }) {
                        Text("View All")
                    }
                }
            }

            if (uiState.history.isEmpty()) {
                item {
                    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(20.dp),
                            horizontalAlignment = Alignment.CenterHorizontally
                        ) {
                            Icon(
                                Icons.Filled.VerifiedUser,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(36.dp)
                            )
                            Spacer(Modifier.height(8.dp))
                            Text("No scans recorded yet", style = MaterialTheme.typography.titleMedium)
                            Spacer(Modifier.height(4.dp))
                            Text(
                                "Open any detection module above to inspect an SMS, URL, Email, Caller, or Call Transcript.",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            } else {
                items(uiState.history.take(5), key = { it.id }) { item ->
                    AssessmentSummaryCard(
                        result = item,
                        onClick = {
                            onSelectResult(item)
                            onNavigate(Routes.detectionResult(item.id))
                        }
                    )
                }
            }
        }
    }
}

@Composable
private fun DashboardKpiCard(
    title: String,
    value: String,
    accent: Color,
    icon: ImageVector,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    Card(
        modifier = modifier.clickable(onClick = onClick),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.5f))
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Icon(icon, contentDescription = title, tint = accent, modifier = Modifier.size(20.dp))
            Spacer(Modifier.height(8.dp))
            Text(value, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
            Text(title, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun ModuleQuickTile(
    title: String,
    subtitle: String,
    enabled: Boolean,
    icon: ImageVector,
    modifier: Modifier = Modifier,
    testTag: String,
    onClick: () -> Unit
) {
    Card(
        modifier = modifier
            .clickable(onClick = onClick)
            .testTag(testTag),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.55f))
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(icon, contentDescription = title, tint = MaterialTheme.colorScheme.primary)
                Surface(
                    shape = RoundedCornerShape(6.dp),
                    color = (if (enabled) RiskSafe else RiskUncertain).copy(alpha = 0.16f)
                ) {
                    Text(
                        text = if (enabled) "ON" else "OFF",
                        style = MaterialTheme.typography.labelSmall,
                        color = if (enabled) RiskSafe else RiskUncertain,
                        modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                    )
                }
            }
            Spacer(Modifier.height(10.dp))
            Text(title, style = MaterialTheme.typography.titleMedium)
            Text(subtitle, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun ImageThreatDashboardCard(
    autoEnabled: Boolean,
    scannedCount: Int,
    threatsDetected: Int,
    onOpenScanner: () -> Unit,
    onOpenPermissions: () -> Unit
) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onOpenScanner)
            .testTag("tile_image_threat_scanner"),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.2.dp, CyanAccent.copy(alpha = 0.5f))
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                    Box(
                        modifier = Modifier
                            .size(40.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(CyanAccent.copy(alpha = 0.16f)),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(Icons.Filled.ImageSearch, contentDescription = "Image Threat Scanner", tint = CyanAccent)
                    }
                    Spacer(Modifier.width(10.dp))
                    Column {
                        Text("Image Threat Scanner", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                        Text(
                            "Module 5 • Steganography, Payloads & ML",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                Surface(
                    shape = RoundedCornerShape(6.dp),
                    color = (if (autoEnabled) RiskSafe else CyanAccent).copy(alpha = 0.16f)
                ) {
                    Text(
                        text = if (autoEnabled) "AUTO ON" else "MANUAL",
                        style = MaterialTheme.typography.labelSmall,
                        color = if (autoEnabled) RiskSafe else CyanAccent,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
                    )
                }
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Surface(
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(8.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f)
                ) {
                    Column(modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)) {
                        Text("$scannedCount", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                        Text("Images Scanned", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
                Surface(
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(8.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f)
                ) {
                    Column(modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)) {
                        Text(
                            "$threatsDetected",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                            color = if (threatsDetected > 0) RiskHigh else MaterialTheme.colorScheme.onSurface
                        )
                        Text("Threats Detected", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                androidx.compose.material3.Button(
                    onClick = onOpenScanner,
                    modifier = Modifier.weight(1f).testTag("dash_manual_deep_scan_btn")
                ) {
                    Text("Manual Deep Scan")
                }
                androidx.compose.material3.OutlinedButton(onClick = onOpenPermissions) {
                    Text("Permissions")
                }
            }
        }
    }
}

@Composable
fun ModulesHubScreen(
    uiState: ShieldGuardUiState,
    onNavigate: (String) -> Unit
) {
    Column(modifier = Modifier.fillMaxSize()) {
        ShieldTopBar(title = "Protection Modules", subtitle = "Choose a scanner or defense tool")
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            item {
                ModuleDirectoryCard(
                    icon = Icons.Filled.Sms,
                    title = "SMS Scam Detection",
                    desc = "Monitor incoming SMS, classify smishing with TF-IDF + Logistic Regression, and manage Quarantine.",
                    badge = if (uiState.settings.smsGuardEnabled) "Enabled" else "Paused",
                    onClick = { onNavigate(Routes.SMS_PROTECTION) }
                )
            }
            item {
                ModuleDirectoryCard(
                    icon = Icons.Filled.Link,
                    title = "URL Phishing & Secure Browser",
                    desc = "Inspect shared or typed links via Random Forest and browse inside a threat-blocking WebView.",
                    badge = if (uiState.settings.urlGuardEnabled) "Enabled" else "Paused",
                    onClick = { onNavigate(Routes.URL_PROTECTION) }
                )
            }
            item {
                ModuleDirectoryCard(
                    icon = Icons.Filled.Email,
                    title = "Email Scam Detection",
                    desc = "Connect Gmail via OAuth or paste email content for Multinomial Naive Bayes phishing analysis.",
                    badge = if (uiState.settings.emailGuardEnabled) "Enabled" else "Paused",
                    onClick = { onNavigate(Routes.EMAIL_PROTECTION) }
                )
            }
            item {
                ModuleDirectoryCard(
                    icon = Icons.Filled.Call,
                    title = "Call Screening Protection",
                    desc = "Screen unknown callers with Android CallScreeningService and STIR/SHAKEN verification status.",
                    badge = if (uiState.settings.callGuardEnabled) "Enabled" else "Paused",
                    onClick = { onNavigate(Routes.CALL_PROTECTION) }
                )
            }
            item {
                ModuleDirectoryCard(
                    icon = Icons.Filled.RecordVoiceOver,
                    title = "Call Transcript Analysis",
                    desc = "Analyze shared or pasted call transcripts for impersonation, urgency, and credential theft.",
                    badge = "TF-IDF + LR",
                    onClick = { onNavigate(Routes.TRANSCRIPT_ANALYSIS) }
                )
            }
            item {
                ModuleDirectoryCard(
                    icon = Icons.Filled.PermMedia,
                    title = "Universal Media Security",
                    desc = "Inspect shared WhatsApp images, screenshots, PDFs, documents, QR codes, and static APKs locally.",
                    badge = "ML Kit + Static",
                    onClick = { onNavigate(Routes.MEDIA_SECURITY) }
                )
            }
            item {
                ModuleDirectoryCard(
                    icon = Icons.Filled.PhotoLibrary,
                    title = "Gallery Security Scanner",
                    desc = "Scan accessible gallery images and screenshots with partial-access support and background monitoring.",
                    badge = if (uiState.settings.autoMediaScanEnabled) "Auto ON" else "Manual",
                    onClick = { onNavigate(Routes.GALLERY_SECURITY) }
                )
            }
            item {
                ModuleDirectoryCard(
                    icon = Icons.Filled.ImageSearch,
                    title = "Image Threat Scanner (Module 5)",
                    desc = "8-stage steganography indicator detection, magic-byte validation, embedded payload scan, harmless signature check, and ML classification.",
                    badge = "Module 5",
                    onClick = { onNavigate(Routes.IMAGE_THREAT_SCANNER) }
                )
            }
            item {
                ModuleDirectoryCard(
                    icon = Icons.Filled.Block,
                    title = "Quarantined & Blocked Items",
                    desc = "Review isolated SMS messages, risky image reports, and blocked numbers; restore false positives or delete.",
                    badge = "${uiState.quarantined.size} items",
                    onClick = { onNavigate(Routes.QUARANTINE) }
                )
            }
            item {
                ModuleDirectoryCard(
                    icon = Icons.Filled.Analytics,
                    title = "ML Evaluation & Statistics",
                    desc = "Inspect real test-set accuracy, precision, recall, F1-score, and confusion matrices.",
                    badge = "5 Models",
                    onClick = { onNavigate(Routes.SECURITY_STATISTICS) }
                )
            }
        }
    }
}

@Composable
private fun ModuleDirectoryCard(
    icon: ImageVector,
    title: String,
    desc: String,
    badge: String,
    onClick: () -> Unit
) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.5f))
    ) {
        Row(
            modifier = Modifier.padding(16.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(44.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.14f)),
                contentAlignment = Alignment.Center
            ) {
                Icon(icon, contentDescription = title, tint = MaterialTheme.colorScheme.primary)
            }
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(title, style = MaterialTheme.typography.titleMedium)
                    Surface(
                        shape = RoundedCornerShape(8.dp),
                        color = MaterialTheme.colorScheme.primaryContainer
                    ) {
                        Text(
                            badge,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
                        )
                    }
                }
                Spacer(Modifier.height(4.dp))
                Text(desc, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}
