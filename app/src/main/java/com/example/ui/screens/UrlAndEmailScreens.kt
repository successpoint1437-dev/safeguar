package com.example.ui.screens

import android.annotation.SuppressLint
import android.content.Intent
import android.net.Uri
import android.util.Base64
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.compose.foundation.BorderStroke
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
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Email
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.Link
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import com.example.BuildConfig
import com.example.domain.model.AssessmentResult
import com.example.domain.model.GmailMessageSummary
import com.example.domain.model.RiskCategory
import com.example.imagethreat.ImageRiskLevel
import com.example.ml.UrlFeatureExtractor
import com.example.ui.PreDownloadScanDialogState
import com.example.ui.ShieldGuardUiState
import com.example.ui.components.RiskBadge
import com.example.ui.components.ShieldTopBar
import com.example.ui.theme.RiskConfirmed
import com.example.ui.theme.RiskHigh
import com.example.ui.theme.RiskSafe
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.TextButton
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import java.security.MessageDigest
import java.security.SecureRandom

@SuppressLint("SetJavaScriptEnabled")
@Composable
fun UrlProtectionScreen(
    initialSharedUrl: String?,
    onAnalyzeUrl: (String, (AssessmentResult) -> Unit) -> Unit,
    evaluateUrlSync: suspend (String) -> AssessmentResult,
    onOpenResult: (Long) -> Unit,
    onBack: () -> Unit,
    preDownloadState: PreDownloadScanDialogState? = null,
    onInterceptDownload: (url: String, contentDisposition: String?, mimeType: String?) -> Unit = { _, _, _ -> },
    onDiscardPreDownload: () -> Unit = {},
    onQuarantinePreDownload: () -> Unit = {},
    onSavePreDownload: () -> Unit = {}
) {
    val scope = rememberCoroutineScope()
    var urlInput by remember(initialSharedUrl) { mutableStateOf(initialSharedUrl.orEmpty()) }
    var activeBrowserUrl by remember { mutableStateOf<String?>(null) }
    var blockedResult by remember { mutableStateOf<AssessmentResult?>(null) }
    var lastUrlCheck by remember { mutableStateOf<AssessmentResult?>(null) }

    val previewFeatures = remember(urlInput) {
        if (urlInput.isBlank()) null else UrlFeatureExtractor.extract(urlInput)
    }

    preDownloadState?.let { dlg ->
        AlertDialog(
            onDismissRequest = { if (!dlg.isDownloadingAndScanning) onDiscardPreDownload() },
            title = {
                Text(
                    when {
                        dlg.isDownloadingAndScanning -> "Pre-Download Security Scan"
                        dlg.errorMessage != null -> "Download Scan Failed"
                        dlg.report != null -> "${dlg.report.riskLevel.label}: ${dlg.report.fileName}"
                        else -> "Download Inspection"
                    }
                )
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    when {
                        dlg.isDownloadingAndScanning -> {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                                CircularProgressIndicator(modifier = Modifier.size(22.dp))
                                Text(dlg.progressText.ifBlank { "Scanning file before saving to device…" })
                            }
                            Text(
                                "Mode: Pre-Download Scan (ShieldGuard Secure Browser). Nothing is written to public storage yet.",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        dlg.errorMessage != null -> {
                            Text(dlg.errorMessage, style = MaterialTheme.typography.bodyMedium)
                        }
                        dlg.report != null -> {
                            val r = dlg.report
                            ImageRiskBadge(r.riskLevel)
                            Text(r.summary, style = MaterialTheme.typography.bodyMedium)
                            Text(
                                "Detected type: ${r.detectedMagicMime} • Trailing: ${r.metrics.trailingBytes} B • Payloads: ${r.metrics.embeddedPayloadHits}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            },
            confirmButton = {
                when {
                    dlg.isDownloadingAndScanning -> {}
                    dlg.report != null && dlg.report.riskLevel == ImageRiskLevel.LOW_RISK -> {
                        Button(onClick = onSavePreDownload) { Text("Save to Downloads") }
                    }
                    dlg.report != null -> {
                        Button(
                            onClick = onQuarantinePreDownload,
                            colors = ButtonDefaults.buttonColors(containerColor = RiskConfirmed)
                        ) { Text("Block & Quarantine") }
                    }
                    else -> {
                        Button(onClick = onDiscardPreDownload) { Text("Close") }
                    }
                }
            },
            dismissButton = {
                if (!dlg.isDownloadingAndScanning && dlg.report != null) {
                    Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        if (dlg.report.riskLevel != ImageRiskLevel.LOW_RISK) {
                            TextButton(onClick = onSavePreDownload) { Text("Save Anyway") }
                        }
                        TextButton(onClick = onDiscardPreDownload) { Text("Discard") }
                    }
                }
            }
        )
    }

    Column(modifier = Modifier.fillMaxSize()) {
        ShieldTopBar(
            title = if (activeBrowserUrl != null) "Secure Browser" else "URL Phishing Guard",
            subtitle = if (activeBrowserUrl != null) activeBrowserUrl else "16-Feature Random Forest",
            onBack = {
                if (activeBrowserUrl != null) {
                    activeBrowserUrl = null
                    blockedResult = null
                } else {
                    onBack()
                }
            },
            actions = {
                if (activeBrowserUrl != null) {
                    IconButton(onClick = {
                        activeBrowserUrl = null
                        blockedResult = null
                    }) {
                        Icon(Icons.Filled.Close, contentDescription = "Close Secure Browser")
                    }
                }
            }
        )

        if (activeBrowserUrl != null) {
            val blocked = blockedResult
            if (blocked != null) {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(20.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
                        border = BorderStroke(1.5.dp, RiskConfirmed)
                    ) {
                        Column(
                            modifier = Modifier.padding(20.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp),
                            horizontalAlignment = Alignment.CenterHorizontally
                        ) {
                            Icon(Icons.Filled.Block, contentDescription = "Blocked", tint = RiskConfirmed, modifier = Modifier.size(48.dp))
                            Text("Navigation Blocked by ShieldGuard", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
                            RiskBadge(blocked.riskCategory)
                            Text(
                                text = blocked.analyzedPreview,
                                style = MaterialTheme.typography.labelMedium
                            )
                            Text(
                                text = blocked.indicators.take(3).joinToString("\n• ", prefix = "• "),
                                style = MaterialTheme.typography.bodyMedium
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                Button(
                                    onClick = {
                                        activeBrowserUrl = null
                                        blockedResult = null
                                    },
                                    colors = ButtonDefaults.buttonColors(containerColor = RiskConfirmed)
                                ) {
                                    Text("Exit Safely")
                                }
                                OutlinedButton(onClick = { onOpenResult(blocked.id) }) {
                                    Text("Full Report")
                                }
                            }
                        }
                    }
                }
            } else {
                AndroidView(
                    modifier = Modifier.fillMaxSize(),
                    factory = { ctx ->
                        WebView(ctx).apply {
                            settings.javaScriptEnabled = true
                            settings.allowFileAccess = false
                            settings.allowContentAccess = false
                            settings.domStorageEnabled = true
                            webViewClient = object : WebViewClient() {
                                override fun shouldOverrideUrlLoading(
                                    view: WebView?,
                                    request: WebResourceRequest?
                                ): Boolean {
                                    val target = request?.url?.toString() ?: return false
                                    if (!target.startsWith("https://") && !target.startsWith("http://")) {
                                        return true
                                    }
                                    val assessment = runBlocking { evaluateUrlSync(target) }
                                    return if (assessment.riskCategory == RiskCategory.HIGH_RISK ||
                                        assessment.riskCategory == RiskCategory.CONFIRMED_THREAT
                                    ) {
                                        blockedResult = assessment
                                        true
                                    } else {
                                        false
                                    }
                                }
                            }
                            setDownloadListener { url, _, contentDisposition, mimeType, _ ->
                                onInterceptDownload(url, contentDisposition, mimeType)
                            }
                            activeBrowserUrl?.let { loadUrl(it) }
                        }
                    },
                    update = { webView ->
                        val target = activeBrowserUrl
                        if (target != null && webView.url != target) {
                            webView.loadUrl(target)
                        }
                    }
                )
            }
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                item {
                    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            Text("Pre-Navigation URL Inspector", style = MaterialTheme.typography.titleMedium)
                            Text(
                                "Share links directly to ShieldGuard from any app or paste a URL below to inspect structural phishing markers before opening.",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            OutlinedTextField(
                                value = urlInput,
                                onValueChange = { urlInput = it },
                                label = { Text("Enter URL (e.g. https://example.com)") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth().testTag("url_input")
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Button(
                                    onClick = {
                                        onAnalyzeUrl(urlInput) { res ->
                                            lastUrlCheck = res
                                            onOpenResult(res.id)
                                        }
                                    },
                                    modifier = Modifier.weight(1f).testTag("url_analyze_btn")
                                ) {
                                    Icon(Icons.Filled.Link, contentDescription = null)
                                    Spacer(Modifier.width(6.dp))
                                    Text("Analyze URL")
                                }
                                OutlinedButton(
                                    onClick = {
                                        if (urlInput.isBlank()) return@OutlinedButton
                                        val normalized = if (urlInput.startsWith("http://") || urlInput.startsWith("https://")) {
                                            urlInput.trim()
                                        } else {
                                            "https://${urlInput.trim()}"
                                        }
                                        scope.launch {
                                            val res = evaluateUrlSync(normalized)
                                            lastUrlCheck = res
                                            if (res.riskCategory == RiskCategory.HIGH_RISK ||
                                                res.riskCategory == RiskCategory.CONFIRMED_THREAT
                                            ) {
                                                blockedResult = res
                                            } else {
                                                blockedResult = null
                                            }
                                            activeBrowserUrl = normalized
                                        }
                                    },
                                    modifier = Modifier.testTag("url_open_secure_browser_btn")
                                ) {
                                    Icon(Icons.Filled.Language, contentDescription = null)
                                    Spacer(Modifier.width(6.dp))
                                    Text("Secure Browser")
                                }
                            }
                        }
                    }
                }

                if (previewFeatures != null) {
                    item {
                        Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                Text("Live Structural Feature Extraction", style = MaterialTheme.typography.titleMedium)
                                Text("Host: ${previewFeatures.host.ifBlank { "-" }}", style = MaterialTheme.typography.labelMedium)
                                Text(
                                    "Length: ${previewFeatures.vector[0].toInt()} • Dots: ${previewFeatures.vector[3].toInt()} • Subdomains: ${previewFeatures.subdomainCount} • HTTPS: ${previewFeatures.isHttps}",
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                Text(
                                    "IP Host: ${previewFeatures.isIpHost} • '@' Symbol: ${previewFeatures.hasAtSymbol} • Entropy: ${"%.2f".format(previewFeatures.hostEntropy)}",
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }
                }

                lastUrlCheck?.let { res ->
                    item {
                        Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text("Last Check", style = MaterialTheme.typography.titleMedium)
                                    RiskBadge(res.riskCategory)
                                }
                                Text(res.predictionLabel, style = MaterialTheme.typography.bodyMedium)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun EmailProtectionScreen(
    uiState: ShieldGuardUiState,
    gmailMessages: List<GmailMessageSummary>,
    onAnalyzeEmail: (String, String, String, (AssessmentResult) -> Unit) -> Unit,
    onSaveVerifier: (String) -> Unit,
    onRefreshGmail: () -> Unit,
    onRevokeGmail: () -> Unit,
    onOpenResult: (Long) -> Unit,
    onBack: () -> Unit
) {
    val context = LocalContext.current
    var sender by remember { mutableStateOf("") }
    var subject by remember { mutableStateOf("") }
    var body by remember { mutableStateOf("") }
    var customClientId by remember {
        mutableStateOf(
            if (BuildConfig.GMAIL_OAUTH_CLIENT_ID == "UNCONFIGURED") "" else BuildConfig.GMAIL_OAUTH_CLIENT_ID
        )
    }
    var oauthStatus by remember { mutableStateOf<String?>(null) }

    val isConnected = uiState.settings.gmailAccessToken.isNotBlank()

    Column(modifier = Modifier.fillMaxSize()) {
        ShieldTopBar(
            title = "Email Protection",
            subtitle = "TF-IDF + Multinomial Naive Bayes",
            onBack = onBack
        )

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            item {
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Filled.Shield, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                            Spacer(Modifier.width(8.dp))
                            Text("Official Gmail OAuth Integration", style = MaterialTheme.typography.titleMedium)
                        }
                        Text(
                            if (isConnected) {
                                "Authorized Account: ${uiState.settings.gmailAccountEmail} (gmail.readonly scope)"
                            } else {
                                "Uses official Google OAuth 2.0 PKCE with gmail.readonly scope—never Accessibility permissions or silent app scraping."
                            },
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )

                        if (!isConnected) {
                            OutlinedTextField(
                                value = customClientId,
                                onValueChange = { customClientId = it },
                                label = { Text("Google OAuth Client ID (or set in Secrets)") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                            Button(
                                onClick = {
                                    val cid = customClientId.trim()
                                    if (cid.isBlank()) {
                                        oauthStatus = "Configure GMAIL_OAUTH_CLIENT_ID in AI Studio Secrets or enter your Google OAuth Client ID above to connect Gmail."
                                    } else {
                                        val verifier = generatePkceVerifier()
                                        val challenge = generatePkceChallenge(verifier)
                                        onSaveVerifier(verifier)
                                        val redirectUri = "com.aistudio.shieldguard.scamdp:/oauth2redirect"
                                        val authUri = Uri.parse("https://accounts.google.com/o/oauth2/v2/auth")
                                            .buildUpon()
                                            .appendQueryParameter("client_id", cid)
                                            .appendQueryParameter("redirect_uri", redirectUri)
                                            .appendQueryParameter("response_type", "code")
                                            .appendQueryParameter("scope", "https://www.googleapis.com/auth/gmail.readonly")
                                            .appendQueryParameter("code_challenge", challenge)
                                            .appendQueryParameter("code_challenge_method", "S256")
                                            .build()
                                        runCatching {
                                            context.startActivity(Intent(Intent.ACTION_VIEW, authUri))
                                        }.onFailure {
                                            oauthStatus = "No browser found to open OAuth consent screen."
                                        }
                                    }
                                },
                                modifier = Modifier.fillMaxWidth().testTag("gmail_connect_btn")
                            ) {
                                Text("Authorize Gmail Read-Only Access")
                            }
                        } else {
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Button(onClick = onRefreshGmail, modifier = Modifier.weight(1f)) {
                                    Icon(Icons.Filled.Refresh, contentDescription = null)
                                    Spacer(Modifier.width(6.dp))
                                    Text("Fetch & Scan Inbox")
                                }
                                OutlinedButton(onClick = onRevokeGmail, modifier = Modifier.testTag("gmail_revoke_btn")) {
                                    Text("Revoke")
                                }
                            }
                        }

                        oauthStatus?.let {
                            Text(it, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.tertiary)
                        }
                    }
                }
            }

            if (gmailMessages.isNotEmpty()) {
                item {
                    Text("Fetched Gmail Messages (${gmailMessages.size})", style = MaterialTheme.typography.titleMedium)
                }
                items(gmailMessages, key = { it.messageId }) { msg ->
                    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(msg.subject, style = MaterialTheme.typography.titleMedium)
                            Text(msg.sender, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Text(msg.snippet, style = MaterialTheme.typography.bodyMedium, maxLines = 2)
                            OutlinedButton(onClick = {
                                onAnalyzeEmail(msg.sender, msg.subject, msg.bodyText) { res ->
                                    onOpenResult(res.id)
                                }
                            }) {
                                Text("Run ML Phishing Scan")
                            }
                        }
                    }
                }
            }

            item {
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text("Manual Email Scam Analyzer", style = MaterialTheme.typography.titleMedium)
                        OutlinedTextField(
                            value = sender,
                            onValueChange = { sender = it },
                            label = { Text("Sender Email Address (Optional)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth().testTag("email_sender_input")
                        )
                        OutlinedTextField(
                            value = subject,
                            onValueChange = { subject = it },
                            label = { Text("Email Subject") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth().testTag("email_subject_input")
                        )
                        OutlinedTextField(
                            value = body,
                            onValueChange = { body = it },
                            label = { Text("Email Body Content") },
                            minLines = 5,
                            modifier = Modifier.fillMaxWidth().testTag("email_body_input")
                        )
                        Button(
                            onClick = {
                                onAnalyzeEmail(sender, subject, body) { res ->
                                    onOpenResult(res.id)
                                }
                            },
                            modifier = Modifier.fillMaxWidth().height(50.dp).testTag("email_analyze_btn")
                        ) {
                            Icon(Icons.Filled.Email, contentDescription = null)
                            Spacer(Modifier.width(6.dp))
                            Text("Analyze Email")
                        }
                    }
                }
            }
        }
    }
}

private fun generatePkceVerifier(): String {
    val bytes = ByteArray(32)
    SecureRandom().nextBytes(bytes)
    return Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
}

private fun generatePkceChallenge(verifier: String): String {
    val digest = MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII))
    return Base64.encodeToString(digest, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
}
