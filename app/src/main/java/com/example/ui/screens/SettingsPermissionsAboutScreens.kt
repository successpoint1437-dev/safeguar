package com.example.ui.screens

import android.Manifest
import android.app.role.RoleManager
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.Notifications
import androidx.compose.material.icons.filled.PhotoLibrary
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Sms
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.example.domain.model.SensitivityMode
import com.example.imagethreat.ImageThreatMonitorWorker
import com.example.ui.ShieldGuardUiState
import com.example.ui.components.ShieldTopBar
import com.example.ui.navigation.Routes

@Composable
fun ProtectionSettingsScreen(
    uiState: ShieldGuardUiState,
    accountLabel: String,
    onSignOut: () -> Unit,
    onSetModuleEnabled: (String, Boolean) -> Unit,
    onSetSensitivity: (SensitivityMode) -> Unit,
    onSetAutoQuarantine: (Boolean) -> Unit,
    onSetAutoBlockCalls: (Boolean) -> Unit,
    onSetRedactSensitive: (Boolean) -> Unit,
    onSetDarkTheme: (Boolean) -> Unit,
    onUpdateBackendConfig: (Boolean, String) -> Unit,
    onTestBackend: (String) -> Unit,
    onNavigate: (String) -> Unit
) {
    val settings = uiState.settings
    var backendUrlInput by remember(settings.backendBaseUrl) { mutableStateOf(settings.backendBaseUrl) }

    Column(modifier = Modifier.fillMaxSize()) {
        ShieldTopBar(
            title = "Protection Settings",
            subtitle = "Policy, Privacy & Cloud Sync"
        )

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            item {
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Google Account & Cloud Sync", style = MaterialTheme.typography.titleMedium)
                        Text(
                            text = "Signed in as: $accountLabel",
                            style = MaterialTheme.typography.bodyMedium
                        )
                        Text(
                            text = "Firestore Status: ${uiState.cloudSyncStatus}",
                            style = MaterialTheme.typography.labelMedium,
                            color = if (uiState.cloudSyncError != null) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary
                        )
                        uiState.cloudSyncError?.let { err ->
                            Text(
                                text = err,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error
                            )
                        }
                        OutlinedButton(
                            onClick = onSignOut,
                            modifier = Modifier.testTag("sign_out_button")
                        ) {
                            Text("Sign Out")
                        }
                    }
                }
            }

            item {
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Detection Modules", style = MaterialTheme.typography.titleMedium)
                        SettingSwitchRow("SMS Scam Guard", settings.smsGuardEnabled) { onSetModuleEnabled("SMS", it) }
                        SettingSwitchRow("URL Phishing Guard", settings.urlGuardEnabled) { onSetModuleEnabled("URL", it) }
                        SettingSwitchRow("Email Scam Guard", settings.emailGuardEnabled) { onSetModuleEnabled("EMAIL", it) }
                        SettingSwitchRow("Call Screening Guard", settings.callGuardEnabled) { onSetModuleEnabled("CALL", it) }
                    }
                }
            }

            item {
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Protection Engine Policy", style = MaterialTheme.typography.titleMedium)
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            SensitivityMode.entries.forEach { mode ->
                                FilterChip(
                                    selected = settings.sensitivityMode == mode,
                                    onClick = { onSetSensitivity(mode) },
                                    label = { Text(if (mode == SensitivityMode.BALANCED) "Balanced" else "Strict") }
                                )
                            }
                        }
                        SettingSwitchRow("Auto-quarantine confirmed SMS threats", settings.autoQuarantineEnabled, onSetAutoQuarantine)
                        SettingSwitchRow("Auto-reject confirmed spoofed calls", settings.autoBlockConfirmedCalls, onSetAutoBlockCalls)
                        SettingSwitchRow("Redact OTPs & card numbers in history", settings.redactSensitiveHistory, onSetRedactSensitive)
                        SettingSwitchRow("Cybersecurity Dark Theme", settings.darkThemeEnabled, onSetDarkTheme)
                    }
                }
            }

            item {
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Optional FastAPI Backend Sync", style = MaterialTheme.typography.titleMedium)
                        Text(
                            "On-device ML always runs first. Optionally mirror scans to your FastAPI + PostgreSQL server over HTTPS.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        SettingSwitchRow("Enable Backend Sync", settings.backendSyncEnabled) {
                            onUpdateBackendConfig(it, backendUrlInput)
                        }
                        OutlinedTextField(
                            value = backendUrlInput,
                            onValueChange = { backendUrlInput = it },
                            label = { Text("FastAPI Base URL (https://...)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(onClick = { onUpdateBackendConfig(settings.backendSyncEnabled, backendUrlInput) }) {
                                Text("Save URL")
                            }
                            Button(onClick = { onTestBackend(backendUrlInput) }) {
                                Text("Test /api/health")
                            }
                        }
                    }
                }
            }

            item {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = { onNavigate(Routes.PERMISSION_MANAGEMENT) },
                        modifier = Modifier.weight(1f).testTag("settings_permissions_btn")
                    ) {
                        Text("Permissions")
                    }
                    OutlinedButton(
                        onClick = { onNavigate(Routes.ABOUT) },
                        modifier = Modifier.weight(1f).testTag("settings_about_btn")
                    ) {
                        Text("About App")
                    }
                }
            }
        }
    }
}

@Composable
private fun SettingSwitchRow(label: String, checked: Boolean, onCheckedChange: (Boolean) -> Unit) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(label, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}

@Composable
fun PermissionManagementScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    var smsPerm by remember { mutableStateOf(hasPermission(context, Manifest.permission.RECEIVE_SMS)) }
    var notifPerm by remember {
        mutableStateOf(
            Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
                hasPermission(context, Manifest.permission.POST_NOTIFICATIONS)
        )
    }
    var smsRole by remember { mutableStateOf(isRoleHeld(context, RoleManager.ROLE_SMS)) }
    var callRole by remember { mutableStateOf(isRoleHeld(context, RoleManager.ROLE_CALL_SCREENING)) }
    var mediaPerm by remember { mutableStateOf(ImageThreatMonitorWorker.hasAnyMediaReadPermission(context)) }

    val smsLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) {
        smsPerm = hasPermission(context, Manifest.permission.RECEIVE_SMS)
    }
    val notifLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        notifPerm = it
    }
    val mediaLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) {
        mediaPerm = ImageThreatMonitorWorker.hasAnyMediaReadPermission(context)
    }
    val roleLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        smsRole = isRoleHeld(context, RoleManager.ROLE_SMS)
        callRole = isRoleHeld(context, RoleManager.ROLE_CALL_SCREENING)
    }

    Column(modifier = Modifier.fillMaxSize()) {
        ShieldTopBar(
            title = "Permission Management",
            subtitle = "Official Android Roles & Runtime Permissions",
            onBack = onBack
        )
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            item {
                PermissionExplainCard(
                    icon = Icons.Filled.Notifications,
                    title = "Notifications (POST_NOTIFICATIONS)",
                    explanation = "Required on Android 13+ to surface real-time security warnings.",
                    isGranted = notifPerm,
                    actionLabel = if (notifPerm) "Granted" else "Request Permission",
                    testTag = "manage_notif_btn",
                    onAction = {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                            notifLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                        }
                    }
                )
            }
            item {
                PermissionExplainCard(
                    icon = Icons.Filled.Sms,
                    title = "SMS Read & Receive",
                    explanation = "Allows ShieldGuard to scan incoming SMS messages on-device.",
                    isGranted = smsPerm,
                    actionLabel = if (smsPerm) "Granted" else "Request SMS Access",
                    testTag = "manage_sms_btn",
                    onAction = {
                        smsLauncher.launch(arrayOf(Manifest.permission.RECEIVE_SMS, Manifest.permission.READ_SMS, Manifest.permission.SEND_SMS))
                    }
                )
            }
            item {
                PermissionExplainCard(
                    icon = Icons.Filled.Shield,
                    title = "Default SMS Role (ROLE_SMS)",
                    explanation = "Official Android role required to manage inbox delivery and quarantine deletion.",
                    isGranted = smsRole,
                    actionLabel = if (smsRole) "Active" else "Request Default SMS Role",
                    testTag = "manage_role_sms_btn",
                    onAction = { requestRole(context, RoleManager.ROLE_SMS, roleLauncher::launch) }
                )
            }
            item {
                PermissionExplainCard(
                    icon = Icons.Filled.Call,
                    title = "Call Screening Role (ROLE_CALL_SCREENING)",
                    explanation = "Official Android role for CallScreeningService without accessing call audio.",
                    isGranted = callRole,
                    actionLabel = if (callRole) "Active" else "Request Call Screening Role",
                    testTag = "manage_role_call_btn",
                    onAction = { requestRole(context, RoleManager.ROLE_CALL_SCREENING, roleLauncher::launch) }
                )
            }
            item {
                val hasFullImages = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    hasPermission(context, Manifest.permission.READ_MEDIA_IMAGES)
                } else {
                    hasPermission(context, Manifest.permission.READ_EXTERNAL_STORAGE)
                }
                val label = when {
                    hasFullImages -> "Full Access Granted"
                    mediaPerm -> "Partial Access (Selected Photos)"
                    else -> "Request Photo Access"
                }
                PermissionExplainCard(
                    icon = Icons.Filled.PhotoLibrary,
                    title = "Media & Photos (Post-Download Scanning)",
                    explanation = "Optional for background MediaStore image threat monitoring. Manual Deep Scan via Photo Picker/SAF requires ZERO permissions. Supports Android 14+ selected-photos access.",
                    isGranted = mediaPerm,
                    actionLabel = label,
                    testTag = "manage_media_btn",
                    onAction = {
                        val perms = when {
                            Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE -> arrayOf(
                                Manifest.permission.READ_MEDIA_IMAGES,
                                Manifest.permission.READ_MEDIA_VISUAL_USER_SELECTED
                            )
                            Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU -> arrayOf(
                                Manifest.permission.READ_MEDIA_IMAGES
                            )
                            else -> arrayOf(Manifest.permission.READ_EXTERNAL_STORAGE)
                        }
                        mediaLauncher.launch(perms)
                    }
                )
            }
            item {
                OutlinedButton(
                    onClick = {
                        val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                            data = Uri.fromParts("package", context.packageName, null)
                        }
                        context.startActivity(intent)
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Open Android System App Settings")
                }
            }
        }
    }
}

@Composable
fun AboutScreen(uiState: ShieldGuardUiState, onBack: () -> Unit) {
    Column(modifier = Modifier.fillMaxSize()) {
        ShieldTopBar(
            title = "About ShieldGuard",
            subtitle = "Version 1.0 • DCSE Final-Year Project",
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
                        Text("Machine Learning Architecture", style = MaterialTheme.typography.titleMedium)
                        Text(
                            "ShieldGuard uses four independently trained, deterministic ML pipelines running locally on-device—never substituting external LLM APIs:",
                            style = MaterialTheme.typography.bodyMedium
                        )
                        Text("1. SMS Scam: TF-IDF + L2 Logistic Regression (sms-lr-v1.0)", style = MaterialTheme.typography.labelMedium)
                        Text("2. URL Phishing: 16-Feature Structural Random Forest (url-rf-v1.0)", style = MaterialTheme.typography.labelMedium)
                        Text("3. Email Scam: TF-IDF + Multinomial Naive Bayes (email-nb-v1.0)", style = MaterialTheme.typography.labelMedium)
                        Text("4. Call Transcript: TF-IDF + L2 Logistic Regression (transcript-lr-v1.0)", style = MaterialTheme.typography.labelMedium)
                        Text("5. Call Screening: CallScreeningService + STIR/SHAKEN + Local Reputation", style = MaterialTheme.typography.labelMedium)
                        Text("6. Image Threat & Steganography (Module 5): 12-Feature Structural/Stego L2 LogReg (img-lr-v1.0) + 8-stage isolated inspection", style = MaterialTheme.typography.labelMedium)
                    }
                }
            }
            item {
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Honest Android Platform Boundaries", style = MaterialTheme.typography.titleMedium)
                        Text("• Ordinary SMS broadcast receivers cannot delete inbox messages; full quarantine requires the Default SMS Role.", style = MaterialTheme.typography.bodyMedium)
                        Text("• CallScreeningService inspects caller metadata and STIR/SHAKEN status; it never accesses live call audio.", style = MaterialTheme.typography.bodyMedium)
                        Text("• Email analysis uses official Gmail OAuth (gmail.readonly) or user-pasted text—never Accessibility scraping.", style = MaterialTheme.typography.bodyMedium)
                        Text("• Pre-download image scanning runs inside ShieldGuard's own Secure In-App Browser. Third-party app downloads (Chrome, WhatsApp, Telegram) cannot be intercepted before save; use Share Intent, SAF, or post-download MediaStore scanning.", style = MaterialTheme.typography.bodyMedium)
                        Text("• No ML model or automated scanner guarantees 100% detection; inconclusive scans are marked unverified rather than safe.", style = MaterialTheme.typography.bodyMedium)
                    }
                }
            }
            item {
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                    Column(modifier = Modifier.padding(14.dp)) {
                        Text("Loaded Model Artifacts", style = MaterialTheme.typography.titleMedium)
                        Spacer(Modifier.height(4.dp))
                        Text(
                            "${uiState.modelMetrics.size} verified evaluation snapshots bundled in app assets.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }
    }
}
