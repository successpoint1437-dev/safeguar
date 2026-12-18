package com.example.ui.screens

import android.Manifest
import android.app.role.RoleManager
import android.telephony.SmsManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.RecordVoiceOver
import androidx.compose.material.icons.filled.Sms
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.example.domain.model.AssessmentResult
import com.example.domain.model.RiskCategory
import com.example.ui.ShieldGuardUiState
import com.example.ui.components.RiskBadge
import com.example.ui.components.ShieldTopBar
import com.example.ui.components.formatTimestamp

@Composable
fun SmsProtectionScreen(
    uiState: ShieldGuardUiState,
    onAnalyzeSms: (String, String, Boolean, (AssessmentResult) -> Unit) -> Unit,
    onDeleteSms: (Long) -> Unit,
    onOpenResult: (Long) -> Unit,
    onBack: () -> Unit
) {
    val context = LocalContext.current
    var sender by remember { mutableStateOf("") }
    var messageBody by remember { mutableStateOf("") }
    var showQuarantineOnly by remember { mutableStateOf(false) }
    var sendStatus by remember { mutableStateOf<String?>(null) }

    var smsPermGranted by remember { mutableStateOf(hasPermission(context, Manifest.permission.RECEIVE_SMS)) }
    var defaultSmsHeld by remember { mutableStateOf(isRoleHeld(context, RoleManager.ROLE_SMS)) }

    val roleLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        defaultSmsHeld = isRoleHeld(context, RoleManager.ROLE_SMS)
    }
    val permLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) {
        smsPermGranted = hasPermission(context, Manifest.permission.RECEIVE_SMS)
    }

    val filteredSms = remember(uiState.smsInbox, showQuarantineOnly) {
        if (showQuarantineOnly) uiState.smsInbox.filter { it.isQuarantined } else uiState.smsInbox
    }

    Column(modifier = Modifier.fillMaxSize()) {
        ShieldTopBar(
            title = "SMS Protection",
            subtitle = "TF-IDF + Logistic Regression",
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
                        Text(
                            text = if (defaultSmsHeld) "Default SMS Role Active" else "Standard SMS Monitoring Mode",
                            style = MaterialTheme.typography.titleMedium
                        )
                        Text(
                            text = if (defaultSmsHeld) {
                                "ShieldGuard handles incoming SMS events directly, isolates scam texts in Quarantine, and supports SMS sending."
                            } else {
                                "An ordinary SMS receiver can alert you locally, but Android only lets the Default SMS App block delivery or delete system inbox texts."
                            },
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            if (!smsPermGranted) {
                                OutlinedButton(onClick = {
                                    permLauncher.launch(arrayOf(Manifest.permission.RECEIVE_SMS, Manifest.permission.READ_SMS, Manifest.permission.SEND_SMS))
                                }) { Text("Grant SMS") }
                            }
                            if (!defaultSmsHeld) {
                                OutlinedButton(onClick = {
                                    requestRole(context, RoleManager.ROLE_SMS, roleLauncher::launch)
                                }) { Text("Set Default SMS App") }
                            }
                        }
                    }
                }
            }

            item {
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text("Analyze or Compose SMS", style = MaterialTheme.typography.titleMedium)
                        OutlinedTextField(
                            value = sender,
                            onValueChange = { sender = it },
                            label = { Text("Sender / Recipient Number") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth().testTag("sms_sender_input")
                        )
                        OutlinedTextField(
                            value = messageBody,
                            onValueChange = { messageBody = it },
                            label = { Text("SMS Message Content") },
                            minLines = 3,
                            modifier = Modifier.fillMaxWidth().testTag("sms_body_input")
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(
                                onClick = {
                                    onAnalyzeSms(sender, messageBody, defaultSmsHeld) { res ->
                                        onOpenResult(res.id)
                                    }
                                },
                                modifier = Modifier.weight(1f).testTag("sms_analyze_btn")
                            ) {
                                Icon(Icons.Filled.Sms, contentDescription = null)
                                Spacer(Modifier.width(6.dp))
                                Text("Analyze SMS")
                            }
                            if (defaultSmsHeld && hasPermission(context, Manifest.permission.SEND_SMS)) {
                                OutlinedButton(
                                    onClick = {
                                        if (sender.isNotBlank() && messageBody.isNotBlank()) {
                                            runCatching {
                                                val mgr = context.getSystemService(SmsManager::class.java)
                                                mgr?.sendTextMessage(sender.trim(), null, messageBody, null, null)
                                            }.onSuccess {
                                                sendStatus = "SMS dispatched via Android SmsManager."
                                            }.onFailure {
                                                sendStatus = "Unable to send SMS: ${it.message}"
                                            }
                                        }
                                    }
                                ) {
                                    Icon(Icons.AutoMirrored.Filled.Send, contentDescription = "Send SMS")
                                }
                            }
                        }
                        sendStatus?.let {
                            Text(it, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                        }
                    }
                }
            }

            item {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = !showQuarantineOnly,
                        onClick = { showQuarantineOnly = false },
                        label = { Text("All SMS (${uiState.smsInbox.size})") }
                    )
                    FilterChip(
                        selected = showQuarantineOnly,
                        onClick = { showQuarantineOnly = true },
                        label = { Text("Quarantine (${uiState.smsInbox.count { it.isQuarantined }})") }
                    )
                }
            }

            items(filteredSms, key = { it.id }) { sms ->
                val cat = runCatching { RiskCategory.valueOf(sms.riskCategory) }.getOrDefault(RiskCategory.UNCERTAIN)
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.5f))
                ) {
                    Column(modifier = Modifier.padding(14.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(sms.sender, style = MaterialTheme.typography.titleMedium)
                                Text(formatTimestamp(sms.receivedAtMillis), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                            RiskBadge(cat)
                        }
                        Spacer(Modifier.height(6.dp))
                        Text(sms.redactedBody, style = MaterialTheme.typography.bodyMedium)
                        Spacer(Modifier.height(8.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            TextButton(onClick = { onOpenResult(sms.scanHistoryId) }) {
                                Text("Inspect Report")
                            }
                            IconButton(onClick = { onDeleteSms(sms.id) }) {
                                Icon(Icons.Filled.Delete, contentDescription = "Delete SMS record")
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun CallProtectionScreen(
    uiState: ShieldGuardUiState,
    onScreenCallerCheck: (String, Boolean, Int, (AssessmentResult) -> Unit) -> Unit,
    onSetCallerOverride: (String, Boolean, Boolean) -> Unit,
    onOpenTranscript: () -> Unit,
    onOpenResult: (Long) -> Unit,
    onBack: () -> Unit
) {
    val context = LocalContext.current
    var callRoleHeld by remember { mutableStateOf(isRoleHeld(context, RoleManager.ROLE_CALL_SCREENING)) }
    val roleLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        callRoleHeld = isRoleHeld(context, RoleManager.ROLE_CALL_SCREENING)
    }

    var testNumber by remember { mutableStateOf("") }
    var inContacts by remember { mutableStateOf(false) }
    var stirVerdict by remember { mutableIntStateOf(-1) } // 1=Passed, 0=Failed, -1=Unverified

    Column(modifier = Modifier.fillMaxSize()) {
        ShieldTopBar(
            title = "Call Protection",
            subtitle = "CallScreeningService + STIR/SHAKEN",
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
                        Text(
                            if (callRoleHeld) "Call Screening Role Active" else "Call Screening Role Not Selected",
                            style = MaterialTheme.typography.titleMedium
                        )
                        Text(
                            "Android CallScreeningService screens unknown numbers and reads STIR/SHAKEN carrier verification status. It does not expose live call audio or record phone calls.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            if (!callRoleHeld) {
                                Button(onClick = {
                                    requestRole(context, RoleManager.ROLE_CALL_SCREENING, roleLauncher::launch)
                                }) {
                                    Text("Enable Call Screening")
                                }
                            }
                            OutlinedButton(
                                onClick = onOpenTranscript,
                                modifier = Modifier.testTag("open_transcript_btn")
                            ) {
                                Icon(Icons.Filled.RecordVoiceOver, contentDescription = null)
                                Spacer(Modifier.width(6.dp))
                                Text("Analyze Transcript")
                            }
                        }
                    }
                }
            }

            item {
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text("Evaluate Caller Risk Indicators", style = MaterialTheme.typography.titleMedium)
                        OutlinedTextField(
                            value = testNumber,
                            onValueChange = { testNumber = it },
                            label = { Text("Phone Number (e.g. +18005550199)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth().testTag("caller_number_input")
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            FilterChip(
                                selected = stirVerdict == 1,
                                onClick = { stirVerdict = 1 },
                                label = { Text("STIR Passed") }
                            )
                            FilterChip(
                                selected = stirVerdict == 0,
                                onClick = { stirVerdict = 0 },
                                label = { Text("STIR Failed") }
                            )
                            FilterChip(
                                selected = stirVerdict == -1,
                                onClick = { stirVerdict = -1 },
                                label = { Text("Unverified") }
                            )
                        }
                        FilterChip(
                            selected = inContacts,
                            onClick = { inContacts = !inContacts },
                            label = { Text(if (inContacts) "In Saved Contacts" else "Unknown / Not in Contacts") }
                        )
                        Button(
                            onClick = {
                                onScreenCallerCheck(testNumber, inContacts, stirVerdict) { res ->
                                    onOpenResult(res.id)
                                }
                            },
                            modifier = Modifier.fillMaxWidth().testTag("caller_check_btn")
                        ) {
                            Text("Run Caller Screening Assessment")
                        }
                    }
                }
            }

            item {
                Text("Screened Caller History (${uiState.callerRisks.size})", style = MaterialTheme.typography.titleLarge)
            }

            items(uiState.callerRisks, key = { it.phoneNumber }) { caller ->
                val cat = runCatching { RiskCategory.valueOf(caller.riskCategory) }.getOrDefault(RiskCategory.UNCERTAIN)
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                    Column(modifier = Modifier.padding(14.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(caller.phoneNumber, style = MaterialTheme.typography.titleMedium)
                            RiskBadge(cat)
                        }
                        Spacer(Modifier.height(4.dp))
                        Text(caller.lastReason, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Spacer(Modifier.height(8.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(onClick = { onSetCallerOverride(caller.phoneNumber, true, false) }) {
                                Icon(Icons.Filled.CheckCircle, contentDescription = null)
                                Spacer(Modifier.width(4.dp))
                                Text("Trust")
                            }
                            OutlinedButton(onClick = { onSetCallerOverride(caller.phoneNumber, false, true) }) {
                                Icon(Icons.Filled.Block, contentDescription = null)
                                Spacer(Modifier.width(4.dp))
                                Text("Block")
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun TranscriptAnalysisScreen(
    initialSharedText: String?,
    onAnalyzeTranscript: (String, String, (AssessmentResult) -> Unit) -> Unit,
    onOpenResult: (Long) -> Unit,
    onBack: () -> Unit
) {
    var callerLabel by remember { mutableStateOf("") }
    var transcript by remember(initialSharedText) { mutableStateOf(initialSharedText.orEmpty()) }

    Column(modifier = Modifier.fillMaxSize()) {
        ShieldTopBar(
            title = "Call Transcript AI",
            subtitle = "TF-IDF + Logistic Regression",
            onBack = onBack
        )

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            item {
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer)) {
                    Column(modifier = Modifier.padding(14.dp)) {
                        Text("Privacy & Audio Boundary", style = MaterialTheme.typography.titleMedium)
                        Spacer(Modifier.height(4.dp))
                        Text(
                            "ShieldGuard never records live phone calls in the background. Paste or share a call transcript here to detect government/bank impersonation, urgent payment demands, remote-access lures, or OTP theft.",
                            style = MaterialTheme.typography.bodyMedium
                        )
                    }
                }
            }

            item {
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        OutlinedTextField(
                            value = callerLabel,
                            onValueChange = { callerLabel = it },
                            label = { Text("Caller Name or Number (Optional)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth().testTag("transcript_caller_input")
                        )
                        OutlinedTextField(
                            value = transcript,
                            onValueChange = { transcript = it },
                            label = { Text("Paste or Share Call Transcript") },
                            minLines = 6,
                            modifier = Modifier.fillMaxWidth().testTag("transcript_body_input")
                        )
                        Button(
                            onClick = {
                                onAnalyzeTranscript(callerLabel, transcript) { res ->
                                    onOpenResult(res.id)
                                }
                            },
                            modifier = Modifier.fillMaxWidth().height(50.dp).testTag("transcript_analyze_btn")
                        ) {
                            Text("Analyze Call Transcript")
                        }
                    }
                }
            }
        }
    }
}
