package com.example.ui.screens

import android.Manifest
import android.app.role.RoleManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Telephony
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Email
import androidx.compose.material.icons.filled.Link
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Notifications
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Sms
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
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
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import com.example.R
import com.example.ui.components.ShieldTopBar
import com.example.ui.theme.CyanAccent
import com.example.ui.theme.NavyDeep
import com.example.ui.theme.NavyPrimary
import com.example.ui.theme.RiskSafe
import kotlinx.coroutines.delay

@Composable
fun SplashScreen(
    onboardingCompleted: Boolean,
    onNavigateNext: (Boolean) -> Unit
) {
    val pulse by rememberInfiniteTransition(label = "splash_pulse").animateFloat(
        initialValue = 0.94f,
        targetValue = 1.06f,
        animationSpec = infiniteRepeatable(tween(900), RepeatMode.Reverse),
        label = "scale"
    )

    LaunchedEffect(onboardingCompleted) {
        delay(1200)
        onNavigateNext(onboardingCompleted)
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Brush.verticalGradient(listOf(NavyDeep, NavyPrimary)))
            .windowInsetsPadding(WindowInsets.safeDrawing),
        contentAlignment = Alignment.Center
    ) {
        Image(
            painter = painterResource(id = R.drawable.img_cyber_hero),
            contentDescription = null,
            contentScale = ContentScale.Crop,
            modifier = Modifier
                .fillMaxSize()
                .alpha(0.18f)
        )
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            modifier = Modifier.padding(24.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(104.dp)
                    .scale(pulse)
                    .clip(CircleShape)
                    .background(CyanAccent.copy(alpha = 0.16f)),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = Icons.Filled.Shield,
                    contentDescription = "ShieldGuard Logo",
                    tint = CyanAccent,
                    modifier = Modifier.size(56.dp)
                )
            }
            Spacer(Modifier.height(20.dp))
            Text(
                text = "ShieldGuard",
                style = MaterialTheme.typography.displaySmall,
                color = MaterialTheme.colorScheme.onBackground
            )
            Spacer(Modifier.height(6.dp))
            Text(
                text = "On-Device Machine Learning Scam Defense",
                style = MaterialTheme.typography.labelMedium,
                color = CyanAccent,
                textAlign = TextAlign.Center
            )
        }
    }
}

@Composable
fun OnboardingScreen(
    onGetStarted: () -> Unit,
    onSkipToDashboard: () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .windowInsetsPadding(WindowInsets.safeDrawing)
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Box(modifier = Modifier.widthIn(max = 600.dp)) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Image(
                    painter = painterResource(id = R.drawable.img_onboarding_shield),
                    contentDescription = "ShieldGuard Multi-Layer Defense",
                    contentScale = ContentScale.Crop,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(210.dp)
                        .clip(RoundedCornerShape(20.dp))
                )
                Spacer(Modifier.height(20.dp))
                Text(
                    text = "Real-Time Digital Scam Protection",
                    style = MaterialTheme.typography.headlineMedium,
                    textAlign = TextAlign.Center
                )
                Spacer(Modifier.height(8.dp))
                Text(
                    text = "Independently trained Machine Learning models analyze threats locally before you click, reply, or answer.",
                    style = MaterialTheme.typography.bodyLarge,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center
                )
                Spacer(Modifier.height(20.dp))

                OnboardingFeatureRow(
                    icon = Icons.Filled.Sms,
                    title = "SMS Scam Detection",
                    desc = "TF-IDF + Logistic Regression classifies suspicious texts and quarantines confirmed threats."
                )
                OnboardingFeatureRow(
                    icon = Icons.Filled.Link,
                    title = "URL Phishing & Secure Browser",
                    desc = "Random Forest inspects 16 structural URL features and blocks high-risk links pre-navigation."
                )
                OnboardingFeatureRow(
                    icon = Icons.Filled.Email,
                    title = "Email Scam Analysis",
                    desc = "Multinomial Naive Bayes evaluates authorized Gmail messages or pasted emails."
                )
                OnboardingFeatureRow(
                    icon = Icons.Filled.Call,
                    title = "Call Screening & Transcripts",
                    desc = "CallScreeningService checks STIR/SHAKEN status; Transcript AI detects social engineering."
                )

                Spacer(Modifier.height(24.dp))
                Button(
                    onClick = onGetStarted,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(52.dp)
                        .testTag("onboarding_continue_button")
                ) {
                    Text("Review Privacy & Permissions")
                }
                Spacer(Modifier.height(8.dp))
                TextButton(
                    onClick = onSkipToDashboard,
                    modifier = Modifier.testTag("onboarding_skip_button")
                ) {
                    Text("Explore Dashboard First")
                }
            }
        }
    }
}

@Composable
private fun OnboardingFeatureRow(icon: ImageVector, title: String, desc: String) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 5.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Row(
            modifier = Modifier.padding(14.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.14f)),
                contentAlignment = Alignment.Center
            ) {
                Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
            }
            Spacer(Modifier.width(12.dp))
            Column {
                Text(title, style = MaterialTheme.typography.titleMedium)
                Text(
                    desc,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

@Composable
fun PrivacyPermissionsScreen(
    onFinishSetup: () -> Unit,
    onBack: (() -> Unit)? = null
) {
    val context = LocalContext.current
    var smsGranted by remember { mutableStateOf(hasPermission(context, Manifest.permission.RECEIVE_SMS)) }
    var notifGranted by remember {
        mutableStateOf(
            Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
                hasPermission(context, Manifest.permission.POST_NOTIFICATIONS)
        )
    }
    var defaultSmsHeld by remember { mutableStateOf(isRoleHeld(context, RoleManager.ROLE_SMS)) }
    var callScreenHeld by remember { mutableStateOf(isRoleHeld(context, RoleManager.ROLE_CALL_SCREENING)) }

    val smsPermLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { results ->
        smsGranted = results[Manifest.permission.RECEIVE_SMS] == true ||
            hasPermission(context, Manifest.permission.RECEIVE_SMS)
    }

    val notifLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        notifGranted = granted
    }

    val roleLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) {
        defaultSmsHeld = isRoleHeld(context, RoleManager.ROLE_SMS)
        callScreenHeld = isRoleHeld(context, RoleManager.ROLE_CALL_SCREENING)
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .windowInsetsPadding(WindowInsets.safeDrawing)
    ) {
        ShieldTopBar(
            title = "Privacy & Permissions",
            subtitle = "Least-privilege Android setup",
            onBack = onBack
        )
        Column(
            modifier = Modifier
                .weight(1f)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer)
            ) {
                Row(modifier = Modifier.padding(14.dp), verticalAlignment = Alignment.Top) {
                    Icon(Icons.Filled.Lock, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                    Spacer(Modifier.width(10.dp))
                    Column {
                        Text("Your Data Stays Protected", style = MaterialTheme.typography.titleMedium)
                        Spacer(Modifier.height(4.dp))
                        Text(
                            "ShieldGuard runs ML inference locally on-device, redacts OTPs/PINs/card numbers before saving scan history, never uses Accessibility permissions, and never records live call audio.",
                            style = MaterialTheme.typography.bodyMedium
                        )
                    }
                }
            }

            PermissionExplainCard(
                icon = Icons.Filled.Notifications,
                title = "Security Alert Notifications",
                explanation = "Alerts you immediately when an incoming SMS, call, or link is flagged as suspicious.",
                isGranted = notifGranted,
                actionLabel = if (notifGranted) "Enabled" else "Allow Notifications",
                testTag = "perm_notif_btn",
                onAction = {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        notifLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                    }
                }
            )

            PermissionExplainCard(
                icon = Icons.Filled.Sms,
                title = "SMS Monitoring Permission",
                explanation = "Allows ShieldGuard to scan incoming SMS texts locally. Optional Default SMS Role unlocks full quarantine and message deletion.",
                isGranted = smsGranted,
                actionLabel = if (smsGranted) "SMS Permission Granted" else "Grant SMS Permission",
                testTag = "perm_sms_btn",
                onAction = {
                    smsPermLauncher.launch(
                        arrayOf(
                            Manifest.permission.RECEIVE_SMS,
                            Manifest.permission.READ_SMS,
                            Manifest.permission.SEND_SMS
                        )
                    )
                }
            )

            PermissionExplainCard(
                icon = Icons.Filled.Shield,
                title = "Default SMS App Role (Optional)",
                explanation = "Required by Android for an app to move scam texts out of the system inbox or delete them directly.",
                isGranted = defaultSmsHeld,
                actionLabel = if (defaultSmsHeld) "Default SMS Active" else "Set Default SMS Role",
                testTag = "role_sms_btn",
                onAction = {
                    requestRole(context, RoleManager.ROLE_SMS, roleLauncher::launch)
                }
            )

            PermissionExplainCard(
                icon = Icons.Filled.Call,
                title = "Call Screening Role (Optional)",
                explanation = "Lets ShieldGuard inspect incoming unknown caller numbers and STIR/SHAKEN carrier verdicts without accessing call audio.",
                isGranted = callScreenHeld,
                actionLabel = if (callScreenHeld) "Call Screening Active" else "Enable Call Screening",
                testTag = "role_call_btn",
                onAction = {
                    requestRole(context, RoleManager.ROLE_CALL_SCREENING, roleLauncher::launch)
                }
            )

            Spacer(Modifier.height(8.dp))
            Button(
                onClick = onFinishSetup,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(52.dp)
                    .testTag("privacy_finish_button")
            ) {
                Text("Continue to ShieldGuard Dashboard")
            }
        }
    }
}

@Composable
fun PermissionExplainCard(
    icon: ImageVector,
    title: String,
    explanation: String,
    isGranted: Boolean,
    actionLabel: String,
    testTag: String,
    onAction: () -> Unit
) {
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                Spacer(Modifier.width(10.dp))
                Text(title, style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
                if (isGranted) {
                    Surface(
                        color = RiskSafe.copy(alpha = 0.16f),
                        shape = RoundedCornerShape(8.dp)
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Icon(Icons.Filled.CheckCircle, contentDescription = null, tint = RiskSafe, modifier = Modifier.size(14.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Active", style = MaterialTheme.typography.labelSmall, color = RiskSafe)
                        }
                    }
                }
            }
            Spacer(Modifier.height(6.dp))
            Text(explanation, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Spacer(Modifier.height(10.dp))
            OutlinedButton(
                onClick = onAction,
                enabled = !isGranted,
                modifier = Modifier.testTag(testTag)
            ) {
                Text(actionLabel)
            }
        }
    }
}

fun hasPermission(context: Context, permission: String): Boolean {
    return ContextCompat.checkSelfPermission(context, permission) == PackageManager.PERMISSION_GRANTED
}

fun isRoleHeld(context: Context, role: String): Boolean {
    return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
        val rm = context.getSystemService(RoleManager::class.java)
        rm?.isRoleHeld(role) == true
    } else {
        role == RoleManager.ROLE_SMS && Telephony.Sms.getDefaultSmsPackage(context) == context.packageName
    }
}

fun requestRole(context: Context, role: String, launcher: (Intent) -> Unit) {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
        val rm = context.getSystemService(RoleManager::class.java)
        if (rm != null && rm.isRoleAvailable(role) && !rm.isRoleHeld(role)) {
            launcher(rm.createRequestRoleIntent(role))
        }
    } else if (role == RoleManager.ROLE_SMS) {
        val intent = Intent(Telephony.Sms.Intents.ACTION_CHANGE_DEFAULT).apply {
            putExtra(Telephony.Sms.Intents.EXTRA_PACKAGE_NAME, context.packageName)
        }
        launcher(intent)
    }
}
