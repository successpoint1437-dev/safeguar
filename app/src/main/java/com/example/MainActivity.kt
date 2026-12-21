package com.example

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Dashboard
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.credentials.CredentialManager
import androidx.lifecycle.ViewModelProvider.AndroidViewModelFactory.Companion.APPLICATION_KEY
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import com.example.core.AntiCrashGuard
import com.example.core.FirebaseAvailability
import com.example.domain.model.UserProtectionSettings
import com.example.ui.ImageThreatViewModel
import com.example.ui.MediaSecurityViewModel
import com.example.ui.ShieldGuardViewModel
import com.example.ui.auth.AuthScreen
import com.example.ui.auth.signOut
import com.example.ui.navigation.Routes
import com.example.ui.screens.AboutScreen
import com.example.ui.screens.CallProtectionScreen
import com.example.ui.screens.CrashRecoveryScreen
import com.example.ui.screens.DetectionResultScreen
import com.example.ui.screens.EmailProtectionScreen
import com.example.ui.screens.GallerySecurityScreen
import com.example.ui.screens.HomeDashboardScreen
import com.example.ui.screens.ImageThreatScannerScreen
import com.example.ui.screens.MediaSecurityScreen
import com.example.ui.screens.ModulesHubScreen
import com.example.ui.screens.OnboardingScreen
import com.example.ui.screens.PermissionManagementScreen
import com.example.ui.screens.PrivacyPermissionsScreen
import com.example.ui.screens.ProtectionSettingsScreen
import com.example.ui.screens.QuarantineScreen
import com.example.ui.screens.ScanHistoryScreen
import com.example.ui.screens.SecurityStatisticsScreen
import com.example.ui.screens.SmsProtectionScreen
import com.example.ui.screens.SplashScreen
import com.example.ui.screens.TranscriptAnalysisScreen
import com.example.ui.screens.UrlProtectionScreen
import com.example.ui.theme.ShieldGuardTheme
import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.auth.FirebaseUser
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.callbackFlow

internal fun FirebaseAuth.authStateFlow(): Flow<FirebaseUser?> = callbackFlow {
    val listener = FirebaseAuth.AuthStateListener { auth ->
        trySend(auth.currentUser)
    }
    addAuthStateListener(listener)
    awaitClose { removeAuthStateListener(listener) }
}

class MainActivity : ComponentActivity() {

    private var sharedTextState by mutableStateOf<String?>(null)
    private var sharedIsUrlState by mutableStateOf(false)
    private var sharedMediaUrisState by mutableStateOf<List<Uri>>(emptyList())
    private var openGallerySecurityState by mutableStateOf(false)
    private var openScanIdState by mutableStateOf<Long?>(null)
    private var openImageThreatReportIdState by mutableStateOf<Long?>(null)
    private var pendingGmailCodeState by mutableStateOf<String?>(null)
    private var showCrashRecoveryState by mutableStateOf(false)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        runCatching { enableEdgeToEdge() }
            .onFailure { AntiCrashGuard.recordNonFatal(this, "edge_to_edge", it) }
        showCrashRecoveryState = intent?.getBooleanExtra(AntiCrashGuard.EXTRA_CRASH_RECOVERY, false) == true
        runCatching { handleIncomingIntent(intent) }
            .onFailure { AntiCrashGuard.recordNonFatal(this, "handle_incoming_intent", it) }

        setContent {
            val app = application as ShieldGuardApp
            val settings by app.settingsStore.settingsFlow.collectAsStateWithLifecycle(
                initialValue = UserProtectionSettings()
            )
            ShieldGuardTheme(darkTheme = settings.darkThemeEnabled) {
                if (showCrashRecoveryState) {
                    var lastReport by remember { mutableStateOf(AntiCrashGuard.getLastCrashReport(app)) }
                    CrashRecoveryScreen(
                        report = lastReport,
                        onContinueSafeMode = {
                            showCrashRecoveryState = false
                        },
                        onRestartApp = {
                            val restartIntent = Intent(this@MainActivity, MainActivity::class.java).apply {
                                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK)
                            }
                            startActivity(restartIntent)
                            finish()
                        },
                        onClearCrashLog = {
                            AntiCrashGuard.clearCrashReport(app)
                            lastReport = null
                        }
                    )
                } else {
                    ShieldGuardAuthGate(
                        app = app,
                        sharedText = sharedTextState,
                        sharedIsUrl = sharedIsUrlState,
                        sharedMediaUris = sharedMediaUrisState,
                        openGallerySecurity = openGallerySecurityState,
                        openScanId = openScanIdState,
                        openImageThreatReportId = openImageThreatReportIdState,
                        pendingGmailCode = pendingGmailCodeState,
                        onConsumeIntentExtras = {
                            sharedTextState = null
                            openScanIdState = null
                        },
                        onConsumeImageThreatReportId = {
                            openImageThreatReportIdState = null
                        },
                        onConsumeSharedMedia = {
                            sharedMediaUrisState = emptyList()
                        },
                        onConsumeGalleryFlag = {
                            openGallerySecurityState = false
                        },
                        onSetManualInspectUrl = { url ->
                            sharedTextState = url
                            sharedIsUrlState = true
                        },
                        onConsumeGmailCode = {
                            pendingGmailCodeState = null
                        }
                    )
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (intent.getBooleanExtra(AntiCrashGuard.EXTRA_CRASH_RECOVERY, false)) {
            showCrashRecoveryState = true
        }
        runCatching { handleIncomingIntent(intent) }
            .onFailure { AntiCrashGuard.recordNonFatal(this, "handle_new_intent", it) }
    }

    private fun handleIncomingIntent(intent: Intent?) {
        if (intent == null) return
        val scanId = intent.getLongExtra("open_scan_id", -1L)
        if (scanId > 0L) {
            openScanIdState = scanId
        }
        val imgReportId = intent.getLongExtra("open_image_threat_report_id", -1L)
        if (imgReportId > 0L) {
            openImageThreatReportIdState = imgReportId
        }
        if (intent.getBooleanExtra("open_gallery_security", false)) {
            openGallerySecurityState = true
        }
        if (intent.action == Intent.ACTION_SEND && intent.type == "text/plain") {
            val shared = intent.getStringExtra(Intent.EXTRA_TEXT)?.trim()
            if (!shared.isNullOrBlank()) {
                sharedTextState = shared
                sharedIsUrlState = shared.startsWith("http://", ignoreCase = true) ||
                    shared.startsWith("https://", ignoreCase = true) ||
                    Regex("""^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(/.*)?$""").matches(shared)
            }
        } else if (intent.action == Intent.ACTION_SEND && isSupportedMediaMime(intent.type)) {
            val uri = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
            } else {
                @Suppress("DEPRECATION")
                intent.getParcelableExtra(Intent.EXTRA_STREAM) as? Uri
            }
            if (uri != null) {
                sharedMediaUrisState = listOf(uri)
            }
        } else if (intent.action == Intent.ACTION_SEND_MULTIPLE && isSupportedMediaMime(intent.type)) {
            val uris = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri::class.java)
            } else {
                @Suppress("DEPRECATION")
                intent.getParcelableArrayListExtra<Uri>(Intent.EXTRA_STREAM)
            }
            if (!uris.isNullOrEmpty()) {
                sharedMediaUrisState = uris
            }
        }
        val data = intent.data
        if (intent.action == Intent.ACTION_VIEW && data?.scheme == "com.aistudio.shieldguard.scamdp") {
            val code = data.getQueryParameter("code")
            if (!code.isNullOrBlank()) {
                pendingGmailCodeState = code
            }
        }
    }

    private fun isSupportedMediaMime(mime: String?): Boolean {
        if (mime == null) return false
        return mime.startsWith("image/", ignoreCase = true) ||
            mime.equals("application/pdf", ignoreCase = true) ||
            mime.equals("application/vnd.android.package-archive", ignoreCase = true) ||
            mime.startsWith("text/", ignoreCase = true)
    }
}

@Composable
private fun ShieldGuardAuthGate(
    app: ShieldGuardApp,
    sharedText: String?,
    sharedIsUrl: Boolean,
    sharedMediaUris: List<Uri>,
    openGallerySecurity: Boolean,
    openScanId: Long?,
    openImageThreatReportId: Long?,
    pendingGmailCode: String?,
    onConsumeIntentExtras: () -> Unit,
    onConsumeImageThreatReportId: () -> Unit,
    onConsumeSharedMedia: () -> Unit,
    onConsumeGalleryFlag: () -> Unit,
    onSetManualInspectUrl: (String) -> Unit,
    onConsumeGmailCode: () -> Unit
) {
    val auth = remember(app) { FirebaseAvailability.safeAuth(app) }
    var currentUser by remember(auth) { mutableStateOf(auth?.currentUser) }

    DisposableEffect(auth) {
        if (auth == null) {
            onDispose { }
        } else {
            val listener = FirebaseAuth.AuthStateListener { firebaseAuth ->
                currentUser = firebaseAuth.currentUser
            }
            auth.addAuthStateListener(listener)
            onDispose { auth.removeAuthStateListener(listener) }
        }
    }

    val isLocalOfflineMode = auth == null
    val user = currentUser
    if (!isLocalOfflineMode && user == null) {
        AuthScreen(
            onAuthSuccess = {
                currentUser = auth?.currentUser
            }
        )
    } else {
        val uid = user?.uid ?: "local_device"
        val accountLabel = user?.email ?: user?.displayName ?: "Local Device (Offline Protection)"
        key(uid) {
            val viewModel: ShieldGuardViewModel = viewModel(
                key = uid,
                factory = viewModelFactory {
                    initializer {
                        val application = checkNotNull(this[APPLICATION_KEY]) as ShieldGuardApp
                        ShieldGuardViewModel(
                            repository = application.repository,
                            cloudSync = application.cloudSyncRepository,
                            currentUserId = uid,
                            settingsStore = application.settingsStore,
                            mediaSecurityEngine = application.mediaSecurityEngine,
                            imageThreatRepository = application.imageThreatRepository
                        )
                    }
                }
            )
            val mediaViewModel: MediaSecurityViewModel = viewModel(
                key = "media_$uid",
                factory = viewModelFactory {
                    initializer {
                        val application = checkNotNull(this[APPLICATION_KEY]) as ShieldGuardApp
                        MediaSecurityViewModel(
                            mediaEngine = application.mediaSecurityEngine,
                            settingsStore = application.settingsStore
                        )
                    }
                }
            )
            val imageThreatViewModel: ImageThreatViewModel = viewModel(
                key = "img_threat_$uid",
                factory = viewModelFactory {
                    initializer {
                        val application = checkNotNull(this[APPLICATION_KEY]) as ShieldGuardApp
                        ImageThreatViewModel(
                            repository = application.imageThreatRepository,
                            settingsStore = application.settingsStore
                        )
                    }
                }
            )
            val context = LocalContext.current
            val scope = rememberCoroutineScope()
            val credentialManager = remember(context) {
                runCatching { CredentialManager.create(context) }.getOrNull()
            }

            LaunchedEffect(pendingGmailCode) {
                val code = pendingGmailCode
                val clientId = BuildConfig.GMAIL_OAUTH_CLIENT_ID.takeIf { it != "UNCONFIGURED" }.orEmpty()
                if (!code.isNullOrBlank() && clientId.isNotBlank()) {
                    viewModel.completeGmailOAuth(
                        clientId = clientId,
                        code = code,
                        redirectUri = "com.aistudio.shieldguard.scamdp:/oauth2redirect"
                    )
                    onConsumeGmailCode()
                }
            }

            ShieldGuardRoot(
                viewModel = viewModel,
                mediaViewModel = mediaViewModel,
                imageThreatViewModel = imageThreatViewModel,
                accountLabel = accountLabel,
                onSignOut = {
                    app.clearSessionDataOnSignOut()
                    val manager = credentialManager
                    if (manager != null) {
                        signOut(
                            context = context,
                            credentialManager = manager,
                            scope = scope
                        )
                    } else {
                        runCatching { FirebaseAvailability.safeAuth(context)?.signOut() }
                    }
                },
                sharedText = sharedText,
                sharedIsUrl = sharedIsUrl,
                sharedMediaUris = sharedMediaUris,
                openGallerySecurity = openGallerySecurity,
                openScanId = openScanId,
                openImageThreatReportId = openImageThreatReportId,
                onConsumeIntentExtras = onConsumeIntentExtras,
                onConsumeImageThreatReportId = onConsumeImageThreatReportId,
                onConsumeSharedMedia = onConsumeSharedMedia,
                onConsumeGalleryFlag = onConsumeGalleryFlag,
                onSetManualInspectUrl = onSetManualInspectUrl
            )
        }
    }
}

@Composable
private fun ShieldGuardRoot(
    viewModel: ShieldGuardViewModel,
    mediaViewModel: MediaSecurityViewModel,
    imageThreatViewModel: ImageThreatViewModel,
    accountLabel: String,
    onSignOut: () -> Unit,
    sharedText: String?,
    sharedIsUrl: Boolean,
    sharedMediaUris: List<Uri>,
    openGallerySecurity: Boolean,
    openScanId: Long?,
    openImageThreatReportId: Long?,
    onConsumeIntentExtras: () -> Unit,
    onConsumeImageThreatReportId: () -> Unit,
    onConsumeSharedMedia: () -> Unit,
    onConsumeGalleryFlag: () -> Unit,
    onSetManualInspectUrl: (String) -> Unit
) {
    val navController = rememberNavController()
    val uiState by viewModel.uiState.collectAsStateWithLifecycle()
    val imageThreatUiState by imageThreatViewModel.uiState.collectAsStateWithLifecycle()
    val preDownloadState by imageThreatViewModel.preDownloadState.collectAsStateWithLifecycle()
    val activeResult by viewModel.activeResult.collectAsStateWithLifecycle()
    val gmailMessages by viewModel.gmailMessages.collectAsStateWithLifecycle()
    val statusBanner by viewModel.statusBanner.collectAsStateWithLifecycle()
    val mediaBanner by mediaViewModel.bannerMessage.collectAsStateWithLifecycle()
    val imageThreatBanner by imageThreatViewModel.bannerMessage.collectAsStateWithLifecycle()
    val snackbarHostState = remember { SnackbarHostState() }
    val appContext = LocalContext.current
    var pendingStegoUris by remember { mutableStateOf<List<Uri>>(emptyList()) }

    val backStackEntry by navController.currentBackStackEntryAsState()
    val currentRoute = backStackEntry?.destination?.route

    val topLevelRoutes = setOf(
        Routes.DASHBOARD,
        Routes.MODULES_HUB,
        Routes.SCAN_HISTORY,
        Routes.PROTECTION_SETTINGS
    )

    LaunchedEffect(statusBanner) {
        val msg = statusBanner
        if (!msg.isNullOrBlank()) {
            snackbarHostState.showSnackbar(msg)
            viewModel.clearStatusBanner()
        }
    }

    LaunchedEffect(mediaBanner) {
        val msg = mediaBanner
        if (!msg.isNullOrBlank()) {
            snackbarHostState.showSnackbar(msg)
            mediaViewModel.clearBanner()
        }
    }

    LaunchedEffect(imageThreatBanner) {
        val msg = imageThreatBanner
        if (!msg.isNullOrBlank()) {
            snackbarHostState.showSnackbar(msg)
            imageThreatViewModel.clearBanner()
        }
    }

    LaunchedEffect(openScanId) {
        if (openScanId != null && openScanId > 0L) {
            viewModel.loadResultById(openScanId)
            navController.navigate(Routes.detectionResult(openScanId))
            onConsumeIntentExtras()
        }
    }

    LaunchedEffect(openImageThreatReportId) {
        if (openImageThreatReportId != null && openImageThreatReportId > 0L) {
            navController.navigate(Routes.IMAGE_THREAT_SCANNER)
        }
    }

    LaunchedEffect(openGallerySecurity) {
        if (openGallerySecurity) {
            navController.navigate(Routes.GALLERY_SECURITY)
            onConsumeGalleryFlag()
        }
    }

    LaunchedEffect(sharedMediaUris) {
        if (sharedMediaUris.isNotEmpty()) {
            navController.navigate(Routes.MEDIA_SECURITY)
        }
    }

    LaunchedEffect(sharedText) {
        if (!sharedText.isNullOrBlank()) {
            if (sharedIsUrl) {
                navController.navigate(Routes.URL_PROTECTION)
            } else {
                navController.navigate(Routes.TRANSCRIPT_ANALYSIS)
            }
        }
    }

    Scaffold(
        modifier = Modifier.fillMaxSize(),
        contentWindowInsets = WindowInsets.safeDrawing,
        snackbarHost = { SnackbarHost(snackbarHostState) },
        bottomBar = {
            if (currentRoute in topLevelRoutes) {
                NavigationBar(windowInsets = WindowInsets.navigationBars) {
                    NavigationBarItem(
                        selected = currentRoute == Routes.DASHBOARD,
                        onClick = {
                            navController.navigate(Routes.DASHBOARD) {
                                popUpTo(Routes.DASHBOARD) { saveState = true }
                                launchSingleTop = true
                                restoreState = true
                            }
                        },
                        icon = { Icon(Icons.Filled.Dashboard, contentDescription = "Dashboard") },
                        label = { Text("Dashboard") },
                        modifier = Modifier.testTag("nav_dashboard")
                    )
                    NavigationBarItem(
                        selected = currentRoute == Routes.MODULES_HUB,
                        onClick = {
                            navController.navigate(Routes.MODULES_HUB) {
                                popUpTo(Routes.DASHBOARD) { saveState = true }
                                launchSingleTop = true
                                restoreState = true
                            }
                        },
                        icon = { Icon(Icons.Filled.Security, contentDescription = "Modules") },
                        label = { Text("Modules") },
                        modifier = Modifier.testTag("nav_modules")
                    )
                    NavigationBarItem(
                        selected = currentRoute == Routes.SCAN_HISTORY,
                        onClick = {
                            navController.navigate(Routes.SCAN_HISTORY) {
                                popUpTo(Routes.DASHBOARD) { saveState = true }
                                launchSingleTop = true
                                restoreState = true
                            }
                        },
                        icon = { Icon(Icons.Filled.History, contentDescription = "History") },
                        label = { Text("History") },
                        modifier = Modifier.testTag("nav_history")
                    )
                    NavigationBarItem(
                        selected = currentRoute == Routes.PROTECTION_SETTINGS,
                        onClick = {
                            navController.navigate(Routes.PROTECTION_SETTINGS) {
                                popUpTo(Routes.DASHBOARD) { saveState = true }
                                launchSingleTop = true
                                restoreState = true
                            }
                        },
                        icon = { Icon(Icons.Filled.Settings, contentDescription = "Settings") },
                        label = { Text("Settings") },
                        modifier = Modifier.testTag("nav_settings")
                    )
                }
            }
        }
    ) { innerPadding ->
        Box(modifier = Modifier.fillMaxSize().padding(innerPadding)) {
            NavHost(
                navController = navController,
                startDestination = Routes.SPLASH
            ) {
                composable(Routes.SPLASH) {
                    SplashScreen(
                        onboardingCompleted = uiState.settings.onboardingCompleted,
                        onNavigateNext = { completed ->
                            val target = if (completed) Routes.DASHBOARD else Routes.ONBOARDING
                            navController.navigate(target) {
                                popUpTo(Routes.SPLASH) { inclusive = true }
                            }
                        }
                    )
                }

                composable(Routes.ONBOARDING) {
                    OnboardingScreen(
                        onGetStarted = { navController.navigate(Routes.PRIVACY_PERMISSIONS) },
                        onSkipToDashboard = {
                            viewModel.completeOnboarding()
                            navController.navigate(Routes.DASHBOARD) {
                                popUpTo(Routes.ONBOARDING) { inclusive = true }
                            }
                        }
                    )
                }

                composable(Routes.PRIVACY_PERMISSIONS) {
                    PrivacyPermissionsScreen(
                        onFinishSetup = {
                            viewModel.completeOnboarding()
                            navController.navigate(Routes.DASHBOARD) {
                                popUpTo(Routes.ONBOARDING) { inclusive = true }
                            }
                        },
                        onBack = { navController.popBackStack() }
                    )
                }

                composable(Routes.DASHBOARD) {
                    HomeDashboardScreen(
                        uiState = uiState,
                        imageThreatState = imageThreatUiState,
                        onNavigate = { route -> navController.navigate(route) },
                        onSelectResult = viewModel::selectResult
                    )
                }

                composable(Routes.MODULES_HUB) {
                    ModulesHubScreen(
                        uiState = uiState,
                        onNavigate = { route -> navController.navigate(route) }
                    )
                }

                composable(Routes.SMS_PROTECTION) {
                    SmsProtectionScreen(
                        uiState = uiState,
                        onAnalyzeSms = viewModel::scanSms,
                        onDeleteSms = viewModel::deleteSmsItem,
                        onOpenResult = { id -> navController.navigate(Routes.detectionResult(id)) },
                        onBack = { navController.popBackStack() }
                    )
                }

                composable(Routes.URL_PROTECTION) {
                    UrlProtectionScreen(
                        initialSharedUrl = if (sharedIsUrl) sharedText else null,
                        onAnalyzeUrl = viewModel::scanUrl,
                        evaluateUrlSync = viewModel::evaluateUrlSync,
                        onOpenResult = { id -> navController.navigate(Routes.detectionResult(id)) },
                        onBack = {
                            onConsumeIntentExtras()
                            navController.popBackStack()
                        },
                        preDownloadState = preDownloadState,
                        onInterceptDownload = { url, cd, mime ->
                            imageThreatViewModel.interceptBrowserDownload(appContext, url, cd, mime)
                        },
                        onDiscardPreDownload = imageThreatViewModel::discardPreDownload,
                        onQuarantinePreDownload = imageThreatViewModel::quarantinePreDownloadAndDiscardFile,
                        onSavePreDownload = imageThreatViewModel::savePreDownloadAfterReview
                    )
                }

                composable(Routes.EMAIL_PROTECTION) {
                    EmailProtectionScreen(
                        uiState = uiState,
                        gmailMessages = gmailMessages,
                        onAnalyzeEmail = viewModel::scanEmail,
                        onSaveVerifier = viewModel::saveOAuthVerifier,
                        onRefreshGmail = viewModel::refreshGmailInbox,
                        onRevokeGmail = viewModel::revokeGmailAccess,
                        onOpenResult = { id -> navController.navigate(Routes.detectionResult(id)) },
                        onBack = { navController.popBackStack() }
                    )
                }

                composable(Routes.CALL_PROTECTION) {
                    CallProtectionScreen(
                        uiState = uiState,
                        onScreenCallerCheck = viewModel::screenCallerCheck,
                        onSetCallerOverride = viewModel::setCallerOverride,
                        onOpenTranscript = { navController.navigate(Routes.TRANSCRIPT_ANALYSIS) },
                        onOpenResult = { id -> navController.navigate(Routes.detectionResult(id)) },
                        onBack = { navController.popBackStack() }
                    )
                }

                composable(Routes.TRANSCRIPT_ANALYSIS) {
                    TranscriptAnalysisScreen(
                        initialSharedText = if (!sharedIsUrl) sharedText else null,
                        onAnalyzeTranscript = viewModel::scanTranscript,
                        onOpenResult = { id -> navController.navigate(Routes.detectionResult(id)) },
                        onBack = {
                            onConsumeIntentExtras()
                            navController.popBackStack()
                        }
                    )
                }

                composable(
                    route = Routes.DETECTION_RESULT,
                    arguments = listOf(navArgument("scanId") { type = NavType.LongType })
                ) { entry ->
                    val scanId = entry.arguments?.getLong("scanId") ?: 0L
                    DetectionResultScreen(
                        scanId = scanId,
                        activeResult = activeResult,
                        onLoadById = viewModel::loadResultById,
                        onRestoreQuarantined = viewModel::restoreQuarantined,
                        onSubmitFeedback = viewModel::submitFeedback,
                        onDelete = viewModel::deleteHistoryItem,
                        onBack = { navController.popBackStack() }
                    )
                }

                composable(Routes.SCAN_HISTORY) {
                    ScanHistoryScreen(
                        uiState = uiState,
                        onSelectResult = viewModel::selectResult,
                        onOpenResult = { id -> navController.navigate(Routes.detectionResult(id)) },
                        onDeleteItem = viewModel::deleteHistoryItem,
                        onClearAll = viewModel::clearAllHistory
                    )
                }

                composable(Routes.SECURITY_STATISTICS) {
                    SecurityStatisticsScreen(
                        uiState = uiState,
                        onBack = { navController.popBackStack() }
                    )
                }

                composable(Routes.QUARANTINE) {
                    QuarantineScreen(
                        uiState = uiState,
                        onRestore = viewModel::restoreQuarantined,
                        onDelete = viewModel::deleteHistoryItem,
                        onOpenResult = { id -> navController.navigate(Routes.detectionResult(id)) },
                        onBack = { navController.popBackStack() }
                    )
                }

                composable(Routes.PROTECTION_SETTINGS) {
                    ProtectionSettingsScreen(
                        uiState = uiState,
                        accountLabel = accountLabel,
                        onSignOut = onSignOut,
                        onSetModuleEnabled = viewModel::setModuleEnabled,
                        onSetSensitivity = viewModel::setSensitivityMode,
                        onSetAutoQuarantine = viewModel::setAutoQuarantine,
                        onSetAutoBlockCalls = viewModel::setAutoBlockCalls,
                        onSetRedactSensitive = viewModel::setRedactSensitive,
                        onSetDarkTheme = viewModel::setDarkTheme,
                        onNavigate = { route -> navController.navigate(route) }
                    )
                }

                composable(Routes.PERMISSION_MANAGEMENT) {
                    PermissionManagementScreen(
                        onBack = { navController.popBackStack() }
                    )
                }

                composable(Routes.ABOUT) {
                    AboutScreen(
                        uiState = uiState,
                        onBack = { navController.popBackStack() }
                    )
                }

                composable(Routes.MEDIA_SECURITY) {
                    MediaSecurityScreen(
                        viewModel = mediaViewModel,
                        initialSharedUris = sharedMediaUris,
                        onConsumeSharedUris = onConsumeSharedMedia,
                        onOpenGalleryScanner = { navController.navigate(Routes.GALLERY_SECURITY) },
                        onInspectUrlInBrowser = { url ->
                            onSetManualInspectUrl(url)
                            navController.navigate(Routes.URL_PROTECTION)
                        },
                        onOpenImageThreatScan = { uri ->
                            pendingStegoUris = if (uri != null) listOf(uri) else emptyList()
                            navController.navigate(Routes.IMAGE_THREAT_SCANNER)
                        },
                        onBack = { navController.popBackStack() }
                    )
                }

                composable(Routes.GALLERY_SECURITY) {
                    GallerySecurityScreen(
                        viewModel = mediaViewModel,
                        onInspectUrlInBrowser = { url ->
                            onSetManualInspectUrl(url)
                            navController.navigate(Routes.URL_PROTECTION)
                        },
                        onBack = { navController.popBackStack() }
                    )
                }

                composable(Routes.IMAGE_THREAT_SCANNER) {
                    ImageThreatScannerScreen(
                        viewModel = imageThreatViewModel,
                        initialSharedImageUris = pendingStegoUris,
                        openReportId = openImageThreatReportId,
                        onConsumeSharedUris = { pendingStegoUris = emptyList() },
                        onConsumeReportId = onConsumeImageThreatReportId,
                        onOpenPermissions = { navController.navigate(Routes.PERMISSION_MANAGEMENT) },
                        onOpenQuarantine = { navController.navigate(Routes.QUARANTINE) },
                        onBack = { navController.popBackStack() }
                    )
                }
            }
        }
    }
}
