package com.example.data.repository

import android.util.Base64
import com.example.data.local.CallerRiskDao
import com.example.data.local.CallerRiskEntity
import com.example.data.local.ImageThreatReportDao
import com.example.data.local.ProtectionPreferences
import com.example.data.local.ScanHistoryDao
import com.example.data.local.ScanHistoryEntity
import com.example.data.local.SmsMessageDao
import com.example.data.local.SmsMessageEntity
import com.example.data.local.UserProtectionSettings
import com.example.data.remote.BackendAnalyzeRequest
import com.example.data.remote.CloudSyncRepository
import com.example.data.remote.NetworkClientFactory
import com.example.domain.model.AssessmentResult
import com.example.domain.model.CallerCheckInput
import com.example.domain.model.DetectionModule
import com.example.domain.model.GmailMessageSummary
import com.example.domain.model.ModelMetricsSnapshot
import com.example.domain.model.ProtectionAction
import com.example.domain.model.RiskCategory
import com.example.domain.model.SensitivityMode
import com.example.engine.ProtectionEngine
import com.example.ml.OnDeviceMlEngine
import com.google.firebase.Firebase
import com.google.firebase.auth.auth
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map

class ShieldGuardRepository(
    private val mlEngine: OnDeviceMlEngine,
    private val protectionEngine: ProtectionEngine,
    private val scanHistoryDao: ScanHistoryDao,
    private val smsMessageDao: SmsMessageDao,
    private val callerRiskDao: CallerRiskDao,
    private val preferences: ProtectionPreferences,
    private val cloudSync: CloudSyncRepository? = null,
    private val imageThreatReportDao: ImageThreatReportDao? = null
) {
    private val _cloudSyncError = MutableStateFlow<String?>(null)
    val cloudSyncError: StateFlow<String?> = _cloudSyncError.asStateFlow()

    fun clearCloudSyncError() {
        _cloudSyncError.value = null
    }
    val settingsFlow: Flow<UserProtectionSettings> = preferences.settingsFlow

    val scanHistoryFlow: Flow<List<AssessmentResult>> = scanHistoryDao.observeAll().map { list ->
        list.map { it.toDomain() }
    }

    val quarantinedFlow: Flow<List<AssessmentResult>> = scanHistoryDao.observeQuarantined().map { list ->
        list.map { it.toDomain() }
    }

    val smsInboxFlow: Flow<List<SmsMessageEntity>> = smsMessageDao.observeAll()

    val callerRisksFlow: Flow<List<CallerRiskEntity>> = callerRiskDao.observeAll()

    val modelMetrics: List<ModelMetricsSnapshot> = mlEngine.evaluationSnapshots

    suspend fun analyzeAndRecordSms(
        sender: String,
        body: String,
        isDefaultSmsRole: Boolean
    ): AssessmentResult {
        val settings = preferences.settingsFlow.first()
        val result = protectionEngine.assessSms(
            sender = sender,
            body = body,
            sensitivity = settings.sensitivityMode,
            autoQuarantineEnabled = settings.autoQuarantineEnabled,
            isDefaultSmsRole = isDefaultSmsRole
        )
        val insertedId = scanHistoryDao.insert(result.toEntity())
        smsMessageDao.insert(
            SmsMessageEntity(
                sender = result.sourceLabel,
                redactedBody = result.analyzedPreview,
                riskCategory = result.riskCategory.name,
                calibratedScore = result.calibratedScore,
                protectionAction = result.protectionAction.name,
                indicatorsJoined = result.indicators.joinToString("||"),
                isQuarantined = result.isQuarantined,
                receivedAtMillis = result.timestampMillis,
                scanHistoryId = insertedId
            )
        )
        val saved = result.copy(id = insertedId)
        syncIfSignedIn { saveScanRecord(saved) }
        syncToBackendIfEnabled(settings, "sms", sender, body)
        return saved
    }

    suspend fun analyzeAndRecordUrl(rawUrl: String): AssessmentResult {
        val settings = preferences.settingsFlow.first()
        val result = protectionEngine.assessUrl(rawUrl, settings.sensitivityMode)
        val insertedId = scanHistoryDao.insert(result.toEntity())
        val saved = result.copy(id = insertedId)
        syncIfSignedIn { saveScanRecord(saved) }
        syncToBackendIfEnabled(settings, "url", result.sourceLabel, rawUrl)
        return saved
    }

    suspend fun analyzeAndRecordEmail(
        sender: String,
        subject: String,
        body: String
    ): AssessmentResult {
        val settings = preferences.settingsFlow.first()
        val result = protectionEngine.assessEmail(sender, subject, body, settings.sensitivityMode)
        val insertedId = scanHistoryDao.insert(result.toEntity())
        val saved = result.copy(id = insertedId)
        syncIfSignedIn { saveScanRecord(saved) }
        syncToBackendIfEnabled(settings, "email", sender, body, subject)
        return saved
    }

    suspend fun analyzeAndRecordTranscript(
        callerLabel: String,
        transcript: String
    ): AssessmentResult {
        val settings = preferences.settingsFlow.first()
        val result = protectionEngine.assessTranscript(callerLabel, transcript, settings.sensitivityMode)
        val insertedId = scanHistoryDao.insert(result.toEntity())
        val saved = result.copy(id = insertedId)
        syncIfSignedIn { saveScanRecord(saved) }
        syncToBackendIfEnabled(settings, "call", callerLabel, transcript)
        return saved
    }

    suspend fun screenAndRecordCaller(input: CallerCheckInput): AssessmentResult {
        val settings = preferences.settingsFlow.first()
        val existing = callerRiskDao.getByNumber(input.phoneNumber.trim())
        val result = protectionEngine.assessIncomingCaller(
            input = input,
            knownThreatReports = existing?.reportCount ?: 0,
            userWhitelisted = existing?.isWhitelisted == true,
            userBlacklisted = existing?.isBlacklisted == true,
            autoBlockConfirmed = settings.autoBlockConfirmedCalls
        )
        val insertedId = scanHistoryDao.insert(result.toEntity())
        val isRisky = result.riskCategory == RiskCategory.HIGH_RISK || result.riskCategory == RiskCategory.CONFIRMED_THREAT
        val callerEntity = CallerRiskEntity(
            phoneNumber = result.sourceLabel,
            riskCategory = result.riskCategory.name,
            lastScore = result.calibratedScore,
            lastAction = result.protectionAction.name,
            stirShakenStatus = input.stirShakenStatus,
            reportCount = (existing?.reportCount ?: 0) + if (isRisky) 1 else 0,
            isWhitelisted = existing?.isWhitelisted ?: false,
            isBlacklisted = existing?.isBlacklisted ?: (result.protectionAction == ProtectionAction.BLOCKED),
            lastReason = result.indicators.firstOrNull().orEmpty(),
            updatedAtMillis = result.timestampMillis
        )
        callerRiskDao.upsert(callerEntity)
        val saved = result.copy(id = insertedId)
        syncIfSignedIn { saveScanRecord(saved) }
        syncIfSignedIn { upsertCallerRule(callerEntity) }
        return saved
    }

    suspend fun setCallerOverride(phoneNumber: String, whitelist: Boolean, blacklist: Boolean) {
        val existing = callerRiskDao.getByNumber(phoneNumber)
        val callerEntity = CallerRiskEntity(
            phoneNumber = phoneNumber,
            riskCategory = if (blacklist) RiskCategory.CONFIRMED_THREAT.name else RiskCategory.LOWER_RISK.name,
            lastScore = if (blacklist) 0.98 else 0.02,
            lastAction = if (blacklist) ProtectionAction.BLOCKED.name else ProtectionAction.ALLOWED.name,
            stirShakenStatus = existing?.stirShakenStatus ?: -1,
            reportCount = existing?.reportCount ?: 0,
            isWhitelisted = whitelist,
            isBlacklisted = blacklist,
            lastReason = if (blacklist) "User blocked caller" else "User trusted caller",
            updatedAtMillis = System.currentTimeMillis()
        )
        callerRiskDao.upsert(callerEntity)
        syncIfSignedIn { upsertCallerRule(callerEntity) }
    }

    suspend fun deleteCallerRecord(phoneNumber: String) {
        callerRiskDao.deleteByNumber(phoneNumber)
        syncIfSignedIn { deleteCallerRule(phoneNumber) }
    }

    suspend fun getAssessmentById(id: Long): AssessmentResult? = scanHistoryDao.getById(id)?.toDomain()

    suspend fun restoreQuarantinedItem(id: Long) {
        scanHistoryDao.restoreFromQuarantine(
            id = id,
            newAction = ProtectionAction.ALLOWED.name,
            feedback = "Marked legitimate by user"
        )
        smsMessageDao.restoreByScanId(id)
        imageThreatReportDao?.restoreByScanHistoryId(id)
        syncIfSignedIn { restoreQuarantinedScan(id) }
    }

    suspend fun deleteHistoryItem(id: Long) {
        scanHistoryDao.deleteById(id)
        smsMessageDao.deleteByScanId(id)
        imageThreatReportDao?.deleteByScanHistoryId(id)
        syncIfSignedIn { deleteScanRecord(id) }
    }

    suspend fun deleteSmsMessage(smsId: Long) = smsMessageDao.deleteById(smsId)

    suspend fun clearAllHistory() {
        scanHistoryDao.clearAll()
        smsMessageDao.clearAll()
        imageThreatReportDao?.clearAll()
        syncIfSignedIn { clearAllUserScans() }
    }

    suspend fun submitFeedback(id: Long, feedback: String) {
        scanHistoryDao.updateFeedback(id, feedback)
        syncIfSignedIn { updateScanFeedback(id, feedback) }
    }

    suspend fun completeOnboarding() = preferences.setOnboardingCompleted(true)
    suspend fun setDarkTheme(enabled: Boolean) = preferences.setDarkTheme(enabled)
    suspend fun setModuleEnabled(module: String, enabled: Boolean) = preferences.setModuleEnabled(module, enabled)
    suspend fun setAutoQuarantine(enabled: Boolean) {
        preferences.setAutoQuarantine(enabled)
        syncProfileSettings()
    }
    suspend fun setAutoBlockConfirmedCalls(enabled: Boolean) {
        preferences.setAutoBlockConfirmedCalls(enabled)
        syncProfileSettings()
    }
    suspend fun setRedactSensitive(enabled: Boolean) {
        preferences.setRedactSensitive(enabled)
        syncProfileSettings()
    }
    suspend fun setSensitivityMode(mode: SensitivityMode) {
        preferences.setSensitivityMode(mode)
        syncProfileSettings()
    }
    suspend fun updateBackendConfig(enabled: Boolean, url: String) = preferences.updateBackendConfig(enabled, url)
    suspend fun saveOAuthVerifier(verifier: String) = preferences.saveOAuthVerifier(verifier)
    suspend fun revokeGmailAccess() = preferences.clearGmailSession()

    private suspend fun syncProfileSettings() {
        val updated = preferences.settingsFlow.first()
        syncIfSignedIn { syncUserProfile(updated) }
    }

    private suspend fun syncIfSignedIn(action: suspend CloudSyncRepository.() -> Result<Unit>) {
        val sync = cloudSync ?: return
        val signedIn = runCatching { Firebase.auth.currentUser != null }.getOrDefault(false)
        if (!signedIn) return
        val result = sync.action()
        result.onFailure { err ->
            _cloudSyncError.value = err.localizedMessage ?: "Cloud sync failed"
        }
    }

    suspend fun checkBackendHealth(baseUrl: String): Result<String> {
        val api = NetworkClientFactory.createBackendApi(baseUrl)
            ?: return Result.failure(IllegalArgumentException("Use https:// (or local emulator 10.0.2.2) URL"))
        return runCatching {
            val resp = api.getHealth()
            if (resp.isSuccessful && resp.body() != null) {
                val b = resp.body()!!
                "Connected: ${b.status} • ${b.models_loaded} models • DB: ${b.database}"
            } else {
                throw IllegalStateException("Server responded HTTP ${resp.code()}")
            }
        }
    }

    suspend fun completeGmailOAuth(clientId: String, code: String, redirectUri: String): Result<String> {
        val settings = preferences.settingsFlow.first()
        val verifier = settings.gmailOAuthCodeVerifier
        if (verifier.isBlank()) {
            return Result.failure(IllegalStateException("Missing PKCE verifier; restart Gmail sign-in."))
        }
        return runCatching {
            val tokenResp = NetworkClientFactory.googleOAuthApi.exchangeCode(
                clientId = clientId,
                code = code,
                codeVerifier = verifier,
                redirectUri = redirectUri
            )
            val accessToken = tokenResp.body()?.access_token
                ?: throw IllegalStateException("OAuth token exchange failed (${tokenResp.code()})")
            val profileResp = NetworkClientFactory.gmailRestApi.getProfile("Bearer $accessToken")
            val email = profileResp.body()?.emailAddress ?: "Authorized Gmail User"
            preferences.saveGmailSession(accessToken, email)
            email
        }
    }

    suspend fun fetchRecentGmailMessages(): Result<List<GmailMessageSummary>> {
        val settings = preferences.settingsFlow.first()
        val token = settings.gmailAccessToken
        if (token.isBlank()) return Result.failure(IllegalStateException("Gmail not connected"))
        val bearer = "Bearer $token"
        return runCatching {
            val listResp = NetworkClientFactory.gmailRestApi.listMessages(bearer, maxResults = 8)
            if (!listResp.isSuccessful) {
                if (listResp.code() == 401) preferences.clearGmailSession()
                throw IllegalStateException("Gmail API HTTP ${listResp.code()}")
            }
            val refs = listResp.body()?.messages.orEmpty()
            refs.mapNotNull { ref ->
                val detail = NetworkClientFactory.gmailRestApi.getMessage(bearer, ref.id).body() ?: return@mapNotNull null
                val headers = detail.payload?.headers.orEmpty()
                val subject = headers.firstOrNull { it.name.equals("Subject", ignoreCase = true) }?.value ?: "(No Subject)"
                val sender = headers.firstOrNull { it.name.equals("From", ignoreCase = true) }?.value ?: "Unknown Sender"
                val rawData = detail.payload?.body?.data
                    ?: detail.payload?.parts?.firstOrNull { it.mimeType?.contains("text/plain") == true }?.body?.data
                val decoded = rawData?.let { decodeBase64Url(it) }.orEmpty().ifBlank { detail.snippet.orEmpty() }
                GmailMessageSummary(
                    messageId = detail.id,
                    sender = sender,
                    subject = subject,
                    snippet = detail.snippet.orEmpty(),
                    bodyText = decoded
                )
            }
        }
    }

    private fun decodeBase64Url(encoded: String): String {
        return runCatching {
            val bytes = Base64.decode(encoded, Base64.URL_SAFE or Base64.NO_WRAP)
            String(bytes, Charsets.UTF_8)
        }.getOrDefault("")
    }

    private suspend fun syncToBackendIfEnabled(
        settings: UserProtectionSettings,
        endpoint: String,
        source: String,
        content: String,
        subject: String? = null
    ) {
        if (!settings.backendSyncEnabled || settings.backendBaseUrl.isBlank()) return
        val api = NetworkClientFactory.createBackendApi(settings.backendBaseUrl) ?: return
        val req = BackendAnalyzeRequest(source = source, content = content, subject = subject)
        runCatching {
            when (endpoint) {
                "sms" -> api.analyzeSms(req)
                "url" -> api.analyzeUrl(req)
                "email" -> api.analyzeEmail(req)
                "call" -> api.analyzeCall(req)
            }
        }
    }

    private fun AssessmentResult.toEntity() = ScanHistoryEntity(
        id = id,
        module = module.name,
        sourceLabel = sourceLabel,
        analyzedPreview = analyzedPreview,
        predictionLabel = predictionLabel,
        calibratedScore = calibratedScore,
        riskCategory = riskCategory.name,
        protectionAction = protectionAction.name,
        modelVersion = modelVersion,
        modelAlgorithm = modelAlgorithm,
        indicatorsJoined = indicators.joinToString("||"),
        recommendationsJoined = recommendations.joinToString("||"),
        timestampMillis = timestampMillis,
        isQuarantined = isQuarantined,
        userFeedback = userFeedback
    )

    private fun ScanHistoryEntity.toDomain() = AssessmentResult(
        id = id,
        module = runCatching { DetectionModule.valueOf(module) }.getOrDefault(DetectionModule.SMS),
        sourceLabel = sourceLabel,
        analyzedPreview = analyzedPreview,
        predictionLabel = predictionLabel,
        calibratedScore = calibratedScore,
        riskCategory = runCatching { RiskCategory.valueOf(riskCategory) }.getOrDefault(RiskCategory.UNCERTAIN),
        protectionAction = runCatching { ProtectionAction.valueOf(protectionAction) }.getOrDefault(ProtectionAction.WARNED),
        modelVersion = modelVersion,
        modelAlgorithm = modelAlgorithm,
        indicators = indicatorsJoined.split("||").filter { it.isNotBlank() },
        recommendations = recommendationsJoined.split("||").filter { it.isNotBlank() },
        timestampMillis = timestampMillis,
        isQuarantined = isQuarantined,
        userFeedback = userFeedback
    )
}
