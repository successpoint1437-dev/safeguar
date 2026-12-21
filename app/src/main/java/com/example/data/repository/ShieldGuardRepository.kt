package com.example.data.repository

import android.util.Base64
import com.example.data.remote.CloudSettingsStore
import com.example.data.remote.CloudSyncRepository
import com.example.data.remote.NetworkClientFactory
import com.example.domain.model.AssessmentResult
import com.example.domain.model.CallerCheckInput
import com.example.domain.model.CallerRiskRecord
import com.example.domain.model.CloudIdGenerator
import com.example.domain.model.GmailMessageSummary
import com.example.domain.model.ModelMetricsSnapshot
import com.example.domain.model.ProtectionAction
import com.example.domain.model.RiskCategory
import com.example.domain.model.SensitivityMode
import com.example.domain.model.SmsMessageRecord
import com.example.domain.model.UserProtectionSettings
import com.example.engine.ProtectionEngine
import com.example.ml.OnDeviceMlEngine
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.update

/**
 * Firestore-backed repository for all ShieldGuard scan history, SMS records, caller rules,
 * and protection settings. Uses zero local database storage (no Room / no DataStore).
 */
class ShieldGuardRepository(
    private val mlEngine: OnDeviceMlEngine,
    private val protectionEngine: ProtectionEngine,
    private val settingsStore: CloudSettingsStore,
    private val cloudSyncProvider: () -> CloudSyncRepository?
) {
    private val _cloudSyncError = MutableStateFlow<String?>(null)
    val cloudSyncError: StateFlow<String?> = _cloudSyncError.asStateFlow()

    private val _scanHistory = MutableStateFlow<List<AssessmentResult>>(emptyList())
    val scanHistoryFlow: Flow<List<AssessmentResult>> = _scanHistory.asStateFlow()

    val quarantinedFlow: Flow<List<AssessmentResult>> = _scanHistory.map { list ->
        list.filter { it.isQuarantined }
    }

    private val _smsInbox = MutableStateFlow<List<SmsMessageRecord>>(emptyList())
    val smsInboxFlow: Flow<List<SmsMessageRecord>> = _smsInbox.asStateFlow()

    private val _callerRisks = MutableStateFlow<List<CallerRiskRecord>>(emptyList())
    val callerRisksFlow: Flow<List<CallerRiskRecord>> = _callerRisks.asStateFlow()

    val settingsFlow: Flow<UserProtectionSettings> = settingsStore.settingsFlow

    val modelMetrics: List<ModelMetricsSnapshot> = mlEngine.evaluationSnapshots

    private var onImageThreatRestore: (suspend (Long) -> Unit)? = null
    private var onImageThreatDeleteByScanId: (suspend (Long) -> Unit)? = null
    private var onImageThreatClearAll: (suspend () -> Unit)? = null

    fun bindImageThreatCallbacks(
        onRestoreByScanId: suspend (Long) -> Unit,
        onDeleteByScanId: suspend (Long) -> Unit,
        onClearAll: suspend () -> Unit
    ) {
        onImageThreatRestore = onRestoreByScanId
        onImageThreatDeleteByScanId = onDeleteByScanId
        onImageThreatClearAll = onClearAll
    }

    fun clearCloudSyncError() {
        _cloudSyncError.value = null
    }

    fun applyRemoteScans(remote: List<AssessmentResult>) {
        _scanHistory.value = remote.sortedByDescending { it.timestampMillis }
    }

    fun applyRemoteSms(remote: List<SmsMessageRecord>) {
        _smsInbox.value = remote.sortedByDescending { it.receivedAtMillis }
    }

    fun applyRemoteCallers(remote: List<CallerRiskRecord>) {
        _callerRisks.value = remote.sortedByDescending { it.updatedAtMillis }
    }

    fun resetOnSignOut() {
        _scanHistory.value = emptyList()
        _smsInbox.value = emptyList()
        _callerRisks.value = emptyList()
        settingsStore.resetOnSignOut()
    }

    /**
     * Used by MediaSecurityEngine & ImageThreatRepository to record shared history items
     * directly in memory + Cloud Firestore.
     */
    suspend fun upsertSharedHistory(result: AssessmentResult): Long {
        val assignedId = if (result.id > 0L) result.id else CloudIdGenerator.nextId()
        val saved = result.copy(id = assignedId)
        _scanHistory.update { list ->
            (list.filterNot { it.id == assignedId } + saved)
                .sortedByDescending { it.timestampMillis }
        }
        syncIfSignedIn { saveScanRecord(saved) }
        return assignedId
    }

    suspend fun deleteSharedHistoryById(id: Long) {
        if (id <= 0L) return
        _scanHistory.update { list -> list.filterNot { it.id == id } }
        syncIfSignedIn { deleteScanRecord(id) }
    }

    suspend fun getAssessmentById(id: Long): AssessmentResult? =
        _scanHistory.value.firstOrNull { it.id == id }

    suspend fun analyzeAndRecordSms(
        sender: String,
        body: String,
        isDefaultSmsRole: Boolean
    ): AssessmentResult {
        val settings = settingsStore.settingsFlow.first()
        val result = protectionEngine.assessSms(
            sender = sender,
            body = body,
            sensitivity = settings.sensitivityMode,
            autoQuarantineEnabled = settings.autoQuarantineEnabled,
            isDefaultSmsRole = isDefaultSmsRole
        )
        val scanId = CloudIdGenerator.nextId()
        val saved = result.copy(id = scanId)
        _scanHistory.update { list -> (listOf(saved) + list).sortedByDescending { it.timestampMillis } }

        val smsRecord = SmsMessageRecord(
            id = CloudIdGenerator.nextId(),
            sender = saved.sourceLabel,
            redactedBody = saved.analyzedPreview,
            riskCategory = saved.riskCategory.name,
            calibratedScore = saved.calibratedScore,
            protectionAction = saved.protectionAction.name,
            indicatorsJoined = saved.indicators.joinToString("||"),
            isQuarantined = saved.isQuarantined,
            receivedAtMillis = saved.timestampMillis,
            scanHistoryId = scanId
        )
        _smsInbox.update { list -> (listOf(smsRecord) + list).sortedByDescending { it.receivedAtMillis } }

        syncIfSignedIn { saveScanRecord(saved) }
        syncIfSignedIn { saveSmsMessage(smsRecord) }
        return saved
    }

    suspend fun analyzeAndRecordUrl(rawUrl: String): AssessmentResult {
        val settings = settingsStore.settingsFlow.first()
        val result = protectionEngine.assessUrl(rawUrl, settings.sensitivityMode)
        val saved = result.copy(id = CloudIdGenerator.nextId())
        _scanHistory.update { list -> (listOf(saved) + list).sortedByDescending { it.timestampMillis } }
        syncIfSignedIn { saveScanRecord(saved) }
        return saved
    }

    suspend fun analyzeAndRecordEmail(
        sender: String,
        subject: String,
        body: String
    ): AssessmentResult {
        val settings = settingsStore.settingsFlow.first()
        val result = protectionEngine.assessEmail(sender, subject, body, settings.sensitivityMode)
        val saved = result.copy(id = CloudIdGenerator.nextId())
        _scanHistory.update { list -> (listOf(saved) + list).sortedByDescending { it.timestampMillis } }
        syncIfSignedIn { saveScanRecord(saved) }
        return saved
    }

    suspend fun analyzeAndRecordTranscript(
        callerLabel: String,
        transcript: String
    ): AssessmentResult {
        val settings = settingsStore.settingsFlow.first()
        val result = protectionEngine.assessTranscript(callerLabel, transcript, settings.sensitivityMode)
        val saved = result.copy(id = CloudIdGenerator.nextId())
        _scanHistory.update { list -> (listOf(saved) + list).sortedByDescending { it.timestampMillis } }
        syncIfSignedIn { saveScanRecord(saved) }
        return saved
    }

    suspend fun screenAndRecordCaller(input: CallerCheckInput): AssessmentResult {
        val settings = settingsStore.settingsFlow.first()
        val trimmedNumber = input.phoneNumber.trim()
        val existing = _callerRisks.value.firstOrNull { it.phoneNumber == trimmedNumber }
        val result = protectionEngine.assessIncomingCaller(
            input = input,
            knownThreatReports = existing?.reportCount ?: 0,
            userWhitelisted = existing?.isWhitelisted == true,
            userBlacklisted = existing?.isBlacklisted == true,
            autoBlockConfirmed = settings.autoBlockConfirmedCalls
        )
        val saved = result.copy(id = CloudIdGenerator.nextId())
        _scanHistory.update { list -> (listOf(saved) + list).sortedByDescending { it.timestampMillis } }

        val isRisky = saved.riskCategory == RiskCategory.HIGH_RISK || saved.riskCategory == RiskCategory.CONFIRMED_THREAT
        val callerRecord = CallerRiskRecord(
            phoneNumber = saved.sourceLabel,
            riskCategory = saved.riskCategory.name,
            lastScore = saved.calibratedScore,
            lastAction = saved.protectionAction.name,
            stirShakenStatus = input.stirShakenStatus,
            reportCount = (existing?.reportCount ?: 0) + if (isRisky) 1 else 0,
            isWhitelisted = existing?.isWhitelisted ?: false,
            isBlacklisted = existing?.isBlacklisted ?: (saved.protectionAction == ProtectionAction.BLOCKED),
            lastReason = saved.indicators.firstOrNull().orEmpty(),
            updatedAtMillis = saved.timestampMillis
        )
        _callerRisks.update { list ->
            (list.filterNot { it.phoneNumber == callerRecord.phoneNumber } + callerRecord)
                .sortedByDescending { it.updatedAtMillis }
        }
        syncIfSignedIn { saveScanRecord(saved) }
        syncIfSignedIn { upsertCallerRule(callerRecord) }
        return saved
    }

    suspend fun setCallerOverride(phoneNumber: String, whitelist: Boolean, blacklist: Boolean) {
        val existing = _callerRisks.value.firstOrNull { it.phoneNumber == phoneNumber }
        val callerRecord = CallerRiskRecord(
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
        _callerRisks.update { list ->
            (list.filterNot { it.phoneNumber == phoneNumber } + callerRecord)
                .sortedByDescending { it.updatedAtMillis }
        }
        syncIfSignedIn { upsertCallerRule(callerRecord) }
    }

    suspend fun deleteCallerRecord(phoneNumber: String) {
        _callerRisks.update { list -> list.filterNot { it.phoneNumber == phoneNumber } }
        syncIfSignedIn { deleteCallerRule(phoneNumber) }
    }

    suspend fun restoreQuarantinedItem(id: Long) {
        _scanHistory.update { list ->
            list.map { item ->
                if (item.id == id) {
                    item.copy(
                        isQuarantined = false,
                        protectionAction = ProtectionAction.ALLOWED,
                        userFeedback = "Marked legitimate by user"
                    )
                } else item
            }
        }
        val affectedSms = _smsInbox.value.filter { it.scanHistoryId == id }
        _smsInbox.update { list ->
            list.map { sms ->
                if (sms.scanHistoryId == id) {
                    sms.copy(isQuarantined = false, protectionAction = ProtectionAction.ALLOWED.name)
                } else sms
            }
        }
        onImageThreatRestore?.invoke(id)
        syncIfSignedIn { restoreQuarantinedScan(id) }
        affectedSms.forEach { sms -> syncIfSignedIn { restoreSmsMessage(sms.id) } }
    }

    suspend fun deleteHistoryItem(id: Long) {
        _scanHistory.update { list -> list.filterNot { it.id == id } }
        val removedSms = _smsInbox.value.filter { it.scanHistoryId == id }
        _smsInbox.update { list -> list.filterNot { it.scanHistoryId == id } }
        onImageThreatDeleteByScanId?.invoke(id)
        syncIfSignedIn { deleteScanRecord(id) }
        removedSms.forEach { sms -> syncIfSignedIn { deleteSmsMessage(sms.id) } }
    }

    suspend fun deleteSmsMessage(smsId: Long) {
        _smsInbox.update { list -> list.filterNot { it.id == smsId } }
        syncIfSignedIn { deleteSmsMessage(smsId) }
    }

    suspend fun clearAllHistory() {
        _scanHistory.value = emptyList()
        _smsInbox.value = emptyList()
        onImageThreatClearAll?.invoke()
        syncIfSignedIn { clearAllUserScans() }
    }

    suspend fun submitFeedback(id: Long, feedback: String) {
        _scanHistory.update { list ->
            list.map { if (it.id == id) it.copy(userFeedback = feedback) else it }
        }
        syncIfSignedIn { updateScanFeedback(id, feedback) }
    }

    suspend fun completeOnboarding() = settingsStore.setOnboardingCompleted(true)
    suspend fun setDarkTheme(enabled: Boolean) = settingsStore.setDarkTheme(enabled)
    suspend fun setModuleEnabled(module: String, enabled: Boolean) = settingsStore.setModuleEnabled(module, enabled)
    suspend fun setAutoQuarantine(enabled: Boolean) = settingsStore.setAutoQuarantine(enabled)
    suspend fun setAutoBlockConfirmedCalls(enabled: Boolean) = settingsStore.setAutoBlockConfirmedCalls(enabled)
    suspend fun setRedactSensitive(enabled: Boolean) = settingsStore.setRedactSensitive(enabled)
    suspend fun setSensitivityMode(mode: SensitivityMode) = settingsStore.setSensitivityMode(mode)
    fun saveOAuthVerifier(verifier: String) = settingsStore.saveOAuthVerifier(verifier)
    suspend fun revokeGmailAccess() = settingsStore.clearGmailSession()

    private suspend fun syncIfSignedIn(action: suspend CloudSyncRepository.() -> Result<Unit>) {
        val sync = cloudSyncProvider() ?: return
        if (!sync.isSignedIn()) return
        val result = sync.action()
        result.onFailure { err ->
            _cloudSyncError.value = err.localizedMessage ?: "Firebase sync failed"
        }
    }

    suspend fun completeGmailOAuth(clientId: String, code: String, redirectUri: String): Result<String> {
        val verifier = settingsStore.currentSettings.gmailOAuthCodeVerifier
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
            settingsStore.saveGmailSession(accessToken, email)
            email
        }
    }

    suspend fun fetchRecentGmailMessages(): Result<List<GmailMessageSummary>> {
        val token = settingsStore.currentSettings.gmailAccessToken
        if (token.isBlank()) return Result.failure(IllegalStateException("Gmail not connected"))
        val bearer = "Bearer $token"
        return runCatching {
            val listResp = NetworkClientFactory.gmailRestApi.listMessages(bearer, maxResults = 8)
            if (!listResp.isSuccessful) {
                if (listResp.code() == 401) settingsStore.clearGmailSession()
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
}
