package com.example.ui

import android.util.Log
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.example.data.local.CallerRiskEntity
import com.example.data.local.SmsMessageEntity
import com.example.data.local.UserProtectionSettings
import com.example.data.remote.CloudCallerRule
import com.example.data.remote.CloudScanRecord
import com.example.data.remote.CloudSyncRepository
import com.example.data.repository.ShieldGuardRepository
import com.example.domain.model.AssessmentResult
import com.example.domain.model.CallerCheckInput
import com.example.domain.model.GmailMessageSummary
import com.example.domain.model.ModelMetricsSnapshot
import com.example.domain.model.SensitivityMode
import com.google.firebase.firestore.FirebaseFirestoreException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

sealed interface CloudUiState<out T> {
    data object Loading : CloudUiState<Nothing>
    data class Success<T>(val data: T) : CloudUiState<T>
    data class Error(val message: String) : CloudUiState<Nothing>
}

data class ShieldGuardUiState(
    val settings: UserProtectionSettings = UserProtectionSettings(),
    val history: List<AssessmentResult> = emptyList(),
    val quarantined: List<AssessmentResult> = emptyList(),
    val smsInbox: List<SmsMessageEntity> = emptyList(),
    val callerRisks: List<CallerRiskEntity> = emptyList(),
    val modelMetrics: List<ModelMetricsSnapshot> = emptyList(),
    val cloudSyncStatus: String = "Local Ready",
    val cloudSyncedCount: Int = 0,
    val cloudSyncError: String? = null
)

class ShieldGuardViewModel(
    private val repository: ShieldGuardRepository,
    private val cloudSync: CloudSyncRepository?,
    private val currentUserId: String
) : ViewModel() {

    val cloudScansState: StateFlow<CloudUiState<List<CloudScanRecord>>> =
        if (cloudSync == null) {
            flowOf(CloudUiState.Success(emptyList<CloudScanRecord>()))
        } else {
            cloudSync.observeScans(currentUserId)
                .map<List<CloudScanRecord>, CloudUiState<List<CloudScanRecord>>> { CloudUiState.Success(it) }
                .catch { error ->
                    val firestoreError = generateSequence(error) { it.cause }
                        .filterIsInstance<FirebaseFirestoreException>()
                        .firstOrNull()
                    if (firestoreError == null && error is CancellationException) throw error
                    val rootError = firestoreError ?: error
                    Log.w(TAG, "Error observing cloud scans", rootError)
                    emit(CloudUiState.Error(rootError.message ?: "Failed to sync cloud scan history"))
                }
        }.stateIn(
            scope = viewModelScope,
            started = SharingStarted.WhileSubscribed(5000L),
            initialValue = if (cloudSync == null) CloudUiState.Success(emptyList()) else CloudUiState.Loading
        )

    val cloudCallersState: StateFlow<CloudUiState<List<CloudCallerRule>>> =
        if (cloudSync == null) {
            flowOf(CloudUiState.Success(emptyList<CloudCallerRule>()))
        } else {
            cloudSync.observeCallers(currentUserId)
                .map<List<CloudCallerRule>, CloudUiState<List<CloudCallerRule>>> { CloudUiState.Success(it) }
                .catch { error ->
                    val firestoreError = generateSequence(error) { it.cause }
                        .filterIsInstance<FirebaseFirestoreException>()
                        .firstOrNull()
                    if (firestoreError == null && error is CancellationException) throw error
                    val rootError = firestoreError ?: error
                    Log.w(TAG, "Error observing cloud caller rules", rootError)
                    emit(CloudUiState.Error(rootError.message ?: "Failed to sync caller rules"))
                }
        }.stateIn(
            scope = viewModelScope,
            started = SharingStarted.WhileSubscribed(5000L),
            initialValue = if (cloudSync == null) CloudUiState.Success(emptyList()) else CloudUiState.Loading
        )

    private val localBundleFlow = combine(
        repository.settingsFlow,
        repository.scanHistoryFlow,
        repository.quarantinedFlow,
        repository.smsInboxFlow,
        repository.callerRisksFlow
    ) { settings, history, quarantined, smsInbox, callerRisks ->
        LocalBundle(settings, history, quarantined, smsInbox, callerRisks)
    }

    val uiState: StateFlow<ShieldGuardUiState> = combine(
        localBundleFlow,
        cloudScansState,
        cloudCallersState
    ) { local, cloudScans, cloudCallers ->
        val localIds = local.history.map { it.id }.toSet()
        val remoteOnlyScans = when (cloudScans) {
            is CloudUiState.Success -> cloudScans.data
                .map { it.toDomain() }
                .filter { it.id !in localIds }
            else -> emptyList()
        }
        val mergedHistory = (local.history + remoteOnlyScans)
            .sortedByDescending { it.timestampMillis }
        val mergedQuarantined = mergedHistory.filter { it.isQuarantined }

        val localPhones = local.callerRisks.map { it.phoneNumber }.toSet()
        val remoteOnlyCallers = when (cloudCallers) {
            is CloudUiState.Success -> cloudCallers.data
                .filter { it.phoneNumber !in localPhones }
                .map {
                    CallerRiskEntity(
                        phoneNumber = it.phoneNumber,
                        riskCategory = it.riskCategory,
                        lastScore = it.lastScore,
                        lastAction = it.lastAction,
                        stirShakenStatus = it.stirShakenStatus,
                        reportCount = it.reportCount,
                        isWhitelisted = it.whitelisted,
                        isBlacklisted = it.blacklisted,
                        lastReason = it.lastReason,
                        updatedAtMillis = it.updatedAt?.toDate()?.time ?: 0L
                    )
                }
            else -> emptyList()
        }

        val syncError = (cloudScans as? CloudUiState.Error)?.message
            ?: (cloudCallers as? CloudUiState.Error)?.message
        val syncedCount = (cloudScans as? CloudUiState.Success)?.data?.size ?: 0
        val syncStatus = when {
            cloudSync == null -> "Local Ready (Offline)"
            syncError != null -> "Sync Error"
            cloudScans is CloudUiState.Loading -> "Syncing..."
            else -> "Cloud Synced ($syncedCount)"
        }

        ShieldGuardUiState(
            settings = local.settings,
            history = mergedHistory,
            quarantined = mergedQuarantined,
            smsInbox = local.smsInbox,
            callerRisks = local.callerRisks + remoteOnlyCallers,
            modelMetrics = repository.modelMetrics,
            cloudSyncStatus = syncStatus,
            cloudSyncedCount = syncedCount,
            cloudSyncError = syncError
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000L),
        initialValue = ShieldGuardUiState(modelMetrics = repository.modelMetrics)
    )

    private val _activeResult = MutableStateFlow<AssessmentResult?>(null)
    val activeResult: StateFlow<AssessmentResult?> = _activeResult.asStateFlow()

    private val _gmailMessages = MutableStateFlow<List<GmailMessageSummary>>(emptyList())
    val gmailMessages: StateFlow<List<GmailMessageSummary>> = _gmailMessages.asStateFlow()

    private val _statusBanner = MutableStateFlow<String?>(null)
    val statusBanner: StateFlow<String?> = _statusBanner.asStateFlow()

    private val _isBusy = MutableStateFlow(false)
    val isBusy: StateFlow<Boolean> = _isBusy.asStateFlow()

    init {
        if (cloudSync != null) {
            viewModelScope.launch {
                val currentSettings = repository.settingsFlow.first()
                cloudSync.syncUserProfile(currentSettings).onFailure { err ->
                    _statusBanner.value = "Cloud profile sync warning: ${err.localizedMessage ?: "Retry later"}"
                }
            }
        }
        viewModelScope.launch {
            repository.cloudSyncError.collect { err ->
                if (!err.isNullOrBlank()) {
                    _statusBanner.value = "Cloud sync notice: $err"
                    repository.clearCloudSyncError()
                }
            }
        }
    }

    fun clearStatusBanner() {
        _statusBanner.value = null
    }

    fun selectResult(result: AssessmentResult) {
        _activeResult.value = result
    }

    fun loadResultById(id: Long) {
        viewModelScope.launch {
            _activeResult.value = repository.getAssessmentById(id)
                ?: uiState.value.history.firstOrNull { it.id == id }
        }
    }

    fun scanSms(sender: String, body: String, isDefaultSmsRole: Boolean, onDone: (AssessmentResult) -> Unit) {
        if (body.isBlank()) {
            _statusBanner.value = "Enter an SMS message body to analyze."
            return
        }
        viewModelScope.launch {
            _isBusy.value = true
            val res = repository.analyzeAndRecordSms(sender, body, isDefaultSmsRole)
            _activeResult.value = res
            _isBusy.value = false
            onDone(res)
        }
    }

    fun scanUrl(rawUrl: String, onDone: (AssessmentResult) -> Unit) {
        if (rawUrl.isBlank()) {
            _statusBanner.value = "Enter or paste a URL to inspect."
            return
        }
        viewModelScope.launch {
            _isBusy.value = true
            val res = repository.analyzeAndRecordUrl(rawUrl)
            _activeResult.value = res
            _isBusy.value = false
            onDone(res)
        }
    }

    suspend fun evaluateUrlSync(rawUrl: String): AssessmentResult {
        val res = repository.analyzeAndRecordUrl(rawUrl)
        _activeResult.value = res
        return res
    }

    fun scanEmail(sender: String, subject: String, body: String, onDone: (AssessmentResult) -> Unit) {
        if (subject.isBlank() && body.isBlank()) {
            _statusBanner.value = "Enter an email subject or body to analyze."
            return
        }
        viewModelScope.launch {
            _isBusy.value = true
            val res = repository.analyzeAndRecordEmail(sender, subject, body)
            _activeResult.value = res
            _isBusy.value = false
            onDone(res)
        }
    }

    fun scanTranscript(callerLabel: String, transcript: String, onDone: (AssessmentResult) -> Unit) {
        if (transcript.isBlank()) {
            _statusBanner.value = "Paste or share a call transcript first."
            return
        }
        viewModelScope.launch {
            _isBusy.value = true
            val res = repository.analyzeAndRecordTranscript(callerLabel, transcript)
            _activeResult.value = res
            _isBusy.value = false
            onDone(res)
        }
    }

    fun screenCallerCheck(number: String, isInContacts: Boolean, stirStatus: Int, onDone: (AssessmentResult) -> Unit) {
        if (number.isBlank()) {
            _statusBanner.value = "Enter a caller phone number to evaluate."
            return
        }
        viewModelScope.launch {
            _isBusy.value = true
            val res = repository.screenAndRecordCaller(
                CallerCheckInput(
                    phoneNumber = number,
                    isInContacts = isInContacts,
                    stirShakenStatus = stirStatus
                )
            )
            _activeResult.value = res
            _isBusy.value = false
            onDone(res)
        }
    }

    fun setCallerOverride(number: String, whitelist: Boolean, blacklist: Boolean) {
        viewModelScope.launch {
            repository.setCallerOverride(number, whitelist, blacklist)
            _statusBanner.value = if (blacklist) "Caller $number blocked." else "Caller $number trusted."
        }
    }

    fun deleteCallerRecord(number: String) {
        viewModelScope.launch { repository.deleteCallerRecord(number) }
    }

    fun restoreQuarantined(id: Long) {
        viewModelScope.launch {
            repository.restoreQuarantinedItem(id)
            _activeResult.value?.let {
                if (it.id == id) {
                    _activeResult.value = repository.getAssessmentById(id)
                }
            }
            _statusBanner.value = "Item restored and recorded as false-positive feedback."
        }
    }

    fun deleteHistoryItem(id: Long) {
        viewModelScope.launch {
            repository.deleteHistoryItem(id)
            _statusBanner.value = "Scan record deleted."
        }
    }

    fun deleteSmsItem(smsId: Long) {
        viewModelScope.launch {
            repository.deleteSmsMessage(smsId)
            _statusBanner.value = "SMS record removed."
        }
    }

    fun clearAllHistory() {
        viewModelScope.launch {
            repository.clearAllHistory()
            _statusBanner.value = "All scan history cleared from device and cloud."
        }
    }

    fun submitFeedback(id: Long, feedback: String) {
        viewModelScope.launch {
            repository.submitFeedback(id, feedback)
            _activeResult.value = repository.getAssessmentById(id)
            _statusBanner.value = "Feedback saved."
        }
    }

    fun completeOnboarding() {
        viewModelScope.launch { repository.completeOnboarding() }
    }

    fun setDarkTheme(enabled: Boolean) {
        viewModelScope.launch { repository.setDarkTheme(enabled) }
    }

    fun setModuleEnabled(module: String, enabled: Boolean) {
        viewModelScope.launch { repository.setModuleEnabled(module, enabled) }
    }

    fun setAutoQuarantine(enabled: Boolean) {
        viewModelScope.launch { repository.setAutoQuarantine(enabled) }
    }

    fun setAutoBlockCalls(enabled: Boolean) {
        viewModelScope.launch { repository.setAutoBlockConfirmedCalls(enabled) }
    }

    fun setRedactSensitive(enabled: Boolean) {
        viewModelScope.launch { repository.setRedactSensitive(enabled) }
    }

    fun setSensitivityMode(mode: SensitivityMode) {
        viewModelScope.launch { repository.setSensitivityMode(mode) }
    }

    fun updateBackendConfig(enabled: Boolean, url: String) {
        viewModelScope.launch {
            repository.updateBackendConfig(enabled, url)
            _statusBanner.value = "Backend configuration updated."
        }
    }

    fun testBackendConnection(url: String) {
        viewModelScope.launch {
            _isBusy.value = true
            val res = repository.checkBackendHealth(url)
            _isBusy.value = false
            _statusBanner.value = res.fold(
                onSuccess = { it },
                onFailure = { "Backend check failed: ${it.message}" }
            )
        }
    }

    fun saveOAuthVerifier(verifier: String) {
        viewModelScope.launch { repository.saveOAuthVerifier(verifier) }
    }

    fun completeGmailOAuth(clientId: String, code: String, redirectUri: String) {
        viewModelScope.launch {
            _isBusy.value = true
            val res = repository.completeGmailOAuth(clientId, code, redirectUri)
            _isBusy.value = false
            res.fold(
                onSuccess = { email ->
                    _statusBanner.value = "Connected Gmail: $email"
                    refreshGmailInbox()
                },
                onFailure = { err ->
                    _statusBanner.value = "Gmail connection failed: ${err.message}"
                }
            )
        }
    }

    fun refreshGmailInbox() {
        viewModelScope.launch {
            _isBusy.value = true
            val res = repository.fetchRecentGmailMessages()
            _isBusy.value = false
            res.fold(
                onSuccess = { msgs -> _gmailMessages.value = msgs },
                onFailure = { err -> _statusBanner.value = err.message ?: "Failed to fetch Gmail messages" }
            )
        }
    }

    fun revokeGmailAccess() {
        viewModelScope.launch {
            repository.revokeGmailAccess()
            _gmailMessages.value = emptyList()
            _statusBanner.value = "Gmail authorization revoked."
        }
    }

    private data class LocalBundle(
        val settings: UserProtectionSettings,
        val history: List<AssessmentResult>,
        val quarantined: List<AssessmentResult>,
        val smsInbox: List<SmsMessageEntity>,
        val callerRisks: List<CallerRiskEntity>
    )

    private companion object {
        const val TAG = "ShieldGuardVM"
    }
}
