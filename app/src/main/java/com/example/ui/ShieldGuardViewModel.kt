package com.example.ui

import android.util.Log
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.example.data.remote.CloudCallerRule
import com.example.data.remote.CloudScanRecord
import com.example.data.remote.CloudSettingsStore
import com.example.data.remote.CloudSyncRepository
import com.example.data.repository.ShieldGuardRepository
import com.example.domain.model.AssessmentResult
import com.example.domain.model.CallerCheckInput
import com.example.domain.model.CallerRiskRecord
import com.example.domain.model.GmailMessageSummary
import com.example.domain.model.ModelMetricsSnapshot
import com.example.domain.model.SensitivityMode
import com.example.domain.model.SmsMessageRecord
import com.example.domain.model.UserProtectionSettings
import com.example.imagethreat.ImageThreatRepository
import com.example.media.UniversalMediaSecurityEngine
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
    val smsInbox: List<SmsMessageRecord> = emptyList(),
    val callerRisks: List<CallerRiskRecord> = emptyList(),
    val modelMetrics: List<ModelMetricsSnapshot> = emptyList(),
    val cloudSyncStatus: String = "Connecting...",
    val cloudSyncedCount: Int = 0,
    val cloudSyncError: String? = null
)

class ShieldGuardViewModel(
    private val repository: ShieldGuardRepository,
    private val cloudSync: CloudSyncRepository?,
    private val currentUserId: String,
    private val settingsStore: CloudSettingsStore? = null,
    private val mediaSecurityEngine: UniversalMediaSecurityEngine? = null,
    private val imageThreatRepository: ImageThreatRepository? = null
) : ViewModel() {

    val cloudScansState: StateFlow<CloudUiState<List<CloudScanRecord>>> =
        if (cloudSync == null) {
            flowOf(CloudUiState.Success(emptyList<CloudScanRecord>()))
        } else {
            cloudSync.observeScans(currentUserId)
                .map<List<CloudScanRecord>, CloudUiState<List<CloudScanRecord>>> { CloudUiState.Success(it) }
                .catch { error ->
                    handleFlowError("cloud scans", error)?.let { emit(it) }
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
                    handleFlowError("caller rules", error)?.let { emit(it) }
                }
        }.stateIn(
            scope = viewModelScope,
            started = SharingStarted.WhileSubscribed(5000L),
            initialValue = if (cloudSync == null) CloudUiState.Success(emptyList()) else CloudUiState.Loading
        )

    private val repoBundleFlow = combine(
        repository.settingsFlow,
        repository.scanHistoryFlow,
        repository.quarantinedFlow,
        repository.smsInboxFlow,
        repository.callerRisksFlow
    ) { settings, history, quarantined, smsInbox, callerRisks ->
        RepoBundle(settings, history, quarantined, smsInbox, callerRisks)
    }

    val uiState: StateFlow<ShieldGuardUiState> = combine(
        repoBundleFlow,
        cloudScansState,
        cloudCallersState
    ) { bundle, cloudScans, cloudCallers ->
        val syncError = (cloudScans as? CloudUiState.Error)?.message
            ?: (cloudCallers as? CloudUiState.Error)?.message
        val syncedCount = (cloudScans as? CloudUiState.Success)?.data?.size ?: bundle.history.size
        val syncStatus = when {
            cloudSync == null -> "Firebase Unavailable (Session Only)"
            syncError != null -> "Sync Error"
            cloudScans is CloudUiState.Loading -> "Syncing with Firebase..."
            else -> "Firebase Synced ($syncedCount)"
        }

        ShieldGuardUiState(
            settings = bundle.settings,
            history = bundle.history,
            quarantined = bundle.quarantined,
            smsInbox = bundle.smsInbox,
            callerRisks = bundle.callerRisks,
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
        if (cloudSync != null && cloudSync.isSignedIn()) {
            // Ensure profile doc exists & hydrate all collections from Firestore in real time
            viewModelScope.launch {
                val currentSettings = repository.settingsFlow.first()
                cloudSync.syncUserProfile(currentSettings).onFailure { err ->
                    _statusBanner.value = "Firebase profile sync notice: ${err.localizedMessage ?: "Retry later"}"
                }
            }
            viewModelScope.launch {
                cloudSync.observeUserProfile(currentUserId)
                    .catch { err -> Log.w(TAG, "Profile observer error", err) }
                    .collect { profile -> settingsStore?.applyRemoteProfile(profile) }
            }
            viewModelScope.launch {
                cloudSync.observeScans(currentUserId)
                    .catch { err -> Log.w(TAG, "Scans observer error", err) }
                    .collect { rows -> repository.applyRemoteScans(rows.map { it.toDomain() }) }
            }
            viewModelScope.launch {
                cloudSync.observeSmsMessages(currentUserId)
                    .catch { err -> Log.w(TAG, "SMS observer error", err) }
                    .collect { rows -> repository.applyRemoteSms(rows.map { it.toRecord() }) }
            }
            viewModelScope.launch {
                cloudSync.observeCallers(currentUserId)
                    .catch { err -> Log.w(TAG, "Callers observer error", err) }
                    .collect { rows -> repository.applyRemoteCallers(rows.map { it.toRecord() }) }
            }
            if (mediaSecurityEngine != null) {
                viewModelScope.launch {
                    cloudSync.observeMediaFindings(currentUserId)
                        .catch { err -> Log.w(TAG, "Media findings observer error", err) }
                        .collect { rows -> mediaSecurityEngine.applyRemoteFindings(rows.map { it.toDomain() }) }
                }
            }
            if (imageThreatRepository != null) {
                viewModelScope.launch {
                    cloudSync.observeImageThreatReports(currentUserId)
                        .catch { err -> Log.w(TAG, "Image threat observer error", err) }
                        .collect { rows -> imageThreatRepository.applyRemoteReports(rows.map { it.toDomain() }) }
                }
            }
        }
        viewModelScope.launch {
            repository.cloudSyncError.collect { err ->
                if (!err.isNullOrBlank()) {
                    _statusBanner.value = "Firebase sync notice: $err"
                    repository.clearCloudSyncError()
                }
            }
        }
    }

    private fun handleFlowError(label: String, error: Throwable): CloudUiState.Error? {
        val firestoreError = generateSequence(error) { it.cause }
            .filterIsInstance<FirebaseFirestoreException>()
            .firstOrNull()
        if (firestoreError == null && error is CancellationException) throw error
        val rootError = firestoreError ?: error
        Log.w(TAG, "Error observing $label", rootError)
        return CloudUiState.Error(rootError.message ?: "Failed to sync $label")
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
            _statusBanner.value = "Scan record deleted from Firebase."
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
            _statusBanner.value = "All scan history cleared from Firebase."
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

    fun saveOAuthVerifier(verifier: String) {
        repository.saveOAuthVerifier(verifier)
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

    private data class RepoBundle(
        val settings: UserProtectionSettings,
        val history: List<AssessmentResult>,
        val quarantined: List<AssessmentResult>,
        val smsInbox: List<SmsMessageRecord>,
        val callerRisks: List<CallerRiskRecord>
    )

    private companion object {
        const val TAG = "ShieldGuardVM"
    }
}
