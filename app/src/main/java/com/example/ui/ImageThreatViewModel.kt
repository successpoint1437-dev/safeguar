package com.example.ui

import android.content.Context
import android.net.Uri
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.example.data.remote.CloudSettingsStore
import com.example.domain.model.UserProtectionSettings
import com.example.imagethreat.ImageRiskLevel
import com.example.imagethreat.ImageScanProgress
import com.example.imagethreat.ImageScanSourceMode
import com.example.imagethreat.ImageThreatMonitorWorker
import com.example.imagethreat.ImageThreatPreDownloadHelper
import com.example.imagethreat.ImageThreatReport
import com.example.imagethreat.ImageThreatRepository
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import java.io.File

data class ImageThreatUiState(
    val reports: List<ImageThreatReport> = emptyList(),
    val autoScanEnabled: Boolean = false,
    val isScanning: Boolean = false,
    val scanProgress: ImageScanProgress? = null,
    val selectedReport: ImageThreatReport? = null,
    val errorMessage: String? = null
) {
    val scannedCount: Int get() = reports.size
    val threatsDetectedCount: Int
        get() = reports.count {
            it.riskLevel == ImageRiskLevel.HIGH_RISK ||
                it.riskLevel == ImageRiskLevel.MEDIUM_RISK ||
                it.riskLevel == ImageRiskLevel.INCONCLUSIVE
        }
    val highRiskCount: Int get() = reports.count { it.riskLevel == ImageRiskLevel.HIGH_RISK }
    val quarantinedCount: Int get() = reports.count { it.isQuarantined }
}

data class PreDownloadScanDialogState(
    val isDownloadingAndScanning: Boolean = false,
    val progressText: String = "",
    val staged: ImageThreatPreDownloadHelper.StagedDownload? = null,
    val report: ImageThreatReport? = null,
    val errorMessage: String? = null
)

class ImageThreatViewModel(
    private val repository: ImageThreatRepository,
    private val settingsStore: CloudSettingsStore
) : ViewModel() {

    private val _isScanning = MutableStateFlow(false)
    private val _scanProgress = MutableStateFlow<ImageScanProgress?>(null)
    private val _selectedReportId = MutableStateFlow<Long?>(null)
    private val _errorMessage = MutableStateFlow<String?>(null)
    private val _bannerMessage = MutableStateFlow<String?>(null)
    val bannerMessage: StateFlow<String?> = _bannerMessage.asStateFlow()

    private val _preDownloadState = MutableStateFlow<PreDownloadScanDialogState?>(null)
    val preDownloadState: StateFlow<PreDownloadScanDialogState?> = _preDownloadState.asStateFlow()

    val uiState: StateFlow<ImageThreatUiState> = combine(
        repository.reportsFlow,
        settingsStore.settingsFlow,
        _isScanning,
        _scanProgress,
        _selectedReportId,
        _errorMessage
    ) { values ->
        @Suppress("UNCHECKED_CAST")
        val reports = values[0] as List<ImageThreatReport>
        val settings = values[1] as UserProtectionSettings
        val scanning = values[2] as Boolean
        val progress = values[3] as ImageScanProgress?
        val selectedId = values[4] as Long?
        val err = values[5] as String?
        val selected = if (selectedId != null) reports.firstOrNull { it.id == selectedId } else null
        ImageThreatUiState(
            reports = reports,
            autoScanEnabled = settings.autoImageThreatScanEnabled,
            isScanning = scanning,
            scanProgress = progress,
            selectedReport = selected,
            errorMessage = err
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = ImageThreatUiState()
    )

    fun clearBanner() {
        _bannerMessage.value = null
    }

    fun selectReport(report: ImageThreatReport?) {
        _selectedReportId.value = report?.id
    }

    fun loadReportById(id: Long) {
        viewModelScope.launch {
            val found = repository.getReportById(id)
            if (found != null) {
                _selectedReportId.value = found.id
            }
        }
    }

    fun scanUri(uri: Uri, sourceMode: ImageScanSourceMode) {
        viewModelScope.launch {
            _isScanning.value = true
            _errorMessage.value = null
            _scanProgress.value = ImageScanProgress(1, 8, "Reading isolated file stream", 0.08f)

            val result = repository.scanUri(
                uri = uri,
                sourceMode = sourceMode,
                notifyIfRisky = sourceMode != ImageScanSourceMode.MANUAL_DEEP_SCAN,
                onProgress = { p -> _scanProgress.value = p }
            )
            delay(180)
            _isScanning.value = false
            _scanProgress.value = null

            result.onSuccess { report ->
                _selectedReportId.value = report.id
                _bannerMessage.value = "${report.riskLevel.label}: ${report.sourceMode.badge}"
            }.onFailure { err ->
                _errorMessage.value = err.localizedMessage ?: "Failed to scan selected file."
            }
        }
    }

    /**
     * Scans a photo captured directly through the device camera, then removes the temporary
     * capture file from app cache so no raw photo lingers on disk.
     */
    fun scanCameraCapture(uri: Uri, tempFile: File) {
        viewModelScope.launch {
            _isScanning.value = true
            _errorMessage.value = null
            _scanProgress.value = ImageScanProgress(1, 8, "Analyzing camera capture in isolated buffer", 0.08f)
            try {
                val result = repository.scanUri(
                    uri = uri,
                    sourceMode = ImageScanSourceMode.CAMERA_CAPTURE,
                    notifyIfRisky = true,
                    onProgress = { p -> _scanProgress.value = p }
                )
                delay(180)
                result.onSuccess { report ->
                    _selectedReportId.value = report.id
                    _bannerMessage.value = "Camera Scan: ${report.riskLevel.label}"
                }.onFailure { err ->
                    _errorMessage.value = err.localizedMessage ?: "Failed to analyze captured photo."
                }
            } finally {
                _isScanning.value = false
                _scanProgress.value = null
                runCatching { if (tempFile.exists()) tempFile.delete() }
            }
        }
    }

    fun showScanError(message: String) {
        _errorMessage.value = message
    }

    fun scanAccessibleMediaNow() {
        viewModelScope.launch {
            _isScanning.value = true
            _errorMessage.value = null
            _scanProgress.value = ImageScanProgress(1, 8, "Querying accessible MediaStore images", 0.1f)
            val count = repository.scanMediaStoreRecent(limit = 15)
            _isScanning.value = false
            _scanProgress.value = null
            _bannerMessage.value = if (count > 0) {
                "Scanned $count accessible gallery image(s)."
            } else {
                "No accessible MediaStore images found. Grant photo access or use Manual Deep Scan."
            }
        }
    }

    fun setAutoMonitoring(context: Context, enabled: Boolean) {
        viewModelScope.launch {
            settingsStore.setAutoImageThreatScanEnabled(enabled)
            if (enabled) {
                ImageThreatMonitorWorker.schedule(context)
                _bannerMessage.value = "Post-download MediaStore monitoring enabled."
            } else {
                ImageThreatMonitorWorker.cancel(context)
                _bannerMessage.value = "Automatic MediaStore monitoring paused."
            }
        }
    }

    fun toggleQuarantine(report: ImageThreatReport) {
        viewModelScope.launch {
            val next = !report.isQuarantined
            repository.setQuarantined(
                reportId = report.id,
                quarantined = next,
                reason = if (next) "${report.riskLevel.label}: ${report.summary}" else null
            )
            _bannerMessage.value = if (next) {
                "Quarantined scan report for safe review."
            } else {
                "Restored scan report from quarantine."
            }
        }
    }

    fun acknowledgeWarning(reportId: Long) {
        viewModelScope.launch {
            repository.acknowledgeWarning(reportId)
            _bannerMessage.value = "Warning acknowledged — details unlocked."
        }
    }

    fun deleteReportRecord(reportId: Long, fileAlsoDeleted: Boolean = false) {
        viewModelScope.launch {
            repository.deleteReportOnly(reportId)
            if (_selectedReportId.value == reportId) _selectedReportId.value = null
            _bannerMessage.value = if (fileAlsoDeleted) {
                "File deleted (user confirmed) and report removed from Firebase."
            } else {
                "Scan report removed from Firebase. Original personal file kept untouched."
            }
        }
    }

    fun interceptBrowserDownload(
        context: Context,
        url: String,
        contentDisposition: String?,
        mimeType: String?
    ) {
        viewModelScope.launch {
            _preDownloadState.value = PreDownloadScanDialogState(
                isDownloadingAndScanning = true,
                progressText = "Staging download in isolated cache before saving…"
            )
            val stagedRes = ImageThreatPreDownloadHelper.downloadToIsolatedCache(
                context = context,
                url = url,
                contentDisposition = contentDisposition,
                mimeType = mimeType
            )
            stagedRes.onFailure { err ->
                _preDownloadState.value = PreDownloadScanDialogState(
                    isDownloadingAndScanning = false,
                    errorMessage = err.localizedMessage ?: "Pre-download staging failed."
                )
            }.onSuccess { staged ->
                _preDownloadState.value = PreDownloadScanDialogState(
                    isDownloadingAndScanning = true,
                    progressText = "Running 8-stage threat & steganography scan…"
                )
                val scanRes = repository.scanFileBuffer(
                    file = staged.tempFile,
                    displayName = staged.fileName,
                    declaredMime = staged.mimeType,
                    sourceMode = ImageScanSourceMode.IN_APP_BROWSER_PRE_DOWNLOAD,
                    notifyIfRisky = true
                )
                scanRes.onSuccess { report ->
                    _preDownloadState.value = PreDownloadScanDialogState(
                        isDownloadingAndScanning = false,
                        staged = staged,
                        report = report
                    )
                }.onFailure { err ->
                    runCatching { staged.tempFile.delete() }
                    _preDownloadState.value = PreDownloadScanDialogState(
                        isDownloadingAndScanning = false,
                        errorMessage = err.localizedMessage ?: "Unable to analyze staged download."
                    )
                }
            }
        }
    }

    fun discardPreDownload() {
        val current = _preDownloadState.value
        current?.staged?.tempFile?.let { runCatching { it.delete() } }
        _preDownloadState.value = null
        _bannerMessage.value = "Download blocked and isolated copy discarded."
    }

    fun quarantinePreDownloadAndDiscardFile() {
        val current = _preDownloadState.value
        val report = current?.report
        current?.staged?.tempFile?.let { runCatching { it.delete() } }
        _preDownloadState.value = null
        if (report != null) {
            viewModelScope.launch {
                repository.setQuarantined(
                    reportId = report.id,
                    quarantined = true,
                    reason = "Pre-download blocked: ${report.summary}"
                )
                _selectedReportId.value = report.id
                _bannerMessage.value = "Download blocked and quarantined in Image Threat Scanner."
            }
        }
    }

    fun savePreDownloadAfterReview() {
        val current = _preDownloadState.value ?: return
        val staged = current.staged ?: return
        viewModelScope.launch {
            val saved = repository.saveVerifiedDownloadToPublicStorage(
                tempFile = staged.tempFile,
                displayName = staged.fileName,
                mimeType = staged.mimeType
            )
            runCatching { staged.tempFile.delete() }
            _preDownloadState.value = null
            saved.onSuccess {
                _bannerMessage.value = "Saved to Downloads/ShieldGuard after review."
            }.onFailure { err ->
                _bannerMessage.value = "Save failed: ${err.localizedMessage}"
            }
        }
    }
}
