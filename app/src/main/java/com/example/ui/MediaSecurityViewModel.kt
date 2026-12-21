package com.example.ui

import android.content.Context
import android.net.Uri
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.example.data.remote.CloudSettingsStore
import com.example.domain.model.GalleryDashboardStats
import com.example.domain.model.GalleryImageItem
import com.example.domain.model.GalleryScanProgress
import com.example.domain.model.MediaAssessmentResult
import com.example.domain.model.MediaReviewStatus
import com.example.domain.model.MediaRiskClassification
import com.example.domain.model.MediaSourceType
import com.example.media.GalleryMediaStoreHelper
import com.example.media.UniversalMediaSecurityEngine
import com.example.services.MediaScanWorker
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MediaSecurityViewModel(
    private val mediaEngine: UniversalMediaSecurityEngine,
    private val settingsStore: CloudSettingsStore
) : ViewModel() {

    val findings: StateFlow<List<MediaAssessmentResult>> = mediaEngine.findingsFlow.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = emptyList()
    )

    val pendingQueueCount: StateFlow<Int> = mediaEngine.pendingQueueCountFlow.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = 0
    )

    private val _selectedResult = MutableStateFlow<MediaAssessmentResult?>(null)
    val selectedResult: StateFlow<MediaAssessmentResult?> = _selectedResult.asStateFlow()

    private val _galleryItems = MutableStateFlow<List<GalleryImageItem>>(emptyList())
    val galleryItems: StateFlow<List<GalleryImageItem>> = _galleryItems.asStateFlow()

    private val _scanProgress = MutableStateFlow(GalleryScanProgress())
    val scanProgress: StateFlow<GalleryScanProgress> = _scanProgress.asStateFlow()

    private val _isAnalyzing = MutableStateFlow(false)
    val isAnalyzing: StateFlow<Boolean> = _isAnalyzing.asStateFlow()

    private val _bannerMessage = MutableStateFlow<String?>(null)
    val bannerMessage: StateFlow<String?> = _bannerMessage.asStateFlow()

    private val _autoMediaScanEnabled = MutableStateFlow(false)
    val autoMediaScanEnabled: StateFlow<Boolean> = _autoMediaScanEnabled.asStateFlow()

    private val _externalAiConsent = MutableStateFlow(false)
    val externalAiConsent: StateFlow<Boolean> = _externalAiConsent.asStateFlow()

    private val _lastGalleryScanMillis = MutableStateFlow(0L)
    val lastGalleryScanMillis: StateFlow<Long> = _lastGalleryScanMillis.asStateFlow()

    val dashboardStats: StateFlow<GalleryDashboardStats> = combine(
        _galleryItems,
        findings,
        _lastGalleryScanMillis
    ) { gallery, allFindings, lastScan ->
        val galleryUris = gallery.mapTo(HashSet()) { it.uri }
        val galleryFindings = if (galleryUris.isNotEmpty()) {
            allFindings.filter { it.contentUri in galleryUris || it.isScreenshot || it.sourceType == MediaSourceType.GALLERY }
        } else {
            allFindings.filter { it.isScreenshot || it.sourceType == MediaSourceType.GALLERY || it.sourceType == MediaSourceType.WHATSAPP_MEDIA }
        }
        val scannedCount = if (galleryUris.isNotEmpty()) {
            allFindings.count { it.contentUri in galleryUris }
        } else {
            galleryFindings.size
        }
        val pendingCount = (gallery.size - scannedCount).coerceAtLeast(0)
        GalleryDashboardStats(
            totalAccessible = gallery.size,
            totalScanned = scannedCount,
            pending = pendingCount,
            safeCount = allFindings.count { it.classification == MediaRiskClassification.SAFE },
            suspiciousCount = allFindings.count { it.classification == MediaRiskClassification.SUSPICIOUS },
            dangerousCount = allFindings.count { it.classification == MediaRiskClassification.DANGEROUS },
            unknownCount = allFindings.count { it.classification == MediaRiskClassification.UNKNOWN },
            lastScanMillis = lastScan
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = GalleryDashboardStats()
    )

    private var scanJob: Job? = null
    @Volatile
    private var isPausedFlag = false

    init {
        viewModelScope.launch {
            settingsStore.settingsFlow.collect { settings ->
                _autoMediaScanEnabled.value = settings.autoMediaScanEnabled
                _externalAiConsent.value = settings.externalAiMediaConsent
                _lastGalleryScanMillis.value = settings.lastGalleryScanMillis
            }
        }
    }

    fun selectResult(result: MediaAssessmentResult?) {
        _selectedResult.value = result
    }

    fun clearBanner() {
        _bannerMessage.value = null
    }

    fun analyzeUri(
        uri: Uri,
        sourceHint: MediaSourceType? = null,
        isScreenshotHint: Boolean = false,
        forceRescan: Boolean = false
    ) {
        viewModelScope.launch {
            _isAnalyzing.value = true
            runCatching {
                val res = mediaEngine.analyzeUri(
                    uri = uri,
                    sourceHint = sourceHint,
                    isScreenshotHint = isScreenshotHint,
                    forceRescan = forceRescan,
                    logToSharedHistory = true
                )
                _selectedResult.value = res
                _bannerMessage.value = if (res.fromCache) {
                    "Loaded cached scan: ${res.classification.label}"
                } else {
                    "Image scanned: ${res.classification.label}"
                }
            }.onFailure { err ->
                _bannerMessage.value = "Could not inspect file: ${err.localizedMessage ?: "unreadable URI"}"
            }
            _isAnalyzing.value = false
        }
    }

    fun analyzeMultipleUris(
        uris: List<Uri>,
        sourceHint: MediaSourceType? = null
    ) {
        if (uris.isEmpty()) return
        viewModelScope.launch {
            _isAnalyzing.value = true
            var lastResult: MediaAssessmentResult? = null
            var scanned = 0
            var flagged = 0
            for (uri in uris) {
                runCatching {
                    val res = mediaEngine.analyzeUri(
                        uri = uri,
                        sourceHint = sourceHint,
                        forceRescan = false,
                        logToSharedHistory = true
                    )
                    lastResult = res
                    scanned++
                    if (res.classification == MediaRiskClassification.SUSPICIOUS ||
                        res.classification == MediaRiskClassification.DANGEROUS
                    ) {
                        flagged++
                    }
                }
            }
            lastResult?.let { _selectedResult.value = it }
            _bannerMessage.value = "Analyzed $scanned of ${uris.size} image(s) • $flagged flagged."
            _isAnalyzing.value = false
        }
    }

    fun analyzeManualPayload(payload: String) {
        val trimmed = payload.trim()
        if (trimmed.isEmpty()) {
            _bannerMessage.value = "Paste a QR code payload, UPI string, URL, or message text first."
            return
        }
        viewModelScope.launch {
            _isAnalyzing.value = true
            runCatching {
                val res = mediaEngine.analyzeRawQrOrText(trimmed)
                _selectedResult.value = res
                _bannerMessage.value = "Analyzed payload: ${res.classification.label}"
            }.onFailure { err ->
                _bannerMessage.value = "Analysis error: ${err.localizedMessage ?: "unknown"}"
            }
            _isAnalyzing.value = false
        }
    }

    fun refreshGallery(context: Context) {
        viewModelScope.launch(Dispatchers.IO) {
            val items = GalleryMediaStoreHelper.queryAccessibleImages(
                context = context.applicationContext,
                screenshotsOnly = false,
                maxItems = 500
            )
            _galleryItems.value = items
        }
    }

    fun startGalleryScan(
        context: Context,
        screenshotsOnly: Boolean = false,
        newOnly: Boolean = false,
        forceRescan: Boolean = false
    ) {
        if (scanJob?.isActive == true) {
            _bannerMessage.value = "A gallery scan is already running."
            return
        }
        val appContext = context.applicationContext
        isPausedFlag = false
        scanJob = viewModelScope.launch {
            try {
                val discovered = withContext(Dispatchers.IO) {
                    GalleryMediaStoreHelper.queryAccessibleImages(
                        context = appContext,
                        screenshotsOnly = screenshotsOnly,
                        maxItems = 300
                    )
                }
                if (!screenshotsOnly) {
                    _galleryItems.value = discovered
                }

                val existingUris = findings.value.mapTo(HashSet()) { it.contentUri }
                val targets = if (newOnly) {
                    discovered.filter { it.uri !in existingUris }
                } else {
                    discovered
                }

                if (targets.isEmpty()) {
                    _bannerMessage.value = when {
                        discovered.isEmpty() -> "No accessible photos found under current permission."
                        newOnly -> "All ${discovered.size} accessible photos have already been scanned."
                        else -> "No matching images to scan."
                    }
                    _scanProgress.value = GalleryScanProgress(
                        isScanning = false,
                        lastCompletedMillis = System.currentTimeMillis()
                    )
                    return@launch
                }

                _scanProgress.value = GalleryScanProgress(
                    isScanning = true,
                    isPaused = false,
                    totalCount = targets.size,
                    scannedCount = 0,
                    currentFileName = "Inspecting image 1 of ${targets.size}"
                )

                var count = 0
                var flagged = 0
                for (item in targets) {
                    while (isPausedFlag) {
                        _scanProgress.value = _scanProgress.value.copy(isPaused = true)
                        delay(250)
                    }
                    _scanProgress.value = _scanProgress.value.copy(
                        isPaused = false,
                        scannedCount = count,
                        currentFileName = "Inspecting image ${count + 1} of ${targets.size}"
                    )
                    val source = when {
                        item.isScreenshot -> MediaSourceType.SCREENSHOT
                        item.isWhatsAppMedia -> MediaSourceType.WHATSAPP_MEDIA
                        else -> MediaSourceType.GALLERY
                    }
                    runCatching {
                        val res = mediaEngine.analyzeUri(
                            uri = Uri.parse(item.uri),
                            sourceHint = source,
                            isScreenshotHint = item.isScreenshot,
                            forceRescan = forceRescan,
                            logToSharedHistory = true
                        )
                        if (res.classification == MediaRiskClassification.SUSPICIOUS ||
                            res.classification == MediaRiskClassification.DANGEROUS
                        ) {
                            flagged++
                        }
                    }
                    count++
                }

                val finishedAt = System.currentTimeMillis()
                settingsStore.setLastGalleryScanMillis(finishedAt)
                _scanProgress.value = GalleryScanProgress(
                    isScanning = false,
                    isPaused = false,
                    totalCount = targets.size,
                    scannedCount = count,
                    currentFileName = "",
                    lastCompletedMillis = finishedAt
                )
                _bannerMessage.value = "Gallery scan finished: $count checked, $flagged dangerous/suspicious."
            } catch (_: CancellationException) {
                _scanProgress.value = _scanProgress.value.copy(isScanning = false, isPaused = false)
                _bannerMessage.value = "Gallery scan stopped."
            } catch (err: Exception) {
                _scanProgress.value = _scanProgress.value.copy(isScanning = false, isPaused = false)
                _bannerMessage.value = "Scan error: ${err.localizedMessage ?: "unexpected failure"}"
            }
        }
    }

    fun pauseScan() {
        isPausedFlag = true
        _scanProgress.value = _scanProgress.value.copy(isPaused = true)
    }

    fun resumeScan() {
        isPausedFlag = false
        _scanProgress.value = _scanProgress.value.copy(isPaused = false)
    }

    fun stopScan() {
        isPausedFlag = false
        scanJob?.cancel()
        scanJob = null
    }

    fun updateReviewStatus(id: Long, status: MediaReviewStatus) {
        viewModelScope.launch {
            mediaEngine.updateReviewStatus(id, status)
            _selectedResult.value?.let { current ->
                if (current.id == id) {
                    _selectedResult.value = current.copy(reviewStatus = status)
                }
            }
            _bannerMessage.value = "Updated status: ${status.label}"
        }
    }

    fun deleteFindingOnly(id: Long) {
        viewModelScope.launch {
            mediaEngine.deleteFinding(id)
            if (_selectedResult.value?.id == id) {
                _selectedResult.value = null
            }
            _bannerMessage.value = "Removed finding record (original image kept untouched)."
        }
    }

    fun onGalleryImageDeleted(context: Context, uriString: String) {
        viewModelScope.launch {
            mediaEngine.deleteFindingByUri(uriString)
            if (_selectedResult.value?.contentUri == uriString) {
                _selectedResult.value = null
            }
            refreshGallery(context)
            _bannerMessage.value = "Original image deleted and finding removed."
        }
    }

    fun clearMediaHistory() {
        viewModelScope.launch {
            mediaEngine.clearAllMediaHistory()
            _selectedResult.value = null
            _bannerMessage.value = "Cleared media security history from Firebase."
        }
    }

    fun setAutoMediaScan(context: Context, enabled: Boolean) {
        viewModelScope.launch {
            settingsStore.setAutoMediaScanEnabled(enabled)
            val appCtx = context.applicationContext
            if (enabled) {
                MediaScanWorker.schedulePeriodic(appCtx)
                MediaScanWorker.enqueueImmediateScan(appCtx)
                _bannerMessage.value = "Background media monitoring scheduled."
            } else {
                MediaScanWorker.cancelPeriodic(appCtx)
                _bannerMessage.value = "Background media monitoring disabled."
            }
        }
    }

    fun setExternalAiConsent(consented: Boolean) {
        viewModelScope.launch {
            settingsStore.setExternalAiMediaConsent(consented)
            _bannerMessage.value = if (consented) {
                "Optional redacted external analysis consent saved."
            } else {
                "Strictly on-device media analysis enforced."
            }
        }
    }

    override fun onCleared() {
        scanJob?.cancel()
        super.onCleared()
    }
}
