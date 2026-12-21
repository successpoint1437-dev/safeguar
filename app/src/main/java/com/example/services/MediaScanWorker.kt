package com.example.services

import android.content.Context
import android.net.Uri
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.example.ShieldGuardApp
import com.example.domain.model.MediaRiskClassification
import com.example.domain.model.MediaScanQueueEntry
import com.example.domain.model.MediaSourceType
import com.example.media.GalleryAccessLevel
import com.example.media.GalleryMediaStoreHelper
import kotlinx.coroutines.flow.first
import java.util.concurrent.TimeUnit

class MediaScanWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val app = applicationContext as? ShieldGuardApp ?: return Result.success()
        val settings = app.settingsStore.settingsFlow.first()
        if (!settings.autoMediaScanEnabled) return Result.success()
        if (GalleryMediaStoreHelper.checkGalleryAccessLevel(app) == GalleryAccessLevel.NONE) {
            return Result.success()
        }

        val mediaEngine = app.mediaSecurityEngine
        mediaEngine.resetInProgressQueueToQueued()

        val accessible = GalleryMediaStoreHelper.queryAccessibleImages(app, maxItems = 150)
        val toEnqueue = accessible.mapNotNull { item ->
            if (mediaEngine.hasFindingForUri(item.uri)) null
            else MediaScanQueueEntry(
                contentUri = item.uri,
                fileName = item.displayName,
                mimeType = item.mimeType,
                sourceType = when {
                    item.isScreenshot -> MediaSourceType.SCREENSHOT.name
                    item.isWhatsAppMedia -> MediaSourceType.WHATSAPP_MEDIA.name
                    else -> MediaSourceType.GALLERY.name
                },
                isScreenshot = item.isScreenshot
            )
        }
        if (toEnqueue.isNotEmpty()) {
            mediaEngine.enqueueBatch(toEnqueue)
        }

        val batch = mediaEngine.getPendingBatch(limit = MAX_ITEMS_PER_RUN)
        var dangerousFound = 0
        for (entry in batch) {
            if (isStopped) {
                mediaEngine.updateQueueStatus(entry.contentUri, "QUEUED")
                return Result.retry()
            }
            if (entry.attempts >= 3) {
                mediaEngine.updateQueueStatus(entry.contentUri, "FAILED")
                continue
            }
            mediaEngine.updateQueueStatus(entry.contentUri, "IN_PROGRESS", attemptDelta = 1)
            runCatching {
                val res = mediaEngine.analyzeUri(
                    uri = Uri.parse(entry.contentUri),
                    sourceHint = enumValues<MediaSourceType>().firstOrNull { it.name == entry.sourceType },
                    isScreenshotHint = entry.isScreenshot,
                    forceRescan = false,
                    logToSharedHistory = true
                )
                mediaEngine.updateQueueStatus(entry.contentUri, "DONE", hash = res.sha256Hash)
                if (res.classification == MediaRiskClassification.DANGEROUS) {
                    dangerousFound++
                }
            }.onFailure {
                mediaEngine.updateQueueStatus(entry.contentUri, if (entry.attempts + 1 >= 3) "FAILED" else "QUEUED")
            }
        }

        app.settingsStore.setLastGalleryScanMillis(System.currentTimeMillis())
        mediaEngine.clearCompletedQueue()

        if (dangerousFound > 0) {
            NotificationHelper.showSecurityAlert(
                context = app,
                channelId = NotificationHelper.CHANNEL_SECURITY,
                notificationId = (System.currentTimeMillis() % 10000).toInt() + 2000,
                title = "ShieldGuard Media Threat Alert",
                body = "$dangerousFound high-risk image(s) detected in gallery. Tap to inspect."
            )
        }

        return Result.success()
    }

    companion object {
        private const val PERIODIC_WORK_NAME = "shieldguard_media_periodic_scan"
        private const val ONE_TIME_WORK_NAME = "shieldguard_media_onetime_scan"
        private const val MAX_ITEMS_PER_RUN = 15

        fun schedulePeriodic(context: Context) {
            val constraints = Constraints.Builder()
                .setRequiresBatteryNotLow(true)
                .build()
            val request = PeriodicWorkRequestBuilder<MediaScanWorker>(6, TimeUnit.HOURS)
                .setConstraints(constraints)
                .build()
            WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                PERIODIC_WORK_NAME,
                ExistingPeriodicWorkPolicy.UPDATE,
                request
            )
        }

        fun cancelPeriodic(context: Context) {
            WorkManager.getInstance(context).cancelUniqueWork(PERIODIC_WORK_NAME)
        }

        fun enqueueImmediateScan(context: Context) {
            val constraints = Constraints.Builder()
                .setRequiresBatteryNotLow(true)
                .build()
            val request = OneTimeWorkRequestBuilder<MediaScanWorker>()
                .setConstraints(constraints)
                .build()
            WorkManager.getInstance(context).enqueueUniqueWork(
                ONE_TIME_WORK_NAME,
                ExistingWorkPolicy.KEEP,
                request
            )
        }
    }
}
