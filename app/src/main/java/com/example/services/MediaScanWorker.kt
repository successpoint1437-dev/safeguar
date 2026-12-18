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
import com.example.data.local.MediaScanQueueEntity
import com.example.domain.model.MediaRiskClassification
import com.example.domain.model.MediaSourceType
import com.example.media.GalleryAccessLevel
import com.example.media.GalleryMediaStoreHelper
import kotlinx.coroutines.flow.first
import java.util.concurrent.TimeUnit

/**
 * Deferred periodic WorkManager scanner for newly added accessible media.
 * Respects battery constraints, recovers interrupted IN_PROGRESS queue items,
 * and avoids duplicate scans via SHA-256 hashes.
 */
class MediaScanWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val app = applicationContext as? ShieldGuardApp ?: return Result.success()
        val settings = app.preferences.settingsFlow.first()
        if (!settings.autoMediaScanEnabled) return Result.success()
        if (GalleryMediaStoreHelper.checkGalleryAccessLevel(app) == GalleryAccessLevel.NONE) {
            return Result.success()
        }

        val queueDao = app.database.mediaScanQueueDao()
        val findingDao = app.database.mediaFindingDao()
        val mediaEngine = app.mediaSecurityEngine

        // Recover any items left IN_PROGRESS after an interrupted run
        queueDao.resetInProgressToQueued()

        // Discover newly added accessible images via MediaStore
        val accessible = GalleryMediaStoreHelper.queryAccessibleImages(app, maxItems = 150)
        val toEnqueue = accessible.mapNotNull { item ->
            val existingFinding = findingDao.findByUri(item.uri)
            if (existingFinding != null) null
            else MediaScanQueueEntity(
                contentUri = item.uri,
                fileName = item.displayName,
                mimeType = item.mimeType,
                sourceType = when {
                    item.isScreenshot -> MediaSourceType.SCREENSHOT.name
                    item.isWhatsAppMedia -> MediaSourceType.WHATSAPP_MEDIA.name
                    else -> MediaSourceType.GALLERY.name
                },
                isScreenshot = item.isScreenshot,
                status = "QUEUED",
                enqueuedAtMillis = System.currentTimeMillis()
            )
        }
        if (toEnqueue.isNotEmpty()) {
            queueDao.enqueueAll(toEnqueue)
        }

        val batch = queueDao.getPending(limit = MAX_ITEMS_PER_RUN)
        var dangerousFound = 0
        var lastThreatName = ""
        for (entry in batch) {
            if (isStopped) {
                queueDao.updateStatus(entry.contentUri, "QUEUED")
                return Result.retry()
            }
            if (entry.attempts >= 3) {
                queueDao.updateStatus(entry.contentUri, "FAILED")
                continue
            }
            queueDao.updateStatus(entry.contentUri, "IN_PROGRESS", attemptDelta = 1)
            runCatching {
                val res = mediaEngine.analyzeUri(
                    uri = Uri.parse(entry.contentUri),
                    sourceHint = enumValues<MediaSourceType>().firstOrNull { it.name == entry.sourceType },
                    isScreenshotHint = entry.isScreenshot,
                    forceRescan = false,
                    logToSharedHistory = true
                )
                queueDao.updateStatus(entry.contentUri, "DONE", hash = res.sha256Hash)
                if (res.classification == MediaRiskClassification.DANGEROUS) {
                    dangerousFound++
                    lastThreatName = res.fileName
                }
            }.onFailure {
                queueDao.updateStatus(entry.contentUri, if (entry.attempts + 1 >= 3) "FAILED" else "QUEUED")
            }
        }

        app.preferences.setLastGalleryScanMillis(System.currentTimeMillis())
        queueDao.clearCompleted()

        if (dangerousFound > 0) {
            NotificationHelper.showSecurityAlert(
                context = app,
                channelId = NotificationHelper.CHANNEL_SECURITY,
                notificationId = (System.currentTimeMillis() % 10000).toInt() + 2000,
                title = "ShieldGuard Media Threat Alert",
                body = "$dangerousFound high-risk item(s) detected in gallery (latest: $lastThreatName). Tap to review."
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
