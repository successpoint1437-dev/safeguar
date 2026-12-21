package com.example

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.os.Build
import androidx.work.Configuration
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import com.example.core.AntiCrashGuard
import com.example.core.FirebaseAvailability
import com.example.data.remote.CloudSettingsStore
import com.example.data.remote.CloudSyncRepository
import com.example.data.repository.ShieldGuardRepository
import com.example.engine.ProtectionEngine
import com.example.imagethreat.ImageThreatAnalysisEngine
import com.example.imagethreat.ImageThreatMlModel
import com.example.imagethreat.ImageThreatRepository
import com.example.media.UniversalMediaSecurityEngine
import com.example.ml.OnDeviceMlEngine
import com.example.services.NotificationHelper
import com.example.services.ProtectionMaintenanceWorker
import com.google.firebase.firestore.FirebaseFirestore
import java.util.concurrent.TimeUnit

class ShieldGuardApp : Application(), Configuration.Provider {
    val mlEngine: OnDeviceMlEngine by lazy { OnDeviceMlEngine.fromAssets(this) }
    val protectionEngine: ProtectionEngine by lazy { ProtectionEngine(mlEngine) }

    val firestore: FirebaseFirestore? by lazy {
        runCatching {
            FirebaseAvailability.safeFirestore(this, getString(R.string.firestore_database_id))
        }.getOrNull()
    }

    val cloudSyncRepository: CloudSyncRepository? by lazy {
        val db = firestore ?: return@lazy null
        val auth = FirebaseAvailability.safeAuth(this) ?: return@lazy null
        CloudSyncRepository(db, auth)
    }

    val settingsStore: CloudSettingsStore by lazy {
        CloudSettingsStore(cloudSyncProvider = { cloudSyncRepository })
    }

    val repository: ShieldGuardRepository by lazy {
        ShieldGuardRepository(
            mlEngine = mlEngine,
            protectionEngine = protectionEngine,
            settingsStore = settingsStore,
            cloudSyncProvider = { cloudSyncRepository }
        ).also { repo ->
            repo.bindImageThreatCallbacks(
                onRestoreByScanId = { scanId -> imageThreatRepository.restoreByScanHistoryId(scanId) },
                onDeleteByScanId = { scanId -> imageThreatRepository.deleteByScanHistoryId(scanId) },
                onClearAll = { imageThreatRepository.clearAll() }
            )
        }
    }

    val mediaSecurityEngine: UniversalMediaSecurityEngine by lazy {
        UniversalMediaSecurityEngine(
            context = this,
            mlEngine = mlEngine,
            protectionEngine = protectionEngine,
            settingsStore = settingsStore,
            shieldGuardRepository = repository,
            cloudSyncProvider = { cloudSyncRepository }
        )
    }

    val imageThreatEngine: ImageThreatAnalysisEngine by lazy {
        ImageThreatAnalysisEngine(ImageThreatMlModel.fromAssets(this))
    }

    val imageThreatRepository: ImageThreatRepository by lazy {
        ImageThreatRepository(
            context = this,
            engine = imageThreatEngine,
            shieldGuardRepository = repository,
            cloudSyncProvider = { cloudSyncRepository }
        )
    }

    fun clearSessionDataOnSignOut() {
        repository.resetOnSignOut()
        mediaSecurityEngine.resetOnSignOut()
        imageThreatRepository.resetOnSignOut()
    }

    override val workManagerConfiguration: Configuration
        get() = Configuration.Builder()
            .setMinimumLoggingLevel(android.util.Log.INFO)
            .build()

    override fun onCreate() {
        super.onCreate()
        AntiCrashGuard.install(this)
        runCatching { createNotificationChannels() }
            .onFailure { AntiCrashGuard.recordNonFatal(this, "notification_channels", it) }
        scheduleMaintenanceWork()
    }

    private fun createNotificationChannels() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val manager = getSystemService(NotificationManager::class.java) ?: return
            val channels = listOf(
                NotificationChannel(
                    NotificationHelper.CHANNEL_SMS,
                    getString(R.string.sms_notification_channel_name),
                    NotificationManager.IMPORTANCE_HIGH
                ).apply { description = "Alerts when incoming SMS messages are flagged as suspicious or quarantined." },
                NotificationChannel(
                    NotificationHelper.CHANNEL_CALL,
                    getString(R.string.call_notification_channel_name),
                    NotificationManager.IMPORTANCE_HIGH
                ).apply { description = "Caller-risk warnings from ShieldGuard Call Screening." },
                NotificationChannel(
                    NotificationHelper.CHANNEL_SECURITY,
                    getString(R.string.security_notification_channel_name),
                    NotificationManager.IMPORTANCE_DEFAULT
                ).apply { description = "Protection status and background maintenance updates." }
            )
            manager.createNotificationChannels(channels)
        }
    }

    private fun scheduleMaintenanceWork() {
        runCatching {
            val work = PeriodicWorkRequestBuilder<ProtectionMaintenanceWorker>(12, TimeUnit.HOURS)
                .build()
            WorkManager.getInstance(this).enqueueUniquePeriodicWork(
                "shieldguard_maintenance",
                ExistingPeriodicWorkPolicy.KEEP,
                work
            )
        }.onFailure {
            AntiCrashGuard.recordNonFatal(this, "schedule_maintenance_work", it)
        }
    }
}
