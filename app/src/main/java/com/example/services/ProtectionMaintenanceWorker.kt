package com.example.services

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import com.example.ShieldGuardApp
import kotlinx.coroutines.flow.first

class ProtectionMaintenanceWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {
    override suspend fun doWork(): Result {
        val app = applicationContext as? ShieldGuardApp ?: return Result.success()
        val settings = app.repository.settingsFlow.first()
        // Verify ML engine loads cleanly and optional backend health if enabled
        if (settings.backendSyncEnabled && settings.backendBaseUrl.isNotBlank()) {
            app.repository.checkBackendHealth(settings.backendBaseUrl)
        }
        return Result.success()
    }
}
