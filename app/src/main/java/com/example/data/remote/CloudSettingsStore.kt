package com.example.data.remote

import com.example.domain.model.UserProtectionSettings
import com.example.domain.model.SensitivityMode
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

/**
 * In-memory reactive store for ShieldGuard protection settings, backed by Firebase Firestore
 * when the user is signed in with Google. Does NOT use Room, DataStore, or SharedPreferences.
 *
 * Gmail OAuth tokens & PKCE verifier remain strictly in memory for the current session.
 */
class CloudSettingsStore(
    private val cloudSyncProvider: () -> CloudSyncRepository?
) {
    private val _settings = MutableStateFlow(UserProtectionSettings())
    val settingsFlow: Flow<UserProtectionSettings> = _settings.asStateFlow()
    val currentSettings: UserProtectionSettings get() = _settings.value

    fun applyRemoteProfile(profile: CloudUserProfile?) {
        if (profile == null) return
        _settings.update { current -> profile.mergeInto(current) }
    }

    fun resetOnSignOut() {
        _settings.value = UserProtectionSettings()
    }

    private suspend fun updateAndSync(transform: (UserProtectionSettings) -> UserProtectionSettings) {
        var snapshot: UserProtectionSettings? = null
        _settings.update { current ->
            val updated = transform(current)
            snapshot = updated
            updated
        }
        val toSync = snapshot ?: return
        cloudSyncProvider()?.let { sync ->
            if (sync.isSignedIn()) {
                sync.syncUserProfile(toSync)
            }
        }
    }

    suspend fun setOnboardingCompleted(completed: Boolean) =
        updateAndSync { it.copy(onboardingCompleted = completed) }

    suspend fun setDarkTheme(enabled: Boolean) =
        updateAndSync { it.copy(darkThemeEnabled = enabled) }

    suspend fun setModuleEnabled(module: String, enabled: Boolean) = updateAndSync { current ->
        when (module) {
            "SMS" -> current.copy(smsGuardEnabled = enabled)
            "URL" -> current.copy(urlGuardEnabled = enabled)
            "EMAIL" -> current.copy(emailGuardEnabled = enabled)
            "CALL" -> current.copy(callGuardEnabled = enabled)
            else -> current
        }
    }

    suspend fun setAutoQuarantine(enabled: Boolean) =
        updateAndSync { it.copy(autoQuarantineEnabled = enabled) }

    suspend fun setAutoBlockConfirmedCalls(enabled: Boolean) =
        updateAndSync { it.copy(autoBlockConfirmedCalls = enabled) }

    suspend fun setRedactSensitive(enabled: Boolean) =
        updateAndSync { it.copy(redactSensitiveHistory = enabled) }

    suspend fun setSensitivityMode(mode: SensitivityMode) =
        updateAndSync { it.copy(sensitivityMode = mode) }

    suspend fun setAutoMediaScanEnabled(enabled: Boolean) =
        updateAndSync { it.copy(autoMediaScanEnabled = enabled) }

    suspend fun setExternalAiMediaConsent(consented: Boolean) =
        updateAndSync { it.copy(externalAiMediaConsent = consented) }

    suspend fun setLastGalleryScanMillis(timestampMillis: Long) =
        updateAndSync { it.copy(lastGalleryScanMillis = timestampMillis) }

    suspend fun setAutoImageThreatScanEnabled(enabled: Boolean) =
        updateAndSync { it.copy(autoImageThreatScanEnabled = enabled) }

    // Session-only Gmail OAuth state (tokens never persisted to Firestore or disk)
    fun saveOAuthVerifier(verifier: String) {
        _settings.update { it.copy(gmailOAuthCodeVerifier = verifier) }
    }

    suspend fun saveGmailSession(accessToken: String, email: String) {
        updateAndSync {
            it.copy(
                gmailAccessToken = accessToken,
                gmailAccountEmail = email
            )
        }
    }

    suspend fun clearGmailSession() {
        updateAndSync {
            it.copy(
                gmailAccessToken = "",
                gmailAccountEmail = "",
                gmailOAuthCodeVerifier = ""
            )
        }
    }
}
