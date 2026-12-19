package com.example.data.local

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.example.BuildConfig
import com.example.domain.model.SensitivityMode
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

private val Context.protectionDataStore: DataStore<Preferences> by preferencesDataStore(
    name = "shieldguard_settings"
)

data class UserProtectionSettings(
    val onboardingCompleted: Boolean = false,
    val darkThemeEnabled: Boolean = true,
    val smsGuardEnabled: Boolean = true,
    val urlGuardEnabled: Boolean = true,
    val emailGuardEnabled: Boolean = true,
    val callGuardEnabled: Boolean = true,
    val autoQuarantineEnabled: Boolean = true,
    val autoBlockConfirmedCalls: Boolean = false,
    val redactSensitiveHistory: Boolean = true,
    val sensitivityMode: SensitivityMode = SensitivityMode.BALANCED,
    val backendSyncEnabled: Boolean = false,
    val backendBaseUrl: String = BuildConfig.SHIELDGUARD_BACKEND_URL,
    val gmailAccessToken: String = "",
    val gmailAccountEmail: String = "",
    val gmailOAuthCodeVerifier: String = "",
    val autoMediaScanEnabled: Boolean = false,
    val externalAiMediaConsent: Boolean = false,
    val lastGalleryScanMillis: Long = 0L,
    val autoImageThreatScanEnabled: Boolean = false
)

class ProtectionPreferences(private val context: Context) {
    private object Keys {
        val ONBOARDING_COMPLETED = booleanPreferencesKey("onboarding_completed")
        val DARK_THEME = booleanPreferencesKey("dark_theme")
        val SMS_GUARD = booleanPreferencesKey("sms_guard_enabled")
        val URL_GUARD = booleanPreferencesKey("url_guard_enabled")
        val EMAIL_GUARD = booleanPreferencesKey("email_guard_enabled")
        val CALL_GUARD = booleanPreferencesKey("call_guard_enabled")
        val AUTO_QUARANTINE = booleanPreferencesKey("auto_quarantine")
        val AUTO_BLOCK_CALLS = booleanPreferencesKey("auto_block_calls")
        val REDACT_SENSITIVE = booleanPreferencesKey("redact_sensitive")
        val SENSITIVITY_MODE = stringPreferencesKey("sensitivity_mode")
        val BACKEND_SYNC = booleanPreferencesKey("backend_sync_enabled")
        val BACKEND_URL = stringPreferencesKey("backend_base_url")
        val GMAIL_TOKEN = stringPreferencesKey("gmail_access_token")
        val GMAIL_EMAIL = stringPreferencesKey("gmail_account_email")
        val GMAIL_VERIFIER = stringPreferencesKey("gmail_code_verifier")
        val AUTO_MEDIA_SCAN = booleanPreferencesKey("auto_media_scan_enabled")
        val EXTERNAL_AI_MEDIA_CONSENT = booleanPreferencesKey("external_ai_media_consent")
        val LAST_GALLERY_SCAN = longPreferencesKey("last_gallery_scan_millis")
        val AUTO_IMAGE_THREAT_SCAN = booleanPreferencesKey("auto_image_threat_scan_enabled")
    }

    private val defaultBackendUrl =
        if (BuildConfig.SHIELDGUARD_BACKEND_URL == "UNCONFIGURED") "" else BuildConfig.SHIELDGUARD_BACKEND_URL

    val settingsFlow: Flow<UserProtectionSettings> = context.protectionDataStore.data.map { prefs ->
        val modeName = prefs[Keys.SENSITIVITY_MODE] ?: SensitivityMode.BALANCED.name
        val sensitivity = runCatching { SensitivityMode.valueOf(modeName) }
            .getOrDefault(SensitivityMode.BALANCED)
        UserProtectionSettings(
            onboardingCompleted = prefs[Keys.ONBOARDING_COMPLETED] ?: false,
            darkThemeEnabled = prefs[Keys.DARK_THEME] ?: true,
            smsGuardEnabled = prefs[Keys.SMS_GUARD] ?: true,
            urlGuardEnabled = prefs[Keys.URL_GUARD] ?: true,
            emailGuardEnabled = prefs[Keys.EMAIL_GUARD] ?: true,
            callGuardEnabled = prefs[Keys.CALL_GUARD] ?: true,
            autoQuarantineEnabled = prefs[Keys.AUTO_QUARANTINE] ?: true,
            autoBlockConfirmedCalls = prefs[Keys.AUTO_BLOCK_CALLS] ?: false,
            redactSensitiveHistory = prefs[Keys.REDACT_SENSITIVE] ?: true,
            sensitivityMode = sensitivity,
            backendSyncEnabled = prefs[Keys.BACKEND_SYNC] ?: false,
            backendBaseUrl = prefs[Keys.BACKEND_URL] ?: defaultBackendUrl,
            gmailAccessToken = prefs[Keys.GMAIL_TOKEN] ?: "",
            gmailAccountEmail = prefs[Keys.GMAIL_EMAIL] ?: "",
            gmailOAuthCodeVerifier = prefs[Keys.GMAIL_VERIFIER] ?: "",
            autoMediaScanEnabled = prefs[Keys.AUTO_MEDIA_SCAN] ?: false,
            externalAiMediaConsent = prefs[Keys.EXTERNAL_AI_MEDIA_CONSENT] ?: false,
            lastGalleryScanMillis = prefs[Keys.LAST_GALLERY_SCAN] ?: 0L,
            autoImageThreatScanEnabled = prefs[Keys.AUTO_IMAGE_THREAT_SCAN] ?: false
        )
    }

    suspend fun setOnboardingCompleted(completed: Boolean) {
        context.protectionDataStore.edit { it[Keys.ONBOARDING_COMPLETED] = completed }
    }

    suspend fun setDarkTheme(enabled: Boolean) {
        context.protectionDataStore.edit { it[Keys.DARK_THEME] = enabled }
    }

    suspend fun setModuleEnabled(module: String, enabled: Boolean) {
        context.protectionDataStore.edit { prefs ->
            when (module) {
                "SMS" -> prefs[Keys.SMS_GUARD] = enabled
                "URL" -> prefs[Keys.URL_GUARD] = enabled
                "EMAIL" -> prefs[Keys.EMAIL_GUARD] = enabled
                "CALL" -> prefs[Keys.CALL_GUARD] = enabled
            }
        }
    }

    suspend fun setAutoQuarantine(enabled: Boolean) {
        context.protectionDataStore.edit { it[Keys.AUTO_QUARANTINE] = enabled }
    }

    suspend fun setAutoBlockConfirmedCalls(enabled: Boolean) {
        context.protectionDataStore.edit { it[Keys.AUTO_BLOCK_CALLS] = enabled }
    }

    suspend fun setRedactSensitive(enabled: Boolean) {
        context.protectionDataStore.edit { it[Keys.REDACT_SENSITIVE] = enabled }
    }

    suspend fun setSensitivityMode(mode: SensitivityMode) {
        context.protectionDataStore.edit { it[Keys.SENSITIVITY_MODE] = mode.name }
    }

    suspend fun updateBackendConfig(enabled: Boolean, baseUrl: String) {
        context.protectionDataStore.edit {
            it[Keys.BACKEND_SYNC] = enabled
            it[Keys.BACKEND_URL] = baseUrl.trim()
        }
    }

    suspend fun saveOAuthVerifier(verifier: String) {
        context.protectionDataStore.edit { it[Keys.GMAIL_VERIFIER] = verifier }
    }

    suspend fun saveGmailSession(token: String, email: String) {
        context.protectionDataStore.edit {
            it[Keys.GMAIL_TOKEN] = token
            it[Keys.GMAIL_EMAIL] = email
            it[Keys.GMAIL_VERIFIER] = ""
        }
    }

    suspend fun clearGmailSession() {
        context.protectionDataStore.edit {
            it.remove(Keys.GMAIL_TOKEN)
            it.remove(Keys.GMAIL_EMAIL)
            it.remove(Keys.GMAIL_VERIFIER)
        }
    }

    suspend fun setAutoMediaScanEnabled(enabled: Boolean) {
        context.protectionDataStore.edit { it[Keys.AUTO_MEDIA_SCAN] = enabled }
    }

    suspend fun setExternalAiMediaConsent(consented: Boolean) {
        context.protectionDataStore.edit { it[Keys.EXTERNAL_AI_MEDIA_CONSENT] = consented }
    }

    suspend fun setLastGalleryScanMillis(timestampMillis: Long) {
        context.protectionDataStore.edit { it[Keys.LAST_GALLERY_SCAN] = timestampMillis }
    }

    suspend fun setAutoImageThreatScanEnabled(enabled: Boolean) {
        context.protectionDataStore.edit { it[Keys.AUTO_IMAGE_THREAT_SCAN] = enabled }
    }
}
