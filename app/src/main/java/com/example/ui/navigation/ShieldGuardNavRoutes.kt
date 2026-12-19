package com.example.ui.navigation

object Routes {
    const val SPLASH = "splash"
    const val ONBOARDING = "onboarding"
    const val PRIVACY_PERMISSIONS = "privacy_permissions"
    const val DASHBOARD = "dashboard"
    const val MODULES_HUB = "modules_hub"
    const val SMS_PROTECTION = "sms_protection"
    const val URL_PROTECTION = "url_protection"
    const val EMAIL_PROTECTION = "email_protection"
    const val CALL_PROTECTION = "call_protection"
    const val TRANSCRIPT_ANALYSIS = "transcript_analysis"
    const val DETECTION_RESULT = "detection_result/{scanId}"
    const val SCAN_HISTORY = "scan_history"
    const val SECURITY_STATISTICS = "security_statistics"
    const val QUARANTINE = "quarantine"
    const val PROTECTION_SETTINGS = "protection_settings"
    const val PERMISSION_MANAGEMENT = "permission_management"
    const val ABOUT = "about"
    const val MEDIA_SECURITY = "media_security"
    const val GALLERY_SECURITY = "gallery_security"
    const val IMAGE_THREAT_SCANNER = "image_threat_scanner"

    fun detectionResult(scanId: Long) = "detection_result/$scanId"
}
