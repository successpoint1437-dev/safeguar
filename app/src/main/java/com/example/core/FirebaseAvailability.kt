package com.example.core

import android.annotation.SuppressLint
import android.content.Context
import android.util.Log
import com.google.firebase.FirebaseApp
import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.firestore.FirebaseFirestore

/**
 * Safely checks whether Firebase is configured and initialized before accessing
 * FirebaseAuth or FirebaseFirestore.
 *
 * When the APK is built without app/google-services.json (for example on CI),
 * FirebaseApp is not initialized automatically. Checking through this helper
 * prevents IllegalStateException crashes on launch and lets ShieldGuard fall
 * back cleanly to Local Protection Mode with all 5 on-device ML modules active.
 */
object FirebaseAvailability {
    private const val TAG = "FirebaseAvailability"

    fun isInitialized(context: Context): Boolean {
        return runCatching {
            val appContext = context.applicationContext
            if (FirebaseApp.getApps(appContext).isNotEmpty()) {
                true
            } else {
                FirebaseApp.initializeApp(appContext) != null
            }
        }.getOrElse { err ->
            Log.w(TAG, "Firebase not initialized (${err.javaClass.simpleName}); running in Local Protection Mode.")
            false
        }
    }

    fun safeAuth(context: Context): FirebaseAuth? {
        if (!isInitialized(context)) return null
        return runCatching { FirebaseAuth.getInstance() }.getOrElse { err ->
            Log.w(TAG, "FirebaseAuth unavailable: ${err.message}")
            null
        }
    }

    fun safeFirestore(context: Context, databaseId: String): FirebaseFirestore? {
        if (!isInitialized(context)) return null
        return runCatching { FirebaseFirestore.getInstance(databaseId) }.getOrElse { err ->
            Log.w(TAG, "FirebaseFirestore unavailable: ${err.message}")
            null
        }
    }

    @SuppressLint("DiscouragedApi")
    fun getDefaultWebClientId(context: Context): String? {
        val resId = context.resources.getIdentifier("default_web_client_id", "string", context.packageName)
        if (resId == 0) return null
        return runCatching {
            context.getString(resId).takeIf { it.isNotBlank() }
        }.getOrNull()
    }
}
