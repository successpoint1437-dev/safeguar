package com.example.services

import android.app.role.RoleManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import android.provider.Telephony
import com.example.ShieldGuardApp
import com.example.domain.model.RiskCategory
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

class SmsBroadcastReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        if (action != Telephony.Sms.Intents.SMS_DELIVER_ACTION &&
            action != Telephony.Sms.Intents.SMS_RECEIVED_ACTION
        ) {
            return
        }

        val isDefaultSms = isDefaultSmsApp(context)
        // Avoid double processing when acting as default SMS app (both SMS_DELIVER and SMS_RECEIVED fire)
        if (isDefaultSms && action == Telephony.Sms.Intents.SMS_RECEIVED_ACTION) {
            return
        }

        val messages = Telephony.Sms.Intents.getMessagesFromIntent(intent)
        if (messages.isNullOrEmpty()) return

        val sender = messages.firstOrNull()?.displayOriginatingAddress ?: "Unknown Sender"
        val fullBody = messages.joinToString(separator = "") { it.displayMessageBody ?: "" }
        if (fullBody.isBlank()) return

        val pendingResult = goAsync()
        val app = context.applicationContext as? ShieldGuardApp ?: run {
            pendingResult.finish()
            return
        }

        CoroutineScope(Dispatchers.IO).launch {
            try {
                val settings = app.repository.settingsFlow.first()
                if (!settings.smsGuardEnabled) return@launch
                val assessment = app.repository.analyzeAndRecordSms(
                    sender = sender,
                    body = fullBody,
                    isDefaultSmsRole = isDefaultSms
                )
                if (assessment.riskCategory != RiskCategory.LOWER_RISK) {
                    NotificationHelper.showThreatNotification(context, assessment)
                }
            } finally {
                pendingResult.finish()
            }
        }
    }

    companion object {
        fun isDefaultSmsApp(context: Context): Boolean {
            return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                val rm = context.getSystemService(RoleManager::class.java)
                rm?.isRoleHeld(RoleManager.ROLE_SMS) == true
            } else {
                Telephony.Sms.getDefaultSmsPackage(context) == context.packageName
            }
        }
    }
}
