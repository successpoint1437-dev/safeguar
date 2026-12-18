package com.example.services

import android.os.Build
import android.telecom.Call
import android.telecom.CallScreeningService
import android.telecom.Connection
import com.example.ShieldGuardApp
import com.example.domain.model.CallerCheckInput
import com.example.domain.model.ProtectionAction
import com.example.domain.model.RiskCategory
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

class ShieldCallScreeningService : CallScreeningService() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onScreenCall(callDetails: Call.Details) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
            callDetails.callDirection != Call.Details.DIRECTION_INCOMING
        ) {
            respondToCall(callDetails, CallResponse.Builder().build())
            return
        }

        val phoneNumber = callDetails.handle?.schemeSpecificPart ?: "Private Number"
        val stirStatus = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            when (callDetails.callerNumberVerificationStatus) {
                Connection.VERIFICATION_STATUS_PASSED -> 1
                Connection.VERIFICATION_STATUS_FAILED -> 0
                else -> -1
            }
        } else {
            -1
        }

        val app = applicationContext as? ShieldGuardApp
        if (app == null) {
            respondToCall(callDetails, CallResponse.Builder().build())
            return
        }

        serviceScope.launch {
            val settings = app.repository.settingsFlow.first()
            if (!settings.callGuardEnabled) {
                respondToCall(callDetails, CallResponse.Builder().build())
                return@launch
            }

            val assessment = app.repository.screenAndRecordCaller(
                CallerCheckInput(
                    phoneNumber = phoneNumber,
                    isInContacts = false, // CallScreeningService is invoked for numbers outside contacts
                    stirShakenStatus = stirStatus
                )
            )

            val response = when (assessment.protectionAction) {
                ProtectionAction.BLOCKED -> CallResponse.Builder()
                    .setDisallowCall(true)
                    .setRejectCall(true)
                    .setSkipNotification(false)
                    .build()
                ProtectionAction.WARNED -> {
                    if (assessment.riskCategory == RiskCategory.HIGH_RISK) {
                        CallResponse.Builder()
                            .setDisallowCall(false)
                            .setSilenceCall(false)
                            .build()
                    } else {
                        CallResponse.Builder().build()
                    }
                }
                else -> CallResponse.Builder().build()
            }

            if (assessment.riskCategory != RiskCategory.LOWER_RISK) {
                NotificationHelper.showThreatNotification(applicationContext, assessment)
            }
            respondToCall(callDetails, response)
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        serviceScope.cancel()
    }
}
