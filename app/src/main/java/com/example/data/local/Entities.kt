package com.example.data.local

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "scan_history")
data class ScanHistoryEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val module: String,
    val sourceLabel: String,
    val analyzedPreview: String,
    val predictionLabel: String,
    val calibratedScore: Double,
    val riskCategory: String,
    val protectionAction: String,
    val modelVersion: String,
    val modelAlgorithm: String,
    val indicatorsJoined: String,
    val recommendationsJoined: String,
    val timestampMillis: Long,
    val isQuarantined: Boolean,
    val userFeedback: String? = null
)

@Entity(tableName = "sms_messages")
data class SmsMessageEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val sender: String,
    val redactedBody: String,
    val riskCategory: String,
    val calibratedScore: Double,
    val protectionAction: String,
    val indicatorsJoined: String,
    val isQuarantined: Boolean,
    val receivedAtMillis: Long,
    val scanHistoryId: Long
)

@Entity(tableName = "caller_risks")
data class CallerRiskEntity(
    @PrimaryKey val phoneNumber: String,
    val riskCategory: String,
    val lastScore: Double,
    val lastAction: String,
    val stirShakenStatus: Int,
    val reportCount: Int,
    val isWhitelisted: Boolean,
    val isBlacklisted: Boolean,
    val lastReason: String,
    val updatedAtMillis: Long
)
