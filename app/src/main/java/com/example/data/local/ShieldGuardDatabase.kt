package com.example.data.local

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

@Database(
    entities = [
        ScanHistoryEntity::class,
        SmsMessageEntity::class,
        CallerRiskEntity::class,
        MediaFindingEntity::class,
        MediaScanQueueEntity::class,
        ImageThreatReportEntity::class
    ],
    version = 3,
    exportSchema = false
)
abstract class ShieldGuardDatabase : RoomDatabase() {
    abstract fun scanHistoryDao(): ScanHistoryDao
    abstract fun smsMessageDao(): SmsMessageDao
    abstract fun callerRiskDao(): CallerRiskDao
    abstract fun mediaFindingDao(): MediaFindingDao
    abstract fun mediaScanQueueDao(): MediaScanQueueDao
    abstract fun imageThreatReportDao(): ImageThreatReportDao

    companion object {
        @Volatile
        private var INSTANCE: ShieldGuardDatabase? = null

        val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `media_findings` (
                        `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                        `sha256Hash` TEXT NOT NULL,
                        `contentUri` TEXT NOT NULL,
                        `fileName` TEXT NOT NULL,
                        `mimeType` TEXT NOT NULL,
                        `sourceType` TEXT NOT NULL,
                        `isScreenshot` INTEGER NOT NULL,
                        `classification` TEXT NOT NULL,
                        `category` TEXT NOT NULL,
                        `riskScore` REAL NOT NULL,
                        `encryptedExtractedText` TEXT NOT NULL,
                        `redactedPreview` TEXT NOT NULL,
                        `detectedUrlsJoined` TEXT NOT NULL,
                        `detectedPhoneNumbersJoined` TEXT NOT NULL,
                        `detectedUpiIdsJoined` TEXT NOT NULL,
                        `qrSummariesJoined` TEXT NOT NULL,
                        `indicatorsJoined` TEXT NOT NULL,
                        `explanation` TEXT NOT NULL,
                        `recommendedAction` TEXT NOT NULL,
                        `reviewStatus` TEXT NOT NULL,
                        `sizeBytes` INTEGER NOT NULL,
                        `scannedAtMillis` INTEGER NOT NULL,
                        `scanHistoryId` INTEGER NOT NULL,
                        `apkSummary` TEXT
                    )
                    """.trimIndent()
                )
                db.execSQL(
                    "CREATE UNIQUE INDEX IF NOT EXISTS `index_media_findings_sha256Hash` ON `media_findings` (`sha256Hash`)"
                )
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `media_scan_queue` (
                        `contentUri` TEXT PRIMARY KEY NOT NULL,
                        `fileName` TEXT NOT NULL,
                        `mimeType` TEXT NOT NULL,
                        `sourceType` TEXT NOT NULL,
                        `isScreenshot` INTEGER NOT NULL,
                        `sha256Hash` TEXT,
                        `status` TEXT NOT NULL,
                        `enqueuedAtMillis` INTEGER NOT NULL,
                        `attempts` INTEGER NOT NULL
                    )
                    """.trimIndent()
                )
            }
        }

        val MIGRATION_2_3 = object : Migration(2, 3) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `image_threat_reports` (
                        `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                        `sha256Hash` TEXT NOT NULL,
                        `contentUri` TEXT NOT NULL,
                        `fileName` TEXT NOT NULL,
                        `declaredMime` TEXT NOT NULL,
                        `detectedMagicMime` TEXT NOT NULL,
                        `sizeBytes` INTEGER NOT NULL,
                        `sourceMode` TEXT NOT NULL,
                        `riskLevel` TEXT NOT NULL,
                        `calibratedScore` REAL NOT NULL,
                        `mlProbability` REAL NOT NULL,
                        `modelVersion` TEXT NOT NULL,
                        `modelAlgorithm` TEXT NOT NULL,
                        `summary` TEXT NOT NULL,
                        `recommendationsJoined` TEXT NOT NULL,
                        `findingsJson` TEXT NOT NULL,
                        `globalEntropyBits` REAL NOT NULL,
                        `tailEntropyBits` REAL NOT NULL,
                        `trailingBytes` INTEGER NOT NULL,
                        `trailingRatio` REAL NOT NULL,
                        `lsbChiSquareScore` REAL NOT NULL,
                        `lsbOneRatio` REAL NOT NULL,
                        `metadataAnomalyScore` REAL NOT NULL,
                        `embeddedPayloadHits` INTEGER NOT NULL,
                        `signatureMatch` INTEGER NOT NULL,
                        `isQuarantined` INTEGER NOT NULL,
                        `warningAcknowledged` INTEGER NOT NULL,
                        `quarantineReason` TEXT,
                        `scannedAtMillis` INTEGER NOT NULL,
                        `scanHistoryId` INTEGER NOT NULL
                    )
                    """.trimIndent()
                )
                db.execSQL(
                    "CREATE UNIQUE INDEX IF NOT EXISTS `index_image_threat_reports_sha256Hash` ON `image_threat_reports` (`sha256Hash`)"
                )
            }
        }

        fun getInstance(context: Context): ShieldGuardDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: Room.databaseBuilder(
                    context.applicationContext,
                    ShieldGuardDatabase::class.java,
                    "shieldguard_db"
                )
                    .addMigrations(MIGRATION_1_2, MIGRATION_2_3)
                    .build()
                    .also { INSTANCE = it }
            }
        }
    }
}
