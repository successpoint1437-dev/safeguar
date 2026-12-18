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
        MediaScanQueueEntity::class
    ],
    version = 2,
    exportSchema = false
)
abstract class ShieldGuardDatabase : RoomDatabase() {
    abstract fun scanHistoryDao(): ScanHistoryDao
    abstract fun smsMessageDao(): SmsMessageDao
    abstract fun callerRiskDao(): CallerRiskDao
    abstract fun mediaFindingDao(): MediaFindingDao
    abstract fun mediaScanQueueDao(): MediaScanQueueDao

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

        fun getInstance(context: Context): ShieldGuardDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: Room.databaseBuilder(
                    context.applicationContext,
                    ShieldGuardDatabase::class.java,
                    "shieldguard_db"
                )
                    .addMigrations(MIGRATION_1_2)
                    .build()
                    .also { INSTANCE = it }
            }
        }
    }
}
