package com.example.media

import android.Manifest
import android.content.ContentUris
import android.content.Context
import android.content.IntentSender
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.MediaStore
import androidx.core.content.ContextCompat
import com.example.domain.model.GalleryImageItem

enum class GalleryAccessLevel {
    NONE,
    PARTIAL_SELECTED_ONLY,
    FULL_ACCESS
}

object GalleryMediaStoreHelper {

    fun checkGalleryAccessLevel(context: Context): GalleryAccessLevel {
        return when {
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE -> {
                val full = ContextCompat.checkSelfPermission(
                    context, Manifest.permission.READ_MEDIA_IMAGES
                ) == PackageManager.PERMISSION_GRANTED
                val partial = ContextCompat.checkSelfPermission(
                    context, Manifest.permission.READ_MEDIA_VISUAL_USER_SELECTED
                ) == PackageManager.PERMISSION_GRANTED
                when {
                    full -> GalleryAccessLevel.FULL_ACCESS
                    partial -> GalleryAccessLevel.PARTIAL_SELECTED_ONLY
                    else -> GalleryAccessLevel.NONE
                }
            }
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU -> {
                if (ContextCompat.checkSelfPermission(
                        context, Manifest.permission.READ_MEDIA_IMAGES
                    ) == PackageManager.PERMISSION_GRANTED
                ) GalleryAccessLevel.FULL_ACCESS else GalleryAccessLevel.NONE
            }
            else -> {
                if (ContextCompat.checkSelfPermission(
                        context, Manifest.permission.READ_EXTERNAL_STORAGE
                    ) == PackageManager.PERMISSION_GRANTED
                ) GalleryAccessLevel.FULL_ACCESS else GalleryAccessLevel.NONE
            }
        }
    }

    fun requiredPermissionsForCurrentOs(): Array<String> {
        return when {
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE -> arrayOf(
                Manifest.permission.READ_MEDIA_IMAGES,
                Manifest.permission.READ_MEDIA_VISUAL_USER_SELECTED
            )
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU -> arrayOf(
                Manifest.permission.READ_MEDIA_IMAGES
            )
            else -> arrayOf(
                Manifest.permission.READ_EXTERNAL_STORAGE
            )
        }
    }

    /**
     * Queries only accessible MediaStore images under Android scoped storage.
     * Never attempts to access private app directories (e.g., WhatsApp private databases).
     */
    fun queryAccessibleImages(
        context: Context,
        screenshotsOnly: Boolean = false,
        maxItems: Int = 500
    ): List<GalleryImageItem> {
        if (checkGalleryAccessLevel(context) == GalleryAccessLevel.NONE) return emptyList()

        val collection = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            MediaStore.Images.Media.getContentUri(MediaStore.VOLUME_EXTERNAL)
        } else {
            MediaStore.Images.Media.EXTERNAL_CONTENT_URI
        }

        val projection = buildList {
            add(MediaStore.Images.Media._ID)
            add(MediaStore.Images.Media.DISPLAY_NAME)
            add(MediaStore.Images.Media.DATE_ADDED)
            add(MediaStore.Images.Media.SIZE)
            add(MediaStore.Images.Media.MIME_TYPE)
            add(MediaStore.Images.Media.BUCKET_DISPLAY_NAME)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                add(MediaStore.Images.Media.RELATIVE_PATH)
            }
        }.toTypedArray()

        val sortOrder = "${MediaStore.Images.Media.DATE_ADDED} DESC"
        val items = mutableListOf<GalleryImageItem>()

        runCatching {
            context.contentResolver.query(collection, projection, null, null, sortOrder)?.use { cursor ->
                val idCol = cursor.getColumnIndexOrThrow(MediaStore.Images.Media._ID)
                val nameCol = cursor.getColumnIndexOrThrow(MediaStore.Images.Media.DISPLAY_NAME)
                val dateCol = cursor.getColumnIndexOrThrow(MediaStore.Images.Media.DATE_ADDED)
                val sizeCol = cursor.getColumnIndexOrThrow(MediaStore.Images.Media.SIZE)
                val mimeCol = cursor.getColumnIndexOrThrow(MediaStore.Images.Media.MIME_TYPE)
                val bucketCol = cursor.getColumnIndexOrThrow(MediaStore.Images.Media.BUCKET_DISPLAY_NAME)
                val relPathCol = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    cursor.getColumnIndex(MediaStore.Images.Media.RELATIVE_PATH)
                } else -1

                while (cursor.moveToNext() && items.size < maxItems) {
                    val id = cursor.getLong(idCol)
                    val name = cursor.getString(nameCol) ?: "image_$id"
                    val dateAddedSec = cursor.getLong(dateCol)
                    val size = cursor.getLong(sizeCol)
                    val mime = cursor.getString(mimeCol) ?: "image/*"
                    val bucket = cursor.getString(bucketCol) ?: ""
                    val relPath = if (relPathCol >= 0) cursor.getString(relPathCol).orEmpty() else ""

                    val isScreenshot = relPath.contains("screenshot", ignoreCase = true) ||
                        bucket.contains("screenshot", ignoreCase = true) ||
                        name.startsWith("Screenshot", ignoreCase = true)
                    val isWhatsApp = relPath.contains("whatsapp", ignoreCase = true) ||
                        bucket.contains("whatsapp", ignoreCase = true)

                    if (screenshotsOnly && !isScreenshot) continue

                    val uri = ContentUris.withAppendedId(collection, id)
                    items.add(
                        GalleryImageItem(
                            uri = uri.toString(),
                            displayName = name,
                            relativePath = relPath,
                            bucketName = bucket,
                            dateAddedMillis = dateAddedSec * 1000L,
                            sizeBytes = size,
                            mimeType = mime,
                            isScreenshot = isScreenshot,
                            isWhatsAppMedia = isWhatsApp
                        )
                    )
                }
            }
        }
        return items
    }

    /**
     * Builds an official OS deletion confirmation IntentSender on Android 11+ (API 30+).
     * Never silently deletes or modifies gallery files.
     */
    fun createDeleteRequestIntentSender(context: Context, uri: Uri): IntentSender? {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            return runCatching {
                MediaStore.createDeleteRequest(context.contentResolver, listOf(uri)).intentSender
            }.getOrNull()
        }
        return null
    }

    fun deleteDirectlyIfAllowedLegacy(context: Context, uri: Uri): Boolean {
        return runCatching {
            context.contentResolver.delete(uri, null, null) > 0
        }.getOrDefault(false)
    }
}
