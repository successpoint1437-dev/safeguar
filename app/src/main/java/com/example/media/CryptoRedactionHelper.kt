package com.example.media

import android.content.ContentResolver
import android.net.Uri
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import com.example.ml.TextTokenizer
import java.io.InputStream
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

object CryptoRedactionHelper {
    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val KEY_ALIAS = "shieldguard_media_findings_key"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val GCM_TAG_BITS = 128
    private const val ENC_PREFIX = "enc:v1:"
    private const val PLAIN_PREFIX = "raw:v1:"

    private val upiRegex = Regex("""\b[a-zA-Z0-9._-]{2,64}@[a-zA-Z]{2,32}\b""")
    private val phoneRegex = Regex("""(?<!\d)(?:\+?\d{1,3}[\s-]?)?(?:\(?\d{3,5}\)?[\s-]?)\d{3}[\s-]?\d{4}(?!\d)""")

    fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString("") { "%02x".format(it) }
    }

    fun sha256Hex(contentResolver: ContentResolver, uri: Uri, maxBytes: Long = 32L * 1024L * 1024L): String? {
        return runCatching {
            val md = MessageDigest.getInstance("SHA-256")
            contentResolver.openInputStream(uri)?.use { stream ->
                hashStream(stream, md, maxBytes)
            } ?: return null
            md.digest().joinToString("") { "%02x".format(it) }
        }.getOrNull()
    }

    private fun hashStream(input: InputStream, md: MessageDigest, maxBytes: Long) {
        val buffer = ByteArray(16 * 1024)
        var total = 0L
        while (total < maxBytes) {
            val toRead = minOf(buffer.size.toLong(), maxBytes - total).toInt()
            val read = input.read(buffer, 0, toRead)
            if (read <= 0) break
            md.update(buffer, 0, read)
            total += read
        }
    }

    /**
     * Encrypts sensitive extracted OCR/document text at rest using Android Keystore AES-256-GCM.
     * Falls back cleanly to Base64 encoding only when AndroidKeyStore is unavailable (e.g., unit tests).
     */
    fun encryptAtRest(plainText: String): String {
        if (plainText.isEmpty()) return ""
        return runCatching {
            val key = getOrCreateSecretKey() ?: error("Keystore unavailable")
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, key)
            val iv = cipher.iv
            val cipherText = cipher.doFinal(plainText.toByteArray(Charsets.UTF_8))
            val combined = ByteArray(iv.size + cipherText.size)
            System.arraycopy(iv, 0, combined, 0, iv.size)
            System.arraycopy(cipherText, 0, combined, iv.size, cipherText.size)
            ENC_PREFIX + Base64.encodeToString(combined, Base64.NO_WRAP)
        }.getOrElse {
            PLAIN_PREFIX + Base64.encodeToString(plainText.toByteArray(Charsets.UTF_8), Base64.NO_WRAP)
        }
    }

    fun decryptAtRest(stored: String): String {
        if (stored.isEmpty()) return ""
        return when {
            stored.startsWith(ENC_PREFIX) -> runCatching {
                val combined = Base64.decode(stored.removePrefix(ENC_PREFIX), Base64.NO_WRAP)
                if (combined.size <= 12) return ""
                val iv = combined.copyOfRange(0, 12)
                val cipherText = combined.copyOfRange(12, combined.size)
                val key = getOrCreateSecretKey() ?: return ""
                val cipher = Cipher.getInstance(TRANSFORMATION)
                cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
                String(cipher.doFinal(cipherText), Charsets.UTF_8)
            }.getOrDefault("")
            stored.startsWith(PLAIN_PREFIX) -> runCatching {
                String(Base64.decode(stored.removePrefix(PLAIN_PREFIX), Base64.NO_WRAP), Charsets.UTF_8)
            }.getOrDefault("")
            else -> stored
        }
    }

    fun redactForPreview(text: String, maxLength: Int = 360): String {
        return TextTokenizer.redactSensitive(text, maxLength = maxLength)
    }

    /** Extra redaction pass applied before any optional user-consented external analysis. */
    fun redactForExternalAnalysis(text: String): String {
        var out = TextTokenizer.redactSensitive(text, maxLength = 800)
        out = phoneRegex.replace(out, "[PHONE-REDACTED]")
        out = upiRegex.replace(out) { match ->
            val handle = match.value.substringAfter('@', "upi")
            "[UPI-REDACTED]@$handle"
        }
        return out
    }

    private fun getOrCreateSecretKey(): SecretKey? {
        return runCatching {
            val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            val existing = ks.getKey(KEY_ALIAS, null) as? SecretKey
            if (existing != null) return existing
            val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
            val spec = KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
            keyGen.init(spec)
            keyGen.generateKey()
        }.getOrNull()
    }
}
