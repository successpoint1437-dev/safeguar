package com.example

import com.example.ml.TextTokenizer
import com.example.ml.UrlFeatureExtractor
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ProtectionEngineUnitTest {

    @Test
    fun `tokenizer extracts unigrams and bigrams cleanly`() {
        val tokens = TextTokenizer.tokenize("URGENT verify your bank account at http://evil.xyz/login")
        assertTrue(tokens.contains("urgent"))
        assertTrue(tokens.contains("verify"))
        assertTrue(tokens.contains("url_token"))
        assertTrue(tokens.contains("urgent_verify"))
    }

    @Test
    fun `redactor strips OTPs, card numbers, and PIN keywords`() {
        val raw = "Your OTP: 981234 and PIN 4321 for card 4111 2222 3333 4444"
        val redacted = TextTokenizer.redactSensitive(raw)
        assertFalse(redacted.contains("981234"))
        assertFalse(redacted.contains("4321"))
        assertFalse(redacted.contains("4444"))
        assertTrue(redacted.contains("REDACTED"))
    }

    @Test
    fun `url feature extractor detects IP host, missing HTTPS, and suspicious tokens`() {
        val phishing = UrlFeatureExtractor.extract("http://192.168.1.45/paypal/login.php")
        assertTrue(phishing.isIpHost)
        assertFalse(phishing.isHttps)
        assertTrue(phishing.suspiciousTokenHits.contains("login"))

        val benign = UrlFeatureExtractor.extract("https://developer.android.com/guide")
        assertFalse(benign.isIpHost)
        assertTrue(benign.isHttps)
        assertEquals(1, benign.subdomainCount)
    }
}
