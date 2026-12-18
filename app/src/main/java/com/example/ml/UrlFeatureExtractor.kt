package com.example.ml

import java.net.URI
import kotlin.math.log2

data class UrlFeatureExtraction(
    val vector: DoubleArray,
    val host: String,
    val scheme: String,
    val isIpHost: Boolean,
    val isHttps: Boolean,
    val hasAtSymbol: Boolean,
    val subdomainCount: Int,
    val suspiciousTld: Boolean,
    val suspiciousTokenHits: List<String>,
    val hasDoubleSlashRedirect: Boolean,
    val hostEntropy: Double
)

object UrlFeatureExtractor {
    private val ipRegex = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")
    private val schemeRegex = Regex("""^[a-zA-Z][a-zA-Z0-9+.-]*://""")

    private val defaultSuspiciousTlds = setOf(
        "xyz", "top", "cc", "icu", "ru", "biz", "info", "win", "shop", "online", "me", "co"
    )

    private val defaultSuspiciousTokens = listOf(
        "login", "verify", "secure", "update", "account", "bank", "signin", "auth",
        "confirm", "billing", "refund", "claim", "otp", "pin", "ssn", "password",
        "wallet", "seed", "kyc", "suspend", "unlock", "reward", "gift", "invoice"
    )

    fun extract(
        rawUrl: String,
        suspiciousTlds: Set<String> = defaultSuspiciousTlds,
        suspiciousTokens: List<String> = defaultSuspiciousTokens
    ): UrlFeatureExtraction {
        val normalized = rawUrl.trim().let {
            if (schemeRegex.containsMatchIn(it)) it else "http://$it"
        }
        val parsed = runCatching { URI(normalized) }.getOrNull()
        val rawHost = (parsed?.host ?: extractHostFallback(normalized)).lowercase()
        val scheme = (parsed?.scheme ?: "http").lowercase()
        val path = parsed?.rawPath ?: ""
        val query = parsed?.rawQuery?.let { "?$it" } ?: ""
        val pathQuery = path + query
        val lowerAll = normalized.lowercase()

        val isIp = ipRegex.matches(rawHost)
        val parts = rawHost.split('.').filter { it.isNotEmpty() }
        val subdomainCount = if (!isIp) maxOf(0, parts.size - 2) else 0
        val tld = parts.lastOrNull().orEmpty()
        val isSuspiciousTld = tld in suspiciousTlds
        val tokenHits = suspiciousTokens.filter { it in lowerAll }
        val isHttps = scheme == "https"
        val hasAt = '@' in normalized
        val doubleSlashRedirect = "//" in path
        val entropy = shannonEntropy(rawHost)

        val vector = doubleArrayOf(
            normalized.length.toDouble(),
            rawHost.length.toDouble(),
            pathQuery.length.toDouble(),
            normalized.count { it == '.' }.toDouble(),
            normalized.count { it == '-' }.toDouble(),
            normalized.count { it == '_' }.toDouble(),
            normalized.count { it == '/' }.toDouble(),
            normalized.count { it.isDigit() }.toDouble(),
            if (hasAt) 1.0 else 0.0,
            if (isIp) 1.0 else 0.0,
            if (isHttps) 1.0 else 0.0,
            subdomainCount.toDouble(),
            if (isSuspiciousTld) 1.0 else 0.0,
            tokenHits.size.toDouble(),
            if (doubleSlashRedirect) 1.0 else 0.0,
            entropy
        )

        return UrlFeatureExtraction(
            vector = vector,
            host = rawHost,
            scheme = scheme,
            isIpHost = isIp,
            isHttps = isHttps,
            hasAtSymbol = hasAt,
            subdomainCount = subdomainCount,
            suspiciousTld = isSuspiciousTld,
            suspiciousTokenHits = tokenHits,
            hasDoubleSlashRedirect = doubleSlashRedirect,
            hostEntropy = entropy
        )
    }

    private fun extractHostFallback(url: String): String {
        val noScheme = url.substringAfter("://", url)
        val authority = noScheme.substringBefore('/').substringBefore('?').substringBefore('#')
        return authority.substringAfterLast('@').substringBefore(':')
    }

    private fun shannonEntropy(value: String): Double {
        if (value.isEmpty()) return 0.0
        val counts = HashMap<Char, Int>()
        for (ch in value) {
            counts[ch] = (counts[ch] ?: 0) + 1
        }
        val n = value.length.toDouble()
        var entropy = 0.0
        for (count in counts.values) {
            val p = count / n
            entropy -= p * log2(p)
        }
        return entropy
    }
}
