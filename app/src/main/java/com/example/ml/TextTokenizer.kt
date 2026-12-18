package com.example.ml

object TextTokenizer {
    private val stopwords = setOf(
        "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "has", "he",
        "in", "is", "it", "its", "of", "on", "that", "the", "to", "was", "were",
        "will", "with", "this", "these", "those", "you", "your", "i", "we", "our"
    )

    private val urlRegex = Regex("""https?://\S+|www\.\S+""", RegexOption.IGNORE_CASE)
    private val longNumRegex = Regex("""\b\d{4,}\b""")
    private val tokenRegex = Regex("""[a-z0-9_]{2,}""")
    private val otpRegex = Regex("""\b\d{4,8}\b""")
    private val cardRegex = Regex("""\b(?:\d[ -]*?){13,16}\b""")
    private val pinKeywordRegex = Regex("""(?i)(pin|otp|passcode|password|cvv|ssn)\s*[:=#-]?\s*[A-Za-z0-9*-]{3,}""")

    fun tokenize(text: String): List<String> {
        var cleaned = text.lowercase()
        cleaned = urlRegex.replace(cleaned, " url_token ")
        cleaned = longNumRegex.replace(cleaned, " num_token ")
        val unigrams = tokenRegex.findAll(cleaned)
            .map { it.value }
            .filter { it !in stopwords }
            .toList()
        if (unigrams.size < 2) return unigrams
        val bigrams = ArrayList<String>(unigrams.size - 1)
        for (i in 0 until unigrams.size - 1) {
            bigrams.add("${unigrams[i]}_${unigrams[i + 1]}")
        }
        return unigrams + bigrams
    }

    /** Redacts sensitive OTPs, card numbers, and credential patterns before local persistence or display. */
    fun redactSensitive(text: String, maxLength: Int = 220): String {
        var redacted = cardRegex.replace(text, "[CARD-REDACTED]")
        redacted = pinKeywordRegex.replace(redacted) { match ->
            val key = match.groupValues.getOrElse(1) { "SECRET" }
            "$key: [REDACTED]"
        }
        redacted = otpRegex.replace(redacted, "[NUM-REDACTED]")
        val trimmed = redacted.trim().replace(Regex("""\s+"""), " ")
        return if (trimmed.length > maxLength) trimmed.take(maxLength) + "…" else trimmed
    }
}
