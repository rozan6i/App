package com.example.security

data class RedactionResult(
    val sanitizedText: String,
    val redactionCount: Int
)

/**
 * Redacts passwords, authentication tokens, API keys, cookies, private keys,
 * and PII patterns before storing or exporting security evidence.
 */
object SensitiveDataRedactor {

    private data class Rule(val regex: Regex, val replacement: String)

    private val rules = listOf(
        // PEM Private Keys
        Rule(
            Regex("""-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"""),
            "[REDACTED_PRIVATE_KEY]"
        ),
        // Bearer / Basic / Token Authorization headers
        Rule(
            Regex("""(?i)(authorization\s*[:=]\s*(?:bearer|basic|token)\s+)[^\r\n\s"']+"""),
            "$1[REDACTED_AUTH_TOKEN]"
        ),
        // Cookie & Set-Cookie values
        Rule(
            Regex("""(?i)((?:set-)?cookie\s*[:=]\s*[^=;\r\n]+=)[^;\r\n]+"""),
            "$1[REDACTED_COOKIE_VALUE]"
        ),
        // Explicit API keys & secrets
        Rule(Regex("""AIza[0-9A-Za-z\-_]{20,}"""), "[REDACTED_GOOGLE_API_KEY]"),
        Rule(Regex("""AKIA[0-9A-Z]{16}"""), "[REDACTED_AWS_ACCESS_KEY]"),
        Rule(Regex("""(?:sk|pk)_(?:live|test)_[0-9a-zA-Z]{16,}"""), "[REDACTED_STRIPE_KEY]"),
        Rule(Regex("""gh[pousr]_[A-Za-z0-9_]{20,}"""), "[REDACTED_GITHUB_TOKEN]"),
        Rule(Regex("""xox[baprs]-[0-9A-Za-z\-]{10,}"""), "[REDACTED_SLACK_TOKEN]"),
        // JWT tokens (preserve header.payload structure hint? No, redact payload+sig or sig+sensitive parts)
        Rule(
            Regex("""\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b"""),
            "[REDACTED_JWT_TOKEN]"
        ),
        // Key-value secrets in JSON, query params, or config
        Rule(
            Regex("""(?i)(["']?(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|session[_-]?id)["']?\s*[:=]\s*["']?)([^"'\s,&\r\n\}]{4,})"""),
            "$1[REDACTED_SECRET]"
        ),
        // PII: Email addresses
        Rule(
            Regex("""\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"""),
            "[REDACTED_EMAIL]"
        ),
        // PII: SSN-like patterns
        Rule(
            Regex("""\b\d{3}-\d{2}-\d{4}\b"""),
            "[REDACTED_SSN]"
        )
    )

    fun redact(input: String): RedactionResult {
        if (input.isBlank()) return RedactionResult(input, 0)
        var text = input
        var totalHits = 0
        for (rule in rules) {
            val matches = rule.regex.findAll(text).count()
            if (matches > 0) {
                totalHits += matches
                text = rule.regex.replace(text, rule.replacement)
            }
        }
        return RedactionResult(sanitizedText = text, redactionCount = totalHits)
    }
}
