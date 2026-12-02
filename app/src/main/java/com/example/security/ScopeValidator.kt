package com.example.security

import java.net.URI

sealed class ScopeCheckResult {
    data class Allowed(val normalizedUrl: String, val host: String) : ScopeCheckResult()
    data class Blocked(val reason: String) : ScopeCheckResult()
}

/**
 * Enforces explicit written/tester authorization, authorized target scope matching,
 * and excluded-target blocking before any network check runs.
 */
object ScopeValidator {

    fun validateTargetUrl(
        rawUrl: String,
        authorizationConfirmed: Boolean,
        authorizedDomain: String,
        authorizedApiBaseUrl: String,
        testingScope: String,
        excludedTargets: String
    ): ScopeCheckResult {
        if (!authorizationConfirmed) {
            return ScopeCheckResult.Blocked(
                "Active/passive target probing blocked: Explicit authorization confirmation is required in Project settings before scanning."
            )
        }

        val cleaned = rawUrl.trim()
        if (cleaned.isEmpty()) {
            return ScopeCheckResult.Blocked("Target URL is empty.")
        }

        val withScheme = if (cleaned.startsWith("http://", ignoreCase = true) ||
            cleaned.startsWith("https://", ignoreCase = true)
        ) {
            cleaned
        } else {
            "https://$cleaned"
        }

        val uri = runCatching { URI(withScheme) }.getOrNull()
            ?: return ScopeCheckResult.Blocked("Malformed URL: $rawUrl")

        val scheme = uri.scheme?.lowercase()
        if (scheme != "http" && scheme != "https") {
            return ScopeCheckResult.Blocked("Unsupported scheme '$scheme'. Only http/https targets are permitted.")
        }

        val host = uri.host?.lowercase()?.trim()
            ?: return ScopeCheckResult.Blocked("Could not extract hostname from '$rawUrl'.")

        // Block private/loopback/link-local SSRF targets unless explicitly named in project scope
        val scopeTokens = extractScopeHosts(authorizedDomain, authorizedApiBaseUrl, testingScope)
        val excludedTokens = extractTokens(excludedTargets)

        if (excludedTokens.any { excluded -> matchesHostOrPrefix(host, withScheme.lowercase(), excluded) }) {
            return ScopeCheckResult.Blocked(
                "Target '$host' matches an excluded target in this project's Rules of Engagement."
            )
        }

        if (scopeTokens.isEmpty()) {
            return ScopeCheckResult.Blocked(
                "No authorized domain, API base URL, or scope host is defined on this project."
            )
        }

        val inScope = scopeTokens.any { allowed ->
            host == allowed || host.endsWith(".$allowed")
        }
        if (!inScope) {
            return ScopeCheckResult.Blocked(
                "Out-of-scope target '$host'. Authorized scope hosts: ${scopeTokens.joinToString(", ")}."
            )
        }

        return ScopeCheckResult.Allowed(normalizedUrl = uri.toString(), host = host)
    }

    private fun extractScopeHosts(
        domain: String,
        apiBaseUrl: String,
        testingScope: String
    ): Set<String> {
        val hosts = linkedSetOf<String>()
        listOf(domain, apiBaseUrl).forEach { raw ->
            extractHost(raw)?.let { hosts.add(it) }
        }
        // Also parse comma/newline/space separated hostnames or URLs from testingScope
        testingScope.split(',', '\n', ';', ' ')
            .map { it.trim() }
            .filter { it.isNotEmpty() && (it.contains('.') || it.equals("localhost", ignoreCase = true)) }
            .forEach { token ->
                val cleaned = token.removePrefix("*.")
                extractHost(cleaned)?.let { hosts.add(it) }
            }
        return hosts
    }

    private fun extractHost(raw: String): String? {
        val trimmed = raw.trim().removePrefix("*.")
        if (trimmed.isEmpty()) return null
        val candidate = if (trimmed.contains("://")) trimmed else "https://$trimmed"
        return runCatching { URI(candidate).host?.lowercase()?.trim() }.getOrNull()
    }

    private fun extractTokens(raw: String): List<String> {
        return raw.split(',', '\n', ';')
            .map { it.trim().lowercase() }
            .filter { it.isNotEmpty() }
    }

    private fun matchesHostOrPrefix(host: String, fullUrl: String, excluded: String): Boolean {
        val cleanExcluded = excluded.removePrefix("https://").removePrefix("http://").trimEnd('/')
        if (cleanExcluded.isEmpty()) return false
        return host == cleanExcluded ||
            host.endsWith(".$cleanExcluded") ||
            fullUrl.startsWith(excluded) ||
            fullUrl.contains(cleanExcluded)
    }
}
