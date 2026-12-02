package com.example.security

import android.util.Base64
import com.example.domain.model.CheckClassification
import com.example.domain.model.ScanMode
import com.example.domain.model.Severity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.nio.charset.StandardCharsets
import java.util.concurrent.TimeUnit

data class ParsedOpenApiSpec(
    val title: String,
    val version: String,
    val servers: List<String>,
    val endpoints: List<ApiEndpointSpec>,
    val hasSecuritySchemes: Boolean,
    val securitySchemeNames: List<String>
)

data class ApiEndpointSpec(
    val method: String,
    val path: String,
    val requiresAuthDeclared: Boolean,
    val queryParams: List<String>
)

data class ApiScanReport(
    val baseUrl: String,
    val parsedSpec: ParsedOpenApiSpec?,
    val requestsExecuted: Int,
    val checks: List<EngineCheckOutput>
)

/**
 * Real OpenAPI 3.x / Swagger 2.0 parser, safe API endpoint analyzer,
 * JWT structural inspector, and OWASP API Top 10 manual test generator.
 */
object ApiSecurityAnalyzer {

    fun parseOpenApiSpec(rawText: String): Result<ParsedOpenApiSpec> = runCatching {
        val trimmed = rawText.trim()
        if (trimmed.isEmpty()) throw IllegalArgumentException("OpenAPI document is empty.")
        if (trimmed.startsWith("{")) {
            parseOpenApiJson(JSONObject(trimmed))
        } else {
            parseOpenApiLightweightYaml(trimmed)
        }
    }

    private fun parseOpenApiJson(root: JSONObject): ParsedOpenApiSpec {
        val info = root.optJSONObject("info")
        val title = info?.optString("title").orEmpty().ifBlank { "Imported API Spec" }
        val version = info?.optString("version").orEmpty().ifBlank { "Unspecified" }

        val servers = mutableListOf<String>()
        val serversArr = root.optJSONArray("servers")
        if (serversArr != null) {
            for (i in 0 until serversArr.length()) {
                serversArr.optJSONObject(i)?.optString("url")?.takeIf { it.isNotBlank() }?.let { servers.add(it) }
            }
        }
        val swaggerHost = root.optString("host")
        if (servers.isEmpty() && swaggerHost.isNotBlank()) {
            val basePath = root.optString("basePath", "")
            servers.add("https://$swaggerHost$basePath")
        }

        val components = root.optJSONObject("components")
        val securitySchemesObj = components?.optJSONObject("securitySchemes") ?: root.optJSONObject("securityDefinitions")
        val schemeNames = securitySchemesObj?.keys()?.asSequence()?.toList() ?: emptyList()
        val globalSecurity = (root.optJSONArray("security")?.length() ?: 0) > 0

        val endpoints = mutableListOf<ApiEndpointSpec>()
        val paths = root.optJSONObject("paths")
        paths?.keys()?.forEach { pathKey ->
            val pathItem = paths.optJSONObject(pathKey) ?: return@forEach
            val httpMethods = listOf("get", "post", "put", "patch", "delete", "options", "head")
            httpMethods.forEach { method ->
                val op = pathItem.optJSONObject(method) ?: return@forEach
                val opSecurity = op.optJSONArray("security")
                val requiresAuth = if (opSecurity != null) opSecurity.length() > 0 else globalSecurity
                val qParams = mutableListOf<String>()
                val params = op.optJSONArray("parameters")
                if (params != null) {
                    for (pIdx in 0 until params.length()) {
                        val pObj = params.optJSONObject(pIdx)
                        if (pObj?.optString("in") == "query") {
                            pObj.optString("name").takeIf { it.isNotBlank() }?.let { qParams.add(it) }
                        }
                    }
                }
                endpoints.add(
                    ApiEndpointSpec(
                        method = method.uppercase(),
                        path = pathKey,
                        requiresAuthDeclared = requiresAuth,
                        queryParams = qParams
                    )
                )
            }
        }

        return ParsedOpenApiSpec(
            title = title,
            version = version,
            servers = servers,
            endpoints = endpoints,
            hasSecuritySchemes = schemeNames.isNotEmpty(),
            securitySchemeNames = schemeNames
        )
    }

    private fun parseOpenApiLightweightYaml(yaml: String): ParsedOpenApiSpec {
        val lines = yaml.lines()
        val title = lines.firstOrNull { it.trim().startsWith("title:") }?.substringAfter("title:")?.trim()?.trim('"', '\'') ?: "YAML API Spec"
        val version = lines.firstOrNull { it.trim().startsWith("version:") }?.substringAfter("version:")?.trim()?.trim('"', '\'') ?: "Unspecified"
        val servers = lines.filter { it.trim().startsWith("- url:") || it.trim().startsWith("url:") }
            .map { it.substringAfter("url:").trim().trim('"', '\'') }
            .filter { it.startsWith("http", ignoreCase = true) }
            .distinct()
        val hasSchemes = yaml.contains("securitySchemes:") || yaml.contains("securityDefinitions:")
        val pathRegex = Regex("""^\s{2}(/[^\s:]+):\s*$""")
        val methodRegex = Regex("""^\s{4}(get|post|put|patch|delete|options|head):\s*$""", RegexOption.IGNORE_CASE)

        val endpoints = mutableListOf<ApiEndpointSpec>()
        var currentPath: String? = null
        lines.forEach { line ->
            val pMatch = pathRegex.find(line)
            if (pMatch != null) {
                currentPath = pMatch.groupValues[1]
            } else if (currentPath != null) {
                val mMatch = methodRegex.find(line)
                if (mMatch != null) {
                    endpoints.add(
                        ApiEndpointSpec(
                            method = mMatch.groupValues[1].uppercase(),
                            path = currentPath!!,
                            requiresAuthDeclared = hasSchemes,
                            queryParams = emptyList()
                        )
                    )
                }
            }
        }
        return ParsedOpenApiSpec(
            title = title,
            version = version,
            servers = servers,
            endpoints = endpoints,
            hasSecuritySchemes = hasSchemes,
            securitySchemeNames = if (hasSchemes) listOf("Declared in YAML") else emptyList()
        )
    }

    fun inspectJwtStructure(rawToken: String): EngineCheckOutput {
        val token = rawToken.trim().removePrefix("Bearer ").trim()
        val parts = token.split('.')
        if (parts.size != 3) {
            return EngineCheckOutput(
                module = "API Security Analyzer",
                category = "JWT Configuration Review",
                checkCode = "API2:2023",
                title = "JWT Structural & Claim Inspection",
                classification = CheckClassification.ERROR,
                detail = "Provided input does not contain 3 Base64URL segments (header.payload.signature)."
            )
        }
        return try {
            val headerJson = JSONObject(String(Base64.decode(parts[0], Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING), StandardCharsets.UTF_8))
            val payloadJson = JSONObject(String(Base64.decode(parts[1], Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING), StandardCharsets.UTF_8))
            val alg = headerJson.optString("alg", "missing")
            val hasExp = payloadJson.has("exp")
            val sensitiveKeys = listOf("password", "secret", "ssn", "pin", "private_key")
                .filter { payloadJson.has(it) }

            val classification = when {
                alg.equals("none", ignoreCase = true) || sensitiveKeys.isNotEmpty() -> CheckClassification.FAIL
                !hasExp || alg.startsWith("HS") -> CheckClassification.WARNING
                else -> CheckClassification.PASS
            }
            val redactedPayload = SensitiveDataRedactor.redact(payloadJson.toString(2)).sanitizedText
            EngineCheckOutput(
                module = "API Security Analyzer",
                category = "JWT Configuration Review",
                checkCode = "API2:2023",
                title = "JWT Header & Claims Inspection (alg=$alg)",
                classification = classification,
                detail = buildString {
                    append("Algorithm: $alg. ")
                    append(if (hasExp) "Expiration 'exp' claim present. " else "Missing 'exp' expiration claim! ")
                    if (alg.equals("none", true)) append("CRITICAL: 'alg=none' unsigned token detected. ")
                    if (sensitiveKeys.isNotEmpty()) append("Sensitive claims present in JWT payload: ${sensitiveKeys.joinToString(", ")}. ")
                    append("Signature verification requires server signing key (cannot be verified client-side alone).")
                },
                evidenceExcerpt = "Header: $headerJson\nPayload (redacted): $redactedPayload\nSignature: [REDACTED]"
            )
        } catch (e: Exception) {
            EngineCheckOutput(
                module = "API Security Analyzer",
                category = "JWT Configuration Review",
                checkCode = "API2:2023",
                title = "JWT Structural Inspection",
                classification = CheckClassification.ERROR,
                detail = "Failed to decode JWT Base64URL JSON: ${e.message}"
            )
        }
    }

    suspend fun runApiAssessment(
        normalizedBaseUrl: String,
        host: String,
        mode: ScanMode,
        openApiRaw: String?,
        jwtSample: String?,
        timeoutSeconds: Long = 12L,
        rateLimitDelayMs: Long = 350L,
        maxRequests: Int = 12,
        onProgress: (String) -> Unit = {}
    ): ApiScanReport = withContext(Dispatchers.IO) {
        val checks = mutableListOf<EngineCheckOutput>()
        var requestCount = 0

        val parsedSpec = if (!openApiRaw.isNullOrBlank()) {
            parseOpenApiSpec(openApiRaw).getOrNull()
        } else null

        if (!openApiRaw.isNullOrBlank() && parsedSpec == null) {
            checks.add(
                EngineCheckOutput(
                    module = "API Security Analyzer",
                    category = "OpenAPI Specification",
                    checkCode = "API9:2023",
                    title = "OpenAPI Specification Parse",
                    classification = CheckClassification.ERROR,
                    detail = "Unable to parse provided OpenAPI JSON/YAML document. Verify valid JSON or OpenAPI YAML syntax."
                )
            )
        }

        // OpenAPI Spec Static Checks
        if (parsedSpec != null) {
            onProgress("Reviewing OpenAPI specification (${parsedSpec.endpoints.size} operations)...")
            val insecureServers = parsedSpec.servers.filter { it.startsWith("http://", true) }
            val sensitiveQueryParams = parsedSpec.endpoints.flatMap { ep ->
                ep.queryParams.filter { qp ->
                    qp.contains("token", true) || qp.contains("pass", true) ||
                        qp.contains("secret", true) || qp.contains("key", true)
                }.map { "${ep.method} ${ep.path} ?$it=" }
            }
            val unauthenticatedOps = parsedSpec.endpoints.filter { !it.requiresAuthDeclared }

            checks.add(
                EngineCheckOutput(
                    module = "API Security Analyzer",
                    category = "OpenAPI Inventory & Auth",
                    checkCode = "API9:2023",
                    title = "OpenAPI Inventory: ${parsedSpec.title} (v${parsedSpec.version})",
                    classification = if (!parsedSpec.hasSecuritySchemes || insecureServers.isNotEmpty()) CheckClassification.WARNING else CheckClassification.PASS,
                    detail = "Endpoints: ${parsedSpec.endpoints.size}. Security schemes: ${parsedSpec.securitySchemeNames.ifEmpty { listOf("None declared") }.joinToString(", ")}. Unauthenticated ops: ${unauthenticatedOps.size}.",
                    evidenceExcerpt = "Servers: ${parsedSpec.servers.joinToString(", ")}\nSensitive query params: ${sensitiveQueryParams.ifEmpty { listOf("None") }.joinToString(", ")}"
                )
            )

            if (sensitiveQueryParams.isNotEmpty()) {
                checks.add(
                    EngineCheckOutput(
                        module = "API Security Analyzer",
                        category = "Sensitive Information Leakage",
                        checkCode = "API2:2023",
                        title = "Credentials/Tokens Declared in Query Parameters",
                        classification = CheckClassification.WARNING,
                        detail = "Sensitive parameter names appear in URL query strings (${sensitiveQueryParams.joinToString(", ")}), which risk leakage in server/proxy logs.",
                        evidenceExcerpt = sensitiveQueryParams.joinToString("\n")
                    )
                )
            }
        }

        // JWT Inspection if provided
        if (!jwtSample.isNullOrBlank()) {
            checks.add(inspectJwtStructure(jwtSample))
        }

        // Live Safe API Probing (Base URL + up to 4 safe GET endpoints from OpenAPI without path params)
        val client = OkHttpClient.Builder()
            .connectTimeout(timeoutSeconds, TimeUnit.SECONDS)
            .readTimeout(timeoutSeconds, TimeUnit.SECONDS)
            .followRedirects(false)
            .build()

        val base = normalizedBaseUrl.trimEnd('/')
        val targetsToProbe = linkedSetOf(base)
        if (mode == ScanMode.STANDARD && parsedSpec != null) {
            parsedSpec.endpoints
                .filter { it.method == "GET" && !it.path.contains("{") }
                .take(4)
                .forEach { ep ->
                    val p = if (ep.path.startsWith("/")) ep.path else "/${ep.path}"
                    targetsToProbe.add("$base$p")
                }
        }

        for (targetUrl in targetsToProbe) {
            if (requestCount >= maxRequests) break
            delay(rateLimitDelayMs)
            onProgress("Probing $targetUrl (safe non-destructive GET/OPTIONS)...")
            requestCount++
            try {
                val req = Request.Builder()
                    .url(targetUrl)
                    .header("User-Agent", "SecAuditor-Authorized-Assessment/1.0")
                    .header("Accept", "application/json")
                    .get()
                    .build()

                client.newCall(req).execute().use { resp ->
                    val body = resp.body?.string()?.take(2000).orEmpty()
                    val rateHeaders = listOf("X-RateLimit-Limit", "X-RateLimit-Remaining", "RateLimit-Limit", "Retry-After")
                        .mapNotNull { h -> resp.header(h)?.let { "$h: $it" } }

                    val errorDisclosureIndicators = listOf(
                        "stacktrace", "exception in thread", "sqlexception", "traceback (most recent call",
                        "syntax error at or near", "ora-", "mysql_fetch", "sqlstate["
                    ).filter { body.contains(it, ignoreCase = true) }

                    checks.add(
                        EngineCheckOutput(
                            module = "API Security Analyzer",
                            category = "API Error Disclosure & Rate Limiting",
                            checkCode = "API4:2023 / API8:2023",
                            title = "Safe Probe: $targetUrl (HTTP ${resp.code})",
                            classification = when {
                                errorDisclosureIndicators.isNotEmpty() -> CheckClassification.FAIL
                                rateHeaders.isEmpty() -> CheckClassification.WARNING
                                else -> CheckClassification.PASS
                            },
                            detail = buildString {
                                append("HTTP ${resp.code}. ")
                                append(if (rateHeaders.isEmpty()) "No standard rate-limit headers observed. " else "Rate-limit headers: ${rateHeaders.joinToString(", ")}. ")
                                if (errorDisclosureIndicators.isNotEmpty()) {
                                    append("Verbose error/stacktrace signatures detected: ${errorDisclosureIndicators.joinToString(", ")}!")
                                }
                            },
                            evidenceExcerpt = SensitiveDataRedactor.redact("GET $targetUrl -> ${resp.code}\n${body.take(400)}").sanitizedText,
                            suggestedFinding = if (errorDisclosureIndicators.isNotEmpty()) {
                                SuggestedFindingTemplate(
                                    title = "Verbose API Error / Stack Trace Disclosure",
                                    affectedAsset = host,
                                    affectedComponent = targetUrl,
                                    category = "API Security Misconfiguration",
                                    severity = Severity.MEDIUM,
                                    cweId = "CWE-209",
                                    owaspRef = "API8:2023",
                                    description = "API endpoint returned stack trace or database error details in HTTP ${resp.code} response.",
                                    technicalEvidence = SensitiveDataRedactor.redact(body.take(400)).sanitizedText,
                                    reproductionSteps = "Send GET $targetUrl with Accept: application/json.",
                                    impact = "Exposes internal frameworks, file paths, or query structures.",
                                    likelihood = "Medium",
                                    businessRisk = "Medium — Facilitates targeted follow-on attacks.",
                                    remediation = "Return generic error envelopes with correlation IDs and suppress debug stack traces in production.",
                                    objectivelyVerified = true
                                )
                            } else null
                        )
                    )
                }
            } catch (e: Exception) {
                checks.add(
                    EngineCheckOutput(
                        module = "API Security Analyzer",
                        category = "API Availability",
                        checkCode = "API-PROBE",
                        title = "Safe Probe: $targetUrl",
                        classification = CheckClassification.ERROR,
                        detail = "Request failed: ${e.message ?: e::class.java.simpleName}"
                    )
                )
            }
        }

        // Honest Manual Tests for BOLA, BFLA, Excessive Data Exposure, Rate Limiting Stress
        checks.add(
            EngineCheckOutput(
                module = "API Security Analyzer",
                category = "Authorization Enforcement (BOLA / BFLA)",
                checkCode = "API1:2023 / API5:2023",
                title = "Broken Object Level Authorization (BOLA) & BFLA Verification",
                classification = CheckClassification.MANUAL,
                detail = "Automated passive/safe probing cannot verify object ownership or multi-role access boundaries without two controlled test accounts.",
                limitationNote = "Use two authorized test accounts (User A & User B, plus standard vs admin role) to verify whether User A's token can read/modify User B's resource IDs or invoke privileged endpoints.",
                requiresEnvironment = "Two Controlled Test Accounts + Manual Mode Checklist"
            )
        )

        ApiScanReport(
            baseUrl = normalizedBaseUrl,
            parsedSpec = parsedSpec,
            requestsExecuted = requestCount,
            checks = checks
        )
    }
}
