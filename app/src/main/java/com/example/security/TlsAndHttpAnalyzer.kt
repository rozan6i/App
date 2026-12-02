package com.example.security

import com.example.domain.model.CheckClassification
import com.example.domain.model.ScanMode
import com.example.domain.model.Severity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.net.URI
import java.security.cert.X509Certificate
import java.util.Date
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLPeerUnverifiedException

data class WebScanConfig(
    val mode: ScanMode,
    val timeoutSeconds: Long = 12L,
    val rateLimitDelayMs: Long = 350L,
    val maxRequests: Int = 12,
    val enableOsvCveLookup: Boolean = true
)

data class WebScanReport(
    val targetHost: String,
    val requestsExecuted: Int,
    val detectedLibraries: List<String>,
    val checks: List<EngineCheckOutput>
)

/**
 * Modular Website, TLS, HTTP Header, WebApp Passive, and Dependency Analyzer.
 * Strictly respects ScopeValidator, request budgets, rate limits, and honest 6-state results.
 */
object TlsAndHttpAnalyzer {

    suspend fun runScan(
        normalizedHttpsUrl: String,
        host: String,
        config: WebScanConfig,
        onProgress: (String) -> Unit = {}
    ): WebScanReport = withContext(Dispatchers.IO) {
        val checks = mutableListOf<EngineCheckOutput>()
        val detectedLibs = mutableListOf<String>()
        var requestCount = 0

        val strictClient = OkHttpClient.Builder()
            .connectTimeout(config.timeoutSeconds, TimeUnit.SECONDS)
            .readTimeout(config.timeoutSeconds, TimeUnit.SECONDS)
            .followRedirects(false)
            .build()

        val redirectFollowClient = strictClient.newBuilder()
            .followRedirects(true)
            .followSslRedirects(true)
            .build()

        val httpsUrl = normalizedHttpsUrl.replaceFirst(Regex("^http://", RegexOption.IGNORE_CASE), "https://")
        val httpUrl = "http://$host/"

        // 1. HTTPS Availability & TLS Handshake / Certificate Analysis
        onProgress("Inspecting TLS handshake & X.509 certificate for $host...")
        var primaryResponseHeaders = okhttp3.Headers.headersOf()
        var primaryBody = ""
        var primaryStatusCode = 0
        var httpsReachable = false

        try {
            requestCount++
            val req = Request.Builder()
                .url(httpsUrl)
                .header("User-Agent", "SecAuditor-Authorized-Assessment/1.0")
                .get()
                .build()

            redirectFollowClient.newCall(req).execute().use { resp ->
                httpsReachable = true
                primaryStatusCode = resp.code
                primaryResponseHeaders = resp.headers
                primaryBody = resp.body?.string()?.take(250_000) ?: ""

                val handshake = resp.handshake
                val tlsVersion = handshake?.tlsVersion?.javaName ?: "Unknown"
                val cipherSuite = handshake?.cipherSuite?.javaName ?: "Unknown"
                val peerCert = handshake?.peerCertificates?.firstOrNull() as? X509Certificate

                // TLS Protocol Check
                val tlsClassification = when (tlsVersion) {
                    "TLSv1.3", "TLSv1.2" -> CheckClassification.PASS
                    "TLSv1.1", "TLSv1", "SSLv3" -> CheckClassification.FAIL
                    else -> CheckClassification.WARNING
                }
                checks.add(
                    EngineCheckOutput(
                        module = "TLS Analyzer",
                        category = "HTTPS & TLS",
                        checkCode = "WSTG-CRYP-01",
                        title = "HTTPS Availability & TLS Protocol Version",
                        classification = tlsClassification,
                        detail = "HTTPS reachable (HTTP $primaryStatusCode). Negotiated protocol: $tlsVersion, Cipher: $cipherSuite.",
                        evidenceExcerpt = "Target: $httpsUrl\nHTTP Status: $primaryStatusCode\nTLS: $tlsVersion\nCipher: $cipherSuite",
                        suggestedFinding = if (tlsClassification == CheckClassification.FAIL) {
                            SuggestedFindingTemplate(
                                title = "Deprecated TLS Protocol Supported ($tlsVersion)",
                                affectedAsset = host,
                                affectedComponent = "TLS Endpoint ($httpsUrl)",
                                category = "Transport Layer Security",
                                severity = Severity.MEDIUM,
                                cweId = "CWE-326",
                                owaspRef = "OWASP A02:2021 / WSTG-CRYP-01",
                                description = "Server negotiated deprecated transport protocol $tlsVersion.",
                                technicalEvidence = "TLS Protocol: $tlsVersion\nCipher Suite: $cipherSuite",
                                reproductionSteps = "Connect via TLS client to $host:443 and inspect negotiated protocol.",
                                impact = "Deprecated TLS versions are susceptible to protocol downgrade and cryptographic attacks.",
                                likelihood = "Medium",
                                businessRisk = "Medium — Weakens transport confidentiality.",
                                remediation = "Disable TLS 1.0/1.1 and enforce TLS 1.2+ (prefer TLS 1.3).",
                                objectivelyVerified = true
                            )
                        } else null
                    )
                )

                // Certificate Validity & Expiration Check
                if (peerCert != null) {
                    val now = Date()
                    val daysRemaining = ((peerCert.notAfter.time - now.time) / (1000L * 60 * 60 * 24))
                    val certClass = when {
                        now.after(peerCert.notAfter) || now.before(peerCert.notBefore) -> CheckClassification.FAIL
                        daysRemaining < 30 -> CheckClassification.WARNING
                        else -> CheckClassification.PASS
                    }
                    checks.add(
                        EngineCheckOutput(
                            module = "TLS Analyzer",
                            category = "HTTPS & TLS",
                            checkCode = "WSTG-CRYP-01",
                            title = "X.509 Certificate Validity & Expiration",
                            classification = certClass,
                            detail = "Certificate valid until ${peerCert.notAfter} ($daysRemaining days remaining). Issuer: ${peerCert.issuerX500Principal.name}.",
                            evidenceExcerpt = "Subject: ${peerCert.subjectX500Principal.name}\nIssuer: ${peerCert.issuerX500Principal.name}\nNotAfter: ${peerCert.notAfter} (${daysRemaining}d)",
                            suggestedFinding = if (certClass == CheckClassification.FAIL) {
                                SuggestedFindingTemplate(
                                    title = "Expired or Not-Yet-Valid TLS Certificate",
                                    affectedAsset = host,
                                    affectedComponent = "TLS Certificate",
                                    category = "Transport Layer Security",
                                    severity = Severity.HIGH,
                                    cweId = "CWE-298",
                                    owaspRef = "WSTG-CRYP-01",
                                    description = "The TLS certificate presented by $host is outside its validity window (${peerCert.notBefore} to ${peerCert.notAfter}).",
                                    technicalEvidence = "Subject: ${peerCert.subjectX500Principal.name}\nNotAfter: ${peerCert.notAfter}",
                                    reproductionSteps = "Establish TLS connection to $host:443 and inspect certificate dates.",
                                    impact = "Clients reject the connection or users bypass warnings, risking MitM interception.",
                                    likelihood = "High",
                                    businessRisk = "High — Service disruption and trust erosion.",
                                    remediation = "Renew and deploy a valid certificate from a trusted CA with automated renewal.",
                                    objectivelyVerified = true
                                )
                            } else null
                        )
                    )
                } else {
                    checks.add(
                        EngineCheckOutput(
                            module = "TLS Analyzer",
                            category = "HTTPS & TLS",
                            checkCode = "WSTG-CRYP-01",
                            title = "X.509 Certificate Inspection",
                            classification = CheckClassification.NOT_TESTED,
                            detail = "Peer certificate metadata was not exposed by the underlying socket handshake."
                        )
                    )
                }
            }
        } catch (e: SSLPeerUnverifiedException) {
            checks.add(
                EngineCheckOutput(
                    module = "TLS Analyzer",
                    category = "HTTPS & TLS",
                    checkCode = "WSTG-CRYP-01",
                    title = "TLS Certificate Chain & Hostname Verification",
                    classification = CheckClassification.FAIL,
                    detail = "Strict TLS verification failed: ${e.message ?: "Peer certificate unverified / hostname mismatch / untrusted CA"}.",
                    evidenceExcerpt = SensitiveDataRedactor.redact("${e::class.java.simpleName}: ${e.message}").sanitizedText,
                    suggestedFinding = SuggestedFindingTemplate(
                        title = "Invalid TLS Certificate or Hostname Mismatch",
                        affectedAsset = host,
                        affectedComponent = httpsUrl,
                        category = "Transport Layer Security",
                        severity = Severity.HIGH,
                        cweId = "CWE-295",
                        owaspRef = "WSTG-CRYP-01 / A02:2021",
                        description = "TLS certificate validation failed against the Android system trust store for $host.",
                        technicalEvidence = "${e::class.java.simpleName}: ${e.message}",
                        reproductionSteps = "Perform standard HTTPS GET request to $httpsUrl.",
                        impact = "Allows active Man-in-the-Middle attackers to intercept traffic without client trust.",
                        likelihood = "High",
                        businessRisk = "High — Transport integrity compromised.",
                        remediation = "Install a valid CA-signed certificate matching the domain SANs and full intermediate chain.",
                        objectivelyVerified = true
                    )
                )
            )
        } catch (e: SSLHandshakeException) {
            checks.add(
                EngineCheckOutput(
                    module = "TLS Analyzer",
                    category = "HTTPS & TLS",
                    checkCode = "WSTG-CRYP-01",
                    title = "TLS Handshake & Trust Verification",
                    classification = CheckClassification.FAIL,
                    detail = "TLS handshake failed: ${e.message ?: "Certificate or protocol negotiation error"}.",
                    evidenceExcerpt = SensitiveDataRedactor.redact("${e::class.java.simpleName}: ${e.message}").sanitizedText
                )
            )
        } catch (e: Exception) {
            checks.add(
                EngineCheckOutput(
                    module = "TLS Analyzer",
                    category = "HTTPS & TLS",
                    checkCode = "WSTG-CRYP-01",
                    title = "HTTPS Availability",
                    classification = CheckClassification.ERROR,
                    detail = "Could not connect to $httpsUrl: ${e.message ?: e::class.java.simpleName}",
                    evidenceExcerpt = e::class.java.simpleName
                )
            )
        }

        // 2. HTTP -> HTTPS Redirection Check
        if (requestCount < config.maxRequests) {
            delay(config.rateLimitDelayMs)
            onProgress("Checking HTTP-to-HTTPS redirection...")
            try {
                requestCount++
                val httpReq = Request.Builder()
                    .url(httpUrl)
                    .header("User-Agent", "SecAuditor-Authorized-Assessment/1.0")
                    .get()
                    .build()
                strictClient.newCall(httpReq).execute().use { resp ->
                    val location = resp.header("Location").orEmpty()
                    val redirectsToHttps = resp.code in setOf(301, 302, 307, 308) &&
                        location.startsWith("https://", ignoreCase = true)
                    checks.add(
                        EngineCheckOutput(
                            module = "TLS Analyzer",
                            category = "HTTPS & TLS",
                            checkCode = "WSTG-CRYP-01",
                            title = "HTTP to HTTPS Redirection",
                            classification = when {
                                redirectsToHttps -> CheckClassification.PASS
                                resp.code in 200..299 -> CheckClassification.FAIL
                                else -> CheckClassification.WARNING
                            },
                            detail = when {
                                redirectsToHttps -> "HTTP $httpUrl cleanly redirects (${resp.code}) to $location."
                                resp.code in 200..299 -> "Plaintext HTTP $httpUrl returned HTTP ${resp.code} without redirecting to HTTPS."
                                else -> "HTTP $httpUrl returned HTTP ${resp.code} (Location: ${location.ifBlank { "none" }})."
                            },
                            evidenceExcerpt = "Request: GET $httpUrl\nStatus: ${resp.code}\nLocation: ${location.ifBlank { "<absent>" }}",
                            suggestedFinding = if (resp.code in 200..299) {
                                SuggestedFindingTemplate(
                                    title = "Missing HTTP to HTTPS Redirection",
                                    affectedAsset = host,
                                    affectedComponent = httpUrl,
                                    category = "Transport Layer Security",
                                    severity = Severity.MEDIUM,
                                    cweId = "CWE-319",
                                    owaspRef = "WSTG-CRYP-01",
                                    description = "Accessing $httpUrl over plaintext HTTP returned HTTP ${resp.code} instead of redirecting to HTTPS.",
                                    technicalEvidence = "GET $httpUrl -> HTTP ${resp.code}",
                                    reproductionSteps = "Issue an unencrypted HTTP GET request to $httpUrl without following redirects.",
                                    impact = "Users visiting via plain domain or http:// links transmit data over cleartext.",
                                    likelihood = "Medium",
                                    businessRisk = "Medium — Session/traffic exposure on initial request.",
                                    remediation = "Configure 301 Permanent Redirect from HTTP (port 80) to HTTPS (port 443) and enable HSTS.",
                                    objectivelyVerified = true
                                )
                            } else null
                        )
                    )
                }
            } catch (e: Exception) {
                checks.add(
                    EngineCheckOutput(
                        module = "TLS Analyzer",
                        category = "HTTPS & TLS",
                        checkCode = "WSTG-CRYP-01",
                        title = "HTTP to HTTPS Redirection",
                        classification = CheckClassification.WARNING,
                        detail = "Plaintext HTTP port 80 did not respond or was refused (${e::class.java.simpleName}). Confirm whether port 80 is intentionally closed."
                    )
                )
            }
        }

        // 3. HTTP Security Headers & Cookie Analysis (from live HTTPS response)
        if (httpsReachable) {
            onProgress("Analyzing HTTP security headers & cookie attributes...")
            analyzeHeaders(host, httpsUrl, primaryResponseHeaders, checks)
            analyzeCookies(host, primaryResponseHeaders, checks)

            // Passive CORS check (safe Origin reflection check)
            if (requestCount < config.maxRequests) {
                delay(config.rateLimitDelayMs)
                onProgress("Performing passive CORS origin reflection check...")
                checkCorsHeader(httpsUrl, host, strictClient, checks)?.let { requestCount += it }
            }

            // 4. Web App Passive Inspection (HTML body analysis)
            if (primaryBody.isNotBlank()) {
                onProgress("Scanning fetched HTML for mixed content, inline script sinks & library versions...")
                analyzeHtmlPassive(host, httpsUrl, primaryBody, detectedLibs, checks)
            }

            // 5. Dependency CVE check (OSV.dev API if enabled & libraries detected)
            if (detectedLibs.isNotEmpty() && config.enableOsvCveLookup) {
                onProgress("Querying OSV.dev advisory database for detected JS libraries...")
                queryOsvForLibraries(detectedLibs, redirectFollowClient, checks)
            } else if (detectedLibs.isNotEmpty()) {
                checks.add(
                    EngineCheckOutput(
                        module = "Dependency Analyzer",
                        category = "Dependency Security",
                        checkCode = "WSTG-CONF-04",
                        title = "Known CVE Matching for Detected Libraries",
                        classification = CheckClassification.NOT_TESTED,
                        detail = "OSV.dev lookup disabled in Settings. Detected libraries: ${detectedLibs.joinToString(", ")}.",
                        limitationNote = "Enable OSV.dev advisory lookup in Settings or verify versions manually against NVD."
                    )
                )
            }

            // 6. Controlled Standard Mode Non-Destructive Checks
            if (config.mode == ScanMode.STANDARD && requestCount < config.maxRequests) {
                onProgress("Running controlled Standard Mode non-destructive configuration checks...")
                val used = runStandardSafeChecks(host, httpsUrl, redirectFollowClient, config, requestCount, checks)
                requestCount += used
            } else if (config.mode == ScanMode.PASSIVE) {
                checks.add(
                    EngineCheckOutput(
                        module = "Website Scanner",
                        category = "Configuration & Exposure",
                        checkCode = "WSTG-CONF-05",
                        title = "Controlled Sensitive Path & Directory Exposure Probing",
                        classification = CheckClassification.NOT_TESTED,
                        detail = "Skipped in Passive Mode. Switch to Standard Mode (with authorization) to perform rate-limited non-destructive checks for /.git/HEAD, security.txt, and directory listings."
                    )
                )
            }
        }

        // 7. Honest Manual Verification Requirements (SQLi, Auth, File Upload, Business Logic)
        checks.add(
            EngineCheckOutput(
                module = "Website Scanner",
                category = "Web Application Security",
                checkCode = "WSTG-INPV-05 / WSTG-ATHN",
                title = "SQL Injection, Authentication & File Upload Verification",
                classification = CheckClassification.MANUAL,
                detail = "Automated mobile scanning does not run destructive SQLi/XSS exploitation payloads, brute-force authentication, or arbitrary file uploads.",
                limitationNote = "Follow the guided Manual Mode procedures in Project Workflow (Stage 6) using controlled test accounts and safe input validation verification.",
                requiresEnvironment = "Manual Tester Verification / Authorized Intercepting Proxy"
            )
        )

        WebScanReport(
            targetHost = host,
            requestsExecuted = requestCount,
            detectedLibraries = detectedLibs,
            checks = checks
        )
    }

    private fun analyzeHeaders(
        host: String,
        url: String,
        headers: okhttp3.Headers,
        checks: MutableList<EngineCheckOutput>
    ) {
        val hsts = headers["Strict-Transport-Security"]
        val hstsOk = hsts != null && hsts.contains("max-age=", ignoreCase = true)
        checks.add(
            EngineCheckOutput(
                module = "HTTP Header Analyzer",
                category = "HTTP Security Headers",
                checkCode = "WSTG-CONF-07",
                title = "Strict-Transport-Security (HSTS)",
                classification = if (hstsOk) CheckClassification.PASS else CheckClassification.WARNING,
                detail = if (hstsOk) "HSTS header configured: $hsts" else "Strict-Transport-Security header is missing on $url.",
                evidenceExcerpt = "Strict-Transport-Security: ${hsts ?: "<missing>"}",
                suggestedFinding = if (!hstsOk) {
                    SuggestedFindingTemplate(
                        title = "Missing HTTP Strict-Transport-Security (HSTS) Header",
                        affectedAsset = host,
                        affectedComponent = url,
                        category = "Security Headers",
                        severity = Severity.LOW,
                        cweId = "CWE-523",
                        owaspRef = "WSTG-CONF-07",
                        description = "The HTTPS response omits the Strict-Transport-Security header (security hardening observation).",
                        technicalEvidence = "Response from $url did not include Strict-Transport-Security.",
                        reproductionSteps = "Send HTTPS GET request to $url and inspect response headers.",
                        impact = "Browsers may attempt initial plaintext HTTP connections before redirection.",
                        likelihood = "Low",
                        businessRisk = "Low — Hardening gap unless combined with missing HTTP->HTTPS redirect.",
                        remediation = "Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains",
                        objectivelyVerified = true
                    )
                } else null
            )
        )

        val csp = headers["Content-Security-Policy"]
        val cspWeak = csp != null && (csp.contains("unsafe-inline", true) || csp.contains("unsafe-eval", true))
        checks.add(
            EngineCheckOutput(
                module = "HTTP Header Analyzer",
                category = "HTTP Security Headers",
                checkCode = "WSTG-CONF-12",
                title = "Content-Security-Policy (CSP)",
                classification = when {
                    csp == null -> CheckClassification.WARNING
                    cspWeak -> CheckClassification.WARNING
                    else -> CheckClassification.PASS
                },
                detail = when {
                    csp == null -> "Content-Security-Policy header is not present (hardening observation; verify XSS defenses separately)."
                    cspWeak -> "CSP present but permits 'unsafe-inline' or 'unsafe-eval', reducing XSS mitigation strength."
                    else -> "Content-Security-Policy header is present without unsafe-inline/unsafe-eval."
                },
                evidenceExcerpt = "Content-Security-Policy: ${csp?.take(300) ?: "<missing>"}"
            )
        )

        val xcto = headers["X-Content-Type-Options"]
        checks.add(
            EngineCheckOutput(
                module = "HTTP Header Analyzer",
                category = "HTTP Security Headers",
                checkCode = "WSTG-CONF-07",
                title = "X-Content-Type-Options",
                classification = if (xcto.equals("nosniff", ignoreCase = true)) CheckClassification.PASS else CheckClassification.WARNING,
                detail = if (xcto.equals("nosniff", true)) "X-Content-Type-Options: nosniff is enforced." else "X-Content-Type-Options: nosniff is missing (received: ${xcto ?: "<missing>"}).",
                evidenceExcerpt = "X-Content-Type-Options: ${xcto ?: "<missing>"}"
            )
        )

        val xfo = headers["X-Frame-Options"]
        val hasFrameAncestors = csp?.contains("frame-ancestors", ignoreCase = true) == true
        checks.add(
            EngineCheckOutput(
                module = "HTTP Header Analyzer",
                category = "HTTP Security Headers",
                checkCode = "WSTG-CLNT-09",
                title = "Clickjacking Protection (X-Frame-Options / CSP frame-ancestors)",
                classification = if (xfo != null || hasFrameAncestors) CheckClassification.PASS else CheckClassification.WARNING,
                detail = if (xfo != null || hasFrameAncestors) {
                    "Framing protection present (X-Frame-Options=${xfo ?: "none"}, CSP frame-ancestors=$hasFrameAncestors)."
                } else {
                    "Neither X-Frame-Options nor CSP frame-ancestors is configured."
                },
                evidenceExcerpt = "X-Frame-Options: ${xfo ?: "<missing>"}\nCSP frame-ancestors: $hasFrameAncestors"
            )
        )

        val referrer = headers["Referrer-Policy"]
        checks.add(
            EngineCheckOutput(
                module = "HTTP Header Analyzer",
                category = "HTTP Security Headers",
                checkCode = "WSTG-CONF-07",
                title = "Referrer-Policy & Permissions-Policy",
                classification = if (referrer != null && headers["Permissions-Policy"] != null) CheckClassification.PASS else CheckClassification.WARNING,
                detail = "Referrer-Policy: ${referrer ?: "<missing>"} | Permissions-Policy: ${headers["Permissions-Policy"]?.take(80) ?: "<missing>"}.",
                evidenceExcerpt = "Referrer-Policy: ${referrer ?: "<missing>"}\nPermissions-Policy: ${headers["Permissions-Policy"] ?: "<missing>"}"
            )
        )

        val disclosureHeaders = listOf("Server", "X-Powered-By", "X-AspNet-Version", "X-Generator")
            .mapNotNull { name -> headers[name]?.let { "$name: $it" } }
        checks.add(
            EngineCheckOutput(
                module = "HTTP Header Analyzer",
                category = "Information Disclosure",
                checkCode = "WSTG-INFO-02",
                title = "Technology Banner & Version Header Exposure",
                classification = if (disclosureHeaders.isNotEmpty()) CheckClassification.WARNING else CheckClassification.PASS,
                detail = if (disclosureHeaders.isNotEmpty()) {
                    "Server/framework headers expose technology metadata (observation only): ${disclosureHeaders.joinToString("; ")}."
                } else {
                    "No X-Powered-By or verbose server version banners observed."
                },
                evidenceExcerpt = disclosureHeaders.joinToString("\n").ifBlank { "No disclosure headers present." }
            )
        )
    }

    private fun analyzeCookies(
        host: String,
        headers: okhttp3.Headers,
        checks: MutableList<EngineCheckOutput>
    ) {
        val cookies = headers.values("Set-Cookie")
        if (cookies.isEmpty()) {
            checks.add(
                EngineCheckOutput(
                    module = "HTTP Header Analyzer",
                    category = "Session & Cookie Security",
                    checkCode = "WSTG-SESS-02",
                    title = "Set-Cookie Security Attributes",
                    classification = CheckClassification.PASS,
                    detail = "No Set-Cookie headers were issued on the unauthenticated landing response."
                )
            )
            return
        }

        val issues = mutableListOf<String>()
        val redactedCookies = mutableListOf<String>()
        cookies.forEach { raw ->
            val name = raw.substringBefore('=').trim()
            val lower = raw.lowercase()
            val missing = mutableListOf<String>()
            if (!lower.contains("secure")) missing.add("Secure")
            if (!lower.contains("httponly")) missing.add("HttpOnly")
            if (!lower.contains("samesite=")) missing.add("SameSite")
            if (missing.isNotEmpty()) {
                issues.add("Cookie '$name' missing: ${missing.joinToString(", ")}")
            }
            redactedCookies.add(SensitiveDataRedactor.redact("Set-Cookie: $raw").sanitizedText)
        }

        checks.add(
            EngineCheckOutput(
                module = "HTTP Header Analyzer",
                category = "Session & Cookie Security",
                checkCode = "WSTG-SESS-02",
                title = "Set-Cookie Attributes (Secure / HttpOnly / SameSite)",
                classification = if (issues.isNotEmpty()) CheckClassification.WARNING else CheckClassification.PASS,
                detail = if (issues.isNotEmpty()) {
                    "${issues.size} cookie(s) missing recommended security flags: ${issues.joinToString("; ")}."
                } else {
                    "All ${cookies.size} cookie(s) include Secure, HttpOnly, and SameSite attributes."
                },
                evidenceExcerpt = redactedCookies.joinToString("\n"),
                suggestedFinding = if (issues.any { it.contains("Secure") || it.contains("HttpOnly") }) {
                    SuggestedFindingTemplate(
                        title = "Cookie Missing Security Attributes",
                        affectedAsset = host,
                        affectedComponent = "HTTP Set-Cookie Header",
                        category = "Session Management",
                        severity = Severity.LOW,
                        cweId = "CWE-614",
                        owaspRef = "WSTG-SESS-02",
                        description = "Observed Set-Cookie directive(s) missing Secure, HttpOnly, or SameSite attributes. Verify whether the cookie carries sensitive session state.",
                        technicalEvidence = redactedCookies.joinToString("\n"),
                        reproductionSteps = "Inspect Set-Cookie headers returned by $host.",
                        impact = "Session cookies without Secure/HttpOnly may be exposed over cleartext or client-side script if XSS exists.",
                        likelihood = "Low",
                        businessRisk = "Low to Medium depending on cookie sensitivity.",
                        remediation = "Set Secure, HttpOnly, and SameSite=Lax/Strict on all session and authentication cookies.",
                        objectivelyVerified = false
                    )
                } else null
            )
        )
    }

    private fun checkCorsHeader(
        httpsUrl: String,
        host: String,
        client: OkHttpClient,
        checks: MutableList<EngineCheckOutput>
    ): Int? {
        return try {
            val probeOrigin = "https://scope-check.invalid"
            val req = Request.Builder()
                .url(httpsUrl)
                .header("Origin", probeOrigin)
                .header("User-Agent", "SecAuditor-Authorized-Assessment/1.0")
                .get()
                .build()
            client.newCall(req).execute().use { resp ->
                val acao = resp.header("Access-Control-Allow-Origin")
                val acac = resp.header("Access-Control-Allow-Credentials")
                val reflectedWithCreds = acao.equals(probeOrigin, true) && acac.equals("true", true)
                val reflected = acao.equals(probeOrigin, true)
                val wildcardWithCreds = acao == "*" && acac.equals("true", true)

                val classification = when {
                    reflectedWithCreds -> CheckClassification.FAIL
                    reflected || wildcardWithCreds || acao == "*" -> CheckClassification.WARNING
                    else -> CheckClassification.PASS
                }
                checks.add(
                    EngineCheckOutput(
                        module = "HTTP Header Analyzer",
                        category = "CORS Configuration",
                        checkCode = "WSTG-CLNT-07",
                        title = "Cross-Origin Resource Sharing (CORS) Policy",
                        classification = classification,
                        detail = when {
                            reflectedWithCreds -> "Arbitrary Origin ($probeOrigin) reflected in Access-Control-Allow-Origin with Access-Control-Allow-Credentials: true!"
                            reflected -> "Origin header reflected ($acao) without credentials flag. Verify sensitivity of endpoint data."
                            acao == "*" -> "Wildcard Access-Control-Allow-Origin: * configured. Confirm only public unauthenticated data is served."
                            else -> "CORS did not reflect arbitrary origin (ACAO=${acao ?: "<absent>"})."
                        },
                        evidenceExcerpt = "Probe Origin: $probeOrigin\nAccess-Control-Allow-Origin: ${acao ?: "<absent>"}\nAccess-Control-Allow-Credentials: ${acac ?: "<absent>"}",
                        suggestedFinding = if (reflectedWithCreds) {
                            SuggestedFindingTemplate(
                                title = "Permissive CORS Origin Reflection with Credentials",
                                affectedAsset = host,
                                affectedComponent = httpsUrl,
                                category = "CORS Misconfiguration",
                                severity = Severity.HIGH,
                                cweId = "CWE-942",
                                owaspRef = "WSTG-CLNT-07 / A05:2021",
                                description = "Server reflects arbitrary untrusted Origin headers alongside Access-Control-Allow-Credentials: true.",
                                technicalEvidence = "Origin: $probeOrigin -> ACAO: $acao, ACAC: $acac",
                                reproductionSteps = "Send GET request to $httpsUrl with Origin: https://untrusted.example and observe ACAO/ACAC headers.",
                                impact = "Malicious third-party sites can make authenticated cross-origin requests and read sensitive responses.",
                                likelihood = "Medium",
                                businessRisk = "High — Cross-origin authenticated data disclosure.",
                                remediation = "Validate Origin against a strict allowlist of trusted origins and avoid dynamic reflection.",
                                objectivelyVerified = true
                            )
                        } else null
                    )
                )
            }
            1
        } catch (_: Exception) {
            null
        }
    }

    private fun analyzeHtmlPassive(
        host: String,
        httpsUrl: String,
        html: String,
        detectedLibsOut: MutableList<String>,
        checks: MutableList<EngineCheckOutput>
    ) {
        // Mixed Content check
        val mixedRegex = Regex("""(?:src|href|action)\s*=\s*["'](http://[^"']+)["']""", RegexOption.IGNORE_CASE)
        val mixedMatches = mixedRegex.findAll(html).map { it.groupValues[1] }.distinct().take(10).toList()
        checks.add(
            EngineCheckOutput(
                module = "Website Scanner",
                category = "Mixed Content & Resource Loading",
                checkCode = "WSTG-CRYP-03",
                title = "Mixed Content / Insecure HTTP Subresources",
                classification = if (mixedMatches.isNotEmpty()) CheckClassification.WARNING else CheckClassification.PASS,
                detail = if (mixedMatches.isNotEmpty()) {
                    "Found ${mixedMatches.size} http:// resource reference(s) inside HTTPS page HTML."
                } else {
                    "No cleartext http:// script, stylesheet, or image references found in landing HTML."
                },
                evidenceExcerpt = mixedMatches.joinToString("\n").ifBlank { "No mixed content URLs detected." }
            )
        )

        // DOM XSS Passive Sink Indicators (Honest manual classification, not false-positive FAIL)
        val sinkRegex = Regex("""\b(innerHTML|outerHTML|document\.write|eval\(|insertAdjacentHTML)\b""")
        val sinkMatches = sinkRegex.findAll(html).map { it.value }.distinct().toList()
        if (sinkMatches.isNotEmpty()) {
            checks.add(
                EngineCheckOutput(
                    module = "Website Scanner",
                    category = "Client-Side Code Review",
                    checkCode = "WSTG-CLNT-01",
                    title = "DOM Sink Pattern Indicators (Manual Verification Needed)",
                    classification = CheckClassification.MANUAL,
                    detail = "Observed JavaScript DOM sinks (${sinkMatches.joinToString(", ")}) in page source. Sink presence alone is NOT a vulnerability; verify whether untrusted input flows into them.",
                    evidenceExcerpt = "Matched sink symbols: ${sinkMatches.joinToString(", ")}",
                    limitationNote = "Requires manual data-flow taint analysis in browser DevTools to confirm whether user-controlled sources reach these sinks."
                )
            )
        }

        // Exposed JS Libraries Version Detection
        val libPatterns = listOf(
            "jquery" to Regex("""jquery[-./](\d+\.\d+\.\d+)""", RegexOption.IGNORE_CASE),
            "bootstrap" to Regex("""bootstrap[-./](\d+\.\d+\.\d+)""", RegexOption.IGNORE_CASE),
            "lodash" to Regex("""lodash[-./](\d+\.\d+\.\d+)""", RegexOption.IGNORE_CASE),
            "angular" to Regex("""angular(?:\.min)?[-./](\d+\.\d+\.\d+)""", RegexOption.IGNORE_CASE),
            "react" to Regex("""react(?:-dom)?[@/](\d+\.\d+\.\d+)""", RegexOption.IGNORE_CASE)
        )
        libPatterns.forEach { (lib, regex) ->
            regex.findAll(html).forEach { m ->
                val tag = "$lib@${m.groupValues[1]}"
                if (tag !in detectedLibsOut) detectedLibsOut.add(tag)
            }
        }
        checks.add(
            EngineCheckOutput(
                module = "Dependency Analyzer",
                category = "Dependency Security",
                checkCode = "WSTG-INFO-08",
                title = "Publicly Exposed Frontend Library Versions",
                classification = if (detectedLibsOut.isNotEmpty()) CheckClassification.WARNING else CheckClassification.PASS,
                detail = if (detectedLibsOut.isNotEmpty()) {
                    "Detected ${detectedLibsOut.size} library version string(s) in HTML references: ${detectedLibsOut.joinToString(", ")}."
                } else {
                    "No versioned JS library filenames matched in landing HTML."
                },
                evidenceExcerpt = detectedLibsOut.joinToString("\n").ifBlank { "None detected." }
            )
        )
    }

    private fun queryOsvForLibraries(
        libs: List<String>,
        client: OkHttpClient,
        checks: MutableList<EngineCheckOutput>
    ) {
        val jsonMedia = "application/json; charset=utf-8".toMediaType()
        libs.take(5).forEach { libTag ->
            val name = libTag.substringBefore('@')
            val version = libTag.substringAfter('@')
            try {
                val payload = JSONObject().apply {
                    put("version", version)
                    put("package", JSONObject().apply {
                        put("name", name)
                        put("ecosystem", "npm")
                    })
                }.toString()

                val req = Request.Builder()
                    .url("https://api.osv.dev/v1/query")
                    .post(payload.toRequestBody(jsonMedia))
                    .build()

                client.newCall(req).execute().use { resp ->
                    if (!resp.isSuccessful) {
                        checks.add(
                            EngineCheckOutput(
                                module = "Dependency Analyzer",
                                category = "Dependency Security",
                                checkCode = "OSV-LOOKUP",
                                title = "OSV Vulnerability Lookup: $libTag",
                                classification = CheckClassification.ERROR,
                                detail = "OSV.dev returned HTTP ${resp.code}."
                            )
                        )
                        return@use
                    }
                    val body = resp.body?.string().orEmpty()
                    val root = JSONObject(body)
                    val vulns: JSONArray? = root.optJSONArray("vulns")
                    if (vulns == null || vulns.length() == 0) {
                        checks.add(
                            EngineCheckOutput(
                                module = "Dependency Analyzer",
                                category = "Dependency Security",
                                checkCode = "OSV-LOOKUP",
                                title = "OSV Vulnerability Lookup: $libTag",
                                classification = CheckClassification.PASS,
                                detail = "No advisories returned by OSV.dev for npm:$name@$version."
                            )
                        )
                    } else {
                        val ids = (0 until minOf(vulns.length(), 6)).mapNotNull { idx ->
                            val v = vulns.optJSONObject(idx)
                            val aliases = v?.optJSONArray("aliases")
                            val cve = (0 until (aliases?.length() ?: 0))
                                .mapNotNull { aliases?.optString(it) }
                                .firstOrNull { it.startsWith("CVE-") }
                            cve ?: v?.optString("id")
                        }
                        checks.add(
                            EngineCheckOutput(
                                module = "Dependency Analyzer",
                                category = "Dependency Security",
                                checkCode = "WSTG-CONF-04",
                                title = "Known Advisories Found for $libTag",
                                classification = CheckClassification.WARNING,
                                detail = "OSV.dev returned ${vulns.length()} advisory match(es) for npm:$name@$version: ${ids.joinToString(", ")}. Verify exploitability in application context.",
                                evidenceExcerpt = "Package: npm:$name@$version\nMatched Advisories (${vulns.length()}): ${ids.joinToString(", ")}"
                            )
                        )
                    }
                }
            } catch (e: Exception) {
                checks.add(
                    EngineCheckOutput(
                        module = "Dependency Analyzer",
                        category = "Dependency Security",
                        checkCode = "OSV-LOOKUP",
                        title = "OSV Vulnerability Lookup: $libTag",
                        classification = CheckClassification.ERROR,
                        detail = "Lookup failed: ${e.message ?: e::class.java.simpleName}"
                    )
                )
            }
        }
    }

    private suspend fun runStandardSafeChecks(
        host: String,
        httpsUrl: String,
        client: OkHttpClient,
        config: WebScanConfig,
        currentCount: Int,
        checks: MutableList<EngineCheckOutput>
    ): Int {
        var count = 0
        val base = httpsUrl.trimEnd('/')
        val safePaths = listOf(
            "/.well-known/security.txt" to "Security Contact Policy (security.txt)",
            "/robots.txt" to "Robots Exclusion File Inspection",
            "/.git/HEAD" to "Exposed Git Repository Check (.git/HEAD)"
        )

        for ((path, label) in safePaths) {
            if (currentCount + count >= config.maxRequests) break
            delay(config.rateLimitDelayMs)
            count++
            try {
                val req = Request.Builder()
                    .url("$base$path")
                    .header("User-Agent", "SecAuditor-Authorized-Assessment/1.0")
                    .get()
                    .build()
                client.newCall(req).execute().use { resp ->
                    val snippet = resp.body?.string()?.take(600).orEmpty()
                    if (path == "/.git/HEAD") {
                        val exposedGit = resp.code == 200 && snippet.contains("ref: refs/")
                        checks.add(
                            EngineCheckOutput(
                                module = "Configuration Analyzer",
                                category = "Sensitive File Exposure",
                                checkCode = "WSTG-CONF-05",
                                title = label,
                                classification = if (exposedGit) CheckClassification.FAIL else CheckClassification.PASS,
                                detail = if (exposedGit) {
                                    "/.git/HEAD is publicly accessible (HTTP 200) and exposes repository ref pointers!"
                                } else {
                                    "/.git/HEAD returned HTTP ${resp.code} (not exposed)."
                                },
                                evidenceExcerpt = "GET $base$path -> HTTP ${resp.code}\n${SensitiveDataRedactor.redact(snippet.take(200)).sanitizedText}",
                                suggestedFinding = if (exposedGit) {
                                    SuggestedFindingTemplate(
                                        title = "Exposed .git Repository Metadata",
                                        affectedAsset = host,
                                        affectedComponent = "$base/.git/HEAD",
                                        category = "Information Disclosure",
                                        severity = Severity.HIGH,
                                        cweId = "CWE-538",
                                        owaspRef = "WSTG-CONF-05",
                                        description = "The web server serves /.git/HEAD with valid Git ref metadata.",
                                        technicalEvidence = "GET $base/.git/HEAD -> 200 OK\n${snippet.take(120)}",
                                        reproductionSteps = "Request $base/.git/HEAD and confirm 'ref: refs/' response.",
                                        impact = "Source code, commit history, and configuration files may be downloadable.",
                                        likelihood = "High",
                                        businessRisk = "High — Intellectual property and credential exposure.",
                                        remediation = "Remove .git directories from web roots and deny access to dotfiles at the web server/CDN.",
                                        objectivelyVerified = true
                                    )
                                } else null
                            )
                        )
                    } else {
                        checks.add(
                            EngineCheckOutput(
                                module = "Configuration Analyzer",
                                category = "Public Configuration",
                                checkCode = "WSTG-INFO-03",
                                title = label,
                                classification = CheckClassification.PASS,
                                detail = "GET $path returned HTTP ${resp.code}.",
                                evidenceExcerpt = SensitiveDataRedactor.redact(snippet.take(250)).sanitizedText
                            )
                        )
                    }
                }
            } catch (e: Exception) {
                checks.add(
                    EngineCheckOutput(
                        module = "Configuration Analyzer",
                        category = "Configuration & Exposure",
                        checkCode = "WSTG-CONF-05",
                        title = label,
                        classification = CheckClassification.ERROR,
                        detail = "Check failed: ${e.message ?: e::class.java.simpleName}"
                    )
                )
            }
        }
        return count
    }
}
