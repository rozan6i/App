package com.example.security

import com.example.domain.model.AssessmentType

data class StageTemplate(
    val stageNumber: Int,
    val title: String
)

data class ManualProcedureTemplate(
    val standard: String,
    val controlId: String,
    val title: String,
    val procedureSteps: String,
    val expectedResult: String,
    val applicableTypes: Set<AssessmentType>
)

data class ExpertLearningGuidance(
    val whyExpertsTest: String,
    val secureFixExample: String
)

object MethodologyRepository {

    val elevenStages = listOf(
        StageTemplate(1, "Scope Definition"),
        StageTemplate(2, "Asset Discovery"),
        StageTemplate(3, "Security Configuration Review"),
        StageTemplate(4, "Automated Passive Scanning"),
        StageTemplate(5, "Controlled Active Testing"),
        StageTemplate(6, "Manual Security Verification"),
        StageTemplate(7, "Vulnerability Classification"),
        StageTemplate(8, "Evidence Collection"),
        StageTemplate(9, "Remediation Guidance"),
        StageTemplate(10, "Retesting"),
        StageTemplate(11, "Final Security Report")
    )

    private val allManualProcedures = listOf(
        ManualProcedureTemplate(
            standard = "WSTG",
            controlId = "WSTG-ATHN-04",
            title = "Authentication & Session Management Review",
            procedureSteps = "1. Log in using a controlled test account.\n2. Verify session identifier rotation upon login.\n3. Confirm logout invalidates the server-side session or revokes refresh tokens.\n4. Check password reset / MFA step-up enforcement.",
            expectedResult = "Session tokens rotate on authentication, expire on logout, and cannot be reused after revocation.",
            applicableTypes = setOf(AssessmentType.WEBSITE, AssessmentType.WEB_APP, AssessmentType.COMBINED)
        ),
        ManualProcedureTemplate(
            standard = "ASVS",
            controlId = "ASVS-V2.2",
            title = "Anti-Automation & Account Lockout Policy Review",
            procedureSteps = "1. Review authentication design documentation or test with a dedicated staging account.\n2. Verify progressive throttling, CAPTCHA/step-up, or IP+account rate limiting on login/OTP endpoints.\n3. Confirm lockout controls do not allow trivial denial-of-service against arbitrary users.",
            expectedResult = "Repeated failed attempts trigger rate-limiting (HTTP 429) or step-up verification without leaking user existence.",
            applicableTypes = setOf(AssessmentType.WEB_APP, AssessmentType.API, AssessmentType.COMBINED)
        ),
        ManualProcedureTemplate(
            standard = "WSTG",
            controlId = "WSTG-SESS-05",
            title = "Cross-Site Request Forgery (CSRF) Verification",
            procedureSteps = "1. Inspect state-changing forms and XHR/fetch requests.\n2. Verify unpredictable anti-CSRF tokens or SameSite=Strict/Lax enforcement.\n3. Confirm custom headers (e.g. Authorization: Bearer) are required and validated server-side.",
            expectedResult = "State-changing requests without a valid CSRF token or matching origin are rejected with HTTP 403.",
            applicableTypes = setOf(AssessmentType.WEBSITE, AssessmentType.WEB_APP, AssessmentType.COMBINED)
        ),
        ManualProcedureTemplate(
            standard = "WSTG",
            controlId = "WSTG-INPV-01 / 05",
            title = "Input Validation: Output Encoding & Parameterized Queries",
            procedureSteps = "1. Use benign canary strings (e.g. audit_canary_7x9) in search/query parameters to observe output encoding.\n2. Verify via code/API behavior that inputs use parameterized queries and strict schema validation.\n3. Confirm context-aware HTML/attribute/JS escaping in rendered templates.",
            expectedResult = "Special characters are contextually encoded and invalid types return clean HTTP 400 validation errors without stack traces.",
            applicableTypes = setOf(AssessmentType.WEBSITE, AssessmentType.WEB_APP, AssessmentType.API, AssessmentType.COMBINED)
        ),
        ManualProcedureTemplate(
            standard = "WSTG",
            controlId = "WSTG-INPV-19",
            title = "Server-Side Request Forgery (SSRF) Architecture Review",
            procedureSteps = "1. Identify features accepting external URLs (webhooks, avatar fetchers, PDF renderers).\n2. Verify server-side URL parsing enforces HTTPS scheme + DNS/IP allowlist.\n3. Confirm private RFC1918 and cloud metadata IPs (169.254.169.254) are blocked at egress.",
            expectedResult = "Server rejects non-allowlisted hosts and private/link-local IP ranges before issuing outbound connections.",
            applicableTypes = setOf(AssessmentType.WEB_APP, AssessmentType.API, AssessmentType.COMBINED)
        ),
        ManualProcedureTemplate(
            standard = "WSTG",
            controlId = "WSTG-BUSL-08",
            title = "File Upload & Path Traversal Review",
            procedureSteps = "1. Review upload endpoints using benign non-executable test files (e.g. valid PNG).\n2. Verify MIME type & magic-byte validation, randomized storage filenames, and non-executable storage domain.\n3. Verify download endpoints reject '../' path segments.",
            expectedResult = "Disallowed file types are rejected with HTTP 400/415, stored outside webroot, and path traversal sequences are normalized/blocked.",
            applicableTypes = setOf(AssessmentType.WEB_APP, AssessmentType.API, AssessmentType.COMBINED)
        ),
        ManualProcedureTemplate(
            standard = "API TOP 10",
            controlId = "API1:2023",
            title = "Broken Object Level Authorization (BOLA / IDOR)",
            procedureSteps = "1. Authenticate as Controlled Test Account A and fetch owned resource ID.\n2. Authenticate as Controlled Test Account B and request Account A's resource ID (read-only GET).\n3. Confirm server enforces ownership check.",
            expectedResult = "Account B receives HTTP 403 Forbidden or 404 Not Found with zero data leakage.",
            applicableTypes = setOf(AssessmentType.API, AssessmentType.WEB_APP, AssessmentType.COMBINED)
        ),
        ManualProcedureTemplate(
            standard = "API TOP 10",
            controlId = "API5:2023",
            title = "Broken Function Level Authorization (BFLA)",
            procedureSteps = "1. Identify administrative or privileged endpoints from OpenAPI spec.\n2. Send a safe request using a standard non-privileged test user token.\n3. Verify role-based access control enforcement.",
            expectedResult = "Privileged operations return HTTP 403 Forbidden for standard user roles.",
            applicableTypes = setOf(AssessmentType.API, AssessmentType.WEB_APP, AssessmentType.COMBINED)
        ),
        ManualProcedureTemplate(
            standard = "API TOP 10",
            controlId = "API3:2023",
            title = "Excessive Data Exposure & Mass Assignment Review",
            procedureSteps = "1. Inspect JSON response schemas on user/profile endpoints for hidden internal fields (passwordHash, internalFlags, PII).\n2. Verify PUT/PATCH DTO allowlisting rejects unprivileged fields like 'role' or 'isAdmin'.",
            expectedResult = "Responses return only UI-required fields and protected attributes cannot be overwritten.",
            applicableTypes = setOf(AssessmentType.API, AssessmentType.WEB_APP, AssessmentType.COMBINED)
        ),
        ManualProcedureTemplate(
            standard = "ASVS",
            controlId = "ASVS-V7.1",
            title = "Security Logging, Auditability & Secret Redaction",
            procedureSteps = "1. Verify authentication successes/failures, privilege changes, and authorization denials emit structured audit logs.\n2. Confirm logs never record passwords, JWTs, API keys, or session cookies.",
            expectedResult = "Security events include timestamp, actor ID, and action while redacting credentials and tokens.",
            applicableTypes = setOf(AssessmentType.WEBSITE, AssessmentType.WEB_APP, AssessmentType.API, AssessmentType.COMBINED)
        ),
        ManualProcedureTemplate(
            standard = "MASVS",
            controlId = "MASVS-STORAGE-1",
            title = "Local Storage, SharedPreferences & SQLite Audit",
            procedureSteps = "1. Run the APK on an authorized lab test device/emulator.\n2. Inspect /data/data/<pkg>/shared_prefs and databases/ after test sign-in.\n3. Verify tokens use Android Keystore / EncryptedSharedPreferences and no secrets sit in plaintext.",
            expectedResult = "Sensitive tokens and PII are encrypted with Keystore-backed keys or kept strictly in memory.",
            applicableTypes = setOf(AssessmentType.ANDROID_APK, AssessmentType.COMBINED)
        ),
        ManualProcedureTemplate(
            standard = "MASTG",
            controlId = "MASTG-NETWORK-02",
            title = "TLS Pinning & Certificate Validation Dynamic Test",
            procedureSteps = "1. Configure an authorized lab test device to route HTTPS through an intercepting proxy with a test CA.\n2. Launch target app and verify whether custom CA is rejected or pinning fails closed.\n3. Confirm WebView does not bypass SSL errors.",
            expectedResult = "App rejects untrusted/intercepting certificates and displays a safe network error.",
            applicableTypes = setOf(AssessmentType.ANDROID_APK, AssessmentType.COMBINED)
        ),
        ManualProcedureTemplate(
            standard = "MASVS",
            controlId = "MASVS-PLATFORM-1",
            title = "Exported Components, PendingIntent & FileProvider Review",
            procedureSteps = "1. Review exported activities/services/receivers flagged by APK Static Analyzer.\n2. Inspect PendingIntent creation flags (FLAG_IMMUTABLE) and FileProvider path scopes in source/JADX.\n3. Verify deep-link URLs validate host, scheme, and parameters before acting.",
            expectedResult = "No internal component can be hijacked via untrusted Intents or overly broad FileProvider paths.",
            applicableTypes = setOf(AssessmentType.ANDROID_APK, AssessmentType.COMBINED)
        ),
        ManualProcedureTemplate(
            standard = "MASVS",
            controlId = "MASVS-RESILIENCE-1",
            title = "Root / Tampering & Clipboard / Backup Hygiene",
            procedureSteps = "1. Verify android:allowBackup / dataExtractionRules excludes sensitive files.\n2. Confirm sensitive fields (passwords/OTPs) do not leak to system clipboard or logcat.\n3. Document root/tamper detection indicators if required by threat model.",
            expectedResult = "Sensitive data is excluded from backups, logs, and clipboard history.",
            applicableTypes = setOf(AssessmentType.ANDROID_APK, AssessmentType.COMBINED)
        )
    )

    private val guidanceByControl = mapOf(
        "WSTG-ATHN-04" to ExpertLearningGuidance(
            whyExpertsTest = "Session fixation or unrevoked tokens after logout let anyone who captured an old session ID continue acting as the user.",
            secureFixExample = "Regenerate session IDs on login, bind refresh tokens to revocation lists server-side, and set HttpOnly + Secure + SameSite=Lax."
        ),
        "ASVS-V2.2" to ExpertLearningGuidance(
            whyExpertsTest = "Endpoints without rate-limiting allow automated credential stuffing or OTP enumeration.",
            secureFixExample = "Enforce sliding-window rate limits per IP + account key (HTTP 429 + Retry-After) and constant-time password hashing (Argon2id)."
        ),
        "WSTG-SESS-05" to ExpertLearningGuidance(
            whyExpertsTest = "If state-changing endpoints rely solely on ambient cookies without CSRF tokens or SameSite, external sites can trigger unwanted user actions.",
            secureFixExample = "Use SameSite=Lax/Strict cookies plus server-verified Synchronizer CSRF tokens, or stateless Authorization: Bearer headers."
        ),
        "WSTG-INPV-01 / 05" to ExpertLearningGuidance(
            whyExpertsTest = "Unvalidated input concatenated into SQL or HTML templates is a primary root cause of injection and XSS.",
            secureFixExample = "Use prepared statements (SELECT * FROM items WHERE id = ?) and framework auto-escaping (React/Compose/templating) instead of string concatenation."
        ),
        "WSTG-INPV-19" to ExpertLearningGuidance(
            whyExpertsTest = "Unrestricted server-side URL fetching can expose internal services or cloud instance metadata endpoints.",
            secureFixExample = "Resolve DNS once, verify the resolved IP is public (reject loopback/RFC1918/169.254.0.0/16), and restrict to an explicit domain allowlist."
        ),
        "WSTG-BUSL-08" to ExpertLearningGuidance(
            whyExpertsTest = "Trusting client Content-Type headers or unsanitized filenames can allow malicious file uploads or arbitrary file reads.",
            secureFixExample = "Validate file magic bytes, generate UUID filenames, store objects on an isolated non-executable bucket, and canonicalize paths."
        ),
        "API1:2023" to ExpertLearningGuidance(
            whyExpertsTest = "BOLA/IDOR is the #1 API risk: an API verifies the user is logged in, but forgets to check whether they own the requested record ID.",
            secureFixExample = "Scope every query to the authenticated principal: WHERE id = :resourceId AND owner_id = :authUserId."
        ),
        "API5:2023" to ExpertLearningGuidance(
            whyExpertsTest = "Admin/moderation routes sometimes exist in code without role middleware attached.",
            secureFixExample = "Deny-by-default authorization middleware enforcing explicit RBAC/ABAC checks on every route handler."
        ),
        "API3:2023" to ExpertLearningGuidance(
            whyExpertsTest = "Returning raw ORM/database entities leaks internal fields, and binding raw JSON bodies to models lets callers modify protected columns.",
            secureFixExample = "Map inputs and outputs through explicit Request/Response DTOs with field allowlisting."
        ),
        "ASVS-V7.1" to ExpertLearningGuidance(
            whyExpertsTest = "Without sanitized audit logs, defenders cannot detect incidents—yet logging raw tokens turns logs into a secondary breach vector.",
            secureFixExample = "Emit structured JSON security events with correlation IDs and run a redaction filter over Authorization, Cookie, and secret fields."
        ),
        "MASVS-STORAGE-1" to ExpertLearningGuidance(
            whyExpertsTest = "Plaintext tokens in SharedPreferences or SQLite can be extracted via backups, rooted devices, or physical forensic access.",
            secureFixExample = "Store sensitive tokens using Android Keystore / EncryptedSharedPreferences or Jetpack Security crypto primitives."
        ),
        "MASTG-NETWORK-02" to ExpertLearningGuidance(
            whyExpertsTest = "Permitting cleartext HTTP or ignoring SSL errors in WebView/TrustManager enables passive interception on public Wi-Fi.",
            secureFixExample = "Use network_security_config.xml with cleartextTrafficPermitted=\"false\", never call SslErrorHandler.proceed(), and pin critical API hosts."
        ),
        "MASVS-PLATFORM-1" to ExpertLearningGuidance(
            whyExpertsTest = "Exported Android components or mutable PendingIntents let co-installed malicious apps trigger internal flows or read protected URIs.",
            secureFixExample = "Set android:exported=\"false\" when internal, use PendingIntent.FLAG_IMMUTABLE, and validate all incoming Intent/deep-link parameters."
        ),
        "MASVS-RESILIENCE-1" to ExpertLearningGuidance(
            whyExpertsTest = "Auto-backups and clipboard history can inadvertently persist sensitive user inputs across devices or apps.",
            secureFixExample = "Set android:allowBackup=\"false\" (or strict data_extraction_rules.xml) and mark sensitive fields with InputType.TYPE_TEXT_VARIATION_PASSWORD."
        )
    )

    fun guidanceFor(controlId: String): ExpertLearningGuidance? = guidanceByControl[controlId]

    fun proceduresFor(type: AssessmentType): List<ManualProcedureTemplate> {
        return allManualProcedures.filter { type in it.applicableTypes }
    }
}
