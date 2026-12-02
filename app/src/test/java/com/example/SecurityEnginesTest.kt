package com.example

import com.example.domain.model.AssessmentType
import com.example.domain.model.AssetCriticality
import com.example.domain.model.CheckClassification
import com.example.domain.model.Cvss4Metrics
import com.example.domain.model.SecurityScoreCalculator
import com.example.domain.model.Severity
import com.example.domain.model.WorkflowStatus
import com.example.security.ApiSecurityAnalyzer
import com.example.security.ApkStaticAnalyzer
import com.example.security.MethodologyRepository
import com.example.security.ScopeCheckResult
import com.example.security.ScopeValidator
import com.example.security.SensitiveDataRedactor
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class SecurityEnginesTest {

    @Test
    fun `sensitive data redactor masks tokens keys cookies and emails`() {
        val raw = """
            Authorization: Bearer super_secret_token_abc123
            Set-Cookie: JSESSIONID=ABC987XYZ; HttpOnly
            apiKey = "AIzaSyD1234567890abcdefghij1234567"
            contact: alice@example.com
        """.trimIndent()

        val result = SensitiveDataRedactor.redact(raw)
        assertTrue(result.redactionCount >= 4)
        assertTrue(!result.sanitizedText.contains("super_secret_token_abc123"))
        assertTrue(!result.sanitizedText.contains("ABC987XYZ"))
        assertTrue(!result.sanitizedText.contains("AIzaSyD1234567890abcdefghij1234567"))
        assertTrue(!result.sanitizedText.contains("alice@example.com"))
    }

    @Test
    fun `scope validator enforces explicit authorization and excludes out of scope hosts`() {
        val blockedNoAuth = ScopeValidator.validateTargetUrl(
            rawUrl = "https://app.acme.com",
            authorizationConfirmed = false,
            authorizedDomain = "acme.com",
            authorizedApiBaseUrl = "",
            testingScope = "",
            excludedTargets = ""
        )
        assertTrue(blockedNoAuth is ScopeCheckResult.Blocked)

        val blockedOutOfScope = ScopeValidator.validateTargetUrl(
            rawUrl = "https://unrelated.org",
            authorizationConfirmed = true,
            authorizedDomain = "acme.com",
            authorizedApiBaseUrl = "",
            testingScope = "",
            excludedTargets = ""
        )
        assertTrue(blockedOutOfScope is ScopeCheckResult.Blocked)

        val blockedExcluded = ScopeValidator.validateTargetUrl(
            rawUrl = "https://payments.acme.com",
            authorizationConfirmed = true,
            authorizedDomain = "acme.com",
            authorizedApiBaseUrl = "",
            testingScope = "",
            excludedTargets = "payments.acme.com"
        )
        assertTrue(blockedExcluded is ScopeCheckResult.Blocked)

        val allowedSubdomain = ScopeValidator.validateTargetUrl(
            rawUrl = "https://api.acme.com/v1",
            authorizationConfirmed = true,
            authorizedDomain = "acme.com",
            authorizedApiBaseUrl = "",
            testingScope = "",
            excludedTargets = "payments.acme.com"
        )
        assertTrue(allowedSubdomain is ScopeCheckResult.Allowed)
    }

    @Test
    fun `apk static analyzer inspects manifest permissions and marks dynamic runtime untested`() {
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zos ->
            val manifestXml = """
                <manifest package="com.test.targetapp" versionCode="12" versionName="2.1.0">
                    <uses-sdk minSdkVersion="24" targetSdkVersion="34" />
                    <uses-permission name="android.permission.INTERNET" />
                    <uses-permission name="android.permission.CAMERA" />
                    <application label="TargetApp" debuggable="true" allowBackup="true" usesCleartextTraffic="true">
                        <activity name=".DeepActivity" exported="true">
                            <intent-filter>
                                <data scheme="myapp" host="open" />
                            </intent-filter>
                        </activity>
                    </application>
                </manifest>
            """.trimIndent()
            zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zos.write(manifestXml.toByteArray(StandardCharsets.UTF_8))
            zos.closeEntry()

            zos.putNextEntry(ZipEntry("classes.dex"))
            zos.write("dex\n035\u0000AES/ECB/PKCS5Padding\u0000setJavaScriptEnabled\u0000".toByteArray(StandardCharsets.UTF_8))
            zos.closeEntry()
        }

        val report = ApkStaticAnalyzer.analyzeBytes(baos.toByteArray(), "sample.apk")
        assertEquals("com.test.targetapp", report.metadata.packageName)
        assertEquals(true, report.metadata.debuggable)
        assertEquals(true, report.metadata.usesCleartextTraffic)
        assertTrue(report.metadata.permissions.contains("android.permission.CAMERA"))
        assertTrue(report.checks.any { it.title.contains("debuggable") && it.classification == CheckClassification.FAIL })
        assertTrue(report.checks.any { it.classification == CheckClassification.NOT_TESTED })
    }

    @Test
    fun `openapi yaml parser extracts operations and security schemes`() {
        val specYaml = """
            openapi: 3.0.1
            info:
              title: Orders API
              version: 1.2.0
            servers:
              - url: https://api.orders.test/v1
            components:
              securitySchemes:
                bearerAuth:
                  type: http
            paths:
              /orders:
                get:
                  summary: List orders
                post:
                  summary: Create order
        """.trimIndent()

        val parsed = ApiSecurityAnalyzer.parseOpenApiSpec(specYaml).getOrThrow()
        assertEquals("Orders API", parsed.title)
        assertEquals(2, parsed.endpoints.size)
        assertTrue(parsed.hasSecuritySchemes)
    }

    @Test
    fun `security score and cvss4 calculator behave transparently`() {
        val emptyScore = SecurityScoreCalculator.calculate(emptyList(), emptyList(), AssetCriticality.MEDIUM)
        assertNull(emptyScore.score)

        val populated = SecurityScoreCalculator.calculate(
            findings = listOf(
                SecurityScoreCalculator.FindingSummaryInput(Severity.HIGH, WorkflowStatus.VERIFIED, true),
                SecurityScoreCalculator.FindingSummaryInput(Severity.LOW, WorkflowStatus.NEEDS_MANUAL_VERIFICATION, false)
            ),
            checks = listOf(CheckClassification.PASS, CheckClassification.FAIL, CheckClassification.NOT_TESTED),
            assetCriticality = AssetCriticality.MEDIUM
        )
        assertNotNull(populated.score)
        assertEquals(1, populated.verifiedHigh)
        assertEquals(1, populated.unverifiedObservations)
        assertEquals(67, populated.coveragePercent)

        val cvss = Cvss4Metrics().calculateBaseScore()
        assertTrue(cvss in 5.0..10.0)
    }

    @Test
    fun `all owasp manual procedures include expert learning guidance`() {
        val procedures = MethodologyRepository.proceduresFor(AssessmentType.COMBINED)
        assertTrue(procedures.size >= 12)
        procedures.forEach { proc ->
            val guide = MethodologyRepository.guidanceFor(proc.controlId)
            assertNotNull("Missing guidance for ${proc.controlId}", guide)
            assertTrue(guide!!.whyExpertsTest.isNotBlank())
            assertTrue(guide.secureFixExample.isNotBlank())
        }
    }
}
