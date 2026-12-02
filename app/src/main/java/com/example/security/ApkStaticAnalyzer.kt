package com.example.security

import android.content.Context
import android.net.Uri
import com.example.domain.model.CheckClassification
import com.example.domain.model.Severity
import java.io.ByteArrayInputStream
import java.io.InputStream
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.zip.ZipInputStream

data class ApkAnalysisReport(
    val metadata: ApkMetadataSummary,
    val checks: List<EngineCheckOutput>
)

/**
 * Real on-device Android APK Static Analyzer.
 * Inspects ZIP structure, SHA-256 integrity, X.509 signing certificate, APK Sig Block 42,
 * binary AndroidManifest.xml (AXML), permissions, exported components, deep links,
 * network_security_config, and bounded DEX string indicators.
 * Explicitly flags checks requiring JADX AST decompilation, emulator, or physical device.
 */
object ApkStaticAnalyzer {

    private const val MAX_MANIFEST_BYTES = 2 * 1024 * 1024
    private const val MAX_DEX_BYTES_PER_FILE = 12 * 1024 * 1024

    private val dangerousPermissionCategories = mapOf(
        "INTERNET" to setOf("android.permission.INTERNET", "android.permission.ACCESS_NETWORK_STATE"),
        "CAMERA" to setOf("android.permission.CAMERA"),
        "MICROPHONE" to setOf("android.permission.RECORD_AUDIO"),
        "LOCATION" to setOf(
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
            "android.permission.ACCESS_BACKGROUND_LOCATION"
        ),
        "CONTACTS" to setOf("android.permission.READ_CONTACTS", "android.permission.WRITE_CONTACTS"),
        "SMS" to setOf(
            "android.permission.READ_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.SEND_SMS"
        ),
        "STORAGE" to setOf(
            "android.permission.READ_EXTERNAL_STORAGE",
            "android.permission.WRITE_EXTERNAL_STORAGE",
            "android.permission.MANAGE_EXTERNAL_STORAGE",
            "android.permission.READ_MEDIA_IMAGES",
            "android.permission.READ_MEDIA_VIDEO"
        ),
        "ACCESSIBILITY" to setOf("android.permission.BIND_ACCESSIBILITY_SERVICE"),
        "BACKGROUND_SERVICES" to setOf(
            "android.permission.FOREGROUND_SERVICE",
            "android.permission.RECEIVE_BOOT_COMPLETED",
            "android.permission.REQUEST_INSTALL_PACKAGES",
            "android.permission.SYSTEM_ALERT_WINDOW"
        )
    )

    fun analyzeFromUri(context: Context, uri: Uri, displayName: String): Result<ApkAnalysisReport> {
        return runCatching {
            val resolver = context.contentResolver
            val rawBytes = resolver.openInputStream(uri)?.use { it.readBytes() }
                ?: throw IllegalStateException("Unable to open selected APK stream.")
            analyzeBytes(rawBytes, displayName)
        }
    }

    fun analyzeBytes(apkBytes: ByteArray, fileName: String): ApkAnalysisReport {
        val digest = MessageDigest.getInstance("SHA-256")
        val sha256 = digest.digest(apkBytes).joinToString("") { "%02x".format(it) }
        val fileSize = apkBytes.size.toLong()
        val hasSigV2Block = containsAsciiMarker(apkBytes, "APK Sig Block 42")

        var manifestBytes: ByteArray? = null
        var netSecBytes: ByteArray? = null
        var certBytes: ByteArray? = null
        var certEntryName = ""
        val dexStrings = LinkedHashSet<String>()
        var dexCount = 0
        val nativeArchs = linkedSetOf<String>()
        var hasValidZipEntries = false

        ZipInputStream(ByteArrayInputStream(apkBytes)).use { zis ->
            var entry = zis.nextEntry
            while (entry != null) {
                hasValidZipEntries = true
                val name = entry.name
                when {
                    name == "AndroidManifest.xml" -> {
                        manifestBytes = readBounded(zis, MAX_MANIFEST_BYTES)
                    }
                    name == "res/xml/network_security_config.xml" -> {
                        netSecBytes = readBounded(zis, 512 * 1024)
                    }
                    name.startsWith("META-INF/") &&
                        (name.endsWith(".RSA", true) || name.endsWith(".DSA", true) || name.endsWith(".EC", true)) -> {
                        certEntryName = name
                        certBytes = readBounded(zis, 256 * 1024)
                    }
                    name.startsWith("classes") && name.endsWith(".dex") -> {
                        dexCount++
                        val dexData = readBounded(zis, MAX_DEX_BYTES_PER_FILE)
                        extractPrintableStrings(dexData, dexStrings)
                    }
                    name.startsWith("lib/") && name.count { it == '/' } >= 2 -> {
                        val arch = name.removePrefix("lib/").substringBefore('/')
                        if (arch.isNotBlank()) nativeArchs.add(arch)
                    }
                }
                zis.closeEntry()
                entry = zis.nextEntry
            }
        }

        if (!hasValidZipEntries) {
            throw IllegalArgumentException("Selected file is not a valid ZIP/APK archive.")
        }

        val manifestRoot = manifestBytes?.let { BinaryXmlParser.parse(it) }
        val packageName = manifestRoot?.attributes?.get("package") ?: "Unknown (manifest parse unavailable)"
        val versionName = manifestRoot?.attributes?.get("versionName") ?: "Unknown"
        val versionCode = manifestRoot?.attributes?.get("versionCode") ?: "Unknown"

        val usesSdk = manifestRoot?.children?.firstOrNull { it.name == "uses-sdk" }
        val minSdk = usesSdk?.attributes?.get("minSdkVersion") ?: "Unspecified"
        val targetSdk = usesSdk?.attributes?.get("targetSdkVersion") ?: "Unspecified"

        val appNode = manifestRoot?.children?.firstOrNull { it.name == "application" }
        val appLabel = appNode?.attributes?.get("label") ?: fileName
        val debuggable = appNode?.attributes?.get("debuggable")?.toBooleanStrictOrNull()
        val allowBackup = appNode?.attributes?.get("allowBackup")?.toBooleanStrictOrNull()
        val usesCleartextTraffic = appNode?.attributes?.get("usesCleartextTraffic")?.toBooleanStrictOrNull()
        val hasNetSecRef = appNode?.attributes?.containsKey("networkSecurityConfig") == true

        val permissions = manifestRoot?.children
            ?.filter { it.name == "uses-permission" || it.name == "uses-permission-sdk-23" }
            ?.mapNotNull { it.attributes["name"] }
            ?.distinct()
            ?: emptyList()

        val exportedComponents = mutableListOf<String>()
        val unpermissionedExported = mutableListOf<String>()
        val implicitExportedPreS = mutableListOf<String>()
        val deepLinks = mutableListOf<String>()

        val componentTags = setOf("activity", "activity-alias", "service", "receiver", "provider")
        appNode?.children?.filter { it.name in componentTags }?.forEach { comp ->
            val compName = comp.attributes["name"] ?: "unnamed"
            val exportedAttr = comp.attributes["exported"]
            val permissionAttr = comp.attributes["permission"]
            val intentFilters = comp.children.filter { it.name == "intent-filter" }
            val hasLauncher = intentFilters.any { filter ->
                filter.children.any { it.name == "category" && it.attributes["name"] == "android.intent.category.LAUNCHER" }
            }

            intentFilters.forEach { filter ->
                filter.children.filter { it.name == "data" }.forEach { dataNode ->
                    val scheme = dataNode.attributes["scheme"]
                    val host = dataNode.attributes["host"]
                    val path = dataNode.attributes["pathPrefix"] ?: dataNode.attributes["path"] ?: ""
                    if (!scheme.isNullOrBlank()) {
                        deepLinks.add("$scheme://${host.orEmpty()}$path ($compName)")
                    }
                }
            }

            val isExplicitlyExported = exportedAttr == "true"
            val isImplicitlyExported = exportedAttr == null && intentFilters.isNotEmpty()
            if (isExplicitlyExported || isImplicitlyExported) {
                exportedComponents.add("${comp.name}: $compName (exported=${exportedAttr ?: "implicit"}, perm=${permissionAttr ?: "none"})")
                if (!hasLauncher && permissionAttr.isNullOrBlank()) {
                    unpermissionedExported.add("${comp.name}: $compName")
                }
                if (isImplicitlyExported) {
                    implicitExportedPreS.add("${comp.name}: $compName")
                }
            }
        }

        // Signing certificate parsing
        var certSubject = "Not found in META-INF"
        var certIssuer = "Unknown"
        var certSha256 = "Unavailable"
        var isDebugCert = false
        certBytes?.let { bytes ->
            runCatching {
                val cf = CertificateFactory.getInstance("X.509")
                val certs = cf.generateCertificates(ByteArrayInputStream(bytes))
                val x509 = certs.firstOrNull() as? X509Certificate
                if (x509 != null) {
                    certSubject = x509.subjectX500Principal.name
                    certIssuer = x509.issuerX500Principal.name
                    val certDigest = MessageDigest.getInstance("SHA-256").digest(x509.encoded)
                    certSha256 = certDigest.joinToString(":") { "%02X".format(it) }
                    isDebugCert = certSubject.contains("Android Debug", ignoreCase = true)
                }
            }
        }

        val metadata = ApkMetadataSummary(
            fileName = fileName,
            fileSizeBytes = fileSize,
            sha256 = sha256,
            packageName = packageName,
            appLabel = appLabel,
            versionName = versionName,
            versionCode = versionCode,
            minSdk = minSdk,
            targetSdk = targetSdk,
            debuggable = debuggable,
            allowBackup = allowBackup,
            usesCleartextTraffic = usesCleartextTraffic,
            permissions = permissions,
            exportedComponents = exportedComponents,
            deepLinks = deepLinks.distinct(),
            signingCertSubject = certSubject,
            signingCertIssuer = certIssuer,
            signingCertSha256 = certSha256,
            hasV2OrV3SignatureBlock = hasSigV2Block,
            dexCount = dexCount,
            nativeArchs = nativeArchs.toList()
        )

        val checks = buildList {
            // A. APK Information & Integrity
            add(
                EngineCheckOutput(
                    module = "APK Static Analyzer",
                    category = "APK Information & Integrity",
                    checkCode = "MASTG-RES-01",
                    title = "APK Archive & SHA-256 Integrity",
                    classification = if (manifestRoot != null) CheckClassification.PASS else CheckClassification.WARNING,
                    detail = "Package: $packageName | v$versionName ($versionCode) | minSdk=$minSdk, targetSdk=$targetSdk | Size=${fileSize / 1024} KB | DEX files=$dexCount",
                    evidenceExcerpt = "SHA-256: $sha256\nNative ABIs: ${nativeArchs.ifEmpty { setOf("None (Dalvik/ART only)") }.joinToString(", ")}"
                )
            )

            add(
                EngineCheckOutput(
                    module = "APK Static Analyzer",
                    category = "APK Information & Integrity",
                    checkCode = "MASVS-RESILIENCE-1",
                    title = "Signing Certificate & Signature Scheme",
                    classification = when {
                        isDebugCert -> CheckClassification.FAIL
                        certBytes != null || hasSigV2Block -> CheckClassification.PASS
                        else -> CheckClassification.WARNING
                    },
                    detail = if (isDebugCert) {
                        "APK is signed with an Android Debug certificate! Never release debug-signed builds."
                    } else {
                        "Signature Block v2/v3 marker: ${if (hasSigV2Block) "Present" else "Absent"}; v1 META-INF ($certEntryName): ${if (certBytes != null) "Present" else "Absent"}."
                    },
                    evidenceExcerpt = "Subject: $certSubject\nIssuer: $certIssuer\nCert SHA-256: $certSha256",
                    suggestedFinding = if (isDebugCert) {
                        SuggestedFindingTemplate(
                            title = "APK Signed with Debug Certificate",
                            affectedAsset = packageName,
                            affectedComponent = certEntryName.ifBlank { "APK Signing Block" },
                            category = "APK Integrity & Signing",
                            severity = Severity.HIGH,
                            cweId = "CWE-295",
                            owaspRef = "MASVS-RESILIENCE-1 / M7",
                            description = "The analyzed APK is signed using a debug keystore certificate ($certSubject).",
                            technicalEvidence = "Cert Subject: $certSubject\nCert SHA-256: $certSha256",
                            reproductionSteps = "Inspect META-INF/*.RSA certificate inside $fileName.",
                            impact = "Debug certificates use well-known private keys, enabling trivial package impersonation or replacement.",
                            likelihood = "High",
                            businessRisk = "High — Integrity and publisher authenticity cannot be trusted.",
                            remediation = "Sign release builds with a dedicated production upload/release keystore stored securely in CI/KMS.",
                            objectivelyVerified = true
                        )
                    } else null
                )
            )

            // B. Android Permissions
            val flaggedPerms = dangerousPermissionCategories.mapNotNull { (cat, set) ->
                val hits = permissions.filter { it in set }
                if (hits.isNotEmpty()) "$cat: ${hits.joinToString(", ") { it.substringAfterLast('.') }}" else null
            }
            val hasHighRiskPerms = permissions.any {
                it.contains("ACCESS_BACKGROUND_LOCATION") ||
                    it.contains("BIND_ACCESSIBILITY_SERVICE") ||
                    it.contains("REQUEST_INSTALL_PACKAGES") ||
                    it.contains("MANAGE_EXTERNAL_STORAGE") ||
                    it.contains("READ_SMS")
            }
            add(
                EngineCheckOutput(
                    module = "APK Static Analyzer",
                    category = "Android Permissions",
                    checkCode = "MASVS-PLATFORM-1",
                    title = "Declared Permissions & Least-Privilege Review (${permissions.size} total)",
                    classification = if (hasHighRiskPerms) CheckClassification.WARNING else CheckClassification.PASS,
                    detail = if (flaggedPerms.isEmpty()) {
                        "No sensitive hardware, PII, or background service permissions detected in manifest."
                    } else {
                        "Sensitive permission groups declared — verify necessity against app functionality: ${flaggedPerms.joinToString(" | ")}"
                    },
                    evidenceExcerpt = permissions.joinToString("\n").ifBlank { "No <uses-permission> tags declared." }
                )
            )

            // C. Manifest Flags: Debuggable, Backup, Cleartext
            add(
                EngineCheckOutput(
                    module = "APK Static Analyzer",
                    category = "Manifest Security",
                    checkCode = "MASTG-TECH-003",
                    title = "android:debuggable Configuration",
                    classification = if (debuggable == true) CheckClassification.FAIL else CheckClassification.PASS,
                    detail = if (debuggable == true) {
                        "android:debuggable=\"true\" is enabled in AndroidManifest.xml! Attackers with ADB access can attach a debugger and inspect memory/secrets."
                    } else {
                        "android:debuggable is not enabled (${debuggable ?: "defaults to false"})."
                    },
                    evidenceExcerpt = "<application android:debuggable=\"${debuggable ?: false}\" ...>",
                    suggestedFinding = if (debuggable == true) {
                        SuggestedFindingTemplate(
                            title = "Application Debuggable Flag Enabled",
                            affectedAsset = packageName,
                            affectedComponent = "AndroidManifest.xml <application>",
                            category = "Platform Configuration",
                            severity = Severity.HIGH,
                            cweId = "CWE-489",
                            owaspRef = "MASVS-RESILIENCE-2 / MASTG-TEST-0038",
                            description = "The application manifest explicitly sets android:debuggable=\"true\".",
                            technicalEvidence = "Decoded AndroidManifest.xml attribute: android:debuggable=\"true\" in $packageName.",
                            reproductionSteps = "1. Decode AndroidManifest.xml from $fileName.\n2. Inspect <application android:debuggable>.",
                            impact = "Allows arbitrary code inspection, memory dumping, and runtime manipulation via JDWP/ADB.",
                            likelihood = "Medium",
                            businessRisk = "High — Exposes runtime secrets and business logic on unlocked/compromised devices.",
                            remediation = "Remove android:debuggable=\"true\" from AndroidManifest.xml and ensure release builds set isDebuggable = false.",
                            objectivelyVerified = true
                        )
                    } else null
                )
            )

            add(
                EngineCheckOutput(
                    module = "APK Static Analyzer",
                    category = "Manifest Security",
                    checkCode = "MASVS-STORAGE-2",
                    title = "android:allowBackup Configuration",
                    classification = if (allowBackup != false) CheckClassification.WARNING else CheckClassification.PASS,
                    detail = if (allowBackup != false) {
                        "android:allowBackup is ${allowBackup ?: "unset (defaults to true)"}. Review dataExtractionRules/fullBackupContent to ensure sensitive tokens are excluded."
                    } else {
                        "android:allowBackup=\"false\" is explicitly enforced."
                    },
                    evidenceExcerpt = "<application android:allowBackup=\"${allowBackup ?: "default(true)"}\" ...>",
                    suggestedFinding = if (allowBackup == true) {
                        SuggestedFindingTemplate(
                            title = "Application Data Backup Enabled (android:allowBackup=\"true\")",
                            affectedAsset = packageName,
                            affectedComponent = "AndroidManifest.xml <application>",
                            category = "Local Data Security",
                            severity = Severity.LOW,
                            cweId = "CWE-921",
                            owaspRef = "MASVS-STORAGE-2 / M9",
                            description = "android:allowBackup is set to true, which may permit ADB/cloud backup extraction of app-private files unless excluded via backup_rules.",
                            technicalEvidence = "Decoded AndroidManifest.xml: android:allowBackup=\"true\".",
                            reproductionSteps = "Inspect <application android:allowBackup> and verify backup_rules.xml / data_extraction_rules.xml.",
                            impact = "Sensitive SharedPreferences or SQLite databases could be backed up off-device.",
                            likelihood = "Low",
                            businessRisk = "Low to Medium depending on stored sensitivity.",
                            remediation = "Set android:allowBackup=\"false\" or exclude sensitive directories in data_extraction_rules.xml.",
                            objectivelyVerified = false
                        )
                    } else null
                )
            )

            val targetSdkInt = targetSdk.toIntOrNull() ?: 28
            val cleartextEnabled = usesCleartextTraffic == true || (usesCleartextTraffic == null && targetSdkInt < 28)
            val netSecXml = netSecBytes?.let { BinaryXmlParser.parse(it) }
            add(
                EngineCheckOutput(
                    module = "APK Static Analyzer",
                    category = "Network Security",
                    checkCode = "MASVS-NETWORK-1",
                    title = "Cleartext Traffic & Network Security Config",
                    classification = if (cleartextEnabled) CheckClassification.FAIL else CheckClassification.PASS,
                    detail = when {
                        cleartextEnabled -> "Cleartext HTTP traffic is permitted (usesCleartextTraffic=${usesCleartextTraffic ?: "implicit true for targetSdk $targetSdk"})."
                        hasNetSecRef -> "Cleartext disabled; custom networkSecurityConfig detected (${if (netSecXml != null) "parsed" else "binary XML"})."
                        else -> "Cleartext traffic disabled (targetSdk=$targetSdk, usesCleartextTraffic=${usesCleartextTraffic ?: false})."
                    },
                    evidenceExcerpt = "usesCleartextTraffic=${usesCleartextTraffic ?: "unset"}, targetSdk=$targetSdk, networkSecurityConfig=${hasNetSecRef}",
                    suggestedFinding = if (cleartextEnabled) {
                        SuggestedFindingTemplate(
                            title = "Cleartext Network Traffic Permitted",
                            affectedAsset = packageName,
                            affectedComponent = "AndroidManifest.xml <application>",
                            category = "Network Configuration",
                            severity = Severity.MEDIUM,
                            cweId = "CWE-319",
                            owaspRef = "MASVS-NETWORK-1 / M5",
                            description = "The application permits unencrypted HTTP traffic via android:usesCleartextTraffic=\"true\" or legacy targetSdk < 28.",
                            technicalEvidence = "usesCleartextTraffic=$usesCleartextTraffic, targetSdk=$targetSdk",
                            reproductionSteps = "Inspect AndroidManifest.xml <application> attributes.",
                            impact = "Network traffic on untrusted Wi-Fi or cellular paths may be intercepted or modified.",
                            likelihood = "Medium",
                            businessRisk = "Medium — Potential exposure of session tokens or API payloads in transit.",
                            remediation = "Set android:usesCleartextTraffic=\"false\" and enforce HTTPS in res/xml/network_security_config.xml.",
                            objectivelyVerified = true
                        )
                    } else null
                )
            )

            // Exported components & deep links
            add(
                EngineCheckOutput(
                    module = "APK Static Analyzer",
                    category = "Platform & IPC Security",
                    checkCode = "MASVS-PLATFORM-1",
                    title = "Exported Components & Deep Links (${exportedComponents.size} exported, ${deepLinks.size} schemes)",
                    classification = if (unpermissionedExported.isNotEmpty()) CheckClassification.WARNING else CheckClassification.PASS,
                    detail = if (unpermissionedExported.isEmpty()) {
                        "No unprotected non-launcher exported components identified."
                    } else {
                        "${unpermissionedExported.size} non-launcher exported component(s) lack an explicit android:permission attribute. Verify intent validation."
                    },
                    evidenceExcerpt = (exportedComponents + deepLinks.map { "DeepLink: $it" }).joinToString("\n")
                        .ifBlank { "No exported components or custom deep-link schemes found." },
                    suggestedFinding = if (unpermissionedExported.isNotEmpty()) {
                        SuggestedFindingTemplate(
                            title = "Unpermissioned Exported Android Components",
                            affectedAsset = packageName,
                            affectedComponent = unpermissionedExported.take(3).joinToString(", "),
                            category = "Platform IPC Security",
                            severity = Severity.MEDIUM,
                            cweId = "CWE-926",
                            owaspRef = "MASVS-PLATFORM-1 / M8",
                            description = "Non-launcher components are exported without an android:permission restriction: ${unpermissionedExported.joinToString(", ")}.",
                            technicalEvidence = exportedComponents.joinToString("\n"),
                            reproductionSteps = "Review exported components in AndroidManifest.xml and test invoking them via untrusted caller intents in an authorized test environment.",
                            impact = "Third-party apps on the same device may trigger unintended actions or access exposed providers/services.",
                            likelihood = "Medium",
                            businessRisk = "Medium — Possible unauthorized IPC invocation.",
                            remediation = "Set android:exported=\"false\" unless external invocation is required; otherwise enforce signature-level permissions and validate all incoming Intent extras.",
                            objectivelyVerified = false
                        )
                    } else null
                )
            )

            // D & E. DEX String Static Pattern Scanning
            val secretHits = findDexSecretIndicators(dexStrings)
            val redactedSecretPreview = SensitiveDataRedactor.redact(secretHits.joinToString("\n"))
            add(
                EngineCheckOutput(
                    module = "APK Static Analyzer",
                    category = "Code & Secret Indicators (DEX)",
                    checkCode = "MASVS-STORAGE-1",
                    title = "Hardcoded Secret & Key Pattern Scan (DEX Strings)",
                    classification = if (secretHits.isNotEmpty()) CheckClassification.FAIL else CheckClassification.PASS,
                    detail = if (secretHits.isNotEmpty()) {
                        "Detected ${secretHits.size} potential hardcoded API key / private key / credential indicator(s) in DEX string pool (values redacted)."
                    } else {
                        "No known AWS/Google/Stripe/GitHub/PEM private key patterns matched in scanned DEX string tables."
                    },
                    evidenceExcerpt = redactedSecretPreview.sanitizedText.ifBlank { "No hardcoded key signatures matched." },
                    suggestedFinding = if (secretHits.isNotEmpty()) {
                        SuggestedFindingTemplate(
                            title = "Potential Hardcoded Credential or API Key in DEX",
                            affectedAsset = packageName,
                            affectedComponent = "classes.dex string table",
                            category = "Secrets Management",
                            severity = Severity.HIGH,
                            cweId = "CWE-798",
                            owaspRef = "MASVS-STORAGE-1 / M1",
                            description = "Static string inspection of classes.dex matched secret/key format signatures (automatically redacted in evidence).",
                            technicalEvidence = redactedSecretPreview.sanitizedText,
                            reproductionSteps = "Decompile classes.dex in an authorized workstation using JADX and locate the referencing class.",
                            impact = "Embedded secrets can be extracted from the APK by anyone with access to the binary.",
                            likelihood = "High",
                            businessRisk = "High — Unauthorized API usage or backend compromise.",
                            remediation = "Revoke exposed credentials, move secrets server-side, and authenticate users dynamically via short-lived OAuth/JWT tokens.",
                            objectivelyVerified = false
                        )
                    } else null
                )
            )

            val cryptoIndicators = dexStrings.filter { s ->
                s.contains("AES/ECB", ignoreCase = true) ||
                    s.equals("DES", ignoreCase = true) ||
                    s.contains("DESede", ignoreCase = true) ||
                    s.equals("RC4", ignoreCase = true) ||
                    s.equals("MD5", ignoreCase = true) ||
                    s.contains("java/util/Random")
            }.take(12)
            add(
                EngineCheckOutput(
                    module = "APK Static Analyzer",
                    category = "Code & Crypto Indicators (DEX)",
                    checkCode = "MASVS-CRYPTO-1",
                    title = "Weak Cryptography & PRNG Symbol Indicators",
                    classification = if (cryptoIndicators.isNotEmpty()) CheckClassification.WARNING else CheckClassification.MANUAL,
                    detail = if (cryptoIndicators.isNotEmpty()) {
                        "Found ${cryptoIndicators.size} weak crypto/PRNG string indicator(s) in DEX symbols. Verify actual usage context via decompilation."
                    } else {
                        "No obvious AES/ECB, DES, RC4, or MD5 algorithm string literals detected in DEX; verify cryptographic implementation via source/JADX review."
                    },
                    evidenceExcerpt = cryptoIndicators.joinToString("\n"),
                    limitationNote = "String presence in DEX does not prove insecure usage (e.g. MD5 may be used for non-security cache keys). Full AST decompilation is required to confirm.",
                    requiresEnvironment = "JADX / Source Code Review"
                )
            )

            val webViewIndicators = dexStrings.filter { s ->
                s.contains("setJavaScriptEnabled") ||
                    s.contains("addJavascriptInterface") ||
                    s.contains("setAllowFileAccess") ||
                    s.contains("onReceivedSslError") ||
                    s.contains("SslErrorHandler")
            }.take(12)
            add(
                EngineCheckOutput(
                    module = "APK Static Analyzer",
                    category = "WebView & TLS Indicators (DEX)",
                    checkCode = "MASVS-PLATFORM-2",
                    title = "WebView & Custom SslErrorHandler Indicators",
                    classification = if (webViewIndicators.isNotEmpty()) CheckClassification.WARNING else CheckClassification.PASS,
                    detail = if (webViewIndicators.isNotEmpty()) {
                        "Detected WebView/SSL handler symbols (${webViewIndicators.joinToString(", ")}). Manually verify JS bridges and confirm SslErrorHandler.proceed() is never called."
                    } else {
                        "No WebView JS-interface or custom SslErrorHandler symbols observed in DEX string pool."
                    },
                    evidenceExcerpt = webViewIndicators.joinToString("\n"),
                    limitationNote = "Determining whether onReceivedSslError invokes handler.proceed() or cancel() requires bytecode/AST control-flow inspection.",
                    requiresEnvironment = "JADX Decompilation + Dynamic Proxy Testing"
                )
            )

            val storageAndLoggingIndicators = dexStrings.filter { s ->
                s.contains("MODE_WORLD_READABLE") ||
                    s.contains("MODE_WORLD_WRITABLE") ||
                    s.contains("getExternalStorageDirectory") ||
                    s.contains("ClipboardManager") ||
                    s.contains("PendingIntent")
            }.take(12)
            add(
                EngineCheckOutput(
                    module = "APK Static Analyzer",
                    category = "Local Storage & IPC Indicators (DEX)",
                    checkCode = "MASVS-STORAGE-2",
                    title = "SharedPreferences / External Storage / PendingIntent Symbols",
                    classification = if (storageAndLoggingIndicators.isNotEmpty()) CheckClassification.WARNING else CheckClassification.MANUAL,
                    detail = if (storageAndLoggingIndicators.isNotEmpty()) {
                        "Observed storage/IPC symbols in DEX: ${storageAndLoggingIndicators.joinToString(", ")}. Review whether sensitive tokens are written unencrypted."
                    } else {
                        "Verify EncryptedSharedPreferences, SQLite encryption (SQLCipher), and PendingIntent FLAG_IMMUTABLE via source review."
                    },
                    evidenceExcerpt = storageAndLoggingIndicators.joinToString("\n"),
                    requiresEnvironment = "Source Code / JADX + Rooted/Test Device Inspection"
                )
            )

            // F. Honest Unsupported / Dynamic & Device-Required Checks
            add(
                EngineCheckOutput(
                    module = "APK Static Analyzer",
                    category = "Dynamic & Runtime Security",
                    checkCode = "MASTG-RESILIENCE-DYNAMIC",
                    title = "Runtime Certificate Pinning, Root Detection & Memory Inspection",
                    classification = CheckClassification.NOT_TESTED,
                    detail = "Dynamic APK execution, Frida hooking, TLS MitM pinning bypass, and runtime memory/SQLite inspection cannot be performed by an unprivileged mobile app.",
                    limitationNote = "What is unsupported: Installing/executing uploaded APKs, hooking runtime methods, or reading another app's private /data/data sandbox. Why: Android OS application sandbox and Play policy prohibit executing downloaded APKs or inspecting third-party app storage. Required environment: Dedicated authorized test device/emulator with ADB + Frida + MitM proxy (e.g., mitmproxy/Burp). How to complete manually: Install the target APK on an isolated lab device, proxy traffic through an authorized CA certificate, and verify pinning/root checks.",
                    requiresEnvironment = "Authorized Lab Device / Emulator + Frida + Intercepting Proxy"
                )
            )
        }

        return ApkAnalysisReport(metadata = metadata, checks = checks)
    }

    private fun findDexSecretIndicators(strings: Set<String>): List<String> {
        val patterns = listOf(
            Regex("""AIza[0-9A-Za-z\-_]{20,}"""),
            Regex("""AKIA[0-9A-Z]{16}"""),
            Regex("""(?:sk|pk)_live_[0-9a-zA-Z]{16,}"""),
            Regex("""gh[pousr]_[A-Za-z0-9_]{20,}"""),
            Regex("""-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"""),
            Regex("""\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}\b""")
        )
        val matches = mutableListOf<String>()
        for (s in strings) {
            if (patterns.any { it.containsMatchIn(s) }) {
                matches.add(s.take(140))
                if (matches.size >= 15) break
            }
        }
        return matches
    }

    private fun extractPrintableStrings(bytes: ByteArray, out: MutableSet<String>) {
        val sb = StringBuilder()
        for (b in bytes) {
            val c = b.toInt() and 0xFF
            if (c in 32..126) {
                sb.append(c.toChar())
            } else {
                if (sb.length >= 6) {
                    val str = sb.toString()
                    if (str.length <= 240 && out.size < 25000) {
                        out.add(str)
                    }
                }
                sb.setLength(0)
            }
        }
        if (sb.length >= 6 && out.size < 25000) {
            out.add(sb.toString().take(240))
        }
    }

    private fun containsAsciiMarker(haystack: ByteArray, marker: String): Boolean {
        val needle = marker.toByteArray(StandardCharsets.US_ASCII)
        if (needle.isEmpty() || haystack.size < needle.size) return false
        outer@ for (i in 0..(haystack.size - needle.size)) {
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) continue@outer
            }
            return true
        }
        return false
    }

    private fun readBounded(input: InputStream, maxBytes: Int): ByteArray {
        val buffer = ByteArray(8192)
        val out = java.io.ByteArrayOutputStream()
        var total = 0
        while (total < maxBytes) {
            val read = input.read(buffer, 0, minOf(buffer.size, maxBytes - total))
            if (read <= 0) break
            out.write(buffer, 0, read)
            total += read
        }
        return out.toByteArray()
    }
}
