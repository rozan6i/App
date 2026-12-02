package com.example.domain.model

enum class AssessmentType(val label: String) {
    WEBSITE("Website Assessment"),
    WEB_APP("Web Application Assessment"),
    API("API Assessment"),
    ANDROID_APK("Android APK Assessment"),
    COMBINED("Combined Assessment")
}

enum class AssetCriticality(val label: String, val weight: Double) {
    HIGH("High / Production Critical", 1.25),
    MEDIUM("Standard / Business", 1.0),
    LOW("Low / Staging or Isolated", 0.75)
}

enum class ScanMode(val label: String, val subtitle: String) {
    PASSIVE(
        "Passive Mode",
        "Safe info gathering: HTTPS/TLS, HTTP headers, cookies & public config. No intrusive requests."
    ),
    STANDARD(
        "Standard Mode",
        "Passive checks plus controlled, rate-limited non-destructive checks within authorized scope."
    ),
    MANUAL(
        "Manual Mode",
        "Guided OWASP WSTG/ASVS/MASVS/MASTG test procedures with evidence capture & human verification."
    )
}

enum class ScanEngineType(val label: String) {
    WEBSITE_AND_TLS("Website & TLS"),
    HTTP_AND_WEBAPP("HTTP Headers & WebApp"),
    API_SECURITY("API & OpenAPI"),
    ANDROID_APK("Android APK Static")
}

enum class CheckClassification(val label: String) {
    PASS("PASS"),
    FAIL("FAIL"),
    WARNING("WARNING"),
    MANUAL("MANUAL"),
    NOT_TESTED("NOT TESTED"),
    ERROR("ERROR")
}

enum class Severity(val label: String, val rank: Int) {
    CRITICAL("Critical", 5),
    HIGH("High", 4),
    MEDIUM("Medium", 3),
    LOW("Low", 2),
    INFORMATIONAL("Informational", 1)
}

enum class WorkflowStatus(val label: String) {
    NOT_STARTED("Not Started"),
    IN_PROGRESS("In Progress"),
    NEEDS_MANUAL_VERIFICATION("Needs Manual Verification"),
    VERIFIED("Verified"),
    FALSE_POSITIVE("False Positive"),
    FIXED("Fixed"),
    ACCEPTED_RISK("Accepted Risk"),
    UNABLE_TO_TEST("Unable to Test")
}

enum class EvidenceType(val label: String) {
    SCREENSHOT("Screenshot"),
    HTTP_EXCHANGE("HTTP Request / Response"),
    APK_ANALYSIS("APK Static Finding"),
    CONFIG_EVIDENCE("Configuration Excerpt"),
    TEST_NOTE("Test Note"),
    REPRODUCTION("Reproduction Steps"),
    RETEST("Retest Evidence")
}

enum class ReportFormat(val label: String) {
    PDF("PDF"),
    CSV("CSV"),
    HTML("HTML")
}

enum class RiskLevel(val label: String) {
    CRITICAL("Critical Risk"),
    HIGH("High Risk"),
    MEDIUM("Medium Risk"),
    LOW("Low Risk"),
    INFORMATIONAL("Informational / Baseline")
}
